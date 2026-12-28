#include "cyber/experiment_validation.hpp"
#include "cyber/frontier_surface_cmds.hpp"
#include "cyber/frontier_wal.hpp"

#include "scratch_root.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

using namespace cyber::validation;

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - "        \
                      << (msg) << "\n";                                           \
            return false;                                                         \
        }                                                                         \
    } while (0)

void run_test(const char* name, bool (*fn)()) {
    if (fn()) {
        std::cout << "[PASS] " << name << "\n";
        ++g_passed;
    } else {
        std::cout << "[FAIL] " << name << "\n";
        ++g_failed;
    }
}

std::string hex64(char c) { return std::string(64, c); }

std::string valid_prereg_toml(const std::string& exp = "E-V1") {
    std::string s;
    s += "experiment_id = \"" + exp + "\"\n";
    s += "plan16_id = \"EXP-19\"\n";
    s += "hypothesis = \"harness loop improves pass rate over matched control\"\n";
    s += "primary_metric = \"resolve_rate\"\n";
    s += "direction = \"higher_is_better\"\n";
    s += "mde = 0.05\n";
    s += "alpha = 0.05\n";
    s += "power = 0.80\n";
    s += "holm_family = \"F1\"\n";
    s += "n_tasks = 60\n";
    s += "seeds = [101, 202, 303]\n";
    s += "control_id = \"raw_open_loop\"\n";
    s += "fixture_sha256 = \"NODATA:fixture-absent\"\n";
    s += "grader_sha256 = \"" + hex64('b') + "\"\n";
    s += "kill_line = \"harness_var <= model_var\"\n";
    s += "retire_cond = \"simplify closed loop for task class\"\n";
    return s;
}

void write_text(const std::string& path, const std::string& body) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(body.data(), static_cast<std::streamsize>(body.size()));
}

std::string read_text(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

struct CliRun {
    int rc = 0;
    std::string out;
    std::string err;
};

CliRun run_cli(std::vector<std::string> args) {
    std::vector<std::string> owned;
    owned.reserve(args.size() + 1);
    owned.emplace_back("cyber");
    for (auto& a : args) owned.push_back(std::move(a));
    std::vector<char*> argv;
    argv.reserve(owned.size());
    for (auto& s : owned) argv.push_back(s.data());

    CliRun res;
    std::ostringstream out, err;
    auto* old_out = std::cout.rdbuf(out.rdbuf());
    auto* old_err = std::cerr.rdbuf(err.rdbuf());
    bool handled = false;
    res.rc = cyber::cli::cmd_frontier_surface(static_cast<int>(argv.size()),
                                               argv.data(), &handled);
    std::cout.rdbuf(old_out);
    std::cerr.rdbuf(old_err);
    res.out = out.str();
    res.err = err.str();
    if (!handled) {
        res.rc = 99;
        res.err += "unhandled";
    }
    return res;
}

bool contains(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

bool test_prereg_cli_and_wal() {
    test_support::ScratchRoot scratch;
    const std::string prereg = (scratch / "prereg.toml").string();
    write_text(prereg, valid_prereg_toml());

    /* No --db: honest typed not-configured status, still validates prereg. */
    {
        const auto r = run_cli({"validate", "prereg", "--file", prereg, "--json"});
        CHECK(r.rc == 0, "prereg without db succeeds");
        CHECK(contains(r.out, "\"ok\":true"), "prereg JSON ok true");
        CHECK(contains(r.out, "\"wal_status\":\"NODATA:frontier-db-not-provided\""),
              "missing --db typed NODATA not-configured");
    }

    /* With --db: persisted into validation_runs with verified SHA chain. */
    const std::string db = (scratch / "prereg.db").string();
    {
        const auto r = run_cli({"validate", "prereg", "--file", prereg,
                                "--db", db, "--json"});
        CHECK(r.rc == 0, "prereg with db succeeds");
        CHECK(contains(r.out, "\"wal_status\":\"OK\""), "prereg wal_status OK");
        CHECK(contains(r.out, "\"wal_sha256\":\"") , "prereg wal sha emitted");
        const auto parsed = load_prereg_file(prereg);
        CHECK(parsed.ok, "fixture prereg parses");
        cyber::storage::FrontierWalStore wal;
        std::string err;
        CHECK(wal.open(db, false, &err), "wal opens");
        CHECK(wal.verify_chain("validation_runs", &err),
              "validation_runs chain verifies after prereg persist");
        CHECK(wal.row_count("validation_runs", &err) == 1,
              "one validation_runs prereg row");
        const auto rows = wal.read_receipts("validation_runs", 8, &err);
        CHECK(rows.size() == 1, "prereg row readable");
        CHECK(contains(rows[0].payload_json, "\"kind\":\"prereg\""),
              "prereg row typed");
        CHECK(contains(rows[0].payload_json, prereg_digest(parsed.spec)),
              "prereg row binds canonical digest");
    }

    /* Mismatch and arg failures fail closed with typed reasons. */
    {
        const auto r = run_cli({"validate", "prereg", "--file", prereg,
                                "--exp", "E-V99", "--json"});
        CHECK(r.rc == 1, "prereg exp mismatch rc 1");
        CHECK(contains(r.out, "RED:prereg-experiment-mismatch:"),
              "prereg mismatch typed RED");
    }
    {
        const auto r = run_cli({"validate", "prereg", "--json"});
        CHECK(r.rc == 1, "missing prereg file rc 1");
        CHECK(contains(r.out, "NODATA:prereg-file-required"),
              "missing prereg file typed NODATA");
    }
    return true;
}

bool test_run_cli_persists_and_reverifies() {
    test_support::ScratchRoot scratch;
    const std::string prereg = (scratch / "prereg.toml").string();
    write_text(prereg, valid_prereg_toml());
    const std::string db = (scratch / "run.db").string();
    const std::string receipt_path = (scratch / "run_receipt.json").string();

    {
        const auto r = run_cli({"validate", "run", "--exp", "E-V1",
                                "--file", prereg, "--out", receipt_path,
                                "--db", db, "--json"});
        CHECK(r.rc == 0, "validate run succeeds");
        CHECK(contains(r.out, "\"ok\":true"), "run JSON ok true");
        CHECK(contains(r.out, "\"verdict\":\"HELD\""), "run verdict HELD");
        CHECK(contains(r.out, "\"wal_status\":\"OK\""), "run wal_status OK");
        const auto file_chk = verify_validation_receipt_file(receipt_path);
        CHECK(file_chk.ok, "persisted run receipt verifies in fresh process");
        CHECK(file_chk.receipt.experiment_id == "E-V1",
              "persisted receipt experiment id");
        CHECK(file_chk.artifact_sha256.size() == 64,
              "artifact sha bound to persisted bytes");

        cyber::storage::FrontierWalStore wal;
        std::string err;
        CHECK(wal.open(db, false, &err), "run wal opens");
        CHECK(wal.verify_chain("validation_runs", &err),
              "validation_runs chain verifies");
        CHECK(wal.row_count("validation_runs", &err) == 1,
              "one validation_runs run row");
        std::string row_sha;
        CHECK(verify_persisted_validation_receipt(wal, file_chk.receipt,
                                                  &row_sha, &err),
              "WAL row re-verified against persisted receipt");
        CHECK(row_sha.size() == 64, "WAL row chain sha returned");
    }

    /* WAL-only artifact path (no --out): persisted JSON verified by readback. */
    {
        const std::string db2 = (scratch / "run_wal_only.db").string();
        const auto r = run_cli({"validate", "run", "--exp", "E-V1",
                                "--file", prereg, "--db", db2, "--json"});
        CHECK(r.rc == 0, "run with WAL artifact only succeeds");
        CHECK(contains(r.out, "\"artifact_path\":\"wal:validation_runs:"),
              "wal artifact path recorded");
        CHECK(contains(r.out, "\"wal_status\":\"OK\""), "wal persist status OK");
    }

    /* No --db writes verified file artifact and reports typed NODATA for WAL. */
    {
        const std::string no_db_receipt = (scratch / "no_db.json").string();
        const auto r = run_cli({"validate", "run", "--exp", "E-V1",
                                "--file", prereg, "--out", no_db_receipt, "--json"});
        CHECK(r.rc == 0, "run without db succeeds");
        CHECK(contains(r.out, "\"wal_status\":\"NODATA:frontier-db-not-provided\""),
              "run missing db typed NODATA");
        CHECK(verify_validation_receipt_file(no_db_receipt).ok,
              "file-only run artifact verifies");
    }

    /* Existing fail-closed argument/output behavior preserved. */
    {
        auto r = run_cli({"validate", "run", "--json"});
        CHECK(r.rc == 1 && contains(r.out, "NODATA:experiment-id-required"),
              "run missing exp typed NODATA");
        r = run_cli({"validate", "run", "--exp", "E-V99", "--json"});
        CHECK(r.rc == 1 && contains(r.out, "NODATA:unknown-experiment:E-V99"),
              "run unknown experiment typed NODATA");
        r = run_cli({"validate", "run", "--all", "--file", prereg, "--json"});
        CHECK(r.rc == 1 && contains(r.out, "RED:prereg-file-requires-single-exp"),
              "run --all with --file typed RED");
        r = run_cli({"validate", "run", "--exp", "E-V1", "--live", "--json"});
        CHECK(r.rc == 1 && contains(r.out, "NODATA:live-execution-not-wired"),
              "run --live still typed NODATA");
        r = run_cli({"validate", "run", "--exp", "E-V1", "--mutations", "--json"});
        CHECK(r.rc == 1 && contains(r.out, "NODATA:mutation-battery-not-wired-in-validate"),
              "run --mutations still typed NODATA");
    }
    return true;
}

bool test_canary_cli_and_wal() {
    test_support::ScratchRoot scratch;
    const std::string db = (scratch / "canary.db").string();

    const auto all = run_cli({"validate", "canary", "--all", "--db", db, "--json"});
    CHECK(all.rc == 0, "canary --all succeeds");
    CHECK(contains(all.out, "\"ok\":true"), "canary JSON ok true");
    CHECK(contains(all.out, "\"count\":14") && contains(all.out, "\"tripped\":14"),
          "14/14 canaries trip");
    CHECK(contains(all.out, "\"wal_status\":\"OK\""), "canary wal_status OK");
    CHECK(contains(all.out, "\"wal_sha256\":\"") , "canary wal sha emitted");

    cyber::storage::FrontierWalStore wal;
    std::string err;
    CHECK(wal.open(db, false, &err), "canary wal opens");
    CHECK(wal.verify_chain("canary_results", &err), "canary_results chain verifies");
    CHECK(wal.row_count("canary_results", &err) == 14, "14 canary WAL rows");
    const auto rows = wal.read_receipts("canary_results", 64, &err);
    CHECK(rows.size() == 14, "canary rows readable");
    for (const auto& row : rows) {
        CanaryResult parsed;
        const auto chk = verify_canary_result_json(row.payload_json, &parsed);
        CHECK(chk.ok, "persisted canary JSON verifies");
        CHECK(parsed.tripped_as_expected, "persisted canary tripped");
    }

    {
        const auto r = run_cli({"validate", "canary", "--canary", "CW_38_03", "--json"});
        CHECK(r.rc == 0, "single canary succeeds");
        CHECK(contains(r.out, "\"count\":1") && contains(r.out, "\"tripped\":1"),
              "single canary tripped");
        CHECK(contains(r.out, "\"wal_status\":\"NODATA:frontier-db-not-provided\""),
              "canary without db typed NODATA");
    }
    {
        const auto r = run_cli({"validate", "canary", "--canary", "CW_38_99", "--json"});
        CHECK(r.rc == 1, "unknown canary rc 1");
        CHECK(contains(r.out, "NODATA:unknown-canary:CW_38_99"),
              "unknown canary typed NODATA");
    }
    /* Canary verifier rejects a tampered receipt SHA. */
    {
        auto c = run_canary_battery().at(0);
        c.receipt_sha256[0] = (c.receipt_sha256[0] == 'a') ? 'b' : 'a';
        CHECK(validate_canary_result(c).reason == "RED:canary-receipt-sha-mismatch",
              "tampered canary receipt sha refused");
        CHECK(verify_canary_result_json(serialize_canary_json(c)).reason ==
                  "RED:canary-receipt-sha-mismatch",
              "tampered canary JSON refused");
    }
    return true;
}

bool test_replicate_cli_and_wal() {
    test_support::ScratchRoot scratch;
    const std::string prereg = (scratch / "prereg.toml").string();
    write_text(prereg, valid_prereg_toml());
    const std::string db = (scratch / "replicate.db").string();
    const std::string parent_path = (scratch / "parent.json").string();

    const auto parent_run = run_cli({"validate", "run", "--exp", "E-V1",
                                     "--file", prereg, "--out", parent_path,
                                     "--db", db, "--json"});
    CHECK(parent_run.rc == 0, "parent validation run created");
    const auto parent_chk = verify_validation_receipt_file(parent_path);
    CHECK(parent_chk.ok, "parent receipt verifies");

    /* Missing receipt arg fails closed. */
    {
        const auto r = run_cli({"validate", "replicate", "--json"});
        CHECK(r.rc == 1, "replicate missing receipt rc 1");
        CHECK(contains(r.out, "\"ok\":false"), "missing receipt ok false");
        CHECK(contains(r.out, "NODATA:parent-receipt-required"),
              "missing receipt typed NODATA");
    }
    /* Invalid SHA evidence flag fails closed. */
    {
        const auto r = run_cli({"validate", "replicate", "--receipt", parent_path,
                                "--replicator", "repl-b", "--build-sha", "nope",
                                "--json"});
        CHECK(r.rc == 1, "invalid sha flag rc 1");
        CHECK(contains(r.out, "RED:invalid-sha256:--build-sha"),
              "invalid sha flag typed RED");
    }
    /* Default level is N1; fresh-process verification awards it and persists. */
    {
        const auto r = run_cli({"validate", "replicate", "--receipt", parent_path,
                                "--replicator", "repl-b", "--db", db, "--json"});
        CHECK(r.rc == 0, "replicate N1 succeeds");
        CHECK(contains(r.out, "\"ok\":true"), "replicate ok true");
        CHECK(contains(r.out, "\"status\":\"PROMOTED:RERUN_SAME_BINARY\""),
              "replicate promoted N1");
        CHECK(contains(r.out, "\"proof_level\":\"RERUN_SAME_BINARY\""),
              "replicate proof level N1");
        CHECK(contains(r.out, "\"wal_status\":\"OK\""), "replicate wal_status OK");
        CHECK(contains(r.out, "\"wal_sha256\":\"") , "replicate wal sha emitted");

        cyber::storage::FrontierWalStore wal;
        std::string err;
        CHECK(wal.open(db, false, &err), "replicate wal opens");
        CHECK(wal.verify_chain("replication_receipts", &err),
              "replication_receipts chain verifies");
        CHECK(wal.row_count("replication_receipts", &err) == 1,
              "one replication_receipts row");
        const auto rows = wal.read_receipts("replication_receipts", 8, &err);
        CHECK(rows.size() == 1, "replication row readable");
        ReplicationReceipt parsed;
        std::string why;
        CHECK(verify_replication_receipt_json(rows[0].payload_json, &parsed, &why),
              "persisted replication receipt verifies");
        CHECK(parsed.awarded_level == ProofLevel::RerunSameBinary,
              "persisted proof level N1");
    }
    /* Parent lookup by embedded receipt SHA from WAL. */
    {
        const auto r = run_cli({"validate", "replicate", "--receipt",
                                parent_chk.receipt.receipt_sha256,
                                "--replicator", "repl-b", "--db", db,
                                "--level", "N1", "--json"});
        CHECK(r.rc == 0, "WAL receipt sha lookup promotes N1");
        CHECK(contains(r.out, "\"status\":\"PROMOTED:RERUN_SAME_BINARY\""),
              "WAL lookup promoted N1");
    }
    /* Self replication is RED and exits non-zero (negative result retained). */
    {
        const auto r = run_cli({"validate", "replicate", "--receipt", parent_path,
                                "--replicator", "L5_validation_probe",
                                "--db", db, "--json"});
        CHECK(r.rc == 1, "self replication rc 1");
        CHECK(contains(r.out, "\"ok\":false"), "self replication ok false");
        CHECK(contains(r.out, "\"status\":\"RED:self-replication-forbidden\""),
              "self replication typed RED");
    }
    /* Requested level exceeding supplied evidence is capped/typed NODATA. */
    {
        const auto r = run_cli({"validate", "replicate", "--receipt", parent_path,
                                "--replicator", "repl-b", "--level", "N3",
                                "--db", db, "--json"});
        CHECK(r.rc == 1, "insufficient evidence for N3 rc 1");
        CHECK(contains(r.out, "\"ok\":false"), "N3 insufficiency ok false");
        CHECK(contains(r.out, "NODATA:proof-level-evidence-insufficient:awarded=RERUN_SAME_BINARY"),
              "N3 capped with typed NODATA");
        CHECK(contains(r.out, "\"proof_level\":\"RERUN_SAME_BINARY\""),
              "awarded level not inflated");
    }
    /* Full explicit N3 evidence promotes to REIMPLEMENTED. */
    {
        const auto r = run_cli({"validate", "replicate", "--receipt", parent_path,
                                "--replicator", "repl-b", "--host", "host-2",
                                "--parent-host", "host-1",
                                "--parent-judge-sha", hex64('d'),
                                "--judge-sha", hex64('e'),
                                "--agrees-in-ci", "--level", "N3",
                                "--db", db, "--json"});
        CHECK(r.rc == 0, "N3 full evidence promotes");
        CHECK(contains(r.out, "\"status\":\"PROMOTED:REIMPLEMENTED\""),
              "N3 promoted REIMPLEMENTED");
    }
    /* Parent experiment filter. */
    {
        const auto r = run_cli({"validate", "replicate", "--receipt", parent_path,
                                "--exp", "E-V2", "--replicator", "repl-b", "--json"});
        CHECK(r.rc == 1, "parent experiment mismatch rc 1");
        CHECK(contains(r.out, "RED:parent-experiment-mismatch:E-V1!=E-V2"),
              "parent experiment mismatch typed RED");
    }
    /* Tampered parent receipt refused with typed SHA mismatch. */
    {
        std::string body = read_text(parent_path);
        const auto pos = body.find("\"verdict\":\"HELD\"");
        CHECK(pos != std::string::npos, "parent receipt has verdict field");
        body.replace(pos, std::string("\"verdict\":\"HELD\"").size(),
                     "\"verdict\":\"KILLED\"");
        const std::string bad_path = (scratch / "tampered.json").string();
        write_text(bad_path, body);
        const auto r = run_cli({"validate", "replicate", "--receipt", bad_path,
                                "--replicator", "repl-b", "--db", db, "--json"});
        CHECK(r.rc == 1, "tampered parent receipt rc 1");
        CHECK(contains(r.out, "\"ok\":false"), "tampered parent ok false");
        CHECK(contains(r.out, "RED:payload-sha-mismatch"),
              "tampered parent typed RED payload mismatch");
    }
    /* No --db: still promotes but reports typed not-configured WAL status. */
    {
        const auto r = run_cli({"validate", "replicate", "--receipt", parent_path,
                                "--replicator", "repl-b", "--json"});
        CHECK(r.rc == 0, "replicate without db succeeds");
        CHECK(contains(r.out, "\"wal_status\":\"NODATA:frontier-db-not-provided\""),
              "replicate missing db typed NODATA");
    }
    return true;
}

} // namespace

int main() {
    run_test("prereg_cli_and_wal", test_prereg_cli_and_wal);
    run_test("run_cli_persists_and_reverifies", test_run_cli_persists_and_reverifies);
    run_test("canary_cli_and_wal", test_canary_cli_and_wal);
    run_test("replicate_cli_and_wal", test_replicate_cli_and_wal);
    std::cout << "test_plan38_validate_cli: " << g_passed << " passed, "
              << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
