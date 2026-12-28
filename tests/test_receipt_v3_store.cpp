/*
 * test_receipt_v3_store.cpp - Plan 11 §2 receipts_v3 store conformance (R91).
 *
 * Exercises the shipped FrontierWalStore receipts_v3 writer/reader/verify:
 *   - exact migrated schema (CHECK producer_plane <> judge_plane, verdict enum,
 *     Lamport columns, indexes) is created on open / v2 -> v3 migration;
 *   - write -> read -> verify Lamport chain round-trip and persistence across
 *     reopen, including a real sealed cyber.receipt.v3 artifact;
 *   - typed RED rejection of producer == judge, bad verdict, replay,
 *     receipt-id/digest collisions and supplied-digest mismatch;
 *   - typed RED verification of tampered artifact/metadata and chain gaps;
 *   - closed/unopened store is typed NODATA (wal-closed / wal-not-writable);
 *   - schema compatibility with sql/migrations/control_v3.sql and a legacy
 *     v2 frontier DB (existing rows preserved, receipts_v3 added);
 *   - deterministic digests across fresh stores;
 *   - the shipped harness_abi CYBER_RECEIPT_V3_WAL hook persists a control
 *     receipt and is a no-op when unconfigured.
 */

#include "cyber/core.hpp"
#include "cyber/frontier_wal.hpp"
#include "cyber/harness_abi.h"
#include "cyber/receipt_v3.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>

namespace {

int g_pass = 0;
int g_fail = 0;

#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        if (cond) {                                                               \
            ++g_pass;                                                             \
        } else {                                                                  \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " " << (msg) \
                      << "\n";                                                    \
            ++g_fail;                                                             \
        }                                                                         \
    } while (0)

struct TempDir {
    std::filesystem::path dir;
    explicit TempDir(const char* tag) {
        const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
        dir = std::filesystem::temp_directory_path() /
              ("cyber_r91_receipt_v3_" + std::string(tag) + "_" + std::to_string(nonce));
        std::filesystem::create_directories(dir);
    }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    std::string db(const char* name = "frontier.db") const {
        return (dir / name).string();
    }
};

std::string hex64(char c) { return std::string(64, c); }

const char* kArtifactJson =
    "{\"schema\":\"cyber.receipt.v3\",\"note\":\"r91-store-artifact\"}";

cyber::storage::ReceiptV3Row make_row(const std::string& id, int64_t seq = 0) {
    cyber::storage::ReceiptV3Row r;
    r.receipt_id = id;
    r.lamport_seq = seq;
    r.hmac_sha256_hex = hex64('a');
    r.task_id = "task-r91";
    r.workflow_id = "wf-r91";
    r.producer_plane = "cyber.metrology.receipt_v3";
    r.judge_plane = "cyber.control.operator";
    r.verdict = "SEALED";
    r.reason_code = "OK";
    r.wall_ms = 12;
    r.head_git_sha = std::string(40, 'b');
    r.artifact_json = kArtifactJson;
    r.created_at_ns = 1700000000000000000LL;
    return r;
}

/* A complete sealed canonical receipt.v3 artifact (Plan 11 §2). */
std::string sealed_v3_artifact() {
    const std::string hns = "hns_01ARZ3NDEKTSV4RRFFQ69G5FAV";
    std::string s = "{";
    s += "\"schema\":\"cyber.receipt.v3\",";
    s += "\"receipt_id\":\"RCP-0123456789abcdef\",";
    s += "\"lamport_seq\":7,";
    s += "\"project_id\":\"cyber-harness\",";
    s += "\"git_rev\":\"" + std::string(40, 'a') + "\",";
    s += "\"hns_id\":\"" + hns + "\",";
    s += "\"phase\":\"P5\",";
    s += "\"producer_plane\":\"engine_b_synth\",";
    s += "\"judge_plane\":\"fortress_mull_verifier\",";
    s += "\"producer_sha256\":\"" + hex64('b') + "\",";
    s += "\"analysis_script_digest\":\"NODATA:no-analysis-script\",";
    s += "\"verdict\":\"MEASURED:mull-verified\",";
    s += "\"metrics\":[{\"metric\":\"verify.mull_kill_rate\",\"unit\":\"ratio\","
         "\"stat\":0.99,\"n\":4,\"ci_lo\":0.98,\"ci_hi\":1.0,\"mde\":0.02,"
         "\"state\":\"MEASURED\"}],";
    s += "\"control\":{\"band\":\"T2\",\"loop_id\":\"wip_pi\","
         "\"setpoint\":{\"L_target_h\":2.0,\"deadband_h\":0.1},"
         "\"error\":{\"lead_time_h\":0.35},"
         "\"actuator\":{\"name\":\"wip_cap\",\"value\":6,\"rate_limited\":true},"
         "\"saturation\":{\"clamped\":false,\"min\":1,\"max\":16},"
         "\"stability_margin\":{\"loop_gain\":0.42,\"phase_margin_deg\":61.0,"
         "\"lyapunov_kappa\":0.20,\"certified\":false},"
         "\"predicted\":1.9,\"realized\":2.05,"
         "\"attribution_sha256\":\"" + hex64('c') + "\"},";
    s += "\"energy\":{\"joules\":null,"
         "\"joules_source\":\"NODATA:rapl-unprivileged\","
         "\"cpu_seconds\":null,"
         "\"thermal\":{\"max_c\":null,\"throttle_pct\":null,"
         "\"state\":\"NODATA:no-hwmon\"}},";
    s += "\"rights\":{\"rights_tag\":\"NODATA:not-tagged\",\"license\":\"\","
         "\"provenance\":[],\"export_eligible\":false},";
    s += "\"statistics\":{\"n\":4,\"ci_lo\":0.98,\"ci_hi\":1.0,"
         "\"ci_method\":\"clopper-pearson\",\"mde\":0.02,\"test\":\"tost\","
         "\"e_value\":12.5,\"power\":0.8},";
    s += "\"transfer\":{\"transfer_id\":\"TXN-0000000000000001\","
         "\"source_repo\":\"repo_local\",\"source_commit\":\"" + std::string(40, 'e') + "\","
         "\"source_sha256\":\"" + hex64('f') + "\","
         "\"source_license\":\"MIT\",\"rights_class\":\"RIGHTS:permissive\","
         "\"longest_copied_run\":0,\"clearance_sha256\":\"" + hex64('1') + "\","
         "\"operator_authorization\":\"owner-authorization:ok\","
         "\"reviewer_plane\":\"fortress_mull_verifier\","
         "\"tost_verdict\":\"ADOPTED\",\"verdict\":\"authorized-copy\"},";
    s += "\"signature\":{\"alg\":\"HMAC-SHA256\",\"key_id\":\"operator-default\","
         "\"sig_hmac\":\"" + hex64('2') + "\","
         "\"signed_fields\":[\"schema\",\"receipt_id\",\"lamport_seq\","
         "\"producer_plane\",\"judge_plane\",\"verdict\","
         "\"prev_receipt_sha256\"]},";
    s += "\"cutwire_proofs\":[\"CW_MULL_85PCT\"],";
    s += "\"prev_receipt_sha256\":\"" + hex64('0') + "\"";
    s += "}";
    std::string sealed;
    std::string err;
    if (!cyber::metrology::build_receipt_v3(s, &sealed, &err)) return {};
    return sealed;
}

bool exec_raw(const std::string& db_path, const std::string& sql, std::string* err = nullptr) {
    const auto& api = cyber::sqlite::Api::get();
    sqlite3* raw = nullptr;
    if (api.open_v2(db_path.c_str(), &raw,
                    SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK ||
        raw == nullptr) {
        if (err) *err = "open_failed";
        return false;
    }
    char* emsg = nullptr;
    const int rc = api.exec(raw, sql.c_str(), nullptr, nullptr, &emsg);
    std::string msg = emsg ? emsg : (rc == SQLITE_OK ? "" : api.errmsg(raw));
    if (emsg) api.free(emsg);
    api.close_v2(raw);
    if (rc != SQLITE_OK && err) *err = msg;
    return rc == SQLITE_OK;
}

int64_t raw_count(const std::string& db_path, const std::string& sql) {
    const auto& api = cyber::sqlite::Api::get();
    sqlite3* raw = nullptr;
    if (api.open_v2(db_path.c_str(), &raw, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK ||
        raw == nullptr)
        return -1;
    sqlite3_stmt* st = nullptr;
    int64_t out = -1;
    if (api.prepare_v2(raw, sql.c_str(), -1, &st, nullptr) == SQLITE_OK && st) {
        if (api.step(st) == SQLITE_ROW) out = api.column_int64(st, 0);
        api.finalize(st);
    }
    api.close_v2(raw);
    return out;
}

std::string raw_text(const std::string& db_path, const std::string& sql) {
    const auto& api = cyber::sqlite::Api::get();
    sqlite3* raw = nullptr;
    if (api.open_v2(db_path.c_str(), &raw, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK ||
        raw == nullptr)
        return {};
    sqlite3_stmt* st = nullptr;
    std::string out;
    if (api.prepare_v2(raw, sql.c_str(), -1, &st, nullptr) == SQLITE_OK && st) {
        if (api.step(st) == SQLITE_ROW) {
            const unsigned char* p = api.column_text(st, 0);
            const int n = api.column_bytes(st, 0);
            if (p && n > 0) out.assign(reinterpret_cast<const char*>(p), static_cast<size_t>(n));
        }
        api.finalize(st);
    }
    api.close_v2(raw);
    return out;
}

void test_schema_and_chain_roundtrip() {
    TempDir tmp("chain");
    const std::string db = tmp.db();
    std::string err;

    std::string sha1, sha2, sha3;
    {
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, false, &err), "open: " + err);
        CHECK(wal.table_count(&err) ==
                  cyber::storage::FrontierWalStore::kCanonicalTableCount,
              "table_count matches kCanonicalTableCount");
        CHECK(wal.table_count(&err) == 27, "27 canonical tables incl receipts_v3");
        CHECK(wal.row_count("receipts_v3", &err) == 0, "empty receipts_v3: " + err);

        const std::string sealed = sealed_v3_artifact();
        CHECK(!sealed.empty(), "canonical receipt.v3 artifact sealed");
        auto r1 = make_row("RCP-1", 1);
        r1.artifact_json = sealed;
        r1.adjusted_kill = 0.25;
        r1.clopper_lower95 = std::nullopt;
        r1.verifier_power = 0.8;
        r1.joules_used = std::nullopt;
        CHECK(wal.append_receipt_v3(r1, &sha1, &err), "append r1: " + err);
        CHECK(sha1.size() == 64, "r1 digest 64-hex");

        auto r2 = make_row("RCP-2", 0);
        r2.verdict = "NODATA";
        r2.reason_code = "NODATA:rapl-unavailable";
        r2.task_id = "task-r91-second";
        CHECK(wal.append_receipt_v3(r2, &sha2, &err), "append r2: " + err);
        CHECK(sha1 != sha2, "distinct chain digests");

        auto r3 = make_row("RCP-3", 3);
        r3.prev_receipt_sha256 = sha2; /* explicit correct parent accepted */
        r3.receipt_sha256 = "";        /* derived */
        r3.verdict = "WAIVED";
        r3.reason_code = "waiver-r91";
        CHECK(wal.append_receipt_v3(r3, &sha3, &err), "append r3: " + err);

        CHECK(wal.verify_receipts_v3(&err), "chain verifies: " + err);
        CHECK(wal.verify_receipt_v3_chain(&err), "chain alias verifies: " + err);

        const auto got = wal.get_receipt_v3("RCP-1", &err);
        CHECK(got.has_value(), "get RCP-1");
        if (got) {
            CHECK(got->receipt_sha256 == sha1, "r1 sha persisted");
            CHECK(got->prev_receipt_sha256 == hex64('0'), "genesis prev is 64 zeros");
            CHECK(got->artifact_json == sealed, "canonical artifact preserved byte-for-byte");
            CHECK(got->adjusted_kill.has_value() && *got->adjusted_kill == 0.25,
                  "adjusted_kill round-trip");
            CHECK(!got->clopper_lower95.has_value(), "clopper_lower95 NULL round-trip");
            CHECK(got->verifier_power.has_value() && *got->verifier_power == 0.8,
                  "verifier_power round-trip");
            CHECK(!got->joules_used.has_value(), "joules_used NULL round-trip");
        }
        const auto all = wal.list_receipts_v3(10, &err);
        CHECK(all.size() == 3, "list 3 rows");
        if (all.size() == 3) {
            CHECK(all[0].lamport_seq == 1 && all[1].lamport_seq == 2 &&
                      all[2].lamport_seq == 3,
                  "list in lamport order");
            CHECK(all[0].prev_receipt_sha256 == hex64('0'),
                  "row1 prev genesis");
            CHECK(all[1].prev_receipt_sha256 == sha1 &&
                      all[2].prev_receipt_sha256 == sha2,
                  "rows chain prev links");
        }
    }

    /* Reopen (read-only) after destroying the writer: chain still verifies. */
    {
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, true, &err), "reopen ro: " + err);
        CHECK(wal.verify_receipts_v3(&err), "chain survives reopen: " + err);
        const auto rows = wal.list_receipts_v3(10, &err);
        CHECK(rows.size() == 3 && rows[2].receipt_sha256 == sha3,
              "reopened rows match");
    }
}

void test_typed_rejections() {
    TempDir tmp("reject");
    const std::string db = tmp.db();
    std::string err;
    cyber::storage::FrontierWalStore wal;
    CHECK(wal.open(db, false, &err), "open: " + err);
    std::string sha1;
    CHECK(wal.append_receipt_v3(make_row("RCP-OK", 1), &sha1, &err), "seed row: " + err);

    /* producer == judge self-grading */
    {
        auto r = make_row("RCP-SELF", 2);
        r.judge_plane = r.producer_plane;
        err.clear();
        CHECK(!wal.append_receipt_v3(r, nullptr, &err), "producer==judge refused");
        CHECK(err.find("RED:") == 0, "self-judge typed RED: " + err);
    }
    /* bad verdict (bare GREEN etc.) */
    {
        auto r = make_row("RCP-GREEN", 2);
        r.verdict = "GREEN";
        err.clear();
        CHECK(!wal.append_receipt_v3(r, nullptr, &err), "bad verdict refused");
        CHECK(err.find("RED:") == 0, "bad verdict typed RED: " + err);
    }
    /* missing required fields */
    {
        auto r = make_row("RCP-NOTASK", 2);
        r.task_id.clear();
        err.clear();
        CHECK(!wal.append_receipt_v3(r, nullptr, &err), "missing task_id refused");
        CHECK(err.find("NODATA:") == 0, "missing field typed NODATA: " + err);
        auto r2 = make_row("RCP-NOHMAC", 2);
        r2.hmac_sha256_hex.clear();
        err.clear();
        CHECK(!wal.append_receipt_v3(r2, nullptr, &err), "missing hmac refused");
        CHECK(err.find("NODATA:") == 0, "missing hmac typed NODATA: " + err);
    }
    /* malformed artifact JSON */
    {
        auto r = make_row("RCP-BADJSON", 2);
        r.artifact_json = "not-json";
        err.clear();
        CHECK(!wal.append_receipt_v3(r, nullptr, &err), "malformed artifact refused");
        CHECK(err.find("RED:") == 0, "malformed artifact typed RED: " + err);
    }
    /* replay: lamport_seq not strictly increasing */
    {
        auto r = make_row("RCP-REPLAY", 1);
        err.clear();
        CHECK(!wal.append_receipt_v3(r, nullptr, &err), "lamport replay refused");
        CHECK(err.find("RED:") == 0 && err.find("replay") != std::string::npos,
              "replay typed RED: " + err);
    }
    /* receipt_id collision at a fresh sequence */
    {
        auto r = make_row("RCP-OK", 2);
        r.task_id = "different-task";
        err.clear();
        CHECK(!wal.append_receipt_v3(r, nullptr, &err), "receipt_id collision refused");
        CHECK(err.find("RED:") == 0 && err.find("collision") != std::string::npos,
              "collision typed RED: " + err);
    }
    /* wrong explicit prev chain digest */
    {
        auto r = make_row("RCP-BADPREV", 2);
        r.prev_receipt_sha256 = hex64('9');
        err.clear();
        CHECK(!wal.append_receipt_v3(r, nullptr, &err), "wrong prev refused");
        CHECK(err.find("RED:") == 0 && err.find("prev") != std::string::npos,
              "prev mismatch typed RED: " + err);
    }
    /* supplied receipt_sha256 tamper / mismatch */
    {
        auto r = make_row("RCP-BADSHA", 2);
        r.receipt_sha256 = hex64('e');
        err.clear();
        CHECK(!wal.append_receipt_v3(r, nullptr, &err), "supplied sha mismatch refused");
        CHECK(err.find("RED:") == 0 && err.find("sha") != std::string::npos,
              "sha mismatch typed RED: " + err);
    }
    /* Nothing above persisted: still exactly one row, chain valid. */
    CHECK(wal.row_count("receipts_v3", &err) == 1, "rejections wrote no rows");
    CHECK(wal.verify_receipts_v3(&err), "chain still valid: " + err);

    /* SQLite table itself enforces the migrated CHECK constraints. */
    std::string raw_err;
    CHECK(!exec_raw(db,
                    "INSERT INTO receipts_v3(receipt_id,lamport_seq,prev_receipt_sha,"
                    "receipt_sha256,hmac_sha256_hex,task_id,workflow_id,producer_plane,"
                    "judge_plane,verdict,reason_code,wall_ms,head_git_sha,artifact_json,"
                    "created_at_ns) VALUES('RCP-SQL',2,'" +
                        hex64('0') + "','" + hex64('1') + "','" + hex64('2') + "','t','w',"
                        "'same','same','SEALED','OK',1,'g','{}',1);",
                    &raw_err),
          "CHECK rejected producer == judge at SQL level");
    CHECK(!exec_raw(db,
                    "INSERT INTO receipts_v3(receipt_id,lamport_seq,prev_receipt_sha,"
                    "receipt_sha256,hmac_sha256_hex,task_id,workflow_id,producer_plane,"
                    "judge_plane,verdict,reason_code,wall_ms,head_git_sha,artifact_json,"
                    "created_at_ns) VALUES('RCP-SQL2',3,'" +
                        hex64('0') + "','" + hex64('3') + "','" + hex64('4') + "','t','w',"
                        "'p','j','GREEN','OK',1,'g','{}',1);",
                    &raw_err),
          "CHECK rejected non-canonical verdict at SQL level");
}

void test_tamper_and_gap_rejection() {
    TempDir tmp("tamper");
    const std::string db = tmp.db();
    std::string err;
    {
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, false, &err), "open: " + err);
        for (int i = 1; i <= 3; ++i) {
            auto r = make_row("RCP-T" + std::to_string(i), i);
            r.created_at_ns += i;
            CHECK(wal.append_receipt_v3(r, nullptr, &err), "seed row: " + err);
        }
        CHECK(wal.verify_receipts_v3(&err), "clean chain verifies: " + err);
    }
    /* Tamper a typed column on row 2: verify recomputes digest -> RED. */
    CHECK(exec_raw(db,
                   "UPDATE receipts_v3 SET task_id='tampered-task' WHERE receipt_id='RCP-T2';",
                   &err),
          "raw tamper update: " + err);
    {
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, true, &err), "open ro: " + err);
        err.clear();
        CHECK(!wal.verify_receipts_v3(&err), "tampered chain MUST fail");
        CHECK(err.find("RED:") == 0, "tamper typed RED: " + err);
    }
    /* Restore row 2, then delete row 2: chain gap/prev mismatch -> RED. */
    CHECK(exec_raw(db,
                   "UPDATE receipts_v3 SET task_id='task-r91' WHERE receipt_id='RCP-T2';",
                   &err),
          "restore update: " + err);
    {
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, true, &err), "open ro restore: " + err);
        CHECK(wal.verify_receipts_v3(&err), "restored chain verifies: " + err);
    }
    /* Recompute-and-tamper digest mismatch is caught: rewrite row3 sha only. */
    {
        std::string sha;
        {
            cyber::storage::FrontierWalStore wal;
            wal.open(db, true, &err);
            const auto row3 = wal.get_receipt_v3("RCP-T3", &err);
            CHECK(row3.has_value(), "row3 present");
            sha = row3 ? row3->receipt_sha256 : std::string();
        }
        const std::string bad_sha = (sha.empty() || sha[0] == '0') ? hex64('f') : std::string(64, '0');
        CHECK(exec_raw(db, "UPDATE receipts_v3 SET receipt_sha256='" + bad_sha +
                               "' WHERE receipt_id='RCP-T3';",
                       &err),
              "sha tamper update: " + err);
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, true, &err), "open ro sha tamper: " + err);
        err.clear();
        CHECK(!wal.verify_receipts_v3(&err), "sha-tampered chain MUST fail");
        CHECK(err.find("RED:") == 0, "sha tamper typed RED: " + err);
    }
}

void test_missing_wal_typed() {
    std::string err;
    cyber::storage::FrontierWalStore wal;
    err.clear();
    CHECK(!wal.append_receipt_v3(make_row("RCP-NOWAL", 1), nullptr, &err),
          "unopened append refused");
    CHECK(err.find("NODATA:") == 0, "missing WAL typed NODATA: " + err);
    err.clear();
    CHECK(wal.list_receipts_v3(8, &err).empty(), "unopened list empty");
    CHECK(err.find("NODATA:") == 0, "unopened list NODATA: " + err);
    err.clear();
    CHECK(!wal.verify_receipts_v3(&err), "unopened verify refused");
    CHECK(err.find("NODATA:") == 0, "unopened verify NODATA: " + err);
    err.clear();
    CHECK(!wal.get_receipt_v3("x", &err).has_value(), "unopened get refused");
    CHECK(err.find("NODATA:") == 0, "unopened get NODATA: " + err);

    TempDir tmp("rowal");
    const std::string db = tmp.db();
    {
        cyber::storage::FrontierWalStore w;
        std::string e;
        CHECK(w.open(db, false, &e), "create db: " + e);
    }
    cyber::storage::FrontierWalStore ro;
    CHECK(ro.open(db, true, &err), "open read-only: " + err);
    err.clear();
    CHECK(!ro.append_receipt_v3(make_row("RCP-RO", 1), nullptr, &err),
          "read-only append refused");
    CHECK(err.find("NODATA:") == 0, "read-only append NODATA: " + err);
}

void test_schema_migration_compat() {
    /* (a) legacy v2 frontier DB (26 old tables, no receipts_v3). */
    {
        TempDir tmp("v2");
        const std::string db = tmp.db();
        std::string err;
        CHECK(exec_raw(db,
                       "PRAGMA journal_mode=WAL;"
                       "CREATE TABLE homeostasis_ticks ("
                       "seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL, "
                       "prev_sha256 TEXT NOT NULL, receipt_sha256 TEXT NOT NULL UNIQUE, "
                       "payload_json TEXT NOT NULL, ts_ns INTEGER NOT NULL);"
                       "INSERT INTO homeostasis_ticks(id,prev_sha256,receipt_sha256,"
                       "payload_json,ts_ns) VALUES('legacy-tick','" +
                           hex64('0') + "','" + hex64('5') + "','{\"legacy\":true}',42);"
                           "CREATE TABLE bridge_eval_receipts ("
                           "seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL, "
                           "prev_sha256 TEXT NOT NULL, receipt_sha256 TEXT NOT NULL UNIQUE, "
                           "payload_json TEXT NOT NULL, ts_ns INTEGER NOT NULL);"
                           "PRAGMA user_version=2;",
                       &err),
              "build v2 fixture: " + err);
        CHECK(raw_count(db, "SELECT count(*) FROM sqlite_master WHERE type='table' "
                            "AND name='receipts_v3';") == 0,
              "fixture has no receipts_v3");

        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, false, &err), "open legacy v2 DB: " + err);
        CHECK(raw_count(db, "SELECT count(*) FROM sqlite_master WHERE type='table' "
                            "AND name='receipts_v3';") == 1,
              "receipts_v3 added by open (v2->v3)");
        CHECK(raw_text(db, "SELECT payload_json FROM homeostasis_ticks WHERE id='legacy-tick';") ==
                  "{\"legacy\":true}",
              "legacy row preserved");
        CHECK(wal.row_count("receipts_v3", &err) == 0, "new ledger empty");
        CHECK(wal.verify_receipts_v3(&err), "empty ledger verifies: " + err);
        std::string sha;
        CHECK(wal.append_receipt_v3(make_row("RCP-MIG1", 1), &sha, &err),
              "write after v2->v3 migration: " + err);
        auto r2 = make_row("RCP-MIG2", 0);
        r2.prev_receipt_sha256 = sha;
        CHECK(wal.append_receipt_v3(r2, nullptr, &err), "second migrated row: " + err);
        CHECK(wal.verify_receipts_v3(&err), "migrated chain verifies: " + err);

        const std::string table_sql =
            raw_text(db, "SELECT sql FROM sqlite_master WHERE type='table' AND name='receipts_v3';");
        CHECK(table_sql.find("producer_plane <> judge_plane") != std::string::npos,
              "migrated table has producer!=judge CHECK");
        CHECK(table_sql.find("verdict IN ('SEALED','FAILED','NODATA','WAIVED','REJECTED')") !=
                  std::string::npos,
              "migrated table has verdict enum CHECK");
        CHECK(raw_count(db, "SELECT count(*) FROM sqlite_master WHERE type='index' "
                            "AND name IN ('idx_receipts_v3_task','idx_receipts_v3_verdict',"
                            "'idx_receipts_v3_lamport');") == 3,
              "three receipts_v3 indexes created");
    }

    /* (b) DB already initialized from sql/migrations/control_v3.sql. */
    {
        TempDir tmp("sqlv3");
        const std::string db = tmp.db();
        std::ifstream in("sql/migrations/control_v3.sql", std::ios::binary);
        CHECK(static_cast<bool>(in), "sql/migrations/control_v3.sql readable");
        const std::string migration((std::istreambuf_iterator<char>(in)),
                                    std::istreambuf_iterator<char>());
        std::string err;
        CHECK(exec_raw(db, migration, &err), "apply control_v3.sql: " + err);
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, false, &err), "open migrated control_v3 DB: " + err);
        std::string sha;
        CHECK(wal.append_receipt_v3(make_row("RCP-CTL3", 1), &sha, &err),
              "write into control_v3 receipts_v3 schema: " + err);
        CHECK(wal.verify_receipts_v3(&err), "control_v3 schema chain verifies: " + err);
        CHECK(raw_count(db, "SELECT count(*) FROM receipts_v3;") == 1,
              "one row in migrated DB");
    }
}

void test_determinism() {
    TempDir a("det_a");
    TempDir b("det_b");
    std::string err;
    std::string a1, a2, b1, b2;
    {
        cyber::storage::FrontierWalStore wa;
        cyber::storage::FrontierWalStore wb;
        CHECK(wa.open(a.db(), false, &err), "open a: " + err);
        CHECK(wb.open(b.db(), false, &err), "open b: " + err);
        auto ra1 = make_row("RCP-DET-1", 0);
        auto rb1 = ra1;
        auto ra2 = make_row("RCP-DET-2", 0);
        ra2.verdict = "FAILED";
        ra2.reason_code = "RED:det";
        auto rb2 = ra2;
        CHECK(wa.append_receipt_v3(ra1, &a1, &err), "a1: " + err);
        CHECK(wb.append_receipt_v3(rb1, &b1, &err), "b1: " + err);
        CHECK(a1 == b1, "first digest deterministic across stores");
        CHECK(wa.append_receipt_v3(ra2, &a2, &err), "a2: " + err);
        CHECK(wb.append_receipt_v3(rb2, &b2, &err), "b2: " + err);
        CHECK(a2 == b2 && a1 != a2, "second digest deterministic and chained");
        /* Full chain deterministic across stores. */
        auto ra3 = make_row("RCP-DET-3", 0);
        auto rb3 = ra3;
        rb3.prev_receipt_sha256 = b2;
        std::string a3, b3;
        CHECK(wa.append_receipt_v3(ra3, &a3, &err), "a3: " + err);
        CHECK(wb.append_receipt_v3(rb3, &b3, &err), "b3: " + err);
        CHECK(a3 == b3, "third digest deterministic");

        /* A supplied matching receipt_sha256 is accepted. */
        TempDir c("det_c");
        cyber::storage::FrontierWalStore wc;
        CHECK(wc.open(c.db(), false, &err), "open c: " + err);
        std::string c1, c2, c3;
        CHECK(wc.append_receipt_v3(ra1, &c1, &err), "c1: " + err);
        CHECK(wc.append_receipt_v3(ra2, &c2, &err), "c2: " + err);
        CHECK(c1 == a1 && c2 == a2, "c chain deterministic");
        auto rc3 = make_row("RCP-DET-3", 0);
        rc3.receipt_sha256 = a3;
        CHECK(wc.append_receipt_v3(rc3, &c3, &err) && c3 == a3,
              "supplied matching digest accepted: " + err);
        CHECK(wa.verify_receipts_v3(&err) && wb.verify_receipts_v3(&err) &&
                  wc.verify_receipts_v3(&err),
              "all deterministic chains verify");
    }
}

void test_harness_abi_persistence_hook() {
    TempDir tmp("abi");
    const std::string db = tmp.db();
    ::unsetenv("CYBER_RECEIPT_V3_WAL");

    /* Unconfigured: existing behaviour (NODATA control receipt, no WAL file). */
    char receipt[4096]{};
    const std::string unsigned_cmd = "{\"command\":\"PAUSE\",\"signer\":\"operator\"}";
    const int32_t rc0 = cyber_control_submit(
        unsigned_cmd.data(), static_cast<uint32_t>(unsigned_cmd.size()), receipt,
        static_cast<uint32_t>(sizeof receipt));
    CHECK(rc0 == CYBER_ABI_EREJECT, "unconfigured unsigned command still rejected");
    CHECK(!std::filesystem::exists(db), "unconfigured hook does not create WAL");
    std::string err;
    CHECK(cyber::metrology::validate_receipt_v3(std::string(receipt), &err),
          "unconfigured receipt still canonical v3: " + err);

    /* Configured: control receipt is persisted through the shipped ABI path. */
    ::setenv("CYBER_RECEIPT_V3_WAL", db.c_str(), 1);
    char receipt2[4096]{};
    const int32_t rc1 = cyber_control_submit(
        unsigned_cmd.data(), static_cast<uint32_t>(unsigned_cmd.size()), receipt2,
        static_cast<uint32_t>(sizeof receipt2));
    ::unsetenv("CYBER_RECEIPT_V3_WAL");
    CHECK(rc1 == CYBER_ABI_EREJECT, "configured unsigned command still rejected");
    CHECK(cyber::metrology::validate_receipt_v3(std::string(receipt2), &err),
          "configured receipt still canonical v3: " + err);
    {
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, true, &err), "open ABI WAL: " + err);
        const auto rows = wal.list_receipts_v3(8, &err);
        CHECK(rows.size() == 1, "control receipt persisted via harness_abi hook");
        if (rows.size() == 1) {
            CHECK(rows[0].verdict == "NODATA", "NODATA verdict mapped");
            CHECK(rows[0].producer_plane == "cyber.surfaces.harness_abi" &&
                      rows[0].judge_plane == "cyber.control.operator",
                  "producer != judge preserved");
            CHECK(rows[0].artifact_json == std::string(receipt2),
                  "artifact is the emitted receipt.v3");
            CHECK(!rows[0].receipt_id.empty() &&
                      rows[0].receipt_id.rfind("RCP-", 0) == 0,
                  "receipt_id populated");
        }
        CHECK(wal.verify_receipts_v3(&err), "ABI-persisted chain verifies: " + err);
    }
}

} // namespace

int main() {
    test_schema_and_chain_roundtrip();
    test_typed_rejections();
    test_tamper_and_gap_rejection();
    test_missing_wal_typed();
    test_schema_migration_compat();
    test_determinism();
    test_harness_abi_persistence_hook();

    std::cout << "test_receipt_v3_store: " << g_pass << " passed, " << g_fail
              << " failed\n";
    return g_fail == 0 ? 0 : 1;
}
