/* Plan 09 §2b / REQ-A09-07 drills.
 *
 * Evidence asserted:
 *   DR backup/restore  - a good round-trip restores into a clean directory and
 *                        reproduces the pre-backup replay hash with
 *                        `PRAGMA integrity_check` = ok, every file/page/chunk
 *                        SHA-256 verified, and TARGET/observed RPO/RTO bars
 *                        (never bare GREEN);
 *                      - a corrupted backup page is refused as
 *                        RED:CORRUPT_LEDGER (CW_DR_RESTORE_FAIL);
 *                      - an absent DB is typed NODATA, not an empty pass.
 *   Migration          - up -> down on a snapshot copy preserves the replay
 *                        hash and loses 0 rows;
 *                      - a migration with no down step is refused
 *                        RED:SCHEMA_IRREVERSIBLE before the source is touched;
 *                      - a declared-reversible migration that drops data is
 *                        refused RED:SCHEMA_IRREVERSIBLE after the round-trip
 *                        hash diverges (CW_SCHEMA_IRREVERSIBLE);
 *                      - a row-destroying migration is RED:ROW_LOSS.
 *   CLI                - `cyber upgrade dr-drill` returns 0 on OK, 1 on typed
 *                        NODATA, and prints the receipt JSON.
 */

#include "cyber/core.hpp"
#include "cyber/dr_drill.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/storage.hpp"

#include "harness_bin.hpp"
#include "scratch_root.hpp"

#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using SqliteApi = cyber::sqlite::Api;

namespace {

int g_checks = 0;
int g_failures = 0;

bool check(bool ok, const std::string& what, const std::string& detail = {}) {
    ++g_checks;
    if (!ok) {
        ++g_failures;
        std::fprintf(stderr, "[FAIL] %s%s%s\n", what.c_str(),
                     detail.empty() ? "" : " :: ", detail.c_str());
    }
    return ok;
}

/* ------------------------------------------------------------- sqlite ----- */

sqlite3* open_db(const fs::path& path) {
    const auto& api = SqliteApi::get();
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    sqlite3* db = nullptr;
    if (api.open_v2(path.c_str(), &db,
                    SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX,
                    nullptr) != SQLITE_OK ||
        db == nullptr) {
        if (db != nullptr) api.close_v2(db);
        return nullptr;
    }
    return db;
}

bool exec_sql(sqlite3* db, const std::string& sql) {
    const auto& api = SqliteApi::get();
    char* err = nullptr;
    const bool ok = api.exec(db, sql.c_str(), nullptr, nullptr, &err) == SQLITE_OK;
    if (err != nullptr) api.free(err);
    return ok;
}

void close_db(sqlite3*& db) {
    if (db != nullptr) {
        SqliteApi::get().close_v2(db);
        db = nullptr;
    }
}

bool seed_control_db(const fs::path& path) {
    sqlite3* db = open_db(path);
    if (db == nullptr) return false;
    std::string sql =
        "CREATE TABLE tasks(task_id TEXT PRIMARY KEY, state TEXT, receipt_sha256 TEXT);"
        "CREATE TABLE events(lamport_seq INTEGER PRIMARY KEY, event_kind TEXT, ts_ns INTEGER);"
        "CREATE TABLE kv(k TEXT PRIMARY KEY, v BLOB);";
    for (int i = 0; i < 128; ++i) {
        sql += "INSERT INTO tasks VALUES('T-" + std::to_string(i) + "','SEALED','" +
               std::string(64, 'a') + "');";
    }
    for (int i = 0; i < 64; ++i) {
        sql += "INSERT INTO events VALUES(" + std::to_string(i + 1) + ",'CHECKPOINT_SEAL'," +
               std::to_string(1000 + i) + ");";
    }
    sql += "INSERT INTO kv VALUES('blob', x'00112233445566778899aabbccddeeff');";
    const bool ok = exec_sql(db, sql);
    close_db(db);
    return ok;
}

bool seed_migration_db(const fs::path& path) {
    sqlite3* db = open_db(path);
    if (db == nullptr) return false;
    std::string sql =
        "CREATE TABLE tasks(task_id TEXT PRIMARY KEY, state TEXT);"
        "CREATE TABLE events(lamport_seq INTEGER PRIMARY KEY, ts_ns INTEGER, payload TEXT);"
        "CREATE TABLE probe(id INTEGER PRIMARY KEY, secret TEXT, keep TEXT);"
        "CREATE TABLE cvr_state ("
        "cvr_id TEXT PRIMARY KEY,"
        "task_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,"
        "cycle_index INTEGER NOT NULL DEFAULT 0,"
        "state TEXT NOT NULL CHECK (state IN ('INIT','CONVERGING','CONVERGED','DIVERGED','ABORTED')),"
        "residual_f64 REAL NOT NULL DEFAULT 0.0,"
        "updated_ns INTEGER NOT NULL);"
        "INSERT INTO tasks VALUES('T-0','SEALED');"
        "INSERT INTO cvr_state VALUES('wip_cap','T-0',2,'CONVERGING',1.5,42);";
    for (int i = 0; i < 10; ++i) {
        sql += "INSERT INTO events VALUES(" + std::to_string(i + 1) + "," +
               std::to_string(500 + i) + ",'evt-" + std::to_string(i) + "');";
    }
    for (int i = 0; i < 5; ++i) {
        sql += "INSERT INTO probe VALUES(" + std::to_string(i + 1) + ",'secret-" +
               std::to_string(i) + "','keep-" + std::to_string(i) + "');";
    }
    const bool ok = exec_sql(db, sql);
    close_db(db);
    return ok;
}

/* ---------------------------------------------------------- chunk store --- */

uint32_t seed_chunk_store(const fs::path& root) {
    std::error_code ec;
    fs::create_directories(root, ec);
    cyber::storage::ChunkStore store(root.string());
    const std::string a = "chunk-payload-alpha";
    const std::string b = "chunk-payload-beta";
    const std::string id_a = store.put(a.data(), a.size());
    const std::string id_b = store.put(b.data(), b.size());
    return (!id_a.empty() && !id_b.empty()) ? 2u : 0u;
}

/* ------------------------------------------------------------ processes --- */

struct RunResult {
    bool        ran = false;
    int         exit_code = -1;
    std::string output;
};

RunResult run_process(const std::string& bin, const std::vector<std::string>& args,
                      const fs::path& cwd) {
    RunResult out;
    int pipefd[2] = {-1, -1};
    if (::pipe(pipefd) != 0) return out;
    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(pipefd[0]);
        ::close(pipefd[1]);
        return out;
    }
    if (pid == 0) {
        if (::chdir(cwd.c_str()) != 0) ::_exit(126);
        ::dup2(pipefd[1], STDOUT_FILENO);
        ::dup2(pipefd[1], STDERR_FILENO);
        ::close(pipefd[0]);
        ::close(pipefd[1]);
        std::vector<std::string> store;
        store.push_back(bin);
        for (const std::string& a : args) store.push_back(a);
        std::vector<char*> argv;
        for (std::string& s : store) argv.push_back(s.data());
        argv.push_back(nullptr);
        ::execv(bin.c_str(), argv.data());
        ::_exit(127);
    }
    ::close(pipefd[1]);
    char buf[4096];
    for (;;) {
        const ssize_t n = ::read(pipefd[0], buf, sizeof(buf));
        if (n > 0) out.output.append(buf, static_cast<std::size_t>(n));
        else if (n == 0) break;
        else if (errno != EINTR) break;
    }
    ::close(pipefd[0]);
    int status = 0;
    if (::waitpid(pid, &status, 0) >= 0) {
        out.ran = true;
        out.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    }
    return out;
}

/* --------------------------------------------------------------- tests ---- */

void test_dr_roundtrip() {
    using namespace cyber::upgrade;
    test_support::ScratchRoot scratch;
    const fs::path db      = scratch / "control.db";
    const fs::path chunks  = scratch / "chunk_store";
    const fs::path backup  = scratch / "backup";
    const fs::path restore = scratch / "restore";

    check(seed_control_db(db), "control DB seeded");
    check(seed_chunk_store(chunks) == 2, "chunk store seeded with 2 blobs");

    DrDrillOptions opts;
    opts.db_path         = db.string();
    opts.chunk_store_dir = chunks.string();
    opts.backup_dir      = backup.string();
    opts.restore_dir     = restore.string();
    const DrDrillReceipt receipt = run_dr_drill(opts);

    check(receipt.ok, "DR drill OK", receipt.code);
    check(receipt.code == "OK", "DR drill code is OK", receipt.code);
    check(receipt.rpo.verdict == "MEETS", "RPO bar MEETS", receipt.rpo.observed);
    check(receipt.rto.verdict == "MEETS", "RTO bar MEETS", receipt.rto.observed);
    check(receipt.rpo.verdict != "GREEN" && receipt.rto.verdict != "GREEN",
          "bars are never bare GREEN");
    check(receipt.receipt_json.find("GREEN") == std::string::npos,
          "receipt contains no GREEN claim");
    check(!receipt.manifest_sha256.empty(), "manifest SHA recorded");
    check(receipt.backup.files_hashed >= 5, "DB+WAL+chunk files hashed",
          std::to_string(receipt.backup.files_hashed));

    const DrRestoreResult& rr = receipt.restore_result;
    check(rr.manifest_verified, "manifest self-hash verified");
    check(rr.files_verified == receipt.backup.files_hashed,
          "every manifested file restored and verified",
          std::to_string(rr.files_verified) + "/" +
              std::to_string(receipt.backup.files_hashed));
    check(rr.integrity_check_ok, "PRAGMA integrity_check = ok", rr.integrity_detail);
    check(rr.pages_verified > 0, "page checksums verified",
          std::to_string(rr.pages_verified));
    check(rr.state_hash_match, "restored replay hash equals pre-backup hash",
          rr.pre_backup_state_sha256 + " vs " + rr.restored_state_sha256);
    check(rr.chunks_verified == 2, "chunk SHA-256 verified through the store reader",
          std::to_string(rr.chunks_verified));
    check(rr.chunk_state == "VERIFIED", "chunk state VERIFIED", rr.chunk_state);
    check(receipt.receipt_sha256.size() == 64 &&
              cyber::core::sha256_hex(receipt.receipt_json) == receipt.receipt_sha256,
          "receipt SHA-256 binds the receipt body");
    check(!receipt.receipt_path.empty() && fs::exists(receipt.receipt_path),
          "receipt persisted", receipt.receipt_path);

    /* A skipped restore cannot certify recovery: RTO is typed NODATA and the
     * drill is not OK even though the backup itself succeeded. */
    DrDrillOptions no_restore = opts;
    no_restore.backup_dir  = (scratch / "backup_no_restore").string();
    no_restore.restore_dir = (scratch / "restore_no_restore").string();
    no_restore.restore     = false;
    const DrDrillReceipt nr = run_dr_drill(no_restore);
    check(nr.backup.ok, "backup without restore succeeds");
    check(!nr.ok && nr.code == "NODATA:drill-rto-unmeasured",
          "no-restore drill is typed NODATA, never OK", nr.code);
    check(nr.rto.verdict == "NODATA", "RTO bar is NODATA when no restore ran",
          nr.rto.verdict);
}

void test_dr_corruption_negative() {
    using namespace cyber::upgrade;
    test_support::ScratchRoot scratch;
    const fs::path db      = scratch / "control.db";
    const fs::path backup  = scratch / "backup";
    const fs::path restore = scratch / "restore";

    check(seed_control_db(db), "control DB seeded");
    DrBackupOptions bopts;
    bopts.db_path    = db.string();
    bopts.backup_dir = backup.string();
    const DrBackupResult backup_res = create_dr_backup(bopts);
    check(backup_res.ok, "backup created", backup_res.code);

    /* CW_DR_RESTORE_FAIL: flip one byte inside a backed-up DB page. */
    const fs::path victim = backup / "files" / "control.db";
    {
        std::fstream io(victim, std::ios::binary | std::ios::in | std::ios::out);
        check(static_cast<bool>(io), "backup DB is writable for the fault injection");
        io.seekp(4096 + 64);
        char byte = 0;
        io.seekg(4096 + 64);
        io.read(&byte, 1);
        byte = static_cast<char>(byte ^ 0x5a);
        io.seekp(4096 + 64);
        io.write(&byte, 1);
        io.flush();
        check(static_cast<bool>(io), "backup page corrupted on disk");
    }

    DrRestoreOptions ropts;
    ropts.backup_dir  = backup.string();
    ropts.restore_dir = restore.string();
    const DrRestoreResult rr = restore_dr_backup(ropts);
    check(!rr.ok, "corrupted backup is refused");
    check(rr.code.rfind("RED:CORRUPT_LEDGER", 0) == 0, "typed RED:CORRUPT_LEDGER",
          rr.code + " " + rr.detail);
    check(rr.files_corrupt > 0, "corrupt file counted",
          std::to_string(rr.files_corrupt));
}

void test_dr_busy_checkpoint_rpo() {
    using namespace cyber::upgrade;
    test_support::ScratchRoot scratch;
    const fs::path db      = scratch / "control.db";
    const fs::path backup  = scratch / "backup";
    const fs::path restore = scratch / "restore";

    check(seed_control_db(db), "control DB seeded");
    sqlite3* writer = open_db(db);
    check(writer != nullptr, "writer connection opens");
    if (writer == nullptr) return;
    check(exec_sql(writer, "PRAGMA journal_mode=WAL;"), "WAL mode enabled");
    check(exec_sql(writer,
                   "INSERT INTO tasks VALUES('T-WAL','SEALED','" + std::string(64, 'b') +
                       "');"),
          "uncheckpointed WAL row written");

    /* A reader transaction blocks the TRUNCATE checkpoint: the drill must
     * fall back to copying the WAL and report RPO = 1 checkpoint, not 0. */
    sqlite3* reader = open_db(db);
    check(reader != nullptr, "reader connection opens");
    if (reader == nullptr) {
        close_db(writer);
        return;
    }
    check(exec_sql(reader, "BEGIN; SELECT count(*) FROM tasks;"), "reader holds a snapshot");

    DrDrillOptions opts;
    opts.db_path     = db.string();
    opts.backup_dir  = backup.string();
    opts.restore_dir = restore.string();
    const DrDrillReceipt receipt = run_dr_drill(opts);

    check(receipt.ok, "busy-checkpoint drill still validates", receipt.code);
    check(receipt.rpo_checkpoints == 1,
          "busy checkpoint is bounded by the copied WAL (RPO=1)",
          receipt.rpo.observed);
    check(receipt.rpo.verdict == "MEETS", "RPO=1 still MEETS the target",
          receipt.rpo.observed);
    check(receipt.restore_result.state_hash_match,
          "restored replay hash matches across the WAL");

    (void)exec_sql(reader, "COMMIT;");
    close_db(reader);
    close_db(writer);
}

void test_dr_nodata() {
    using namespace cyber::upgrade;
    test_support::ScratchRoot scratch;
    const fs::path missing = scratch / "absent.db";
    const fs::path backup  = scratch / "backup";

    DrDrillOptions opts;
    opts.db_path    = missing.string();
    opts.backup_dir = backup.string();
    const DrDrillReceipt receipt = run_dr_drill(opts);
    check(!receipt.ok, "absent DB is not OK");
    check(receipt.code == "NODATA:drill-db-absent", "typed NODATA for absent DB",
          receipt.code);
    check(receipt.rto.verdict == "NODATA", "RTO is NODATA when unmeasurable",
          receipt.rto.verdict);

    DrBackupOptions bopts;
    bopts.db_path    = missing.string();
    bopts.backup_dir = backup.string();
    const DrBackupResult br = create_dr_backup(bopts);
    check(!br.ok && br.code == "NODATA:drill-db-absent", "backup NODATA for absent DB",
          br.code);

    MigrationDrillOptions mopts;
    mopts.db_path = missing.string();
    const MigrationDrillResult mr = run_migration_drill(mopts);
    check(!mr.ok && mr.code == "NODATA:drill-db-absent", "migration NODATA for absent DB",
          mr.code);
}

void test_migration_roundtrip() {
    using namespace cyber::upgrade;
    test_support::ScratchRoot scratch;
    const fs::path db = scratch / "ledger.db";
    check(seed_migration_db(db), "migration DB seeded");

    std::string hash_err;
    const std::string before = database_state_sha256(db.string(), &hash_err);
    check(before.size() == 64, "pre-drill state hash", hash_err);

    MigrationDrillOptions opts;
    opts.db_path     = db.string();
    opts.scratch_dir = (scratch / "mig").string();
    const MigrationDrillResult r = run_migration_drill(opts);
    check(r.ok, "migration up/down round-trip OK", r.code + " " + r.detail);
    check(r.code == "OK", "migration code OK", r.code);
    check(r.replay_hash_identical, "replay hash identical after down",
          r.hash_before + " vs " + r.hash_after_down);
    check(r.rows_after_down == r.rows_before, "0 rows lost",
          std::to_string(r.rows_before) + " -> " + std::to_string(r.rows_after_down));
    const int latest = cyber::storage::latest_schema_version();
    check(latest >= 3, "canonical registry carries cvr_state and receipts_v3 migrations",
          std::to_string(latest));
    check(r.version_before == 0 && r.version_after_up == latest &&
              r.version_after_down == 0,
          "user_version 0 -> latest -> 0",
          std::to_string(r.version_before) + "->" + std::to_string(r.version_after_up) +
              "->" + std::to_string(r.version_after_down));
    std::vector<int> expected_up;
    std::vector<int> expected_down;
    for (const auto& m : cyber::storage::canonical_schema_migrations()) {
        expected_up.push_back(m.version);
        expected_down.insert(expected_down.begin(), m.version);
    }
    check(r.up_applied == expected_up, "every canonical migration applied on up");
    check(r.down_applied == expected_down, "every canonical migration rolled back on down");

    const std::string after = database_state_sha256(db.string(), &hash_err);
    check(before == after, "the source ledger is never mutated by the drill");
}

void test_migration_irreversible() {
    using namespace cyber::upgrade;
    using cyber::storage::SchemaMigration;
    test_support::ScratchRoot scratch;
    const fs::path db = scratch / "ledger.db";
    check(seed_migration_db(db), "migration DB seeded");
    std::string hash_err;
    const std::string before = database_state_sha256(db.string(), &hash_err);
    const int probe_version = cyber::storage::latest_schema_version() + 1;

    /* 1. Declared irreversible (no down step): refused in pre-flight. */
    {
        std::vector<SchemaMigration> reg = cyber::storage::canonical_schema_migrations();
        reg.push_back({probe_version, "no_down", "CREATE TABLE drill_tmp(a INTEGER);", ""});
        MigrationDrillOptions opts;
        opts.db_path     = db.string();
        opts.scratch_dir = (scratch / "mig_nodecl").string();
        opts.up_target   = probe_version;
        const MigrationDrillResult r = run_migration_drill(opts, reg);
        check(!r.ok && r.code == "RED:SCHEMA_IRREVERSIBLE",
              "declared-irreversible migration is refused RED:SCHEMA_IRREVERSIBLE",
              r.code + " " + r.detail);
        check(r.hash_before.empty(), "pre-flight refusal never opened the ledger");
    }

    /* 2. Declared reversible but lossy up (drops a column): the round-trip
     * replay hash diverges and the drill refuses (CW_SCHEMA_IRREVERSIBLE). */
    {
        std::vector<SchemaMigration> reg = cyber::storage::canonical_schema_migrations();
        reg.push_back({probe_version, "drop_secret", "ALTER TABLE probe DROP COLUMN secret;",
                       "ALTER TABLE probe ADD COLUMN secret TEXT;"});
        MigrationDrillOptions opts;
        opts.db_path     = db.string();
        opts.scratch_dir = (scratch / "mig_drop").string();
        opts.up_target   = probe_version;
        const MigrationDrillResult r = run_migration_drill(opts, reg);
        check(!r.ok && r.code == "RED:SCHEMA_IRREVERSIBLE",
              "lossy but declared-reversible migration is refused", r.code + " " + r.detail);
        check(!r.replay_hash_identical, "replay hash diverged as expected",
              r.hash_before + " vs " + r.hash_after_down);
    }

    /* 3. Row-destroying migration: RED:ROW_LOSS. */
    {
        std::vector<SchemaMigration> reg = cyber::storage::canonical_schema_migrations();
        reg.push_back({probe_version, "delete_rows", "DELETE FROM probe;", "SELECT 1;"});
        MigrationDrillOptions opts;
        opts.db_path     = db.string();
        opts.scratch_dir = (scratch / "mig_rows").string();
        opts.up_target   = probe_version;
        const MigrationDrillResult r = run_migration_drill(opts, reg);
        check(!r.ok && r.code == "RED:ROW_LOSS", "row loss is detected",
              r.code + " " + r.detail);
        check(r.rows_after_up < r.rows_before, "row regression recorded",
              std::to_string(r.rows_before) + " -> " + std::to_string(r.rows_after_up));
    }

    const std::string after = database_state_sha256(db.string(), &hash_err);
    check(before == after, "no drill touched the source ledger");
}

void test_migration_receipt() {
    using namespace cyber::upgrade;
    test_support::ScratchRoot scratch;
    const fs::path db = scratch / "ledger.db";
    check(seed_migration_db(db), "migration DB seeded");
    MigrationDrillOptions opts;
    opts.db_path      = db.string();
    opts.scratch_dir  = (scratch / "mig").string();
    opts.receipt_path = (scratch / "migration-receipt.json").string();
    opts.emit_receipt = true;
    const MigrationDrillResult r = run_migration_drill(opts);
    check(r.ok, "migration drill with receipt OK", r.code);
    check(r.receipt_sha256.size() == 64 &&
              cyber::core::sha256_hex(r.receipt_json) == r.receipt_sha256,
          "migration receipt SHA-256 binds the body");
    check(!r.receipt_path.empty() && fs::exists(r.receipt_path), "migration receipt persisted");
}

void test_cli_dr_drill() {
    const test_support::HarnessBin bin =
        test_support::find_harness_bin("cyber", "CYBER_CLI_BIN");
    check(bin.ok(), "sibling cyber CLI is available", bin.nodata);
    if (!bin.ok()) return;

    test_support::ScratchRoot scratch;
    const fs::path db     = scratch / "control.db";
    const fs::path backup = scratch / "backup";
    const fs::path cwd    = scratch / "cwd";
    std::error_code ec;
    fs::create_directories(cwd, ec);
    check(seed_control_db(db), "control DB seeded");

    const RunResult ok = run_process(
        bin.path, {"upgrade", "dr-drill", "--db", db.string(), "--backup-dir",
                   backup.string(), "--json"}, cwd);
    check(ok.ran && ok.exit_code == 0, "CLI dr-drill exits 0 on OK",
          "rc=" + std::to_string(ok.exit_code) + " out=" + ok.output);
    check(ok.output.find("\"code\":\"OK\"") != std::string::npos,
          "CLI dr-drill prints an OK receipt", ok.output);

    /* The restore-only surface re-validates a persisted backup in a clean dir. */
    const RunResult restored = run_process(
        bin.path, {"upgrade", "dr-restore", "--backup-dir", backup.string(),
                   "--restore-dir", (scratch / "restore-cli").string(), "--json"}, cwd);
    check(restored.ran && restored.exit_code == 0, "CLI dr-restore exits 0 on OK",
          "rc=" + std::to_string(restored.exit_code) + " out=" + restored.output);
    check(restored.output.find("\"code\":\"OK\"") != std::string::npos &&
              restored.output.find("\"state_hash_match\":true") != std::string::npos,
          "CLI dr-restore verifies the replay hash", restored.output);

    const RunResult nodata = run_process(
        bin.path, {"upgrade", "dr-drill", "--db", (scratch / "absent.db").string(),
                   "--backup-dir", (scratch / "backup2").string()}, cwd);
    check(nodata.ran && nodata.exit_code == 1, "CLI dr-drill exits 1 on NODATA",
          "rc=" + std::to_string(nodata.exit_code));
    check(nodata.output.find("NODATA:drill-db-absent") != std::string::npos,
          "CLI dr-drill prints the typed NODATA", nodata.output);
}

} // namespace

int main() {
    test_dr_roundtrip();
    test_dr_busy_checkpoint_rpo();
    test_dr_corruption_negative();
    test_dr_nodata();
    test_migration_roundtrip();
    test_migration_irreversible();
    test_migration_receipt();
    test_cli_dr_drill();

    std::printf("dr_drill checks=%d failures=%d\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
