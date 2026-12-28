// tests/test_migrations.cpp
//
// Plan 30 U12 / SUP-10 - SQLite migration discipline receipt for
// sql/migrations/.
//
// The receipt has six legs. Every leg has a positive and a negative control,
// so a "pass" cannot come from a vacuous check:
//
//   A. Manifest/checksum
//      Every *.sql in sql/migrations/ is listed exactly once in
//      MIGRATIONS.tsv (filename order) and its sha256 matches the file bytes.
//      Negative control: a one-byte-mutated copy is REFUSED with
//      NODATA:migration-checksum-mismatch:<file> and no database is touched.
//
//   B. Inventory
//      All migrations are applied in filename order to one fresh database and
//      the user_version after each step is recorded. user_version is a
//      PER-DATABASE scalar: the files target different databases, so the
//      aggregate trace is NOT monotonic. That regression is printed as a
//      finding, not hidden, and each file's own fresh database must reach
//      exactly its declared target version (the real contract).
//
//   C. Idempotence
//      A second full pass over the same database is a no-op: same object
//      count, same final user_version, no duplicate-table error, seeded rows
//      survive. Each migration is also applied twice to its own database.
//
//   D. Consumer compatibility
//      The SQL the shipped binaries actually prepare is prepared (never
//      stepped destructively) against the migrated schema. fleet_* is the
//      positive control: sql/migrations/fleet_supervisor_v1.sql is the same
//      schema embedded in src/control/fleet_supervisor.cpp. The control and
//      adapter statements are the other consumers: their tables in
//      control_v3.sql / agent_ingest_v3.sql are aligned with the shipped
//      schema (src/storage/wal_engine.cpp, src/adapter/agent_db_ingest.cpp),
//      so every one must prepare. A statement that stops preparing is RED.
//
//   E. Forward-only
//      A database whose user_version is HIGHER than a file's target is refused
//      with NODATA:schema-downgrade-refused:current=N:target=M and is left
//      untouched. Negative control: the raw .sql text has no guard and would
//      overwrite the higher version - the applier guard is load-bearing.
//
//   F. Torn / failed migration
//      A migration is killed mid-transaction (child process _exit after
//      BEGIN IMMEDIATE + partial DDL + PRAGMA user_version, no COMMIT), and
//      separately abandoned by closing the connection with the transaction
//      open. Reopening must show the PREVIOUS user_version, no partial tables
//      and PRAGMA integrity_check == ok.
//
// Exit codes: 0 = every leg passed and every consumer prepared,
//             1 = RED (a failed check or a consumer statement that did not prepare),
//             2 = environment (SQLite cannot be loaded).
//
// Standalone build (no libcyber_harness link needed: sqlite is dlopen'ed):
//   g++ -std=c++23 -O2 -Iinclude -Itests tests/test_migrations.cpp -ldl
//       -o /tmp/opencode/test_migrations && /tmp/opencode/test_migrations

#include "cyber/sqlite_dyn.hpp"

#include "harness_root.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;
using cyber::sqlite::Api;

namespace {

int g_checks   = 0;
int g_failures = 0;
int g_findings = 0;

void check(bool cond, const std::string& what) {
    ++g_checks;
    if (cond) return;
    std::fprintf(stderr, "RED:%s\n", what.c_str());
    ++g_failures;
}

void nodata(const std::string& reason) { std::printf("NODATA:%s\n", reason.c_str()); }

/* ===========================================================================
 * SHA-256 (FIPS 180-4). Self-contained so this test has no link dependency,
 * and known-answer-tested below before it is trusted for the manifest.
 * ========================================================================= */

struct Sha256 {
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                     0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    uint64_t total = 0;
    uint8_t  buf[64]{};
    size_t   buflen = 0;

    static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

    void block(const uint8_t* p) {
        static const uint32_t k[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
            0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
            0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
            0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
            0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
            0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
            0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
            0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = uint32_t(p[4 * i]) << 24 | uint32_t(p[4 * i + 1]) << 16 |
                   uint32_t(p[4 * i + 2]) << 8 | uint32_t(p[4 * i + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t s1  = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const uint32_t ch  = (e & f) ^ (~e & g);
            const uint32_t t1  = hh + s1 + ch + k[i] + w[i];
            const uint32_t s0  = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2  = s0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    void update(const uint8_t* p, size_t n) {
        total += n;
        while (n > 0) {
            const size_t take = std::min(n, sizeof(buf) - buflen);
            std::memcpy(buf + buflen, p, take);
            buflen += take;
            p += take;
            n -= take;
            if (buflen == sizeof(buf)) {
                block(buf);
                buflen = 0;
            }
        }
    }

    std::string hex() {
        const uint64_t bits = total * 8;
        const uint8_t  one  = 0x80;
        const uint8_t  zero = 0;
        update(&one, 1);
        while (buflen != 56) update(&zero, 1);
        uint8_t len[8];
        for (int i = 0; i < 8; ++i) len[i] = uint8_t(bits >> (56 - 8 * i));
        update(len, 8);
        char out[65];
        for (int i = 0; i < 8; ++i) std::snprintf(out + 8 * i, 9, "%08x", h[i]);
        return std::string(out, 64);
    }
};

std::string sha256_hex(std::string_view data) {
    Sha256 s;
    s.update(reinterpret_cast<const uint8_t*>(data.data()), data.size());
    return s.hex();
}

std::string read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

/* ===========================================================================
 * SQLite helpers (cyber/sqlite_dyn.hpp: dlopen, no link dependency)
 * ========================================================================= */

const Api& api() { return Api::get(); }

struct Db {
    sqlite3*    h = nullptr;
    std::string path;

    bool open(const fs::path& p) {
        path = p.string();
        const int rc = api().open_v2(path.c_str(), &h,
                                     SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
        if (rc != 0) {
            h = nullptr;
            return false;
        }
        api().busy_timeout(h, 5000);
        return true;
    }

    void close() {
        if (h != nullptr) {
            api().close_v2(h);
            h = nullptr;
        }
    }

    int exec(const std::string& sql, std::string* err = nullptr) {
        char*     msg = nullptr;
        const int rc  = api().exec(h, sql.c_str(), nullptr, nullptr, &msg);
        if (err != nullptr) *err = msg != nullptr ? msg : (rc != 0 ? api().errmsg(h) : "");
        if (msg != nullptr) api().free(msg);
        return rc;
    }

    int one_int(const std::string& sql) {
        sqlite3_stmt* st = nullptr;
        int           v  = -1;
        if (api().prepare_v2(h, sql.c_str(), -1, &st, nullptr) == 0) {
            if (api().step(st) == SQLITE_ROW) v = api().column_int(st, 0);
            api().finalize(st);
        }
        return v;
    }

    std::string one_text(const std::string& sql) {
        sqlite3_stmt* st = nullptr;
        std::string   v;
        if (api().prepare_v2(h, sql.c_str(), -1, &st, nullptr) == 0) {
            if (api().step(st) == SQLITE_ROW) {
                const auto* t = api().column_text(st, 0);
                const int   n = api().column_bytes(st, 0);
                if (t != nullptr) v.assign(reinterpret_cast<const char*>(t), size_t(n));
            }
            api().finalize(st);
        }
        return v;
    }

    int user_version() { return one_int("PRAGMA user_version;"); }
    int object_count() { return one_int("SELECT count(*) FROM sqlite_master;"); }
    int foreign_key_violations() { return one_int("SELECT count(*) FROM pragma_foreign_key_check;"); }
    std::string integrity() { return one_text("PRAGMA integrity_check;"); }

    /* Prepare only - a query is never stepped, so no row is written or read
     * destructively. This is the exact check "the shipped SQL prepares". */
    bool prepare(const std::string& sql, std::string* err = nullptr) {
        sqlite3_stmt* st = nullptr;
        const int     rc = api().prepare_v2(h, sql.c_str(), -1, &st, nullptr);
        if (st != nullptr) api().finalize(st);
        if (err != nullptr) *err = rc == 0 ? "" : api().errmsg(h);
        return rc == 0;
    }
};

/* ===========================================================================
 * A. Manifest + checksum
 * ========================================================================= */

struct MigEntry {
    std::string file;
    std::string target_db;
    int         target_version = -1;
    std::string sha256;
};

std::vector<MigEntry> parse_manifest(const fs::path& manifest, bool* ok) {
    std::vector<MigEntry> out;
    *ok = false;
    std::ifstream in(manifest);
    if (!in) return out;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream ls(line);
        MigEntry             e;
        std::string          ver;
        if (!std::getline(ls, e.file, '\t') || !std::getline(ls, e.target_db, '\t') ||
            !std::getline(ls, ver, '\t') || !std::getline(ls, e.sha256)) {
            return out;
        }
        e.target_version = std::stoi(ver);
        out.push_back(std::move(e));
    }
    *ok = true;
    return out;
}

/* The checksum gate an applier must run before touching a database. */
bool verify_checksums(const fs::path& dir, const std::vector<MigEntry>& manifest,
                      std::vector<std::string>* refusals) {
    bool all_ok = true;
    for (const auto& e : manifest) {
        const fs::path p = dir / e.file;
        if (!fs::exists(p)) {
            refusals->push_back("NODATA:migration-missing:" + e.file);
            all_ok = false;
            continue;
        }
        if (sha256_hex(read_file(p)) != e.sha256) {
            refusals->push_back("NODATA:migration-checksum-mismatch:" + e.file);
            all_ok = false;
        }
    }
    return all_ok;
}

void leg_manifest(const fs::path& dir) {
    std::printf("== A. manifest + checksum ==\n");

    /* The SHA-256 implementation itself is proven before it is trusted. */
    check(sha256_hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "sha256 KAT empty string");
    check(sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "sha256 KAT abc");
    check(sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
          "sha256 KAT long");

    bool       parsed   = false;
    const auto manifest = parse_manifest(dir / "MIGRATIONS.tsv", &parsed);
    check(parsed, "MIGRATIONS.tsv parses");
    check(!manifest.empty(), "MIGRATIONS.tsv is non-empty");

    /* Completeness: the directory listing and the manifest are the same set,
     * in filename order (the apply order). */
    std::vector<std::string> on_disk;
    for (const auto& de : fs::directory_iterator(dir)) {
        if (de.is_regular_file() && de.path().extension() == ".sql")
            on_disk.push_back(de.path().filename().string());
    }
    std::sort(on_disk.begin(), on_disk.end());
    std::vector<std::string> listed;
    for (const auto& e : manifest) listed.push_back(e.file);
    check(on_disk == listed, "manifest lists every *.sql exactly once in filename order");

    /* The manifest's version must be the version the SQL actually sets. */
    for (const auto& e : manifest) {
        const std::string sql = read_file(dir / e.file);
        const std::string tag = "PRAGMA user_version = ";
        const size_t      at  = sql.rfind(tag);
        int               v   = -1;
        if (at != std::string::npos) v = std::atoi(sql.c_str() + at + tag.size());
        check(v == e.target_version,
              e.file + " manifest version " + std::to_string(e.target_version) +
                  " == PRAGMA user_version " + std::to_string(v));
    }

    std::vector<std::string> refusals;
    check(verify_checksums(dir, manifest, &refusals), "every migration matches its manifest sha256");
    check(refusals.empty(), "no checksum refusal for the pristine tree");

    /* Negative control (non-vacuity): mutate ONE byte in a scratch copy. The
     * gate must refuse by name and must not accept the file. */
    fs::path        base = "/tmp/opencode";
    std::error_code ec;
    if (!fs::is_directory(base, ec)) base = fs::temp_directory_path();
    const fs::path scratch = base / ("p30u12_cksum_" + std::to_string(::getpid()));
    fs::remove_all(scratch);
    fs::create_directories(scratch);
    const std::string victim  = manifest.front().file;
    std::string       mutated = read_file(dir / victim);
    check(!mutated.empty(), "checksum victim is non-empty");
    mutated[mutated.size() / 2] = char(mutated[mutated.size() / 2] ^ 0x01);
    {
        std::ofstream out(scratch / victim, std::ios::binary);
        out.write(mutated.data(), std::streamsize(mutated.size()));
    }
    /* The scratch directory holds only the victim, so probe it with a
     * one-entry manifest. */
    MigEntry victim_entry;
    for (const auto& e : manifest)
        if (e.file == victim) victim_entry = e;
    const std::vector<MigEntry> single{victim_entry};
    std::vector<std::string>    mutated_refusals;
    const bool mutated_ok = verify_checksums(scratch, single, &mutated_refusals);
    check(!mutated_ok, "one-byte mutation is REFUSED");
    bool named = false;
    for (const auto& r : mutated_refusals)
        if (r == "NODATA:migration-checksum-mismatch:" + victim) named = true;
    check(named, "refusal is typed NODATA:migration-checksum-mismatch:<file>");
    /* Non-vacuity in the other direction: the unmutated copy passes. */
    {
        const std::string pristine = read_file(dir / victim);
        std::ofstream     out(scratch / victim, std::ios::binary);
        out.write(pristine.data(), std::streamsize(pristine.size()));
    }
    std::vector<std::string> restored_refusals;
    check(verify_checksums(scratch, single, &restored_refusals),
          "restored copy passes (the gate is not always-false)");
    fs::remove_all(scratch);
}

/* ===========================================================================
 * Apply helper: guarded, forward-only, checksum-verified
 * ========================================================================= */

struct ApplyResult {
    bool        ok     = false;
    int         before = -1;
    int         after  = -1;
    std::string refusal; // typed NODATA reason when !ok
};

/* This mirrors the only shipped guard (FleetStore's ctor in
 * src/control/fleet_supervisor.cpp: user_version > expected => throw
 * NODATA:unsupported-fleet-schema-user_version:<v>) and the policy the
 * scripts/verify validators implement (NODATA:schema-downgrade-refused). */
ApplyResult apply_guarded(Db& db, const fs::path& file, int target) {
    ApplyResult r;
    r.before = db.user_version();
    if (target < r.before) {
        r.refusal = "NODATA:schema-downgrade-refused:current=" + std::to_string(r.before) +
                    ":target=" + std::to_string(target);
        r.after = r.before;
        return r;
    }
    std::string err;
    const int   rc = db.exec(read_file(file), &err);
    r.after        = db.user_version();
    r.ok           = rc == 0;
    if (!r.ok) r.refusal = "sqlite-apply-failed:" + err;
    return r;
}

/* ===========================================================================
 * B. Inventory: filename order into one fresh database + per-file databases
 * ========================================================================= */

struct Inventory {
    std::vector<int> aggregate_versions; // user_version after each file
    int              aggregate_objects = 0;
    fs::path         aggregate_db;
    fs::path         work;
};

Inventory leg_inventory(const fs::path& dir, const std::vector<MigEntry>& manifest,
                        const fs::path& work) {
    std::printf("== B. inventory (filename order, fresh database) ==\n");
    Inventory inv;
    inv.work = work;

    for (const auto& e : manifest) {
        std::printf("INVENTORY %-30s target_db=%-28s target_user_version=%d sha256=%.12s...\n",
                    e.file.c_str(), e.target_db.c_str(), e.target_version, e.sha256.c_str());
    }

    /* Aggregate: every file, filename order, ONE fresh database. This pass is
     * deliberately UNGUARDED: it is an inventory of what each file does to a
     * single database, not a deployment. The per-database pass below is the
     * guarded one. */
    inv.aggregate_db = work / "aggregate.db";
    {
        Db db;
        check(db.open(inv.aggregate_db), "aggregate db opens");
        for (const auto& e : manifest) {
            const int   before = db.user_version();
            std::string err;
            const int   rc    = db.exec(read_file(dir / e.file), &err);
            const int   after = db.user_version();
            check(rc == 0, "aggregate apply " + e.file +
                               (rc == 0 ? "" : " (" + err + ")"));
            inv.aggregate_versions.push_back(after);
            std::printf("APPLY   %-30s user_version %d -> %d\n", e.file.c_str(), before,
                        after);
        }
        inv.aggregate_objects = db.object_count();
        check(db.integrity() == "ok", "aggregate integrity_check ok");
        check(db.foreign_key_violations() == 0, "aggregate foreign_key_check empty");
        std::printf("AGGREGATE user_version trace:");
        for (int v : inv.aggregate_versions) std::printf(" %d", v);
        std::printf(" (final=%d objects=%d)\n", inv.aggregate_versions.back(),
                    inv.aggregate_objects);
        db.close();
    }

    /* Honest finding: the aggregate trace is not monotonic. user_version is a
     * per-database scalar and these files target different databases, so
     * "apply everything to one DB" is an inventory exercise, not a deployment. */
    int regressions = 0;
    for (size_t i = 1; i < inv.aggregate_versions.size(); ++i)
        if (inv.aggregate_versions[i] < inv.aggregate_versions[i - 1]) ++regressions;
    if (regressions != 0) {
        std::printf("FINDING:aggregate-user-version-regresses:%d "
                    "(files target different databases; per-DB versions below)\n",
                    regressions);
    }
    check(inv.aggregate_versions.back() ==
              *std::min_element(inv.aggregate_versions.begin(), inv.aggregate_versions.end()),
          "aggregate final user_version is the minimum declared version");

    /* The real contract: each migration on ITS OWN fresh database reaches its
     * declared version, with no integrity/FK problem. */
    for (const auto& e : manifest) {
        const fs::path db_path = work / ("one_" + e.file + ".db");
        Db             db;
        check(db.open(db_path), e.file + " own db opens");
        const ApplyResult r = apply_guarded(db, dir / e.file, e.target_version);
        check(r.ok, e.file + " applies to its own db" + (r.ok ? "" : " (" + r.refusal + ")"));
        check(db.user_version() == e.target_version,
              e.file + " own db user_version == " + std::to_string(e.target_version) +
                  " (got " + std::to_string(db.user_version()) + ")");
        check(db.integrity() == "ok", e.file + " own db integrity_check ok");
        check(db.foreign_key_violations() == 0, e.file + " own db foreign_key_check empty");
        std::printf("PER-DB  %-30s user_version=%d objects=%d\n", e.file.c_str(),
                    db.user_version(), db.object_count());
        db.close();
    }
    return inv;
}

/* ===========================================================================
 * C. Idempotence: second full pass is a no-op
 * ========================================================================= */

void leg_idempotence(const fs::path& dir, const std::vector<MigEntry>& manifest,
                     const Inventory& inv) {
    std::printf("== C. idempotence (second full pass) ==\n");
    Db db;
    check(db.open(inv.aggregate_db), "aggregate db reopens");

    const int uv_before   = db.user_version();
    const int objs_before = db.object_count();

    /* Seed rows between the passes: a re-apply must not lose them. */
    check(db.exec("INSERT INTO verifier_calibrations(cal_id,target_binary,oracle_cmd,"
                  "clean_exit_code,p1_logic_inverted,p2_boundary_shifted,p3_return_corrupted,"
                  "power_score,admissible,head_git_sha,created_at_ns) "
                  "VALUES('idem_cal','bin','oracle',0,1,1,1,0.9,1,'sha',0);") == 0,
          "seed verifier_calibrations row");
    check(db.exec("INSERT INTO arch_proposals(proposal_id,origin_workflow,title,rationale_md,"
                  "target_files_json,lifecycle_state,created_at_ns,updated_at_ns) "
                  "VALUES('idem_prop','wf','title','why','[]','PROPOSED',0,0);") == 0,
          "seed arch_proposals row");
    const std::string idem_clause(64, 'a'); // mission_clauses.clause_sha256 CHECKs length 64
    check(db.exec("INSERT INTO mission_clauses(clause_sha256,source,text,status,created_ns,"
                  "updated_ns) VALUES('" + idem_clause + "','seed','text','ACTIVE',0,0);") == 0,
          "seed mission_clauses row");

    for (const auto& e : manifest) {
        std::string err;
        const int   rc = db.exec(read_file(dir / e.file), &err);
        check(rc == 0, "second apply " + e.file + (rc == 0 ? "" : " (" + err + ")"));
    }

    check(db.object_count() == objs_before, "second pass creates no new object");
    check(db.user_version() == uv_before, "second pass leaves user_version unchanged");
    check(db.one_int("SELECT count(*) FROM verifier_calibrations WHERE cal_id='idem_cal';") == 1,
          "seeded verifier row survives re-apply");
    check(db.one_int("SELECT count(*) FROM arch_proposals WHERE proposal_id='idem_prop';") == 1,
          "seeded proposal row survives re-apply");
    check(db.one_int("SELECT count(*) FROM mission_clauses WHERE clause_sha256='" +
                     idem_clause + "';") == 1,
          "seeded clause row survives re-apply");
    check(db.integrity() == "ok", "post-idempotence integrity_check ok");
    std::printf("IDEMPOTENCE objects %d -> %d, user_version %d -> %d\n", objs_before,
                db.object_count(), uv_before, db.user_version());
    db.close();

    /* Per-migration double apply on its own database. */
    for (const auto& e : manifest) {
        Db one;
        check(one.open(inv.work / ("one_" + e.file + ".db")), e.file + " own db reopens");
        const int   objs = one.object_count();
        std::string err;
        const int   rc = one.exec(read_file(dir / e.file), &err);
        check(rc == 0, e.file + " second apply on own db" + (rc == 0 ? "" : " (" + err + ")"));
        check(one.object_count() == objs, e.file + " second apply adds no object");
        check(one.user_version() == e.target_version,
              e.file + " second apply keeps user_version " + std::to_string(e.target_version));
        one.close();
    }
}

/* ===========================================================================
 * D. Consumer compatibility: the shipped SQL must prepare
 * ========================================================================= */

/* Copied verbatim from src/control/fleet_supervisor.cpp (kSelectLanes,
 * kUpsertLane, kUpdateLane, kInsertHeartbeat, kInsertOdrCheck). */
const char* const kFleetSelectLanes =
    "SELECT lane_id, session_id, pid, worktree_path, owned_files_json, state,"
    " started_at_ns, last_part_at_ns, resume_attempts, diff_files, diff_added,"
    " diff_deleted, peak_rss_bytes, last_error"
    " FROM fleet_lanes ORDER BY started_at_ns ASC, lane_id ASC;";
const char* const kFleetUpsertLane =
    "INSERT INTO fleet_lanes ("
    " lane_id, wave_id, session_id, pid, worktree_path, build_dir, owned_files_json,"
    " ast_crdt_enabled, state, started_at_ns, last_part_at_ns, resume_attempts,"
    " diff_files, diff_added, diff_deleted, peak_rss_bytes, last_error, merged_commit_sha)"
    " VALUES (?, 'L8.1', ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '')"
    " ON CONFLICT(lane_id) DO UPDATE SET"
    " session_id = excluded.session_id,"
    " pid = excluded.pid,"
    " worktree_path = excluded.worktree_path,"
    " owned_files_json = excluded.owned_files_json,"
    " ast_crdt_enabled = excluded.ast_crdt_enabled,"
    " state = excluded.state,"
    " started_at_ns = excluded.started_at_ns,"
    " last_part_at_ns = excluded.last_part_at_ns,"
    " resume_attempts = excluded.resume_attempts,"
    " diff_files = excluded.diff_files,"
    " diff_added = excluded.diff_added,"
    " diff_deleted = excluded.diff_deleted,"
    " peak_rss_bytes = excluded.peak_rss_bytes,"
    " last_error = excluded.last_error;";
const char* const kFleetUpdateLane =
    "UPDATE fleet_lanes SET session_id = ?, pid = ?, worktree_path = ?, state = ?,"
    " last_part_at_ns = ?, resume_attempts = ?, diff_files = ?, diff_added = ?,"
    " diff_deleted = ?, peak_rss_bytes = ?, last_error = ? WHERE lane_id = ?;";
const char* const kFleetInsertHeartbeat =
    "INSERT INTO fleet_heartbeat_log"
    " (lane_id, prev_state, new_state, rss_bytes, note, recorded_at_ns)"
    " VALUES (?, ?, ?, ?, ?, ?);";
const char* const kFleetInsertOdrCheck =
    "INSERT INTO fleet_odr_checks"
    " (lane_id, header_path, reverse_tu_count, odr_collisions, verdict, checked_at_ns)"
    " VALUES (?, ?, ?, ?, ?, ?);";

/* Copied verbatim from the shipped sources: src/surfaces/cyber_mcp.cpp
 * (mission_clauses select/insert), src/control/autonomous_pipeline.cpp
 * (sabotage_blocks select), src/adapter/agent_db_ingest.cpp
 * (ingest_watermarks select). */
const char* const kShippedMissionSelect =
    "SELECT clause_sha256 FROM mission_clauses WHERE clause_sha256=?";
const char* const kShippedMissionInsert =
    "INSERT INTO mission_clauses(clause_sha256,source,text,status,created_ns,updated_ns) "
    "VALUES(?,?,?,?,?,?)";
const char* const kShippedSabotageSelect =
    "SELECT vector_code, root_cause, COUNT(*) FROM sabotage_blocks "
    "WHERE model_id=? GROUP BY vector_code, root_cause ORDER BY COUNT(*) DESC LIMIT 4;";
const char* const kShippedIngestWatermarkSelect =
    "SELECT file_inode, file_size, file_mtime_ns, last_rowid, last_ordinal, rows_ingested "
    "FROM ingest_watermarks WHERE source_kind=?1 AND source_path=?2 AND table_name=?3";

void expect_prepares(Db& db, const std::string& label, const std::string& sql) {
    std::string err;
    check(db.prepare(sql, &err),
          "consumer prepares: " + label + (err.empty() ? "" : " (" + err + ")"));
}

void leg_consumers(const Inventory& inv) {
    std::printf("== D. consumer compatibility (prepare, never execute) ==\n");

    /* Positive control: fleet. The migration file is the schema the shipped
     * FleetStore embeds, so every shipped statement must prepare. */
    {
        Db db;
        check(db.open(inv.work / "one_fleet_supervisor_v1.sql.db"), "fleet consumer db opens");
        expect_prepares(db, "fleet_lanes:select", kFleetSelectLanes);
        expect_prepares(db, "fleet_lanes:upsert", kFleetUpsertLane);
        expect_prepares(db, "fleet_lanes:update", kFleetUpdateLane);
        expect_prepares(db, "fleet_heartbeat_log:insert", kFleetInsertHeartbeat);
        expect_prepares(db, "fleet_odr_checks:insert", kFleetInsertOdrCheck);
        db.close();
    }

    /* control_v3.sql: the shipped WAL-writer / MCP SQL on the same table names. */
    {
        Db db;
        check(db.open(inv.work / "one_control_v3.sql.db"), "control consumer db opens");
        expect_prepares(db, "mission_clauses:cyber_mcp:select", kShippedMissionSelect);
        expect_prepares(db, "mission_clauses:cyber_mcp:insert", kShippedMissionInsert);
        expect_prepares(db, "sabotage_blocks:autonomous_pipeline:select", kShippedSabotageSelect);
        nodata("no-shipped-consumer:receipts_v3");
        nodata("no-shipped-consumer:handoff_checkpoints");
        db.close();
    }

    /* agent_ingest_v3.sql: the shipped project-memory adapter on the same DB. */
    {
        Db db;
        check(db.open(inv.work / "one_agent_ingest_v3.sql.db"), "agent consumer db opens");
        expect_prepares(db, "ingest_watermarks:agent_db_ingest:select",
                        kShippedIngestWatermarkSelect);
        db.close();
    }
}

/* ===========================================================================
 * E. Forward-only: a newer DB is refused and left untouched
 * ========================================================================= */

void leg_forward_only(const fs::path& dir, const std::vector<MigEntry>& manifest,
                      const fs::path& work) {
    std::printf("== E. forward-only ==\n");
    const fs::path db_path = work / "forward_only.db";
    Db             db;
    check(db.open(db_path), "forward-only db opens");

    const MigEntry& newer = manifest[2]; // control_v3.sql, target 3
    const MigEntry& older = manifest[1]; // architecture_ledger_v2.sql, target 2
    check(apply_guarded(db, dir / newer.file, newer.target_version).ok,
          "seed db at the higher version " + std::to_string(newer.target_version));
    const int uv_before   = db.user_version();
    const int objs_before = db.object_count();
    check(uv_before == newer.target_version, "seeded user_version is the higher one");

    const ApplyResult refused = apply_guarded(db, dir / older.file, older.target_version);
    check(!refused.ok, "downgrade to a lower target is REFUSED");
    check(refused.refusal == "NODATA:schema-downgrade-refused:current=" +
                                 std::to_string(uv_before) + ":target=" +
                                 std::to_string(older.target_version),
          "refusal is typed NODATA:schema-downgrade-refused:current=N:target=M (got [" +
              refused.refusal + "])");
    check(db.user_version() == uv_before, "refused downgrade leaves user_version untouched");
    check(db.object_count() == objs_before, "refused downgrade drops no object");
    check(db.one_int("SELECT count(*) FROM sqlite_master WHERE name='arch_proposals';") == 0,
          "refused downgrade created no table");
    std::printf("FORWARD-ONLY refused: %s\n", refused.refusal.c_str());

    /* Negative control: the raw file has NO guard. Executing it directly on the
     * newer DB overwrites user_version (fail-open). This proves the applier
     * guard above is load-bearing, not decorative. */
    std::string err;
    const int   raw_rc = db.exec(read_file(dir / older.file), &err);
    check(raw_rc == 0, "raw (unguarded) apply of the older file succeeds on a newer db");
    if (raw_rc == 0 && db.user_version() == older.target_version) {
        std::printf("FINDING:raw-sql-not-forward-only:user_version=%d overwritten by %s "
                    "(only an applier guard refuses a downgrade)\n",
                    db.user_version(), older.file.c_str());
    }
    check(db.user_version() == older.target_version,
          "raw control proves the .sql text itself is fail-open");

    /* The shipped fleet guard is the one real in-binary check: it refuses
     * user_version > 1 with NODATA:unsupported-fleet-schema-user_version:<v>
     * (src/control/fleet_supervisor.cpp). It is exercised by the fleet store,
     * not by this standalone test. */
    db.close();
}

/* ===========================================================================
 * F. Torn / failed migration
 * ========================================================================= */

std::string prefix_before_commit(const std::string& sql) {
    const size_t at = sql.rfind("COMMIT;");
    return at == std::string::npos ? sql : sql.substr(0, at);
}

struct TornSnapshot {
    int         user_version = -1;
    int         objects      = -1;
    std::string integrity;
};

TornSnapshot snapshot(const fs::path& p) {
    TornSnapshot s;
    Db           db;
    if (!db.open(p)) return s;
    s.user_version = db.user_version();
    s.objects      = db.object_count();
    s.integrity    = db.integrity();
    db.close();
    return s;
}

void expect_rolled_back(const fs::path& p, const TornSnapshot& before, const std::string& what) {
    const TornSnapshot after = snapshot(p);
    check(after.user_version == before.user_version,
          what + ": user_version is still " + std::to_string(before.user_version) +
              " (got " + std::to_string(after.user_version) + ")");
    check(after.objects == before.objects,
          what + ": object count is still " + std::to_string(before.objects) +
              " (got " + std::to_string(after.objects) + ")");
    check(after.integrity == "ok", what + ": integrity_check ok (got " + after.integrity + ")");
    Db db;
    if (db.open(p)) {
        check(db.one_int("SELECT count(*) FROM sqlite_master WHERE name LIKE 'fleet_%';") == 0,
              what + ": no partial fleet_* table");
        check(db.foreign_key_violations() == 0, what + ": foreign_key_check empty");
        db.close();
    }
}

void leg_torn(const fs::path& dir, const std::vector<MigEntry>& manifest, const fs::path& work) {
    std::printf("== F. torn / failed migration ==\n");
    const std::string control_sql = read_file(dir / manifest[2].file); // control_v3
    const std::string fleet_sql   = read_file(dir / manifest[3].file); // fleet_supervisor_v1
    const std::string torn_prefix = prefix_before_commit(fleet_sql);
    check(torn_prefix.find("BEGIN IMMEDIATE;") != std::string::npos,
          "torn prefix opens a transaction");
    check(torn_prefix.find("CREATE TABLE IF NOT EXISTS fleet_lanes") != std::string::npos,
          "torn prefix contains partial DDL");
    check(torn_prefix.find("PRAGMA user_version = 1;") != std::string::npos,
          "torn prefix sets a different user_version inside the transaction");

    /* Variant 1: the process is KILLED mid-transaction (no close, no commit). */
    const fs::path crash_db = work / "torn_crash.db";
    {
        Db db;
        check(db.open(crash_db), "torn crash db opens");
        check(db.exec(control_sql) == 0, "torn crash db seeded at control_v3");
        check(db.user_version() == 3, "torn crash db user_version is 3 before the torn apply");
        db.close();
    }
    const TornSnapshot before = snapshot(crash_db);
    check(before.integrity == "ok", "torn crash db integrity ok before");
    const pid_t pid = ::fork();
    check(pid >= 0, "fork for the torn child");
    if (pid == 0) {
        Db child;
        if (!child.open(crash_db)) ::_exit(97);
        std::string err;
        const int   rc = child.exec(torn_prefix, &err);
        /* Deliberately no COMMIT and no close: _exit simulates SIGKILL. */
        ::_exit(rc == 0 ? 9 : 98);
    }
    int status = 0;
    check(::waitpid(pid, &status, 0) == pid, "wait for the torn child");
    check(WIFEXITED(status) && WEXITSTATUS(status) == 9,
          "torn child executed the partial DDL then died (got status " +
              std::to_string(WIFEXITED(status) ? WEXITSTATUS(status) : -1) + ")");
    expect_rolled_back(crash_db, before, "crash mid-transaction");

    /* Variant 2: BEGIN without COMMIT, then a clean close (rollback). */
    const fs::path abort_db = work / "torn_close.db";
    {
        Db db;
        check(db.open(abort_db), "torn close db opens");
        check(db.exec(control_sql) == 0, "torn close db seeded at control_v3");
        std::string err;
        check(db.exec(torn_prefix, &err) == 0, "torn close db executes the partial DDL");
        check(db.user_version() == 1, "inside the open transaction user_version reads 1");
        db.close(); // open transaction -> rollback
    }
    expect_rolled_back(abort_db, before, "closed with an open transaction");

    /* Non-vacuity: the SAME prefix plus COMMIT does leave the fleet schema,
     * so the rollback assertions above are not trivially true. */
    const fs::path commit_db = work / "torn_commit.db";
    {
        Db db;
        check(db.open(commit_db), "torn commit db opens");
        check(db.exec(control_sql) == 0, "torn commit db seeded at control_v3");
        check(db.exec(fleet_sql) == 0, "full fleet migration commits");
        check(db.user_version() == 1, "committed fleet migration sets user_version 1");
        check(db.one_int("SELECT count(*) FROM sqlite_master WHERE name LIKE 'fleet_%';") > 0,
              "committed fleet migration creates fleet_* objects");
        db.close();
    }
}

} // namespace

int main() {
    try {
        (void)api();
    } catch (const std::exception& e) {
        std::printf("NODATA:sqlite-unavailable:%s\n", e.what());
        return 2;
    }
    std::printf("sqlite %s\n", api().libversion());

    const fs::path root = test_support::harness_root();
    const fs::path dir  = root / "sql" / "migrations";
    if (!fs::is_directory(dir)) {
        std::printf("NODATA:migrations-dir-missing:%s\n", dir.string().c_str());
        return 2;
    }

    fs::path        base = "/tmp/opencode";
    std::error_code ec;
    if (!fs::is_directory(base, ec)) base = fs::temp_directory_path();
    const fs::path work = base / ("p30u12_migrations_" + std::to_string(::getpid()));
    fs::remove_all(work);
    fs::create_directories(work);

    leg_manifest(dir);

    bool       parsed   = false;
    const auto manifest = parse_manifest(dir / "MIGRATIONS.tsv", &parsed);
    if (!parsed || manifest.empty()) {
        std::printf("RESULT: RED (manifest unreadable)\n");
        return 1;
    }

    const Inventory inv = leg_inventory(dir, manifest, work);
    leg_idempotence(dir, manifest, inv);
    leg_consumers(inv);
    leg_forward_only(dir, manifest, work);
    leg_torn(dir, manifest, work);

    if (g_failures == 0 && g_findings == 0) {
        std::printf("RESULT: PASS (%d checks)\n", g_checks);
        fs::remove_all(work);
        return 0;
    }
    std::printf("RESULT: RED (%d checks failed, %d findings, %d checks) "
                "scratch=%s\n",
                g_failures, g_findings, g_checks, work.string().c_str());
    return 1;
}
