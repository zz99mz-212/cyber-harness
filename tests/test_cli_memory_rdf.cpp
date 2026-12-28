// Plan 30 (ACC-06 / DSC-09) CLI end-to-end acceptance test.
//
// The library-level cut-wires already exist (tests/test_ingest_streaming.cpp,
// tests/test_sparql_equivalence.cpp).  This test exercises the *production CLI
// call paths* by invoking the real `cyber` binary as a subprocess:
//
//   cyber memory stats [--store <db>] [--json]
//   cyber memory query [<q>] [--store <db>] [--json] [--project <p>] [--kind <k>] [--limit N]
//   cyber rdf export --repo <dir> [--out <path>] [--format nt|jsonld] [--json]
//   cyber rdf query  --repo <dir> --query <sparql>|--query-file <path> [--json]
//
// memory: a synthetic project_memory.db (records + projects + quarantine +
// records_fts) is read back through the CLI; the exact text/JSON output and
// the exact counters are asserted.  An absent store is a typed NODATA with
// rc 3 and is never created.  A read-only attach must leave the store and its
// -wal byte-, size- and mtime-identical (the -shm WAL index is asserted on
// size only: SQLite reader lock bookkeeping touches its mtime by design).
//
// rdf: a synthetic two-file repo is ingested by the live KG the same way
// `cyber rdf` does it; the N-Triples export is parsed and compared against the
// in-process exporter, and >= 3 SPARQL queries are compared row-for-row with a
// hand-written SQL oracle over the exported default graph (the methodology of
// tests/test_sparql_equivalence.cpp, now end to end through the CLI).
// --format jsonld is compared to the N-Triples export as the same triple and
// named-graph set, and the SPARQL engine is checked against an SQL oracle built
// from the JSON-LD document (cross-format round trip).
//
// Negative controls: a typo'd predicate returns empty while the oracle returns
// rows; a malformed query, an undeclared PREFIX and a BASE declaration are typed
// errors with rc != 0 (a declared PREFIX expands exactly like the full IRI); a
// corrupted store and a corrupted lattice journal fail typed (never a silent
// empty success).
//
// Every fixture is synthetic and lives under /tmp/opencode/cmr (or TMPDIR).
// The operator's real databases are never touched.
//
// Subprocess: CYBER_BIN, else `cyber` next to this test binary (the Makefile
// links both into $(BUILD_DIR)), else ./build/cyber.
//
// Standalone build (the Makefile TEST_BINS entry is added by the parent):
//   make BUILD_DIR=build/cmr build/cmr/test_cli_memory_rdf

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/kg.hpp"

#include "harness_bin.hpp"
#include "cyber/rdf.hpp"
#include "cyber/sparql.hpp"

#include <sqlite3.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                                       \
    do {                                                                                       \
        if (!(cond)) {                                                                         \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " -> " << (msg) << "\n";   \
            return false;                                                                      \
        }                                                                                      \
    } while (0)

void record(const char* name, bool ok) {
    std::cout << (ok ? "[PASS] " : "[FAIL] ") << name << "\n";
    if (ok) ++g_passed;
    else    ++g_failed;
}

/* ------------------------------------------------------------ text / files */

std::string read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

bool write_file(const fs::path& p, const std::string& data) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out << data;
    return out.good();
}

/* Mirrors the CLI's json_quote (src/surfaces/cyber_cli.cpp) so the expected
 * JSON documents are byte-exact, not merely "parseable". */
std::string jq(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 2);
    out.push_back('"');
    for (const unsigned char c : text) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
    return out;
}

/* ------------------------------------------------------------- subprocess */

struct RunResult {
    int         rc = -1;
    std::string out;
    std::string err;
};

std::string g_cyber;
fs::path    g_scratch;

std::string g_cyber_nodata;

std::string resolve_cyber_bin() {
    /* tests/harness_bin.hpp: $CYBER_BIN -> $CYBER_BIN_DIR -> this
     * executable's directory -> typed NODATA. Never ./build. */
    const test_support::HarnessBin bin =
        test_support::find_harness_bin("cyber", "CYBER_BIN");
    g_cyber_nodata = bin.nodata;
    return bin.path;
}

/* Redirects the child's stdout/stderr to files, waits, and returns the exact
 * exit status.  No shell is involved: every argument is passed verbatim. */
RunResult run_argv(const std::vector<std::string>& args) {
    RunResult res;
    const fs::path out_p = g_scratch / "child.out";
    const fs::path err_p = g_scratch / "child.err";
    const pid_t pid = ::fork();
    if (pid < 0) return res;
    if (pid == 0) {
        const int ofd = ::open(out_p.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0600);
        const int efd = ::open(err_p.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0600);
        if (ofd >= 0) { ::dup2(ofd, STDOUT_FILENO); ::close(ofd); }
        if (efd >= 0) { ::dup2(efd, STDERR_FILENO); ::close(efd); }
        std::vector<char*> av;
        av.reserve(args.size() + 1);
        for (const auto& a : args) av.push_back(const_cast<char*>(a.c_str()));
        av.push_back(nullptr);
        ::execv(av[0], av.data());
        ::_exit(127);
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
    }
    if (WIFEXITED(status)) res.rc = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) res.rc = 128 + WTERMSIG(status);
    res.out = read_file(out_p);
    res.err = read_file(err_p);
    return res;
}

/* ---------------------------------------------------------------- sqlite */

sqlite3* open_db(const fs::path& p, int flags) {
    sqlite3* db = nullptr;
    if (::sqlite3_open_v2(p.c_str(), &db, flags, nullptr) != SQLITE_OK) {
        std::cerr << "cannot open sqlite fixture " << p << "\n";
        std::exit(2);
    }
    return db;
}

void sql_exec(sqlite3* db, const std::string& sql) {
    char* err = nullptr;
    if (::sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
        std::cerr << "fixture sql failed: " << (err != nullptr ? err : "?") << " :: " << sql
                  << "\n";
        if (err != nullptr) ::sqlite3_free(err);
        std::exit(2);
    }
}

struct SqlRows {
    bool                                 ok = false;
    std::vector<std::vector<std::string>> rows;
    std::string                          error;
};

/* NULL renders as "-", exactly like the CLI's unbound rendering, so the two
 * sides of an equivalence check speak the same term language. */
SqlRows sql_rows(sqlite3* db, const std::string& sql) {
    SqlRows out;
    sqlite3_stmt* st = nullptr;
    if (::sqlite3_prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
        out.error = ::sqlite3_errmsg(db);
        return out;
    }
    while (true) {
        const int rc = ::sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            std::vector<std::string> row;
            for (int c = 0; c < ::sqlite3_column_count(st); ++c) {
                if (::sqlite3_column_type(st, c) == SQLITE_NULL) {
                    row.emplace_back("-");
                } else {
                    const char* t = reinterpret_cast<const char*>(::sqlite3_column_text(st, c));
                    row.emplace_back(t != nullptr ? t : "");
                }
            }
            out.rows.push_back(std::move(row));
            continue;
        }
        if (rc == SQLITE_DONE) break;
        out.error = ::sqlite3_errmsg(db);
        ::sqlite3_finalize(st);
        return out;
    }
    ::sqlite3_finalize(st);
    out.ok = true;
    return out;
}

/* =====================================================================
 * memory fixture
 * =================================================================== */

struct Rec {
    std::string project;
    std::string source;
    std::string session;
    std::string role;
    std::string kind;
    int64_t     ts = 0;
    std::string text;
    std::string sha;
};

std::vector<Rec> make_records() {
    const std::vector<std::tuple<std::string, std::string, std::string, std::string,
                                std::string, int64_t, std::string>>
        raw = {
            {"/work/alpha", "opencode", "s1", "user", "message", 1000,
             "alpha rust borrow checker note"},
            {"/work/alpha", "opencode", "s1", "assistant", "message", 2000,
             "beta sqlite wal checkpoint"},
            {"/work/beta", "codex", "s2", "user", "reasoning", 3000,
             "gamma sparql projection"},
            {"/work/beta", "codex", "s2", "tool", "message", 4000, "delta rust ownership"},
            {"/work/beta", "codex", "s3", "user", "message", 5000,
             "epsilon nothing special"},
            {"/work/alpha", "opencode", "s1", "user", "message", 6000, "zeta rust again"},
        };
    std::vector<Rec> out;
    out.reserve(raw.size());
    for (const auto& [project, source, session, role, kind, ts, text] : raw) {
        Rec r;
        r.project = project;
        r.source  = source;
        r.session = session;
        r.role    = role;
        r.kind    = kind;
        r.ts      = ts;
        r.text    = text;
        r.sha     = cyber::core::sha256_hex(text);
        out.push_back(std::move(r));
    }
    return out;
}

const std::vector<Rec>& records() {
    static const std::vector<Rec> r = make_records();
    return r;
}

constexpr size_t kQuarantined = 2;

fs::path g_mem_db;
sqlite3* g_wal_holder = nullptr;

void build_memory_fixture() {
    sqlite3* db = open_db(g_mem_db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
    sql_exec(db, "PRAGMA journal_mode=WAL;");
    sql_exec(db, "PRAGMA synchronous=NORMAL;");
    sql_exec(db,
             "CREATE TABLE records("
             "project_root TEXT NOT NULL, source TEXT NOT NULL, session_id TEXT NOT NULL, "
             "role TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'message', ts_ms INTEGER NOT NULL, "
             "text TEXT NOT NULL, sha256 TEXT PRIMARY KEY);");
    sql_exec(db,
             "CREATE TABLE projects(project_root TEXT PRIMARY KEY, records INTEGER NOT NULL, "
             "first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL);");
    sql_exec(db,
             "CREATE TABLE quarantine_records("
             "project_root TEXT NOT NULL, source TEXT NOT NULL, session_id TEXT NOT NULL, "
             "role TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'decoded', ts_ms INTEGER NOT NULL, "
             "text TEXT NOT NULL, sha256 TEXT PRIMARY KEY, reason TEXT NOT NULL);");
    sql_exec(db, "BEGIN;");
    for (const auto& r : records()) {
        sqlite3_stmt* st = nullptr;
        sql_exec(db, "SAVEPOINT row;");
        if (::sqlite3_prepare_v2(
                db,
                "INSERT INTO records(project_root,source,session_id,role,kind,ts_ms,text,sha256) "
                "VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                -1, &st, nullptr) != SQLITE_OK) {
            std::cerr << "fixture prepare failed\n";
            std::exit(2);
        }
        ::sqlite3_bind_text(st, 1, r.project.c_str(), -1, SQLITE_TRANSIENT);
        ::sqlite3_bind_text(st, 2, r.source.c_str(), -1, SQLITE_TRANSIENT);
        ::sqlite3_bind_text(st, 3, r.session.c_str(), -1, SQLITE_TRANSIENT);
        ::sqlite3_bind_text(st, 4, r.role.c_str(), -1, SQLITE_TRANSIENT);
        ::sqlite3_bind_text(st, 5, r.kind.c_str(), -1, SQLITE_TRANSIENT);
        ::sqlite3_bind_int64(st, 6, r.ts);
        ::sqlite3_bind_text(st, 7, r.text.c_str(), -1, SQLITE_TRANSIENT);
        ::sqlite3_bind_text(st, 8, r.sha.c_str(), -1, SQLITE_TRANSIENT);
        if (::sqlite3_step(st) != SQLITE_DONE) {
            std::cerr << "fixture insert failed\n";
            std::exit(2);
        }
        ::sqlite3_finalize(st);
        sql_exec(db, "RELEASE row;");
    }
    sql_exec(db, "COMMIT;");
    sql_exec(db,
             "INSERT INTO projects(project_root,records,first_ts,last_ts) "
             "SELECT project_root, COUNT(*), MIN(ts_ms), MAX(ts_ms) FROM records GROUP BY 1;");
    // Quarantined material is counted, never read by the CLI.
    sql_exec(db,
             "INSERT INTO quarantine_records VALUES"
             "('/work/beta','codex','s2','tool','decoded',4100,'secret one','" +
                 std::string(64, 'q') + "','no-evidence'),"
                 "('/work/gamma','opencode','s4','user','decoded',4200,'secret two','" +
                 std::string(63, 'q') + "r','no-evidence');");
    // The ingest store's own external-content FTS5 index.
    sql_exec(db,
             "CREATE VIRTUAL TABLE records_fts USING fts5("
             "text, content='records', content_rowid='rowid', tokenize='porter unicode61');");
    sql_exec(db,
             "CREATE TRIGGER records_fts_ai AFTER INSERT ON records BEGIN "
             "INSERT INTO records_fts(rowid, text) VALUES (new.rowid, new.text); END;");
    sql_exec(db,
             "CREATE TRIGGER records_fts_ad AFTER DELETE ON records BEGIN "
             "INSERT INTO records_fts(records_fts, rowid, text) "
             "VALUES('delete', old.rowid, old.text); END;");
    sql_exec(db, "INSERT INTO records_fts(records_fts) VALUES('rebuild');");
    ::sqlite3_close(db);
    // A live writer connection keeps -wal/-shm present for the read-only
    // attach check (a clean close checkpoints and removes them).  The probe
    // write guarantees a non-empty WAL, so "-wal unchanged" is not vacuous.
    g_wal_holder = open_db(g_mem_db, SQLITE_OPEN_READWRITE);
    sql_exec(g_wal_holder,
             "CREATE TABLE attach_probe(x INTEGER); INSERT INTO attach_probe VALUES(1);");
}

/* Expected STATS text, derived from the fixture rows (not copied from the CLI). */
std::string expected_stats_text(bool json) {
    const auto& rs = records();
    std::map<std::string, size_t> per_project, per_kind, per_role, per_source;
    std::set<std::string> sessions, sources, projects;
    int64_t first = rs.front().ts, last = rs.front().ts;
    for (const auto& r : rs) {
        ++per_project[r.project];
        ++per_kind[r.kind];
        ++per_role[r.role];
        ++per_source[r.source];
        projects.insert(r.project);
        sessions.insert(r.session);
        sources.insert(r.source);
        first = std::min(first, r.ts);
        last  = std::max(last, r.ts);
    }
    if (json) {
        return "{\"store\":" + jq(g_mem_db.string()) +
               ",\"records\":" + std::to_string(rs.size()) +
               ",\"projects\":" + std::to_string(projects.size()) +
               ",\"sessions\":" + std::to_string(sessions.size()) +
               ",\"sources\":" + std::to_string(sources.size()) +
               ",\"quarantined\":" + std::to_string(kQuarantined) +
               ",\"first_ts\":" + std::to_string(first) +
               ",\"last_ts\":" + std::to_string(last) + "}\n";
    }
    std::ostringstream s;
    s << "STATS store=" << g_mem_db.string() << " records=" << rs.size()
      << " projects=" << projects.size() << " sessions=" << sessions.size()
      << " sources=" << sources.size() << " quarantined=" << kQuarantined
      << " first_ts=" << first << " last_ts=" << last << "\n";
    for (const auto& [p, n] : per_project) s << "PROJECT " << p << " " << n << "\n";
    for (const auto& [k, n] : per_kind) s << "KIND " << k << " " << n << "\n";
    for (const auto& [r, n] : per_role) s << "ROLE " << r << " " << n << "\n";
    for (const auto& [src, n] : per_source) s << "SOURCE " << src << " " << n << "\n";
    return s.str();
}

/* Expected `memory query <text>` output: LIKE substring, rowid DESC. */
std::string expected_text_query(const std::string& needle, bool json) {
    const auto& rs = records();
    std::vector<const Rec*> hits;
    for (auto it = rs.rbegin(); it != rs.rend(); ++it) {
        if (it->text.find(needle) != std::string::npos) hits.push_back(&*it);
    }
    std::ostringstream s;
    if (json) {
        s << "{\"store\":" << jq(g_mem_db.string()) << ",\"query\":" << jq(needle)
          << ",\"mode\":\"ro\",\"hits\":[";
        for (size_t i = 0; i < hits.size(); ++i) {
            const Rec& r = *hits[i];
            if (i != 0) s << ",";
            s << "{\"ts_ms\":" << r.ts << ",\"project\":" << jq(r.project)
              << ",\"source\":" << jq(r.source) << ",\"session\":" << jq(r.session)
              << ",\"role\":" << jq(r.role) << ",\"kind\":" << jq(r.kind)
              << ",\"chars\":" << r.text.size() << ",\"text\":" << jq(r.text) << "}";
        }
        s << "]}\n";
        return s.str();
    }
    s << "QUERY store=" << g_mem_db.string() << " mode=ro query=\"" << needle
      << "\" hits=" << hits.size() << "\n";
    for (const Rec* r : hits) {
        s << "HIT ts_ms=" << r->ts << " project=" << r->project << " source=" << r->source
          << " session=" << r->session << " role=" << r->role << " kind=" << r->kind
          << " chars=" << r->text.size() << " text=" << r->text << "\n";
    }
    if (hits.empty()) s << "NODATA query no-rows\n";
    return s.str();
}

/* Expected structured (no free text) query output: chronological order. */
std::string expected_structured_query(const std::string& project, const std::string& kind,
                                      size_t limit) {
    const auto& rs = records();
    std::vector<const Rec*> hits;
    for (const Rec& r : rs) {
        if (!project.empty() && r.project != project) continue;
        if (!kind.empty() && r.kind != kind) continue;
        hits.push_back(&r);
    }
    std::sort(hits.begin(), hits.end(), [](const Rec* a, const Rec* b) {
        return std::tie(a->ts, a->source, a->session, a->sha) <
               std::tie(b->ts, b->source, b->session, b->sha);
    });
    if (hits.size() > limit) hits.resize(limit);
    std::ostringstream s;
    s << "QUERY store=" << g_mem_db.string() << " project=" << (project.empty() ? "*" : project)
      << " kind=" << (kind.empty() ? "*" : kind) << " role=* hits=" << hits.size() << "\n";
    for (const Rec* r : hits) {
        s << "HIT ts_ms=" << r->ts << " project=" << r->project << " source=" << r->source
          << " session=" << r->session << " role=" << r->role << " kind=" << r->kind
          << " chars=" << r->text.size() << " sha=" << r->sha << "\n";
    }
    if (hits.empty()) s << "NODATA query no-rows\n";
    return s.str();
}

bool test_memory_stats_text() {
    const RunResult rr = run_argv({g_cyber, "memory", "stats", "--store", g_mem_db.string()});
    CHECK(rr.rc == 0, "rc=" + std::to_string(rr.rc) + " stderr=" + rr.err);
    CHECK(rr.out == expected_stats_text(false),
          "stats text mismatch:\n--- got ---\n" + rr.out + "--- want ---\n" +
              expected_stats_text(false));
    return true;
}

bool test_memory_stats_json() {
    const RunResult rr =
        run_argv({g_cyber, "memory", "stats", "--store", g_mem_db.string(), "--json"});
    CHECK(rr.rc == 0, "rc=" + std::to_string(rr.rc) + " stderr=" + rr.err);
    CHECK(rr.out == expected_stats_text(true),
          "stats json mismatch:\n--- got ---\n" + rr.out + "--- want ---\n" +
              expected_stats_text(true));
    const auto parsed = cyber::json::parse(rr.out, 16);
    CHECK(parsed.ok, "stats --json must be strict JSON");
    double records_n = 0;
    CHECK(cyber::json::read_number(parsed.value, "records", &records_n), "records field");
    CHECK(records_n == static_cast<double>(records().size()), "records counter");
    return true;
}

bool test_memory_query_text() {
    const RunResult rr =
        run_argv({g_cyber, "memory", "query", "rust", "--store", g_mem_db.string()});
    CHECK(rr.rc == 0, "rc=" + std::to_string(rr.rc) + " stderr=" + rr.err);
    CHECK(rr.out == expected_text_query("rust", false),
          "query text mismatch:\n--- got ---\n" + rr.out + "--- want ---\n" +
              expected_text_query("rust", false));
    // A term nothing contains is an empty (but successful) result.
    const RunResult none = run_argv(
        {g_cyber, "memory", "query", "no-such-term-xyz", "--store", g_mem_db.string()});
    CHECK(none.rc == 0, "empty query rc=" + std::to_string(none.rc));
    CHECK(none.out == expected_text_query("no-such-term-xyz", false), "empty query output");
    return true;
}

bool test_memory_query_json() {
    const RunResult rr =
        run_argv({g_cyber, "memory", "query", "rust", "--store", g_mem_db.string(), "--json"});
    CHECK(rr.rc == 0, "rc=" + std::to_string(rr.rc) + " stderr=" + rr.err);
    CHECK(rr.out == expected_text_query("rust", true),
          "query json mismatch:\n--- got ---\n" + rr.out + "--- want ---\n" +
              expected_text_query("rust", true));
    const auto parsed = cyber::json::parse(rr.out, 16);
    CHECK(parsed.ok, "query --json must be strict JSON");
    const cyber::json::Value* hits = parsed.value.find("hits");
    CHECK(hits != nullptr && hits->kind == cyber::json::Value::Kind::Array, "hits array");
    CHECK(hits->items.size() == 3, "three rust hits");
    return true;
}

bool test_memory_query_structured() {
    RunResult rr =
        run_argv({g_cyber, "memory", "query", "--store", g_mem_db.string(), "--kind",
                  "reasoning"});
    CHECK(rr.rc == 0, "rc=" + std::to_string(rr.rc) + " stderr=" + rr.err);
    CHECK(rr.out == expected_structured_query("", "reasoning", 100),
          "kind query mismatch:\n" + rr.out);

    rr = run_argv({g_cyber, "memory", "query", "--store", g_mem_db.string(), "--project",
                   "/work/beta", "--limit", "2"});
    CHECK(rr.rc == 0, "rc=" + std::to_string(rr.rc) + " stderr=" + rr.err);
    CHECK(rr.out == expected_structured_query("/work/beta", "", 2),
          "project+limit query mismatch:\n" + rr.out);
    return true;
}

bool test_memory_invalid_limit() {
    // A non-numeric --limit used to escape as an uncaught std::stoull
    // exception: the CLI aborted with SIGABRT (rc 134) instead of a typed
    // error. It must be refused before the store is touched.
    const RunResult rr = run_argv({g_cyber, "memory", "query", "rust", "--store",
                                   g_mem_db.string(), "--limit", "not-a-number"});
    CHECK(rr.rc == 2, "invalid limit rc=" + std::to_string(rr.rc));
    CHECK(rr.err == "memory: NODATA:invalid-limit:not-a-number\n",
          "invalid limit typed error: " + rr.err);
    CHECK(rr.out.empty(), "a refused query prints nothing on stdout");
    // A negative bound is not a bound: from_chars rejects the sign instead of
    // wrapping it to SIZE_MAX.
    const RunResult neg = run_argv({g_cyber, "memory", "query", "rust", "--store",
                                    g_mem_db.string(), "--limit", "-1"});
    CHECK(neg.rc == 2, "negative limit rc=" + std::to_string(neg.rc));
    CHECK(neg.err == "memory: NODATA:invalid-limit:-1\n",
          "negative limit typed error: " + neg.err);
    return true;
}

bool test_memory_absent_store() {
    const fs::path absent = g_scratch / "absent" / "never.db";
    std::error_code ec;
    fs::remove_all(absent.parent_path(), ec);

    RunResult rr = run_argv({g_cyber, "memory", "stats", "--store", absent.string()});
    CHECK(rr.rc == 3, "stats rc=" + std::to_string(rr.rc));
    CHECK(rr.out == "NODATA:store-unreadable:" + absent.string() + "\n",
          "stats NODATA text: " + rr.out);
    CHECK(!fs::exists(absent, ec), "stats must not create the store");

    rr = run_argv({g_cyber, "memory", "query", "rust", "--store", absent.string()});
    CHECK(rr.rc == 3, "query rc=" + std::to_string(rr.rc));
    // A path that does not exist is typed absence, not a generic open failure:
    // the reason names the missing database, not the path that failed to open.
    CHECK(rr.out == "NODATA:db-absent\n", "query NODATA text: " + rr.out);
    ec.clear();
    CHECK(!fs::exists(absent, ec), "query must not create the store");

    // A store that opens but has no records table is a typed absence too.
    const fs::path empty = g_scratch / "empty.db";
    sqlite3* edb = open_db(empty, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
    sql_exec(edb, "CREATE TABLE unrelated(x INTEGER);");
    ::sqlite3_close(edb);
    rr = run_argv({g_cyber, "memory", "stats", "--store", empty.string()});
    CHECK(rr.rc == 3, "empty stats rc=" + std::to_string(rr.rc));
    CHECK(rr.out.rfind("NODATA:", 0) == 0, "empty stats typed error: " + rr.out);
    rr = run_argv({g_cyber, "memory", "query", "rust", "--store", empty.string()});
    CHECK(rr.rc == 3, "empty query rc=" + std::to_string(rr.rc));
    CHECK(rr.out == "NODATA:records-table-missing\n", "empty query typed error: " + rr.out);
    return true;
}

struct FileSnap {
    bool                exists = false;
    uintmax_t           size   = 0;
    fs::file_time_type  mtime{};
};

FileSnap snap(const fs::path& p) {
    FileSnap s;
    std::error_code ec;
    s.exists = fs::exists(p, ec);
    if (s.exists) {
        s.size  = fs::file_size(p, ec);
        s.mtime = fs::last_write_time(p, ec);
    }
    return s;
}

bool same_snap(const FileSnap& a, const FileSnap& b) {
    return a.exists == b.exists && a.size == b.size &&
           (!a.exists || a.mtime == b.mtime);
}

std::string describe(const char* name, const FileSnap& s) {
    std::ostringstream o;
    o << name << " exists=" << s.exists << " size=" << s.size;
    if (s.exists) o << " mtime=" << s.mtime.time_since_epoch().count();
    return o.str();
}

bool test_memory_read_only_attach() {
    const fs::path wal = fs::path(g_mem_db.string() + "-wal");
    const fs::path shm = fs::path(g_mem_db.string() + "-shm");
    const std::string db_before = read_file(g_mem_db);
    const FileSnap db0 = snap(g_mem_db), wal0 = snap(wal), shm0 = snap(shm);
    CHECK(wal0.exists && shm0.exists, "the live writer must keep -wal/-shm present");

    const RunResult q =
        run_argv({g_cyber, "memory", "query", "rust", "--store", g_mem_db.string()});
    CHECK(q.rc == 0, "query rc=" + std::to_string(q.rc));
    const RunResult s = run_argv({g_cyber, "memory", "stats", "--store", g_mem_db.string()});
    CHECK(s.rc == 0, "stats rc=" + std::to_string(s.rc));

    const FileSnap db1 = snap(g_mem_db), wal1 = snap(wal), shm1 = snap(shm);
    CHECK(same_snap(db0, db1),
          "the store file changed under a read-only attach: " + describe("before", db0) +
              " / " + describe("after", db1));
    CHECK(same_snap(wal0, wal1),
          "-wal size/mtime changed under a read-only attach: " + describe("before", wal0) +
              " / " + describe("after", wal1));
    /* -shm is SQLite's shared WAL index: a reader takes read-mark locks in it,
     * so its mtime (and a few lock bytes) change on any attach even though no
     * store data is written.  Only its size is asserted; the measured mtime is
     * reported.  The store and the WAL log above are strictly untouched. */
    CHECK(shm0.exists == shm1.exists && shm0.size == shm1.size,
          "-shm size changed under a read-only attach: " + describe("before", shm0) + " / " +
              describe("after", shm1));
    CHECK(read_file(g_mem_db) == db_before, "the store bytes changed under a read-only attach");
    std::cout << "[INFO] read-only attach: " << describe("db", db1) << "; " << describe("wal", wal1)
              << "; " << describe("shm", shm1) << "\n";
    return true;
}

bool test_memory_corrupt_store() {
    // Checkpoint the holder's WAL into the main file, locate the records
    // b-tree, then corrupt a copy of exactly that page.
    sql_exec(g_wal_holder, "PRAGMA wal_checkpoint(TRUNCATE);");
    int64_t rootpage = 0;
    int64_t page_size = 0;
    {
        const SqlRows rp =
            sql_rows(g_wal_holder, "SELECT rootpage FROM sqlite_master WHERE name='records'");
        CHECK(rp.ok && rp.rows.size() == 1, "cannot locate the records b-tree root");
        rootpage = std::stoll(rp.rows[0][0]);
        const SqlRows ps = sql_rows(g_wal_holder, "PRAGMA page_size");
        CHECK(ps.ok && !ps.rows.empty(), "cannot read the page size");
        page_size = std::stoll(ps.rows[0][0]);
    }
    ::sqlite3_close(g_wal_holder);
    g_wal_holder = nullptr;

    const fs::path corrupt = g_scratch / "corrupt.db";
    std::string bytes = read_file(g_mem_db);
    const size_t page_off = static_cast<size_t>((rootpage - 1) * page_size);
    CHECK(bytes.size() > page_off + 32, "fixture must contain the records page");
    // Smash the b-tree page header (type byte + cell count): the page is
    // unreadable, so a query must fail typed instead of returning no rows.
    for (size_t i = 0; i < 16; ++i) bytes[page_off + i] = static_cast<char>(0xA5);
    CHECK(write_file(corrupt, bytes), "cannot write corrupted fixture");

    const RunResult s =
        run_argv({g_cyber, "memory", "stats", "--store", corrupt.string()});
    CHECK(s.rc == 3, "corrupt stats rc=" + std::to_string(s.rc));
    CHECK(s.out.rfind("NODATA:", 0) == 0, "corrupt stats must be typed: " + s.out);

    const RunResult q =
        run_argv({g_cyber, "memory", "query", "rust", "--store", corrupt.string()});
    CHECK(q.rc == 3, "corrupt query rc=" + std::to_string(q.rc));
    CHECK(q.out.rfind("NODATA:", 0) == 0, "corrupt query must be typed: " + q.out);
    std::cout << "[INFO] corrupt store: stats rc=" << s.rc << " '" << s.out << "'; query rc="
              << q.rc << " '" << q.out << "'\n";
    return true;
}

/* =====================================================================
 * rdf fixture
 * =================================================================== */

fs::path g_repo;

void build_repo() {
    fs::create_directories(g_repo / "src");
    // Calls stay inside their own file: cross-file resolution would depend on
    // the daemon's directory iteration order and make counts order-sensitive.
    if (!write_file(g_repo / "src" / "a.cpp",
                    "int alpha_fn(int x) {\n"
                    "    return x + 1;\n"
                    "}\n"
                    "int beta_fn(int x) {\n"
                    "    return alpha_fn(x) * 2;\n"
                    "}\n") ||
        !write_file(g_repo / "src" / "b.cpp",
                    "int gamma_fn(int x) {\n"
                    "    return x - 1;\n"
                    "}\n")) {
        std::cerr << "cannot write repo fixture\n";
        std::exit(2);
    }
}

/* Independent expectation: build the same KG in-process with the library's
 * own ingestor/exporter.  Node ids may differ from the daemon's, so only the
 * id-invariant counts are compared: quads (graph-scoped rows) and distinct
 * default-graph triples (what SPARQL evaluates over). */
struct ExportCounts {
    size_t quads   = 0;
    size_t triples = 0;
};

ExportCounts expected_export_counts() {
    cyber::kg::HyperKG kg;
    cyber::kg::AstIngestor ingestor;
    for (const char* rel : {"src/a.cpp", "src/b.cpp"}) {
        const std::string content = read_file(g_repo / rel);
        const cyber::kg::ParseResult parsed = ingestor.parse_file("cli_rdf", rel, content);
        kg.ingest_parse_result(parsed);
    }
    const cyber::rdf::IriMap iri;
    const auto quads = cyber::rdf::export_quads(kg, iri);
    std::set<std::tuple<std::string, std::string, std::string>> distinct;
    for (const auto& q : quads) distinct.insert(std::make_tuple(q.t.s, q.t.p, q.t.o));
    return ExportCounts{quads.size(), distinct.size()};
}

RunResult run_export() {
    return run_argv({g_cyber, "rdf", "export", "--repo", g_repo.string()});
}

/* The engine's default graph is the union of every quad's triple; the
 * N-Triples document additionally carries one inGraph membership statement per
 * quad.  Removing exactly those recovers the default graph. */
const std::string kInGraph = "<https://cyber.example/ontology/v1/inGraph>";
const std::string kValidFrom = "<https://cyber.example/ontology/v1/validFromNs>";
const std::string kValidTo   = "<https://cyber.example/ontology/v1/validToNs>";
const std::string kXsdUL     = "^^<http://www.w3.org/2001/XMLSchema#unsignedLong>";

/* Wall-clock node validity stamps differ between runs.  Canonicalize exactly
 * that literal shape so a determinism/equivalence comparison stays exact for
 * every other term. */
std::string normalize_term(const std::string& v) {
    if (v.size() > kXsdUL.size() + 2 && v.front() == '"' &&
        v.compare(v.size() - kXsdUL.size(), kXsdUL.size(), kXsdUL) == 0) {
        const size_t q = v.find('"', 1);
        if (q != std::string::npos && q < v.size() - kXsdUL.size()) {
            const std::string digits = v.substr(1, q - 1);
            if (!digits.empty() &&
                digits.find_first_not_of("0123456789") == std::string::npos) {
                return "\"<uint64>\"" + kXsdUL;
            }
        }
    }
    return v;
}

/* Sorted, deduplicated N-Triples lines with the wall-clock stamps normalized. */
std::vector<std::string> normalized_lines(const std::string& nt) {
    const cyber::rdf::ParseResult parsed = cyber::rdf::parse_ntriples(nt);
    std::vector<std::string> out;
    out.reserve(parsed.triples.size());
    for (auto t : parsed.triples) {
        if (t.p == kValidFrom || t.p == kValidTo) t.o = "\"<uint64>\"" + kXsdUL;
        out.push_back(t.s + " " + t.p + " " + t.o + " .");
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

std::vector<cyber::rdf::Triple> default_graph(const std::string& nt) {
    const cyber::rdf::ParseResult parsed = cyber::rdf::parse_ntriples(nt);
    std::set<std::tuple<std::string, std::string, std::string>> seen;
    std::vector<cyber::rdf::Triple> out;
    for (const auto& t : parsed.triples) {
        if (t.p == kInGraph) continue;
        if (seen.insert(std::make_tuple(t.s, t.p, t.o)).second) out.push_back(t);
    }
    return out;
}

/* One quad of the library's canonical JSON-LD shape
 * (cyber::rdf::canonical_json_ld): an object
 * {"@id":<s>,"predicate":<p>,"object":<o>,"@graph":<g>} whose terms are already
 * N-Triples serialized, i.e. exactly what the N-Triples export carries. */
struct JsonLdQuad {
    std::string s, p, o, g;
};

bool parse_json_ld(const std::string& doc, std::vector<JsonLdQuad>* out) {
    const auto parsed = cyber::json::parse(doc, 16);
    if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Array) return false;
    out->clear();
    for (const auto& item : parsed.value.items) {
        if (item.kind != cyber::json::Value::Kind::Object) return false;
        JsonLdQuad q;
        if (!cyber::json::read_string(item, "@id", &q.s) ||
            !cyber::json::read_string(item, "predicate", &q.p) ||
            !cyber::json::read_string(item, "object", &q.o) ||
            !cyber::json::read_string(item, "@graph", &q.g)) {
            return false;
        }
        out->push_back(std::move(q));
    }
    return true;
}

/* Wall-clock validity stamps differ between CLI invocations, so every
 * cross-run comparison goes through normalize_term. */
std::tuple<std::string, std::string, std::string> triple_key(const cyber::rdf::Triple& t) {
    return {normalize_term(t.s), normalize_term(t.p), normalize_term(t.o)};
}

std::set<std::tuple<std::string, std::string, std::string, std::string>>
json_ld_keys(const std::string& doc) {
    std::vector<JsonLdQuad> quads;
    std::set<std::tuple<std::string, std::string, std::string, std::string>> out;
    if (!parse_json_ld(doc, &quads)) return out;
    for (const auto& q : quads) {
        out.insert({normalize_term(q.s), normalize_term(q.p), normalize_term(q.o), q.g});
    }
    return out;
}

std::string unangle(std::string term) {
    if (term.size() >= 2 && term.front() == '<' && term.back() == '>') {
        return term.substr(1, term.size() - 2);
    }
    return term;
}

/* SQL oracle over a triple set: the same methodology as
 * tests/test_sparql_equivalence.cpp (the engine's default graph is the union
 * of every quad's triple). */
sqlite3* make_oracle(const fs::path& path, const std::vector<cyber::rdf::Triple>& triples) {
    std::error_code ec;
    fs::remove(path, ec);
    sqlite3* db = open_db(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
    sql_exec(db, cyber::rdf::sparql_quad_ddl());
    sql_exec(db, "BEGIN;");
    sqlite3_stmt* st = nullptr;
    if (::sqlite3_prepare_v2(db, "INSERT INTO quad(s,p,o,g) VALUES(?1,?2,?3,?4)", -1, &st,
                            nullptr) != SQLITE_OK) {
        std::cerr << "oracle prepare failed\n";
        std::exit(2);
    }
    for (const auto& t : triples) {
        ::sqlite3_bind_text(st, 1, t.s.c_str(), -1, SQLITE_TRANSIENT);
        ::sqlite3_bind_text(st, 2, t.p.c_str(), -1, SQLITE_TRANSIENT);
        ::sqlite3_bind_text(st, 3, t.o.c_str(), -1, SQLITE_TRANSIENT);
        ::sqlite3_bind_text(st, 4, "urn:test:default-graph", -1, SQLITE_TRANSIENT);
        ::sqlite3_step(st);
        ::sqlite3_reset(st);
    }
    ::sqlite3_finalize(st);
    sql_exec(db, "COMMIT;");
    return db;
}

bool test_rdf_export_nt() {
    const RunResult rr = run_export();
    CHECK(rr.rc == 0, "rc=" + std::to_string(rr.rc) + " stderr=" + rr.err);
    CHECK(!rr.out.empty(), "export must not be silently empty");

    const cyber::rdf::ParseResult parsed = cyber::rdf::parse_ntriples(rr.out);
    CHECK(parsed.ok && parsed.dropped == 0, "export must be parseable N-Triples");
    CHECK(parsed.quarantined_predicates.empty(), "no unknown predicates in our own export");

    const auto graph = default_graph(rr.out);
    const ExportCounts counts = expected_export_counts();
    CHECK(graph.size() == counts.triples,
          "default-graph triples " + std::to_string(graph.size()) + " != in-process exporter " +
              std::to_string(counts.triples));

    // Non-vacuous, fixture-anchored assertions.
    const std::string rdf_type = "<http://www.w3.org/1999/02/22-rdf-syntax-ns#type>";
    const std::string o_node = "<https://cyber.example/ontology/v1/Node>";
    bool node_decl = false, fixture_name = false, defines_edge = false;
    for (const auto& t : graph) {
        if (t.p == rdf_type && t.o == o_node) node_decl = true;
        if (t.o.find("alpha_fn") != std::string::npos) fixture_name = true;
        if (t.p.find("/relation/") != std::string::npos) defines_edge = true;
    }
    CHECK(node_decl, "every ingested node is declared rdf:type cyber:Node");
    CHECK(fixture_name, "the fixture's alpha_fn symbol must appear in the export");
    CHECK(defines_edge, "the file->symbol edge must be projected as a relation");

    // Stable modulo the wall-clock validity stamps: a second run is identical.
    const RunResult again = run_export();
    CHECK(again.rc == 0, "second export rc=" + std::to_string(again.rc));
    CHECK(normalized_lines(again.out) == normalized_lines(rr.out),
          "two exports of the same repo must be identical (modulo validity stamps)");
    return true;
}

bool test_rdf_export_out_json() {
    const fs::path out = g_scratch / "export.nt";
    const RunResult rr =
        run_argv({g_cyber, "rdf", "export", "--repo", g_repo.string(), "--out", out.string(),
                  "--json"});
    CHECK(rr.rc == 0, "rc=" + std::to_string(rr.rc) + " stderr=" + rr.err);
    const auto parsed = cyber::json::parse(rr.out, 8);
    CHECK(parsed.ok, "export --json must be strict JSON: " + rr.out);
    size_t quads = 0, bytes = 0;
    std::string out_field;
    CHECK(cyber::json::read_size(parsed.value, "quads", &quads), "quads field");
    CHECK(cyber::json::read_size(parsed.value, "bytes", &bytes), "bytes field");
    CHECK(cyber::json::read_string(parsed.value, "out", &out_field), "out field");
    CHECK(out_field == out.string(), "out echoes the path");
    const std::string doc = read_file(out);
    CHECK(bytes == doc.size(), "bytes must be the exact document size");
    CHECK(quads == expected_export_counts().quads,
          "quads summary must match the in-process exporter");
    CHECK(normalized_lines(doc) == normalized_lines(run_export().out),
          "--out document must equal the stdout export (modulo validity stamps)");

    const RunResult plain =
        run_argv({g_cyber, "rdf", "export", "--repo", g_repo.string(), "--out", out.string()});
    CHECK(plain.rc == 0, "plain --out rc=" + std::to_string(plain.rc));
    CHECK(plain.out == "rdf_export quads=" + std::to_string(quads) +
                           " bytes=" + std::to_string(bytes) + " out=" + out.string() + "\n",
          "rdf_export summary: " + plain.out);
    return true;
}

bool test_rdf_export_typed_failures() {
    // --repo must be a directory: a regular file is a typed NODATA, rc 3.
    const fs::path file = g_scratch / "not_a_dir";
    CHECK(write_file(file, "x"), "write not_a_dir");
    RunResult rr = run_argv({g_cyber, "rdf", "export", "--repo", file.string()});
    CHECK(rr.rc == 3, "file repo rc=" + std::to_string(rr.rc));
    CHECK(rr.err == "rdf: NODATA:repo-not-a-directory:" + file.string() + "\n",
          "typed repo error: " + rr.err);
    CHECK(rr.out.empty(), "a refused export prints nothing on stdout");

    // --json without --out is refused (stdout stays N-Triples).
    rr = run_argv({g_cyber, "rdf", "export", "--repo", g_repo.string(), "--json"});
    CHECK(rr.rc == 1, "--json without --out rc=" + std::to_string(rr.rc));
    CHECK(rr.err.find("--json for export requires --out") != std::string::npos,
          "json-without-out error: " + rr.err);
    return true;
}

struct QueryPair {
    std::string name;
    std::string sparql;
    std::string sql;
    size_t      expected = 0;
    bool        ordered  = false;
};

/* Query pairs are derived from the exported graph, so the fixture does not
 * have to hard-code the relation vocabulary: the same methodology as
 * tests/test_sparql_equivalence.cpp with the predicate chosen from the data. */
std::vector<QueryPair> make_query_pairs(const std::vector<cyber::rdf::Triple>& g) {
    std::vector<QueryPair> pairs;
    pairs.push_back({"full_scan", "SELECT ?s ?p ?o WHERE { ?s ?p ?o }",
                     "SELECT s,p,o FROM quad", g.size(), false});

    std::map<std::string, size_t> pred_count;
    for (const auto& t : g) ++pred_count[t.p];
    std::string p0;
    size_t best = 0;
    for (const auto& [p, n] : pred_count) {
        if (n > best) { best = n; p0 = p; }
    }
    pairs.push_back({"predicate", "SELECT ?s ?o WHERE { ?s " + p0 + " ?o }",
                     "SELECT s,o FROM quad WHERE p='" + p0 + "'", best, false});

    bool have_join = false;
    cyber::rdf::Triple ja, jb;
    for (const auto& x : g) {
        for (const auto& y : g) {
            if (x.o == y.s) { ja = x; jb = y; have_join = true; break; }
        }
        if (have_join) break;
    }
    if (have_join) {
        size_t rows = 0;
        for (const auto& x : g) {
            for (const auto& y : g) {
                if (x.p == ja.p && y.p == jb.p && x.o == y.s) ++rows;
            }
        }
        pairs.push_back({"two_hop_join",
                         "SELECT ?a ?c WHERE { ?a " + ja.p + " ?b . ?b " + jb.p + " ?c }",
                         "SELECT x.s, y.o FROM quad x JOIN quad y ON y.s = x.o WHERE x.p='" +
                             ja.p + "' AND y.p='" + jb.p + "'",
                         rows, false});
    }

    // OPTIONAL: left solutions keep their multiplicity, so the oracle is a
    // left join over the left pattern (not over DISTINCT subjects).
    std::string p1;
    for (const auto& [p, n] : pred_count) {
        (void)n;
        if (p != p0) { p1 = p; break; }
    }
    if (p1.empty()) p1 = p0;
    size_t opt_rows = 0;
    for (const auto& l : g) {
        if (l.p != p0) continue;
        size_t right = 0;
        for (const auto& r : g) {
            if (r.p == p1 && r.s == l.s) ++right;
        }
        opt_rows += std::max<size_t>(1, right);
    }
    pairs.push_back({"optional",
                     "SELECT ?s ?x WHERE { ?s " + p0 + " ?o OPTIONAL { ?s " + p1 + " ?x } }",
                     "SELECT l.s, r.o FROM (SELECT s,o FROM quad WHERE p='" + p0 +
                         "') l LEFT JOIN (SELECT s,o FROM quad WHERE p='" + p1 +
                         "') r ON r.s = l.s",
                     opt_rows, false});

    pairs.push_back({"order_by_limit",
                     "SELECT ?s ?p ?o WHERE { ?s ?p ?o } ORDER BY ?s ?p ?o LIMIT 4",
                     "SELECT s,p,o FROM quad ORDER BY s,p,o LIMIT 4",
                     std::min<size_t>(4, g.size()), true});
    return pairs;
}

/* Parses the CLI's `vars ...`, ` ?v=term ...`, `rows=N` block. */
bool parse_query_output(const std::string& out, std::vector<std::string>* vars,
                        std::vector<std::vector<std::string>>* rows, size_t* reported) {
    std::istringstream in(out);
    std::string line;
    if (!std::getline(in, line) || line.rfind("vars", 0) != 0) return false;
    vars->clear();
    {
        std::istringstream ls(line);
        std::string tok;
        ls >> tok;
        while (ls >> tok) {
            if (!tok.empty() && tok[0] == '?') tok.erase(0, 1);
            vars->push_back(tok);
        }
    }
    rows->clear();
    while (std::getline(in, line)) {
        if (line.rfind("rows=", 0) == 0) {
            *reported = static_cast<size_t>(std::stoull(line.substr(5)));
            return true;
        }
        if (line.empty() || line[0] != ' ') return false;
        std::vector<std::string> vals;
        size_t pos = 0;
        for (size_t i = 0; i < vars->size(); ++i) {
            const std::string marker = " ?" + (*vars)[i] + "=";
            if (line.compare(pos, marker.size(), marker) != 0) return false;
            const size_t vstart = pos + marker.size();
            size_t vend = line.size();
            if (i + 1 < vars->size()) {
                const std::string next = " ?" + (*vars)[i + 1] + "=";
                const size_t at = line.find(next, vstart);
                if (at == std::string::npos) return false;
                vend = at;
            }
            vals.push_back(line.substr(vstart, vend - vstart));
            pos = vend;
        }
        rows->push_back(std::move(vals));
    }
    return false;
}

bool check_query_pair(const QueryPair& qp, sqlite3* oracle) {
    const RunResult rr =
        run_argv({g_cyber, "rdf", "query", "--repo", g_repo.string(), "--query", qp.sparql});
    CHECK(rr.rc == 0, qp.name + ": rc=" + std::to_string(rr.rc) + " stderr=" + rr.err);

    std::vector<std::string> vars;
    std::vector<std::vector<std::string>> rows;
    size_t reported = 0;
    CHECK(parse_query_output(rr.out, &vars, &rows, &reported), qp.name + ": bad output " + rr.out);
    CHECK(!vars.empty(), qp.name + ": no projected variables");
    CHECK(rows.size() == reported, qp.name + ": rows=N disagrees with the printed rows");
    CHECK(rows.size() == qp.expected,
          qp.name + ": rows=" + std::to_string(rows.size()) + " expected=" +
              std::to_string(qp.expected));

    const SqlRows orows = sql_rows(oracle, qp.sql);
    CHECK(orows.ok, qp.name + ": oracle failed: " + orows.error);
    CHECK(orows.rows.size() == qp.expected,
          qp.name + ": oracle rows=" + std::to_string(orows.rows.size()));

    auto a = rows;
    auto b = orows.rows;
    auto normalize = [](std::vector<std::vector<std::string>>& rs) {
        for (auto& row : rs) {
            for (auto& cell : row) cell = normalize_term(cell);
        }
    };
    normalize(a);
    normalize(b);
    if (!qp.ordered) {
        std::sort(a.begin(), a.end());
        std::sort(b.begin(), b.end());
    }
    CHECK(a == b, qp.name + ": SPARQL rows differ from the SQL oracle");

    std::cout << "[INFO] pair " << qp.name << ": cli=" << rows.size()
              << " oracle=" << orows.rows.size() << " ordered="
              << (qp.ordered ? "yes" : "no") << "\n";
    return true;
}

bool test_rdf_query_equivalence() {
    const RunResult exp = run_export();
    CHECK(exp.rc == 0, "export rc=" + std::to_string(exp.rc));
    const auto graph = default_graph(exp.out);
    CHECK(!graph.empty(), "fixture graph must not be empty");

    const fs::path oracle_path = g_scratch / "oracle.db";
    std::error_code ec;
    fs::remove(oracle_path, ec);
    sqlite3* oracle = open_db(oracle_path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
    sql_exec(oracle, cyber::rdf::sparql_quad_ddl());
    sql_exec(oracle, "BEGIN;");
    for (const auto& t : graph) {
        sqlite3_stmt* st = nullptr;
        if (::sqlite3_prepare_v2(oracle, "INSERT INTO quad(s,p,o,g) VALUES(?1,?2,?3,?4)", -1, &st,
                                nullptr) != SQLITE_OK) {
            std::cerr << "oracle prepare failed\n";
            std::exit(2);
        }
        ::sqlite3_bind_text(st, 1, t.s.c_str(), -1, SQLITE_TRANSIENT);
        ::sqlite3_bind_text(st, 2, t.p.c_str(), -1, SQLITE_TRANSIENT);
        ::sqlite3_bind_text(st, 3, t.o.c_str(), -1, SQLITE_TRANSIENT);
        ::sqlite3_bind_text(st, 4, "urn:test:default-graph", -1, SQLITE_TRANSIENT);
        ::sqlite3_step(st);
        ::sqlite3_finalize(st);
    }
    sql_exec(oracle, "COMMIT;");

    const std::vector<QueryPair> pairs = make_query_pairs(graph);
    CHECK(pairs.size() >= 3, "need at least three query pairs");
    bool ok = true;
    for (const auto& qp : pairs) {
        if (!check_query_pair(qp, oracle)) ok = false;
    }
    ::sqlite3_close(oracle);
    return ok;
}

bool test_rdf_query_json() {
    const RunResult rr = run_argv({g_cyber, "rdf", "query", "--repo", g_repo.string(), "--query",
                                   "SELECT ?s ?p ?o WHERE { ?s ?p ?o }", "--json"});
    CHECK(rr.rc == 0, "rc=" + std::to_string(rr.rc) + " stderr=" + rr.err);
    const auto parsed = cyber::json::parse(rr.out, 16);
    CHECK(parsed.ok, "query --json must be strict JSON: " + rr.out);
    std::vector<std::string> vars;
    CHECK(cyber::json::read_strings(parsed.value, "variables", &vars), "variables field");
    CHECK(vars.size() == 3 && vars[0] == "s" && vars[1] == "p" && vars[2] == "o",
          "projected variables");
    size_t rows = 0;
    CHECK(cyber::json::read_size(parsed.value, "rows", &rows), "rows field");
    const cyber::json::Value* bindings = parsed.value.find("bindings");
    CHECK(bindings != nullptr && bindings->kind == cyber::json::Value::Kind::Array,
          "bindings array");
    CHECK(bindings->items.size() == rows, "bindings length equals rows");
    CHECK(rows == default_graph(run_export().out).size(), "rows equals the default-graph size");
    return true;
}

bool test_rdf_query_typed_errors() {
    // Malformed SPARQL: typed parse error, rc 3, no stdout success.
    RunResult rr = run_argv({g_cyber, "rdf", "query", "--repo", g_repo.string(), "--query",
                             "SELECT ?x WHERE { ?x ?p"});
    CHECK(rr.rc == 3, "malformed rc=" + std::to_string(rr.rc));
    CHECK(rr.err.rfind("rdf: NODATA:sparql-parse:", 0) == 0,
          "malformed typed error: " + rr.err);
    CHECK(rr.out.empty(), "malformed query must not print a result");

    // PREFIX is part of the supported subset: a declared prefix expands to the
    // same IRI as the full form, so both queries return the same rows.
    const auto graph = default_graph(run_export().out);
    CHECK(!graph.empty(), "PREFIX fixture graph must not be empty");
    std::string pred, prefix, local;
    for (const auto& t : graph) {
        if (t.p.size() < 3 || t.p.front() != '<' || t.p.back() != '>') continue;
        const std::string iri = t.p.substr(1, t.p.size() - 2);
        const size_t cut = iri.find_last_of("/#");
        if (cut == std::string::npos || cut + 1 >= iri.size()) continue;
        const std::string loc = iri.substr(cut + 1);
        const char c0 = loc[0];
        bool ok = (c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_';
        for (char c : loc) {
            ok = ok && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' ||
                        c == '%' || c == '~');
        }
        if (!ok || loc.back() == '.') continue;
        pred   = t.p;
        prefix = iri.substr(0, cut + 1);
        local  = loc;
        break;
    }
    CHECK(!prefix.empty(), "need a splittable predicate IRI for the PREFIX case");

    auto rows_of = [&](const std::string& query, std::vector<std::vector<std::string>>& rows,
                      const std::string& what) {
        const RunResult r =
            run_argv({g_cyber, "rdf", "query", "--repo", g_repo.string(), "--query", query});
        if (r.rc != 0) {
            std::cerr << "[FAIL] " << __func__ << " -> " << what << ": rc=" << r.rc
                      << " stderr=" << r.err << "\n";
            return false;
        }
        std::vector<std::string> vars;
        size_t reported = 0;
        if (!parse_query_output(r.out, &vars, &rows, &reported) || reported != rows.size()) {
            std::cerr << "[FAIL] " << __func__ << " -> " << what << ": bad output " << r.out
                      << "\n";
            return false;
        }
        return true;
    };
    std::vector<std::vector<std::string>> full_rows, prefix_rows;
    CHECK(rows_of("SELECT ?s ?o WHERE { ?s " + pred + " ?o }", full_rows, "full-IRI form"),
          "full-IRI query must succeed");
    CHECK(rows_of("PREFIX ex: <" + prefix + "> SELECT ?s ?o WHERE { ?s ex:" + local + " ?o }",
                  prefix_rows, "PREFIX form"),
          "PREFIX query must succeed");
    CHECK(!full_rows.empty(), "the full-IRI form must return rows");
    CHECK(full_rows == prefix_rows, "PREFIX rows must equal the full-IRI rows");

    // Undeclared prefix: a typed parse error naming the label, never an empty
    // result.
    rr = run_argv({g_cyber, "rdf", "query", "--repo", g_repo.string(), "--query",
                   "SELECT ?x WHERE { ?x ex:p ?y }"});
    CHECK(rr.rc == 3, "unknown-prefix rc=" + std::to_string(rr.rc));
    CHECK(rr.err == "rdf: NODATA:sparql-parse:unknown-prefix:ex\n",
          "unknown-prefix typed error: " + rr.err);
    CHECK(rr.out.empty(), "refused query must not print a result");

    // BASE stays outside the subset: a typed refusal.
    rr = run_argv({g_cyber, "rdf", "query", "--repo", g_repo.string(), "--query",
                   "BASE <urn:base:> SELECT ?x WHERE { ?x ?p ?y }"});
    CHECK(rr.rc == 3, "base rc=" + std::to_string(rr.rc));
    CHECK(rr.err == "rdf: NODATA:sparql-unsupported:base\n", "base typed error: " + rr.err);
    CHECK(rr.out.empty(), "refused BASE query must not print a result");

    // Missing --query is a usage error, not an empty success.
    rr = run_argv({g_cyber, "rdf", "query", "--repo", g_repo.string()});
    CHECK(rr.rc == 1, "no-query rc=" + std::to_string(rr.rc));
    return true;
}

bool test_rdf_negative_typo() {
    const auto graph = default_graph(run_export().out);
    std::map<std::string, size_t> pred_count;
    for (const auto& t : graph) ++pred_count[t.p];
    std::string real;
    size_t best = 0;
    for (const auto& [p, n] : pred_count) {
        if (n > best) { best = n; real = p; }
    }
    CHECK(!real.empty(), "need a predicate for the typo control");
    // Still a well-formed IRI, just not the one in the graph.
    const std::string typo = real.substr(0, real.size() - 1) + "zzz>";

    const RunResult rr = run_argv({g_cyber, "rdf", "query", "--repo", g_repo.string(),
                                   "--query", "SELECT ?s WHERE { ?s " + typo + " ?o }"});
    CHECK(rr.rc == 0, "typo rc=" + std::to_string(rr.rc) + " stderr=" + rr.err);
    std::vector<std::string> vars;
    std::vector<std::vector<std::string>> rows;
    size_t reported = 1;
    CHECK(parse_query_output(rr.out, &vars, &rows, &reported), "typo output parses");
    CHECK(rows.empty() && reported == 0, "typo'd predicate must return no rows");

    // Sensitivity: the real predicate returns the oracle's rows.
    const RunResult real_rr = run_argv({g_cyber, "rdf", "query", "--repo", g_repo.string(),
                                        "--query", "SELECT ?s WHERE { ?s " + real + " ?o }"});
    CHECK(real_rr.rc == 0, "real predicate rc=" + std::to_string(real_rr.rc));
    CHECK(parse_query_output(real_rr.out, &vars, &rows, &reported), "real output parses");
    CHECK(rows.size() == best && best > 0, "the real predicate must return rows");
    return true;
}

bool test_rdf_corrupt_journal() {
    // A full export first, so the journal exists and holds a record.
    const RunResult first = run_export();
    CHECK(first.rc == 0, "initial export rc=" + std::to_string(first.rc));

    // Negative control per format: a corrupt lattice journal (the durable RDF
    // store) must fail typed, never print an empty-success export.
    for (const char* fmt : {"nt", "jsonld"}) {
        const std::string format(fmt);
        const fs::path copy = g_scratch / ("repo_corrupt_" + format);
        std::error_code ec;
        fs::remove_all(copy, ec);
        fs::copy(g_repo, copy, fs::copy_options::recursive, ec);
        CHECK(!ec, format + ": copy fixture repo: " + ec.message());

        // Second record: modify a source file and export the copy again.
        CHECK(write_file(copy / "src" / "a.cpp",
                         "int helper_fn(int x) {\n    return x + 2;\n}\n"),
              format + ": rewrite a.cpp");
        const RunResult second = run_argv({g_cyber, "rdf", "export", "--repo", copy.string()});
        CHECK(second.rc == 0, format + ": second export rc=" + std::to_string(second.rc));

        const fs::path journal = copy / ".cyber" / "lattice_journal.log";
        std::string bytes = read_file(journal);
        CHECK(bytes.size() > 16, format + ": journal must exist after exports");
        // Garbage over the first record header: a valid record later in the
        // file makes this a typed RED (corrupt middle), never a silent replay.
        bytes[0] = 'X';
        bytes[1] = 'X';
        bytes[2] = 'X';
        bytes[3] = 'X';
        CHECK(write_file(journal, bytes), format + ": corrupt journal");

        const RunResult rr =
            run_argv({g_cyber, "rdf", "export", "--repo", copy.string(), "--format", format});
        CHECK(rr.rc == 3, format + " corrupt journal rc=" + std::to_string(rr.rc));
        CHECK(rr.err == "rdf: NODATA:live-kg-start-failed\n",
              format + ": corrupt journal must be typed, got: " + rr.err);
        CHECK(rr.out.empty(), format + ": a failed start must never print an empty-success export");

        // The rejection archived the intact journal and checkpointed the
        // validated prefix: the next start is bounded and ingests normally.
        const RunResult after =
            run_argv({g_cyber, "rdf", "export", "--repo", copy.string(), "--format", format});
        CHECK(after.rc == 0,
              format + ": export after recovery rc=" + std::to_string(after.rc));
        CHECK(!after.out.empty(), format + ": recovery exported an empty document");
    }
    return true;
}

/* =====================================================================
 * rdf --format nt|jsonld
 * =================================================================== */

bool test_rdf_export_jsonld_matches_nt() {
    const RunResult nt = run_export();
    CHECK(nt.rc == 0, "nt rc=" + std::to_string(nt.rc) + " stderr=" + nt.err);

    const RunResult jl = run_argv(
        {g_cyber, "rdf", "export", "--repo", g_repo.string(), "--format", "jsonld"});
    CHECK(jl.rc == 0, "jsonld rc=" + std::to_string(jl.rc) + " stderr=" + jl.err);
    CHECK(!jl.out.empty(), "jsonld export must not be silently empty");
    CHECK(jl.out != nt.out, "jsonld must not be the nt document");

    std::vector<JsonLdQuad> quads;
    CHECK(parse_json_ld(jl.out, &quads),
          "jsonld must be strict JSON in the canonical @id/predicate/object/@graph shape");
    CHECK(!quads.empty(), "jsonld must carry quads");

    // Same default-graph triple set as the N-Triples export.
    std::set<std::tuple<std::string, std::string, std::string>> nt_triples, jl_triples;
    for (const auto& t : default_graph(nt.out)) nt_triples.insert(triple_key(t));
    std::vector<cyber::rdf::Triple> jl_graph;
    for (const auto& q : quads) {
        const cyber::rdf::Triple t{q.s, q.p, q.o};
        if (jl_triples.insert(triple_key(t)).second) jl_graph.push_back(t);
    }
    CHECK(nt_triples == jl_triples, "jsonld and nt must denote the same default-graph triples");

    // Same named-graph membership (N-Triples spells it <g> inGraph <s>).
    std::set<std::pair<std::string, std::string>> nt_graphs, jl_graphs;
    for (const auto& t : cyber::rdf::parse_ntriples(nt.out).triples) {
        if (t.p == kInGraph) nt_graphs.insert({unangle(t.s), t.o});
    }
    for (const auto& q : quads) jl_graphs.insert({q.g, q.s});
    CHECK(nt_graphs == jl_graphs, "jsonld @graph must equal the nt inGraph membership");

    // Typed literals survive the jsonld serialization (the fixture exports
    // xsd:unsignedLong stamps and xsd:unsignedByte confidence).
    bool typed = false;
    for (const auto& q : quads) {
        if (q.o.find("^^<http://www.w3.org/2001/XMLSchema#") != std::string::npos) typed = true;
    }
    CHECK(typed, "typed literals must survive jsonld");

    // Round-trip compare through the SPARQL/SQL oracle: the CLI engine reads
    // the KG (N-Triples projection) while the oracle is the JSON-LD triple set
    // loaded into SQLite.  Agreement means both formats denote one graph.
    sqlite3* oracle = make_oracle(g_scratch / "oracle_jsonld.db", jl_graph);
    const QueryPair full_scan{"jsonld_full_scan", "SELECT ?s ?p ?o WHERE { ?s ?p ?o }",
                              "SELECT s,p,o FROM quad", jl_graph.size(), false};
    const bool ok = check_query_pair(full_scan, oracle);
    ::sqlite3_close(oracle);
    return ok;
}

bool test_rdf_export_format_out_summary() {
    // Default is nt: no flag == explicit --format nt.
    const RunResult def = run_export();
    const RunResult explicit_nt =
        run_argv({g_cyber, "rdf", "export", "--repo", g_repo.string(), "--format", "nt"});
    CHECK(def.rc == 0 && explicit_nt.rc == 0,
          "default/explicit nt rc=" + std::to_string(def.rc) + "/" +
              std::to_string(explicit_nt.rc));
    CHECK(normalized_lines(def.out) == normalized_lines(explicit_nt.out),
          "the default export format must be nt");

    const fs::path out = g_scratch / "export.jsonld";
    const RunResult text = run_argv({g_cyber, "rdf", "export", "--repo", g_repo.string(),
                                     "--format", "jsonld", "--out", out.string()});
    CHECK(text.rc == 0, "text rc=" + std::to_string(text.rc) + " stderr=" + text.err);
    const std::string doc = read_file(out);
    std::vector<JsonLdQuad> quads;
    CHECK(parse_json_ld(doc, &quads), "--out document must be canonical JSON-LD");
    CHECK(text.out == "rdf_export quads=" + std::to_string(quads.size()) + " bytes=" +
                          std::to_string(doc.size()) + " out=" + out.string() + "\n",
          "rdf_export summary: " + text.out);

    const RunResult json = run_argv({g_cyber, "rdf", "export", "--repo", g_repo.string(),
                                     "--format", "jsonld", "--out", out.string(), "--json"});
    CHECK(json.rc == 0, "json rc=" + std::to_string(json.rc) + " stderr=" + json.err);
    const auto parsed = cyber::json::parse(json.out, 8);
    CHECK(parsed.ok, "export --json must be strict JSON: " + json.out);
    size_t jq = 0, bytes = 0;
    std::string out_field;
    CHECK(cyber::json::read_size(parsed.value, "quads", &jq), "quads field");
    CHECK(cyber::json::read_size(parsed.value, "bytes", &bytes), "bytes field");
    CHECK(cyber::json::read_string(parsed.value, "out", &out_field), "out field");
    CHECK(out_field == out.string(), "out echoes the path");
    const std::string json_doc = read_file(out);
    std::vector<JsonLdQuad> json_quads;
    CHECK(parse_json_ld(json_doc, &json_quads), "the --json run also wrote JSON-LD");
    CHECK(jq == json_quads.size(), "quads summary must equal the JSON-LD item count");
    CHECK(bytes == json_doc.size(), "bytes must be the exact document size");
    CHECK(jq == quads.size(), "text and --json summaries must agree on quads");

    // stdout without --out prints the chosen format, and the same document.
    const RunResult stdout_jl = run_argv(
        {g_cyber, "rdf", "export", "--repo", g_repo.string(), "--format", "jsonld"});
    CHECK(stdout_jl.rc == 0, "stdout jsonld rc=" + std::to_string(stdout_jl.rc));
    std::vector<JsonLdQuad> stdout_quads;
    CHECK(parse_json_ld(stdout_jl.out, &stdout_quads),
          "stdout must be JSON-LD when --format jsonld is chosen");
    CHECK(json_ld_keys(stdout_jl.out) == json_ld_keys(doc),
          "stdout and --out must carry the same JSON-LD quads");
    return true;
}

bool test_rdf_export_format_invalid() {
    RunResult rr = run_argv(
        {g_cyber, "rdf", "export", "--repo", g_repo.string(), "--format", "turtle"});
    CHECK(rr.rc == 1, "unknown format rc=" + std::to_string(rr.rc));
    CHECK(rr.out.empty(), "an unknown format must print nothing on stdout");
    CHECK(rr.err.find("nt") != std::string::npos &&
              rr.err.find("jsonld") != std::string::npos,
          "the usage error must name the allowed values: " + rr.err);

    rr = run_argv({g_cyber, "rdf", "export", "--repo", g_repo.string(), "--format"});
    CHECK(rr.rc == 1, "missing format value rc=" + std::to_string(rr.rc));
    CHECK(rr.err.find("nt") != std::string::npos &&
              rr.err.find("jsonld") != std::string::npos,
          "the missing-value error must name the allowed values: " + rr.err);

    // --format is an export flag; silently ignoring it for query would lie.
    rr = run_argv({g_cyber, "rdf", "query", "--repo", g_repo.string(), "--format", "nt",
                   "--query", "SELECT ?s WHERE { ?s ?p ?o }"});
    CHECK(rr.rc == 1, "query --format rc=" + std::to_string(rr.rc));
    CHECK(rr.out.empty(), "query --format must not run the query");
    return true;
}

/* The CLI's jsonld path is exactly canonical_json_ld and its nt path is exactly
 * to_ntriples, so a synthetic quad set is a faithful fixture for terms the KG
 * projection never mints: a unicode IRI and a typed literal with an escaped
 * quote.  Both serializations must parse back to the same term. */
bool test_rdf_format_unicode_typed_literal() {
    const std::string s = "<urn:cyber:symbol:ünïcode-λ>";
    const std::string p = "<https://cyber.example/ontology/v1/name>";
    const std::string o =
        "\"café \\\"quoted\\\" λ\"^^<http://www.w3.org/2001/XMLSchema#string>";
    const std::string g = "urn:cyber:graph:plane:kg_unicode";
    std::vector<cyber::rdf::Quad> quads;
    quads.push_back({{s, p, o}, g});

    const std::string nt = cyber::rdf::to_ntriples(quads);
    const cyber::rdf::ParseResult parsed = cyber::rdf::parse_ntriples(nt);
    CHECK(parsed.ok && parsed.dropped == 0, "unicode/typed nt must parse: " + nt);
    bool nt_hit = false;
    for (const auto& t : parsed.triples) {
        if (t.s == s && t.p == p && t.o == o) nt_hit = true;
    }
    CHECK(nt_hit, "unicode IRI + typed literal must survive N-Triples: " + nt);

    const std::string jl = cyber::rdf::canonical_json_ld(quads);
    std::vector<JsonLdQuad> jquads;
    CHECK(parse_json_ld(jl, &jquads), "unicode/typed jsonld must be strict JSON: " + jl);
    CHECK(jquads.size() == 1, "one quad in, one quad out");
    CHECK(jquads[0].s == s && jquads[0].p == p && jquads[0].o == o && jquads[0].g == g,
          "unicode IRI + typed literal must survive JSON-LD: " + jl);
    return true;
}

} // namespace

int main() {
    /* A test binary can outlive a Value layout change: json_lite.hpp is
     * inline code in this TU while the parser lives in libcyber_harness.so.
     * A Value crossing that mismatch corrupts memory and crashes inside
     * Value::~Value().  The digest is exchanged as a plain size_t, so report a
     * typed failure instead of dereferencing garbage. */
    if (cyber::json::cyber_json_value_layout_digest() != cyber::json::value_layout_digest()) {
        std::cerr << "test_cli_memory_rdf: NODATA:json-value-abi-mismatch header="
                  << cyber::json::value_layout_digest() << " library="
                  << cyber::json::cyber_json_value_layout_digest()
                  << " (rebuild this test against the current json_lite.hpp)\n";
        return 2;
    }
    g_cyber = resolve_cyber_bin();
    if (g_cyber.empty()) {
        std::cerr << "test_cli_memory_rdf: "
                  << (g_cyber_nodata.empty() ? "NODATA:binary-missing:cyber" : g_cyber_nodata)
                  << "\n";
        return 2;
    }
    const char* tmp = std::getenv("TMPDIR");
    const fs::path base =
        (tmp != nullptr && tmp[0] != '\0') ? fs::path(tmp) / "cmr" : fs::path("/tmp/opencode/cmr");
    g_scratch = base / ("test_cli_memory_rdf_" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(g_scratch, ec);
    fs::create_directories(g_scratch);
    g_mem_db = g_scratch / "project_memory.db";
    g_repo   = g_scratch / "repo";

    std::cout << "[INFO] cyber binary: " << g_cyber << "\n"
              << "[INFO] scratch: " << g_scratch << "\n";

    build_memory_fixture();
    build_repo();

    record("memory_stats_text", test_memory_stats_text());
    record("memory_stats_json", test_memory_stats_json());
    record("memory_query_text", test_memory_query_text());
    record("memory_query_json", test_memory_query_json());
    record("memory_query_structured", test_memory_query_structured());
    record("memory_invalid_limit", test_memory_invalid_limit());
    record("memory_absent_store", test_memory_absent_store());
    record("memory_read_only_attach", test_memory_read_only_attach());
    record("memory_corrupt_store", test_memory_corrupt_store());

    record("rdf_export_nt", test_rdf_export_nt());
    record("rdf_export_out_json", test_rdf_export_out_json());
    record("rdf_export_typed_failures", test_rdf_export_typed_failures());
    record("rdf_export_jsonld_matches_nt", test_rdf_export_jsonld_matches_nt());
    record("rdf_export_format_out_summary", test_rdf_export_format_out_summary());
    record("rdf_export_format_invalid", test_rdf_export_format_invalid());
    record("rdf_format_unicode_typed_literal", test_rdf_format_unicode_typed_literal());
    record("rdf_query_equivalence", test_rdf_query_equivalence());
    record("rdf_query_json", test_rdf_query_json());
    record("rdf_query_typed_errors", test_rdf_query_typed_errors());
    record("rdf_negative_typo", test_rdf_negative_typo());
    record("rdf_corrupt_journal", test_rdf_corrupt_journal());

    if (g_wal_holder != nullptr) ::sqlite3_close(g_wal_holder);

    std::cout << "test_cli_memory_rdf: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
