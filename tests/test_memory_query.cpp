#include "cyber/memory_query.hpp"

#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using cyber::memory::MemoryFilter;
using cyber::memory::MemoryQuery;
using SqliteApi = cyber::sqlite::Api;

static int g_fail = 0;

#define CHECK(cond)                                                                 \
    do {                                                                            \
        if (!(cond)) {                                                              \
            std::cerr << "FAIL " << __LINE__ << ": " #cond "\n";                     \
            ++g_fail;                                                               \
        }                                                                           \
    } while (0)

namespace {

const std::string kA = "/tmp/opencode/fixtureA";
const std::string kB = "/tmp/opencode/fixtureB";
const std::string kC = "/tmp/opencode/fixtureC";

sqlite3* create_db(const fs::path& p) {
    sqlite3* h   = nullptr;
    const int rc = SqliteApi::get().open_v2(p.string().c_str(), &h,
                                           SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    if (rc != SQLITE_OK) {
        std::cerr << "cannot create fixture " << p << "\n";
        std::exit(2);
    }
    return h;
}

void close_db(sqlite3* db) {
    if (db != nullptr) SqliteApi::get().close_v2(db);
}

void exec(sqlite3* db, const std::string& sql) {
    char* err = nullptr;
    if (SqliteApi::get().exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
        std::cerr << "fixture sql failed: " << (err != nullptr ? err : "?") << "\n";
        if (err != nullptr) SqliteApi::get().free(err);
        std::exit(2);
    }
}

/* Non-fatal exec: used when an error is itself the expected observation. */
bool try_exec(sqlite3* db, const std::string& sql) {
    char* err = nullptr;
    const int rc = SqliteApi::get().exec(db, sql.c_str(), nullptr, nullptr, &err);
    if (err != nullptr) SqliteApi::get().free(err);
    return rc == SQLITE_OK;
}

std::string lit(const std::string& s) {
    std::string out = "'";
    for (const char c : s) {
        if (c == '\'') out += "''";
        else out.push_back(c);
    }
    out.push_back('\'');
    return out;
}

std::string slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

size_t line_count(const std::string& s) {
    size_t n = 0;
    for (const char c : s) {
        if (c == '\n') ++n;
    }
    return n;
}

bool starts_with_nodata(const std::string& s) {
    return s.rfind("NODATA:", 0) == 0;
}

/* ------- fixtures: the legacy layout (no kind, no quarantine table) ------- */

void make_old(const fs::path& p) {
    sqlite3* db = create_db(p);
    exec(db,
         "CREATE TABLE records(project_root TEXT NOT NULL, source TEXT NOT NULL, "
         "session_id TEXT NOT NULL, role TEXT NOT NULL, ts_ms INTEGER NOT NULL, "
         "text TEXT NOT NULL, sha256 TEXT PRIMARY KEY);");
    exec(db,
         "CREATE TABLE projects(project_root TEXT PRIMARY KEY, records INTEGER NOT NULL, "
         "first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL);");

    auto rec = [&](const std::string& proj, const std::string& src, const std::string& ses,
                   const std::string& role, int64_t ts, const std::string& text,
                   const std::string& sha) {
        exec(db, "INSERT INTO records VALUES(" + lit(proj) + "," + lit(src) + "," + lit(ses) +
                     "," + lit(role) + "," + std::to_string(ts) + "," + lit(text) + "," +
                     lit(sha) + ");");
    };
    rec(kA, "opencode", "s1", "user", 1000, "alpha build the widget", "r1");
    rec(kA, "opencode", "s1", "assistant", 2000, "beta response about widget", "r2");
    rec(kA, "codex", "s2", "user", 3000, "gamma deploy pipeline", "r3");
    rec(kB, "codex", "s3", "user", 4000, "delta secret_marker_xyz", "r4");
    rec(kB, "antigravity", "s4", "tool", 5000, "epsilon tool output", "r5");

    exec(db, "INSERT INTO projects VALUES(" + lit(kA) + ",3,1000,3000);");
    exec(db, "INSERT INTO projects VALUES(" + lit(kB) + ",2,4000,5000);");
    close_db(db);
}

/* ------- fixtures: the new layout (kind column + quarantine_records) ------ */

void make_new(const fs::path& p) {
    sqlite3* db = create_db(p);
    exec(db,
         "CREATE TABLE records(project_root TEXT NOT NULL, source TEXT NOT NULL, "
         "session_id TEXT NOT NULL, role TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'message', "
         "ts_ms INTEGER NOT NULL, text TEXT NOT NULL, sha256 TEXT PRIMARY KEY);");
    exec(db,
         "CREATE TABLE projects(project_root TEXT PRIMARY KEY, records INTEGER NOT NULL, "
         "first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL);");
    exec(db,
         "CREATE TABLE quarantine_records(project_root TEXT NOT NULL, source TEXT NOT NULL, "
         "session_id TEXT NOT NULL, role TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'decoded', "
         "ts_ms INTEGER NOT NULL, text TEXT NOT NULL, sha256 TEXT PRIMARY KEY, "
         "reason TEXT NOT NULL);");

    auto rec = [&](const std::string& proj, const std::string& src, const std::string& ses,
                   const std::string& role, const std::string& kind, int64_t ts,
                   const std::string& text, const std::string& sha) {
        exec(db, "INSERT INTO records VALUES(" + lit(proj) + "," + lit(src) + "," + lit(ses) +
                     "," + lit(role) + "," + lit(kind) + "," + std::to_string(ts) + "," +
                     lit(text) + "," + lit(sha) + ");");
    };
    rec(kA, "opencode", "s1", "user", "message", 1000, "alpha build the widget", "r1");
    rec(kA, "opencode", "s1", "assistant", "message", 2000, "beta response about widget", "r2");
    rec(kA, "codex", "s2", "user", "decoded", 3000, "gamma deploy pipeline", "r3");
    rec(kB, "codex", "s3", "user", "message", 4000, "delta secret_marker_xyz", "r4");
    rec(kB, "antigravity", "s4", "tool", "decoded", 5000, "epsilon tool output", "r5");

    exec(db, "INSERT INTO projects VALUES(" + lit(kA) + ",3,1000,3000);");
    exec(db, "INSERT INTO projects VALUES(" + lit(kB) + ",2,4000,5000);");
    exec(db, "INSERT INTO quarantine_records VALUES(" + lit(kA) +
                 ",'opencode','s1','assistant','decoded',2500,'quarantined blob','q1',"
                 "'no-evidence');");
    close_db(db);
}

void make_cap(const fs::path& p) {
    sqlite3* db = create_db(p);
    exec(db,
         "CREATE TABLE records(project_root TEXT NOT NULL, source TEXT NOT NULL, "
         "session_id TEXT NOT NULL, role TEXT NOT NULL, ts_ms INTEGER NOT NULL, "
         "text TEXT NOT NULL, sha256 TEXT PRIMARY KEY);");
    const std::string big(9000, 'x');
    exec(db, "INSERT INTO records VALUES(" + lit(kC) + ",'opencode','s9','user',42," +
                 lit(big) + ",'big');");
    close_db(db);
}

void make_empty(const fs::path& p) {
    sqlite3* db = create_db(p);
    exec(db, "CREATE TABLE other(x INTEGER);");
    close_db(db);
}

/* ------------------------------- old schema ------------------------------- */

void test_old(const fs::path& path) {
    MemoryQuery q;
    std::string err = "stale";
    CHECK(q.open(path.string(), &err));
    CHECK(err.empty());
    CHECK(q.is_open());

    const std::string before = slurp(path);

    {
        auto ps = q.projects(&err);
        CHECK(err.empty());
        CHECK(ps.size() == 2);
        CHECK(ps.size() == 2 && ps[0] == kA && ps[1] == kB);
    }

    {
        MemoryFilter f;
        f.project         = kA;
        const auto rows   = q.query(f, &err);
        CHECK(err.empty());
        CHECK(rows.size() == 3);
        for (const auto& r : rows) CHECK(r.project_root == kA);
        CHECK(!rows.empty() && rows[0].ts_ms == 3000); /* newest first */
        CHECK(!rows.empty() && rows[0].kind == "message");
    }

    {
        /* Legacy rows have no kind column: they are all messages. */
        MemoryFilter f;
        f.kind      = "message";
        auto rows   = q.query(f, &err);
        CHECK(rows.size() == 5);
        f.kind = "decoded";
        rows   = q.query(f, &err);
        CHECK(rows.empty());
    }

    {
        MemoryFilter f;
        f.role    = "user";
        auto rows = q.query(f, &err);
        CHECK(rows.size() == 3);
    }

    {
        MemoryFilter f;
        f.source  = "codex";
        auto rows = q.query(f, &err);
        CHECK(rows.size() == 2);
    }

    {
        MemoryFilter f;
        f.text_contains = "widget";
        auto rows       = q.query(f, &err);
        CHECK(rows.size() == 2);
        for (const auto& r : rows) CHECK(r.text.find("widget") != std::string::npos);
    }

    {
        /* LIKE metacharacters are literal, not wildcards. */
        MemoryFilter f;
        f.text_contains = "%";
        CHECK(q.query(f, &err).empty());
    }

    {
        MemoryFilter f;
        f.since_ms = 3000;
        f.until_ms = 4000;
        auto rows  = q.query(f, &err);
        CHECK(rows.size() == 2);
        for (const auto& r : rows) CHECK(r.ts_ms >= 3000 && r.ts_ms <= 4000);
    }

    {
        MemoryFilter f;
        f.project = kA;
        f.limit   = 1;
        CHECK(q.query(f, &err).size() == 1);
    }

    {
        const auto m = q.per_source(&err);
        CHECK(err.empty());
        CHECK(m.size() == 3);
        CHECK(m.count("opencode") == 1 && m.at("opencode") == 2);
        CHECK(m.count("codex") == 1 && m.at("codex") == 2);
        CHECK(m.count("antigravity") == 1 && m.at("antigravity") == 1);
    }

    {
        /* No FTS5 table in this store: typed absence, never an empty success
         * or a silent full-table LIKE rescan. */
        CHECK(q.fts_search("widget", 10, &err).empty());
        CHECK(err == "NODATA:fts-unavailable");

        CHECK(q.fts_search("", 10, &err).empty());
        CHECK(err == "NODATA:empty-query");
        CHECK(q.fts_search("   \t\n", 10, &err).empty());
        CHECK(err == "NODATA:empty-query");
    }

    {
        std::string out;
        CHECK(q.project_summary(kA, &out, &err));
        CHECK(err.empty());
        CHECK(out.find("records: 3") != std::string::npos);
        CHECK(out.find("source: opencode=2") != std::string::npos);
        CHECK(out.find("source: codex=1") != std::string::npos);
        CHECK(out.find("role: user=2") != std::string::npos);
        CHECK(out.find("role: assistant=1") != std::string::npos);
        CHECK(out.find("kind: message=3") != std::string::npos);
        CHECK(out.find("first_ts_ms: 1000") != std::string::npos);
        CHECK(out.find("last_ts_ms: 3000") != std::string::npos);
        /* Never raw record text. */
        CHECK(out.find("alpha build") == std::string::npos);
        CHECK(out.find("widget") == std::string::npos);

        CHECK(!q.project_summary("/tmp/opencode/no-such-project", &out, &err));
        CHECK(starts_with_nodata(err));
    }

    /* Read-only: the source store is byte-identical after every query. */
    CHECK(slurp(path) == before);
}

/* ------------------------------- new schema ------------------------------- */

void test_new(const fs::path& path) {
    MemoryQuery q;
    std::string err;
    CHECK(q.open(path.string(), &err));
    CHECK(err.empty());

    {
        MemoryFilter f;
        f.kind    = "decoded";
        auto rows = q.query(f, &err);
        CHECK(err.empty());
        CHECK(rows.size() == 2);
        for (const auto& r : rows) CHECK(r.kind == "decoded");

        f.project = kA;
        rows      = q.query(f, &err);
        CHECK(rows.size() == 1);
        CHECK(!rows.empty() && rows[0].project_root == kA);
    }

    {
        MemoryFilter f;
        f.project = kB;
        f.role    = "tool";
        auto rows = q.query(f, &err);
        CHECK(rows.size() == 1);
        CHECK(!rows.empty() && rows[0].source == "antigravity");
    }

    {
        std::string out;
        CHECK(q.project_summary(kA, &out, &err));
        CHECK(err.empty());
        CHECK(out.find("records: 3") != std::string::npos);
        CHECK(out.find("kind: message=2") != std::string::npos);
        CHECK(out.find("kind: decoded=1") != std::string::npos);
        CHECK(out.find("quarantine: 1") != std::string::npos);
        CHECK(out.find("quarantined blob") == std::string::npos);
    }
}

/* --------------------------- typed NODATA / limits ------------------------ */

void test_missing_tables(const fs::path& path) {
    MemoryQuery q;
    std::string err;
    CHECK(q.open(path.string(), &err));
    CHECK(err.empty());

    MemoryFilter f;
    const auto rows = q.query(f, &err);
    CHECK(rows.empty());
    CHECK(starts_with_nodata(err));

    CHECK(q.projects(&err).empty());
    CHECK(starts_with_nodata(err));

    CHECK(q.per_source(&err).empty());
    CHECK(starts_with_nodata(err));

    std::string out;
    CHECK(!q.project_summary(kA, &out, &err));
    CHECK(starts_with_nodata(err));

    CHECK(q.fts_search("x", 5, &err).empty());
    CHECK(starts_with_nodata(err));
}

void test_text_cap(const fs::path& path) {
    MemoryQuery q;
    std::string err;
    CHECK(q.open(path.string(), &err));
    MemoryFilter f;
    f.project = kC;
    const auto rows = q.query(f, &err);
    CHECK(rows.size() == 1);
    if (!rows.empty()) {
        CHECK(rows[0].text.size() < 9000);
        CHECK(rows[0].text.size() <= MemoryQuery::kMaxRowText + std::string("\n[TRUNCATED]").size());
        CHECK(rows[0].text.find("[TRUNCATED]") != std::string::npos);
    }
}

void test_open_errors(const fs::path& root) {
    MemoryQuery q;
    std::string err;
    CHECK(!q.open("", &err));
    CHECK(starts_with_nodata(err));
    CHECK(!q.is_open());

    CHECK(!q.open((root / "does-not-exist.db").string(), &err));
    CHECK(err == "NODATA:db-absent");
    CHECK(!fs::exists(root / "does-not-exist.db")); /* a read never creates it */

    /* Not open: every reader is typed NODATA, never a crash or empty success. */
    MemoryFilter f;
    CHECK(q.query(f, &err).empty());
    CHECK(starts_with_nodata(err));
    CHECK(q.projects(&err).empty());
    CHECK(starts_with_nodata(err));
}

/* =========================================================================
 *  FTS5 / BM25 end-to-end (Plan 30 lane MEMORY-BM25-E2E)
 *
 *  The fixtures below mirror the production index exactly as
 *  src/adapter/agent_db_ingest.cpp creates it:
 *
 *      CREATE VIRTUAL TABLE records_fts USING fts5(
 *          text, content='records', content_rowid='rowid',
 *          tokenize='porter unicode61');
 *      + AFTER INSERT / AFTER DELETE triggers on records
 *
 *  ts_ms doubles as the document id in these fixtures: rows are always
 *  inserted in ascending ts order, so rowid order == ts order.
 * ========================================================================= */

void make_fts_schema(sqlite3* db) {
    exec(db,
         "CREATE TABLE records(project_root TEXT NOT NULL, source TEXT NOT NULL, "
         "session_id TEXT NOT NULL, role TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'message', "
         "ts_ms INTEGER NOT NULL, text TEXT NOT NULL, sha256 TEXT PRIMARY KEY);");
    exec(db,
         "CREATE TABLE projects(project_root TEXT PRIMARY KEY, records INTEGER NOT NULL, "
         "first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL);");
    exec(db,
         "CREATE VIRTUAL TABLE records_fts USING fts5(text, content='records', "
         "content_rowid='rowid', tokenize='porter unicode61');");
    exec(db,
         "CREATE TRIGGER records_fts_ai AFTER INSERT ON records BEGIN "
         "INSERT INTO records_fts(rowid, text) VALUES (new.rowid, new.text); END;");
    exec(db,
         "CREATE TRIGGER records_fts_ad AFTER DELETE ON records BEGIN "
         "INSERT INTO records_fts(records_fts, rowid, text) VALUES('delete', old.rowid, old.text); "
         "END;");
}

sqlite3* make_fts_store(const fs::path& p) {
    sqlite3* db = create_db(p);
    make_fts_schema(db);
    return db;
}

void ins(sqlite3* db, int64_t ts, const std::string& text,
         const std::string& proj = kA, const std::string& src = "opencode",
         const std::string& role = "user", const std::string& kind = "message") {
    exec(db, "INSERT INTO records VALUES(" + lit(proj) + "," + lit(src) + "," +
                 lit("s" + std::to_string(ts)) + "," + lit(role) + "," + lit(kind) + "," +
                 std::to_string(ts) + "," + lit(text) + "," + lit("sha" + std::to_string(ts)) +
                 ");");
}

/* First column of every fts_search line is ts_ms (the joined path). */
std::vector<int64_t> hit_ts(const std::string& out) {
    std::vector<int64_t> v;
    std::istringstream in(out);
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        const auto tab = line.find('\t');
        v.push_back(std::stoll(line.substr(0, tab)));
    }
    return v;
}

void expect_vec(const std::vector<int64_t>& got, const std::vector<int64_t>& want, int line,
                const char* what) {
    if (got == want) return;
    std::cerr << "FAIL " << line << ": " << what << " got [";
    for (size_t i = 0; i < got.size(); ++i) std::cerr << (i == 0 ? "" : ",") << got[i];
    std::cerr << "] want [";
    for (size_t i = 0; i < want.size(); ++i) std::cerr << (i == 0 ? "" : ",") << want[i];
    std::cerr << "]\n";
    ++g_fail;
}

std::vector<int64_t> select_i64(sqlite3* db, const std::string& sql) {
    std::vector<int64_t> out;
    sqlite3_stmt* st = nullptr;
    if (SqliteApi::get().prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
        std::cerr << "fixture select failed: " << sql << "\n";
        std::exit(2);
    }
    while (SqliteApi::get().step(st) == SQLITE_ROW) {
        out.push_back(SqliteApi::get().column_int64(st, 0));
    }
    SqliteApi::get().finalize(st);
    return out;
}

std::vector<std::string> plan_lines(sqlite3* db, const std::string& sql) {
    std::vector<std::string> out;
    sqlite3_stmt* st = nullptr;
    if (SqliteApi::get().prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
        std::cerr << "fixture plan failed: " << sql << "\n";
        std::exit(2);
    }
    while (SqliteApi::get().step(st) == SQLITE_ROW) {
        const unsigned char* d = SqliteApi::get().column_text(st, 3);
        out.emplace_back(d == nullptr ? "" : reinterpret_cast<const char*>(d));
    }
    SqliteApi::get().finalize(st);
    return out;
}

double median_ms(std::vector<double> v) {
    if (v.empty()) return 0.0;
    std::sort(v.begin(), v.end());
    return v[v.size() / 2];
}

double ms_since(const std::chrono::steady_clock::time_point& t0) {
    return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
}

/* --------------------------------------------------- 1. BM25 ranking ------ */

void test_fts_ranking(const fs::path& path) {
    sqlite3* db = make_fts_store(path);
    /* Length normalisation: 5 hits in an 8-token doc vs 1 hit in a 121-token doc. */
    ins(db, 100, "lambda lambda lambda lambda lambda woven cloth strips");
    std::string long_doc = "lambda";
    for (int i = 0; i < 120; ++i) long_doc += " padding";
    ins(db, 200, long_doc);
    ins(db, 300, "unrelated content here");
    /* IDF: 'rare' lives in one doc, 'common' in three; equal tf and length. */
    ins(db, 400, "rare");
    ins(db, 500, "common");
    ins(db, 600, "common padding words here");
    ins(db, 700, "common padding");

    MemoryQuery q;
    std::string err = "stale";
    CHECK(q.open(path.string(), &err));
    CHECK(err.empty());

    /* BM25 length normalisation: the short high-tf doc ranks first. */
    expect_vec(hit_ts(q.fts_search("lambda", 10, &err)), {100, 200}, __LINE__, "lambda bm25");
    CHECK(err.empty());

    /* Single-term ranking among the 'common' docs: shortest doc first. */
    expect_vec(hit_ts(q.fts_search("common", 10, &err)), {500, 700, 600}, __LINE__,
               "common bm25");
    CHECK(err.empty());

    /* IDF is only observable across different terms in one query, which the
     * public API cannot express (fts_match_expr ANDs every token and
     * fts_search returns no scores), so this half is asserted on the same
     * fixture through raw bm25().  'rare' (1 doc) must outrank 'common'
     * (3 docs) at equal tf=1 and equal document length. */
    expect_vec(select_i64(db,
                          "SELECT r.ts_ms FROM records_fts JOIN records r "
                          "ON r.rowid = records_fts.rowid "
                          "WHERE records_fts MATCH 'rare OR common' "
                          "ORDER BY bm25(records_fts)"),
               {400, 500, 700, 600}, __LINE__, "idf bm25");
    close_db(db);
}

/* --------------------------------------- 2. phrase / prefix / porter ----- */

void test_fts_phrase_prefix(const fs::path& path) {
    sqlite3* db = make_fts_store(path);
    ins(db, 10, "the quick brown fox jumps over");
    ins(db, 11, "quick red fox brown");
    ins(db, 12, "prefixed token here");
    ins(db, 13, "prefix notation");
    ins(db, 14, "prelude only");
    ins(db, 15, "running fast");
    ins(db, 16, "runs faster");
    ins(db, 17, "NEAR the edge case");
    ins(db, 18, "the the the");

    MemoryQuery q;
    std::string err;
    CHECK(q.open(path.string(), &err));
    CHECK(err.empty());

    /* Phrase: only the contiguous sequence, not the bag of words. */
    expect_vec(hit_ts(q.fts_search("\"quick brown\"", 10, &err)), {10}, __LINE__, "phrase");
    expect_vec(hit_ts(q.fts_search("\"brown quick\"", 10, &err)), {}, __LINE__,
               "reversed phrase");
    /* Unquoted tokens are an AND, so both docs match (bm25: shorter doc 11 first). */
    expect_vec(hit_ts(q.fts_search("quick brown", 10, &err)), {11, 10}, __LINE__, "and tokens");

    /* Prefix: '*' must stay a prefix operator, applied to the *stemmed* terms. */
    expect_vec(hit_ts(q.fts_search("pref*", 10, &err)), {13, 12}, __LINE__, "prefix pref");
    expect_vec(hit_ts(q.fts_search("run*", 10, &err)), {16, 15}, __LINE__, "prefix stem run");
    expect_vec(hit_ts(q.fts_search("runn*", 10, &err)), {}, __LINE__,
               "prefix applies after porter stemming");

    /* porter unicode61 has NO stopword list (unlike tokenize='english'):
     * 'the' is indexed, matched and ranked like any other term. */
    expect_vec(hit_ts(q.fts_search("the", 10, &err)), {18, 17, 10}, __LINE__, "stopword-ish");
    expect_vec(hit_ts(q.fts_search("\"the edge\"", 10, &err)), {17}, __LINE__, "phrase stopword");

    /* Porter stemming: 'running' and 'runs' share the index term 'run'. */
    expect_vec(hit_ts(q.fts_search("running", 10, &err)), {16, 15}, __LINE__, "porter running");
    expect_vec(hit_ts(q.fts_search("runs", 10, &err)), {16, 15}, __LINE__, "porter runs");
    close_db(db);
}

/* --------------------------------------------- 3. filters x MATCH -------- */

void test_fts_filters(const fs::path& path) {
    sqlite3* db = make_fts_store(path);
    ins(db, 1000, "widget alpha", kA, "opencode", "user", "message");
    ins(db, 2000, "widget beta", kA, "opencode", "assistant", "message");
    ins(db, 3000, "widget gamma", kA, "codex", "user", "decoded");
    ins(db, 4000, "widget delta", kB, "codex", "user", "message");
    ins(db, 5000, "widget epsilon", kB, "antigravity", "tool", "decoded");

    MemoryQuery q;
    std::string err;
    CHECK(q.open(path.string(), &err));
    CHECK(err.empty());

    const std::string base =
        "SELECT r.ts_ms FROM records_fts JOIN records r ON r.rowid = records_fts.rowid "
        "WHERE records_fts MATCH 'widget'";
    const std::string order = " ORDER BY bm25(records_fts)";

    /* Every filter composes with MATCH and narrows (never widens) the hit set. */
    expect_vec(select_i64(db, base + order), {1000, 2000, 3000, 4000, 5000}, __LINE__,
               "match all");
    expect_vec(select_i64(db, base + " AND r.project_root = " + lit(kA) + order),
               {1000, 2000, 3000}, __LINE__, "match+project");
    expect_vec(select_i64(db, base + " AND r.role = 'user'" + order), {1000, 3000, 4000},
               __LINE__, "match+role");
    expect_vec(select_i64(db, base + " AND r.kind = 'decoded'" + order), {3000, 5000},
               __LINE__, "match+kind");
    expect_vec(select_i64(db, base + " AND r.ts_ms BETWEEN 2000 AND 4000" + order),
               {2000, 3000, 4000}, __LINE__, "match+time-range");
    expect_vec(select_i64(db,
                          base + " AND r.project_root = " + lit(kA) +
                              " AND r.role = 'user' AND r.kind = 'message'" + order),
               {1000}, __LINE__, "match+project+role+kind");
    /* An impossible filter is an empty set, never "all rows". */
    expect_vec(select_i64(db, base + " AND r.project_root = " + lit(kB) +
                                  " AND r.role = 'assistant'" + order),
               {}, __LINE__, "match+impossible-filter");
    expect_vec(select_i64(db, base + " AND r.ts_ms > 9000" + order), {}, __LINE__,
               "match+empty-range");

    /* The MemoryQuery LIKE path applies the same filters (text_contains is a
     * LIKE, not a MATCH, in query()); results are ts DESC when scoped. */
    {
        MemoryFilter f;
        f.project       = kA;
        f.text_contains = "widget";
        const auto rows = q.query(f, &err);
        CHECK(err.empty());
        std::vector<int64_t> got;
        for (const auto& r : rows) got.push_back(r.ts_ms);
        expect_vec(got, {3000, 2000, 1000}, __LINE__, "query(project,text)");

        MemoryFilter none;
        none.project = "/tmp/opencode/no-such-project";
        CHECK(q.query(none, &err).empty());
        CHECK(err.empty());

        /* A MATCH miss must not fall through to "everything". */
        CHECK(q.fts_search("nosuchterm", 10, &err).empty());
        CHECK(err.empty());
    }
    close_db(db);
}

/* --------------------------------------- 4. injection / robustness ------- */

void test_fts_injection(const fs::path& path) {
    sqlite3* db = make_fts_store(path);
    ins(db, 1000, "widget alpha", kA, "opencode", "user", "message");
    ins(db, 2000, "widget beta", kA, "opencode", "assistant", "message");
    ins(db, 3000, "widget gamma", kA, "codex", "user", "decoded");
    ins(db, 4000, "widget delta", kB, "codex", "user", "message");
    ins(db, 5000, "widget epsilon", kB, "antigravity", "tool", "decoded");

    MemoryQuery q;
    std::string err;
    CHECK(q.open(path.string(), &err));
    CHECK(err.empty());

    const std::vector<std::string> hostile = {
        "NEAR(",       "\"unbalanced", "foo*",        "a:b",          "-widget",
        "or",          "AND",         "^widget",     "text:widget",  "(",
        ")",           "'",           "\\",          "*",            ":-",
        "widget\" OR \"1", "widget NEAR/2 alpha", "NOT widget", "widget AND NOT alpha",
        "\"\"",        "widget*",     "+widget",     "widget -alpha", "col:NEAR(widget 2)",
    };
    for (const auto& h : hostile) {
        const std::string out = q.fts_search(h, 10, &err);
        (void)out;
        /* Never a crash, never a raw SQL/FTS5 error leak. */
        CHECK(err.empty() || starts_with_nodata(err));
        CHECK(err.find("sqlite") == std::string::npos);
        CHECK(err.find("syntax") == std::string::npos);
        CHECK(err.find("fts5") == std::string::npos);
        CHECK(err.find("unrecognized") == std::string::npos);
    }

    /* Long garbage must not crash either. */
    {
        std::string junk;
        for (int i = 0; i < 2000; ++i) junk += "\"*:-() ";
        const std::string out = q.fts_search(junk, 10, &err);
        CHECK(out.empty());
        CHECK(err.empty() || starts_with_nodata(err));
    }

    /* Operator injection is neutralised: these must NOT act as FTS5 syntax. */
    expect_vec(hit_ts(q.fts_search("widget\" OR \"1", 10, &err)), {}, __LINE__, "OR injection");
    expect_vec(hit_ts(q.fts_search("widget OR", 10, &err)), {}, __LINE__, "bare OR is a term");
    expect_vec(hit_ts(q.fts_search("widget NEAR/2 alpha", 10, &err)), {}, __LINE__,
               "NEAR is not an operator");
    expect_vec(hit_ts(q.fts_search("text:widget", 10, &err)), {}, __LINE__,
               "column filter is not an operator");
    expect_vec(hit_ts(q.fts_search("widget AND NOT alpha", 10, &err)), {}, __LINE__,
               "AND/NOT are terms");

    /* '-' and '^' are dropped, not negation/boost: every widget doc still hits. */
    expect_vec(hit_ts(q.fts_search("-widget", 10, &err)), {5000, 4000, 3000, 2000, 1000},
               __LINE__, "minus is dropped");
    expect_vec(hit_ts(q.fts_search("^widget", 10, &err)), {5000, 4000, 3000, 2000, 1000},
               __LINE__, "caret is dropped");
    /* A well-formed quoted term still works. */
    expect_vec(hit_ts(q.fts_search("\"widget\"", 10, &err)), {5000, 4000, 3000, 2000, 1000},
               __LINE__, "quoted term");

    /* Crafted proof, raw vs escaped: in raw FTS5 'widget OR zzz' is a boolean
     * OR and matches every row (all contain widget).  Through the API the
     * same text is escaped to "widget" AND "OR" AND "zzz", which matches only
     * the row literally containing the words 'or zzz'. */
    ins(db, 6000, "widget or zzz literal");
    CHECK(select_i64(db,
                     "SELECT COUNT(*) FROM records_fts "
                     "WHERE records_fts MATCH 'widget OR zzz'") ==
          std::vector<int64_t>{6});
    expect_vec(hit_ts(q.fts_search("widget OR zzz", 10, &err)), {6000}, __LINE__,
               "OR is a literal term");

    /* Whitespace-only is a typed absence even when an FTS index exists. */
    CHECK(q.fts_search("   \t\n ", 10, &err).empty());
    CHECK(err == "NODATA:empty-query");
    close_db(db);
}

/* ---------------------------------------------------- 5. performance ----- */

void bulk_fill(sqlite3* db, int n) {
    const auto& api = SqliteApi::get();
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db, "INSERT INTO records VALUES(?1,?2,?3,?4,?5,?6,?7,?8)", -1, &st,
                      nullptr) != SQLITE_OK) {
        std::cerr << "bulk prepare failed\n";
        std::exit(2);
    }
    const std::string filler = " alpha beta gamma delta epsilon zeta eta theta iota kappa";
    auto bind = [&](int i, const std::string& v) {
        api.bind_text(st, i, v.data(), static_cast<int>(v.size()), CYBER_SQLITE_TRANSIENT);
    };
    exec(db, "BEGIN;");
    for (int i = 0; i < n; ++i) {
        const std::string text =
            (i == 0 ? std::string("zebraneedle rec zero") : "rec " + std::to_string(i)) + filler;
        bind(1, i % 2 == 0 ? kA : kB);
        bind(2, "opencode");
        bind(3, "s" + std::to_string(i));
        bind(4, "user");
        bind(5, "message");
        api.bind_int64(st, 6, i);
        bind(7, text);
        bind(8, "bulk" + std::to_string(i));
        if (api.step(st) != SQLITE_DONE) {
            std::cerr << "bulk insert failed at " << i << "\n";
            std::exit(2);
        }
        api.reset(st);
        api.clear_bindings(st);
    }
    api.finalize(st);
    exec(db, "COMMIT;");
}

void test_fts_perf(const fs::path& root) {
    constexpr int kN    = 100000;
    constexpr int kRuns = 50;

    /* The fixture mirrors the production store name under a scratch root; the
     * repository's real .cyber/project_memory.db is never touched. */
    const fs::path dir = root / ".cyber";
    std::error_code ec;
    fs::create_directories(dir, ec);
    const fs::path path = dir / "project_memory.db";

    sqlite3* db = create_db(path);
    exec(db, "PRAGMA journal_mode=OFF;");
    exec(db, "PRAGMA synchronous=OFF;");
    make_fts_schema(db);
    bulk_fill(db, kN);

    /* Plan proof: MATCH is served by the FTS5 virtual-table index, while the
     * equivalent substring predicate is a full records scan.  "SCAN records"
     * is matched exactly so "SCAN records_fts ..." does not count. */
    auto scans_records = [](const std::string& d) {
        return d.rfind("SCAN records", 0) == 0 && (d.size() == 12 || d[12] == ' ');
    };
    bool match_uses_fts = false;
    bool match_scans    = false;
    for (const auto& d : plan_lines(db,
                                   "EXPLAIN QUERY PLAN SELECT rowid FROM records_fts "
                                   "WHERE records_fts MATCH 'zebraneedle'")) {
        match_uses_fts = match_uses_fts || d.find("VIRTUAL TABLE INDEX") != std::string::npos;
        match_scans    = match_scans || scans_records(d);
    }
    bool like_scans = false;
    for (const auto& d : plan_lines(db,
                                   "EXPLAIN QUERY PLAN SELECT rowid FROM records "
                                   "WHERE text LIKE '%zebraneedle%'")) {
        like_scans = like_scans || scans_records(d);
    }
    CHECK(match_uses_fts);
    CHECK(!match_scans);
    CHECK(like_scans);

    MemoryQuery q;
    std::string err;
    CHECK(q.open(path.string(), &err));
    CHECK(err.empty());

    std::vector<double> fts_lat;
    std::vector<double> like_lat;
    for (int i = 0; i < 5; ++i) (void)q.fts_search("zebraneedle", 10, &err); /* warmup */
    for (int i = 0; i < kRuns; ++i) {
        const auto t0  = std::chrono::steady_clock::now();
        const auto out = q.fts_search("zebraneedle", 10, &err);
        fts_lat.push_back(ms_since(t0));
        CHECK(!out.empty());
    }

    MemoryFilter like;
    like.text_contains = "zebraneedle";
    like.limit         = 10;
    for (int i = 0; i < 5; ++i) (void)q.query(like, &err); /* warmup */
    for (int i = 0; i < kRuns; ++i) {
        const auto t0   = std::chrono::steady_clock::now();
        const auto rows = q.query(like, &err);
        like_lat.push_back(ms_since(t0));
        CHECK(!rows.empty());
    }

    const double fts_p50  = median_ms(fts_lat);
    const double like_p50 = median_ms(like_lat);

    /* query(text_contains) is FTS-backed when the index is present, so it is
     * not a LIKE baseline.  Measure the documented fallback honestly instead:
     * a copy of the store with records_fts dropped is a bounded LIKE scan over
     * records.text and must be slower for the selective query. */
    const fs::path like_path = path.string() + ".like";
    exec(db, ("VACUUM INTO '" + like_path.string() + "';").c_str());
    sqlite3* ldb = nullptr;
    CHECK(SqliteApi::get().open_v2(like_path.string().c_str(), &ldb,
                                   SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK);
    exec(ldb, "DROP TABLE records_fts;");
    close_db(ldb);
    MemoryQuery q_like;
    CHECK(q_like.open(like_path.string(), &err));
    CHECK(err.empty());
    for (int i = 0; i < 5; ++i) (void)q_like.query(like, &err); /* warmup */
    std::vector<double> fallback_lat;
    for (int i = 0; i < kRuns; ++i) {
        const auto t0   = std::chrono::steady_clock::now();
        const auto rows = q_like.query(like, &err);
        fallback_lat.push_back(ms_since(t0));
        CHECK(!rows.empty());
    }
    const double fallback_p50 = median_ms(fallback_lat);

    std::cout << "perf n=" << kN << " runs=" << kRuns
              << ": fts5 MATCH p50=" << fts_p50 << " ms (max "
              << *std::max_element(fts_lat.begin(), fts_lat.end())
              << "), FTS-backed query() p50=" << like_p50
              << " ms, full LIKE scan p50=" << fallback_p50 << " ms, speedup="
              << (fts_p50 > 0.0 ? fallback_p50 / fts_p50 : 0.0) << "x\n";

    CHECK(fts_p50 < 5.0);
    CHECK(fallback_p50 > fts_p50);

    /* limit bounds: 0 is the documented default (100), a huge value is clamped
     * to kMaxLimit (1000); every filler row matches 'alpha'. */
    const size_t n_default = line_count(q.fts_search("alpha", 0, &err));
    const size_t n_huge    = line_count(q.fts_search("alpha", 1000000, &err));
    std::cout << "limits: limit=0 => " << n_default << " rows, limit=1000000 => " << n_huge
              << " rows (kMaxLimit=" << MemoryQuery::kMaxLimit << ")\n";
    CHECK(n_default == 100);
    CHECK(n_huge == MemoryQuery::kMaxLimit);

    /* Determinism: the same query text twice is byte-identical output. */
    const std::string run_a = q.fts_search("alpha", 25, &err);
    const std::string run_b = q.fts_search("alpha", 25, &err);
    CHECK(line_count(run_a) == 25);
    CHECK(run_a == run_b);

    close_db(db);
}

/* ------------------------------------------ 6. negative control: drift --- */

void test_fts_drift(const fs::path& path) {
    sqlite3* db = make_fts_store(path);
    ins(db, 1000, "sharedmarker alpha bravo");
    ins(db, 2000, "sharedmarker charlie delta");
    ins(db, 3000, "sharedmarker echo foxtrot");

    {
        MemoryQuery q;
        std::string err;
        CHECK(q.open(path.string(), &err));
        CHECK(err.empty());
        expect_vec(hit_ts(q.fts_search("sharedmarker", 10, &err)), {3000, 2000, 1000}, __LINE__,
                   "healthy index");
    }

    /* Corrupt the index the way a missed trigger would: a content row that
     * never reached records_fts. */
    exec(db, "DROP TRIGGER records_fts_ai;");
    ins(db, 4000, "sharedmarker golf hotel");

    MemoryQuery q;
    std::string err;
    CHECK(q.open(path.string(), &err));
    CHECK(err.empty());

    /* MATCH still returns rows (so there is no LIKE fallback), but the drifted
     * row is silently missing - the count diverges from the records table. */
    const std::vector<int64_t> fts_hits = hit_ts(q.fts_search("sharedmarker", 10, &err));
    expect_vec(fts_hits, {3000, 2000, 1000}, __LINE__, "drifted index misses 4000");
    CHECK(std::find(fts_hits.begin(), fts_hits.end(), 4000) == fts_hits.end());

    MemoryFilter like;
    like.text_contains = "sharedmarker";
    like.limit         = 10;
    const auto rows    = q.query(like, &err);
    CHECK(err.empty());
    /* query(text) is FTS-backed, so it is exactly as blind to the drifted row
     * as the index: 3 rows and no 4000.  That blindness IS the drift symptom
     * the records-vs-index count comparison detects. */
    CHECK(rows.size() == 3);
    bool saw_4000 = false;
    for (const auto& r : rows) saw_4000 = saw_4000 || r.ts_ms == 4000;
    CHECK(!saw_4000);

    /* Documented FTS5 behaviour: external-content 'integrity-check' verifies
     * index rows against content, not content rows missing from the index, so
     * it does NOT flag this drift direction.  The count comparison above is
     * what detects it. */
    const bool integrity_ok = try_exec(
        db, "INSERT INTO records_fts(records_fts) VALUES('integrity-check');");
    std::cout << "drift: integrity-check after missing-trigger drift = "
              << (integrity_ok ? "ok (does not detect this direction)" : "flagged") << "\n";
    close_db(db);
}

/* ------------------------------- 7. compaction reclaims space ------------ */

std::string select_text(sqlite3* db, const std::string& sql) {
    sqlite3_stmt* st = nullptr;
    if (SqliteApi::get().prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
        std::cerr << "fixture select failed: " << sql << "\n";
        std::exit(2);
    }
    std::string out;
    if (SqliteApi::get().step(st) == SQLITE_ROW) {
        const unsigned char* t = SqliteApi::get().column_text(st, 0);
        if (t != nullptr) out = reinterpret_cast<const char*>(t);
    }
    SqliteApi::get().finalize(st);
    return out;
}

/* Mirrors the maintenance compact_project_memory.sh applies: merge the FTS5
 * segments ('optimize'), then VACUUM.  Builds ~100 MiB of records, deletes
 * half, compacts, and proves size shrank, FTS still matches exactly the
 * surviving rows, and integrity_check is ok. */
void test_compaction(const fs::path& path) {
    sqlite3* db = make_fts_store(path);

    std::string filler;
    while (filler.size() < 512 * 1024) filler += "alpha beta gamma delta epsilon zeta ";
    filler.resize(512 * 1024);

    const int n_rows = 200; /* 200 x 512 KiB ~= 100 MiB */
    exec(db, "BEGIN;");
    for (int i = 0; i < n_rows; ++i) {
        ins(db, 1000 + i, "needle" + std::to_string(i) + " " + filler);
    }
    exec(db, "COMMIT;");

    const auto size_full = fs::file_size(path);
    CHECK(select_text(db, "SELECT COUNT(*) FROM records_fts WHERE records_fts MATCH 'alpha';") ==
          std::to_string(n_rows));

    /* Delete half: odd ts.  The FTS delete trigger writes tombstones. */
    exec(db, "DELETE FROM records WHERE ts_ms % 2 = 1;");
    const auto size_deleted = fs::file_size(path);
    const int survivors     = n_rows / 2;

    /* The exact maintenance sequence the compaction script runs. */
    exec(db, "INSERT INTO records_fts(records_fts) VALUES('optimize');");
    exec(db, "VACUUM;");
    const auto size_compact = fs::file_size(path);

    std::cout << "compaction: full=" << size_full << " after_delete=" << size_deleted
              << " after_compact=" << size_compact << "\n";

    CHECK(size_compact < size_deleted);          /* it actually shrank */
    CHECK((size_deleted - size_compact) * 4 >= size_deleted); /* >=25% reclaimed */

    /* No information loss: integrity, and FTS matches exactly the survivors. */
    CHECK(select_text(db, "PRAGMA integrity_check;") == "ok");
    CHECK(select_text(db, "SELECT COUNT(*) FROM records;") == std::to_string(survivors));
    CHECK(select_text(db, "SELECT COUNT(*) FROM records_fts WHERE records_fts MATCH 'alpha';") ==
          std::to_string(survivors));
    CHECK(select_text(db, "SELECT COUNT(*) FROM records_fts WHERE records_fts MATCH 'needle0';") ==
          "1");
    CHECK(select_text(db, "SELECT COUNT(*) FROM records_fts WHERE records_fts MATCH 'needle1';") ==
          "0");
    CHECK(select_text(
              db, "SELECT COUNT(*) FROM records_fts WHERE records_fts MATCH 'needle198';") == "1");
    CHECK(select_text(
              db, "SELECT COUNT(*) FROM records_fts WHERE records_fts MATCH 'needle199';") == "0");
    CHECK(try_exec(db, "INSERT INTO records_fts(records_fts) VALUES('integrity-check');"));

    /* The reader agrees with the raw index after compaction. */
    MemoryQuery q;
    std::string err;
    CHECK(q.open(path.string(), &err));
    CHECK(err.empty());
    const std::vector<int64_t> hits = hit_ts(q.fts_search("alpha", 500, &err));
    CHECK(static_cast<int>(hits.size()) == survivors);
    bool all_even = true;
    for (const int64_t ts : hits) all_even = all_even && (ts % 2 == 0);
    CHECK(all_even);

    close_db(db);
}

} // namespace

int main() {
    const fs::path root =
        fs::path("/tmp/opencode/mb") / ("memq_fixture_" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    const fs::path old_db = root / "old.db";
    const fs::path new_db = root / "new.db";
    const fs::path cap_db = root / "cap.db";
    const fs::path empty_db = root / "empty.db";

    make_old(old_db);
    make_new(new_db);
    make_cap(cap_db);
    make_empty(empty_db);

    test_open_errors(root);
    test_old(old_db);
    test_new(new_db);
    test_missing_tables(empty_db);
    test_text_cap(cap_db);

    /* Plan 30 lane MEMORY-BM25-E2E: FTS5 / BM25 end-to-end against the
     * production records_fts shape. */
    test_fts_ranking(root / "rank.db");
    test_fts_phrase_prefix(root / "sem.db");
    test_fts_filters(root / "filt.db");
    test_fts_injection(root / "inj.db");
    test_fts_drift(root / "drift.db");
    test_fts_perf(root);
    test_compaction(root / "compact.db");

    fs::remove_all(root, ec);

    if (g_fail == 0) {
        std::cout << "test_memory_query: PASS\n";
        return 0;
    }
    std::cerr << "test_memory_query: FAIL (" << g_fail << " checks)\n";
    return 1;
}
