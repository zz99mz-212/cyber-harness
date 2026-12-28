/*
 * Plan 30 §1.10 adapter edge cases for the agent-database ingest.
 *
 * tests/test_ingest_streaming.cpp (INGEST-RSS-E2E) proves the RSS bound and
 * the main hygiene rules.  This file covers the documented per-adapter edge
 * cases that it does not, each with a negative control:
 *
 *   1. Codex role="developer" is stored as role="system" (never "user");
 *      a control role="user" row stays "user".
 *   2. A forked rollout `<parent_uuid>_<fork_uuid>.jsonl` inherits the
 *      parent thread's cwd instead of UNSCOPED; a non-fork rollout whose
 *      uuid is in no catalog stays UNSCOPED.
 *   3. goals_1.sqlite `thread_goals` rows are stored as role="goal",
 *      kind="goal_charter"; an empty objective is skipped.
 *   4. hookPrompt `fragments[].text` are all extracted, joined by newline;
 *      a control userMessage stays user.
 *   5. A reasoning item with empty summary AND content yields 0 rows; one
 *      with a summary yields 1 row.
 *   6. state.vscdb ItemTable secret keys (auth/oauth/token) are never read
 *      or stored; a normal setting in the same table is.
 *   7. Codex "# Context from my IDE setup: ... ## My request for Codex:" is
 *      split: only the request is a record, the header is quarantined; a
 *      plain control prompt is stored verbatim.
 *   8. Antigravity PLANNER_RESPONSE extracts only the top-level "content";
 *      "text" nested inside a tool_call object is never ingested.
 *
 * Every fixture is synthetic and lives under
 * fs::temp_directory_path()/test_ingest_adapters_<pid>/; the operator's real
 * agent databases are never opened.
 */

#include "cyber/agent_db_ingest.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;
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

/* ---------------------------------------------------------------- sqlite */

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

/* Read-only scalar query; -1 on any failure. */
int64_t try_scalar(const fs::path& p, const std::string& sql) {
    sqlite3* h = nullptr;
    if (SqliteApi::get().open_v2(p.string().c_str(), &h, SQLITE_OPEN_READONLY, nullptr) !=
        SQLITE_OK) {
        return -1;
    }
    sqlite3_stmt* st = nullptr;
    int64_t       v  = -1;
    if (SqliteApi::get().prepare_v2(h, sql.c_str(), -1, &st, nullptr) == SQLITE_OK &&
        st != nullptr) {
        if (SqliteApi::get().step(st) == SQLITE_ROW) v = SqliteApi::get().column_int64(st, 0);
        SqliteApi::get().finalize(st);
    }
    SqliteApi::get().close_v2(h);
    return v;
}

int64_t scalar_db(const fs::path& p, const std::string& sql) {
    const int64_t v = try_scalar(p, sql);
    if (v < 0) std::cerr << "scalar query failed on " << p << ": " << sql << "\n";
    return v;
}

std::string scalar_text(const fs::path& p, const std::string& sql) {
    sqlite3* h = nullptr;
    if (SqliteApi::get().open_v2(p.string().c_str(), &h, SQLITE_OPEN_READONLY, nullptr) !=
        SQLITE_OK) {
        return {};
    }
    sqlite3_stmt* st = nullptr;
    std::string   v;
    if (SqliteApi::get().prepare_v2(h, sql.c_str(), -1, &st, nullptr) == SQLITE_OK &&
        st != nullptr) {
        if (SqliteApi::get().step(st) == SQLITE_ROW) {
            const unsigned char* t = SqliteApi::get().column_text(st, 0);
            if (t != nullptr) v = reinterpret_cast<const char*>(t);
        }
        SqliteApi::get().finalize(st);
    }
    SqliteApi::get().close_v2(h);
    return v;
}

/* Every value of the first column, in query order. */
std::vector<std::string> scalar_texts(const fs::path& p, const std::string& sql) {
    std::vector<std::string> out;
    sqlite3*                 h = nullptr;
    if (SqliteApi::get().open_v2(p.string().c_str(), &h, SQLITE_OPEN_READONLY, nullptr) !=
        SQLITE_OK) {
        return out;
    }
    sqlite3_stmt* st = nullptr;
    if (SqliteApi::get().prepare_v2(h, sql.c_str(), -1, &st, nullptr) == SQLITE_OK &&
        st != nullptr) {
        while (SqliteApi::get().step(st) == SQLITE_ROW) {
            const unsigned char* t = SqliteApi::get().column_text(st, 0);
            out.emplace_back(t != nullptr ? reinterpret_cast<const char*>(t) : "");
        }
        SqliteApi::get().finalize(st);
    }
    SqliteApi::get().close_v2(h);
    return out;
}

/* ------------------------------------------------------------------ text */

/* Rewrites a value as a JSON string literal. */
std::string json_quote(std::string_view s) {
    std::string out = "\"";
    out.reserve(s.size() + 2);
    for (const char raw : s) {
        const unsigned char c = static_cast<unsigned char>(raw);
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(raw);
                }
        }
    }
    out += '"';
    return out;
}

/* SQL text literal (single quotes doubled; SQLite honours no backslash). */
std::string sql_quote(std::string_view s) {
    std::string out = "'";
    out.reserve(s.size() + 2);
    for (const char c : s) {
        if (c == '\'') out += "''";
        else out.push_back(c);
    }
    out += '\'';
    return out;
}

void write_file(const fs::path& p, const std::string& content) {
    std::ofstream out(p, std::ios::binary);
    out << content;
}

/* Ingests exactly `paths` into `out`; returns the stats.  A typed error is
 * reported instead of letting a broken fixture pass silently. */
cyber::ingest::IngestStats run_ingest(const fs::path& out, const std::vector<fs::path>& paths,
                                     size_t expected_sources) {
    std::string              derr;
    std::vector<std::string> p;
    p.reserve(paths.size());
    for (const auto& path : paths) p.push_back(path.string());
    const auto sources = cyber::ingest::discover_agent_dbs_at(p, &derr);
    CHECK(sources.size() == expected_sources);
    std::string ierr;
    const auto  st = cyber::ingest::ingest(sources, out.string(), &ierr);
    if (!ierr.empty()) {
        std::cerr << "ingest error: " << ierr << "\n";
        ++g_fail;
    }
    return st;
}

/* thread_items fixture: the Codex per-thread item log. */
sqlite3* thread_items_db(const fs::path& p) {
    sqlite3* db = create_db(p);
    exec(db,
         "CREATE TABLE thread_items(thread_id TEXT, item_type TEXT, item_json TEXT, "
         "created_at_ms INTEGER);");
    return db;
}

void insert_item(sqlite3* db, const std::string& thread, const std::string& type,
                 const std::string& json, int64_t ts) {
    exec(db, "INSERT INTO thread_items VALUES(" + sql_quote(thread) + "," + sql_quote(type) +
                 "," + sql_quote(json) + "," + std::to_string(ts) + ");");
}

} // namespace

int main() {
    std::error_code ec;
    const fs::path  root =
        fs::temp_directory_path() / ("test_ingest_adapters_" + std::to_string(::getpid()));
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    CHECK(!ec);

    /* =========================================================== 1. Codex role
     * role="developer" is a system-level instruction: normalize_role maps it
     * to "system", never "user".  Control: an explicit user row stays user. */
    {
        const fs::path db_path = root / "thread_history_dev.sqlite";
        sqlite3*       db      = create_db(db_path);
        exec(db, "CREATE TABLE threads(id TEXT PRIMARY KEY, cwd TEXT);");
        exec(db, "INSERT INTO threads VALUES('t-dev','/work/devproj');");
        exec(db,
             "CREATE TABLE thread_turns(thread_id TEXT, role TEXT, text TEXT, ts INTEGER);");
        exec(db,
             "INSERT INTO thread_turns VALUES('t-dev','developer',"
             "'Developer-level guidance for the session.',1767225600000);");
        exec(db,
             "INSERT INTO thread_turns VALUES('t-dev','user',"
             "'Please refactor the parser.',1767225601000);");
        close_db(db);

        const fs::path out = root / "dev_out.db";
        const auto     st  = run_ingest(out, {db_path}, 1);
        CHECK(st.records == 2);
        CHECK(scalar_db(out,
                        "SELECT COUNT(*) FROM records WHERE role='system' AND "
                        "text='Developer-level guidance for the session.'") == 1);
        /* The deliverable's "never user": the developer text has no user row. */
        CHECK(scalar_db(out,
                        "SELECT COUNT(*) FROM records WHERE role='user' AND "
                        "text='Developer-level guidance for the session.'") == 0);
        CHECK(scalar_db(out,
                        "SELECT COUNT(*) FROM records WHERE role='user' AND "
                        "text='Please refactor the parser.'") == 1);
        /* The thread catalog attributes both rows; nothing is UNSCOPED. */
        CHECK(scalar_db(out, "SELECT COUNT(*) FROM records WHERE project_root='/work/devproj'") ==
              2);
    }

    /* ================================================= 1b. Codex JSONL role
     * The rollout/JSONL path must also map an explicit role="developer" to
     * system ("never user" per Plan 30 §1.10 item 11).  Control: an explicit
     * role="user" line stays user. */
    {
        const std::string uuid = "44444444-4444-4444-8444-444444444444";
        const fs::path    jl   = root / ("rollout-2026-01-01T00-00-03-" + uuid + ".jsonl");
        write_file(jl,
                   "{\"session_id\":\"sess-dev\",\"role\":\"developer\","
                   "\"text\":\"Developer rollout instruction.\"}\n"
                   "{\"session_id\":\"sess-dev\",\"role\":\"user\","
                   "\"text\":\"Normal user rollout instruction.\"}\n");

        const fs::path out = root / "dev_jsonl_out.db";
        const auto     st  = run_ingest(out, {jl}, 1);
        CHECK(st.records == 2);
        CHECK(scalar_text(
                  out, "SELECT role FROM records WHERE text='Developer rollout instruction.'") ==
              "system");
        /* The deliverable's "never user": no user row carries dev text. */
        CHECK(scalar_db(out,
                        "SELECT COUNT(*) FROM records WHERE role='user' AND "
                        "text='Developer rollout instruction.'") == 0);
        /* The role mapping does not rewrite the record kind. */
        CHECK(scalar_text(
                  out, "SELECT kind FROM records WHERE text='Developer rollout instruction.'") ==
              "message");
        /* Control: a normal user line is untouched. */
        CHECK(scalar_text(
                  out, "SELECT role FROM records WHERE text='Normal user rollout instruction.'") ==
              "user");
    }

    /* ====================================================== 2. Forked rollout
     * `<parent_uuid>_<fork_uuid>.jsonl` inherits the parent thread's cwd; a
     * rollout whose uuid is in no catalog is UNSCOPED (never guessed). */
    {
        const std::string parent = "11111111-1111-4111-8111-111111111111";
        const std::string fork   = "22222222-2222-4222-8222-222222222222";
        const std::string lonely = "33333333-3333-4333-8333-333333333333";

        const fs::path state = root / "codex_state.sqlite";
        sqlite3*       db    = create_db(state);
        exec(db, "CREATE TABLE threads(id TEXT PRIMARY KEY, cwd TEXT);");
        exec(db, "INSERT INTO threads VALUES(" + sql_quote(parent) + ",'/work/forkproj');");
        close_db(db);

        const fs::path fork_jl =
            root / ("rollout-2026-01-01T00-00-00-" + parent + "_" + fork + ".jsonl");
        write_file(fork_jl,
                   "{\"role\":\"user\",\"content\":\"fork inherited prompt\","
                   "\"timestamp\":\"2026-01-01T00:00:01Z\"}\n");
        const fs::path control_jl =
            root / ("rollout-2026-01-01T00-00-02-" + lonely + ".jsonl");
        write_file(control_jl,
                   "{\"role\":\"user\",\"content\":\"non-fork prompt\","
                   "\"timestamp\":\"2026-01-01T00:00:02Z\"}\n");

        const fs::path out = root / "fork_out.db";
        run_ingest(out, {state, fork_jl, control_jl}, 3);
        CHECK(scalar_text(out,
                          "SELECT project_root FROM records WHERE text='fork inherited prompt'") ==
              "/work/forkproj");
        CHECK(scalar_text(out, "SELECT project_root FROM records WHERE text='non-fork prompt'") ==
              "UNSCOPED");
    }

    /* ========================================================= 3. goals_1
     * thread_goals(thread_id, objective, status, created_at_ms) -> role=goal,
     * kind=goal_charter.  An empty objective is skipped, not stored empty. */
    {
        const fs::path goals = root / "goals_1.sqlite";
        sqlite3*       db    = create_db(goals);
        exec(db,
             "CREATE TABLE thread_goals(thread_id TEXT, objective TEXT, status TEXT, "
             "created_at_ms INTEGER);");
        exec(db,
             "INSERT INTO thread_goals VALUES('thread-goal-1','Ship the ingest adapter',"
             "'paused',1767225600000);");
        exec(db,
             "INSERT INTO thread_goals VALUES('thread-goal-2','   ','active',"
             "1767225601000);");
        close_db(db);

        const fs::path out = root / "goals_out.db";
        const auto     st  = run_ingest(out, {goals}, 1);
        CHECK(st.records == 1);
        CHECK(st.skipped >= 1); /* the empty objective */
        CHECK(scalar_text(out, "SELECT role FROM records LIMIT 1") == "goal");
        CHECK(scalar_text(out, "SELECT kind FROM records LIMIT 1") == "goal_charter");
        CHECK(scalar_text(out, "SELECT text FROM records LIMIT 1") == "Ship the ingest adapter");
        /* Control: the fixture really holds status='paused', and it never
         * leaks into conversation text. */
        CHECK(try_scalar(goals, "SELECT COUNT(*) FROM thread_goals WHERE status='paused'") == 1);
        CHECK(scalar_db(out, "SELECT COUNT(*) FROM records WHERE text LIKE '%paused%'") == 0);

        /* The goal lifecycle state round-trips through metadata_json. */
        const auto cols = cyber::ingest::columns(out.string(), "records");
        CHECK(std::find(cols.begin(), cols.end(), "metadata_json") != cols.end());
        CHECK(scalar_text(out, "SELECT metadata_json FROM records LIMIT 1") ==
              "{\"goal_status\":\"paused\"}");
        /* Control: the skipped empty-objective row (status='active') is still
         * skipped, so its status is never persisted either. */
        CHECK(scalar_db(out, "SELECT COUNT(*) FROM records WHERE metadata_json LIKE '%active%'") ==
              0);
        CHECK(scalar_db(out, "SELECT COUNT(*) FROM records") == 1);
    }

    /* ====================================================== 4. hookPrompt
     * Every `fragments[].text` is extracted and joined by a newline. */
    {
        const fs::path db_path = root / "thread_history_hook.sqlite";
        sqlite3*       db      = thread_items_db(db_path);
        insert_item(db, "t-hook", "hookPrompt",
                    "{\"fragments\":[{\"text\":\"Fragment one.\"},"
                    "{\"text\":\"Fragment two.\"}]}",
                    1767225600000);
        insert_item(db, "t-hook", "userMessage",
                    "{\"content\":[{\"type\":\"text\",\"text\":\"Control user message.\"}]}",
                    1767225601000);
        close_db(db);

        const fs::path out = root / "hook_out.db";
        run_ingest(out, {db_path}, 1);
        /* Exact records, in chronological order: one hookPrompt row with both
         * fragments newline-joined, then the untouched control userMessage. */
        const std::vector<std::string> expected = {"Fragment one.\nFragment two.",
                                                  "Control user message."};
        CHECK(scalar_texts(out, "SELECT text FROM records ORDER BY ts_ms") == expected);
        CHECK(scalar_text(out, "SELECT kind FROM records WHERE role='system'") == "hook_prompt");
        CHECK(scalar_text(out, "SELECT text FROM records WHERE role='user'") ==
              "Control user message.");
        CHECK(scalar_db(out, "SELECT COUNT(*) FROM records") == 2);
    }

    /* ====================================================== 5. reasoning
     * An empty reasoning shell (summary AND content empty) yields 0 rows; a
     * reasoning item with a summary yields exactly 1. */
    {
        const fs::path db_path = root / "thread_history_reasoning.sqlite";
        sqlite3*       db      = thread_items_db(db_path);
        insert_item(db, "t-r", "reasoning", "{\"summary\":[],\"content\":[]}", 1767225600000);
        insert_item(db, "t-r", "reasoning",
                    "{\"summary\":[\"Reasoned about the merge.\"],\"content\":[]}",
                    1767225601000);
        close_db(db);

        const fs::path out = root / "reasoning_out.db";
        run_ingest(out, {db_path}, 1);
        CHECK(scalar_db(out, "SELECT COUNT(*) FROM records WHERE role='reasoning'") == 1);
        CHECK(scalar_text(out, "SELECT text FROM records WHERE role='reasoning'") ==
              "Reasoned about the merge.");
        CHECK(scalar_db(out, "SELECT COUNT(*) FROM records") == 1);
        CHECK(scalar_db(out, "SELECT COUNT(*) FROM records WHERE text LIKE '%summary%'") == 0);
    }

    /* ===================================================== 6. state.vscdb
     * Credential keys are filtered in SQL, before their value is read.  Each
     * denied value is a JSON object that WOULD be stored as a record if it
     * were read, so their absence is a real negative control. */
    {
        const fs::path vscdb = root / "state.vscdb";
        sqlite3*       db    = create_db(vscdb);
        exec(db, "CREATE TABLE ItemTable(key TEXT PRIMARY KEY, value TEXT);");
        exec(db,
             "INSERT INTO ItemTable VALUES"
             "('antigravityAuthStatus','{\"content\":\"AUTH_SECRET_VALUE\","
             "\"session_id\":\"s-auth\"}'),"
             "('antigravityUnifiedStateSync.oauthToken','{\"content\":\"OAUTH_SECRET_VALUE\","
             "\"session_id\":\"s-oauth\"}'),"
             "('normalSetting','{\"content\":\"Normal setting text.\","
             "\"session_id\":\"s-normal\"}');");
        close_db(db);

        const fs::path out = root / "vscdb_out.db";
        run_ingest(out, {vscdb}, 1);
        CHECK(scalar_db(out, "SELECT COUNT(*) FROM records") == 1);
        CHECK(scalar_text(out, "SELECT text FROM records LIMIT 1") == "Normal setting text.");
        CHECK(scalar_db(out, "SELECT COUNT(*) FROM records WHERE text LIKE '%SECRET_VALUE%'") == 0);
        CHECK(scalar_db(out,
                        "SELECT COUNT(*) FROM quarantine_records WHERE text LIKE "
                        "'%SECRET_VALUE%'") == 0);
    }

    /* ======================================================= 7. IDE setup
     * The header is boilerplate: the record is the request, the header is
     * quarantined (metadata), and a plain prompt is stored verbatim. */
    {
        const fs::path db_path = root / "thread_history_ide.sqlite";
        sqlite3*       db      = thread_items_db(db_path);
        const std::string raw = "# Context from my IDE setup:\nOpen tabs: a.cpp\n"
                                "## My request for Codex:\nFix the off-by-one in the parser.";
        insert_item(db, "t-ide", "userMessage",
                    "{\"content\":[{\"type\":\"text\",\"text\":" + json_quote(raw) + "}]}",
                    1767225600000);
        insert_item(db, "t-ide", "userMessage",
                    "{\"content\":[{\"type\":\"text\",\"text\":\"Plain control prompt.\"}]}",
                    1767225601000);
        close_db(db);

        const fs::path out = root / "ide_out.db";
        run_ingest(out, {db_path}, 1);
        CHECK(scalar_db(out,
                        "SELECT COUNT(*) FROM records WHERE "
                        "text='Fix the off-by-one in the parser.'") == 1);
        CHECK(scalar_db(out, "SELECT COUNT(*) FROM records WHERE text LIKE '%IDE setup%'") == 0);
        /* Control: the header-less prompt is untouched. */
        CHECK(scalar_db(out,
                        "SELECT COUNT(*) FROM records WHERE text='Plain control prompt.'") == 1);
        /* The header is preserved outside project memory, with its reason. */
        CHECK(scalar_db(out,
                        "SELECT COUNT(*) FROM quarantine_records WHERE "
                        "reason='codex-ide-context'") == 1);
        CHECK(scalar_text(out,
                          "SELECT text FROM quarantine_records WHERE "
                          "reason='codex-ide-context'")
                  .find("Open tabs: a.cpp") != std::string::npos);
        CHECK(scalar_text(out,
                          "SELECT role FROM quarantine_records WHERE "
                          "reason='codex-ide-context'") == "system");
    }

    /* ==================================================== 8. Antigravity
     * PLANNER_RESPONSE: only the top-level "content" is conversation.  A
     * nested tool_call object repeats "type"/"text"; none of it is ingested.
     * 19-digit nanosecond stamps normalize to epoch ms. */
    {
        const fs::path jl = root / "transcript_full.jsonl";
        std::ofstream  out(jl, std::ios::binary);
        out << "{\"type\":\"PLANNER_RESPONSE\",\"content\":\"Top level planner answer.\","
               "\"tool_call\":{\"type\":\"text\",\"text\":\"NESTED_TOOL_OUTPUT\"},"
               "\"timestamp\":\"1767225600123456789\"}\n";
        out << "{\"type\":\"USER_INPUT\",\"content\":"
            << json_quote("<USER_REQUEST>Please summarize the transcript.</USER_REQUEST>"
                          "<ADDITIONAL_METADATA>{\"noise\":1}</ADDITIONAL_METADATA>")
            << ",\"timestamp\":\"1767225600000000000\"}\n";
        out.close();

        const fs::path out_db = root / "antigravity_out.db";
        run_ingest(out_db, {jl}, 1);
        CHECK(scalar_db(out_db, "SELECT COUNT(*) FROM records") == 2);
        CHECK(scalar_db(out_db,
                        "SELECT COUNT(*) FROM records WHERE text LIKE '%NESTED_TOOL_OUTPUT%'") ==
              0);
        CHECK(scalar_db(out_db,
                        "SELECT COUNT(*) FROM records WHERE role='assistant' AND "
                        "text='Top level planner answer.'") == 1);
        /* Control: the USER_INPUT wrapper is unwrapped, not stored. */
        CHECK(scalar_db(out_db,
                        "SELECT COUNT(*) FROM records WHERE role='user' AND "
                        "text='Please summarize the transcript.'") == 1);
        CHECK(scalar_db(out_db,
                        "SELECT COUNT(*) FROM records WHERE text LIKE '%USER_REQUEST%'") == 0);
        CHECK(scalar_db(out_db,
                        "SELECT ts_ms FROM records WHERE text='Top level planner answer.'") ==
              1767225600123LL);
    }

    if (g_fail == 0) {
        fs::remove_all(root, ec);
        std::cout << "test_ingest_adapters: PASS\n";
        return 0;
    }
    std::cerr << "test_ingest_adapters: " << g_fail << " failure(s); fixtures kept at " << root
              << "\n";
    return 1;
}
