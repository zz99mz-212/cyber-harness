/*
 * Streaming-ingest G04 certification test.
 *
 * Proves, end to end and with real measurements, that a cold ingest of an
 * OpenCode v2 store, a Codex thread-history store and an Antigravity
 * transcript_full.jsonl:
 *
 *   - completes with a peak RSS below 256 MiB (getrusage.ru_maxrss of the
 *     ingest subprocess, measured with wait4),
 *   - stores no raw JSON envelope (an OpenCode v2 tool part carrying a 1 MiB
 *     JSON blob and a Codex commandExecution carrying 2 MiB of stdout are
 *     never ingested),
 *   - stores no year-58,000 timestamp (a 19-digit nanosecond stamp is
 *     normalized to epoch ms; every stored ts is in 2020..2030),
 *   - stores no sk-/Bearer secret (neither in the ledger nor in the exported
 *     markdown),
 *   - tags auto-dispatch and cron prompts while leaving a human prompt
 *     untagged,
 *   - serves an FTS5 MATCH in under 5 ms,
 *   - and, on a second incremental run, ingests 0 new rows / 0 duplicates in
 *     under 500 ms.
 *
 * The [MEASURE] line reports raw_json_blob_rows: the number of stored rows
 * whose text is a raw JSON envelope (an object carrying tool/patch/snapshot
 * keys) rather than extracted prose.  It is 0 for the three-store run and 1
 * for control D, which ingests a JSON envelope through the verbatim
 * user_body/agent_body path, so the counter is proven to see one when stored.
 *
 * It also reports year_58000_timestamps and secret_reads, both computed from
 * the rows the clean three-store run actually persisted (both 0):
 *   - year_58000_timestamps: stored rows whose ts_ms falls outside 2020..2030.
 *     Control B persists a raw 19-digit nanosecond stamp as milliseconds
 *     (~year 58,000) and the same counter must report exactly that one.
 *   - secret_reads: stored rows that came from a credential-bearing
 *     state.vscdb key (the adapter's deny-list needles).  A stored row can
 *     only exist if the adapter SELECTed that source row, so it is a read
 *     witness.  Control E ingests one ItemTable as .vscdb (the key is filtered
 *     in SQL: 0) and renamed to .db (deny-list bypassed: 1); a sentinel in the
 *     credential value proves whether the value was read at all.
 *
 * Negative controls:
 *   (A) a simulated interrupt (SIGKILL) keeps the committed prefix; resuming
 *       recovers the full set with no loss and no duplicate.  Advancing the
 *       streaming watermark past the committed rows (the failure mode the
 *       same-transaction watermark write prevents) loses rows on resume.
 *   (B) a 19-digit nanosecond value is year 58,000 when a path does not
 *       normalize it (OpenCode v2 time_created is read raw) and 2026 when the
 *       Antigravity path normalizes the identical value.
 *   (C) the production BoundedMap keeps a fixed allocation under millions of
 *       inserts (evicting), while an unbounded std::set of the same keys grows
 *       linearly with every key it holds.
 *
 * Every fixture is synthetic and lives under
 * fs::temp_directory_path()/test_ingest_<pid>/; the operator's real agent
 * databases are never touched.
 */

#include "cyber/agent_db_ingest.hpp"
#include "cyber/bounded_containers.hpp"
#include "cyber/memory_query.hpp"
#include "cyber/sqlite_dyn.hpp"

#include "rss_budget.hpp"

#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
using SqliteApi = cyber::sqlite::Api;
using Clock     = std::chrono::steady_clock;

static int g_fail = 0;

#define CHECK(cond)                                                                 \
    do {                                                                            \
        if (!(cond)) {                                                              \
            std::cerr << "FAIL " << __LINE__ << ": " #cond "\n";                     \
            ++g_fail;                                                               \
        }                                                                           \
    } while (0)

namespace {

/* ---------------------------------------------------------------- constants */

constexpr int64_t kBaseMs    = 1767225600000LL; /* 2026-01-01T00:00:00Z */
constexpr int64_t kMinSaneMs = 1577836800000LL; /* 2020-01-01 */
constexpr int64_t kMaxSaneMs = 1893456000000LL; /* 2030-01-01 */
constexpr size_t  kMiB       = 1u << 20;

/* ------------------------------------------------------ sanitizer scaling */

/* The RSS and latency budgets below are calibrated for the optimized build.
 * TSan instruments every load/store in SQLite and the adapters and keeps a
 * shadow mapping for every touched byte, so a fixed 256 MiB peak-RSS ceiling
 * and a 120 s watermark wait measure the instrumentation, not the product.
 * The native bounds stay byte-identical; only a sanitizer lane scales them.
 *
 * Measured on this host, same binary and same fixture:
 *   cold three-store ingest peak RSS: native 73.0 MiB, TSan 266.6 MiB
 *     -> instrumentation overhead ~194 MiB; the TSan ceiling is the native
 *        256 MiB product bound plus a 256 MiB allowance (= 512 MiB), still a
 *        finite ceiling that an unbounded ingest would cross.
 *   ASan+UBSan: native 74.0 MiB, ASan 930.4 MiB
 *     -> shadow, redzones and the freed-chunk quarantine.  The ASan allowance
 *        is 1024 MiB over the same 256 MiB product bound (= 1280 MiB), a
 *        finite ceiling an unbounded ingest would still cross.
 *   incremental second run:           native 20-56 ms, TSan 397-646 ms
 *     -> 7x-19.7x.
 *   the 5,000-row watermark wait: native 5.45 s (this host) to 6.9 s,
 *     TSan 53.2-74.4 s (<= 9.8x), ASan 61.0-89.1 s (<= 16.3x).
 * The timing budget uses 16x for TSan (next power of two above 9.8x) and 32x
 * for ASan (next power of two above the worst measured 16.3x), both finite: the
 * 120 s watermark wait becomes 1920 s / 3840 s, not infinity, and a wait that
 * succeeds returns immediately.  CYBER_TEST_LATENCY_SCALE overrides the factor. */
const test_support::RssBudget kIngestRssBudget{256 * test_support::kMib,
                                               1024 * test_support::kMib,
                                               256 * test_support::kMib,
                                               "ingest subprocess peak RSS"};

constexpr bool kTimingSanitized =
    test_support::active_sanitizer() == test_support::SanitizerKind::Address ||
    test_support::active_sanitizer() == test_support::SanitizerKind::Thread;

constexpr double kTsanTimingScale = 16.0;
constexpr double kAsanTimingScale = 32.0;

double timing_scale() {
    if (const char* raw = std::getenv("CYBER_TEST_LATENCY_SCALE")) {
        const double parsed = std::atof(raw);
        if (parsed > 0.0) return parsed;
    }
    switch (test_support::active_sanitizer()) {
        case test_support::SanitizerKind::Address: return kAsanTimingScale;
        case test_support::SanitizerKind::Thread:  return kTsanTimingScale;
        default:                                  return 1.0;
    }
}

/* Exactly the native constant when unsanitized. */
double rss_ceiling_mib() { return kIngestRssBudget.ceiling_mib(); }
double timing_budget(double native) { return kTimingSanitized ? native * timing_scale() : native; }

/* The 120 s watermark wait as a reported budget: native unchanged, a finite
 * measured scale under ASan/TSan, and a [TIMING-BUDGET] line naming the one
 * actually used. */
test_support::TimingBudget watermark_budget() {
    test_support::TimingBudget b{120000.0, kAsanTimingScale, kTsanTimingScale,
                                 "ingest watermark wait"};
    if (const char* raw = std::getenv("CYBER_TEST_LATENCY_SCALE")) {
        const double parsed = std::atof(raw);
        if (parsed > 0.0) {
            b.asan_scale = parsed;
            b.tsan_scale = parsed;
        }
    }
    return b;
}

/* ------------------------------------------------------------------ sqlite */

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

std::string slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

/* Read-only scalar query; -1 on any failure (missing file, missing table,
 * store locked by a writer in a way a reader cannot bypass). */
int64_t try_scalar(const fs::path& p, const std::string& sql) {
    sqlite3* h = nullptr;
    if (SqliteApi::get().open_v2(p.string().c_str(), &h, SQLITE_OPEN_READONLY, nullptr) !=
        SQLITE_OK) {
        close_db(h); /* sqlite3_open_v2 allocates the handle even on failure */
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
        close_db(h); /* sqlite3_open_v2 allocates the handle even on failure */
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

/* Counts stored rows whose text is a raw JSON envelope instead of prose: a
 * JSON object carrying tool/patch/snapshot keys.  That is the shape a generic
 * scanner dumps when an adapter fails to extract a text field; the dedicated
 * adapters extract the field (or skip the row) and never store the envelope.
 * The CASE keeps json_type/json_extract off non-JSON text (they raise on it). */
int64_t raw_json_blob_rows(const fs::path& p) {
    return scalar_db(
        p,
        "SELECT COUNT(*) FROM records WHERE CASE WHEN json_valid(text) THEN "
        "(json_type(text)='object' AND (json_extract(text,'$.tool') IS NOT NULL "
        "OR json_extract(text,'$.patch') IS NOT NULL "
        "OR json_extract(text,'$.snapshot') IS NOT NULL)) ELSE 0 END");
}

/* Counts stored rows whose normalized timestamp lands outside a sane epoch-ms
 * window (2020..2030).  A 19-digit nanosecond value persisted as if it were
 * milliseconds (~year 58,000) is exactly what this catches. */
int64_t year_58000_timestamps(const fs::path& p) {
    return scalar_db(p, "SELECT COUNT(*) FROM records WHERE ts_ms < " +
                            std::to_string(kMinSaneMs) + " OR ts_ms > " +
                            std::to_string(kMaxSaneMs));
}

/* The state.vscdb credential deny-list needles (is_denied_vscdb_key in
 * src/adapter/agent_db_ingest.cpp): the key/value adapter filters exactly these
 * in SQL before it reads a value. */
constexpr const char* kVscdbDenyNeedles[] = {"auth",   "token",  "oauth",      "secret",
                                            "cookie", "password", "credential"};

std::string credential_key_predicate(std::string_view column) {
    std::string pred;
    for (const char* needle : kVscdbDenyNeedles) {
        if (!pred.empty()) pred += " OR ";
        pred += "instr(lower(" + std::string(column) + "),'" + needle + "') > 0";
    }
    return pred;
}

/* Secret-bearing source rows actually read.  A persisted row whose session id
 * is a credential-bearing key can only exist if the adapter SELECTed that
 * source row (the value column was fetched), so the row is the read witness.
 * Kept and quarantined rows both count: a framed row was still read. */
int64_t secret_reads(const fs::path& p) {
    const std::string pred = credential_key_predicate("session_id");
    return scalar_db(p, "SELECT (SELECT COUNT(*) FROM records WHERE " + pred +
                            ") + (SELECT COUNT(*) FROM quarantine_records WHERE " + pred +
                            ")");
}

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

/* Rewrites a value as a SQL text literal (single quotes doubled; SQLite does
 * not honour backslash escapes). */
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

/* ------------------------------------------------------------ fixtures */

/* A deterministic filler paragraph; `salt` keeps every row unique so dedupe
 * and the bounded pre-filter see real distinct content. */
std::string filler(size_t salt, size_t target_bytes) {
    std::string text = "stream row " + std::to_string(salt) + ": ";
    while (text.size() < target_bytes) {
        text += "the ingest adapter reads one row at a time, redacts secrets, screens it "
                "through the airlock and commits in bounded batches. ";
    }
    return text;
}

/* OpenCode v2 conversation store: project/session_v2/session_message/
 * session_part, ~50 MB of conversational text, one 1 MiB tool JSON blob. */
void make_opencode_db(const fs::path& p) {
    sqlite3* db = create_db(p);
    exec(db, "CREATE TABLE project(id TEXT PRIMARY KEY, worktree TEXT);");
    exec(db,
         "CREATE TABLE session_v2(id TEXT PRIMARY KEY, project_id TEXT, directory TEXT, "
         "title TEXT);");
    exec(db,
         "CREATE TABLE session_message(id TEXT PRIMARY KEY, session_id TEXT, type TEXT, "
         "data TEXT, time_created INTEGER);");
    exec(db,
         "CREATE TABLE session_part(id TEXT PRIMARY KEY, session_id TEXT, type TEXT, "
         "data TEXT, time_created INTEGER);");
    exec(db, "INSERT INTO project VALUES('p1','/work/alpha');");
    exec(db, "INSERT INTO session_v2 VALUES('s1','p1','/work/alpha','streaming lane');");

    auto message = [&](int i, const std::string& text, int64_t ts) {
        const std::string data = "{\"text\":" + json_quote(text) + "}";
        exec(db, "INSERT INTO session_message VALUES('m" + std::to_string(i) +
                     "','s1','user'," + sql_quote(data) + "," + std::to_string(ts) + ");");
    };
    message(0, "Refactor the quasar module so the parser streams input.", kBaseMs + 1000);
    message(1, "Execute the attached task brief: lane INGEST-RSS-E2E.", kBaseMs + 2000);
    message(2, "[CRON 3/60] scheduled monitor CHECK 1/4", kBaseMs + 3000);
    message(3,
            "Rotate my key sk-ABCDEFGH12345678 and the header "
            "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig today.",
            kBaseMs + 4000);

    /* 500 conversational parts x 100 KiB ~= 50 MB. */
    for (int i = 0; i < 500; ++i) {
        const std::string text = filler(static_cast<size_t>(i), 100 * 1024);
        const std::string data = "{\"text\":" + json_quote(text) + "}";
        exec(db, "INSERT INTO session_part VALUES('t" + std::to_string(i) +
                     "','s1','text'," + sql_quote(data) + "," +
                     std::to_string(kBaseMs + 10000 + i) + ");");
    }
    /* One tool part whose data is a 1 MiB raw JSON blob.  The dedicated
     * adapter never selects type='tool'; a generic scanner would. */
    {
        std::string blob = "TOOL_BLOB_MARKER ";
        blob.resize(kMiB, 'x');
        const std::string tool_data =
            "{\"type\":\"tool\",\"tool\":\"bash\",\"state\":{\"output\":" + json_quote(blob) + "}}";
        exec(db, "INSERT INTO session_part VALUES('tool1','s1','tool'," +
                     sql_quote(tool_data) + "," + std::to_string(kBaseMs + 90000) + ");");
    }
    close_db(db);
}

/* Codex thread-history store: thread_items with a commandExecution holding
 * 2 MiB of stdout and an empty reasoning shell, plus a thread catalog that
 * attributes the thread to a project. */
void make_codex_db(const fs::path& p) {
    sqlite3* db = create_db(p);
    exec(db, "CREATE TABLE threads(id TEXT PRIMARY KEY, cwd TEXT);");
    exec(db, "INSERT INTO threads VALUES('t1','/work/codexproj');");
    exec(db,
         "CREATE TABLE thread_items(thread_id TEXT, item_type TEXT, item_json TEXT, "
         "created_at_ms INTEGER);");
    auto item = [&](const std::string& type, const std::string& json, int64_t ts) {
        exec(db, "INSERT INTO thread_items VALUES('t1'," + sql_quote(type) + "," +
                     sql_quote(json) + "," + std::to_string(ts) + ");");
    };
    item("userMessage",
         "{\"content\":[{\"type\":\"text\",\"text\":\"Explain the codex adapter pushdown.\"}]}",
         kBaseMs + 100);
    item("agentMessage",
         "{\"text\":\"The codex adapter pushes extraction into SQL.\",\"phase\":\"final_answer\"}",
         kBaseMs + 200);
    item("reasoning", "{\"summary\":[],\"content\":[]}", kBaseMs + 300); /* empty shell */
    item("reasoning", "{\"summary\":[\"Considering the pushdown ordering.\"],\"content\":[]}",
         kBaseMs + 400);
    {
        std::string stdout_blob = "COMMAND_STDOUT_MARKER ";
        stdout_blob.resize(2 * kMiB, 'y');
        item("commandExecution",
             "{\"command\":\"ls -R\",\"stdout\":" + json_quote(stdout_blob) + "}", kBaseMs + 500);
    }
    close_db(db);
}

/* Antigravity transcript: top-level type/content/timestamp, a 19-digit
 * nanosecond stamp and a <USER_REQUEST> wrapper.  Padded over 1 MiB so the
 * second run is short-circuited by the file watermark. */
void make_antigravity_jsonl(const fs::path& p) {
    std::ofstream out(p, std::ios::binary);
    const std::string user =
        "<USER_REQUEST>Summarize the antigravity transcript pipeline.</USER_REQUEST>"
        "<ADDITIONAL_METADATA>{\"noise\":1}</ADDITIONAL_METADATA>";
    out << "{\"type\":\"USER_INPUT\",\"content\":" << json_quote(user)
        << ",\"timestamp\":\"1767225600123456789\"}\n";
    out << "{\"type\":\"PLANNER_RESPONSE\",\"content\":"
        << json_quote("The pipeline reads top-level content only.")
        << ",\"timestamp\":\"1767225601123456789\"}\n";
    /* Pad the file over 1 MiB with many medium lines (never one giant record:
     * the per-record cap is a separate invariant). */
    for (int i = 0; i < 200; ++i) {
        out << "{\"type\":\"PLANNER_RESPONSE\",\"content\":" << json_quote(filler(1000 + static_cast<size_t>(i), 6 * 1024))
            << ",\"timestamp\":\"1767225602123456789\"}\n";
    }
}

/* Raw-blob control: a transcript store whose user_body column holds a JSON
 * envelope.  The user_body/agent_body adapter emits the column verbatim, so
 * this is exactly the raw-JSON fallback path; the counter must see it. */
void make_raw_body_db(const fs::path& p) {
    sqlite3* db = create_db(p);
    exec(db, "CREATE TABLE conversations(user_body TEXT, agent_body TEXT, workspace TEXT);");
    const std::string raw =
        "{\"tool\":\"bash\",\"patch\":\"*** Begin Patch\",\"snapshot\":\"snap-1\"}";
    exec(db, "INSERT INTO conversations VALUES(" + sql_quote(raw) +
                 ",'a plain agent reply','/work/rawctl');");
    close_db(db);
}

/* state.vscdb-style ItemTable: a plain conversation key and a credential-
 * bearing key whose value carries a unique sentinel plus an sk- secret.  The
 * adapter filters the credential key IN SQL for a .vscdb, so neither its value
 * nor the sentinel is ever read; renamed to .db the same row is read. */
constexpr const char* kVscdbSecretSentinel = "VSCOPE_AUTH_SENTINEL_7c1f";

void make_vscdb_item_table(const fs::path& p) {
    sqlite3* db = create_db(p);
    exec(db, "CREATE TABLE ItemTable(key TEXT PRIMARY KEY, value TEXT);");
    exec(db, "INSERT INTO ItemTable VALUES('workbench.chat.history'," +
                 sql_quote("{\"content\":\"plain vscode conversation row\",\"role\":\"user\"}") +
                 ");");
    const std::string auth =
        std::string("{\"content\":\"my token is ") + kVscdbSecretSentinel +
        " sk-ABCDEFGH12345678\",\"role\":\"user\"}";
    exec(db, "INSERT INTO ItemTable VALUES('github.auth.token'," + sql_quote(auth) + ");");
    close_db(db);
}

/* OpenCode v2 store with enough conversational parts to cross the 5,000-row
 * commit boundary (used by the watermark/interrupt control). */
void make_opencode_bulk_db(const fs::path& p, int parts, size_t bytes_per_part) {
    sqlite3* db = create_db(p);
    exec(db, "CREATE TABLE session_v2(id TEXT PRIMARY KEY, project_id TEXT, directory TEXT);");
    exec(db,
         "CREATE TABLE session_message(id TEXT PRIMARY KEY, session_id TEXT, type TEXT, "
         "data TEXT, time_created INTEGER);");
    exec(db,
         "CREATE TABLE session_part(id TEXT PRIMARY KEY, session_id TEXT, type TEXT, "
         "data TEXT, time_created INTEGER);");
    exec(db, "INSERT INTO session_v2 VALUES('s1',NULL,'/work/alpha');");
    for (int i = 0; i < parts; ++i) {
        const std::string text = filler(static_cast<size_t>(i), bytes_per_part);
        const std::string data = "{\"text\":" + json_quote(text) + "}";
        exec(db, "INSERT INTO session_part VALUES('t" + std::to_string(i) +
                     "','s1','text'," + sql_quote(data) + "," + std::to_string(kBaseMs + i) +
                     ");");
    }
    close_db(db);
}

/* --------------------------------------------------------- subprocess ---- */

struct ChildOutcome {
    int  status     = -1;
    long maxrss_kib = 0;
};

std::vector<std::string> child_argv(const std::vector<std::string>& args) {
    std::vector<std::string> av{"/proc/self/exe"};
    av.insert(av.end(), args.begin(), args.end());
    return av;
}

/* Runs the ingest in a fresh exec'd copy of this binary and reports its peak
 * RSS (KiB on Linux) from wait4's rusage. */
ChildOutcome run_child(const std::vector<std::string>& args) {
    std::vector<std::string> av_s = child_argv(args);
    std::vector<char*>      av;
    for (auto& s : av_s) av.push_back(s.data());
    av.push_back(nullptr);

    const pid_t pid = ::fork();
    if (pid == 0) {
        ::execv("/proc/self/exe", av.data());
        ::_exit(127);
    }
    ChildOutcome  out;
    int           status = 0;
    struct rusage ru {};
    ::wait4(pid, &status, 0, &ru);
    out.status     = status;
    out.maxrss_kib = ru.ru_maxrss;
    return out;
}

pid_t spawn_child(const std::vector<std::string>& args) {
    std::vector<std::string> av_s = child_argv(args);
    std::vector<char*>      av;
    for (auto& s : av_s) av.push_back(s.data());
    av.push_back(nullptr);
    const pid_t pid = ::fork();
    if (pid == 0) {
        ::execv("/proc/self/exe", av.data());
        ::_exit(127);
    }
    return pid;
}

template <typename Pred>
bool wait_until(Pred pred, int timeout_ms) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (Clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return pred();
}

/* Child mode: ingest the given explicit stores into argv[2]. */
int ingest_child(int argc, char** argv) {
    const std::string        out_db = argv[2];
    std::vector<std::string> paths;
    for (int i = 3; i < argc; ++i) paths.emplace_back(argv[i]);
    std::string err;
    const auto  sources = cyber::ingest::discover_agent_dbs_at(paths, &err);
    const auto  st      = cyber::ingest::ingest(sources, out_db, &err);
    if (!err.empty()) {
        std::fprintf(stderr, "child ingest error: %s\n", err.c_str());
        return 1;
    }
    std::fprintf(stderr, "child ingest done records=%zu\n", st.records);
    return 0;
}

/* -------------------------------------------------------------- timing ---- */

double ms_since(Clock::time_point t0) {
    return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}

double median(std::vector<double> v) {
    std::sort(v.begin(), v.end());
    return v.empty() ? 0.0 : v[v.size() / 2];
}

/* SplitMix64: stands in for the production fnv1a64 dedupe key, so the map sees
 * a hash-uniform key stream (not an arithmetic progression, which is
 * pathological for linear probing). */
uint64_t mix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

/* Current resident set size in KiB (not the high-water mark), used by the
 * unbounded-dedupe control. */
size_t rss_kib() {    std::ifstream in("/proc/self/status");
    std::string   line;
    while (std::getline(in, line)) {
        if (line.rfind("VmRSS:", 0) == 0) {
            return static_cast<size_t>(std::strtoull(line.c_str() + 6, nullptr, 10));
        }
    }
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc >= 3 && std::string(argv[1]) == "--ingest-child") {
        return ingest_child(argc, argv);
    }

    std::error_code ec;
    const fs::path  root =
        fs::temp_directory_path() / ("test_ingest_" + std::to_string(::getpid()));
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    /* ================================================== main three-store run */
    const fs::path oc_db = root / "opencode.db";
    const fs::path cx_db = root / "thread_history_1.sqlite";
    const fs::path ag_jl = root / "transcript_full.jsonl";
    make_opencode_db(oc_db);
    make_codex_db(cx_db);
    make_antigravity_jsonl(ag_jl);

    const std::vector<std::string> main_paths{oc_db.string(), cx_db.string(), ag_jl.string()};
    std::string                    derr;
    const auto main_sources = cyber::ingest::discover_agent_dbs_at(main_paths, &derr);
    CHECK(main_sources.size() == 3);

    const fs::path main_out = root / "out.db";
    const ChildOutcome cold = run_child({"--ingest-child", main_out.string(),
                                        oc_db.string(), cx_db.string(), ag_jl.string()});
    CHECK(WIFEXITED(cold.status));
    CHECK(WEXITSTATUS(cold.status) == 0);
    const double peak_mib = static_cast<double>(cold.maxrss_kib) / 1024.0;
    /* Native: exactly the 256 MiB product ceiling. Under a sanitizer: the same
     * ceiling plus the measured instrumentation allowance (see
     * kIngestRssBudget). */
    kIngestRssBudget.report();
    CHECK(peak_mib < rss_ceiling_mib());

    /* -------------------------------------------------- content invariants */
    CHECK(scalar_db(main_out, "SELECT COUNT(*) FROM records") > 500);
    /* No raw JSON blob and no 1 MiB tool payload. */
    CHECK(scalar_db(main_out, "SELECT COUNT(*) FROM records WHERE length(text) > 600000") == 0);
    CHECK(scalar_db(main_out, "SELECT COUNT(*) FROM records WHERE text LIKE '%TOOL_BLOB_MARKER%'") ==
          0);
    CHECK(scalar_db(main_out,
                    "SELECT COUNT(*) FROM records WHERE json_valid(text)") == 0);
    /* Codex SQL pushdown: commandExecution stdout never leaves SQLite. */
    CHECK(scalar_db(main_out,
                    "SELECT COUNT(*) FROM records WHERE text LIKE '%COMMAND_STDOUT_MARKER%'") ==
          0);
    /* Empty reasoning shell is filtered in SQL. */
    CHECK(scalar_db(main_out, "SELECT COUNT(*) FROM records WHERE role='reasoning'") == 1);
    /* Every timestamp is a sane epoch ms (no year 58,000, no 19-digit ns). */
    CHECK(scalar_db(main_out, "SELECT COUNT(*) FROM records WHERE ts_ms < " +
                                  std::to_string(kMinSaneMs) + " OR ts_ms > " +
                                  std::to_string(kMaxSaneMs)) == 0);
    /* The 19-digit nanosecond stamp was normalized to exactly 1767225600123. */
    CHECK(scalar_db(main_out,
                    "SELECT ts_ms FROM records WHERE text LIKE "
                    "'%antigravity transcript pipeline%' LIMIT 1") == 1767225600123LL);
    /* No secret survives, in either store or export. */
    CHECK(scalar_db(main_out,
                    "SELECT COUNT(*) FROM records WHERE instr(text,'sk-ABCDEFGH') > 0 OR "
                    "instr(text,'eyJhbGciOiJIUzI1NiJ9') > 0") == 0);
    CHECK(scalar_db(main_out,
                    "SELECT COUNT(*) FROM records WHERE instr(text,'[REDACTED:api_key]') > 0") ==
          1);
    CHECK(scalar_db(main_out, "SELECT COUNT(*) FROM records WHERE instr(text,'[REDACTED:bearer]') > 0") ==
          1);
    /* Prompt tagging: automated prompts tagged, the human one untouched. */
    CHECK(scalar_text(main_out,
                      "SELECT kind FROM records WHERE text LIKE "
                      "'Execute the attached task brief%' LIMIT 1") == "auto_dispatch");
    CHECK(scalar_text(main_out,
                      "SELECT kind FROM records WHERE text LIKE '[CRON 3/60]%' LIMIT 1") ==
          "cron_monitor");
    CHECK(scalar_text(main_out,
                      "SELECT kind FROM records WHERE text LIKE 'Refactor the quasar%' LIMIT 1") ==
          "message");
    /* The <USER_REQUEST> wrapper is unwrapped, not stored. */
    CHECK(scalar_db(main_out,
                    "SELECT COUNT(*) FROM records WHERE instr(text,'<USER_REQUEST>') > 0") == 0);
    /* No stored row is a raw JSON envelope: every adapter extracted a text
     * field or skipped the row (the 1 MiB tool part never becomes a record). */
    const int64_t raw_rows = raw_json_blob_rows(main_out);
    CHECK(raw_rows == 0);
    /* Year-58,000 and secret-store counters, computed from the persisted rows.
     * Control B and control E below each move one of them. */
    const int64_t year_bad = year_58000_timestamps(main_out);
    CHECK(year_bad == 0);
    const int64_t secret_rows = secret_reads(main_out);
    CHECK(secret_rows == 0);

    /* ------------------------------------------------------ markdown export */
    {
        const fs::path md = root / "alpha.md";
        std::string    merr;
        CHECK(cyber::ingest::export_project_markdown(main_out.string(), "/work/alpha", md.string(),
                                                     &merr));
        const std::string text = slurp(md);
        CHECK(text.find("sk-ABCDEFGH") == std::string::npos);
        CHECK(text.find("eyJhbGciOiJIUzI1NiJ9") == std::string::npos);
        CHECK(text.find("TOOL_BLOB_MARKER") == std::string::npos);
        CHECK(text.find("[REDACTED:api_key]") != std::string::npos);
    }

    /* ----------------------------------------------------------- FTS5 MATCH */
    double fts_median_ms = 0.0;
    double fts_max_ms    = 0.0;
    {
        CHECK(scalar_db(main_out,
                        "SELECT COUNT(*) FROM records_fts WHERE records_fts MATCH 'quasar'") == 1);
        cyber::memory::MemoryQuery mq;
        std::string                qerr;
        CHECK(mq.open(main_out.string(), &qerr));
        std::string hit;
        for (int i = 0; i < 5; ++i) hit = mq.fts_search("quasar", 5, &qerr); /* warmup */
        CHECK(hit.find("quasar") != std::string::npos);
        std::vector<double> samples;
        for (int i = 0; i < 25; ++i) {
            const auto t0 = Clock::now();
            const auto r  = mq.fts_search("quasar", 5, &qerr);
            samples.push_back(ms_since(t0));
            CHECK(r.find("quasar") != std::string::npos);
        }
        fts_median_ms = median(samples);
        fts_max_ms    = *std::max_element(samples.begin(), samples.end());
        CHECK(fts_median_ms < timing_budget(5.0));
    }

    /* ------------------------------------------------- incremental second run */
    const int64_t rows_after_cold = scalar_db(main_out, "SELECT COUNT(*) FROM records");
    cyber::ingest::IngestStats inc;
    double                    inc_ms = 0.0;
    std::string               ierr;
    {
        const auto t0 = Clock::now();
        inc           = cyber::ingest::ingest(main_sources, main_out.string(), &ierr);
        inc_ms        = ms_since(t0);
    }
    CHECK(ierr.empty());
    CHECK(inc.records == 0);
    CHECK(inc.duplicates == 0);
    CHECK(scalar_db(main_out, "SELECT COUNT(*) FROM records") == rows_after_cold);
    CHECK(inc_ms < timing_budget(500.0));

    /* ============================================= control A: interrupt/resume
     * A 6,000-row OpenCode store is killed right after the first 5,000-row
     * commit (watermark durably written with its rows). */
    const fs::path oc_bulk = root / "oc_bulk.db";
    make_opencode_bulk_db(oc_bulk, 6000, 4 * 1024);
    const fs::path int_out = root / "interrupt.db";
    int64_t        survived = 0;
    double         watermark_wait_ms = 0.0;
    {
        const pid_t pid = spawn_child({"--ingest-child", int_out.string(), oc_bulk.string()});
        const test_support::TimingBudget watermark = watermark_budget();
        watermark.report();
        const auto  wait_t0 = Clock::now();
        const bool  reached = wait_until(
            [&] {
                return try_scalar(int_out,
                                  "SELECT COALESCE(MAX(last_rowid),0) FROM ingest_watermarks") >=
                       5000;
            },
            static_cast<int>(watermark.budget_ms()));
        watermark_wait_ms = ms_since(wait_t0);
        CHECK(reached);
        ::kill(pid, SIGKILL);
        int status = 0;
        ::waitpid(pid, &status, 0);
        CHECK(WIFSIGNALED(status));
        survived = scalar_db(int_out, "SELECT COUNT(*) FROM records");
        CHECK(survived >= 5000);
        CHECK(survived < 6000);
    }
    /* Snapshot the interrupted store (checkpointed, so the copy is a plain
     * file) BEFORE resuming: the counterfactual below starts from it. */
    const fs::path tampered = root / "interrupt_tampered.db";
    {
        sqlite3* h = nullptr;
        CHECK(SqliteApi::get().open_v2(int_out.string().c_str(), &h, SQLITE_OPEN_READWRITE,
                                       nullptr) == SQLITE_OK);
        exec(h, "PRAGMA wal_checkpoint(TRUNCATE);");
        close_db(h);
    }
    fs::copy_file(int_out, tampered, fs::copy_options::overwrite_existing, ec);
    CHECK(!ec);

    /* (A1) Resume: no row lost, no duplicate persisted. */
    {
        std::string err;
        const auto  srcs = cyber::ingest::discover_agent_dbs_at({oc_bulk.string()}, &err);
        const auto  st   = cyber::ingest::ingest(srcs, int_out.string(), &err);
        CHECK(err.empty());
        CHECK(static_cast<int64_t>(st.records) == 6000 - survived); /* tail re-read */
        CHECK(scalar_db(int_out, "SELECT COUNT(*) FROM records") == 6000);
    }

    /* (A2) Counterfactual: a watermark committed AHEAD of its rows (what the
     * same-transaction watermark write prevents) silently loses rows on
     * resume.  The copy holds the same 5,000 committed rows. */
    {
        {
            sqlite3* h = nullptr;
            CHECK(SqliteApi::get().open_v2(tampered.string().c_str(), &h, SQLITE_OPEN_READWRITE,
                                           nullptr) == SQLITE_OK);
            exec(h, "DELETE FROM ingest_sources;");
            /* Both columns are the watermark: last_rowid is the rowid resume
             * point, last_ordinal the part ordinal (they carry the same value
             * in a real store). Forge both, as an ahead-of-rows commit would. */
            exec(h, "UPDATE ingest_watermarks SET last_rowid=9999999, last_ordinal=9999999;");
            close_db(h);
        }
        std::string err;
        const auto  srcs = cyber::ingest::discover_agent_dbs_at({oc_bulk.string()}, &err);
        const auto  st   = cyber::ingest::ingest(srcs, tampered.string(), &err);
        CHECK(st.records == 0);
        /* Rows the correct resume recovered are silently lost here. */
        CHECK(scalar_db(tampered, "SELECT COUNT(*) FROM records") == survived);
        CHECK(scalar_db(tampered, "SELECT COUNT(*) FROM records") < 6000);
    }

    /* ============================== control B: no normalization -> year 58,000
     * OpenCode v2's time_created is read raw (no normalize_ts); the identical
     * 19-digit nanosecond value stored there is year 58,000, while the
     * Antigravity path normalizes it to 2026. */
    int64_t year_control = 0;
    {
        const fs::path ns_db = root / "ns_opencode.db";
        {
            sqlite3* db = create_db(ns_db);
            exec(db, "CREATE TABLE session_v2(id TEXT PRIMARY KEY, directory TEXT);");
            exec(db,
                 "CREATE TABLE session_message(id TEXT PRIMARY KEY, session_id TEXT, type TEXT, "
                 "data TEXT, time_created INTEGER);");
            exec(db, "INSERT INTO session_v2 VALUES('s1','/work/alpha');");
            exec(db,
                 "INSERT INTO session_message VALUES('m1','s1','user',"
                 "'{\"text\":\"nanosecond stamp probe\"}',1767225600123456789);");
            close_db(db);
        }
        const fs::path ns_out = root / "ns_out.db";
        const auto     r  = run_child({"--ingest-child", ns_out.string(), ns_db.string()});
        CHECK(WIFEXITED(r.status));
        CHECK(WEXITSTATUS(r.status) == 0);
        const int64_t raw_ts = scalar_db(
            ns_out, "SELECT ts_ms FROM records WHERE text LIKE 'nanosecond stamp probe%' LIMIT 1");
        CHECK(raw_ts == 1767225600123456789LL); /* persisted un-normalized */
        CHECK(raw_ts < kMinSaneMs || raw_ts > kMaxSaneMs); /* year ~58,000: out of range */
        /* Non-vacuity: the same counter that reports 0 for the clean run sees
         * this misread nanosecond stamp as one out-of-range row. */
        year_control = year_58000_timestamps(ns_out);
        CHECK(year_control == 1);
        CHECK(scalar_db(main_out,
                        "SELECT ts_ms FROM records WHERE text LIKE "
                        "'%antigravity transcript pipeline%' LIMIT 1") == 1767225600123LL);
    }

    /* ================================== control C: BoundedMap vs unbounded set */
    double unbounded_mib = 0.0;
    {
        using DedupeMap = cyber::mem::BoundedMap<uint64_t, uint8_t>;
        DedupeMap bounded(DedupeMap::entries_for_bytes(16u << 20));
        const size_t before_bytes = bounded.memory_bytes();
        CHECK(before_bytes <= (16u << 20));
        /* capacity is 524,288 at the 16 MiB budget, so 600k puts is the first
         * count that must evict (500k stayed below capacity). */
        for (uint64_t i = 0; i < 600000; ++i) {
            bounded.put(mix64(i), 1, i);
        }
        CHECK(bounded.memory_bytes() == before_bytes); /* fixed by construction */
        CHECK(bounded.evictions() > 0);
        CHECK(bounded.size() <= bounded.capacity());

        /* The unbounded alternative retains every key it has ever seen.  One
         * million full-text-sized keys are measured against the process RSS:
         * it crosses the same 256 MiB ceiling the ingest is certified under,
         * while the production pre-filter above stays at its fixed size. */
        const size_t rss_before = rss_kib();
        {
            std::set<std::string> unbounded;
            for (uint64_t i = 0; i < 1000000; ++i) unbounded.insert(filler(i, 256));
            CHECK(unbounded.size() == 1000000);
            unbounded_mib = static_cast<double>(rss_kib() - rss_before) / 1024.0;
        }
        CHECK(unbounded_mib > 256.0);
    }

    /* ============================== control D: raw-JSON fallback is counted
     * The counter is only meaningful if it sees a raw blob when one is stored.
     * The user_body/agent_body adapter emits the column verbatim, so a JSON
     * envelope there is exactly the fallback shape: ingest it and require the
     * counter to report it (while the clean three-store run reports 0). */
    {
        const fs::path raw_db  = root / "raw_body.db";
        const fs::path raw_out = root / "raw_body_out.db";
        make_raw_body_db(raw_db);
        const auto r = run_child({"--ingest-child", raw_out.string(), raw_db.string()});
        CHECK(WIFEXITED(r.status));
        CHECK(WEXITSTATUS(r.status) == 0);
        CHECK(raw_json_blob_rows(raw_out) == 1);
        CHECK(scalar_db(raw_out, "SELECT COUNT(*) FROM records") == 2);
    }

    /* ============ control E: secret-store reads are observable ==============
     * One ItemTable ingested twice.  As state.vscdb the credential-bearing key
     * is filtered IN SQL, so its value is never read and the sentinel it
     * carries must not surface anywhere.  Renamed to .db the deny-list does not
     * apply, the row IS read, and secret_reads must report exactly one (with
     * the secret still redacted before persistence). */
    int64_t secret_control = 0;
    {
        const fs::path vscdb   = root / "state.vscdb";
        const fs::path vsc_out = root / "vsc_out.db";
        make_vscdb_item_table(vscdb);
        const auto rv = run_child({"--ingest-child", vsc_out.string(), vscdb.string()});
        CHECK(WIFEXITED(rv.status));
        CHECK(WEXITSTATUS(rv.status) == 0);
        /* The clean key WAS read: the 0 below is not an empty-store artifact. */
        CHECK(scalar_db(vsc_out,
                        "SELECT COUNT(*) FROM records WHERE text LIKE "
                        "'plain vscode conversation row%'") == 1);
        CHECK(secret_reads(vsc_out) == 0);
        CHECK(scalar_db(vsc_out, "SELECT COUNT(*) FROM records WHERE instr(text,'" +
                                     std::string(kVscdbSecretSentinel) + "') > 0") == 0);
        CHECK(scalar_db(vsc_out, "SELECT COUNT(*) FROM quarantine_records WHERE instr(text,'" +
                                     std::string(kVscdbSecretSentinel) + "') > 0") == 0);

        const fs::path bypass = root / "state_ctl.db";
        fs::copy_file(vscdb, bypass, fs::copy_options::overwrite_existing, ec);
        CHECK(!ec);
        const fs::path by_out = root / "bypass_out.db";
        const auto     rb = run_child({"--ingest-child", by_out.string(), bypass.string()});
        CHECK(WIFEXITED(rb.status));
        CHECK(WEXITSTATUS(rb.status) == 0);
        secret_control = secret_reads(by_out);
        CHECK(secret_control == 1);
        CHECK(scalar_db(by_out,
                        "SELECT COUNT(*) FROM records WHERE session_id='github.auth.token'") == 1);
        CHECK(scalar_db(by_out, "SELECT COUNT(*) FROM records WHERE instr(text,'sk-ABCDEFGH') > 0") ==
              0);
        CHECK(scalar_db(by_out,
                        "SELECT COUNT(*) FROM records WHERE instr(text,'[REDACTED:api_key]') > 0") ==
              1);
        CHECK(scalar_db(by_out, "SELECT COUNT(*) FROM records WHERE instr(text,'" +
                                     std::string(kVscdbSecretSentinel) + "') > 0") == 1);
    }

    /* ====================================================== measured report */
    std::printf("[MEASURE] peak_rss_mib=%.1f rows=%lld raw_json_blob_rows=%lld "
                "year_58000_timestamps=%lld secret_reads=%lld "
                "year_58000_control=%lld secret_reads_control=%lld "
                "fts_median_ms=%.3f fts_max_ms=%.3f "
                "incremental_ms=%.2f incremental_new_rows=%zu interrupt_survived=%lld "
                "watermark_wait_ms=%.1f peak_rss_ceiling_mib=%.1f timing_scale=%.1f "
                "unbounded_set_mib=%.1f\n",
                peak_mib, static_cast<long long>(rows_after_cold),
                static_cast<long long>(raw_rows), static_cast<long long>(year_bad),
                static_cast<long long>(secret_rows), static_cast<long long>(year_control),
                static_cast<long long>(secret_control), fts_median_ms, fts_max_ms,
                inc_ms, inc.records, static_cast<long long>(survived), watermark_wait_ms,
                rss_ceiling_mib(), timing_scale(), unbounded_mib);

    if (g_fail == 0) {
        fs::remove_all(root, ec);
        std::cout << "test_ingest_streaming: PASS\n";
        return 0;
    }
    std::cerr << "test_ingest_streaming: " << g_fail << " failure(s); fixtures kept at " << root
              << "\n";
    return 1;
}
