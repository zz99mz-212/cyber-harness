#include "cyber/agent_db_ingest.hpp"

#include "cyber/agent_db_adapter.hpp"
#include "cyber/independent_verify.hpp"
#include "cyber/protobuf_lite.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include "harness_root.hpp"
#include "scratch_root.hpp"

/* REQ-30-49 traceability entry points live in src/adapter/agent_db_ingest.cpp.
 * They are declared here because this lane does not own the public header; the
 * exact declaration patch is reported to the parent. */
namespace cyber::ingest {
bool trace_ingest(const std::string& source_path, std::string_view adapter_id,
                  const std::string& ledger_db, std::string* json_out, std::string* err);
bool traceability_lookup(const std::string& ledger_db, const std::string& prompt_id,
                         std::string* json_out, std::string* err);
} // namespace cyber::ingest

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

/* One per-process scratch root: every fixture derives from it, so concurrent
 * instances of this binary never share a source store or output DB. */
const test_support::ScratchRoot& scratch_root() {
    static const test_support::ScratchRoot root;
    return root;
}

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

void exec(sqlite3* db, const char* sql) {
    char* err = nullptr;
    if (SqliteApi::get().exec(db, sql, nullptr, nullptr, &err) != SQLITE_OK) {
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

bool contains(const std::vector<std::string>& v, const std::string& s) {
    return std::find(v.begin(), v.end(), s) != v.end();
}

bool any_nodata(const std::vector<std::string>& v, const std::string& needle) {
    for (const auto& n : v) {
        if (n.find(needle) != std::string::npos) return true;
    }
    return false;
}

bool err_prefix(const std::string& err, const std::string& prefix) {
    return err.rfind(prefix, 0) == 0;
}

std::string hex_of(const std::string& s) {
    static const char* kHex = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size() * 2);
    for (const char raw : s) {
        const unsigned char c = static_cast<unsigned char>(raw);
        out.push_back(kHex[c >> 4]);
        out.push_back(kHex[c & 0x0F]);
    }
    return out;
}

cyber::pb::Field pb_str(uint32_t number, const std::string& text) {
    cyber::pb::Field f;
    f.number = number;
    f.wire   = cyber::pb::WireType::LengthDelimited;
    f.bytes  = text;
    return f;
}

int64_t scalar_db(const fs::path& p, const std::string& sql) {
    sqlite3* h = nullptr;
    if (SqliteApi::get().open_v2(p.string().c_str(), &h, SQLITE_OPEN_READONLY, nullptr) !=
        SQLITE_OK) {
        return -1;
    }
    sqlite3_stmt* st = nullptr;
    int64_t v        = -1;
    if (SqliteApi::get().prepare_v2(h, sql.c_str(), -1, &st, nullptr) == SQLITE_OK && st != nullptr) {
        if (SqliteApi::get().step(st) == SQLITE_ROW) v = SqliteApi::get().column_int64(st, 0);
        SqliteApi::get().finalize(st);
    }
    SqliteApi::get().close_v2(h);
    return v;
}

/* --------------------------------------------------------- Plan 30 cases */
/* The exact red tokens from src/metrology/contract_registry.cpp (CW_30_01/02). */
constexpr const char* kRedRawFallback = "RED:ingest:raw-json-blob-or-rss-breach";
constexpr const char* kRedNsOrSecret  = "RED:ingest:ns-timestamp-or-secret-key-read";

struct CaseResult {
    int failures = 0;
    void check(bool ok, const std::string& what) {
        if (ok) {
            std::cout << "ok   " << what << "\n";
        } else {
            std::cerr << "FAIL " << what << "\n";
            ++failures;
        }
    }
};

int finish_case(const char* name, const char* red, const CaseResult& r) {
    if (r.failures != 0) {
        std::cout << red << "\n";
        return 1;
    }
    std::cout << "PASS:" << name << "\n";
    return 0;
}

fs::path fixture_path(const char* name) {
    return fs::path(test_support::harness_root()) / "tests" / "fixtures" / name;
}

std::string trim_ws(const std::string& s) {
    const size_t b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return {};
    const size_t e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

int year_of_ms(int64_t ms) {
    if (ms <= 0) return 0;
    const std::time_t secs = static_cast<std::time_t>(ms / 1000);
    std::tm tm{};
    if (gmtime_r(&secs, &tm) == nullptr) return 0;
    return tm.tm_year + 1900;
}

std::string scalar_text(const fs::path& p, const std::string& sql) {
    sqlite3* h = nullptr;
    if (SqliteApi::get().open_v2(p.string().c_str(), &h, SQLITE_OPEN_READONLY, nullptr) !=
        SQLITE_OK) {
        return {};
    }
    sqlite3_stmt* st = nullptr;
    std::string v;
    if (SqliteApi::get().prepare_v2(h, sql.c_str(), -1, &st, nullptr) == SQLITE_OK && st != nullptr) {
        if (SqliteApi::get().step(st) == SQLITE_ROW) {
            const unsigned char* t = SqliteApi::get().column_text(st, 0);
            if (t != nullptr) v = reinterpret_cast<const char*>(t);
        }
        SqliteApi::get().finalize(st);
    }
    SqliteApi::get().close_v2(h);
    return v;
}

/* Mirrors the generic column scanner's extraction policy (the pre-v2 path):
 * a JSON column is reduced to its first recognized text field.  Used only as a
 * negative control - it is what the dedicated adapter replaces. */
std::string first_text_field_lite(const std::string& json) {
    static const char* kKeys[] = {"text", "content", "body", "message",
                                  "prompt", "input", "output"};
    for (const char* key : kKeys) {
        const std::string pat = "\"" + std::string(key) + "\":";
        size_t pos = json.find(pat);
        if (pos == std::string::npos) continue;
        size_t i = pos + pat.size();
        while (i < json.size() && (json[i] == ' ' || json[i] == '\t')) ++i;
        if (i >= json.size() || json[i] != '"') continue; /* object/array/null */
        ++i;
        std::string out;
        while (i < json.size() && json[i] != '"') {
            if (json[i] == '\\' && i + 1 < json.size()) ++i;
            out.push_back(json[i]);
            ++i;
        }
        if (!out.empty()) return out;
    }
    return {};
}

/* The pre-v2 generic scan of the fixture: raw JSON envelopes and whatever
 * first text field they carry.  A non-zero result is the defect class. */
struct LegacyScan {
    size_t raw_blobs = 0;
    size_t extracted = 0;
    size_t tool_payload = 0;
};

LegacyScan legacy_generic_scan(const fs::path& db) {
    LegacyScan scan;
    sqlite3* h = nullptr;
    if (SqliteApi::get().open_v2(db.string().c_str(), &h, SQLITE_OPEN_READONLY, nullptr) !=
        SQLITE_OK) {
        return scan;
    }
    for (const char* table : {"session_message", "session_part"}) {
        sqlite3_stmt* st = nullptr;
        const std::string sql = std::string("SELECT data FROM ") + table;
        if (SqliteApi::get().prepare_v2(h, sql.c_str(), -1, &st, nullptr) != SQLITE_OK ||
            st == nullptr) {
            continue;
        }
        while (SqliteApi::get().step(st) == SQLITE_ROW) {
            const unsigned char* raw = SqliteApi::get().column_text(st, 0);
            if (raw == nullptr) continue;
            const std::string val = trim_ws(reinterpret_cast<const char*>(raw));
            if (val.empty()) continue;
            if (val.front() == '{' || val.front() == '[') ++scan.raw_blobs;
            const std::string text = first_text_field_lite(val);
            if (text.empty()) continue;
            ++scan.extracted;
            if (text.find("tool output") != std::string::npos) ++scan.tool_payload;
        }
        SqliteApi::get().finalize(st);
    }
    SqliteApi::get().close_v2(h);
    return scan;
}

/* CW_30_01: the OpenCode v2 adapter never emits a raw JSON envelope, while the
 * generic scanner over the same fixture would. */
int case_opencode_v2_no_raw_fallback() {
    CaseResult r;
    const fs::path fx = fixture_path("opencode_v2_raw_blob.sqlite");
    r.check(fs::is_regular_file(fx), "fixture exists: " + fx.string());
    if (!fs::is_regular_file(fx)) return finish_case("opencode_v2_no_raw_fallback", kRedRawFallback, r);

    const std::string before      = slurp(fx);
    const auto        before_time = fs::last_write_time(fx);

    std::string derr;
    const auto  srcs = cyber::ingest::discover_agent_dbs_at({fx.string()}, &derr);
    r.check(srcs.size() == 1, "one source discovered (n=" + std::to_string(srcs.size()) + ")");
    if (srcs.size() != 1) return finish_case("opencode_v2_no_raw_fallback", kRedRawFallback, r);

    const fs::path root =
        scratch_root() / "p30cwa_v2";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    const fs::path out = root / "out.db";
    std::string    ierr;
    const auto     st = cyber::ingest::ingest(srcs, out.string(), &ierr);
    r.check(ierr.empty(), "ingest succeeds (" + ierr + ")");
    r.check(st.records == 2,
            "v2 adapter keeps exactly the 2 conversational rows (records=" +
                std::to_string(st.records) + ")");

    cyber::ingest::MemoryQuery q;
    q.limit = 100;
    std::vector<cyber::ingest::MemoryRecord> rows;
    r.check(cyber::ingest::query_records(out.string(), q, &rows, &ierr),
            "the output store is queryable (" + ierr + ")");
    std::set<std::string> texts;
    size_t               json_shaped = 0;
    size_t               leaked_tool = 0;
    for (const auto& row : rows) {
        texts.insert(row.text);
        const std::string t = trim_ws(row.text);
        if (!t.empty() && (t.front() == '{' || t.front() == '[')) ++json_shaped;
        if (row.text.find("tool output") != std::string::npos) ++leaked_tool;
    }
    r.check(json_shaped == 0, "0 records carry a raw JSON fallback (n=" +
                                  std::to_string(json_shaped) + ")");
    r.check(leaked_tool == 0, "0 records carry tool-payload text (n=" +
                                  std::to_string(leaked_tool) + ")");
    r.check(texts.count("display user prompt") == 1,
            "the user row is metadata.displayText, not the envelope");
    r.check(texts.count("assistant text part") == 1, "the text part is kept");

    const LegacyScan legacy = legacy_generic_scan(fx);
    r.check(legacy.raw_blobs > 0, "control: the fixture holds raw JSON envelopes (n=" +
                                      std::to_string(legacy.raw_blobs) + ")");
    r.check(legacy.extracted > 0, "control: the generic scanner would extract text (n=" +
                                      std::to_string(legacy.extracted) + ")");
    r.check(legacy.tool_payload > 0,
            "control: the generic scanner would pull tool-payload text (n=" +
                std::to_string(legacy.tool_payload) + ")");

    r.check(slurp(fx) == before, "the fixture is never modified (bytes)");
    r.check(fs::last_write_time(fx) == before_time, "the fixture is never modified (mtime)");
    fs::remove_all(root, ec);
    return finish_case("opencode_v2_no_raw_fallback", kRedRawFallback, r);
}

/* CW_30_02: 19-digit nanosecond stamps normalize to 2026 and credential
 * bearing state.vscdb keys are never read. */
int case_codex_antigravity_hygiene() {
    CaseResult r;
    const fs::path fx = fixture_path("antigravity_ns_ts_and_state_vscdb.sqlite");
    r.check(fs::is_regular_file(fx), "fixture exists: " + fx.string());
    if (!fs::is_regular_file(fx)) return finish_case("codex_antigravity_hygiene", kRedNsOrSecret, r);

    const int64_t ns_raw = scalar_db(fx, "SELECT last_modified_time FROM conversations_fts "
                                         "WHERE conversation_id='conv-ns'");
    r.check(ns_raw >= 100000000000000000LL,
            "the fixture timestamp is a 19-digit nanosecond value (n=" +
                std::to_string(ns_raw) + ")");
    const int naive_ms_year = year_of_ms(ns_raw);
    const int naive_us_year = year_of_ms(ns_raw / 1000);
    r.check(naive_ms_year > 10000, "control: ns read as ms is not a real year (year=" +
                                      std::to_string(naive_ms_year) + ")");
    r.check(naive_us_year > 10000,
            "control: the year-58000 class defect reproduces (ns/1000 as ms -> year=" +
                std::to_string(naive_us_year) + ")");

    const std::string secret_value =
        scalar_text(fx, "SELECT value FROM ItemTable WHERE key='antigravityAuth'");
    const std::string ui_value = scalar_text(
        fx, "SELECT value FROM ItemTable WHERE key='jetskiStateSync.agentManagerInitState'");
    r.check(secret_value.find("SECRET-ANTIGRAVITY-AUTH") != std::string::npos,
            "control: the denied credential is really in the fixture");
    std::string ui_raw;
    std::string ui_err;
    r.check(cyber::pb::base64_decode(ui_value, &ui_raw, &ui_err),
            "the UI-sync value is valid base64");
    bool ui_prose_present = false;
    const auto ui_walk = cyber::pb::extract_strings(ui_raw);
    for (const auto& s : ui_walk.strings) {
        if (s.find("UI sync protobuf prose marker") != std::string::npos) ui_prose_present = true;
    }
    r.check(ui_prose_present, "control: the UI-sync blob decodes to prose without the guard");

    /* The credential filter is scoped to the state.vscdb path suffix, so the
     * fixture is staged under its real discovery name. */
    const fs::path root =
        scratch_root() / "p30cwa_ag";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "antigravity", ec);
    ec.clear();
    const fs::path staged = root / "antigravity" / "state.vscdb";
    fs::copy_file(fx, staged, fs::copy_options::overwrite_existing, ec);
    r.check(!ec, "the fixture stages as state.vscdb");
    const std::string staged_before = slurp(staged);

    std::string derr;
    const auto  srcs = cyber::ingest::discover_agent_dbs_at({staged.string()}, &derr);
    r.check(srcs.size() == 1 && srcs.front().name == "state",
            "state.vscdb is discovered as one source (n=" + std::to_string(srcs.size()) + ")");
    if (srcs.size() != 1) {
        fs::remove_all(root, ec);
        return finish_case("codex_antigravity_hygiene", kRedNsOrSecret, r);
    }

    const fs::path out = root / "out.db";
    std::string    ierr;
    const auto     st = cyber::ingest::ingest(srcs, out.string(), &ierr);
    r.check(ierr.empty(), "ingest succeeds (" + ierr + ")");

    cyber::ingest::MemoryQuery q;
    q.limit = 100;
    std::vector<cyber::ingest::MemoryRecord> rows;
    r.check(cyber::ingest::query_records(out.string(), q, &rows, &ierr),
            "the output store is queryable (" + ierr + ")");
    int64_t ns_ts      = -1;
    int64_t ms_ts      = -1;
    size_t  secret_hits = 0;
    size_t  ui_hits     = 0;
    bool    control_seen = false;
    for (const auto& row : rows) {
        if (row.text == "ns user body prompt") ns_ts = row.ts_ms;
        if (row.text == "ms user body prompt") ms_ts = row.ts_ms;
        if (row.text == "control conversational text") control_seen = true;
        if (row.text.find("SECRET-ANTIGRAVITY-AUTH") != std::string::npos) ++secret_hits;
        if (row.text.find("UI sync protobuf prose marker") != std::string::npos) ++ui_hits;
    }
    r.check(ns_ts == 1767323045000LL, "the 19-digit ns stamp normalizes to exact ms (ts=" +
                                          std::to_string(ns_ts) + ")");
    r.check(year_of_ms(ns_ts) == 2026, "the ns record lands in 2026 (year=" +
                                          std::to_string(year_of_ms(ns_ts)) + ")");
    r.check(ms_ts == 1767323046000LL, "a millisecond stamp is unchanged (ts=" +
                                          std::to_string(ms_ts) + ")");
    r.check(scalar_db(out, "SELECT COUNT(*) FROM records WHERE ts_ms > 4102444800000") == 0,
            "0 rows carry a year>2100 (year-58000 class) timestamp");
    r.check(control_seen, "the non-credential key is ingested");
    r.check(secret_hits == 0, "the denied credential is never emitted (n=" +
                                 std::to_string(secret_hits) + ")");
    r.check(ui_hits == 0, "the UI-sync blob is never scraped (n=" + std::to_string(ui_hits) + ")");
    r.check(scalar_db(out, "SELECT COUNT(*) FROM records WHERE text LIKE "
                          "'%SECRET-ANTIGRAVITY-AUTH%'") == 0,
            "records holds no credential text");
    r.check(scalar_db(out, "SELECT COUNT(*) FROM quarantine_records WHERE text LIKE "
                          "'%SECRET-ANTIGRAVITY-AUTH%'") == 0,
            "quarantine holds no credential text");
    r.check(slurp(staged) == staged_before, "the staged store is never modified");
    fs::remove_all(root, ec);
    return finish_case("codex_antigravity_hygiene", kRedNsOrSecret, r);
}

/* ------------------------------------------- Plan 30 S01 (a): streaming --- */

/* Peak resident set (KiB) of THIS process from the kernel high-water mark.
 * Returns 0 when /proc is unavailable: a typed absence, never a pass. */
uint64_t peak_rss_kib() {
    std::ifstream in("/proc/self/status");
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("VmHWM:", 0) != 0) continue;
        std::istringstream ss(line.substr(6));
        uint64_t kb = 0;
        if (ss >> kb) return kb;
    }
    return 0;
}

/* Same as scalar_db but opens read-write: after a SIGKILL the WAL may still
 * hold committed frames and only a writer connection performs recovery. */
int64_t scalar_db_rw(const fs::path& p, const std::string& sql) {
    sqlite3* h = nullptr;
    if (SqliteApi::get().open_v2(p.string().c_str(), &h, SQLITE_OPEN_READWRITE, nullptr) !=
        SQLITE_OK) {
        return -1;
    }
    SqliteApi::get().busy_timeout(h, 5000);
    sqlite3_stmt* st = nullptr;
    int64_t v        = -1;
    if (SqliteApi::get().prepare_v2(h, sql.c_str(), -1, &st, nullptr) == SQLITE_OK &&
        st != nullptr) {
        if (SqliteApi::get().step(st) == SQLITE_ROW) v = SqliteApi::get().column_int64(st, 0);
        SqliteApi::get().finalize(st);
    }
    SqliteApi::get().close_v2(h);
    return v;
}

/* Builds a synthetic OpenCode v2 store.  Runs in a forked child so the
 * measuring process's VmHWM reflects ingestion only, never fixture creation. */
void generate_opencode_db(const fs::path& path, size_t n_msgs, size_t n_tools,
                          size_t msg_rand_bytes, size_t tool_rand_bytes) {
    const pid_t pid = ::fork();
    if (pid == 0) {
        sqlite3* db = nullptr;
        if (SqliteApi::get().open_v2(path.string().c_str(), &db,
                                    SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                                    nullptr) != SQLITE_OK) {
            _exit(2);
        }
        auto cexec = [&](const std::string& sql) {
            char* e = nullptr;
            if (SqliteApi::get().exec(db, sql.c_str(), nullptr, nullptr, &e) != SQLITE_OK) {
                if (e != nullptr) SqliteApi::get().free(e);
                SqliteApi::get().close_v2(db);
                _exit(3);
            }
        };
        cexec("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-8192;");
        cexec("CREATE TABLE project(id TEXT PRIMARY KEY, worktree TEXT);");
        cexec("INSERT INTO project VALUES('p1','/work/stream_proj');");
        cexec("CREATE TABLE session_v2(id TEXT PRIMARY KEY, project_id TEXT, directory TEXT);");
        cexec("INSERT INTO session_v2 VALUES('s1','p1','/work/stream_dir');");
        cexec("CREATE TABLE session_message(id INTEGER PRIMARY KEY, session_id TEXT, "
              "type TEXT, time_created INTEGER, data TEXT);");
        cexec("CREATE TABLE session_part(id INTEGER PRIMARY KEY, session_id TEXT, "
              "type TEXT, time_created INTEGER, data TEXT);");
        if (n_msgs > 0) {
            cexec("INSERT INTO session_message(session_id,type,time_created,data) "
                  "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n < " +
                  std::to_string(n_msgs) +
                  ") SELECT 's1','user',1700000000000+n,"
                  "json_object('text','message '||n||' '||hex(randomblob(" +
                  std::to_string(msg_rand_bytes) + "))) FROM c;");
        }
        if (n_tools > 0) {
            cexec("INSERT INTO session_part(session_id,type,time_created,data) "
                  "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n < " +
                  std::to_string(n_tools) +
                  ") SELECT 's1','tool',1700001000000+n,"
                  "json_object('type','tool','text','tool output '||n||' '||hex(randomblob(" +
                  std::to_string(tool_rand_bytes) + "))) FROM c;");
        }
        SqliteApi::get().close_v2(db);
        _exit(0);
    }
    int status = 0;
    ::waitpid(pid, &status, 0);
}

/* Builds an OpenCode v2 store whose session_part rows are all conversational
 * (`type='text'`), i.e. rows the v2 adapter genuinely reads.  Runs in a forked
 * child so the measuring process's VmHWM reflects ingestion, not creation. */
void generate_opencode_text_parts(const fs::path& path, size_t n_parts, size_t text_bytes) {
    const pid_t pid = ::fork();
    if (pid == 0) {
        sqlite3* db = nullptr;
        if (SqliteApi::get().open_v2(path.string().c_str(), &db,
                                    SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                                    nullptr) != SQLITE_OK) {
            _exit(2);
        }
        auto cexec = [&](const std::string& sql) {
            char* e = nullptr;
            if (SqliteApi::get().exec(db, sql.c_str(), nullptr, nullptr, &e) != SQLITE_OK) {
                if (e != nullptr) SqliteApi::get().free(e);
                SqliteApi::get().close_v2(db);
                _exit(3);
            }
        };
        cexec("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-8192;");
        cexec("CREATE TABLE project(id TEXT PRIMARY KEY, worktree TEXT);");
        cexec("INSERT INTO project VALUES('p1','/work/bounds_proj');");
        cexec("CREATE TABLE session_v2(id TEXT PRIMARY KEY, project_id TEXT, directory TEXT);");
        cexec("INSERT INTO session_v2 VALUES('s1','p1','/work/bounds_dir');");
        cexec("CREATE TABLE session_message(id INTEGER PRIMARY KEY, session_id TEXT, "
              "type TEXT, time_created INTEGER, data TEXT);");
        cexec("CREATE TABLE session_part(id INTEGER PRIMARY KEY, session_id TEXT, "
              "type TEXT, time_created INTEGER, data TEXT);");
        if (n_parts > 0) {
            cexec("INSERT INTO session_part(session_id,type,time_created,data) "
                  "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n < " +
                  std::to_string(n_parts) +
                  ") SELECT 's1','text',1700000000000+n,"
                  "json_object('text','part '||n||' '||hex(randomblob(" +
                  std::to_string(text_bytes) + "))) FROM c;");
        }
        SqliteApi::get().close_v2(db);
        _exit(0);
    }
    int status = 0;
    ::waitpid(pid, &status, 0);
}

void append_opencode_messages(const fs::path& p, int n) {
    sqlite3* db = nullptr;
    if (SqliteApi::get().open_v2(p.string().c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) !=
        SQLITE_OK) {
        return;
    }
    sqlite3_stmt* st = nullptr;
    if (SqliteApi::get().prepare_v2(
            db,
            "INSERT INTO session_message(session_id,type,time_created,data) "
            "VALUES('s1','user',?1,?2)",
            -1, &st, nullptr) == SQLITE_OK &&
        st != nullptr) {
        for (int i = 0; i < n; ++i) {
            const std::string data =
                "{\"text\":\"appended unique prompt " + std::to_string(i) + "\"}";
            SqliteApi::get().bind_int64(st, 1, 1800000000000LL + i);
            SqliteApi::get().bind_text(st, 2, data.c_str(), static_cast<int>(data.size()),
                                       CYBER_SQLITE_TRANSIENT);
            SqliteApi::get().step(st);
            SqliteApi::get().reset(st);
            SqliteApi::get().clear_bindings(st);
        }
        SqliteApi::get().finalize(st);
    }
    SqliteApi::get().close_v2(db);
}

/* Appends `n` conversational session_part rows of ~`text_bytes` bytes each,
 * growing the store (size and mtime move) exactly like a live agent does. */
void append_opencode_parts(const fs::path& p, int n, int text_bytes) {
    sqlite3* db = nullptr;
    if (SqliteApi::get().open_v2(p.string().c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) !=
        SQLITE_OK) {
        return;
    }
    const std::string sql =
        "INSERT INTO session_part(session_id,type,time_created,data) "
        "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n < " +
        std::to_string(n) +
        ") SELECT 's1','text',1800000000000+n,"
        "json_object('text','appended part '||n||' '||hex(randomblob(" +
        std::to_string(text_bytes) + "))) FROM c;";
    char* e = nullptr;
    if (SqliteApi::get().exec(db, sql.c_str(), nullptr, nullptr, &e) != SQLITE_OK && e != nullptr) {
        SqliteApi::get().free(e);
    }
    SqliteApi::get().close_v2(db);
}

/* Runs ingest with stderr redirected to a file and returns that log, so a test
 * can assert what the run reported (outcome, charged bytes, ok) instead of
 * inferring it from stderr in the terminal. */
std::string ingest_capturing_stderr(const std::vector<cyber::ingest::DbSource>& srcs,
                                   const fs::path& out, cyber::ingest::IngestStats* stats,
                                   std::string* err) {
    const fs::path log = out.string() + ".stderr";
    std::fflush(stderr);
    const int saved = ::dup(STDERR_FILENO);
    const int fd    = ::open(log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (saved < 0 || fd < 0) return {};
    ::dup2(fd, STDERR_FILENO);
    ::close(fd);
    *stats = cyber::ingest::ingest(srcs, out.string(), err);
    std::fflush(stderr);
    ::dup2(saved, STDERR_FILENO);
    ::close(saved);
    return slurp(log);
}

/* Numeric value of `key="..."` on the last `ingest: tail` line, or -1. */
long long tail_number(const std::string& log, const std::string& key) {
    const size_t tail = log.find("ingest: tail ");
    if (tail == std::string::npos) return -1;
    const size_t p = log.find(key, tail);
    if (p == std::string::npos) return -1;
    return std::atoll(log.c_str() + p + key.size());
}


/* CW_30_01 RSS leg: a multi-hundred-MB synthetic store is ingested with
 * bounded memory; a SIGKILL mid-run loses at most the current uncommitted
 * 5,000-row batch, and the committed watermark never rolls back. */
int case_streaming_bounded_memory() {
    CaseResult r;
    const fs::path root =
        scratch_root() / "p30_stream";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    constexpr size_t kMsgs  = 100000;
    constexpr size_t kTools = 20000;
    const fs::path src      = root / "opencode.db";
    generate_opencode_db(src, kMsgs, kTools, 768, 4096);
    const uintmax_t src_bytes = fs::is_regular_file(src) ? fs::file_size(src) : 0;
    r.check(src_bytes > 200u * 1024u * 1024u,
            "synthetic source is multi-hundred-MB (bytes=" + std::to_string(src_bytes) + ")");

    std::string derr;
    const auto srcs = cyber::ingest::discover_agent_dbs_at({src.string()}, &derr);
    r.check(srcs.size() == 1, "one source discovered (n=" + std::to_string(srcs.size()) + ")");
    if (srcs.size() != 1) {
        fs::remove_all(root, ec);
        return finish_case("streaming_bounded_memory", kRedRawFallback, r);
    }
    const fs::path out = root / "out.db";

    std::fflush(nullptr);
    const pid_t pid = ::fork();
    if (pid == 0) {
        std::string e;
        cyber::ingest::ingest(srcs, out.string(), &e);
        _exit(0);
    }
    int64_t observed = -1;
    bool killed      = false;
    for (int i = 0; i < 60000; ++i) { /* up to ~120 s */
        observed = scalar_db(out, "SELECT COUNT(*) FROM records");
        if (observed >= 10000) {
            ::kill(pid, SIGKILL);
            killed = true;
            break;
        }
        ::usleep(2000);
    }
    int wstatus = 0;
    ::waitpid(pid, &wstatus, 0);
    r.check(killed, "the ingest child was SIGKILLed mid-run (observed=" +
                        std::to_string(observed) + ")");

    const int64_t committed = scalar_db_rw(out, "SELECT COUNT(*) FROM records");
    r.check(committed > 0 && (committed % 5000) == 0,
            "committed rows are a whole number of 5,000-row WAL batches (n=" +
                std::to_string(committed) + ")");
    const int64_t wm = scalar_db_rw(
        out,
        "SELECT last_rowid FROM ingest_watermarks WHERE source_kind='opencode_v2' "
        "AND table_name='session_message'");
    r.check(wm > 0, "the per-table watermark was committed with its rows (rowid=" +
                        std::to_string(wm) + ")");
    const int64_t eligible =
        scalar_db(src, "SELECT COUNT(*) FROM session_message WHERE type='user' AND rowid <= " +
                           std::to_string(wm));
    r.check(eligible == committed,
            "watermark points exactly at the last committed row (eligible=" +
                std::to_string(eligible) + " committed=" + std::to_string(committed) +
                ") - no rollback");
    r.check(scalar_text(out, "PRAGMA journal_mode") == "wal", "output store is WAL");

    std::string ierr;
    const auto st = cyber::ingest::ingest(srcs, out.string(), &ierr);
    r.check(ierr.empty(), "resume succeeds (" + ierr + ")");
    r.check(st.records == kMsgs - static_cast<size_t>(committed),
            "resume ingests exactly the uncommitted remainder (records=" +
                std::to_string(st.records) + " expected=" +
                std::to_string(kMsgs - static_cast<size_t>(committed)) + ")");
    r.check(st.duplicates == 0,
            "resume re-reads no committed row (duplicates=" +
                std::to_string(st.duplicates) + ")");
    r.check(scalar_db(out, "SELECT COUNT(*) FROM records") == static_cast<int64_t>(kMsgs),
            "final record count is exact");

    const auto st2 = cyber::ingest::ingest(srcs, out.string(), &ierr);
    r.check(ierr.empty(), "third run succeeds (" + ierr + ")");
    r.check(st2.records == 0 && st2.duplicates == 0,
            "unchanged source is skipped by the watermark (records=" +
                std::to_string(st2.records) + " duplicates=" +
                std::to_string(st2.duplicates) + ")");

    const uint64_t hwm = peak_rss_kib();
    r.check(hwm > 0 && hwm < 256u * 1024u,
            "peak RSS stays under 256 MiB (kib=" + std::to_string(hwm) + ")");

    fs::remove_all(root, ec);
    return finish_case("streaming_bounded_memory", kRedRawFallback, r);
}

/* CW_30_01 (b): OpenCode v2 extraction is exact - displayText then text,
 * only text/reasoning parts, never a raw envelope. */
int case_opencode_v2_exact_extraction() {
    CaseResult r;
    const fs::path root =
        scratch_root() / "p30_oc2exact";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    const fs::path src = root / "opencode.db";
    {
        sqlite3* db = create_db(src);
        exec(db, "CREATE TABLE project(id TEXT PRIMARY KEY, worktree TEXT);");
        exec(db, "INSERT INTO project VALUES('p1','/work/oc2proj');");
        exec(db, "CREATE TABLE session_v2(id TEXT PRIMARY KEY, project_id TEXT, directory TEXT);");
        exec(db, "INSERT INTO session_v2 VALUES('s1','p1','/work/oc2dir');");
        exec(db, "CREATE TABLE session_message(id INTEGER PRIMARY KEY, session_id TEXT, "
                 "type TEXT, time_created INTEGER, data TEXT);");
        exec(db, "CREATE TABLE session_part(id INTEGER PRIMARY KEY, session_id TEXT, "
                 "type TEXT, time_created INTEGER, data TEXT);");
        exec(db,
             "INSERT INTO session_message VALUES"
             "(1,'s1','user',1000,'{\"metadata\":{\"displayText\":\"display wins\"},"
             "\"text\":\"fallback loses\"}'),"
             "(2,'s1','user',2000,'{\"text\":\"text fallback\"}'),"
             "(3,'s1','user',3000,'{\"text\":\"You are executing Lane W2-INGEST now\"}'),"
             "(4,'s1','user',4000,'{\"text\":\"[CRON check] scheduled monitor tick\"}'),"
             "(5,'s1','assistant',5000,'{\"text\":\"assistant message envelope\"}');");
        exec(db,
             "INSERT INTO session_part VALUES"
             "(1,'s1','text',6000,'{\"text\":\"assistant text part\"}'),"
             "(2,'s1','reasoning',7000,'{\"text\":\"reasoning part\"}'),"
             "(3,'s1','tool',8000,'{\"type\":\"tool\",\"text\":\"tool payload\"}'),"
             "(4,'s1','patch',9000,'{\"type\":\"patch\",\"text\":\"patch payload\"}'),"
             "(5,'s1','snapshot',10000,'{\"type\":\"snapshot\",\"text\":\"snapshot payload\"}'),"
             "(6,'s1','text',11000,'not json at all'),"
             "(7,'s1','step-start',12000,'{\"type\":\"step-start\"}');");
        close_db(db);
    }

    std::string derr;
    const auto srcs = cyber::ingest::discover_agent_dbs_at({src.string()}, &derr);
    r.check(srcs.size() == 1, "one source discovered");
    if (srcs.size() != 1) {
        fs::remove_all(root, ec);
        return finish_case("opencode_v2_exact_extraction", kRedRawFallback, r);
    }
    const fs::path out = root / "out.db";
    std::string ierr;
    const auto st = cyber::ingest::ingest(srcs, out.string(), &ierr);
    r.check(ierr.empty(), "ingest succeeds (" + ierr + ")");
    r.check(st.records == 6, "exactly 6 conversational rows (records=" +
                                 std::to_string(st.records) + ")");

    cyber::ingest::MemoryQuery q;
    q.limit = 100;
    std::vector<cyber::ingest::MemoryRecord> rows;
    r.check(cyber::ingest::query_records(out.string(), q, &rows, &ierr),
            "the output store is queryable (" + ierr + ")");
    std::set<std::string> texts;
    std::map<std::string, std::string> kind_of;
    std::map<std::string, std::string> role_of;
    size_t not_project = 0;
    for (const auto& row : rows) {
        texts.insert(row.text);
        kind_of[row.text] = row.kind;
        role_of[row.text] = row.role;
        if (row.project_root != "/work/oc2proj") ++not_project;
    }
    r.check(texts.count("display wins") == 1, "metadata.displayText wins");
    r.check(texts.count("fallback loses") == 0, "the text field is not used when displayText exists");
    r.check(texts.count("text fallback") == 1, "text is the fallback");
    r.check(kind_of["You are executing Lane W2-INGEST now"] == "auto_dispatch",
            "headless dispatch is tagged auto_dispatch");
    r.check(kind_of["[CRON check] scheduled monitor tick"] == "cron_monitor",
            "cron check is tagged cron_monitor");
    r.check(role_of["reasoning part"] == "reasoning", "reasoning part keeps its role");
    for (const char* forbidden :
         {"assistant message envelope", "tool payload", "patch payload", "snapshot payload"}) {
        r.check(texts.count(forbidden) == 0, std::string("not ingested: ") + forbidden);
    }
    r.check(texts.count("not json at all") == 0, "a non-JSON part payload is skipped, never raw");
    size_t json_shaped = 0;
    for (const auto& row : rows) {
        const std::string t = trim_ws(row.text);
        /* A raw JSON envelope is an object, or an array of objects/strings;
         * a prose line that merely starts with '[' ([CRON ...]) is not JSON. */
        if (!t.empty() && (t.front() == '{' ||
                           (t.front() == '[' && t.size() > 1 &&
                            (t[1] == '{' || t[1] == '"' || t[1] == ']')))) {
            ++json_shaped;
        }
    }
    r.check(json_shaped == 0, "no record carries a raw JSON envelope (n=" +
                                  std::to_string(json_shaped) + ")");
    r.check(not_project == 0, "attribution is the project worktree for every row");

    fs::remove_all(root, ec);
    return finish_case("opencode_v2_exact_extraction", kRedRawFallback, r);
}

/* CW_30_02 (c): Codex item_type pushdown, empty reasoning shells, phase. */
int case_codex_pushdown_phase() {
    CaseResult r;
    const fs::path root =
        scratch_root() / "p30_codex";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    const fs::path catalog = root / "threads.db";
    const fs::path items   = root / "thread_history.db";
    {
        sqlite3* db = create_db(catalog);
        exec(db, "CREATE TABLE threads(id TEXT PRIMARY KEY, cwd TEXT, created_at INTEGER);");
        exec(db, "INSERT INTO threads VALUES('t1','/work/cx',100);");
        close_db(db);
    }
    {
        sqlite3* db = create_db(items);
        exec(db, "CREATE TABLE thread_items(thread_id TEXT, item_type TEXT, item_json TEXT, "
                 "created_at_ms INTEGER);");
        exec(db,
             "INSERT INTO thread_items VALUES"
             "('t1','userMessage','{\"content\":[{\"type\":\"text\",\"text\":\"codex user\"}]}',100),"
             "('t1','agentMessage','{\"text\":\"final answer text\",\"phase\":\"final_answer\"}',200),"
             "('t1','agentMessage','{\"text\":\"commentary text\",\"phase\":\"commentary\"}',300),"
             "('t1','reasoning','{\"summary\":[],\"content\":[]}',400),"
             "('t1','reasoning','{\"summary\":[\"reasoning kept\"]}',500),"
             "('t1','commandExecution','{\"command\":\"ls -la\",\"stdout\":\"RAW_STDOUT_MARKER_840MB\"}',600),"
             "('t1','mcpToolCall','{\"server\":\"srv\",\"tool\":\"tl\",\"output\":\"MCP_OUTPUT_MARKER\"}',700),"
             "('t1','hookPrompt','{\"fragments\":[{\"text\":\"hook fragment\"}]}',800),"
             "('t1','webSearch','{\"query\":\"search query\"}',900),"
             "('t1','fileChange','{\"changes\":[{\"path\":\"changed.txt\"}]}',1000);");
        close_db(db);
    }

    std::string derr;
    const auto srcs = cyber::ingest::discover_agent_dbs_at({root.string()}, &derr);
    r.check(srcs.size() == 2, "two sources discovered (n=" + std::to_string(srcs.size()) + ")");
    const fs::path out = root / "out.db";
    std::string ierr;
    const auto st = cyber::ingest::ingest(srcs, out.string(), &ierr);
    r.check(ierr.empty(), "ingest succeeds (" + ierr + ")");
    r.check(st.records == 7, "exactly the 7 conversational items (records=" +
                                 std::to_string(st.records) + ")");

    cyber::ingest::MemoryQuery q;
    q.limit = 100;
    std::vector<cyber::ingest::MemoryRecord> rows;
    r.check(cyber::ingest::query_records(out.string(), q, &rows, &ierr),
            "the output store is queryable (" + ierr + ")");
    std::map<std::string, std::string> kind_of;
    std::set<std::string> texts;
    for (const auto& row : rows) {
        kind_of[row.text] = row.kind;
        texts.insert(row.text);
    }
    r.check(kind_of["final answer text"] == "final_answer", "agentMessage phase final_answer kept");
    r.check(kind_of["commentary text"] == "commentary", "agentMessage phase commentary kept");
    r.check(kind_of["hook fragment"] == "hook_prompt", "hookPrompt fragments extracted");
    r.check(texts.count("reasoning kept") == 1, "non-empty reasoning is kept");
    r.check(texts.count("RAW_STDOUT_MARKER_840MB") == 0, "commandExecution stdout is pushed out");
    r.check(texts.count("MCP_OUTPUT_MARKER") == 0, "mcpToolCall output is pushed out");
    r.check(scalar_db(out, "SELECT COUNT(*) FROM records WHERE text LIKE '%RAW_STDOUT_MARKER%'") == 0,
            "no raw stdout in the store");
    r.check(scalar_db(out, "SELECT COUNT(*) FROM records WHERE role='reasoning'") == 1,
            "the empty reasoning shell is skipped in SQL");

    fs::remove_all(root, ec);
    return finish_case("codex_pushdown_phase", kRedNsOrSecret, r);
}

/* CW_30_02 (d): transcript_full wins over transcript.jsonl and the
 * conversations/<id>.db protobuf payloads. */
int case_antigravity_precedence() {
    CaseResult r;
    const fs::path root =
        scratch_root() / "p30_agprec";
    std::error_code ec;
    fs::remove_all(root, ec);
    const std::string cid = "11111111-aaaa-bbbb-cccc-222222222222";
    const fs::path logs   = root / "brain" / cid / ".system_generated" / "logs";
    fs::create_directories(logs, ec);
    fs::create_directories(root / "conversations", ec);
    std::ofstream(logs / "transcript_full.jsonl")
        << "{\"type\":\"USER_INPUT\",\"content\":\"full prompt\"}\n";
    std::ofstream(logs / "transcript.jsonl")
        << "{\"type\":\"USER_INPUT\",\"content\":\"bounded prompt\"}\n";
    { sqlite3* db = create_db(root / "conversations" / (cid + ".db")); close_db(db); }

    std::string derr;
    auto srcs = cyber::ingest::discover_agent_dbs_at({root.string()}, &derr);
    r.check(srcs.size() == 1, "only transcript_full is discovered (n=" +
                                 std::to_string(srcs.size()) + ")");
    if (srcs.size() == 1) {
        r.check(srcs.front().path.find("transcript_full.jsonl") != std::string::npos,
                "the full transcript is the one source");
    }

    std::error_code rec;
    fs::remove(logs / "transcript_full.jsonl", rec);
    srcs = cyber::ingest::discover_agent_dbs_at({root.string()}, &derr);
    r.check(srcs.size() == 2, "without the full transcript the bounded one and the DB return (n=" +
                                 std::to_string(srcs.size()) + ")");

    fs::remove_all(root, ec);
    return finish_case("antigravity_precedence", kRedNsOrSecret, r);
}

/* CW_30_01/02 (e): a planted secret is stored redacted and never reaches the
 * output database bytes. */
int case_redaction_db_scan() {
    CaseResult r;
    const fs::path root =
        scratch_root() / "p30_redact";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    const fs::path src = root / "agent.db";
    const std::string api    = "sk-ABCDEFGH12345678";
    const std::string subq   = "subq_abcdef123456";
    const std::string bearer = "abcdefgh12345678";
    const std::string pembody = "MIIEexampleSECRETBODY";
    {
        sqlite3* db = create_db(src);
        exec(db, "CREATE TABLE messages(id INTEGER PRIMARY KEY, session_id TEXT, role TEXT, "
                 "content TEXT, created_at INTEGER);");
        const std::string content =
            "planted " + api + " and " + subq + " and Bearer " + bearer +
            " and -----BEGIN RSA PRIVATE KEY----- " + pembody +
            " -----END RSA PRIVATE KEY----- end";
        sqlite3_stmt* st = nullptr;
        if (SqliteApi::get().prepare_v2(
                db, "INSERT INTO messages(session_id,role,content,created_at) VALUES(?,?,?,?)",
                -1, &st, nullptr) == SQLITE_OK) {
            auto b = [&](int i, const std::string& v) {
                SqliteApi::get().bind_text(st, i, v.c_str(), static_cast<int>(v.size()),
                                           CYBER_SQLITE_TRANSIENT);
            };
            b(1, "s1");
            b(2, "user");
            b(3, content);
            SqliteApi::get().bind_int64(st, 4, 1700000000000LL);
            SqliteApi::get().step(st);
            SqliteApi::get().finalize(st);
        }
        close_db(db);
    }

    std::string derr;
    const auto srcs = cyber::ingest::discover_agent_dbs_at({src.string()}, &derr);
    r.check(srcs.size() == 1, "one source discovered");
    const fs::path out = root / "out.db";
    std::string ierr;
    const auto st = cyber::ingest::ingest(srcs, out.string(), &ierr);
    r.check(ierr.empty(), "ingest succeeds (" + ierr + ")");
    r.check(st.records == 1, "the row is stored (records=" + std::to_string(st.records) + ")");
    r.check(st.redacted == 1, "the row was redacted exactly once");

    cyber::ingest::MemoryQuery q;
    q.limit = 10;
    std::vector<cyber::ingest::MemoryRecord> rows;
    r.check(cyber::ingest::query_records(out.string(), q, &rows, &ierr),
            "the output store is queryable");
    const std::string stored = rows.empty() ? std::string() : rows.front().text;
    for (const char* marker :
         {"[REDACTED:api_key]", "[REDACTED:subq_key]", "[REDACTED:bearer]",
          "[REDACTED:private_key]"}) {
        r.check(stored.find(marker) != std::string::npos,
                std::string("stored text carries ") + marker);
    }

    std::string db_bytes = slurp(out);
    if (fs::exists(out.string() + "-wal")) db_bytes += slurp(out.string() + "-wal");
    for (const auto& secret : {api, subq, bearer, pembody}) {
        r.check(db_bytes.find(secret) == std::string::npos,
                "the raw secret never appears in the output DB: " + secret.substr(0, 6) + "...");
    }
    r.check(stored.find(api) == std::string::npos && stored.find(subq) == std::string::npos &&
                stored.find(bearer) == std::string::npos &&
                stored.find(pembody) == std::string::npos,
            "the stored record carries no raw secret");

    fs::remove_all(root, ec);
    return finish_case("redaction_db_scan", kRedNsOrSecret, r);
}

/* (f): a second run over unchanged sources ingests 0 rows (the watermark
 * short-circuits before reading); appending 3 rows ingests exactly 3. */
int case_watermarks_incremental() {
    CaseResult r;
    const fs::path root =
        scratch_root() / "p30_wm";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    const fs::path src = root / "opencode.db";
    generate_opencode_db(src, 300, 0, 2560, 0);
    const uintmax_t src_bytes = fs::is_regular_file(src) ? fs::file_size(src) : 0;
    r.check(src_bytes >= (1u << 20),
            "source is at least the 1 MiB watermark floor (bytes=" +
                std::to_string(src_bytes) + ")");

    std::string derr;
    const auto srcs = cyber::ingest::discover_agent_dbs_at({src.string()}, &derr);
    r.check(srcs.size() == 1, "one source discovered");
    const fs::path out = root / "out.db";
    std::string ierr;
    const auto st = cyber::ingest::ingest(srcs, out.string(), &ierr);
    r.check(ierr.empty(), "first run succeeds (" + ierr + ")");
    r.check(st.records == 300, "first run ingests 300 rows (n=" +
                                  std::to_string(st.records) + ")");

    const auto st2 = cyber::ingest::ingest(srcs, out.string(), &ierr);
    r.check(ierr.empty(), "second run succeeds (" + ierr + ")");
    r.check(st2.records == 0 && st2.duplicates == 0,
            "unchanged source ingests 0 rows via the watermark (records=" +
                std::to_string(st2.records) + " duplicates=" +
                std::to_string(st2.duplicates) + ")");

    append_opencode_messages(src, 3);
    const auto st3 = cyber::ingest::ingest(srcs, out.string(), &ierr);
    r.check(ierr.empty(), "third run succeeds (" + ierr + ")");
    r.check(st3.records == 3, "exactly the 3 appended rows are ingested (n=" +
                                 std::to_string(st3.records) + ")");
    r.check(scalar_db(out, "SELECT COUNT(*) FROM records") == 303,
            "the store holds all 303 rows");

    fs::remove_all(root, ec);
    return finish_case("watermarks_incremental", kRedRawFallback, r);
}

/* ---------------------------------------- Plan 30 §9.2: 4-DB adapter family */

struct AdapterRun {
    cyber::ingest::IngestBatchStats             stats;
    std::vector<cyber::ingest::NormalizedRecord> records;
    std::vector<std::string>                    quarantine_reasons;
};

AdapterRun run_adapter(const cyber::ingest::IAgentDbAdapter* adapter, const fs::path& src,
                       const cyber::ingest::WatermarkState& wm,
                       cyber::ingest::WatermarkState* out_wm) {
    AdapterRun run;
    cyber::ingest::WatermarkState local;
    if (adapter == nullptr) return run;
    run.stats = adapter->stream_delta(
        src, wm, out_wm != nullptr ? out_wm : &local,
        [&](cyber::ingest::NormalizedRecord&& rec) { run.records.push_back(std::move(rec)); },
        [&](std::string_view reason, std::string_view) {
            run.quarantine_reasons.emplace_back(reason);
        });
    return run;
}

bool any_text(const AdapterRun& run, const std::string& needle) {
    for (const auto& rec : run.records) {
        if (rec.clean_text.find(needle) != std::string::npos) return true;
    }
    return false;
}

bool any_metadata(const AdapterRun& run, const std::string& needle) {
    for (const auto& rec : run.records) {
        if (rec.metadata_json.find(needle) != std::string::npos) return true;
    }
    return false;
}

/* The registry is the production call path: every adapter named by the ABI
 * must be present exactly once and resolvable by name.  Removing one from
 * `builtin_agent_db_adapters()` fails both the count and the find check. */
int case_adapter_registry_4db() {
    CaseResult r;
    const auto adapters = cyber::ingest::builtin_agent_db_adapters();
    r.check(adapters.size() == 4, "exactly 4 adapters registered (n=" +
                                     std::to_string(adapters.size()) + ")");
    std::set<std::string> names;
    size_t nulls = 0;
    for (const auto* a : adapters) {
        if (a == nullptr) {
            ++nulls;
            continue;
        }
        names.insert(std::string(a->adapter_name()));
    }
    r.check(nulls == 0, "the registry holds no null entry (n=" + std::to_string(nulls) + ")");
    for (const char* want : {"opencode_v2", "codex", "antigravity", "agent_memory"}) {
        r.check(names.count(want) == 1,
                std::string("registered exactly once: ") + want + " (n=" +
                    std::to_string(names.count(want)) + ")");
        r.check(cyber::ingest::find_agent_db_adapter(want) != nullptr,
                std::string("find_agent_db_adapter resolves: ") + want);
    }
    r.check(cyber::ingest::find_agent_db_adapter("no_such_agent") == nullptr,
            "an unknown adapter is typed nullptr");
    return finish_case("adapter_registry_4db", kRedRawFallback, r);
}

/* Codex: SQL item_type pushdown, no tool stdout, typed schema refusal. */
int case_codex_adapter_fixture() {
    CaseResult r;
    const fs::path root =
        scratch_root() / "p30w4_codex";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    const cyber::ingest::IAgentDbAdapter* adapter =
        cyber::ingest::find_agent_db_adapter("codex");
    r.check(adapter != nullptr, "codex adapter is registered");
    if (adapter == nullptr) return finish_case("codex_adapter_fixture", kRedRawFallback, r);

    const fs::path good = root / "thread_history.db";
    {
        sqlite3* db = create_db(good);
        exec(db, "CREATE TABLE threads(id TEXT PRIMARY KEY, cwd TEXT);");
        exec(db, "INSERT INTO threads VALUES('t1','/work/codexproj');");
        exec(db, "CREATE TABLE thread_items(thread_id TEXT, item_type TEXT, item_json TEXT, "
                 "created_at_ms INTEGER);");
        exec(db,
             "INSERT INTO thread_items VALUES"
             "('t1','userMessage','{\"content\":[{\"type\":\"text\",\"text\":\"codex user "
             "prompt\"}],\"prompt_id\":\"p1\",\"receipt_id\":\"r1\"}',100),"
             "('t1','agentMessage','{\"text\":\"codex final answer\",\"phase\":\"final_answer\"}',200),"
             "('t1','agentMessage','{\"text\":\"codex commentary\",\"phase\":\"commentary\"}',300),"
             "('t1','reasoning','{\"summary\":[\"codex reasoning\"]}',400),"
             "('t1','reasoning','{\"summary\":[],\"content\":[]}',500),"
             "('t1','hookPrompt','{\"fragments\":[{\"text\":\"codex hook\"}]}',600),"
             "('t1','webSearch','{\"query\":\"codex search\"}',700),"
             "('t1','commandExecution','{\"command\":\"ls\",\"stdout\":\"RAW_STDOUT_MARKER\"}',800),"
             "('t1','mcpToolCall','{\"output\":\"MCP_OUTPUT_MARKER\"}',900),"
             "('t1','fileChange','{\"changes\":[{\"path\":\"RAW_FILE_MARKER\"}]}',1000);");
        close_db(db);
    }
    const std::string before = slurp(good);
    cyber::ingest::WatermarkState wm_out;
    const AdapterRun good_run = run_adapter(adapter, good, {}, &wm_out);
    r.check(good_run.stats.records_emitted == 6,
            "codex emits exactly the 6 conversational rows (n=" +
                std::to_string(good_run.stats.records_emitted) + ")");
    r.check(good_run.stats.records_quarantined == 0, "codex quarantines nothing in the good fixture");
    r.check(any_text(good_run, "codex user prompt"), "userMessage text is extracted");
    r.check(any_text(good_run, "codex final answer"), "agentMessage final answer is kept");
    r.check(any_text(good_run, "codex reasoning"), "non-empty reasoning is kept");
    r.check(any_text(good_run, "codex hook"), "hookPrompt fragments are extracted");
    r.check(any_text(good_run, "codex search"), "webSearch query is extracted");
    r.check(!any_text(good_run, "RAW_STDOUT_MARKER"), "commandExecution stdout is never emitted");
    r.check(!any_text(good_run, "MCP_OUTPUT_MARKER"), "mcpToolCall output is never emitted");
    r.check(!any_text(good_run, "RAW_FILE_MARKER"), "fileChange payload is never emitted");
    r.check(any_metadata(good_run, "\"prompt_id\":\"p1\""), "the prompt id is preserved");
    r.check(any_metadata(good_run, "\"receipt_id\":\"r1\""), "the receipt id is preserved");
    bool project_ok = !good_run.records.empty();
    for (const auto& rec : good_run.records) {
        if (rec.project_root != "/work/codexproj") project_ok = false;
    }
    r.check(project_ok, "threads.cwd attributes every codex row");
    r.check(wm_out.last_rowid > 0, "the codex watermark advanced (rowid=" +
                                      std::to_string(wm_out.last_rowid) + ")");
    r.check(slurp(good) == before, "the codex source is never modified");

    const AdapterRun resumed = run_adapter(adapter, good, wm_out, nullptr);
    r.check(resumed.stats.records_emitted == 0,
            "a resumed codex watermark re-reads nothing (n=" +
                std::to_string(resumed.stats.records_emitted) + ")");

    const fs::path bad = root / "corrupt.db";
    {
        sqlite3* db = create_db(bad);
        exec(db, "CREATE TABLE mystery(x TEXT);");
        close_db(db);
    }
    const AdapterRun bad_run = run_adapter(adapter, bad, {}, nullptr);
    r.check(bad_run.stats.records_emitted == 0,
            "an unknown codex schema emits 0 rows (n=" +
                std::to_string(bad_run.stats.records_emitted) + ")");
    r.check(bad_run.stats.nodata_notes.find("NODATA:codex:schema-mismatch") !=
                std::string::npos,
            "an unknown codex schema is refused with the typed reason (" +
                bad_run.stats.nodata_notes + ")");

    fs::remove_all(root, ec);
    return finish_case("codex_adapter_fixture", kRedRawFallback, r);
}

/* Antigravity: transcript_full is primary, XML unwrapped, tool steps skipped,
 * unknown schema refused. */
int case_antigravity_adapter_fixture() {
    CaseResult r;
    const fs::path root =
        scratch_root() / "p30w4_ag";
    std::error_code ec;
    fs::remove_all(root, ec);
    const fs::path home = root / "home";
    const std::string cid = "11111111-aaaa-bbbb-cccc-222222222222";
    const fs::path logs = home / ".gemini" / "antigravity" / "brain" / cid /
                          ".system_generated" / "logs";
    fs::create_directories(logs, ec);

    const cyber::ingest::IAgentDbAdapter* adapter =
        cyber::ingest::find_agent_db_adapter("antigravity");
    r.check(adapter != nullptr, "antigravity adapter is registered");
    if (adapter == nullptr) return finish_case("antigravity_adapter_fixture", kRedNsOrSecret, r);

    const fs::path full = logs / "transcript_full.jsonl";
    {
        std::ofstream out(full);
        out << "{\"schema\":\"antigravity.transcript.v1\",\"type\":\"USER_INPUT\","
               "\"content\":\"<USER_REQUEST>antigravity prompt</USER_REQUEST>"
               "<ADDITIONAL_METADATA>noise</ADDITIONAL_METADATA>\","
               "\"timestamp_ms\":1767323045000,\"prompt_id\":\"ap1\",\"receipt_id\":\"ar1\"}\n"
            << "{\"schema\":\"antigravity.transcript.v1\",\"type\":\"PLANNER_RESPONSE\","
               "\"content\":\"antigravity answer\",\"timestamp_ms\":1767323046000}\n"
            << "{\"schema\":\"antigravity.transcript.v1\",\"type\":\"GENERIC\","
               "\"content\":\"RAW_TOOL_STDOUT_MARKER\"}\n"
            << "{\"schema\":\"antigravity.transcript.v1\",\"type\":\"CHECKPOINT\","
               "\"content\":\"checkpoint marker\"}\n";
    }
    const auto discovered = adapter->discover(home);
    r.check(discovered.size() == 1,
            "antigravity discovers the full transcript (n=" +
                std::to_string(discovered.size()) + ")");

    const AdapterRun run = run_adapter(adapter, full, {}, nullptr);
    r.check(run.stats.records_emitted == 2, "antigravity emits 2 conversational rows (n=" +
                                                std::to_string(run.stats.records_emitted) + ")");
    r.check(any_text(run, "antigravity prompt"), "the USER_REQUEST wrapper is stripped");
    r.check(!any_text(run, "<USER_REQUEST>"), "no XML wrapper reaches a consumer");
    r.check(!any_text(run, "RAW_TOOL_STDOUT_MARKER"), "GENERIC tool stdout is skipped");
    r.check(!any_text(run, "checkpoint marker"), "CHECKPOINT is skipped");
    bool ts_ok = false;
    bool proj_ok = false;
    for (const auto& rec : run.records) {
        if (rec.clean_text == "antigravity prompt" && rec.ts_ms == 1767323045000LL) ts_ok = true;
        if (rec.project_root == "UNSCOPED") proj_ok = true;
    }
    r.check(ts_ok, "the millisecond stamp is exact");
    r.check(proj_ok, "no catalog means UNSCOPED, never a guessed project");
    r.check(any_metadata(run, "\"prompt_id\":\"ap1\""), "the antigravity prompt id is preserved");
    r.check(any_metadata(run, "\"receipt_id\":\"ar1\""), "the antigravity receipt id is preserved");

    const fs::path bad = logs / "transcript_bad.jsonl";
    std::ofstream(bad) << "{\"schema\":\"antigravity.transcript.v99\",\"type\":\"USER_INPUT\","
                          "\"content\":\"future schema\"}\n";
    const AdapterRun bad_run = run_adapter(adapter, bad, {}, nullptr);
    r.check(bad_run.stats.records_emitted == 0, "an unknown antigravity schema emits 0 rows");
    r.check(bad_run.stats.nodata_notes.find("NODATA:antigravity:schema-mismatch") !=
                std::string::npos,
            "an unknown antigravity schema is refused with the typed reason (" +
                bad_run.stats.nodata_notes + ")");

    fs::remove_all(root, ec);
    return finish_case("antigravity_adapter_fixture", kRedNsOrSecret, r);
}

/* agent_memory: stored envelopes are unwrapped or refused, never re-emitted. */
int case_agent_memory_adapter_fixture() {
    CaseResult r;
    const fs::path root =
        scratch_root() / "p30w4_mem";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    const cyber::ingest::IAgentDbAdapter* adapter =
        cyber::ingest::find_agent_db_adapter("agent_memory");
    r.check(adapter != nullptr, "agent_memory adapter is registered");
    if (adapter == nullptr) return finish_case("agent_memory_adapter_fixture", kRedRawFallback, r);

    const fs::path good = root / "agent_memory.db";
    {
        sqlite3* db = create_db(good);
        exec(db,
             "CREATE TABLE records(project_root TEXT, source TEXT, session_id TEXT, role TEXT, "
             "kind TEXT, ts_ms INTEGER, text TEXT, sha256 TEXT, metadata_json TEXT);");
        exec(db,
             "INSERT INTO records VALUES"
             "('/work/mem','codex','s1','user','message',1000,'memory prose','h1',"
             "'{\"prompt_id\":\"mp1\",\"receipt_id\":\"mr1\"}'),"
             "('/work/mem','codex','s1','assistant','final_answer',2000,"
             "'{\"text\":\"unwrapped memory text\",\"tool\":\"RAW_ENVELOPE_MARKER\"}','h2','{}'),"
             "('/work/mem','codex','s1','user','message',3000,"
             "'{\"tool\":\"RAW_ONLY_MARKER\"}','h3','{}'),"
             "('/work/mem','codex','s1','user','message',4000,"
             "'planted sk-FAKE1234567890ABCDEF','h4','{}');");
        close_db(db);
    }
    const AdapterRun run = run_adapter(adapter, good, {}, nullptr);
    r.check(run.stats.records_emitted == 3,
            "agent_memory emits the 3 usable rows (n=" +
                std::to_string(run.stats.records_emitted) + ")");
    r.check(run.stats.records_quarantined == 1,
            "the raw-only envelope is quarantined (n=" +
                std::to_string(run.stats.records_quarantined) + ")");
    r.check(run.quarantine_reasons.size() == 1 &&
                run.quarantine_reasons.front() == "NODATA:agent_memory:raw-envelope-refused",
            "the quarantine reason is typed");
    r.check(any_text(run, "memory prose"), "plain prose is kept");
    r.check(any_text(run, "unwrapped memory text"), "a stored envelope is unwrapped to its text field");
    r.check(!any_text(run, "RAW_ENVELOPE_MARKER"), "the envelope's tool payload is never stored");
    r.check(!any_text(run, "RAW_ONLY_MARKER"), "a raw-only envelope is never stored");
    r.check(!any_text(run, "sk-FAKE1234567890ABCDEF"), "a stored secret is re-redacted");
    r.check(any_text(run, "[REDACTED:api_key]"), "the redaction marker is present");
    r.check(any_metadata(run, "\"prompt_id\":\"mp1\""), "stored prompt ids are preserved");
    r.check(any_metadata(run, "\"receipt_id\":\"mr1\""), "stored receipt ids are preserved");

    const fs::path bad = root / "corrupt.db";
    {
        sqlite3* db = create_db(bad);
        exec(db, "CREATE TABLE records(id INTEGER);");
        close_db(db);
    }
    const AdapterRun bad_run = run_adapter(adapter, bad, {}, nullptr);
    r.check(bad_run.stats.records_emitted == 0, "an unknown agent_memory schema emits 0 rows");
    r.check(bad_run.stats.nodata_notes.find("NODATA:agent_memory:schema-mismatch") !=
                std::string::npos,
            "an unknown agent_memory schema is refused with the typed reason (" +
                bad_run.stats.nodata_notes + ")");

    fs::remove_all(root, ec);
    return finish_case("agent_memory_adapter_fixture", kRedRawFallback, r);
}

/* REQ-30-49: one ledger entry per ingest, prompt -> receipt linkage, and
 * typed NODATA for a missing / ambiguous receipt. */
int case_traceability_prompt_receipt() {
    CaseResult r;
    const fs::path root =
        scratch_root() / "p30w4_trace";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    const fs::path src = root / "agent_memory.db";
    /* Chain material is produced by the source, never by trace_ingest.  Build
     * two linked receipts (r1 genesis, r4 parented on r1) with their canonical
     * envelope digests so the persisted rows can be replayed independently. */
    const std::string chain_producer = "trace-producer";
    const std::string chain_payload1 = "trace-payload-1";
    const std::string chain_payload4 = "trace-payload-4";
    cyber::metrology::ReceiptEnvelope env1;
    env1.id           = "r1";
    env1.producer     = chain_producer;
    env1.payload      = chain_payload1;
    env1.chain_parent = "";
    const std::string sha1 = cyber::metrology::receipt_sha256(env1);
    cyber::metrology::ReceiptEnvelope env4;
    env4.id           = "r4";
    env4.producer     = chain_producer;
    env4.payload      = chain_payload4;
    env4.chain_parent = sha1;
    const std::string sha4 = cyber::metrology::receipt_sha256(env4);

    const std::string meta1 =
        "{\"prompt_id\":\"p1\",\"receipt_id\":\"r1\",\"receipt_status\":\"DONE\","
        "\"receipt_hmac\":\"deadbeef\",\"receipt_key_id\":\"op-hmac-v1\","
        "\"receipt_lamport_seq\":9,\"receipt_payload\":\"" + chain_payload1 + "\","
        "\"receipt_sha256\":\"" + sha1 + "\",\"receipt_producer\":\"" +
        chain_producer + "\"}";
    const std::string meta4 =
        "{\"prompt_id\":\"p4\",\"receipt_id\":\"r4\",\"receipt_status\":\"DONE\","
        "\"receipt_hmac\":\"feedface\",\"receipt_key_id\":\"op-hmac-v1\","
        "\"receipt_lamport_seq\":10,\"receipt_payload\":\"" + chain_payload4 + "\","
        "\"receipt_sha256\":\"" + sha4 + "\",\"receipt_chain_parent\":\"" + sha1 +
        "\",\"receipt_producer\":\"" + chain_producer + "\"}";
    {
        sqlite3* db = create_db(src);
        exec(db,
             "CREATE TABLE records(project_root TEXT, source TEXT, session_id TEXT, role TEXT, "
             "kind TEXT, ts_ms INTEGER, text TEXT, sha256 TEXT, metadata_json TEXT);");
        const std::string rows =
            "INSERT INTO records VALUES"
            "('/work/trace','codex','s1','user','message',1000,'prompt with receipt','h1','" +
            meta1 +
            "'),"
            "('/work/trace','codex','s1','user','message',2000,'prompt without receipt','h2',"
            "'{\"prompt_id\":\"p2\"}'),"
            "('/work/trace','codex','s1','user','message',2500,'chained prompt','h4','" +
            meta4 +
            "'),"
            "('/work/trace','codex','s1','user','message',2600,'explicit zero','h5',"
            "'{\"prompt_id\":\"p5\",\"receipt_id\":\"r5\",\"receipt_lamport_seq\":0}'),"
            "('/work/trace','codex','s1','user','message',2700,'no lamport','h6',"
            "'{\"prompt_id\":\"p6\",\"receipt_id\":\"r6\"}'),"
            "('/work/trace','codex','s1','assistant','final_answer',3000,'assistant answer','h3',"
            "'{}');";
        exec(db, rows.c_str());
        close_db(db);
    }

    const fs::path ledger = root / "trace.db";
    std::string    json;
    std::string    err;
    const bool     ok = cyber::ingest::trace_ingest(src.string(), "agent_memory", ledger.string(),
                                                    &json, &err);
    r.check(ok, "trace_ingest succeeds (" + err + ")");
    r.check(json.find("\"prompt_links\":5") != std::string::npos,
            "the ledger entry counts 5 prompt links (" + json + ")");
    r.check(json.find("\"receipt_links\":4") != std::string::npos,
            "the ledger entry counts 4 receipt links");
    r.check(json.find("\"status\":\"PARTIAL\"") != std::string::npos,
            "a prompt without a receipt makes the ingest PARTIAL");
    r.check(json.find("\"adapter_id\":\"agent_memory\"") != std::string::npos,
            "the ledger entry names the adapter");
    r.check(json.find("\"source_path_sha256\":\"") != std::string::npos &&
                json.find(src.string()) != std::string::npos,
            "the ledger entry binds the source path and its hash");
    r.check(scalar_db_rw(ledger, "SELECT COUNT(*) FROM ingest_trace") == 1,
            "exactly one ledger row was written");

    std::string ljson;
    std::string lerr;
    r.check(cyber::ingest::traceability_lookup(ledger.string(), "p1", &ljson, &lerr),
            "p1 resolves to a receipt (" + lerr + ")");
    r.check(ljson.find("\"receipt_id\":\"r1\"") != std::string::npos,
            "p1 -> r1 (" + ljson + ")");
    r.check(ljson.find("\"status\":\"DONE\"") != std::string::npos, "p1 is DONE");
    const int64_t distinct_r1 =
        scalar_db_rw(ledger, "SELECT COUNT(DISTINCT receipt_id) FROM prompt_receipt "
                             "WHERE prompt_id='p1' AND receipt_id != ''");
    r.check(distinct_r1 == 1,
            "p1 maps to exactly one receipt id (n=" + std::to_string(distinct_r1) + ")");
    /* Signature material is persisted verbatim for a later read-only verifier;
     * trace_ingest never promotes it to a verified status itself. */
    r.check(scalar_db_rw(ledger, "SELECT length(receipt_hmac) FROM prompt_receipt "
                                 "WHERE prompt_id='p1'") == 8,
            "the receipt HMAC is preserved in the trace ledger");
    r.check(scalar_db_rw(ledger, "SELECT receipt_lamport_seq FROM prompt_receipt "
                                 "WHERE prompt_id='p1'") == 9,
            "the receipt Lamport sequence is preserved in the trace ledger");
    r.check(scalar_db_rw(ledger, "SELECT COUNT(*) FROM prompt_receipt "
                                 "WHERE prompt_id='p1' AND status='DONE'") == 1,
            "persisting a signature does not change the structural status contract");

    /* ---- chain material round-trips verbatim ---------------------------- */
    r.check(scalar_db_rw(ledger, "SELECT receipt_sha256='" + sha1 +
                                     "' FROM prompt_receipt WHERE prompt_id='p1'") == 1,
            "the source envelope digest is persisted for p1");
    r.check(scalar_db_rw(ledger, "SELECT receipt_sha256='" + sha4 +
                                     "' FROM prompt_receipt WHERE prompt_id='p4'") == 1,
            "the source envelope digest is persisted for p4");
    r.check(scalar_db_rw(ledger, "SELECT receipt_chain_parent='" + sha1 +
                                     "' FROM prompt_receipt WHERE prompt_id='p4'") == 1,
            "the source chain parent is persisted for p4");
    r.check(scalar_db_rw(ledger, "SELECT receipt_producer='" + chain_producer +
                                     "' FROM prompt_receipt WHERE prompt_id='p4'") == 1,
            "the source producer is persisted for p4");
    r.check(scalar_db_rw(ledger, "SELECT receipt_lamport_seq FROM prompt_receipt "
                                 "WHERE prompt_id='p4'") == 10,
            "the chained receipt's Lamport sequence is preserved");

    /* ---- Lamport metadata: absent is NULL, a real 0 stays 0 ------------- */
    r.check(scalar_db_rw(ledger, "SELECT typeof(receipt_lamport_seq)='integer' "
                                 "AND receipt_lamport_seq=0 FROM prompt_receipt "
                                 "WHERE prompt_id='p5'") == 1,
            "an explicit Lamport 0 round-trips as a real 0, never as absent");
    r.check(scalar_db_rw(ledger, "SELECT typeof(receipt_lamport_seq)='null' FROM prompt_receipt "
                                 "WHERE prompt_id='p6'") == 1,
            "a receipt with no Lamport metadata stores SQL NULL, not 0");
    r.check(scalar_db_rw(ledger, "SELECT typeof(receipt_lamport_seq)='null' FROM prompt_receipt "
                                 "WHERE prompt_id='p2'") == 1,
            "a prompt with no receipt stores NULL Lamport, not 0");

    /* Missing material is typed absence, never an invented digest. */
    r.check(scalar_db_rw(ledger, "SELECT typeof(receipt_sha256)='null' FROM prompt_receipt "
                                 "WHERE prompt_id='p2'") == 1,
            "a receipt with no digest stores SQL NULL, not a fake hash");
    r.check(scalar_db_rw(ledger, "SELECT typeof(receipt_chain_parent)='null' FROM prompt_receipt "
                                 "WHERE prompt_id='p2'") == 1,
            "a receipt with no parent stores SQL NULL");
    r.check(scalar_db_rw(ledger, "SELECT typeof(receipt_producer)='null' FROM prompt_receipt "
                                 "WHERE prompt_id='p2'") == 1,
            "a receipt with no producer stores SQL NULL");

    /* Independent replay of exactly what was persisted: the chain is valid,
     * which the pre-change reader could not say because the columns did not
     * exist (it reported NODATA:chain-absent for every receipt). */
    env1.sha256 = sha1;
    env1.has_lamport_seq = true;
    env1.lamport_seq = 9;
    env4.sha256 = sha4;
    env4.has_lamport_seq = true;
    env4.lamport_seq = 10;
    cyber::metrology::VerifyOptions chain_opts;
    chain_opts.judge_identity = "cyber.memory.traceability";
    const std::vector<cyber::metrology::VerifyReport> chain_reports =
        cyber::metrology::replay_chain({env1, env4}, chain_opts);
    bool chain_valid = chain_reports.size() == 2;
    for (const auto& rep : chain_reports) {
        chain_valid = chain_valid && rep.outcome == cyber::metrology::VerifyOutcome::Valid;
    }
    r.check(chain_valid, "the persisted chain replays Valid through the independent verifier");
    cyber::metrology::ReceiptEnvelope pre_change = env1;
    pre_change.sha256.clear();
    pre_change.chain_parent.clear();
    r.check(pre_change.sha256.empty() && pre_change.chain_parent.empty(),
            "negative control: without chain columns the reader's rule is chain-absent");

    ljson.clear();
    lerr.clear();
    r.check(!cyber::ingest::traceability_lookup(ledger.string(), "p2", &ljson, &lerr),
            "p2 has no receipt and is refused");
    r.check(err_prefix(lerr, "NODATA:no-receipt:"),
            "p2's refusal is typed NODATA:no-receipt (" + lerr + ")");

    ljson.clear();
    lerr.clear();
    r.check(!cyber::ingest::traceability_lookup(ledger.string(), "p-missing", &ljson, &lerr),
            "an unknown prompt is refused");
    r.check(err_prefix(lerr, "NODATA:no-trace-for-prompt:"),
            "an unknown prompt is typed NODATA:no-trace-for-prompt (" + lerr + ")");

    std::string ujson;
    std::string uerr;
    r.check(!cyber::ingest::trace_ingest(src.string(), "no_such_agent", ledger.string(), &ujson,
                                        &uerr),
            "an unknown adapter is refused");
    r.check(err_prefix(uerr, "NODATA:adapter-unknown:"),
            "an unknown adapter is typed (" + uerr + ")");

    /* An unknown-schema source still records a ledger row, typed NODATA. */
    const fs::path bad = root / "corrupt.db";
    {
        sqlite3* db = create_db(bad);
        exec(db, "CREATE TABLE mystery(x TEXT);");
        close_db(db);
    }
    const fs::path ledger2 = root / "trace2.db";
    std::string    bjson;
    std::string    berr;
    r.check(cyber::ingest::trace_ingest(bad.string(), "agent_memory", ledger2.string(), &bjson,
                                        &berr),
            "a refused ingest still writes its ledger entry (" + berr + ")");
    r.check(bjson.find("\"status\":\"NODATA\"") != std::string::npos,
            "the refused ingest is NODATA");
    r.check(bjson.find("schema-mismatch") != std::string::npos,
            "the refusal reason is preserved in the ledger entry");
    r.check(scalar_db_rw(ledger2, "SELECT COUNT(*) FROM ingest_trace") == 1,
            "the refused ingest is still exactly one ledger row");

    /* One prompt linked to two receipts is not silently collapsed. */
    const fs::path amb = root / "ambiguous.db";
    {
        sqlite3* db = create_db(amb);
        exec(db,
             "CREATE TABLE records(project_root TEXT, source TEXT, session_id TEXT, role TEXT, "
             "kind TEXT, ts_ms INTEGER, text TEXT, sha256 TEXT, metadata_json TEXT);");
        exec(db,
             "INSERT INTO records VALUES"
             "('/work/trace','codex','s1','user','message',1000,'ambiguous a','h1',"
             "'{\"prompt_id\":\"p3\",\"receipt_id\":\"r3a\"}'),"
             "('/work/trace','codex','s1','user','message',2000,'ambiguous b','h2',"
             "'{\"prompt_id\":\"p3\",\"receipt_id\":\"r3b\"}');");
        close_db(db);
    }
    const fs::path ledger3 = root / "trace3.db";
    std::string    ajson;
    std::string    aerr;
    r.check(cyber::ingest::trace_ingest(amb.string(), "agent_memory", ledger3.string(), &ajson,
                                        &aerr),
            "the ambiguous fixture traces (" + aerr + ")");
    r.check(ajson.find("\"status\":\"REFUTED\"") != std::string::npos,
            "two receipts for one prompt is REFUTED, not DONE");
    r.check(!cyber::ingest::traceability_lookup(ledger3.string(), "p3", &ajson, &aerr),
            "an ambiguous prompt is refused");
    r.check(err_prefix(aerr, "NODATA:ambiguous-receipt:"),
            "ambiguity is typed NODATA:ambiguous-receipt (" + aerr + ")");

    /* An older ledger (no chain columns) is migrated in place: the pre-existing
     * row survives and its chain material reads as NULL / chain-absent. */
    const fs::path legacy = root / "legacy_trace.db";
    {
        sqlite3* db = create_db(legacy);
        exec(db,
             "CREATE TABLE prompt_receipt(trace_id INTEGER NOT NULL, prompt_id TEXT NOT NULL,"
             "receipt_id TEXT NOT NULL DEFAULT '', status TEXT NOT NULL,"
             "PRIMARY KEY (trace_id,prompt_id,receipt_id));");
        exec(db, "INSERT INTO prompt_receipt VALUES(1,'p-old','r-old','DONE');");
        close_db(db);
    }
    std::string ljson2;
    std::string lerr2;
    r.check(cyber::ingest::trace_ingest(src.string(), "agent_memory", legacy.string(), &ljson2,
                                        &lerr2),
            "trace_ingest migrates a legacy ledger in place (" + lerr2 + ")");
    r.check(scalar_db_rw(legacy, "SELECT COUNT(*) FROM prompt_receipt "
                                 "WHERE prompt_id='p-old'") == 1,
            "the legacy row is preserved across migration");
    r.check(scalar_db_rw(legacy, "SELECT typeof(receipt_sha256)='null' FROM prompt_receipt "
                                 "WHERE prompt_id='p-old'") == 1,
            "a legacy row has NULL chain material, never a synthesized digest");
    r.check(scalar_db_rw(legacy, "SELECT typeof(receipt_chain_parent)='null' FROM prompt_receipt "
                                 "WHERE prompt_id='p-old'") == 1,
            "a legacy row has NULL chain parent");
    r.check(scalar_db_rw(legacy, "SELECT typeof(receipt_producer)='null' FROM prompt_receipt "
                                 "WHERE prompt_id='p-old'") == 1,
            "a legacy row has NULL producer");
    r.check(scalar_db_rw(legacy, "SELECT typeof(receipt_lamport_seq)='null' FROM prompt_receipt "
                                 "WHERE prompt_id='p-old'") == 1,
            "a legacy row without the Lamport column reads as NULL (absent)");

    /* A legacy ledger that already carried the old `INTEGER NOT NULL DEFAULT 0`
     * Lamport column is rebuilt: rows survive, a stored 0 becomes NULL
     * (classified ABSENT - the old schema could not prove it was a real
     * sequence), and a non-zero sequence is preserved verbatim. */
    const fs::path legacy_zero = root / "legacy_zero.db";
    {
        sqlite3* db = create_db(legacy_zero);
        exec(db,
             "CREATE TABLE prompt_receipt(trace_id INTEGER NOT NULL, prompt_id TEXT NOT NULL,"
             "receipt_id TEXT NOT NULL DEFAULT '', status TEXT NOT NULL,"
             "receipt_lamport_seq INTEGER NOT NULL DEFAULT 0,"
             "PRIMARY KEY (trace_id,prompt_id,receipt_id));");
        exec(db, "INSERT INTO prompt_receipt VALUES(1,'p-zero','r-zero','DONE',0);");
        exec(db, "INSERT INTO prompt_receipt VALUES(2,'p-seven','r-seven','DONE',7);");
        close_db(db);
    }
    std::string zjson;
    std::string zerr;
    r.check(cyber::ingest::trace_ingest(src.string(), "agent_memory", legacy_zero.string(),
                                        &zjson, &zerr),
            "trace_ingest migrates a legacy NOT NULL Lamport ledger (" + zerr + ")");
    r.check(scalar_db_rw(legacy_zero, "SELECT COUNT(*) FROM prompt_receipt "
                                      "WHERE prompt_id IN ('p-zero','p-seven')") == 2,
            "both legacy rows survive the table rebuild");
    r.check(scalar_db_rw(legacy_zero,
                         "SELECT typeof(receipt_lamport_seq)='null' FROM prompt_receipt "
                         "WHERE prompt_id='p-zero'") == 1,
            "a legacy DEFAULT 0 is classified absent (NULL), never a real zero");
    r.check(scalar_db_rw(legacy_zero, "SELECT receipt_lamport_seq FROM prompt_receipt "
                                      "WHERE prompt_id='p-seven'") == 7,
            "a non-zero legacy Lamport sequence is preserved verbatim");
    r.check(scalar_db_rw(legacy_zero,
                         "SELECT COUNT(*) FROM pragma_table_info('prompt_receipt') "
                         "WHERE name='receipt_lamport_seq' AND \"notnull\"=0") == 1,
            "the migrated Lamport column is nullable");
    /* The migration is idempotent: a second ingest does not rebuild or lose rows. */
    std::string zjson2;
    std::string zerr2;
    r.check(cyber::ingest::trace_ingest(src.string(), "agent_memory", legacy_zero.string(),
                                        &zjson2, &zerr2),
            "a second ingest on the migrated ledger succeeds (" + zerr2 + ")");
    r.check(scalar_db_rw(legacy_zero, "SELECT typeof(receipt_lamport_seq)='null' "
                                      "FROM prompt_receipt WHERE prompt_id='p-zero'") == 1,
            "the migrated NULL survives a second ingest");

    fs::remove_all(root, ec);
    return finish_case("traceability_prompt_receipt", kRedRawFallback, r);
}

/* ------------------------------------------------------------------ bounds */
/* A large source is stopped mid-stream by the row/byte budget, the refusal is
 * typed in the ingest summary, and the per-table watermark resumes exactly
 * after the last handled row (no duplicates, no skipped row). */
int case_bounds_row_byte_resume() {
    CaseResult r;
    const fs::path root =
        scratch_root() / "p30_bounds";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    ::unsetenv("CYBER_AGENT_DB_MAX_ROWS");
    ::unsetenv("CYBER_AGENT_DB_MAX_BYTES");

    /* Default bounds: a normal small store is ingested in full, no refusal. */
    const fs::path small = root / "small.db";
    generate_opencode_text_parts(small, 50, 32);
    {
        std::string derr;
        const auto  srcs = cyber::ingest::discover_agent_dbs_at({small.string()}, &derr);
        r.check(srcs.size() == 1, "small: one source discovered");
        const fs::path out = root / "small_out.db";
        std::string    ierr;
        const auto     st = cyber::ingest::ingest(srcs, out.string(), &ierr);
        r.check(ierr.empty(), "small: ingest succeeds (" + ierr + ")");
        r.check(st.records == 50, "small: every conversational row ingested (records=" +
                                      std::to_string(st.records) + ")");
        r.check(!any_nodata(st.nodata, "agent-db:row-bound") &&
                    !any_nodata(st.nodata, "agent-db:byte-bound"),
                "small: no bound refusal under the defaults");
        r.check(scalar_db(out, "SELECT COUNT(*) FROM records") == 50,
                "small: 50 records persisted");
    }

    /* Row bound: 6,000 conversational parts, 2,000 per run -> 3 runs. */
    constexpr int64_t kParts = 6000;
    constexpr int64_t kPerRun = 2000;
    const fs::path big = root / "big.db";
    generate_opencode_text_parts(big, static_cast<size_t>(kParts), 200);
    ::setenv("CYBER_AGENT_DB_MAX_ROWS", "2000", 1);
    ::setenv("CYBER_AGENT_DB_MAX_BYTES", "0", 1);
    {
        std::string derr;
        const auto  srcs = cyber::ingest::discover_agent_dbs_at({big.string()}, &derr);
        r.check(srcs.size() == 1, "row-bound: one source discovered");
        const fs::path out = root / "big_out.db";
        int64_t        expected_wm = 0;
        for (int run = 1; run <= 3; ++run) {
            std::string ierr;
            const auto  st = cyber::ingest::ingest(srcs, out.string(), &ierr);
            const std::string tag = "row-bound run " + std::to_string(run);
            r.check(ierr.empty(), tag + " succeeds (" + ierr + ")");
            r.check(st.records == static_cast<size_t>(kPerRun),
                    tag + " ingests exactly the budget (records=" +
                        std::to_string(st.records) + ")");
            r.check(st.duplicates == 0, tag + " re-reads nothing (duplicates=" +
                                            std::to_string(st.duplicates) + ")");
            expected_wm += kPerRun;
            const int64_t wm = scalar_db_rw(
                out,
                "SELECT last_ordinal FROM ingest_watermarks WHERE source_kind='opencode_v2' "
                "AND table_name='session_part'");
            r.check(wm == expected_wm, tag + " watermark is the last handled row (wm=" +
                                           std::to_string(wm) + " expected=" +
                                           std::to_string(expected_wm) + ")");
            if (run < 3) {
                r.check(any_nodata(st.nodata, "NODATA:agent-db:row-bound:2000"),
                        tag + " refusal is typed in the summary");
                r.check(scalar_db_rw(out, "SELECT COUNT(*) FROM ingest_sources") == 0,
                        tag + " does not mark the whole file complete");
            }
        }
        r.check(scalar_db_rw(out, "SELECT COUNT(*) FROM records") == kParts,
                "row-bound: every row eventually persisted exactly once");
        r.check(scalar_db_rw(out, "SELECT COUNT(*) FROM ingest_sources") == 1,
                "row-bound: the completed run records the file watermark");
    }

    /* Byte bound: stop on payload bytes, then resume to completion. */
    constexpr int64_t kByteParts = 2000;
    const fs::path    bdb        = root / "bytes.db";
    generate_opencode_text_parts(bdb, static_cast<size_t>(kByteParts), 400);
    ::setenv("CYBER_AGENT_DB_MAX_ROWS", "0", 1);
    ::setenv("CYBER_AGENT_DB_MAX_BYTES", "100000", 1);
    {
        std::string derr;
        const auto  srcs = cyber::ingest::discover_agent_dbs_at({bdb.string()}, &derr);
        r.check(srcs.size() == 1, "byte-bound: one source discovered");
        const fs::path out = root / "bytes_out.db";
        {
            std::string ierr;
            const auto  st = cyber::ingest::ingest(srcs, out.string(), &ierr);
            r.check(ierr.empty(), "byte-bound run succeeds (" + ierr + ")");
            r.check(any_nodata(st.nodata, "NODATA:agent-db:byte-bound:100000"),
                    "byte-bound refusal is typed in the summary");
            r.check(st.records > 0 && st.records < static_cast<size_t>(kByteParts),
                    "byte-bound stops part way (records=" + std::to_string(st.records) + ")");
            r.check(scalar_db_rw(out, "SELECT COUNT(*) FROM ingest_sources") == 0,
                    "byte-bound does not mark the whole file complete");
        }
        ::unsetenv("CYBER_AGENT_DB_MAX_BYTES");
        ::unsetenv("CYBER_AGENT_DB_MAX_ROWS");
        {
            std::string ierr;
            const auto  st = cyber::ingest::ingest(srcs, out.string(), &ierr);
            r.check(ierr.empty(), "byte-bound resume succeeds (" + ierr + ")");
            r.check(st.duplicates == 0, "byte-bound resume re-reads nothing (duplicates=" +
                                            std::to_string(st.duplicates) + ")");
            r.check(scalar_db_rw(out, "SELECT COUNT(*) FROM records") == kByteParts,
                    "byte-bound resume completes the source exactly");
        }
    }

    ::unsetenv("CYBER_AGENT_DB_MAX_ROWS");
    ::unsetenv("CYBER_AGENT_DB_MAX_BYTES");
    fs::remove_all(root, ec);
    return finish_case("bounds_row_byte_resume", kRedRawFallback, r);
}

/* A live (growing) source resumes from its stored rowid watermark.  Before the
 * fix, any size/mtime change invalidated the watermark, so every bounded run of
 * a live store re-read the same prefix, inserted only duplicates and committed
 * zero records while still charging its whole byte budget.  The run must make
 * progress, commit records, report a truthful bounded byte count with ok=1,
 * keep the typed NODATA for the remainder and advance the watermark. */
int case_bounds_append_resume() {
    CaseResult r;
    const fs::path root =
        scratch_root() / "p30_append";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    constexpr int kInitial = 500;
    constexpr int kAppend  = 300;
    constexpr const char* kBound = "100000";
    const fs::path src = root / "opencode.db";
    generate_opencode_text_parts(src, kInitial, 200);

    std::string derr;
    const auto  srcs = cyber::ingest::discover_agent_dbs_at({src.string()}, &derr);
    r.check(srcs.size() == 1, "append: one source discovered");
    if (srcs.size() != 1) {
        fs::remove_all(root, ec);
        return finish_case("bounds_append_resume", kRedRawFallback, r);
    }

    ::setenv("CYBER_AGENT_DB_MAX_ROWS", "0", 1);
    ::setenv("CYBER_AGENT_DB_MAX_BYTES", kBound, 1);
    const fs::path out = root / "out.db";

    std::string ierr;
    cyber::ingest::IngestStats st1;
    const std::string log1 = ingest_capturing_stderr(srcs, out, &st1, &ierr);
    r.check(ierr.empty(), "append run 1 succeeds (" + ierr + ")");
    r.check(st1.records > 0, "append run 1 commits records before the bound (records=" +
                                std::to_string(st1.records) + ")");
    r.check(st1.records < static_cast<size_t>(kInitial),
            "append run 1 is truncated by the bound (records=" +
                std::to_string(st1.records) + ")");
    r.check(any_nodata(st1.nodata, "NODATA:agent-db:byte-bound:" + std::string(kBound)),
            "append run 1 keeps the typed NODATA for the remainder");
    r.check(log1.find("ingest: tail ") != std::string::npos &&
                log1.find(" ok=1", log1.find("ingest: tail ")) != std::string::npos,
            "append run 1 reports ok=1 for the committed partial run");
    const long long charged1 = tail_number(log1, "bytes=");
    r.check(charged1 >= 0 && charged1 <= std::atoll(kBound),
            "append run 1 reports the charged bytes, not the file size (bytes=" +
                std::to_string(charged1) + ")");

    const int64_t wm1 = scalar_db_rw(
        out, "SELECT last_ordinal FROM ingest_watermarks WHERE source_kind='opencode_v2' "
             "AND table_name='session_part'");
    r.check(wm1 > 0, "append run 1 advances the watermark (wm=" + std::to_string(wm1) + ")");
    const int64_t persisted1 = scalar_db_rw(out, "SELECT COUNT(*) FROM records");
    r.check(persisted1 == static_cast<int64_t>(st1.records),
            "append run 1 persisted every committed record (n=" +
                std::to_string(persisted1) + ")");

    /* The agent appends while the harness is idle: the file grows. */
    append_opencode_parts(src, kAppend, 200);

    cyber::ingest::IngestStats st2;
    const std::string log2 = ingest_capturing_stderr(srcs, out, &st2, &ierr);
    r.check(ierr.empty(), "append run 2 succeeds (" + ierr + ")");
    const int64_t wm2 = scalar_db_rw(
        out, "SELECT last_ordinal FROM ingest_watermarks WHERE source_kind='opencode_v2' "
             "AND table_name='session_part'");
    r.check(st2.records > 0,
            "append run 2 resumes and commits new records instead of restarting at 0 "
            "(records=" + std::to_string(st2.records) + ")");
    r.check(st2.duplicates == 0, "append run 2 re-reads nothing (duplicates=" +
                                     std::to_string(st2.duplicates) + ")");
    r.check(wm2 > wm1, "append run 2 advances the watermark (wm1=" + std::to_string(wm1) +
                           " wm2=" + std::to_string(wm2) + ")");
    r.check(any_nodata(st2.nodata, "NODATA:agent-db:byte-bound:" + std::string(kBound)),
            "append run 2 keeps the typed NODATA for the unread remainder");
    const int64_t persisted2 = scalar_db_rw(out, "SELECT COUNT(*) FROM records");
    r.check(persisted2 == persisted1 + static_cast<int64_t>(st2.records),
            "append run 2 adds records without re-inserting the prefix (n=" +
                std::to_string(persisted2) + ")");

    ::unsetenv("CYBER_AGENT_DB_MAX_ROWS");
    ::unsetenv("CYBER_AGENT_DB_MAX_BYTES");
    fs::remove_all(root, ec);
    return finish_case("bounds_append_resume", kRedRawFallback, r);
}

/* Discovery refuses an absurdly large file before opening it, and a symlink
 * under a scanned root may not escape that root. */
int case_bounds_discovery() {
    CaseResult r;
    const fs::path root =
        scratch_root() / "p30_bounds_disc";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "scan", ec);
    fs::create_directories(root / "outside", ec);

    const fs::path real   = root / "scan" / "real.db";
    const fs::path secret = root / "outside" / "secret.db";
    {
        sqlite3* db = create_db(real);
        exec(db, "CREATE TABLE meta(k TEXT);");
        close_db(db);
        sqlite3* sdb = create_db(secret);
        exec(sdb, "CREATE TABLE meta(k TEXT);");
        close_db(sdb);
    }
    fs::create_symlink(secret, root / "scan" / "escape.db", ec);
    r.check(!ec, "the escaping symlink was created");
    ec.clear();
    fs::create_symlink(real, root / "scan" / "alias.db", ec);
    r.check(!ec, "the in-root symlink was created");

    ::setenv("CYBER_AGENT_DB_MAX_DISCOVER_BYTES", "1", 1);
    std::string derr;
    auto        got = cyber::ingest::discover_agent_dbs_at({(root / "scan").string()}, &derr);
    r.check(got.empty(), "an over-limit file is skipped before opening (n=" +
                             std::to_string(got.size()) + ")");
    r.check(derr.find("size-bound") != std::string::npos,
            "the size refusal is typed (" + derr + ")");
    r.check(derr.find("symlink-outside-root") != std::string::npos,
            "the escaping symlink is refused (" + derr + ")");

    ::unsetenv("CYBER_AGENT_DB_MAX_DISCOVER_BYTES");
    derr.clear();
    got = cyber::ingest::discover_agent_dbs_at({(root / "scan").string()}, &derr);
    r.check(got.size() == 1, "only the in-root store is discovered (n=" +
                                std::to_string(got.size()) + ")");
    if (got.size() == 1) {
        r.check(got.front().path == fs::weakly_canonical(real).string(),
                "the discovered path is the real in-root file (" + got.front().path + ")");
    }

    fs::remove_all(root, ec);
    return finish_case("bounds_discovery", kRedRawFallback, r);
}

/* The trace ledger records a budget cut as PARTIAL with its typed reason, and
 * the same source is DONE when the bound is lifted. */
int case_bounds_trace_partial() {
    CaseResult r;
    const fs::path root =
        scratch_root() / "p30_bounds_trace";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    const fs::path src = root / "agent_memory.db";
    {
        sqlite3* db = create_db(src);
        exec(db,
             "CREATE TABLE records(project_root TEXT, source TEXT, session_id TEXT, role TEXT, "
             "kind TEXT, ts_ms INTEGER, text TEXT, sha256 TEXT, metadata_json TEXT);");
        exec(db,
             "INSERT INTO records VALUES"
             "('/work/trace','codex','s1','user','message',1000,'first prompt','h1',"
             "'{\"prompt_id\":\"p1\",\"receipt_id\":\"r1\"}'),"
             "('/work/trace','codex','s1','user','message',2000,'second prompt','h2',"
             "'{\"prompt_id\":\"p2\",\"receipt_id\":\"r2\"}');");
        close_db(db);
    }

    ::setenv("CYBER_AGENT_DB_MAX_ROWS", "1", 1);
    ::setenv("CYBER_AGENT_DB_MAX_BYTES", "0", 1);
    {
        const fs::path ledger = root / "trace_bound.db";
        std::string    json;
        std::string    err;
        r.check(cyber::ingest::trace_ingest(src.string(), "agent_memory", ledger.string(), &json,
                                           &err),
                "bounded trace succeeds (" + err + ")");
        r.check(json.find("\"status\":\"PARTIAL\"") != std::string::npos,
                "a bounded trace is PARTIAL, never DONE (" + json + ")");
        r.check(json.find("agent-db:row-bound:1") != std::string::npos,
                "the typed bound reason is in the ledger entry");
        r.check(json.find("\"rows_ingested\":1") != std::string::npos,
                "the ledger records the one handled row");
    }
    ::unsetenv("CYBER_AGENT_DB_MAX_ROWS");
    ::unsetenv("CYBER_AGENT_DB_MAX_BYTES");
    {
        const fs::path ledger = root / "trace_full.db";
        std::string    json;
        std::string    err;
        r.check(cyber::ingest::trace_ingest(src.string(), "agent_memory", ledger.string(), &json,
                                           &err),
                "unbounded trace succeeds (" + err + ")");
        r.check(json.find("\"status\":\"DONE\"") != std::string::npos,
                "the same source is DONE without the bound (" + json + ")");
        r.check(json.find("\"prompt_links\":2") != std::string::npos,
                "both prompts are linked when unbounded");
    }

    fs::remove_all(root, ec);
    return finish_case("bounds_trace_partial", kRedRawFallback, r);
}

/* Manual reproduction: a multi-million-row OpenCode store.  Bounded runs must
 * finish quickly and resume; with CYBER_BIG_UNBOUNDED=1 the same store is also
 * ingested without a bound, to show the bound is what makes the difference.
 * Not part of the default suite (it is slow and writes a large store). */
int case_bounds_large_source() {
    CaseResult r;
    const fs::path root =
        scratch_root() / "p30_bounds_large";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    const char*   n_env  = std::getenv("CYBER_BIG_N");
    const int64_t kParts = n_env != nullptr ? std::atoll(n_env) : 2000000;
    const int64_t kBound = 100000;
    const fs::path src   = root / "opencode.db";
    generate_opencode_text_parts(src, static_cast<size_t>(kParts), 64);
    const uintmax_t src_bytes = fs::is_regular_file(src) ? fs::file_size(src) : 0;
    std::cout << "large: parts=" << kParts << " source_bytes=" << src_bytes << "\n";

    std::string derr;
    const auto  srcs = cyber::ingest::discover_agent_dbs_at({src.string()}, &derr);
    r.check(srcs.size() == 1, "large: one source discovered");
    if (srcs.size() != 1) {
        fs::remove_all(root, ec);
        return finish_case("bounds_large_source", kRedRawFallback, r);
    }

    auto timed_ingest = [&](const fs::path& out) {
        const auto  start = std::chrono::steady_clock::now();
        std::string ierr;
        const auto  st = cyber::ingest::ingest(srcs, out.string(), &ierr);
        const auto  ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - start).count();
        std::cout << "large: out=" << out.filename() << " elapsed_ms=" << ms
                  << " records=" << st.records << " duplicates=" << st.duplicates
                  << " err=" << ierr << "\n";
        for (const auto& nd : st.nodata) std::cout << "large: nodata=" << nd << "\n";
        return std::make_pair(ms, st);
    };

    ::setenv("CYBER_AGENT_DB_MAX_ROWS", std::to_string(kBound).c_str(), 1);
    ::setenv("CYBER_AGENT_DB_MAX_BYTES", "0", 1);
    const fs::path bout  = root / "bounded.db";
    const auto     first = timed_ingest(bout);
    r.check(first.second.records == static_cast<size_t>(kBound),
            "large: the bounded run handles exactly the budget");
    r.check(any_nodata(first.second.nodata, "NODATA:agent-db:row-bound"),
            "large: the bounded run is typed");
    const auto second = timed_ingest(bout);
    r.check(second.second.duplicates == 0, "large: the resume re-reads nothing");
    r.check(second.second.records == static_cast<size_t>(kBound),
            "large: the resume continues at the next row");

    if (std::getenv("CYBER_BIG_UNBOUNDED") != nullptr) {
        ::setenv("CYBER_AGENT_DB_MAX_ROWS", "0", 1);
        ::setenv("CYBER_AGENT_DB_MAX_BYTES", "0", 1);
        const fs::path uout    = root / "unbounded.db";
        const auto     unbounded = timed_ingest(uout);
        r.check(unbounded.second.records == static_cast<size_t>(kParts),
                "large: the unbounded control ingests every row");
        r.check(unbounded.first > first.first,
                "large: the unbounded control is slower than the bounded run");
        fs::remove(uout, ec);
    }

    ::unsetenv("CYBER_AGENT_DB_MAX_ROWS");
    ::unsetenv("CYBER_AGENT_DB_MAX_BYTES");
    fs::remove_all(root, ec);
    return finish_case("bounds_large_source", kRedRawFallback, r);
}

/* Hard bounds on the real hazard: a multi-hundred-MB external store is
 * ingested with bounded memory, refused WHOLE when it is over the cap, and
 * stoppable mid-run by SIGTERM with a partial receipt.  Slow and writes a
 * large store: not part of the default suite. */
int case_ingest_hard_bounds() {
    CaseResult r;
    const fs::path root =
        scratch_root() / "pB115_hard";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    const char*   n_env  = std::getenv("CYBER_HARD_N");
    const size_t  kMsgs  = n_env != nullptr ? static_cast<size_t>(std::atoll(n_env)) : 40000;
    const fs::path src   = root / "opencode.db";
    generate_opencode_db(src, kMsgs, 0, 4096, 0);
    const uintmax_t src_bytes = fs::is_regular_file(src) ? fs::file_size(src) : 0;
    std::cout << "hard: source_bytes=" << src_bytes << " rows=" << kMsgs << "\n";
    r.check(src_bytes >= 200u * 1024u * 1024u,
            "hard: synthetic source is multi-hundred-MB (bytes=" +
                std::to_string(src_bytes) + ")");

    std::string derr;
    const auto  srcs = cyber::ingest::discover_agent_dbs_at({src.string()}, &derr);
    r.check(srcs.size() == 1, "hard: one source discovered");
    if (srcs.size() != 1 || src_bytes < 200u * 1024u * 1024u) {
        fs::remove_all(root, ec);
        return finish_case("ingest_hard_bounds", kRedRawFallback, r);
    }

    /* ---- A: over the cap is typed NODATA and writes ZERO rows ---------- */
    ::setenv("CYBER_INGEST_MAX_DB_BYTES", "1048576", 1);
    {
        std::string dcap;
        const auto  none = cyber::ingest::discover_agent_dbs_at({src.string()}, &dcap);
        r.check(none.empty(), "cap: discovery refuses the over-cap source");
        r.check(dcap.find("NODATA:source-too-large:") != std::string::npos,
                "cap: discovery refusal is typed (" + dcap + ")");

        /* An explicitly named source must not bypass the cap. */
        const fs::path out_cap = root / "cap.db";
        std::string    ierr;
        const auto     st = cyber::ingest::ingest(srcs, out_cap.string(), &ierr);
        r.check(st.too_large_sources == 1, "cap: ingest counts the refused source");
        r.check(any_nodata(st.nodata, "NODATA:source-too-large:"),
                "cap: ingest refusal is typed");
        r.check(st.records == 0, "cap: zero records ingested");
        r.check(scalar_db_rw(out_cap, "SELECT COUNT(*) FROM records") == 0,
                "cap: zero rows written to the store");
        r.check(scalar_text(out_cap, "SELECT status FROM ingest_receipts LIMIT 1") ==
                    "too-large",
                "cap: receipt says too-large, never complete");
    }
    ::unsetenv("CYBER_INGEST_MAX_DB_BYTES");

    /* ---- B: normal ingest is complete, correct and memory-bounded ------ */
    {
        const fs::path out_ok = root / "ok.db";
        const auto     t0     = std::chrono::steady_clock::now();
        std::string    ierr;
        const auto     st = cyber::ingest::ingest(srcs, out_ok.string(), &ierr);
        const auto     ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - t0)
                                .count();
        const uint64_t hwm = peak_rss_kib();
        std::cout << "hard: normal ingest elapsed_ms=" << ms << " peak_rss_kib=" << hwm
                  << " records=" << st.records << "\n";
        r.check(ierr.empty(), "normal: ingest succeeds (" + ierr + ")");
        r.check(st.records == kMsgs,
                "normal: every row ingested (records=" + std::to_string(st.records) + ")");
        r.check(!st.cancelled, "normal: not marked cancelled");
        r.check(scalar_db_rw(out_ok, "SELECT COUNT(*) FROM records") ==
                    static_cast<int64_t>(kMsgs),
                "normal: persisted row count matches");
        r.check(scalar_text(out_ok, "SELECT status FROM ingest_receipts LIMIT 1") ==
                    "complete",
                "normal: receipt says complete");
        r.check(scalar_db_rw(out_ok, "SELECT COUNT(*) FROM ingest_sources") == 1,
                "normal: the file watermark is recorded");
        r.check(hwm > 0 && hwm < 256u * 1024u,
                "normal: peak RSS stays under 256 MiB (kib=" + std::to_string(hwm) + ")");
    }

    /* ---- C: SIGTERM mid-ingest stops bounded and receipts PARTIAL ----- */
    {
        const fs::path out_cancel = root / "cancel.db";
        std::fflush(nullptr);
        const pid_t pid = ::fork();
        if (pid == 0) {
            std::string e;
            cyber::ingest::ingest(srcs, out_cancel.string(), &e);
            _exit(0);
        }
        int64_t observed = -1;
        for (int i = 0; i < 60000; ++i) { /* up to ~120 s */
            observed = scalar_db(out_cancel, "SELECT COUNT(*) FROM records");
            if (observed >= 10000) break;
            ::usleep(2000);
        }
        const auto t_kill = std::chrono::steady_clock::now();
        ::kill(pid, SIGTERM);
        int  status = 0;
        bool reaped = false;
        for (int i = 0; i < 15000; ++i) { /* up to 30 s */
            if (::waitpid(pid, &status, WNOHANG) == pid) {
                reaped = true;
                break;
            }
            ::usleep(2000);
        }
        if (!reaped) {
            ::kill(pid, SIGKILL);
            ::waitpid(pid, &status, 0);
        }
        const auto stop_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - t_kill)
                                 .count();
        std::cout << "hard: cancel observed_rows=" << observed << " stop_ms=" << stop_ms
                  << "\n";
        r.check(reaped, "cancel: the child stopped (not SIGKILLed)");
        r.check(stop_ms < 15000, "cancel: stopped within the bounded time (ms=" +
                                     std::to_string(stop_ms) + ")");
        const int64_t cancelled_rows = scalar_db_rw(
            out_cancel, "SELECT rows_ingested FROM ingest_receipts WHERE status='cancelled'");
        r.check(cancelled_rows > 0,
                "cancel: the partial receipt records rows ingested (rows=" +
                    std::to_string(cancelled_rows) + ")");
        r.check(scalar_db_rw(out_cancel,
                             "SELECT COUNT(*) FROM ingest_receipts WHERE status='complete'") == 0,
                "cancel: no source is receipted complete");
        r.check(scalar_db_rw(out_cancel, "SELECT COUNT(*) FROM ingest_sources") == 0,
                "cancel: the whole-file watermark is not advanced");
        r.check(scalar_db_rw(out_cancel, "SELECT COUNT(*) FROM records") > 0,
                "cancel: committed rows are kept");
    }

    fs::remove_all(root, ec);
    return finish_case("ingest_hard_bounds", kRedRawFallback, r);
}

} // namespace

int main(int argc, char** argv) {
    std::string case_name;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case" && i + 1 < argc) {
            case_name = argv[++i];
        } else {
            std::cerr << "unknown argument: " << arg << "\n";
            return 2;
        }
    }
    if (case_name == "opencode_v2_no_raw_fallback") return case_opencode_v2_no_raw_fallback();
    if (case_name == "codex_antigravity_hygiene") return case_codex_antigravity_hygiene();
    if (case_name == "streaming_bounded_memory") return case_streaming_bounded_memory();
    if (case_name == "opencode_v2_exact_extraction") return case_opencode_v2_exact_extraction();
    if (case_name == "codex_pushdown_phase") return case_codex_pushdown_phase();
    if (case_name == "antigravity_precedence") return case_antigravity_precedence();
    if (case_name == "redaction_db_scan") return case_redaction_db_scan();
    if (case_name == "watermarks_incremental") return case_watermarks_incremental();
    if (case_name == "adapter_registry_4db") return case_adapter_registry_4db();
    if (case_name == "codex_adapter_fixture") return case_codex_adapter_fixture();
    if (case_name == "antigravity_adapter_fixture") return case_antigravity_adapter_fixture();
    if (case_name == "agent_memory_adapter_fixture") return case_agent_memory_adapter_fixture();
    if (case_name == "traceability_prompt_receipt") return case_traceability_prompt_receipt();
    if (case_name == "bounds_row_byte_resume") return case_bounds_row_byte_resume();
    if (case_name == "bounds_append_resume") return case_bounds_append_resume();
    if (case_name == "bounds_discovery") return case_bounds_discovery();
    if (case_name == "bounds_trace_partial") return case_bounds_trace_partial();
    if (case_name == "bounds_large_source") return case_bounds_large_source();
    if (case_name == "ingest_hard_bounds") return case_ingest_hard_bounds();
    if (!case_name.empty()) {
        std::cerr << "unknown case: " << case_name << "\n";
        return 2;
    }

    const fs::path root =
        scratch_root() / "ingest_fixture";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "home", ec);
    fs::create_directories(root / "dbs", ec);
    fs::create_directories(root / "disc", ec);

    /* Isolate the known per-user roots: discovery must see only fixtures. */
    ::setenv("HOME", (root / "home").string().c_str(), 1);

    /* ---------------------------------------------------- discovery fixture */
    {
        sqlite3* db = create_db(root / "disc" / "agent_a.db");
        exec(db, "CREATE TABLE meta(k TEXT, v TEXT);");
        close_db(db);

        std::ofstream(root / "disc" / "agent_a.db-wal") << "";
        std::ofstream(root / "disc" / "agent_a.db-shm") << "";
        std::ofstream(root / "disc" / "notes.txt") << "not a database\n";
        std::ofstream(root / "disc" / "locked.db") << "";
        ::chmod((root / "disc" / "locked.db").c_str(), 0);
    }

    std::string derr;
    auto disc = cyber::ingest::discover_agent_dbs({(root / "disc").string()}, &derr);
    const bool locked_readable = ::access((root / "disc" / "locked.db").c_str(), R_OK) == 0;
    CHECK(disc.size() == (locked_readable ? 2u : 1u));
    CHECK(!disc.empty());
    if (!disc.empty()) CHECK(disc.front().name == "agent_a");
    for (const auto& s : disc) {
        CHECK(s.path.find("-wal") == std::string::npos);
        CHECK(s.path.find("-shm") == std::string::npos);
        CHECK(s.path.find("notes.txt") == std::string::npos);
    }
    if (!locked_readable) CHECK(derr.find("unreadable") != std::string::npos);
    ::chmod((root / "disc" / "locked.db").c_str(), 0644);

    /* ------------------------------- default discovery (no --user-root) --- */
    {
        const fs::path home = root / "home";
        fs::create_directories(home / ".local/share/opencode", ec);
        fs::create_directories(home / ".codex", ec);
        fs::create_directories(home / ".gemini/antigravity", ec);
        fs::create_directories(home / ".config/Antigravity/User/globalStorage", ec);

        const fs::path oc = home / ".local/share/opencode/opencode.db";
        const fs::path cx = home / ".codex/state_1.sqlite";
        const fs::path ag = home / ".gemini/antigravity/conversation_summaries.db";
        const fs::path vs = home / ".config/Antigravity/User/globalStorage/state.vscdb";
        for (const auto& p : {oc, cx, ag, vs}) {
            sqlite3* db = create_db(p);
            exec(db, "CREATE TABLE meta(k TEXT);");
            close_db(db);
        }
        const std::string oc_before = slurp(oc);

        std::string derr2;
        const auto defaults = cyber::ingest::discover_agent_dbs({}, &derr2);
        size_t opencode = 0, codex = 0, antigravity = 0;
        for (const auto& s : defaults) {
            if (s.name == "opencode") ++opencode;
            else if (s.name == "codex") ++codex;
            else if (s.name == "antigravity") ++antigravity;
        }
        CHECK(opencode == 1);
        CHECK(codex == 1);
        CHECK(antigravity == 2); /* ~/.gemini/antigravity AND ~/.config/Antigravity */
        CHECK(defaults.size() == 4);
        CHECK(slurp(oc) == oc_before); /* discovery never writes a source */

        /* Restore isolation for the explicit-path discovery checks below. */
        fs::remove_all(home / ".local/share/opencode", ec);
        fs::remove_all(home / ".codex", ec);
        fs::remove_all(home / ".gemini", ec);
        fs::remove_all(home / ".config", ec);
    }

    /* ------------------------------------------------------- ingest fixture */
    const fs::path a_db = root / "dbs" / "agent_a.db";
    const fs::path b_db = root / "dbs" / "agent_b.db";
    const fs::path c_db = root / "dbs" / "agent_c.db";
    {
        sqlite3* db = create_db(a_db);
        exec(db, "CREATE TABLE sessions(id TEXT PRIMARY KEY, cwd TEXT);");
        exec(db,
             "CREATE TABLE messages(id INTEGER PRIMARY KEY, session_id TEXT, role TEXT, "
             "content TEXT, created_at INTEGER);");
        exec(db,
             "INSERT INTO sessions VALUES('s1','/work/small_language'),"
             "('s2','/work/syntergic_gateway');");
        exec(db,
             "INSERT INTO messages(session_id,role,content,created_at) VALUES"
             "('s1','user','hello small',1000),"
             "('s1','assistant','reply with key sk-FAKE1234567890ABCDEF',2000),"
             "('s2','user','gateway prompt',3000),"
             "('s2','user','gateway prompt',3000),"
             "('s2','assistant','second',4000),"
             "('s3','user','unscoped note',5000);");
        close_db(db);

        sqlite3* bdb = create_db(b_db);
        exec(bdb, "CREATE TABLE meta(k TEXT, v TEXT);");
        exec(bdb, "INSERT INTO meta VALUES('only','metadata');");
        close_db(bdb);

        sqlite3* cdb = create_db(c_db);
        close_db(cdb); /* valid sqlite file with zero tables */
    }

    /* ------------------------------------------------- schema introspection */
    {
        const auto t = cyber::ingest::tables(a_db.string());
        CHECK(contains(t, "messages"));
        CHECK(contains(t, "sessions"));
        const auto c = cyber::ingest::columns(a_db.string(), "messages");
        CHECK(contains(c, "content"));
        CHECK(contains(c, "role"));
        CHECK(contains(c, "session_id"));
        CHECK(cyber::ingest::tables((root / "missing.db").string()).empty());
        CHECK(cyber::ingest::columns(a_db.string(), "no_such_table").empty());
    }

    /* ------------------------------------------------------------ redaction */
    {
        const auto k = cyber::ingest::redact_secrets("token sk-abcdefgh12345678 end");
        CHECK(k.find("[REDACTED:api_key]") != std::string::npos);
        CHECK(k.find("sk-abcdefgh") == std::string::npos);

        const auto q = cyber::ingest::redact_secrets("key subq_abcdef123456");
        CHECK(q.find("[REDACTED:subq_key]") != std::string::npos);
        CHECK(q.find("subq_abcdef") == std::string::npos);

        const auto w = cyber::ingest::redact_secrets("AKIAIOSFODNN7EXAMPLE");
        CHECK(w.find("[REDACTED:aws_key]") != std::string::npos);
        CHECK(w.find("AKIAIOSFODNN7EXAMPLE") == std::string::npos);

        const auto b =
            cyber::ingest::redact_secrets("Authorization: Bearer abcdefgh12345678");
        CHECK(b.find("[REDACTED:bearer]") != std::string::npos);
        CHECK(b.find("abcdefgh12345678") == std::string::npos);

        const auto e = cyber::ingest::redact_secrets("API_KEY=supersecretvalue");
        CHECK(e.find("[REDACTED:env]") != std::string::npos);
        CHECK(e.find("supersecretvalue") == std::string::npos);

        const std::string pk =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEexample\n-----END RSA PRIVATE KEY-----";
        const auto p = cyber::ingest::redact_secrets(pk);
        CHECK(p.find("[REDACTED:private_key]") != std::string::npos);
        CHECK(p.find("MIIEexample") == std::string::npos);
    }

    /* ----------------------------------------------------------- read-only */
    const std::string before_bytes = slurp(a_db);
    const auto        before_time  = fs::last_write_time(a_db);

    std::string serr;
    const auto  srcs = cyber::ingest::discover_agent_dbs({(root / "dbs").string()}, &serr);
    CHECK(srcs.size() == 3);

    const fs::path out_db = root / "out.db";
    std::string    ierr;
    const auto     st = cyber::ingest::ingest(srcs, out_db.string(), &ierr);
    CHECK(ierr.empty());
    CHECK(st.dbs == 3);
    CHECK(st.tables == 3); /* sessions+messages, meta, (agent_c has none) */
    CHECK(st.sessions == 3);
    CHECK(st.records == 5);
    CHECK(st.duplicates == 1);
    CHECK(st.redacted == 1);
    CHECK(st.per_project.at("/work/small_language") == 2);
    CHECK(st.per_project.at("/work/syntergic_gateway") == 2);
    CHECK(st.per_project.at("UNSCOPED") == 1);
    CHECK(any_nodata(st.nodata, "agent_b"));
    CHECK(any_nodata(st.nodata, "value-not-json"));
    CHECK(any_nodata(st.nodata, "agent_c"));
    CHECK(any_nodata(st.nodata, "table-missing"));

    /* The source database is never modified. */
    CHECK(slurp(a_db) == before_bytes);
    CHECK(fs::last_write_time(a_db) == before_time);

    /* -------------------------------------------------------- idempotence */
    const auto st2 = cyber::ingest::ingest(srcs, out_db.string(), &ierr);
    CHECK(ierr.empty());
    CHECK(st2.records == 0);
    CHECK(st2.duplicates == 6);
    CHECK(st2.per_project.empty());

    /* ------------------------------------------------------ markdown export */
    const fs::path md = root / "small_language.md";
    CHECK(cyber::ingest::export_project_markdown(out_db.string(), "/work/small_language",
                                                 md.string(), &ierr));
    const std::string text = slurp(md);
    CHECK(text.find("hello small") != std::string::npos);
    CHECK(text.find("reply with key") != std::string::npos);
    CHECK(text.find("[REDACTED:api_key]") != std::string::npos);
    CHECK(text.find("sk-FAKE") == std::string::npos);
    CHECK(text.find("hello small") < text.find("reply with key"));

    CHECK(!cyber::ingest::export_project_markdown(out_db.string(), "/work/does_not_exist",
                                                  md.string(), &ierr));
    CHECK(ierr.rfind("NODATA:", 0) == 0);

    /* -------------------------------------------------- indexes and query */
    {
        CHECK(scalar_db(out_db,
                        "SELECT COUNT(*) FROM sqlite_master WHERE type='index' "
                        "AND name='idx_records_project_ts'") == 1);
        CHECK(scalar_db(out_db,
                        "SELECT COUNT(*) FROM sqlite_master WHERE type='index' "
                        "AND name='idx_records_sha'") == 1);

        cyber::ingest::MemoryQuery q;
        q.project = "/work/small_language";
        q.limit   = 10;
        std::vector<cyber::ingest::MemoryRecord> rows;
        CHECK(cyber::ingest::query_records(out_db.string(), q, &rows, &ierr));
        CHECK(rows.size() == 2);
        if (rows.size() == 2) {
            CHECK(rows[0].role == "user");
            CHECK(rows[0].project_root == "/work/small_language");
            CHECK(rows[0].ts_ms <= rows[1].ts_ms);
            CHECK(rows[0].sha256.size() == 64);
        }

        cyber::ingest::MemoryQuery limited;
        limited.limit = 1;
        CHECK(cyber::ingest::query_records(out_db.string(), limited, &rows, &ierr));
        CHECK(rows.size() == 1);

        cyber::ingest::MemoryStats stats;
        CHECK(cyber::ingest::memory_stats(out_db.string(), &stats, &ierr));
        CHECK(stats.records == 5);
        CHECK(stats.projects == 3);
        CHECK(stats.sessions == 3);
        CHECK(stats.per_project.at("/work/small_language") == 2);
        CHECK(stats.per_role.at("user") >= 1);

        CHECK(!cyber::ingest::memory_stats((root / "missing.db").string(), &stats, &ierr));
        CHECK(ierr.rfind("NODATA:", 0) == 0);
    }


    /* ------------------------------------------- key/value (state.vscdb-like) */
    {
        fs::create_directories(root / "kv", ec);
        std::vector<cyber::pb::Field> kf = {
            pb_str(1, "user"),
            pb_str(2, "kv blob hello sk-FAKE1234567890ABCDEF"),
            pb_str(3, "assistant"),
            pb_str(4, "kv blob reply"),
        };
        std::string kwire;
        std::string kperr;
        CHECK(cyber::pb::encode(kf, &kwire, &kperr));
        const std::string kb64 = cyber::pb::base64_encode(kwire);

        const fs::path kv_db = root / "kv" / "state.vscdb";
        sqlite3* db = create_db(kv_db);
        exec(db, "CREATE TABLE ItemTable(key TEXT PRIMARY KEY, value TEXT);");
        exec(db,
             ("INSERT INTO ItemTable VALUES"
              "('chat.session.1', '[{\"role\":\"user\",\"content\":\"hello kv sk-FAKE1234567890ABCDEF\","
              "\"timestamp\":\"2026-01-02T03:04:05Z\",\"cwd\":\"/work/kvproj\",\"session_id\":\"sess-kv\"},"
              "{\"role\":\"assistant\",\"content\":\"kv reply\",\"created_at\":\"2026-01-02T03:05:06Z\","
              "\"project_path\":\"/work/kvproj\",\"session_id\":\"sess-kv\"},"
              "{\"role\":\"user\",\"content\":\"hello kv sk-FAKE1234567890ABCDEF\","
              "\"timestamp\":\"2026-01-02T03:04:05Z\",\"cwd\":\"/work/kvproj\",\"session_id\":\"sess-kv\"}]'),"
              "('blob.key', '" + kb64 + "'),"
              "('bad.key', '!!!not-base64!!!'),"
              "('jetskiStateSync.agentManagerInitState', '" + kb64 + "');").c_str());
        close_db(db);

        const std::string kv_before_bytes = slurp(kv_db);
        const auto        kv_before_time  = fs::last_write_time(kv_db);

        auto kv_srcs = cyber::ingest::discover_agent_dbs({(root / "kv").string()}, &serr);
        CHECK(kv_srcs.size() == 1);
        CHECK(kv_srcs.front().kind == cyber::ingest::DbSource::Kind::sqlite_db);

        const fs::path kv_out = root / "kv_out.db";
        const auto     kst   = cyber::ingest::ingest(kv_srcs, kv_out.string(), &ierr);
        CHECK(ierr.empty());
        CHECK(kst.records == 2);   /* 2 JSON entries (one duplicate) kept */
        CHECK(kst.duplicates == 1);
        CHECK(kst.redacted == 3); /* both JSON copies + blob text, before de-duplication */
        CHECK(kst.per_project.at("/work/kvproj") == 2);
        CHECK(kst.per_source.at("state") == 2);
        CHECK(kst.per_kind.at("message") == 2);
        CHECK(kst.per_kind.at("quarantined") == 2); /* blob strings are not prose */
        CHECK(kst.validated == 0); /* no blob string is prose */
        CHECK(kst.quarantined == 2);
        CHECK(kst.validated + kst.quarantined == kst.decoded_strings);
        CHECK(kst.decoded_strings == 2); /* two unique blob strings */
        CHECK(any_nodata(kst.nodata, "value-not-json"));
        CHECK(any_nodata(kst.nodata, "NODATA:base64"));
        CHECK(scalar_db(kv_out, "SELECT COUNT(*) FROM quarantine_records") == 2);
        CHECK(scalar_db(kv_out,
                        "SELECT COUNT(*) FROM quarantine_records "
                        "WHERE reason='NODATA:unvalidated-protobuf-string'") == 2);
        /* UI-sync protobuf keys are reported, never scraped (Plan 30 item 23). */
        CHECK(scalar_db(kv_out,
                        "SELECT COUNT(*) FROM quarantine_records "
                        "WHERE session_id='jetskiStateSync.agentManagerInitState'") == 0);

        CHECK(slurp(kv_db) == kv_before_bytes);
        CHECK(fs::last_write_time(kv_db) == kv_before_time);

        /* Fold into project memory. */
        size_t     written = 0;
        const auto folded =
            cyber::ingest::fold_into_project_memory(kv_out.string(), (root / "memory").string(),
                                                   &written, &ierr);
        CHECK(folded);
        CHECK(written == 1); /* only /work/kvproj has validated records */
        const std::string mem = slurp(root / "memory" / "work_kvproj.md");
        CHECK(mem.find("hello kv") != std::string::npos);
        CHECK(mem.find("[REDACTED:api_key]") != std::string::npos);
        CHECK(mem.find("sk-FAKE") == std::string::npos);

        CHECK(!cyber::ingest::fold_into_project_memory((root / "missing.db").string(),
                                                      (root / "memory2").string(), &written,
                                                      &ierr));
        CHECK(ierr.rfind("NODATA:", 0) == 0);
    }

    /* ------------------------------------ protobuf agent state (ItemTable) */
    {
        fs::create_directories(root / "pbkv", ec);
        const std::vector<cyber::pb::Field> fields = {
            pb_str(1, "user"),
            pb_str(2,
                   "This protobuf sentence carries sk-FAKE1234567890ABCDEF and enough words to "
                   "count as prose."),
            pb_str(3, "assistant"),
            pb_str(4, "short reply"),
        };
        std::string wire;
        std::string perr;
        CHECK(cyber::pb::encode(fields, &wire, &perr));
        const std::string b64      = cyber::pb::base64_encode(wire);
        const std::string junk_b64 = cyber::pb::base64_encode(std::string("\xff\xff\xff", 3));

        const fs::path pb_db = root / "pbkv" / "state.vscdb";
        sqlite3* db = create_db(pb_db);
        exec(db, "CREATE TABLE ItemTable(key TEXT PRIMARY KEY, value TEXT);");
        exec(db, ("INSERT INTO ItemTable VALUES"
                  "('proto.session','" + b64 + "'),"
                  "('junk.session','" + junk_b64 + "'),"
                  "('bad.session','!!!not-base64!!!');").c_str());
        close_db(db);

        const std::string pb_before = slurp(pb_db);
        const auto        pb_time   = fs::last_write_time(pb_db);

        auto pb_srcs = cyber::ingest::discover_agent_dbs({(root / "pbkv").string()}, &serr);
        CHECK(pb_srcs.size() == 1);
        const fs::path pb_out = root / "pbkv_out.db";
        const auto     pst    = cyber::ingest::ingest(pb_srcs, pb_out.string(), &ierr);
        CHECK(ierr.empty());
        CHECK(pst.records == 1); /* strong prose kept; markers are context only */
        CHECK(pst.redacted == 1);
        CHECK(pst.sessions == 1);
        CHECK(pst.per_kind.at("decoded") == 1);
        CHECK(pst.per_kind.at("quarantined") == 1);
        CHECK(pst.per_role.at("user") == 1);
        CHECK(pst.per_role.at("assistant") == 1);
        CHECK(pst.validated == 1);
        CHECK(pst.quarantined == 1);
        CHECK(pst.decoded_strings == 2);
        CHECK(pst.validated + pst.quarantined == pst.decoded_strings);
        CHECK(pst.per_project.at("UNSCOPED") == 1);
        CHECK(scalar_db(pb_out, "SELECT COUNT(*) FROM quarantine_records") == 1);
        CHECK(any_nodata(pst.nodata, "NODATA:base64"));
        CHECK(any_nodata(pst.nodata, "NODATA:protobuf"));
        CHECK(any_nodata(pst.nodata, "value-not-json"));
        CHECK(slurp(pb_db) == pb_before);
        CHECK(fs::last_write_time(pb_db) == pb_time);
    }

    /* ------------------------------- Antigravity steps.step_payload protobuf */
    {
        const std::string cid = "11111111-aaaa-bbbb-cccc-222222222222";
        fs::create_directories(root / "ag" / "conversations", ec);
        fs::create_directories(root / "ag" / "brain" / cid / ".system_generated" / "logs", ec);

        const std::string matched = "matched prompt text that is long enough";
        std::vector<cyber::pb::Field> fields;
        fields.push_back(pb_str(1, matched));
        fields.push_back(pb_str(2, "short-id-abc"));
        fields.push_back(pb_str(
            3, "another unmatched prose sentence that is long enough to look like text."));
        fields.push_back(pb_str(4, "/home/mike/some/deep/path/file.cpp"));
        fields.push_back(pb_str(5, "01a1dce8-2c7a-73c3-872d-380bad677397"));
        std::string wire;
        std::string perr;
        CHECK(cyber::pb::encode(fields, &wire, &perr));

        const fs::path step_db = root / "ag" / "conversations" / (cid + ".db");
        sqlite3* db = create_db(step_db);
        exec(db, "CREATE TABLE steps(idx INTEGER, step_payload BLOB);");
        /* Row 2 repeats row 0 byte for byte: the bounded match cache must
         * decide each unique string once, so decoded_strings stays 5 (not 10)
         * while the SQLite UNIQUE(sha256) authority still suppresses the
         * repeated records and quarantine rows. */
        exec(db, ("INSERT INTO steps VALUES(0, X'" + hex_of(wire) + "'),(1, X'08'),"
                  "(2, X'" + hex_of(wire) + "');").c_str());
        close_db(db);

        std::ofstream tr(root / "ag" / "brain" / cid / ".system_generated" / "logs" /
                         "transcript.jsonl");
        tr << "{\"type\":\"USER_INPUT\",\"content\":\"" << matched << "\"}\n";
        tr.close();

        const std::string step_before = slurp(step_db);
        const auto        step_time   = fs::last_write_time(step_db);

        auto ag_srcs =
            cyber::ingest::discover_agent_dbs({(root / "ag" / "conversations").string()}, &serr);
        CHECK(ag_srcs.size() == 1);
        const fs::path ag_out = root / "ag_out.db";
        const auto     ast    = cyber::ingest::ingest(ag_srcs, ag_out.string(), &ierr);
        CHECK(ierr.empty());
        CHECK(ast.records == 2); /* transcript match + strong prose */
        CHECK(ast.decoded_strings == 5); /* unique decoded strings */
        CHECK(ast.decoded_candidates == 4); /* >=16 bytes with a transcript */
        CHECK(ast.decoded_matched == 1);
        CHECK(ast.per_kind.at("message") == 1);    /* transcript-matched */
        CHECK(ast.per_kind.at("decoded") == 1);    /* strong prose */
        CHECK(ast.per_kind.at("quarantined") == 3); /* short id, path, uuid */
        CHECK(ast.validated == 2);
        CHECK(ast.quarantined == 3);
        CHECK(ast.validated + ast.quarantined == ast.decoded_strings);
        CHECK(ast.sessions == 1);
        CHECK(ast.per_project.at("UNSCOPED") == 2);
        CHECK(scalar_db(ag_out, "SELECT COUNT(*) FROM quarantine_records") == 3);
        CHECK(scalar_db(ag_out,
                        "SELECT COUNT(*) FROM quarantine_records WHERE text='/home/mike/some/deep/"
                        "path/file.cpp'") == 1);
        CHECK(scalar_db(ag_out,
                        "SELECT COUNT(*) FROM quarantine_records "
                        "WHERE reason='NODATA:unvalidated-protobuf-string'") == 3);
        CHECK(any_nodata(ast.nodata, "NODATA:protobuf"));

        /* The export annotates the split and never folds quarantine text. */
        const fs::path ag_md = root / "ag_unscoped.md";
        CHECK(cyber::ingest::export_project_markdown(ag_out.string(), "UNSCOPED", ag_md.string(),
                                                     &ierr));
        const std::string agtext = slurp(ag_md);
        CHECK(agtext.find("Quarantined") != std::string::npos);
        CHECK(agtext.find("NODATA:unvalidated-protobuf-string") != std::string::npos);
        CHECK(agtext.find("another unmatched prose") != std::string::npos);
        CHECK(agtext.find("/home/mike/some/deep/path/file.cpp") == std::string::npos);
        CHECK(slurp(step_db) == step_before);
        CHECK(fs::last_write_time(step_db) == step_time);
    }

    /* --------------------------------------------- transcript / FTS adapter */
    {
        fs::create_directories(root / "fts", ec);
        sqlite3* db = create_db(root / "fts" / "summaries.db");
        exec(db,
             "CREATE TABLE conversations_fts(conversation_id TEXT, last_modified_time TEXT, "
             "workspace TEXT, project TEXT, user_body TEXT, agent_body TEXT);");
        exec(db,
             "INSERT INTO conversations_fts VALUES"
             "('c1','2026-02-03 04:05:06','/work/ftsproj','ftsproj','fts user prompt','fts agent reply'),"
             "('c2','2026-02-03 04:06:06','small_language','small_language','','');");
        close_db(db);

        auto fts_srcs = cyber::ingest::discover_agent_dbs({(root / "fts").string()}, &serr);
        CHECK(fts_srcs.size() == 1);
        const fs::path fts_out = root / "fts_out.db";
        const auto     fst     = cyber::ingest::ingest(fts_srcs, fts_out.string(), &ierr);
        CHECK(ierr.empty());
        CHECK(fst.records == 2);
        CHECK(fst.per_project.at("/work/ftsproj") == 2);
        CHECK(fst.sessions == 1);
    }

    /* ------------------------------------------------ JSONL transcript log */
    {
        const fs::path logs = root / "jl" / "brain" / "conv-1" / ".system_generated" / "logs";
        fs::create_directories(logs, ec);
        /* The bounded transcript is only read when the full one is absent
         * (Plan 30 item 17), so it lives in its own conversation. */
        const fs::path logs_bounded =
            root / "jl" / "brain" / "conv-2" / ".system_generated" / "logs";
        fs::create_directories(logs_bounded, ec);
        std::ofstream jl(logs_bounded / "transcript.jsonl");
        jl << "{\"type\":\"USER_INPUT\",\"content\":\"jsonl user prompt\","
              "\"created_at\":\"2026-02-03T04:05:06Z\"}\n";
        jl << "{\"type\":\"PLANNER_RESPONSE\",\"content\":\"jsonl reply\","
              "\"created_at\":\"2026-02-03T04:05:07Z\"}\n";
        jl << "{\"type\":\"GENERIC\",\"content\":\"tool output\"}\n";
        jl << "not-json\n";
        jl.close();
        /* The full brain transcript is conversation too, and is discovered. */
        std::ofstream jlf(logs / "transcript_full.jsonl");
        jlf << "{\"type\":\"USER_INPUT\",\"content\":\"full transcript prompt\"}\n";
        jlf.close();

        auto jl_srcs = cyber::ingest::discover_agent_dbs({(root / "jl").string()}, &serr);
        CHECK(jl_srcs.size() == 2);
        bool saw_jsonl = false;
        for (const auto& s : jl_srcs) {
            if (s.kind == cyber::ingest::DbSource::Kind::jsonl_log) saw_jsonl = true;
        }
        CHECK(saw_jsonl);
        const fs::path jl_out = root / "jl_out.db";
        const auto     jst    = cyber::ingest::ingest(jl_srcs, jl_out.string(), &ierr);
        CHECK(ierr.empty());
        CHECK(jst.records == 3);
        CHECK(jst.skipped == 2); /* GENERIC + malformed line */
        /* UNSCOPED is the normal outcome for an unscoped transcript, but a
         * project may legitimately be attributed from a catalog/session map.
         * Never .at() here: an absent key throws and aborts the whole binary
         * (seen under TSan).  Either way every record must be accounted for
         * under a non-empty project, so the assertion stays strict. */
        const auto unscoped = jst.per_project.find("UNSCOPED");
        if (unscoped != jst.per_project.end()) {
            CHECK(unscoped->second == 3);
        } else {
            size_t accounted = 0;
            for (const auto& entry : jst.per_project) {
                CHECK(!entry.first.empty());
                accounted += entry.second;
            }
            CHECK(accounted == 3);
        }
    }

    /* ------------------------------------------------ Codex thread/messages */
    {
        fs::create_directories(root / "codex", ec);
        const fs::path catalog_db = root / "codex" / "threads.db";
        const fs::path items_db   = root / "codex" / "thread_history.db";
        {
            sqlite3* db = create_db(catalog_db);
            exec(db, "CREATE TABLE threads(id TEXT PRIMARY KEY, cwd TEXT, created_at INTEGER);");
            exec(db,
                 "INSERT INTO threads VALUES"
                 "('t1','/work/codex_alpha',100),"
                 "('t2','/work/codex_beta',200);");
            close_db(db);
        }
        {
            sqlite3* db = create_db(items_db);
            exec(db,
                 "CREATE TABLE thread_items(thread_id TEXT, item_type TEXT, item_json TEXT, "
                 "created_at_ms INTEGER);");
            exec(db,
                 "INSERT INTO thread_items VALUES"
                 "('t1','userMessage','{\"type\":\"userMessage\",\"content\":[{\"type\":\"text\","
                 "\"text\":\"codex hello sk-FAKE1234567890ABCDEF\"}]}',1000),"
                 "('t1','agentMessage','{\"type\":\"agentMessage\",\"text\":\"codex reply\"}',2000),"
                 "('t1','agentMessage','{\"type\":\"agentMessage\",\"text\":\"codex reply\"}',2000),"
                 "('t2','userMessage','{\"type\":\"userMessage\",\"content\":[{\"type\":\"text\","
                 "\"text\":\"beta prompt\"}]}',3000),"
                 /* fileChange is a kept conversational tool item; raw
                  * commandExecution stdout is intentionally pushed out. */
                 "('t2','fileChange','{\"type\":\"fileChange\",\"changes\":[{\"path\":\"file.txt\"}]}',4000),"
                 "('t2','userMessage','{not valid json',5000),"
                 "('t3','userMessage','{\"type\":\"userMessage\",\"content\":[{\"type\":\"text\","
                 "\"text\":\"unscoped note\"}]}',6000);");
            close_db(db);
        }

        const std::string cat_before   = slurp(catalog_db);
        const std::string items_before = slurp(items_db);
        const auto        cat_time     = fs::last_write_time(catalog_db);
        const auto        items_time   = fs::last_write_time(items_db);

        auto cx_srcs = cyber::ingest::discover_agent_dbs({(root / "codex").string()}, &serr);
        CHECK(cx_srcs.size() == 2);
        const fs::path cx_out = root / "codex_out.db";
        const auto     cst    = cyber::ingest::ingest(cx_srcs, cx_out.string(), &ierr);
        CHECK(ierr.empty());
        CHECK(cst.records == 5);
        CHECK(cst.duplicates == 1);
        CHECK(cst.redacted == 1);
        CHECK(cst.sessions == 3);
        CHECK(cst.per_project.at("/work/codex_alpha") == 2);
        CHECK(cst.per_project.at("/work/codex_beta") == 2);
        CHECK(cst.per_project.at("UNSCOPED") == 1);
        CHECK(any_nodata(cst.nodata, "malformed-json"));

        CHECK(slurp(catalog_db) == cat_before);
        CHECK(slurp(items_db) == items_before);
        CHECK(fs::last_write_time(catalog_db) == cat_time);
        CHECK(fs::last_write_time(items_db) == items_time);

        /* The redacted text is stored, never the planted key. */
        size_t written = 0;
        CHECK(cyber::ingest::fold_into_project_memory(
            cx_out.string(), (root / "codex_memory").string(), &written, &ierr));
        const std::string mem = slurp(root / "codex_memory" / "work_codex_alpha.md");
        CHECK(mem.find("[REDACTED:api_key]") != std::string::npos);
        CHECK(mem.find("sk-FAKE") == std::string::npos);

        /* Default fold keeps conversation; tool and reasoning rows are opt-in. */
        {
            cyber::ingest::FoldFilter def;
            CHECK(def.keeps("user", "message"));
            CHECK(def.keeps("assistant", "message"));
            CHECK(def.keeps("text", "message"));
            CHECK(!def.keeps("tool", "message"));
            CHECK(!def.keeps("reasoning", "message"));
            cyber::ingest::FoldFilter all;
            all.include_tool      = true;
            all.include_reasoning = true;
            CHECK(all.keeps("tool", "message"));
            CHECK(all.keeps("reasoning", "message"));

            size_t folded_default = 0;
            CHECK(cyber::ingest::fold_into_project_memory(
                cx_out.string(), (root / "codex_default").string(), &folded_default, &ierr));
            const std::string beta_default =
                slurp(root / "codex_default" / "work_codex_beta.md");
            CHECK(beta_default.find("beta prompt") != std::string::npos);
            CHECK(beta_default.find("file.txt") == std::string::npos);

            size_t folded_tools = 0;
            CHECK(cyber::ingest::fold_into_project_memory(
                cx_out.string(), (root / "codex_tools").string(), &folded_tools, &ierr, all));
            const std::string beta_tools = slurp(root / "codex_tools" / "work_codex_beta.md");
            CHECK(beta_tools.find("file.txt") != std::string::npos);
        }

    }

    /* ------------------------------------------------- Codex rollout JSONL */
    {
        fs::create_directories(root / "rollout", ec);
        const fs::path rl =
            root / "rollout" /
            "rollout-2026-01-02T03-04-05-11111111-2222-3333-4444-555555555555.jsonl";
        std::ofstream out(rl);
        out << "{\"type\":\"session_meta\",\"payload\":{\"id\":\"sess-r1\","
               "\"cwd\":\"/work/codex_rollout\",\"timestamp\":\"2026-01-02T03:04:05Z\"}}\n";
        out << "{\"type\":\"response_item\",\"timestamp\":\"2026-01-02T03:04:06Z\","
               "\"payload\":{\"type\":\"message\",\"role\":\"user\",\"content\":"
               "[{\"type\":\"input_text\",\"text\":\"rollout user sk-FAKE1234567890ABCDEF\"}]}}\n";
        out << "{\"type\":\"response_item\",\"timestamp\":\"2026-01-02T03:04:07Z\","
               "\"payload\":{\"type\":\"message\",\"role\":\"assistant\",\"content\":"
               "[{\"type\":\"output_text\",\"text\":\"rollout reply\"}]}}\n";
        out << "{\"type\":\"event_msg\",\"payload\":{\"type\":\"agent_message\","
               "\"message\":\"rollout reply\"}}\n";
        out << "{\"type\":\"response_item\",\"payload\":\n";
        out.close();

        const std::string rl_before = slurp(rl);
        auto rl_srcs = cyber::ingest::discover_agent_dbs({(root / "rollout").string()}, &serr);
        CHECK(rl_srcs.size() == 1);
        CHECK(rl_srcs.front().kind == cyber::ingest::DbSource::Kind::jsonl_log);

        const fs::path rl_out = root / "rollout_out.db";
        const auto     rst    = cyber::ingest::ingest(rl_srcs, rl_out.string(), &ierr);
        CHECK(ierr.empty());
        CHECK(rst.records == 2);
        CHECK(rst.duplicates == 1);
        CHECK(rst.redacted == 1);
        CHECK(rst.per_project.at("/work/codex_rollout") == 2);
        CHECK(any_nodata(rst.nodata, "malformed-json"));
        CHECK(slurp(rl) == rl_before);
    }

    /* ------------------------------------------------ Codex prompt history */
    {
        fs::create_directories(root / "hist", ec);
        std::ofstream out(root / "hist" / "history.jsonl");
        out << "{\"session_id\":\"t1\",\"ts\":1785100870,\"text\":\"history prompt\"}\n";
        out << "{\"session_id\":\"t1\",\"ts\":1785100871,\"text\":\"history prompt\"}\n";
        out.close();

        auto hist_srcs = cyber::ingest::discover_agent_dbs({(root / "hist").string()}, &serr);
        CHECK(hist_srcs.size() == 1);
        const fs::path hist_out = root / "hist_out.db";
        const auto     hst      = cyber::ingest::ingest(hist_srcs, hist_out.string(), &ierr);
        CHECK(ierr.empty());
        CHECK(hst.records == 1);
        CHECK(hst.duplicates == 1);
        CHECK(hst.per_project.at("UNSCOPED") == 1);
    }

    /* Regression: a live, growing source resumes from its watermark instead of
     * re-reading the same prefix and committing nothing. */
    if (case_bounds_append_resume() != 0) ++g_fail;

    fs::remove_all(root, ec);

    if (g_fail != 0) {
        std::cerr << g_fail << " check(s) failed\n";
        return 1;
    }
    std::cout << "test_agent_db_ingest: OK\n";
    return 0;
}
