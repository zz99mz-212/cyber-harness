#include "cyber/agent_history.hpp"

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using cyber::history::HistoryStore;
using cyber::history::IngestOptions;
using cyber::history::InteractionRecord;
using cyber::history::QueryFilter;
using cyber::history::RecordKind;
using cyber::history::RecordRole;
using cyber::history::SourceStats;
using cyber::history::StreamOptions;
using cyber::history::UserSource;

namespace {

/* ThreadSanitizer instruments every load/store and serializes on its shadow,
 * so the full 2 GiB / 200k-row streaming fixture runs for far longer than the
 * native lane. The TSan lane keeps every assertion (exact row/record/insert
 * counts, the second-run watermark of zero, the five-row incremental read,
 * the bounded peak RSS and the DB size floor) on a proportionally smaller
 * fixture; the native lane still exercises the full 2 GiB workload. */
#if defined(__SANITIZE_THREAD__)
constexpr bool kThreadSanitizer = true;
constexpr bool kAddressSanitizer = false;
#elif defined(__SANITIZE_ADDRESS__)
constexpr bool kThreadSanitizer = false;
constexpr bool kAddressSanitizer = true;
#else
constexpr bool kThreadSanitizer = false;
constexpr bool kAddressSanitizer = false;
#endif

int g_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)    \
                      << "\n";                                                        \
            ++g_failed;                                                               \
            return false;                                                             \
        }                                                                             \
    } while (0)

fs::path make_root(const std::string& tag) {
    static int counter = 0;
    std::error_code ec;
    const fs::path base = "/tmp/opencode";
    fs::create_directories(base, ec);
    const fs::path p =
        base / (tag + "_" + std::to_string(::getpid()) + "_" + std::to_string(counter++));
    fs::remove_all(p, ec);
    fs::create_directories(p, ec);
    return p;
}

void write_text(const fs::path& p, const std::string& content) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs << content;
}

struct Db {
    sqlite3* h = nullptr;
    ~Db() {
        if (h != nullptr) cyber::sqlite::Api::get().close_v2(h);
    }
    Db(const Db&)            = delete;
    Db& operator=(const Db&) = delete;
    Db()                    = default;
};

bool open_db(const fs::path& p, Db& out) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    const auto& api = cyber::sqlite::Api::get();
    const int rc =
        api.open_v2(p.string().c_str(), &out.h,
                    SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    return rc == SQLITE_OK && out.h != nullptr;
}

bool exec(sqlite3* db, const char* sql) {
    char* err = nullptr;
    const int rc = cyber::sqlite::Api::get().exec(db, sql, nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        std::cerr << "fixture sql error: " << (err ? err : "?") << "\n";
        if (err) cyber::sqlite::Api::get().free(err);
        return false;
    }
    return true;
}

std::string db_scalar(const fs::path& db, const std::string& sql) {
    const auto& api = cyber::sqlite::Api::get();
    sqlite3* h = nullptr;
    if (api.open_v2(db.string().c_str(), &h, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK ||
        h == nullptr) {
        return {};
    }
    std::string out;
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(h, sql.c_str(), -1, &st, nullptr) == SQLITE_OK && st != nullptr) {
        if (api.step(st) == SQLITE_ROW) {
            const unsigned char* t = api.column_text(st, 0);
            if (t != nullptr) {
                out.assign(reinterpret_cast<const char*>(t),
                           static_cast<size_t>(api.column_bytes(st, 0)));
            }
        }
        api.finalize(st);
    }
    api.close_v2(h);
    return out;
}

std::string read_file_bytes(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return {};
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

/* Scans the store and its WAL/SHM sidecars: a secret must not survive in any
 * of them, committed or not. */
bool store_contains(const fs::path& db, const std::string& needle) {
    for (const char* suffix : {"", "-wal", "-shm"}) {
        const fs::path p = db.string() + suffix;
        std::error_code ec;
        if (!fs::exists(p, ec)) continue;
        if (read_file_bytes(p).find(needle) != std::string::npos) return true;
    }
    return false;
}

bool run_sqlite(const fs::path& db, const std::string& sql) {
    std::error_code ec;
    fs::create_directories(db.parent_path(), ec);
    const fs::path script = db.parent_path() / "w2hst_cmd.sql";
    {
        std::ofstream ofs(script, std::ios::binary | std::ios::trunc);
        if (!ofs) return false;
        ofs << sql;
    }
    const std::string cmd = "sqlite3 '" + db.string() + "' < '" + script.string() + "'";
    return std::system(cmd.c_str()) == 0;
}

/* Builds (once) a real ~2 GiB OpenCode v2 store: 200,000 user messages with
 * ~10 KiB bodies. The file is cached under /tmp/opencode and never loaded into
 * this process. The size floor is proportional to the requested row count, so
 * a reduced TSan fixture is never mistaken for the full one. */
bool ensure_big_agent_db(const fs::path& db, uint64_t rows) {
    std::error_code ec;
    const uint64_t size_floor = rows * 10000ULL; /* each row is ~10 KiB */
    if (fs::exists(db, ec)) {
        const auto size = fs::file_size(db, ec);
        if (!ec && size >= size_floor) return true;
    }
    fs::remove(db, ec);
    std::ostringstream sql;
    sql << "PRAGMA journal_mode=OFF;\nPRAGMA synchronous=OFF;\n"
        << "PRAGMA cache_size=-16384;\n"
        << "CREATE TABLE project(id TEXT PRIMARY KEY, worktree TEXT, name TEXT);\n"
        << "CREATE TABLE session_v2(id TEXT PRIMARY KEY, project_id TEXT, parent_id TEXT, "
           "directory TEXT, title TEXT);\n"
        << "CREATE TABLE session_message(id TEXT PRIMARY KEY, session_id TEXT, type TEXT, "
           "seq INTEGER, time_created INTEGER, data TEXT);\n"
        << "CREATE TABLE session_part(message_id TEXT, session_id TEXT, ordinal INTEGER, "
           "type TEXT, data TEXT);\n"
        << "INSERT INTO project VALUES('p_big','/tmp/opencode/big_project','big');\n"
        << "INSERT INTO session_v2 VALUES('s_big','p_big',NULL,'/tmp/opencode/big_project',"
           "'big');\n"
        << "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x<" << rows
        << ")\n"
        << "INSERT INTO session_message(id,session_id,type,seq,time_created,data) "
        << "SELECT 'm'||x,'s_big','user',x,1700000000000+x,"
        << "'{\"text\":\"row '||x||' '||replace(hex(zeroblob(5112)),'00','zz')||'\"}' "
           "FROM cnt;\n";
    return run_sqlite(db, sql.str());
}

bool build_opencode_secret_fixture(const fs::path& root) {
    Db db;
    if (!open_db(root / ".local/share/opencode/opencode.db", db)) return false;
    const std::string sql =
        "CREATE TABLE project(id TEXT PRIMARY KEY, worktree TEXT, name TEXT);"
        "CREATE TABLE session_v2(id TEXT PRIMARY KEY, project_id TEXT, parent_id TEXT, "
        "  directory TEXT, title TEXT);"
        "CREATE TABLE session_message(id TEXT PRIMARY KEY, session_id TEXT, type TEXT, "
        "  seq INTEGER, time_created INTEGER, data TEXT);"
        "CREATE TABLE session_part(message_id TEXT, session_id TEXT, ordinal INTEGER, "
        "  type TEXT, data TEXT);";
    if (!exec(db.h, sql.c_str())) return false;
    const std::string ins =
        "INSERT INTO project VALUES('p1','/work/secret','secret');"
        "INSERT INTO session_v2 VALUES('s1','p1',NULL,'/work/secret','secret');"
        "INSERT INTO session_message VALUES('m1','s1','user',1,1700000000000,"
        "  '{\"text\":\"rotate sk-ABCDEFGH12345678 and subq_ABCDEFGH12345678 with "
        "Bearer abcdef123456 then -----BEGIN RSA PRIVATE KEY-----\\n"
        "MIIEowIBAAKCAQEA7bq9\\n-----END RSA PRIVATE KEY----- done\"}');";
    return exec(db.h, ins.c_str());
}

bool build_opencode_fixture(const fs::path& root, const std::string& worktree,
                            const std::string& user_tag) {
    Db db;
    if (!open_db(root / ".local/share/opencode/opencode.db", db)) return false;
    const std::string sql =
        "CREATE TABLE project(id TEXT PRIMARY KEY, worktree TEXT, name TEXT);"
        "CREATE TABLE session_v2(id TEXT PRIMARY KEY, project_id TEXT, parent_id TEXT, "
        "  directory TEXT, title TEXT);"
        "CREATE TABLE session_message(id TEXT PRIMARY KEY, session_id TEXT, type TEXT, "
        "  seq INTEGER, time_created INTEGER, data TEXT);"
        "CREATE TABLE session_part(message_id TEXT, session_id TEXT, ordinal INTEGER, "
        "  type TEXT, data TEXT);";
    if (!exec(db.h, sql.c_str())) return false;
    const std::string ins =
        "INSERT INTO project VALUES('p1','" + worktree + "','alpha');"
        "INSERT INTO session_v2 VALUES('s1','p1',NULL,'" + worktree + "','first');"
        "INSERT INTO session_v2 VALUES('s2','p1','s1','" + worktree + "','child');"
        "INSERT INTO session_message VALUES('m1','s1','user',1,1700000000000,"
        "  '{\"text\":\"hello from " + user_tag +
        " sk-FAKE1234567890abcdef\"}');"
        "INSERT INTO session_message VALUES('m2','s1','assistant',2,1700000001000,"
        "  '{\"content\":[]}');"
        "INSERT INTO session_message VALUES('m3','s2','user',1,1700000002000,"
        "  '{\"text\":\"rotate token "
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa please\"}');"
        "INSERT INTO session_part VALUES('m2','s1',0,'reasoning',"
        "  '{\"type\":\"reasoning\",\"text\":\"hidden chain\"}');"
        "INSERT INTO session_part VALUES('m2','s1',1,'text',"
        "  '{\"type\":\"text\",\"text\":\"final answer api_key=supersecret123\"}');"
        "INSERT INTO session_part VALUES('m2','s1',2,'tool',"
        "  '{\"type\":\"tool\",\"name\":\"shell\"}');";
    return exec(db.h, ins.c_str());
}

bool build_opencode_alias_fixture(const fs::path& root, const std::string& wt_a,
                                  const std::string& wt_b, const std::string& wt_out) {
    Db db;
    if (!open_db(root / ".local/share/opencode/opencode.db", db)) return false;
    const std::string sql =
        "CREATE TABLE project(id TEXT PRIMARY KEY, worktree TEXT, name TEXT);"
        "CREATE TABLE session_v2(id TEXT PRIMARY KEY, project_id TEXT, parent_id TEXT, "
        "  directory TEXT, title TEXT);"
        "CREATE TABLE session_message(id TEXT PRIMARY KEY, session_id TEXT, type TEXT, "
        "  seq INTEGER, time_created INTEGER, data TEXT);"
        "CREATE TABLE session_part(message_id TEXT, session_id TEXT, ordinal INTEGER, "
        "  type TEXT, data TEXT);";
    if (!exec(db.h, sql.c_str())) return false;
    const std::string ins =
        "INSERT INTO project VALUES('p1','" + wt_a + "','alpha');"
        "INSERT INTO project VALUES('p2','" + wt_b + "','beta');"
        "INSERT INTO project VALUES('p3','" + wt_out + "','outside');"
        "INSERT INTO session_v2 VALUES('s1','p1',NULL,'" + wt_a + "','a');"
        "INSERT INTO session_v2 VALUES('s2','p2',NULL,'" + wt_b + "','b');"
        "INSERT INTO session_v2 VALUES('s3','p3',NULL,'" + wt_out + "','c');"
        "INSERT INTO session_message VALUES('m1','s1','user',1,1700000000000,"
        "  '{\"text\":\"from root a\"}');"
        "INSERT INTO session_message VALUES('m2','s2','user',1,1700000001000,"
        "  '{\"text\":\"from root b\"}');"
        "INSERT INTO session_message VALUES('m3','s3','user',1,1700000002000,"
        "  '{\"text\":\"from outside\"}');";
    return exec(db.h, ins.c_str());
}

bool build_codex_fixture(const fs::path& root, const std::string& cwd) {
    write_text(root / ".codex/history.jsonl",
               "{\"session_id\":\"T1\",\"ts\":1700000000,\"text\":\"codex hello\"}\n");
    write_text(root / ".codex/session_index.jsonl",
               "{\"id\":\"T1\",\"thread_name\":\"fixture\"}\n");
    Db state;
    if (!open_db(root / ".codex/state.sqlite", state)) return false;
    if (!exec(state.h, "CREATE TABLE threads(id TEXT PRIMARY KEY, cwd TEXT);")) return false;
    const std::string ins = "INSERT INTO threads VALUES('T1','" + cwd + "');";
    if (!exec(state.h, ins.c_str())) return false;
    Db hist;
    if (!open_db(root / ".codex/thread_history.sqlite", hist)) return false;
    const std::string ddl =
        "CREATE TABLE thread_items(thread_id TEXT, item_type TEXT, item_json TEXT, "
        "  rollout_ordinal INTEGER, created_at_ms INTEGER);";
    if (!exec(hist.h, ddl.c_str())) return false;
    const std::string ins2 =
        "INSERT INTO thread_items VALUES('T1','userMessage',"
        "  '{\"type\":\"userMessage\",\"text\":\"codex thread message\"}',1,1000);"
        "INSERT INTO thread_items VALUES('T1','agentMessage',"
        "  '{\"type\":\"agentMessage\",\"text\":\"ignored agent side\"}',2,2000);";
    return exec(hist.h, ins2.c_str());
}

bool build_antigravity_fixture(const fs::path& root) {
    write_text(root / ".antigravity/argv.json", "{\"enable-crash-reporter\":true}\n");
    write_text(root / ".antigravity/extensions/extensions.json", "[]\n");
    write_text(root / ".antigravity/artifacts/chat.json",
               "{\"text\":\"antigravity mined artifact\"}\n");
    return true;
}

bool contains(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

bool has_hex_sha(const std::string& s) {
    return s.size() == 64 &&
           std::all_of(s.begin(), s.end(), [](char c) {
               return std::isxdigit(static_cast<unsigned char>(c)) != 0;
           });
}

/* ------------------------------------------------------------------ cases */

bool test_discovery_nodata() {
    const fs::path root = make_root("hist_disc");
    const auto pres = cyber::history::discover_sources({{"nobody", root}});
    CHECK(pres.size() == 3, "expected three stores");
    for (const auto& p : pres) {
        CHECK(!p.found, std::string("missing store assumed found: ") +
                            cyber::history::store_kind_name(p.kind));
        CHECK(!p.nodata.empty(), "missing store without a NODATA reason");
    }
    return true;
}

bool test_opencode_attribution_and_redaction() {
    const fs::path root = make_root("hist_oc");
    CHECK(build_opencode_fixture(root, "/work/alpha", "alice"), "fixture build failed");
    std::vector<InteractionRecord> recs;
    SourceStats st = cyber::history::import_opencode({"alice", root}, recs);
    CHECK(st.found, "opencode store not found");
    CHECK(st.rows >= 4, "expected at least four records, got " + std::to_string(st.rows));

    int user = 0, assistant = 0, tool = 0;
    bool child_parented = false;
    for (const auto& r : recs) {
        CHECK(r.user_id == "alice", "wrong user attribution");
        CHECK(r.project_path == "/work/alpha", "wrong project attribution: " + r.project_path);
        CHECK(r.project_id == "alice:p1", "wrong project id: " + r.project_id);
        CHECK(has_hex_sha(r.text_sha256), "record hash is not sha256 hex");
        CHECK(!contains(r.text, "sk-FAKE1234567890abcdef"), "sk key leaked into record text");
        CHECK(!contains(r.text, "supersecret123"), "assigned secret leaked into record text");
        CHECK(!contains(r.text, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
              "hex key leaked into record text");
        if (r.kind == "user_prompt") ++user;
        if (r.kind == "assistant_final") ++assistant;
        if (r.kind == "tool_call") ++tool;
        if (r.session_id == "s2" && r.parent_session_id == "s1") child_parented = true;
    }
    CHECK(user == 2, "expected two user prompts");
    CHECK(assistant == 1, "expected one final assistant text");
    CHECK(tool == 1, "expected one tool call");
    CHECK(child_parented, "child session did not keep its parent id");
    bool saw_redaction = false;
    for (const auto& r : recs) {
        if (contains(r.text, "<REDACTED>")) saw_redaction = true;
    }
    CHECK(saw_redaction, "redaction marker absent");
    return true;
}

bool test_codex_import() {
    const fs::path root = make_root("hist_cx");
    CHECK(build_codex_fixture(root, "/work/codex"), "fixture build failed");
    std::vector<InteractionRecord> recs;
    SourceStats st = cyber::history::import_codex({"bob", root}, recs);
    CHECK(st.found, "codex store not found");
    CHECK(st.rows == 2, "expected two codex records, got " + std::to_string(st.rows));
    for (const auto& r : recs) {
        CHECK(r.user_id == "bob", "wrong codex user");
        CHECK(r.project_path == "/work/codex", "codex cwd not attributed: " + r.project_path);
        CHECK(r.kind == "user_prompt", "codex imported a non-user record");
    }
    return true;
}

bool test_antigravity_nodata_and_mining() {
    const fs::path root = make_root("hist_ag");
    CHECK(build_antigravity_fixture(root), "fixture build failed");
    std::vector<InteractionRecord> recs;
    SourceStats st = cyber::history::import_antigravity({"carol", root}, recs);
    CHECK(st.found, "antigravity dir not found");
    bool conversation_nodata = false;
    for (const auto& n : st.nodata) {
        if (n == "NODATA:no-conversation-store") conversation_nodata = true;
    }
    CHECK(conversation_nodata, "antigravity did not declare the missing conversation store");
    CHECK(st.rows == 1, "expected one mined artifact record");
    CHECK(recs[0].session_id == "antigravity:artifacts/chat.json", "artifact source tag missing");
    return true;
}

bool test_project_alias_attribution() {
    using cyber::history::AliasMap;
    const fs::path root    = make_root("hist_alias");
    const std::string wt_a = "/home/op/work/root_a";
    const std::string wt_b = "/home/op/work/root_b";
    const std::string wt_out = "/opt/other/outside";
    CHECK(build_opencode_alias_fixture(root, wt_a, wt_b, wt_out), "fixture build failed");

    const AliasMap aliases{{"syntergic_gateway", {wt_a, wt_b}}};
    std::vector<InteractionRecord> recs;
    SourceStats st = cyber::history::import_opencode({"alice", root}, recs, aliases);
    CHECK(st.found, "opencode store not found");
    CHECK(recs.size() == 3, "expected three records, got " + std::to_string(recs.size()));

    int a = 0, b = 0, outside = 0;
    for (const auto& r : recs) {
        if (r.project_path == wt_a) {
            ++a;
            CHECK(r.project_id == "syntergic_gateway", "root a not aliased");
            CHECK(r.source_project == "alice:p1", "root a source project lost");
        } else if (r.project_path == wt_b) {
            ++b;
            CHECK(r.project_id == "syntergic_gateway", "root b not aliased");
            CHECK(r.source_project == "alice:p2", "root b source project lost");
        } else if (r.project_path == wt_out) {
            ++outside;
            CHECK(r.project_id == "alice:p3", "outside record was rewritten");
            CHECK(r.source_project.empty(), "outside record claimed an alias");
        }
    }
    CHECK(a == 1 && b == 1 && outside == 1, "both roots and the outside record must be kept");

    // Determinism: a second import produces identical attribution.
    std::vector<InteractionRecord> again;
    cyber::history::import_opencode({"alice", root}, again, aliases);
    CHECK(again.size() == recs.size(), "import is not deterministic in size");
    for (size_t i = 0; i < recs.size() && i < again.size(); ++i) {
        CHECK(recs[i].project_id == again[i].project_id, "project attribution is not deterministic");
        CHECK(recs[i].source_project == again[i].source_project, "source project is not deterministic");
        CHECK(recs[i].session_id == again[i].session_id, "session order is not deterministic");
        CHECK(recs[i].seq == again[i].seq, "seq order is not deterministic");
        CHECK(recs[i].text_sha256 == again[i].text_sha256, "hash order is not deterministic");
    }

    // The store persists both roots under the canonical project.
    const fs::path db = root / "alias.db";
    {
        HistoryStore store(db);
        cyber::history::IngestOptions opts;
        const auto res = store.ingest(cyber::history::StoreKind::Opencode, recs, {}, opts);
        CHECK(res.inserted == recs.size(), "aliased records were not all stored");
        const auto rows = store.query(QueryFilter{"syntergic_gateway", "", 100});
        CHECK(rows.size() == 2, "canonical project did not hold both roots");
        for (const auto& row : rows) {
            CHECK(!row.source_project.empty(), "stored alias lost its source project");
        }
    }

    // A read scope bounds the import without changing attribution.
    std::vector<InteractionRecord> scoped;
    SourceStats sst =
        cyber::history::import_opencode(UserSource{"alice", root, {wt_a}}, scoped, aliases);
    CHECK(sst.rows == 1, "scope did not bound the read to one record");
    CHECK(!scoped.empty() && scoped[0].project_path == wt_a, "scope read the wrong root");
    CHECK(!scoped.empty() && scoped[0].project_id == "syntergic_gateway",
          "scoped record lost its alias");
    return true;
}

bool test_alias_loaders() {
    using cyber::history::AliasMap;
    const fs::path root = make_root("hist_alias_load");
    write_text(root / "projects/syntergic_gateway/project.toml",
               "[project]\nid = \"syntergic_gateway\"\nroot = \"/a\"\n"
               "roots = [\"/a\", \"/b\"]\nrights = \"owned\"\n");
    const AliasMap from_toml = cyber::history::load_alias_map(root / "projects");
    CHECK(from_toml.size() == 1, "project context did not produce one alias");
    CHECK(from_toml[0].canonical_id == "syntergic_gateway", "wrong canonical id");
    CHECK(from_toml[0].roots.size() == 2, "toml roots not kept");
    CHECK(cyber::history::attribute_project(from_toml, "/b/sub", "orig") ==
              "syntergic_gateway",
          "alias root did not match");
    CHECK(cyber::history::attribute_project(from_toml, "/bb", "orig") == "orig",
          "shared prefix matched an alias root");
    CHECK(cyber::history::attribute_project(from_toml, "/a", "orig") == "syntergic_gateway",
          "exact root did not match");

    write_text(root / "aliases.tsv",
               "# canonical\troot\nsyntergic_gateway\t/a\nsyntergic_gateway\t/b\nother\t/c\n");
    const AliasMap from_tsv = cyber::history::load_alias_tsv(root / "aliases.tsv");
    CHECK(from_tsv.size() == 2, "tsv did not merge repeated canonical ids");
    CHECK(from_tsv[0].canonical_id == "syntergic_gateway" && from_tsv[0].roots.size() == 2,
          "tsv roots not accumulated in order");
    return true;
}

bool test_store_consent_and_dedupe() {
    const fs::path root = make_root("hist_store");
    CHECK(build_opencode_fixture(root, "/work/alpha", "alice"), "fixture build failed");
    std::vector<InteractionRecord> recs;
    cyber::history::import_opencode({"alice", root}, recs);
    const fs::path db = root / "history.db";

    cyber::history::IngestResult r1;
    cyber::history::IngestResult r2;
    {
        HistoryStore store(db);
        IngestOptions no_text;
        r1 = store.ingest(cyber::history::StoreKind::Opencode, recs, {}, no_text);
        r2 = store.ingest(cyber::history::StoreKind::Opencode, recs, {}, no_text);
        CHECK(r1.inserted == recs.size(), "first ingest did not insert every record");
        CHECK(r2.inserted == 0, "re-ingest inserted new rows");
        CHECK(r2.deduped == recs.size(), "re-ingest did not dedupe");
        CHECK(r1.digest == r2.digest, "digest changed across identical ingests");
        const auto stats = store.stats();
        CHECK(stats.with_text == 0, "text stored without consent");
        const auto rows = store.query(QueryFilter{"", "", 1000});
        for (const auto& row : rows) CHECK(row.text.empty(), "plaintext present without consent");
    }

    const fs::path db2 = root / "history_text.db";
    {
        HistoryStore store(db2);
        IngestOptions consent;
        consent.store_text = true;
        store.ingest(cyber::history::StoreKind::Opencode, recs, {}, consent);
        const auto rows = store.query(QueryFilter{"", "", 1000});
        bool saw_user_text = false;
        for (const auto& row : rows) {
            if (row.kind == "tool_call") {
                CHECK(!row.has_text, "tool call text stored under consent");
            } else if (row.has_text) {
                saw_user_text = true;
                CHECK(!contains(row.text, "sk-FAKE"), "secret reached the store");
                CHECK(!contains(row.text, "supersecret123"), "secret reached the store");
                CHECK(!contains(row.text, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                      "hex key reached the store");
            }
        }
        CHECK(saw_user_text, "consented user text was not stored");
        CHECK(db_scalar(db2, "SELECT COUNT(*) FROM interactions WHERE text LIKE '%sk-FAKE%'") ==
                  "0",
              "planted key found in store");
    }

    const fs::path db3 = root / "history_again.db";
    {
        HistoryStore store(db3);
        IngestOptions no_text;
        store.ingest(cyber::history::StoreKind::Opencode, recs, {}, no_text);
    }
    const std::string d1 = db_scalar(db, "SELECT COUNT(*) FROM interactions");
    const std::string d3 = db_scalar(db3, "SELECT COUNT(*) FROM interactions");
    CHECK(d1 == d3, "independent stores diverged");
    return true;
}

bool test_multiuser_no_hardcoded_home() {
    const fs::path base = make_root("hist_multi");
    const fs::path u1 = base / "alice";
    const fs::path u2 = base / "bob";
    CHECK(build_opencode_fixture(u1, "/work/one", "alice"), "u1 fixture failed");
    CHECK(build_opencode_fixture(u2, "/work/two", "bob"), "u2 fixture failed");
    const fs::path db = base / "multi.db";

    const auto report = cyber::history::run_ingest(
        db, {{"alice", u1}, {"bob", u2}}, IngestOptions{});
    CHECK(report.records >= 8, "multi-user ingest saw too few records");

    HistoryStore store(db);
    const auto a = store.query(QueryFilter{"/work/one", "", 1000});
    const auto b = store.query(QueryFilter{"/work/two", "", 1000});
    CHECK(!a.empty() && !b.empty(), "one user's project missing");
    for (const auto& r : a) CHECK(r.user_id == "alice", "project one attributed to wrong user");
    for (const auto& r : b) CHECK(r.user_id == "bob", "project two attributed to wrong user");

    const auto users = db_scalar(db, "SELECT COUNT(*) FROM users");
    const auto projects = db_scalar(db, "SELECT COUNT(*) FROM projects");
    std::cout << "MULTIUSER users=" << users << " projects=" << projects
              << " records=" << report.records << " inserted=" << report.inserted
              << " alice_rows=" << a.size() << " bob_rows=" << b.size() << "\n";

    /* No path in the store may point at a developer home. */
    const std::string homes =
        db_scalar(db, "SELECT COUNT(*) FROM interactions WHERE project_path LIKE '/home/%'");
    CHECK(homes == "0", "a hardcoded home path reached the store");
    return true;
}

bool test_determinism() {
    const fs::path root = make_root("hist_det");
    CHECK(build_opencode_fixture(root, "/work/det", "dana"), "fixture build failed");
    std::vector<InteractionRecord> recs;
    cyber::history::import_opencode({"dana", root}, recs);
    const fs::path db1 = root / "a.db";
    const fs::path db2 = root / "b.db";
    IngestOptions opts;
    opts.store_text = true;
    std::string dig1, dig2;
    {
        HistoryStore s1(db1);
        s1.ingest(cyber::history::StoreKind::Opencode, recs, {}, opts);
        dig1 = s1.stats().digest;
    }
    {
        HistoryStore s2(db2);
        s2.ingest(cyber::history::StoreKind::Opencode, recs, {}, opts);
        dig2 = s2.stats().digest;
    }
    CHECK(dig1 == dig2, "store digest is not deterministic");
    return true;
}

bool test_redaction_unit() {
    const std::string in =
        "key sk-ABCDEFGHIJKLMNOP api_key=topsecret bearer abc123 "
        "secret aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const std::string out = cyber::history::redact_secrets(in);
    CHECK(!contains(out, "sk-ABCDEFGHIJKLMNOP"), "sk key survived");
    CHECK(!contains(out, "topsecret"), "assignment secret survived");
    CHECK(!contains(out, "abc123"), "bearer token survived");
    CHECK(!contains(out, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), "hex key survived");
    CHECK(contains(out, "<REDACTED>"), "no redaction marker");
    return true;
}

bool test_timestamp_normalization() {
    using cyber::history::normalize_ts_ms;
    const int64_t ns = 1700000000123456789LL; /* 19 digits */
    const int64_t us = 1700000000123456LL;    /* 16 digits */
    const int64_t ms = 1700000000123LL;       /* 13 digits */
    const int64_t s  = 1700000000LL;          /* 10 digits */
    CHECK(normalize_ts_ms(ns) == 1700000000123LL, "nanoseconds did not map to exact ms");
    CHECK(normalize_ts_ms(us) == 1700000000123LL, "microseconds did not map to exact ms");
    CHECK(normalize_ts_ms(ms) == 1700000000123LL, "milliseconds changed");
    CHECK(normalize_ts_ms(s) == 1700000000000LL, "seconds did not map to exact ms");
    /* A ns stamp read as ms would render year ~58000; the normalized value is
     * the same 13-digit ms epoch as the other units. */
    CHECK(normalize_ts_ms(ns) < 100000000000000LL, "timestamp escaped into year 58000");
    CHECK(normalize_ts_ms(0) == 0, "zero is not typed absence");
    CHECK(normalize_ts_ms(-1700000000123LL) == 0, "negative stamp was fabricated into a date");
    return true;
}

bool test_role_kind_mapping() {
    using cyber::history::classify_record;
    using cyber::history::parse_record_kind;
    using cyber::history::parse_record_role;
    using cyber::history::record_kind_name;
    using cyber::history::record_role_name;

    auto human = classify_record("user", "", "Please fix the build error in src/core.cpp.");
    CHECK(human.role == RecordRole::User, "human prompt is not User");
    CHECK(human.kind == RecordKind::Message, "human prompt is not Message");

    auto dispatch =
        classify_record("user", "", "Execute the attached task brief for lane W2-HISTORY");
    CHECK(dispatch.role == RecordRole::User, "dispatch is not User");
    CHECK(dispatch.kind == RecordKind::AutoDispatch, "LH2 dispatch not tagged AutoDispatch");

    auto cron = classify_record("user", "", "CHECK 1/3 scheduled monitor");
    CHECK(cron.kind == RecordKind::CronMonitor, "cron monitor not tagged");

    auto final_answer = classify_record("assistant", "text", "Here is the final answer.");
    CHECK(final_answer.role == RecordRole::Assistant, "assistant text is not Assistant");
    CHECK(final_answer.kind == RecordKind::FinalAnswer, "assistant text is not FinalAnswer");

    auto reasoning = classify_record("assistant", "reasoning", "I should inspect the file.");
    CHECK(reasoning.role == RecordRole::Reasoning, "reasoning part is not Reasoning");

    CHECK(std::string(record_role_name(RecordRole::Reasoning)) == "reasoning", "role name drift");
    CHECK(std::string(record_kind_name(RecordKind::AutoDispatch)) == "auto_dispatch",
          "kind name drift");
    const auto role = parse_record_role("assistant");
    const auto kind = parse_record_kind("final_answer");
    CHECK(role && *role == RecordRole::Assistant, "role parse round-trip failed");
    CHECK(kind && *kind == RecordKind::FinalAnswer, "kind parse round-trip failed");
    CHECK(!parse_record_role("nonsense"), "unknown role was accepted");
    return true;
}

bool test_stream_role_kind_persistence() {
    const fs::path root = make_root("hist_stream_roles");
    CHECK(build_opencode_fixture(root, "/work/roles", "alice"), "fixture build failed");
    const fs::path db = root / "history.db";
    HistoryStore store(db);
    const auto stats =
        cyber::history::stream_opencode(store, UserSource{"alice", root}, StreamOptions{});
    CHECK(stats.nodata.empty(), "stream reported NODATA");
    CHECK(stats.rows_read == 5, "expected three message rows plus two assistant parts");

    int user = 0, assistant = 0, reasoning = 0, final_answer = 0, commentary = 0;
    for (const auto& r : store.query(QueryFilter{"", "", 100})) {
        if (r.role == "user") ++user;
        if (r.role == "assistant") ++assistant;
        if (r.role == "reasoning") ++reasoning;
        if (r.kind == "final_answer") ++final_answer;
        if (r.kind == "commentary") ++commentary;
    }
    CHECK(user == 2, "expected two User rows");
    CHECK(assistant == 1, "expected one Assistant row");
    CHECK(reasoning == 1, "expected one Reasoning row");
    CHECK(final_answer == 1, "expected one FinalAnswer row");
    CHECK(commentary == 1, "expected one Commentary row");
    return true;
}

bool test_secret_store_redaction() {
    const fs::path root = make_root("hist_secret");
    CHECK(build_opencode_secret_fixture(root), "secret fixture build failed");
    const fs::path db = root / "history.db";
    const std::vector<std::string> secrets = {
        "sk-ABCDEFGH12345678", "subq_ABCDEFGH12345678", "abcdef123456",
        "MIIEowIBAAKCAQEA7bq9"};

    {
        HistoryStore store(db);
        StreamOptions opts;
        opts.store_text = true;
        const auto stats =
            cyber::history::stream_opencode(store, UserSource{"alice", root}, opts);
        CHECK(stats.nodata.empty(), "stream reported NODATA");
        CHECK(stats.rows_read == 1, "expected one source row");
        CHECK(stats.records == 1, "expected one normalized record");

        const auto rows = store.query(QueryFilter{"", "", 100});
        CHECK(rows.size() == 1, "expected one stored row");
        CHECK(!rows.empty() && rows[0].role == "user", "human prompt role not persisted");
        CHECK(!rows.empty() && rows[0].kind == "message", "human prompt kind not persisted");
        bool saw_redaction = false;
        for (const auto& r : rows) {
            const std::string all = r.user_id + r.project_id + r.source_project +
                                    r.project_path + r.session_id + r.parent_session_id +
                                    r.kind + r.role + r.text + r.text_sha256;
            if (contains(all, "<REDACTED>")) saw_redaction = true;
            for (const auto& s : secrets) CHECK(!contains(all, s), "secret in output: " + s);
        }
        CHECK(saw_redaction, "no redaction marker in stored output");
    }

    for (const auto& s : secrets) CHECK(!store_contains(db, s), "secret persisted in DB: " + s);
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM interactions WHERE text LIKE '%subq_%'") == "0",
          "subq key found in the store");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM interactions WHERE text LIKE '%PRIVATE KEY%'") ==
              "0",
          "PEM header found in the store");
    return true;
}

bool test_streaming_2gb_and_watermarks() {
    /* Native: the full 200,000-row / ~2 GiB fixture. TSan/ASan: a 25x smaller
     * fixture - every assertion below still checks the same property on it,
     * including the peak-RSS guard (see its per-lane bound).  Under ASan the
     * 200k-row generation/ingest exceeded the 900 s per-binary budget
     * (measured TIMED_OUT) and the instrumented process carries ~800 MiB shadow
     * RSS plus ~400 MiB redzone/quarantine while streaming (measured peak
     * 1,214 MiB), so the same 8k fixture + finite 1536 MiB RSS bound is used. */
    constexpr uint64_t kRows =
        (kThreadSanitizer || kAddressSanitizer) ? 8000ULL : 200000ULL;
    constexpr uint64_t kRowBytes = 10000ULL; /* each row is ~10 KiB */
    const fs::path big_root = fs::path("/tmp/opencode") /
                             (kThreadSanitizer ? "w2hst_big_root_tsan"
                                               : (kAddressSanitizer ? "w2hst_big_root_asan"
                                                                    : "w2hst_big_root"));
    const fs::path big_db   = big_root / ".local/share/opencode/opencode.db";

    std::error_code ec;
    fs::create_directories(big_db.parent_path(), ec);
    if (fs::exists(big_db, ec)) {
        /* A previous run may have appended the 5 watermark rows. */
        run_sqlite(big_db, "DELETE FROM session_message WHERE rowid > " +
                               std::to_string(kRows) + ";\n");
    }
    CHECK(ensure_big_agent_db(big_db, kRows), "big fixture generation failed");
    CHECK(fs::file_size(big_db, ec) >= kRows * kRowBytes,
          "fixture is smaller than " + std::to_string(kRows) + " rows x ~10 KiB");

    const fs::path work = make_root("hist_big_store");
    const fs::path db   = work / "history.db";
    HistoryStore store(db);
    StreamOptions opts;
    opts.store_text = false;
    const UserSource user{"big", big_root};

    /* The RSS assertion is that streaming never materializes the store. TSan
     * keeps ~300 MiB of shadow/metadata in VmHWM independent of the input size
     * (measured 301 MiB at 8k rows and 305 MiB at 20k), so the absolute
     * 256 MiB bound is a native-lane bound. Under TSan the same guard uses a
     * 512 MiB cap: materializing this store (80 MiB of rows plus 4x shadow)
     * still trips it, while bounded streaming stays at the sanitizer floor. */
    const uint64_t rss_cap_mib =
        kThreadSanitizer ? 512 : (kAddressSanitizer ? 1536 : 256);
    const auto first = cyber::history::stream_opencode(store, user, opts);
    CHECK(first.nodata.empty(), "first stream reported NODATA");
    CHECK(first.rows_read == kRows,
          "first run read " + std::to_string(first.rows_read) + " rows");
    CHECK(first.records == kRows, "first run emitted the wrong record count");
    CHECK(first.inserted == kRows, "first run inserted the wrong row count");
    CHECK(first.peak_rss_mib < rss_cap_mib,
          "peak RSS " + std::to_string(first.peak_rss_mib) + " MiB exceeds " +
              std::to_string(rss_cap_mib) + " MiB");
    std::cout << "STREAM_BIG rows=" << first.rows_read << " records=" << first.records
              << " inserted=" << first.inserted << " peak_rss_mib=" << first.peak_rss_mib
              << " last_rowid=" << first.watermark.last_rowid << "\n";

    const auto second = cyber::history::stream_opencode(store, user, opts);
    CHECK(second.rows_read == 0,
          "second run re-read " + std::to_string(second.rows_read) + " rows");
    CHECK(second.records == 0, "second run emitted rows");

    CHECK(run_sqlite(big_db,
                     "INSERT INTO session_message(id,session_id,type,seq,time_created,data) "
                     "VALUES('app1','s_big','user',200001,1700000200000,"
                     "'{\"text\":\"appended 1\"}'),"
                     "('app2','s_big','user',200002,1700000200001,"
                     "'{\"text\":\"appended 2\"}'),"
                     "('app3','s_big','user',200003,1700000200002,"
                     "'{\"text\":\"appended 3\"}'),"
                     "('app4','s_big','user',200004,1700000200003,"
                     "'{\"text\":\"appended 4\"}'),"
                     "('app5','s_big','user',200005,1700000200004,"
                     "'{\"text\":\"appended 5\"}');\n"),
          "append failed");
    const auto third = cyber::history::stream_opencode(store, user, opts);
    CHECK(third.rows_read == 5,
          "incremental run read " + std::to_string(third.rows_read) + " rows, expected 5");
    CHECK(third.inserted == 5, "incremental run did not insert exactly 5 rows");
    return true;
}

} // namespace

int main() {
    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"discovery_nodata", test_discovery_nodata},
        {"opencode_attribution_redaction", test_opencode_attribution_and_redaction},
        {"codex_import", test_codex_import},
        {"antigravity_nodata_mining", test_antigravity_nodata_and_mining},
        {"project_alias_attribution", test_project_alias_attribution},
        {"alias_loaders", test_alias_loaders},
        {"store_consent_dedupe", test_store_consent_and_dedupe},
        {"multiuser_no_hardcoded_home", test_multiuser_no_hardcoded_home},
        {"determinism", test_determinism},
        {"redaction_unit", test_redaction_unit},
        {"timestamp_normalization", test_timestamp_normalization},
        {"role_kind_mapping", test_role_kind_mapping},
        {"stream_role_kind_persistence", test_stream_role_kind_persistence},
        {"secret_store_redaction", test_secret_store_redaction},
        {"streaming_2gb_and_watermarks", test_streaming_2gb_and_watermarks},
    };
    int passed = 0;
    for (const auto& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) ++passed;
    }
    std::cout << "tests_passed=" << passed << " tests_failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
