#include "cyber/mag_builder.hpp"

#include "cyber/macro_graph.hpp"
#include "cyber/sqlite_dyn.hpp"

#include "scratch_root.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
namespace arch = cyber::arch;
using cyber::sqlite::Api;

namespace {

test_support::ScratchRoot g_scratch;

int g_failures = 0;

void check(bool ok, const char* what) {
    if (ok) {
        std::printf("PASS %s\n", what);
    } else {
        std::printf("FAIL %s\n", what);
        ++g_failures;
    }
}

bool exec(sqlite3* db, const std::string& sql) {
    char* msg = nullptr;
    const int rc = Api::get().exec(db, sql.c_str(), nullptr, nullptr, &msg);
    if (rc != SQLITE_OK) {
        std::printf("SQL error: %s\nSQL: %s\n", msg != nullptr ? msg : "(null)", sql.c_str());
        if (msg != nullptr) Api::get().free(msg);
        return false;
    }
    if (msg != nullptr) Api::get().free(msg);
    return true;
}

sqlite3* open_db(const fs::path& p) {
    sqlite3* db = nullptr;
    const std::string path = p.string();
    const int rc = Api::get().open_v2(path.c_str(), &db,
                                     SQLITE_OPEN_READWRITE |
                                         SQLITE_OPEN_CREATE,
                                     nullptr);
    if (rc != SQLITE_OK) {
        if (db != nullptr) Api::get().close_v2(db);
        return nullptr;
    }
    return db;
}

void write_file(const fs::path& p) {
    std::ofstream out(p, std::ios::binary);
    out << "// fixture\n";
}

const char* kSchema = R"SQL(
CREATE TABLE repos(
  repo_uid TEXT PRIMARY KEY,
  root_path TEXT NOT NULL,
  rights TEXT NOT NULL,
  privacy TEXT NOT NULL,
  git_root_commit TEXT NOT NULL DEFAULT '',
  indexed_ns INTEGER NOT NULL DEFAULT 0,
  dev INTEGER NOT NULL DEFAULT 0,
  ino INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'pending'
);
CREATE TABLE files(
  repo_uid TEXT NOT NULL,
  rel_path TEXT NOT NULL,
  size INTEGER NOT NULL,
  mtime_ns INTEGER NOT NULL,
  alloc_bytes INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  language TEXT NOT NULL,
  parse_state TEXT NOT NULL,
  dev INTEGER NOT NULL DEFAULT 0,
  ino INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(repo_uid, rel_path)
);
CREATE TABLE symbols(
  symbol_uid TEXT PRIMARY KEY,
  repo_uid TEXT NOT NULL,
  unit_id TEXT NOT NULL,
  language TEXT NOT NULL,
  usr TEXT NOT NULL,
  qname TEXT NOT NULL,
  kind TEXT NOT NULL,
  file TEXT NOT NULL,
  line INTEGER NOT NULL,
  signature_sha TEXT NOT NULL
);
CREATE TABLE edges(
  from_uid TEXT NOT NULL,
  to_uid TEXT NOT NULL,
  relation TEXT NOT NULL,
  confidence TEXT NOT NULL,
  evidence TEXT NOT NULL,
  PRIMARY KEY(from_uid, to_uid, relation)
);
)SQL";

bool build_main_fixture(sqlite3* db, const fs::path& repo_a, const fs::path& repo_b) {
    if (!exec(db, kSchema)) return false;

    if (!exec(db, "INSERT INTO repos VALUES('repo_alpha','" + repo_a.string() +
                      "','OwnerAuthorized','LocalOnly','',0,0,0,'complete')")) {
        return false;
    }
    if (!exec(db, "INSERT INTO repos VALUES('repo_beta','" + repo_b.string() +
                      "','Permissive','LocalOnly','',0,0,0,'complete')")) {
        return false;
    }

    if (!exec(db,
              "INSERT INTO files VALUES"
              "('repo_alpha','src/a.cpp',10,0,0,'sha','cpp','PARSED',0,0),"
              "('repo_alpha','src/missing.cpp',10,0,0,'sha','cpp','PARSED',0,0),"
              "('repo_beta','main.cpp',10,0,0,'sha','cpp','PARSED',0,0)")) {
        return false;
    }

    if (!exec(db,
              "INSERT INTO symbols VALUES"
              "('sym_a1','repo_alpha','repo_alpha','cpp','usr1','alpha::f','function','src/a.cpp',3,'sig1'),"
              "('sym_a2','repo_alpha','repo_alpha','cpp','usr2','alpha::g','function','src/a.cpp',7,'sig2'),"
              "('sym_b1','repo_beta','repo_beta','cpp','usr3','beta::h','function','main.cpp',1,'sig3')")) {
        return false;
    }

    return exec(db,
                "INSERT INTO edges VALUES('sym_a1','sym_a2','calls','high','ast-span')");
}

bool build_duplicate_fixture(sqlite3* db, const fs::path& repo_a) {
    // Same columns, but deliberately no PRIMARY KEY so duplicate rows exist.
    if (!exec(db, "CREATE TABLE repos(repo_uid TEXT, root_path TEXT, rights TEXT, privacy TEXT,"
                  " git_root_commit TEXT, indexed_ns INTEGER, dev INTEGER, ino INTEGER, state TEXT)")) {
        return false;
    }
    if (!exec(db, "CREATE TABLE files(repo_uid TEXT, rel_path TEXT, size INTEGER, mtime_ns INTEGER,"
                  " alloc_bytes INTEGER, sha256 TEXT, language TEXT, parse_state TEXT, dev INTEGER,"
                  " ino INTEGER)")) {
        return false;
    }
    if (!exec(db, "CREATE TABLE symbols(symbol_uid TEXT, repo_uid TEXT, unit_id TEXT, language TEXT,"
                  " usr TEXT, qname TEXT, kind TEXT, file TEXT, line INTEGER, signature_sha TEXT)")) {
        return false;
    }
    if (!exec(db, "CREATE TABLE edges(from_uid TEXT, to_uid TEXT, relation TEXT, confidence TEXT,"
                  " evidence TEXT)")) {
        return false;
    }
    if (!exec(db, "INSERT INTO repos VALUES('r1','" + repo_a.string() +
                      "','OwnerAuthorized','LocalOnly','',0,0,0,'complete')")) {
        return false;
    }
    if (!exec(db, "INSERT INTO files VALUES('r1','f.cpp',10,0,0,'sha','cpp','PARSED',0,0)")) {
        return false;
    }
    if (!exec(db, "INSERT INTO symbols VALUES"
                  "('s1','r1','r1','cpp','u1','n::one','function','f.cpp',1,'x'),"
                  "('s1','r1','r1','cpp','u1','n::one','function','f.cpp',1,'x'),"
                  "('s2','r1','r1','cpp','u2','n::two','function','f.cpp',2,'y')")) {
        return false;
    }
    return exec(db, "INSERT INTO edges VALUES"
                    "('s1','s2','calls','high','e'),"
                    "('s1','s2','calls','high','e')");
}

bool build_kind_fixture(sqlite3* db, const fs::path& repo_a) {
    // One repo, one file, one symbol per index kind plus an unknown kind.
    if (!exec(db, kSchema)) return false;
    if (!exec(db, "INSERT INTO repos VALUES('r1','" + repo_a.string() +
                      "','OwnerAuthorized','LocalOnly','',0,0,0,'complete')")) {
        return false;
    }
    if (!exec(db, "INSERT INTO files VALUES('r1','k.cpp',10,0,0,'sha','cpp','PARSED',0,0)")) {
        return false;
    }
    struct Row { const char* uid; const char* kind; };
    static const Row kRows[] = {
        {"k_function", "function"}, {"k_method", "method"},   {"k_module", "module"},
        {"k_class", "class"},       {"k_struct", "struct"},   {"k_enum", "enum"},
        {"k_macro", "macro"},       {"k_namespace", "namespace"},
        {"k_property", "property"}, {"k_table", "sql_table"}, {"k_xaml", "xaml_binding"},
        {"k_oracle", "test_oracle"},
        {"k_unknown", "quantum_widget"},
    };
    for (const Row& r : kRows) {
        if (!exec(db, "INSERT INTO symbols VALUES('" + std::string(r.uid) + "','r1','r1','cpp','u_" +
                          r.uid + "','n::" + r.uid + "','" + r.kind + "','k.cpp',1,'sig')")) {
            return false;
        }
    }
    return true;
}

bool has_edge(const arch::MacroArchGraph& g, const std::string& from, const std::string& to,
              arch::EdgeKind kind) {
    for (const arch::Edge* e : g.edges()) {
        if (e->from == from && e->to == to && e->kind == kind) return true;
    }
    return false;
}

const arch::Edge* find_edge(const arch::MacroArchGraph& g, const std::string& from,
                            const std::string& to, arch::EdgeKind kind) {
    for (const arch::Edge* e : g.edges()) {
        if (e->from == from && e->to == to && e->kind == kind) return e;
    }
    return nullptr;
}

std::vector<std::string> node_ids(const arch::MacroArchGraph& g) {
    std::vector<std::string> ids;
    for (const arch::Node* n : g.nodes()) ids.push_back(n->id);
    return ids;
}

/* Rows of `EXPLAIN QUERY PLAN <sql>` (the detail column). */
std::vector<std::string> query_plan(sqlite3* db, const std::string& sql) {
    std::vector<std::string> out;
    sqlite3_stmt* st = nullptr;
    if (Api::get().prepare_v2(db, ("EXPLAIN QUERY PLAN " + sql).c_str(), -1, &st, nullptr) !=
        SQLITE_OK) {
        return out;
    }
    while (Api::get().step(st) == SQLITE_ROW) {
        const unsigned char* d = Api::get().column_text(st, 3);
        if (d != nullptr) out.emplace_back(reinterpret_cast<const char*>(d));
    }
    Api::get().finalize(st);
    return out;
}

/* Chunked multi-row INSERT (SQLITE_MAX_COMPOUND_SELECT is 500 by default). */
bool insert_rows(sqlite3* db, const std::string& head, const std::vector<std::string>& rows) {
    constexpr std::size_t kChunk = 200;
    for (std::size_t i = 0; i < rows.size();) {
        std::string sql = head;
        std::size_t n = 0;
        for (; i < rows.size() && n < kChunk; ++i, ++n) {
            if (n != 0) sql += ',';
            sql += rows[i];
        }
        if (!exec(db, sql)) return false;
    }
    return true;
}

/* One active repo and two external workspace repos, with a cross-repo
 * capability edge to each external repo so the summary components are wired. */
bool build_scope_fixture(sqlite3* db, const fs::path& active, const fs::path& ext1,
                         const fs::path& ext2) {
    if (!exec(db, kSchema)) return false;
    if (!exec(db, "INSERT INTO repos VALUES('r_active','" + active.string() +
                      "','OwnerAuthorized','LocalOnly','',0,0,0,'complete')")) {
        return false;
    }
    if (!exec(db, "INSERT INTO repos VALUES('r_ext1','" + ext1.string() +
                      "','Permissive','LocalOnly','',0,0,0,'complete')")) {
        return false;
    }
    if (!exec(db, "INSERT INTO repos VALUES('r_ext2','" + ext2.string() +
                      "','Permissive','LocalOnly','',0,0,0,'complete')")) {
        return false;
    }
    if (!exec(db,
              "INSERT INTO files VALUES"
              "('r_active','src/kg/active.cpp',10,0,0,'sha','cpp','PARSED',0,0),"
              "('r_ext1','engine.py',10,0,0,'sha','python','PARSED',0,0),"
              "('r_ext1','main.go',10,0,0,'sha','go','PARSED',0,0),"
              "('r_ext2','lib.rs',10,0,0,'sha','rust','PARSED',0,0)")) {
        return false;
    }
    if (!exec(db,
              "INSERT INTO symbols VALUES"
              "('a1','r_active','r_active','cpp','u1','active::f','function','src/kg/active.cpp',3,'s1'),"
              "('a2','r_active','r_active','cpp','u2','active::C','class','src/kg/active.cpp',9,'s2'),"
              "('e1','r_ext1','r_ext1','python','u3','ext::h','function','engine.py',1,'s3'),"
              "('e2','r_ext2','r_ext2','rust','u4','ext::r','function','lib.rs',1,'s4')")) {
        return false;
    }
    return exec(db,
                "INSERT INTO edges VALUES"
                "('a1','a2','calls','high','ast-span'),"
                "('e1','a1','calls','low','cross'),"
                "('e2','a1','calls','low','cross')");
}

/* A 1000-edge index: 5 edges between the 10 in-scope symbols, 995 between the
 * 990 symbols of a repo outside the architecture root. */
bool build_scale_fixture(sqlite3* db, const fs::path& active, const fs::path& ext) {
    if (!exec(db, kSchema)) return false;
    if (!exec(db, "INSERT INTO repos VALUES('r_active','" + active.string() +
                      "','OwnerAuthorized','LocalOnly','',0,0,0,'complete')")) {
        return false;
    }
    if (!exec(db, "INSERT INTO repos VALUES('r_ext','" + ext.string() +
                      "','Permissive','LocalOnly','',0,0,0,'complete')")) {
        return false;
    }
    if (!exec(db, "INSERT INTO files VALUES('r_active','src/scale.cpp',10,0,0,'sha','cpp','PARSED',0,0)")) {
        return false;
    }
    std::vector<std::string> active_syms;
    for (int i = 0; i < 10; ++i) {
        active_syms.push_back("a" + std::to_string(i));
    }
    std::vector<std::string> ext_syms;
    for (int i = 0; i < 996; ++i) {
        ext_syms.push_back("e" + std::to_string(i));
    }
    std::vector<std::string> rows;
    for (const std::string& s : active_syms) {
        rows.push_back("('" + s + "','r_active','r_active','cpp','u_" + s + "','scale::" + s +
                       "','function','src/scale.cpp',1,'sig')");
    }
    for (const std::string& s : ext_syms) {
        rows.push_back("('" + s + "','r_ext','r_ext','cpp','u_" + s + "','ext::" + s +
                       "','function','ext.cpp',1,'sig')");
    }
    if (!insert_rows(db,
                     "INSERT INTO symbols(symbol_uid,repo_uid,unit_id,language,usr,qname,kind,file,line,signature_sha) VALUES",
                     rows)) {
        return false;
    }
    std::vector<std::string> edge_rows;
    for (int i = 0; i + 1 < 6; ++i) {  // 5 in-scope edges a0->a1 ... a4->a5
        edge_rows.push_back("('" + active_syms[i] + "','" + active_syms[i + 1] +
                            "','calls','high','ast-span')");
    }
    for (int k = 0; k + 1 < static_cast<int>(ext_syms.size()); ++k) {  // 995 external edges
        edge_rows.push_back("('" + ext_syms[k] + "','" + ext_syms[k + 1] +
                            "','calls','low','ext')");
    }
    return insert_rows(db, "INSERT INTO edges VALUES", edge_rows);
}

} // namespace

int main() {
    const fs::path base = g_scratch / "mag_builder_fixture";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base / "repoA" / "src", ec);
    fs::create_directories(base / "repoB", ec);
    write_file(base / "repoA" / "src" / "a.cpp");
    write_file(base / "repoB" / "main.cpp");

    /* --------------------------------------------------- main fixture build */
    const fs::path db_path = base / "index.db";
    sqlite3* db = open_db(db_path);
    check(db != nullptr, "fixture db opens");
    if (db == nullptr) return 1;
    check(build_main_fixture(db, base / "repoA", base / "repoB"), "fixture rows inserted");
    Api::get().close_v2(db);

    arch::MacroArchGraph g1;
    arch::MagBuildStats s1;
    std::string err;
    const bool ok1 = arch::build_mag_from_workspace_db(db_path.string(), g1, &s1, &err);
    check(ok1, "valid fixture builds");
    check(err.empty(), "no error on success");
    check(s1.nodata_reason.empty(), "no nodata reason on success");

    check(g1.node_count() == 8, "node count is 2 repos + 3 files + 3 symbols");
    check(g1.edge_count() == 7, "edge count is 3 owns + 3 implements + 1 depends_on");
    check(s1.repos == 2, "stats.repos");
    check(s1.files == 3, "stats.files");
    check(s1.symbols == 3, "stats.symbols");
    check(s1.edges == 7, "stats.edges");
    check(s1.skipped == 0, "stats.skipped");

    const arch::Node* repo = g1.node("repo:repo_alpha");
    check(repo != nullptr && repo->kind == arch::NodeKind::Component, "repo node is Component");
    check(repo != nullptr && repo->master_plane.empty() && repo->owning_plan.empty(),
          "component claims no plane or plan");

    const arch::Node* file = g1.node("file:repo_alpha:src/a.cpp");
    check(file != nullptr && file->kind == arch::NodeKind::SourceUnit, "file node is SourceUnit");
    check(file != nullptr && file->evidence == arch::EvidenceState::Observed,
          "existing file is Observed");
    check(file != nullptr && file->attrs.at("language") == "cpp", "file carries language");
    check(file != nullptr && file->attrs.at("repo_uid") == "repo_alpha", "file carries repo_uid");
    check(file != nullptr && file->attrs.at("rel_path") == "src/a.cpp", "file carries rel_path");

    const arch::Node* missing = g1.node("file:repo_alpha:src/missing.cpp");
    check(missing != nullptr && missing->evidence == arch::EvidenceState::NoData,
          "absent file is NoData");
    check(missing != nullptr && missing->evidence_reason == "NODATA:file-missing",
          "absent file carries typed reason");

    const arch::Node* sym = g1.node("sym:sym_a1");
    check(sym != nullptr && sym->kind == arch::NodeKind::Function,
          "function symbol maps to Function");
    check(sym != nullptr && sym->attrs.at("index_kind") == "function",
          "index kind is preserved on the node");

    check(has_edge(g1, "repo:repo_alpha", "file:repo_alpha:src/a.cpp", arch::EdgeKind::Owns),
          "Component owns SourceUnit");
    check(has_edge(g1, "file:repo_alpha:src/a.cpp", "sym:sym_a1", arch::EdgeKind::Implements),
          "SourceUnit implements Symbol");
    check(has_edge(g1, "sym:sym_a1", "sym:sym_a2", arch::EdgeKind::DependsOn),
          "dependency edge mapped to DependsOn");

    arch::MacroArchGraph g2;
    arch::MagBuildStats s2;
    const bool ok2 = arch::build_mag_from_workspace_db(db_path.string(), g2, &s2, &err);
    check(ok2, "second build succeeds");
    check(g1.to_json() == g2.to_json(), "serialization is deterministic");
    check(g1 == g2, "rebuilt graph is equal");
    check(s1.repos == s2.repos && s1.files == s2.files && s1.symbols == s2.symbols &&
              s1.edges == s2.edges && s1.skipped == s2.skipped,
          "stats are deterministic");

    const arch::MagBuildStats summarized = arch::summarize(g1);
    check(summarized.repos == s1.repos && summarized.files == s1.files &&
              summarized.symbols == s1.symbols && summarized.edges == s1.edges,
          "summarize matches build stats");

    /* ------------------------------------------------------- missing index */
    arch::MacroArchGraph unchanged = g1;
    const std::string before = unchanged.to_json();
    arch::MagBuildStats ms;
    std::string merr;
    const bool mok =
        arch::build_mag_from_workspace_db((base / "does_not_exist.db").string(), unchanged, &ms,
                                          &merr);
    check(!mok, "missing db returns false");
    check(ms.nodata_reason == "NODATA:workspace-db-unavailable", "missing db typed nodata reason");
    check(merr.rfind("NODATA:", 0) == 0, "missing db typed error");
    check(unchanged.to_json() == before, "output graph unchanged on failure");

    /* --------------------------------------------------------- duplicates */
    const fs::path dup_path = base / "dup.db";
    sqlite3* ddb = open_db(dup_path);
    check(ddb != nullptr, "duplicate fixture db opens");
    if (ddb == nullptr) return 1;
    check(build_duplicate_fixture(ddb, base / "repoA"), "duplicate fixture rows inserted");
    Api::get().close_v2(ddb);

    arch::MacroArchGraph dg;
    arch::MagBuildStats ds;
    std::string derr;
    const bool dok = arch::build_mag_from_workspace_db(dup_path.string(), dg, &ds, &derr);
    check(dok, "duplicate fixture builds");
    check(dg.node_count() == 4, "duplicate symbol row produced no extra node");
    check(ds.symbols == 2, "two unique symbols");
    check(ds.edges == 4, "one owns + two implements + one depends_on");
    check(ds.skipped == 2, "duplicate symbol and duplicate edge are skipped");
    check(dg.edge_count() == 4, "graph edge count matches stats");

    /* --------------------------------------------- granular kind mapping */
    const fs::path kinds_path = base / "kinds.db";
    sqlite3* kdb = open_db(kinds_path);
    check(kdb != nullptr, "kind fixture db opens");
    if (kdb == nullptr) return 1;
    check(build_kind_fixture(kdb, base / "repoA"), "kind fixture rows inserted");
    Api::get().close_v2(kdb);

    arch::MacroArchGraph kg;
    arch::MagBuildStats ks;
    std::string kerr;
    const bool kok = arch::build_mag_from_workspace_db(kinds_path.string(), kg, &ks, &kerr);
    check(kok, "kind fixture builds");
    const auto kind_of = [&kg](const char* uid) {
        const arch::Node* n = kg.node(uid);
        return n == nullptr ? arch::NodeKind::Plane : n->kind;
    };
    check(kind_of("sym:k_function") == arch::NodeKind::Function, "function -> Function");
    check(kind_of("sym:k_method") == arch::NodeKind::Function, "method -> Function");
    check(kind_of("sym:k_class") == arch::NodeKind::Class, "class -> Class");
    check(kind_of("sym:k_struct") == arch::NodeKind::Struct, "struct -> Struct");
    check(kind_of("sym:k_enum") == arch::NodeKind::Enum, "enum -> Enum");
    check(kind_of("sym:k_macro") == arch::NodeKind::Macro, "macro -> Macro");
    check(kind_of("sym:k_namespace") == arch::NodeKind::Namespace, "namespace -> Namespace");
    check(kind_of("sym:k_property") == arch::NodeKind::Field, "property -> Field");
    check(kind_of("sym:k_table") == arch::NodeKind::Table, "sql_table -> Table");
    check(kind_of("sym:k_xaml") == arch::NodeKind::ConfigKey, "xaml_binding -> ConfigKey");
    check(kind_of("sym:k_oracle") == arch::NodeKind::Test, "test_oracle -> Test");
    const arch::Node* unknown = kg.node("sym:k_unknown");
    check(unknown != nullptr && unknown->kind == arch::NodeKind::Symbol,
          "unknown kind keeps Symbol kind");
    check(unknown != nullptr && unknown->evidence == arch::EvidenceState::NoData &&
              unknown->evidence_reason == "NODATA:symbol-kind:quantum_widget",
          "unknown kind is typed NODATA, not dropped");
    check(ks.nodata_reason.rfind("NODATA:mag-partial", 0) == 0 &&
              ks.nodata_reason.find("quantum_widget") != std::string::npos,
          "unmapped kind is reported in the NODATA reason");

    /* ---------------------------------------------------- coverage math */
    const arch::MagCoverage cov =
        arch::measure_coverage(kg, (g_scratch / "absent_plans").string(), kinds_path.string());
    const auto find_class = [&cov](std::string_view name) -> const arch::CoverageClass* {
        for (const arch::CoverageClass& c : cov.classes) {
            if (c.name == name) return &c;
        }
        return nullptr;
    };
    const arch::CoverageClass* repo_cov = find_class("db.repo");
    check(repo_cov != nullptr && repo_cov->source == 1 && repo_cov->mag == 1 &&
              repo_cov->missing == 0,
          "db.repo coverage math");
    const arch::CoverageClass* unknown_cov = find_class("db.symbol.quantum_widget");
    check(unknown_cov != nullptr && unknown_cov->source == 1 && unknown_cov->mag == 1 &&
              unknown_cov->nodata_reason == "NODATA:symbol-kind:quantum_widget",
          "unmapped kind class carries its NODATA reason");
    const arch::CoverageClass* plan_cov = find_class("plan.file");
    check(plan_cov != nullptr && plan_cov->nodata_reason == "NODATA:plans-unavailable",
          "absent plans class is typed NODATA");
    check(cov.to_text() ==
              arch::measure_coverage(kg, (g_scratch / "absent_plans").string(), kinds_path.string())
                  .to_text(),
          "coverage is deterministic");

    /* ------------------------------------------- path canonicalization ---- */
    /* A repo addressed through a symlink must build the same MAG as its real
     * path. The previous fs::absolute + lexically_normal scheme left the link
     * unresolved, so the architecture root never matched the repo root and the
     * whole repo was demoted to an external summary (different node set). */
    {
        const fs::path real = base / "canon_real";
        const fs::path link = base / "canon_link";
        fs::create_directories(real / "src" / "kg", ec);
        write_file(real / "src" / "kg" / "unit.cpp");
        fs::remove(link, ec);
        fs::create_directory_symlink(real, link, ec);
        check(!ec, "symlink fixture created");

        // Non-vacuity: the two schemes disagree on this input.
        const fs::path old_link = fs::absolute(link, ec).lexically_normal();
        const fs::path old_real = fs::absolute(real, ec).lexically_normal();
        check(old_link != old_real, "old normalization: symlink and real path differ");
        check(fs::weakly_canonical(link, ec) == fs::weakly_canonical(real, ec),
              "weakly_canonical: symlink and real path agree");
        std::printf("[canon] old_link=%s old_real=%s canonical=%s\n", old_link.c_str(),
                    old_real.c_str(), fs::weakly_canonical(link, ec).c_str());

        const fs::path cdb = base / "canon.db";
        sqlite3* db = open_db(cdb);
        check(db != nullptr, "canonical fixture db opens");
        if (db == nullptr) return 1;
        check(exec(db, kSchema), "canonical fixture schema");
        check(exec(db, "INSERT INTO repos VALUES('r_canon','" + real.string() +
                           "','OwnerAuthorized','LocalOnly','',0,0,0,'complete')"),
              "canonical fixture repo row");
        check(exec(db, "INSERT INTO files VALUES"
                       "('r_canon','src/kg/unit.cpp',10,0,0,'sha','cpp','PARSED',0,0)"),
              "canonical fixture file row");
        check(exec(db, "INSERT INTO symbols VALUES"
                       "('s1','r_canon','r_canon','cpp','u','n::f','function','src/kg/unit.cpp',1,'sig')"),
              "canonical fixture symbol row");
        Api::get().close_v2(db);

        arch::MacroArchGraph g_real;
        arch::MacroArchGraph g_link;
        arch::MagBuildStats s_real;
        arch::MagBuildStats s_link;
        std::string e_real;
        std::string e_link;
        check(arch::build_mag_from_workspace_db(cdb.string(), g_real, &s_real, &e_real, 0,
                                                real.string()),
              "build with the real architecture root");
        check(arch::build_mag_from_workspace_db(cdb.string(), g_link, &s_link, &e_link, 0,
                                                link.string()),
              "build with the symlinked architecture root");
        check(!g_real.empty() && node_ids(g_real) == node_ids(g_link),
              "symlinked root yields identical MAG node ids");
        check(g_real.to_json() == g_link.to_json(), "symlinked root yields byte-identical MAG");
        const arch::Node* f = g_link.node("file:r_canon:src/kg/unit.cpp");
        check(f != nullptr && f->master_plane == "L3" && f->owning_plan == "04",
              "symlinked root keeps the repo in scope with its plane tag");
        const arch::Node* r = g_link.node("repo:r_canon");
        check(r != nullptr && r->attrs.find("scope") == r->attrs.end(),
              "symlinked root does not mark the repo external");
        check(g_link.node("sym:s1") != nullptr, "symlinked root projects the symbol");
    }

    /* --------------------------------------------------- MAG scoping ----- */
    /* The active repo is crisp; every other workspace repo is a summary
     * Component with its own counts, and plane/plan tags never cross the
     * architecture root. */
    {
        const fs::path active = base / "scope_active";
        const fs::path ext1 = base / "scope_ext1";
        const fs::path ext2 = base / "scope_ext2";
        fs::create_directories(active / "src" / "kg", ec);
        fs::create_directories(ext1, ec);
        fs::create_directories(ext2, ec);
        write_file(active / "src" / "kg" / "active.cpp");
        write_file(ext1 / "engine.py");
        write_file(ext1 / "main.go");
        write_file(ext2 / "lib.rs");

        const fs::path sdb = base / "scope.db";
        sqlite3* db = open_db(sdb);
        check(db != nullptr, "scope fixture db opens");
        if (db == nullptr) return 1;
        check(build_scope_fixture(db, active, ext1, ext2), "scope fixture rows inserted");
        Api::get().close_v2(db);

        arch::MacroArchGraph g;
        arch::MagBuildStats s;
        std::string err;
        check(arch::build_mag_from_workspace_db(sdb.string(), g, &s, &err, 0, active.string()),
              "scoped build succeeds");
        check(s.nodata_reason.empty(), "scoped build has no NODATA reason");
        check(s.repos == 3 && s.files == 1 && s.symbols == 2 && s.edges == 6 && s.skipped == 0,
              "scoped stats: one crisp project + two external summaries");

        const arch::Node* ar = g.node("repo:r_active");
        check(ar != nullptr && ar->attrs.find("scope") == ar->attrs.end(),
              "active repo is not an external summary");
        for (const char* uid : {"r_ext1", "r_ext2"}) {
            const arch::Node* n = g.node(std::string("repo:") + uid);
            check(n != nullptr && n->kind == arch::NodeKind::Component &&
                      n->attrs.count("scope") != 0 && n->attrs.at("scope") == "external",
                  "external repo is a summary Component with scope=external");
            check(n != nullptr && n->master_plane.empty() && n->owning_plan.empty(),
                  "external repo carries no plane or plan tag");
        }
        const arch::Node* x1 = g.node("repo:r_ext1");
        check(x1 != nullptr && x1->attrs.at("files") == "2" && x1->attrs.at("symbols") == "1" &&
                  x1->attrs.at("language.python") == "1" && x1->attrs.at("language.go") == "1",
              "external summary carries its own file/symbol/language counts");
        const arch::Node* x2 = g.node("repo:r_ext2");
        check(x2 != nullptr && x2->attrs.at("files") == "1" && x2->attrs.at("symbols") == "1" &&
                  x2->attrs.at("language.rust") == "1",
              "second external summary carries its own counts");

        check(g.node("file:r_ext1:engine.py") == nullptr && g.node("sym:e1") == nullptr,
              "external files and symbols are not merged into the active plane scope");
        const arch::Node* af = g.node("file:r_active:src/kg/active.cpp");
        check(af != nullptr && af->master_plane == "L3" && af->owning_plan == "04",
              "active file is tagged from its path");
        const arch::Node* asn = g.node("sym:a1");
        check(asn != nullptr && asn->master_plane == "L3" && asn->owning_plan == "04",
              "active symbol is tagged from its path");
        bool bleed = false;
        for (const arch::Node* n : g.nodes()) {
            if (n->attrs.count("scope") != 0 &&
                (!n->master_plane.empty() || !n->owning_plan.empty())) {
                bleed = true;
            }
            if ((!n->master_plane.empty() || !n->owning_plan.empty()) &&
                (n->attrs.count("repo_uid") == 0 || n->attrs.at("repo_uid") != "r_active")) {
                bleed = true;
            }
        }
        check(!bleed, "no master_plane/owning_plan crosses the architecture root");
        const arch::Edge* cr =
            find_edge(g, "repo:r_ext1", "repo:r_active", arch::EdgeKind::DependsOn);
        check(cr != nullptr && cr->attrs.at("relation") == "cross_repo_capability" &&
                  cr->attrs.at("symbol_edges") == "1",
              "cross-repo capability edge keeps the external repo wired");
        check(find_edge(g, "repo:r_ext2", "repo:r_active", arch::EdgeKind::DependsOn) != nullptr,
              "cross-repo capability edge from the second external repo");
        check(g.orphans().empty(), "scoped MAG has zero orphaned nodes");
    }

    /* ---------------------------- 1000-edge fixture and filter pushdown ---- */
    /* The builder's edge statement is `... WHERE from_uid IN (<projected>)`.
     * A full-table scan would materialize the 995 external edges and discard
     * every one of them (skipped=995, NODATA:mag-partial). */
    {
        const fs::path active = base / "scale_active";
        const fs::path ext = base / "scale_ext";
        fs::create_directories(active / "src", ec);
        fs::create_directories(ext, ec);
        write_file(active / "src" / "scale.cpp");
        write_file(ext / "ext.cpp");

        const fs::path edb = base / "scale.db";
        sqlite3* db = open_db(edb);
        check(db != nullptr, "scale fixture db opens");
        if (db == nullptr) return 1;
        check(build_scale_fixture(db, active, ext), "1000-edge fixture inserted");

        const std::vector<std::string> plan = query_plan(
            db,
            "SELECT from_uid,to_uid,relation,confidence,evidence FROM edges "
            "WHERE from_uid IN ('a0','a1') ORDER BY from_uid,to_uid,relation");
        bool searches_edges = false;
        bool scans_edges = false;
        for (const std::string& line : plan) {
            std::printf("[plan] %s\n", line.c_str());
            if (line.find("edges") == std::string::npos) continue;
            if (line.find("SEARCH") != std::string::npos) searches_edges = true;
            if (line.find("SCAN") != std::string::npos) scans_edges = true;
        }
        check(!plan.empty(), "EXPLAIN QUERY PLAN returns a plan");
        check(searches_edges, "edges access uses an indexed SEARCH on from_uid");
        check(!scans_edges, "edges access is not a full-table SCAN");
        Api::get().close_v2(db);

        arch::MacroArchGraph g;
        arch::MagBuildStats s;
        std::string err;
        check(arch::build_mag_from_workspace_db(edb.string(), g, &s, &err, 0, active.string()),
              "1000-edge build succeeds");
        std::size_t calls = 0;
        for (const arch::Edge* e : g.edges()) {
            if (e->kind == arch::EdgeKind::DependsOn) ++calls;
        }
        check(calls == 5, "exactly the 5 in-scope edges are materialized");
        check(s.edges == 16, "stats: 1 owns + 10 implements + 5 in-scope depends_on");
        check(s.skipped == 0,
              "no out-of-scope edge is scanned and discarded (skipped stays 0)");
        check(s.nodata_reason.empty(), "no NODATA reason from unreachable edge endpoints");
        check(s.symbols == 10, "only the 10 in-scope symbols are projected");
    }

    fs::remove_all(base, ec);
    if (g_failures == 0) {
        std::printf("ALL TESTS PASSED\n");
    } else {
        std::printf("TESTS FAILED: %d\n", g_failures);
    }
    return g_failures == 0 ? 0 : 1;
}
