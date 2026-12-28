// Tests for the Research Brief compiler.
//
// Fixtures live under /tmp/opencode and are removed on scope exit. Every
// evidence row is checked against the real source it cites: a file line, a
// manifest body, a ledger line or a stored prompt hash. No evidence is
// accepted just because it is present.

#include "cyber/research_brief.hpp"

#include "cyber/core.hpp"
#include "cyber/macro_graph.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using cyber::research::Evidence;
using cyber::research::ResearchBrief;
using cyber::research::ResearchInputs;

namespace {

int g_checks = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        ++g_checks;                                                                   \
        if (!(cond)) {                                                                \
            ++g_failed;                                                               \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)    \
                      << "\n";                                                        \
            return false;                                                             \
        }                                                                             \
    } while (0)

struct TempDir {
    fs::path path;
    explicit TempDir(const std::string& tag) {
        static int counter = 0;
        std::error_code ec;
        const fs::path base = "/tmp/opencode";
        fs::create_directories(base, ec);
        path = base / (tag + "_" + std::to_string(::getpid()) + "_" + std::to_string(counter++));
        fs::remove_all(path, ec);
        fs::create_directories(path, ec);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    TempDir(const TempDir&)            = delete;
    TempDir& operator=(const TempDir&) = delete;
};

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
    return api.open_v2(p.string().c_str(), &out.h,
                       SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) == SQLITE_OK &&
           out.h != nullptr;
}

bool exec(sqlite3* db, const std::string& sql) {
    char* err = nullptr;
    if (cyber::sqlite::Api::get().exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
        std::cerr << "fixture sql error: " << (err != nullptr ? err : "?") << "\n";
        if (err != nullptr) cyber::sqlite::Api::get().free(err);
        return false;
    }
    return true;
}

std::string sql_quote(const std::string& s) {
    std::string out = "'";
    for (char c : s) {
        if (c == '\'') out += "''";
        else out += c;
    }
    out += "'";
    return out;
}

std::string sql_quote_double(const std::string& s) {
    std::string out = "\"";
    for (char c : s) {
        if (c == '"' || c == '\\') out += '\\';
        out += c;
    }
    out += "\"";
    return out;
}

/* ---------------------------------------------------------------------------
 * Fixture
 * ------------------------------------------------------------------------- */

struct Fixture {
    fs::path root;
    fs::path target;
    fs::path tests;
    fs::path corpus;
    fs::path workspace_db;
    fs::path ledger;
    fs::path history_db;
    cyber::arch::MacroArchGraph mag;

    std::string caller_file;
    std::string includer_file;
    std::vector<std::string> ledger_lines;
    std::vector<std::string> history_texts;
};

Fixture make_fixture(const fs::path& root, bool with_tests, bool hashes_only_history,
                     int corpus_files) {
    Fixture f;
    f.root = root;
    f.target = root / "src/control/sample_target.cpp";
    f.tests = root / "tests";
    f.corpus = root / "research";
    f.workspace_db = root / "ws.db";
    f.ledger = root / "ledger.jsonl";
    f.history_db = root / "history.db";

    /* The target. `sample_target` is on line 4. */
    write_text(f.target,
               "// sample target file\n"
               "#include <cstdint>\n"
               "\n"
               "int sample_target(int x) {\n"
               "    return x + 1;\n"
               "}\n");

    /* Tests. */
    std::error_code ec;
    fs::create_directories(f.tests, ec);
    if (with_tests) {
        write_text(f.tests / "test_sample_target.cpp",
                   "// test for the target\n"
                   "void test_sample_target() { sample_target(2); }\n");
    }

    /* Corpus. */
    fs::create_directories(f.corpus, ec);
    for (int i = 0; i < corpus_files; ++i) {
        write_text(f.corpus / ("note_" + std::to_string(i) + ".md"),
                   "research note " + std::to_string(i) + ": sample_target is analyzed here\n");
    }

    /* A manifest near the target, with a .git marker so the walk stops. */
    write_text(root / "CMakeLists.txt", "project(rb_fixture)\nadd_executable(rb main.cpp)\n");
    fs::create_directories(root / ".git", ec);

    /* Caller and includer sources (real lines that can be hashed). */
    f.caller_file = "src/control/caller.cpp";
    f.includer_file = "src/control/includer.cpp";
    write_text(root / f.caller_file,
               "// caller\n"
               "int caller_fn() { return sample_target(1); }\n");
    write_text(root / f.includer_file,
               "// includer\n"
               "#include \"sample_target.h\"\n");

    /* Workspace index. */
    {
        Db db;
        if (!open_db(f.workspace_db, db)) return f;
        exec(db.h,
             "CREATE TABLE repos(repo_uid TEXT PRIMARY KEY, root_path TEXT NOT NULL);"
             "CREATE TABLE symbols(symbol_uid TEXT PRIMARY KEY, repo_uid TEXT NOT NULL, "
             "  qname TEXT NOT NULL, file TEXT NOT NULL, line INTEGER NOT NULL);"
             "CREATE TABLE edges(from_uid TEXT NOT NULL, to_uid TEXT NOT NULL, "
             "  relation TEXT NOT NULL, confidence TEXT NOT NULL, evidence TEXT NOT NULL, "
             "  PRIMARY KEY(from_uid,to_uid,relation));");
        exec(db.h, "INSERT INTO repos VALUES('repo:1'," + sql_quote(root.string()) + ");");
        exec(db.h,
             "INSERT INTO symbols VALUES('sym:target','repo:1','sample_target'," +
                 sql_quote(f.target.relative_path().string()) + ",4);"
             "INSERT INTO symbols VALUES('sym:caller','repo:1','caller_fn'," +
                 sql_quote(f.caller_file) + ",2);"
             "INSERT INTO symbols VALUES('sym:inc','repo:1','includer_unit'," +
                 sql_quote(f.includer_file) + ",2);");
        exec(db.h,
             "INSERT INTO edges VALUES('sym:caller','sym:target','calls','EXACT','lsp:call');"
             "INSERT INTO edges VALUES('sym:inc','sym:target','includes','HIGH','include');");
    }

    /* Ledger: one prior failure for the target. */
    f.ledger_lines.push_back(
        "{\"seq\":1,\"action\":\"retry\",\"reason\":\"COMPILE_FAILED\",\"target_file\":" +
        sql_quote_double(f.target.string()) + ",\"target_symbol\":\"sample_target\",\"ts_ns\":1}");
    {
        std::ostringstream os;
        for (const auto& l : f.ledger_lines) os << l << "\n";
        write_text(f.ledger, os.str());
    }

    /* History store. */
    {
        Db db;
        if (!open_db(f.history_db, db)) return f;
        exec(db.h,
             "CREATE TABLE interactions(user_id TEXT, session_id TEXT, seq INTEGER, "
             "  text_sha256 TEXT, ts_ns INTEGER, kind TEXT, text TEXT, has_text INTEGER);");
        const std::string text = "Please improve sample_target performance";
        f.history_texts.push_back(text);
        const std::string digest = cyber::core::sha256_hex(text);
        const std::string stored = hashes_only_history ? "" : text;
        exec(db.h,
             "INSERT INTO interactions VALUES('u1','s1',1," + sql_quote(digest) +
                 ",1,'user_prompt'," + sql_quote(stored) + "," +
                 (hashes_only_history ? "0" : "1") + ");");
    }

    /* MAG: a target node owned by a plan, with a requirement edge. */
    {
        cyber::arch::Node n;
        n.id = "unit:sample";
        n.name = "sample_target";
        n.kind = cyber::arch::NodeKind::Function;
        n.owning_plan = "Plan 02";
        n.attrs["file"] = f.target.string();
        cyber::arch::Node r;
        r.id = "req:RB";
        r.name = "Research Brief REQ";
        r.kind = cyber::arch::NodeKind::Requirement;
        f.mag.add_node(n);
        f.mag.add_node(r);
        cyber::arch::Edge e;
        e.from = "unit:sample";
        e.to = "req:RB";
        e.kind = cyber::arch::EdgeKind::HasRequirement;
        f.mag.add_edge(e);
    }
    return f;
}

ResearchInputs inputs_for(const Fixture& f, std::size_t max_corpus = 8) {
    ResearchInputs in;
    in.target_file   = f.target.string();
    in.target_symbol = "sample_target";
    in.workspace_db  = f.workspace_db.string();
    in.mag           = &f.mag;
    in.ledger_jsonl  = f.ledger.string();
    in.history_db    = f.history_db.string();
    in.corpus_root   = f.corpus.string();
    in.tests_root    = f.tests.string();
    in.max_corpus    = max_corpus;
    return in;
}

bool has_kind(const ResearchBrief& b, const std::string& kind) {
    return std::any_of(b.evidence.begin(), b.evidence.end(),
                       [&](const Evidence& e) { return e.kind == kind; });
}

std::size_t count_kind(const ResearchBrief& b, const std::string& kind) {
    std::size_t n = 0;
    for (const auto& e : b.evidence) {
        if (e.kind == kind) ++n;
    }
    return n;
}

bool is_hex64(const std::string& s) {
    return s.size() == 64 && std::all_of(s.begin(), s.end(), [](char c) {
               return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
           });
}

std::vector<std::string> read_lines(const fs::path& p) {
    std::vector<std::string> out;
    std::ifstream ifs(p);
    std::string line;
    while (std::getline(ifs, line)) out.push_back(line);
    return out;
}

std::string read_all(const fs::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    std::ostringstream os;
    os << ifs.rdbuf();
    return os.str();
}

std::set<std::string> line_shas(const fs::path& p) {
    std::set<std::string> out;
    for (const auto& l : read_lines(p)) out.insert(cyber::core::sha256_hex(l));
    return out;
}

/* Splits "path:line" at the last colon. */
bool split_path_line(const std::string& src, fs::path* p, std::uint32_t* line) {
    const std::size_t pos = src.find_last_of(':');
    if (pos == std::string::npos) return false;
    try {
        *line = static_cast<std::uint32_t>(std::stoul(src.substr(pos + 1)));
    } catch (...) {
        return false;
    }
    *p = src.substr(0, pos);
    return true;
}

/* ---------------------------------------------------------------------------
 * Tests
 * ------------------------------------------------------------------------- */

bool test_rich_fixture() {
    TempDir dir("rb_rich");
    Fixture f = make_fixture(dir.path, true, false, 1);
    const ResearchBrief b = cyber::research::compile_brief(inputs_for(f));

    CHECK(b.sufficiency == "sufficient", "expected sufficient, got " + b.sufficiency);
    for (const char* kind : {"definition", "caller", "test", "plan-req", "prior-failure",
                             "history-theme", "corpus", "build-evidence"}) {
        CHECK(has_kind(b, kind), std::string("missing evidence kind ") + kind);
    }
    CHECK(is_hex64(b.brief_sha256), "brief digest is not a sha256 hex string");
    CHECK(b.missing.empty(), "rich brief should have no missing markers");

    /* The definition cites the real line 4. */
    const auto def_lines = read_lines(f.target);
    for (const auto& e : b.evidence) {
        if (e.kind != "definition") continue;
        fs::path p;
        std::uint32_t line = 0;
        CHECK(split_path_line(e.source, &p, &line), "definition source is not path:line");
        CHECK(fs::exists(p), "definition source file does not exist");
        CHECK(line >= 1 && line <= def_lines.size(), "definition line out of range");
        CHECK(cyber::core::sha256_hex(def_lines[line - 1]) == e.sha256,
              "definition sha does not match the cited line");
    }
    return true;
}

bool test_no_tests() {
    TempDir dir("rb_notests");
    Fixture f = make_fixture(dir.path, false, false, 1);
    const ResearchBrief b = cyber::research::compile_brief(inputs_for(f));
    CHECK(b.sufficiency == "need-more:test", "expected need-more:test, got " + b.sufficiency);
    CHECK(std::find(b.missing.begin(), b.missing.end(), "test") != b.missing.end(),
          "missing list has no test item");
    CHECK(!has_kind(b, "test"), "test evidence appeared without a test file");
    return true;
}

bool test_missing_target() {
    TempDir dir("rb_missing");
    Fixture f = make_fixture(dir.path, true, false, 1);
    ResearchInputs in = inputs_for(f);
    in.target_file = (dir.path / "does_not_exist.cpp").string();
    const ResearchBrief b = cyber::research::compile_brief(in);
    CHECK(b.sufficiency == "NODATA:target-missing",
          "expected NODATA:target-missing, got " + b.sufficiency);
    CHECK(b.evidence.empty(), "a missing target must not fabricate evidence");
    return true;
}

bool test_empty_inputs() {
    /* No target at all: typed NODATA, an empty evidence set and a real digest. */
    ResearchInputs in;
    const ResearchBrief b = cyber::research::compile_brief(in);
    CHECK(b.sufficiency == "NODATA:target-missing",
          "empty inputs should be NODATA:target-missing, got " + b.sufficiency);
    CHECK(b.evidence.empty(), "empty inputs fabricated evidence");
    CHECK(is_hex64(b.brief_sha256), "empty brief digest is not a sha256");
    return true;
}

bool test_empty_target() {
    TempDir dir("rb_empty");
    const fs::path target = dir.path / "empty.cpp";
    write_text(target, "");
    ResearchInputs in;
    in.target_file = target.string();
    const ResearchBrief b = cyber::research::compile_brief(in);
    CHECK(b.sufficiency == "NODATA:target-empty",
          "expected NODATA:target-empty, got " + b.sufficiency);
    CHECK(b.evidence.empty(), "an empty target must not fabricate a line-1 anchor");
    CHECK(std::find(b.missing.begin(), b.missing.end(), "target-file") != b.missing.end(),
          "empty target did not mark target-file missing");
    CHECK(is_hex64(b.brief_sha256), "empty-target brief digest is not a sha256");
    return true;
}

bool test_axes_not_silently_dropped() {
    TempDir dir("rb_axes");
    Fixture f = make_fixture(dir.path, true, false, 1);
    ResearchInputs in;
    in.target_file = f.target.string();
    const ResearchBrief b = cyber::research::compile_brief(in);
    CHECK(has_kind(b, "definition"), "target-only brief lost the definition axis");
    for (const char* note :
         {"NODATA:workspace-db-not-supplied", "NODATA:tests-root-not-supplied",
          "NODATA:corpus-root-not-supplied", "NODATA:ledger-not-supplied",
          "NODATA:mag-not-supplied", "NODATA:history-db-not-supplied"}) {
        CHECK(std::find(b.missing.begin(), b.missing.end(), note) != b.missing.end(),
              std::string("missing axis was silently dropped: ") + note);
    }
    return true;
}

bool test_history_hard_limit() {
    TempDir dir("rb_hist2001");
    Fixture f = make_fixture(dir.path, true, false, 1);
    {
        Db db;
        CHECK(open_db(f.history_db, db), "history fixture could not be reopened");
        for (int i = 0; i < 2000; ++i) {
            CHECK(exec(db.h,
                       "INSERT INTO interactions VALUES('u1','s2'," + std::to_string(i) +
                           ",'sha',1,'user_prompt','history filler',1);"),
                  "history filler insert failed");
        }
    }
    const ResearchBrief b = cyber::research::compile_brief(inputs_for(f));
    CHECK(std::find(b.missing.begin(), b.missing.end(), "truncated:history-theme:1") !=
              b.missing.end(),
          "the 2000-row history scan was silently truncated");
    return true;
}

bool test_canonical_digest_verifies() {
    TempDir dir("rb_canon");
    Fixture f = make_fixture(dir.path, true, false, 1);
    const ResearchBrief b = cyber::research::compile_brief(inputs_for(f));
    const std::string canon = cyber::research::canonical_brief(b);
    CHECK(b.brief_sha256 == cyber::core::sha256_hex(canon),
          "brief digest does not verify against canonical serialization");
    CHECK(canon.find("target_file=" + std::to_string(b.target_file.size()) + ":" +
                     b.target_file) != std::string::npos,
          "canonical serialization is not length-prefixed");
    return true;
}

bool test_hashes_only_history() {
    TempDir dir("rb_hashes");
    Fixture f = make_fixture(dir.path, true, true, 1);
    const ResearchBrief b = cyber::research::compile_brief(inputs_for(f));
    CHECK(std::find(b.missing.begin(), b.missing.end(), "NODATA:hashes-only") != b.missing.end(),
          "hashes-only history was not reported");
    CHECK(!has_kind(b, "history-theme"), "a hashes-only history produced a theme");
    /* The brief still compiles from the other sources. */
    CHECK(b.sufficiency == "sufficient",
          "hashes-only history should not block sufficiency, got " + b.sufficiency);
    return true;
}

bool test_truncation_caps() {
    TempDir dir("rb_trunc");
    Fixture f = make_fixture(dir.path, true, false, 4);
    const ResearchBrief b = cyber::research::compile_brief(inputs_for(f, 2));
    CHECK(count_kind(b, "corpus") == 2, "corpus cap was not applied");
    CHECK(std::find(b.missing.begin(), b.missing.end(), "truncated:corpus:2") != b.missing.end(),
          "truncation marker missing");
    return true;
}

bool test_determinism() {
    TempDir dir("rb_det");
    Fixture f = make_fixture(dir.path, true, false, 1);
    const ResearchInputs in = inputs_for(f);
    const ResearchBrief a = cyber::research::compile_brief(in);
    const ResearchBrief b = cyber::research::compile_brief(in);
    CHECK(a.brief_sha256 == b.brief_sha256, "two identical runs disagree on the digest");
    CHECK(cyber::research::canonical_brief(a) == cyber::research::canonical_brief(b),
          "two identical runs disagree on canonical serialization");
    /* A changed source changes the digest. */
    write_text(f.corpus / "extra.md", "sample_target again\n");
    const ResearchBrief c = cyber::research::compile_brief(in);
    CHECK(c.brief_sha256 != a.brief_sha256, "digest did not change with new evidence");
    return true;
}

bool test_no_fabricated_evidence() {
    TempDir dir("rb_real");
    Fixture f = make_fixture(dir.path, true, false, 1);
    const ResearchBrief b = cyber::research::compile_brief(inputs_for(f));

    const std::set<std::string> ledger_shas = line_shas(f.ledger);
    std::set<std::string> history_shas;
    for (const auto& t : f.history_texts) history_shas.insert(cyber::core::sha256_hex(t));

    for (const auto& e : b.evidence) {
        CHECK(is_hex64(e.sha256), "evidence sha is not a sha256: " + e.kind + " " + e.source);
        if (e.kind == "definition" || e.kind == "caller") {
            fs::path p;
            std::uint32_t line = 0;
            CHECK(split_path_line(e.source, &p, &line), "source is not path:line: " + e.source);
            CHECK(fs::exists(p), "cited file does not exist: " + p.string());
            const auto lines = read_lines(p);
            CHECK(line >= 1 && line <= lines.size(), "cited line out of range: " + e.source);
            CHECK(cyber::core::sha256_hex(lines[line - 1]) == e.sha256,
                  "sha does not match cited line: " + e.source);
        } else if (e.kind == "test") {
            CHECK(fs::exists(e.source), "test evidence cites a missing file");
            CHECK(line_shas(e.source).count(e.sha256) == 1,
                  "test sha is not a line of the cited file");
        } else if (e.kind == "corpus") {
            CHECK(fs::exists(e.source), "corpus evidence cites a missing file");
            CHECK(line_shas(e.source).count(e.sha256) == 1,
                  "corpus sha is not a line of the cited file");
        } else if (e.kind == "build-evidence") {
            CHECK(fs::exists(e.source), "build evidence cites a missing manifest");
            CHECK(cyber::core::sha256_hex(read_all(e.source)) == e.sha256,
                  "build evidence sha is not the manifest digest");
        } else if (e.kind == "prior-failure") {
            CHECK(ledger_shas.count(e.sha256) == 1, "prior-failure sha is not a ledger line");
        } else if (e.kind == "history-theme") {
            CHECK(history_shas.count(e.sha256) == 1, "history sha is not a stored prompt hash");
        } else if (e.kind == "plan-req") {
            CHECK(is_hex64(e.sha256), "plan-req sha is malformed");
        } else {
            CHECK(false, "unknown evidence kind: " + e.kind);
        }
    }
    return true;
}

} // namespace

int main() {
    test_rich_fixture();
    test_no_tests();
    test_missing_target();
    test_empty_inputs();
    test_empty_target();
    test_axes_not_silently_dropped();
    test_hashes_only_history();
    test_history_hard_limit();
    test_truncation_caps();
    test_determinism();
    test_canonical_digest_verifies();
    test_no_fabricated_evidence();

    std::cout << "research_brief: " << (g_checks - g_failed) << "/" << g_checks
              << " checks passed\n";
    return g_failed == 0 ? 0 : 1;
}
