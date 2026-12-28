#include "cyber/prompt_ideation.hpp"

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

#include <unistd.h>

namespace fs = std::filesystem;
using cyber::ideate::Domain;
using cyber::ideate::IdeationCandidate;
using cyber::ideate::PromptRecord;

namespace {

test_support::ScratchRoot g_scratch;

int g_checks = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        ++g_checks;                                                                   \
        if (!(cond)) {                                                                \
            ++g_failed;                                                               \
            std::fprintf(stderr, "[FAIL] %s:%d - %s\n", __func__, __LINE__,           \
                         std::string(msg).c_str());                                   \
            return false;                                                             \
        }                                                                             \
    } while (0)

PromptRecord rec(const std::string& project, const std::string& text, uint64_t ts,
                 const std::string& project_path = {}) {
    PromptRecord r;
    r.user_id = "u1";
    r.project = project;
    r.session = "s-" + project;
    r.project_path = project_path.empty()
                         ? (std::filesystem::current_path() / project).string()
                         : project_path;
    r.text = text;
    r.ts_ns = ts;
    r.sha256 = cyber::core::sha256_hex(text);
    return r;
}

cyber::ideate::ScopePolicy harness_scope() {
    cyber::ideate::ScopePolicy scope;
    scope.harness_root = std::filesystem::current_path().string();
    scope.harness_project_id = "cyber-harness";
    return scope;
}

/* ---------------------------------------------------------------------------
 * SQLite fixture helpers
 * ------------------------------------------------------------------------- */

struct TempDir {
    fs::path path;
    explicit TempDir(const std::string& tag) {
        static int counter = 0;
        std::error_code ec;
        const fs::path base = g_scratch.path();
        fs::create_directories(base, ec);
        path = base / (tag + "_" + std::to_string(::getpid()) + "_" +
                       std::to_string(counter++));
        fs::remove_all(path, ec);
        fs::create_directories(path, ec);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
};

struct Db {
    sqlite3* h = nullptr;
    Db() = default;
    ~Db() {
        if (h != nullptr) cyber::sqlite::Api::get().close_v2(h);
    }
    Db(const Db&) = delete;
    Db& operator=(const Db&) = delete;
};

bool insert_row_ex(sqlite3* db, const std::string& project, const std::string& text,
                   bool has_text, int seq, const std::string& kind, int64_t ts_ns) {
    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* st = nullptr;
    const char* sql =
        "INSERT INTO interactions(user_id, session_id, seq, text_sha256, project_id, "
        "project_path, parent_session_id, ts_ns, kind, chars, has_text, text) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)";
    if (api.prepare_v2(db, sql, -1, &st, nullptr) != SQLITE_OK) return false;

    const std::string sha = cyber::core::sha256_hex(text);
    bool ok = true;
    ok = ok && api.bind_text(st, 1, "u1", -1, CYBER_SQLITE_TRANSIENT) == SQLITE_OK;
    ok = ok && api.bind_text(st, 2, "s1", -1, CYBER_SQLITE_TRANSIENT) == SQLITE_OK;
    ok = ok && api.bind_int(st, 3, seq) == SQLITE_OK;
    ok = ok && api.bind_text(st, 4, sha.c_str(), -1, CYBER_SQLITE_TRANSIENT) == SQLITE_OK;
    ok = ok && api.bind_text(st, 5, project.c_str(), -1, CYBER_SQLITE_TRANSIENT) == SQLITE_OK;
    ok = ok && api.bind_text(st, 6, "/repo", -1, CYBER_SQLITE_TRANSIENT) == SQLITE_OK;
    ok = ok && api.bind_text(st, 7, "", -1, CYBER_SQLITE_TRANSIENT) == SQLITE_OK;
    ok = ok && api.bind_int64(st, 8, ts_ns) == SQLITE_OK;
    ok = ok && api.bind_text(st, 9, kind.c_str(), -1, CYBER_SQLITE_TRANSIENT) == SQLITE_OK;
    ok = ok && api.bind_int(st, 10, static_cast<int>(text.size())) == SQLITE_OK;
    ok = ok && api.bind_int(st, 11, has_text ? 1 : 0) == SQLITE_OK;
    ok = ok && api.bind_text(st, 12, text.c_str(), static_cast<int>(text.size()),
                             CYBER_SQLITE_TRANSIENT) == SQLITE_OK;
    if (ok) ok = api.step(st) == SQLITE_DONE;
    api.finalize(st);
    return ok;
}

struct RowSpec {
    bool        has_text = true;
    std::string text;
    std::string kind = "user_prompt";
    int64_t     ts_ns = 0;
};

bool make_db_rows(const fs::path& p, const std::vector<RowSpec>& rows) {
    Db db;
    const auto& api = cyber::sqlite::Api::get();
    if (api.open_v2(p.string().c_str(), &db.h,
                    SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK ||
        db.h == nullptr) {
        return false;
    }
    const char* schema =
        "CREATE TABLE interactions("
        " user_id TEXT NOT NULL, session_id TEXT NOT NULL, seq INTEGER NOT NULL,"
        " text_sha256 TEXT NOT NULL, project_id TEXT NOT NULL,"
        " project_path TEXT NOT NULL, parent_session_id TEXT NOT NULL,"
        " ts_ns INTEGER NOT NULL, kind TEXT NOT NULL, chars INTEGER NOT NULL,"
        " has_text INTEGER NOT NULL, text TEXT NOT NULL,"
        " PRIMARY KEY(user_id, session_id, seq, text_sha256));";
    char* err = nullptr;
    if (api.exec(db.h, schema, nullptr, nullptr, &err) != SQLITE_OK) {
        if (err != nullptr) api.free(err);
        return false;
    }
    int seq = 1;
    for (const RowSpec& row : rows) {
        if (!insert_row_ex(db.h, "proj", row.text, row.has_text, seq, row.kind, row.ts_ns)) {
            return false;
        }
        ++seq;
    }
    return true;
}

bool make_db(const fs::path& p, const std::vector<std::pair<bool, std::string>>& rows) {
    std::vector<RowSpec> specs;
    specs.reserve(rows.size());
    int seq = 1;
    for (const auto& [has_text, text] : rows) {
        specs.push_back({has_text, text, "user_prompt", static_cast<int64_t>(seq) * 1000});
        ++seq;
    }
    return make_db_rows(p, specs);
}

/* ---------------------------------------------------------------------------
 * Tests
 * ------------------------------------------------------------------------- */

bool test_classification_table() {
    struct Row {
        const char* text;
        Domain      expected;
    };
    const Row rows[] = {
        {"Implement the AVX2 SIMD compiler kernel and link the C++ library.",
         Domain::Technology},
        {"Prove the theorem with a topological braid invariant and a matrix eigenvalue bound.",
         Domain::Math},
        {"Measure the quantum plasma field energy and entropy of the time crystal.",
         Domain::Physics},
        {"Wire the control plane pipeline scheduler receipt ledger and the database WAL.",
         Domain::Systems},
        {"The agent prompt context session and the model reasoning token budget.", Domain::Meta},
        {"Zorblax quux frobnicate.", Domain::Unknown},
    };

    std::printf("%-12s %-12s %-8s %s\n", "expected", "actual", "conf", "evidence");
    for (const Row& row : rows) {
        const auto cls = cyber::ideate::classify_domain(row.text);
        std::string evidence;
        for (const std::string& e : cls.evidence_terms) {
            if (!evidence.empty()) evidence += ",";
            evidence += e;
        }
        std::printf("%-12s %-12s %-8.3f %s\n", cyber::ideate::domain_name(row.expected),
                    cyber::ideate::domain_name(cls.domain), cls.confidence, evidence.c_str());
        CHECK(cls.domain == row.expected, std::string("classification mismatch: ") + row.text);
    }
    return true;
}

bool test_clause_dedupe() {
    const auto clauses = cyber::ideate::decompose_clauses(
        "Build the parser. Build the parser! build the parser; Test it.");
    CHECK(clauses.size() == 2, "duplicate clauses were not collapsed");
    CHECK(clauses[0].normalized == "build parser", "first clause normalized wrong");
    CHECK(std::find(clauses[0].directives.begin(), clauses[0].directives.end(), "build") !=
              clauses[0].directives.end(),
          "build directive missing");
    CHECK(std::find(clauses[0].objects.begin(), clauses[0].objects.end(), "parser") !=
              clauses[0].objects.end(),
          "parser object missing");
    CHECK(clauses[1].normalized == "test", "second clause normalized wrong");

    /* A dot inside a path is not a sentence boundary. */
    const auto paths = cyber::ideate::decompose_clauses("Fix src/foo.cpp. Then test.");
    CHECK(paths.size() == 2, "path dot split a clause");
    CHECK(paths[0].raw.find("src/foo.cpp") != std::string::npos, "path was mangled");

    const auto constrained = cyber::ideate::decompose_clauses(
        "Ensure the receipt is bounded and deterministic with avx2 parity.");
    CHECK(constrained.size() == 1, "constraint clause split unexpectedly");
    const auto has = [&](const char* c) {
        return std::find(constrained[0].constraints.begin(), constrained[0].constraints.end(),
                         c) != constrained[0].constraints.end();
    };
    CHECK(has("receipt"), "receipt constraint missing");
    CHECK(has("bounded"), "bounded constraint missing");
    CHECK(has("deterministic"), "deterministic constraint missing");
    CHECK(has("avx2"), "avx2 constraint missing");
    return true;
}

std::vector<PromptRecord> ranking_fixture() {
    return {
        rec("proj-a",
            "Build a bounded prompt ideation engine in src/control/prompt_ideation.cpp with "
            "AVX2 scalar parity.",
            1000),
        rec("proj-a", "Prove the tesseract braid invariant.", 2000),
        rec("proj-b", "Prove the tesseract braid invariant!", 4000),
        rec("proj-c", "prove the tesseract braid invariant", 5000),
        rec("proj-c", "Measure the quantum time crystal with a matched control.", 3000),
        rec("proj-c", "Zorblax quux frobnicate.", 6000),
    };
}

bool test_ranking_deterministic() {
    const std::vector<std::string> planes = {"L2", "L4", "L5", "L6"};
    const auto prompts = ranking_fixture();

    const auto a = cyber::ideate::decompose_prompts(prompts, planes, harness_scope());
    const auto b = cyber::ideate::decompose_prompts(prompts, planes, harness_scope());
    CHECK(a.size() == b.size(), "run sizes differ");
    for (std::size_t i = 0; i < a.size(); ++i) {
        CHECK(cyber::ideate::to_canonical_json(a[i]) == cyber::ideate::to_canonical_json(b[i]),
              "two runs differ");
    }
    CHECK(cyber::ideate::batch_digest(a) == cyber::ideate::batch_digest(b),
          "batch digests differ");

    auto reversed = prompts;
    std::reverse(reversed.begin(), reversed.end());
    const auto c = cyber::ideate::decompose_prompts(reversed, planes, harness_scope());
    CHECK(cyber::ideate::batch_digest(a) == cyber::ideate::batch_digest(c),
          "input order changed the batch digest");

    const IdeationCandidate* braid = nullptr;
    for (const auto& cand : a) {
        if (cand.title == "prove tesseract braid invariant") braid = &cand;
    }
    CHECK(braid != nullptr, "braid candidate missing");
    CHECK(braid->occurrences == 3, "braid occurrences should be 3");
    CHECK(braid->example_shas.size() == 3, "braid should have 3 example shas");
    CHECK(braid->domain_name == "Math", "braid should be Math");
    return true;
}

bool test_unknown_domain() {
    const auto cands = cyber::ideate::decompose_prompts(
        {rec("p", "Zorblax quux frobnicate.", 1)}, {"L2"}, harness_scope());
    CHECK(cands.size() == 1, "expected one candidate");
    CHECK(cands[0].domain_name == "Unknown", "unknown text was forced into a domain");
    CHECK(cands[0].target_files_guess.empty(), "unknown text fabricated a target file");
    CHECK(cands[0].proposed_plane.empty(), "unknown text fabricated a plane");
    CHECK(cands[0].verdict.rfind("NODATA:", 0) == 0, "unknown text should be a NODATA verdict");
    return true;
}

bool test_load_prompt_text() {
    TempDir dir("prompt_ideation_db");

    /* Text records load. */
    const fs::path text_db = dir.path / "text.db";
    CHECK(make_db(text_db, {{true, "Build the parser."}, {true, "Prove the lemma."}}),
          "could not build text fixture db");
    std::vector<PromptRecord> out;
    std::string nodata;
    CHECK(cyber::ideate::load_prompt_text(text_db.string(), &out, &nodata),
          "text db did not load");
    CHECK(out.size() == 2, "wrong number of prompt records");
    CHECK(nodata.empty(), "text db should not report NODATA");
    CHECK(out[0].sha256 == cyber::core::sha256_hex(out[0].text),
          "stored sha does not match text");

    /* Hashes-only records are typed NODATA, never guessed. */
    const fs::path hashes_db = dir.path / "hashes.db";
    CHECK(make_db(hashes_db, {{false, ""}, {false, ""}}), "could not build hashes fixture db");
    out.clear();
    nodata.clear();
    CHECK(!cyber::ideate::load_prompt_text(hashes_db.string(), &out, &nodata),
          "hashes-only db must not load");
    CHECK(nodata == "NODATA:hashes-only", "hashes-only reason wrong");
    CHECK(out.empty(), "hashes-only db produced records");

    /* A missing database is NODATA, not empty-but-ok. */
    nodata.clear();
    CHECK(!cyber::ideate::load_prompt_text((dir.path / "missing.db").string(), &out, &nodata),
          "missing db must not load");
    CHECK(nodata == "NODATA:history-db-missing", "missing db reason wrong");
    return true;
}

/* load_prompt_text's contract is USER-PROMPT records. The ledger also stores
 * assistant_final and tool_call rows with text, so a has_text-only filter would
 * feed non-prompts into ideation. */
bool test_load_prompt_text_user_prompts_only() {
    TempDir dir("prompt_ideation_kinds");
    const fs::path db = dir.path / "kinds.db";
    CHECK(make_db_rows(db, {{true, "Build the parser.", "user_prompt", 1000},
                            {true, "I built the parser.", "assistant_final", 2000},
                            {true, "tool output text", "tool_call", 3000}}),
          "could not build kinds fixture db");
    std::vector<PromptRecord> out;
    std::string nodata;
    CHECK(cyber::ideate::load_prompt_text(db.string(), &out, &nodata),
          "user-prompt text did not load");
    CHECK(out.size() == 1, "non-prompt interactions were loaded as prompts");
    CHECK(out[0].text == "Build the parser.", "the wrong record was loaded");
    CHECK(nodata.empty(), "unexpected NODATA for a text-bearing user prompt");
    return true;
}

/* A ledger with text but no user prompt is a typed absence, not hashes-only
 * and not an empty-but-ok success. */
bool test_load_prompt_text_nonprompt_only_is_typed() {
    TempDir dir("prompt_ideation_kinds_absent");
    const fs::path db = dir.path / "kinds.db";
    CHECK(make_db_rows(db, {{true, "assistant text", "assistant_final", 1000}}),
          "could not build assistant-only fixture db");
    std::vector<PromptRecord> out;
    std::string nodata;
    CHECK(!cyber::ideate::load_prompt_text(db.string(), &out, &nodata),
          "assistant-only db must not load as prompt text");
    CHECK(nodata == "NODATA:no-user-prompts", "assistant-only reason wrong");
    CHECK(out.empty(), "assistant-only db produced prompt records");
    return true;
}

/* ts_ns is a signed SQLite INTEGER stored in uint64_t: a negative epoch must
 * not wrap into a huge future timestamp that dominates recency decay. */
bool test_negative_timestamp_does_not_wrap() {
    TempDir dir("prompt_ideation_ts");
    const fs::path db = dir.path / "ts.db";
    CHECK(make_db_rows(db, {{true, "Build the parser.", "user_prompt", -5}}),
          "could not build negative-ts fixture db");
    std::vector<PromptRecord> out;
    std::string nodata;
    CHECK(cyber::ideate::load_prompt_text(db.string(), &out, &nodata), "db did not load");
    CHECK(out.size() == 1, "wrong number of records");
    CHECK(out[0].ts_ns == 0, "negative ts_ns wrapped into a huge unsigned value");
    return true;
}

/* max_candidates is a real, dynamic bound: 0 is unbounded, a positive value
 * keeps the ranked prefix, and the default is 16. */
bool test_candidate_budget_is_dynamic() {
    const std::vector<std::string> planes = {"L2", "L4", "L5", "L6"};
    std::vector<PromptRecord> prompts;
    for (int i = 0; i < 20; ++i) {
        prompts.push_back(rec("proj-" + std::to_string(i),
                              "Build the parser number " + std::to_string(i) +
                                  " in src/control/f" + std::to_string(i) + ".cpp.",
                              1000 + static_cast<uint64_t>(i)));
    }
    const auto full = cyber::ideate::decompose_prompts(prompts, planes, harness_scope(), 0);
    const auto five = cyber::ideate::decompose_prompts(prompts, planes, harness_scope(), 5);
    const auto dflt = cyber::ideate::decompose_prompts(prompts, planes, harness_scope());
    CHECK(full.size() == 20, "unbounded run truncated candidates");
    CHECK(five.size() == 5, "explicit candidate budget not honoured");
    CHECK(dflt.size() == 16, "default candidate budget not honoured");
    for (std::size_t i = 0; i < five.size(); ++i) {
        CHECK(five[i].id == full[i].id, "budget did not keep the ranked prefix");
    }
    return true;
}

/* Missing inputs are typed, and an empty/blank prompt is never forced into a
 * domain or given a fabricated candidate. */
bool test_typed_absence() {
    std::vector<PromptRecord> out;
    std::string nodata;
    CHECK(!cyber::ideate::load_prompt_text("", &out, &nodata), "empty db path must not load");
    CHECK(nodata == "NODATA:history-db-unset", "empty db path reason wrong");

    for (const char* blank : {"", "   \n\t "}) {
        const auto cls = cyber::ideate::classify_domain(blank);
        CHECK(cls.domain == Domain::Unknown, "blank text was forced into a domain");
        CHECK(cls.confidence == 0.0, "blank text has non-zero confidence");
        CHECK(cls.scores.empty(), "blank text has domain scores");
        CHECK(cls.evidence_terms.empty(), "blank text has evidence");
    }

    CHECK(cyber::ideate::decompose_prompts({}, {"L2"}, harness_scope()).empty(),
          "an empty prompt corpus fabricated candidates");
    return true;
}

bool test_canonical_json() {
    const auto cands = cyber::ideate::decompose_prompts(
        ranking_fixture(), {"L2", "L4", "L5", "L6"}, harness_scope());
    CHECK(!cands.empty(), "no candidates");
    const std::string a = cyber::ideate::to_canonical_json(cands[0]);
    const std::string b = cyber::ideate::to_canonical_json(cands[0]);
    CHECK(a == b, "canonical JSON is not stable");
    CHECK(a.front() == '{' && a.back() == '}', "canonical JSON is not an object");
    CHECK(a.find("\"id\":\"idc-") != std::string::npos, "id key missing or unsorted");
    CHECK(a.find("\"frontier_score\":") != std::string::npos, "frontier score missing");
    CHECK(a.find("\"source_scope\":") != std::string::npos, "source scope missing");
    const std::string digest = cyber::ideate::batch_digest(cands);
    CHECK(digest.size() == 64, "batch digest is not a sha256 hex");
    return true;
}

bool test_overdelivery() {
    const auto cands = cyber::ideate::decompose_prompts(
        ranking_fixture(), {"L2", "L4", "L5", "L6"}, harness_scope());
    CHECK(!cands.empty(), "no candidates");
    for (const auto& cand : cands) {
        const auto extras = cyber::ideate::overdeliver(cand);
        CHECK(!extras.empty(), "candidate produced no overdelivery");
        CHECK(extras.size() <= 4, "overdelivery exceeded the bound");
        for (const auto& o : extras) {
            CHECK(!o.ask.empty(), "overdelivery ask empty");
            CHECK(!o.beyond_ask.empty(), "overdelivery beyond_ask empty");
            CHECK(!o.proposed_test.empty(), "overdelivery has no falsifiable test");
            CHECK(o.justification.find("not implemented") != std::string::npos,
                  "overdelivery claimed the work was done");
        }
    }
    return true;
}

bool test_scope_policy() {
    const auto scope = harness_scope();
    const std::vector<std::string> planes = {"L2", "L4", "L5", "L6"};
    std::vector<PromptRecord> prompts = {
        rec("proj-local", "Build the parser in src/control/x.cpp with AVX2 parity.", 1000),
        rec("foreign-proj", "Build a bounded scheduler technique.", 2000, "/home/other/foreign"),
        rec("proj-local",
            "Build the parser in /home/other/repo/src/evil.cpp with AVX2 parity.", 3000),
        rec("foreign-proj",
            "Adopt the scheduler technique from /home/other/secret/x.cpp.", 4000,
            "/home/other/foreign"),
    };
    cyber::ideate::assign_origin_scopes(prompts, scope);
    CHECK(prompts[0].origin_scope == "local", "local prompt misclassified");
    CHECK(prompts[1].origin_scope == "foreign", "foreign prompt misclassified");
    CHECK(prompts[2].origin_scope == "local", "local prompt with a foreign target misclassified");

    const auto cands = cyber::ideate::decompose_prompts(prompts, planes, scope);
    CHECK(!cands.empty(), "no scoped candidates");

    bool saw_local = false;
    bool saw_theme = false;
    bool saw_out = false;
    std::printf("%-22s %-30s %-8s %s\n", "source_scope", "target", "in_scope", "verdict");
    for (const auto& cand : cands) {
        const bool scoped = cyber::ideate::in_scope(scope, cand);
        std::printf("%-22s %-30s %-8s %s\n", cand.source_scope.c_str(),
                    cand.target_files_guess.empty() ? "-" : cand.target_files_guess[0].c_str(),
                    scoped ? "yes" : "no", cand.verdict.c_str());
        if (cand.source_scope == "local" && !cand.target_files_guess.empty() &&
            cand.verdict == "CANDIDATE") {
            saw_local = true;
        }
        if (cand.source_scope == "external-capability" && cand.target_files_guess.empty() &&
            cand.verdict == "NODATA:target-unresolved" && scoped) {
            saw_theme = true;
        }
        if (cand.verdict.rfind("NODATA:out-of-scope-project:", 0) == 0) {
            saw_out = true;
            CHECK(!scoped, "out-of-scope candidate reported as in scope");
        }
        if (cand.source_scope == "external-capability") {
            for (const std::string& target : cand.target_files_guess) {
                CHECK(target.find("/home/other") == std::string::npos,
                      "foreign path survived into a target");
            }
        }
    }
    CHECK(saw_local, "harness-local prompt did not produce a normal candidate");
    CHECK(saw_theme, "foreign prompt did not produce an in-scope theme-only candidate");
    CHECK(saw_out, "out-of-scope target was not rejected");
    return true;
}

bool test_assumption_challenges() {
    const auto cands = cyber::ideate::decompose_prompts(
        ranking_fixture(), {"L2", "L4", "L5", "L6"}, harness_scope());
    CHECK(!cands.empty(), "no candidates");
    int printed = 0;
    for (const auto& cand : cands) {
        const auto challenges = cyber::ideate::challenge_assumptions(cand);
        CHECK(!challenges.empty(), "candidate has no assumption challenge");
        bool operator_attack = false;
        for (const auto& a : challenges) {
            CHECK(!a.assumption.empty() && !a.why_it_may_be_wrong.empty() &&
                      !a.breaking_experiment.empty() && !a.recommendation.empty(),
                  "challenge field empty");
            if (a.assumption.find("operator") != std::string::npos) operator_attack = true;
            if (printed < 3) {
                std::printf("challenge[%s]: %s | experiment: %s\n", cand.title.c_str(),
                            a.assumption.c_str(), a.breaking_experiment.c_str());
                ++printed;
            }
        }
        CHECK(operator_attack, "no challenge attacks the operator's ask");
        CHECK(cand.frontier_score > 0.0, "frontier score not set");
    }
    return true;
}

bool test_latent_intents() {
    using cyber::ideate::IntentConfig;
    using cyber::ideate::IntentReport;
    using cyber::ideate::LatentIntent;
    using cyber::ideate::infer_latent_intents;

    const std::vector<std::string> corpus = {
        "Ensure the parser is deterministic.",
        "Make the output deterministic and reproducible.",
        "Ensure the scheduler is deterministic.",
        "not just a parser but a proof",
        "not just tests but proof",
        "clean room the fortress once",
    };

    const IntentReport report = infer_latent_intents(corpus);

    const auto find_theme = [&](const std::string& needle) -> const LatentIntent* {
        for (const LatentIntent& in : report.intents) {
            if (in.theme.find(needle) != std::string::npos) return &in;
        }
        return nullptr;
    };

    const LatentIntent* det = find_theme("determin");
    CHECK(det != nullptr, "determinism intent missing");
    CHECK(det->occurrences >= 2, "determinism intent should repeat");
    CHECK(det->confidence > 0.0, "determinism confidence is zero");
    CHECK(!det->target_modules.empty(), "determinism has no target module");
    CHECK(det->target_modules[0] == "src/core", "determinism routed to the wrong module");

    const LatentIntent* proof = find_theme("proof");
    CHECK(proof != nullptr, "contrast intent (B) missing");
    CHECK(proof->inferred_need.find("proof") != std::string::npos, "contrast need lost B");
    CHECK(proof->occurrences >= 2, "paraphrased contrast did not dedupe");

    /* A one-off signal is dropped with a count, never emitted. */
    CHECK(find_theme("isolat") == nullptr, "one-off intent was emitted");
    const auto dropped = report.dropped.find("isolation");
    CHECK(dropped != report.dropped.end(), "one-off theme not counted in dropped");
    CHECK(dropped->second == 1, "one-off dropped count wrong");

    /* Every evidence quote is a real substring of an input, bounded. */
    for (const LatentIntent& in : report.intents) {
        CHECK(!in.evidence_quote.empty(), "intent without evidence");
        CHECK(in.evidence_quote.size() <= 160, "evidence quote too long");
        bool real = false;
        for (const std::string& prompt : corpus) {
            if (prompt.find(in.evidence_quote) != std::string::npos) real = true;
        }
        CHECK(real, "evidence quote is not a substring of any input");
        CHECK(in.occurrences >= 2, "intent below the occurrence floor");
    }

    /* Same input -> byte-identical report. */
    const IntentReport again = infer_latent_intents(corpus);
    CHECK(report.sha256 == again.sha256, "report sha is not deterministic");
    CHECK(report.sha256.size() == 64, "report sha is not a sha256 hex");

    /* Empty corpus is typed NODATA. */
    const IntentReport empty = infer_latent_intents({});
    CHECK(empty.intents.empty(), "empty corpus produced intents");
    CHECK(!empty.nodata.empty() && empty.nodata[0] == "NODATA:no-prompts",
          "empty corpus is not NODATA:no-prompts");
    CHECK(empty.sha256.size() == 64, "empty report has no sha");

    /* min_occurrences is a real floor. */
    IntentConfig once;
    once.min_occurrences = 1;
    const IntentReport relaxed = infer_latent_intents({"clean room the fortress"}, once);
    bool saw_isolation = false;
    for (const LatentIntent& in : relaxed.intents) {
        if (in.theme == "isolation") saw_isolation = true;
    }
    CHECK(saw_isolation, "min_occurrences=1 did not admit a one-off");

    std::printf("%-24s %-4s %-10s %-32s %s\n", "theme", "occ", "confidence", "target",
                "evidence");
    for (const LatentIntent& in : report.intents) {
        std::printf("%-24s %-4zu %-10.6f %-32s %s\n", in.theme.c_str(), in.occurrences,
                    in.confidence, in.target_modules[0].c_str(), in.evidence_quote.c_str());
    }
    return true;
}

} // namespace

int main() {
    struct Test {
        const char* name;
        bool (*fn)();
    };
    const Test tests[] = {
        {"classification_table", test_classification_table},
        {"clause_dedupe", test_clause_dedupe},
        {"ranking_deterministic", test_ranking_deterministic},
        {"unknown_domain", test_unknown_domain},
        {"load_prompt_text", test_load_prompt_text},
        {"load_prompt_text_user_prompts_only", test_load_prompt_text_user_prompts_only},
        {"load_prompt_text_nonprompt_only_is_typed", test_load_prompt_text_nonprompt_only_is_typed},
        {"negative_timestamp_does_not_wrap", test_negative_timestamp_does_not_wrap},
        {"candidate_budget_is_dynamic", test_candidate_budget_is_dynamic},
        {"typed_absence", test_typed_absence},
        {"canonical_json", test_canonical_json},
        {"overdelivery", test_overdelivery},
        {"scope_policy", test_scope_policy},
        {"assumption_challenges", test_assumption_challenges},
        {"latent_intents", test_latent_intents},
    };
    for (const Test& t : tests) {
        const int before = g_failed;
        const bool ok = t.fn();
        std::printf("[%s] %s\n", (ok && g_failed == before) ? "PASS" : "FAIL", t.name);
    }
    std::printf("checks=%d failed=%d\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}
