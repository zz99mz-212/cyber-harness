// Plan 30 L7.3 (DSC-09 / REQ-30-46) acceptance cut-wire:
// SPARQL (SQL-compiled engine) vs a hand-written SQL equivalence oracle.
// Also the Plan 17 CW_A17_SPARQL_DIVERGENCE control: any divergent query is a
// typed failure, never a silently different multiset.
//
// A deterministic PCSR/HyperKG fixture (typed nodes + edges) is projected to
// RDF quads with the real exporter, then the same default-graph triple set is
// materialised into a persisted SQLite store under
// fs::temp_directory_path()/test_sparql_<pid>/.  Each query pair runs the real
// SPARQL engine (cyber::rdf::sparql_query) and a hand-written SQL statement
// over that store; the projected tuple multisets must be exactly equal.
//
// Standalone main (the Makefile TEST_BINS entry is added by the parent):
//   g++ ... -Iinclude tests/test_sparql_equivalence.cpp -L$(BUILD_DIR)
//       -lcyber_harness -lsqlite3 -Wl,-rpath,$(BUILD_DIR) -o .../test_sparql_equivalence

#include "cyber/kg.hpp"
#include "cyber/rdf.hpp"
#include "cyber/sparql.hpp"

#include <sqlite3.h>
#include <unistd.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

using cyber::kg::HyperKG;
using cyber::kg::KgNode;
using cyber::kg::RelationFamily;
using cyber::rdf::Quad;
using cyber::rdf::SparqlResult;
using cyber::rdf::SparqlSqlPlan;
using cyber::rdf::Triple;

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

/* ---- fixture vocabulary ------------------------------------------------- */

const std::string kOnto = "https://cyber.example/ontology/v1/";
const std::string kRdfNs = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
const std::string kXsdNs = "http://www.w3.org/2001/XMLSchema#";

std::string iri(std::string_view s) { return "<" + std::string(s) + ">"; }

const std::string P_TYPE      = iri(kRdfNs + "type");
const std::string P_SUBJECT   = iri(kRdfNs + "subject");
const std::string P_NAME      = iri(kOnto + "name");
const std::string P_QNAME     = iri(kOnto + "qname");
const std::string P_CONF      = iri(kOnto + "confidenceQ8");
const std::string O_NODE      = iri(kOnto + "Node");
const std::string LIT_128_UB  = "\"128\"^^" + iri(kXsdNs + "unsignedByte");

constexpr const char* kUnbound = "<unbound>";

/* Numeric value of an N-Triples literal stored in `col`: strip the leading
 * quote and take everything up to the closing quote, then cast.  This is the
 * oracle's independent reading of the stored term, not engine code. */
std::string num_expr(const std::string& col) {
    return "CAST(substr(" + col + ", 2, instr(substr(" + col + ", 2), '\"') - 1) AS INTEGER)";
}

/* ---- environment -------------------------------------------------------- */

struct Env {
    fs::path              dir;
    sqlite3*              db = nullptr;
    std::vector<Quad>     quads;
    std::vector<Triple>   distinct_triples;
};

Env g_env;

uint32_t add_node(HyperKG& kg, const std::string& cid, const std::string& kind,
                  const std::string& name, const std::string& qname, const std::string& path) {
    KgNode n;
    n.cid   = cid;
    n.kind  = kind;
    n.name  = name;
    n.qname = qname;
    n.path  = path;
    n.usr   = "usr:" + name;
    return kg.add_node(n);
}

HyperKG build_fixture_kg() {
    HyperKG kg;
    const uint32_t a = add_node(kg, "cid_alpha",   "function", "alpha",   "pkg::alpha",   "src/alpha.cpp");
    const uint32_t b = add_node(kg, "cid_beta",    "struct",   "beta",    "pkg::beta",    "src/beta.cpp");
    // c has no qname and d has no path: OPTIONAL must leave those unbound.
    const uint32_t c = add_node(kg, "cid_gamma",   "class",    "gamma",   "",             "src/gamma.cpp");
    const uint32_t d = add_node(kg, "cid_delta",   "table",    "delta",   "pkg::delta",   "");
    const uint32_t e = add_node(kg, "cid_epsilon", "property", "epsilon", "pkg::epsilon", "src/epsilon.cpp");

    kg.add_edge(a, b, RelationFamily::Structural, "depends_on", 0,   1.0f);  // conf 255
    kg.add_edge(b, c, RelationFamily::Functional, "calls",      3,   0.75f); // conf 191
    kg.add_edge(c, d, RelationFamily::Causal,     "causes",     6,   0.5f);  // conf 128
    kg.add_edge(d, e, RelationFamily::HpcControl, "steers",     129, 0.9f);  // conf 230
    kg.add_edge(a, e, RelationFamily::Taxonomic,  "is_a",       15,  0.25f); // conf 64
    return kg;
}

bool sql_exec(sqlite3* db, const std::string& sql) {
    char* err = nullptr;
    if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
        std::cerr << "[FAIL] sqlite_exec: " << (err ? err : "unknown") << " :: " << sql << "\n";
        if (err) sqlite3_free(err);
        return false;
    }
    return true;
}

bool load_fixture() {
    const HyperKG kg = build_fixture_kg();
    const cyber::rdf::IriMap iri_map;
    g_env.quads = cyber::rdf::export_quads(kg, iri_map);
    CHECK(!g_env.quads.empty(), "RDF projection must not be empty");

    // Scratch space: /tmp/opencode is the approved workspace when present;
    // never write test artifacts into the source repository.
    const fs::path scratch = fs::exists("/tmp/opencode") ? fs::path("/tmp/opencode")
                                                        : fs::temp_directory_path();
    g_env.dir = scratch / ("test_sparql_" + std::to_string(::getpid()));
    fs::create_directories(g_env.dir);

    // Persisted JSON-LD + N-Triples projections of the PCSR/MAG graph.
    {
        std::ofstream ld(g_env.dir / "projection.jsonld");
        ld << cyber::rdf::canonical_json_ld(g_env.quads);
        std::ofstream nt(g_env.dir / "projection.nt");
        nt << cyber::rdf::to_ntriples(g_env.quads);
    }

    const fs::path db_path = g_env.dir / "oracle.db";
    std::error_code ec;
    fs::remove(db_path, ec);
    (void)ec;
    if (sqlite3_open(db_path.c_str(), &g_env.db) != SQLITE_OK) {
        std::cerr << "[FAIL] cannot open oracle db " << db_path << "\n";
        return false;
    }

    // Same flat projection table the engine compiles against.
    CHECK(sql_exec(g_env.db, cyber::rdf::sparql_quad_ddl()), "quad DDL failed");

    // Same default-graph semantics as sparql_query: union of quads, one row
    // per distinct (s,p,o).
    std::set<std::tuple<std::string, std::string, std::string>> seen;
    sqlite3_stmt* ins = nullptr;
    CHECK(sqlite3_prepare_v2(g_env.db, "INSERT INTO quad(s,p,o,g) VALUES(?1,?2,?3,?4)", -1, &ins,
                            nullptr) == SQLITE_OK,
          "insert prepare failed");
    for (const auto& q : g_env.quads) {
        if (!seen.insert(std::make_tuple(q.t.s, q.t.p, q.t.o)).second) continue;
        g_env.distinct_triples.push_back(q.t);
        sqlite3_bind_text(ins, 1, q.t.s.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ins, 2, q.t.p.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ins, 3, q.t.o.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ins, 4, "urn:test:default-graph", -1, SQLITE_TRANSIENT);
        const int rc = sqlite3_step(ins);
        sqlite3_reset(ins);
        if (rc != SQLITE_DONE) {
            sqlite3_finalize(ins);
            std::cerr << "[FAIL] insert step: " << sqlite3_errmsg(g_env.db) << "\n";
            return false;
        }
    }
    sqlite3_finalize(ins);

    std::cout << "[INFO] fixture dir: " << g_env.dir.string() << "\n";
    std::cout << "[INFO] projected quads=" << g_env.quads.size()
              << " distinct triples=" << g_env.distinct_triples.size() << "\n";
    CHECK(g_env.distinct_triples.size() >= 50,
          "fixture graph must carry >= 50 triples, got " +
              std::to_string(g_env.distinct_triples.size()));
    return true;
}

/* ---- oracle / engine row extraction ------------------------------------- */

struct SqlRows {
    bool                               ok = false;
    std::vector<std::vector<std::string>> rows;
    std::string                        error;
};

SqlRows sql_query(sqlite3* db, const std::string& sql) {
    SqlRows out;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
        out.error = sqlite3_errmsg(db);
        return out;
    }
    while (true) {
        const int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            std::vector<std::string> row;
            for (int c = 0; c < sqlite3_column_count(st); ++c) {
                if (sqlite3_column_type(st, c) == SQLITE_NULL) {
                    row.emplace_back(kUnbound);
                } else {
                    const char* t =
                        reinterpret_cast<const char*>(sqlite3_column_text(st, c));
                    row.emplace_back(t ? t : "");
                }
            }
            out.rows.push_back(std::move(row));
            continue;
        }
        if (rc == SQLITE_DONE) break;
        out.error = sqlite3_errmsg(db);
        sqlite3_finalize(st);
        return out;
    }
    sqlite3_finalize(st);
    out.ok = true;
    return out;
}

std::vector<std::vector<std::string>> sparql_rows(const SparqlResult& r) {
    std::vector<std::vector<std::string>> out;
    out.reserve(r.rows.size());
    for (const auto& b : r.rows) {
        std::vector<std::string> row;
        row.reserve(r.variables.size());
        for (const auto& v : r.variables) {
            const std::string* term = b.find(v);
            row.push_back(term ? *term : std::string(kUnbound));
        }
        out.push_back(std::move(row));
    }
    return out;
}

/* ---- query pairs -------------------------------------------------------- */

struct QueryPair {
    std::string name;
    std::string sparql;
    std::string sql;
    std::size_t expected = 0;
    bool        ordered  = false;
};

std::vector<QueryPair> make_pairs() {
    // A bound subject for the "simple triple pattern with a bound subject"
    // case: the lexicographically first node declared rdf:type cyber:Node.
    std::string bound_subject;
    for (const auto& t : g_env.distinct_triples) {
        if (t.p == P_TYPE && t.o == O_NODE &&
            (bound_subject.empty() || t.s < bound_subject)) {
            bound_subject = t.s;
        }
    }
    std::size_t bound_rows = 0;
    for (const auto& t : g_env.distinct_triples) {
        if (t.s == bound_subject) ++bound_rows;
    }
    std::set<std::string> predicates;
    for (const auto& t : g_env.distinct_triples) predicates.insert(t.p);

    return {
        // 0. single triple pattern, subject bound to a constant
        {"bound_subject",
         "SELECT ?p ?o WHERE { " + bound_subject + " ?p ?o }",
         "SELECT p, o FROM quad WHERE s = '" + bound_subject + "'",
         bound_rows, false},
        // 1. single triple pattern
        {"single_triple",
         "SELECT ?s WHERE { ?s " + P_TYPE + " " + O_NODE + " }",
         "SELECT s FROM quad WHERE p = '" + P_TYPE + "' AND o = '" + O_NODE + "'",
         5, false},
        // 2. 2-hop join (edge -> subject -> node name)
        {"two_hop_join",
         "SELECT ?s ?n WHERE { ?e " + P_SUBJECT + " ?s . ?s " + P_NAME + " ?n }",
         "SELECT e.o, n.o FROM quad e JOIN quad n ON n.s = e.o "
         "WHERE e.p = '" + P_SUBJECT + "' AND n.p = '" + P_NAME + "'",
         5, false},
        // 3. FILTER numeric (confidenceQ8 > 128)
        {"filter_numeric",
         "SELECT ?e WHERE { ?e " + P_CONF + " ?c FILTER(?c > " + LIT_128_UB + ") }",
         "SELECT s FROM quad WHERE p = '" + P_CONF + "' AND " + num_expr("o") + " > 128",
         3, false},
        // 4. FILTER string
        {"filter_string",
         "SELECT ?s WHERE { ?s " + P_NAME + " ?n FILTER(?n = \"alpha\") }",
         "SELECT s FROM quad WHERE p = '" + P_NAME + "' AND o = '\"alpha\"'",
         1, false},
        // 5. OPTIONAL (left join, unbound qname preserved)
        {"optional",
         "SELECT ?s ?q WHERE { ?s " + P_TYPE + " " + O_NODE + " OPTIONAL { ?s " + P_QNAME + " ?q } }",
         "SELECT n.s, q.o FROM (SELECT DISTINCT s FROM quad WHERE p = '" + P_TYPE +
             "' AND o = '" + O_NODE + "') n LEFT JOIN (SELECT s, o FROM quad WHERE p = '" +
             P_QNAME + "') q ON q.s = n.s",
         5, false},
        // 6. DISTINCT over predicates
        {"distinct_predicates",
         "SELECT DISTINCT ?p WHERE { ?s ?p ?o }",
         "SELECT DISTINCT p FROM quad",
         predicates.size(), false},
        // 7. ORDER BY + LIMIT (ordered comparison, not just multiset)
        {"order_by_limit",
         "SELECT ?s WHERE { ?s " + P_TYPE + " " + O_NODE + " } ORDER BY ?s LIMIT 3",
         "SELECT s FROM quad WHERE p = '" + P_TYPE + "' AND o = '" + O_NODE +
             "' ORDER BY s LIMIT 3",
         3, true},
    };
}

bool check_pair(const QueryPair& qp) {
    const SparqlSqlPlan plan = cyber::rdf::compile_sparql_to_sql(qp.sparql);
    CHECK(plan.ok, "compile failed for '" + qp.name + "': " + plan.error);
    CHECK(!plan.sql.empty(), "compiled SQL must not be empty");

    const SparqlResult sr = cyber::rdf::sparql_query(g_env.quads, qp.sparql);
    CHECK(sr.ok, "SPARQL evaluation failed for '" + qp.name + "': " + sr.error);
    const auto srows = sparql_rows(sr);

    const SqlRows orows = sql_query(g_env.db, qp.sql);
    CHECK(orows.ok, "SQL oracle failed for '" + qp.name + "': " + orows.error);

    CHECK(srows.size() == qp.expected,
          "SPARQL cardinality " + std::to_string(srows.size()) + " != expected " +
              std::to_string(qp.expected) + " for '" + qp.name + "'");
    CHECK(orows.rows.size() == qp.expected,
          "SQL cardinality " + std::to_string(orows.rows.size()) + " != expected " +
              std::to_string(qp.expected) + " for '" + qp.name + "'");

    auto a = srows;
    auto b = orows.rows;
    if (!qp.ordered) {
        std::sort(a.begin(), a.end());
        std::sort(b.begin(), b.end());
    }
    CHECK(a == b, "SPARQL and SQL oracle disagree for '" + qp.name + "'");

    const auto print_rows = [](const char* who,
                               const std::vector<std::vector<std::string>>& rows) {
        std::cout << "[INFO]   " << who << " rows(" << rows.size() << "):";
        for (const auto& r : rows) {
            std::cout << " {";
            for (std::size_t i = 0; i < r.size(); ++i) {
                if (i) std::cout << ", ";
                std::cout << r[i];
            }
            std::cout << "}";
        }
        std::cout << "\n";
    };
    print_rows("sparql", a);
    print_rows("sql   ", b);

    std::cout << "[INFO] pair " << qp.name << ": sparql=" << srows.size()
              << " sql=" << orows.rows.size() << " expected=" << qp.expected
              << " ordered=" << (qp.ordered ? "yes" : "no") << "\n"
              << "[INFO]   compiled SQL: " << plan.sql << "\n";
    return true;
}

bool run_all_pairs() {
    for (const auto& qp : make_pairs()) record(qp.name.c_str(), check_pair(qp));
    return true;
}

/* ---- negative controls -------------------------------------------------- */

bool test_negative_controls() {
    // (a) Typo'd predicate: SPARQL returns nothing, SQL for the real predicate
    // returns rows - proving the comparison is sensitive, not trivially equal.
    const std::string typo = iri(kOnto + "nmae");
    const SparqlResult none = cyber::rdf::sparql_query(
        g_env.quads, "SELECT ?n WHERE { ?s " + typo + " ?n }");
    CHECK(none.ok, "a well-formed query with a typo should succeed with no rows: " + none.error);
    CHECK(none.rows.empty(), "typo'd predicate must return no rows");

    const SqlRows real = sql_query(
        g_env.db, "SELECT o FROM quad WHERE p = '" + P_NAME + "'");
    CHECK(real.ok, "SQL oracle failed: " + real.error);
    CHECK(!real.rows.empty(), "SQL for the real predicate must return rows");

    // (b) Swapping two expected tuples makes the equality check fail.
    const std::vector<QueryPair> pairs = make_pairs();
    const QueryPair& base = pairs[0]; // bound-subject pattern, >= 2 distinct tuples
    const SparqlResult sr = cyber::rdf::sparql_query(g_env.quads, base.sparql);
    CHECK(sr.ok, "base query failed: " + sr.error);
    auto rows = sparql_rows(sr);
    std::sort(rows.begin(), rows.end());
    CHECK(rows.size() >= std::size_t{2}, "need >= 2 tuples for the swap control");
    CHECK(rows[0] != rows[1], "the first two tuples must differ for the swap to be observable");

    auto swapped = rows;
    std::swap(swapped[0], swapped[1]);
    CHECK(swapped != rows, "swapping two tuples must break tuple equality");

    const SqlRows oracle = sql_query(g_env.db, base.sql);
    CHECK(oracle.ok, "oracle failed: " + oracle.error);
    auto oracle_rows = oracle.rows;
    std::sort(oracle_rows.begin(), oracle_rows.end());
    CHECK(swapped != oracle_rows, "swapped tuples must not match the SQL oracle");
    CHECK(rows == oracle_rows, "unswapped tuples must match the SQL oracle");

    // (c) A deliberately wrong SQL equivalent (the same query truncated to two
    // rows) must differ. If a wrong query also "matched", the oracle would be
    // vacuous and the equality checks above would prove nothing.
    const SqlRows wrong = sql_query(g_env.db, base.sql + " LIMIT 2");
    CHECK(wrong.ok, "wrong SQL failed: " + wrong.error);
    auto wrong_rows = wrong.rows;
    std::sort(wrong_rows.begin(), wrong_rows.end());
    CHECK(wrong_rows != oracle_rows, "a deliberately wrong SQL equivalent must differ");

    std::cout << "[INFO] negative controls: typo sparql=0 sql=" << real.rows.size()
              << "; swapped-tuple equality=false; wrong-sql equality=false\n";
    return true;
}

/* ---- unsatisfiable filter ----------------------------------------------- */

bool test_unsatisfiable_filter() {
    // A FILTER that can never be true must return 0 rows, not the unfiltered
    // pattern's rows (the classic "filter silently ignored" failure).
    const std::string q = "SELECT ?s WHERE { ?s " + P_TYPE + " " + O_NODE +
                          " FILTER(?s = <urn:cyber:does-not-exist>) }";
    const SparqlResult r = cyber::rdf::sparql_query(g_env.quads, q);
    CHECK(r.ok, "unsatisfiable filter must be well-formed: " + r.error);
    CHECK(r.rows.empty(), "unsatisfiable filter must return 0 rows, got " +
                              std::to_string(r.rows.size()));

    const SqlRows sql = sql_query(g_env.db, "SELECT s FROM quad WHERE p = '" + P_TYPE +
                                               "' AND o = '" + O_NODE +
                                               "' AND s = '<urn:cyber:does-not-exist>'");
    CHECK(sql.ok, "SQL oracle failed: " + sql.error);
    CHECK(sql.rows.empty(), "SQL oracle for the unsatisfiable filter must be empty");

    // Control: the same pattern without the filter is non-empty, so the zero
    // is caused by the filter and not by an empty pattern.
    const SparqlResult all =
        cyber::rdf::sparql_query(g_env.quads, "SELECT ?s WHERE { ?s " + P_TYPE + " " + O_NODE + " }");
    CHECK(all.ok && !all.rows.empty(), "control query must be non-empty");

    std::cout << "[INFO] unsatisfiable filter: sparql=0 sql=0 control=" << all.rows.size()
              << "\n";
    return true;
}

/* ---- typed failures ----------------------------------------------------- */

bool test_typed_failures() {
    // Malformed SPARQL: typed parse error, never a silent empty success.
    const SparqlResult malformed = cyber::rdf::sparql_query(
        g_env.quads, "SELECT ?x WHERE { ?x " + P_NAME + " ?n");
    CHECK(!malformed.ok, "malformed SPARQL must not report ok");
    CHECK(malformed.error.rfind("NODATA:sparql-parse:", 0) == 0,
          "expected a typed parse error, got: " + malformed.error);
    CHECK(malformed.rows.empty(), "a malformed query must not return rows");

    const SparqlSqlPlan plan = cyber::rdf::compile_sparql_to_sql("SELECT ?x WHERE { ?x");
    CHECK(!plan.ok, "compile of malformed SPARQL must fail");
    CHECK(plan.sql.empty(), "failed compile must not emit SQL");
    CHECK(plan.error.rfind("NODATA:sparql-parse:", 0) == 0,
          "expected a typed parse error, got: " + plan.error);

    // Unknown prefix: a typed parse error, never a silent empty pattern.
    const SparqlResult prefix = cyber::rdf::sparql_query(
        g_env.quads, "SELECT ?x WHERE { ?x ex:p ?y }");
    CHECK(!prefix.ok, "unknown prefix must not silently succeed");
    CHECK(prefix.error == "NODATA:sparql-parse:unknown-prefix:ex",
          "expected NODATA:sparql-parse:unknown-prefix:ex, got: " + prefix.error);
    CHECK(prefix.rows.empty(), "a refused query must not return rows");

    std::cout << "[INFO] typed failures: malformed='" << malformed.error
              << "'; prefix='" << prefix.error << "'\n";
    return true;
}

/* ---- aggregate (COUNT) -------------------------------------------------- */

bool test_aggregate_count() {
    // The documented subset has no aggregates: COUNT is a typed refusal, never
    // a silent wrong number.
    const SparqlResult refused = cyber::rdf::sparql_query(
        g_env.quads, "SELECT (COUNT(?s) AS ?c) WHERE { ?e " + P_SUBJECT + " ?s }");
    CHECK(!refused.ok, "COUNT must be refused by the documented subset");
    CHECK(refused.error.rfind("NODATA:sparql-unsupported:projection-expression", 0) == 0,
          "expected projection-expression refusal, got: " + refused.error);
    CHECK(refused.rows.empty(), "a refused aggregate must not return rows");

    // Derived COUNT equivalence: the SPARQL row multiset, tallied per ?s, must
    // equal SQL GROUP BY COUNT(*) over the same store.
    const SparqlResult sr = cyber::rdf::sparql_query(
        g_env.quads, "SELECT ?s WHERE { ?e " + P_SUBJECT + " ?s }");
    CHECK(sr.ok, "grouping base query failed: " + sr.error);

    std::map<std::string, long> sparql_counts;
    for (const auto& b : sr.rows) {
        const std::string* s = b.find("s");
        CHECK(s != nullptr, "every base row binds ?s");
        ++sparql_counts[*s];
    }

    const SqlRows sql_rows = sql_query(
        g_env.db, "SELECT o, COUNT(*) FROM quad WHERE p = '" + P_SUBJECT + "' GROUP BY o");
    CHECK(sql_rows.ok, "SQL aggregate failed: " + sql_rows.error);
    std::map<std::string, long> sql_counts;
    long sql_total = 0;
    for (const auto& r : sql_rows.rows) {
        CHECK(r.size() == std::size_t{2}, "aggregate row must be (term, count)");
        const long c = std::stol(r[1]);
        sql_counts[r[0]] = c;
        sql_total += c;
    }

    // Independent direct tally over the distinct triples.
    std::map<std::string, long> direct;
    for (const auto& t : g_env.distinct_triples) {
        if (t.p == P_SUBJECT) ++direct[t.o];
    }

    CHECK(sparql_counts == sql_counts, "SPARQL-derived COUNT != SQL GROUP BY COUNT");
    CHECK(sparql_counts == direct, "SPARQL-derived COUNT != direct tally");
    CHECK(sql_total == 5, "expected 5 subject rows, got " + std::to_string(sql_total));
    CHECK(sql_counts.size() == std::size_t{4}, "expected 4 distinct subjects, got " +
                                      std::to_string(sql_counts.size()));

    std::cout << "[INFO] aggregate: total=" << sql_total << " groups=" << sql_counts.size()
              << " (COUNT itself: " << refused.error << ")\n";
    return true;
}

/* ---- prefixed names vs full IRIs ----------------------------------------- */

bool test_prefix_equivalence() {
    const SparqlResult full = cyber::rdf::sparql_query(
        g_env.quads, "SELECT ?s ?n WHERE { ?s " + P_NAME + " ?n }");
    const SparqlResult pre = cyber::rdf::sparql_query(
        g_env.quads,
        "PREFIX ex: <" + kOnto + "> SELECT ?s ?n WHERE { ?s ex:name ?n }");
    CHECK(full.ok, "full-IRI query failed: " + full.error);
    CHECK(pre.ok, "prefixed query failed: " + pre.error);

    const auto a = sparql_rows(full);
    const auto b = sparql_rows(pre);
    std::cout << "[INFO] prefix: full-IRI rows=" << a.size()
              << " prefixed rows=" << b.size() << "\n";
    for (std::size_t i = 0; i < a.size() && i < b.size(); ++i) {
        std::cout << "[INFO]   {" << a[i][0] << ", " << a[i][1] << "} == {"
                  << b[i][0] << ", " << b[i][1] << "}\n";
    }
    CHECK(a == b, "ex:name must return exactly the rows of the full IRI");

    // An undeclared label is a typed parse error, never a silently empty
    // pattern - even when another prefix is declared in the same query.
    const SparqlResult unknown = cyber::rdf::sparql_query(
        g_env.quads,
        "PREFIX ex: <" + kOnto + "> SELECT ?s WHERE { ?s nope:name ?n }");
    CHECK(!unknown.ok, "undeclared prefix must not silently succeed");
    CHECK(unknown.error == "NODATA:sparql-parse:unknown-prefix:nope",
          "expected NODATA:sparql-parse:unknown-prefix:nope, got: " + unknown.error);
    CHECK(unknown.rows.empty(), "a refused query must not return rows");

    // The declaration is lexical: the same local name under another prefix
    // addresses another namespace and matches nothing here.
    const SparqlResult other = cyber::rdf::sparql_query(
        g_env.quads,
        "PREFIX ex: <" + kOnto + "> PREFIX zz: <urn:elsewhere:> "
        "SELECT ?s WHERE { ?s zz:name ?n }");
    CHECK(other.ok, "second-prefix query failed: " + other.error);
    CHECK(other.rows.empty(), "zz:name must not match ex:name data");

    std::cout << "[INFO] prefix: unknown='" << unknown.error << "' (rows=0)\n";
    return true;
}

/* ---- JSON-LD round-trip -------------------------------------------------- */

using QuadKey = std::tuple<std::string, std::string, std::string, std::string>;

std::set<QuadKey> quad_keys(const std::vector<Quad>& quads) {
    std::set<QuadKey> out;
    for (const auto& q : quads) out.emplace(q.t.s, q.t.p, q.t.o, q.graph);
    return out;
}

bool test_jsonld_roundtrip() {
    const std::string doc = cyber::rdf::canonical_json_ld(g_env.quads);
    const cyber::rdf::JsonLdParseResult back = cyber::rdf::parse_json_ld(doc);
    CHECK(back.ok, "JSON-LD re-import failed: " + back.error);
    CHECK(back.quads.size() == g_env.quads.size(),
          "quad count changed: " + std::to_string(g_env.quads.size()) + " -> " +
              std::to_string(back.quads.size()));
    CHECK(quad_keys(back.quads) == quad_keys(g_env.quads),
          "JSON-LD round-trip must reproduce the identical quad set");

    // Triple set equality is the stated requirement; it follows from the quad
    // set, and is checked separately so a graph-loss regression is visible.
    std::set<std::tuple<std::string, std::string, std::string>> tb, ta;
    for (const auto& q : g_env.quads) tb.emplace(q.t.s, q.t.p, q.t.o);
    for (const auto& q : back.quads) ta.emplace(q.t.s, q.t.p, q.t.o);
    CHECK(ta == tb, "JSON-LD round-trip must reproduce the identical triple set");

    // A malformed document is a typed error with no quads, never a partial
    // result returned as complete.
    const auto missing = cyber::rdf::parse_json_ld("[{\"@id\":\"<urn:x>\"}]");
    CHECK(!missing.ok, "a JSON-LD entry missing fields must fail");
    CHECK(missing.error.rfind("NODATA:jsonld-parse:", 0) == 0,
          "expected a typed JSON-LD error, got: " + missing.error);
    CHECK(missing.quads.empty(), "a failed JSON-LD parse must return no quads");

    const auto broken = cyber::rdf::parse_json_ld("{not json");
    CHECK(!broken.ok, "invalid JSON must fail");
    CHECK(broken.error.rfind("NODATA:jsonld-parse:", 0) == 0,
          "expected a typed JSON-LD error, got: " + broken.error);

    std::cout << "[INFO] jsonld: quads=" << back.quads.size()
              << " triple-set-equal=" << (ta == tb ? "yes" : "no")
              << " malformed='" << missing.error << "'\n";
    return true;
}

/* ---- SHACL-like shape validation ---------------------------------------- */

bool test_shape_validation() {
    cyber::rdf::ShapeConstraint node_shape;
    node_shape.focus_type = O_NODE;          // every rdf:type cyber:Node focus
    node_shape.required   = {P_NAME, P_QNAME};

    const cyber::rdf::ShapeReport rep =
        cyber::rdf::validate_shapes(g_env.quads, {node_shape});
    CHECK(!rep.conforms, "the fixture has a Node without a qname");
    CHECK(rep.violations.size() == 1,
          "expected exactly one violation, got " + std::to_string(rep.violations.size()));
    CHECK(rep.violations[0].path == P_QNAME, "the missing property must be qname");
    CHECK(rep.violations[0].message == "required property missing",
          "stable finding message expected");

    // The violating node is reported, not dropped: it is still a declared Node.
    bool still_in_graph = false;
    for (const auto& q : g_env.quads) {
        if (q.t.s == rep.violations[0].focus && q.t.p == P_TYPE && q.t.o == O_NODE) {
            still_in_graph = true;
        }
    }
    CHECK(still_in_graph, "a shape violation must not remove the node from the graph");

    // Positive control: a property every node carries conforms.
    node_shape.required = {P_NAME};
    const cyber::rdf::ShapeReport ok =
        cyber::rdf::validate_shapes(g_env.quads, {node_shape});
    CHECK(ok.conforms, "requiring only name must conform");

    std::cout << "[INFO] shape: nodes_checked=" << rep.nodes_checked
              << " violations=" << rep.violations.size() << " focus="
              << rep.violations[0].focus << " path=" << rep.violations[0].path
              << " conforms=" << (rep.conforms ? "yes" : "no") << "\n";
    return true;
}

} // namespace

int main() {
    if (!load_fixture()) {
        std::cerr << "test_sparql_equivalence: fixture setup failed\n";
        return 1;
    }

    run_all_pairs();
    record("negative_controls", test_negative_controls());
    record("unsatisfiable_filter", test_unsatisfiable_filter());
    record("typed_failures", test_typed_failures());
    record("aggregate_count", test_aggregate_count());
    record("prefix_equivalence", test_prefix_equivalence());
    record("jsonld_roundtrip", test_jsonld_roundtrip());
    record("shape_validation", test_shape_validation());

    if (g_env.db != nullptr) sqlite3_close(g_env.db);

    std::cout << "test_sparql_equivalence: " << g_passed << " passed, " << g_failed
              << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
