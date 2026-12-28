// Plan 30 DSC-09 / REQ-30-46: SPARQL engine + operator row cap.
//
// Standalone main (the generic `$(BUILD_DIR)/test_%` Makefile rule builds it):
//   make BUILD_DIR=build/pB9 build/pB9/test_sparql
//
// Evidence asserted:
//   - a SELECT with FILTER and ORDER BY returns the exact expected bindings;
//   - a malformed query is a typed parse error, never an empty success;
//   - cap_sparql_rows (the MCP `limit` argument) keeps the first N rows and
//     reports truncated=true when the result set was larger;
//   - the Turtle rendering is valid N-Triples-style Turtle for the capped rows.

#include "cyber/rdf.hpp"
#include "cyber/sparql.hpp"

#include <cstddef>
#include <iostream>
#include <string>
#include <vector>

/* Defined in src/kg/sparql.cpp; declared here because this lane does not own
 * include/cyber/sparql.hpp. */
namespace cyber::rdf {
void cap_sparql_rows(SparqlResult& result, std::size_t limit, bool& truncated);
std::string sparql_rows_to_turtle(const SparqlResult& result);
} // namespace cyber::rdf

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                                       \
    do {                                                                                       \
        if (!(cond)) {                                                                         \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " -> " << (msg) << "\n";   \
            ++g_failed;                                                                        \
            return false;                                                                      \
        }                                                                                      \
    } while (0)

using cyber::rdf::Quad;
using cyber::rdf::SparqlResult;
using cyber::rdf::Triple;

namespace rdf = cyber::rdf;

constexpr std::string_view kXsdInteger = "http://www.w3.org/2001/XMLSchema#integer";

Quad quad(std::string s, std::string p, std::string o) {
    return Quad{Triple{std::move(s), std::move(p), std::move(o)}, "urn:ex:graph"};
}

std::vector<Quad> five_row_fixture() {
    std::vector<Quad> quads;
    const char* subjects[] = {"a", "b", "c", "d", "e"};
    const char* values[]   = {"1", "3", "2", "5", "4"};
    for (int i = 0; i < 5; ++i) {
        quads.push_back(quad(std::string("<urn:ex:") + subjects[i] + ">",
                             "<urn:ex:score>",
                             std::string("\"") + values[i] + "\"^^<" +
                                 std::string(kXsdInteger) + ">"));
    }
    return quads;
}

std::string row_signature(const SparqlResult& r, std::size_t i) {
    std::string out;
    for (const auto& [name, value] : r.rows[i].values) {
        if (!out.empty()) out += ";";
        out += name + "=" + value;
    }
    return out;
}

bool test_select_filter_order_by_exact_rows() {
    const auto quads = five_row_fixture();
    const std::string query =
        "SELECT ?s ?v WHERE { ?s <urn:ex:score> ?v . "
        "FILTER(?v > \"2\"^^<" + std::string(kXsdInteger) + ">) } ORDER BY ?s";
    const SparqlResult r = rdf::sparql_query(quads, query);
    CHECK(r.ok, "query must succeed: " + r.error);
    CHECK(r.variables == std::vector<std::string>({"s", "v"}), "projection is ?s ?v");
    CHECK(r.rows.size() == 3, "exactly three rows pass the filter");
    CHECK(row_signature(r, 0) ==
              "s=<urn:ex:b>;v=\"3\"^^<" + std::string(kXsdInteger) + ">",
          "first ordered row is b/3: " + row_signature(r, 0));
    CHECK(row_signature(r, 1) ==
              "s=<urn:ex:d>;v=\"5\"^^<" + std::string(kXsdInteger) + ">",
          "second ordered row is d/5: " + row_signature(r, 1));
    CHECK(row_signature(r, 2) ==
              "s=<urn:ex:e>;v=\"4\"^^<" + std::string(kXsdInteger) + ">",
          "third ordered row is e/4: " + row_signature(r, 2));
    return true;
}

bool test_malformed_query_is_typed_error() {
    const auto quads = five_row_fixture();
    const SparqlResult r = rdf::sparql_query(quads, "SELECT ?s WHERE { ?s <urn:ex:score> }");
    CHECK(!r.ok, "a malformed query must not succeed");
    CHECK(r.error.rfind("NODATA:sparql-parse:", 0) == 0,
          "expected a typed parse error, got: " + r.error);
    CHECK(r.rows.empty(), "a parse error returns no rows");
    return true;
}

bool test_limit_two_of_five_is_truncated() {
    const auto quads = five_row_fixture();
    const std::string query = "SELECT ?s WHERE { ?s <urn:ex:score> ?v } ORDER BY ?s";
    SparqlResult r = rdf::sparql_query(quads, query);
    CHECK(r.ok, "query must succeed: " + r.error);
    CHECK(r.rows.size() == 5, "the uncapped result has five rows");

    bool truncated = false;
    rdf::cap_sparql_rows(r, 2, truncated);
    CHECK(truncated, "limit=2 over 5 rows reports truncated=true");
    CHECK(r.rows.size() == 2, "exactly two rows survive the cap");
    CHECK(row_signature(r, 0) == "s=<urn:ex:a>", "cap keeps the first ordered row");
    CHECK(row_signature(r, 1) == "s=<urn:ex:b>", "cap keeps the second ordered row");

    const std::string turtle = rdf::sparql_rows_to_turtle(r);
    CHECK(turtle.find("_:row0 <urn:cyber:sparql:var:s> <urn:ex:a> .") != std::string::npos,
          "turtle carries row 0: " + turtle);
    CHECK(turtle.find("_:row1 <urn:cyber:sparql:var:s> <urn:ex:b> .") != std::string::npos,
          "turtle carries row 1: " + turtle);

    bool not_truncated = true;
    rdf::cap_sparql_rows(r, 2, not_truncated);
    CHECK(!not_truncated, "a cap at the current size does not report truncation");
    return true;
}

} // namespace

int main() {
    const bool ok =
        test_select_filter_order_by_exact_rows() &&
        test_malformed_query_is_typed_error() &&
        test_limit_two_of_five_is_truncated();
    g_passed = ok ? 1 : 0;
    std::cout << (ok ? "PASS:test_sparql" : "FAIL:test_sparql")
              << " passed=" << g_passed << " failed=" << g_failed << "\n";
    return ok && g_failed == 0 ? 0 : 1;
}
