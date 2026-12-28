// Plan 17 (Now slice) cut-wire: PCSR -> RDF -> PCSR over an in-memory HyperKG.
//
// Standalone main so it can be compiled directly with the new projection TU:
//   g++ ... tests/test_rdf.cpp src/kg/rdf_projection.cpp -Lbuild -lcyber_harness ...
// No build-file edits are made by this slice.

#include "cyber/core.hpp"
#include "cyber/kg.hpp"
#include "cyber/rdf.hpp"

#include <algorithm>
#include <chrono>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>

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

using cyber::kg::HyperKG;
using cyber::kg::KgNode;
using cyber::kg::RelationFamily;
using cyber::rdf::IriMap;
using cyber::rdf::Quad;
using cyber::rdf::SparqlBinding;
using cyber::rdf::SparqlResult;
using cyber::rdf::Triple;

uint32_t add_node(HyperKG& kg, const std::string& cid, const std::string& kind,
                  const std::string& name) {
    KgNode n;
    n.cid   = cid;
    n.kind  = kind;
    n.name  = name;
    n.qname = "pkg::" + name;
    n.path  = "src/" + name + ".cpp";
    n.usr   = "usr:" + name;
    return kg.add_node(n);
}

HyperKG build_fixture() {
    HyperKG kg;
    const uint32_t a = add_node(kg, "cid_alpha",   "function", "alpha");
    const uint32_t b = add_node(kg, "cid_beta",    "struct",   "beta");
    const uint32_t c = add_node(kg, "cid_gamma",   "class",    "gamma");
    const uint32_t d = add_node(kg, "cid_delta",   "table",    "delta");
    const uint32_t e = add_node(kg, "cid_epsilon", "property", "epsilon");

    // >=3 relation families, multiple relation ids.
    kg.add_edge(a, b, RelationFamily::Structural, "depends_on", 0,   1.0f);
    kg.add_edge(b, c, RelationFamily::Functional, "calls",      3,   0.75f);
    kg.add_edge(c, d, RelationFamily::Causal,     "causes",     6,   0.5f);
    kg.add_edge(d, e, RelationFamily::HpcControl, "steers",     129, 0.9f);
    kg.add_edge(a, e, RelationFamily::Taxonomic,  "is_a",       15,  0.25f);
    return kg;
}

bool test_export_is_deterministic() {
    HyperKG kg = build_fixture();
    IriMap iri;
    const auto q1 = cyber::rdf::export_quads(kg, iri);
    const auto q2 = cyber::rdf::export_quads(kg, iri);
    CHECK(cyber::rdf::to_ntriples(q1) == cyber::rdf::to_ntriples(q2),
          "two exports of the same KG must be byte-identical");
    CHECK(!q1.empty(), "export must not be empty");
    return true;
}

bool test_roundtrip_lossless() {
    HyperKG kg = build_fixture();
    IriMap iri;
    const auto rep = cyber::rdf::round_trip(kg, iri);

    CHECK(rep.nodes_before == rep.nodes_after,
          "node count changed: " + std::to_string(rep.nodes_before) + " -> " +
              std::to_string(rep.nodes_after));
    CHECK(rep.edges_before == rep.edges_after,
          "edge count changed: " + std::to_string(rep.edges_before) + " -> " +
              std::to_string(rep.edges_after));
    CHECK(rep.relation_hash_before.size() == 139, "all 139 relations must be hashed");
    CHECK(rep.relation_hash_before == rep.relation_hash_after,
          "per-relation hashes drifted across the round-trip");
    CHECK(rep.lossless, "round-trip reported lossy");

    // Spot-check a populated relation and an empty one (empty = SHA256("")).
    CHECK(rep.relation_hash_before.at(3) == rep.relation_hash_after.at(3),
          "relation 3 hash mismatch");
    CHECK(rep.relation_hash_before.at(137) == cyber::core::sha256_hex(""),
          "empty relation must record SHA256(\"\")");
    CHECK(rep.relation_hash_before.at(137) == rep.relation_hash_after.at(137),
          "empty relation hash mismatch");
    return true;
}

/* CW_A17_UNKNOWN_PREDICATE_DROPPED: an unknown predicate must be quarantined
 * with the quad preserved, never dropped or coerced to a generic relation. */
bool test_unknown_predicate_quarantined() {
    HyperKG kg = build_fixture();
    IriMap iri;
    std::string nt = cyber::rdf::to_ntriples(cyber::rdf::export_quads(kg, iri));
    nt += "<urn:cyber:edge:injected> <urn:evil:bogus> <urn:cyber:sym:deadbeef> .\n";

    const auto pr = cyber::rdf::parse_ntriples(nt);
    CHECK(pr.dropped == 0, "no line may be dropped");
    CHECK(pr.ok, "parse must be ok");

    const bool quarantined = std::find(pr.quarantined_predicates.begin(),
                                      pr.quarantined_predicates.end(),
                                      "urn:evil:bogus") != pr.quarantined_predicates.end();
    CHECK(quarantined, "unknown predicate must be recorded in quarantine");
    CHECK(pr.quarantined_predicates.size() == 1,
          "exactly the injected predicate should be quarantined");

    bool preserved = false;
    for (const auto& t : pr.triples) {
        if (t.p == "<urn:evil:bogus>") preserved = true;
    }
    CHECK(preserved, "the quad behind an unknown predicate must not be dropped");
    return true;
}

bool test_parallel_edges_survive() {
    HyperKG kg;
    const uint32_t x = add_node(kg, "cid_x", "function", "xray");
    const uint32_t y = add_node(kg, "cid_y", "function", "yankee");
    kg.add_edge(x, y, RelationFamily::Functional, "calls", 3, 0.5f);
    kg.add_edge(x, y, RelationFamily::Functional, "calls", 3, 0.9f);

    IriMap iri;
    const auto rep = cyber::rdf::round_trip(kg, iri);
    CHECK(rep.edges_before == 2 && rep.edges_after == 2,
          "both parallel edges must survive: " + std::to_string(rep.edges_before) + " -> " +
              std::to_string(rep.edges_after));
    CHECK(rep.relation_hash_before == rep.relation_hash_after,
          "parallel-edge relation hash drifted");
    CHECK(rep.lossless, "parallel-edge round-trip reported lossy");

    // Two reification subjects (the edge nodes), not one collapsed triple.
    const auto quads = cyber::rdf::export_quads(kg, iri);
    std::set<std::string> edge_subjects;
    for (const auto& q : quads) {
        if (q.t.o.find("Statement") != std::string::npos) edge_subjects.insert(q.t.s);
    }
    CHECK(edge_subjects.size() == 2, "parallel edges must have distinct edge IRIs");
    return true;
}

bool test_nodata_preserved() {
    HyperKG kg = build_fixture();
    IriMap iri;
    const std::string nt = cyber::rdf::to_ntriples(cyber::rdf::export_quads(kg, iri));
    const auto pr = cyber::rdf::parse_ntriples(nt);
    CHECK(pr.ok, "NODATA document must parse cleanly");

    bool reason_seen = false;
    bool for_seen = false;
    for (const auto& t : pr.triples) {
        if (t.p.find("nodataReason") != std::string::npos &&
            t.o.find("edge-valid-time-absent") != std::string::npos) {
            reason_seen = true;
        }
        if (t.p.find("nodataFor") != std::string::npos) for_seen = true;
    }
    CHECK(reason_seen, "NODATA reason annotation must survive export/parse");
    CHECK(for_seen, "NODATA annotation must point at the missing property");
    return true;
}

bool test_malformed_line_counted() {
    const auto pr = cyber::rdf::parse_ntriples(
        "<urn:cyber:a> <urn:cyber:b> <urn:cyber:c> .\n"
        "this is not ntriples\n");
    CHECK(pr.dropped == 1, "malformed line must be counted");
    CHECK(!pr.ok, "parse with a dropped line is not ok");
    CHECK(pr.triples.size() == 1, "valid line still parsed");
    return true;
}

/* ==========================================================================
 * SPARQL 1.1 read-only subset (Plan 17 §6)
 * ========================================================================== */

constexpr const char* kK  = "<urn:ex:knows>";
constexpr const char* kA  = "<urn:ex:age>";
constexpr const char* kN  = "<urn:ex:name>";
constexpr const char* kXsdInt = "<http://www.w3.org/2001/XMLSchema#int>";

Quad quad(std::string s, std::string p, std::string o) {
    Quad q;
    q.t = Triple{std::move(s), std::move(p), std::move(o)};
    q.graph = "urn:ex:g";
    return q;
}

std::vector<Quad> sparql_fixture() {
    return {
        quad("<urn:ex:a>", kK, "<urn:ex:b>"),
        quad("<urn:ex:b>", kK, "<urn:ex:c>"),
        quad("<urn:ex:c>", kK, "<urn:ex:d>"),
        quad("<urn:ex:e>", kK, "<urn:ex:a>"),
        quad("<urn:ex:a>", kA, std::string("\"30\"^^") + kXsdInt),
        quad("<urn:ex:b>", kA, std::string("\"20\"^^") + kXsdInt),
        quad("<urn:ex:c>", kA, std::string("\"40\"^^") + kXsdInt),
        quad("<urn:ex:a>", kN, "\"Alice\""),
        quad("<urn:ex:b>", kN, "\"Bob\""),
        quad("<urn:ex:d>", kN, "\"Dave\""),
    };
}

std::string row_key(const SparqlBinding& b, const std::vector<std::string>& vars) {
    std::string s;
    for (const auto& v : vars) {
        s += v;
        s += '=';
        const std::string* p = b.find(v);
        s += p ? *p : std::string("<unbound>");
        s += ';';
    }
    return s;
}

std::vector<std::string> rows_of(const SparqlResult& r) {
    std::vector<std::string> out;
    out.reserve(r.rows.size());
    for (const auto& b : r.rows) out.push_back(row_key(b, r.variables));
    return out;
}

std::vector<std::string> sorted_rows(const SparqlResult& r) {
    std::vector<std::string> out = rows_of(r);
    std::sort(out.begin(), out.end());
    return out;
}

bool test_sparql_accepts_subset() {
    const auto quads = sparql_fixture();
    const SparqlResult r = cyber::rdf::sparql_query(
        quads,
        "SELECT DISTINCT ?x ?n WHERE { "
        "  ?x <urn:ex:knows> ?y . "
        "  OPTIONAL { ?x <urn:ex:name> ?n } "
        "  FILTER(bound(?n) || ?x = <urn:ex:e>) "
        "} ORDER BY ?x LIMIT 10");
    CHECK(r.ok, "subset query must parse and evaluate: " + r.error);
    CHECK(r.variables.size() == 2 && r.variables[0] == "x" && r.variables[1] == "n",
          "projection order must be preserved");
    const auto rows = rows_of(r);
    // c is dropped by the FILTER (no name and not <urn:ex:e>); a/b pass on
    // bound(?n), e passes on the IRI equality.
    CHECK(rows.size() == 3, "expected 3 rows, got " + std::to_string(rows.size()));
    // ORDER BY ?x ascending; e has no name so ?n is unbound.
    CHECK(rows[0] == "x=<urn:ex:a>;n=\"Alice\";", "row 0 mismatch: " + rows[0]);
    CHECK(rows[1] == "x=<urn:ex:b>;n=\"Bob\";", "row 1 mismatch: " + rows[1]);
    CHECK(rows[2] == "x=<urn:ex:e>;n=<unbound>;", "row 2 mismatch: " + rows[2]);
    return true;
}

bool test_sparql_join() {
    const auto quads = sparql_fixture();
    const SparqlResult r = cyber::rdf::sparql_query(
        quads, "SELECT ?x ?z WHERE { ?x <urn:ex:knows> ?y . ?y <urn:ex:knows> ?z }");
    CHECK(r.ok, "join must evaluate: " + r.error);
    const std::vector<std::string> expect = {
        "x=<urn:ex:a>;z=<urn:ex:c>;",
        "x=<urn:ex:b>;z=<urn:ex:d>;",
        "x=<urn:ex:e>;z=<urn:ex:b>;",
    };
    CHECK(sorted_rows(r) == expect, "2-hop join result mismatch");
    return true;
}

bool test_sparql_prefix_resolution() {
    const auto quads = sparql_fixture();
    const SparqlResult full = cyber::rdf::sparql_query(
        quads, "SELECT ?x ?y WHERE { ?x <urn:ex:knows> ?y }");
    const SparqlResult prefixed = cyber::rdf::sparql_query(
        quads, "PREFIX ex: <urn:ex:> SELECT ?x ?y WHERE { ?x ex:knows ?y }");
    CHECK(full.ok, "full-IRI query must evaluate: " + full.error);
    CHECK(prefixed.ok, "prefixed query must evaluate: " + prefixed.error);
    CHECK(rows_of(full) == rows_of(prefixed),
          "a prefixed name and its full IRI form must return identical rows");

    // A declared prefix does not make an undeclared one valid: typed parse
    // error, never a silently empty pattern.
    const SparqlResult unknown = cyber::rdf::sparql_query(
        quads, "PREFIX ex: <urn:ex:> SELECT ?x WHERE { ?x nope:knows ?y }");
    CHECK(!unknown.ok, "an undeclared prefix must be refused");
    CHECK(unknown.error == "NODATA:sparql-parse:unknown-prefix:nope",
          "expected NODATA:sparql-parse:unknown-prefix:nope, got: " + unknown.error);
    CHECK(unknown.rows.empty(), "a refused query must not return rows");

    // The declaration is lexical: the same local name under two prefixes
    // resolves to two different IRIs.
    const SparqlResult two = cyber::rdf::sparql_query(
        quads,
        "PREFIX a: <urn:ex:> PREFIX b: <urn:other:> "
        "SELECT ?x ?y WHERE { ?x a:knows ?y }");
    CHECK(two.ok, "two-prefix query must evaluate: " + two.error);
    CHECK(rows_of(two) == rows_of(full), "the used prefix must select its own namespace");

    const SparqlResult other = cyber::rdf::sparql_query(
        quads,
        "PREFIX a: <urn:ex:> PREFIX b: <urn:other:> "
        "SELECT ?x WHERE { ?x b:knows ?y }");
    CHECK(other.ok, "second-prefix query must evaluate: " + other.error);
    CHECK(other.rows.empty(), "b:knows must not match ex: data");
    return true;
}

bool test_sparql_optional_unbound() {
    const auto quads = sparql_fixture();
    const SparqlResult r = cyber::rdf::sparql_query(
        quads,
        "SELECT ?x ?n WHERE { ?x <urn:ex:knows> ?y OPTIONAL { ?x <urn:ex:name> ?n } }");
    CHECK(r.ok, "OPTIONAL must evaluate: " + r.error);
    std::map<std::string, std::string> name_of;
    for (const auto& b : r.rows) {
        const std::string* x = b.find("x");
        const std::string* n = b.find("n");
        CHECK(x != nullptr, "every OPTIONAL row binds the left variable");
        name_of[*x] = n ? *n : "<unbound>";
    }
    CHECK(name_of.size() == 4, "four left rows expected");
    CHECK(name_of["<urn:ex:a>"] == "\"Alice\"", "a must be joined to its name");
    CHECK(name_of["<urn:ex:c>"] == "<unbound>", "c has no name and must stay unbound");
    CHECK(name_of["<urn:ex:e>"] == "<unbound>", "e has no name and must stay unbound");
    return true;
}

bool test_sparql_filter_ops() {
    const auto quads = sparql_fixture();
    const std::string gt25 = std::string("FILTER(?a > \"25\"^^") + kXsdInt + ")";
    const std::string ne30 = std::string("FILTER(?a != \"30\"^^") + kXsdInt + ")";
    const std::string eq20 = std::string("FILTER(?a = \"20\"^^") + kXsdInt + ")";
    const std::string both = std::string("FILTER(?a > \"25\"^^") + kXsdInt +
                             " && ?a < \"35\"^^" + kXsdInt + ")";
    const std::string either = std::string("FILTER(?a < \"25\"^^") + kXsdInt +
                              " || ?a > \"35\"^^" + kXsdInt + ")";

    auto xs = [&](const std::string& filter) {
        const SparqlResult r = cyber::rdf::sparql_query(
            quads, "SELECT ?x WHERE { ?x <urn:ex:age> ?a " + filter + " }");
        std::vector<std::string> out;
        for (const auto& b : r.rows) {
            const std::string* x = b.find("x");
            if (x) out.push_back(*x);
        }
        std::sort(out.begin(), out.end());
        return out;
    };

    CHECK((xs(gt25) == std::vector<std::string>{"<urn:ex:a>", "<urn:ex:c>"}), "> filter wrong");
    CHECK((xs(ne30) == std::vector<std::string>{"<urn:ex:b>", "<urn:ex:c>"}), "!= filter wrong");
    CHECK((xs(eq20) == std::vector<std::string>{"<urn:ex:b>"}), "= filter wrong");
    CHECK((xs(both) == std::vector<std::string>{"<urn:ex:a>"}), "&& filter wrong");
    CHECK((xs(either) == std::vector<std::string>{"<urn:ex:b>", "<urn:ex:c>"}), "|| filter wrong");
    return true;
}

bool test_sparql_distinct_order_limit() {
    const auto quads = sparql_fixture();
    const SparqlResult r = cyber::rdf::sparql_query(
        quads,
        "SELECT DISTINCT ?x WHERE { ?x <urn:ex:knows> ?y } ORDER BY ?x LIMIT 2");
    CHECK(r.ok, "DISTINCT/ORDER/LIMIT must evaluate: " + r.error);
    const std::vector<std::string> expect = {"x=<urn:ex:a>;", "x=<urn:ex:b>;"};
    CHECK(rows_of(r) == expect, "DISTINCT + ORDER BY + LIMIT mismatch");
    return true;
}

bool test_sparql_determinism() {
    const auto quads = sparql_fixture();
    const std::string q =
        "SELECT ?x ?n WHERE { ?x <urn:ex:knows> ?y OPTIONAL { ?x <urn:ex:name> ?n } }";
    const auto a = rows_of(cyber::rdf::sparql_query(quads, q));
    const auto b = rows_of(cyber::rdf::sparql_query(quads, q));

    std::vector<Quad> shuffled = quads;
    std::reverse(shuffled.begin(), shuffled.end());
    const auto c = rows_of(cyber::rdf::sparql_query(shuffled, q));

    CHECK(a == b, "same query over the same quads must be identical");
    CHECK(a == c, "quad order must not change the deterministic result");
    return true;
}

/* CW_A17_SERVICE_EGRESS: SERVICE (and every out-of-subset construct) is
 * refused with a typed error and zero rows instead of fetching. */
bool test_sparql_rejects_unsupported() {
    const auto quads = sparql_fixture();
    struct Case { std::string query; const char* reason; };
    const Case cases[] = {
        {"ASK { ?s ?p ?o }", "NODATA:sparql-unsupported:ask"},
        {"CONSTRUCT { ?s ?p ?o } WHERE { ?s ?p ?o }", "NODATA:sparql-unsupported:construct"},
        {"DESCRIBE <urn:ex:a>", "NODATA:sparql-unsupported:describe"},
        {"BASE <urn:ex:> SELECT ?x WHERE { ?x <urn:ex:knows> ?y }",
         "NODATA:sparql-unsupported:base"},
        {"SELECT ?x WHERE { { ?x <urn:ex:knows> ?y } UNION { ?y <urn:ex:knows> ?x } }",
         "NODATA:sparql-unsupported:union"},
        {"SELECT ?x WHERE { ?x <urn:ex:knows> ?y MINUS { ?x <urn:ex:name> ?n } }",
         "NODATA:sparql-unsupported:minus"},
        {"SELECT ?x WHERE { ?x <urn:ex:knows> ?y BIND(?y AS ?z) }",
         "NODATA:sparql-unsupported:bind"},
        {"SELECT ?x WHERE { VALUES ?x { <urn:ex:a> } }", "NODATA:sparql-unsupported:values"},
        {"SELECT ?x WHERE { GRAPH <urn:ex:g> { ?x <urn:ex:knows> ?y } }",
         "NODATA:sparql-unsupported:graph"},
        {"SELECT ?x WHERE { SERVICE <urn:ex:svc> { ?x <urn:ex:knows> ?y } }",
         "NODATA:sparql-unsupported:service"},
        {"SELECT ?x WHERE { ?x <urn:ex:knows>+ ?y }",
         "NODATA:sparql-unsupported:property-path"},
        {"SELECT ?x WHERE { SELECT ?x WHERE { ?x <urn:ex:knows> ?y } }",
         "NODATA:sparql-unsupported:subquery"},
        {"SELECT (COUNT(?x) AS ?c) WHERE { ?x <urn:ex:knows> ?y }",
         "NODATA:sparql-unsupported:projection-expression"},
        {"SELECT ?x WHERE { ?x <urn:ex:knows> ?y } GROUP BY ?x",
         "NODATA:sparql-unsupported:group-by"},
        {"SELECT ?x WHERE { ?x <urn:ex:knows> ?y } LIMIT 1 OFFSET 1",
         "NODATA:sparql-unsupported:offset"},
        {"SELECT * WHERE { ?x <urn:ex:knows> ?y }", "NODATA:sparql-unsupported:select-star"},
        {"SELECT ?x WHERE { ?x <urn:ex:knows> ?y } ORDER BY ASC(?x)",
         "NODATA:sparql-unsupported:order-modifier"},
        {"INSERT DATA { <urn:ex:a> <urn:ex:p> <urn:ex:b> }",
         "NODATA:sparql-update-signed-abi-only"},
        {"DELETE WHERE { ?s ?p ?o }", "NODATA:sparql-update-signed-abi-only"},
        {"LOAD <urn:ex:f>", "NODATA:sparql-update-signed-abi-only"},
        {"SELECT ?x WHERE { _:b <urn:ex:knows> ?x }", "NODATA:sparql-unsupported:blank-node"},
        {"SELECT ?x WHERE { ?x <urn:ex:knows> ?y ; <urn:ex:name> ?n }",
         "NODATA:sparql-unsupported:property-list"},
        {"SELECT ?x WHERE { ?x <urn:ex:knows> ?y, ?z }",
         "NODATA:sparql-unsupported:object-list"},
        {std::string("SELECT ?x WHERE { ?x <urn:ex:age> ?a FILTER(?a <= \"20\"^^") + kXsdInt + ") }",
         "NODATA:sparql-unsupported:filter-operator:<="},
        {"SELECT ?x WHERE { ?x <urn:ex:name> 'Alice' }",
         "NODATA:sparql-unsupported:single-quoted-literal"},
        {"SELECT ?x WHERE { ?x <urn:ex:name> ?n FILTER regex(?n, \"A\") }",
         "NODATA:sparql-unsupported:filter-function:regex"},
        {"SELECT ?x WHERE { ?x a <urn:ex:T> }", "NODATA:sparql-unsupported:rdf-type-shorthand"},
    };
    for (const auto& c : cases) {
        const SparqlResult r = cyber::rdf::sparql_query(quads, c.query);
        CHECK(!r.ok, std::string("must be refused: ") + c.query);
        CHECK(r.error.rfind(c.reason, 0) == 0,
              std::string("wrong reason for '") + c.query + "': " + r.error);
        CHECK(r.rows.empty(), "a refusal must never return rows");
    }
    return true;
}

/* CW_A17_SPARQL_UPDATE_BYPASS: the read-only surface rejects Update with no
 * mutation path; Update exists only behind the signed control ABI. */
bool test_sparql_update_refusal() {
    const auto quads = sparql_fixture();
    const SparqlResult r = cyber::rdf::sparql_update(
        quads, "INSERT DATA { <urn:ex:a> <urn:ex:p> <urn:ex:b> }");
    CHECK(!r.ok, "Update must be refused on the read-only surface");
    CHECK(r.error == "NODATA:sparql-update-signed-abi-only", "typed Update refusal expected");
    CHECK(r.rows.empty(), "Update must mutate/return nothing");
    return true;
}

/* Direct traversal oracle, written independently of the SPARQL engine. */
std::vector<std::string> direct_two_hop(const std::vector<Quad>& quads) {
    std::map<std::string, std::vector<std::string>> out_edges;
    for (const auto& q : quads) {
        if (q.t.p == kK) out_edges[q.t.s].push_back(q.t.o);
    }
    std::vector<std::string> rows;
    for (const auto& [x, mids] : out_edges) {
        for (const auto& y : mids) {
            for (const auto& z : out_edges[y]) rows.push_back("x=" + x + ";z=" + z + ";");
        }
    }
    std::sort(rows.begin(), rows.end());
    return rows;
}

std::vector<std::string> direct_optional_name(const std::vector<Quad>& quads) {
    std::map<std::string, std::string> names;
    std::vector<std::pair<std::string, std::string>> knows;
    for (const auto& q : quads) {
        if (q.t.p == kN) names[q.t.s] = q.t.o;
        if (q.t.p == kK) knows.emplace_back(q.t.s, q.t.o);
    }
    std::vector<std::string> rows;
    for (const auto& [x, y] : knows) {
        (void)y;
        auto it = names.find(x);
        rows.push_back("x=" + x + ";n=" + (it == names.end() ? "<unbound>" : it->second) + ";");
    }
    std::sort(rows.begin(), rows.end());
    return rows;
}

bool test_sparql_equivalence_oracle() {
    const auto quads = sparql_fixture();

    const SparqlResult join = cyber::rdf::sparql_query(
        quads, "SELECT ?x ?z WHERE { ?x <urn:ex:knows> ?y . ?y <urn:ex:knows> ?z }");
    CHECK(join.ok, "join query failed: " + join.error);
    CHECK(sorted_rows(join) == direct_two_hop(quads),
          "SPARQL 2-hop join diverged from direct traversal");

    const SparqlResult opt = cyber::rdf::sparql_query(
        quads,
        "SELECT ?x ?n WHERE { ?x <urn:ex:knows> ?y OPTIONAL { ?x <urn:ex:name> ?n } }");
    CHECK(opt.ok, "OPTIONAL query failed: " + opt.error);
    CHECK(sorted_rows(opt) == direct_optional_name(quads),
          "SPARQL OPTIONAL diverged from direct traversal");

    // Negative control: a deliberately wrong traversal (one hop, z := y) must
    // NOT match the SPARQL answer - the oracle has teeth.
    std::vector<std::string> wrong;
    for (const auto& q : quads) {
        if (q.t.p == kK) wrong.push_back("x=" + q.t.s + ";z=" + q.t.o + ";");
    }
    std::sort(wrong.begin(), wrong.end());
    CHECK(wrong != sorted_rows(join), "negative control must differ from the SPARQL result");
    return true;
}

bool test_sparql_p99() {
    const auto quads = sparql_fixture();
    const std::vector<std::string> queries = {
        "SELECT ?x ?z WHERE { ?x <urn:ex:knows> ?y . ?y <urn:ex:knows> ?z }",
        "SELECT ?x ?n WHERE { ?x <urn:ex:knows> ?y OPTIONAL { ?x <urn:ex:name> ?n } "
        "FILTER(bound(?n) || ?x = <urn:ex:e>) }",
        std::string("SELECT ?x WHERE { ?x <urn:ex:age> ?a FILTER(?a > \"25\"^^") + kXsdInt + ") }",
        "SELECT DISTINCT ?x WHERE { ?x <urn:ex:knows> ?y } ORDER BY ?x LIMIT 3",
        "SELECT ?n WHERE { ?x <urn:ex:name> ?n }",
    };

    constexpr int kRuns = 1000;
    std::vector<double> ms;
    ms.reserve(queries.size() * kRuns);
    for (int run = 0; run < kRuns; ++run) {
        for (const auto& q : queries) {
            const auto t0 = std::chrono::steady_clock::now();
            const SparqlResult r = cyber::rdf::sparql_query(quads, q);
            const auto t1 = std::chrono::steady_clock::now();
            CHECK(r.ok, "latency query failed: " + r.error);
            ms.push_back(std::chrono::duration<double, std::milli>(t1 - t0).count());
        }
    }
    std::sort(ms.begin(), ms.end());
    const auto pct = [&](double p) {
        const size_t idx = static_cast<size_t>(p * ms.size());
        return ms[idx >= ms.size() ? ms.size() - 1 : idx];
    };
    const double p50 = pct(0.50);
    const double p95 = pct(0.95);
    const double p99 = pct(0.99);
    std::cout << "[INFO] sparql latency over " << ms.size() << " evals (5 queries x " << kRuns
              << "): p50=" << p50 << " ms p95=" << p95 << " ms p99=" << p99
              << " ms (TARGET <= 100 ms)\n";
    CHECK(p99 <= 100.0, "p99 exceeds the 100 ms TARGET");
    return true;
}

} // namespace

int main() {
    struct Case { const char* name; bool (*fn)(); };
    const Case cases[] = {
        {"export_is_deterministic",   test_export_is_deterministic},
        {"roundtrip_lossless",        test_roundtrip_lossless},
        {"unknown_predicate",         test_unknown_predicate_quarantined},
        {"parallel_edges",            test_parallel_edges_survive},
        {"nodata_preserved",          test_nodata_preserved},
        {"malformed_line_counted",    test_malformed_line_counted},
        {"sparql_accepts_subset",     test_sparql_accepts_subset},
        {"sparql_join",              test_sparql_join},
        {"sparql_prefix_resolution", test_sparql_prefix_resolution},
        {"sparql_optional_unbound",  test_sparql_optional_unbound},
        {"sparql_filter_ops",        test_sparql_filter_ops},
        {"sparql_distinct_order_limit", test_sparql_distinct_order_limit},
        {"sparql_determinism",       test_sparql_determinism},
        {"sparql_rejects_unsupported", test_sparql_rejects_unsupported},
        {"sparql_update_refusal",    test_sparql_update_refusal},
        {"sparql_equivalence_oracle", test_sparql_equivalence_oracle},
        {"sparql_p99",               test_sparql_p99},
    };
    for (const auto& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) ++g_passed;
    }
    std::cout << "test_rdf: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
