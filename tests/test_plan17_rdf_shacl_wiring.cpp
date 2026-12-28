// Plan 17 R84 wiring cut-wire (REQ-A17-02 / REQ-A17-12 / REQ-A17-17):
//   - production callable seam `cyber::rdf::run_wiring` over HyperKG export /
//     SHACL / OWL-RL with deterministic SHA-256 receipts;
//   - valid operational snapshot passes; >=30 seeded violations for every
//     required SHACL core shape (sh:datatype, sh:class, sh:minCount,
//     sh:maxCount, sh:or, sh:node);
//   - OWL-RL lands only in urn:cyber:graph:inferred:owl-rl, never mutates the
//     asserted/base graph and changes 0 operational verdicts;
//   - malformed shape/data inputs are typed NODATA, contradictions RED,
//     materialisation cap NODATA:materialisation-cap (no partial output);
//   - projection round-trip, parallel edges, NODATA annotations and unknown
//     predicate quarantine remain intact.
//
// Standalone main (no shared build):
//   g++ -std=c++23 -O2 -Wall -Wextra -Werror -Iinclude
//       tests/test_plan17_rdf_shacl_wiring.cpp src/kg/shacl.cpp
//       src/kg/rdf_projection.cpp src/kg/sparql.cpp
//       -Lbuild -lcyber_harness -o /tmp/.../test_plan17_rdf_shacl_wiring

#include "cyber/core.hpp"
#include "cyber/kg.hpp"
#include "cyber/rdf.hpp"
#include "cyber/rdf_projection.hpp"
#include "cyber/shacl.hpp"

#include <algorithm>
#include <cctype>
#include <iostream>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace rdf = cyber::rdf;
namespace shacl = cyber::shacl;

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

using rdf::Quad;
using rdf::Triple;

constexpr std::string_view kShNs = "http://www.w3.org/ns/shacl#";
constexpr std::string_view kRdfNs = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
constexpr std::string_view kRdfsNs = "http://www.w3.org/2000/01/rdf-schema#";
constexpr std::string_view kXsdNs = "http://www.w3.org/2001/XMLSchema#";
constexpr std::string_view kOwlNs = "http://www.w3.org/2002/07/owl#";
constexpr std::string_view kOnto = "https://cyber.example/ontology/v1/";

const std::string RDF_TYPE = "<" + std::string(kRdfNs) + "type>";
const std::string RDF_FIRST = "<" + std::string(kRdfNs) + "first>";
const std::string RDF_REST = "<" + std::string(kRdfNs) + "rest>";
const std::string RDF_NIL = "<" + std::string(kRdfNs) + "nil>";
const std::string RDFS_SUBCLASS = "<" + std::string(kRdfsNs) + "subClassOf>";
const std::string RDFS_SUBPROP = "<" + std::string(kRdfsNs) + "subPropertyOf>";
const std::string RDFS_DOMAIN = "<" + std::string(kRdfsNs) + "domain>";
const std::string RDFS_RANGE = "<" + std::string(kRdfsNs) + "range>";

std::string iri(const std::string& local) { return "<urn:ex:" + local + ">"; }
std::string cyber_iri(const std::string& local) { return "<" + std::string(kOnto) + local + ">"; }
std::string sh(const std::string& local) { return "<" + std::string(kShNs) + local + ">"; }
std::string owl(const std::string& local) { return "<" + std::string(kOwlNs) + local + ">"; }
std::string xsd(const std::string& local) { return "<" + std::string(kXsdNs) + local + ">"; }
std::string typed(const std::string& lex, const std::string& dt) {
    return "\"" + lex + "\"^^" + dt;
}
std::string int_lit(const std::string& v) { return typed(v, xsd("integer")); }
std::string plain(const std::string& s) { return "\"" + s + "\""; }

Triple T(std::string s, std::string p, std::string o) {
    return Triple{std::move(s), std::move(p), std::move(o)};
}
Quad Q(Triple t, std::string g = "urn:ex:g") {
    return Quad{std::move(t), std::move(g)};
}

bool quad_equal(const Quad& a, const Quad& b) {
    return a.graph == b.graph && a.t.s == b.t.s && a.t.p == b.t.p && a.t.o == b.t.o;
}

bool quads_equal(const std::vector<Quad>& a, const std::vector<Quad>& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (!quad_equal(a[i], b[i])) return false;
    }
    return true;
}

bool is_sha256_hex(const std::string& s) {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

uint32_t add_node(cyber::kg::HyperKG& kg, const std::string& cid, const std::string& kind,
                  const std::string& name) {
    cyber::kg::KgNode n;
    n.cid = cid;
    n.kind = kind;
    n.name = name;
    n.qname = "pkg::" + name;
    n.path = "src/" + name + ".cpp";
    n.usr = "usr:" + name;
    return kg.add_node(n);
}

cyber::kg::HyperKG build_kg_fixture() {
    using cyber::kg::RelationFamily;
    cyber::kg::HyperKG kg;
    const uint32_t a = add_node(kg, "cid_alpha", "function", "alpha");
    const uint32_t b = add_node(kg, "cid_beta", "struct", "beta");
    const uint32_t c = add_node(kg, "cid_gamma", "class", "gamma");
    kg.add_edge(a, b, RelationFamily::Structural, "depends_on", 0, 1.0f);
    // Parallel edges differing only in confidence must both survive.
    kg.add_edge(a, b, RelationFamily::Structural, "depends_on", 0, 0.5f);
    kg.add_edge(b, c, RelationFamily::Functional, "calls", 3, 0.75f);
    return kg;
}

/* ==========================================================================
 * Projection snapshot / round-trip / parallel edges / NODATA / quarantine
 * ========================================================================== */

bool test_projection_roundtrip_and_parallel_edges() {
    const auto kg = build_kg_fixture();
    rdf::IriMap iri;

    const auto snap1 = rdf::project_kg(kg, iri);
    const auto snap2 = rdf::project_kg(kg, iri);
    CHECK(snap1.nodes == 3, "snapshot node count");
    CHECK(snap1.edges == 3, "snapshot edge count");
    CHECK(!snap1.quads.empty(), "projection must not be empty");
    CHECK(snap1.canonical_ntriples == snap2.canonical_ntriples,
          "projection snapshot must be byte-identical for the same KG");
    CHECK(snap1.snapshot_sha256 == snap2.snapshot_sha256,
          "snapshot receipt must be deterministic");
    CHECK(is_sha256_hex(snap1.snapshot_sha256), "snapshot receipt must be sha256 hex");
    CHECK(snap1.snapshot_sha256 == cyber::core::sha256_hex(snap1.canonical_ntriples),
          "snapshot receipt must bind canonical N-Triples");

    // Projection is read-only: the source KG is unchanged.
    CHECK(kg.total_node_count() == 3 && kg.edge_count() == 3,
          "projection mutated the source KG");

    // Round-trip and parallel edge survival stay intact.
    const auto rt = rdf::round_trip(kg, iri);
    CHECK(rt.nodes_before == 3 && rt.nodes_after == 3, "node count drifted in round-trip");
    CHECK(rt.edges_before == 3 && rt.edges_after == 3, "parallel edges lost in round-trip");
    CHECK(rt.relation_hash_before.size() == 139, "all 139 relations must be hashed");
    CHECK(rt.relation_hash_before == rt.relation_hash_after, "relation hashes drifted");
    CHECK(rt.lossless, "round-trip must be lossless");

    std::set<std::string> edge_subjects;
    bool nodata_reason = false;
    bool unknown_quarantine_checked = false;
    for (const auto& q : snap1.quads) {
        if (q.t.o.find("rdf-syntax-ns#Statement") != std::string::npos) {
            edge_subjects.insert(q.t.s);
        }
        if (q.t.p.find("nodataReason") != std::string::npos &&
            q.t.o.find("edge-valid-time-absent") != std::string::npos) {
            nodata_reason = true;
        }
    }
    CHECK(edge_subjects.size() == 3, "each edge (including parallel) needs its own reification node");
    CHECK(nodata_reason, "NODATA annotation for absent edge valid time must survive export");

    // Unknown predicates are quarantined, never dropped and never reparsed away.
    const auto parsed = rdf::parse_ntriples(
        snap1.canonical_ntriples +
        "<urn:cyber:edge:injected> <urn:evil:bogus> <urn:cyber:sym:deadbeef> .\n");
    CHECK(parsed.ok && parsed.dropped == 0, "snapshot reparse must not drop lines");
    CHECK(parsed.quarantined_predicates.size() == 1 &&
              parsed.quarantined_predicates[0] == "urn:evil:bogus",
          "unknown predicate must be quarantined exactly once");
    for (const auto& t : parsed.triples) {
        if (t.p == "<urn:evil:bogus>") unknown_quarantine_checked = true;
    }
    CHECK(unknown_quarantine_checked, "triple with unknown predicate must be preserved");
    return true;
}

/* ==========================================================================
 * Valid snapshot passes through the production seam (including KG overload)
 * ========================================================================== */

std::vector<Triple> kg_export_shapes() {
    const std::string NodeShape = iri("NodeShape");
    const std::string CidShape = iri("CidShape");
    const std::string KindShape = iri("KindShape");
    const std::string NameShape = iri("NameShape");
    const std::string EdgeShape = iri("EdgeShape");
    const std::string ConfShape = iri("ConfShape");
    return {
        T(NodeShape, RDF_TYPE, sh("NodeShape")),
        T(NodeShape, sh("targetClass"), cyber_iri("Node")),
        T(NodeShape, sh("property"), CidShape),
        T(NodeShape, sh("property"), KindShape),
        T(NodeShape, sh("property"), NameShape),
        T(CidShape, sh("path"), cyber_iri("cid")),
        T(CidShape, sh("minCount"), int_lit("1")),
        T(CidShape, sh("maxCount"), int_lit("1")),
        T(CidShape, sh("datatype"), xsd("string")),
        T(KindShape, sh("path"), cyber_iri("kind")),
        T(KindShape, sh("minCount"), int_lit("1")),
        T(KindShape, sh("datatype"), xsd("string")),
        T(NameShape, sh("path"), cyber_iri("name")),
        T(NameShape, sh("minCount"), int_lit("1")),
        T(NameShape, sh("datatype"), xsd("string")),
        T(EdgeShape, RDF_TYPE, sh("NodeShape")),
        T(EdgeShape, sh("targetClass"), ("<" + std::string(kRdfNs) + "Statement>")),
        T(EdgeShape, sh("property"), ConfShape),
        T(ConfShape, sh("path"), cyber_iri("confidenceQ8")),
        T(ConfShape, sh("minCount"), int_lit("1")),
        T(ConfShape, sh("maxCount"), int_lit("1")),
        T(ConfShape, sh("datatype"), xsd("unsignedByte")),
    };
}

bool test_valid_snapshot_passes_through_wiring() {
    const auto kg = build_kg_fixture();
    rdf::IriMap iri;
    const auto shapes = kg_export_shapes();

    const auto result = rdf::run_wiring(kg, iri, shapes);
    CHECK(result.report.ok, "KG export shape graph must be well-formed: " + result.report.error);
    CHECK(result.conforms, "valid KG export snapshot must conform");
    CHECK(result.report.violations.empty(), "valid snapshot has zero violations");
    CHECK(result.ok, "wiring must be ok for valid snapshot: " + result.error);
    CHECK(result.report.shapes_checked == 6,
          "expected 6 shape definitions, got " + std::to_string(result.report.shapes_checked));
    CHECK(result.report.focus_nodes_checked > 0, "KG export must select focus nodes");
    CHECK(is_sha256_hex(result.report.receipt_sha256), "SHACL receipt must be sha256");
    CHECK(is_sha256_hex(result.owl_rl.receipt_sha256), "OWL-A receipt must be sha256");
    CHECK(is_sha256_hex(result.receipt_sha256), "wiring receipt must be sha256");
    CHECK(quads_equal(result.operational_quads, rdf::project_kg(kg, iri).quads),
          "operational view must equal the projection snapshot");
    CHECK(result.analysis_quads.size() ==
              result.operational_quads.size() + result.inferred_quads.size(),
          "analysis view must be base + inferred-only");

    // Full HyperKG export through the operational validation wrapper.
    const auto receipt = rdf::validate_operational(result.operational_quads, shapes);
    CHECK(receipt.ok && receipt.conforms, "operational validation receipt must conform");
    CHECK(receipt.report_sha256 == result.report.receipt_sha256,
          "receipt_sha256 must bind the SHACL report");

    // Determinism: same KG, same shapes, same receipts.
    const auto result2 = rdf::run_wiring(kg, iri, shapes);
    CHECK(result2.receipt_sha256 == result.receipt_sha256,
          "wiring receipt must be deterministic");
    return true;
}

/* ==========================================================================
 * >=30 seeded violations per SHACL core shape
 * ========================================================================== */

struct SeededFixture {
    const char* name;
    std::vector<Triple> shapes;
    std::vector<Triple> data;
    std::vector<std::string> focuses;
    std::string shape;
    std::string path;
    const char* component;
};

SeededFixture datatype_fixture() {
    SeededFixture f;
    f.name = "datatype";
    f.shape = iri("AgeShape");
    f.path = iri("age");
    f.component = "sh:datatype";
    f.shapes = {
        T(iri("ThingShape"), RDF_TYPE, sh("NodeShape")),
        T(iri("ThingShape"), sh("targetClass"), iri("Thing")),
        T(iri("ThingShape"), sh("property"), f.shape),
        T(f.shape, sh("path"), f.path),
        T(f.shape, sh("minCount"), int_lit("1")),
        T(f.shape, sh("maxCount"), int_lit("1")),
        T(f.shape, sh("datatype"), xsd("integer")),
    };
    for (int i = 0; i < 30; ++i) {
        const std::string n = iri("n" + std::to_string(i));
        f.focuses.push_back(n);
        f.data.push_back(T(n, RDF_TYPE, iri("Thing")));
        std::string bad;
        switch (i % 6) {
            case 0: bad = plain("not-an-int"); break;
            case 1: bad = typed("abc", xsd("integer")); break;
            case 2: bad = iri("value"); break;
            case 3: bad = typed("30", xsd("string")); break;
            case 4: bad = "\"30\"@en"; break;
            default: bad = "_:value"; break;
        }
        f.data.push_back(T(n, f.path, bad));
    }
    return f;
}

SeededFixture class_fixture() {
    SeededFixture f;
    f.name = "class";
    f.shape = iri("OwnerShape");
    f.path = iri("owner");
    f.component = "sh:class";
    f.shapes = {
        T(iri("ThingShape"), RDF_TYPE, sh("NodeShape")),
        T(iri("ThingShape"), sh("targetClass"), iri("Thing")),
        T(iri("ThingShape"), sh("property"), f.shape),
        T(f.shape, sh("path"), f.path),
        T(f.shape, sh("minCount"), int_lit("1")),
        T(f.shape, sh("maxCount"), int_lit("1")),
        T(f.shape, sh("class"), iri("Person")),
    };
    for (int i = 0; i < 30; ++i) {
        const std::string n = iri("n" + std::to_string(i));
        const std::string v = iri("v" + std::to_string(i));
        f.focuses.push_back(n);
        f.data.push_back(T(n, RDF_TYPE, iri("Thing")));
        switch (i % 5) {
            case 4:
                f.data.push_back(T(n, f.path, plain("not-a-person")));
                break;
            case 1:
                f.data.push_back(T(n, f.path, v));
                f.data.push_back(T(v, RDF_TYPE, iri("Robot")));
                break;
            case 2:
                f.data.push_back(T(n, f.path, v));
                f.data.push_back(T(v, RDF_TYPE, iri("Thing")));
                break;
            default:
                f.data.push_back(T(n, f.path, v));
                break;
        }
    }
    return f;
}

SeededFixture mincount_fixture() {
    SeededFixture f;
    f.name = "minCount";
    f.shape = iri("NameShape");
    f.path = iri("name");
    f.component = "sh:minCount";
    f.shapes = {
        T(iri("ThingShape"), RDF_TYPE, sh("NodeShape")),
        T(iri("ThingShape"), sh("targetClass"), iri("Thing")),
        T(iri("ThingShape"), sh("property"), f.shape),
        T(f.shape, sh("path"), f.path),
        T(f.shape, sh("minCount"), int_lit("1")),
    };
    for (int i = 0; i < 30; ++i) {
        const std::string n = iri("n" + std::to_string(i));
        f.focuses.push_back(n);
        f.data.push_back(T(n, RDF_TYPE, iri("Thing")));
        f.data.push_back(T(n, iri("label"), plain("L" + std::to_string(i))));
    }
    return f;
}

SeededFixture maxcount_fixture() {
    SeededFixture f;
    f.name = "maxCount";
    f.shape = iri("TagShape");
    f.path = iri("tag");
    f.component = "sh:maxCount";
    f.shapes = {
        T(iri("ThingShape"), RDF_TYPE, sh("NodeShape")),
        T(iri("ThingShape"), sh("targetClass"), iri("Thing")),
        T(iri("ThingShape"), sh("property"), f.shape),
        T(f.shape, sh("path"), f.path),
        T(f.shape, sh("minCount"), int_lit("1")),
        T(f.shape, sh("maxCount"), int_lit("1")),
    };
    for (int i = 0; i < 30; ++i) {
        const std::string n = iri("n" + std::to_string(i));
        f.focuses.push_back(n);
        f.data.push_back(T(n, RDF_TYPE, iri("Thing")));
        f.data.push_back(T(n, f.path, plain("a" + std::to_string(i))));
        f.data.push_back(T(n, f.path, plain("b" + std::to_string(i))));
    }
    return f;
}

SeededFixture or_fixture() {
    SeededFixture f;
    f.name = "or";
    f.shape = iri("CodeShape");
    f.path = iri("code");
    f.component = "sh:or";
    f.shapes = {
        T(iri("ThingShape"), RDF_TYPE, sh("NodeShape")),
        T(iri("ThingShape"), sh("targetClass"), iri("Thing")),
        T(iri("ThingShape"), sh("property"), f.shape),
        T(f.shape, sh("path"), f.path),
        T(f.shape, sh("minCount"), int_lit("1")),
        T(f.shape, sh("maxCount"), int_lit("1")),
        T(f.shape, sh("or"), "_:or_head"),
        T("_:or_head", RDF_FIRST, iri("OrStringShape")),
        T("_:or_head", RDF_REST, "_:or_tail"),
        T("_:or_tail", RDF_FIRST, iri("OrIntShape")),
        T("_:or_tail", RDF_REST, RDF_NIL),
        T(iri("OrStringShape"), sh("datatype"), xsd("string")),
        T(iri("OrIntShape"), sh("datatype"), xsd("integer")),
    };
    for (int i = 0; i < 30; ++i) {
        const std::string n = iri("n" + std::to_string(i));
        f.focuses.push_back(n);
        f.data.push_back(T(n, RDF_TYPE, iri("Thing")));
        std::string bad;
        switch (i % 5) {
            case 0: bad = typed("true", xsd("boolean")); break;
            case 1: bad = iri("codeIRI"); break;
            case 2: bad = "_:codeNode"; break;
            case 3: bad = typed("3.14", xsd("decimal")); break;
            default: bad = typed("12", xsd("unsignedLong")); break;
        }
        f.data.push_back(T(n, f.path, bad));
    }
    return f;
}

SeededFixture node_fixture() {
    SeededFixture f;
    f.name = "node";
    f.shape = iri("ChildLinkShape");
    f.path = iri("child");
    f.component = "sh:node";
    f.shapes = {
        T(iri("ThingShape"), RDF_TYPE, sh("NodeShape")),
        T(iri("ThingShape"), sh("targetClass"), iri("Thing")),
        T(iri("ThingShape"), sh("property"), f.shape),
        T(f.shape, sh("path"), f.path),
        T(f.shape, sh("minCount"), int_lit("1")),
        T(f.shape, sh("maxCount"), int_lit("1")),
        T(f.shape, sh("node"), iri("ChildShape")),
        T(iri("ChildShape"), RDF_TYPE, sh("NodeShape")),
        T(iri("ChildShape"), sh("class"), iri("Person")),
        T(iri("ChildShape"), sh("property"), iri("ChildNameShape")),
        T(iri("ChildNameShape"), sh("path"), iri("name")),
        T(iri("ChildNameShape"), sh("minCount"), int_lit("1")),
        T(iri("ChildNameShape"), sh("maxCount"), int_lit("1")),
        T(iri("ChildNameShape"), sh("datatype"), xsd("string")),
    };
    for (int i = 0; i < 30; ++i) {
        const std::string n = iri("n" + std::to_string(i));
        const std::string c = iri("c" + std::to_string(i));
        f.focuses.push_back(n);
        f.data.push_back(T(n, RDF_TYPE, iri("Thing")));
        f.data.push_back(T(n, f.path, c));
        if (i % 3 == 1) f.data.push_back(T(c, RDF_TYPE, iri("Robot")));
        if (i % 3 == 2) f.data.push_back(T(c, RDF_TYPE, iri("Person")));
    }
    return f;
}

bool check_seeded_fixture(const SeededFixture& f) {
    std::vector<Quad> data;
    for (const auto& t : f.data) data.push_back(Q(t));
    const auto miss = rdf::run_wiring(data, f.shapes);
    CHECK(miss.report.ok, std::string(f.name) + " shape graph malformed: " + miss.report.error);
    CHECK(!miss.conforms, std::string(f.name) + " seeded invalid data must not conform");
    CHECK(is_sha256_hex(miss.report.receipt_sha256),
          std::string(f.name) + " report receipt missing");

    for (const auto& focus : f.focuses) {
        std::size_t count = 0;
        bool exact = false;
        for (const auto& v : miss.report.violations) {
            if (v.focus_node == focus && v.component == f.component) ++count;
            if (v.focus_node == focus && v.shape == f.shape && v.path == f.path &&
                v.component == f.component) {
                exact = true;
            }
        }
        CHECK(exact, std::string(f.name) + " violation missed for " + focus);
        CHECK(count == 1, std::string(f.name) + " expected 1 violation for " + focus +
                              ", got " + std::to_string(count));
    }
    // A violation never drops the node from the operational graph.
    CHECK(quads_equal(miss.operational_quads, data),
          std::string(f.name) + " validation must not drop or mutate triples");
    return true;
}

/* CW_A17_SHACL_VACUOUS: every shape must pass a valid snapshot and reject
 * >=30 seeded invalid nodes; a shape that accepts both is the failure. */
bool test_30_seeded_violations_per_shape() {
    return check_seeded_fixture(datatype_fixture()) &&
           check_seeded_fixture(class_fixture()) &&
           check_seeded_fixture(mincount_fixture()) &&
           check_seeded_fixture(maxcount_fixture()) &&
           check_seeded_fixture(or_fixture()) &&
           check_seeded_fixture(node_fixture());
}

/* ==========================================================================
 * OWL-RL separate inferred graph, no triple drop, 0 operational verdict change
 * ========================================================================== */

std::vector<Quad> owl_fixture_quads() {
    return {
        Q(T(iri("A"), RDFS_SUBCLASS, iri("B"))),
        Q(T(iri("B"), RDFS_SUBCLASS, iri("C"))),
        Q(T(iri("D"), owl("equivalentClass"), iri("A"))),
        Q(T(iri("p"), RDFS_SUBPROP, iri("q"))),
        Q(T(iri("q"), RDFS_SUBPROP, iri("r"))),
        Q(T(iri("hasParent"), owl("equivalentProperty"), iri("parent"))),
        Q(T(iri("p"), RDFS_DOMAIN, iri("Dom"))),
        Q(T(iri("r"), RDFS_RANGE, iri("Range"))),
        Q(T(iri("ancestor"), RDF_TYPE, owl("TransitiveProperty"))),
        Q(T(iri("x"), RDF_TYPE, iri("A"))),
        Q(T(iri("x"), iri("p"), iri("y"))),
        Q(T(iri("x"), iri("parent"), iri("y"))),
        Q(T(iri("x"), iri("ancestor"), iri("y"))),
        Q(T(iri("y"), iri("ancestor"), iri("z"))),
        Q(T(iri("z"), iri("ancestor"), iri("w"))),
    };
}

bool test_owl_rl_separate_graph_and_verdict_unchanged() {
    const std::vector<Quad> base = owl_fixture_quads();
    const std::string base_nt = rdf::to_ntriples(base);
    const std::string query =
        "SELECT DISTINCT ?x WHERE { ?x <" + std::string(kRdfNs) + "type> <urn:ex:C> }";

    const auto verdict_before = rdf::sparql_query(base, query);
    CHECK(verdict_before.ok, "base SPARQL verdict failed: " + verdict_before.error);
    CHECK(verdict_before.rows.empty(), "base must not already expose inferred type C");

    // A shape targeted at inferred-only class D conforms on base (zero focus);
    // seeing it on the combined view is the positive analysis control.
    const std::vector<Triple> shapes = {
        T(iri("DShape"), RDF_TYPE, sh("NodeShape")),
        T(iri("DShape"), sh("targetClass"), iri("D")),
        T(iri("DShape"), sh("property"), iri("NoteShape")),
        T(iri("NoteShape"), sh("path"), iri("note")),
        T(iri("NoteShape"), sh("minCount"), int_lit("1")),
        T(iri("NoteShape"), sh("datatype"), xsd("string")),
    };

    const auto w = rdf::run_wiring(base, shapes);
    CHECK(w.report.ok, "wiring shape graph malformed: " + w.report.error);
    CHECK(w.owl_rl.ok, "OWL-RL batch failed: " + w.owl_rl.error);
    CHECK(!w.owl_rl.contradiction && !w.owl_rl.capped, "unexpected OWL-RL flags");
    CHECK(w.owl_rl.graph == std::string(rdf::kInferredGraphIri),
          "inferred graph name must be urn:cyber:graph:inferred:owl-rl");
    CHECK(!w.inferred_quads.empty(), "fixture must derive inferred triples");
    CHECK(w.conforms, "operational base must conform (no inferred D focus)");
    CHECK(w.report.focus_nodes_checked == 0,
          "operational SHACL must not see inferred-only class D");
    CHECK(quads_equal(w.operational_quads, base), "operational view must be exact base quads");
    CHECK(rdf::to_ntriples(w.operational_quads) == base_nt,
          "operational view bytes changed after OWL-RL");
    CHECK(quads_equal(w.owl_rl.operational_quads, base),
          "OWL-RL receipt operational quads must equal base");
    CHECK(w.owl_rl.base_sha256 == cyber::core::sha256_hex(base_nt),
          "OWL-RL base receipt must bind base quads");
    CHECK(is_sha256_hex(w.owl_rl.inferred_sha256) &&
              is_sha256_hex(w.owl_rl.combined_sha256) &&
              is_sha256_hex(w.owl_rl.receipt_sha256) &&
              is_sha256_hex(w.receipt_sha256),
          "OWL-RL/wiring receipts must be sha256");

    std::set<std::tuple<std::string, std::string, std::string>> base_set;
    for (const auto& q : base) base_set.emplace(q.t.s, q.t.p, q.t.o);
    for (const auto& q : w.inferred_quads) {
        CHECK(q.graph == std::string(rdf::kInferredGraphIri),
              "inferred quad escaped into another graph");
        CHECK(base_set.count({q.t.s, q.t.p, q.t.o}) == 0,
              "inferred triple overlaps asserted base");
    }
    CHECK(w.owl_rl.operational_quads.size() == base.size(),
          "OWL-RL dropped or added base quads");
    CHECK(w.analysis_quads.size() == base.size() + w.inferred_quads.size(),
          "analysis view must be base + inferred only");

    // Operational verdict is unchanged; analysis-only combined view sees the
    // inferred type (positive control).
    const auto verdict_after = rdf::sparql_query(w.operational_quads, query);
    CHECK(verdict_after.ok, "operational SPARQL verdict failed: " + verdict_after.error);
    CHECK(verdict_after.rows.size() == verdict_before.rows.size() && verdict_after.rows.empty(),
          "OWL-RL changed an operational verdict");
    const auto combined = rdf::sparql_query(w.analysis_quads, query);
    CHECK(combined.ok && combined.rows.size() == 1,
          "analysis-only combined view must expose inferred type C row");
    CHECK(combined.rows[0].find("x") != nullptr &&
              *combined.rows[0].find("x") == iri("x"),
          "combined view must bind inferred subject x");

    const auto analysis_report = shacl::validate(w.analysis_quads, shapes);
    CHECK(analysis_report.ok && !analysis_report.conforms,
          "analysis-only validation must report inferred D focus violation");
    CHECK(analysis_report.focus_nodes_checked == 1,
          "analysis-only validation must see one inferred focus");

    // Determinism under input order permutation.
    std::vector<Quad> reversed = base;
    std::reverse(reversed.begin(), reversed.end());
    const auto w2 = rdf::run_wiring(reversed, shapes);
    CHECK(w2.receipt_sha256 == w.receipt_sha256,
          "wiring receipt must be permutation-invariant");
    CHECK(quads_equal(w2.owl_rl.inferred_quads, w.inferred_quads),
          "inferred quads must be permutation-invariant (canonical order)");
    CHECK(rdf::to_ntriples(reversed) == base_nt,
          "base N-Triples serialization must be canonical/sorted");
    return true;
}

/* ==========================================================================
 * Malformed inputs typed, RED contradiction, cap NODATA, deterministic receipts
 * ========================================================================== */

bool test_malformed_red_cap_and_deterministic_receipts() {
    const std::string S = iri("S");
    const std::string P = iri("P");
    const std::vector<Triple> good_shapes = {
        T(S, RDF_TYPE, sh("NodeShape")),
        T(S, sh("targetClass"), iri("Thing")),
        T(S, sh("property"), P),
        T(P, sh("path"), iri("p")),
        T(P, sh("minCount"), int_lit("1")),
    };
    const std::vector<Triple> good_data = {
        T(iri("ok"), RDF_TYPE, iri("Thing")),
        T(iri("ok"), iri("p"), plain("v")),
    };

    // Malformed shape: unsupported sh:closed must fail closed, typed receipt.
    {
        auto bad_shapes = good_shapes;
        bad_shapes.push_back(T(P, sh("closed"), typed("true", xsd("boolean"))));
        const auto r = shacl::validate(good_data, bad_shapes);
        CHECK(!r.ok && !r.conforms, "unsupported sh:closed must fail closed");
        CHECK(r.error.rfind("NODATA:shacl-shape:", 0) == 0,
              "malformed shape must be typed NODATA:shacl-shape, got " + r.error);
        CHECK(is_sha256_hex(r.receipt_sha256), "malformed report still needs receipt");
        auto reversed_shapes = bad_shapes;
        std::reverse(reversed_shapes.begin(), reversed_shapes.end());
        const auto r2 = shacl::validate(good_data, reversed_shapes);
        CHECK(r2.receipt_sha256 == r.receipt_sha256,
              "malformed-shape receipt must be permutation-invariant");
    }

    // Malformed data term: typed NODATA:shacl-data:malformed-term.
    {
        const std::vector<Triple> bad_data = {
            T(iri("ok"), RDF_TYPE, iri("Thing")),
            T(iri("ok"), iri("p"), "not-an-ntriples-term"),
        };
        const auto r = shacl::validate(bad_data, good_shapes);
        CHECK(!r.ok && !r.conforms, "malformed data must fail closed");
        CHECK(r.error == "NODATA:shacl-data:malformed-term",
              "expected NODATA:shacl-data:malformed-term, got " + r.error);
        CHECK(is_sha256_hex(r.receipt_sha256), "malformed-data report needs receipt");
    }

    // Valid report receipts: order-invariant, change-sensitive.
    {
        const auto a = shacl::validate(good_data, good_shapes);
        CHECK(a.ok && a.conforms, "valid fixture must conform: " + a.error);
        auto reversed_data = good_data;
        std::reverse(reversed_data.begin(), reversed_data.end());
        auto reversed_shapes = good_shapes;
        std::reverse(reversed_shapes.begin(), reversed_shapes.end());
        const auto b = shacl::validate(reversed_data, reversed_shapes);
        CHECK(b.receipt_sha256 == a.receipt_sha256,
              "SHACL receipt must not depend on triple order");
        CHECK(a.data_sha256 == b.data_sha256 && a.shapes_sha256 == b.shapes_sha256,
              "input digests must be order-independent");

        std::vector<Triple> changed_data = good_data;
        changed_data.push_back(T(iri("ok"), iri("extra"), plain("x")));
        const auto c = shacl::validate(changed_data, good_shapes);
        CHECK(c.data_sha256 != a.data_sha256, "changed data must change data_sha256");
        CHECK(c.receipt_sha256 != a.receipt_sha256, "changed data must change receipt");

        auto changed_shapes = good_shapes;
        changed_shapes.push_back(T(P, sh("maxCount"), int_lit("2")));
        const auto d = shacl::validate(good_data, changed_shapes);
        CHECK(d.shapes_sha256 != a.shapes_sha256, "changed shapes must change shapes_sha256");
        CHECK(d.receipt_sha256 != a.receipt_sha256, "changed shapes must change receipt");
    }

    // OWL-RL materialisation cap: typed NODATA and zero partial inferred triples.
    {
        const auto base = owl_fixture_quads();
        rdf::OwlRlOptions opts;
        opts.max_inferred = 1;
        const auto w = rdf::run_wiring(base, good_shapes, opts);
        CHECK(!w.ok, "capped OWL-RL must make wiring not-ok");
        CHECK(w.owl_rl.capped && w.owl_rl.error == "NODATA:materialisation-cap",
              "cap must be typed NODATA:materialisation-cap, got " + w.owl_rl.error);
        CHECK(w.inferred_quads.empty(), "capped inference must not emit partial triples");
        CHECK(quads_equal(w.operational_quads, base), "capped inference must keep base untouched");
        CHECK(w.error == "NODATA:materialisation-cap",
              "wiring must surface owl cap error, got " + w.error);
    }

    // OWL-RL contradiction: typed RED, zero inferred triples, base preserved.
    {
        const std::vector<Quad> base = {
            Q(T(iri("C1"), owl("disjointWith"), iri("C2"))),
            Q(T(iri("i"), RDF_TYPE, iri("C1"))),
            Q(T(iri("i"), RDF_TYPE, iri("C2"))),
        };
        const auto w = rdf::run_wiring(base, good_shapes);
        CHECK(!w.ok, "contradictory OWL-RL must make wiring not-ok");
        CHECK(w.owl_rl.contradiction && !w.owl_rl.capped,
              "disjoint classes must be flagged as contradiction");
        CHECK(w.error.rfind("RED:owl-rl-contradiction:disjoint-classes", 0) == 0,
              "unexpected contradiction error: " + w.error);
        CHECK(w.inferred_quads.empty(), "contradiction must emit zero inferred triples");
        CHECK(quads_equal(w.operational_quads, base), "contradiction must preserve base quads");
        CHECK(w.report.ok,
              "SHACL still runs independently of the OWL-RL contradiction");

        // Deterministic across permutation, and distinct from base change.
        std::vector<Quad> reversed = base;
        std::reverse(reversed.begin(), reversed.end());
        const auto w2 = rdf::run_wiring(reversed, good_shapes);
        CHECK(w2.receipt_sha256 == w.receipt_sha256,
              "RED wiring receipt must be deterministic");
        std::vector<Quad> changed = base;
        changed.push_back(Q(T(iri("extra"), iri("p"), plain("v"))));
        const auto w3 = rdf::run_wiring(changed, good_shapes);
        CHECK(w3.receipt_sha256 != w.receipt_sha256,
              "changed base must change wiring receipt");
    }
    return true;
}

/* ==========================================================================
 * Out-of-subset OWL construct: typed NODATA through the production seam.
 * CW_A17_OWL_LEAK: the inferred graph stays empty and the base is untouched.
 * ========================================================================== */

bool test_unsupported_owl_construct_through_wiring() {
    const std::string S = iri("S");
    const std::string P = iri("P");
    const std::vector<Triple> shapes = {
        T(S, RDF_TYPE, sh("NodeShape")),
        T(S, sh("targetClass"), iri("Thing")),
        T(S, sh("property"), P),
        T(P, sh("path"), iri("p")),
        T(P, sh("minCount"), int_lit("1")),
    };
    const std::vector<Quad> base = {
        Q(T(iri("ok"), RDF_TYPE, iri("Thing"))),
        Q(T(iri("ok"), iri("p"), plain("v"))),
        Q(T(iri("p"), owl("hasSelf"), plain("true"))),
    };
    const auto w = rdf::run_wiring(base, shapes);
    CHECK(!w.ok, "unsupported OWL construct must make the wiring not-ok");
    CHECK(w.owl_rl.error.rfind("NODATA:owl-rl-unsupported:", 0) == 0,
          "expected typed NODATA:owl-rl-unsupported, got " + w.owl_rl.error);
    CHECK(w.owl_rl.unsupported.size() == 1 &&
              w.owl_rl.unsupported[0] == owl("hasSelf"),
          "unsupported construct IRI must be reported");
    CHECK(w.inferred_quads.empty(), "unsupported construct must not emit inferred quads");
    CHECK(quads_equal(w.operational_quads, base), "base must be untouched");
    CHECK(w.report.ok, "SHACL must still run independently");

    std::vector<Quad> reversed = base;
    std::reverse(reversed.begin(), reversed.end());
    const auto w2 = rdf::run_wiring(reversed, shapes);
    CHECK(w2.receipt_sha256 == w.receipt_sha256,
          "unsupported-construct wiring receipt must be deterministic");
    return true;
}

} // namespace

int main() {
    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"projection_roundtrip_and_parallel_edges", test_projection_roundtrip_and_parallel_edges},
        {"valid_snapshot_passes_through_wiring", test_valid_snapshot_passes_through_wiring},
        {"30_seeded_violations_per_shape", test_30_seeded_violations_per_shape},
        {"owl_rl_separate_graph_and_verdict_unchanged",
         test_owl_rl_separate_graph_and_verdict_unchanged},
        {"malformed_red_cap_and_deterministic_receipts",
         test_malformed_red_cap_and_deterministic_receipts},
        {"unsupported_owl_construct_through_wiring",
         test_unsupported_owl_construct_through_wiring},
    };
    for (const auto& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) ++g_passed;
    }
    std::cout << "test_plan17_rdf_shacl_wiring: " << g_passed << " passed, " << g_failed
              << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
