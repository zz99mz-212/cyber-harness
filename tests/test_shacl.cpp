// Plan 17 Task 9 (REQ-A17-02 / REQ-A17-12 / REQ-A17-17):
//   - SHACL core subset: sh:datatype, sh:class, sh:minCount, sh:maxCount,
//     sh:or, sh:node, sh:property, sh:path (simple predicate, nested shapes);
//   - >=30 seeded invalid fixtures caught for every supported constraint;
//   - valid snapshot passes; malformed shapes rejected fail-closed;
//   - OWL-RL inferred-only graph: inferred triples are tagged into
//     urn:cyber:graph:inferred:owl-rl, never persisted into base, and
//     inference changes 0 operational verdicts.
//
// Standalone main (compiled directly by the owning slice, no shared build):
//   g++ <CXXFLAGS> tests/test_shacl.cpp src/kg/shacl.cpp
//       src/kg/rdf_projection.cpp src/kg/sparql.cpp -Lbuild -lcyber_harness ...

#include "cyber/core.hpp"
#include "cyber/rdf.hpp"
#include "cyber/rdf_projection.hpp"
#include "cyber/shacl.hpp"

#include <algorithm>
#include <functional>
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

const std::string RDF_TYPE = "<" + std::string(kRdfNs) + "type>";
const std::string RDF_FIRST = "<" + std::string(kRdfNs) + "first>";
const std::string RDF_REST = "<" + std::string(kRdfNs) + "rest>";
const std::string RDF_NIL = "<" + std::string(kRdfNs) + "nil>";
const std::string RDFS_SUBCLASS = "<" + std::string(kRdfsNs) + "subClassOf>";
const std::string RDFS_SUBPROP = "<" + std::string(kRdfsNs) + "subPropertyOf>";
const std::string RDFS_DOMAIN = "<" + std::string(kRdfsNs) + "domain>";
const std::string RDFS_RANGE = "<" + std::string(kRdfsNs) + "range>";
const std::string XSD_INTEGER = std::string(kXsdNs) + "integer";

std::string iri(const std::string& local) { return "<urn:ex:" + local + ">"; }
std::string sh(const std::string& local) { return "<" + std::string(kShNs) + local + ">"; }
std::string owl(const std::string& local) { return "<" + std::string(kOwlNs) + local + ">"; }
std::string xsd(const std::string& local) { return "<" + std::string(kXsdNs) + local + ">"; }

std::string typed(const std::string& lex, const std::string& dt_iri) {
    return "\"" + lex + "\"^^" + dt_iri;
}
std::string int_lit(const std::string& v) { return typed(v, "<" + XSD_INTEGER + ">"); }
std::string plain(const std::string& s) { return "\"" + s + "\""; }

Triple T(std::string s, std::string p, std::string o) {
    return Triple{std::move(s), std::move(p), std::move(o)};
}
Quad Q(Triple t, std::string g = "urn:ex:g") {
    return Quad{std::move(t), std::move(g)};
}

std::size_t count_violations(const shacl::ValidationReport& r, const std::string& focus,
                             const std::string& component) {
    std::size_t n = 0;
    for (const auto& v : r.violations) {
        if (v.focus_node == focus && v.component == component) ++n;
    }
    return n;
}

bool has_violation(const shacl::ValidationReport& r, const std::string& focus,
                   const std::string& shape, const std::string& path,
                   const std::string& component) {
    for (const auto& v : r.violations) {
        if (v.focus_node == focus && v.shape == shape && v.path == path &&
            v.component == component) {
            return true;
        }
    }
    return false;
}

/* ==========================================================================
 * Valid snapshot and 30-seeded-invalid fixtures per supported constraint
 * ========================================================================== */

bool test_valid_snapshot_passes() {
    const std::string Thing = iri("Thing");
    const std::string Person = iri("Person");
    const std::string Gadget = iri("Gadget");
    const std::string Entity = iri("Entity");

    const std::string ThingShape = iri("ThingShape");
    const std::string NameShape = iri("NameShape");
    const std::string AgeShape = iri("AgeShape");
    const std::string OwnerShape = iri("OwnerShape");
    const std::string FlagShape = iri("FlagShape");
    const std::string PersonShape = iri("PersonShape");
    const std::string PersonNameShape = iri("PersonNameShape");
    const std::string ChildShape = iri("ChildShape");
    const std::string ChildNameShape = iri("ChildNameShape");
    const std::string ChildLinkShape = iri("ChildLinkShape");
    const std::string CodeShape = iri("CodeShape");
    const std::string OrStringShape = iri("OrStringShape");
    const std::string OrIntShape = iri("OrIntShape");
    const std::string DirectShape = iri("DirectShape");

    std::vector<Triple> shapes = {
        T(ThingShape, RDF_TYPE, sh("NodeShape")),
        T(ThingShape, sh("targetClass"), Thing),
        T(ThingShape, sh("property"), NameShape),
        T(ThingShape, sh("property"), AgeShape),
        T(ThingShape, sh("property"), OwnerShape),
        T(ThingShape, sh("property"), FlagShape),
        T(ThingShape, sh("property"), ChildLinkShape),
        T(ThingShape, sh("property"), CodeShape),

        T(NameShape, sh("path"), iri("name")),
        T(NameShape, sh("minCount"), int_lit("1")),
        T(NameShape, sh("maxCount"), int_lit("1")),
        T(NameShape, sh("datatype"), xsd("string")),

        T(AgeShape, sh("path"), iri("age")),
        T(AgeShape, sh("minCount"), int_lit("1")),
        T(AgeShape, sh("maxCount"), int_lit("1")),
        T(AgeShape, sh("datatype"), xsd("integer")),

        T(OwnerShape, sh("path"), iri("owner")),
        T(OwnerShape, sh("minCount"), int_lit("1")),
        T(OwnerShape, sh("maxCount"), int_lit("1")),
        T(OwnerShape, sh("class"), Person),

        T(FlagShape, sh("path"), iri("flag")),
        T(FlagShape, sh("minCount"), int_lit("1")),
        T(FlagShape, sh("datatype"), xsd("boolean")),

        T(PersonShape, RDF_TYPE, sh("NodeShape")),
        T(PersonShape, sh("targetClass"), Person),
        T(PersonShape, sh("property"), PersonNameShape),
        T(PersonNameShape, sh("path"), iri("name")),
        T(PersonNameShape, sh("minCount"), int_lit("1")),
        T(PersonNameShape, sh("maxCount"), int_lit("1")),
        T(PersonNameShape, sh("datatype"), xsd("string")),

        T(ChildShape, RDF_TYPE, sh("NodeShape")),
        T(ChildShape, sh("class"), Person),
        T(ChildShape, sh("property"), ChildNameShape),
        T(ChildNameShape, sh("path"), iri("name")),
        T(ChildNameShape, sh("minCount"), int_lit("1")),
        T(ChildNameShape, sh("maxCount"), int_lit("1")),
        T(ChildNameShape, sh("datatype"), xsd("string")),

        T(ChildLinkShape, sh("path"), iri("child")),
        T(ChildLinkShape, sh("minCount"), int_lit("1")),
        T(ChildLinkShape, sh("maxCount"), int_lit("1")),
        T(ChildLinkShape, sh("node"), ChildShape),

        T(CodeShape, sh("path"), iri("code")),
        T(CodeShape, sh("minCount"), int_lit("1")),
        T(CodeShape, sh("maxCount"), int_lit("1")),
        T(CodeShape, sh("or"), "_:or_head"),
        T("_:or_head", RDF_FIRST, OrStringShape),
        T("_:or_head", RDF_REST, "_:or_tail"),
        T("_:or_tail", RDF_FIRST, OrIntShape),
        T("_:or_tail", RDF_REST, RDF_NIL),
        T(OrStringShape, sh("datatype"), xsd("string")),
        T(OrIntShape, sh("datatype"), xsd("integer")),

        T(DirectShape, RDF_TYPE, sh("NodeShape")),
        T(DirectShape, sh("targetClass"), Gadget),
        T(DirectShape, sh("class"), Entity),
    };

    std::vector<Triple> data = {
        T(iri("a"), RDF_TYPE, Thing),
        T(iri("a"), iri("name"), plain("Alpha")),
        T(iri("a"), iri("age"), int_lit("30")),
        T(iri("a"), iri("owner"), iri("p1")),
        T(iri("a"), iri("flag"), typed("true", xsd("boolean"))),
        T(iri("a"), iri("child"), iri("p2")),
        T(iri("a"), iri("code"), plain("abc")),

        T(iri("p1"), RDF_TYPE, Person),
        T(iri("p1"), iri("name"), plain("Bob")),
        T(iri("p2"), RDF_TYPE, Person),
        T(iri("p2"), iri("name"), plain("Cara")),

        T(iri("g1"), RDF_TYPE, Gadget),
        T(iri("g1"), RDF_TYPE, Entity),
    };

    const auto r = shacl::validate(data, shapes);
    CHECK(r.ok, "valid snapshot shape/data must be well-formed: " + r.error);
    CHECK(r.conforms, "valid snapshot must conform");
    CHECK(r.violations.empty(), "valid snapshot must have zero violations");
    CHECK(r.shapes_checked == 14,
          "expected 14 shape definitions, got " + std::to_string(r.shapes_checked));
    CHECK(r.focus_nodes_checked == 4,
          "expected 4 focus nodes, got " + std::to_string(r.focus_nodes_checked));

    // Quad overloads must agree.
    std::vector<Quad> dq;
    for (const auto& t : data) dq.push_back(Q(t, "urn:ex:data"));
    std::vector<Quad> sq;
    for (const auto& t : shapes) sq.push_back(Q(t, "urn:ex:shapes"));
    const auto rq = shacl::validate(dq, sq);
    CHECK(rq.ok && rq.conforms && rq.violations.empty(), "quad overload must pass too");
    const auto rqt = shacl::validate(dq, shapes);
    CHECK(rqt.ok && rqt.conforms, "quad-data/triple-shape overload must pass too");
    return true;
}

std::pair<std::vector<Triple>, std::vector<Triple>> datatype_fixture() {
    const std::string ThingShape = iri("ThingShape");
    const std::string AgeShape = iri("AgeShape");
    std::vector<Triple> shapes = {
        T(ThingShape, RDF_TYPE, sh("NodeShape")),
        T(ThingShape, sh("targetClass"), iri("Thing")),
        T(ThingShape, sh("property"), AgeShape),
        T(AgeShape, sh("path"), iri("age")),
        T(AgeShape, sh("minCount"), int_lit("1")),
        T(AgeShape, sh("maxCount"), int_lit("1")),
        T(AgeShape, sh("datatype"), xsd("integer")),
    };
    std::vector<Triple> data;
    for (int i = 0; i < 30; ++i) {
        const std::string n = iri("n" + std::to_string(i));
        data.push_back(T(n, RDF_TYPE, iri("Thing")));
        std::string bad;
        switch (i % 6) {
            case 0: bad = plain("not-an-int"); break;                 // xsd:string
            case 1: bad = typed("abc", xsd("integer")); break;        // bad lexical
            case 2: bad = iri("someValue"); break;                    // non-literal
            case 3: bad = typed("30", xsd("string")); break;          // wrong datatype
            case 4: bad = "\"30\"@en"; break;                         // langString
            default: bad = "_:valueNode"; break;                      // blank node
        }
        data.push_back(T(n, iri("age"), bad));
    }
    return {shapes, data};
}

bool test_datatype_30_seeded_invalid() {
    const auto [shapes, data] = datatype_fixture();
    const auto r = shacl::validate(data, shapes);
    CHECK(r.ok, "datatype shapes must be well-formed: " + r.error);
    CHECK(!r.conforms, "seeded invalid datatypes must not conform");
    for (int i = 0; i < 30; ++i) {
        const std::string focus = iri("n" + std::to_string(i));
        CHECK(has_violation(r, focus, iri("AgeShape"), iri("age"), "sh:datatype"),
              "datatype violation missed for seed " + std::to_string(i));
        CHECK(count_violations(r, focus, "sh:datatype") == 1,
              "exactly one datatype violation expected for seed " + std::to_string(i));
    }
    return true;
}

bool test_class_30_seeded_invalid() {
    const std::string ThingShape = iri("ThingShape");
    const std::string OwnerShape = iri("OwnerShape");
    const std::vector<Triple> shapes = {
        T(ThingShape, RDF_TYPE, sh("NodeShape")),
        T(ThingShape, sh("targetClass"), iri("Thing")),
        T(ThingShape, sh("property"), OwnerShape),
        T(OwnerShape, sh("path"), iri("owner")),
        T(OwnerShape, sh("minCount"), int_lit("1")),
        T(OwnerShape, sh("maxCount"), int_lit("1")),
        T(OwnerShape, sh("class"), iri("Person")),
    };
    std::vector<Triple> data;
    for (int i = 0; i < 30; ++i) {
        const std::string n = iri("n" + std::to_string(i));
        const std::string v = iri("v" + std::to_string(i));
        data.push_back(T(n, RDF_TYPE, iri("Thing")));
        if (i % 5 == 4) {
            data.push_back(T(n, iri("owner"), plain("not-a-person")));
        } else {
            data.push_back(T(n, iri("owner"), v));
            if (i % 5 == 1) data.push_back(T(v, RDF_TYPE, iri("Robot")));
            if (i % 5 == 2) data.push_back(T(v, RDF_TYPE, iri("Thing")));
            // i % 5 == 0 and 3: untyped
        }
    }
    const auto r = shacl::validate(data, shapes);
    CHECK(r.ok, "class shapes must be well-formed: " + r.error);
    CHECK(!r.conforms, "seeded non-instances must not conform");
    for (int i = 0; i < 30; ++i) {
        const std::string focus = iri("n" + std::to_string(i));
        CHECK(has_violation(r, focus, iri("OwnerShape"), iri("owner"), "sh:class"),
              "class violation missed for seed " + std::to_string(i));
        CHECK(count_violations(r, focus, "sh:class") == 1,
              "exactly one class violation expected for seed " + std::to_string(i));
    }
    return true;
}

bool test_mincount_30_seeded_invalid() {
    const std::string ThingShape = iri("ThingShape");
    const std::string NameShape = iri("NameShape");
    const std::vector<Triple> shapes = {
        T(ThingShape, RDF_TYPE, sh("NodeShape")),
        T(ThingShape, sh("targetClass"), iri("Thing")),
        T(ThingShape, sh("property"), NameShape),
        T(NameShape, sh("path"), iri("name")),
        T(NameShape, sh("minCount"), int_lit("1")),
    };
    std::vector<Triple> data;
    for (int i = 0; i < 30; ++i) {
        const std::string n = iri("n" + std::to_string(i));
        data.push_back(T(n, RDF_TYPE, iri("Thing")));
        // A different predicate must not satisfy the path.
        data.push_back(T(n, iri("label"), plain("L" + std::to_string(i))));
    }
    const auto r = shacl::validate(data, shapes);
    CHECK(r.ok, "minCount shapes must be well-formed: " + r.error);
    CHECK(!r.conforms, "missing required properties must not conform");
    for (int i = 0; i < 30; ++i) {
        const std::string focus = iri("n" + std::to_string(i));
        CHECK(has_violation(r, focus, iri("NameShape"), iri("name"), "sh:minCount"),
              "minCount violation missed for seed " + std::to_string(i));
        CHECK(count_violations(r, focus, "sh:minCount") == 1,
              "exactly one minCount violation expected for seed " + std::to_string(i));
    }
    return true;
}

bool test_maxcount_30_seeded_invalid() {
    const std::string ThingShape = iri("ThingShape");
    const std::string TagShape = iri("TagShape");
    const std::vector<Triple> shapes = {
        T(ThingShape, RDF_TYPE, sh("NodeShape")),
        T(ThingShape, sh("targetClass"), iri("Thing")),
        T(ThingShape, sh("property"), TagShape),
        T(TagShape, sh("path"), iri("tag")),
        T(TagShape, sh("minCount"), int_lit("1")),
        T(TagShape, sh("maxCount"), int_lit("1")),
    };
    std::vector<Triple> data;
    for (int i = 0; i < 30; ++i) {
        const std::string n = iri("n" + std::to_string(i));
        data.push_back(T(n, RDF_TYPE, iri("Thing")));
        data.push_back(T(n, iri("tag"), plain("a" + std::to_string(i))));
        data.push_back(T(n, iri("tag"), plain("b" + std::to_string(i))));
        if (i % 3 == 0) data.push_back(T(n, iri("tag"), plain("c" + std::to_string(i))));
    }
    const auto r = shacl::validate(data, shapes);
    CHECK(r.ok, "maxCount shapes must be well-formed: " + r.error);
    CHECK(!r.conforms, "over-max values must not conform");
    for (int i = 0; i < 30; ++i) {
        const std::string focus = iri("n" + std::to_string(i));
        CHECK(has_violation(r, focus, iri("TagShape"), iri("tag"), "sh:maxCount"),
              "maxCount violation missed for seed " + std::to_string(i));
        CHECK(count_violations(r, focus, "sh:maxCount") == 1,
              "exactly one maxCount violation expected for seed " + std::to_string(i));
    }
    return true;
}

bool test_or_30_seeded_invalid() {
    const std::string ThingShape = iri("ThingShape");
    const std::string CodeShape = iri("CodeShape");
    const std::string OrStringShape = iri("OrStringShape");
    const std::string OrIntShape = iri("OrIntShape");
    const std::vector<Triple> shapes = {
        T(ThingShape, RDF_TYPE, sh("NodeShape")),
        T(ThingShape, sh("targetClass"), iri("Thing")),
        T(ThingShape, sh("property"), CodeShape),
        T(CodeShape, sh("path"), iri("code")),
        T(CodeShape, sh("minCount"), int_lit("1")),
        T(CodeShape, sh("maxCount"), int_lit("1")),
        T(CodeShape, sh("or"), "_:or_head"),
        T("_:or_head", RDF_FIRST, OrStringShape),
        T("_:or_head", RDF_REST, "_:or_tail"),
        T("_:or_tail", RDF_FIRST, OrIntShape),
        T("_:or_tail", RDF_REST, RDF_NIL),
        T(OrStringShape, sh("datatype"), xsd("string")),
        T(OrIntShape, sh("datatype"), xsd("integer")),
    };
    std::vector<Triple> data;
    for (int i = 0; i < 30; ++i) {
        const std::string n = iri("n" + std::to_string(i));
        data.push_back(T(n, RDF_TYPE, iri("Thing")));
        std::string bad;
        switch (i % 5) {
            case 0: bad = typed("true", xsd("boolean")); break;
            case 1: bad = iri("codeIRI"); break;
            case 2: bad = "_:codeNode"; break;
            case 3: bad = typed("3.14", xsd("decimal")); break;
            default: bad = typed("12", xsd("unsignedLong")); break;
        }
        data.push_back(T(n, iri("code"), bad));
    }
    const auto r = shacl::validate(data, shapes);
    CHECK(r.ok, "sh:or shapes must be well-formed: " + r.error);
    CHECK(!r.conforms, "values matching no sh:or member must not conform");
    for (int i = 0; i < 30; ++i) {
        const std::string focus = iri("n" + std::to_string(i));
        CHECK(has_violation(r, focus, iri("CodeShape"), iri("code"), "sh:or"),
              "sh:or violation missed for seed " + std::to_string(i));
        CHECK(count_violations(r, focus, "sh:or") == 1,
              "exactly one sh:or violation expected for seed " + std::to_string(i));
    }

    // Positive control: each branch of sh:or accepts its own datatype.
    std::vector<Triple> good = {
        T(iri("g1"), RDF_TYPE, iri("Thing")),
        T(iri("g1"), iri("code"), plain("ok")),
        T(iri("g2"), RDF_TYPE, iri("Thing")),
        T(iri("g2"), iri("code"), int_lit("7")),
    };
    const auto rg = shacl::validate(good, shapes);
    CHECK(rg.ok && rg.conforms, "sh:or positive control must conform: " + rg.error);
    return true;
}

bool test_node_30_seeded_invalid() {
    const std::string ThingShape = iri("ThingShape");
    const std::string ChildLinkShape = iri("ChildLinkShape");
    const std::string ChildShape = iri("ChildShape");
    const std::string ChildNameShape = iri("ChildNameShape");
    const std::vector<Triple> shapes = {
        T(ThingShape, RDF_TYPE, sh("NodeShape")),
        T(ThingShape, sh("targetClass"), iri("Thing")),
        T(ThingShape, sh("property"), ChildLinkShape),
        T(ChildLinkShape, sh("path"), iri("child")),
        T(ChildLinkShape, sh("minCount"), int_lit("1")),
        T(ChildLinkShape, sh("maxCount"), int_lit("1")),
        T(ChildLinkShape, sh("node"), ChildShape),
        T(ChildShape, RDF_TYPE, sh("NodeShape")),
        T(ChildShape, sh("class"), iri("Person")),
        T(ChildShape, sh("property"), ChildNameShape),
        T(ChildNameShape, sh("path"), iri("name")),
        T(ChildNameShape, sh("minCount"), int_lit("1")),
        T(ChildNameShape, sh("maxCount"), int_lit("1")),
        T(ChildNameShape, sh("datatype"), xsd("string")),
    };
    std::vector<Triple> data;
    for (int i = 0; i < 30; ++i) {
        const std::string n = iri("n" + std::to_string(i));
        const std::string c = iri("c" + std::to_string(i));
        data.push_back(T(n, RDF_TYPE, iri("Thing")));
        data.push_back(T(n, iri("child"), c));
        if (i % 3 == 1) data.push_back(T(c, RDF_TYPE, iri("Robot")));
        if (i % 3 == 2) {
            data.push_back(T(c, RDF_TYPE, iri("Person")));
            // missing child name -> nested property shape fails
        }
    }
    const auto r = shacl::validate(data, shapes);
    CHECK(r.ok, "sh:node shapes must be well-formed: " + r.error);
    CHECK(!r.conforms, "values failing nested node shape must not conform");
    for (int i = 0; i < 30; ++i) {
        const std::string focus = iri("n" + std::to_string(i));
        CHECK(has_violation(r, focus, iri("ChildLinkShape"), iri("child"), "sh:node"),
              "sh:node violation missed for seed " + std::to_string(i));
        CHECK(count_violations(r, focus, "sh:node") == 1,
              "exactly one sh:node violation expected for seed " + std::to_string(i));
        // Nested failure must not be reported as a top-level violation of the
        // outer focus: only the sh:node finding on the parent is reported.
        CHECK(count_violations(r, focus, "sh:minCount") == 0,
              "nested minCount leaked to outer focus for seed " + std::to_string(i));
    }

    // Positive control: a proper Person child with a name conforms.
    const std::vector<Triple> good = {
        T(iri("good"), RDF_TYPE, iri("Thing")),
        T(iri("good"), iri("child"), iri("goodChild")),
        T(iri("goodChild"), RDF_TYPE, iri("Person")),
        T(iri("goodChild"), iri("name"), plain("Kid")),
    };
    const auto rg = shacl::validate(good, shapes);
    CHECK(rg.ok && rg.conforms, "sh:node positive control must conform: " + rg.error);
    return true;
}

bool test_property_30_seeded_invalid() {
    const std::string HostShape = iri("HostShape");
    const std::string PropShape = iri("PropShape");
    const std::vector<Triple> shapes = {
        T(HostShape, RDF_TYPE, sh("NodeShape")),
        T(HostShape, sh("targetClass"), iri("Thing")),
        T(HostShape, sh("property"), PropShape),
        T(PropShape, sh("path"), iri("prop")),
        T(PropShape, sh("minCount"), int_lit("1")),
        T(PropShape, sh("maxCount"), int_lit("1")),
        T(PropShape, sh("datatype"), xsd("integer")),
    };
    std::vector<Triple> data;
    for (int i = 0; i < 30; ++i) {
        const std::string n = iri("n" + std::to_string(i));
        data.push_back(T(n, RDF_TYPE, iri("Thing")));
        if (i % 2 == 1) data.push_back(T(n, iri("prop"), plain("bad")));
        // even seeds omit the required property entirely
    }
    const auto r = shacl::validate(data, shapes);
    CHECK(r.ok, "sh:property shapes must be well-formed: " + r.error);
    CHECK(!r.conforms, "seeded sh:property invalid nodes must not conform");
    for (int i = 0; i < 30; ++i) {
        const std::string focus = iri("n" + std::to_string(i));
        bool found = false;
        for (const auto& v : r.violations) {
            if (v.focus_node == focus && v.shape == iri("PropShape") &&
                v.path == iri("prop") &&
                (v.component == "sh:minCount" || v.component == "sh:datatype")) {
                found = true;
            }
        }
        CHECK(found, "sh:property violation missed for seed " + std::to_string(i));
    }
    return true;
}

bool test_path_30_seeded_invalid() {
    const std::string ThingShape = iri("ThingShape");
    const std::string NeededShape = iri("NeededShape");
    const std::vector<Triple> shapes = {
        T(ThingShape, RDF_TYPE, sh("NodeShape")),
        T(ThingShape, sh("targetClass"), iri("Thing")),
        T(ThingShape, sh("property"), NeededShape),
        T(NeededShape, sh("path"), iri("needed")),
        T(NeededShape, sh("minCount"), int_lit("1")),
        T(NeededShape, sh("maxCount"), int_lit("1")),
    };
    std::vector<Triple> data;
    for (int i = 0; i < 30; ++i) {
        const std::string n = iri("n" + std::to_string(i));
        data.push_back(T(n, RDF_TYPE, iri("Thing")));
        // Wrong predicate on the same subject must not satisfy sh:path.
        data.push_back(T(n, iri("wrong" + std::to_string(i)), plain("v")));
        if (i % 2 == 0) data.push_back(T(n, iri("alsoWrong"), plain("v")));
    }
    const auto r = shacl::validate(data, shapes);
    CHECK(r.ok, "simple sh:path shapes must be well-formed: " + r.error);
    CHECK(!r.conforms, "values on the wrong predicate must not satisfy sh:path");
    for (int i = 0; i < 30; ++i) {
        const std::string focus = iri("n" + std::to_string(i));
        CHECK(has_violation(r, focus, iri("NeededShape"), iri("needed"), "sh:minCount"),
              "sh:path violation missed for seed " + std::to_string(i));
    }
    return true;
}

/* ==========================================================================
 * Malformed shape graphs fail closed; determinism
 * ========================================================================== */

bool test_malformed_shapes_fail_closed() {
    const std::string S = iri("S");
    const std::string P = iri("P");
    const std::string P2 = iri("P2");
    const std::string Thing = iri("Thing");

    auto base = [&]() {
        return std::vector<Triple>{
            T(S, RDF_TYPE, sh("NodeShape")),
            T(S, sh("targetClass"), Thing),
            T(S, sh("property"), P),
            T(P, sh("path"), iri("p")),
            T(P, sh("minCount"), int_lit("1")),
        };
    };

    using Mut = std::function<void(std::vector<Triple>&)>;
    struct Case {
        std::string name;
        Mut mut;
        std::string expect;
    };

    auto replace_obj = [](std::vector<Triple>& v, const std::string& s,
                          const std::string& p, const std::string& new_o) {
        for (auto& t : v) {
            if (t.s == s && t.p == p) t.o = new_o;
        }
    };
    auto add_prop_shape_p2 = [&](std::vector<Triple>& v) {
        v.push_back(T(P2, sh("path"), iri("p2")));
        v.push_back(T(P2, sh("minCount"), int_lit("1")));
    };

    const std::vector<Case> cases = {
        {"unknown-constraint-sh-closed",
         [](std::vector<Triple>& v) {
             v.push_back(T(iri("P"), sh("closed"), typed("true", xsd("boolean"))));
         },
         "unsupported-predicate:"},
        {"property-shape-without-path",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("X"), RDF_TYPE, sh("PropertyShape")));
             v.push_back(T(iri("X"), sh("datatype"), xsd("integer")));
         },
         "property-shape-without-path"},
        {"cardinality-on-property-shape-missing-path",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("X"), sh("minCount"), int_lit("1")));
         },
         "cardinality-without-path"},
        {"path-literal",
         [&](std::vector<Triple>& v) { replace_obj(v, iri("P"), sh("path"), plain("p")); },
         "path-not-simple-iri"},
        {"path-blank-node-complex",
         [&](std::vector<Triple>& v) { replace_obj(v, iri("P"), sh("path"), "_:complexPath"); },
         "path-not-simple-iri"},
        {"minCount-string",
         [&](std::vector<Triple>& v) { replace_obj(v, iri("P"), sh("minCount"), plain("1")); },
         "minCount-not-integer"},
        {"minCount-negative",
         [&](std::vector<Triple>& v) {
             replace_obj(v, iri("P"), sh("minCount"), int_lit("-1"));
         },
         "minCount-negative"},
        {"minCount-decimal",
         [&](std::vector<Triple>& v) {
             replace_obj(v, iri("P"), sh("minCount"), typed("1.5", xsd("decimal")));
         },
         "minCount-not-integer"},
        {"maxCount-negative",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("P"), sh("maxCount"), int_lit("-1")));
         },
         "maxCount-negative"},
        {"min-greater-than-max",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("P"), sh("maxCount"), int_lit("0")));
         },
         "minCount-greater-than-maxCount"},
        {"minCount-on-node-shape",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("S"), sh("minCount"), int_lit("1")));
         },
         "cardinality-without-path"},
        {"datatype-not-iri",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("P"), sh("datatype"), plain("integer")));
         },
         "datatype-not-iri"},
        {"class-not-iri",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("P"), sh("class"), plain("Person")));
         },
         "class-not-iri"},
        {"node-ref-undefined",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("P"), sh("node"), iri("MissingShape")));
         },
         "undefined-node-shape"},
        {"node-ref-is-property-shape",
         [&](std::vector<Triple>& v) {
             add_prop_shape_p2(v);
             v.push_back(T(iri("P"), sh("node"), P2));
         },
         "node-ref-is-property-shape"},
        {"or-list-malformed-missing-rest",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("P"), sh("or"), "_:l0"));
             v.push_back(T("_:l0", RDF_FIRST, iri("OrShape")));
         },
         "malformed-rdf-list"},
        {"or-list-cyclic",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("P"), sh("or"), "_:l1"));
             v.push_back(T("_:l1", RDF_FIRST, iri("OrShape")));
             v.push_back(T("_:l1", RDF_REST, "_:l2"));
             v.push_back(T("_:l2", RDF_FIRST, iri("OrShape2")));
             v.push_back(T("_:l2", RDF_REST, "_:l1"));
         },
         "cyclic-rdf-list"},
        {"or-list-empty",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("P"), sh("or"), RDF_NIL));
         },
         "empty-or-list"},
        {"or-list-member-literal",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("P"), sh("or"), "_:l1"));
             v.push_back(T("_:l1", RDF_FIRST, plain("not-a-shape")));
             v.push_back(T("_:l1", RDF_REST, RDF_NIL));
         },
         "or-member-not-shape"},
        {"or-member-undefined",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("P"), sh("or"), "_:l1"));
             v.push_back(T("_:l1", RDF_FIRST, iri("MissingShape")));
             v.push_back(T("_:l1", RDF_REST, RDF_NIL));
         },
         "undefined-or-shape"},
        {"or-member-is-property-shape",
         [&](std::vector<Triple>& v) {
             add_prop_shape_p2(v);
             v.push_back(T(iri("P"), sh("or"), "_:l1"));
             v.push_back(T("_:l1", RDF_FIRST, P2));
             v.push_back(T("_:l1", RDF_REST, RDF_NIL));
         },
         "or-member-is-property-shape"},
        {"property-ref-undefined",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("S"), sh("property"), iri("GhostShape")));
         },
         "undefined-property-shape"},
        {"property-ref-without-path",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("NoPath"), sh("datatype"), xsd("string")));
             v.push_back(T(iri("S"), sh("property"), iri("NoPath")));
         },
         "property-ref-without-path"},
        {"property-on-property-shape",
         [&](std::vector<Triple>& v) {
             add_prop_shape_p2(v);
             v.push_back(T(iri("P"), sh("property"), P2));
         },
         "property-on-property-shape"},
        {"empty-shape",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("E"), RDF_TYPE, sh("NodeShape")));
             v.push_back(T(iri("E"), sh("targetClass"), Thing));
         },
         "empty-shape"},
        {"recursive-node-shape",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("P"), sh("node"), iri("C")));
             v.push_back(T(iri("C"), RDF_TYPE, sh("NodeShape")));
             v.push_back(T(iri("C"), sh("node"), iri("S")));
         },
         "recursive-shape"},
        {"conflicting-shape-types",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("S"), RDF_TYPE, sh("PropertyShape")));
         },
         "conflicting-shape-types"},
        {"node-shape-with-path",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("S"), sh("path"), iri("extraPath")));
         },
         "node-shape-with-path"},
        {"targetClass-literal",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("S"), sh("targetClass"), plain("Thing")));
         },
         "targetClass-not-iri"},
        {"duplicate-path",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("P"), sh("path"), iri("p2")));
         },
         "duplicate-path"},
        {"duplicate-datatype",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("P"), sh("datatype"), xsd("integer")));
             v.push_back(T(iri("P"), sh("datatype"), xsd("string")));
         },
         "duplicate-datatype"},
        {"duplicate-minCount",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("P"), sh("minCount"), int_lit("2")));
         },
         "duplicate-minCount"},
        {"list-cell-is-shape",
         [&](std::vector<Triple>& v) {
             v.push_back(T("_:l0", RDF_FIRST, iri("OrShape")));
             v.push_back(T("_:l0", RDF_REST, RDF_NIL));
             v.push_back(T("_:l0", sh("class"), iri("Thing")));
         },
         "list-cell-is-shape"},
        {"unsupported-type",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("S"), RDF_TYPE, iri("OtherType")));
         },
         "unsupported-type"},
        {"malformed-term-in-shape",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("S"), iri("junk"), "not-an-ntriples-term"));
         },
         "malformed-term"},
        {"unsupported-predicate-rdfs-subclass",
         [&](std::vector<Triple>& v) {
             v.push_back(T(iri("Thing"), RDFS_SUBCLASS, iri("Other")));
         },
         "unsupported-predicate:"},
    };

    std::vector<Triple> data = {
        T(iri("x"), RDF_TYPE, Thing),
        T(iri("x"), iri("p"), plain("value")),
    };

    for (const auto& c : cases) {
        std::vector<Triple> shapes = base();
        c.mut(shapes);
        const auto r = shacl::validate(data, shapes);
        CHECK(!r.ok, c.name + ": malformed shape must not be ok");
        CHECK(!r.conforms, c.name + ": malformed shape must fail closed (!conforms)");
        CHECK(r.violations.empty(), c.name + ": malformed shapes produce no vacuous pass");
        CHECK(r.error.rfind("NODATA:shacl-shape:", 0) == 0,
              c.name + ": typed shape error expected, got: " + r.error);
        CHECK(r.error.find(c.expect) != std::string::npos,
              c.name + ": expected '" + c.expect + "' in " + r.error);
    }

    // Malformed data term fails closed too, with a data-specific typed reason.
    {
        std::vector<Triple> shapes = base();
        std::vector<Triple> bad_data = {T(iri("x"), iri("p"), "not-an-ntriples-term")};
        const auto r = shacl::validate(bad_data, shapes);
        CHECK(!r.ok && !r.conforms, "malformed data must fail closed");
        CHECK(r.error == "NODATA:shacl-data:malformed-term",
              "expected NODATA:shacl-data:malformed-term, got " + r.error);
    }
    return true;
}

bool test_determinism() {
    auto [shapes, data] = datatype_fixture();
    const auto a = shacl::validate(data, shapes);
    const auto b = shacl::validate(data, shapes);
    CHECK(a.ok && b.ok, "determinism fixture must be well-formed");
    CHECK(a.violations == b.violations, "repeated validation must be identical");
    CHECK(a.conforms == b.conforms && a.focus_nodes_checked == b.focus_nodes_checked,
          "report summary must be identical");

    std::reverse(data.begin(), data.end());
    std::reverse(shapes.begin(), shapes.end());
    const auto c = shacl::validate(data, shapes);
    CHECK(c.ok && c.violations == a.violations,
          "violation report must not depend on triple input order");
    return true;
}

/* ==========================================================================
 * OWL-RL inferred-only graph and operational-verdict invariance
 * ========================================================================== */

bool triple_equal(const Triple& a, const Triple& b) {
    return a.s == b.s && a.p == b.p && a.o == b.o;
}

bool triple_in(const std::vector<Triple>& v, const Triple& t) {
    for (const auto& x : v) {
        if (triple_equal(x, t)) return true;
    }
    return false;
}

std::vector<Quad> owl_fixture_quads() {
    const std::string g = "urn:ex:base";
    return {
        Q(T(iri("A"), RDFS_SUBCLASS, iri("B")), g),
        Q(T(iri("B"), RDFS_SUBCLASS, iri("C")), g),
        Q(T(iri("D"), owl("equivalentClass"), iri("A")), g),
        Q(T(iri("p"), RDFS_SUBPROP, iri("q")), g),
        Q(T(iri("q"), RDFS_SUBPROP, iri("r")), g),
        Q(T(iri("hasParent"), owl("equivalentProperty"), iri("parent")), g),
        Q(T(iri("p"), RDFS_DOMAIN, iri("Dom")), g),
        Q(T(iri("r"), RDFS_RANGE, iri("Range")), g),
        Q(T(iri("ancestor"), RDF_TYPE, owl("TransitiveProperty")), g),

        Q(T(iri("x"), RDF_TYPE, iri("A")), g),
        Q(T(iri("x"), iri("p"), iri("y")), g),
        Q(T(iri("x"), iri("parent"), iri("y")), g),
        Q(T(iri("x"), iri("ancestor"), iri("y")), g),
        Q(T(iri("y"), iri("ancestor"), iri("z")), g),
        Q(T(iri("z"), iri("ancestor"), iri("w")), g),
    };
}

/* CW_A17_OWL_LEAK: inferred triples exist only in the inferred named graph;
 * base quads, PCSR edges and operational verdicts are unchanged. */
bool test_owl_rl_inferred_only() {
    const std::vector<Quad> base = owl_fixture_quads();
    const std::string base_nt = rdf::to_ntriples(base);

    const auto g = rdf::infer_owl_rl(base);
    CHECK(g.ok, "OWL-RL inference must succeed: " + g.error);
    CHECK(!g.capped && !g.contradiction, "unexpected cap/contradiction");
    CHECK(g.graph == std::string(rdf::kInferredGraphIri),
          "inferred graph name must be urn:cyber:graph:inferred:owl-rl");
    CHECK(!g.inferred.empty(), "inference fixture must derive triples");
    CHECK(rdf::to_ntriples(g.base_quads) == base_nt,
          "base quads must be unchanged by inference");

    std::set<std::tuple<std::string, std::string, std::string>> base_set;
    for (const auto& q : base) base_set.emplace(q.t.s, q.t.p, q.t.o);

    // Expected deterministic OWL-RL derivations.
    const std::vector<Triple> expected = {
        Triple{iri("A"), RDFS_SUBCLASS, iri("C")},      // subClassOf transitivity
        Triple{iri("D"), RDFS_SUBCLASS, iri("B")},      // equivalentClass + transitive
        Triple{iri("p"), RDFS_SUBPROP, iri("r")},       // subPropertyOf transitivity
        Triple{iri("x"), RDF_TYPE, iri("B")},           // type propagation
        Triple{iri("x"), RDF_TYPE, iri("C")},
        Triple{iri("x"), RDF_TYPE, iri("D")},           // equivalentClass direction
        Triple{iri("x"), RDF_TYPE, iri("Dom")},         // rdfs:domain
        Triple{iri("x"), iri("q"), iri("y")},           // subPropertyOf assertion
        Triple{iri("x"), iri("r"), iri("y")},
        Triple{iri("y"), RDF_TYPE, iri("Range")},       // rdfs:range (via derived r)
        Triple{iri("x"), iri("hasParent"), iri("y")},   // equivalentProperty
        Triple{iri("x"), iri("ancestor"), iri("z")},    // TransitiveProperty
        Triple{iri("x"), iri("ancestor"), iri("w")},
        Triple{iri("y"), iri("ancestor"), iri("w")},
    };
    for (const auto& t : expected) {
        CHECK(triple_in(g.inferred, t),
              "missing inferred triple " + t.s + " " + t.p + " " + t.o);
    }

    // Inferred triples are disjoint from base and tagged inferred-only.
    for (const auto& t : g.inferred) {
        CHECK(base_set.count({t.s, t.p, t.o}) == 0,
              "an inferred triple was persisted into the base set");
    }
    const auto iq = g.inferred_quads();
    CHECK(iq.size() == g.inferred.size(), "inferred_quads size mismatch");
    for (const auto& q : iq) {
        CHECK(q.graph == std::string(rdf::kInferredGraphIri),
              "inferred quad must carry the inferred-only graph name");
        CHECK(base_set.count({q.t.s, q.t.p, q.t.o}) == 0,
              "inferred quad overlaps base");
    }
    const auto combined = g.combined_quads();
    CHECK(combined.size() == base.size() + g.inferred.size(),
          "combined view must be base + inferred-only");
    const auto operational = g.operational_quads();
    CHECK(operational.size() == base.size(), "operational view must not include inferred triples");
    CHECK(rdf::to_ntriples(operational) == base_nt,
          "operational quads must be byte-identical to the untouched base");

    // Deterministic across input-order permutation.
    std::vector<Quad> reversed = base;
    std::reverse(reversed.begin(), reversed.end());
    const auto g2 = rdf::infer_owl_rl(reversed);
    CHECK(g2.ok, "permuted inference must succeed: " + g2.error);
    CHECK(rdf::to_ntriples(g2.inferred_quads()) == rdf::to_ntriples(g.inferred_quads()),
          "inferred triples must be deterministic under input permutation");
    return true;
}

bool test_owl_rl_changes_zero_operational_verdicts() {
    const std::vector<Quad> base = owl_fixture_quads();
    const std::string query =
        "SELECT DISTINCT ?x WHERE { ?x <" + std::string(kRdfNs) + "type> <urn:ex:C> }";

    // Operational verdict = canonical base hash + SPARQL result over base only.
    const std::string hash_before = rdf::to_ntriples(base);
    const auto verdict_before = rdf::sparql_query(base, query);
    CHECK(verdict_before.ok, "base SPARQL verdict must evaluate: " + verdict_before.error);
    CHECK(verdict_before.rows.empty(), "base has no direct/derived type C rows");

    const auto g = rdf::infer_owl_rl(base);
    CHECK(g.ok, "inference must succeed: " + g.error);

    // The operational view is unchanged, so the operational verdict is unchanged.
    const auto operational = g.operational_quads();
    const std::string hash_after = rdf::to_ntriples(operational);
    const auto verdict_after = rdf::sparql_query(operational, query);
    CHECK(hash_before == hash_after, "operational base hash changed after inference");
    CHECK(verdict_after.ok, "operational SPARQL verdict failed: " + verdict_after.error);
    CHECK(verdict_after.rows.size() == verdict_before.rows.size() &&
              verdict_after.rows.empty(),
          "operational verdict changed after inference");

    // Positive control: the analysis-only combined view DOES see the inferred
    // type and yields a different (non-operational) answer.
    const auto combined_verdict = rdf::sparql_query(g.combined_quads(), query);
    CHECK(combined_verdict.ok, "combined SPARQL query failed: " + combined_verdict.error);
    CHECK(combined_verdict.rows.size() == 1,
          "combined/inferred graph must expose the inferred type C row");
    const std::string* x = combined_verdict.rows[0].find("x");
    CHECK(x != nullptr && *x == iri("x"),
          "inferred combined row must bind x (analysis-only)");

    // SHACL is operational too: it must validate base only.  A shape targeting
    // the inferred class C sees zero focus nodes on base and would see x on the
    // analysis-only combined view.
    const std::string Shape = iri("CShape");
    const std::string Prop = iri("CNoteShape");
    const std::vector<Triple> shapes = {
        T(Shape, RDF_TYPE, sh("NodeShape")),
        T(Shape, sh("targetClass"), iri("D")),
        T(Shape, sh("property"), Prop),
        T(Prop, sh("path"), iri("note")),
        T(Prop, sh("minCount"), int_lit("1")),
        T(Prop, sh("datatype"), xsd("string")),
    };
    const auto base_report = shacl::validate(g.operational_quads(), shapes);
    CHECK(base_report.ok && base_report.conforms,
          "operational base shape must conform (x is not targeted)");
    CHECK(base_report.focus_nodes_checked == 0,
          "operational validation must not target inferred-only class instances");
    std::vector<Quad> combined = g.combined_quads();
    const auto combined_report = shacl::validate(combined, shapes);
    CHECK(combined_report.ok && !combined_report.conforms,
          "analysis-only combined graph reports the inferred target violation");
    CHECK(combined_report.focus_nodes_checked == 1,
          "combined view sees the inferred D instance");
    return true;
}

bool test_owl_rl_cap_and_contradictions() {
    // Materialisation cap: never partial silent output.
    {
        const std::vector<Quad> base = owl_fixture_quads();
        rdf::OwlRlOptions opts;
        opts.max_inferred = 1;
        const auto g = rdf::infer_owl_rl(base, opts);
        CHECK(!g.ok && g.capped, "cap must be reported");
        CHECK(g.error == "NODATA:materialisation-cap",
              "cap must be typed NODATA:materialisation-cap, got " + g.error);
        CHECK(g.inferred.empty(), "capped inference must return no partial inferred triples");
        CHECK(rdf::to_ntriples(g.base_quads) == rdf::to_ntriples(base),
              "capped inference must not mutate base");
    }

    // Disjoint-class contradiction: RED, not silently accepted.
    {
        const std::string gname = "urn:ex:base";
        const std::vector<Quad> base = {
            Q(T(iri("C1"), owl("disjointWith"), iri("C2")), gname),
            Q(T(iri("i"), RDF_TYPE, iri("C1")), gname),
            Q(T(iri("i"), RDF_TYPE, iri("C2")), gname),
        };
        const auto g = rdf::infer_owl_rl(base);
        CHECK(!g.ok && g.contradiction, "disjoint contradiction must fail closed");
        CHECK(g.error.rfind("RED:owl-rl-contradiction:disjoint-classes", 0) == 0,
              "unexpected contradiction reason: " + g.error);
        CHECK(g.inferred.empty(), "contradictory inference emits no inferred triples");
        CHECK(rdf::to_ntriples(g.base_quads) == rdf::to_ntriples(base),
              "contradiction must preserve base");
    }

    // Class unsatisfiable via owl:Nothing contradiction.
    {
        const std::string gname = "urn:ex:base";
        const std::vector<Quad> base = {
            Q(T(iri("Bad"), RDFS_SUBCLASS, owl("Nothing")), gname),
            Q(T(iri("j"), RDF_TYPE, iri("Bad")), gname),
        };
        const auto g = rdf::infer_owl_rl(base);
        CHECK(!g.ok && g.contradiction, "empty-class instance must fail closed");
        CHECK(g.error.rfind("RED:owl-rl-contradiction:class-of-nothing", 0) == 0,
              "unexpected contradiction reason: " + g.error);
        CHECK(g.inferred.empty(), "contradiction emits no inferred triples");
    }

    // prp-fp / prp-ifp derive sameAs (never a false contradiction); a
    // consistency failure requires sameAs plus differentFrom (eq-diff1).
    {
        const std::string gname = "urn:ex:base";
        const std::vector<Quad> base = {
            Q(T(iri("f"), RDF_TYPE, owl("FunctionalProperty")), gname),
            Q(T(iri("k"), iri("f"), iri("alice")), gname),
            Q(T(iri("k"), iri("f"), iri("bob")), gname),
            Q(T(iri("g"), RDF_TYPE, owl("InverseFunctionalProperty")), gname),
            Q(T(iri("carol"), iri("g"), iri("shared")), gname),
            Q(T(iri("dave"), iri("g"), iri("shared")), gname),
        };
        const auto g = rdf::infer_owl_rl(base);
        CHECK(g.ok && !g.contradiction, "functional values must not be a contradiction: " +
                                            g.error);
        CHECK(triple_in(g.inferred, T(iri("alice"), owl("sameAs"), iri("bob"))),
              "prp-fp must derive value sameAs");
        CHECK(triple_in(g.inferred, T(iri("carol"), owl("sameAs"), iri("dave"))),
              "prp-ifp must derive subject sameAs");

        rdf::OwlRlOptions no_fp;
        no_fp.functional_property = false;
        const auto c1 = rdf::infer_owl_rl(base, no_fp);
        CHECK(c1.ok, "functional-disabled control must still run: " + c1.error);
        CHECK(!triple_in(c1.inferred, T(iri("alice"), owl("sameAs"), iri("bob"))),
              "prp-fp fired while disabled");
        CHECK(triple_in(c1.inferred, T(iri("carol"), owl("sameAs"), iri("dave"))),
              "prp-ifp must be independent of prp-fp");

        rdf::OwlRlOptions no_ifp;
        no_ifp.inverse_functional_property = false;
        const auto c2 = rdf::infer_owl_rl(base, no_ifp);
        CHECK(c2.ok, "inverse-functional-disabled control must still run: " + c2.error);
        CHECK(!triple_in(c2.inferred, T(iri("carol"), owl("sameAs"), iri("dave"))),
              "prp-ifp fired while disabled");
        CHECK(triple_in(c2.inferred, T(iri("alice"), owl("sameAs"), iri("bob"))),
              "prp-fp must be independent of prp-ifp");

        std::vector<Quad> inconsistent = base;
        inconsistent.push_back(Q(T(iri("alice"), owl("differentFrom"), iri("bob")), gname));
        const auto bad = rdf::infer_owl_rl(inconsistent);
        CHECK(!bad.ok && bad.contradiction, "derived sameAs + differentFrom must be RED");
        CHECK(bad.error.rfind("RED:owl-rl-contradiction:same-as-different-from", 0) == 0,
              "unexpected eq-diff1 reason: " + bad.error);
        CHECK(bad.inferred.empty(), "contradiction emits no inferred triples");

        std::vector<Quad> distinct = base;
        distinct.push_back(Q(T(iri("alice"), owl("differentFrom"), iri("carol")), gname));
        const auto ok2 = rdf::infer_owl_rl(distinct);
        CHECK(ok2.ok, "differentFrom on non-equal individuals is consistent: " +
                          ok2.error);
    }
    return true;
}

/* --------------------------------------------------------------------------
 * Extended OWL-RL rules: symmetric, inverseOf, sameAs, class expressions.
 * Two-sided: every rule has a positive derivation and a disabled-flag control
 * that must NOT derive it.  CW_A17_OWL_LEAK: inference stays in its graph.
 * ------------------------------------------------------------------------ */

std::vector<Triple> rdf_list_triples(const std::string& head,
                                    const std::vector<std::string>& items) {
    std::vector<Triple> out;
    std::string cur = head;
    for (std::size_t i = 0; i < items.size(); ++i) {
        out.push_back(T(cur, RDF_FIRST, items[i]));
        const std::string next =
            (i + 1 == items.size()) ? RDF_NIL : head + "_" + std::to_string(i + 1);
        out.push_back(T(cur, RDF_REST, next));
        cur = next;
    }
    return out;
}

std::vector<Quad> owl_extended_fixture_quads() {
    const std::string g = "urn:ex:base";
    std::vector<Quad> out = {
        Q(T(iri("knows"), RDF_TYPE, owl("SymmetricProperty")), g),
        Q(T(iri("parentOf"), owl("inverseOf"), iri("childOf")), g),
        Q(T(iri("alice"), iri("knows"), iri("bob")), g),
        Q(T(iri("alice"), iri("parentOf"), iri("carol")), g),
        Q(T(iri("bob"), owl("sameAs"), iri("robert")), g),
        Q(T(iri("robert"), iri("knows"), iri("dave")), g),

        Q(T(iri("Student"), owl("equivalentClass"), iri("int1")), g),
        Q(T(iri("int1"), owl("intersectionOf"), iri("int1_list")), g),
        Q(T(iri("ann"), RDF_TYPE, iri("Person")), g),
        Q(T(iri("ann"), RDF_TYPE, iri("Learner")), g),

        Q(T(iri("Pet"), owl("equivalentClass"), iri("u1")), g),
        Q(T(iri("u1"), owl("unionOf"), iri("u1_list")), g),
        Q(T(iri("tom"), RDF_TYPE, iri("Cat")), g),

        Q(T(iri("Color"), owl("oneOf"), iri("color_list")), g),

        Q(T(iri("W"), owl("equivalentClass"), iri("h1")), g),
        Q(T(iri("h1"), owl("onProperty"), iri("maker")), g),
        Q(T(iri("h1"), owl("hasValue"), iri("acme")), g),
        Q(T(iri("widget"), RDF_TYPE, iri("W")), g),

        Q(T(iri("P1"), owl("equivalentClass"), iri("av1")), g),
        Q(T(iri("av1"), owl("onProperty"), iri("child")), g),
        Q(T(iri("av1"), owl("allValuesFrom"), iri("Person")), g),
        Q(T(iri("p1"), RDF_TYPE, iri("P1")), g),
        Q(T(iri("p1"), iri("child"), iri("c1")), g),

        Q(T(iri("P2"), owl("equivalentClass"), iri("sv1")), g),
        Q(T(iri("sv1"), owl("onProperty"), iri("child2")), g),
        Q(T(iri("sv1"), owl("someValuesFrom"), iri("Person")), g),
        Q(T(iri("p2"), RDF_TYPE, iri("P2")), g),
    };
    for (const auto& t : rdf_list_triples(iri("int1_list"), {iri("Person"), iri("Learner")})) {
        out.push_back(Q(t, g));
    }
    for (const auto& t : rdf_list_triples(iri("u1_list"), {iri("Cat"), iri("Dog")})) {
        out.push_back(Q(t, g));
    }
    for (const auto& t : rdf_list_triples(iri("color_list"), {iri("red"), iri("green")})) {
        out.push_back(Q(t, g));
    }
    return out;
}

bool test_owl_rl_extended_rules_two_sided() {
    const std::vector<Quad> base = owl_extended_fixture_quads();
    const auto g = rdf::infer_owl_rl(base);
    CHECK(g.ok, "extended OWL-RL inference failed: " + g.error);
    CHECK(!g.capped && !g.contradiction, "unexpected cap/contradiction");
    CHECK(!g.has_unsupported(), "fixture uses only in-subset constructs");

    const std::vector<Triple> expected = {
        T(iri("bob"), iri("knows"), iri("alice")),     // owl:SymmetricProperty
        T(iri("carol"), iri("childOf"), iri("alice")), // owl:inverseOf
        T(iri("bob"), iri("knows"), iri("dave")),      // owl:sameAs replacement
        T(iri("robert"), owl("sameAs"), iri("bob")),   // sameAs symmetry
        T(iri("int1"), RDFS_SUBCLASS, iri("Person")),  // intersection member
        T(iri("ann"), RDF_TYPE, iri("int1")),          // all members -> intersection
        T(iri("ann"), RDF_TYPE, iri("Student")),       // equivalentClass propagation
        T(iri("Cat"), RDFS_SUBCLASS, iri("u1")),       // union member
        T(iri("tom"), RDF_TYPE, iri("u1")),
        T(iri("tom"), RDF_TYPE, iri("Pet")),
        T(iri("red"), RDF_TYPE, iri("Color")),       // oneOf member
        T(iri("widget"), iri("maker"), iri("acme")), // hasValue
        T(iri("c1"), RDF_TYPE, iri("Person")),       // allValuesFrom
    };
    for (const auto& t : expected) {
        CHECK(triple_in(g.inferred, t),
              "missing inferred triple " + t.s + " " + t.p + " " + t.o);
    }

    // someValuesFrom: deterministic blank-node witness typed by the filler.
    bool some_ok = false;
    for (const auto& t : g.inferred) {
        if (t.s != iri("p2") || t.p != iri("child2")) continue;
        CHECK(t.o.rfind("_:some_", 0) == 0, "someValuesFrom witness must be a blank node");
        CHECK(triple_in(g.inferred, T(t.o, RDF_TYPE, iri("Person"))),
              "someValuesFrom witness must be typed by the filler");
        some_ok = true;
    }
    CHECK(some_ok, "someValuesFrom must derive a witness assertion");

    // Negative controls: each rule disabled -> its positive derivation absent.
    const auto check_absent = [&](const rdf::OwlRlOptions& opts, const Triple& t,
                                  const char* what) {
        const auto gx = rdf::infer_owl_rl(base, opts);
        CHECK(gx.ok, std::string("control inference failed: ") + gx.error);
        CHECK(!triple_in(gx.inferred, t), std::string("rule fired while disabled: ") + what);
        return true;
    };
    {
        rdf::OwlRlOptions o;
        o.symmetric_property = false;
        if (!check_absent(o, T(iri("bob"), iri("knows"), iri("alice")), "symmetric")) return false;
    }
    {
        rdf::OwlRlOptions o;
        o.inverse_property = false;
        if (!check_absent(o, T(iri("carol"), iri("childOf"), iri("alice")), "inverseOf")) {
            return false;
        }
    }
    {
        rdf::OwlRlOptions o;
        o.same_as = false;
        if (!check_absent(o, T(iri("bob"), iri("knows"), iri("dave")), "sameAs")) return false;
    }
    {
        rdf::OwlRlOptions o;
        o.class_expressions = false;
        if (!check_absent(o, T(iri("ann"), RDF_TYPE, iri("Student")), "intersection")) {
            return false;
        }
        if (!check_absent(o, T(iri("tom"), RDF_TYPE, iri("Pet")), "union")) return false;
        if (!check_absent(o, T(iri("red"), RDF_TYPE, iri("Color")), "oneOf")) return false;
        if (!check_absent(o, T(iri("widget"), iri("maker"), iri("acme")), "hasValue")) {
            return false;
        }
        if (!check_absent(o, T(iri("c1"), RDF_TYPE, iri("Person")), "allValuesFrom")) {
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------
 * OWL 2 RL/RDF Tables 4-9 rules missing from the previous subset:
 * property chains (prp-spo2), keys (prp-key), property characteristics
 * (prp-irp/asyp/pdw), max cardinality (cls-maxc1/2, cls-maxqc1-4), inverse
 * class-expression rules (cls-svf1/2, cls-hv2) and schema completion
 * (scm-*).  Every derivation rule is two-sided: a positive fixture and a
 * disabled-flag control that must NOT derive the triple.  Consistency
 * checks have a violating fixture (RED) and a non-violating one (ok).
 * ------------------------------------------------------------------------ */

std::vector<Quad> owl_property_rules_fixture() {
    const std::string g = "urn:ex:base";
    std::vector<Quad> out = {
        Q(T(iri("hasGrandparent"), owl("propertyChainAxiom"), iri("gp_chain")), g),
        Q(T(iri("Citizen"), owl("hasKey"), iri("key_list")), g),
        Q(T(iri("irr"), RDF_TYPE, owl("IrreflexiveProperty")), g),
        Q(T(iri("asym"), RDF_TYPE, owl("AsymmetricProperty")), g),
        Q(T(iri("dp1"), owl("propertyDisjointWith"), iri("dp2")), g),
        Q(T(iri("x"), iri("parent"), iri("y")), g),
        Q(T(iri("y"), iri("parent"), iri("z")), g),
        Q(T(iri("alice"), RDF_TYPE, iri("Citizen")), g),
        Q(T(iri("bob"), RDF_TYPE, iri("Citizen")), g),
        Q(T(iri("alice"), iri("ssn"), plain("123")), g),
        Q(T(iri("bob"), iri("ssn"), plain("123")), g),
    };
    for (const auto& t : rdf_list_triples(iri("gp_chain"), {iri("parent"), iri("parent")})) {
        out.push_back(Q(t, g));
    }
    for (const auto& t : rdf_list_triples(iri("key_list"), {iri("ssn")})) {
        out.push_back(Q(t, g));
    }
    return out;
}

bool test_owl_rl_property_rules_two_sided() {
    const std::string g = "urn:ex:base";
    const std::vector<Quad> base = owl_property_rules_fixture();
    const auto r = rdf::infer_owl_rl(base);
    CHECK(r.ok, "property-rule fixture must be consistent: " + r.error);
    CHECK(!r.has_unsupported(), "property-rule fixture uses only in-subset constructs");
    CHECK(triple_in(r.inferred, T(iri("x"), iri("hasGrandparent"), iri("z"))),
          "prp-spo2 must derive the property chain");
    CHECK(triple_in(r.inferred, T(iri("alice"), owl("sameAs"), iri("bob"))),
          "prp-key must derive sameAs for shared key values");
    CHECK(triple_in(r.inferred, T(iri("bob"), owl("sameAs"), iri("alice"))),
          "eq-sym must close the derived sameAs");

    {
        rdf::OwlRlOptions o;
        o.property_chain = false;
        const auto c = rdf::infer_owl_rl(base, o);
        CHECK(c.ok, "chain-disabled control must still run: " + c.error);
        CHECK(!triple_in(c.inferred, T(iri("x"), iri("hasGrandparent"), iri("z"))),
              "prp-spo2 fired while disabled");
    }
    {
        rdf::OwlRlOptions o;
        o.has_key = false;
        const auto c = rdf::infer_owl_rl(base, o);
        CHECK(c.ok, "key-disabled control must still run: " + c.error);
        CHECK(!triple_in(c.inferred, T(iri("alice"), owl("sameAs"), iri("bob"))),
              "prp-key fired while disabled");
    }

    {
        std::vector<Quad> bad = base;
        bad.push_back(Q(T(iri("q"), iri("irr"), iri("q")), g));
        const auto c = rdf::infer_owl_rl(bad);
        CHECK(!c.ok && c.contradiction, "irreflexive violation must be RED");
        CHECK(c.error.rfind("RED:owl-rl-contradiction:irreflexive-property", 0) == 0,
              "unexpected irreflexive reason: " + c.error);
        rdf::OwlRlOptions off;
        off.property_checks = false;
        const auto c1 = rdf::infer_owl_rl(bad, off);
        CHECK(c1.ok, "property_checks=false must disable prp-irp check: " + c1.error);
    }
    {
        std::vector<Quad> bad = base;
        bad.push_back(Q(T(iri("m"), iri("asym"), iri("n")), g));
        bad.push_back(Q(T(iri("n"), iri("asym"), iri("m")), g));
        const auto c = rdf::infer_owl_rl(bad);
        CHECK(!c.ok && c.contradiction, "asymmetric violation must be RED");
        CHECK(c.error.rfind("RED:owl-rl-contradiction:asymmetric-property", 0) == 0,
              "unexpected asymmetric reason: " + c.error);
    }
    {
        std::vector<Quad> one_way = base;
        one_way.push_back(Q(T(iri("m"), iri("asym"), iri("n")), g));
        const auto c = rdf::infer_owl_rl(one_way);
        CHECK(c.ok, "one-way asymmetric assertion is consistent: " + c.error);
    }
    {
        std::vector<Quad> bad = base;
        bad.push_back(Q(T(iri("u"), iri("dp1"), iri("v")), g));
        bad.push_back(Q(T(iri("u"), iri("dp2"), iri("v")), g));
        const auto c = rdf::infer_owl_rl(bad);
        CHECK(!c.ok && c.contradiction, "disjoint-property violation must be RED");
        CHECK(c.error.rfind("RED:owl-rl-contradiction:disjoint-properties", 0) == 0,
              "unexpected disjoint-property reason: " + c.error);
    }
    {
        std::vector<Quad> ok = base;
        ok.push_back(Q(T(iri("u"), iri("dp1"), iri("v")), g));
        ok.push_back(Q(T(iri("u"), iri("dp2"), iri("w")), g));
        const auto c = rdf::infer_owl_rl(ok);
        CHECK(c.ok, "disjoint properties with different objects are consistent: " + c.error);
    }
    return true;
}

std::vector<Quad> owl_class_rules_fixture() {
    const std::string g = "urn:ex:base";
    return {
        Q(T(iri("MaxZero"), owl("maxCardinality"), typed("0", xsd("nonNegativeInteger"))), g),
        Q(T(iri("MaxZero"), owl("onProperty"), iri("p0")), g),
        Q(T(iri("MaxOne"), owl("maxCardinality"), typed("1", xsd("nonNegativeInteger"))), g),
        Q(T(iri("MaxOne"), owl("onProperty"), iri("p1")), g),
        Q(T(iri("MaxQOne"), owl("maxQualifiedCardinality"),
            typed("1", xsd("nonNegativeInteger"))), g),
        Q(T(iri("MaxQOne"), owl("onProperty"), iri("pq")), g),
        Q(T(iri("MaxQOne"), owl("onClass"), iri("QC")), g),
        Q(T(iri("sv1"), owl("onProperty"), iri("friend")), g),
        Q(T(iri("sv1"), owl("someValuesFrom"), iri("Person")), g),
        Q(T(iri("hv1"), owl("onProperty"), iri("maker")), g),
        Q(T(iri("hv1"), owl("hasValue"), iri("acme")), g),
        Q(T(iri("One"), RDF_TYPE, iri("MaxOne")), g),
        Q(T(iri("One"), iri("p1"), iri("v1")), g),
        Q(T(iri("One"), iri("p1"), iri("v2")), g),
        Q(T(iri("QOne"), RDF_TYPE, iri("MaxQOne")), g),
        Q(T(iri("QOne"), iri("pq"), iri("qa")), g),
        Q(T(iri("QOne"), iri("pq"), iri("qb")), g),
        Q(T(iri("qa"), RDF_TYPE, iri("QC")), g),
        Q(T(iri("qb"), RDF_TYPE, iri("QC")), g),
        Q(T(iri("svf_u"), iri("friend"), iri("svf_v")), g),
        Q(T(iri("svf_v"), RDF_TYPE, iri("Person")), g),
        Q(T(iri("hv_u"), iri("maker"), iri("acme")), g),
    };
}

bool test_owl_rl_class_rules_two_sided() {
    const std::vector<Quad> base = owl_class_rules_fixture();
    const auto r = rdf::infer_owl_rl(base);
    CHECK(r.ok, "class-rule fixture must be consistent: " + r.error);
    CHECK(triple_in(r.inferred, T(iri("v1"), owl("sameAs"), iri("v2"))),
          "cls-maxc2 must derive sameAs for a maxCardinality 1 restriction");
    CHECK(triple_in(r.inferred, T(iri("qa"), owl("sameAs"), iri("qb"))),
          "cls-maxqc3 must derive sameAs for a qualified maxCardinality 1 restriction");
    CHECK(triple_in(r.inferred, T(iri("svf_u"), RDF_TYPE, iri("sv1"))),
          "cls-svf1 must type the source of an existing someValuesFrom witness");
    CHECK(triple_in(r.inferred, T(iri("hv_u"), RDF_TYPE, iri("hv1"))),
          "cls-hv2 must type the subject of a matching hasValue assertion");

    {
        rdf::OwlRlOptions o;
        o.cardinality = false;
        const auto c = rdf::infer_owl_rl(base, o);
        CHECK(c.ok, "cardinality-disabled control must still run: " + c.error);
        CHECK(!triple_in(c.inferred, T(iri("v1"), owl("sameAs"), iri("v2"))),
              "cls-maxc2 fired while disabled");
        CHECK(!triple_in(c.inferred, T(iri("qa"), owl("sameAs"), iri("qb"))),
              "cls-maxqc3 fired while disabled");
    }
    {
        rdf::OwlRlOptions o;
        o.class_expressions = false;
        const auto c = rdf::infer_owl_rl(base, o);
        CHECK(c.ok, "class-expression-disabled control must still run: " + c.error);
        CHECK(!triple_in(c.inferred, T(iri("svf_u"), RDF_TYPE, iri("sv1"))),
              "cls-svf1 fired while disabled");
        CHECK(!triple_in(c.inferred, T(iri("hv_u"), RDF_TYPE, iri("hv1"))),
              "cls-hv2 fired while disabled");
    }

    {
        const std::vector<Quad> bad = {
            Q(T(iri("R0"), owl("maxCardinality"), typed("0", xsd("nonNegativeInteger")))),
            Q(T(iri("R0"), owl("onProperty"), iri("p"))),
            Q(T(iri("u"), RDF_TYPE, iri("R0"))),
            Q(T(iri("u"), iri("p"), iri("v"))),
        };
        const auto c = rdf::infer_owl_rl(bad);
        CHECK(!c.ok && c.contradiction, "maxCardinality 0 with a value must be RED");
        CHECK(c.error.rfind("RED:owl-rl-contradiction:max-cardinality-0", 0) == 0,
              "unexpected max-cardinality reason: " + c.error);
    }
    {
        const std::vector<Quad> bad = {
            Q(T(iri("RQ"), owl("maxQualifiedCardinality"),
                typed("0", xsd("nonNegativeInteger")))),
            Q(T(iri("RQ"), owl("onProperty"), iri("p"))),
            Q(T(iri("RQ"), owl("onClass"), iri("K"))),
            Q(T(iri("u2"), RDF_TYPE, iri("RQ"))),
            Q(T(iri("u2"), iri("p"), iri("w"))),
            Q(T(iri("w"), RDF_TYPE, iri("K"))),
        };
        const auto c = rdf::infer_owl_rl(bad);
        CHECK(!c.ok && c.contradiction, "qualified maxCardinality 0 must be RED");
        CHECK(c.error.rfind("RED:owl-rl-contradiction:max-cardinality-0", 0) == 0,
              "unexpected qualified max-cardinality reason: " + c.error);

        std::vector<Quad> untyped = bad;
        untyped.pop_back(); // w is no longer a K
        const auto c2 = rdf::infer_owl_rl(untyped);
        CHECK(c2.ok, "qualified maxCardinality 0 with an untyped value is consistent: " +
                         c2.error);
    }
    {
        std::vector<Quad> bad = {
            Q(T(iri("ad"), RDF_TYPE, owl("AllDifferent"))),
            Q(T(iri("a1"), owl("sameAs"), iri("a2"))),
        };
        for (const auto& t : rdf_list_triples(iri("ad_list"), {iri("a1"), iri("a2")})) {
            bad.push_back(Q(t));
        }
        bad.push_back(Q(T(iri("ad"), owl("members"), iri("ad_list"))));
        const auto c = rdf::infer_owl_rl(bad);
        CHECK(!c.ok && c.contradiction, "AllDifferent member equality must be RED");
        CHECK(c.error.rfind("RED:owl-rl-contradiction:all-different", 0) == 0,
              "unexpected AllDifferent reason: " + c.error);

        std::vector<Quad> ok = bad;
        ok.erase(ok.begin() + 1); // drop the sameAs assertion
        const auto c2 = rdf::infer_owl_rl(ok);
        CHECK(c2.ok, "distinct AllDifferent members are consistent: " + c2.error);

        rdf::OwlRlOptions off;
        off.all_different = false;
        const auto c3 = rdf::infer_owl_rl(bad, off);
        CHECK(c3.ok, "all_different=false must disable eq-diff2 check: " + c3.error);
    }
    {
        std::vector<Quad> bad = {
            Q(T(iri("adc"), RDF_TYPE, owl("AllDisjointClasses"))),
            Q(T(iri("z"), RDF_TYPE, iri("D1"))),
            Q(T(iri("z"), RDF_TYPE, iri("D2"))),
        };
        for (const auto& t : rdf_list_triples(iri("adc_list"), {iri("D1"), iri("D2")})) {
            bad.push_back(Q(t));
        }
        bad.push_back(Q(T(iri("adc"), owl("members"), iri("adc_list"))));
        const auto c = rdf::infer_owl_rl(bad);
        CHECK(!c.ok && c.contradiction, "AllDisjointClasses overlap must be RED");
        CHECK(c.error.rfind("RED:owl-rl-contradiction:all-disjoint-classes", 0) == 0,
              "unexpected AllDisjointClasses reason: " + c.error);

        std::vector<Quad> ok = bad;
        ok.pop_back(); // no members list -> no disjointness structure
        const auto c2 = rdf::infer_owl_rl(ok);
        CHECK(c2.ok, "AllDisjointClasses without a list is consistent: " + c2.error);
    }
    {
        std::vector<Quad> bad = {
            Q(T(iri("adp"), RDF_TYPE, owl("AllDisjointProperties"))),
            Q(T(iri("u"), iri("dp1"), iri("v"))),
            Q(T(iri("u"), iri("dp2"), iri("v"))),
        };
        for (const auto& t : rdf_list_triples(iri("adp_list"), {iri("dp1"), iri("dp2")})) {
            bad.push_back(Q(t));
        }
        bad.push_back(Q(T(iri("adp"), owl("members"), iri("adp_list"))));
        const auto c = rdf::infer_owl_rl(bad);
        CHECK(!c.ok && c.contradiction, "AllDisjointProperties overlap must be RED");
        CHECK(c.error.rfind("RED:owl-rl-contradiction:all-disjoint-properties", 0) == 0,
              "unexpected AllDisjointProperties reason: " + c.error);
    }
    {
        std::vector<Quad> bad = {
            Q(T(iri("npa"), RDF_TYPE, owl("NegativePropertyAssertion"))),
            Q(T(iri("npa"), owl("sourceIndividual"), iri("i1"))),
            Q(T(iri("npa"), owl("assertionProperty"), iri("np"))),
            Q(T(iri("npa"), owl("targetIndividual"), iri("i2"))),
            Q(T(iri("i1"), iri("np"), iri("i2"))),
        };
        const auto c = rdf::infer_owl_rl(bad);
        CHECK(!c.ok && c.contradiction, "negative assertion that also holds must be RED");
        CHECK(c.error.rfind("RED:owl-rl-contradiction:negative-property-assertion", 0) == 0,
              "unexpected negative-assertion reason: " + c.error);

        std::vector<Quad> ok = bad;
        ok.back() = Q(T(iri("i1"), iri("np"), iri("i3")));
        const auto c2 = rdf::infer_owl_rl(ok);
        CHECK(c2.ok, "negative assertion with a different target is consistent: " + c2.error);

        rdf::OwlRlOptions off;
        off.negative_assertions = false;
        const auto c3 = rdf::infer_owl_rl(bad, off);
        CHECK(c3.ok, "negative_assertions=false must disable prp-npa check: " + c3.error);
    }
    return true;
}

bool test_owl_rl_schema_rules_two_sided() {
    const std::string g = "urn:ex:base";
    const std::vector<Quad> base = {
        Q(T(iri("pDom"), RDFS_DOMAIN, iri("D1")), g),
        Q(T(iri("D1"), RDFS_SUBCLASS, iri("D2")), g),
        Q(T(iri("pSub"), RDFS_SUBPROP, iri("pSuper")), g),
        Q(T(iri("pSuper"), RDFS_DOMAIN, iri("DSuper")), g),
        Q(T(iri("pRng"), RDFS_RANGE, iri("R1")), g),
        Q(T(iri("R1"), RDFS_SUBCLASS, iri("R2")), g),
        Q(T(iri("C1"), RDFS_SUBCLASS, iri("C2")), g),
        Q(T(iri("C2"), RDFS_SUBCLASS, iri("C1")), g),
        Q(T(iri("q1"), RDFS_SUBPROP, iri("q2")), g),
        Q(T(iri("q2"), RDFS_SUBPROP, iri("q1")), g),
        Q(T(iri("E"), RDF_TYPE, owl("Class")), g),
        Q(T(iri("op"), RDF_TYPE, owl("ObjectProperty")), g),
    };
    const auto r = rdf::infer_owl_rl(base);
    CHECK(r.ok, "schema-rule fixture must be consistent: " + r.error);
    CHECK(triple_in(r.inferred, T(iri("pDom"), RDFS_DOMAIN, iri("D2"))),
          "scm-dom1 must push a domain along subClassOf");
    CHECK(triple_in(r.inferred, T(iri("pSub"), RDFS_DOMAIN, iri("DSuper"))),
          "scm-dom2 must push a domain down subPropertyOf");
    CHECK(triple_in(r.inferred, T(iri("pRng"), RDFS_RANGE, iri("R2"))),
          "scm-rng1 must push a range along subClassOf");
    CHECK(triple_in(r.inferred, T(iri("C1"), owl("equivalentClass"), iri("C2"))),
          "scm-eqc2 must derive equivalence from mutual subsumption");
    CHECK(triple_in(r.inferred, T(iri("q1"), owl("equivalentProperty"), iri("q2"))),
          "scm-eqp2 must derive property equivalence from mutual subsumption");
    CHECK(triple_in(r.inferred, T(iri("E"), RDFS_SUBCLASS, owl("Thing"))),
          "scm-cls must derive subClassOf owl:Thing");
    CHECK(triple_in(r.inferred, T(owl("Nothing"), RDFS_SUBCLASS, iri("E"))),
          "scm-cls must derive owl:Nothing subClassOf");
    CHECK(triple_in(r.inferred, T(iri("E"), RDFS_SUBCLASS, iri("E"))),
          "scm-cls must derive reflexive subClassOf");
    CHECK(triple_in(r.inferred, T(iri("op"), RDFS_SUBPROP, iri("op"))),
          "scm-op must derive reflexive subPropertyOf");
    CHECK(triple_in(r.inferred, T(iri("op"), owl("equivalentProperty"), iri("op"))),
          "scm-op must derive reflexive equivalentProperty");

    rdf::OwlRlOptions o;
    o.schema_rules = false;
    const auto c = rdf::infer_owl_rl(base, o);
    CHECK(c.ok, "schema-disabled control must still run: " + c.error);
    CHECK(!triple_in(c.inferred, T(iri("pDom"), RDFS_DOMAIN, iri("D2"))),
          "scm-dom1 fired while disabled");
    CHECK(!triple_in(c.inferred, T(iri("pSub"), RDFS_DOMAIN, iri("DSuper"))),
          "scm-dom2 fired while disabled");
    CHECK(!triple_in(c.inferred, T(iri("pRng"), RDFS_RANGE, iri("R2"))),
          "scm-rng1 fired while disabled");
    CHECK(!triple_in(c.inferred, T(iri("C1"), owl("equivalentClass"), iri("C2"))),
          "scm-eqc2 fired while disabled");
    CHECK(!triple_in(c.inferred, T(iri("q1"), owl("equivalentProperty"), iri("q2"))),
          "scm-eqp2 fired while disabled");
    CHECK(!triple_in(c.inferred, T(iri("E"), RDFS_SUBCLASS, owl("Thing"))),
          "scm-cls fired while disabled");
    return true;
}

bool test_owl_rl_builtin_axioms_two_sided() {
    const std::string g = "urn:ex:base";
    const std::vector<Quad> base = {
        Q(T(iri("a"), iri("p"), iri("b")), g),
    };
    const auto r = rdf::infer_owl_rl(base);
    CHECK(r.ok, "builtin-axiom fixture must be consistent: " + r.error);
    CHECK(!r.has_unsupported(), "builtin fixture uses only in-subset constructs");
    CHECK(triple_in(r.inferred, T(iri("a"), owl("sameAs"), iri("a"))),
          "eq-ref must materialise subject reflexivity");
    CHECK(triple_in(r.inferred, T(iri("p"), owl("sameAs"), iri("p"))),
          "eq-ref must materialise predicate reflexivity");
    CHECK(triple_in(r.inferred, T(iri("b"), owl("sameAs"), iri("b"))),
          "eq-ref must materialise object reflexivity");
    CHECK(triple_in(r.inferred, T(owl("Thing"), RDF_TYPE, owl("Class"))),
          "cls-thing must type owl:Thing as owl:Class");
    CHECK(triple_in(r.inferred, T(owl("Nothing"), RDF_TYPE, owl("Class"))),
          "cls-nothing1 must type owl:Nothing as owl:Class");
    CHECK(triple_in(r.inferred, T(owl("Thing"), RDFS_SUBCLASS, owl("Thing"))),
          "scm-cls must close over the cls-thing declaration");
    CHECK(triple_in(r.inferred,
                    T("<" + std::string(kRdfsNs) + "label>", RDF_TYPE,
                      owl("AnnotationProperty"))),
          "prp-ap must type rdfs:label as owl:AnnotationProperty");
    CHECK(triple_in(r.inferred,
                    T(owl("versionInfo"), RDF_TYPE, owl("AnnotationProperty"))),
          "prp-ap must type owl:versionInfo as owl:AnnotationProperty");

    {
        rdf::OwlRlOptions o;
        o.reflexive_same_as = false;
        const auto c = rdf::infer_owl_rl(base, o);
        CHECK(c.ok, "eq-ref-disabled control must still run: " + c.error);
        CHECK(!triple_in(c.inferred, T(iri("a"), owl("sameAs"), iri("a"))),
              "eq-ref fired while disabled");
        CHECK(!triple_in(c.inferred, T(iri("p"), owl("sameAs"), iri("p"))),
              "eq-ref fired on predicate while disabled");
    }
    {
        rdf::OwlRlOptions o;
        o.builtin_class_axioms = false;
        const auto c = rdf::infer_owl_rl(base, o);
        CHECK(c.ok, "cls-axiom-disabled control must still run: " + c.error);
        CHECK(!triple_in(c.inferred, T(owl("Thing"), RDF_TYPE, owl("Class"))),
              "cls-thing fired while disabled");
        CHECK(!triple_in(c.inferred, T(owl("Nothing"), RDF_TYPE, owl("Class"))),
              "cls-nothing1 fired while disabled");
        CHECK(triple_in(c.inferred, T(iri("a"), owl("sameAs"), iri("a"))),
              "eq-ref must be independent of builtin class axioms");
    }
    {
        rdf::OwlRlOptions o;
        o.annotation_properties = false;
        const auto c = rdf::infer_owl_rl(base, o);
        CHECK(c.ok, "prp-ap-disabled control must still run: " + c.error);
        CHECK(!triple_in(c.inferred, T("<" + std::string(kRdfsNs) + "label>", RDF_TYPE,
                                       owl("AnnotationProperty"))),
              "prp-ap fired while disabled");
        CHECK(!triple_in(c.inferred, T(owl("versionInfo"), RDF_TYPE,
                                       owl("AnnotationProperty"))),
              "prp-ap fired on owl:versionInfo while disabled");
    }
    {
        rdf::OwlRlOptions o;
        o.check_contradictions = false;
        const std::vector<Quad> bad = {
            Q(T(iri("C1"), owl("disjointWith"), iri("C2")), g),
            Q(T(iri("i"), RDF_TYPE, iri("C1")), g),
            Q(T(iri("i"), RDF_TYPE, iri("C2")), g),
        };
        const auto c = rdf::infer_owl_rl(bad, o);
        CHECK(c.ok && !c.contradiction,
              "check_contradictions=false must disable consistency checks");
    }
    return true;
}

bool test_owl_rl_cycle_termination_and_dedup() {
    const std::string g = "urn:ex:base";
    const std::vector<Quad> base = {
        Q(T(iri("A"), RDFS_SUBCLASS, iri("B")), g),
        Q(T(iri("B"), RDFS_SUBCLASS, iri("A")), g),
    };
    const auto r = rdf::infer_owl_rl(base);
    CHECK(r.ok, "cyclic subclass closure must terminate: " + r.error);
    CHECK(triple_in(r.inferred, T(iri("A"), RDFS_SUBCLASS, iri("A"))),
          "cycle must derive reflexive subclass");
    CHECK(triple_in(r.inferred, T(iri("B"), RDFS_SUBCLASS, iri("B"))),
          "cycle must derive reflexive subclass");

    std::vector<Quad> duplicate = base;
    duplicate.push_back(base[0]);
    const auto r2 = rdf::infer_owl_rl(duplicate);
    CHECK(r2.ok, "duplicate input must still terminate: " + r2.error);
    CHECK(r2.base_triples.size() == 2, "stated triples must be deduplicated");
    CHECK(rdf::to_ntriples(r2.inferred_quads()) == rdf::to_ntriples(r.inferred_quads()),
          "duplicate input must not change the inferred set");

    std::vector<Quad> reversed = base;
    std::reverse(reversed.begin(), reversed.end());
    const auto r3 = rdf::infer_owl_rl(reversed);
    CHECK(rdf::to_ntriples(r3.inferred_quads()) == rdf::to_ntriples(r.inferred_quads()),
          "cycle closure must be order-independent");

    rdf::OwlRlOptions capped;
    capped.max_inferred = 1;
    const auto r4 = rdf::infer_owl_rl(base, capped);
    CHECK(!r4.ok && r4.capped, "cycle closure must honour the materialisation cap");
    CHECK(r4.error == "NODATA:materialisation-cap", "cap must be typed");
    CHECK(r4.inferred.empty(), "capped closure must not return partial output");
    return true;
}

bool test_owl_rl_unsupported_typed() {
    const std::string g = "urn:ex:base";
    const std::vector<Quad> base = {
        Q(T(iri("r"), owl("hasSelf"), plain("true")), g),
        Q(T(iri("ont"), owl("imports"), iri("other")), g),
    };
    const auto r = rdf::infer_owl_rl(base);
    CHECK(!r.ok && !r.capped && !r.contradiction,
          "unsupported constructs must be a typed refusal, not success/cap/RED");
    CHECK(r.error.rfind("NODATA:owl-rl-unsupported:", 0) == 0,
          "expected NODATA:owl-rl-unsupported, got " + r.error);
    CHECK(r.has_unsupported() && r.unsupported.size() == 2,
          "both unsupported construct IRIs must be reported");
    CHECK(r.unsupported[0] == owl("hasSelf") && r.unsupported[1] == owl("imports"),
          "unsupported constructs must be sorted");
    CHECK(r.error == "NODATA:owl-rl-unsupported:" + owl("hasSelf"),
          "typed error must name the first sorted construct");
    CHECK(r.inferred.empty(), "unsupported constructs must not yield partial inference");
    CHECK(rdf::to_ntriples(r.base_quads) == rdf::to_ntriples(base),
          "unsupported refusal must preserve the base graph");

    // A max-cardinality value outside OWL 2 RL (only 0/1 is in profile) is
    // refused, never silently not materialised.
    const std::vector<Quad> bad_card = {
        Q(T(iri("M"), owl("maxCardinality"), typed("2", xsd("nonNegativeInteger"))), g),
        Q(T(iri("M"), owl("onProperty"), iri("p")), g),
    };
    const auto bc = rdf::infer_owl_rl(bad_card);
    CHECK(!bc.ok && bc.error.rfind("NODATA:owl-rl-unsupported:", 0) == 0,
          "out-of-profile cardinality must be a typed refusal, got " + bc.error);

    // Identity metadata is not an unsupported construct.
    const std::vector<Quad> metadata = {
        Q(T(iri("ont"), RDF_TYPE, owl("Ontology")), g),
        Q(T(iri("ont"), owl("versionIRI"), iri("v1")), g),
        Q(T(iri("ont"), owl("priorVersion"), iri("v0")), g),
    };
    const auto m = rdf::infer_owl_rl(metadata);
    CHECK(m.ok, "owl:Ontology identity metadata must be ignored: " + m.error);
    CHECK(!m.has_unsupported(), "identity metadata is not an unsupported construct");
    return true;
}

bool test_owl_rl_canonical_receipt() {
    const std::vector<Quad> base = owl_extended_fixture_quads();
    const auto r1 = rdf::run_owl_rl_batch(base);
    CHECK(r1.ok && !r1.capped && !r1.contradiction, "batch must succeed: " + r1.error);
    CHECK(!r1.inferred_quads.empty(), "fixture must derive inferred quads");
    CHECK(r1.inferred_triples == r1.inferred_quads.size(), "inferred count must match quads");
    CHECK(r1.base_sha256 == cyber::core::sha256_hex(rdf::to_ntriples(base)),
          "base receipt must bind canonical base N-Triples");
    for (const auto& q : r1.inferred_quads) {
        CHECK(q.graph == std::string(rdf::kInferredGraphIri),
              "every inferred quad must be tagged inferred-only");
    }

    std::vector<Quad> reversed = base;
    std::reverse(reversed.begin(), reversed.end());
    const auto r2 = rdf::run_owl_rl_batch(reversed);
    CHECK(r2.receipt_sha256 == r1.receipt_sha256,
          "OWL-RL receipt must be invariant under input permutation");

    std::vector<Quad> duplicate = base;
    duplicate.push_back(base[0]);
    duplicate.push_back(base[3]);
    const auto r3 = rdf::run_owl_rl_batch(duplicate);
    CHECK(r3.receipt_sha256 == r1.receipt_sha256,
          "OWL-RL receipt must be invariant under duplicate input");

    std::vector<Quad> changed = base;
    changed.push_back(Q(T(iri("extra"), iri("p"), iri("q"))));
    const auto r4 = rdf::run_owl_rl_batch(changed);
    CHECK(r4.receipt_sha256 != r1.receipt_sha256,
          "OWL-RL receipt must change when the base changes");
    return true;
}

} // namespace

int main() {
    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"valid_snapshot_passes", test_valid_snapshot_passes},
        {"datatype_30_seeded_invalid", test_datatype_30_seeded_invalid},
        {"class_30_seeded_invalid", test_class_30_seeded_invalid},
        {"mincount_30_seeded_invalid", test_mincount_30_seeded_invalid},
        {"maxcount_30_seeded_invalid", test_maxcount_30_seeded_invalid},
        {"or_30_seeded_invalid", test_or_30_seeded_invalid},
        {"node_30_seeded_invalid", test_node_30_seeded_invalid},
        {"property_30_seeded_invalid", test_property_30_seeded_invalid},
        {"path_30_seeded_invalid", test_path_30_seeded_invalid},
        {"malformed_shapes_fail_closed", test_malformed_shapes_fail_closed},
        {"determinism", test_determinism},
        {"owl_rl_inferred_only", test_owl_rl_inferred_only},
        {"owl_rl_zero_operational_verdict_change", test_owl_rl_changes_zero_operational_verdicts},
        {"owl_rl_cap_and_contradictions", test_owl_rl_cap_and_contradictions},
        {"owl_rl_extended_rules_two_sided", test_owl_rl_extended_rules_two_sided},
        {"owl_rl_property_rules_two_sided", test_owl_rl_property_rules_two_sided},
        {"owl_rl_class_rules_two_sided", test_owl_rl_class_rules_two_sided},
        {"owl_rl_schema_rules_two_sided", test_owl_rl_schema_rules_two_sided},
        {"owl_rl_builtin_axioms_two_sided", test_owl_rl_builtin_axioms_two_sided},
        {"owl_rl_cycle_termination_and_dedup", test_owl_rl_cycle_termination_and_dedup},
        {"owl_rl_unsupported_typed", test_owl_rl_unsupported_typed},
        {"owl_rl_canonical_receipt", test_owl_rl_canonical_receipt},
    };
    for (const auto& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) ++g_passed;
    }
    std::cout << "test_shacl: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
