// Plan 17 OWL 2 RL ontology-fixture test (REQ-A17-12 / CW_A17_OWL_LEAK):
//   - loads real N-Triples ontology fixtures from tests/fixtures/plan17_owl_rl;
//   - positive fixture exercises property chains, keys, functional /
//     inverse-functional inference, cardinality, class expressions, schema
//     completion, AllDifferent, built-in axioms and disjointness;
//   - negative fixtures must produce typed RED / NODATA and zero inferred
//     triples (no fake PASS);
//   - inferred triples stay in urn:cyber:graph:inferred:owl-rl only and never
//     mutate the asserted base (CW_A17_OWL_LEAK).
//
// Standalone main (no shared build):
//   g++ -std=c++23 -O2 -Wall -Wextra -Werror -Iinclude
//       tests/test_plan17_owl_rl_ontology.cpp -L<private build>
//       -lcyber_harness ... -o <private build>/test_plan17_owl_rl_ontology
//
// NOTE: this test binary is NOT registered in Makefile/CMakeLists.txt because
// those integration files are owned by the parent integrator lane.

#include "cyber/core.hpp"
#include "cyber/rdf.hpp"
#include "cyber/rdf_projection.hpp"
#include "harness_root.hpp"

#include <algorithm>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace rdf = cyber::rdf;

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

std::string iri(const std::string& s) { return "<urn:ex:" + s + ">"; }
std::string owl(const std::string& s) { return "<http://www.w3.org/2002/07/owl#" + s + ">"; }
std::string rdf_type() { return "<http://www.w3.org/1999/02/22-rdf-syntax-ns#type>"; }
std::string rdfs_sub() { return "<http://www.w3.org/2000/01/rdf-schema#subClassOf>"; }
std::string rdfs_label() { return "<http://www.w3.org/2000/01/rdf-schema#label>"; }

Triple T(std::string s, std::string p, std::string o) {
    return Triple{std::move(s), std::move(p), std::move(o)};
}

bool triple_in(const std::vector<Triple>& ts, const Triple& t) {
    return std::find_if(ts.begin(), ts.end(), [&](const Triple& x) {
               return x.s == t.s && x.p == t.p && x.o == t.o;
           }) != ts.end();
}

std::string fixture_path(const std::string& name) {
    return test_support::harness_root() + "/tests/fixtures/plan17_owl_rl/" + name;
}

bool load_fixture(const std::string& name, std::vector<Quad>& quads, std::string& nt) {
    std::ifstream in(fixture_path(name), std::ios::binary);
    if (!in) return false;
    std::ostringstream ss;
    ss << in.rdbuf();
    nt = ss.str();
    const auto parsed = rdf::parse_ntriples(nt);
    if (!parsed.ok || parsed.dropped != 0) return false;
    quads.clear();
    for (const auto& t : parsed.triples) {
        quads.push_back(Quad{t, "urn:cyber:graph:asserted"});
    }
    return !quads.empty();
}

bool test_positive_ontology_fixture() {
    std::vector<Quad> base;
    std::string nt;
    CHECK(load_fixture("positive.nt", base, nt), "positive ontology fixture must parse");
    const auto g = rdf::infer_owl_rl(base);
    CHECK(g.ok, "positive fixture must be consistent: " + g.error);
    CHECK(!g.capped && !g.contradiction && !g.has_unsupported(),
          "positive fixture must not cap/contradict/refuse");

    const std::vector<Triple> expected = {
        T(iri("bob"), rdf_type(), iri("Person")),             // subClass + domain
        T(iri("bob"), iri("worksFor"), iri("acme")),          // subProperty
        T(iri("bob"), iri("knows"), iri("alice")),            // symmetric
        T(iri("carol"), iri("childOf"), iri("alice")),        // inverseOf
        T(iri("alice"), iri("ancestorOf"), iri("dave")),      // property chain
        T(iri("alice"), owl("sameAs"), iri("bob")),           // hasKey
        T(iri("acct1"), owl("sameAs"), iri("acct2")),         // functional
        T(iri("carol"), owl("sameAs"), iri("dave")),          // inverse-functional
        T(iri("office1"), owl("sameAs"), iri("office2")),     // maxCardinality 1
        T(iri("alice"), rdf_type(), iri("svRestr")),          // cls-svf1
        T(iri("widget"), rdf_type(), iri("hvRestr")),         // cls-hv2
        T(iri("kid"), rdf_type(), iri("Person")),             // cls-avf
        T(iri("Employee"), rdfs_sub(), owl("Thing")),         // scm-cls
        T(owl("Thing"), rdf_type(), owl("Class")),            // cls-thing
        T(owl("Nothing"), rdf_type(), owl("Class")),          // cls-nothing1
        T(rdfs_label(), rdf_type(), owl("AnnotationProperty")), // prp-ap
        T(iri("alice"), owl("sameAs"), iri("alice")),         // eq-sym + eq-trans
        T(iri("mallory"), owl("sameAs"), iri("mallory")),     // eq-ref (isolated term)
    };
    for (const auto& t : expected) {
        CHECK(triple_in(g.inferred, t),
              "missing inferred triple " + t.s + " " + t.p + " " + t.o);
    }

    // CW_A17_OWL_LEAK: inference lives only in its named graph and the
    // operational base is byte-identical.
    CHECK(g.graph == std::string(rdf::kInferredGraphIri), "wrong inferred graph name");
    for (const auto& q : g.inferred_quads()) {
        CHECK(q.graph == std::string(rdf::kInferredGraphIri),
              "inferred quad escaped the inferred graph");
    }
    CHECK(rdf::to_ntriples(g.operational_quads()) == rdf::to_ntriples(base),
          "operational base must be untouched after inference");
    CHECK(g.combined_quads().size() == base.size() + g.inferred.size(),
          "combined analysis view must be base + inferred");
    for (const auto& t : g.inferred) {
        const bool in_base = std::any_of(base.begin(), base.end(), [&](const Quad& q) {
            return q.t.s == t.s && q.t.p == t.p && q.t.o == t.o;
        });
        CHECK(!in_base, "inferred triple duplicates a stated triple");
    }

    // Determinism under input permutation and canonical base receipt binding.
    std::vector<Quad> reversed = base;
    std::reverse(reversed.begin(), reversed.end());
    const auto g2 = rdf::run_owl_rl_batch(reversed);
    CHECK(g2.ok, "permuted inference must succeed: " + g2.error);
    CHECK(g2.receipt_sha256 == rdf::run_owl_rl_batch(base).receipt_sha256,
          "OWL-RL receipt must be permutation-invariant");
    CHECK(g2.base_sha256 == cyber::core::sha256_hex(rdf::to_ntriples(reversed)),
          "base SHA-256 must bind canonical base N-Triples");

    // Two-sided controls on the ontology fixture.
    {
        rdf::OwlRlOptions o;
        o.property_chain = false;
        const auto c = rdf::infer_owl_rl(base, o);
        CHECK(c.ok, "chain-disabled control failed: " + c.error);
        CHECK(!triple_in(c.inferred, T(iri("alice"), iri("ancestorOf"), iri("dave"))),
              "prp-spo2 fired while disabled");
    }
    {
        rdf::OwlRlOptions o;
        o.has_key = false;
        const auto c = rdf::infer_owl_rl(base, o);
        CHECK(c.ok, "key-disabled control failed: " + c.error);
        CHECK(!triple_in(c.inferred, T(iri("alice"), owl("sameAs"), iri("bob"))),
              "prp-key fired while disabled");
    }
    {
        rdf::OwlRlOptions o;
        o.reflexive_same_as = false;
        const auto c = rdf::infer_owl_rl(base, o);
        CHECK(c.ok, "eq-ref-disabled control failed: " + c.error);
        CHECK(!triple_in(c.inferred, T(iri("mallory"), owl("sameAs"), iri("mallory"))),
              "eq-ref fired while disabled");
    }
    return true;
}

bool test_negative_ontology_fixtures() {
    {
        std::vector<Quad> base;
        std::string nt;
        CHECK(load_fixture("inconsistent_disjoint.nt", base, nt),
              "disjoint fixture must parse");
        const auto g = rdf::infer_owl_rl(base);
        CHECK(!g.ok && g.contradiction && !g.capped,
              "disjoint inconsistency must be RED");
        CHECK(g.error.rfind("RED:owl-rl-contradiction:disjoint-classes", 0) == 0,
              "unexpected disjoint reason: " + g.error);
        CHECK(g.inferred.empty(), "RED inconsistency must emit no inferred triples");
        CHECK(rdf::to_ntriples(g.operational_quads()) == rdf::to_ntriples(base),
              "RED must preserve base quads");
    }
    {
        std::vector<Quad> base;
        std::string nt;
        CHECK(load_fixture("inconsistent_alldiff.nt", base, nt),
              "AllDifferent fixture must parse");
        const auto g = rdf::infer_owl_rl(base);
        CHECK(!g.ok && g.contradiction && !g.capped,
              "AllDifferent inconsistency must be RED");
        CHECK(g.error.rfind("RED:owl-rl-contradiction:all-different", 0) == 0,
              "unexpected AllDifferent reason: " + g.error);
        CHECK(g.inferred.empty(), "RED AllDifferent must emit no inferred triples");
    }
    {
        std::vector<Quad> base;
        std::string nt;
        CHECK(load_fixture("inconsistent_functional.nt", base, nt),
              "functional fixture must parse");
        const auto g = rdf::infer_owl_rl(base);
        CHECK(!g.ok && g.contradiction && !g.capped,
              "functional sameAs + differentFrom must be RED");
        CHECK(g.error.rfind("RED:owl-rl-contradiction:same-as-different-from", 0) == 0,
              "unexpected functional inconsistency reason: " + g.error);
        CHECK(g.inferred.empty(), "RED functional inconsistency emits no inferred triples");
    }
    {
        std::vector<Quad> base;
        std::string nt;
        CHECK(load_fixture("unsupported_construct.nt", base, nt),
              "unsupported fixture must parse");
        const auto g = rdf::infer_owl_rl(base);
        CHECK(!g.ok && !g.capped && !g.contradiction,
              "out-of-subset construct must be a typed NODATA refusal");
        CHECK(g.error.rfind("NODATA:owl-rl-unsupported:", 0) == 0,
              "unexpected unsupported error: " + g.error);
        CHECK(g.has_unsupported() && g.unsupported[0] == owl("hasSelf"),
              "unsupported construct IRIs must be reported");
        CHECK(g.inferred.empty(), "unsupported construct must not yield partial inference");
    }
    return true;
}

} // namespace

int main() {
    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"positive_ontology_fixture", test_positive_ontology_fixture},
        {"negative_ontology_fixtures", test_negative_ontology_fixtures},
    };
    for (const auto& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) ++g_passed;
    }
    std::cout << "test_plan17_owl_rl_ontology: " << g_passed << " passed, " << g_failed
              << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
