#pragma once

// Plan 17 (Now slice): RDF projection of PCSR/HyperKG.
//
// PCSR is the execution index; RDF is a projection and query surface.  This
// header is dependency-free beyond the KG type and the C++ standard library.
// Nothing here mutates the KG: export is read-only and import reconstructs a
// fresh in-memory KG for the PCSR -> RDF -> PCSR cut-wire.

#include "cyber/kg.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::rdf {

/* Versioned namespaces.
 *
 * Entities use the URN form `urn:cyber:` (no DNS authority is claimed, so no
 * dereferenceability is implied).  Vocabulary uses
 * `https://cyber.example/ontology/v1/` (`.example` is RFC 2606 reserved).
 * A semantic change to a term is a new `/v2/` term; a published IRI is never
 * edited in place.
 */
struct IriMap {
    static constexpr std::string_view kEntityNamespace   = "urn:cyber:";
    static constexpr std::string_view kOntologyNamespace = "https://cyber.example/ontology/v1/";
    static constexpr std::string_view kVocabularyVersion = "v1.0.0";

    /* `urn:cyber:<kind>:<cid-hex8>`.  In this slice `cid` is the numeric
     * PCSR/HyperKG node id and `kind` is the node kind; the pair is stable
     * within a graph snapshot and is reversible for the round-trip. */
    std::string node_iri(uint32_t cid, std::string_view kind) const;

    /* `https://cyber.example/ontology/v1/relation/rel_<id>` for the 129 base
     * relations and `.../v1/hpc_control/rel_<id>` for the 10 HPC-control
     * relations.  The human-readable relation names are data (relation_iri
     * table), not code. */
    std::string predicate_iri(uint16_t rel_id) const;

    /* `urn:cyber:receipt:<sha256>`. */
    std::string receipt_iri(std::string_view sha) const;

    /* `urn:cyber:graph:plane:<plane>`. */
    std::string graph_iri(std::string_view plane) const;
};

/* Terms are stored in N-Triples serialized form (subject/predicate are
 * `<...>` or `_:label`; objects are `<...>`, `_:label` or a `"..."` literal with
 * optional datatype/language).  This makes to_ntriples a lossless join and
 * keeps the parser's output directly comparable to the exporter's. */
struct Triple {
    std::string s, p, o;
};

struct Quad {
    Triple      t;
    std::string graph; // bare graph IRI (no angle brackets)
};

/* Edge-projection choice (documented, Plan 17 §3.4/§4.1):
 *
 *   Named graphs are the primary provenance encoding (RDF-star is `Later`).
 *   Each PCSR edge becomes an RDF reification resource
 *       urn:cyber:edge:<sha256>
 *   carrying rdf:type rdf:Statement, rdf:subject/predicate/object,
 *   cyber:confidenceQ8 (xsd:unsignedByte), cyber:relationId,
 *   cyber:familyId, cyber:relationName and cyber:receiptSha256.  The edge node
 *   lives in `urn:cyber:graph:plane:kg_<family>`; the plain triple
 *   s <rel-iri> o is exported additionally as a deduplicated convenience
 *   assertion but is never used for round-trip reconstruction.  Because the
 *   edge node identity includes confidence and an occurrence index, parallel
 *   edges that differ only in confidence never collapse under RDF set
 *   semantics.
 */
std::vector<Quad> export_quads(const cyber::kg::HyperKG& kg, const IriMap& iri);

/* Canonical N-Triples: triples plus one graph-membership statement per quad
 * (`<graph> <.../inGraph> <subject> .`), sorted lexicographically and
 * deduplicated, so two exports of the same KG are byte-identical. */
std::string to_ntriples(const std::vector<Quad>& quads);

struct ParseResult {
    std::vector<Triple>      triples;
    size_t                   dropped = 0; // malformed lines only
    std::vector<std::string> quarantined_predicates; // unknown predicate IRIs, sorted+unique
    bool                     ok = false;
};

/* Minimal N-Triples parser.  Unknown predicates are recorded in
 * `quarantined_predicates` and their triples are still returned: nothing
 * unknown is ever silently dropped.  `dropped` counts syntactically malformed
 * lines; `ok` is true iff no line was dropped. */
ParseResult parse_ntriples(std::string_view doc);

struct RoundTripReport {
    size_t nodes_before = 0;
    size_t nodes_after  = 0;
    size_t edges_before = 0;
    size_t edges_after  = 0;
    std::map<uint16_t, std::string> relation_hash_before;
    std::map<uint16_t, std::string> relation_hash_after;
    bool   lossless = false;
};

/* PCSR -> N-Triples -> fresh in-memory PCSR, comparing node/edge counts and
 * the per-relation SHA-256 of the canonical edge tuple
 * (`src-iri|rel-id|dst-iri|confidence-q8`).  Empty relations hash SHA256(""),
 * so a dropped relation is visible.  `lossless` is true only when every count
 * and every relation hash is equal. */
RoundTripReport round_trip(const cyber::kg::HyperKG& kg, const IriMap& iri);

/* Deterministic JSON-LD-shaped serialization of the quad set (expanded array
 * of node objects with @id / predicate / @graph).  Optional convenience. */
std::string canonical_json_ld(const std::vector<Quad>& quads);

/* ==========================================================================
 * SPARQL 1.1 read-only subset (Plan 17 §6)
 * ==========================================================================
 *
 * DOCUMENTED SUBSET - anything outside it is a typed refusal, never a silent
 * approximation:
 *
 *   [ PREFIX label: <IRI> ... ]
 *   SELECT [DISTINCT] ?v [ ?v ... ] [WHERE] {
 *       triple patterns whose subject/predicate/object are `?var`, an
 *       `<IRI>` or (object only) a quoted literal, separated by `.`
 *       OPTIONAL { ...nested group... }
 *       FILTER ( expr )        // or FILTER bound(?v)
 *   }
 *   [ORDER BY ?v [ ?v ... ]] [LIMIT n]
 *
 *   expr := expr `||` expr | expr `&&` expr
 *         | expr (`=`|`!=`|`<`|`>`) expr
 *         | `bound(` ?v `)` | `(` expr `)` | ?v | <IRI> | "literal"
 *
 * Semantics (documented choices):
 *   - The default graph is the union of every quad's triple (GRAPH is not in
 *     the subset); duplicate triples across named graphs collapse to one.
 *   - OPTIONAL is a left join: a left row with no compatible right solution
 *     is kept with the optional variables unbound.
 *   - FILTER uses SPARQL's error propagation: `false && error = false`,
 *     `true || error = true`, and a row survives only on boolean `true`.
 *   - `=` is RDF term equality, with numeric value equality for numeric
 *     literals. `<`/`>` compare numerically when both operands are numeric
 *     literals, otherwise lexicographically by lexical form (IRIs by IRI).
 *   - Without ORDER BY the projected rows are returned in a deterministic
 *     canonical (sorted) order; with ORDER BY, unbound sorts last.
 *   - PREFIX declarations are supported and resolved lexically: a prefixed
 *     name expands to its declared IRI, and an undeclared label is a typed
 *     parse error (`NODATA:sparql-parse:unknown-prefix:<label>`). BASE is
 *     refused: write full IRIs.
 *
 * Refusal reasons are `NODATA:sparql-unsupported:<construct>` for a
 * recognised-but-out-of-subset construct, `NODATA:sparql-parse:<detail>` for a
 * syntax error, and `NODATA:sparql-update-signed-abi-only` for any SPARQL
 * Update request (Update is available only through the signed control ABI;
 * this read-only surface never mutates the quad set).
 */
struct SparqlBinding {
    std::map<std::string, std::string> values; // ?name -> N-Triples term

    const std::string* find(std::string_view var) const {
        auto it = values.find(std::string(var));
        return it == values.end() ? nullptr : &it->second;
    }
};

struct SparqlResult {
    std::vector<std::string>   variables; // projected, without leading '?'
    std::vector<SparqlBinding> rows;
    bool                       ok = false;
    std::string                error; // typed NODATA reason when !ok
};

/* Evaluate a read-only SPARQL query over an in-memory quad set. */
SparqlResult sparql_query(const std::vector<Quad>& quads, std::string_view query);

/* SPARQL Update is deliberately NOT implemented on this surface: it returns a
 * typed refusal (`NODATA:sparql-update-signed-abi-only`) and mutates nothing. */
SparqlResult sparql_update(const std::vector<Quad>& quads, std::string_view update);

/* ==========================================================================
 * OWL-RL inferred-only graph layer (Plan 17 §5.2, REQ-A17-12)
 * ==========================================================================
 *
 * Inference is a batch projection, never an authority.  The base graph is
 * immutable and every derived triple lands ONLY in the separate named graph
 * `urn:cyber:graph:inferred:owl-rl`.  No inferred triple is ever written into
 * the base graph, PCSR or an operational verdict.
 *
 * Documented deterministic OWL 2 RL/RDF subset (W3C OWL 2 Profiles §4.3,
 * Tables 3-9), forward-chained to a fixpoint:
 *   - rdfs:subClassOf / rdfs:subPropertyOf transitivity, rdf:type and
 *     assertion propagation, rdfs:domain / rdfs:range typing for asserted
 *     and derived properties (range types resource objects; literal
 *     datatype checking is SHACL's)
 *   - owl:equivalentClass / owl:equivalentProperty in both directions,
 *     plus scm-eqc2 / scm-eqp2 (mutual subsumption -> equivalence)
 *   - owl:TransitiveProperty closure, owl:SymmetricProperty reversal,
 *     owl:inverseOf reversal between the two properties
 *   - owl:propertyChainAxiom (prp-spo2) over IRI chain members
 *   - owl:hasKey (prp-key): instances sharing a value for every key
 *     property are owl:sameAs
 *   - owl:sameAs reflexivity (eq-ref), symmetry/transitivity and term
 *     replacement in subject, predicate and object position (list structure
 *     predicates rdf:first/rdf:rest are not identity-rewritten)
 *   - class expressions on a typed node E: owl:intersectionOf (cls-int1/2,
 *     scm-int), owl:unionOf (cls-uni, scm-uni), owl:oneOf (cls-oo), and
 *     owl:Restriction with owl:onProperty plus owl:hasValue (cls-hv1/2),
 *     owl:allValuesFrom (cls-avf), owl:someValuesFrom (cls-svf1/2 plus a
 *     deterministic blank-node witness for the class-typed direction)
 *   - owl:maxCardinality / owl:maxQualifiedCardinality 0 and 1
 *     (cls-maxc1/2, cls-maxqc1-4): 0 is a contradiction, 1 derives sameAs
 *   - schema rules scm-cls, scm-op, scm-dp, scm-dom1/2, scm-rng1/2,
 *     scm-hv, scm-svf1/2, scm-avf1/2
 *
 * Cycles terminate: the closure is finite and monotone and every derivation
 * is deduplicated, with the materialisation cap as the hard bound.
 *
 * Property axioms and class axioms are materialised as inferences, not
 * falsely turned into contradictions: `owl:FunctionalProperty` derives
 * `owl:sameAs` between its values (prp-fp) and
 * `owl:InverseFunctionalProperty` between its subjects (prp-ifp);
 * `owl:AllDifferent` / `owl:AllDisjointClasses` /
 * `owl:AllDisjointProperties` and `owl:NegativePropertyAssertion` are checked
 * for violations.  Built-in annotation property declarations (prp-ap),
 * `owl:Thing`/`owl:Nothing` class declarations (cls-thing, cls-nothing1) and
 * reflexive `owl:sameAs` (eq-ref) are materialised by default.
 *
 * Detected contradictions are not silently accepted: an individual typed as
 * two `owl:disjointWith` or `owl:complementOf` classes, an individual of a
 * class `rdfs:subClassOf owl:Nothing` (or typed `owl:Nothing`), an
 * irreflexive property asserted reflexively, an asymmetric property asserted
 * both ways, two values shared by disjoint properties, members of an
 * `owl:AllDisjointClasses` / `owl:AllDisjointProperties` / `owl:AllDifferent`
 * structure that overlap, a negative property assertion whose assertion also
 * holds, a max cardinality 0 restriction with a value, or a pair asserted
 * both `owl:sameAs` and `owl:differentFrom` returns `ok=false`,
 * `contradiction=true`, error `RED:owl-rl-contradiction:<detail>` and an
 * empty inferred graph (base is still preserved unchanged).
 *
 * Any OWL construct with semantic force outside the subset is refused, never
 * silently ignored: the run returns `ok=false`, error
 * `NODATA:owl-rl-unsupported:<construct-iri>`, the `unsupported` list of every
 * such construct IRI (sorted, unique) and an EMPTY inferred graph.
 * `owl:Ontology` / `owl:versionIRI` / `owl:priorVersion` are identity metadata
 * and are ignored.
 *
 * Documented remaining limits (typed, never a silent pass):
 *   - Datatype value-space semantics (Table 8: dt-type1/2, dt-eq, dt-diff,
 *     dt-not-type) are not materialised: literal identity is term identity,
 *     so conflicting literal values are only caught by an explicit
 *     `owl:differentFrom` assertion.  The external OWL 2 RL conformance suite
 *     has not been run (`NODATA:not-run-here`).
 *   - Constructs outside the OWL 2 RL profile grammar or needing an import
 *     closure are refused as above: owl:imports, owl:cardinality,
 *     owl:minCardinality, owl:qualifiedCardinality, owl:minQualifiedCardinality,
 *     owl:hasSelf, owl:ReflexiveProperty, owl:disjointUnionOf,
 *     owl:datatypeComplementOf, owl:withRestrictions, owl:onDataRange, and
 *     max cardinality values other than "0"/"1".
 *
 * A materialisation cap is enforced: exceeding it returns `ok=false`,
 * `capped=true`, error `NODATA:materialisation-cap` and an EMPTY inferred
 * graph, never a partial silent result.
 */
inline constexpr std::string_view kInferredGraphIri =
    "urn:cyber:graph:inferred:owl-rl";

struct OwlRlOptions {
    std::size_t max_inferred = 100000;
    bool sub_class = true;
    bool sub_property = true;
    bool domain_range = true;
    bool equivalence = true;
    bool transitive_property = true;
    bool symmetric_property = true;
    bool inverse_property = true;
    bool same_as = true;
    bool class_expressions = true;
    bool check_contradictions = true;
    bool property_chain = true;  // prp-spo2
    bool has_key = true;        // prp-key
    bool property_checks = true; // prp-irp, prp-asyp, prp-pdw, prp-adp
    bool negative_assertions = true; // prp-npa1/2
    bool all_different = true;  // eq-diff2/3, cax-adc
    bool cardinality = true;    // cls-maxc1/2, cls-maxqc1-4
    bool schema_rules = true;   // scm-* completion rules
    bool functional_property = true; // prp-fp inference
    bool inverse_functional_property = true; // prp-ifp inference
    bool annotation_properties = true; // prp-ap built-in declarations
    bool builtin_class_axioms = true;  // cls-thing, cls-nothing1
    bool reflexive_same_as = true;     // eq-ref
};

struct InferredGraph {
    bool ok = true;
    bool capped = false;
    bool contradiction = false;
    std::string error; // typed reason when !ok
    std::string graph = std::string(kInferredGraphIri);

    std::vector<Quad>   base_quads;   // unchanged input quads
    std::vector<Triple> base_triples; // deduplicated stated triples
    std::vector<Triple> inferred;     // inferred-only triples (never in base)

    /* Out-of-subset OWL construct IRIs present in the input (sorted, unique).
     * Non-empty implies ok=false, a typed NODATA error and an empty inferred
     * graph. */
    std::vector<std::string> unsupported;

    bool has_unsupported() const { return !unsupported.empty(); }

    /* The inferred triples tagged into the inferred named graph. */
    std::vector<Quad> inferred_quads() const;

    /* Operational view: the base quads exactly as given.  Inference is not
     * visible here, so operational verdicts are unchanged. */
    std::vector<Quad> operational_quads() const;

    /* Analysis-only view: base quads plus inferred quads in their own named
     * graph.  Must never feed an operational verdict. */
    std::vector<Quad> combined_quads() const;
};

InferredGraph infer_owl_rl(const std::vector<Triple>& base,
                           const OwlRlOptions& opts = {});
InferredGraph infer_owl_rl(const std::vector<Quad>& base,
                           const OwlRlOptions& opts = {});

} // namespace cyber::rdf
