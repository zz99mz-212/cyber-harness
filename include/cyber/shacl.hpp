#pragma once

// Plan 17 §5.1 (REQ-A17-02 / REQ-A17-17): SHACL core subset on the RDF
// projection.
//
// The shape graph is itself expressed as N-Triples-term triples using the
// SHACL vocabulary (http://www.w3.org/ns/shacl#).  This module is deliberately
// closed: only the documented subset below is accepted.  Anything outside the
// subset is a typed `NODATA:shacl-shape:<detail>` refusal with `ok=false` and
// `conforms=false` (fail-closed), never a silent approximation that would make
// a shape vacuous.
//
// Supported SHACL target selection:
//   sh:targetClass <C>   SHACL instances of C (rdf:type/rdfs:subClassOf*)
//   sh:targetNode  <N>   an explicit focus node (IRI or blank node)
//
// Supported SHACL constraint parameters:
//   sh:path <p>          simple predicate IRI (one per property shape)
//   sh:datatype <dt>     literal datatype match (+ lexical check for xsd
//                        integer/boolean families)
//   sh:class <C>         value node is a SHACL instance of C
//   sh:minCount <n>      property shape cardinality (non-negative integer)
//   sh:maxCount <n>      property shape cardinality (non-negative integer)
//   sh:or ( <shape> ... ) RDF list of node shapes; value must conform to >=1
//   sh:node <shape>      value (or focus, on a node shape) must conform to the
//                        referenced node shape
//   sh:property <shape>  focus node must conform to the referenced property
//                        shape (nested shapes supported)
//
// Deliberately out of subset (rejected, not ignored): sh:closed,
// sh:targetSubjectsOf, sh:minLength/maxLength/pattern, SPARQL constraints,
// complex property paths (sh:inversePath, sh:alternativePath, ...).  A shape
// node with no constraint is rejected (a vacuous shape is malformed).
//
// Data graph semantics are the closed-world operational projection: absence of
// a property is a violation for minCount and is never turned into an explicit
// negative triple.  The data graph is never mutated.

#include "cyber/rdf.hpp"

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::shacl {

inline constexpr std::string_view kShaclNamespace = "http://www.w3.org/ns/shacl#";

/* One failed constraint.  All terms are N-Triples serialized terms
 * (`<IRI>`, `_:bnode`, `"literal"^^<datatype>`), so the report is directly
 * comparable across processes and can be serialized without re-escaping. */
struct ValidationViolation {
    std::string shape;      // shape node term (N-Triples term)
    std::string focus_node; // focus node term
    std::string path;       // property path predicate IRI term, empty for node shapes
    std::string value;      // offending value node term; empty for cardinality/shape-wide
    std::string component;  // e.g. "sh:datatype", "sh:minCount", ...
    std::string message;    // stable human-readable reason

    bool operator==(const ValidationViolation&) const = default;
};

struct ValidationReport {
    bool ok = false;       // shape graph well-formed and validation ran
    bool conforms = false; // true only when ok && violations.empty()
    std::string error;     // typed NODATA:shacl-shape:<detail> when !ok
    std::size_t shapes_checked = 0;
    std::size_t focus_nodes_checked = 0;
    std::vector<ValidationViolation> violations;

    /* Deterministic content receipts (SHA-256 hex).  They are computed over
     * canonical, order-independent serialisations of the inputs and the
     * sorted violation report; malformed inputs still carry a typed receipt so
     * a caller can distinguish "same malformed shape" from "different shape"
     * without re-serialising anything. */
    std::string shapes_sha256;
    std::string data_sha256;
    std::string receipt_sha256;
};

/* Validate data triples/quads against a SHACL shape graph.  Term strings use
 * the same N-Triples form as `cyber::rdf::Triple`/`Quad`. */
ValidationReport validate(const std::vector<rdf::Triple>& data,
                          const std::vector<rdf::Triple>& shapes);

ValidationReport validate(const std::vector<rdf::Quad>& data,
                          const std::vector<rdf::Triple>& shapes);

ValidationReport validate(const std::vector<rdf::Quad>& data,
                          const std::vector<rdf::Quad>& shapes);

} // namespace cyber::shacl
