#pragma once

// Plan 30 L7.3 (`DSC-09`): SQL-compiled SPARQL read-only engine.
//
// The SPARQL subset and its documented semantics live in `cyber/rdf.hpp`
// (`cyber::rdf::sparql_query`). This header exposes the compilation step so
// the operator CLI (`cyber rdf query`) and the `harness_rdf_query` MCP tool can
// show the exact SQL that a query becomes, and so an equivalence oracle can
// compare it against hand-written SQL.
//
// PREFIX declarations are resolved before compilation: `PREFIX ex: <urn:ex:>`
// makes `ex:knows` exactly equivalent to `<urn:ex:knows>`. An undeclared prefix
// label is a typed parse error (`NODATA:sparql-parse:unknown-prefix:<label>`),
// never a silently empty pattern. BASE is still outside the subset.
//
// Narrowing versus the Plan 17 evaluator: `ORDER BY` on a variable that is not
// projected is a typed refusal (`NODATA:sparql-unsupported:order-by-unprojected`)
// instead of a silent fallback, because the ordering is compiled into SQL.

#include "cyber/rdf.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace cyber::rdf {

/* DDL of the flat projection table the compiled queries run against:
 * `quad(s TEXT, p TEXT, o TEXT, g TEXT)`. One row per distinct triple of the
 * default graph (the union of every quad's triple). */
std::string sparql_quad_ddl();

struct SparqlSqlPlan {
    bool                     ok = false;
    std::string              sql;       // compiled SELECT (empty when !ok)
    std::vector<std::string> variables;  // projected variables, without '?'
    std::string              error;     // typed NODATA reason when !ok
};

/* Parse and compile a read-only SPARQL query to SQL without executing it. */
SparqlSqlPlan compile_sparql_to_sql(std::string_view query);

/* Convenience for the CLI / MCP surface: project the PCSR-backed KG to RDF
 * quads (export_quads) and evaluate the query over them in one call. */
SparqlResult sparql_query_kg(const cyber::kg::HyperKG& kg, const IriMap& iri,
                             std::string_view query);

/* ==========================================================================
 * Projection re-import and shape validation (Plan 30 DSC-09)
 * ==========================================================================
 *
 * `canonical_json_ld` is the exporter; `parse_json_ld` is its exact inverse.
 * A parse failure is typed (`NODATA:jsonld-parse:<detail>`) and returns no
 * quads: a partially parsed document is never handed back as complete.
 */
struct JsonLdParseResult {
    std::vector<Quad> quads;
    bool              ok = false;
    std::string       error; // typed NODATA reason when !ok
};

JsonLdParseResult parse_json_ld(std::string_view doc);

/* A SHACL-like closed shape: every focus node (a subject with
 * `rdf:type <focus_type>`) must carry each predicate in `required`. A missing
 * property is a finding in the report - the node and its remaining triples are
 * never dropped from the graph. */
struct ShapeConstraint {
    std::string              focus_type; // N-Triples IRI term, e.g. "<.../Node>"
    std::vector<std::string> required;    // N-Triples predicate IRIs
};

struct ShapeViolation {
    std::string focus;   // N-Triples subject term
    std::string path;    // the missing predicate, N-Triples IRI term
    std::string message; // stable human-readable reason
};

struct ShapeReport {
    std::vector<ShapeViolation> violations;
    std::size_t                nodes_checked = 0;
    bool                       conforms = true;
};

ShapeReport validate_shapes(const std::vector<Quad>& quads,
                            const std::vector<ShapeConstraint>& shapes);

} // namespace cyber::rdf
