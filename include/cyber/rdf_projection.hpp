#pragma once

// Plan 17 RDF projection / SHACL / OWL-RL production wiring seam.
//
// The projection itself is implemented in `include/cyber/rdf.hpp` and
// `src/kg/rdf_projection.cpp`; the SHACL core subset is in
// `include/cyber/shacl.hpp` / `src/kg/shacl.cpp`.  This header exposes the
// single read-only, deterministic batch seam that production read paths
// (WorkspaceIndexer snapshots, conversation grounding, CLI/MCP) call:
//
//   1. project a HyperKG snapshot to quads (never mutating the KG),
//   2. validate the operational snapshot against a SHACL shape graph,
//   3. run OWL-RL into the separate inferred-only named graph,
//   4. return deterministic SHA-256 receipts for every stage.
//
// Invariants (Plan 17 §5.2/§7, REQ-A17-12/REQ-A17-17):
//   - `operational_quads` is byte-for-byte the input base graph; inference
//     never edits it and never participates in operational verdicts.
//   - `inferred_quads` all carry `urn:cyber:graph:inferred:owl-rl`.
//   - SHACL validates only operational data; a shape violation never drops a
//     triple.  Malformed shape/data inputs are typed `NODATA:shacl-*`; OWL-RL
//     constraints are typed `RED:owl-rl-contradiction:*` or
//     `NODATA:materialisation-cap` and emit zero inferred triples.
//   - Every result carries canonical SHA-256 receipts and is deterministic
//     under input-order permutation.

#include "cyber/rdf.hpp"
#include "cyber/shacl.hpp"

#include <cstddef>
#include <string>
#include <vector>

namespace cyber::rdf {

/* Deterministic projection snapshot of a HyperKG (read-only). */
struct ProjectionSnapshot {
    IriMap             iri;
    std::vector<Quad>  quads;
    std::string        canonical_ntriples;
    std::string        snapshot_sha256;
    std::size_t        nodes = 0;
    std::size_t        edges = 0;
};

ProjectionSnapshot project_kg(const cyber::kg::HyperKG& kg, const IriMap& iri = {});

/* Operational SHACL validation receipt (mirrors ValidationReport fields). */
struct OperationalValidationReceipt {
    bool        ok = false;
    bool        conforms = false;
    std::string error;
    std::string data_sha256;
    std::string shapes_sha256;
    std::string report_sha256;
    std::size_t shapes_checked = 0;
    std::size_t focus_nodes_checked = 0;
    std::size_t violations = 0;
};

OperationalValidationReceipt validate_operational(const std::vector<Quad>& data,
                                                  const std::vector<Triple>& shapes);
OperationalValidationReceipt validate_operational(const std::vector<Quad>& data,
                                                  const std::vector<Quad>& shapes);

/* Separate-graph OWL-RL batch receipt. */
struct OwlRlBatchReceipt {
    bool        ok = false;
    bool        capped = false;
    bool        contradiction = false;
    std::string error;
    std::string graph = std::string(kInferredGraphIri);
    std::string base_sha256;
    std::string inferred_sha256;
    std::string combined_sha256;
    std::string receipt_sha256;
    std::size_t base_triples = 0;
    std::size_t inferred_triples = 0;
    std::vector<Quad> operational_quads; // exactly the input base
    std::vector<Quad> inferred_quads;    // tagged inferred-only
    std::vector<std::string> unsupported; // out-of-subset OWL construct IRIs
};

OwlRlBatchReceipt run_owl_rl_batch(const std::vector<Quad>& base,
                                   const OwlRlOptions& opts = {});

/* End-to-end wiring result used by production read paths. */
struct Plan17WiringResult {
    bool        ok = false;       // SHACL ran ok and OWL-RL had no cap/RED
    bool        conforms = false; // operational SHACL conformance
    std::string error;            // typed error when !ok (SHACL first, then OWL)
    std::vector<Quad> operational_quads; // unchanged base (validation never drops)
    std::vector<Quad> inferred_quads;    // separate inferred-only graph
    std::vector<Quad> analysis_quads;    // base + inferred (never operational)
    shacl::ValidationReport report;
    OwlRlBatchReceipt       owl_rl;
    std::string receipt_sha256;   // deterministic over all stage receipts
};

Plan17WiringResult run_wiring(const std::vector<Quad>& base,
                              const std::vector<Triple>& shapes,
                              const OwlRlOptions& opts = {});
Plan17WiringResult run_wiring(const std::vector<Quad>& base,
                              const std::vector<Quad>& shapes,
                              const OwlRlOptions& opts = {});
Plan17WiringResult run_wiring(const cyber::kg::HyperKG& kg, const IriMap& iri,
                              const std::vector<Triple>& shapes,
                              const OwlRlOptions& opts = {});

} // namespace cyber::rdf
