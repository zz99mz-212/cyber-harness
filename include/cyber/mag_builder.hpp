#pragma once

// Macro-Architecture Graph builder from the real workspace index.
//
// The workspace index (Plan 19, `cyber/workspace_index.hpp`) is the durable
// ledger of every repository, file, symbol and resolved reference the harness
// has actually seen.  This builder projects that ledger into a MacroArchGraph
// so planning reasons over ALL indexed code instead of a hand-written toy
// graph.
//
// Mapping (one direction, no invention):
//   repos.repo_uid        -> Component  id "repo:<repo_uid>"
//   files(repo_uid,rel)   -> SourceUnit id "file:<repo_uid>:<rel_path>"
//   symbols.symbol_uid    -> Symbol     id "sym:<symbol_uid>"
//
// Edges:
//   Component  -> SourceUnit  Owns
//   SourceUnit -> Symbol      Implements
//   Symbol     -> Symbol      DependsOn   (from edges.from_uid -> edges.to_uid)
//
// Every node carries no master_plane and no owning_plan: a source node is not
// a plan claim.  A SourceUnit (and the Symbol living in it) is `Observed` only
// when the file exists on disk; otherwise it is `NoData` with a typed reason.
// Rows that cannot be represented (duplicates, dangling endpoints, empty ids)
// are counted in `skipped`, never fabricated into a node.
//
// Determinism: rows are read in a total ORDER BY, ids are content-derived and
// the graph serializes sorted, so the same DB yields byte-identical JSON.

#include "cyber/macro_graph.hpp"

#include <cstddef>
#include <string>
#include <vector>

namespace cyber::arch {

struct MagBuildStats {
    std::size_t repos = 0;
    std::size_t files = 0;
    std::size_t symbols = 0;
    std::size_t edges = 0;
    std::size_t skipped = 0;
    std::string nodata_reason;
};

// Opens `db_path` read-only and projects it into `out`.
//
// When `architecture_root` is non-empty only the repo rooted there is
// projected: the MAG is the working project's architecture. Every other
// workspace repo remains available through the external workspace index.
//
// Returns false on a missing/unreadable DB or schema, leaving `out` unchanged
// and setting `stats->nodata_reason` to a typed "NODATA:<reason>".  Never
// returns a partially built graph as success.
bool build_mag_from_workspace_db(const std::string& db_path, MacroArchGraph& out,
                                 MagBuildStats* stats = nullptr, std::string* err = nullptr,
                                 size_t max_symbols = 0,
                                 const std::string& architecture_root = {});

// Counts Component/SourceUnit/Symbol nodes and all edges already in `g`.
MagBuildStats summarize(const MacroArchGraph& g);

/* ============================================================================
 * Self-index parity (Plan 26 §3.1, REQ-A26-03, CW_A26_SELF_INDEX_SPECIAL_CASE)
 *
 * The harness indexes its own checkout with the same walker, classification,
 * symbol identity and edge lattice as any other repo. The observable contract
 * is parity: an incrementally maintained workspace ledger and a full rebuild
 * of the same tree must project to the same canonical MAG.
 * ========================================================================== */

struct MagParity {
    bool checked = false;  // both sides built
    bool equal = false;    // canonical hashes (and graph equality) match
    std::string incremental_sha256;
    std::string full_sha256;
    // Typed reason when a side could not be built; empty when checked.
    std::string nodata_reason;
    std::size_t incremental_nodes = 0;
    std::size_t full_nodes = 0;
    std::size_t incremental_edges = 0;
    std::size_t full_edges = 0;
    // Bounded, sorted diagnostics on mismatch: node ids (then edge labels)
    // that exist on one side only.
    std::vector<std::string> only_incremental;
    std::vector<std::string> only_full;

    // Deterministic JSON report (fixed field order).
    std::string to_json() const;
};

// Projects both ledgers with identical options and compares them. A build
// failure is typed NODATA (`NODATA:incremental:<reason>` /
// `NODATA:full-rebuild:<reason>`) and never counts as parity.
MagParity check_mag_parity(const std::string& incremental_db,
                           const std::string& full_rebuild_db,
                           std::size_t max_symbols = 0,
                           const std::string& architecture_root = {});

} // namespace cyber::arch
