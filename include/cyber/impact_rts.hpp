#pragma once

/*
 * U13 - Semantic impact-radius test selection (Plan 30 §8.5 L4.5, §6).
 *
 * compute_impact_radius() computes the reverse transitive closure of a set of
 * changed files over three independent dependency sources:
 *
 *   1. the Macro-Architecture Graph (MAG, `cyber/macro_graph.hpp`) - typed
 *      node/edge structure (DependsOn / Contains / WiredTo / Implements /
 *      Tests / ...), whose SourceUnit and Test nodes carry repo-relative
 *      paths in their attributes;
 *   2. LSP definition/reference edges emitted by the Plan 19/20 symbol
 *      resolver (a symbol referenced across translation units is a real
 *      dependency even when no header is shared);
 *   3. GCC `-MMD` dependency files (`.d`) - the exact include closure of every
 *      compiled translation unit, which is the ground truth of what a change
 *      to a header can rebuild.
 *
 * The closure is then projected onto the test set. The result is always a
 * *may-depend* over-approximation: over-selection is safe, under-selection is
 * a false negative. Every changed/impacted unit for which no owning test can
 * be proven increments the Tier-1 `RTS_ESCAPE` audit counter and is surfaced
 * in `escape_details` - an escape is never silently dropped. When a changed
 * file is unknown to every source and `conservative_on_unknown` is set, the
 * selector falls back to Tier-0 (run every test) and still records the
 * escape, so the audit counter is honest about the loss of precision.
 *
 * Deterministic: every container is ordered and every serialization is
 * sorted, so two runs over equal inputs produce byte-identical JSON.
 */

#include "cyber/macro_graph.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::metrology {

/* One directed semantic edge contributed by an LSP server.
 *
 * `from` depends on / references `to`. Both are file paths (a `file://` URI
 * is accepted and normalized to a path). `symbol` and `kind` are provenance
 * only; they never affect the closure. */
struct LspImpactEdge {
    std::string from;
    std::string to;
    std::string symbol;
    std::string kind; // "definition" | "reference" | "include" | ...
};

/* One parsed GCC `-MMD` rule:
 *
 *     build/foo.o: src/foo.cpp include/cyber/foo.hpp include/cyber/core.hpp
 *
 * `object` is the target (object file, or the source itself under
 * `-fsyntax-only`); `prerequisites` is the source plus every header the
 * translation unit included, in file order. Empty continuation rules emitted
 * by `-MP` (`include/cyber/foo.hpp:`) are dropped. */
struct DepRule {
    std::string object;
    std::vector<std::string> prerequisites;
};

struct RtsOptions {
    /* Unknown changed file -> Tier-0 fallback (select every test) and one
     * RTS_ESCAPE. Turning this off keeps the Tier-1 selection but the escape
     * is still counted. */
    bool conservative_on_unknown = true;
    /* Upper bound on retained escape detail lines. `rts_escape` stays exact. */
    std::size_t max_escape_details = 256;
    /* Treat a header as its own unit when auditing escapes (a header with no
     * owning test is a potential false negative just like a source file). */
    bool audit_headers = true;
};

struct RtsSelection {
    std::vector<std::string> changed_files;    // normalized, sorted, unique
    std::vector<std::string> impacted_files;   // reverse closure, sorted, unique
    std::vector<std::string> selected_tests;   // sorted, unique
    std::vector<std::string> unselected_tests; // sorted, unique (audit only)

    /* Tier-1 RTS_ESCAPE: impacted units with no provable owning test, plus
     * unknown changed files. Exact count; `escape_details` is a bounded
     * sample. Non-zero means Tier-1 lost precision and the caller must either
     * run the fallback set or accept an explicit, audited risk. */
    std::uint64_t rts_escape = 0;
    std::vector<std::string> escape_details;

    /* Typed absence: inputs that could not contribute (never a silent zero). */
    std::vector<std::string> nodata;

    bool tier0_fallback = false; // every test selected because of an escape
    std::uint64_t graph_nodes = 0;
    std::uint64_t graph_edges = 0;

    /* Deterministic JSON (sorted keys per object, stable field order). */
    std::string to_json() const;
};

/* Normalize a path for graph identity: backslashes become '/', a `file://`
 * URI loses its scheme/authority, `./` prefixes and trailing separators are
 * removed, and the path is lexically normalized. Relative stays relative. */
std::string normalize_path(std::string_view path);

/* Parse one raw `.d` text blob (handles `\` line continuations, escaped
 * spaces and `-MP` empty targets). Returns the first rule; use
 * parse_dependency_text_all() for multi-rule files. Malformed/empty input
 * yields an empty rule (object empty). */
DepRule parse_dependency_text(std::string_view text);

/* Parse every rule in a `.d` blob, in file order. */
std::vector<DepRule> parse_dependency_text_all(std::string_view text);

/* Read and parse `-MMD` files. Unreadable files are appended to `nodata` as
 * "NODATA:d-file-unreadable:<path>" and skipped - never treated as empty. */
std::vector<DepRule> parse_dependency_files(
    const std::vector<std::filesystem::path>& paths,
    std::vector<std::string>* nodata = nullptr);

/* Compute the reverse transitive closure of `changed_files` and project it
 * onto the test set.
 *
 * A test is selected iff it lies in the closure (i.e. it transitively depends
 * on a changed file). Test identities come from MAG `Test` nodes, from
 * `tests/...` translation units seen in `.d` rules, and from any node whose
 * path matches a test-file convention. */
RtsSelection compute_impact_radius(const arch::MacroArchGraph& mag,
                                   const std::vector<LspImpactEdge>& lsp_edges,
                                   const std::vector<DepRule>& dep_rules,
                                   const std::vector<std::string>& changed_files,
                                   const RtsOptions& options = {});

} // namespace cyber::metrology
