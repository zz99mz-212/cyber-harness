#pragma once

// Flow graph - entrypoints and reachability over the source call graph
// (plans/recon/R20 §5-6).
//
// The workspace index gives a flat symbol list with a sparse resolved-edge set.
// This slice turns that into a *flow* view: which functions can actually be
// reached from a program entrypoint (main, a daemon mode, an MCP tool, an ABI
// export, a Python __main__ block, a C# Main).
//
// Everything here is deterministic: files are processed in the given order,
// edges are de-duplicated, and MacroArchGraph serializes sorted, so the same
// inputs produce byte-identical JSON.

#include "cyber/macro_graph.hpp"

#include <cstddef>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::arch {

/* ============================================================================
 * 1. Vocabulary
 * ========================================================================== */

enum class EntryKind {
    Main = 0,
    DaemonMode,
    CliCommand,
    McpTool,
    AbiExport,
    PythonMain,
    CSharpMain,
    Unknown
};

const char* to_string(EntryKind k) noexcept;

struct EntryPoint {
    std::string id;
    std::string name;
    std::string file;
    int line = 0;
    EntryKind kind = EntryKind::Unknown;
};

struct FlowStats {
    std::size_t files = 0;
    std::size_t functions = 0;
    std::size_t calls = 0;
    std::size_t resolved_calls = 0;
    std::size_t entrypoints = 0;
    std::size_t reachable = 0;
    std::size_t unreachable = 0;
    std::string nodata_reason;
};

// Planner-facing summary derived from the MAG alone (no extra state). It is
// the projection the architecture planner consumes: how many entrypoints of
// each kind exist, how many call edges were resolved, and how much of the
// symbol population is reachable from an entrypoint.
struct FlowSummary {
    std::size_t entrypoints = 0;
    std::size_t functions = 0;
    std::size_t calls = 0;          // DependsOn edges with relation=calls
    std::size_t reachable = 0;      // Symbol nodes with EvidenceState::Reachable
    std::size_t unreachable = 0;    // Symbol nodes with any other evidence state
    std::map<std::string, std::size_t> entrypoints_by_kind;
    std::string nodata_reason;     // typed reason when the flow view is empty

    bool ok() const noexcept { return nodata_reason.empty(); }
    // Deterministic, sorted, one-line-per-key text for a planner prompt.
    std::string to_text() const;
};

/* ============================================================================
 * 2. Entrypoint detection
 * ========================================================================== */

// Detects entrypoints in rel_files (paths relative to repo_root):
//   - C/C++ `int main(...)`, C# `static ... Main(...)`
//   - cyberd mode flags (--pipeline-cycle, --meta-once, --meta-daemon,
//     --daemon, --once) in src/surfaces/cyberd.cpp
//   - harness_* MCP tool literals in src/surfaces/cyber_mcp.cpp
//   - extern "C" exports in any shipped file (the library ABI surface),
//     plus cyber_* exports in src/surfaces/harness_abi.cpp
//   - Python `if __name__ == "__main__"`
// Results are sorted by (file, line, id).
std::vector<EntryPoint> detect_entrypoints(const std::string& repo_root,
                                           const std::vector<std::string>& rel_files);

/* ============================================================================
 * 3. Call graph extraction and reachability
 * ========================================================================== */

// Extracts function definitions and call edges from rel_files into out.
//
// This is the MAG projection of the flow graph. It uses only the existing
// NodeKind/EdgeKind vocabulary (macro_graph.hpp):
//
// Nodes:
//   file:<rel>                 SourceUnit, attrs path
//   sym:<file>::<name>         Symbol,     attrs file/line
//   entry:<kind>:<key>         Component,  attrs entrypoint=true, entry_kind,
//                                          file/line
//                              (the vocabulary has no EntryPoint NodeKind, so an
//                               entrypoint is a Component marked entrypoint=true)
// Edges:
//   file -> function           Owns,      relation=defines
//   caller -> callee           DependsOn, relation=calls   (the "Calls" edge)
//   entry -> function          WiredTo,   relation=entry
//
// Call resolution is namespace-aware: a qualified call (`cyber::research::run`,
// `detail::portfolio_open`) is matched to the definition whose file declares the
// matching namespace path, so colliding simple names no longer drop the edge or
// pick the wrong file. `ns::Class(...)` also resolves to `Class::Class`, and
// callback tables (`T ops[] = {&a, &b};`, `std::function<...> t[] = {a, b};`)
// are followed: mentioning the table in a function makes every registered
// target a may-call of it.
//
// Reachability is a BFS from every entrypoint over the entry and call edges.
// Reached Symbol nodes carry EvidenceState::Reachable; unreached ones stay
// Observed. Entrypoint Component nodes carry Observed.
//
// Returns false with *err == "NODATA:repo-unavailable" when repo_root is not a
// readable directory.
bool extract_call_graph(const std::string& repo_root,
                        const std::vector<std::string>& rel_files,
                        MacroArchGraph& out,
                        FlowStats* stats = nullptr,
                        std::string* err = nullptr);

// Symbol nodes that were not reached from any entrypoint. Sorted by id
// (MacroArchGraph::nodes() order). If the graph was built without reachability
// this returns every Symbol node.
std::vector<std::string> unreachable_symbols(const MacroArchGraph& g);

// Backwards-compatible spelling of unreachable_symbols.
std::vector<std::string> unreachable_from_entrypoints(const MacroArchGraph& g);

/* ============================================================================
 * 4. Planner queries over a flow-projected MAG
 * ========================================================================== */

// Symbol ids reachable from one entry node, following WiredTo(relation=entry)
// and DependsOn(relation=calls) edges. The entry itself is not included.
// Sorted and de-duplicated. An unknown entry id yields an empty result.
std::vector<std::string> reachable_from(const MacroArchGraph& g, std::string_view entry_id);

// Summarize the flow projection of g for the planner. Deterministic; a graph
// with symbols but no entrypoints reports NODATA:no-entrypoints rather than a
// misleading zero reachable count.
FlowSummary summarize_flow(const MacroArchGraph& g);

} // namespace cyber::arch
