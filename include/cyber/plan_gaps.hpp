#pragma once

// Plan-gap extraction and goal-candidate synthesis.
//
// The harness engineers itself from its own plan set: this module reads the
// read-only completion register (plans/recon/R38-plan-completion-register.md),
// ranks the gaps, and turns them into concrete GoalCandidate rows that the
// Conductor can pick up.
//
// Honesty rules:
//   - nothing is invented: ids, classes, evidence and notes come literally
//     from the register; a malformed row is a typed error, never a guess;
//   - a gap without a resolvable, existing target file still becomes a
//     candidate, but its commands are typed NODATA with the reason;
//   - a target file is only trusted when it is a regular file under the
//     repository root (no absolute paths, no `..` escape);
//   - bench tooling is NODATA unless the project registers a bench symbol.
//
// Determinism: parsing preserves file order, ranking is a total order
// (status, plan, touch count, id) and TSV serialization preserves input order.

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace cyber::gaps {

// One requirement/invariant row of the completion register.
//
// `status` is one of IMPLEMENTED | PARTIAL | TARGET | NODATA (mapped from the
// register's IMPL | PART | TGT | ND). `title` is the register's Note column
// verbatim (the register has no separate title), `evidence` is its Evidence
// column, `target_file` is the evidence path with any `:line` suffix removed
// (empty when the evidence is `-` or not a usable path), and `severity` is a
// local triage label derived from status (TARGET=high, NODATA=medium,
// PARTIAL=low, IMPLEMENTED=none).
struct PlanGap {
    std::string id;
    std::string plan;
    std::string req_id;
    std::string title;
    std::string status;
    std::string target_file;
    std::string target_symbol;
    std::string evidence;
    std::string severity;
};

// Scan the completion register at `path` into `out`.
//
// Accepted shape (documented, dependency-free line scanner - no regex):
//   * a section starts at a line `### Plan NN<sep>...`; NN is the plan number
//     (one or more digits, normalized to at least two digits);
//   * a section ends at the next line beginning with `## ` (but not `### `);
//   * inside a section, a line beginning with `|` is a table row. The header
//     row (`| ID | Class | Evidence | Note |`) and separator rows (`|---|`)
//     are skipped. Every other row must have exactly four trimmed cells and
//     a Class cell in {IMPL, PART, TGT, ND}; anything else is a typed error.
//   * lines outside a section (summary tables, prose) are ignored.
//
// On success returns true, assigns `out` and clears `err`. On a missing file
// returns false with `NODATA:register-unreadable:<path>`; on a malformed row
// returns false with `NODATA:malformed-row:<line>:<text>` and leaves `out`
// unchanged.
bool parse_completion_register(const std::string& path, std::vector<PlanGap>* out,
                               std::string* err);

// Rank gaps for the Conductor: TARGET, then NODATA, then PARTIAL, then
// IMPLEMENTED; within a status by plan number ascending; then by touch count
// descending (a proxy for leverage); then by id ascending. `touch_counts` may
// be keyed by target file, `plan:<NN>`, plan number, req id or gap id; the
// first key that matches is used, otherwise the count is 0.
std::vector<PlanGap> rank_gaps(const std::vector<PlanGap>& gaps,
                              const std::map<std::string, uint32_t>& touch_counts);

// A concrete, tooled goal derived from a PlanGap.
struct GoalCandidate {
    std::string goal_id;
    std::string statement;
    std::string master_plane;
    std::string owning_plan;
    std::string target_file;
    std::string target_symbol;
    std::string compile_cmd;
    std::string test_cmd;
    std::string bench_cmd;
    std::string source_gap;
    // True when target_file does not exist yet: the downstream pipeline must
    // seed it (CycleRequest::create_target) instead of refusing an empty
    // target. It is in-memory metadata; the goals.tsv wire format stays at its
    // documented nine columns, so a TSV round-trip loses it (the missing file
    // is still visible in the NODATA reason carried by every command).
    bool create_target = false;
};

// True for a path that is transient scratch, never a goal target: any path
// under a `.cyber` (harness state) or `.git` directory, or inside a mutation
// work directory (`mut_work`, `mutation_work`, `p4_scratch`, `decomp_scratch`,
// `rollback`). Mining a goal for one of these would chase files the harness
// rewrites underneath itself.
bool is_transient_scratch_path(const std::string& path);

// Turn up to `max_n` gaps (input order preserved) into goal candidates.
//
// The repository root is `$CYBER_HARNESS_ROOT` when set, otherwise the nearest
// ancestor of the current directory containing `CMakeLists.txt` and
// `include/cyber`. A gap is tooled only when its target file is a regular file
// under that root; otherwise every command is the same typed NODATA reason
// (`no-target`, `target-missing:<path>`, `target-not-file`,
// `target-outside-root`). Tooling:
//   * compile: `g++ <project flags> -fsyntax-only <file>` (headers get
//     `-x c++-header`; non-C++ files get `NODATA:not-cpp`);
//   * test: nearest registered `TEST_BINS` entry from the Makefile (token
//     overlap, then longest common prefix, then shortest name, then name);
//   * bench: `NODATA:no-registered-bench` unless the Makefile registers a
//     `BENCH_SYMS` entry matching the gap's target symbol.
// `master_plane` is `NODATA:plane-unmapped` (the register does not carry a
// plane) and an absent symbol is `NODATA:no-symbol`; neither is guessed.
std::vector<GoalCandidate> to_goal_candidates(const std::vector<PlanGap>& gaps,
                                              std::size_t max_n);

// Serialize in the exact .cyber/goals.tsv column order:
//   goal_id, master_plane, owning_plan, target_file, target_symbol, statement,
//   compile_cmd, test_cmd, bench_cmd
// Always nine tab-separated columns per line; tabs/newlines inside a field are
// replaced with spaces. One trailing newline per row.
std::string to_tsv(const std::vector<GoalCandidate>& candidates);

// Drop candidates whose goal_id or target signature (target_file + target
// symbol, with NODATA symbols normalized to empty) already appears in
// `existing_tsv_path` or earlier in the input. Keeps the first occurrence.
// A non-existent TSV path is treated as empty; an unreadable existing file is
// `NODATA:goals-tsv-unreadable:<path>` and returns false.
bool dedupe_goal_candidates(const std::vector<GoalCandidate>& in,
                            const std::string& existing_tsv_path,
                            std::vector<GoalCandidate>* out, std::string* err = nullptr);

/* ============================================================================
 * 5. Deterministic gap extraction and accounting
 * ========================================================================== */

// A gap as extracted from a plan set. `kind` is the gap class (a register
// status, a work class, ...); `plan` is the owning plan; `id` is stable.
struct ExtractedGap {
    std::string id;
    std::string plan;
    std::string kind;
};

// The complete, ordered gap set. `gaps` is sorted by (plan number, plan, id,
// kind), so equal input yields identical output regardless of input order.
// `by_kind` counts every gap and `total` equals gaps.size(), so
// total == sum of by_kind by construction: no gap is ever dropped.
struct PlanGaps {
    std::vector<ExtractedGap> gaps;
    std::map<std::string, std::size_t> by_kind;
    std::size_t total = 0;
    // Gaps whose input kind was not in `known_kinds`. Their kind is rewritten
    // to NODATA:unknown-gap-kind:<kind> (and counted under that key); it is
    // never guessed and never removed.
    std::size_t nodata = 0;
};

// Deterministic gap extraction. `known_kinds` is the closed kind vocabulary
// for this plan set; its order does not matter.
PlanGaps extract_gaps(const std::vector<ExtractedGap>& input,
                      const std::vector<std::string>& known_kinds);

} // namespace cyber::gaps
