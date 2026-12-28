#pragma once

// Capability adoption from the recon corpus.
//
// The harness must recognise the capabilities it needs from all workspace
// projects and build past the operator's expectations. This module scans the
// recon dossiers under plans/recon/, extracts transfer candidates, cross-
// references them with what the tree actually implements, ranks the result and
// serialises it as .cyber/goals.tsv-shaped rows so the goal store can be seeded.
//
// Honesty rules:
//   - nothing is invented: every candidate comes from a literal id row or
//     heading of a recon document;
//   - a candidate whose target component cannot be resolved to a real file is
//     `NODATA:component-unresolved`, never a guessed path;
//   - a candidate without an acceptance test is `NODATA:no-acceptance-test`;
//   - the parser is a documented dependency-free line scanner (no regex);
//   - a malformed candidate row is a typed error and leaves the output
//     untouched; a document with no candidates is an empty result plus the
//     reason `NODATA:no-candidates`;
//   - ranking is a total order (score, id, source recon) and dedupe merges by
//     normalized mechanism, so two runs over the same input are byte-identical.

#include <cstddef>
#include <string>
#include <vector>

namespace cyber::adopt {

// One transfer candidate lifted from a recon document.
//
// `target_component` is the "existing cyber component to refactor" text the
// recon names (paths, headers, symbols). `maturity`, `rights` and `effort` are
// the recon's own labels when present (`Established`/`Bet`, `S`/`M`/`L`, rights
// text), otherwise empty.
//
// `status` is the cross-reference verdict filled by resolve_and_classify:
//   already-implemented | partial | missing
//   NODATA:component-unresolved | NODATA:no-acceptance-test
struct TransferCandidate {
    std::string id;
    std::string source_recon;
    std::string source_repo;
    std::string mechanism;
    std::string target_component;
    std::string acceptance_test;
    std::string maturity;
    std::string rights;
    std::string effort;
    // Cross-reference verdict (see above). Empty until classified.
    std::string status;
};

// Scan one recon document at `path` into `out`.
//
// Accepted candidate-header shapes (documented, no regex):
//   * heading:  `### NH-03 ...`, `### A11 ...`, `### S06 ...`, `### D-04 ...`,
//               `#### N01 ...` - 2 to 4 leading `#`, then an id token that
//               starts with an uppercase letter, contains at least one digit,
//               and is made of letters, digits and `-` (e.g. `T07`, `NH-03`,
//               `R34-01`);
//   * table row: `| T07 | ... |` (id in the first cell) and
//               `| 1 | **S16** | ... |` (numeric rank cell, bold id in the
//               second cell); a table row counts only when it carries
//               mechanism signal (a path token, a backticked identifier, or an
//               acceptance keyword in its last cell), so metric/legend
//               matrices are not misread as candidates;
//   * bold entry: `**S21 · ...**`.
// A token that looks like an id prefix but is malformed (`NH-`, `A-`) is a
// typed error: `NODATA:malformed-candidate:<line>:<text>`.
//
// Fields inside a candidate block are read from labelled lines: bold labels
// (`- **Source:** ...`, `**Existing component:** ...`), two-column table cells
// (`| Extends | ... |`) and plain `Effort:`/`Kind:` fragments. Recognised
// labels: Source/Sources/Locus, Existing component/Extends/Upgrades,
// Falsifiable adoption test/Adoption test/Falsifiable test/Falsifiable metric,
// Kind/Maturity, Rights, Effort.
//
// Returns false on an unreadable file or a malformed candidate (out unchanged,
// err set). Returns true with err cleared on success, or with
// `NODATA:no-candidates` when the document parsed but contained no candidate.
bool parse_recon_doc(const std::string& path, std::vector<TransferCandidate>* out,
                     std::string* err);

// Cross-reference candidates with the tree under `repo_root`.
//
// For each candidate the target component is resolved to a real file: explicit
// path tokens (`include/...`, `src/...`) are checked first, then identifier
// tokens are looked up in the headers. The resolved file is then probed for the
// mechanism's distinctive words; coverage >= 70 % is `already-implemented`,
// any coverage is `partial`, none is `missing`. An acceptance test is required
// before any implementation verdict. `repo_root` must contain include/cyber.
void resolve_and_classify(const std::string& repo_root,
                          std::vector<TransferCandidate>* candidates);

// Deduplicate by normalized mechanism, then rank.
//
// Dedupe keeps the lexicographically first id and merges the duplicate's
// recon/repo lists (comma separated, sorted, unique) and any missing field.
//
// Rank score = value * 1000 + breadth * 10 + feasibility, where
//   value       correctness/security/verification 4 > performance 3 >
//               memory/disk 2 > UX 1 (unknown 2); a documented keyword table
//               decides the class from the mechanism text;
//   breadth     distinct recon ids + distinct repos that mention the concept;
//   feasibility resolved target 2, effort S 3 / M 2 / L 1 / unknown 1.
// Ties break by id then source recon. Deterministic.
void rank_candidates(std::vector<TransferCandidate>* candidates);

// Normalized mechanism key used for dedupe (lowercase alphanumeric words,
// stop words removed, single spaces). Exposed for tests.
std::string normalize_mechanism(const std::string& mechanism);

// Serialize up to `max_n` candidates in the exact .cyber/goals.tsv column order:
//   goal_id, plane, plan, target_file, target_symbol, statement,
//   compile_cmd, test_cmd, bench_cmd
// Always nine tab-separated columns per line; tabs/newlines inside a field are
// replaced with spaces; one trailing newline per row.
//
// plane/plan come from a documented map of the resolved target's owning
// directory (NODATA:plane-unmapped when unknown); compile is the standard
// `-fsyntax-only` command; test is the nearest registered Makefile TEST_BINS
// entry (NODATA:no-test-binary when none); bench is only emitted for a symbol
// registered in BENCH_SYMS (NODATA:no-registered-bench otherwise).
std::string to_tsv(const std::vector<TransferCandidate>& candidates, std::size_t max_n);

// ---- Adoption gate ---------------------------------------------------------
//
// A capability may only be adopted with a persisted receipt that binds the
// adoption to the exact binary that was measured. The receipt is 64-hex and
// names the capability, the binary SHA-256 and the receipt SHA-256 (the digest
// of the evidence the adoption rests on).

struct AdoptionReceipt {
    std::string capability_id;
    std::string binary_sha;  // 64 lowercase hex
    std::string receipt_sha; // 64 lowercase hex
};

struct AdoptionVerdict {
    bool        accepted = false;
    std::string reason; // "ACCEPTED" or a typed NODATA:/RED: reason
};

// Reads `<receipt_dir>/<sanitized capability_id>.receipt` and decides whether
// `capability_id` may be adopted into the binary whose SHA-256 is `binary_sha`.
//   - no persisted receipt          -> NODATA:receipt-missing
//   - unreadable/malformed file     -> NODATA:receipt-unreadable
//   - receipt not 64-hex           -> RED:receipt-not-hex
//   - receipt names another binary -> RED:receipt-binary-sha-mismatch
//   - receipt names another cap    -> RED:receipt-capability-mismatch
//   - binary_sha itself not 64-hex  -> NODATA:binary-sha-unmeasured
//   - valid                        -> ACCEPTED
AdoptionVerdict check_adoption(const std::string& receipt_dir,
                               const std::string& capability_id,
                               const std::string& binary_sha);

// Writes the receipt atomically-enough for a single writer (truncate + write).
// Persistence does not judge: check_adoption is the only judge.
bool persist_adoption_receipt(const std::string& receipt_dir,
                              const AdoptionReceipt& receipt, std::string* err);
bool load_adoption_receipt(const std::string& receipt_dir,
                           const std::string& capability_id,
                           AdoptionReceipt* out, std::string* err);

} // namespace cyber::adopt
