#pragma once

// Plan 26 §3.1 self-index parity harness (REQ-A26-03,
// CW_A26_SELF_INDEX_SPECIAL_CASE).
//
// The harness registers its own checkout and indexes it with the SAME walker,
// classification, symbol identity and edge lattice as any other repo.  Two
// properties are checked here:
//
//   1. Parity: an incrementally maintained WorkspaceIndexer ledger and a fresh
//      full rebuild over the same tree produce the same canonical hash
//      (WorkspaceIndexer::digest()).
//   2. No self-root special case: the source scan rejects any indexing
//      decision keyed on `root == self` / `is_self` (comments and string
//      literals are ignored so documentation does not trip the wire).
//
// The result carries the rights/privacy provenance of the self-index
// (Plan 26 §3.1: privacy PRIVATE, rights basis owner-authorized, export
// default-deny) and a deterministic JSON report + receipt SHA.  If indexing
// cannot run (missing repo, unwritable scratch, sqlite exception) the result is
// a typed NODATA, never a pass.

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::workspace {

struct SelfIndexSpecialCaseHit {
    std::string file;
    std::size_t line = 0;
    std::string text;
    std::string to_json() const;
};

/* Lexical cut-wire for CW_A26_SELF_INDEX_SPECIAL_CASE.  Scans C/C++ source
 * text line by line after blanking comments and string/char literals.  A
 * comparison/flag involving a root/path/repo and self/harness is a hit. */
std::vector<SelfIndexSpecialCaseHit> scan_self_root_special_cases(
    std::string_view source, std::string_view label = {});

struct SelfIndexProvenance {
    std::string rights_basis = "owner-authorized";
    std::string privacy = "PRIVATE";
    bool is_private = true;
    std::string measured_rights_class; // classify_rights() on the indexed root
    bool export_eligible = false;      // Plan 26 §3.1 / rights default-deny
    std::string state() const;
    std::string to_json() const;
};

struct SelfIndexParityOptions {
    /* When empty, the harness creates its own scratch fixture repo and exercises
     * a real incremental update after modifying/adding files. */
    std::filesystem::path repo_root;
    /* When empty, a unique mkdtemp directory under /tmp/opencode is used. */
    std::filesystem::path scratch_root;
    /* Optional pre-existing warm ledger for repo_root (mutated by the caller). */
    std::filesystem::path incremental_db;
    /* When non-empty, the four indexing sources under this root are scanned for
     * CW_A26_SELF_INDEX_SPECIAL_CASE before indexing. */
    std::filesystem::path source_root;
    std::vector<std::filesystem::path> extra_source_files;
    std::string rights_basis = "owner-authorized";
    std::string privacy = "PRIVATE";
};

struct SelfIndexParityResult {
    bool checked = false;
    bool equal = false;
    bool special_case_found = false;
    bool rejected = false;
    /* "OK:self-index-parity", "RED:CW_A26_SELF_INDEX_SPECIAL_CASE",
     * "RED:CW_A26_SELF_INDEX_PARITY_MISMATCH" or "NODATA:indexing-unavailable:..." */
    std::string state;
    std::string incremental_sha256;
    std::string full_sha256;
    std::string canonical_sha256; // set when equal
    std::string nodata_reason;
    std::size_t incremental_files = 0;
    std::size_t full_files = 0;
    std::size_t incremental_symbols = 0;
    std::size_t full_symbols = 0;
    SelfIndexProvenance provenance;
    std::vector<SelfIndexSpecialCaseHit> special_case_hits;

    /* Deterministic JSON report (includes receipt_sha256).  No scratch/DB
     * paths or timestamps enter the document. */
    std::string to_json() const;
    /* SHA-256 over "self-index-parity-v1\n" + canonical JSON without receipt. */
    std::string receipt_sha256() const;
};

/* Indexes `repo_root` incrementally on `incremental_db` (or a scratch ledger),
 * then builds a fresh full ledger and compares WorkspaceIndexer::digest(). */
SelfIndexParityResult check_self_index_parity(
    const std::filesystem::path& repo_root,
    const std::filesystem::path& scratch_root,
    const std::filesystem::path& incremental_db = {});

/* Complete Plan 26 §3.1 harness (scratch fixture + incremental mutation + full
 * rebuild + source scan + provenance). */
SelfIndexParityResult run_self_index_parity(const SelfIndexParityOptions& options = {});

} // namespace cyber::workspace
