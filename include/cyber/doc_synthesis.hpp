#pragma once

/*
 * W11 - pluggable primary-vault grounded document synthesis (TOL-10 domain
 * pack `doc_synthesis`).
 *
 * Four deterministic stages, none of which trusts the prose it is given:
 *   DOC0  PrimaryVault          SHA-256-indexed SQLite+FTS5 corpus of
 *                               authoritative primary sources, sealed
 *                               read-only (SQLite shared read lock) before
 *                               any claim is judged.
 *   DOC1  build_claim_graph     typed Evidence->Prose DAG.  A claim without a
 *                               resolvable primary anchor is refused with
 *                               CW_DOC_UNANCHORED_CLAIM.
 *   DOC3  judge_document        independent verbatim citation judge: every
 *                               quoted span must occur byte-for-byte (after
 *                               whitespace folding) inside a row the claim
 *                               anchors; placeholders and bare reference
 *                               dumps are rejected.  calibrate_judge plants
 *                               3 known defects and requires 3/3 catches.
 *   DOC4  emit_docx             pure C++23 OOXML WordprocessingML writer: a
 *                               ZIP archive deflated through zlib, plus a
 *                               companion receipt binding the .docx SHA-256
 *                               to every cited primary-source SHA-256.
 *
 * Every failure is a typed code (`RED:...` / `NODATA:...` /
 * `CW_DOC_...`), never a silent pass.
 */

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::doc {

/* Typed refusal / verdict codes. */
inline constexpr const char* kUnanchoredClaim     = "CW_DOC_UNANCHORED_CLAIM";
inline constexpr const char* kCitationMismatch    = "RED:citation-mismatch";
inline constexpr const char* kBareReferenceDump   = "RED:bare-reference-dump";
inline constexpr const char* kPlaceholderStub     = "RED:placeholder-stub";
inline constexpr const char* kCrossChapterInconsistent =
    "RED:cross-chapter-inconsistent";
inline constexpr const char* kDuplicateLocus      = "CW_DOC_DUPLICATE_LOCUS";
inline constexpr const char* kProseProviderUnavailable =
    "NODATA:prose-provider-unavailable";
inline constexpr const char* kPass                 = "ENFORCED:doc-synthesis";

/* ------------------------------------------------------------- DOC0 ---- */

struct Citation {
    std::string corpus_id;
    std::string locus_key;
};

struct VaultRow {
    std::string corpus_id;
    std::string locus_key;
    std::string verbatim_text;
    std::string sha256;
};

/*
 * SQLite primary vault.  One row per (corpus_id, locus_key) holding the exact
 * verbatim text and its SHA-256.  `lock()` commits the ingest, flips the
 * connection to `query_only`, opens a read transaction (a real SQLite SHARED
 * lock) and freezes the snapshot: ingest afterwards is refused.
 */
class PrimaryVault {
public:
    PrimaryVault();
    ~PrimaryVault();
    PrimaryVault(const PrimaryVault&) = delete;
    PrimaryVault& operator=(const PrimaryVault&) = delete;

    /* Opens (creating schema when absent) an explicit DB path.  The standard
     * location is `<project_root>/.cyber/primary_vault.db`. */
    bool open(const std::string& db_path, std::string* err);
    bool open_for_project(const std::string& project_root, std::string* err);

    /* Insert or replace one authoritative locus.  Refused after lock(). */
    bool ingest(const std::string& corpus_id, const std::string& locus_key,
                const std::string& verbatim_text, std::string* err);

    /* Seal the vault read-only and hold the SQLite read lock. */
    bool lock(std::string* err);

    bool is_locked() const noexcept;
    bool is_open() const noexcept;

    /* Exact (corpus_id, locus_key) lookup. */
    bool lookup(const Citation& citation, VaultRow* out, std::string* err) const;

    /* FTS5 full-text search over the locked snapshot. */
    bool search(const std::string& query, std::vector<VaultRow>* out, std::string* err) const;

    /* Row count of the locked snapshot.  Returns false with a typed reason
     * instead of a placeholder zero. */
    bool row_count(uint64_t* out, std::string* err) const;

    std::string path() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/* ------------------------------------------------------------- DOC1 ---- */

struct ClaimNode {
    std::string          id;
    std::string          section;   /* argument section / chapter */
    std::string          text;      /* flowing prose with quoted citations */
    std::vector<Citation> anchors;  /* primary-source anchors (>= 1 required) */
    /* The manifest asked a prose-synthesis provider to write this claim's
     * text.  No provider is wired, so synthesis refuses typed instead of
     * letting the tool invent prose. */
    bool                 prose_requested = false;
};

struct ClaimGraph {
    std::string            title;
    std::vector<ClaimNode> claims;

    std::vector<std::string> sections() const;
};

/* Rejects duplicate/empty ids, empty text, and any claim whose anchor list is
 * empty or unresolvable in the vault (CW_DOC_UNANCHORED_CLAIM). */
bool build_claim_graph(const ClaimGraph& outline, const PrimaryVault& vault,
                       ClaimGraph* out, std::string* err);

/* ------------------------------------------------------------- DOC3 ---- */

enum class JudgeStatus { Pass, Fail, NoData };

struct JudgeFinding {
    std::string claim_id;
    std::string code;
    std::string detail;
};

struct JudgeReport {
    JudgeStatus               status = JudgeStatus::NoData;
    std::string               code;   /* kPass | first finding code | NODATA:... */
    uint64_t                  claims_checked = 0;
    uint64_t                  quotes_checked = 0;
    uint64_t                  anchors_checked = 0;
    std::vector<JudgeFinding> findings;
    double                    verifier_power = 0.0; /* U02 calibration score */
    std::string               sha256;  /* digest of the canonical report */
};

/* Deterministic verbatim citation judge (producer != judge: it only sees the
 * prose and the locked vault, never the synthesis state). */
JudgeReport judge_document(const ClaimGraph& graph, const PrimaryVault& vault);

/* U02: plant exactly three defects (one altered verse word, one nonexistent
 * statute anchor, one bare-number list) and score how many the judge caught.
 * `verifier_power` = caught / 3; the pack refuses to certify below 0.67. */
JudgeReport calibrate_judge(const ClaimGraph& graph, const PrimaryVault& vault);

/* ------------------------------------------------------------- DOC4 ---- */

struct DocxReceipt {
    std::string docx_path;
    std::string docx_sha256;
    /* (corpus_id:locus_key, primary-source SHA-256) for every cited row. */
    std::vector<std::pair<std::string, std::string>> cited_sources;
    std::string receipt_path;   /* <docx_path>.receipt.v3.json */
    std::string receipt_sha256;
};

/* Emits a valid OOXML .docx (ZIP via zlib) plus the receipt.  Refuses when the
 * judge did not pass: no document without a receipt. */
bool emit_docx(const ClaimGraph& graph, const PrimaryVault& vault,
               const JudgeReport& report, const std::string& out_path,
               DocxReceipt* receipt, std::string* err);

/* Re-verifies an emitted document against its receipt: the .docx bytes on disk
 * must still hash to `receipt.docx_sha256`, the receipt JSON must still hash to
 * `receipt.receipt_sha256`, and every cited locus must still resolve in the
 * locked vault to the recorded primary-source SHA-256.  A single flipped byte
 * is RED:docx-receipt-mismatch, never a silent pass. */
bool verify_docx_receipt(const DocxReceipt& receipt, const PrimaryVault& vault,
                         std::string* err);

/* ------------------------------------------------- TOL-10 pack shape --- */

/* The `doc_synthesis` domain pack.  When the generic IProjectDomainPack
 * interface lands (Plan 30 §12.3) this class satisfies it: `pack_id`,
 * `calibrate`, `verify` carry the same roles for this domain. */
class DocSynthesisPack {
public:
    std::string_view pack_id() const noexcept { return "doc_synthesis"; }
    JudgeReport calibrate(const ClaimGraph& graph, const PrimaryVault& vault) const;
    JudgeReport verify(const ClaimGraph& graph, const PrimaryVault& vault) const;
};

/* ------------------------------------------------------------ manifest -- */

struct DocManifest {
    std::string            title;
    std::string            output_path = "document.docx";
    std::string            vault_path  = ".cyber/primary_vault.db";
    std::vector<VaultRow>  sources;
    ClaimGraph             outline;
};

/* Minimal TOML reader for `cyber synth-doc --manifest <toml>`:
 *
 *   [document]
 *   title = "..."
 *   output = "out.docx"
 *   vault = ".cyber/primary_vault.db"
 *
 *   [[sources]]
 *   corpus_id = "kjv"
 *   locus_key = "John 3:16"
 *   text = "For God so loved ..."     # or: path = "sources/john.txt"
 *
 *   [[claims]]
 *   id = "c1"
 *   section = "The Gift"
 *   text = "The text says \"For God so loved the world\" (John 3:16)."
 *   anchors = ["kjv:John 3:16"]
 */
bool load_doc_manifest(const std::string& path, DocManifest* out, std::string* err);

/* Shape validation of a loaded manifest before anything touches the vault:
 * a title, at least one primary source and one claim, non-empty source text,
 * one row per (corpus_id, locus_key) (a duplicate would silently overwrite),
 * claim ids/text/anchors, and contiguous sections.  A claim that asks a model
 * to write its prose is NODATA:prose-provider-unavailable, never fabricated
 * text.  Returns the first typed failure. */
bool validate_doc_manifest(const DocManifest& manifest, std::string* err);

/* ---------------------------------------------------- orchestration ----- */

struct SynthesisResult {
    JudgeReport judge;
    DocxReceipt receipt;
};

/* DOC0 -> DOC1 -> DOC3 -> DOC4 over one manifest.  Stops at the first typed
 * failure and never emits a .docx the judge refused. */
bool synthesize_document(const DocManifest& manifest, SynthesisResult* out,
                         std::string* err);

} // namespace cyber::doc
