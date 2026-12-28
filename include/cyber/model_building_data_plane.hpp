#pragma once

/*
 * Plan 26 §4.1-§4.4 / REQ-A26-07, REQ-A26-08, REQ-A26-10, KG-A26-4, KG-A26-5
 * model-building data plane.
 *
 * The lab may build the capability to build models. This module is the
 * rights-gated data plane in front of a trainer: it assembles a dataset from
 * recorded sources, refuses anything whose rights or provenance are not
 * recorded, assigns deterministic train/holdout splits, audits contamination
 * and leakage, validates a tokenizer and a training config, and seals a
 * SHA-bound manifest. It trains nothing and claims no model.
 *
 * Rights are default-deny (Plan 26 §4.1, master §7.6)
 * ---------------------------------------------------
 * Every item carries an explicit RightsEvidence. An absent sidecar, an
 * unknown class, AGPL/GPL copyleft, a proprietary licence or a missing licence
 * is a typed refusal, never permission:
 *
 *   class                 Train                    Export
 *   --------------------- ------------------------ --------------------------
 *   OperatorOwned         ADMIT:operator-owned     ADMIT:operator-owned
 *   OwnerAuthorized       ADMIT (grant recorded   ADMIT only with grant_id
 *                         or NODATA note)          else NODATA:grant-missing
 *   Permissive            ADMIT with attribution   ADMIT with attribution
 *   PublicDomain          ADMIT                    ADMIT
 *   CopyleftGpl           NODATA:rights-copyleft   NODATA:rights-copyleft
 *   Proprietary           NODATA:rights-proprietary
 *   NoLicense             NODATA:no-rights-basis
 *   UnknownQuarantine     NODATA:rights-unknown-quarantine
 *
 * A source that *claims* export eligibility while its rights class does not
 * support it is a cut-wire violation: `RED:rights-unearned`, never a silent
 * drop (CW_A26_RIGHTS_PERMISSIVE / CW_M_RIGHTS_OR_EGRESS_LEAK). Copyleft and
 * proprietary refusals are also RED when the item claims export eligibility.
 *
 * Provenance is not optional
 * --------------------------
 * A dataset row needs source_repo_uid, source_commit, a 64-hex source_sha256
 * that matches the item text, a non-empty item_id and a coherent bi-temporal
 * validity window. Missing facts are `NODATA:<reason>`; a digest that does not
 * match the bytes is `RED:source-sha-mismatch`. Deletion tombstones are
 * honoured and are never re-admitted.
 *
 * Determinism
 * -----------
 * Items are processed in (item_id, source_sha256) order, the split is a pure
 * function of source_commit, duplicates are dropped by first occurrence in
 * that order, and the manifest lists entries sorted by (split, item_id).
 * Identical input sets in any order produce byte-identical manifests.
 *
 * Leakage guards (Plan 26 §4.4)
 * -----------------------------
 * A holdout item carries an inserted canary token. Assembly is refused
 * (`RED:holdout-canary-leak`) when a train item already contains a holdout
 * canary, and refused (`RED:holdout-ngram-overlap`) when any leakage_ngram
 * token window is shared between train and holdout. The manifest is then
 * empty: a RED dataset is never handed to a trainer.
 *
 * The tokenizer is owned and versioned
 * ------------------------------------
 * A missing tokenizer identity is `NODATA:no-tokenizer`; a malformed digest is
 * `RED:tokenizer-sha-invalid`. No borrowed silent default exists.
 *
 * This is a data plane, not a model claim (Plan 26 §4.6): a passing manifest
 * says the bytes are admissible and the split is clean; it says nothing about
 * model quality. No frontier model has been trained.
 */

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::build {

inline constexpr uint32_t kModelBuildingSchemaVersion = 1;

/* Per-item text bound: a data-plane row larger than this is refused as
 * `RED:item-too-large` instead of being copied into a manifest. */
inline constexpr std::size_t kMaxDataItemBytes = 16u * 1024u * 1024u;

/* Bounds for the leakage n-gram window. */
inline constexpr uint32_t kMinLeakageNgram = 8;
inline constexpr uint32_t kMaxLeakageNgram = 64;

/* True for exactly 64 hex characters (lower or upper). */
bool is_sha256_hex(std::string_view hex) noexcept;

/* ============================================================================
 * 1. Rights vocabulary and admission
 * ========================================================================== */

enum class SourceRights : uint8_t {
    OperatorOwned = 0,
    OwnerAuthorized = 1,
    Permissive = 2,
    PublicDomain = 3,
    CopyleftGpl = 4,
    Proprietary = 5,
    NoLicense = 6,
    UnknownQuarantine = 7,
};

const char* source_rights_name(SourceRights rights) noexcept;

/* Stable names: "OperatorOwned", "OwnerAuthorized", "Permissive",
 * "PublicDomain", "CopyleftGpl", "Proprietary", "NoLicense",
 * "UnknownQuarantine". Unknown text parses to false. */
bool parse_source_rights(std::string_view name, SourceRights& out) noexcept;

/* Rights that may enter a local training set: OperatorOwned, OwnerAuthorized,
 * Permissive, PublicDomain. Copyleft, proprietary, unlicensed and unknown
 * material never can. */
bool rights_trainable(SourceRights rights) noexcept;

/* A purpose shaped admission. Export is never looser than Train. */
enum class RightsPurpose : uint8_t { Train = 0, Export = 1 };
const char* rights_purpose_name(RightsPurpose purpose) noexcept;

struct RightsEvidence {
    SourceRights rights = SourceRights::UnknownQuarantine;
    /* SPDX id or a short measured label ("MIT", "AGPL-3.0-only",
     * "proprietary", "none"). Required for Permissive attribution. */
    std::string licence;
    /* Signed owner grant / transfer-ledger row id. Required for an export of
     * owner-authorized material. */
    std::string grant_id;
    /* SHA-256 of the rights sidecar that was measured, when one exists. */
    std::string rights_sha256;
    /* The producer's own claim. Re-derived by admit_rights(), never trusted. */
    bool export_eligible_claim = false;
};

struct RightsAdmission {
    bool admitted = false;
    /* "ADMIT:<name>" | "NODATA:<reason>" | "RED:<reason>" */
    std::string state;
    /* True only when the admission is valid for Export. */
    bool exportable = false;
};

/* The one rights gate. Total and deterministic over (RightsEvidence,
 * RightsPurpose); see the matrix in the header comment. */
RightsAdmission admit_rights(const RightsEvidence& evidence, RightsPurpose purpose);

/* Strict distillation gate used by cyber::distill::is_exportable_rights():
 * exactly "OwnerAuthorized" or "Permissive" (the tuple vocabulary), nothing
 * else - not even an operator-owned claim. Kept narrow on purpose so the
 * existing distillation boundary never widens. */
bool rights_admits_distillation(std::string_view rights_class) noexcept;

/* Neutral attribution label for a rights class: "RIGHTS:<name>". */
const char* rights_attribution(SourceRights rights) noexcept;

/* ============================================================================
 * 2. Dataset assembly
 * ========================================================================== */

/* One recorded source row, the Plan 26 §4.1 tuple. */
struct DataSource {
    std::string source_repo_uid;
    std::string source_commit;
    std::string source_path;
    /* Content digest of `DataItem::text` (64-hex, required). */
    std::string source_sha256;
    RightsEvidence rights;
    /* "" or "none" is clean. Any other tag ("canary", "holdout", "web") marks
     * material that must not enter a train split. */
    std::string contamination_tag;
    /* Bi-temporal validity window; valid_to_ns == 0 is open-ended. */
    uint64_t valid_from_ns = 0;
    uint64_t valid_to_ns = 0;
    /* Deletion tombstone: honoured, never re-admitted. */
    bool deleted = false;
};

struct DataItem {
    std::string item_id;
    DataSource source;
    std::string text;
};

struct DatasetConfig {
    std::string dataset_id;
    /* Owned, versioned tokenizer identity. */
    std::string tokenizer_id;
    std::string tokenizer_sha256;
    /* Holdout iff (source commit as integer) % holdout_modulus ==
     * holdout_residue. holdout_modulus must be >= 2. */
    uint32_t holdout_modulus = 5;
    uint32_t holdout_residue = 0;
    /* 0 means unbounded. Bounds apply to admitted entries only. */
    uint64_t max_items = 0;
    uint64_t max_bytes = 0;
    /* Token window used by the train/holdout overlap audit. */
    uint32_t leakage_ngram = 32;
    /* Insert a deterministic canary into every holdout item before the audit. */
    bool insert_canary = true;
    /* When non-zero, an item whose validity window ended before this instant
     * is refused `NODATA:rights-expired`. */
    uint64_t now_ns = 0;
};

struct DatasetCounts {
    uint64_t input_items = 0;
    uint64_t admitted_train = 0;
    uint64_t admitted_holdout = 0;
    uint64_t duplicates = 0;
    uint64_t tombstones = 0;
    uint64_t rejected_rights = 0;
    uint64_t rejected_provenance = 0;
    uint64_t rejected_secret = 0;
    uint64_t rejected_contamination = 0;
    uint64_t rejected_bounds = 0;
    uint64_t rejected_too_large = 0;
    uint64_t rejected_expired = 0;
    uint64_t red_unearned_rights = 0;
    uint64_t red_sha_mismatch = 0;
};

/* One admitted entry. `text` is deliberately not retained: the manifest
 * records identity, rights and a digest, never a copy of the training bytes. */
struct DatasetEntry {
    std::string item_id;
    std::string split; /* "train" | "holdout" */
    std::string source_repo_uid;
    std::string source_commit;
    std::string source_path;
    std::string source_sha256;
    std::string rights_class;
    std::string licence;
    std::string contamination_tag;
    uint64_t tokens = 0;
};

struct DatasetManifest {
    /* "PASS:dataset-assembled" | "RED:<reason>" | "NODATA:<reason>" */
    std::string state = "NODATA:not-run";
    std::string dataset_id;
    std::string tokenizer_id;
    std::string tokenizer_sha256;
    uint32_t holdout_modulus = 0;
    uint32_t holdout_residue = 0;
    DatasetCounts counts;
    /* Empty unless state is PASS. */
    std::vector<DatasetEntry> entries;
    /* Canonical JSON with manifest_sha256 as its last field. */
    std::string manifest_json;
    std::string manifest_sha256;

    bool ok() const noexcept { return state.rfind("PASS:", 0) == 0; }
};

/* Assemble the dataset. A refused dataset still returns a sealed manifest
 * (state + counts + digest) so the refusal is receipted, but entries is empty
 * and no bytes are retained. */
DatasetManifest assemble_dataset(std::span<const DataItem> items,
                                 const DatasetConfig& config);

/* Re-derive manifest_sha256 from manifest_json. False for a truncated,
 * reordered or edited document. */
bool verify_dataset_manifest(std::string_view manifest_json);

/* Deterministic split assignment for one source commit. A non-hex key is
 * hashed first. Empty input is Train (it is refused before the split). */
std::string dataset_split_for_commit(std::string_view commit,
                                    uint32_t modulus = 5,
                                    uint32_t residue = 0);

/* Deterministic holdout canary for one item: "CANARY-<16 hex>". It is a
 * marker for the leakage audit, never secret material. */
std::string holdout_canary(std::string_view dataset_id, std::string_view item_id);

/* ------------------------------------------------------------------ helpers
 * Token counting for the manifest uses the owned fallback tokenizer
 * (cyber::control::Tokenizer) when a vocabulary is unavailable; the count is a
 * MODEL estimate and is labelled as such by the tokenizer itself. This module
 * imports no vocabulary: tokenizer identity is validated, not substituted. */
uint64_t count_item_tokens(std::string_view text);

/* ============================================================================
 * 3. Training config validation (Plan 26 §4.2, §4.4)
 * ========================================================================== */

struct TrainingConfig {
    std::string run_id;
    /* SHA-256 of the frozen base checkpoint. */
    std::string base_model_sha256;
    std::string tokenizer_id;
    std::string tokenizer_sha256;
    uint32_t max_seq_len = 0;
    uint32_t batch_size = 0;
    uint32_t epochs = 0;
    uint32_t lora_rank = 0;
    double learning_rate = 0.0;
    uint64_t seed = 0;
    /* Pre-registered evaluation contract. */
    std::string matched_control;
    std::string prereg_sha256;
    double sesoi = 0.0;
    double mde = 0.0;
    double power = 0.0;
    uint64_t eval_n = 0;
};

struct TrainingConfigVerdict {
    bool ok = false;
    /* "PASS:training-config-valid" | "RED:<reason>" | "NODATA:<reason>" */
    std::string state = "NODATA:not-run";
    /* Every typed finding, sorted, so one run reports all problems. */
    std::vector<std::string> findings;
    /* SHA-256 over the canonical config tuple. */
    std::string config_sha256;
};

/* Validates the config against an assembled dataset manifest. A RED finding
 * dominates NODATA; both dominate PASS. Promotion needs a matched control,
 * a preregistration, a positive SESOI/MDE, power >= 0.80 and n > 0 - a
 * training loss is never a promotion criterion. */
TrainingConfigVerdict validate_training_config(const TrainingConfig& config,
                                              const DatasetManifest& dataset);

/* ============================================================================
 * 4. Distillation data flow for workspace projects (Plan 26 §4.1)
 * ========================================================================== */

/* One project as the workspace registry measured it. `transfer_ledger_entry`
 * is a signed Plan 20 row reference; `clean_room_ir_sha256` binds a behavioral
 * Spec IR (never source text). */
struct WorkspaceProject {
    std::string repo_uid;
    SourceRights rights = SourceRights::UnknownQuarantine;
    std::string licence;
    bool transfer_ledger_entry = false;
    std::string clean_room_ir_sha256;
};

struct DistillFlowRow {
    std::string repo_uid;
    /* "admit-operator-owned" | "admit-owner-authorized" |
     * "admit-permissive" | "admit-public-domain" | "admit-clean-room" |
     * "deny-proprietary" | "deny-copyleft" | "deny-quarantine" |
     * "nodata-no-ledger" | "nodata-clean-room-ir-missing" */
    std::string disposition;
    /* Typed reason: "OK:<...>" | "NODATA:<...>" | "RED:<...>" */
    std::string reason;
    /* True only when raw project content may be copied into a dataset. */
    bool content_may_be_copied = false;
    /* True when only a clean-room behavioral IR may flow. */
    bool clean_room_only = false;
};

struct DistillFlow {
    std::vector<DistillFlowRow> rows; /* sorted by repo_uid */
    std::string state = "NODATA:not-run"; /* "PASS:flow-planned" otherwise */
    std::string to_json() const;
};

/* Classify every project. Proprietary and copyleft material is always
 * excluded. An unknown-rights project flows only as a clean-room IR backed by
 * a transfer-ledger entry; otherwise it is refused with a typed NODATA. No
 * project is ever promoted by a commit message, a path or a caller flag. */
DistillFlow plan_distillation_data_flow(std::span<const WorkspaceProject> projects);

/* ============================================================================
 * 5. Active-curation catalog seam (P2-AL2, opt-in, default OFF)
 * ========================================================================== */

/* The seam is deliberately inert unless a caller explicitly enables it.
 * Default (enabled=false) is an IDENTITY pass-through: no rows are applied,
 * the receipt state is `NODATA:curation-seam-disabled`, and the catalog digest
 * is a fixed identity digest independent of config/rows. Enabling it asks for
 * a validated, budget-bounded selected-item catalog bound to an external
 * curation-plan SHA-256. Every refusal is fail-closed (empty rows). */
struct CurationSeamConfig {
    bool enabled = false;
    std::string policy;
    std::string plan_sha256;
    int max_queries = 0;
    double max_tokens = 0.0;
};

struct CurationCatalogRow {
    std::string item_id;
    std::string source_sha256; /* 64-hex */
    int round = 0;
    std::string reason;
    double token_cost = 0.0;
};

struct CurationCatalog {
    /* "PASS:curation-catalog" | "NODATA:curation-seam-disabled" |
     * "NODATA:empty-selection" | "RED:missing-policy" |
     * "RED:invalid-plan-sha256" | "RED:invalid-row" | "RED:invalid-sha256" |
     * "RED:duplicate-item" | "RED:budget-exceeded" */
    std::string state = "NODATA:not-run";
    bool applied = false;
    bool identity = false;
    std::string policy;
    std::string plan_sha256;
    int max_queries = 0;
    double max_tokens = 0.0;
    int label_queries = 0;
    double total_tokens = 0.0;
    std::vector<CurationCatalogRow> rows;
    std::string catalog_sha256;
    std::string to_json() const;
    bool ok() const noexcept {
        return applied && !identity && state.rfind("PASS:", 0) == 0;
    }
};

/* Deterministic catalog receipt. Disabled -> fixed identity receipt; enabled
 * -> validates and seals rows or returns a typed refusal with empty rows. */
CurationCatalog apply_curation_seam(const CurationSeamConfig& config,
                                    std::span<const CurationCatalogRow> rows);

/* Re-derive catalog_sha256 from the canonical catalog JSON body. */
bool verify_curation_catalog(std::string_view catalog_json);

/* Item selection adapter over a catalog. Identity/disabled returns every item
 * unchanged with state `NODATA:curation-disabled-identity`. Only an applied
 * PASS catalog selects items (matched by item_id and SHA-256 of item.text);
 * any refusal or unmatched/ambiguous row returns no items. */
struct CurationSelection {
    std::string state;
    std::vector<std::size_t> indices;
    std::string catalog_sha256;
};

CurationSelection select_curation_items(std::span<const DataItem> items,
                                        const CurationCatalog& catalog);

/* One-line receipt for logs and self-check output. */
std::string render_model_building_receipt(const DatasetManifest& dataset,
                                         const TrainingConfigVerdict& config);

} // namespace cyber::build
