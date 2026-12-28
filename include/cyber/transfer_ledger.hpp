#pragma once

#include "cyber/workspace.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

/*
 * Clean-room transfer ledger (Plan 20 §4, R12).
 *
 * Every cross-repo transfer is one append-only row. A row is the licence
 * notice, the provenance record and the clearance claim for exactly one
 * transfer.
 *
 * Rights are provenance, not a gate. A work present locally under the
 * operator's workspace roots and owned by him is usable for every purpose.
 * The one hard boundary is material whose rights are genuinely unknown and
 * which is not locally owned: it stays quarantined until the operator
 * handles it.
 */

namespace cyber::kg {

enum class LicenseClass {
    OwnerAuthorized,
    Permissive,
    UnknownQuarantine,
    ThirdParty,
};

/*
 * Operator rights policy for provenance use.
 *
 * Same (basis, purpose) shape as workspace::decide_use; the outcome is the
 * operator's decision:
 *   - locally owned (present under the operator's workspace roots): Allow for
 *     every purpose - index, analysis, build, study, transfer, train, pack,
 *     copy, export, publish - with no RequireAuthorization step;
 *   - rights class unknown and not locally owned: Deny for every purpose (the
 *     single quarantine boundary);
 *   - otherwise: the workspace licence policy decides, and this function never
 *     upgrades it to Allow.
 *
 * `reason` on the basis is provenance text; it never changes the decision.
 */
inline workspace::RightsDecision decide_provenance_use(
        const workspace::RightsBasis& basis, workspace::UsePurpose purpose) {
    if (basis.operator_owned) return workspace::RightsDecision::Allow;
    if (basis.cls == workspace::RightsClass::UnknownQuarantine) {
        return workspace::RightsDecision::Deny;
    }
    return workspace::decide_use(basis, purpose);
}

/*
 * Neutral provenance label for a rights basis:
 *   RIGHTS:operator-owned | RIGHTS:owner-authorized | RIGHTS:permissive |
 *   RIGHTS:unknown-quarantine
 * This is attribution, never a gate.
 */
inline const char* rights_provenance_name(const workspace::RightsBasis& basis) {
    if (basis.operator_owned) return "RIGHTS:operator-owned";
    switch (basis.cls) {
        case workspace::RightsClass::OwnerAuthorized: return "RIGHTS:owner-authorized";
        case workspace::RightsClass::Permissive:      return "RIGHTS:permissive";
        case workspace::RightsClass::UnknownQuarantine: break;
    }
    return "RIGHTS:unknown-quarantine";
}

/* The 40-char verbatim-run bar from Plan 08 §5 / R12 §2. */
inline constexpr std::size_t kMaxUnlicensedCopiedRun = 40;

/*
 * Classify licence text. Detection is textual and conservative:
 *   - explicit owner authorization phrasing -> OwnerAuthorized
 *   - MIT / Apache / BSD / ISC terms or SPDX ids -> Permissive
 *   - explicit vendored/third-party notice with no licence terms -> ThirdParty
 *   - empty, all-rights-reserved, package manifests, anything unrecognised
 *     -> UnknownQuarantine (absence of a licence is never permission).
 */
LicenseClass classify_license(std::string_view license_text);

struct TransferRow {
    std::string transfer_id;
    std::string source_repo;
    std::string source_path;
    std::string source_commit;
    std::string source_license;
    std::string source_sha256;
    std::string concept_summary;
    std::string target_plan;
    std::string target_path;
    std::string clearance_sha256;
    std::string operator_authorization;
    std::string reviewer_plane;
    std::string verdict;
    uint32_t copied_lines = 0;
    uint32_t longest_copied_run = 0;
    uint64_t timestamp = 0;
};

/*
 * Typed rights receipt label for one row (the `rights_class` value of the
 * receipt.v3 transfer block):
 *   RIGHTS:*              coherent attribution (the neutral labels above);
 *   RED:vendored-as-owned a vendored/third-party path (node_modules, vendor,
 *                         third_party, .nuget, ...) is claimed as owner-authored
 *                         through its licence or operator authorization;
 *   RED:RIGHTS_UNKNOWN    rights are unknown and the source is not locally
 *                         owned - the quarantine boundary.
 * The RED labels are receipt evidence, not a new gate: add() still refuses a
 * vendored-as-owned write and audit() reports it as a cut-wire.
 */
const char* rights_receipt_name(const TransferRow& row);

/*
 * Exact longest common contiguous byte run of `source` and `target`
 * (suffix automaton, O(|source| + |target|) expected). No whitespace or
 * line normalisation is applied: the result is the exact byte count.
 */
std::size_t longest_copied_run(std::string_view source, std::string_view target);

/*
 * Clearance hash over the exact tuple
 * (source_sha256, target_path, longest_copied_run, reviewer_plane, verdict),
 * length-prefixed so the encoding is unambiguous. Audit recomputes it.
 */
std::string compute_clearance_sha256(const TransferRow& row);

/*
 * Canonical `transfer` block for receipt.v3 (Plan 11 §2). Field order is the
 * canonical schema order, compact separators, no insignificant whitespace.
 * `rights_class` is derived from source_license; `tost_verdict` is
 * NODATA:unbuilt until a TOST capability gate has run.
 */
std::string receipt_transfer_block(const TransferRow& row);

class TransferLedger {
public:
    explicit TransferLedger(std::string db_path = ":memory:");
    ~TransferLedger();

    TransferLedger(const TransferLedger&) = delete;
    TransferLedger& operator=(const TransferLedger&) = delete;
    TransferLedger(TransferLedger&&) = delete;
    TransferLedger& operator=(TransferLedger&&) = delete;

    /*
     * Writer gate. Rejects: duplicate transfer_id; empty source_license;
     * authorized-copy without a real source_commit; unknown/quarantine licence
     * on a source that is not locally owned unless the verdict is quarantine;
     * a third-party path claimed as owner-authored.
     *
     * Operator authorization is provenance, not a gate: a row whose
     * operator_authorization is NODATA is still recorded, and the missing value
     * stays visible in the row. A source repo that exists locally is
     * operator-owned material and is not quarantined for an unknown licence.
     */
    void add(const TransferRow& row);

    /*
     * Ingest a row from an external receipt or a legacy ledger without the
     * writer gate (duplicate ids are still refused). `audit` is the backstop
     * that checks the five R12 cut-wires over everything in the ledger.
     */
    void import_row(const TransferRow& row);

    std::optional<TransferRow> get(std::string_view transfer_id) const;
    std::vector<TransferRow> all() const;

    /* Deterministic JSON array, rows sorted by transfer_id, fixed key order. */
    std::string to_canonical_json() const;

    /* SHA-256 of to_canonical_json(). */
    std::string sha256_hex() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

struct AuditResult {
    std::vector<std::string> violations;
};

/*
 * Check the R12 §5 cut-wires over every row:
 *   CW_TRANSFER_COPY_40CHAR_NO_ROW
 *   CW_TRANSFER_LICENSE_UNKNOWN_SHIPPED  (only for a source not locally owned)
 *   CW_TRANSFER_NO_COMMIT
 *   CW_TRANSFER_RECEIPT_MISMATCH
 *   CW_TRANSFER_VENDORED_AS_OWNED        (a vendored/third-party path claimed
 *                                        as owner-authored; RED:vendored-as-owned)
 * Each violation is "<CW_ID>:<transfer_id>:<detail>".
 *
 * The authorization cut-wire is retired: operator authorization is provenance
 * recorded on the row, not a gate on a locally-owned work.
 */
AuditResult audit(const TransferLedger& ledger);

} // namespace cyber::kg
