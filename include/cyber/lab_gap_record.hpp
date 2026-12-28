#pragma once

// Plan 26 §3.2 - total LabGapRecord ledger with descent custody.
//
// Every register that already exists (NODATA rows, proposals that never became
// edges, unsealed tasks/aborted epochs, registry NOD entries, kill-gates that
// fired or stayed NODATA, quarantine items with no reopen condition, plan REQ
// rows with no receipt, failed dispatch, open PROOF-OBLs) contributes one
// LabGapRecord.  The ledger is total: a row is either admitted with a valid
// descent (master_plane L0..L10, exact owning_plan filename from
// plans/plans/*.md, disposition) or refused BY NAME with a typed reason that
// the caller files back into its source register.  Nothing is silently dropped.
//
// Admission tokens (Plan 26 §10 cut-wires):
//   miss/empty plane or owning plan  RED:CW_A26_ORPHAN_PROPOSAL:...
//   plane outside L0..L10            RED:CW_A26_TWELFTH_PLANE:<plane>
//   owning plan not in the plan map  RED:CW_A26_ORPHAN_PROPOSAL:unknown-plan:<plan>
//   quarantine without dated reopen  NODATA:CW_A26_GAP_LOST:...
//   retired without reason/receipt   NODATA:CW_A26_GAP_LOST:...
//   NODATA/unsealed row, no dispos.  NODATA:CW_A26_GAP_LOST:no-disposition
//
// JSON is canonical (fixed field order), each record carries a deterministic
// record_sha256, and the ledger validation carries a receipt_sha256 over its
// canonical JSON.  Tampering with a record body fails record_sha256 on parse.
//
// Distinct from `cyber::arch::GapLedger` (gap_ledger.hpp), which is the
// append-only hash-chained ledger.  This module owns the Plan 26 plan-map
// custody validator and deterministic ledger receipt used by the lab gate.

#include "cyber/gap_ledger.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::arch {

enum class LabGapDisposition { None = 0, Planned, Quarantined, Retired };

const char* to_string(LabGapDisposition d) noexcept;
bool parse_lab_gap_disposition(std::string_view s, LabGapDisposition& out) noexcept;

/* One Plan 26 gap row.  `owning_plan` is an EXACT filename from the plan map
 * (including `.md`), never a numeric alias or path. */
struct LabGapRecord {
    std::string id;
    std::string master_plane;      // canonical L0..L10
    std::string owning_plan;       // exact plans/plans/<filename>.md basename
    std::string description;
    std::string evidence_sha256;   // 64 lowercase hex, or empty => NODATA:no-receipt
    GapSeverity severity = GapSeverity::Medium;
    LabGapDisposition disposition = LabGapDisposition::Planned;
    std::string reopen_condition;  // mandatory and dated when quarantined
    std::string retire_reason;     // mandatory when retired
    std::string retire_receipt_sha256; // graveyard receipt, mandatory when retired
    bool reopen = false;           // reopen row superseding a quarantined/retired row
    std::string supersedes;        // target id, valid only with reopen=true
    bool nodata_source = false;    // source row was a NODATA register row
    bool unsealed_source = false;  // source row was an unsealed task/epoch
    std::uint64_t observed_ns = 0; // caller timestamp; never invented

    /* "OK:<sha>", "NODATA:no-receipt" or "NODATA:evidence-sha-invalid". */
    std::string evidence_state() const;

    /* Canonical body (everything except record_sha256). */
    std::string canonical_body_json() const;
    /* SHA-256 over "lab-gap-record-v1\n" + canonical_body_json(). */
    std::string record_sha256() const;
    /* Canonical JSON including record_sha256. */
    std::string to_json() const;
    /* Strict reader: rejects unknown/missing keys and a record_sha256 that
     * does not match the body. */
    static bool from_json(std::string_view json, LabGapRecord& out, std::string& err);

    bool operator==(const LabGapRecord& other) const = default;
};

/* Exact plan map loaded from a directory of `*.md` plan files.  Filenames are
 * sorted and hashed; lookup is exact basename equality (no aliases). */
class PlanMap {
public:
    static bool load(const std::filesystem::path& plans_dir, PlanMap& out, std::string& err);

    bool contains(std::string_view filename) const;
    const std::vector<std::string>& filenames() const noexcept { return filenames_; }
    std::size_t size() const noexcept { return filenames_.size(); }
    bool empty() const noexcept { return filenames_.empty(); }
    std::string sha256() const;
    std::string to_json() const;
    const std::filesystem::path& directory() const noexcept { return directory_; }

private:
    std::filesystem::path directory_;
    std::vector<std::string> filenames_;
};

/* Structural helpers, exposed for negative controls. */
bool lab_gap_plane_valid(std::string_view plane) noexcept;
bool lab_gap_plan_filename_valid(std::string_view plan) noexcept;
bool lab_gap_has_iso_date(std::string_view text) noexcept;

struct LabGapAdmission {
    bool admitted = false;
    std::string reason;
};

/* Admission against the exact plan map. */
LabGapAdmission admit_lab_gap_record(const LabGapRecord& record, const PlanMap& plans);
/* Structural admission only (no unknown-plan check). */
LabGapAdmission admit_lab_gap_record(const LabGapRecord& record);

struct LabGapRefusal {
    std::size_t index = 0;
    std::string id;
    std::string reason;
    std::string to_json() const;
};

/* Result of validating a complete input set.  `total()` proves every source
 * row was accounted for (admitted or refused by name); `ok()` additionally
 * requires zero refusals and zero orphans. */
struct LabGapLedgerValidation {
    std::size_t source_rows = 0;
    std::size_t admitted_rows = 0;
    std::size_t rejected_rows = 0;
    std::size_t orphans = 0;
    std::size_t missing_disposition_rows = 0;
    std::vector<LabGapRecord> admitted;
    std::vector<LabGapRefusal> refusals;
    std::string plans_sha256;

    bool total() const noexcept {
        return admitted_rows + rejected_rows == source_rows &&
               refusals.size() == rejected_rows && admitted.size() == admitted_rows;
    }
    bool ok() const noexcept { return total() && rejected_rows == 0 && orphans == 0; }

    /* Deterministic validation JSON (includes receipt_sha256). */
    std::string to_json() const;
    /* SHA-256 over "lab-gap-ledger-v1\n" + canonical JSON without receipt_sha256. */
    std::string receipt_sha256() const;
};

/* Total validator.  Every input row is processed in order; a refused row is
 * never removed from the accounting. */
LabGapLedgerValidation validate_lab_gap_ledger(const std::vector<LabGapRecord>& rows,
                                               const PlanMap& plans);

} // namespace cyber::arch
