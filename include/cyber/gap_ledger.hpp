#pragma once

// GapRecord total ledger - Plan 26 §3.2 (REQ-A26-04, CW_A26_GAP_LOST,
// CW_A26_ORPHAN_PROPOSAL, CW_A26_TWELFTH_PLANE).
//
// Gaps are mined from every register that already exists: NODATA rows,
// proposals that never became edges, unsealed tasks, registry NOD entries,
// fired or NODATA kill-gates, quarantine items without a reopen condition,
// plan REQ rows without a receipt, failed dispatch and open PROOF-OBLs.  Each
// one becomes a GapRecord.  The ledger is TOTAL: a gap is never dropped.  It is
// either admitted (it names a master plane and an owning plan) or refused BY
// NAME with a typed reason that the caller files back into the source register.
//
// Descent keys (Plan 26 §2.2):
//   master_plane  one of L0..L10 - a proposal outside the plane map is
//                 CW_A26_TWELFTH_PLANE, a missing one CW_A26_ORPHAN_PROPOSAL;
//   owning_plan   an exact plan key/filename - missing is
//                 CW_A26_ORPHAN_PROPOSAL:owning_plan, unknown (when a plan
//                 register is configured) is CW_A26_ORPHAN_PROPOSAL:<plan>.
//
// Disposition: `planned`, `quarantined` (a dated reopen condition is
// mandatory) or `retired` (a reason and a graveyard receipt are mandatory).
// A quarantined/retired gap is reopened by appending a new record with
// `reopen = true` and `supersedes = <old id>`; the old row is never rewritten.
//
// Honesty: an absent evidence SHA is exposed as `NODATA:no-receipt`, never as
// a pass.  A disposition is a routing tag, not a capability claim.
//
// Persistence: append-only JSONL, one canonical JSON object per line.  Every
// line carries `seq`, `prev_sha256` and `record_sha256`, so replay is
// order-checked: a tampered, duplicated, reordered or truncated line is a
// typed failure on open, never a silent skip.  This is WAL-compatible in the
// sense that replaying lines in order reproduces the exact ledger state.
//
// Distinct from `cyber::gaps::GapLedger` (native_gaps.hpp), which is the
// ranked native-capability backlog.  This ledger is the total, plane/plan
// typed gap register of the self-hosting loop and lives with the MAG.

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::arch {

/* A hash-chain genesis parent is 64 zeros; a real SHA-256 is never all-zero. */
inline constexpr std::string_view kGapGenesisPrev =
    "0000000000000000000000000000000000000000000000000000000000000000";

enum class GapSeverity { Low = 0, Medium, High, Critical };
const char* to_string(GapSeverity s) noexcept;
bool parse_gap_severity(std::string_view s, GapSeverity& out) noexcept;

enum class GapDisposition { Planned = 0, Quarantined, Retired };
const char* to_string(GapDisposition d) noexcept;
bool parse_gap_disposition(std::string_view s, GapDisposition& out) noexcept;

/* One gap row.  `seq`, `prev_sha256` and `record_sha256` are assigned by the
 * ledger on append and are never trusted from the caller. */
struct GapRecord {
    std::string id;             // stable gap id, unique in the ledger
    std::string master_plane;   // mandatory: L0..L10
    std::string owning_plan;    // mandatory: exact plan key/filename
    std::string description;
    GapSeverity severity = GapSeverity::Medium;
    std::string evidence_sha256; // 64-hex, or empty => NODATA:no-receipt
    GapDisposition disposition = GapDisposition::Planned;
    bool reopen = false;         // true on a reopen row
    std::string supersedes;      // gap id reopened by this row
    std::string reopen_condition; // mandatory when quarantined
    std::string retire_reason;    // mandatory when retired
    std::string retire_receipt_sha256; // graveyard receipt, mandatory when retired
    std::uint64_t received_ns = 0;
    std::uint64_t seq = 0;        // ledger-assigned, 1-based
    std::string prev_sha256;     // ledger-assigned chain parent
    std::string record_sha256;   // ledger-assigned chain hash

    /* "OK:<sha>" when an evidence SHA is present, "NODATA:no-receipt" when it
     * is absent, "NODATA:evidence-sha-invalid" when it is not 64 lowercase hex. */
    std::string evidence_state() const;

    /* Canonical JSON row (fixed field order).  Two equal records serialize
     * byte-identically. */
    std::string to_json() const;

    /* Strict reader for a canonical row.  Rejects unknown/duplicate keys and a
     * missing mandatory field; `err` is a typed reason. */
    static bool from_json(std::string_view json, GapRecord& out, std::string& err);

    bool operator==(const GapRecord& other) const = default;
};

/* Result of the admission gate.  `admitted` false means the record must be
 * filed back by name; `reason` is then a typed token, never prose. */
struct GapAdmission {
    bool admitted = false;
    std::string reason;
};

/* Structural admission of one record (descent keys, disposition conditions).
 * Does not consult a plan register - GapLedger::append does when one is set. */
GapAdmission admit_gap_record(const GapRecord& record);

/* Aggregate over a ledger.  Disposition counts are over the LATEST row of each
 * gap (a reopen chain counts once, at its newest disposition); `no_receipt`
 * counts rows whose evidence_state is NODATA:no-receipt. */
struct GapLedgerSummary {
    std::size_t records = 0;
    std::size_t gaps = 0;
    std::size_t reopened = 0;
    std::size_t planned = 0;
    std::size_t quarantined = 0;
    std::size_t retired = 0;
    std::size_t no_receipt = 0;
    std::map<std::string, std::size_t, std::less<>> by_plane;
    std::map<std::string, std::size_t, std::less<>> by_plan;

    std::string to_text() const;
};

/* Append-only, hash-chained, optionally file-backed gap ledger. */
class GapLedger {
public:
    GapLedger();
    ~GapLedger();
    GapLedger(const GapLedger&) = delete;
    GapLedger& operator=(const GapLedger&) = delete;
    GapLedger(GapLedger&&) noexcept;
    GapLedger& operator=(GapLedger&&) noexcept;

    /* Replays `path` (created empty when absent) and verifies the chain before
     * a single row is accepted.  On failure the ledger stays empty and `err`
     * is one of NODATA:gap-ledger-{malformed,tamper,replay}:<line>[:<detail>]
     * or NODATA:ledger-unwritable:<path>. */
    bool open(const std::string& path, std::string& err);
    void close();
    bool is_open() const;
    const std::string& path() const;

    /* Optional exact plan register.  When non-empty, a record naming a plan
     * outside it is refused with CW_A26_ORPHAN_PROPOSAL:owning_plan:<plan>.
     * Entries are the master plan map's exact filenames or numeric keys. */
    void set_known_plans(std::vector<std::string> plans);

    /* Admits and appends one record.  On success `stored` (when given) is the
     * sealed row with seq/prev/record_sha256.  On failure `err` is the typed
     * admission reason, NODATA:gap-ledger-duplicate-id:<id>,
     * NODATA:reopen-unknown:<id>, NODATA:reopen-already:<id>,
     * NODATA:reopen-not-quarantined:<id> or NODATA:ledger-unwritable:<path>.
     * A failed append never mutates the ledger.  A torn tail left by a failed
     * write is rejected on replay, never skipped. */
    bool append(GapRecord record, GapRecord* stored, std::string& err);

    /* Appends a reopen row for a quarantined/retired gap: same plane/plan,
     * disposition Planned, reopen = true, supersedes = id, fresh id
     * `<id>#reopen:<seq>`.  The old row is untouched. */
    bool reopen_gap(std::string_view id, std::uint64_t received_ns,
                    const std::string& note, GapRecord* stored, std::string& err);

    /* Recomputes every chain link from the stored rows.  A ledger that was
     * loaded successfully is always consistent; this is the explicit check
     * for a caller that kept records around. */
    bool verify_chain(std::string& err) const;

    std::vector<GapRecord> records() const;
    std::vector<GapRecord> by_plane(std::string_view plane) const;
    std::vector<GapRecord> by_plan(std::string_view plan) const;
    /* Exact row for `id` (ids are unique), or nullptr. */
    const GapRecord* find(std::string_view id) const;
    /* True when some row supersedes `id`. */
    bool reopened(std::string_view id) const;
    std::size_t size() const;
    std::uint64_t next_seq() const;
    std::string head_sha256() const; // genesis parent when empty
    GapLedgerSummary summary() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/* ============================================================================
 * MAG harvest (Plan 26 §3.2): every NoData node is a gap
 * ========================================================================== */

class MacroArchGraph;

struct GapHarvestStats {
    std::size_t inspected = 0;  // nodes visited
    std::size_t harvested = 0;  // new rows appended
    std::size_t duplicate = 0;  // already in the ledger (content id repeated)
    std::size_t refused = 0;    // could not name a plane/plan: typed reason kept
    std::vector<std::string> refusals; // one typed reason per refused gap, in order
    std::string nodata_reason;         // NODATA:empty-mag when nothing was read
};

// Turns every `NoData` node of `g` into one GapRecord and appends it:
//   id            "mag:<node id>:<16 hex of sha256(evidence_reason)>" - a
//                 changed reason is a new gap row, never a rewrite;
//   master_plane/owning_plan  copied from the node (empty stays empty and is
//                 then refused by name, never dropped);
//   description   the node's evidence_reason ("NODATA:no-receipt" if empty);
//   evidence      attrs["evidence_sha256"] when present, else absent and thus
//                 exposed as NODATA:no-receipt;
//   severity      High for Requirement/Invariant, Medium otherwise (MODEL);
//   received_ns   the caller's timestamp - the graph carries no clock and one
//                 is never invented.
// A refused gap is counted and its typed reason kept in `refusals`; it is
// never silently skipped.
GapHarvestStats harvest_gaps(const MacroArchGraph& g, GapLedger& ledger,
                             std::uint64_t received_ns = 0);

} // namespace cyber::arch
