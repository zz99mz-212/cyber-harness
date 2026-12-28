#pragma once

/*
 * Coverage accounting: no function, symbol, class, header or file may be left
 * unaccounted for, in this repository or in any project the harness works on.
 *
 * Contract
 * --------
 *  - Every file under a root is enumerated.  A file that is excluded, skipped
 *    because of `max_files`, unreadable or unparsable becomes a typed NODATA
 *    row (or a NODATA summary line); it is never silently dropped.
 *  - Every declaration found in a parsed file becomes an `Entity`.
 *  - An entity is *accounted* when it carries at least one substantive
 *    disposition (Defined, Referenced, Tested, Wired, Quarantined, NoData) or a
 *    typed `nodata`.  `Declared` alone is not accounting, and `Orphaned` is the
 *    negative marker: it says the declaration has no definition and no
 *    reference.  Such an entity is listed in `AccountingReport::unaccounted`.
 *
 * Classification evidence is name-level (a token match), never a semantic
 * edge.  A name match is evidence of use, not proof of binding; the resolver
 * in `cyber/symbol_resolver.hpp` owns semantic identity.  See
 * `src/control/accounting.cpp` for the exact, deterministic rules.
 */

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::acct {

enum class EntityKind {
    Header,
    Source,
    Namespace,
    Class,
    Struct,
    Enum,
    Function,
    Method,
    Variable,
    Macro,
    Count
};

enum class Disposition {
    Declared,
    Defined,
    Referenced,
    Tested,
    Wired,
    Orphaned,
    Quarantined,
    NoData,
    Count
};

struct Entity {
    EntityKind  kind = EntityKind::Function;
    std::string name;
    std::string file;
    std::string scope;
    int         line = 0;
    std::string sha256;
    /* Bitmask over Disposition: bit i == 1u << static_cast<unsigned>(i). */
    uint32_t    flags = 0;
    /* Typed absence, e.g. "NoData:src/x.cpp:unbalanced-delimiters". */
    std::string nodata;
};

struct AccountingConfig {
    std::vector<std::string> roots;
    /* Explicit exclusions.  A pattern is matched against the path relative to
     * its root and against the file name.  A pattern with '*' or '?' is a
     * glob; a pattern containing '/' is a path prefix; otherwise any path
     * component equal to the pattern excludes the file. */
    std::vector<std::string> excludes;
    size_t max_files = 10000;
    bool   include_headers = true;
};

struct AccountingReport {
    std::vector<Entity>              entities;
    std::map<std::string, size_t>     by_kind;
    std::map<std::string, size_t>     by_disposition;
    std::vector<Entity>              unaccounted;
    std::vector<std::string>          nodata;
    /* SHA-256 of the canonical payload (everything except this field). */
    std::string                      sha256;
};

/* Enumerates `cfg.roots`, parses C/C++ headers and sources, classifies every
 * declaration and returns the report.  `err` is set only on a fatal error (a
 * root that cannot be visited); per-file failures are typed NODATA rows. */
AccountingReport account(const AccountingConfig& cfg, std::string* err);

/* Writes the canonical, sorted, deterministic JSON ledger to `path`. */
bool write_ledger(const AccountingReport& report, const std::string& path, std::string* err);

/* True only when no entity is unaccounted.  On failure `why` names the first
 * unaccounted entity. */
bool verify_zero_unaccounted(const AccountingReport& report, std::string* why);

const char* entity_kind_name(EntityKind kind) noexcept;
const char* disposition_name(Disposition disposition) noexcept;
bool        has_disposition(const Entity& entity, Disposition disposition) noexcept;

/* -------------------------------------------------------------------------
 * Disposition ledger for removed or renamed symbols (U20 zero-orphan audit).
 *
 * A symbol that disappears between two accounting reports is not allowed to
 * vanish silently: it must carry one recorded disposition -
 *
 *   migrated             moved/renamed into   `target`
 *   unified              collapsed into       `target`
 *   retired-with-receipt deleted on purpose,  `receipt` binds the removal
 *
 * A record with no target (migrated/unified) or no receipt (retired) is not a
 * disposition; the audit reports it as invalid rather than accepting it.
 * ------------------------------------------------------------------------- */
enum class SymbolDisposition {
    Migrated,
    Unified,
    RetiredWithReceipt
};

struct SymbolDispositionRecord {
    /* "<Kind>|<scope>|<name>" (see symbol_key), or a bare symbol name. */
    std::string       symbol;
    SymbolDisposition disposition = SymbolDisposition::Migrated;
    std::string       target;  /* replacement symbol for Migrated/Unified */
    std::string       receipt; /* removal receipt for RetiredWithReceipt */
};

struct DispositionLedger {
    std::vector<SymbolDispositionRecord> records;
};

/* Stable spelling of the disposition, matching the ledger JSON
 * ("migrated", "unified", "retired-with-receipt"). */
const char* symbol_disposition_name(SymbolDisposition disposition) noexcept;

/* True iff `receipt` is exactly 64 hexadecimal digits (a SHA-256). A retired
 * symbol without such a receipt is not disposed: 63 hex, a non-hex byte or an
 * empty string is refused, never rounded up to "has a receipt". */
bool is_valid_receipt_sha(std::string_view receipt) noexcept;

/* Complete disposition evidence: a non-empty target for Migrated/Unified, a
 * valid 64-hex receipt for RetiredWithReceipt. `why` receives a typed reason
 * ("missing-target", "missing-receipt", "invalid-receipt-sha") on failure. */
bool disposition_valid(const SymbolDispositionRecord& record, std::string* why = nullptr);

/* Outcome of recording one disposition.
 *   Recorded  - a new row was appended
 *   Duplicate - an identical row already exists; the ledger is unchanged
 *   Conflict  - the symbol already has a different disposition; the first row
 *               is kept and the ledger is unchanged
 *   Invalid   - the record carries no disposition evidence; nothing is stored */
enum class RecordOutcome { Recorded, Duplicate, Conflict, Invalid };

struct RecordResult {
    RecordOutcome outcome = RecordOutcome::Invalid;
    /* Typed reason, e.g. "DUPLICATE:kept-existing",
     * "CONFLICT:kept-first:migrated:target=..." or "INVALID:invalid-receipt-sha". */
    std::string detail;
    /* Index of the existing row for Duplicate/Conflict, of the new row for
     * Recorded, 0 otherwise. */
    size_t index = 0;
};

/* Records one disposition into `ledger` idempotently. Recording the same
 * record twice yields one row; a conflicting record for the same symbol keeps
 * the first one. The ledger digest is unchanged by Duplicate/Conflict/Invalid. */
RecordResult record_disposition(DispositionLedger& ledger,
                                const SymbolDispositionRecord& record);

/* SHA-256 over the canonical ledger encoding (records in insertion order,
 * every field length-delimited). Two ledgers with the same records in the same
 * order have the same digest; any added, removed or changed row changes it. */
std::string ledger_digest(const DispositionLedger& ledger);

/* Canonical ledger JSON, the exact shape load_disposition_ledger() accepts:
 *   {"dispositions":[{"symbol":...,"disposition":...,"target":...,"receipt":...}]}
 * Round-trips: load(parse(ledger_to_json(l))) preserves records and digest. */
std::string ledger_to_json(const DispositionLedger& ledger);

/* Canonical symbol identity used by the audit: "<Kind>|<scope>|<name>".
 * File entities (Header/Source) are not symbols. */
std::string symbol_key(const Entity& entity);

/* Parses the ledger JSON:
 *   {"dispositions":[{"symbol":"...","disposition":"migrated",
 *                     "target":"...","receipt":"..."}]}
 * A missing/unreadable/unparsable ledger is a typed NODATA in `err`, never an
 * empty ledger that would silently accept every removal. */
std::optional<DispositionLedger> load_disposition_ledger(const std::string& path,
                                                         std::string* err = nullptr);

struct DispositionAudit {
    /* Every symbol present in `base` and absent from `changed`. */
    std::vector<std::string> removed;
    /* Removed symbols with no ledger record, or with a record that carries no
     * disposition evidence. This is the refusal set. */
    std::vector<std::string> undisposed;
    /* Removed symbols whose ledger record exists but is incomplete. */
    std::vector<std::string> invalid;
    /* removed.size() - undisposed.size(): symbols with a complete disposition.
     * An invalid record is not accounted. */
    size_t accounted = 0;
    /* One "RED:unaccounted-drop:<symbol>" per undisposed symbol, sorted. The
     * exact refusal list: an unaccounted drop is never silently accepted. */
    std::vector<std::string> refusals;

    bool ok() const noexcept { return undisposed.empty(); }
};

/* Diffs the symbol sets (kind|scope|name, never file/line) of two reports and
 * asks the ledger to dispose every removal. Deterministic: sorted, de-duped. */
DispositionAudit audit_removed_symbols(const AccountingReport& base,
                                       const AccountingReport& changed,
                                       const DispositionLedger& ledger);

} // namespace cyber::acct
