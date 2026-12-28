#pragma once

/*
 * Generic tunables registry (cyber::tune)
 * =======================================
 *
 * Every numeric knob in the harness - context budgets, retry counts,
 * tournament breadth, ANN beam width, conductor parallelism, mutation
 * floors, TOST MDE factors, cache sizes ... - is declared here instead of
 * being scattered as a literal in the code that consumes it.  A declaration
 * carries the knob's group, unit, human description, current value, code
 * default, admissible [min, max] bounds and provenance (`TuneSource`).
 *
 * Invariants
 * ----------
 *   - A tunable can NEVER hold a value outside its declared bounds.  `set()`
 *     refuses an out-of-bounds (or non-finite) request and names the exact
 *     bound in the typed error; the stored value is untouched.
 *   - A tunable may additionally declare an absolute honesty `floor_value`.
 *     A floor is not a bound: it can never be lowered by a direct set, by a
 *     measured proposal, or by loading a TSV document.  Any attempt is
 *     refused with `RED:honesty-floor-breach` and the previous value is
 *     retained.
 *   - Setting (or proposing/loading) a knob that was never declared is
 *     refused with `NODATA:tunable-undeclared:<name>`; it is never silently
 *     accepted.
 *   - Every accepted change bumps `revision`, recomputes the canonical
 *     `sha256` and appends one JSONL record to the in-memory ledger:
 *       name, old, new, source, reason, revision, sha.
 *   - `sha256` is the SHA-256 of a canonical text over
 *     (name, value bits, min bits, max bits, floor bits, revision), so two
 *     tunables are identical iff that tuple is identical.  Double values are
 *     hashed by their IEEE-754 bit pattern, never by a formatted decimal.
 *   - Ordering is deterministic: `all()` is sorted by name (std::map).
 *   - Thread-safe: one mutex guards the table, ledger and reload cache.
 *
 * Learning hook
 * -------------
 * `propose_from_measurement()` is the harness's self-tuning entry point.  It
 * only accepts a proposal when `confidence` strictly exceeds
 * `kProposalConfidenceThreshold`, clamps the measured value into the declared
 * bounds, and records MODEL provenance (the ledger reason is tagged
 * `MODEL:` with the confidence).  A low-confidence proposal is refused, never
 * silently applied.
 *
 * Persistence
 * -----------
 * `save()` writes a versioned TSV document atomically (write + rename):
 *
 *   cyber-tunables<TAB>1
 *   <name><TAB><value><TAB><source><TAB><revision>
 *
 * `load()` applies it to an already-declared registry (unknown names, stale
 * revisions and out-of-bounds values are refused).  `reload_if_changed()` is
 * content-hash keyed, so it picks up an external edit exactly once and is a
 * no-op when the file is byte-identical to the last applied content.
 */

#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::tune {

/* Where a tunable's current value came from.  `Count` is a sentinel. */
enum class TuneSource : uint8_t {
    CodeDefault = 0,
    ConfigFile,
    Measured,
    Learned,
    Operator,
    Count
};

const char* source_name(TuneSource source) noexcept;
bool        source_from_string(std::string_view name, TuneSource* out) noexcept;

/* Minimum confidence for a measured proposal to be applied.  Strictly
 * greater-than, documented so callers can reason about the boundary. */
inline constexpr double kProposalConfidenceThreshold = 0.90;

struct Tunable {
    std::string name;
    std::string group;
    std::string unit;
    std::string description;
    double      value         = 0.0;
    double      default_value = 0.0;
    double      min_value     = std::numeric_limits<double>::lowest();
    double      max_value     = std::numeric_limits<double>::max();
    /* Absolute honesty floor, when set.  Unlike [min_value, max_value] this is
     * never a clamp target: a request below it is a RED:honesty-floor-breach
     * refusal.  nullopt means the knob has no extra floor. */
    std::optional<double> floor_value;
    TuneSource  source        = TuneSource::CodeDefault;
    uint64_t    revision      = 0;
    std::string sha256;
};

/* Canonical text hashed into Tunable::sha256 (name + value/min/max bits +
 * revision).  Exposed for receipts and tests. */
std::string canonical(const Tunable& t);

/* SHA-256 of canonical(t). */
std::string tunable_sha256(const Tunable& t);

class TunableRegistry {
public:
    TunableRegistry() = default;

    TunableRegistry(const TunableRegistry&)            = delete;
    TunableRegistry& operator=(const TunableRegistry&) = delete;

    /* Adds a tunable.  Rejects an empty/invalid name, a duplicate, a
     * non-finite field, min > max, a floor outside [min, max] or below the
     * value/default, and a default or value outside bounds.  On success the
     * stored revision is the one supplied (usually 0) and the sha256 is
     * (re)computed.  Typed error: `tunables:declare:<class>:...`. */
    bool declare(const Tunable& t, std::string* err = nullptr);

    /* Sets a value.  Refuses an undeclared name (NODATA:tunable-undeclared),
     * a non-finite value, a value below the declared floor
     * (RED:honesty-floor-breach), and any value outside [min, max] (error
     * names the exact bounds).  On success: stored value updated, source
     * recorded, revision bumped, sha recomputed, ledger appended. */
    bool set(const std::string& name, double value, TuneSource source,
             const std::string& reason, std::string* err = nullptr);

    /* Learning hook.  Requires confidence > kProposalConfidenceThreshold;
     * refuses an undeclared knob or a measurement below the honesty floor;
     * otherwise clamps measured_value into [max(min, floor), max] and records
     * MODEL provenance.  Refused proposals leave the registry untouched. */
    bool propose_from_measurement(const std::string& name, double measured_value,
                                  double confidence, const std::string& reason,
                                  std::string* err = nullptr);

    std::optional<Tunable> get(const std::string& name) const;
    std::vector<Tunable>   all() const;
    size_t                 size() const;

    /* Append-only JSONL ledger of every accepted set/proposal. */
    std::string ledger() const;

    /* Atomic, versioned TSV persistence. */
    bool save(const std::string& path, std::string* err = nullptr) const;
    bool load(const std::string& path, std::string* err = nullptr);

    /* Re-applies `path` only when its bytes changed since the last successful
     * load.  Returns true when a new document was applied, false when
     * unchanged (err cleared) or on failure (err set). */
    bool reload_if_changed(const std::string& path, std::string* err = nullptr);

private:
    bool load_text_locked(const std::string& text, const std::string& path,
                          std::string* err);
    void record_locked(const Tunable& before, const Tunable& after,
                       const std::string& reason);

    mutable std::mutex                          mutex_;
    std::map<std::string, Tunable>              table_;
    std::string                                ledger_;
    mutable std::map<std::string, std::string>  reload_sha_;
};

/* Declares the harness's real knobs into `reg`, with the defaults currently
 * compiled into the code (see the table in the .cpp).  This is the canonical
 * set a caller tunes or learns into.  Fill an empty registry; duplicates are
 * left untouched (declare returns false for them).
 *
 * Environment-controlled knobs (CYBER_*, CYBERD_*) are declared under the
 * `env.` namespace: `env.CYBER_LATTICE_MAX_FILE_MIB`.  Their `group` is the
 * owning subsystem, `unit` is the value type (bool, u64, mib, ms, path,
 * string, ...) and `description` carries the machine-readable prefix
 * `default=<text>; accepted=<values|range>; test-only=<yes|no>;` followed by a
 * one-line human description.  Numeric knobs store their compiled fallback in
 * `default_value`; path/string knobs use 0 and document the default in the
 * description.  A `test-only=yes` entry is a cut-wire or probe knob, not a
 * production tuning dial. */
void declare_harness_tunables(TunableRegistry& reg);

/* The one process-wide registry the harness's owners read through.  Declared
 * (and populated by `declare_harness_tunables`) on first use, then shared by
 * every caller so a knob set once governs every owner's next construction. */
TunableRegistry& harness_tunables();

} // namespace cyber::tune
