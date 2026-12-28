#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::templates {

/* ============================================================================
 * Usage-pattern mining + persistent pipeline templates.
 *
 * The meta-orchestrator writes one append-only ledger line per decision:
 *
 *   {"seq":N,"goal_id":"...","work_id":"...","action":"dispatch",
 *    "reason":"...","receipt_sha":"...", <optional fields...>}
 *
 * This slice reads those lines back (never a full JSON library), groups them
 * into recurring signatures, and turns signatures with enough evidence into
 * reusable, persisted pipeline templates.
 *
 * Evidence rules:
 *   - a pattern is only "learned" once it has been observed enough times;
 *   - a synthesized template is always a candidate - promotion requires the
 *     store to have measured uses and successes;
 *   - nothing here invents a metric: t_ost_lower stays 0.0 (NODATA) until a
 *     real benchmark is wired.
 * ========================================================================== */

/* One parsed ledger decision, reduced to the fields useful for mining. */
struct UsageEvent {
    std::string goal_id;
    std::string work_id;
    std::string action;
    std::string reason;
    std::string target_file;
    std::string target_symbol;
    std::string owning_plan;
    uint64_t    ts_ns = 0;
    bool        sealed = false;
};

/* Parses one ledger line.
 *
 * Accepted shape: a single flat JSON object on one line. Keys are strings;
 * values are strings, integers (optionally negative), `true`, `false` or
 * `null`. Nested objects/arrays are rejected (the ledger never emits them).
 * Duplicate keys, trailing garbage, bad escapes and overflowing integers are
 * rejected.
 *
 * Required: "action" (string). Recognised optional fields:
 *   goal_id, work_id, reason, target_file, target_symbol, owning_plan
 *       - strings (default empty)
 *   ts_ns   - non-negative integer (default 0)
 *   receipt_sha - string; a non-empty value marks the event sealed
 *   closure - boolean; true marks the event sealed
 * Unknown keys are ignored.
 *
 * Returns false on any malformed input; *out is left untouched. Never guesses
 * a value from a malformed line. */
bool parse_ledger_line(std::string_view json, UsageEvent* out);

/* A recurring usage signature.
 *
 * signature = <owning_plan>|<target_kind>|<phase_sequence>
 * where target_kind is the lower-cased target file extension (cpp/h/...),
 * "symbol" when only a symbol is known, or "none"; phase_sequence is the
 * ledger action (dispatch, retry, escalate, ...). The outcome is deliberately
 * NOT part of the key: `sealed`/`rejected`/`success_rate` are measured across
 * every occurrence instead of being baked into the identity.
 */
struct PipelinePattern {
    std::string              signature;
    uint32_t                 occurrences = 0;
    uint32_t                 sealed = 0;
    uint32_t                 rejected = 0;
    double                   success_rate = 0.0;
    std::vector<std::string> example_work_ids;
    std::string              evidence_sha256;
};

/* Deterministic usage miner. Observing the same multiset of events always
 * yields the same patterns and the same digest, independent of hash order. */
class UsageMiner {
public:
    void observe(const UsageEvent& event);

    /* Patterns with at least `min_occurrences` observations, ordered by
     * signature. A single occurrence is never reported at the default. */
    std::vector<PipelinePattern> patterns(std::size_t min_occurrences = 3) const;

    /* SHA-256 over the canonical serialization of every observed signature. */
    std::string digest() const;

private:
    struct Accum {
        uint32_t                 occurrences = 0;
        uint32_t                 sealed = 0;
        uint32_t                 rejected = 0;
        std::map<std::string, bool> examples; /* smallest three, sorted */
    };
    std::map<std::string, Accum> groups_;
};

/* A reusable pipeline template. `state` is "candidate", "promoted" or
 * "retired" - never a sealed/completed work-item status. `created_ns`/
 * `updated_ns` are decimal epoch-nanosecond strings; synthesis leaves them
 * empty and TemplateStore::save stamps persistence time. */
struct PipelineTemplate {
    std::string              id;
    std::string              name;
    std::string              owning_plan;
    std::string              signature;
    std::vector<std::string> phases;
    std::string              compile_cmd;
    std::string              test_cmd;
    std::string              bench_cmd;
    uint32_t                 uses = 0;
    uint32_t                 successes = 0;
    double                   t_ost_lower = 0.0;
    std::string              state; /* candidate | promoted | retired */
    std::string              evidence_sha256;
    std::string              created_ns;
    std::string              updated_ns;
};

/* Durable template store over its own SQLite database (WAL).
 *
 * save() refuses to overwrite a promoted row with a non-promoted candidate
 * ("refuse:promoted-not-displaced"), refuses to touch a retired row, refuses a
 * signature already owned by another id, and refuses to lower the measured
 * uses/successes counters ("refuse:counter-regression"). No secrets are ever
 * written: only the PipelineTemplate fields plus a retire reason. */
class TemplateStore {
public:
    explicit TemplateStore(std::string path);
    ~TemplateStore();
    TemplateStore(const TemplateStore&) = delete;
    TemplateStore& operator=(const TemplateStore&) = delete;

    bool open(std::string* err = nullptr);
    bool save(const PipelineTemplate& t, std::string* err = nullptr);
    std::optional<PipelineTemplate> get(const std::string& id) const;
    std::vector<PipelineTemplate> all() const;

    /* Increments uses (and successes when `success`) for an existing row. */
    bool record_use(const std::string& id, bool success);

    /* Increments the selection/attempt counter only (`uses`), never
     * `successes`: a resolved template whose run outcome is not yet known must
     * not be recorded as either a success or a failure. The workflow path
     * records the outcome separately with record_use(id, success). */
    bool record_selection(const std::string& id);

    /* Candidate -> promoted only when uses >= min_uses AND
     * successes/uses >= min_success. A refusal is typed in *err. */
    bool promote(const std::string& id, double min_success, uint32_t min_uses,
                 std::string* err = nullptr);

    /* Retires a row in place (the row is kept, state becomes "retired"). */
    bool retire(const std::string& id, std::string reason);

private:
    struct Impl;
    std::string path_;
    std::unique_ptr<Impl> impl_;
};

/* Deterministic lookup of the active (promoted) template for a signature.
 *
 * This is the production call path used by workflow defaults: an absent store,
 * an absent row or a non-promoted row is a typed NODATA and changes nothing.
 * When `record_use` is true a resolved template's selection counter (`uses`) is
 * incremented, so reachability is observable without inventing a success or a
 * metric. The workflow path records the actual run outcome with
 * TemplateStore::record_use(id, success) / retire(). `status` is "resolved" or
 * a NODATA:<reason> string. */
struct TemplateResolution {
    bool             found = false;
    PipelineTemplate template_info;
    std::string      status;
};

TemplateResolution resolve_active_template(const std::string& store_path,
                                           const std::string& signature,
                                           bool record_use = false);

/* Turns mined patterns into candidate templates.
 *
 * Evidence bar: occurrences >= 3 AND sealed >= 1. Patterns below the bar are
 * left as NODATA:insufficient-evidence - no template is created and nothing is
 * promoted. The output is always state "candidate"; promotion is the store's
 * job. Deterministic (sorted by signature), deduplicated by signature, capped
 * at `max_new`. created_ns/updated_ns are left empty - the store stamps them. */
std::vector<PipelineTemplate> synthesize_templates(
    const std::vector<PipelinePattern>& patterns,
    const std::string& owning_plan,
    std::size_t max_new = 4);

} // namespace cyber::templates
