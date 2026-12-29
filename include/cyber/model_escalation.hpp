#pragma once

/* ============================================================================
 * Model escalation queue (cyber::meta)
 *
 * When a work item exhausts its bounded repair budget under the current local
 * model, the work is not silently parked or retired: it is queued for the next
 * strictly-better model in the operator catalog (config/model_catalog.tsv).
 * The queue is persistent (atomic TSV) so a daemon restart does not lose the
 * escalation. The Conductor applies pending entries to the matching WorkItem
 * with a `model_override` (strict in ProviderPool) and resets its attempts for
 * the stronger model. Expired/exhausted entries stay in the queue so a later
 * catalog addition can promote and run them without losing the work.
 *
 * Honesty rules:
 *   - No fabricated model capability: rank/context come from the catalog file.
 *   - "Better" is strict: a candidate must have a higher rank than the current
 *     model and enough context for the work. The next rung (lowest rank above
 *     the current) is selected so a failure walks the escalation ladder
 *     instead of jumping to the top; no candidate yields a typed
 *     NODATA:no-better-catalog-model, never a silent downgrade.
 *   - Missing/unreadable catalog is NODATA:model-catalog-unavailable; a
 *     missing queue is an empty queue, not an error. Malformed files are typed
 *     NODATA errors and are never silently overwritten.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cyber::meta {

struct CatalogModel {
    std::string name;
    std::string provider = "cyber_llama";
    int         rank = 0;
    uint64_t    context_tokens = 0;
    std::string notes;
    /* Optional 6th TSV column: comma-separated role/capability tokens
     * (e.g. "code,repair" or "reason,deep"), whitespace trimmed. Empty for
     * 4/5-column catalogs so existing files keep working unchanged. */
    std::vector<std::string> roles;
};

struct EscalationEntry {
    std::string id; /* stable identity: goal|work */
    std::string goal_id;
    std::string work_id;
    std::string target_file;
    std::string target_symbol;
    std::string statement;
    std::string owning_plan;
    std::string master_plane;
    std::string compile_cmd;
    std::string test_cmd;
    std::string bench_cmd;
    /* pending   -> queued for requested_model, not yet applied to WorkItem
     * claimed   -> applied; WorkItem.model_override set, awaiting outcome
     * sealed    -> escalated work sealed with a receipt
     * exhausted -> no strictly-better catalog model available; kept queued */
    std::string status = "pending";
    std::string current_model;
    std::string requested_model;
    std::string reason;
    std::string receipt_sha;
    uint32_t    attempts = 0;
    uint64_t    created_ns = 0;
    uint64_t    updated_ns = 0;
};

struct EscalationConfig {
    bool        enabled = false;
    std::string queue_path;
    std::string catalog_path;
    std::string current_model;
    uint64_t    min_context_tokens = 16'384;

    /* Optional cloud fallback after the local ladder is exhausted. Disabled
     * by default; the daemon enables it only with an available OpenCode Go
     * credential so local inference remains primary and cloud use is sparse
     * (one active cloud work item, bounded total per run). */
    bool        cloud_fallback_enabled = false;
    bool        cloud_fallback_credentials_available = false;
    std::string cloud_fallback_provider = "opencode-go";
    std::string cloud_fallback_model = "deepseek-v4.1-flash";
    uint32_t    cloud_max_active = 1;
    uint32_t    cloud_max_total = 2;
};

/* Parses config/model_catalog.tsv: one model per line,
 *   name <TAB> provider <TAB> rank <TAB> context_tokens
 *        [<TAB> notes [<TAB> roles]]
 * The notes column is optional; the roles column is an optional 6th TSV
 * column of comma-separated tokens (whitespace trimmed). Blank lines and '#'
 * comments ignored. Errors are typed NODATA strings. */
bool load_model_catalog(const std::string& path, std::vector<CatalogModel>* out,
                        std::string* err = nullptr);

/* Strictly-better candidate for `current_model` with context >= min_context.
 * Selects the next rung (lowest rank strictly above current; ties by name).
 * Missing current model rank is NODATA:model-not-in-catalog; no better
 * candidate sets *nodata = "NODATA:no-better-catalog-model:<current>". */
std::string select_next_catalog_model(const std::vector<CatalogModel>& catalog,
                                      const std::string& current_model,
                                      uint64_t min_context_tokens,
                                      std::string* nodata = nullptr);

/* Load/save the persistent queue (last state wins per entry id). A missing
 * file is an empty queue (true); malformed rows are typed errors. */
bool load_escalation_queue(const std::string& path, std::vector<EscalationEntry>* out,
                           std::string* err = nullptr);
bool save_escalation_queue(const std::string& path,
                           const std::vector<EscalationEntry>& entries,
                           std::string* err = nullptr);

EscalationEntry* find_escalation_for_work(std::vector<EscalationEntry>& entries,
                                          const std::string& work_id,
                                          const std::string& goal_id);

} // namespace cyber::meta
