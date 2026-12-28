#pragma once

/*
 * Wave 2 (PH2) dispatch cost ledger.
 *
 * One append-only row per model dispatch, deduplicated by content SHA-256.
 * Rows are stored in SQLite through the dynamic loader wrapper
 * (cyber/sqlite_dyn.hpp); there is no update or delete entry point.
 *
 * Every row carries provider, model, task class and goal, so cost and token
 * aggregation can be attributed without a second table. A dispatch whose cost
 * is unknown must be recorded with cost_estimate = 0 and a caller-side NODATA
 * marker in the reason field of its receipt, never silently omitted.
 *
 * Cached prompt tokens are a SUBSET of prompt_tokens, not an addition to them:
 * prompt_tokens is what the provider billed as input and cached_tokens says how
 * much of that was served from a prefix cache (usually at a lower rate). They
 * are stored and reported separately so cost math can price the cached part
 * correctly and token totals never count a cached token twice.
 *
 * A failed dispatch (exit_code != 0) is a row like any other: it is kept, its
 * spent tokens/cost stay in the ledger totals, and it is counted as a failure -
 * never folded into the success count.
 */

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

struct sqlite3;

namespace cyber::control {

struct DispatchRecord {
    std::string id;
    std::string provider;
    std::string model;
    std::string task_class;
    std::string goal_id;
    uint64_t    prompt_tokens     = 0; /* total input tokens, cached included */
    uint64_t    cached_tokens     = 0; /* subset of prompt_tokens served from cache */
    uint64_t    completion_tokens = 0;
    uint64_t    reasoning_tokens  = 0;
    double      cost_estimate    = 0.0;
    uint64_t    elapsed_ms       = 0;
    int         exit_code        = 0;
    std::string sha256;

    bool succeeded() const noexcept { return exit_code == 0; }

    /* prompt_tokens minus the cached part, clamped at zero so a malformed
     * cached_tokens > prompt_tokens can never underflow. */
    uint64_t uncached_prompt_tokens() const noexcept {
        return prompt_tokens > cached_tokens ? prompt_tokens - cached_tokens : 0;
    }
};

/* Per-token prices. A cached prompt token is billed at
 * cached_prompt_per_token instead of prompt_per_token. */
struct PriceSheet {
    double prompt_per_token        = 0.0;
    double cached_prompt_per_token = 0.0;
    double completion_per_token    = 0.0;
    double reasoning_per_token     = 0.0;
};

/* Cost of one dispatch under a price sheet. The prompt is split into its
 * uncached and cached parts, so a cached token is charged exactly once and
 * cached_tokens > prompt_tokens is clamped rather than billed twice. */
double estimate_cost(const DispatchRecord& rec, const PriceSheet& prices) noexcept;

/* Whole-ledger sums. `calls == succeeded + failed`; token fields are sums of
 * the stored rows (cached_tokens is already a subset of prompt_tokens) and
 * `cost` includes the cost spent by failed calls. */
struct DispatchTotals {
    uint64_t calls             = 0;
    uint64_t succeeded         = 0;
    uint64_t failed            = 0;
    uint64_t prompt_tokens     = 0;
    uint64_t cached_tokens     = 0;
    uint64_t completion_tokens = 0;
    uint64_t reasoning_tokens  = 0;
    double   cost              = 0.0;
};

class DispatchLedger {
public:
    DispatchLedger() = default;
    ~DispatchLedger();

    DispatchLedger(const DispatchLedger&)            = delete;
    DispatchLedger& operator=(const DispatchLedger&) = delete;

    /* Opens (creating if needed) a writable ledger and ensures the schema. */
    bool open(const std::string& path, std::string& err);

    /* Opens an existing ledger read-only. record() refuses in this mode. */
    bool open_readonly(const std::string& path, std::string& err);

    bool is_open() const noexcept { return db_ != nullptr; }
    bool is_readonly() const noexcept { return readonly_; }
    void close() noexcept;

    /* Appends one dispatch. The dedupe key is sha256 (computed from the record
     * fields when empty). Returns the stored row id; a duplicate sha returns
     * the already-stored id and writes nothing. Empty string on error. */
    std::string record(const DispatchRecord& rec, std::string& err);

    /* Aggregate views. Empty maps / zeroed totals when the ledger is not open. */
    std::map<std::string, double>         cost_per_provider() const;
    std::map<std::string, uint64_t>       tokens_per_task_class() const;
    std::map<std::string, DispatchTotals> totals_per_provider() const;
    DispatchTotals                       totals() const;

    /* Most recent `n` rows, newest first. */
    std::vector<DispatchRecord> recent(std::size_t n) const;

    /* Row count, 0 when not open. */
    std::size_t size() const;

    /* Copies/merges rows into another ledger database (append-only, dedupe by
     * sha). load() imports from such a snapshot into this open ledger. */
    bool save(const std::string& path) const;
    bool save(const std::string& path, std::string& err) const;
    bool load(const std::string& path);
    bool load(const std::string& path, std::string& err);

private:
    sqlite3* db_       = nullptr;
    bool     readonly_ = false;
};

} // namespace cyber::control
