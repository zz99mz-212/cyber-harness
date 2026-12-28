#pragma once

/* ============================================================================
 * U05 - Bayesian Expected Value of Information scheduler (MEM-10).
 *
 * Static round-robin / FIFO goal selection spends the same budget on a leaf
 * goal as on a bottleneck that unblocks ten downstream goals. This module
 * ranks work by expected information per unit cost and keeps an anytime-valid
 * e-process per work item so an arm that keeps failing is stopped without
 * "peeking" inflation.
 *
 * Belief model (MEM-10): Beta(alpha, beta) success posterior, updated after
 * every seal / refusal. The e-process is the Beta-Bernoulli mixture martingale
 * (Jeffreys predictive alternative vs the p0 = 1/2 null): its running product
 * is a nonnegative supermartingale under the null, so e_value >= 20 is
 * evidence at family-wise level 0.05 at *any* stopping time.
 *
 * Pure, deterministic, O(N log N), allocation-bounded. No clock, no RNG.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::belief {

/* Null success rate the e-process tests against. */
inline constexpr double kNullSuccessRate = 0.5;
/* 1 / alpha with alpha = 0.05: reject the null once the e-value reaches it. */
inline constexpr double kEProcessStopThreshold = 20.0;
/* Token cost is converted to seconds with this conservative throughput. */
inline constexpr double kTokensPerSecond = 100.0;

/* One arm's Beta-Bernoulli posterior + e-process state. */
struct BetaBelief {
    double   alpha{1.0};
    double   beta{1.0};
    double   log_e_value{0.0};
    uint32_t observations{0};
    uint32_t successes{0};
    uint32_t failures{0};
    uint32_t consecutive_failures{0};

    double posterior_mean() const noexcept { return alpha / (alpha + beta); }
    double posterior_variance() const noexcept {
        const double a = alpha, b = beta, s = a + b;
        return (a * b) / (s * s * (s + 1.0));
    }
    double e_value() const noexcept;
    bool   e_process_stopped() const noexcept {
        return e_value() >= kEProcessStopThreshold;
    }

    /* One sealed/refused outcome: posterior update + e-process increment. */
    void observe(bool success) noexcept;
};

/* Append-only, thread-safe belief/evidence ledger.
 *
 * Persistence format (one record per line, stable and machine-readable):
 *   v1 <escaped-work-id> <alpha> <beta> <log_e> <obs> <succ> <fail> <cfail>
 * The escaped id round-trips exactly; a malformed line is skipped with a
 * typed reason from load(), never guessed into a belief. */
class BeliefLedger {
public:
    explicit BeliefLedger(std::string path = {}) : path_(std::move(path)) {}

    /* Current belief for an id; the Beta(1,1) prior when it was never seen. */
    BetaBelief prior(std::string_view work_id) const;
    /* Record one outcome and return the updated belief. */
    BetaBelief observe(std::string_view work_id, bool success);
    /* Record a batch (e.g. a replayed receipt) atomically.
     * Ordering inside a batch is failures first, then successes, so the
     * e-process sees the same sequence a live run would have. */
    BetaBelief observe_batch(std::string_view work_id, uint32_t failures, uint32_t successes);
    bool       stopped(std::string_view work_id) const;

    std::vector<std::pair<std::string, BetaBelief>> snapshot() const;
    std::size_t size() const;

    const std::string& path() const { return path_; }

    /* Replay the ledger file (if a path is set). Returns false with *err on a
     * parse failure; valid lines before the failure are kept. */
    bool load(std::string* err = nullptr);
    /* Atomically rewrite the ledger file from memory (temp + rename). */
    bool save(std::string* err = nullptr) const;

private:
    bool append_locked(std::string_view work_id, const BetaBelief& b,
                       std::string* err) const;

    mutable std::mutex                mu_;
    std::map<std::string, BetaBelief> beliefs_;
    std::string                      path_;
};

} // namespace cyber::belief

namespace cyber::control {

/* Ranking input. alpha/beta are the posterior; e_value is the running
 * e-process statistic; unblocks_count is the number of MAG-dependent goals
 * that become dispatchable when this one lands. */
struct BeliefPrior {
    double   alpha{1.0};
    double   beta{1.0};
    double   e_value{1.0};
    uint32_t unblocks_count{0};
    double   est_cost_sec{60.0};
    double   est_cost_tokens{4000.0};
};

/* Non-owning work-id view. The id itself stays in the candidate list the
 * caller handed to rank_by_evi(), so scoring 10k candidates performs no
 * per-candidate string allocation. It converts implicitly to std::string_view
 * (comparison, hashing) and to std::string (callers that need an owning key,
 * e.g. a std::map index). The candidate list must outlive the returned
 * scores. */
class WorkId {
public:
    WorkId() = default;
    WorkId(std::string_view id) noexcept : id_(id) {}

    std::string_view view() const noexcept { return id_; }
    const char*      data() const noexcept { return id_.data(); }
    std::size_t      size() const noexcept { return id_.size(); }
    bool             empty() const noexcept { return id_.empty(); }

    operator std::string_view() const noexcept { return id_; }
    operator std::string() const { return std::string(id_); }

    friend bool operator==(WorkId a, WorkId b) noexcept { return a.id_ == b.id_; }
    friend bool operator!=(WorkId a, WorkId b) noexcept { return a.id_ != b.id_; }
    friend bool operator<(WorkId a, WorkId b) noexcept { return a.id_ < b.id_; }
    friend bool operator==(WorkId a, std::string_view b) noexcept { return a.id_ == b; }
    friend bool operator!=(WorkId a, std::string_view b) noexcept { return a.id_ != b; }
    friend bool operator<(WorkId a, std::string_view b) noexcept { return a.id_ < b; }

private:
    std::string_view id_{};
};

struct EviScore {
    WorkId work_id;
    double evi_per_cost{0.0}; /* EVI / normalized cost, higher = first */
    /* Always false in a rank_by_evi() result: a stopped arm is excluded from
     * the ranking, never promoted. Kept in the schema for callers that build
     * an EviScore themselves. */
    bool e_process_stopped{false};
};

/* Expected value of information per normalized cost:
 *   p            = alpha / (alpha + beta)        posterior success mean
 *   uncertainty  = p * (1 - p)                    information still available
 *   leverage     = 1 + unblocks_count            downstream goals unlocked
 *   cost         = (est_cost_sec + tokens / kTokensPerSecond) / 60 (minutes)
 *   evi          = uncertainty * leverage * (1 + sla_urgency_weight) / cost
 * A stopped e-process (e_value >= kEProcessStopThreshold, whether it stopped
 * on successes or failures) has no expected value of further information:
 * evi_for() returns 0 and rank_by_evi() does not rank the arm at all, so the
 * budget moves away from it deterministically.
 * Deterministic order: evi_per_cost descending, then work_id ascending. */
double evi_for(const BeliefPrior& prior, double sla_urgency_weight = 0.0);

/* Ranks the non-stopped candidates. The result is deterministic across calls
 * and independent of the candidate order (the (score, id) order is total). */
std::vector<EviScore> rank_by_evi(
    std::span<const std::pair<std::string, BeliefPrior>> candidates,
    double sla_urgency_weight);

/* Ledger-aware overload: a work id with recorded evidence takes its
 * alpha/beta/e_value from the ledger, not from the caller's prior. */
std::vector<EviScore> rank_by_evi(
    const belief::BeliefLedger& ledger,
    std::span<const std::pair<std::string, BeliefPrior>> candidates,
    double sla_urgency_weight);

} // namespace cyber::control
