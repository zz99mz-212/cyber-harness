#pragma once

/* ============================================================================
 * Model portfolio - dynamic per-task local model ranking (cyber::fleet)
 *
 * The operator catalog (config/model_catalog.tsv) lists local models with an
 * escalation rank, a context window, optional notes and optional role tokens.
 * A static rank ladder is right for escalation (walk strictly upward when a
 * model is exhausted) but wrong for ordinary task routing: it would lock every
 * task onto one model. The portfolio turns the catalog + live per-model
 * observations (ModelTuner success/latency) into a deterministic task-ranked
 * candidate list.
 *
 * Task-role classification (lowercase prefix match on task_class):
 *   pipeline.synthesis / pipeline.repair / codegen / edit -> "code"
 *   conductor.deliberate / deliberate / reason          -> "reason"
 *   ideation / research / plan / architect              -> "research"
 *   classify / summar / extract                         -> "classify"
 *   anything else                                       -> "general"
 *
 * Scoring (all parts documented and deterministic; score sorted desc, then
 * model name asc, then provider asc):
 *
 *   catalog rank prior   +clamp(0.08 * rank, 0, 8)      small tiebreak only;
 *                                                       escalation rank never
 *                                                       dominates task affinity
 *   role affinity        +30 direct role token match
 *                        +18 alias match (code:repair, reason:deep,
 *                            research:architecture)
 *                        +10 classify fast/draft bonus (and a fast/draft-only
 *                            classify model gets +10 instead of mismatch)
 *                        +8  "general" token (small positive)
 *                        -10 mismatch when tagged roles exist but none match
 *                         0  untagged (roles empty = unknown, not mismatch)
 *   context headroom     +3 * free_tokens / window (0..3, minor)
 *   context exclusion    cataloged model whose catalog context_tokens is less
 *                        than the request is omitted from the ranking
 *   long-context         +6 when context_tokens > 32768 and roles contain
 *                        "long-context" (research/reason deep-context work)
 *   reason deep          +8 when task role is reason and roles contain "deep"
 *   research architecture +8 when task role is research and roles contain
 *                        "architecture"
 *   slow workload guard  -min(40.0, 0.005 * context_tokens) when roles contain
 *                        "slow" (partial-offload / looped models that are
 *                        useful for short prompts but too slow for long ones);
 *                        the reason carries slow=...
 *   small-model prior    +8 when roles contain "small" (1.2B-4B local models
 *                        are preferred when they fit and are not slow-guarded,
 *                        so harness scaffolding carries capability instead of
 *                        defaulting to a larger model); reason carries
 *                        +small(+8.00)
 *   observations (>0)    +18 * clamp(success_rate, 0, 1)
 *                        -min(6.0, latency_ms / 1000.0)  bounded latency cost
 *   observations (==0)   +5 exploration prior
 *   exploration UCB      exploration * sqrt(ln(total_pulls + 2) / (pulls + 1))
 *                        total_pulls = sum of effective pulls across the
 *                        observations passed in; pulls defaults to observations
 *
 * Catalog treatment: a candidate with a catalog entry is scored as above.
 * A candidate absent from the catalog (including models on non-cyber_llama
 * providers) receives score 0, cataloged=false, the typed reason
 * "NODATA:model-not-in-catalog:<model>", and sorts AFTER all cataloged
 * models. Missing/unreadable catalogs disable the portfolio with a typed
 * NODATA error; callers (ModelRouter) fall back to their static model pick.
 * ========================================================================== */

#include "cyber/model_escalation.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::fleet {

/* Live per-model observation supplied by the caller (typically read from
 * ModelTuner::state). pulls may equal observations; pulls == 0 falls back to
 * observations for the UCB denominator. */
struct ModelObservation {
    std::string provider;
    std::string model;
    uint32_t    observations = 0;
    uint32_t    pulls        = 0;
    double      success_rate = 0.0;
    double      latency_ms   = 0.0;
};

/* One ranked candidate. reason carries every score part:
 * catalog_rank, roles match/mismatch, ctx_headroom, observed success/latency,
 * explore. */
struct ModelRank {
    std::string provider;
    std::string model;
    double      score        = 0.0;
    std::string role;        /* classified task role for the request */
    bool        cataloged    = false;
    int         catalog_rank = 0;
    std::string reason;
};

class ModelPortfolio {
public:
    static constexpr double kDefaultExploration = 1.0;

    /* Loads the catalog via cyber::meta::load_model_catalog(). On failure the
     * portfolio is disabled, catalog is cleared, and err (and nodata()) carry
     * the typed NODATA reason. */
    bool load(const std::string& catalog_path, std::string* err = nullptr);

    bool loaded() const noexcept { return loaded_; }
    std::size_t size() const noexcept { return catalog_.size(); }
    const std::string& catalog_path() const noexcept { return catalog_path_; }
    const std::string& nodata() const noexcept { return nodata_; }
    const std::vector<cyber::meta::CatalogModel>& catalog() const noexcept {
        return catalog_;
    }
    const cyber::meta::CatalogModel* find(std::string_view provider,
                                          std::string_view model) const noexcept;

    /* Documented task-role classification (see header comment). */
    static std::string task_role(std::string_view task_class);

    /* Ranks every candidate that fits context_tokens for `provider` under
     * `task_class`, using the supplied observations. Returns empty when the
     * portfolio is not loaded or every candidate is excluded by catalog
     * context. Deterministic: same inputs always produce the same order,
     * scores and reasons. Negative/NaN exploration is treated as 0. */
    std::vector<ModelRank> rank(std::string_view task_class,
                                uint64_t context_tokens,
                                std::string_view provider,
                                const std::vector<std::string>& candidates,
                                const std::vector<ModelObservation>& observations,
                                double exploration = kDefaultExploration) const;

private:
    std::vector<cyber::meta::CatalogModel> catalog_;
    std::string                            catalog_path_;
    std::string                            nodata_ = "NODATA:model-portfolio-not-loaded";
    bool                                   loaded_ = false;
};

} // namespace cyber::fleet
