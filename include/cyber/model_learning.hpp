#pragma once

/*
 * cyber::learn - learning from the harness's own model usage.
 *
 * This is a data pipeline and a routing policy, NOT a claim of intelligence.
 * It has three jobs:
 *
 *   1. ModelRunLedger records every model run with its outcome, cost and a
 *      receipt-backed reward.  It stores hashes and metadata only - never the
 *      prompt or the response text - so the ledger is safe to persist.
 *   2. RouterPolicy learns which model to steer to per task class from the
 *      observed rewards (UCB-style arm selection).
 *   3. select_distill_examples / export_distill_manifest turn successful runs
 *      into a distillation corpus manifest that the model lab can consume.
 *
 * Honesty contract:
 *   - a run is "sealed" | "rejected" | "NODATA:<reason>"; nothing else;
 *   - only sealed, receipt-backed runs are ever exported for distillation;
 *   - the router reports measured arm statistics; it is never described as
 *     having learned anything without them.
 *
 * Determinism: every ordering here is explicit (lexicographic model id,
 * reward-then-sha for distillation, sorted rows for the digest), so identical
 * inputs produce identical outputs.
 */

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::learn {

/* ------------------------------------------------------------------ */
/* Shared vocabulary                                                   */
/* ------------------------------------------------------------------ */

inline constexpr const char* kSealedOutcome   = "sealed";
inline constexpr const char* kRejectedOutcome = "rejected";
inline constexpr const char* kAnsweredOutcome = "answered";
inline constexpr const char* kNodataPrefix    = "NODATA:";

/* True for exactly 64 lowercase/uppercase hex characters. */
bool is_sha256_hex(std::string_view hex) noexcept;

/* True when outcome is "sealed", "rejected" or "NODATA:<reason>". */
bool is_known_outcome(std::string_view outcome) noexcept;

/* ------------------------------------------------------------------ */
/* Run ledger                                                          */
/* ------------------------------------------------------------------ */

struct ModelRun {
    std::string run_id, provider, model, task_class;
    std::string prompt_sha256, response_sha256, context_sha256;
    uint32_t    tokens_in = 0, tokens_out = 0;
    double      latency_ms = 0.0, cost = 0.0;
    std::string outcome; /* "sealed" | "rejected" | "NODATA:<reason>" */
    double      reward = 0.0;
    uint64_t    ts_ns = 0;
};

/*
 * A SQLite-backed ledger of model runs (its own database, never the control
 * plane's).
 *
 * record() rejects:
 *   - an empty run_id;
 *   - an empty or non-64-hex prompt_sha256;
 *   - a non-empty response_sha256/context_sha256 that is not 64-hex;
 *   - an unknown outcome;
 *   - a non-finite reward/latency/cost;
 *   - a duplicate run_id.
 * An empty response_sha256 or context_sha256 is allowed (a failed call may
 * have no response); they are never invented.
 *
 * all() is ordered by run_id.  digest() is SHA-256 over the canonical,
 * field-separated, run_id-sorted rows; an unopened or empty ledger digests the
 * empty stream.
 */
class ModelRunLedger {
public:
    ModelRunLedger();
    ~ModelRunLedger();

    ModelRunLedger(const ModelRunLedger&) = delete;
    ModelRunLedger& operator=(const ModelRunLedger&) = delete;
    ModelRunLedger(ModelRunLedger&&) noexcept;
    ModelRunLedger& operator=(ModelRunLedger&&) noexcept;

    bool open(const std::string& path, std::string* err = nullptr);
    void close() noexcept;
    bool is_open() const noexcept;

    bool record(const ModelRun& run, std::string* err = nullptr);

    std::vector<ModelRun> all() const;
    std::vector<ModelRun> by_task_class(const std::string& task_class) const;

    std::string digest() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/* ------------------------------------------------------------------ */
/* Routing policy                                                      */
/* ------------------------------------------------------------------ */

struct ArmStats {
    std::string model;
    uint32_t    pulls = 0;
    double      mean_reward = 0.0;
    double      ucb = 0.0;
};

/*
 * UCB exploration constant, used as
 *
 *   ucb(arm) = mean_reward + c * sqrt(ln(total_pulls) / pulls)
 *
 * with c = kDefaultExploration.  The default is sqrt(2), the classical UCB1
 * constant for rewards in [0, 1].  It is configurable and saved with the
 * policy.  An untried arm has ucb = +infinity, so untried arms are always
 * selected first.
 */
inline constexpr double kDefaultExploration = 1.4142135623730951;

/*
 * Deterministic UCB arm selection per task class.
 *
 *   - untried arms first, tie-broken by lexicographic model id;
 *   - then the highest ucb, tie-broken by lexicographic model id;
 *   - no arms for a task class -> its fallback model (may be empty).
 *
 * Arms must be registered (add_arm) or observed before choose() can select
 * them.  Given the same observations in any order, choose() and stats() return
 * the same result.
 */
class RouterPolicy {
public:
    explicit RouterPolicy(double exploration = kDefaultExploration);

    void add_arm(const std::string& task_class, const std::string& model);
    void observe(const std::string& task_class, const std::string& model,
                 double reward);
    void set_fallback(const std::string& task_class, const std::string& model);

    std::string choose(const std::string& task_class) const;
    std::vector<ArmStats> stats(const std::string& task_class) const;

    double exploration() const noexcept { return exploration_; }

    bool save(const std::string& path, std::string* err = nullptr) const;
    bool load(const std::string& path, std::string* err = nullptr);

private:
    struct Arm {
        uint32_t pulls = 0;
        double   total = 0.0;
    };
    struct TaskData {
        std::map<std::string, Arm> arms;
        std::string               fallback;
    };

    std::map<std::string, TaskData> tasks_;
    double                         exploration_ = kDefaultExploration;
};

/* ------------------------------------------------------------------ */
/* Distillation export                                                 */
/* ------------------------------------------------------------------ */

struct DistillExample {
    std::string task_class, prompt_sha256, response_sha256;
    double      reward = 0.0;
};

/*
 * Select distillation examples from `ledger` for one task class.
 *
 * A run qualifies only when it is outcome == "sealed", has a finite reward
 * >= min_reward, and has 64-hex prompt and response hashes (a receipt-backed
 * success).  Examples are deduplicated by (prompt_sha256, response_sha256),
 * ordered by reward descending then prompt sha then response sha, and capped at
 * max_n (max_n == 0 yields none).
 */
std::vector<DistillExample> select_distill_examples(const ModelRunLedger& ledger,
                                                    const std::string& task_class,
                                                    double min_reward,
                                                    size_t max_n);

/*
 * Canonical JSONL manifest:
 *
 *   line 1:  {"record":"manifest","schema":"cyber.distill.v1",
 *             "producer":"cyber::learn","examples":N,
 *             "task_classes":[...],"reward_mean":...,"reward_min":...,
 *             "reward_max":...}
 *   line k:  {"record":"example","task_class":"...","prompt_sha256":"...",
 *             "response_sha256":"...","reward":...}
 *
 * Keys are in fixed order with no whitespace.  Counts and reward statistics
 * are derived only from the examples passed in; with no examples the reward
 * statistics are JSON null (typed absence, not zero).
 */
std::string export_distill_manifest(const std::vector<DistillExample>& examples);

/* ------------------------------------------------------------------ */
/* Learning Ladder L0-L4 (tessera-pro discipline, Plan 30 W8/U06)      */
/* ------------------------------------------------------------------ */

/*
 * The ladder separates what was measured from what may be claimed:
 *
 *   L0_Retrieval     few-shot context / exact recall - NOT learning
 *   L1_Readout       adapter or readout calibration  - NOT learning
 *   L2_ModelLearning bare-model holdout bpb gain over an un-augmented
 *                    control (retrieval OFF), >= 3 matched seeds, with the
 *                    one-sided confidence bound clear of 0
 *   L3_Transfer      the L2 gain also holds on a disjoint task holdout
 *   L4_Consolidation L3 plus retention: held-out task B does not degrade
 *                    beyond the declared tolerance after adapting on A
 *
 * A "learned" claim (claimed level >= L2) backed only by L0 retrieval is
 * rejected as RED:l0-called-learning; only L1 readout evidence is
 * RED:l1-called-learning.  A noisy or single-seed gain is
 * NODATA:insufficient-evidence, never L2.
 */
enum class LearningLevel : uint8_t {
    L0_Retrieval = 0,
    L1_Readout = 1,
    L2_ModelLearning = 2,
    L3_Transfer = 3,
    L4_Consolidation = 4,
};

const char* learning_level_name(LearningLevel level) noexcept;

/* Learning begins at L2; L0 and L1 are never called learning. */
bool learning_level_is_learning(LearningLevel level) noexcept;

/* Minimum matched seeds before an L2 (or higher) promotion is admissible. */
inline constexpr size_t kMinPromotionSeeds = 3;

/*
 * Measurements handed to the classifier.  Every bpb vector is bits-per-byte
 * on held-out bytes; entries are paired by seed (same index = same seed).
 * `control_*` is the bare model with retrieval OFF and no local update;
 * `candidate_*` is the model after the update.
 */
struct LadderEvidence {
    /* L0 - retrieval / few-shot context. */
    bool   retrieval_active = false;
    double retrieval_accuracy_gain = 0.0;

    /* L1 - adapter / readout calibration. */
    bool   readout_calibrated = false;
    double readout_gain = 0.0;

    /* L2 - bare-model holdout comparison.  A positive gain is
     * control - candidate (lower bpb is better). */
    bool                has_bare_model_control = false;
    bool                retrieval_off = false;
    std::vector<double> control_bpb;
    std::vector<double> candidate_bpb;
    double              sesoi_bpb = 0.01;  /* pre-registered smallest effect */
    double              confidence = 0.95; /* one-sided */

    /* L3 - transfer to a disjoint task holdout. */
    bool                has_transfer_holdout = false;
    std::vector<double> transfer_control_bpb;
    std::vector<double> transfer_candidate_bpb;

    /* L4 - consolidation: retention on task B after adapting on task A.
     * A positive delta is degradation (bpb went up). */
    bool                has_retention_holdout = false;
    std::vector<double> retention_before_bpb;
    std::vector<double> retention_after_bpb;
    double              forgetting_tolerance_bpb = 0.02;
};

struct LadderVerdict {
    LearningLevel highest = LearningLevel::L0_Retrieval;
    LearningLevel claimed_level = LearningLevel::L0_Retrieval;
    bool   claimed_learning = false;
    bool   accepted = false;
    bool   is_learning = false;
    size_t seeds = 0;
    double sesoi_bpb = 0.0;
    double gain_bpb = 0.0;
    double gain_ci_lo = 0.0;
    double gain_ci_hi = 0.0;
    double transfer_gain_bpb = 0.0;
    double transfer_ci_lo = 0.0;
    double forgetting_delta_bpb = 0.0;
    double forgetting_ci_hi = 0.0;
    bool   anti_forgetting_ok = false;
    /* PROMOTED:<level> | CLASSIFIED:<level> | RED:<reason> |
     * NODATA:<reason> | QUARANTINED:<reason>. */
    std::string status;
    std::string reason;
    /* SHA-256 over the canonical evidence + verdict fields; identical input
     * yields an identical receipt. */
    std::string receipt_sha256;
};

/*
 * Classifies `claimed_level` against the evidence.  A claim of L2 or higher
 * is a learning claim and needs bare-model holdout evidence; L0/L1 claims are
 * classified but never promoted to learning.  The returned `status` is the
 * typed decision and `receipt_sha256` is deterministic.
 */
LadderVerdict classify_learning_claim(const LadderEvidence& evidence,
                                      LearningLevel claimed_level);

/* ------------------------------------------------------------------ */
/* Demonstration (no LLM is called)                                     */
/* ------------------------------------------------------------------ */

struct DemoReport {
    std::string           task_class;
    std::string           strong_model;
    std::string           weak_model;
    uint32_t              pulls = 0;
    std::vector<ArmStats> arms;
    std::string           chosen;
    size_t                sealed_runs = 0;
    size_t                rejected_runs = 0;
    size_t                distill_examples = 0;
    std::string           manifest;
    /* "CONVERGED" only when the router chooses the strong arm and the strong
     * arm's measured mean reward exceeds the weak arm's; otherwise a typed
     * "NODATA:<reason>". */
    std::string verdict;
};

/*
 * Toy arithmetic string-rewriting task: a deterministic expression is solved
 * correctly with probability p per model (p_strong > p_weak), the runs are
 * recorded in an in-memory ledger, the router observes the rewards, and the
 * sealed examples are exported.  The measured arm statistics are returned.
 */
DemoReport run_learning_demo(uint32_t pulls = 400, uint64_t seed = 0xC1BE2026ULL);

} // namespace cyber::learn
