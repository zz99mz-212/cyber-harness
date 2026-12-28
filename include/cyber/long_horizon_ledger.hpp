#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace cyber::horizon {

struct EpochCheckpoint {
    uint64_t epoch_index = 0;
    std::string epoch_id;
    std::string branch_id;
    std::string parent_sha256; // "GENESIS" for root
    std::string kv_prefix_hash;
    std::vector<std::string> verified_invariants;
    std::vector<std::string> falsified_dead_ends;
    std::vector<std::string> open_obligations;
    std::vector<std::string> active_hypotheses;
    uint64_t tokens_spent = 0;
    uint64_t tokens_budget = 0;
    bool pruned = false;
    std::string prune_reason;
    std::string receipt_sha256; // deterministic SHA-256 over all fields above
};

/* Rolling cross-epoch drift detector (LH-03).  Metric families are
 * deterministic means over finite samples only; a threshold crossing emits
 * "RED:drift-detected".  Too few samples (or all-non-finite telemetry) yields
 * the typed "NODATA:no-drift-telemetry" status instead of a synthetic pass. */
struct DriftPolicy {
    bool        enabled                      = false; // default no-op safe
    std::size_t baseline_samples             = 4;
    std::size_t window_samples               = 4;
    std::size_t min_samples                  = 2;
    double      accuracy_drop_threshold      = 0.10;
    double      kl_increase_threshold        = 0.20;
    double      entropy_drop_threshold       = 0.50;
    double      contradiction_rate_increase_threshold = 0.15;
};

struct DriftObservation {
    uint64_t                    epoch_index = 0;
    std::string                 branch_id;
    std::optional<double>       accuracy;
    std::optional<double>       kl_divergence;
    std::optional<double>       entropy;
    std::optional<double>       contradiction_rate;
};

struct DriftSnapshot {
    std::string status = "NODATA:no-drift-telemetry";
    bool        alert  = false;
    std::size_t observations_considered = 0;
    std::size_t baseline_observations   = 0;
    std::size_t window_observations     = 0;
    std::size_t evaluated_families      = 0;

    std::optional<double> baseline_accuracy;
    std::optional<double> window_accuracy;
    std::size_t           accuracy_samples = 0;
    bool                  accuracy_alert   = false;

    std::optional<double> baseline_kl_divergence;
    std::optional<double> window_kl_divergence;
    std::size_t           kl_divergence_samples = 0;
    bool                  kl_divergence_alert   = false;

    std::optional<double> baseline_entropy;
    std::optional<double> window_entropy;
    std::size_t           entropy_samples = 0;
    bool                  entropy_alert   = false;

    std::optional<double> baseline_contradiction_rate;
    std::optional<double> window_contradiction_rate;
    std::size_t           contradiction_rate_samples = 0;
    bool                  contradiction_rate_alert   = false;

    std::vector<std::string> tripped_metrics;
    std::string              reason;
};

/* Deterministic invariant-preserving compaction policy (LH-01/02).  When
 * enabled, each branch is folded into a sealed compaction anchor epoch that
 * carries the deduplicated verified invariants and falsified dead ends of the
 * dropped prefix plus the pre-compaction tip/genesis SHA-256 anchors, followed
 * by the most recent keep_recent_epochs checkpoints re-sealed into one valid
 * hash chain.  Disabled is a strict no-op. */
struct CompactionPolicy {
    bool        enabled                     = false; // default no-op safe
    std::size_t keep_recent_epochs          = 16;
    std::size_t trigger_epochs              = 0;     // 0 = explicit compact() only
    bool        compact_on_checkpoint       = false;
    bool        preserve_invariants         = true;
    bool        preserve_dead_ends          = true;
    bool        preserve_checkpoint_anchors = true;
};

struct CompactionResult {
    bool        compacted = false;
    std::string status = "OK:no-op";
    std::size_t epochs_before = 0;
    std::size_t epochs_after  = 0;
    std::size_t branches_compacted = 0;
    std::size_t invariants_preserved = 0;
    std::size_t dead_ends_preserved  = 0;
    std::string pre_compaction_tip_sha256;
    std::string post_compaction_tip_sha256;
};

struct CarryoverPack {
    std::string text;
    std::size_t invariants_kept = 0;
    std::size_t invariants_total = 0;
    std::size_t dead_ends_kept = 0;
    std::size_t dead_ends_total = 0;
    std::size_t obligations_kept = 0;
    std::size_t hypotheses_kept = 0;
    bool all_invariants_preserved = false;
    bool all_dead_ends_preserved = false;
    bool over_budget_truncated = false;
};

class LongHorizonLedger {
public:
    static constexpr std::string_view kGenesisHash = "GENESIS";

    // Deterministic canonical SHA-256 over every field of EpochCheckpoint
    // preceding receipt_sha256. Uses length-prefixed framing so field
    // boundaries cannot collide.
    static std::string compute_receipt_sha256(const EpochCheckpoint& ep);

    bool commit_epoch(EpochCheckpoint ep, std::string* err = nullptr);
    bool append_epoch(EpochCheckpoint ep, std::string* err = nullptr);
    bool checkpoint(EpochCheckpoint ep, std::string* err = nullptr);

    /* Drift detector (LH-03).  record_drift_observation appends one telemetry
     * sample; detect_drift evaluates the deterministic rolling window.  When a
     * DriftPolicy is enabled on an owned ledger, commit_epoch/checkpoint refresh
     * last_drift_snapshot() after every append (disabled = no-op). */
    bool record_drift_observation(DriftObservation obs, std::string* err = nullptr);
    const std::vector<DriftObservation>& drift_observations() const noexcept {
        return drift_observations_;
    }
    DriftSnapshot detect_drift(const DriftPolicy& policy) const;
    void set_drift_policy(const DriftPolicy& policy) noexcept { drift_policy_ = policy; }
    const DriftPolicy& drift_policy() const noexcept { return drift_policy_; }
    const DriftSnapshot& last_drift_snapshot() const noexcept { return last_drift_snapshot_; }

    /* Compaction (LH-02).  compact() verifies the incoming chain, preserves
     * pinned invariants/dead ends and checkpoint anchors, and rejects any
     * tampered state.  set_compaction_policy enables optional auto-compaction
     * on append (default disabled = no-op). */
    bool compact(const CompactionPolicy& policy, std::string* err = nullptr);
    void set_compaction_policy(const CompactionPolicy& policy) noexcept {
        compaction_policy_ = policy;
    }
    const CompactionPolicy& compaction_policy() const noexcept { return compaction_policy_; }
    const CompactionResult& last_compaction_result() const noexcept {
        return last_compaction_result_;
    }

    bool fork_branch(const std::string& parent_epoch_id,
                     const std::string& new_branch_id,
                     std::string* err = nullptr);

    // Promotes ONLY verified_invariants and falsified_dead_ends (deduplicated)
    // from src_branch into dst_branch. Unverified active_hypotheses and
    // open_obligations from src_branch are never leaked into dst_branch.
    bool merge_verified_branch(const std::string& src_branch,
                               const std::string& dst_branch,
                               uint64_t merge_tokens_budget,
                               std::string* err = nullptr);

    bool prune_falsified_branch(const std::string& branch_id,
                                const std::string& reason,
                                std::string* err = nullptr);

    // Recomputes every epoch's receipt_sha256 and verifies every parent_sha256
    // link, epoch index, budget bound, and prune immutability invariant.
    // Fails closed on any single-field tamper.
    bool verify_chain(std::string* err = nullptr) const;

    // Anti-amnesia priority order:
    //   1. verified_invariants
    //   2. falsified_dead_ends
    //   3. open_obligations
    //   4. active_hypotheses
    // Never silently drops invariants; reports exact preservation flags.
    CarryoverPack compile_epoch_carryover(const std::string& branch_id,
                                          std::size_t max_chars) const;

    std::string to_jsonl() const;
    bool load_jsonl(std::string_view jsonl, std::string* err = nullptr);
    bool save_jsonl(const std::string& path, std::string* err = nullptr) const;
    bool load_jsonl_file(const std::string& path, std::string* err = nullptr);

    const std::vector<EpochCheckpoint>& epochs() const noexcept { return epochs_; }

    std::optional<EpochCheckpoint> branch_tip(const std::string& branch_id) const;
    bool is_branch_pruned(const std::string& branch_id) const;

private:
    void rebuild_indices();
    void append_sealed(EpochCheckpoint ep);
    bool apply_policies_after_append(std::string* err);
    void collect_branch_facts(const std::string& branch_id,
                              std::size_t max_epoch_index,
                              std::vector<std::string>& invariants,
                              std::vector<std::string>& dead_ends) const;

    std::vector<EpochCheckpoint> epochs_;
    std::unordered_map<std::string, std::size_t> epoch_index_by_id_;
    std::unordered_map<std::string, std::size_t> branch_tip_index_;
    std::unordered_map<std::string, bool> branch_pruned_;

    std::vector<DriftObservation> drift_observations_;
    DriftPolicy drift_policy_;
    CompactionPolicy compaction_policy_;
    DriftSnapshot last_drift_snapshot_;
    CompactionResult last_compaction_result_;
};

} // namespace cyber::horizon
