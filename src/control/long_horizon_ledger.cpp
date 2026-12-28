#include "cyber/long_horizon_ledger.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include <algorithm>
#include <cmath>
#include <fstream>
#include <limits>
#include <sstream>
#include <unordered_set>

namespace cyber::horizon {

namespace {

constexpr std::string_view kCanonicalDomain = "cyber.horizon.epoch.v1";
constexpr std::size_t kExpectedEpochFieldCount = 14;

void set_err(std::string* err, std::string_view msg) {
    if (err != nullptr) {
        err->assign(msg);
    }
}

void append_u64_be(std::string& out, uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((value >> shift) & 0xFFu));
    }
}

void append_len_prefixed(std::string& out, std::string_view sv) {
    append_u64_be(out, static_cast<uint64_t>(sv.size()));
    out.append(sv.data(), sv.size());
}

void append_string_vec(std::string& out, const std::vector<std::string>& items) {
    append_u64_be(out, static_cast<uint64_t>(items.size()));
    for (const auto& item : items) {
        append_len_prefixed(out, item);
    }
}

void append_unique(std::vector<std::string>& dst,
                   std::unordered_set<std::string>& seen,
                   const std::string& item) {
    if (seen.insert(item).second) {
        dst.push_back(item);
    }
}

cyber::json::Value make_string(std::string s) {
    cyber::json::Value v;
    v.kind = cyber::json::Value::Kind::String;
    v.text = std::move(s);
    return v;
}

cyber::json::Value make_bool(bool b) {
    cyber::json::Value v;
    v.kind = cyber::json::Value::Kind::Bool;
    v.boolean = b;
    return v;
}

cyber::json::Value make_uint64(uint64_t n) {
    cyber::json::Value v;
    v.kind = cyber::json::Value::Kind::Number;
    v.literal = std::to_string(n);
    v.number = static_cast<double>(n);
    return v;
}

cyber::json::Value make_string_array(const std::vector<std::string>& items) {
    cyber::json::Value arr;
    arr.kind = cyber::json::Value::Kind::Array;
    arr.items.reserve(items.size());
    for (const auto& item : items) {
        arr.items.push_back(make_string(item));
    }
    return arr;
}

bool append_tier(CarryoverPack& pack,
                 std::string_view header,
                 const std::vector<std::string>& items,
                 std::size_t max_chars,
                 std::size_t& kept_counter) {
    if (items.empty()) {
        return true;
    }
    bool header_written = false;
    for (const auto& item : items) {
        std::string line;
        if (!header_written) {
            line.append(header);
            line.push_back('\n');
        }
        line.append("- ");
        line.append(item);
        line.push_back('\n');

        if (pack.text.size() + line.size() > max_chars) {
            pack.over_budget_truncated = true;
            return false;
        }
        pack.text.append(line);
        header_written = true;
        ++kept_counter;
    }
    return true;
}

std::string trim_cr(std::string_view line) {
    if (!line.empty() && line.back() == '\r') {
        line.remove_suffix(1);
    }
    return std::string(line);
}

bool epoch_from_json_object(const cyber::json::Value& obj,
                            EpochCheckpoint& out,
                            std::string* err) {
    if (obj.kind != cyber::json::Value::Kind::Object) {
        set_err(err, "NODATA:horizon-invalid-schema:expected-object");
        return false;
    }
    if (obj.fields.size() != kExpectedEpochFieldCount) {
        set_err(err, "NODATA:horizon-invalid-schema:unexpected-field-count");
        return false;
    }

    const bool ok =
        cyber::json::read_uint64(obj, "epoch_index", &out.epoch_index) &&
        cyber::json::read_string(obj, "epoch_id", &out.epoch_id) &&
        cyber::json::read_string(obj, "branch_id", &out.branch_id) &&
        cyber::json::read_string(obj, "parent_sha256", &out.parent_sha256) &&
        cyber::json::read_string(obj, "kv_prefix_hash", &out.kv_prefix_hash) &&
        cyber::json::read_strings(obj, "verified_invariants", &out.verified_invariants) &&
        cyber::json::read_strings(obj, "falsified_dead_ends", &out.falsified_dead_ends) &&
        cyber::json::read_strings(obj, "open_obligations", &out.open_obligations) &&
        cyber::json::read_strings(obj, "active_hypotheses", &out.active_hypotheses) &&
        cyber::json::read_uint64(obj, "tokens_spent", &out.tokens_spent) &&
        cyber::json::read_uint64(obj, "tokens_budget", &out.tokens_budget) &&
        cyber::json::read_bool(obj, "pruned", &out.pruned) &&
        cyber::json::read_string(obj, "prune_reason", &out.prune_reason) &&
        cyber::json::read_string(obj, "receipt_sha256", &out.receipt_sha256);

    if (!ok) {
        set_err(err, "NODATA:horizon-invalid-schema:missing-or-mistyped-field");
        return false;
    }
    return true;
}

bool is_finite_threshold(double v) {
    return std::isfinite(v) && v >= 0.0;
}

bool has_compaction_anchor_marker(const EpochCheckpoint& ep) {
    static constexpr std::string_view kPrefix = "compaction:pre_tip_sha256=";
    for (const auto& inv : ep.verified_invariants) {
        if (inv.rfind(kPrefix.data(), 0) == 0) {
            return true;
        }
    }
    return false;
}

} // namespace

std::string LongHorizonLedger::compute_receipt_sha256(const EpochCheckpoint& ep) {
    std::string canonical;
    canonical.reserve(256 + ep.epoch_id.size() + ep.branch_id.size() +
                      ep.parent_sha256.size() + ep.kv_prefix_hash.size() +
                      ep.prune_reason.size());
    append_len_prefixed(canonical, kCanonicalDomain);
    append_u64_be(canonical, ep.epoch_index);
    append_len_prefixed(canonical, ep.epoch_id);
    append_len_prefixed(canonical, ep.branch_id);
    append_len_prefixed(canonical, ep.parent_sha256);
    append_len_prefixed(canonical, ep.kv_prefix_hash);
    append_string_vec(canonical, ep.verified_invariants);
    append_string_vec(canonical, ep.falsified_dead_ends);
    append_string_vec(canonical, ep.open_obligations);
    append_string_vec(canonical, ep.active_hypotheses);
    append_u64_be(canonical, ep.tokens_spent);
    append_u64_be(canonical, ep.tokens_budget);
    canonical.push_back(ep.pruned ? static_cast<char>(1) : static_cast<char>(0));
    append_len_prefixed(canonical, ep.prune_reason);
    return cyber::core::sha256_hex(canonical);
}

void LongHorizonLedger::rebuild_indices() {
    epoch_index_by_id_.clear();
    branch_tip_index_.clear();
    branch_pruned_.clear();
    for (std::size_t i = 0; i < epochs_.size(); ++i) {
        const auto& ep = epochs_[i];
        epoch_index_by_id_.emplace(ep.epoch_id, i);
        branch_tip_index_[ep.branch_id] = i;
        if (ep.pruned) {
            branch_pruned_[ep.branch_id] = true;
        }
    }
}

void LongHorizonLedger::append_sealed(EpochCheckpoint ep) {
    ep.epoch_index = static_cast<uint64_t>(epochs_.size());
    ep.receipt_sha256 = compute_receipt_sha256(ep);
    const std::size_t idx = epochs_.size();
    epoch_index_by_id_.emplace(ep.epoch_id, idx);
    branch_tip_index_[ep.branch_id] = idx;
    if (ep.pruned) {
        branch_pruned_[ep.branch_id] = true;
    }
    epochs_.push_back(std::move(ep));
}

void LongHorizonLedger::collect_branch_facts(const std::string& branch_id,
                                             std::size_t max_epoch_index,
                                             std::vector<std::string>& invariants,
                                             std::vector<std::string>& dead_ends) const {
    std::unordered_set<std::string> seen_inv;
    std::unordered_set<std::string> seen_dead;
    const std::size_t limit =
        max_epoch_index < epochs_.size() ? max_epoch_index + 1 : epochs_.size();
    for (std::size_t i = 0; i < limit; ++i) {
        const auto& ep = epochs_[i];
        if (ep.branch_id != branch_id) {
            continue;
        }
        for (const auto& inv : ep.verified_invariants) {
            append_unique(invariants, seen_inv, inv);
        }
        for (const auto& dead : ep.falsified_dead_ends) {
            append_unique(dead_ends, seen_dead, dead);
        }
    }
}

bool LongHorizonLedger::commit_epoch(EpochCheckpoint ep, std::string* err) {
    if (ep.epoch_id.empty()) {
        set_err(err, "NODATA:horizon-empty-epoch-id");
        return false;
    }
    if (ep.branch_id.empty()) {
        set_err(err, "NODATA:horizon-empty-branch-id");
        return false;
    }
    if (epoch_index_by_id_.find(ep.epoch_id) != epoch_index_by_id_.end()) {
        set_err(err, "NODATA:horizon-duplicate-epoch-id");
        return false;
    }
    if (is_branch_pruned(ep.branch_id)) {
        set_err(err, "NODATA:horizon-branch-pruned");
        return false;
    }
    if (ep.tokens_budget > 0 && ep.tokens_spent > ep.tokens_budget) {
        set_err(err, "NODATA:horizon-budget-exhausted");
        return false;
    }

    std::string expected_parent(kGenesisHash);
    const auto tip_it = branch_tip_index_.find(ep.branch_id);
    if (tip_it != branch_tip_index_.end()) {
        expected_parent = epochs_[tip_it->second].receipt_sha256;
    }

    if (ep.parent_sha256.empty()) {
        ep.parent_sha256 = std::move(expected_parent);
    } else if (ep.parent_sha256 != expected_parent) {
        set_err(err, "NODATA:horizon-parent-mismatch");
        return false;
    }

    append_sealed(std::move(ep));
    std::string policy_err;
    if (!apply_policies_after_append(&policy_err)) {
        set_err(err, policy_err.empty() ? "NODATA:horizon-policy-apply-failed" : policy_err);
        return false;
    }
    return true;
}

bool LongHorizonLedger::append_epoch(EpochCheckpoint ep, std::string* err) {
    return commit_epoch(std::move(ep), err);
}

bool LongHorizonLedger::checkpoint(EpochCheckpoint ep, std::string* err) {
    if (!commit_epoch(std::move(ep), err)) {
        return false;
    }
    if (compaction_policy_.enabled && compaction_policy_.compact_on_checkpoint) {
        if (!compact(compaction_policy_, err)) {
            return false;
        }
    }
    if (drift_policy_.enabled) {
        last_drift_snapshot_ = detect_drift(drift_policy_);
    }
    return true;
}

bool LongHorizonLedger::apply_policies_after_append(std::string* err) {
    if (drift_policy_.enabled) {
        last_drift_snapshot_ = detect_drift(drift_policy_);
    }
    if (compaction_policy_.enabled && compaction_policy_.trigger_epochs > 0 &&
        epochs_.size() >= compaction_policy_.trigger_epochs) {
        if (!compact(compaction_policy_, err)) {
            return false;
        }
    }
    return true;
}

bool LongHorizonLedger::record_drift_observation(DriftObservation obs, std::string* err) {
    (void)err;
    drift_observations_.push_back(std::move(obs));
    return true;
}

DriftSnapshot LongHorizonLedger::detect_drift(const DriftPolicy& policy) const {
    DriftSnapshot snap;
    snap.status = "NODATA:no-drift-telemetry";
    snap.alert = false;
    snap.observations_considered = drift_observations_.size();

    if (policy.baseline_samples == 0 || policy.window_samples == 0 ||
        policy.min_samples == 0 ||
        policy.min_samples > policy.baseline_samples ||
        policy.min_samples > policy.window_samples ||
        !is_finite_threshold(policy.accuracy_drop_threshold) ||
        !is_finite_threshold(policy.kl_increase_threshold) ||
        !is_finite_threshold(policy.entropy_drop_threshold) ||
        !is_finite_threshold(policy.contradiction_rate_increase_threshold)) {
        snap.status = "NODATA:horizon-invalid-drift-policy";
        snap.reason = "invalid-drift-policy";
        return snap;
    }

    const std::size_t total = drift_observations_.size();
    if (total == 0) {
        snap.reason = "no-drift-observations";
        return snap;
    }

    const std::size_t baseline_end = std::min(policy.baseline_samples, total);
    std::size_t window_start =
        (total > policy.window_samples) ? (total - policy.window_samples) : 0;
    if (window_start < baseline_end) {
        window_start = baseline_end;
    }
    snap.baseline_observations = baseline_end;
    snap.window_observations = (window_start < total) ? (total - window_start) : 0;

    if (baseline_end < policy.min_samples ||
        snap.window_observations < policy.min_samples) {
        snap.reason = "insufficient-drift-samples";
        return snap;
    }

    auto finite_mean = [&](std::size_t begin, std::size_t end,
                           auto selector, std::size_t* finite_count_out)
        -> std::optional<double> {
        double sum = 0.0;
        std::size_t count = 0;
        for (std::size_t i = begin; i < end; ++i) {
            const auto& opt = selector(drift_observations_[i]);
            if (!opt.has_value()) {
                continue;
            }
            const double v = *opt;
            if (!std::isfinite(v)) {
                continue;
            }
            sum += v;
            if (!std::isfinite(sum)) {
                if (finite_count_out != nullptr) {
                    *finite_count_out = count;
                }
                return std::nullopt;
            }
            ++count;
        }
        if (finite_count_out != nullptr) {
            *finite_count_out = count;
        }
        if (count < policy.min_samples) {
            return std::nullopt;
        }
        const double mean = sum / static_cast<double>(count);
        if (!std::isfinite(mean)) {
            return std::nullopt;
        }
        return mean;
    };

    auto evaluate_family = [&](auto selector,
                               double threshold,
                               bool higher_is_drift,
                               const char* name,
                               std::optional<double>& baseline_out,
                               std::optional<double>& window_out,
                               std::size_t& samples_out,
                               bool& alert_out) {
        std::size_t base_count = 0;
        std::size_t win_count = 0;
        const auto base = finite_mean(0, baseline_end, selector, &base_count);
        const auto win = finite_mean(window_start, total, selector, &win_count);
        samples_out = std::min(base_count, win_count);
        if (!base.has_value() || !win.has_value()) {
            return;
        }
        baseline_out = base;
        window_out = win;
        ++snap.evaluated_families;
        const double delta = higher_is_drift ? (*win - *base) : (*base - *win);
        if (std::isfinite(delta) && delta > threshold) {
            alert_out = true;
            snap.tripped_metrics.emplace_back(name);
        }
    };

    evaluate_family(
        [](const DriftObservation& o) -> const std::optional<double>& { return o.accuracy; },
        policy.accuracy_drop_threshold, false, "accuracy_drop",
        snap.baseline_accuracy, snap.window_accuracy,
        snap.accuracy_samples, snap.accuracy_alert);

    evaluate_family(
        [](const DriftObservation& o) -> const std::optional<double>& {
            return o.kl_divergence;
        },
        policy.kl_increase_threshold, true, "kl_divergence_increase",
        snap.baseline_kl_divergence, snap.window_kl_divergence,
        snap.kl_divergence_samples, snap.kl_divergence_alert);

    evaluate_family(
        [](const DriftObservation& o) -> const std::optional<double>& { return o.entropy; },
        policy.entropy_drop_threshold, false, "entropy_drop",
        snap.baseline_entropy, snap.window_entropy,
        snap.entropy_samples, snap.entropy_alert);

    evaluate_family(
        [](const DriftObservation& o) -> const std::optional<double>& {
            return o.contradiction_rate;
        },
        policy.contradiction_rate_increase_threshold, true,
        "contradiction_rate_increase",
        snap.baseline_contradiction_rate, snap.window_contradiction_rate,
        snap.contradiction_rate_samples, snap.contradiction_rate_alert);

    if (snap.evaluated_families == 0) {
        snap.status = "NODATA:no-drift-telemetry";
        snap.reason = "no-family-with-enough-finite-samples";
        return snap;
    }
    if (!snap.tripped_metrics.empty()) {
        snap.status = "RED:drift-detected";
        snap.alert = true;
        snap.reason = "threshold-exceeded:";
        for (std::size_t i = 0; i < snap.tripped_metrics.size(); ++i) {
            if (i != 0) {
                snap.reason.push_back(',');
            }
            snap.reason += snap.tripped_metrics[i];
        }
        return snap;
    }
    snap.status = "OK:no-drift";
    snap.reason = "all-evaluated-families-within-threshold";
    return snap;
}

bool LongHorizonLedger::compact(const CompactionPolicy& policy, std::string* err) {
    CompactionResult result;
    result.epochs_before = epochs_.size();

    if (!policy.enabled) {
        result.status = "OK:no-op";
        result.epochs_after = epochs_.size();
        last_compaction_result_ = result;
        return true;
    }

    std::string chain_err;
    if (!verify_chain(&chain_err)) {
        result.status = "RED:compaction-tamper";
        last_compaction_result_ = result;
        set_err(err, chain_err.empty() ? "RED:compaction-tamper" : chain_err);
        return false;
    }

    if (epochs_.empty()) {
        result.status = "OK:no-op";
        result.epochs_after = 0;
        last_compaction_result_ = result;
        return true;
    }

    std::vector<std::string> branch_order;
    std::unordered_map<std::string, std::vector<std::size_t>> by_branch;
    for (std::size_t i = 0; i < epochs_.size(); ++i) {
        const auto& ep = epochs_[i];
        if (!by_branch.contains(ep.branch_id)) {
            branch_order.push_back(ep.branch_id);
        }
        by_branch[ep.branch_id].push_back(i);
    }

    bool needs_any = false;
    for (const auto& branch : branch_order) {
        const auto& idxs = by_branch[branch];
        const bool pruned = is_branch_pruned(branch);
        const bool has_anchor =
            !idxs.empty() && has_compaction_anchor_marker(epochs_[idxs.front()]);
        const std::size_t suffix_count = has_anchor ? (idxs.size() - 1) : idxs.size();
        const bool needs = pruned
                               ? idxs.size() > 1
                               : suffix_count > policy.keep_recent_epochs;
        if (needs) {
            needs_any = true;
            break;
        }
    }
    if (!needs_any) {
        result.status = "OK:no-op";
        result.epochs_after = epochs_.size();
        last_compaction_result_ = result;
        return true;
    }

    result.pre_compaction_tip_sha256 = epochs_.back().receipt_sha256;

    LongHorizonLedger next;
    std::unordered_map<std::string, std::string> old_to_new_receipt;

    for (const auto& branch : branch_order) {
        const auto& idxs = by_branch[branch];
        const bool branch_pruned = is_branch_pruned(branch);
        const bool has_anchor =
            !idxs.empty() && has_compaction_anchor_marker(epochs_[idxs.front()]);
        const std::size_t suffix_count = has_anchor ? (idxs.size() - 1) : idxs.size();
        const bool needs = branch_pruned
                               ? idxs.size() > 1
                               : suffix_count > policy.keep_recent_epochs;
        const std::size_t keep =
            branch_pruned ? 0 : std::min(policy.keep_recent_epochs, idxs.size());
        const std::size_t dropped_count = needs ? (idxs.size() - keep) : 0;

        auto append_resealed = [&](EpochCheckpoint ep,
                                   const std::string& original_receipt,
                                   bool branch_root) {
            const std::string original_parent = ep.parent_sha256;
            if (branch_root) {
                const auto mapped = old_to_new_receipt.find(original_parent);
                if (!original_parent.empty() && mapped != old_to_new_receipt.end()) {
                    ep.parent_sha256 = mapped->second;
                } else {
                    ep.parent_sha256 = std::string(kGenesisHash);
                }
            } else {
                const auto mapped = old_to_new_receipt.find(original_parent);
                if (mapped != old_to_new_receipt.end()) {
                    ep.parent_sha256 = mapped->second;
                } else {
                    ep.parent_sha256 = std::string(kGenesisHash);
                }
            }
            ep.epoch_index = 0;
            ep.receipt_sha256.clear();
            next.append_sealed(std::move(ep));
            const std::string new_receipt = next.epochs_.back().receipt_sha256;
            if (!original_receipt.empty()) {
                old_to_new_receipt[original_receipt] = new_receipt;
            }
        };

        if (needs) {
            const auto& first = epochs_[idxs.front()];
            const auto& last_dropped = epochs_[idxs[dropped_count - 1]];
            const auto& tip = epochs_[idxs.back()];

            std::vector<std::string> dropped_inv;
            std::vector<std::string> dropped_dead;
            std::unordered_set<std::string> seen_inv;
            std::unordered_set<std::string> seen_dead;
            for (std::size_t j = 0; j < dropped_count; ++j) {
                const auto& ep = epochs_[idxs[j]];
                for (const auto& inv : ep.verified_invariants) {
                    append_unique(dropped_inv, seen_inv, inv);
                }
                for (const auto& dead : ep.falsified_dead_ends) {
                    append_unique(dropped_dead, seen_dead, dead);
                }
            }

            EpochCheckpoint anchor;
            anchor.epoch_id =
                branch + ":compaction:" + last_dropped.receipt_sha256;
            anchor.branch_id = branch;
            anchor.parent_sha256 = std::string(kGenesisHash);
            anchor.kv_prefix_hash = tip.kv_prefix_hash;
            if (policy.preserve_invariants) {
                anchor.verified_invariants = dropped_inv;
            }
            if (policy.preserve_dead_ends) {
                anchor.falsified_dead_ends = dropped_dead;
            }
            if (policy.preserve_checkpoint_anchors) {
                anchor.verified_invariants.push_back(
                    "compaction:pre_tip_sha256=" + tip.receipt_sha256);
                anchor.verified_invariants.push_back(
                    "compaction:pre_genesis_sha256=" + first.receipt_sha256);
                anchor.verified_invariants.push_back(
                    "compaction:pre_epoch_count=" + std::to_string(idxs.size()));
                anchor.verified_invariants.push_back(
                    "compaction:dropped_epochs=" + std::to_string(dropped_count));
                if (first.parent_sha256 != kGenesisHash &&
                    old_to_new_receipt.find(first.parent_sha256) ==
                        old_to_new_receipt.end()) {
                    anchor.verified_invariants.push_back(
                        "compaction:pre_fork_parent_sha256=" + first.parent_sha256);
                }
            }
            if (keep == 0) {
                anchor.open_obligations = tip.open_obligations;
                anchor.active_hypotheses = tip.active_hypotheses;
                anchor.tokens_spent = tip.tokens_spent;
                anchor.tokens_budget = tip.tokens_budget;
                anchor.pruned = tip.pruned;
                anchor.prune_reason = tip.prune_reason;
            }

            result.invariants_preserved += dropped_inv.size();
            result.dead_ends_preserved += dropped_dead.size();

            /* Map every dropped epoch receipt to the anchor receipt so a
             * surviving child branch can still point at its compacted parent. */
            next.append_sealed(std::move(anchor));
            const std::string anchor_receipt = next.epochs_.back().receipt_sha256;
            old_to_new_receipt[last_dropped.receipt_sha256] = anchor_receipt;
            for (std::size_t j = 0; j < dropped_count; ++j) {
                old_to_new_receipt[epochs_[idxs[j]].receipt_sha256] = anchor_receipt;
            }
            ++result.branches_compacted;

            for (std::size_t j = dropped_count; j < idxs.size(); ++j) {
                const auto& src = epochs_[idxs[j]];
                EpochCheckpoint ep = src;
                ep.verified_invariants = src.verified_invariants;
                ep.falsified_dead_ends = src.falsified_dead_ends;
                append_resealed(std::move(ep), src.receipt_sha256, false);
            }
        } else {
            /* Branch does not need compaction, but the surrounding chain is
             * being rebuilt for another branch: re-seal it deterministically. */
            for (std::size_t j = 0; j < idxs.size(); ++j) {
                const auto& src = epochs_[idxs[j]];
                EpochCheckpoint ep = src;
                const bool first_in_branch = (j == 0);
                append_resealed(std::move(ep), src.receipt_sha256, first_in_branch);
            }
        }
    }

    std::string verify_err;
    if (!next.verify_chain(&verify_err)) {
        result.status = "RED:compaction-invalid-chain";
        last_compaction_result_ = result;
        set_err(err, verify_err.empty() ? "NODATA:horizon-compaction-invalid-chain"
                                        : verify_err);
        return false;
    }

    auto saved_obs = std::move(drift_observations_);
    const DriftPolicy saved_drift_policy = drift_policy_;
    const CompactionPolicy saved_compaction_policy = compaction_policy_;
    const DriftSnapshot saved_last_drift = last_drift_snapshot_;
    *this = std::move(next);
    drift_observations_ = std::move(saved_obs);
    drift_policy_ = saved_drift_policy;
    compaction_policy_ = saved_compaction_policy;
    last_drift_snapshot_ = saved_last_drift;

    result.compacted = true;
    result.status = "OK:compacted";
    result.epochs_after = epochs_.size();
    result.post_compaction_tip_sha256 = epochs_.back().receipt_sha256;
    last_compaction_result_ = result;
    return true;
}

bool LongHorizonLedger::fork_branch(const std::string& parent_epoch_id,
                                    const std::string& new_branch_id,
                                    std::string* err) {
    if (parent_epoch_id.empty()) {
        set_err(err, "NODATA:horizon-empty-epoch-id");
        return false;
    }
    if (new_branch_id.empty()) {
        set_err(err, "NODATA:horizon-empty-branch-id");
        return false;
    }
    const auto parent_it = epoch_index_by_id_.find(parent_epoch_id);
    if (parent_it == epoch_index_by_id_.end()) {
        set_err(err, "NODATA:horizon-parent-not-found");
        return false;
    }
    if (branch_tip_index_.find(new_branch_id) != branch_tip_index_.end()) {
        set_err(err, "NODATA:horizon-branch-exists");
        return false;
    }

    const std::size_t parent_idx = parent_it->second;
    const EpochCheckpoint& parent = epochs_[parent_idx];
    if (parent.pruned) {
        set_err(err, "NODATA:horizon-branch-pruned");
        return false;
    }

    std::string fork_epoch_id = new_branch_id + ":fork:" + parent.epoch_id;
    if (epoch_index_by_id_.find(fork_epoch_id) != epoch_index_by_id_.end()) {
        set_err(err, "NODATA:horizon-duplicate-epoch-id");
        return false;
    }

    EpochCheckpoint forked;
    forked.epoch_id = std::move(fork_epoch_id);
    forked.branch_id = new_branch_id;
    forked.parent_sha256 = parent.receipt_sha256;
    forked.kv_prefix_hash = parent.kv_prefix_hash;
    collect_branch_facts(parent.branch_id,
                         parent_idx,
                         forked.verified_invariants,
                         forked.falsified_dead_ends);
    forked.open_obligations = parent.open_obligations;
    forked.active_hypotheses = parent.active_hypotheses;
    forked.tokens_spent = 0;
    forked.tokens_budget = 0;
    forked.pruned = false;

    append_sealed(std::move(forked));
    return true;
}

bool LongHorizonLedger::merge_verified_branch(const std::string& src_branch,
                                              const std::string& dst_branch,
                                              uint64_t merge_tokens_budget,
                                              std::string* err) {
    if (src_branch.empty() || dst_branch.empty() || src_branch == dst_branch) {
        set_err(err, "NODATA:horizon-invalid-merge");
        return false;
    }
    const auto src_it = branch_tip_index_.find(src_branch);
    const auto dst_it = branch_tip_index_.find(dst_branch);
    if (src_it == branch_tip_index_.end() || dst_it == branch_tip_index_.end()) {
        set_err(err, "NODATA:horizon-branch-not-found");
        return false;
    }
    if (is_branch_pruned(src_branch) || is_branch_pruned(dst_branch)) {
        set_err(err, "NODATA:horizon-branch-pruned");
        return false;
    }

    const EpochCheckpoint& dst_tip = epochs_[dst_it->second];

    std::vector<std::string> merged_inv;
    std::vector<std::string> merged_dead;
    std::unordered_set<std::string> seen_inv;
    std::unordered_set<std::string> seen_dead;

    std::vector<std::string> dst_inv;
    std::vector<std::string> dst_dead;
    collect_branch_facts(dst_branch, dst_it->second, dst_inv, dst_dead);
    for (const auto& s : dst_inv) {
        append_unique(merged_inv, seen_inv, s);
    }
    for (const auto& s : dst_dead) {
        append_unique(merged_dead, seen_dead, s);
    }

    std::vector<std::string> src_inv;
    std::vector<std::string> src_dead;
    collect_branch_facts(src_branch, src_it->second, src_inv, src_dead);
    for (const auto& s : src_inv) {
        append_unique(merged_inv, seen_inv, s);
    }
    for (const auto& s : src_dead) {
        append_unique(merged_dead, seen_dead, s);
    }

    EpochCheckpoint merged;
    merged.epoch_id =
        dst_branch + ":merge:" + src_branch + ":" + std::to_string(epochs_.size());
    merged.branch_id = dst_branch;
    merged.parent_sha256 = dst_tip.receipt_sha256;
    merged.kv_prefix_hash = dst_tip.kv_prefix_hash;
    merged.verified_invariants = std::move(merged_inv);
    merged.falsified_dead_ends = std::move(merged_dead);
    // Strict safety law: NEVER promote src_branch active_hypotheses or open_obligations.
    merged.open_obligations = dst_tip.open_obligations;
    merged.active_hypotheses = dst_tip.active_hypotheses;
    merged.tokens_spent = 0;
    merged.tokens_budget = merge_tokens_budget;
    merged.pruned = false;

    append_sealed(std::move(merged));
    return true;
}

bool LongHorizonLedger::prune_falsified_branch(const std::string& branch_id,
                                               const std::string& reason,
                                               std::string* err) {
    if (branch_id.empty()) {
        set_err(err, "NODATA:horizon-empty-branch-id");
        return false;
    }
    const auto tip_it = branch_tip_index_.find(branch_id);
    if (tip_it == branch_tip_index_.end()) {
        set_err(err, "NODATA:horizon-branch-not-found");
        return false;
    }
    if (is_branch_pruned(branch_id)) {
        set_err(err, "NODATA:horizon-branch-already-pruned");
        return false;
    }

    const EpochCheckpoint& tip = epochs_[tip_it->second];

    EpochCheckpoint tombstone;
    tombstone.epoch_id = branch_id + ":pruned:" + std::to_string(epochs_.size());
    tombstone.branch_id = branch_id;
    tombstone.parent_sha256 = tip.receipt_sha256;
    tombstone.kv_prefix_hash = tip.kv_prefix_hash;
    tombstone.verified_invariants = tip.verified_invariants;
    tombstone.falsified_dead_ends = tip.falsified_dead_ends;
    tombstone.open_obligations = tip.open_obligations;
    tombstone.active_hypotheses = tip.active_hypotheses;
    tombstone.tokens_spent = 0;
    tombstone.tokens_budget = 0;
    tombstone.pruned = true;
    tombstone.prune_reason = reason;

    append_sealed(std::move(tombstone));
    return true;
}

bool LongHorizonLedger::verify_chain(std::string* err) const {
    std::unordered_set<std::string> seen_ids;
    std::unordered_set<std::string> seen_receipts;
    std::unordered_map<std::string, std::string> last_receipt_by_branch;
    std::unordered_map<std::string, bool> pruned_by_branch;

    for (std::size_t i = 0; i < epochs_.size(); ++i) {
        const EpochCheckpoint& ep = epochs_[i];
        if (ep.epoch_id.empty()) {
            set_err(err, "NODATA:horizon-empty-epoch-id");
            return false;
        }
        if (ep.branch_id.empty()) {
            set_err(err, "NODATA:horizon-empty-branch-id");
            return false;
        }
        if (ep.epoch_index != static_cast<uint64_t>(i)) {
            set_err(err, "NODATA:horizon-epoch-index-mismatch");
            return false;
        }
        if (!seen_ids.insert(ep.epoch_id).second) {
            set_err(err, "NODATA:horizon-duplicate-epoch-id");
            return false;
        }
        if (pruned_by_branch[ep.branch_id]) {
            set_err(err, "NODATA:horizon-branch-pruned-violation");
            return false;
        }
        if (ep.tokens_budget > 0 && ep.tokens_spent > ep.tokens_budget) {
            set_err(err, "NODATA:horizon-budget-exhausted");
            return false;
        }

        const auto branch_it = last_receipt_by_branch.find(ep.branch_id);
        if (branch_it != last_receipt_by_branch.end()) {
            if (ep.parent_sha256 != branch_it->second) {
                set_err(err, "NODATA:horizon-parent-mismatch");
                return false;
            }
        } else {
            const bool is_genesis = (ep.parent_sha256 == kGenesisHash);
            const bool is_valid_fork =
                (seen_receipts.find(ep.parent_sha256) != seen_receipts.end());
            if (!is_genesis && !is_valid_fork) {
                set_err(err, "NODATA:horizon-parent-mismatch");
                return false;
            }
        }

        const std::string expected_sha = compute_receipt_sha256(ep);
        if (ep.receipt_sha256 != expected_sha) {
            set_err(err, "NODATA:horizon-receipt-mismatch");
            return false;
        }

        seen_receipts.insert(ep.receipt_sha256);
        last_receipt_by_branch[ep.branch_id] = ep.receipt_sha256;
        if (ep.pruned) {
            pruned_by_branch[ep.branch_id] = true;
        }
    }
    return true;
}

CarryoverPack LongHorizonLedger::compile_epoch_carryover(const std::string& branch_id,
                                                         std::size_t max_chars) const {
    CarryoverPack pack;
    const auto tip_it = branch_tip_index_.find(branch_id);
    if (tip_it == branch_tip_index_.end()) {
        pack.all_invariants_preserved = true;
        pack.all_dead_ends_preserved = true;
        return pack;
    }

    std::vector<std::string> invariants;
    std::vector<std::string> dead_ends;
    collect_branch_facts(branch_id, tip_it->second, invariants, dead_ends);

    std::vector<std::string> obligations;
    std::unordered_set<std::string> seen_obl;
    for (const auto& s : epochs_[tip_it->second].open_obligations) {
        append_unique(obligations, seen_obl, s);
    }

    std::vector<std::string> hypotheses;
    std::unordered_set<std::string> seen_hyp;
    for (const auto& s : epochs_[tip_it->second].active_hypotheses) {
        append_unique(hypotheses, seen_hyp, s);
    }

    pack.invariants_total = invariants.size();
    pack.dead_ends_total = dead_ends.size();

    bool ok = append_tier(pack,
                          "[VERIFIED_INVARIANTS]",
                          invariants,
                          max_chars,
                          pack.invariants_kept);
    if (ok) {
        ok = append_tier(pack,
                         "[FALSIFIED_DEAD_ENDS]",
                         dead_ends,
                         max_chars,
                         pack.dead_ends_kept);
    }
    if (ok) {
        ok = append_tier(pack,
                         "[OPEN_OBLIGATIONS]",
                         obligations,
                         max_chars,
                         pack.obligations_kept);
    }
    if (ok) {
        (void)append_tier(pack,
                          "[ACTIVE_HYPOTHESES]",
                          hypotheses,
                          max_chars,
                          pack.hypotheses_kept);
    }

    pack.all_invariants_preserved = (pack.invariants_kept == pack.invariants_total);
    pack.all_dead_ends_preserved = (pack.dead_ends_kept == pack.dead_ends_total);
    return pack;
}

std::string LongHorizonLedger::to_jsonl() const {
    std::string out;
    for (const auto& ep : epochs_) {
        cyber::json::Value obj;
        obj.kind = cyber::json::Value::Kind::Object;
        obj.fields.reserve(kExpectedEpochFieldCount);
        obj.fields.emplace_back("epoch_index", make_uint64(ep.epoch_index));
        obj.fields.emplace_back("epoch_id", make_string(ep.epoch_id));
        obj.fields.emplace_back("branch_id", make_string(ep.branch_id));
        obj.fields.emplace_back("parent_sha256", make_string(ep.parent_sha256));
        obj.fields.emplace_back("kv_prefix_hash", make_string(ep.kv_prefix_hash));
        obj.fields.emplace_back("verified_invariants", make_string_array(ep.verified_invariants));
        obj.fields.emplace_back("falsified_dead_ends", make_string_array(ep.falsified_dead_ends));
        obj.fields.emplace_back("open_obligations", make_string_array(ep.open_obligations));
        obj.fields.emplace_back("active_hypotheses", make_string_array(ep.active_hypotheses));
        obj.fields.emplace_back("tokens_spent", make_uint64(ep.tokens_spent));
        obj.fields.emplace_back("tokens_budget", make_uint64(ep.tokens_budget));
        obj.fields.emplace_back("pruned", make_bool(ep.pruned));
        obj.fields.emplace_back("prune_reason", make_string(ep.prune_reason));
        obj.fields.emplace_back("receipt_sha256", make_string(ep.receipt_sha256));

        std::string line;
        (void)cyber::json::serialize(obj, &line);
        out.append(line);
        out.push_back('\n');
    }
    return out;
}

bool LongHorizonLedger::load_jsonl(std::string_view jsonl, std::string* err) {
    LongHorizonLedger candidate;
    std::size_t pos = 0;
    while (pos < jsonl.size()) {
        std::size_t nl = jsonl.find('\n', pos);
        const std::size_t end = (nl == std::string_view::npos) ? jsonl.size() : nl;
        std::string line = trim_cr(jsonl.substr(pos, end - pos));
        pos = (nl == std::string_view::npos) ? jsonl.size() : nl + 1;

        if (line.empty()) {
            continue;
        }

        const cyber::json::ParseResult parsed = cyber::json::parse(line);
        if (!parsed.ok) {
            set_err(err,
                    std::string("NODATA:horizon-malformed-jsonl:") +
                        cyber::json::parse_error_name(parsed.error));
            return false;
        }

        EpochCheckpoint ep;
        if (!epoch_from_json_object(parsed.value, ep, err)) {
            return false;
        }
        candidate.epochs_.push_back(std::move(ep));
    }

    candidate.rebuild_indices();
    if (!candidate.verify_chain(err)) {
        return false;
    }

    *this = std::move(candidate);
    return true;
}

bool LongHorizonLedger::save_jsonl(const std::string& path, std::string* err) const {
    if (path.empty()) {
        set_err(err, "NODATA:horizon-io-error:empty-path");
        return false;
    }
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        set_err(err, "NODATA:horizon-io-error:open-failed");
        return false;
    }
    const std::string data = to_jsonl();
    ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
    ofs.flush();
    if (!ofs.good()) {
        set_err(err, "NODATA:horizon-io-error:write-failed");
        return false;
    }
    return true;
}

bool LongHorizonLedger::load_jsonl_file(const std::string& path, std::string* err) {
    if (path.empty()) {
        set_err(err, "NODATA:horizon-io-error:empty-path");
        return false;
    }
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        set_err(err, "NODATA:horizon-io-error:open-failed");
        return false;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    if (!ifs.eof() && ifs.fail()) {
        set_err(err, "NODATA:horizon-io-error:read-failed");
        return false;
    }
    return load_jsonl(oss.str(), err);
}

std::optional<EpochCheckpoint>
LongHorizonLedger::branch_tip(const std::string& branch_id) const {
    const auto it = branch_tip_index_.find(branch_id);
    if (it == branch_tip_index_.end()) {
        return std::nullopt;
    }
    return epochs_[it->second];
}

bool LongHorizonLedger::is_branch_pruned(const std::string& branch_id) const {
    const auto it = branch_pruned_.find(branch_id);
    return it != branch_pruned_.end() && it->second;
}

} // namespace cyber::horizon
