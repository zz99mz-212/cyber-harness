#include "cyber/control.hpp"

#include <cmath>
#include <unordered_map>

namespace cyber::control {

/* ============================================================================
 * Strict Lifecycle Ownership Split (EXECUTING PID vs VERIFYING verifier_tid)
 * ============================================================================ */

bool TaskLifecycleManager::start_executing(std::string task_id, int32_t worker_pid) {
    if (task_id.empty() || worker_pid <= 0) {
        return false;
    }
    /* A task id is an identity, not a reusable slot.  Re-issuing EXECUTING for
     * an id that already exists would silently discard verifier ownership or a
     * seal receipt: no legal transition goes VERIFYING/COMMITTING/SEALED back
     * to EXECUTING. */
    if (tasks_.find(task_id) != tasks_.end()) {
        return false;
    }
    ManagedTask task;
    task.task_id = task_id;
    task.state = TaskLifecycleState::EXECUTING;
    task.worker_pid = worker_pid;
    task.verifier_tid = 0;
    task.last_verifier_heartbeat_ns = 0;
    tasks_[std::move(task_id)] = std::move(task);
    return true;
}

bool TaskLifecycleManager::transition_to_verifying(std::string_view task_id,
                                                   uint64_t verifier_tid,
                                                   uint64_t now_ns) {
    auto it = tasks_.find(std::string(task_id));
    if (it == tasks_.end() || it->second.state != TaskLifecycleState::EXECUTING || verifier_tid == 0) {
        return false;
    }
    /* Atomic ownership transfer: release worker_pid monitoring and bind verifier_tid */
    it->second.state = TaskLifecycleState::VERIFYING;
    it->second.verifier_tid = verifier_tid;
    it->second.last_verifier_heartbeat_ns = now_ns;
    return true;
}

bool TaskLifecycleManager::heartbeat_verifier(std::string_view task_id,
                                              uint64_t verifier_tid,
                                              uint64_t now_ns) {
    auto it = tasks_.find(std::string(task_id));
    if (it == tasks_.end()) {
        return false;
    }
    if (it->second.state != TaskLifecycleState::VERIFYING &&
        it->second.state != TaskLifecycleState::COMMITTING) {
        return false;
    }
    if (it->second.verifier_tid != verifier_tid) {
        return false;
    }
    it->second.last_verifier_heartbeat_ns = now_ns;
    return true;
}

bool TaskLifecycleManager::transition_to_committing(std::string_view task_id, uint64_t now_ns) {
    auto it = tasks_.find(std::string(task_id));
    if (it == tasks_.end() || it->second.state != TaskLifecycleState::VERIFYING) {
        return false;
    }
    it->second.state = TaskLifecycleState::COMMITTING;
    it->second.last_verifier_heartbeat_ns = now_ns;
    return true;
}

bool TaskLifecycleManager::transition_to_sealed(std::string_view task_id,
                                                std::string result_sha256,
                                                uint64_t now_ns) {
    auto it = tasks_.find(std::string(task_id));
    if (it == tasks_.end()) {
        return false;
    }
    if (it->second.state != TaskLifecycleState::VERIFYING &&
        it->second.state != TaskLifecycleState::COMMITTING) {
        return false;
    }
    if (result_sha256.empty()) {
        return false;
    }
    it->second.state = TaskLifecycleState::SEALED;
    it->second.result_sha256 = std::move(result_sha256);
    it->second.last_verifier_heartbeat_ns = now_ns;
    return true;
}

uint32_t TaskLifecycleManager::poll_watchdogs(uint64_t now_ns,
                                              const std::function<bool(int32_t)>& is_pid_alive) {
    uint32_t reaped_this_poll = 0;
    for (auto& [_, task] : tasks_) {
        if (task.state == TaskLifecycleState::EXECUTING) {
            /* Monitor worker PID strictly during EXECUTING */
            if (is_pid_alive && !is_pid_alive(task.worker_pid)) {
                task.state = TaskLifecycleState::REAPED_STALE_PID;
                ++stale_pid_reaps_;
                ++reaped_this_poll;
            }
        } else if (task.state == TaskLifecycleState::VERIFYING ||
                   task.state == TaskLifecycleState::COMMITTING) {
            /* NEVER check worker_pid during VERIFYING or COMMITTING! Only check verifier heartbeat. */
            if (task.verifier_tid == 0 ||
                (now_ns > task.last_verifier_heartbeat_ns &&
                 (now_ns - task.last_verifier_heartbeat_ns) > verifier_timeout_ns_)) {
                task.state = TaskLifecycleState::FAILED;
                ++verifier_timeouts_;
                ++reaped_this_poll;
            }
        }
    }
    return reaped_this_poll;
}

std::optional<ManagedTask> TaskLifecycleManager::get_task(std::string_view task_id) const {
    auto it = tasks_.find(std::string(task_id));
    if (it == tasks_.end()) {
        return std::nullopt;
    }
    return it->second;
}

/* ============================================================================
 * EntropyLoopGuard (>=12 repeated blocks at <=1.25 bits/token)
 * ============================================================================ */

double EntropyLoopGuard::shannon_bits_per_token(std::string_view block) noexcept {
    if (block.empty()) {
        return 0.0;
    }

    /* Split on ASCII whitespace into tokens */
    std::unordered_map<std::string_view, size_t> freq;
    size_t total_tokens = 0;
    size_t i = 0;
    while (i < block.size()) {
        while (i < block.size() && (block[i] == ' ' || block[i] == '\t' || block[i] == '\n' || block[i] == '\r')) {
            ++i;
        }
        size_t start = i;
        while (i < block.size() && block[i] != ' ' && block[i] != '\t' && block[i] != '\n' && block[i] != '\r') {
            ++i;
        }
        if (i > start) {
            ++freq[block.substr(start, i - start)];
            ++total_tokens;
        }
    }

    if (total_tokens == 0) {
        return 0.0;
    }

    /* If a block has only 1 token, compute byte-level Shannon entropy to prevent false zeros on rich single tokens */
    if (total_tokens == 1 && block.size() > 1) {
        size_t byte_counts[256] = {};
        for (unsigned char c : block) {
            ++byte_counts[c];
        }
        double h = 0.0;
        const double inv_n = 1.0 / static_cast<double>(block.size());
        for (size_t cnt : byte_counts) {
            if (cnt > 0) {
                double p = static_cast<double>(cnt) * inv_n;
                h -= p * std::log2(p);
            }
        }
        return h;
    }

    double h = 0.0;
    const double inv_n = 1.0 / static_cast<double>(total_tokens);
    for (const auto& [_, cnt] : freq) {
        double p = static_cast<double>(cnt) * inv_n;
        h -= p * std::log2(p);
    }
    return h;
}

bool EntropyLoopGuard::observe_block(std::string_view block) {
    const double bits = shannon_bits_per_token(block);
    const std::string sha = cyber::core::sha256_hex(block);

    if (bits <= max_bits_per_token_) {
        if (sha == last_block_sha_) {
            ++repeat_count_;
        } else {
            last_block_sha_ = sha;
            repeat_count_ = 1;
        }
        if (repeat_count_ >= repeat_threshold_) {
            collapsed_ = true;
        }
    } else {
        last_block_sha_.clear();
        repeat_count_ = 0;
    }

    return collapsed_;
}

void EntropyLoopGuard::reset() noexcept {
    last_block_sha_.clear();
    repeat_count_ = 0;
    collapsed_ = false;
}

/* ============================================================================
 * Hash-Chained Lamport Event Log & Deterministic Replay
 * ============================================================================ */

std::string LamportEventLog::genesis_sha256() {
    return std::string(64, '0');
}

std::string LamportEventLog::compute_event_sha256(uint64_t lamport_seq,
                                                  uint64_t ts_ns,
                                                  std::string_view prev_sha256,
                                                  std::string_view actor,
                                                  std::string_view verb,
                                                  std::string_view payload) {
    std::string material;
    material.reserve(64 + prev_sha256.size() + actor.size() + verb.size() + payload.size());
    material += std::to_string(lamport_seq);
    material.push_back('|');
    material += std::to_string(ts_ns);
    material.push_back('|');
    material.append(prev_sha256);
    material.push_back('|');
    material.append(actor);
    material.push_back('|');
    material.append(verb);
    material.push_back('|');
    material.append(payload);
    return cyber::core::sha256_hex(material);
}

LamportEvent LamportEventLog::append(std::string actor,
                                     std::string verb,
                                     std::string payload,
                                     uint64_t ts_ns) {
    LamportEvent ev;
    ev.lamport_seq = clock_.tick();
    ev.ts_ns = (ts_ns != 0) ? ts_ns : cyber::core::now_ns();
    ev.prev_sha256 = events_.empty() ? genesis_sha256() : events_.back().event_sha256;
    ev.actor = std::move(actor);
    ev.verb = std::move(verb);
    ev.payload = std::move(payload);
    ev.event_sha256 = compute_event_sha256(ev.lamport_seq, ev.ts_ns, ev.prev_sha256,
                                           ev.actor, ev.verb, ev.payload);
    events_.push_back(ev);
    return ev;
}

std::string LamportEventLog::head_sha256() const {
    return events_.empty() ? genesis_sha256() : events_.back().event_sha256;
}

ReplayResult LamportEventLog::replay(uint64_t from_seq,
                                     uint64_t to_seq,
                                     std::string_view expected_checkpoint_sha) const {
    ReplayResult res;
    if (from_seq == 0 || to_seq < from_seq || events_.empty()) {
        res.status = ReplayStatus::INVALID_RANGE;
        res.status_code = "INVALID_RANGE";
        res.diagnostic = "Empty log or invalid sequence bounds";
        return res;
    }

    /* Verify entire chain from genesis through to_seq so no hidden corruption precedes from_seq */
    std::string expected_prev = genesis_sha256();
    uint64_t expected_seq = 1;

    for (const auto& ev : events_) {
        if (ev.lamport_seq > to_seq) {
            break;
        }
        if (ev.lamport_seq != expected_seq) {
            res.status = ReplayStatus::RESUME_DIVERGED;
            res.status_code = "RESUME_DIVERGED";
            res.diverged_seq = ev.lamport_seq;
            res.diagnostic = "Non-monotonic lamport_seq";
            res.replayed_events.clear();
            return res;
        }
        if (ev.prev_sha256 != expected_prev) {
            res.status = ReplayStatus::RESUME_DIVERGED;
            res.status_code = "RESUME_DIVERGED";
            res.diverged_seq = ev.lamport_seq;
            res.diagnostic = "Broken prev_sha256 chain link";
            res.replayed_events.clear();
            return res;
        }
        const std::string recomputed = compute_event_sha256(
            ev.lamport_seq, ev.ts_ns, ev.prev_sha256, ev.actor, ev.verb, ev.payload);
        if (recomputed != ev.event_sha256) {
            res.status = ReplayStatus::RESUME_DIVERGED;
            res.status_code = "RESUME_DIVERGED";
            res.diverged_seq = ev.lamport_seq;
            res.diagnostic = "Event SHA-256 mismatch (corrupted record)";
            res.replayed_events.clear();
            return res;
        }

        if (ev.lamport_seq >= from_seq && ev.lamport_seq <= to_seq) {
            res.replayed_events.push_back(ev);
            res.final_checkpoint_sha = ev.event_sha256;
            ++res.replayed_count;
        }

        expected_prev = ev.event_sha256;
        ++expected_seq;
    }

    if (res.replayed_count != (to_seq - from_seq + 1)) {
        res.status = ReplayStatus::INVALID_RANGE;
        res.status_code = "INVALID_RANGE";
        res.diagnostic = "Requested sequence range exceeds log length";
        res.replayed_events.clear();
        return res;
    }

    if (!expected_checkpoint_sha.empty() && res.final_checkpoint_sha != expected_checkpoint_sha) {
        res.status = ReplayStatus::RESUME_DIVERGED;
        res.status_code = "RESUME_DIVERGED";
        res.diverged_seq = to_seq;
        res.diagnostic = "Checkpoint SHA-256 mismatch";
        res.replayed_events.clear();
        return res;
    }

    res.status = ReplayStatus::OK;
    res.status_code = "OK";
    return res;
}

} // namespace cyber::control
