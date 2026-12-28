#pragma once

/* =========================================================================
 * U01 - Transactional shadow git worktrees + single-writer MergeQueue.
 *
 * Every mutating git operation performed by this module goes through
 * posix_spawn (never a shell, never ::system). Worktrees are created under a
 * private base directory so parallel subagents never share one working tree
 * or one build directory. merge_and_commit() is serialized by a process-wide
 * mutex: exactly one merge may be in flight at a time, which is what removes
 * the .git/index.lock races.
 *
 * The manager never talks to the network and never touches the caller's
 * working tree except for the explicit fast-forward merge at the end of
 * merge_and_commit().
 * ========================================================================= */

#include <cstdint>
#include <expected>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::sandbox {

struct WorktreeLease {
    std::string task_id;
    std::string branch_name;         // "cyber/wt/<task_id>"
    std::filesystem::path wt_path;   // "<wt_base>/<task_id>"
    std::filesystem::path build_dir; // "<wt_path>/build_priv"
    std::string base_head_sha;
    uint64_t created_ns{0};
    uint64_t ttl_ns{3600ULL * 1000000000ULL};
};

struct MergeOutcome {
    bool merged{false};
    std::string new_head_sha;
    std::string receipt_sha256;
    /* "NODATA:merge-conflict" | "NODATA:ff-merge-failed" |
     * "RED:unreachable-symbol-regression" | "RED:accounting-orphaned-symbol" |
     * ... when merged is false. Empty on success. */
    std::string nodata_reason;
    /* Canonical refusal code for a gate refusal (mirrors nodata_reason). */
    std::string refusal_code;
    /* Gate evidence: metric before -> after, the first undisposed symbol, or
     * "skipped:<why>" when a gate does not apply to this diff. */
    std::string gate_detail;
    /* Receipted ratchet state after the entropy observation (empty when the
     * gate was skipped or the baseline could not be established). */
    std::string entropy_receipt_sha256;
};

/* Inputs for the pre-merge gates Plan 30 (W2 E4 / U20) requires after the
 * rebase and before the fast-forward:
 *
 *  - entropy_ratchet: EntropyRatchet over the worktree's production C/C++
 *    delta (flow_graph reachability from shipped entrypoints). The baseline is
 *    the current main tree unless a receipted ratchet JSON is supplied.
 *  - accounting_audit: zero-orphan audit plus the removed-symbol disposition
 *    ledger (migrated | unified | retired-with-receipt).
 *
 * A gate that does not apply (no production C/C++ file in the diff) is
 * recorded as skipped in MergeOutcome::gate_detail - never silently a pass. */
struct MergeGateConfig {
    bool entropy_ratchet{true};
    bool accounting_audit{true};
    /* Empty: compute the baseline from the main working tree. */
    std::filesystem::path ratchet_baseline;
    /* Empty: "<worktree>/.cyber/accounting/dispositions.json" when present,
     * else "<repo>/.cyber/accounting/dispositions.json". */
    std::filesystem::path disposition_ledger;
    /* Empty: build/build_priv/.git/.cyber/third_party/vendor/node_modules/
     * packs. Matched by the accounting engine's exclusion rules. */
    std::vector<std::string> accounting_excludes;
};

/* Observability for the falsifiable bar: peak_in_flight is the high-water
 * mark of threads inside the merge critical section. It can never exceed 1
 * when the MergeQueue is correct. */
struct MergeQueueStats {
    uint64_t merged{0};
    uint32_t peak_in_flight{0};
};

MergeQueueStats merge_queue_stats();
void reset_merge_queue_stats();

class WorktreeSandboxManager {
public:
    explicit WorktreeSandboxManager(
        std::filesystem::path repo_root,
        std::filesystem::path wt_base = "/tmp/opencode/worktrees");

    WorktreeSandboxManager(const WorktreeSandboxManager&) = delete;
    WorktreeSandboxManager& operator=(const WorktreeSandboxManager&) = delete;

    /* Creates "cyber/wt/<task_id>" from the current HEAD in a fresh worktree.
     * The main working tree is never mutated. A pre-existing worktree for the
     * same task id is disposed first. */
    std::expected<WorktreeLease, std::string> checkout(std::string_view task_id);

    /* Single-writer MergeQueue. Stages and commits inside the shadow
     * worktree, rebases onto the *current* main HEAD, runs the configured
     * gates (entropy ratchet + accounting audit), then fast-forwards the main
     * branch. On any failure the diff is archived as
     * "<wt_base>/baseline_<task_id>.patch", the lease is disposed, and the
     * main HEAD is left bit-clean. */
    MergeOutcome merge_and_commit(const WorktreeLease& lease,
                                  std::string_view commit_msg,
                                  std::string_view receipt_sha256,
                                  const MergeGateConfig& gates = {});

    /* Removes the worktree and deletes its branch. When
     * archive_diff_as_baseline is set, "git diff HEAD" is written to
     * "<wt_base>/baseline_<task_id>.patch" first. */
    void dispose(const WorktreeLease& lease, bool archive_diff_as_baseline);

    /* Cleans stale worktrees and stray directories under wt_base after a
     * crash or rc=42 restart. `max_age_ns` defaults to one hour. Registered
     * worktrees are removed through git; stray directories are moved to the
     * XDG trash (never unlinked). */
    void sweep_orphans(uint64_t max_age_ns = 3600ULL * 1000000000ULL);

    const std::filesystem::path& repo_root() const { return repo_root_; }
    const std::filesystem::path& wt_base() const { return wt_base_; }

private:
    void dispose_locked(const WorktreeLease& lease, bool archive_diff_as_baseline);

    std::filesystem::path repo_root_;
    std::filesystem::path wt_base_;
};

} // namespace cyber::sandbox
