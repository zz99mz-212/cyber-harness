#pragma once

/* ============================================================================
 * git_harness_dag - GitHarness Turn/Hypothesis DAG for the Dual-Mode
 * Talker-Reasoner Cognitive OS (Plan 39 §2.2, REQ-39-17, CW_39_14).
 *
 * Every Mode A conversational turn and every Mode B R&D hypothesis step is an
 * immutable, content-addressed DAG node:
 *
 *   (node_sha256, parent_sha256[], mode, phase, belief_diff_sha256,
 *    receipt_sha256, provenance_channel)
 *
 * Invariants:
 *   - No silent overwrites: an identical node is RED:node-exists, never
 *     replaced; a parent must already exist (NODATA:missing-parent:<sha>).
 *   - Exploration forks a branch; a merge requires a producer != judge
 *     receipt (RED:PRODUCER_IS_JUDGE) with a verified verdict.
 *   - Aborted branches stay inspectable (negative knowledge) but can never
 *     grow descendants (RED:branch-aborted), so Mode A stays intact while a
 *     Mode B hypothesis aborts.
 *   - The hash chain is replayable: verify_chain() recomputes every node hash
 *     and checks parent ordering/acyclicity.
 *
 * Classical deterministic CPU code only; no probabilistic or claimed
 * capability without a receipt.
 * ========================================================================== */

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace cyber::storage {
class FrontierWalStore;
}

namespace cyber::dag {

enum class GitHarnessMode : std::uint8_t { Talker, Reasoner };
enum class GitHarnessNodeKind : std::uint8_t { Root, Turn, Hypothesis, Fork, Merge, Abort };
enum class GitHarnessProvenance : std::uint8_t {
    Operator,
    System,
    Tool,
    UntrustedExternal,
    Memory,
};

const char* git_harness_mode_name(GitHarnessMode mode) noexcept;
const char* git_harness_kind_name(GitHarnessNodeKind kind) noexcept;
const char* git_harness_provenance_name(GitHarnessProvenance p) noexcept;
bool git_harness_parse_mode(std::string_view name, GitHarnessMode& out) noexcept;
bool git_harness_parse_kind(std::string_view name, GitHarnessNodeKind& out) noexcept;
bool git_harness_parse_provenance(std::string_view name, GitHarnessProvenance& out) noexcept;

struct GitHarnessNode {
    std::string node_sha256;
    std::vector<std::string> parent_sha256; /* canonical: sorted, unique */
    GitHarnessMode mode = GitHarnessMode::Talker;
    std::string phase = "PH0";
    GitHarnessNodeKind kind = GitHarnessNodeKind::Turn;
    std::string belief_diff_sha256;
    std::string receipt_sha256;
    GitHarnessProvenance provenance_channel = GitHarnessProvenance::System;
    std::string hypothesis_id;
    std::string payload_json = "{}";
    int64_t ts_ns = 0;
};

struct GitHarnessMergeReceipt {
    std::string receipt_sha256;
    std::string producer_plane;
    std::string judge_plane;
    std::string verdict = "VERIFIED"; /* VERIFIED | CERTIFIED */
};

struct GitHarnessAppendSpec {
    GitHarnessNodeKind kind = GitHarnessNodeKind::Turn;
    GitHarnessMode mode = GitHarnessMode::Talker;
    std::string phase = "PH0";
    std::vector<std::string> parents;
    std::string belief_diff_sha256;
    std::string receipt_sha256;
    GitHarnessProvenance provenance_channel = GitHarnessProvenance::System;
    std::string hypothesis_id;
    std::string payload_json = "{}";
    int64_t ts_ns = 0;
    GitHarnessMergeReceipt merge_receipt; /* required for kind == Merge */
};

struct GitHarnessAppendResult {
    bool ok = false;
    std::string node_sha256;
    std::string status; /* "ok" | "RED:<reason>" | "NODATA:<reason>" */
};

class GitHarnessDag {
public:
    /* Content address over the canonical node tuple (ts_ns excluded). */
    static std::string compute_node_sha256(const GitHarnessNode& node);

    GitHarnessAppendResult append(const GitHarnessAppendSpec& spec);

    GitHarnessAppendResult create_root(GitHarnessMode mode,
                                       std::string_view phase,
                                       GitHarnessProvenance provenance,
                                       std::string_view payload_json,
                                       int64_t ts_ns);
    GitHarnessAppendResult append_turn(std::string_view parent_sha,
                                       GitHarnessMode mode,
                                       std::string_view phase,
                                       std::string_view provenance_channel,
                                       std::string_view content,
                                       int64_t ts_ns);
    GitHarnessAppendResult fork_branch(std::string_view parent_sha,
                                       std::string_view hypothesis_id,
                                       std::string_view phase,
                                       int64_t ts_ns);
    GitHarnessAppendResult merge_branches(std::span<const std::string> parents,
                                          const GitHarnessMergeReceipt& receipt,
                                          std::string_view phase,
                                          int64_t ts_ns);
    GitHarnessAppendResult abort_branch(std::string_view parent_sha,
                                        std::string_view reason,
                                        int64_t ts_ns);

    std::optional<GitHarnessNode> get(std::string_view node_sha256) const;
    std::vector<GitHarnessNode> nodes() const; /* insertion order */
    std::vector<std::string> tips() const;     /* deterministic sorted */
    std::vector<std::string> ancestors(std::string_view node_sha256) const;
    bool is_ancestor(std::string_view ancestor, std::string_view node) const;
    bool verify_chain(std::string* err = nullptr) const;

    std::size_t size() const noexcept { return nodes_.size(); }
    void clear() noexcept;

    /* Persistence through the frontier WAL git_harness_nodes table. */
    bool persist(storage::FrontierWalStore& wal, std::string* err = nullptr) const;
    bool load(storage::FrontierWalStore& wal, std::string* err = nullptr);

private:
    GitHarnessAppendResult insert(GitHarnessNode node);
    bool has_ancestor_kind(std::string_view node_sha256, GitHarnessNodeKind kind) const;

    std::unordered_map<std::string, GitHarnessNode> nodes_;
    std::vector<std::string> order_;
};

} // namespace cyber::dag
