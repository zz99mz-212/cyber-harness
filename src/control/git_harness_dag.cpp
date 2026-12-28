#include "cyber/git_harness_dag.hpp"

#include "cyber/core.hpp"
#include "cyber/frontier_wal.hpp"

#include <algorithm>
#include <limits>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace cyber::dag {

namespace {

constexpr std::string_view kNodeTag = "git_harness_node.v1";

bool is_hex_sha(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (unsigned char c : s) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0xF]);
                    out.push_back(kHex[c & 0xF]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

/* Canonical tuple: identical logical nodes hash identically regardless of
 * parent order or wall clock. */
std::string canonical_node_tuple(const GitHarnessNode& n) {
    std::ostringstream oss;
    oss << kNodeTag << '|' << git_harness_kind_name(n.kind) << '|'
        << git_harness_mode_name(n.mode) << '|' << n.phase << '|';
    for (size_t i = 0; i < n.parent_sha256.size(); ++i) {
        if (i) oss << ',';
        oss << n.parent_sha256[i];
    }
    oss << '|' << n.belief_diff_sha256 << '|' << n.receipt_sha256 << '|'
        << git_harness_provenance_name(n.provenance_channel) << '|'
        << n.hypothesis_id << '|' << n.payload_json;
    return oss.str();
}

std::string join_parents(const std::vector<std::string>& parents) {
    std::string out;
    for (size_t i = 0; i < parents.size(); ++i) {
        if (i) out.push_back(',');
        out += parents[i];
    }
    return out;
}

std::vector<std::string> split_parents(std::string_view joined) {
    std::vector<std::string> out;
    size_t start = 0;
    while (start <= joined.size()) {
        const size_t comma = joined.find(',', start);
        const size_t end = (comma == std::string_view::npos) ? joined.size() : comma;
        if (end > start) out.emplace_back(joined.substr(start, end - start));
        if (comma == std::string_view::npos) break;
        start = comma + 1;
    }
    return out;
}

bool is_merge_verdict(std::string_view v) noexcept {
    return v == "VERIFIED" || v == "CERTIFIED";
}

} // namespace

const char* git_harness_mode_name(GitHarnessMode mode) noexcept {
    switch (mode) {
        case GitHarnessMode::Talker: return "talker";
        case GitHarnessMode::Reasoner: return "reasoner";
    }
    return "nodata:unknown-mode";
}

const char* git_harness_kind_name(GitHarnessNodeKind kind) noexcept {
    switch (kind) {
        case GitHarnessNodeKind::Root: return "root";
        case GitHarnessNodeKind::Turn: return "turn";
        case GitHarnessNodeKind::Hypothesis: return "hypothesis";
        case GitHarnessNodeKind::Fork: return "fork";
        case GitHarnessNodeKind::Merge: return "merge";
        case GitHarnessNodeKind::Abort: return "abort";
    }
    return "nodata:unknown-kind";
}

const char* git_harness_provenance_name(GitHarnessProvenance p) noexcept {
    switch (p) {
        case GitHarnessProvenance::Operator: return "operator";
        case GitHarnessProvenance::System: return "system";
        case GitHarnessProvenance::Tool: return "tool";
        case GitHarnessProvenance::UntrustedExternal: return "untrusted_external";
        case GitHarnessProvenance::Memory: return "memory";
    }
    return "nodata:unknown-provenance";
}

bool git_harness_parse_mode(std::string_view name, GitHarnessMode& out) noexcept {
    if (name == "talker") { out = GitHarnessMode::Talker; return true; }
    if (name == "reasoner") { out = GitHarnessMode::Reasoner; return true; }
    return false;
}

bool git_harness_parse_kind(std::string_view name, GitHarnessNodeKind& out) noexcept {
    if (name == "root") { out = GitHarnessNodeKind::Root; return true; }
    if (name == "turn") { out = GitHarnessNodeKind::Turn; return true; }
    if (name == "hypothesis") { out = GitHarnessNodeKind::Hypothesis; return true; }
    if (name == "fork") { out = GitHarnessNodeKind::Fork; return true; }
    if (name == "merge") { out = GitHarnessNodeKind::Merge; return true; }
    if (name == "abort") { out = GitHarnessNodeKind::Abort; return true; }
    return false;
}

bool git_harness_parse_provenance(std::string_view name, GitHarnessProvenance& out) noexcept {
    if (name == "operator") { out = GitHarnessProvenance::Operator; return true; }
    if (name == "system") { out = GitHarnessProvenance::System; return true; }
    if (name == "tool") { out = GitHarnessProvenance::Tool; return true; }
    if (name == "untrusted_external") { out = GitHarnessProvenance::UntrustedExternal; return true; }
    if (name == "memory") { out = GitHarnessProvenance::Memory; return true; }
    return false;
}

std::string GitHarnessDag::compute_node_sha256(const GitHarnessNode& node) {
    GitHarnessNode canonical = node;
    std::sort(canonical.parent_sha256.begin(), canonical.parent_sha256.end());
    canonical.parent_sha256.erase(
        std::unique(canonical.parent_sha256.begin(), canonical.parent_sha256.end()),
        canonical.parent_sha256.end());
    return cyber::core::sha256_hex(canonical_node_tuple(canonical));
}

bool GitHarnessDag::has_ancestor_kind(std::string_view node_sha256,
                                     GitHarnessNodeKind kind) const {
    std::vector<std::string> stack{std::string(node_sha256)};
    std::unordered_set<std::string> seen;
    while (!stack.empty()) {
        std::string cur = std::move(stack.back());
        stack.pop_back();
        if (!seen.insert(cur).second) continue;
        const auto it = nodes_.find(cur);
        if (it == nodes_.end()) continue;
        if (it->second.kind == kind) return true;
        for (const auto& p : it->second.parent_sha256) stack.push_back(p);
    }
    return false;
}

GitHarnessAppendResult GitHarnessDag::insert(GitHarnessNode node) {
    GitHarnessAppendResult res;

    std::sort(node.parent_sha256.begin(), node.parent_sha256.end());
    for (size_t i = 1; i < node.parent_sha256.size(); ++i) {
        if (node.parent_sha256[i] == node.parent_sha256[i - 1]) {
            res.status = "RED:duplicate-parent";
            return res;
        }
    }

    if (node.kind == GitHarnessNodeKind::Root) {
        if (!nodes_.empty()) { res.status = "RED:root-exists"; return res; }
        if (!node.parent_sha256.empty()) { res.status = "RED:root-has-parent"; return res; }
    } else {
        if (node.parent_sha256.empty()) { res.status = "NODATA:missing-parent"; return res; }
        for (const auto& p : node.parent_sha256) {
            if (!is_hex_sha(p)) { res.status = "NODATA:malformed-parent-sha"; return res; }
            if (nodes_.find(p) == nodes_.end()) {
                res.status = "NODATA:missing-parent:" + p.substr(0, 12);
                return res;
            }
        }
        for (const auto& p : node.parent_sha256) {
            if (has_ancestor_kind(p, GitHarnessNodeKind::Abort)) {
                res.status = "RED:branch-aborted";
                return res;
            }
        }
    }

    switch (node.kind) {
        case GitHarnessNodeKind::Fork:
            if (node.parent_sha256.size() != 1) { res.status = "RED:fork-parent-count"; return res; }
            break;
        case GitHarnessNodeKind::Merge: {
            if (node.parent_sha256.size() < 2) { res.status = "RED:merge-parent-count"; return res; }
            if (node.provenance_channel == GitHarnessProvenance::UntrustedExternal) {
                res.status = "RED:untrusted-merge";
                return res;
            }
            if (node.receipt_sha256.empty()) {
                res.status = "NODATA:missing-merge-receipt";
                return res;
            }
            break;
        }
        case GitHarnessNodeKind::Hypothesis:
            if (node.hypothesis_id.empty()) { res.status = "NODATA:missing-hypothesis-id"; return res; }
            break;
        case GitHarnessNodeKind::Abort:
            if (node.parent_sha256.size() != 1) { res.status = "RED:abort-parent-count"; return res; }
            break;
        case GitHarnessNodeKind::Root:
        case GitHarnessNodeKind::Turn:
            break;
    }

    if (node.payload_json.empty()) node.payload_json = "{}";
    if (node.payload_json.front() != '{' && node.payload_json.front() != '[') {
        res.status = "NODATA:malformed-payload";
        return res;
    }
    if (node.ts_ns < 0) { res.status = "NODATA:invalid-timestamp"; return res; }
    if (!node.belief_diff_sha256.empty() && !is_hex_sha(node.belief_diff_sha256)) {
        res.status = "NODATA:malformed-belief-diff-sha";
        return res;
    }
    if (!node.receipt_sha256.empty() && !is_hex_sha(node.receipt_sha256)) {
        res.status = "NODATA:malformed-receipt-sha";
        return res;
    }

    const std::string sha = compute_node_sha256(node);
    for (const auto& p : node.parent_sha256) {
        if (p == sha) { res.status = "RED:node-self-parent"; return res; }
    }
    if (nodes_.find(sha) != nodes_.end()) { res.status = "RED:node-exists"; return res; }

    node.node_sha256 = sha;
    nodes_.emplace(sha, node);
    order_.push_back(sha);
    res.ok = true;
    res.node_sha256 = sha;
    res.status = "ok";
    return res;
}

GitHarnessAppendResult GitHarnessDag::append(const GitHarnessAppendSpec& spec) {
    GitHarnessNode node;
    node.parent_sha256 = spec.parents;
    node.mode = spec.mode;
    node.phase = spec.phase;
    node.kind = spec.kind;
    node.belief_diff_sha256 = spec.belief_diff_sha256;
    node.receipt_sha256 = spec.receipt_sha256;
    node.provenance_channel = spec.provenance_channel;
    node.hypothesis_id = spec.hypothesis_id;
    node.payload_json = spec.payload_json;
    node.ts_ns = spec.ts_ns;

    if (spec.kind == GitHarnessNodeKind::Merge) {
        if (spec.merge_receipt.producer_plane.empty() || spec.merge_receipt.judge_plane.empty())
            return {false, {}, "NODATA:missing-plane-identity"};
        if (spec.merge_receipt.producer_plane == spec.merge_receipt.judge_plane)
            return {false, {}, "RED:PRODUCER_IS_JUDGE"};
        if (!is_merge_verdict(spec.merge_receipt.verdict))
            return {false, {}, "RED:merge-not-verified"};
        if (spec.merge_receipt.receipt_sha256.empty())
            return {false, {}, "NODATA:missing-merge-receipt"};
        if (!node.receipt_sha256.empty() &&
            node.receipt_sha256 != spec.merge_receipt.receipt_sha256)
            return {false, {}, "RED:merge-receipt-mismatch"};
        node.receipt_sha256 = spec.merge_receipt.receipt_sha256;
    }
    return insert(std::move(node));
}

GitHarnessAppendResult GitHarnessDag::create_root(GitHarnessMode mode,
                                                 std::string_view phase,
                                                 GitHarnessProvenance provenance,
                                                 std::string_view payload_json,
                                                 int64_t ts_ns) {
    GitHarnessAppendSpec spec;
    spec.kind = GitHarnessNodeKind::Root;
    spec.mode = mode;
    spec.phase = std::string(phase);
    spec.provenance_channel = provenance;
    spec.payload_json = std::string(payload_json);
    spec.ts_ns = ts_ns;
    return append(spec);
}

GitHarnessAppendResult GitHarnessDag::append_turn(std::string_view parent_sha,
                                                  GitHarnessMode mode,
                                                  std::string_view phase,
                                                  std::string_view provenance_channel,
                                                  std::string_view content,
                                                  int64_t ts_ns) {
    GitHarnessProvenance prov = GitHarnessProvenance::System;
    if (!git_harness_parse_provenance(provenance_channel, prov))
        return {false, {}, "NODATA:unknown-provenance"};
    GitHarnessAppendSpec spec;
    spec.kind = GitHarnessNodeKind::Turn;
    spec.mode = mode;
    spec.phase = std::string(phase);
    spec.parents = {std::string(parent_sha)};
    spec.provenance_channel = prov;
    spec.payload_json = "{\"content\":" + json_escape(content) + "}";
    spec.ts_ns = ts_ns;
    return append(spec);
}

GitHarnessAppendResult GitHarnessDag::fork_branch(std::string_view parent_sha,
                                                  std::string_view hypothesis_id,
                                                  std::string_view phase,
                                                  int64_t ts_ns) {
    GitHarnessAppendSpec spec;
    spec.kind = GitHarnessNodeKind::Fork;
    spec.parents = {std::string(parent_sha)};
    spec.hypothesis_id = std::string(hypothesis_id);
    spec.phase = std::string(phase);
    spec.payload_json = "{\"hypothesis_id\":" + json_escape(hypothesis_id) + "}";
    spec.ts_ns = ts_ns;
    const auto parent = get(parent_sha);
    if (parent) spec.mode = parent->mode;
    return append(spec);
}

GitHarnessAppendResult GitHarnessDag::merge_branches(std::span<const std::string> parents,
                                                     const GitHarnessMergeReceipt& receipt,
                                                     std::string_view phase,
                                                     int64_t ts_ns) {
    GitHarnessAppendSpec spec;
    spec.kind = GitHarnessNodeKind::Merge;
    spec.parents.assign(parents.begin(), parents.end());
    spec.phase = std::string(phase);
    spec.merge_receipt = receipt;
    spec.receipt_sha256 = receipt.receipt_sha256;
    spec.ts_ns = ts_ns;
    bool any_talker = false;
    for (const auto& p : spec.parents) {
        const auto node = get(p);
        if (node && node->mode == GitHarnessMode::Talker) any_talker = true;
    }
    spec.mode = any_talker ? GitHarnessMode::Talker : GitHarnessMode::Reasoner;
    /* v2 payload persists the merge receipt's plane identity so an independent
     * judge can re-verify producer != judge from the WAL alone (older nodes
     * carry only merge_receipt/verdict and are typed NODATA by the judge). */
    spec.payload_json = "{\"judge_plane\":" + json_escape(receipt.judge_plane) +
                        ",\"merge_receipt\":" + json_escape(receipt.receipt_sha256) +
                        ",\"producer_plane\":" + json_escape(receipt.producer_plane) +
                        ",\"verdict\":" + json_escape(receipt.verdict) + "}";
    return append(spec);
}

GitHarnessAppendResult GitHarnessDag::abort_branch(std::string_view parent_sha,
                                                   std::string_view reason,
                                                   int64_t ts_ns) {
    GitHarnessAppendSpec spec;
    spec.kind = GitHarnessNodeKind::Abort;
    spec.parents = {std::string(parent_sha)};
    spec.phase = "PH0";
    spec.payload_json = "{\"reason\":" + json_escape(reason) + "}";
    spec.ts_ns = ts_ns;
    const auto parent = get(parent_sha);
    if (parent) {
        spec.mode = parent->mode;
        spec.phase = parent->phase;
    }
    return append(spec);
}

std::optional<GitHarnessNode> GitHarnessDag::get(std::string_view node_sha256) const {
    const auto it = nodes_.find(std::string(node_sha256));
    if (it == nodes_.end()) return std::nullopt;
    return it->second;
}

std::vector<GitHarnessNode> GitHarnessDag::nodes() const {
    std::vector<GitHarnessNode> out;
    out.reserve(order_.size());
    for (const auto& sha : order_) {
        const auto it = nodes_.find(sha);
        if (it != nodes_.end()) out.push_back(it->second);
    }
    return out;
}

std::vector<std::string> GitHarnessDag::tips() const {
    std::unordered_set<std::string> has_child;
    for (const auto& [sha, node] : nodes_) {
        for (const auto& p : node.parent_sha256) has_child.insert(p);
    }
    std::vector<std::string> out;
    for (const auto& sha : order_) {
        if (has_child.find(sha) == has_child.end()) out.push_back(sha);
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::vector<std::string> GitHarnessDag::ancestors(std::string_view node_sha256) const {
    std::vector<std::string> out;
    std::unordered_set<std::string> seen;
    std::vector<std::string> stack{std::string(node_sha256)};
    while (!stack.empty()) {
        std::string cur = std::move(stack.back());
        stack.pop_back();
        const auto it = nodes_.find(cur);
        if (it == nodes_.end()) continue;
        for (const auto& p : it->second.parent_sha256) {
            if (seen.insert(p).second) {
                out.push_back(p);
                stack.push_back(p);
            }
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

bool GitHarnessDag::is_ancestor(std::string_view ancestor, std::string_view node) const {
    const auto anc = ancestors(node);
    return std::binary_search(anc.begin(), anc.end(), std::string(ancestor));
}

bool GitHarnessDag::verify_chain(std::string* err) const {
    if (err) err->clear();
    auto fail = [&](std::string msg) {
        if (err) *err = std::move(msg);
        return false;
    };
    std::unordered_map<std::string, size_t> index;
    index.reserve(order_.size());
    for (size_t i = 0; i < order_.size(); ++i) {
        if (!index.emplace(order_[i], i).second) return fail("RED:dag-duplicate-order-entry");
    }
    if (index.size() != nodes_.size()) return fail("RED:dag-index-mismatch");

    size_t root_count = 0;
    for (size_t i = 0; i < order_.size(); ++i) {
        const std::string& sha = order_[i];
        const auto it = nodes_.find(sha);
        if (it == nodes_.end()) return fail("RED:dag-dangling-order-entry");
        const GitHarnessNode& n = it->second;
        if (n.node_sha256 != sha) return fail("RED:dag-key-mismatch");
        if (compute_node_sha256(n) != sha) return fail("RED:dag-hash-mismatch:" + sha.substr(0, 12));
        if (n.kind == GitHarnessNodeKind::Root) {
            ++root_count;
            if (!n.parent_sha256.empty()) return fail("RED:dag-root-has-parent");
        } else if (n.parent_sha256.empty()) {
            return fail("NODATA:dag-missing-parent:" + sha.substr(0, 12));
        }
        if (n.kind == GitHarnessNodeKind::Merge) {
            if (n.parent_sha256.size() < 2) return fail("RED:dag-merge-parent-count");
            if (n.receipt_sha256.empty()) return fail("NODATA:dag-missing-merge-receipt");
        }
        if (n.kind == GitHarnessNodeKind::Fork && n.parent_sha256.size() != 1)
            return fail("RED:dag-fork-parent-count");
        if (n.kind == GitHarnessNodeKind::Abort && n.parent_sha256.size() != 1)
            return fail("RED:dag-abort-parent-count");
        if (n.kind == GitHarnessNodeKind::Hypothesis && n.hypothesis_id.empty())
            return fail("NODATA:dag-missing-hypothesis-id");
        for (const auto& p : n.parent_sha256) {
            const auto pit = index.find(p);
            if (pit == index.end())
                return fail("NODATA:dag-missing-parent:" + p.substr(0, 12));
            if (pit->second >= i) return fail("RED:dag-parent-cycle:" + p.substr(0, 12));
            if (has_ancestor_kind(p, GitHarnessNodeKind::Abort))
                return fail("RED:dag-aborted-descendant");
        }
    }
    if (!order_.empty() && root_count != 1) return fail("RED:dag-root-count");
    return true;
}

void GitHarnessDag::clear() noexcept {
    nodes_.clear();
    order_.clear();
}

bool GitHarnessDag::persist(storage::FrontierWalStore& wal, std::string* err) const {
    for (const auto& sha : order_) {
        const auto it = nodes_.find(sha);
        if (it == nodes_.end()) {
            if (err) *err = "RED:dag-dangling-order-entry";
            return false;
        }
        if (wal.get_git_harness_node(sha).has_value()) continue; /* idempotent */
        const GitHarnessNode& n = it->second;
        storage::GitHarnessNodeRow row;
        row.node_sha256 = n.node_sha256;
        row.parent_sha256 = join_parents(n.parent_sha256);
        row.mode = git_harness_mode_name(n.mode);
        row.phase = n.phase;
        row.kind = git_harness_kind_name(n.kind);
        row.belief_diff_sha256 = n.belief_diff_sha256;
        row.receipt_sha256 = n.receipt_sha256;
        row.provenance_channel = git_harness_provenance_name(n.provenance_channel);
        row.hypothesis_id = n.hypothesis_id;
        row.payload_json = n.payload_json;
        row.ts_ns = n.ts_ns;
        if (!wal.append_git_harness_node(row, err)) return false;
    }
    return true;
}

bool GitHarnessDag::load(storage::FrontierWalStore& wal, std::string* err) {
    std::string local_err;
    const auto rows = wal.list_git_harness_nodes(std::numeric_limits<size_t>::max(), &local_err);
    if (!local_err.empty()) {
        if (err) *err = local_err;
        return false;
    }
    clear();
    for (const auto& row : rows) {
        GitHarnessNode n;
        n.node_sha256 = row.node_sha256;
        n.parent_sha256 = split_parents(row.parent_sha256);
        if (!git_harness_parse_mode(row.mode, n.mode)) {
            if (err) *err = "NODATA:unknown-mode:" + row.mode;
            return false;
        }
        if (!git_harness_parse_kind(row.kind, n.kind)) {
            if (err) *err = "NODATA:unknown-kind:" + row.kind;
            return false;
        }
        if (!git_harness_parse_provenance(row.provenance_channel, n.provenance_channel)) {
            if (err) *err = "NODATA:unknown-provenance:" + row.provenance_channel;
            return false;
        }
        n.phase = row.phase;
        n.belief_diff_sha256 = row.belief_diff_sha256;
        n.receipt_sha256 = row.receipt_sha256;
        n.hypothesis_id = row.hypothesis_id;
        n.payload_json = row.payload_json;
        n.ts_ns = row.ts_ns;
        if (!nodes_.emplace(n.node_sha256, n).second) {
            if (err) *err = "RED:dag-duplicate-node";
            return false;
        }
        order_.push_back(n.node_sha256);
    }
    return verify_chain(err);
}

} // namespace cyber::dag
