#pragma once

#include "cyber/core.hpp"

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::storage {

/* ============================================================================
 * MerkleLedger - append-only binary Merkle tree over an ordered leaf sequence.
 *
 * The tree is the canonical "split at the largest power of two" Merkle tree:
 *
 *   root(leaves[lo..hi)) = leaves[lo]                       if hi - lo == 1
 *   root(leaves[lo..hi)) = H(root(lo..lo+k), root(lo+k..hi)) otherwise
 *     where k = largest power of two strictly less than (hi - lo)
 *
 * The persisted state is the *frontier*: one peak hash per binary level, which
 * is the classic Merkle mountain range frontier stack (at most 64 entries for a
 * 64-bit leaf count). append() is O(log n) hashing with a bounded stack; the
 * root is recovered by folding the peaks from the lowest to the highest level,
 * which is exactly the split-tree root above.
 *
 * Leaves are retained in memory so that inclusion proofs can be produced. A
 * ledger loaded with load_frontier() supports append()/root() but not proof()
 * (the leaves are not available); load() restores both.
 * ============================================================================ */

struct MerkleAppend {
    uint64_t    index = 0;   /* 0-based leaf index */
    uint64_t    level = 0;   /* frontier level that now holds the carried node */
    std::string root;       /* root after the append */
};

/* One inclusion-proof step. The orientation and the sibling's leaf count are
 * carried explicitly so verify() can check the claimed index as well as the
 * root (there is no need to know the total leaf count). */
struct MerkleSibling {
    std::string hash;
    bool        sibling_is_left = false;
    uint64_t    sibling_size = 0; /* number of leaves under the sibling */
};

using MerkleProof = std::vector<MerkleSibling>;

class MerkleLedger {
public:
    static constexpr size_t kMaxLevels = 64;

    /* Append one 64-hex leaf digest and return the new root. */
    MerkleAppend append(std::string_view leaf_sha) {
        std::string carry(leaf_sha);
        size_t level = 0;
        while (level < frontier_.size() && !frontier_[level].empty()) {
            carry = combine(frontier_[level], carry);
            frontier_[level].clear();
            ++level;
        }
        if (level >= kMaxLevels) {
            throw std::length_error("MerkleLedger frontier overflow");
        }
        if (level >= frontier_.size()) frontier_.resize(level + 1);
        frontier_[level] = carry;
        leaves_.emplace_back(leaf_sha);
        ++size_;
        return MerkleAppend{size_ - 1, level, root()};
    }

    /* Split-tree root over the frontier peaks, folded low level to high level. */
    std::string root() const {
        if (size_ == 0) return empty_root();
        size_t level = 0;
        while (level < frontier_.size() && frontier_[level].empty()) ++level;
        std::string acc = frontier_[level];
        for (size_t hi = level + 1; hi < frontier_.size(); ++hi) {
            if (!frontier_[hi].empty()) acc = combine(frontier_[hi], acc);
        }
        return acc;
    }

    /* Inclusion proof for leaf `index` (empty when the index is out of range). */
    MerkleProof proof(uint64_t index) const {
        MerkleProof out;
        if (index >= leaves_.size()) return out;
        range_proof(0, leaves_.size(), index, out);
        return out;
    }

    /* Recompute the root from the leaf and the proof; also check that the
     * proof places the leaf at `index` (the left siblings must cover exactly
     * `index` leaves). */
    static bool verify(std::string_view leaf_sha, uint64_t index,
                       const MerkleProof& proof, std::string_view root_sha) {
        std::string acc(leaf_sha);
        uint64_t left_leaves = 0;
        for (const auto& step : proof) {
            if (step.hash.size() != 64) return false;
            if (step.sibling_is_left) {
                acc = combine(step.hash, acc);
                left_leaves += step.sibling_size;
            } else {
                acc = combine(acc, step.hash);
            }
        }
        return left_leaves == index && std::string_view(acc) == root_sha;
    }

    uint64_t size() const noexcept { return size_; }
    bool empty() const noexcept { return size_ == 0; }
    const std::vector<std::string>& frontier() const noexcept { return frontier_; }
    const std::vector<std::string>& leaves() const noexcept { return leaves_; }

    void reset() {
        leaves_.clear();
        frontier_.clear();
        size_ = 0;
    }

    /* Restore only the frontier (append/root work; proof does not). */
    void load_frontier(std::vector<std::string> frontier, uint64_t size) {
        frontier_ = std::move(frontier);
        leaves_.clear();
        size_ = size;
    }

    /* Restore the frontier and every leaf (append/root/proof all work). */
    void load(std::vector<std::string> frontier, std::vector<std::string> leaves) {
        frontier_ = std::move(frontier);
        size_ = leaves.size();
        leaves_ = std::move(leaves);
    }

    /* H(left || right) over two 64-hex digests. Fixed width makes the
     * concatenation unambiguous. */
    static std::string combine(std::string_view left, std::string_view right) {
        std::string material;
        material.reserve(left.size() + right.size());
        material.append(left);
        material.append(right);
        return cyber::core::sha256_hex(material);
    }

    static std::string empty_root() { return std::string(64, '0'); }

private:
    static uint64_t largest_pow2_less(uint64_t n) noexcept {
        uint64_t k = 1;
        while (k * 2 < n) k <<= 1;
        return k;
    }

    std::string range_root(uint64_t lo, uint64_t hi) const {
        if (hi - lo == 1) return leaves_[lo];
        const uint64_t k = largest_pow2_less(hi - lo);
        return combine(range_root(lo, lo + k), range_root(lo + k, hi));
    }

    void range_proof(uint64_t lo, uint64_t hi, uint64_t index, MerkleProof& out) const {
        if (hi - lo == 1) return;
        const uint64_t k = largest_pow2_less(hi - lo);
        /* Recurse first so the proof is ordered leaf-to-root. */
        if (index < lo + k) {
            range_proof(lo, lo + k, index, out);
            out.push_back(MerkleSibling{range_root(lo + k, hi), false, hi - (lo + k)});
        } else {
            range_proof(lo + k, hi, index, out);
            out.push_back(MerkleSibling{range_root(lo, lo + k), true, k});
        }
    }

    std::vector<std::string> leaves_;
    std::vector<std::string> frontier_;
    uint64_t size_ = 0;
};

} // namespace cyber::storage
