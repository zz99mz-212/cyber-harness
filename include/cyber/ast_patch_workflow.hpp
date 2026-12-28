#pragma once

/*
 * W18 - AST-patch batch workflow / commit receipts
 * (Plan 31 section 7.5 W18, Appendix R W18, REQ-31-47, CW_31_03).
 *
 * The shipped `AstPatchCrdt` (U25) answers a local question: does this *pair*
 * of patches commute, and what is the canonical join of one set?  W18 needs the
 * batch question a MergeQueue actually asks before it touches a tree:
 *
 *   - is every pair of ops in this batch commuting?          (pairwise proof)
 *   - is the join byte-identical for arbitrary orderings?     (order invariance)
 *   - which lanes conflict, and with what exact reason?       (serialization)
 *   - what is the deterministic receipt for this decision?    (receipt)
 *
 * `AstPatchWorkflow::commit_batch` never silently clobbers.  It is
 * all-or-nothing: if any pair fails the shipped `prove_commutes` proof, the
 * batch is refused, `merged_source` is empty, and every conflicting lane pair
 * is recorded in `serialized_conflicts` for ordered re-merge.  Only a fully
 * commuting batch is applied (through the shipped `apply_commuting_set`) and
 * then re-applied in `kOrderPermutations` seeded permutations; the merge is
 * committed only when all permutations hash byte-identically.
 *
 * Status mapping (typed, never a zero or a guess):
 *
 *   Commutes             - proof passed, 10/10 permutations identical.
 *   NonCommutingOverlap  - AST_SPAN_OVERLAP, SIG_WRITE_DEP:<sym>,
 *                          RENAME_SERIALIZE, or an order-invariance failure.
 *   SemanticAbiConflict  - a lane was emitted against a different base tree
 *                          (BASE_TREE_MISMATCH): its byte offsets are stale.
 *   ParseError           - malformed batch: TOO_MANY_OPS, DUPLICATE_OP_ID,
 *                          SPAN_OUT_OF_BOUNDS, DUPLICATE_LANE_ID, EMPTY_LANE_ID.
 *
 * `serialized_conflicts` entries are `{ "<lane_a>|<lane_b>", "<reason>" }`
 * with the lane pair sorted, the whole vector sorted and de-duplicated.  The
 * receipt is SHA-256 over a canonical, sorted rendering of the batch, so two
 * runs with the same inputs produce the same receipt and a changed conflict
 * set changes it.
 *
 * This is a pure deterministic CPU layer over caller-supplied sources; it
 * never touches the filesystem and extends, rather than replaces, U25.
 */

#include "cyber/ast_patch_crdt.hpp"
#include "cyber/core.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::lanes {

enum class CommuteStatus : uint8_t {
    Commutes = 0,
    NonCommutingOverlap = 1,
    SemanticAbiConflict = 2,
    ParseError = 3,
};

inline constexpr std::size_t kCommuteStatusCount = 4;

/* "Commutes" | "NonCommutingOverlap" | "SemanticAbiConflict" | "ParseError". */
inline const char* commute_status_name(CommuteStatus status) noexcept {
    switch (status) {
        case CommuteStatus::Commutes: return "Commutes";
        case CommuteStatus::NonCommutingOverlap: return "NonCommutingOverlap";
        case CommuteStatus::SemanticAbiConflict: return "SemanticAbiConflict";
        case CommuteStatus::ParseError: return "ParseError";
    }
    return "Unknown";
}

/* The committed batch, exactly the Plan 31 W18 shape plus its receipt. */
struct AstPatchCommitBatch {
    std::vector<std::string> lane_ids;            // sorted, unique
    std::string              base_tree_sha256;
    std::string              merged_tree_sha256;  // SHA-256 of merged_source; empty iff refused
    bool                     order_invariant_verified{false};
    std::vector<std::pair<std::string, std::string>> serialized_conflicts;
    std::string              receipt_sha256;
};

/* One lane's ordered patch sequence. Ops inside a lane are applied in order. */
struct AstPatchLane {
    std::string              lane_id;
    std::vector<AstPatchOp>  ops;
};

/* Full outcome: the batch decision plus the merged bytes (success only). */
struct AstPatchBatchOutcome {
    CommuteStatus       status{CommuteStatus::Commutes};
    AstPatchCommitBatch batch;
    std::string         merged_source;      // empty unless status == Commutes
    std::string         conflict_reason;    // first canonical reason; empty iff Commutes
    std::size_t         permutations_checked{0};
    std::size_t         distinct_permutation_sha256{0};
    std::vector<std::string> permutation_sha256;  // one entry per checked permutation
};

namespace detail {

/* splitmix64: a tiny, fully specified PRNG so permutation order is identical
 * on every standard library (std::shuffle's algorithm is implementation-defined
 * and would make receipts non-reproducible across toolchains). */
inline uint64_t splitmix64(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

/* Fisher-Yates driven by splitmix64. */
template <typename T>
inline void deterministic_shuffle(std::vector<T>& values, uint64_t& state) {
    for (std::size_t i = values.size(); i > 1; --i) {
        const std::size_t j = static_cast<std::size_t>(splitmix64(state) % i);
        std::swap(values[i - 1], values[j]);
    }
}

/* Canonical receipt input: every field that changes the decision, in a fixed
 * order, with lane ids and conflicts sorted so input order cannot leak in. */
inline std::string canonical_receipt_input(const AstPatchCommitBatch& batch) {
    std::vector<std::string> lanes = batch.lane_ids;
    std::sort(lanes.begin(), lanes.end());
    std::vector<std::pair<std::string, std::string>> conflicts = batch.serialized_conflicts;
    std::sort(conflicts.begin(), conflicts.end());

    std::string out = "W18|base=";
    out += batch.base_tree_sha256;
    out += "|merged=";
    out += batch.merged_tree_sha256;
    out += "|order_invariant=";
    out += batch.order_invariant_verified ? '1' : '0';
    out += "|lanes=";
    for (std::size_t i = 0; i < lanes.size(); ++i) {
        if (i != 0) out += ',';
        out += lanes[i];
    }
    out += "|conflicts=";
    for (std::size_t i = 0; i < conflicts.size(); ++i) {
        if (i != 0) out += ';';
        out += conflicts[i].first;
        out += "=>";
        out += conflicts[i].second;
    }
    return out;
}

/* Sort/de-dup conflicts, mark the batch refused, and seal its receipt. */
inline void finalize_refusal(AstPatchBatchOutcome& outcome) {
    AstPatchCommitBatch& batch = outcome.batch;
    std::sort(batch.serialized_conflicts.begin(), batch.serialized_conflicts.end());
    batch.serialized_conflicts.erase(
        std::unique(batch.serialized_conflicts.begin(), batch.serialized_conflicts.end()),
        batch.serialized_conflicts.end());
    batch.order_invariant_verified = false;
    batch.merged_tree_sha256.clear();
    outcome.merged_source.clear();
    batch.receipt_sha256 = cyber::core::sha256_hex(canonical_receipt_input(batch));
}

} // namespace detail

class AstPatchWorkflow {
public:
    /* How many seeded permutations the order-invariance proof runs. */
    static constexpr std::size_t kOrderPermutations = 10;
    static constexpr std::size_t kMaxOps = AstPatchCrdt::kMaxOps;
    /* "WD18" - fixed so a receipt is reproducible run to run. */
    static constexpr uint64_t kDefaultPermutationSeed = 0x57443138ull;

    /*
     * Prove and commit one batch of lanes against `base_source`.
     *
     * `base_tree_sha256` is the authoritative tree every op was produced
     * against; a lane carrying any other base is refused (SemanticAbiConflict)
     * even when it is the only op in the batch (the shipped pairwise proof has
     * no pair to compare and would otherwise apply it unchecked).
     */
    static AstPatchBatchOutcome commit_batch(
        std::string_view base_source,
        std::string_view base_tree_sha256,
        std::span<const AstPatchLane> lanes,
        uint64_t permutation_seed = kDefaultPermutationSeed) {
        AstPatchBatchOutcome outcome;
        AstPatchCommitBatch& batch = outcome.batch;
        batch.base_tree_sha256 = std::string(base_tree_sha256);

        const AstPatchCrdt crdt;

        struct TaggedOp {
            AstPatchOp op;
            std::string lane_id;
        };

        std::vector<TaggedOp> tagged;
        std::vector<std::string> lane_ids;
        lane_ids.reserve(lanes.size());
        for (const AstPatchLane& lane : lanes) {
            if (lane.lane_id.empty()) {
                outcome.status = CommuteStatus::ParseError;
                outcome.conflict_reason = "EMPTY_LANE_ID";
                batch.serialized_conflicts.push_back({"", "EMPTY_LANE_ID"});
                detail::finalize_refusal(outcome);
                return outcome;
            }
            lane_ids.push_back(lane.lane_id);
            for (const AstPatchOp& op : lane.ops) {
                tagged.push_back(TaggedOp{op, lane.lane_id});
            }
        }
        std::sort(lane_ids.begin(), lane_ids.end());
        batch.lane_ids = lane_ids;
        if (std::adjacent_find(lane_ids.begin(), lane_ids.end()) != lane_ids.end()) {
            const std::string dup = *std::adjacent_find(lane_ids.begin(), lane_ids.end());
            outcome.status = CommuteStatus::ParseError;
            outcome.conflict_reason = "DUPLICATE_LANE_ID:" + dup;
            batch.serialized_conflicts.push_back({dup, "DUPLICATE_LANE_ID"});
            detail::finalize_refusal(outcome);
            return outcome;
        }

        if (tagged.size() > kMaxOps) {
            outcome.status = CommuteStatus::ParseError;
            outcome.conflict_reason = "TOO_MANY_OPS:" + std::to_string(tagged.size());
            detail::finalize_refusal(outcome);
            return outcome;
        }

        /* (a0) Base-tree anchor: every op must have been produced against the
         * batch base. A singleton stale op has no pair for the shipped proof to
         * reject, so this check is W18's own and is load-bearing. */
        bool stale_base = false;
        for (const TaggedOp& t : tagged) {
            if (t.op.base_tree_sha256 != base_tree_sha256) {
                batch.serialized_conflicts.push_back({t.lane_id, "BASE_TREE_MISMATCH"});
                stale_base = true;
            }
        }
        if (stale_base) {
            outcome.status = CommuteStatus::SemanticAbiConflict;
            outcome.conflict_reason = "BASE_TREE_MISMATCH";
            detail::finalize_refusal(outcome);
            return outcome;
        }

        /* (a) Pairwise commutativity through the shipped proof. */
        bool saw_overlap = false;
        for (std::size_t i = 0; i < tagged.size(); ++i) {
            for (std::size_t j = i + 1; j < tagged.size(); ++j) {
                const CommutativityProof proof = crdt.prove_commutes(tagged[i].op, tagged[j].op);
                if (proof.commutes) continue;
                std::string a = tagged[i].lane_id;
                std::string b = tagged[j].lane_id;
                if (b < a) std::swap(a, b);
                batch.serialized_conflicts.push_back({a + "|" + b, proof.conflict_reason});
                saw_overlap = true;
            }
        }
        if (saw_overlap) {
            std::sort(batch.serialized_conflicts.begin(), batch.serialized_conflicts.end());
            outcome.status = CommuteStatus::NonCommutingOverlap;
            outcome.conflict_reason = batch.serialized_conflicts.front().second;
            detail::finalize_refusal(outcome);
            return outcome;
        }

        std::vector<AstPatchOp> reference_ops;
        reference_ops.reserve(tagged.size());
        for (const TaggedOp& t : tagged) reference_ops.push_back(t.op);

        /* (a cont.) The shipped join must accept the set we just proved. */
        const auto reference = crdt.apply_commuting_set(base_source, reference_ops);
        if (!reference) {
            const std::string err = reference.error();
            constexpr std::string_view kNonCommuting = "NON_COMMUTING:";
            if (err.rfind(std::string(kNonCommuting), 0) == 0) {
                outcome.status = CommuteStatus::NonCommutingOverlap;
                outcome.conflict_reason = err.substr(kNonCommuting.size());
                batch.serialized_conflicts.push_back({"", outcome.conflict_reason});
            } else {
                outcome.status = CommuteStatus::ParseError;
                outcome.conflict_reason = err;
            }
            detail::finalize_refusal(outcome);
            return outcome;
        }

        /* (b) Order invariance: the same set in 10 seeded permutations must be
         * byte-identical to the reference join. */
        const std::string reference_sha = cyber::core::sha256_hex(*reference);
        std::vector<TaggedOp> shuffled = tagged;
        uint64_t rng = permutation_seed;
        bool all_equal = true;
        outcome.permutation_sha256.reserve(kOrderPermutations);
        for (std::size_t p = 0; p < kOrderPermutations; ++p) {
            detail::deterministic_shuffle(shuffled, rng);
            std::vector<AstPatchOp> ops;
            ops.reserve(shuffled.size());
            for (const TaggedOp& t : shuffled) ops.push_back(t.op);
            const auto merged = crdt.apply_commuting_set(base_source, ops);
            if (!merged) {
                all_equal = false;
                outcome.permutation_sha256.push_back("NODATA:" + merged.error());
                continue;
            }
            if (*merged != *reference) all_equal = false;
            outcome.permutation_sha256.push_back(cyber::core::sha256_hex(*merged));
        }
        outcome.permutations_checked = kOrderPermutations;

        std::vector<std::string> distinct = outcome.permutation_sha256;
        std::sort(distinct.begin(), distinct.end());
        distinct.erase(std::unique(distinct.begin(), distinct.end()), distinct.end());
        outcome.distinct_permutation_sha256 = distinct.size();

        if (!all_equal || distinct.size() != 1 ||
            distinct.front() != reference_sha) {
            outcome.status = CommuteStatus::NonCommutingOverlap;
            outcome.conflict_reason = "ORDER_INVARIANT_VIOLATION";
            batch.serialized_conflicts.push_back({"", outcome.conflict_reason});
            detail::finalize_refusal(outcome);
            return outcome;
        }

        /* (d) Commit + deterministic receipt. */
        outcome.status = CommuteStatus::Commutes;
        outcome.merged_source = *reference;
        batch.merged_tree_sha256 = reference_sha;
        batch.order_invariant_verified = true;
        batch.receipt_sha256 = cyber::core::sha256_hex(detail::canonical_receipt_input(batch));
        return outcome;
    }
};

/* Free-function shape, matching the shipped header's alias convention. */
inline AstPatchBatchOutcome commit_ast_patch_batch(
    std::string_view base_source,
    std::string_view base_tree_sha256,
    std::span<const AstPatchLane> lanes,
    uint64_t permutation_seed = AstPatchWorkflow::kDefaultPermutationSeed) {
    return AstPatchWorkflow::commit_batch(base_source, base_tree_sha256, lanes, permutation_seed);
}

} // namespace cyber::lanes
