/*
 * W18 batch-workflow certification (Plan 31 section 7.5 W18, REQ-31-47, CW_31_03).
 *
 * Proves, with real bytes and SHA-256 receipts, that `AstPatchWorkflow`
 * composes the shipped `AstPatchCrdt` proof into a safe batch commit:
 *
 *   - 32 lanes over 4 shared files commit as one batch whose merged SHA-256 is
 *     identical across the 10 seeded permutations (order_invariant_verified);
 *   - 2 lanes that touch the same signature are refused as
 *     NonCommutingOverlap with the exact SIG_WRITE_DEP reason, both lanes
 *     recorded, and nothing applied (no silent clobber);
 *   - a lane emitted against a stale base tree is refused even when it is the
 *     only op in the batch (the shipped pairwise proof would apply it);
 *   - non-vacuity: with the pairwise proof skipped, the same two overlapping
 *     lanes produce a clobbered string, so a proof-less implementation would
 *     fail this test.
 *
 * Deterministic: fixed permutation seed, no threads, no filesystem.
 */

#include "cyber/ast_patch_crdt.hpp"
#include "cyber/ast_patch_workflow.hpp"
#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

int g_fail = 0;

#define CHECK(cond)                                                                 \
    do {                                                                            \
        if (!(cond)) {                                                              \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
            ++g_fail;                                                               \
        }                                                                           \
    } while (0)

using cyber::lanes::AstOpKind;
using cyber::lanes::AstPatchBatchOutcome;
using cyber::lanes::AstPatchCommitBatch;
using cyber::lanes::AstPatchCrdt;
using cyber::lanes::AstPatchLane;
using cyber::lanes::AstPatchOp;
using cyber::lanes::AstPatchWorkflow;
using cyber::lanes::CommuteStatus;
using cyber::lanes::CommutativityProof;

constexpr std::string_view kBaseTree =
    "0000000000000000000000000000000000000000000000000000000000000000";

AstPatchOp make_op(std::string op_id, std::string file_path, uint32_t start, uint32_t end,
                   std::string payload, AstOpKind kind = AstOpKind::ReplaceBody) {
    AstPatchOp op;
    op.op_id = std::move(op_id);
    op.file_path = std::move(file_path);
    op.ast_node_path = "ns:cyber/fn:" + op.op_id + "/body";
    op.kind = kind;
    op.byte_start = start;
    op.byte_end = end;
    op.base_tree_sha256 = std::string(kBaseTree);
    op.payload = std::move(payload);
    return op;
}

std::string sha256_of(const std::string& text) { return cyber::core::sha256_hex(text); }

/* The identical canonical sort+apply with the pairwise proof removed. Used ONLY
 * to show the proof is load-bearing; never a production path. */
std::string apply_without_pair_check(std::string_view base, std::vector<AstPatchOp> ops) {
    std::sort(ops.begin(), ops.end(), [](const AstPatchOp& x, const AstPatchOp& y) {
        if (x.byte_start != y.byte_start) return x.byte_start > y.byte_start;
        if (x.byte_end != y.byte_end) return x.byte_end > y.byte_end;
        return x.op_id > y.op_id;
    });
    std::string out(base);
    for (const AstPatchOp& op : ops) {
        out.replace(op.byte_start, op.byte_end - op.byte_start, op.payload);
    }
    return out;
}

bool contains_pair(const std::vector<std::pair<std::string, std::string>>& pairs,
                   std::string_view first, std::string_view second) {
    return std::any_of(pairs.begin(), pairs.end(), [&](const auto& p) {
        return p.first == first && p.second == second;
    });
}

/* 32 lanes over 4 shared files: 8 disjoint 32-byte blocks per file. */
void case_32_lanes_10_permutations() {
    constexpr uint32_t kFiles = 4;
    constexpr uint32_t kBlocksPerFile = 8;
    constexpr uint32_t kBlockBytes = 32;
    constexpr uint32_t kLaneCount = kFiles * kBlocksPerFile;

    const std::array<std::string, kFiles> files = {
        "include/cyber/shared_a.hpp",
        "include/cyber/shared_b.hpp",
        "src/control/shared_c.cpp",
        "src/control/shared_d.cpp",
    };

    std::string base;
    for (uint32_t f = 0; f < kFiles; ++f) {
        for (uint32_t b = 0; b < kBlocksPerFile; ++b) {
            std::string block = "F" + std::to_string(f) + "B" + std::to_string(b) + ":";
            while (block.size() < kBlockBytes - 1) block.push_back('.');
            block.push_back('\n');
            CHECK(block.size() == kBlockBytes);
            base += block;
        }
    }
    CHECK(base.size() == kFiles * kBlocksPerFile * kBlockBytes);

    const std::array<AstOpKind, 4> kinds = {
        AstOpKind::ReplaceBody, AstOpKind::InsertMember,
        AstOpKind::AddInclude, AstOpKind::AppendRegistryRow,
    };

    std::vector<AstPatchLane> lanes;
    std::vector<AstPatchOp> flat_ops;
    lanes.reserve(kLaneCount);
    flat_ops.reserve(kLaneCount);
    for (uint32_t i = 0; i < kLaneCount; ++i) {
        const uint32_t f = i % kFiles;
        const uint32_t b = i / kFiles;
        const uint32_t start = (f * kBlocksPerFile + b) * kBlockBytes;
        const std::string id = std::string("op_") + (i < 10 ? "0" : "") + std::to_string(i);
        AstPatchOp op = make_op(
            id, files[f], start, start + kBlockBytes,
            "P" + id + "=" + std::string(24, static_cast<char>('a' + i % 26)) + "\n",
            kinds[i % kinds.size()]);
        op.ast_node_path = "ns:cyber/fn:block_" + std::to_string(b) + "/body";
        flat_ops.push_back(op);

        AstPatchLane lane;
        lane.lane_id = "lane_" + std::to_string(i);
        lane.ops.push_back(std::move(op));
        lanes.push_back(std::move(lane));
    }
    CHECK(lanes.size() == 32);
    for (const std::string& file : files) {
        const auto per_file = std::count_if(flat_ops.begin(), flat_ops.end(),
                                            [&](const AstPatchOp& op) {
                                                return op.file_path == file;
                                            });
        CHECK(per_file == 8);
    }

    /* Independent reference: the shipped single-set join. */
    const auto reference = AstPatchCrdt::apply_commuting_ast_ops(base, flat_ops);
    CHECK(reference.has_value());
    if (!reference) return;
    const std::string reference_sha = sha256_of(*reference);

    const AstPatchBatchOutcome outcome =
        AstPatchWorkflow::commit_batch(base, kBaseTree, lanes);

    CHECK(outcome.status == CommuteStatus::Commutes);
    CHECK(outcome.conflict_reason.empty());
    CHECK(outcome.batch.order_invariant_verified);
    CHECK(outcome.permutations_checked == AstPatchWorkflow::kOrderPermutations);
    CHECK(outcome.permutation_sha256.size() == AstPatchWorkflow::kOrderPermutations);
    CHECK(outcome.distinct_permutation_sha256 == 1);
    CHECK(outcome.merged_source == *reference);
    CHECK(outcome.batch.merged_tree_sha256 == reference_sha);
    CHECK(outcome.batch.merged_tree_sha256 == sha256_of(outcome.merged_source));
    CHECK(outcome.batch.lane_ids.size() == 32);
    CHECK(std::is_sorted(outcome.batch.lane_ids.begin(), outcome.batch.lane_ids.end()));
    CHECK(outcome.batch.serialized_conflicts.empty());
    CHECK(!outcome.batch.receipt_sha256.empty());

    for (std::size_t p = 0; p < outcome.permutation_sha256.size(); ++p) {
        CHECK(outcome.permutation_sha256[p] == reference_sha);
        std::printf("[MEASURE] perm=%zu sha256=%s\n", p,
                    outcome.permutation_sha256[p].c_str());
    }
    std::printf(
        "[MEASURE] 32_lanes files=4 lanes=32 permutations=%zu distinct_sha256=%zu "
        "merged=%s receipt=%s status=%s\n",
        outcome.permutations_checked, outcome.distinct_permutation_sha256,
        outcome.batch.merged_tree_sha256.c_str(), outcome.batch.receipt_sha256.c_str(),
        cyber::lanes::commute_status_name(outcome.status));

    /* The receipt is deterministic: a second identical run seals the same one. */
    const AstPatchBatchOutcome rerun =
        AstPatchWorkflow::commit_batch(base, kBaseTree, lanes);
    CHECK(rerun.batch.receipt_sha256 == outcome.batch.receipt_sha256);
    CHECK(rerun.batch.merged_tree_sha256 == outcome.batch.merged_tree_sha256);
}

void case_signature_conflict() {
    const std::string base = "AAAABBBBCCCCDDDD";
    const std::string sig = "cyber::core::sha256_hex";

    AstPatchOp writer = make_op("op_writer", "src/control/writer.cpp", 0, 4, "WRIT");
    writer.written_sig_syms = {sig};
    AstPatchOp reader = make_op("op_reader", "src/control/reader.cpp", 8, 12, "READ");
    reader.read_sig_deps = {sig};

    std::vector<AstPatchLane> lanes(2);
    lanes[0].lane_id = "lane_writer";
    lanes[0].ops.push_back(writer);
    lanes[1].lane_id = "lane_reader";
    lanes[1].ops.push_back(reader);

    const AstPatchBatchOutcome outcome =
        AstPatchWorkflow::commit_batch(base, kBaseTree, lanes);

    CHECK(outcome.status == CommuteStatus::NonCommutingOverlap);
    CHECK(outcome.conflict_reason == "SIG_WRITE_DEP:" + sig);
    CHECK(!outcome.batch.order_invariant_verified);
    CHECK(outcome.batch.merged_tree_sha256.empty());
    CHECK(outcome.merged_source.empty());
    CHECK(outcome.permutations_checked == 0);
    CHECK(!outcome.batch.receipt_sha256.empty());

    /* Both lanes are listed, with the exact reason - no lane is silently lost. */
    CHECK(outcome.batch.lane_ids.size() == 2);
    CHECK(std::find(outcome.batch.lane_ids.begin(), outcome.batch.lane_ids.end(),
                    "lane_writer") != outcome.batch.lane_ids.end());
    CHECK(std::find(outcome.batch.lane_ids.begin(), outcome.batch.lane_ids.end(),
                    "lane_reader") != outcome.batch.lane_ids.end());
    CHECK(contains_pair(outcome.batch.serialized_conflicts, "lane_reader|lane_writer",
                        "SIG_WRITE_DEP:" + sig));

    /* No bytes lost: the refusal is all-or-nothing, so the base is untouched
     * and neither lane payload was partially applied. */
    CHECK(outcome.merged_source.empty());
    CHECK(outcome.merged_source.find("WRIT") == std::string::npos);
    CHECK(outcome.merged_source.find("READ") == std::string::npos);
    CHECK(lanes[0].ops[0].payload == "WRIT");
    CHECK(lanes[1].ops[0].payload == "READ");

    /* The shipped proof agrees on the pair, and the shipped join refuses it. */
    const CommutativityProof proof = AstPatchCrdt::prove_ast_ops_commute(writer, reader);
    CHECK(!proof.commutes);
    CHECK(proof.conflict_reason == "SIG_WRITE_DEP:" + sig);
    const std::vector<AstPatchOp> flat = {writer, reader};
    const auto shipped = AstPatchCrdt::apply_commuting_ast_ops(base, flat);
    CHECK(!shipped.has_value());
    if (!shipped) CHECK(shipped.error() == "NON_COMMUTING:SIG_WRITE_DEP:" + sig);

    /* Matched control: drop the signature dependency, same files/spans commit. */
    AstPatchOp clean_writer = writer;
    AstPatchOp clean_reader = reader;
    clean_writer.written_sig_syms.clear();
    clean_reader.read_sig_deps.clear();
    std::vector<AstPatchLane> clean_lanes(2);
    clean_lanes[0].lane_id = "lane_writer";
    clean_lanes[0].ops.push_back(clean_writer);
    clean_lanes[1].lane_id = "lane_reader";
    clean_lanes[1].ops.push_back(clean_reader);
    const AstPatchBatchOutcome control =
        AstPatchWorkflow::commit_batch(base, kBaseTree, clean_lanes);
    CHECK(control.status == CommuteStatus::Commutes);
    CHECK(control.batch.order_invariant_verified);
    CHECK(control.merged_source == "WRITBBBBREADDDDD");

    std::printf("[MEASURE] signature_conflict status=%s reason=%s lanes=%zu merged_empty=1 "
                "control=%s\n",
                cyber::lanes::commute_status_name(outcome.status),
                outcome.conflict_reason.c_str(),
                outcome.batch.serialized_conflicts.size(),
                cyber::lanes::commute_status_name(control.status));
}

void case_stale_base_refused() {
    const std::string base = "AAAABBBB";

    AstPatchOp stale = make_op("op_stale", "src/control/stale.cpp", 0, 4, "STAL");
    stale.base_tree_sha256 = std::string(64, 'f');

    /* Non-vacuity for this check: with one op there is no pair, so the shipped
     * join applies a stale-anchored patch without complaint. */
    const std::vector<AstPatchOp> flat = {stale};
    const auto shipped = AstPatchCrdt::apply_commuting_ast_ops(base, flat);
    CHECK(shipped.has_value());

    std::vector<AstPatchLane> lanes(1);
    lanes[0].lane_id = "lane_stale";
    lanes[0].ops.push_back(stale);

    const AstPatchBatchOutcome outcome =
        AstPatchWorkflow::commit_batch(base, kBaseTree, lanes);
    CHECK(outcome.status == CommuteStatus::SemanticAbiConflict);
    CHECK(outcome.conflict_reason == "BASE_TREE_MISMATCH");
    CHECK(!outcome.batch.order_invariant_verified);
    CHECK(outcome.batch.merged_tree_sha256.empty());
    CHECK(outcome.merged_source.empty());
    CHECK(contains_pair(outcome.batch.serialized_conflicts, "lane_stale",
                        "BASE_TREE_MISMATCH"));
    CHECK(!outcome.batch.receipt_sha256.empty());

    /* Matched control: the same op anchored on the batch base commits. */
    AstPatchOp fresh = stale;
    fresh.base_tree_sha256 = std::string(kBaseTree);
    std::vector<AstPatchLane> control_lanes(1);
    control_lanes[0].lane_id = "lane_fresh";
    control_lanes[0].ops.push_back(fresh);
    const AstPatchBatchOutcome control =
        AstPatchWorkflow::commit_batch(base, kBaseTree, control_lanes);
    CHECK(control.status == CommuteStatus::Commutes);
    CHECK(control.merged_source == "STALBBBB");

    std::printf("[MEASURE] stale_base status=%s reason=%s shipped_alone_applies=%d "
                "control=%s\n",
                cyber::lanes::commute_status_name(outcome.status),
                outcome.conflict_reason.c_str(), shipped.has_value() ? 1 : 0,
                cyber::lanes::commute_status_name(control.status));
}

/* Non-vacuity: skipping the pairwise proof clobbers one payload. A workflow
 * without the proof would return that string and fail the preserve-both check. */
void case_nonvacuity_clobber() {
    const std::string base = "ABCDEFGHIJKLMNOP";

    AstPatchOp a = make_op("op_a", "src/control/shared.cpp", 0, 8, "11111111");
    AstPatchOp b = make_op("op_b", "src/control/shared.cpp", 4, 12, "22222222");

    std::vector<AstPatchLane> lanes(2);
    lanes[0].lane_id = "lane_a";
    lanes[0].ops.push_back(a);
    lanes[1].lane_id = "lane_b";
    lanes[1].ops.push_back(b);

    const AstPatchBatchOutcome outcome =
        AstPatchWorkflow::commit_batch(base, kBaseTree, lanes);
    CHECK(outcome.status == CommuteStatus::NonCommutingOverlap);
    CHECK(outcome.conflict_reason == "AST_SPAN_OVERLAP");
    CHECK(outcome.merged_source.empty());
    CHECK(contains_pair(outcome.batch.serialized_conflicts, "lane_a|lane_b",
                        "AST_SPAN_OVERLAP"));

    /* What a proof-less implementation would have produced. */
    const std::string unchecked = apply_without_pair_check(base, {a, b});
    const std::string b_alone = apply_without_pair_check(base, {b});
    CHECK(unchecked == "111111112222MNOP");
    CHECK(unchecked.find("22222222") == std::string::npos);  // b's payload clobbered
    CHECK(b_alone.find("22222222") != std::string::npos);
    CHECK(unchecked != b_alone);

    /* A merge is only valid if both lanes survive. The unchecked one does not,
     * so an implementation that skipped the proof would fail this assertion. */
    const bool would_preserve_both =
        unchecked.find("11111111") != std::string::npos &&
        unchecked.find("22222222") != std::string::npos;
    CHECK(!would_preserve_both);

    /* Matched control: disjoint spans do commit and preserve both payloads. */
    AstPatchOp adjacent = make_op("op_c", "src/control/shared.cpp", 8, 16, "33333333");
    std::vector<AstPatchLane> control_lanes(2);
    control_lanes[0].lane_id = "lane_a";
    control_lanes[0].ops.push_back(a);
    control_lanes[1].lane_id = "lane_c";
    control_lanes[1].ops.push_back(adjacent);
    const AstPatchBatchOutcome control =
        AstPatchWorkflow::commit_batch(base, kBaseTree, control_lanes);
    CHECK(control.status == CommuteStatus::Commutes);
    CHECK(control.merged_source.find("11111111") != std::string::npos);
    CHECK(control.merged_source.find("33333333") != std::string::npos);

    std::printf("[MEASURE] nonvacuity workflow=%s unchecked=%s b_alone=%s "
                "would_preserve_both=%d control=%s\n",
                cyber::lanes::commute_status_name(outcome.status), unchecked.c_str(),
                b_alone.c_str(), would_preserve_both ? 1 : 0,
                cyber::lanes::commute_status_name(control.status));
}

bool wants(std::string_view only, std::string_view name) {
    return only.empty() || only == "all" || only == name;
}

} // namespace

int main(int argc, char** argv) {
    std::string_view only;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--case") {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "--case needs a name\n");
                return 2;
            }
            only = argv[++i];
        } else if (arg.starts_with("--case=")) {
            only = arg.substr(std::string_view("--case=").size());
        } else {
            std::fprintf(stderr,
                         "usage: %s [--case all|perm10|signature|stale_base|nonvacuity]\n",
                         argv[0]);
            return 2;
        }
    }
    const std::array<std::string_view, 5> known = {
        "all", "perm10", "signature", "stale_base", "nonvacuity",
    };
    if (!only.empty() && std::find(known.begin(), known.end(), only) == known.end()) {
        std::fprintf(stderr, "unknown case: %s\n", std::string(only).c_str());
        return 2;
    }

    if (wants(only, "perm10")) case_32_lanes_10_permutations();
    if (wants(only, "signature")) case_signature_conflict();
    if (wants(only, "stale_base")) case_stale_base_refused();
    if (wants(only, "nonvacuity")) case_nonvacuity_clobber();

    if (g_fail == 0) {
        std::printf("test_ast_crdt_workflow: PASS\n");
        return 0;
    }
    std::fprintf(stderr, "test_ast_crdt_workflow: %d failure(s)\n", g_fail);
    return 1;
}
