/*
 * AstPatchCrdt certification (Plan 31 U25, REQ-31-47, CW_31_03).
 *
 * Proves, with real bytes and SHA-256 receipts:
 *
 *   - 32 concurrent ops spread over 4 shared files, applied in 10 random
 *     permutations, produce a byte-identical output hash every time;
 *   - a lane that writes a symbol signature another lane reads is refused
 *     with SIG_WRITE_DEP (across files, and symmetrically);
 *   - overlapping byte spans are refused with AST_SPAN_OVERLAP;
 *   - a rename never merges with a sibling edit in the same file
 *     (RENAME_SERIALIZE);
 *   - and, as the non-vacuity control, the same canonical sort+apply WITHOUT
 *     the pairwise proof silently clobbers half of one payload: the proof is
 *     load-bearing, not decorative.
 *
 * Deterministic: fixed mt19937 seed, no threads, no filesystem.
 */

#include "cyber/ast_patch_crdt.hpp"
#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <random>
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
using cyber::lanes::AstPatchCrdt;
using cyber::lanes::AstPatchOp;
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

/* 32 lanes over 4 shared files: 8 disjoint 32-byte blocks per file. */
void case_32_lanes_10_permutations() {
    constexpr uint32_t kFiles = 4;
    constexpr uint32_t kBlocksPerFile = 8;
    constexpr uint32_t kBlockBytes = 32;
    constexpr uint32_t kOpCount = kFiles * kBlocksPerFile;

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

    std::vector<AstPatchOp> ops;
    ops.reserve(kOpCount);
    for (uint32_t i = 0; i < kOpCount; ++i) {
        const uint32_t f = i % kFiles;
        const uint32_t b = i / kFiles;
        const uint32_t start = (f * kBlocksPerFile + b) * kBlockBytes;
        const std::string id = std::string("op_") + (i < 10 ? "0" : "") + std::to_string(i);
        AstPatchOp op = make_op(
            id, files[f], start, start + kBlockBytes,
            "P" + id + "=" + std::string(24, static_cast<char>('a' + i % 26)) + "\n",
            kinds[i % kinds.size()]);
        op.ast_node_path = "ns:cyber/fn:block_" + std::to_string(b) + "/body";
        ops.push_back(std::move(op));
    }
    CHECK(ops.size() == 32);
    for (const std::string& file : files) {
        const auto lanes = std::count_if(ops.begin(), ops.end(),
                                         [&](const AstPatchOp& op) { return op.file_path == file; });
        CHECK(lanes == 8);
    }

    const auto reference = AstPatchCrdt::apply_commuting_ast_ops(base, ops);
    CHECK(reference.has_value());
    if (!reference) return;
    const std::string reference_sha = sha256_of(*reference);

    std::mt19937 rng(0xC7B31u);
    std::array<std::string, 10> permutation_sha{};
    for (std::size_t perm = 0; perm < permutation_sha.size(); ++perm) {
        std::vector<AstPatchOp> shuffled = ops;
        std::shuffle(shuffled.begin(), shuffled.end(), rng);
        const auto result = AstPatchCrdt::apply_commuting_ast_ops(base, shuffled);
        CHECK(result.has_value());
        if (!result) {
            permutation_sha[perm] = "NODATA:refused";
            continue;
        }
        CHECK(*result == *reference);
        permutation_sha[perm] = sha256_of(*result);
        CHECK(permutation_sha[perm] == reference_sha);
        std::printf("[MEASURE] perm=%zu sha256=%s\n", perm, permutation_sha[perm].c_str());
    }

    const std::size_t matching =
        static_cast<std::size_t>(std::count(permutation_sha.begin(), permutation_sha.end(),
                                           reference_sha));
    std::array<std::string, 10> distinct = permutation_sha;
    std::sort(distinct.begin(), distinct.end());
    const auto distinct_end = std::unique(distinct.begin(), distinct.end());
    const std::size_t distinct_count =
        static_cast<std::size_t>(distinct_end - distinct.begin());
    CHECK(matching == permutation_sha.size());
    CHECK(distinct_count == 1);
    std::printf("[MEASURE] 32_lanes files=4 ops=32 permutations=%zu distinct_sha256=%zu reference=%s\n",
                permutation_sha.size(), distinct_count, reference_sha.c_str());
    if (matching != permutation_sha.size() || distinct_count != 1) {
        std::printf("RED:crdt-order-divergence\n");
    }
}

void case_sig_write_dep() {
    AstPatchOp writer = make_op("op_w", "src/control/writer.cpp", 0, 4, "WRIT");
    AstPatchOp reader = make_op("op_r", "src/control/reader.cpp", 0, 4, "READ");
    writer.written_sig_syms = {"cyber::core::sha256_hex"};
    reader.read_sig_deps = {"cyber::core::sha256_hex"};

    const CommutativityProof forward = AstPatchCrdt::prove_ast_ops_commute(writer, reader);
    CHECK(!forward.commutes);
    CHECK(forward.conflict_reason == "SIG_WRITE_DEP:cyber::core::sha256_hex");
    const CommutativityProof reverse = AstPatchCrdt::prove_ast_ops_commute(reader, writer);
    CHECK(!reverse.commutes);
    CHECK(reverse.conflict_reason == "SIG_WRITE_DEP:cyber::core::sha256_hex");

    const std::vector<AstPatchOp> ops = {writer, reader};
    const auto refused = AstPatchCrdt::apply_commuting_ast_ops("AAAABBBB", ops);
    CHECK(!refused.has_value());
    if (!refused) {
        CHECK(refused.error() == "NON_COMMUTING:SIG_WRITE_DEP:cyber::core::sha256_hex");
    }

    /* Matched control: same files and spans, no signature dependency -> merges. */
    AstPatchOp clean_writer = writer;
    AstPatchOp clean_reader = reader;
    clean_writer.written_sig_syms.clear();
    clean_reader.read_sig_deps.clear();
    CHECK(AstPatchCrdt::prove_ast_ops_commute(clean_writer, clean_reader).commutes);
    const std::vector<AstPatchOp> clean = {clean_writer, clean_reader};
    CHECK(AstPatchCrdt::apply_commuting_ast_ops("AAAABBBB", clean).has_value());

    std::printf("[MEASURE] sig_write_dep reason=%s refused=1 control_commutes=1\n",
                forward.conflict_reason.c_str());
}

void case_span_overlap() {
    AstPatchOp a = make_op("op_a", "src/control/shared.cpp", 0, 8, "AAAAAAAA");
    AstPatchOp b = make_op("op_b", "src/control/shared.cpp", 4, 12, "BBBBBBBB");

    const CommutativityProof proof = AstPatchCrdt::prove_ast_ops_commute(a, b);
    CHECK(!proof.commutes);
    CHECK(proof.conflict_reason == "AST_SPAN_OVERLAP");
    const CommutativityProof reverse = AstPatchCrdt::prove_ast_ops_commute(b, a);
    CHECK(!reverse.commutes);
    CHECK(reverse.conflict_reason == "AST_SPAN_OVERLAP");

    const std::vector<AstPatchOp> ops = {a, b};
    const auto refused = AstPatchCrdt::apply_commuting_ast_ops("0123456789abcdef", ops);
    CHECK(!refused.has_value());
    if (!refused) CHECK(refused.error() == "NON_COMMUTING:AST_SPAN_OVERLAP");

    /* Matched control: half-open spans that merely touch are disjoint. */
    AstPatchOp adjacent = make_op("op_c", "src/control/shared.cpp", 8, 16, "CCCCCCCC");
    CHECK(AstPatchCrdt::prove_ast_ops_commute(a, adjacent).commutes);
    const std::vector<AstPatchOp> adjacent_ops = {a, adjacent};
    CHECK(AstPatchCrdt::apply_commuting_ast_ops("0123456789abcdef", adjacent_ops).has_value());

    std::printf("[MEASURE] span_overlap reason=%s adjacent_commutes=1\n",
                proof.conflict_reason.c_str());
}

void case_rename_serializes() {
    AstPatchOp rename =
        make_op("op_rename", "src/control/shared.cpp", 0, 4, "renamed", AstOpKind::RenameSymbol);
    AstPatchOp sibling = make_op("op_sibling", "src/control/shared.cpp", 8, 12, "edit");

    const CommutativityProof proof = AstPatchCrdt::prove_ast_ops_commute(rename, sibling);
    CHECK(!proof.commutes);
    CHECK(proof.conflict_reason == "RENAME_SERIALIZE");
    const CommutativityProof reverse = AstPatchCrdt::prove_ast_ops_commute(sibling, rename);
    CHECK(!reverse.commutes);
    CHECK(reverse.conflict_reason == "RENAME_SERIALIZE");

    const std::vector<AstPatchOp> ops = {rename, sibling};
    const auto refused = AstPatchCrdt::apply_commuting_ast_ops("0123456789abcdef", ops);
    CHECK(!refused.has_value());
    if (!refused) CHECK(refused.error() == "NON_COMMUTING:RENAME_SERIALIZE");

    /* Two renames in one file serialize too. */
    AstPatchOp rename2 =
        make_op("op_rename2", "src/control/shared.cpp", 8, 12, "renamed2", AstOpKind::RenameSymbol);
    CHECK(AstPatchCrdt::prove_ast_ops_commute(rename, rename2).conflict_reason ==
          "RENAME_SERIALIZE");

    /* Matched control: a rename in another file is independent of this edit. */
    AstPatchOp other_file = make_op("op_other", "src/control/other.cpp", 8, 12, "edit");
    CHECK(AstPatchCrdt::prove_ast_ops_commute(rename, other_file).commutes);

    /* The Appendix E.2 free-function shape forwards to the same proof. */
    CHECK(cyber::lanes::prove_ast_ops_commute(rename, sibling).conflict_reason ==
          "RENAME_SERIALIZE");
    CHECK(std::string(cyber::lanes::ast_op_kind_name(AstOpKind::RenameSymbol)) == "RenameSymbol");

    std::printf("[MEASURE] rename_serialize reason=%s cross_file_control=1\n",
                proof.conflict_reason.c_str());
}

/* Non-vacuity: with the pair proof removed, two overlapping ops are applied as
 * if they were independent and one payload is partially overwritten. */
void case_nonvacuity_overlap_clobber() {
    const std::string base = "ABCDEFGHIJKLMNOP";
    AstPatchOp a = make_op("op_a", "src/control/shared.cpp", 0, 8, "11111111");
    AstPatchOp b = make_op("op_b", "src/control/shared.cpp", 4, 12, "22222222");

    const std::vector<AstPatchOp> ops = {a, b};
    const auto checked = AstPatchCrdt::apply_commuting_ast_ops(base, ops);
    CHECK(!checked.has_value());
    if (!checked) CHECK(checked.error() == "NON_COMMUTING:AST_SPAN_OVERLAP");

    const std::string unchecked = apply_without_pair_check(base, ops);
    /* b (higher start) lands first, then a overwrites its first four bytes. */
    CHECK(unchecked == "111111112222MNOP");
    CHECK(unchecked.find("22222222") == std::string::npos);

    const std::string b_alone = apply_without_pair_check(base, {b});
    CHECK(b_alone == "ABCD22222222MNOP");
    CHECK(b_alone.find("22222222") != std::string::npos);
    CHECK(unchecked != b_alone);
    /* The unchecked merge is exactly "a applied on top of b": b's payload is
     * half gone instead of the pair being refused. */
    CHECK(unchecked == apply_without_pair_check(b_alone, {a}));

    std::printf("[MEASURE] nonvacuity checked=refused unchecked=%s b_alone=%s lost_payload=1\n",
                unchecked.c_str(), b_alone.c_str());
}

void case_typed_refusals() {
    AstPatchOp a = make_op("op_a", "a.cpp", 0, 4, "AAAA");
    AstPatchOp b = make_op("op_b", "b.cpp", 0, 4, "BBBB");
    b.base_tree_sha256 = std::string(64, 'f');
    const CommutativityProof mismatch = AstPatchCrdt::prove_ast_ops_commute(a, b);
    CHECK(!mismatch.commutes);
    CHECK(mismatch.conflict_reason == "BASE_TREE_MISMATCH");
    const std::vector<AstPatchOp> mismatch_ops = {a, b};
    const auto mismatch_res = AstPatchCrdt::apply_commuting_ast_ops("AAAABBBB", mismatch_ops);
    CHECK(!mismatch_res.has_value());
    if (!mismatch_res) CHECK(mismatch_res.error() == "NON_COMMUTING:BASE_TREE_MISMATCH");

    AstPatchOp oob = make_op("op_oob", "a.cpp", 0, 99, "X");
    const std::vector<AstPatchOp> oob_ops = {oob};
    const auto oob_res = AstPatchCrdt::apply_commuting_ast_ops("AAAABBBB", oob_ops);
    CHECK(!oob_res.has_value());
    if (!oob_res) CHECK(oob_res.error() == "SPAN_OUT_OF_BOUNDS:op_oob");

    AstPatchOp dup1 = make_op("op_dup", "a.cpp", 0, 2, "X");
    AstPatchOp dup2 = make_op("op_dup", "a.cpp", 4, 6, "Y");
    const std::vector<AstPatchOp> dup_ops = {dup1, dup2};
    const auto dup_res = AstPatchCrdt::apply_commuting_ast_ops("AAAABBBB", dup_ops);
    CHECK(!dup_res.has_value());
    if (!dup_res) CHECK(dup_res.error() == "DUPLICATE_OP_ID:op_dup");

    std::vector<AstPatchOp> many;
    for (uint32_t i = 0; i <= AstPatchCrdt::kMaxOps; ++i) {
        many.push_back(make_op("op_many_" + std::to_string(i), "a.cpp", 0, 0, "Z"));
    }
    const auto many_res = AstPatchCrdt::apply_commuting_ast_ops("", many);
    CHECK(!many_res.has_value());
    if (!many_res) CHECK(many_res.error() == "TOO_MANY_OPS:65");

    std::printf("[MEASURE] typed_refusals base_tree=1 oob=1 duplicate=1 too_many=1\n");
}

} // namespace

namespace {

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
            std::fprintf(stderr, "usage: %s [--case all|perm10_and_sig_dep|overlap|rename|"
                                 "nonvacuity|typed_refusals]\n",
                         argv[0]);
            return 2;
        }
    }
    const std::array<std::string_view, 6> known = {
        "all", "perm10_and_sig_dep", "overlap", "rename", "nonvacuity", "typed_refusals",
    };
    if (!only.empty() && std::find(known.begin(), known.end(), only) == known.end()) {
        std::fprintf(stderr, "unknown case: %s\n", std::string(only).c_str());
        return 2;
    }

    if (wants(only, "perm10_and_sig_dep")) {
        case_32_lanes_10_permutations();
        case_sig_write_dep();
    }
    if (wants(only, "overlap")) case_span_overlap();
    if (wants(only, "rename")) case_rename_serializes();
    if (wants(only, "nonvacuity")) case_nonvacuity_overlap_clobber();
    if (wants(only, "typed_refusals")) case_typed_refusals();

    if (g_fail == 0) {
        std::printf("test_ast_patch_crdt_32lanes: PASS\n");
        return 0;
    }
    std::fprintf(stderr, "test_ast_patch_crdt_32lanes: %d failure(s)\n", g_fail);
    return 1;
}
