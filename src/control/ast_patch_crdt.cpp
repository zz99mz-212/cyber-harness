#include "cyber/ast_patch_crdt.hpp"

#include <algorithm>
#include <vector>

namespace cyber::lanes {

const char* ast_op_kind_name(AstOpKind kind) noexcept {
    switch (kind) {
        case AstOpKind::ReplaceBody: return "ReplaceBody";
        case AstOpKind::InsertMember: return "InsertMember";
        case AstOpKind::AddInclude: return "AddInclude";
        case AstOpKind::AppendRegistryRow: return "AppendRegistryRow";
        case AstOpKind::RenameSymbol: return "RenameSymbol";
    }
    return "Unknown";
}

CommutativityProof AstPatchCrdt::prove_ast_ops_commute(const AstPatchOp& a,
                                                      const AstPatchOp& b) {
    /* Byte offsets are only comparable on one base tree. */
    if (a.base_tree_sha256 != b.base_tree_sha256) {
        return {.commutes = false, .conflict_reason = "BASE_TREE_MISMATCH"};
    }

    /* Cross-file signature dependency. This runs before the file check: a
     * signature break in one TU is exactly the collision a file lock misses. */
    for (const std::string& written : a.written_sig_syms) {
        if (std::find(b.read_sig_deps.begin(), b.read_sig_deps.end(), written) !=
            b.read_sig_deps.end()) {
            return {.commutes = false, .conflict_reason = "SIG_WRITE_DEP:" + written};
        }
    }
    for (const std::string& written : b.written_sig_syms) {
        if (std::find(a.read_sig_deps.begin(), a.read_sig_deps.end(), written) !=
            a.read_sig_deps.end()) {
            return {.commutes = false, .conflict_reason = "SIG_WRITE_DEP:" + written};
        }
    }

    /* Different files with independent signatures commute. */
    if (a.file_path != b.file_path) {
        return {.commutes = true, .conflict_reason = {}};
    }

    /* A rename rewrites every use in the file; it never merges with a sibling
     * edit, even one whose byte span is disjoint. */
    if (a.kind == AstOpKind::RenameSymbol || b.kind == AstOpKind::RenameSymbol) {
        return {.commutes = false, .conflict_reason = "RENAME_SERIALIZE"};
    }

    /* Half-open spans: touching at a boundary is disjoint. */
    const bool disjoint = (a.byte_end <= b.byte_start) || (b.byte_end <= a.byte_start);
    if (!disjoint) {
        return {.commutes = false, .conflict_reason = "AST_SPAN_OVERLAP"};
    }
    return {.commutes = true, .conflict_reason = {}};
}

std::expected<std::string, std::string>
AstPatchCrdt::apply_commuting_ast_ops(std::string_view base_source,
                                     std::span<const AstPatchOp> ops) {
    if (ops.size() > kMaxOps) {
        return std::unexpected("TOO_MANY_OPS:" + std::to_string(ops.size()));
    }

    for (const AstPatchOp& op : ops) {
        if (op.byte_start > op.byte_end ||
            static_cast<std::size_t>(op.byte_end) > base_source.size()) {
            return std::unexpected("SPAN_OUT_OF_BOUNDS:" + op.op_id);
        }
    }

    /* op_id is the final tie-break of the canonical order, so a duplicate would
     * make two distinct patches compare equivalent and let input order leak
     * into the output. Refuse instead of diverging. */
    for (std::size_t i = 0; i < ops.size(); ++i) {
        for (std::size_t j = i + 1; j < ops.size(); ++j) {
            if (ops[i].op_id == ops[j].op_id) {
                return std::unexpected("DUPLICATE_OP_ID:" + ops[i].op_id);
            }
        }
    }

    /* Pairwise proof: every pair must commute before a single byte moves. */
    for (std::size_t i = 0; i < ops.size(); ++i) {
        for (std::size_t j = i + 1; j < ops.size(); ++j) {
            const CommutativityProof proof = prove_ast_ops_commute(ops[i], ops[j]);
            if (!proof.commutes) {
                return std::unexpected("NON_COMMUTING:" + proof.conflict_reason);
            }
        }
    }

    /* Canonical descending-offset order. Applying from the highest offset down
     * means a replacement never shifts an offset that is still to be applied,
     * so the result is independent of the input permutation. */
    std::vector<AstPatchOp> sorted(ops.begin(), ops.end());
    std::sort(sorted.begin(), sorted.end(), [](const AstPatchOp& x, const AstPatchOp& y) {
        if (x.byte_start != y.byte_start) return x.byte_start > y.byte_start;
        if (x.byte_end != y.byte_end) return x.byte_end > y.byte_end;
        return x.op_id > y.op_id;
    });

    std::string out(base_source);
    for (const AstPatchOp& op : sorted) {
        out.replace(op.byte_start, op.byte_end - op.byte_start, op.payload);
    }
    return out;
}

} // namespace cyber::lanes
