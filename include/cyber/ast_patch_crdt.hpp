#pragma once

/*
 * U25 - deterministic AST-patch commutativity lock & conflict-free patch CRDT
 * (Plan 31 Appendix E.2, REQ-31-47, CW_31_03).
 *
 * A patch is a byte-span replacement anchored on a base tree. Two patches may
 * be merged only after `prove_ast_ops_commute` returns `commutes == true`; the
 * proof refuses, with a typed reason, when:
 *
 *   BASE_TREE_MISMATCH  - the two patches were produced against different
 *                         base trees, so their byte offsets are not comparable.
 *   SIG_WRITE_DEP:<sym> - one patch writes a symbol signature the other reads
 *                         (checked across files, not just inside one file).
 *   RENAME_SERIALIZE    - either patch renames a symbol: renames are ordered
 *                         against every sibling edit in the same file.
 *   AST_SPAN_OVERLAP    - two byte spans in the same file intersect.
 *
 * `apply_commuting_ast_ops` proves every pair first (O(K^2), K <= 64), then
 * applies the set in one canonical order - byte_start descending, byte_end
 * descending, op_id descending - so the output is byte-identical for every
 * input permutation. Applying from the back of the file means a replacement
 * never shifts an offset that has not been applied yet.
 *
 * This is a pure deterministic CPU algorithm over caller-supplied sources; it
 * never touches the filesystem and extends the lane ownership plane
 * (`cyber::lanes::LaneControl`) rather than replacing it.
 */

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::lanes {

enum class AstOpKind : uint8_t {
    ReplaceBody = 0,
    InsertMember = 1,
    AddInclude = 2,
    AppendRegistryRow = 3,
    RenameSymbol = 4,
};

inline constexpr std::size_t kAstOpKindCount = 5;

/* "ReplaceBody" | "InsertMember" | "AddInclude" | "AppendRegistryRow" | "RenameSymbol". */
const char* ast_op_kind_name(AstOpKind kind) noexcept;

/*
 * One patch. `byte_start`/`byte_end` are half-open offsets into the base source
 * the op was produced against; `base_tree_sha256` identifies that tree.
 * `written_sig_syms` are signatures this op changes, `read_sig_deps` are
 * signatures it relies on. `op_id` must be unique inside one applied set (it is
 * the final tie-break of the canonical order).
 */
struct AstPatchOp {
    std::string              op_id;
    std::string              file_path;
    std::string              ast_node_path;
    AstOpKind                kind = AstOpKind::ReplaceBody;
    uint32_t                 byte_start = 0;
    uint32_t                 byte_end = 0;
    std::string              base_tree_sha256;
    std::string              payload;
    std::vector<std::string> written_sig_syms;
    std::vector<std::string> read_sig_deps;
};

/* `commutes == true` iff `conflict_reason` is empty. */
struct CommutativityProof {
    bool        commutes = false;
    std::string conflict_reason;
};

class AstPatchCrdt {
public:
    /* Pairwise proof is O(K^2); the CRDT is bounded to this many ops per set. */
    static constexpr std::size_t kMaxOps = 64;

    /* Pairwise commutativity proof of two patches (see the file comment). */
    static CommutativityProof prove_ast_ops_commute(const AstPatchOp& a,
                                                   const AstPatchOp& b);

    /* Verify every op and every pair, then apply in canonical order. Errors:
     *   "TOO_MANY_OPS:<n>"
     *   "SPAN_OUT_OF_BOUNDS:<op_id>"
     *   "DUPLICATE_OP_ID:<op_id>"
     *   "NON_COMMUTING:<BASE_TREE_MISMATCH|SIG_WRITE_DEP:<sym>|RENAME_SERIALIZE|AST_SPAN_OVERLAP>"
     */
    static std::expected<std::string, std::string>
    apply_commuting_ast_ops(std::string_view base_source, std::span<const AstPatchOp> ops);

    /* Plan 31 U25 member-shaped aliases. */
    CommutativityProof prove_commutes(const AstPatchOp& a, const AstPatchOp& b) const {
        return prove_ast_ops_commute(a, b);
    }
    std::expected<std::string, std::string>
    apply_commuting_set(std::string_view base_source, std::span<const AstPatchOp> ops) const {
        return apply_commuting_ast_ops(base_source, ops);
    }
};

/* Plan 31 Appendix E.2 free-function shape; forwards to the class above. */
inline CommutativityProof prove_ast_ops_commute(const AstPatchOp& a, const AstPatchOp& b) {
    return AstPatchCrdt::prove_ast_ops_commute(a, b);
}

inline std::expected<std::string, std::string>
apply_commuting_ast_ops(std::string_view base_source, std::span<const AstPatchOp> ops) {
    return AstPatchCrdt::apply_commuting_ast_ops(base_source, ops);
}

} // namespace cyber::lanes
