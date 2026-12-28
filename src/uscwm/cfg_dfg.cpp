// USCWM P2 (Plan 31 §4.3, Appendix J.1, REQ-31-19):
// basic-block CFG, intra-procedural reaching-definitions DFG with a 256-bit
// AVX2 union/diff bitset fixpoint, and a scalar parity oracle.

#include "cyber/flat_uast.hpp"

#include <algorithm>
#include <deque>
#include <limits>
#include <utility>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define CYBER_CFG_DFG_X86_64 1
#endif

namespace cyber::uscwm {

const char* to_string(StmtKind kind) noexcept {
    switch (kind) {
        case StmtKind::Assign: return "Assign";
        case StmtKind::Call: return "Call";
        case StmtKind::If: return "If";
        case StmtKind::Loop: return "Loop";
        case StmtKind::Return: return "Return";
    }
    return "Unknown";
}

const char* to_string(FlowEdgeKind kind) noexcept {
    switch (kind) {
        case FlowEdgeKind::Fallthrough: return "Fallthrough";
        case FlowEdgeKind::BranchTrue: return "BranchTrue";
        case FlowEdgeKind::BranchFalse: return "BranchFalse";
        case FlowEdgeKind::Return: return "Return";
        case FlowEdgeKind::Output: return "Output";
        case FlowEdgeKind::DataDep: return "DataDep";
    }
    return "Unknown";
}

/* ============================================================================
 * CFG builder
 * ========================================================================== */

namespace {

constexpr std::uint32_t kNoBlock = std::numeric_limits<std::uint32_t>::max();

struct CfgBuilder {
    Cfg cfg;
    std::vector<std::uint32_t> pending_return_edges;

    std::uint32_t new_block() {
        const std::uint32_t id = static_cast<std::uint32_t>(cfg.blocks.size());
        CfgBlock b;
        b.id = id;
        b.begin = static_cast<std::uint32_t>(cfg.stmts.size());
        b.end = b.begin;
        cfg.blocks.push_back(std::move(b));
        return id;
    }

    bool block_empty(std::uint32_t block) const {
        return cfg.blocks[block].begin == cfg.blocks[block].end;
    }

    void append(std::uint32_t block, const FlatStmt& stmt) {
        CfgBlock& blk = cfg.blocks[block];
        if (blk.begin == blk.end) {
            blk.begin = blk.end = static_cast<std::uint32_t>(cfg.stmts.size());
        }
        cfg.stmts.push_back(stmt);
        blk.end = static_cast<std::uint32_t>(cfg.stmts.size());
    }

    std::uint32_t add_edge(std::uint32_t from, std::uint32_t to, FlowEdgeKind kind) {
        const std::uint32_t idx = static_cast<std::uint32_t>(cfg.edges.size());
        cfg.edges.push_back(CfgEdge{from, to, kind});
        return idx;
    }
};

std::uint32_t emit_sequence(CfgBuilder& b, const std::vector<Stmt>& seq, std::uint32_t cur) {
    for (const Stmt& s : seq) {
        if (cur == kNoBlock) cur = b.new_block();
        if (s.kind == StmtKind::Loop && !b.block_empty(cur)) {
            // The back edge must land on the loop condition only, never on the
            // statements that precede it.
            const std::uint32_t header = b.new_block();
            b.add_edge(cur, header, FlowEdgeKind::Fallthrough);
            cur = header;
        }
        b.append(cur, FlatStmt{s.kind, s.defs, s.uses});
        switch (s.kind) {
            case StmtKind::Assign:
            case StmtKind::Call:
                break;
            case StmtKind::Return: {
                b.pending_return_edges.push_back(b.add_edge(cur, kNoBlock, FlowEdgeKind::Return));
                cur = kNoBlock;
                break;
            }
            case StmtKind::If: {
                const std::uint32_t then_b = b.new_block();
                const std::uint32_t else_b = b.new_block();
                const std::uint32_t merge_b = b.new_block();
                b.add_edge(cur, then_b, FlowEdgeKind::BranchTrue);
                b.add_edge(cur, else_b, FlowEdgeKind::BranchFalse);
                const std::uint32_t then_end = emit_sequence(b, s.body, then_b);
                if (then_end != kNoBlock) {
                    b.add_edge(then_end, merge_b, FlowEdgeKind::Fallthrough);
                }
                const std::uint32_t else_end = emit_sequence(b, s.else_body, else_b);
                if (else_end != kNoBlock) {
                    b.add_edge(else_end, merge_b, FlowEdgeKind::Fallthrough);
                }
                cur = merge_b;
                break;
            }
            case StmtKind::Loop: {
                const std::uint32_t body_b = b.new_block();
                const std::uint32_t exit_b = b.new_block();
                b.add_edge(cur, body_b, FlowEdgeKind::BranchTrue);
                b.add_edge(cur, exit_b, FlowEdgeKind::BranchFalse);
                const std::uint32_t body_end = emit_sequence(b, s.body, body_b);
                if (body_end != kNoBlock) {
                    b.add_edge(body_end, cur, FlowEdgeKind::Fallthrough);  // back edge
                }
                cur = exit_b;
                break;
            }
        }
    }
    return cur;
}

}  // namespace

Cfg build_cfg(const std::vector<Stmt>& program) {
    CfgBuilder b;
    b.new_block();  // entry, id 0
    std::uint32_t cur = emit_sequence(b, program, 0);
    const std::uint32_t exit = b.new_block();
    b.cfg.entry = 0;
    b.cfg.exit = exit;
    if (cur != kNoBlock) b.add_edge(cur, exit, FlowEdgeKind::Fallthrough);
    for (std::uint32_t ei : b.pending_return_edges) {
        b.cfg.edges[ei].to = exit;
    }
    // Rebuild successor lists from the edge list (creation order) so patched
    // return edges and their successors cannot disagree.
    for (CfgBlock& blk : b.cfg.blocks) blk.succ.clear();
    for (const CfgEdge& e : b.cfg.edges) {
        if (e.from < b.cfg.blocks.size() && e.to < b.cfg.blocks.size()) {
            b.cfg.blocks[e.from].succ.push_back(e.to);
        }
    }
    return std::move(b.cfg);
}

/* ============================================================================
 * Bitset primitives
 * ========================================================================== */

BitSet::BitSet(std::size_t nbits) : words((nbits + 63) / 64, 0) {}

bool BitSet::test(std::size_t bit) const noexcept {
    const std::size_t w = bit / 64;
    return w < words.size() && ((words[w] >> (bit % 64)) & 1ull) != 0;
}

void BitSet::set(std::size_t bit) {
    const std::size_t w = bit / 64;
    if (w >= words.size()) words.resize(w + 1, 0);
    words[w] |= 1ull << (bit % 64);
}

void BitSet::reset() noexcept {
    std::fill(words.begin(), words.end(), 0ull);
}

bool BitSet::none() const noexcept {
    for (std::uint64_t w : words) {
        if (w != 0) return false;
    }
    return true;
}

std::size_t BitSet::count() const noexcept {
    std::size_t n = 0;
    for (std::uint64_t w : words) n += static_cast<std::size_t>(__builtin_popcountll(w));
    return n;
}

void bitset_union_scalar(BitSet& dst, const BitSet& src) noexcept {
    const std::size_t n = std::min(dst.words.size(), src.words.size());
    for (std::size_t i = 0; i < n; ++i) dst.words[i] |= src.words[i];
}

void bitset_diff_scalar(BitSet& dst, const BitSet& src) noexcept {
    const std::size_t n = std::min(dst.words.size(), src.words.size());
    for (std::size_t i = 0; i < n; ++i) dst.words[i] &= ~src.words[i];
}

#if defined(CYBER_CFG_DFG_X86_64)
namespace {

bool cfg_dfg_avx2_available() noexcept {
#if defined(__GNUC__) || defined(__clang__)
    static const bool ok =
        (__builtin_cpu_supports("avx2") != 0) && (__builtin_cpu_supports("fma") != 0);
    return ok;
#else
    return false;
#endif
}

__attribute__((noinline, target("avx2,fma")))
void bitset_union_avx2_impl(std::uint64_t* dst, const std::uint64_t* src,
                            std::size_t n) noexcept {
    std::size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        const __m256i a =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + i));
        const __m256i b =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i),
                            _mm256_or_si256(a, b));
    }
    for (; i < n; ++i) dst[i] |= src[i];
}

__attribute__((noinline, target("avx2,fma")))
void bitset_diff_avx2_impl(std::uint64_t* dst, const std::uint64_t* src,
                           std::size_t n) noexcept {
    std::size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        const __m256i a =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + i));
        const __m256i b =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
        // a & ~b
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i),
                            _mm256_andnot_si256(b, a));
    }
    for (; i < n; ++i) dst[i] &= ~src[i];
}

}  // namespace
#endif  // CYBER_CFG_DFG_X86_64

void bitset_union_avx2(BitSet& dst, const BitSet& src) noexcept {
#if defined(CYBER_CFG_DFG_X86_64)
    if (cfg_dfg_avx2_available()) {
        const std::size_t n = std::min(dst.words.size(), src.words.size());
        bitset_union_avx2_impl(dst.words.data(), src.words.data(), n);
        return;
    }
#endif
    bitset_union_scalar(dst, src);
}

void bitset_diff_avx2(BitSet& dst, const BitSet& src) noexcept {
#if defined(CYBER_CFG_DFG_X86_64)
    if (cfg_dfg_avx2_available()) {
        const std::size_t n = std::min(dst.words.size(), src.words.size());
        bitset_diff_avx2_impl(dst.words.data(), src.words.data(), n);
        return;
    }
#endif
    bitset_diff_scalar(dst, src);
}

/* ============================================================================
 * Reaching definitions
 * ========================================================================== */

ReachingDefs compute_reaching_defs(const Cfg& cfg) {
    ReachingDefs r;
    if (!cfg.ok()) {
        r.nodata_reason = cfg.nodata_reason;
        return r;
    }
    const std::uint32_t nblocks = static_cast<std::uint32_t>(cfg.blocks.size());
    const std::uint32_t nstmts = static_cast<std::uint32_t>(cfg.stmts.size());

    // Variable universe (bitmask width is 32 by construction).
    std::uint32_t max_var = 0;
    for (const FlatStmt& s : cfg.stmts) {
        for (std::uint32_t v = 0; v < 32; ++v) {
            if ((s.defs & (1u << v)) != 0) max_var = std::max(max_var, v + 1);
            if ((s.uses & (1u << v)) != 0) max_var = std::max(max_var, v + 1);
        }
    }

    // Definition ids: one per (statement, defined variable).
    struct DefRef {
        std::uint32_t stmt;
        std::uint32_t var;
    };
    std::vector<DefRef> defs;
    std::uint32_t def_count = 0;
    for (const FlatStmt& s : cfg.stmts) {
        def_count += static_cast<std::uint32_t>(__builtin_popcount(s.defs));
    }
    r.def_count = def_count;
    defs.reserve(def_count);

    std::vector<BitSet> defs_of_var(max_var, BitSet(def_count));
    std::vector<std::vector<std::uint32_t>> stmt_def_ids(nstmts);
    std::uint32_t next_def = 0;
    for (std::uint32_t si = 0; si < nstmts; ++si) {
        const std::uint32_t d = cfg.stmts[si].defs;
        for (std::uint32_t v = 0; v < 32; ++v) {
            if ((d & (1u << v)) == 0) continue;
            defs.push_back(DefRef{si, v});
            stmt_def_ids[si].push_back(next_def);
            defs_of_var[v].set(next_def);
            ++next_def;
        }
    }

    std::vector<BitSet> gen(nblocks, BitSet(def_count));
    std::vector<BitSet> kill(nblocks, BitSet(def_count));
    for (std::uint32_t b = 0; b < nblocks; ++b) {
        const CfgBlock& blk = cfg.blocks[b];
        for (std::uint32_t si = blk.begin; si < blk.end; ++si) {
            for (std::uint32_t id : stmt_def_ids[si]) gen[b].set(id);
            const std::uint32_t d = cfg.stmts[si].defs;
            for (std::uint32_t v = 0; v < max_var; ++v) {
                if ((d & (1u << v)) != 0) bitset_union_avx2(kill[b], defs_of_var[v]);
            }
        }
    }

    std::vector<std::vector<std::uint32_t>> preds(nblocks);
    for (const CfgEdge& e : cfg.edges) {
        if (e.to < nblocks) preds[e.to].push_back(e.from);
    }
    for (std::vector<std::uint32_t>& p : preds) {
        std::sort(p.begin(), p.end());
        p.erase(std::unique(p.begin(), p.end()), p.end());
    }

    std::vector<BitSet> in(nblocks, BitSet(def_count));
    std::vector<BitSet> out(nblocks, BitSet(def_count));
    for (std::uint32_t b = 0; b < nblocks; ++b) out[b] = gen[b];

    std::deque<std::uint32_t> work;
    std::vector<std::uint8_t> queued(nblocks, 0);
    for (std::uint32_t b = 0; b < nblocks; ++b) {
        work.push_back(b);
        queued[b] = 1;
    }

    const std::uint32_t iteration_cap = nblocks * (def_count + 2u) + 16u;
    bool converged = true;
    while (!work.empty()) {
        const std::uint32_t b = work.front();
        work.pop_front();
        queued[b] = 0;
        if (++r.iterations > iteration_cap) {
            converged = false;
            break;
        }

        BitSet new_in(def_count);
        for (std::uint32_t p : preds[b]) bitset_union_avx2(new_in, out[p]);
        const bool in_changed = !(new_in == in[b]);
        in[b] = std::move(new_in);

        BitSet new_out = in[b];
        bitset_diff_avx2(new_out, kill[b]);
        bitset_union_avx2(new_out, gen[b]);
        if (in_changed || !(new_out == out[b])) {
            out[b] = std::move(new_out);
            for (std::uint32_t s : cfg.blocks[b].succ) {
                if (!queued[s]) {
                    work.push_back(s);
                    queued[s] = 1;
                }
            }
        }
    }
    r.in = std::move(in);
    r.out = std::move(out);
    r.converged = converged;
    if (!converged) {
        r.nodata_reason = "reaching-definitions fixpoint exceeded iteration cap";
        return r;
    }

    // Intra-block walk: uses read the reaching definitions at that point.
    for (std::uint32_t b = 0; b < nblocks; ++b) {
        BitSet cur = r.in[b];
        const CfgBlock& blk = cfg.blocks[b];
        for (std::uint32_t si = blk.begin; si < blk.end; ++si) {
            const FlatStmt& s = cfg.stmts[si];
            for (std::uint32_t v = 0; v < max_var; ++v) {
                if ((s.uses & (1u << v)) == 0) continue;
                for (std::uint32_t d = 0; d < def_count; ++d) {
                    if (defs_of_var[v].test(d) && cur.test(d)) {
                        r.data_edges.push_back(DataFlowEdge{defs[d].stmt, si, v});
                    }
                }
            }
            const std::uint32_t d = s.defs;
            for (std::uint32_t v = 0; v < max_var; ++v) {
                if ((d & (1u << v)) != 0) bitset_diff_avx2(cur, defs_of_var[v]);
            }
            for (std::uint32_t id : stmt_def_ids[si]) cur.set(id);
        }
    }
    std::sort(r.data_edges.begin(), r.data_edges.end(),
              [](const DataFlowEdge& a, const DataFlowEdge& b) {
                  if (a.use_stmt != b.use_stmt) return a.use_stmt < b.use_stmt;
                  if (a.def_stmt != b.def_stmt) return a.def_stmt < b.def_stmt;
                  return a.var < b.var;
              });
    r.data_edges.erase(std::unique(r.data_edges.begin(), r.data_edges.end()), r.data_edges.end());
    return r;
}

}  // namespace cyber::uscwm
