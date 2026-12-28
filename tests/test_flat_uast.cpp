// USCWM P1/P2 differential tests (Plan 31 §4.3, Appendix J.1, REQ-31-19).
//
// Every AVX2 kernel is checked against its scalar oracle; the scoped-complexity
// fixture is checked against a hand-computed value and against the naive
// monotonic-depth sum it replaces; CFG/DFG match a hand-written reference;
// Tarjan and HLFET are checked on known graphs for determinism.

#include "cyber/flat_uast.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace cyber::uscwm;

namespace {

int g_checks = 0;
int g_failed = 0;

void check(bool cond, const char* msg) {
    ++g_checks;
    if (!cond) {
        ++g_failed;
        std::fprintf(stderr, "[FAIL] %s\n", msg);
    }
}

struct XorShift64 {
    std::uint64_t s;
    std::uint64_t next() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return s;
    }
    std::uint32_t bounded(std::uint32_t n) {
        return static_cast<std::uint32_t>(next() % static_cast<std::uint64_t>(n));
    }
};

std::uint8_t sample_byte(XorShift64& rng) {
    static constexpr char kDelims[8] = {'{', '}', '(', ')', '[', ']', ';', ','};
    const std::uint32_t r = rng.bounded(16);
    if (r < 8) return static_cast<std::uint8_t>(kDelims[r]);
    return static_cast<std::uint8_t>(rng.bounded(256));
}

/* ------------------------------------------------------------------ scanner */

void test_structural_scanner() {
    const char* sample = "{}()[];,";
    const ByteClassCounts anchor =
        structural_scan_scalar(reinterpret_cast<const std::uint8_t*>(sample), 8);
    check(anchor.open_brace == 1 && anchor.close_brace == 1, "scalar oracle: braces");
    check(anchor.open_paren == 1 && anchor.close_paren == 1, "scalar oracle: parens");
    check(anchor.open_bracket == 1 && anchor.close_bracket == 1, "scalar oracle: brackets");
    check(anchor.semicolon == 1 && anchor.comma == 1, "scalar oracle: ; and ,");
    check(anchor.total() == 8, "scalar oracle: exactly 8 structural bytes");

    check(structural_scan_avx2(nullptr, 0) == ByteClassCounts{}, "null/empty scans to zero");

    XorShift64 rng{0x9e3779b97f4a7c15ull};
    std::array<std::uint8_t, 128> buf{};
    std::uint32_t mismatches = 0;
    std::uint64_t delimiters_seen = 0;
    for (std::uint32_t trial = 0; trial < 512; ++trial) {
        const std::uint32_t len = rng.bounded(97);
        const std::uint32_t offset = rng.bounded(8);
        for (std::uint32_t i = 0; i < len; ++i) buf[offset + i] = sample_byte(rng);
        const ByteClassCounts fast = structural_scan_avx2(buf.data() + offset, len);
        const ByteClassCounts oracle = structural_scan_scalar(buf.data() + offset, len);
        if (!(fast == oracle)) ++mismatches;
        delimiters_seen += oracle.total();
    }
    check(mismatches == 0, "AVX2 scanner == scalar oracle on 512 random buffers");
    check(delimiters_seen > 0, "random corpus actually contained structural bytes (non-vacuous)");

    // Tail sweep: every length 0..64 over a fixed mixed buffer, all offsets.
    for (std::uint32_t off = 0; off < 4; ++off) {
        for (std::uint32_t len = 0; len <= 64; ++len) {
            const ByteClassCounts fast = structural_scan_avx2(buf.data() + off, len);
            const ByteClassCounts oracle = structural_scan_scalar(buf.data() + off, len);
            check(fast == oracle, "tail length/offset sweep matches");
        }
    }

    // Runtime dispatch must agree with the oracle too.
    check(structural_scan(buf.data(), 128) == structural_scan_scalar(buf.data(), 128),
          "dispatched scan agrees with the oracle");
}

/* ---------------------------------------------------------- scoped complexity */

FlatUast make_nested_ast() {
    FlatUast ast;
    ast.push_node(UastKind::Root, 0, 0, 100, 0x1000);
    ast.push_node(UastKind::If, 0, 10, 90, 0x2000);
    ast.push_node(UastKind::Loop, 1, 20, 80, 0x3000);
    ast.push_node(UastKind::Call, 2, 30, 40, 0x4000);
    ast.push_node(UastKind::Return, 3, 50, 56, 0x5000);
    return ast;
}

void test_scoped_complexity() {
    const FlatUast nested = make_nested_ast();
    check(nested.validate(), "nested fixture is a valid SoA");
    const ComplexityMetrics m = compute_scoped_complexity(nested);
    // if at nesting 0 -> 1+0, for at nesting 1 -> 1+1. Hand computed: 3.
    check(m.cognitive_cc == 3, "nested if{for{}} cognitive == 3 (hand computed)");
    check(m.mccabe_cc == 3, "nested if{for{}} McCabe == 3 (1 + 2)");
    check(m.max_nesting == 2, "max nesting is the call's real span depth (if > loop)");
    check(m.return_count == 1, "return counted once");

    // Flat sequence of three ifs whose advisory depth column is monotonic
    // (0,1,2): the buggy implementation sums 1+d = 6. Scoped must be 3.
    FlatUast flat;
    flat.push_node(UastKind::Root, 0, 0, 60, 0);
    flat.push_node(UastKind::If, 0, 0, 10, 0);
    flat.push_node(UastKind::If, 1, 20, 30, 0);
    flat.push_node(UastKind::If, 2, 40, 50, 0);
    flat.depth[1] = 0;
    flat.depth[2] = 1;
    flat.depth[3] = 2;
    std::uint32_t naive = 0;
    for (std::size_t i = 1; i < flat.size(); ++i) naive += 1u + flat.depth[i];
    const ComplexityMetrics fm = compute_scoped_complexity(flat);
    check(naive == 6, "monotonic-depth fixture would score 6 (proves the fixture is sharp)");
    check(fm.cognitive_cc == 3, "flat ifs score 3, not the monotonic 6");
    check(fm.max_nesting == 0, "flat ifs never nest");
    check(fm.cognitive_cc != naive, "scoped walk disagrees with the buggy monotonic sum");

    // derive_depths is the strict-decrement oracle for the advisory column.
    FlatUast derived = flat;
    derive_depths(derived);
    check(derived.depth[1] == 0 && derived.depth[2] == 0 && derived.depth[3] == 0,
          "derive_depths strictly pops on scope exit");
    FlatUast derived_nested = nested;
    derive_depths(derived_nested);
    check(derived_nested.depth[1] == 0, "nested if depth 0");
    check(derived_nested.depth[2] == 1, "loop inside if depth 1");
    check(derived_nested.depth[3] == 2, "call inside loop depth 2");
}

/* ------------------------------------------------------------- FlatUast build */

void test_flat_uast_builder() {
    const std::string src = "if (a) { for (;;) { x = 1; } } y = 2;";
    const FlatUast ast =
        build_flat_uast(reinterpret_cast<const std::uint8_t*>(src.data()), src.size());
    check(ast.validate(), "builder emits a valid SoA");
    check(ast.size() >= 5, "builder emitted root + if + loop + assigns");

    std::uint32_t if_idx = UINT32_MAX;
    std::uint32_t loop_idx = UINT32_MAX;
    std::uint32_t first_assign = UINT32_MAX;
    std::uint32_t last_assign = UINT32_MAX;
    for (std::uint32_t i = 0; i < ast.size(); ++i) {
        if (ast.kind[i] == UastKind::If && if_idx == UINT32_MAX) if_idx = i;
        if (ast.kind[i] == UastKind::Loop && loop_idx == UINT32_MAX) loop_idx = i;
        if (ast.kind[i] == UastKind::Assign) {
            if (first_assign == UINT32_MAX) first_assign = i;
            last_assign = i;
        }
    }
    check(if_idx != UINT32_MAX && loop_idx != UINT32_MAX, "builder found if and for");
    check(first_assign != UINT32_MAX && last_assign != UINT32_MAX, "builder found assignments");
    if (if_idx != UINT32_MAX && loop_idx != UINT32_MAX && first_assign != UINT32_MAX &&
        last_assign != UINT32_MAX) {
        check(ast.span_end[if_idx] > ast.span_end[loop_idx],
              "if span encloses the loop span");
        check(ast.depth[first_assign] == 2, "x = 1 sits two scopes deep");
        check(ast.depth[last_assign] == 0, "y = 2 is back at top level (strict decrement)");
    }
}

/* ----------------------------------------------------------- bitset parity */

void test_bitset_parity() {
    // Known-value semantics first, on more than one 256-bit lane.
    BitSet base(192);
    BitSet other(192);
    base.set(0);
    base.set(1);
    base.set(2);
    base.set(130);
    other.set(1);
    other.set(130);
    BitSet u = base;
    bitset_union_avx2(u, other);
    check(u.test(0) && u.test(1) && u.test(2) && u.test(130), "union keeps both sides");
    BitSet d = base;
    bitset_diff_avx2(d, other);
    check(d.test(0) && !d.test(1) && d.test(2) && !d.test(130), "diff is dst &= ~src");
    check(d.count() == 2, "diff popcount");

    XorShift64 rng{0xdeadbeefcafef00dull};
    std::uint32_t mismatches = 0;
    for (std::uint32_t trial = 0; trial < 128; ++trial) {
        const std::size_t words = 1 + rng.bounded(9);  // AVX2 lanes and scalar tails
        BitSet a(words * 64);
        BitSet b(words * 64);
        for (std::size_t w = 0; w < words; ++w) {
            a.words[w] = rng.next();
            b.words[w] = rng.next();
        }
        BitSet ua = a;
        BitSet us = a;
        bitset_union_avx2(ua, b);
        bitset_union_scalar(us, b);
        if (!(ua == us)) ++mismatches;
        BitSet da = a;
        BitSet ds = a;
        bitset_diff_avx2(da, b);
        bitset_diff_scalar(ds, b);
        if (!(da == ds)) ++mismatches;
    }
    check(mismatches == 0, "AVX2 bitset union/diff == scalar parity on 128 random cases");
}

/* ----------------------------------------------------------------- CFG/DFG */

Stmt assign(std::uint32_t defs, std::uint32_t uses) {
    Stmt s;
    s.kind = StmtKind::Assign;
    s.defs = defs;
    s.uses = uses;
    return s;
}

bool has_edge(const Cfg& cfg, std::uint32_t from, std::uint32_t to, FlowEdgeKind kind) {
    for (const CfgEdge& e : cfg.edges) {
        if (e.from == from && e.to == to && e.kind == kind) return true;
    }
    return false;
}

void test_cfg_dfg() {
    // x = 1; if (c) { y = x; } else { y = 2; } z = y; return z;
    // vars: x=0, y=1, z=2, c=3
    std::vector<Stmt> program;
    program.push_back(assign(1u << 0, 0));
    Stmt branch;
    branch.kind = StmtKind::If;
    branch.uses = 1u << 3;
    branch.body.push_back(assign(1u << 1, 1u << 0));
    branch.else_body.push_back(assign(1u << 1, 0));
    program.push_back(branch);
    program.push_back(assign(1u << 2, 1u << 1));
    Stmt ret;
    ret.kind = StmtKind::Return;
    ret.uses = 1u << 2;
    program.push_back(ret);

    const Cfg cfg = build_cfg(program);
    check(cfg.ok(), "CFG built");
    check(cfg.stmts.size() == 6, "CFG flattened 6 statements");
    check(cfg.blocks.size() == 5, "CFG has entry/then/else/merge/exit");
    check(cfg.entry == 0 && cfg.exit == 4, "entry and exit are explicit");
    check(has_edge(cfg, 0, 1, FlowEdgeKind::BranchTrue), "if true edge");
    check(has_edge(cfg, 0, 2, FlowEdgeKind::BranchFalse), "if false edge");
    check(has_edge(cfg, 1, 3, FlowEdgeKind::Fallthrough), "then joins merge");
    check(has_edge(cfg, 2, 3, FlowEdgeKind::Fallthrough), "else joins merge");
    check(has_edge(cfg, 3, 4, FlowEdgeKind::Return), "return reaches exit");
    check(cfg.blocks[0].begin == 0 && cfg.blocks[0].end == 2, "entry block holds x=1 and if");
    check(cfg.blocks[1].begin == 2 && cfg.blocks[1].end == 3, "then block holds y=x");
    check(cfg.blocks[2].begin == 3 && cfg.blocks[2].end == 4, "else block holds y=2");
    check(cfg.blocks[3].begin == 4 && cfg.blocks[3].end == 6, "merge holds z=y and return");

    const ReachingDefs rd = compute_reaching_defs(cfg);
    check(rd.ok(), "reaching definitions converged");
    check(rd.def_count == 4, "four definitions (x, y@2, y@3, z)");
    const std::vector<DataFlowEdge> reference = {
        DataFlowEdge{0, 2, 0},  // x -> y = x
        DataFlowEdge{2, 4, 1},  // y@then -> z = y
        DataFlowEdge{3, 4, 1},  // y@else -> z = y
        DataFlowEdge{4, 5, 2},  // z -> return z
    };
    check(rd.data_edges == reference, "DFG matches the hand-written reference");
    check(rd.in[3].test(0) && rd.in[3].test(1) && rd.in[3].test(2),
          "merge sees x and both y definitions");
    check(!rd.in[3].test(3), "merge does not see the z definition before it happens");

    // Loop back edge: i = 0; while (i) { x = 1; }
    std::vector<Stmt> loop_program;
    loop_program.push_back(assign(1u << 0, 0));  // i = 0
    Stmt loop;
    loop.kind = StmtKind::Loop;
    loop.uses = 1u << 0;
    loop.body.push_back(assign(1u << 1, 1u << 0));  // x = i
    loop_program.push_back(loop);
    const Cfg lcfg = build_cfg(loop_program);
    check(lcfg.ok(), "loop CFG built");
    check(has_edge(lcfg, 1, 2, FlowEdgeKind::BranchTrue), "loop true edge into body");
    check(has_edge(lcfg, 1, 3, FlowEdgeKind::BranchFalse), "loop false edge out");
    check(has_edge(lcfg, 2, 1, FlowEdgeKind::Fallthrough), "body back edge targets the header");
    const ReachingDefs lrd = compute_reaching_defs(lcfg);
    check(lrd.ok(), "loop reaching definitions converged");
    bool i_into_body = false;
    for (const DataFlowEdge& e : lrd.data_edges) {
        if (e.def_stmt == 0 && e.use_stmt == 2 && e.var == 0) i_into_body = true;
    }
    check(i_into_body, "loop body reads i from the preheader through the back edge");
}

/* --------------------------------------------------------------------- SCC */

void test_tarjan_scc() {
    // 0 -> 1 -> 2 -> 0, 2 -> 3 -> 4 -> 3
    const std::vector<std::vector<std::uint32_t>> adj = {{1}, {2}, {0, 3}, {4}, {3}};
    const SccResult scc = tarjan_scc(5, adj);
    check(scc.ok(), "Tarjan completed");
    check(scc.component_count == 2, "Tarjan found 2 SCCs");
    check(scc.component[0] == scc.component[1] && scc.component[1] == scc.component[2],
          "0,1,2 are one SCC");
    check(scc.component[3] == scc.component[4], "3,4 are one SCC");
    check(scc.component[0] != scc.component[3], "the two SCCs are distinct");

    const std::vector<std::vector<std::uint32_t>> dag = {{1, 2}, {3}, {3}, {}};
    const SccResult dscc = tarjan_scc(4, dag);
    check(dscc.ok() && dscc.component_count == 4, "DAG has one SCC per node");

    const std::vector<std::vector<std::uint32_t>> bad = {{9}};
    check(!tarjan_scc(1, bad).ok(), "out-of-range edge is NODATA, not a guess");

    // Iterative proof: a 200k-deep chain would overflow a recursive Tarjan.
    const std::uint32_t deep = 200000;
    std::vector<std::vector<std::uint32_t>> chain(deep);
    for (std::uint32_t v = 0; v + 1 < deep; ++v) chain[v].push_back(v + 1);
    const SccResult cscc = tarjan_scc(deep, chain);
    check(cscc.ok(), "deep chain Tarjan completed");
    check(cscc.component_count == deep, "deep chain has one SCC per node");
    check(cscc.component[0] != cscc.component[deep - 1], "deep chain components differ");
}

/* ------------------------------------------------------------------ HLFET */

void test_hlfet() {
    // 0 -> {1,2}, 1 -> 3, 2 -> 3, 4 independent.
    std::vector<BuildNode> nodes;
    nodes.push_back(BuildNode{0, 10.0, {}});
    nodes.push_back(BuildNode{1, 20.0, {0}});
    nodes.push_back(BuildNode{2, 5.0, {0}});
    nodes.push_back(BuildNode{3, 30.0, {1, 2}});
    nodes.push_back(BuildNode{4, 1.0, {}});

    const BuildSchedule sched = schedule_hlfet_build_order(nodes);
    check(sched.ok(), "HLFET scheduled the DAG");
    const std::vector<std::uint32_t> expected = {0, 1, 2, 3, 4};
    check(sched.order == expected, "HLFET order is critical path first, ties by id");
    check(sched.blevel.size() == 5, "bottom level per node");
    check(sched.blevel[0] == 60.0, "b-level of the entry is 10 + max(50, 35)");
    check(sched.blevel[3] == 30.0, "b-level of the sink is its estimate");

    // Dependencies are respected.
    std::vector<std::uint32_t> position(5, UINT32_MAX);
    for (std::uint32_t i = 0; i < sched.order.size(); ++i) position[sched.order[i]] = i;
    bool deps_ok = true;
    for (const BuildNode& nd : nodes) {
        for (std::uint32_t d : nd.deps) {
            if (position[d] >= position[nd.id]) deps_ok = false;
        }
    }
    check(deps_ok, "every dependency precedes its dependent");

    // Determinism across runs and across input permutations.
    const BuildSchedule again = schedule_hlfet_build_order(nodes);
    check(again.order == sched.order, "HLFET is identical across runs");
    check(again.blevel == sched.blevel, "b-levels are identical across runs");

    std::vector<BuildNode> shuffled = nodes;
    XorShift64 rng{0x123456789abcdefull};
    for (std::uint32_t i = 0; i < 32; ++i) {
        const std::uint32_t a = rng.bounded(5);
        const std::uint32_t b = rng.bounded(5);
        std::swap(shuffled[a], shuffled[b]);
    }
    const BuildSchedule permuted = schedule_hlfet_build_order(shuffled);
    check(permuted.ok(), "permuted DAG scheduled");
    check(permuted.order == sched.order, "order is invariant under input permutation");
    check(permuted.blevel == sched.blevel, "b-levels are invariant under input permutation");

    // Tie-break: equal b-level, smallest id first regardless of input order.
    const std::vector<BuildNode> tie_a = {BuildNode{1, 5.0, {}}, BuildNode{0, 5.0, {}}};
    const std::vector<BuildNode> tie_b = {BuildNode{0, 5.0, {}}, BuildNode{1, 5.0, {}}};
    check(schedule_hlfet_build_order(tie_a).order == std::vector<std::uint32_t>{0, 1},
          "tie breaks on the smallest id (input order 1,0)");
    check(schedule_hlfet_build_order(tie_b).order == std::vector<std::uint32_t>{0, 1},
          "tie breaks on the smallest id (input order 0,1)");

    // Fail closed.
    const std::vector<BuildNode> cyclic = {BuildNode{0, 1.0, {1}}, BuildNode{1, 1.0, {0}}};
    check(!schedule_hlfet_build_order(cyclic).ok(), "dependency cycle is NODATA");
    const std::vector<BuildNode> dup = {BuildNode{0, 1.0, {}}, BuildNode{0, 1.0, {}}};
    check(!schedule_hlfet_build_order(dup).ok(), "duplicate ids are NODATA");
    const std::vector<BuildNode> oob = {BuildNode{0, 1.0, {7}}};
    check(!schedule_hlfet_build_order(oob).ok(), "out-of-range dependency is NODATA");
    const std::vector<BuildNode> nan = {BuildNode{0, 0.0 / 0.0, {}}};
    check(!schedule_hlfet_build_order(nan).ok(), "non-finite estimate is NODATA");
}

}  // namespace

int main() {
    test_structural_scanner();
    test_scoped_complexity();
    test_flat_uast_builder();
    test_bitset_parity();
    test_cfg_dfg();
    test_tarjan_scc();
    test_hlfet();

    std::printf("[flat_uast] %d checks, %d failed\n", g_checks, g_failed);
    check(g_checks > 0, "test suite is non-vacuous");
    return g_failed == 0 ? 0 : 1;
}
