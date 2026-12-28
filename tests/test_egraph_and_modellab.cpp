// tests/test_egraph_and_modellab.cpp - Plan 30 (CW_30_29), U03 + weight retention.
//
// Three groups, each with a negative control:
//   1. equality saturation proves (a+b)*c == a*c + b*c over symbolic leaves and
//      Z3 independently certifies it (PROVED_RESTRICTED).  A bogus rewrite
//      rule is refused by the rule guard, and a false distributivity claim is
//      not certified.
//   2. Z3 structural induction proves sum i = n(n+1)/2 for every n >= 0, while
//      the claim n*n != 25*n (true for n < 25) is refuted with witness 25.
//      n = 18 is checked concretely as the positive instance.
//   3. ModelLab weight retention: the model returned by train_generative is the
//      trained one (its holdout bpb equals the report) and its holdout bpb
//      beats a fresh untrained control on the same held-out stream.
//   4. (--case egraph_u03_invariants) the U03 e-graph invariants: congruence
//      closure over 1000 random merge sequences, a false identity that is never
//      proved, the fixed-arena node bound with a zero-allocation proof for the
//      saturation primitives and a typed NODATA:egraph-budget, bounded
//      saturation that stops at max_iters, and extraction minimality against
//      brute-force enumeration.
//
// Build: make BUILD_DIR=build/ctc build/ctc/test_egraph_and_modellab
//
// Usage: ./test_egraph_and_modellab [--case <name>] [--emit-json <dir>]
//   --emit-json <dir>  also write the G12 raw artifact (proof.json) from this
//                      run's measurements into <dir>; nothing is written when
//                      an assertion failed.
//
// proof.json carries the G12 proof keys (certify_receipts.cpp probe_g12):
//   z3_valid_identity_proved      -- the distributivity identity and the
//                                    induction theorem were both proved, each
//                                    with a 64-hex Z3 certificate;
//   z3_n25_refuted                -- the false n*n = 25*n claim was refuted with
//                                    witness 25 and no certificate;
//   n18_dimensional_mismatch_rejected -- the N18 SI dimensional gate accepted
//                                    F = m*a (independently recomputed) and
//                                    rejected the mismatched E = F as a typed
//                                    NODATA:dim-mismatch, with the n = 18
//                                    closed-form instance checked.

#include "cyber/egraph.hpp"
#include "cyber/model_lab.hpp"
#include "cyber/physics.hpp"

/* The weight-retaining train_generative overload is defined in the module but
 * not re-declared in the header; test_model_lab.cpp follows the same pattern of
 * compiling the module into the test TU. */
#include "../src/cognitive/model_lab.cpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <new>
#include <random>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include <unistd.h>

/* ---- heap-allocation counter (U03 arena bound) --------------------------
 * Replacing the global allocation functions lets a scope prove that the
 * e-graph's fixed-arena saturation primitives never allocate. The arena's one
 * storage allocation is made before any tracked scope opens; only operator-new
 * calls are counted (libz3's own malloc-based allocator is not an arena
 * allocation and is out of scope for this claim). */
namespace {
std::atomic<std::size_t> g_heap_allocations{0};
std::atomic<bool> g_track_heap_allocations{false};
} // namespace

void* operator new(std::size_t size) {
    if (g_track_heap_allocations.load(std::memory_order_relaxed)) {
        g_heap_allocations.fetch_add(1, std::memory_order_relaxed);
    }
    if (void* p = std::malloc(size == 0 ? 1 : size)) return p;
    throw std::bad_alloc();
}
void* operator new[](std::size_t size) { return ::operator new(size); }
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }

namespace {

namespace fs = std::filesystem;

using cyber::cognitive::EGraphArena;
using cyber::cognitive::EClassId;
using cyber::cognitive::ENode;
using cyber::cognitive::EOp;
using cyber::cognitive::RewriteRule;
using cyber::cognitive::SaturationReceipt;
using cyber::cognitive::kInvalidEClass;
using namespace cyber::modellab;

int g_passed = 0;
int g_failed = 0;

/* Facts recorded by the run, consumed by write_g12_proof_artifact(). */
struct ProofFacts {
    bool distributivity_proved = false;
    bool distributivity_z3_certificate = false;
    bool induction_proved = false;
    bool induction_z3_certificate = false;
    bool n25_refuted = false;
    bool n25_witness = false;
    bool n25_no_certificate = false;
    std::string n25_status;
    bool n18_closed_form = false;
    bool n18_valid_identity_accepted = false;
    bool n18_valid_identity_recomputed = false;
    bool n18_mismatch_rejected = false;
    bool n18_mismatch_typed = false;
};
ProofFacts g_facts;

void check(bool cond, const std::string& what) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << what << "\n";
    }
}

// A small on-disk fixture for the induction instances, so the numbers are data
// rather than magic constants in the test body. The checked-in fixture under
// tests/fixtures/ is preferred; a scratch copy is written only when the probe
// runs outside the repository.
fs::path write_fixture() {
    const fs::path dir =
        fs::temp_directory_path() / ("test_egraph_and_modellab_" + std::to_string(::getpid()));
    std::error_code ec;
    fs::create_directories(dir, ec);
    const fs::path path = dir / "false_induction_n25_and_dim_mismatch.json";
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << "{\"n18\":18,\"false_n\":25}\n";
    return path;
}

// Walk up from the working directory looking for the checked-in fixture.
fs::path locate_repo_fixture() {
    std::error_code ec;
    fs::path dir = fs::current_path(ec);
    if (ec) return {};
    for (;;) {
        const fs::path candidate =
            dir / "tests" / "fixtures" / "false_induction_n25_and_dim_mismatch.json";
        if (fs::is_regular_file(candidate, ec)) return candidate;
        const fs::path parent = dir.parent_path();
        if (parent.empty() || parent == dir) return {};
        dir = parent;
    }
}

int64_t fixture_value(const fs::path& path, const std::string& key) {
    std::ifstream in(path, std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    const std::string needle = "\"" + key + "\":";
    const std::size_t at = text.find(needle);
    if (at == std::string::npos) return -1;
    return std::stoll(text.substr(at + needle.size()));
}

EClassId make_sym(EGraphArena& arena, int64_t tag) {
    const EClassId leaf = arena.add_const(tag);
    const EClassId one[1] = {leaf};
    return arena.add_op(EOp::Sym, one);
}

EClassId make_bin(EGraphArena& arena, EOp op, EClassId a, EClassId b) {
    const EClassId kids[2] = {a, b};
    return arena.add_op(op, kids);
}

// ---------------------------------------------------------------- group 1 --

void distributivity_via_saturation() {
    EGraphArena arena;
    const EClassId a = make_sym(arena, 0);
    const EClassId b = make_sym(arena, 1);
    const EClassId c = make_sym(arena, 2);

    const EClassId lhs = make_bin(arena, EOp::Mul, make_bin(arena, EOp::Add, a, b), c);
    const EClassId rhs = make_bin(arena, EOp::Add, make_bin(arena, EOp::Mul, a, c),
                                 make_bin(arena, EOp::Mul, b, c));
    check(!arena.equivalent(lhs, rhs), "lhs and rhs start in different e-classes");

    const RewriteRule distribute{"distribute", "Mul(Add(x, y), z)", "Add(Mul(x, z), Mul(y, z))",
                                 true};
    const RewriteRule rules[1] = {distribute};
    const SaturationReceipt receipt = arena.saturate_and_prove(lhs, rhs, rules, 16);

    check(receipt.equivalent, "(a+b)*c == a*c + b*c is proved");
    check(receipt.status == "PROVED_RESTRICTED", "status is PROVED_RESTRICTED");
    check(receipt.saturated, "saturation reached a fixpoint");
    check(receipt.z3_certificate_sha256.size() == 64,
          "Z3 independently issued a 64-hex certificate");
    g_facts.distributivity_proved = receipt.equivalent && receipt.status == "PROVED_RESTRICTED";
    g_facts.distributivity_z3_certificate = receipt.z3_certificate_sha256.size() == 64;
    check(receipt.enodes > 0 && receipt.eclasses > 0, "receipt records arena size");
    check(arena.equivalent(lhs, rhs), "the arena merged the two classes");

    // Negative control 1: an unsound rule is refused by the Z3 rule guard.
    EGraphArena bad;
    const EClassId x = make_sym(bad, 3);
    const EClassId y = make_sym(bad, 4);
    const EClassId bad_lhs = make_bin(bad, EOp::Add, x, y);
    const EClassId bad_rhs = make_bin(bad, EOp::Mul, x, y);
    const RewriteRule bogus{"bogus", "Add(x, y)", "Mul(x, y)", false};
    const RewriteRule bogus_rules[1] = {bogus};
    const SaturationReceipt bad_receipt = bad.saturate_and_prove(bad_lhs, bad_rhs, bogus_rules, 8);
    check(!bad_receipt.equivalent, "the bogus rule proves nothing");
    check(bad_receipt.status == "NODATA:z3-rule-invalid",
          "the bogus rule is refused as z3-rule-invalid");
    check(!bad.equivalent(bad_lhs, bad_rhs), "the bogus rule merged nothing");

    // Negative control 2: a false variant is not certified.
    EGraphArena off;
    const EClassId pa = make_sym(off, 0);
    const EClassId pb = make_sym(off, 1);
    const EClassId pc = make_sym(off, 2);
    const EClassId one = off.add_const(1);
    const EClassId true_lhs = make_bin(off, EOp::Mul, make_bin(off, EOp::Add, pa, pb), pc);
    const EClassId false_rhs =
        make_bin(off, EOp::Add,
                 make_bin(off, EOp::Add, make_bin(off, EOp::Mul, pa, pc),
                          make_bin(off, EOp::Mul, pb, pc)),
                 one);
    const RewriteRule off_rules[1] = {distribute};
    const SaturationReceipt off_receipt =
        off.saturate_and_prove(true_lhs, false_rhs, off_rules, 16);
    check(!off_receipt.equivalent, "(a+b)*c == a*c + b*c + 1 is not certified");
    check(off_receipt.status != "PROVED_RESTRICTED", "false claim has no proof status");
}

// ---------------------------------------------------------------- group 2 --

void z3_induction_and_refutation(const fs::path& fixture) {
    const int64_t n18 = fixture_value(fixture, "n18");
    const int64_t false_n = fixture_value(fixture, "false_n");
    check(n18 == 18 && false_n == 25, "fixture carries the n18 / n25 instances");

    // Concrete positive instance: sum 0..18 = 171 = 18*19/2.
    int64_t sum = 0;
    for (int64_t i = 0; i <= n18; ++i) sum += i;
    check(sum == n18 * (n18 + 1) / 2, "n18 satisfies the closed form");
    g_facts.n18_closed_form = sum == n18 * (n18 + 1) / 2;

    EGraphArena arena;
    const std::string sum_predicate =
        "(define-fun-rec sumto ((n Int)) Int (ite (<= n 0) 0 (+ n (sumto (- n 1)))))\n"
        "(define-fun P ((n Int)) Bool (= (* 2 (sumto n)) (* n (+ n 1))))";
    const SaturationReceipt proved = arena.prove_structural_induction(sum_predicate);
    check(proved.equivalent, "sum i = n(n+1)/2 is proved by structural induction");
    check(proved.status == "PROVED_RESTRICTED", "induction status is PROVED_RESTRICTED");
    check(proved.z3_certificate_sha256.size() == 64,
          "induction carries a 64-hex certificate");
    g_facts.induction_proved = proved.equivalent && proved.status == "PROVED_RESTRICTED";
    g_facts.induction_z3_certificate = proved.z3_certificate_sha256.size() == 64;

    // False claim that holds for every 0 <= n < 25 and fails exactly at n = 25
    // (the n = 0 case is included so the base obligation P(0) succeeds and the
    // refutation is the inductive step, not the base).
    const std::string false_predicate =
        "(define-fun P ((n Int)) Bool (or (= n 0) (not (= (* n n) (* 25 n)))))";
    const SaturationReceipt refuted = arena.prove_structural_induction(false_predicate);
    check(!refuted.equivalent, "the n=25 claim is not proved");
    check(refuted.status == "REFUTED:witness=25", "the refutation names witness 25");
    check(refuted.z3_certificate_sha256.empty(), "a refutation carries no certificate");
    g_facts.n25_refuted = !refuted.equivalent;
    g_facts.n25_witness = refuted.status == "REFUTED:witness=25";
    g_facts.n25_no_certificate = refuted.z3_certificate_sha256.empty();
    g_facts.n25_status = refuted.status;
}

// ---------------------------------------------------------------- N18 gate --
// The N18 symbolic SI dimensional gate: a true identity is accepted and
// independently recomputed, a dimensional mismatch is a typed refusal.
void n18_dimensional_gate() {
    using namespace cyber::physics;

    std::map<std::string, DimensionSI> env;
    env["m"] = kMassSI;
    env["a"] = kAccelerationSI;
    env["F"] = kForceSI;
    env["E"] = kEnergySI;

    const SiExpr force = si_symbol("F");
    const SiExpr mass_times_accel =
        si_op(SiExpr::Kind::Mul, {si_symbol("m"), si_symbol("a")});
    const DimCheckReceipt valid = check_dimensions(force, mass_times_accel, env);
    check(valid.dimensionally_consistent, "N18 accepts F = m*a");
    check(valid.identity_independently_recomputed,
          "N18 independently recomputes F = m*a");
    g_facts.n18_valid_identity_accepted = valid.dimensionally_consistent;
    g_facts.n18_valid_identity_recomputed = valid.identity_independently_recomputed;

    const SiExpr energy = si_symbol("E");
    const DimCheckReceipt mismatch = check_dimensions(energy, force, env);
    check(!mismatch.dimensionally_consistent, "N18 rejects E = F (dimensional mismatch)");
    check(mismatch.refusal_code == "NODATA:dim-mismatch",
          "the mismatch is a typed NODATA refusal");
    g_facts.n18_mismatch_rejected = !mismatch.dimensionally_consistent;
    g_facts.n18_mismatch_typed = mismatch.refusal_code == "NODATA:dim-mismatch";
}

// ------------------------------------------------- group 4: U03 invariants --
// (a) congruence closure, (b) a false identity, (c) the fixed-arena bound with
// a zero-allocation proof, (d) bounded saturation, (e) minimal extraction.

/* Counts operator-new calls made while it is alive. */
class HeapAllocationScope {
public:
    HeapAllocationScope() {
        g_heap_allocations.store(0, std::memory_order_relaxed);
        g_track_heap_allocations.store(true, std::memory_order_relaxed);
    }
    ~HeapAllocationScope() { g_track_heap_allocations.store(false, std::memory_order_relaxed); }
    HeapAllocationScope(const HeapAllocationScope&) = delete;
    HeapAllocationScope& operator=(const HeapAllocationScope&) = delete;
    [[nodiscard]] std::size_t count() const {
        return g_heap_allocations.load(std::memory_order_relaxed);
    }
};

/* An e-node as it was handed to the arena, together with the class `add`
 * returned for it. The arena exposes no node iterator, so the test tracks what
 * it inserted and re-canonicalises it through the public `find`. */
struct TrackedNode {
    EClassId cls = 0;
    ENode node;
};

ENode canonicalize_node(EGraphArena& arena, ENode n) {
    for (std::uint16_t i = 0; i < n.arity && i < 4; ++i) n.child[i] = arena.find(n.child[i]);
    return n;
}

/* Full e-node identity: operator, arity, canonical children and immediate.
 * For non-Const nodes the immediate is always 0/1, so this is exactly
 * "(op_tag, canonical children)" plus the Const payload that distinguishes
 * two constants. */
using NodeKey = std::tuple<std::uint16_t, std::uint16_t, std::uint32_t, std::uint32_t,
                           std::uint32_t, std::uint32_t, std::int64_t, std::int64_t>;

NodeKey node_key(const ENode& n) {
    return NodeKey{n.op_tag, n.arity, n.child[0], n.child[1], n.child[2], n.child[3],
                   n.imm_num, n.imm_den};
}

void track_const(EGraphArena& arena, std::int64_t value, std::vector<TrackedNode>& tracked) {
    ENode n;
    n.op_tag = static_cast<std::uint16_t>(EOp::Const);
    n.arity = 0;
    n.imm_num = value;
    n.imm_den = 1;
    const EClassId cls = arena.add_const(value);
    if (cls != kInvalidEClass) tracked.push_back(TrackedNode{cls, n});
}

void track_op(EGraphArena& arena, EOp op, const std::vector<EClassId>& children,
              std::vector<TrackedNode>& tracked) {
    ENode n;
    n.op_tag = static_cast<std::uint16_t>(op);
    n.arity = static_cast<std::uint16_t>(children.size());
    for (std::size_t i = 0; i < children.size() && i < 4; ++i) n.child[i] = children[i];
    const EClassId cls = arena.add_op(op, children);
    if (cls != kInvalidEClass) tracked.push_back(TrackedNode{cls, n});
}

void build_random_graph(EGraphArena& arena, std::mt19937& rng, std::size_t target_nodes,
                        std::vector<TrackedNode>& tracked) {
    const EOp binary[] = {EOp::Add, EOp::Mul, EOp::BitXor, EOp::Commutator, EOp::Diff};
    const EOp unary[] = {EOp::Popcnt, EOp::Sym, EOp::Int};
    for (int i = 0; i < 3; ++i) track_const(arena, i, tracked);
    while (tracked.size() < target_nodes) {
        std::vector<EClassId> children;
        children.push_back(tracked[rng() % tracked.size()].cls);
        if (rng() % 3 == 0) {
            track_op(arena, unary[rng() % 3], children, tracked);
        } else {
            children.push_back(tracked[rng() % tracked.size()].cls);
            track_op(arena, binary[rng() % 5], children, tracked);
        }
    }
}

/* Returns true when every pair of congruent e-nodes shares an e-class. */
bool congruence_invariant(EGraphArena& arena, const std::vector<TrackedNode>& tracked,
                          std::string& violation) {
    std::map<NodeKey, EClassId> first_class;
    for (const TrackedNode& t : tracked) {
        const ENode canon = canonicalize_node(arena, t.node);
        const EClassId root = arena.find(t.cls);
        const auto [it, inserted] = first_class.emplace(node_key(canon), root);
        if (!inserted && it->second != root) {
            violation = "congruent e-nodes in classes " + std::to_string(it->second) + " and " +
                        std::to_string(root);
            return false;
        }
    }
    return true;
}

void congruence_closure_random_sequences() {
    std::mt19937 rng(0xC0FFEEu);
    constexpr int kSequences = 1000;
    constexpr int kMerges = 12;
    int violations = 0;
    std::size_t total_merges = 0;
    std::string first_violation;
    for (int seq = 0; seq < kSequences; ++seq) {
        EGraphArena arena(1024, 16u * 1024u * 1024u);
        std::vector<TrackedNode> tracked;
        tracked.reserve(64);
        build_random_graph(arena, rng, 24, tracked);
        for (int step = 0; step < kMerges; ++step) {
            arena.merge(tracked[rng() % tracked.size()].cls,
                        tracked[rng() % tracked.size()].cls);
            ++total_merges;
            if (step % 4 == 3) {
                arena.rebuild();
                std::string why;
                if (!congruence_invariant(arena, tracked, why) && violations++ == 0) {
                    first_violation = why;
                }
            }
        }
        arena.rebuild();
        std::string why;
        if (!congruence_invariant(arena, tracked, why) && violations++ == 0) {
            first_violation = why;
        }
    }
    check(violations == 0,
          "congruence closure: 1000 random merge sequences keep congruent e-nodes in one class");
    if (!first_violation.empty()) std::cerr << "first violation: " << first_violation << "\n";
    std::cout << "congruence: sequences=" << kSequences << " merges=" << total_merges
              << " violations=" << violations << "\n";
}

void false_identity_is_not_proved() {
    EGraphArena arena;
    const EClassId a = make_sym(arena, 0);
    const EClassId b = make_sym(arena, 1);
    const EClassId lhs = make_bin(arena, EOp::Add, a, b);
    const EClassId rhs = make_bin(arena, EOp::Mul, a, b);
    const RewriteRule distribute{"distribute", "Mul(Add(x, y), z)", "Add(Mul(x, z), Mul(y, z))",
                                 true};
    const RewriteRule rules[1] = {distribute};
    const SaturationReceipt receipt = arena.saturate_and_prove(lhs, rhs, rules, 8);

    check(!receipt.equivalent, "a+b == a*b is never proved");
    check(receipt.status.rfind("REFUTED", 0) == 0 || receipt.status.rfind("NODATA", 0) == 0,
          "a false identity is REFUTED or NODATA, never PROVED_RESTRICTED");
    check(receipt.status == "REFUTED:not-equivalent",
          "the e-graph fixpoint does not equate a+b and a*b");

    /* Independent judge: Z3 finds a model of (not (= (+ a b) (* a b))). */
    const std::string lhs_smt2 =
        "(set-logic ALL)\n(declare-const a Real)\n(declare-const b Real)\n"
        "(define-fun LHS () Real (+ a b))";
    const std::string rhs_smt2 = "(define-fun RHS () Real (* a b))";
    const SaturationReceipt z3 = EGraphArena::prove_equivalence_smt2(lhs_smt2, rhs_smt2);
    check(!z3.equivalent, "Z3 does not prove a+b == a*b");
    check(z3.status == "REFUTED:witness=model", "Z3 refutes it with a model");
    check(z3.z3_certificate_sha256.empty(), "a refutation carries no certificate");
    std::cout << "false identity: saturation=" << receipt.status
              << " (saturated=" << receipt.saturated << " iterations=" << receipt.iterations
              << ") z3=" << z3.status << "\n";
}

void arena_budget_is_typed() {
    /* The documented default: a fixed 16 MiB arena holding at most 65536 nodes. */
    EGraphArena arena;
    check(arena.max_nodes() == 65536, "default arena max_nodes is 65536");
    check(arena.arena_bytes() <= 16u * 1024u * 1024u, "default arena layout fits in 16 MiB");
    const std::size_t cap = arena.max_nodes();
    bool filled = true;
    for (std::size_t i = 0; i < cap; ++i) {
        if (arena.add_const(static_cast<std::int64_t>(i)) == kInvalidEClass) {
            filled = false;
            break;
        }
    }
    check(filled, "all 65536 nodes fit in the default arena");
    check(arena.enode_count() == cap, "enode_count reaches exactly max_nodes");
    check(arena.arena_used_bytes() <= arena.arena_bytes(),
          "used bytes never exceed the fixed arena");
    check(arena.add_const(static_cast<std::int64_t>(cap) + 7) == kInvalidEClass,
          "the next genuinely new node is refused with kInvalidEClass");
    check(arena.enode_count() == cap, "a refusal never grows the arena");

    /* Saturation primitives are allocation-free: the arena is one fixed block
     * and merge/rebuild/hash-cons only index it. */
    std::size_t allocations = 0;
    {
        HeapAllocationScope scope;
        for (std::uint32_t i = 1; i < 64; ++i) arena.merge(i, i * 7 + 1);
        arena.rebuild();
        arena.add_const(3); /* hash-cons hit: no new node */
        allocations = scope.count();
    }
    check(allocations == 0, "merge/rebuild/hash-cons perform zero heap allocations");

    /* How many heap allocations saturation makes must not depend on the size
     * of the fixed arena: the arena storage is allocated once at construction
     * and saturation only indexes it. (The count itself is non-zero because
     * the rule engine's scratch, Z3 and the receipt strings allocate outside
     * the arena; that is reported, not hidden.) */
    auto saturation_allocations = [](std::size_t max_nodes) {
        EGraphArena probe(max_nodes, 16u * 1024u * 1024u);
        const EClassId a = make_sym(probe, 0);
        const EClassId b = make_sym(probe, 1);
        const EClassId lhs = make_bin(probe, EOp::Add, a, b);
        const EClassId rhs = make_bin(probe, EOp::Mul, a, b);
        const RewriteRule rule{"grow", "Add(x, y)", "Add(Add(x, 0), y)", true};
        const RewriteRule rs[1] = {rule};
        std::size_t count = 0;
        {
            HeapAllocationScope scope;
            (void)probe.saturate_and_prove(lhs, rhs, rs, 8);
            count = scope.count();
        }
        return count;
    };
    (void)saturation_allocations(1024); /* warm up Z3's global state */
    const std::size_t alloc_small = saturation_allocations(1024);
    const std::size_t alloc_large = saturation_allocations(65536);
    check(alloc_small == alloc_large,
          "saturation's heap allocations are independent of the fixed arena size");
    std::cout << "saturation heap allocations outside the arena: " << alloc_large << "\n";

    /* A fixed arena that is already full: the rewrite cannot insert its new
     * nodes, so saturation reports the typed budget status instead of dressing
     * the truncation up as a refutation. */
    EGraphArena small(40, 16u * 1024u * 1024u);
    for (std::int64_t i = 0; i < 36; ++i) small.add_const(i);
    const EClassId z = small.add_const(0);
    const EClassId one = small.add_const(1);
    const EClassId two = small.add_const(2);
    const EClassId three = small.add_const(3);
    const EClassId sl = make_bin(small, EOp::Add, z, one);
    const EClassId sr = make_bin(small, EOp::Mul, two, three);
    check(small.enode_count() == 38, "the small arena starts just below its cap");
    const RewriteRule grow{"grow", "Add(x, y)", "Add(Add(x, 0), y)", true};
    const RewriteRule grow_rules[1] = {grow};
    const SaturationReceipt budget = small.saturate_and_prove(sl, sr, grow_rules, 1000);
    check(small.enode_count() == small.max_nodes(), "saturation filled the arena to max_nodes");
    check(budget.status == "NODATA:egraph-budget",
          "arena exhaustion is the typed NODATA:egraph-budget, not a refutation");
    check(!budget.equivalent, "budget exhaustion is never a proof");
    std::cout << "arena budget: status=" << budget.status << " enodes=" << budget.enodes << "/"
              << small.max_nodes() << "\n";
}

/* Runs the growing rewrite set for a fixed iteration cap and reports how many
 * nodes the arena ended with. */
SaturationReceipt run_growing(std::uint32_t max_iters, std::uint32_t& enodes_out) {
    EGraphArena arena;
    const EClassId a = make_sym(arena, 0);
    const EClassId b = make_sym(arena, 1);
    const EClassId lhs = make_bin(arena, EOp::Add, a, b);
    const EClassId rhs = make_bin(arena, EOp::Mul, a, b);
    const RewriteRule grow{"grow", "Add(x, y)", "Add(Add(x, 0), y)", true};
    const RewriteRule rules[1] = {grow};
    const std::uint32_t before = arena.enode_count();
    const SaturationReceipt receipt = arena.saturate_and_prove(lhs, rhs, rules, max_iters);
    enodes_out = arena.enode_count();
    check(receipt.enodes > before, "the rewrite set did grow the graph");
    check(arena.enode_count() <= arena.max_nodes(), "bounded saturation respects the arena");
    return receipt;
}

void bounded_saturation_stops() {
    std::uint32_t enodes1 = 0;
    std::uint32_t enodes2 = 0;
    const SaturationReceipt r1 = run_growing(1, enodes1);
    const SaturationReceipt r2 = run_growing(2, enodes2);
    check(r1.iterations == 1 && r2.iterations == 2, "saturation stops exactly at max_iters");
    check(!r1.saturated && !r2.saturated,
          "the rewrite set has not reached a fixpoint at either cap");
    check(r1.status == "NODATA:egraph-budget" && r2.status == "NODATA:egraph-budget",
          "bounded saturation is NODATA, not a proof");
    check(enodes2 > enodes1,
          "a larger cap keeps producing nodes: the set was still growing when cut off");
    std::cout << "bounded saturation: max_iters=1 enodes=" << enodes1 << " max_iters=2 enodes="
              << enodes2 << " status=" << r2.status << "\n";
}

/* ---- extraction ---- */

constexpr std::uint64_t kInfCost64 = std::numeric_limits<std::uint64_t>::max();

/* Exhaustive minimum over every tree rooted at `cls` with at most `depth`
 * operator levels, memoised on (class, depth). The documented cost function is
 * one per e-node plus the cost of each child occurrence. */
std::uint64_t brute_min_cost(const std::map<EClassId, std::vector<ENode>>& classes, EClassId cls,
                             int depth,
                             std::map<std::pair<EClassId, int>, std::uint64_t>& memo) {
    if (depth <= 0) return kInfCost64;
    const auto key = std::make_pair(cls, depth);
    if (const auto it = memo.find(key); it != memo.end()) return it->second;
    std::uint64_t best = kInfCost64;
    if (const auto it = classes.find(cls); it != classes.end()) {
        for (const ENode& n : it->second) {
            std::uint64_t cost = 1;
            for (std::uint16_t i = 0; i < n.arity; ++i) {
                const std::uint64_t child = brute_min_cost(classes, n.child[i], depth - 1, memo);
                if (child == kInfCost64 || cost > kInfCost64 - child) {
                    cost = kInfCost64;
                    break;
                }
                cost += child;
            }
            if (cost < best) best = cost;
        }
    }
    memo.emplace(key, best);
    return best;
}

/* Cost of the rendered extracted expression: a constant is one leaf, an
 * operator is one plus its arguments, "?" is the infinite-cost marker. */
std::uint64_t parse_expr_cost(const std::string& text, std::size_t& pos) {
    if (pos >= text.size()) return kInfCost64;
    if (text[pos] == '?') {
        ++pos;
        return kInfCost64;
    }
    if (text[pos] == '-' || (text[pos] >= '0' && text[pos] <= '9')) {
        while (pos < text.size() &&
               ((text[pos] >= '0' && text[pos] <= '9') || text[pos] == '-' || text[pos] == '/')) {
            ++pos;
        }
        return 1;
    }
    while (pos < text.size() && ((text[pos] >= 'A' && text[pos] <= 'Z') ||
                                (text[pos] >= 'a' && text[pos] <= 'z'))) {
        ++pos;
    }
    if (pos >= text.size() || text[pos] != '(') return kInfCost64;
    ++pos;
    std::uint64_t cost = 1;
    if (pos < text.size() && text[pos] == ')') {
        ++pos;
        return cost;
    }
    for (;;) {
        const std::uint64_t child = parse_expr_cost(text, pos);
        if (child == kInfCost64 || cost > kInfCost64 - child) return kInfCost64;
        cost += child;
        if (pos < text.size() && text[pos] == ',') {
            ++pos;
            continue;
        }
        if (pos < text.size() && text[pos] == ')') {
            ++pos;
            break;
        }
        return kInfCost64;
    }
    return cost;
}

void extraction_is_minimal() {
    std::mt19937 rng(0xE6A9u);
    const EOp binary[] = {EOp::Add, EOp::Mul, EOp::BitXor};
    std::size_t compared = 0;
    std::size_t finite = 0;
    std::size_t mismatches = 0;
    std::string first_mismatch;
    for (int trial = 0; trial < 25; ++trial) {
        EGraphArena arena;
        std::vector<TrackedNode> tracked;
        tracked.reserve(32);
        for (int i = 0; i < 3; ++i) track_const(arena, i, tracked);
        for (int i = 0; i < 12; ++i) {
            std::vector<EClassId> children;
            children.push_back(tracked[rng() % tracked.size()].cls);
            if (rng() % 4 == 0) {
                track_op(arena, EOp::Popcnt, children, tracked);
            } else {
                children.push_back(tracked[rng() % tracked.size()].cls);
                track_op(arena, binary[rng() % 3], children, tracked);
            }
        }
        for (int i = 0; i < 6; ++i) {
            arena.merge(tracked[rng() % tracked.size()].cls,
                        tracked[rng() % tracked.size()].cls);
        }
        arena.rebuild();

        /* Reconstruct each final class's distinct e-nodes from what was
         * inserted, canonicalising children through find(). */
        std::map<EClassId, std::vector<ENode>> classes;
        for (const TrackedNode& t : tracked) {
            const ENode canon = canonicalize_node(arena, t.node);
            std::vector<ENode>& bucket = classes[arena.find(t.cls)];
            bool seen = false;
            for (const ENode& existing : bucket) seen = seen || existing == canon;
            if (!seen) bucket.push_back(canon);
        }

        for (const auto& entry : classes) {
            const EClassId cls = entry.first;
            std::map<std::pair<EClassId, int>, std::uint64_t> memo;
            const std::uint64_t brute = brute_min_cost(classes, cls, 32, memo);
            const std::string extracted = arena.extract(cls);
            std::size_t pos = 0;
            const std::uint64_t got = parse_expr_cost(extracted, pos);
            ++compared;
            if (brute != kInfCost64) ++finite;
            if (got != brute) {
                ++mismatches;
                if (first_mismatch.empty()) {
                    first_mismatch = "class " + std::to_string(cls) + " extracted '" + extracted +
                                     "' cost " + std::to_string(got) + " vs brute " +
                                     std::to_string(brute);
                }
            }
        }
    }
    check(compared > 0, "extraction was compared against brute force on a non-empty set");
    check(finite > 0, "some classes have a finite-cost representative");
    check(mismatches == 0, "extract returns a minimal-cost expression for every class");
    if (!first_mismatch.empty()) std::cerr << "first extraction mismatch: " << first_mismatch << "\n";
    std::cout << "extraction: compared=" << compared << " finite=" << finite
              << " mismatches=" << mismatches << "\n";
}

// ---------------------------------------------------------------- group 3 --

ModelSpec generative_spec() {
    ModelSpec s;
    s.family = ModelFamily::TransformerDecoder;
    s.layers = 2;
    s.width = 16;
    s.heads = 4;
    s.vocab = grammar::vocab_size();
    s.context = 16;
    s.seed = 0x5EEDULL;
    s.variant = "toy";
    return s;
}

std::vector<uint32_t> flatten(const std::vector<std::vector<uint32_t>>& sequences) {
    std::vector<uint32_t> out;
    for (const auto& s : sequences) out.insert(out.end(), s.begin(), s.end());
    return out;
}

void weight_retention() {
    const std::vector<std::vector<uint32_t>> corpus = seed_expression_corpus();
    const ModelSpec spec = generative_spec();
    constexpr std::size_t kHoldout = 2;

    std::unique_ptr<ModelType> trained;
    const TrainingReport report =
        train_generative(spec, corpus, 24, 512.0, kHoldout, 0, &trained);
    check(trained != nullptr, "train_generative returns its trained model");
    check(report.heldout_tokens > 0, "held-out stream is non-empty");
    check(std::isfinite(report.heldout_bpb), "held-out bpb is measured");
    if (!trained) return;

    // Reconstruct the held-out stream exactly as the split documents it.
    const std::size_t split = corpus.size() - kHoldout;
    const std::vector<std::vector<uint32_t>> held(corpus.begin() +
                                                     static_cast<std::ptrdiff_t>(split),
                                                 corpus.end());
    const std::vector<uint32_t> held_flat = flatten(held);

    // Weight retention: the returned object carries the weights the report
    // scored, not a fresh initialization.
    check(bits_per_byte(*trained, held_flat) == report.heldout_bpb,
          "returned model reproduces the reported held-out bpb");

    // Control: an untrained model of the same spec on the same stream.
    std::unique_ptr<ModelType> untrained = create(spec);
    check(untrained != nullptr, "untrained control exists");
    if (!untrained) return;
    const double untrained_bpb = bits_per_byte(*untrained, held_flat);
    check(std::isfinite(untrained_bpb), "untrained control is measured");
    check(report.heldout_bpb < untrained_bpb,
          "post-training held-out bpb beats the untrained control");

    // Negative control on the split: a model created after training is still
    // untrained (deterministic fresh init), so retention is not an illusion.
    std::unique_ptr<ModelType> fresh = create(spec);
    check(fresh != nullptr && bits_per_byte(*fresh, held_flat) == untrained_bpb,
          "a fresh model reproduces the untrained control");

    // Fixed seed: the report is deterministic.
    std::unique_ptr<ModelType> again_model;
    const TrainingReport again =
        train_generative(spec, corpus, 24, 512.0, kHoldout, 0, &again_model);
    check(again.heldout_bpb == report.heldout_bpb, "training is deterministic");
    check(again_model != nullptr &&
              bits_per_byte(*again_model, held_flat) == report.heldout_bpb,
          "second run retains the same weights");

    std::cout << "weight-retention: heldout=" << report.heldout_bpb
              << " untrained=" << untrained_bpb << "\n";
}

/* ---------------------------------------------------------- artifact emit --
 * `--emit-json <dir>` writes the exact raw artifact certify-v1's G12 probe
 * consumes (proof.json) into <dir>. Every value is measured by this run;
 * nothing is written when an assertion failed (the process still exits
 * non-zero), so a failed run can never be classified PASS. */
bool write_g12_proof_artifact(const fs::path& dir) {
    const auto jb = [](bool value) { return std::string(value ? "true" : "false"); };
    const bool z3_valid_identity_proved =
        g_facts.distributivity_proved && g_facts.distributivity_z3_certificate &&
        g_facts.induction_proved && g_facts.induction_z3_certificate;
    const bool z3_n25_refuted =
        g_facts.n25_refuted && g_facts.n25_witness && g_facts.n25_no_certificate;
    const bool n18_dimensional_mismatch_rejected =
        g_facts.n18_closed_form && g_facts.n18_valid_identity_accepted &&
        g_facts.n18_valid_identity_recomputed && g_facts.n18_mismatch_rejected &&
        g_facts.n18_mismatch_typed;

    std::string body = "{";
    body += "\"z3_valid_identity_proved\":" + jb(z3_valid_identity_proved);
    body += ",\"z3_n25_refuted\":" + jb(z3_n25_refuted);
    body += ",\"n18_dimensional_mismatch_rejected\":" +
            jb(n18_dimensional_mismatch_rejected);
    body += ",\"distributivity_proved\":" + jb(g_facts.distributivity_proved);
    body += ",\"distributivity_z3_certificate\":" +
            jb(g_facts.distributivity_z3_certificate);
    body += ",\"induction_proved\":" + jb(g_facts.induction_proved);
    body += ",\"induction_z3_certificate\":" + jb(g_facts.induction_z3_certificate);
    body += ",\"n25_status\":\"" + g_facts.n25_status + "\"";
    body += ",\"n25_no_certificate\":" + jb(g_facts.n25_no_certificate);
    body += ",\"n18_closed_form\":" + jb(g_facts.n18_closed_form);
    body += ",\"n18_valid_identity_accepted\":" + jb(g_facts.n18_valid_identity_accepted);
    body += ",\"n18_valid_identity_recomputed\":" +
            jb(g_facts.n18_valid_identity_recomputed);
    body += ",\"n18_mismatch_rejected\":" + jb(g_facts.n18_mismatch_rejected);
    body += ",\"n18_mismatch_typed\":" + jb(g_facts.n18_mismatch_typed);
    body += ",\"egraph_passes\":" + std::to_string(g_passed);
    body += ",\"egraph_failures\":" + std::to_string(g_failed);
    body += "}";

    std::error_code ec;
    fs::create_directories(dir, ec);
    const fs::path path = dir / "proof.json";
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        std::cerr << "test_egraph_and_modellab: cannot write " << path << "\n";
        return false;
    }
    out << body << "\n";
    std::cout << "G12 artifacts: " << path << "\n";
    return static_cast<bool>(out);
}

} // namespace

int main(int argc, char** argv) {
    std::string case_name;
    std::string emit_dir;
    std::string fixture_override;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case" && i + 1 < argc) {
            case_name = argv[++i];
        } else if (arg == "--emit-json" && i + 1 < argc) {
            emit_dir = argv[++i];
        } else if (arg == "--fixture" && i + 1 < argc) {
            fixture_override = argv[++i];
        } else {
            std::cerr << "usage: " << argv[0]
                      << " [--case <name>] [--fixture <path>] [--emit-json <dir>]\n";
            return 2;
        }
    }
    const std::vector<std::string> known = {"distributivity_via_saturation",
                                           "z3_induction_and_refutation",
                                           "weight_retention_z3_induction_n18",
                                           "egraph_u03_invariants"};
    if (!case_name.empty()) {
        bool found = false;
        for (const auto& k : known) found = found || k == case_name;
        if (!found) {
            std::cerr << "[FAIL] unknown --case " << case_name << "\n";
            return 2;
        }
    }

    // Exact case dispatch; no --case keeps the full suite intact.
    const bool all = case_name.empty();
    const bool run_distributivity = all || case_name == "distributivity_via_saturation";
    const bool run_induction = all || case_name == "z3_induction_and_refutation" ||
                               case_name == "weight_retention_z3_induction_n18";
    const bool run_n18 = all || case_name == "weight_retention_z3_induction_n18";
    const bool run_weights = all || case_name == "weight_retention_z3_induction_n18";
    const bool run_u03 = all || case_name == "egraph_u03_invariants";

    fs::path fixture;
    bool remove_fixture = false;
    if (!fixture_override.empty()) {
        fixture = fixture_override;
        if (!fs::is_regular_file(fixture)) {
            std::cerr << "NODATA:fixture-absent:" << fixture << "\n";
            return 2;
        }
    } else {
        fixture = locate_repo_fixture();
        if (fixture.empty()) {
            fixture = write_fixture();
            remove_fixture = true;
        }
    }

    if (run_distributivity) distributivity_via_saturation();
    if (run_induction) z3_induction_and_refutation(fixture);
    if (run_n18) n18_dimensional_gate();
    if (run_weights) weight_retention();
    if (run_u03) {
        congruence_closure_random_sequences();
        false_identity_is_not_proved();
        arena_budget_is_typed();
        bounded_saturation_stops();
        extraction_is_minimal();
    }
    if (remove_fixture) {
        std::error_code ec;
        fs::remove_all(fixture.parent_path(), ec);
    }

    if (!emit_dir.empty()) {
        if (g_failed == 0) {
            if (!write_g12_proof_artifact(emit_dir)) return 1;
        } else {
            std::cerr << "test_egraph_and_modellab: not writing G12 artifacts: "
                      << g_failed << " failure(s)\n";
        }
    }

    std::cout << "egraph_and_modellab: " << g_passed << " passed, " << g_failed
              << " failed\n";
    if (!case_name.empty()) {
        if (g_failed != 0) {
            std::cerr << "RED:science:untrained-model-or-fake-induction-or-dim-mismatch\n";
            return 1;
        }
        std::cout << "PASS:" << case_name << "\n";
        return 0;
    }
    return g_failed == 0 ? 0 : 1;
}
