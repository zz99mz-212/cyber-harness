// Plan 30 §9.3.1 / cut-wire CW_30_12: interned cellular sheaf H0/H1 cohomology.
//
// Non-vacuous coverage of the InternedCellularSheaf contract:
//   1. a consistent graph has dim_h1 == 0 and a vanishing complex error;
//   2. a planted cross-plane contradiction is detected (dim_h1 >= 1) and its
//      obstruction witness names the exact (plane_a, plane_b, node) conflict;
//   3. interning is O(|E|) in words: 300k edges at d=12 stay far below the
//      dense O(|E|*d^2) double budget, and an over-cap solve is a typed NODATA;
//   4. near-singular inputs are honestly clamped (h1_clamped), well-conditioned
//      ones are not, and an absurd rank_tol never claims an exact H^1;
//   5. the report is bit-identical under W = 1, 2, 4, 8 concurrent workers.

#include "cyber/cellular_sheaf.hpp"
#include "cyber/json_lite.hpp"
#include "harness_root.hpp"
#include "rss_budget.hpp"

#include <sys/resource.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <limits>
#include <map>
#include <set>
#include <span>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using cyber::kg::BrokenCycle;
using cyber::kg::FileInterfaceFacts;
using cyber::kg::InterfaceLink;
using cyber::kg::InternedCellularSheaf;
using cyber::kg::RestrictionMapId;
using cyber::kg::SheafCohomologyReport;
using cyber::kg::SheafEdge;
using cyber::kg::WorkspacePatchVerdict;
using cyber::kg::WorkspaceSheaf;
using cyber::kg::WorkspaceSheafPatch;
using cyber::kg::WorkspaceSheafReport;

namespace {

int g_checks = 0;
int g_failed = 0;

void check(bool cond, const std::string& msg) {
    ++g_checks;
    if (!cond) {
        ++g_failed;
        std::fprintf(stderr, "[FAIL] %s\n", msg.c_str());
    }
}

/* Wall-clock bounds below are calibrated for the optimized build.  A
 * sanitizer instruments the very same solve and runs it several times slower,
 * so the native bound is kept exactly and only a sanitizer multiplies it by
 * the measured scale (tests/rss_budget.hpp).  The allowance is finite: a run
 * above the scaled budget still fails.  The scales are the measured constants
 * already used by tests/test_ingest_streaming.cpp. */
constexpr double kAsanTimingScale = 32.0;
constexpr double kTsanTimingScale = 16.0;

test_support::TimingBudget timing_budget(double native_ms, const char* label) {
    return test_support::TimingBudget{native_ms, kAsanTimingScale, kTsanTimingScale, label};
}

RestrictionMapId intern(InternedCellularSheaf& sheaf, std::initializer_list<double> values,
                        uint16_t rows, uint16_t cols) {
    const std::vector<double> v(values);
    return sheaf.intern_map(std::span<const double>(v), rows, cols);
}

std::uint64_t bits_of(double d) {
    std::uint64_t u = 0;
    std::memcpy(&u, &d, sizeof(u));
    return u;
}

// Two independent 64-bit FNV-1a folds over every exact report field, rendered
// as an (i128, i128)-style tuple. Any field drift changes the tuple.
std::string exact_checksum(const SheafCohomologyReport& r) {
    std::string canonical = "h0=" + std::to_string(r.dim_h0) + ";h1=" + std::to_string(r.dim_h1);
    canonical += ";tol=" + std::to_string(bits_of(r.rank_tol));
    canonical += ";g0=" + std::to_string(bits_of(r.gap0));
    canonical += ";g1=" + std::to_string(bits_of(r.gap1));
    canonical += ";ce=" + std::to_string(bits_of(r.complex_error));
    canonical += ";cl=" + std::string(r.h1_clamped ? "1" : "0");
    canonical += ";nd=" + r.nodata_reason + ";rc=" + r.receipt_sha256;
    for (const std::string& w : r.obstruction_witnesses) canonical += ";w=" + w;
    std::uint64_t p = 1469598103934665603ull;  // FNV offset basis
    std::uint64_t q = 0x9e3779b97f4a7c15ull;   // second, distinct seed
    for (unsigned char c : canonical) {
        p = (p ^ c) * 1099511628211ull;
        q = (q + c + 0x100000001b3ull) * 0x9e3779b97f4a7c15ull;
        q ^= q >> 29;
    }
    char buf[64];
    std::snprintf(buf, sizeof(buf), "(0x%016llx,0x%016llx)", static_cast<unsigned long long>(p),
                  static_cast<unsigned long long>(q));
    return buf;
}

bool contains(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

// ---------------------------------------------------------------------------
// 1. Consistent graph: every edge restriction agrees -> no obstruction.
// ---------------------------------------------------------------------------
void test_consistent_graph() {
    InternedCellularSheaf sheaf;
    const std::uint32_t a = sheaf.intern_node("core.a", "core", 2);
    const std::uint32_t b = sheaf.intern_node("core.b", "core", 2);
    const std::uint32_t c = sheaf.intern_node("core.c", "core", 2);
    const RestrictionMapId id2 = intern(sheaf, {1.0, 0.0, 0.0, 1.0}, 2, 2);
    sheaf.add_edge(SheafEdge{a, b, id2, id2}, "core.a->core.b");
    sheaf.add_edge(SheafEdge{b, c, id2, id2}, "core.b->core.c");
    sheaf.add_edge(SheafEdge{c, a, id2, id2}, "core.c->core.a");

    const SheafCohomologyReport r = sheaf.compute_cohomology();
    check(r.dim_h1 == 0, "consistent graph: dim_h1 == 0, got " + std::to_string(r.dim_h1));
    check(r.dim_h0 == 2, "consistent graph: dim_h0 == 2 (constant sections), got " +
                            std::to_string(r.dim_h0));
    check(r.complex_error <= 1e-12,
          "consistent graph: complex_error ~ 0, got " + std::to_string(r.complex_error));
    check(!r.h1_clamped, "consistent graph is well conditioned: h1_clamped == false");
    check(r.nodata_reason.empty(), "consistent graph: no NODATA, got " + r.nodata_reason);
    check(!r.receipt_sha256.empty(), "consistent graph: receipt is populated");

    const SheafCohomologyReport r2 = sheaf.compute_cohomology();
    check(r.receipt_sha256 == r2.receipt_sha256, "consistent graph: receipt is deterministic");
}

// ---------------------------------------------------------------------------
// 2. Planted cross-plane contradiction at one shared node.
//
// kernel.shared (abi) is contracted to schema.contract (schema) by a zero
// restriction: the ABI and schema planes share no channel, so the abi node's
// value can never satisfy the schema contract. A second, consistent edge to
// runtime.contract keeps d0 non-trivial (a witness needs rank(d0) > 0).
// ---------------------------------------------------------------------------
InternedCellularSheaf build_contradiction() {
    InternedCellularSheaf sheaf;
    const std::uint32_t shared = sheaf.intern_node("kernel.shared", "abi", 1);
    const std::uint32_t schema = sheaf.intern_node("schema.contract", "schema", 1);
    const std::uint32_t runtime = sheaf.intern_node("runtime.contract", "runtime", 1);
    const RestrictionMapId zero = intern(sheaf, {0.0}, 1, 1);
    const RestrictionMapId one = intern(sheaf, {1.0}, 1, 1);
    sheaf.add_edge(SheafEdge{shared, schema, zero, zero}, "abi->schema");
    sheaf.add_edge(SheafEdge{shared, runtime, one, one}, "abi->runtime");
    return sheaf;
}

void test_planted_contradiction() {
    const InternedCellularSheaf sheaf = build_contradiction();
    const SheafCohomologyReport r = sheaf.compute_cohomology();
    check(r.dim_h1 >= 1, "planted contradiction: dim_h1 >= 1, got " + std::to_string(r.dim_h1));
    check(!r.h1_clamped, "planted contradiction at default tol is not clamped");
    check(!r.obstruction_witnesses.empty(), "planted contradiction: a witness is named");
    if (!r.obstruction_witnesses.empty()) {
        const std::string& w = r.obstruction_witnesses.front();
        check(contains(w, "plane_a=abi"), "witness names plane_a=abi: " + w);
        check(contains(w, "plane_b=schema"), "witness names plane_b=schema: " + w);
        check(contains(w, "node_a=kernel.shared"), "witness names node_a=kernel.shared: " + w);
        check(contains(w, "edge=abi->schema"), "witness names edge=abi->schema: " + w);
    }

    // Negative control: an absurd tolerance must not claim an exact H^1.
    const SheafCohomologyReport rc = sheaf.compute_cohomology(1e6);
    check(rc.h1_clamped, "absurd rank_tol: h1_clamped == true (never exact)");
    check(rc.rank_tol == 1e6, "absurd rank_tol is echoed in the report");
    check(rc.gap0 == 0.0, "absurd rank_tol: gap0 collapses to 0 (nothing accepted)");
    check(rc.obstruction_witnesses.empty(),
          "absurd rank_tol: no witness is asserted as an exact conflict");
    check(!rc.receipt_sha256.empty(), "absurd rank_tol: receipt still populated");
}

// ---------------------------------------------------------------------------
// 3. Memory bound: interning is O(|E|) words, not O(|E|*d^2) doubles.
// ---------------------------------------------------------------------------
void test_memory_bound() {
    constexpr std::uint32_t kV = 3000;
    constexpr std::uint32_t kD = 12;
    constexpr std::size_t kE = 300000;

    struct rusage before {};
    check(::getrusage(RUSAGE_SELF, &before) == 0, "getrusage(before) succeeds");

    {
        InternedCellularSheaf sheaf;
        std::vector<double> identity(static_cast<std::size_t>(kD) * kD, 0.0);
        for (std::uint32_t i = 0; i < kD; ++i) identity[i * kD + i] = 1.0;
        const RestrictionMapId map = sheaf.intern_map(std::span<const double>(identity), kD, kD);
        for (std::uint32_t v = 0; v < kV; ++v) {
            sheaf.intern_node("synthetic." + std::to_string(v), "synthetic", kD);
        }
        for (std::size_t e = 0; e < kE; ++e) {
            const auto src = static_cast<std::uint32_t>(e % kV);
            const auto dst = static_cast<std::uint32_t>((e * 7 + 1) % kV);
            sheaf.add_edge(SheafEdge{src, dst, map, map});
        }

        struct rusage after {};
        check(::getrusage(RUSAGE_SELF, &after) == 0, "getrusage(after) succeeds");
        const long delta_kb = after.ru_maxrss - before.ru_maxrss;
        const double dense_bytes = static_cast<double>(kE) * kD * kD * sizeof(double);

        check(sheaf.edge_count() == kE, "memory: all 300k edges stored");
        check(sheaf.node_count() == kV, "memory: 3000 nodes interned");
        check(sheaf.interned_map_count() == 1, "memory: 600k map references collapse to 1 id");
        check(sheaf.assembly_ops() == static_cast<std::uint64_t>(kV) + 1 + kE,
              "memory: assembly work is exactly |V| + |M| + |E|");
        check(sheaf.node_dim(0) == kD, "memory: node stalk is d=12");
        check(static_cast<double>(delta_kb) * 1024.0 < dense_bytes / 4.0,
              "memory: peak RSS delta " + std::to_string(delta_kb * 1024) +
                  " bytes is far below the dense budget " + std::to_string(dense_bytes));

        // The dense solve would need m*n = (|E|*d) * (|V|*d) doubles; the cap
        // turns that into a typed NODATA, never an OOM or a fabricated rank.
        const SheafCohomologyReport r = sheaf.compute_cohomology();
        check(r.nodata_reason.rfind("NODATA:sheaf-dense-cap", 0) == 0,
              "memory: over-cap solve is typed NODATA, got '" + r.nodata_reason + "'");
        check(r.h1_clamped, "memory: over-cap report is marked clamped");
        check(r.dim_h0 == 0 && r.dim_h1 == 0, "memory: over-cap report claims no ranks");
    }
}

// ---------------------------------------------------------------------------
// 4. Honest clamping on near-singular restriction maps.
// ---------------------------------------------------------------------------
void test_honest_clamping() {
    // Well-conditioned: orthogonal restrictions -> large spectral gap.
    {
        InternedCellularSheaf sheaf;
        const std::uint32_t a = sheaf.intern_node("wc.a", "abi", 2);
        const std::uint32_t b = sheaf.intern_node("wc.b", "schema", 1);
        const std::uint32_t c = sheaf.intern_node("wc.c", "runtime", 1);
        const RestrictionMapId ab_src = intern(sheaf, {1.0, 0.0}, 1, 2);
        const RestrictionMapId ac_src = intern(sheaf, {0.0, 1.0}, 1, 2);
        const RestrictionMapId dst = intern(sheaf, {1.0}, 1, 1);
        sheaf.add_edge(SheafEdge{a, b, ab_src, dst});
        sheaf.add_edge(SheafEdge{a, c, ac_src, dst});
        const SheafCohomologyReport r = sheaf.compute_cohomology();
        check(!r.h1_clamped, "well-conditioned: h1_clamped == false");
        check(r.gap0 >= 10.0, "well-conditioned: gap0 is large, got " + std::to_string(r.gap0));
        check(r.rank_tol == 1e-9, "well-conditioned: default rank_tol echoed");
    }

    // Near-singular: two parallel restrictions whose rows differ by 5e-9, so the
    // smallest singular value straddles the tolerance line.
    {
        InternedCellularSheaf sheaf;
        const std::uint32_t a = sheaf.intern_node("ns.a", "abi", 2);
        const std::uint32_t b = sheaf.intern_node("ns.b", "schema", 1);
        const RestrictionMapId dst = intern(sheaf, {1.0}, 1, 1);
        const RestrictionMapId m1 = intern(sheaf, {1.0, 0.0}, 1, 2);
        const RestrictionMapId m2 = intern(sheaf, {1.0, 5e-9}, 1, 2);
        sheaf.add_edge(SheafEdge{a, b, m1, dst});
        sheaf.add_edge(SheafEdge{a, b, m2, dst});
        const SheafCohomologyReport r = sheaf.compute_cohomology();
        check(r.h1_clamped, "near-singular: h1_clamped == true (never silently exact)");
        check(r.gap0 > 0.0 && r.gap0 < 10.0,
              "near-singular: gap0 reported inside the ambiguous band, got " +
                  std::to_string(r.gap0));
        check(std::isfinite(r.gap1), "near-singular: gap1 is reported finite");
    }
}

// ---------------------------------------------------------------------------
// 5. Worker-count determinism: identical exact-field checksums for W = 1..8.
// ---------------------------------------------------------------------------
void test_worker_determinism() {
    const InternedCellularSheaf sheaf = build_contradiction();
    std::string baseline;
    for (const unsigned workers : {1u, 2u, 4u, 8u}) {
        std::vector<std::string> sums(workers);
        std::vector<std::thread> threads;
        threads.reserve(workers);
        for (unsigned t = 0; t < workers; ++t) {
            threads.emplace_back([&sheaf, &sums, t]() {
                const SheafCohomologyReport r = sheaf.compute_cohomology();
                sums[t] = exact_checksum(r);
            });
        }
        for (std::thread& th : threads) th.join();
        for (unsigned t = 0; t < workers; ++t) {
            if (baseline.empty()) baseline = sums[t];
            check(sums[t] == baseline, "W=" + std::to_string(workers) + " worker " +
                                          std::to_string(t) + " checksum " + sums[t] +
                                          " == baseline " + baseline);
        }
    }
    check(!baseline.empty(), "worker determinism: a baseline checksum was produced");
}

// ---------------------------------------------------------------------------
// 6. CW_30_12 fixture: tests/fixtures/sheaf_h1_contradiction.json
//
// The planted section carries the cross-plane contradiction; the control
// section is the same complex with agreeing restrictions. The planted case
// must detect H^1 >= 1 with named witnesses and reported gap0/gap1/
// complex_error, while the control must stay at H^1 == 0 - so a detector that
// simply always reports an obstruction fails the control, and one that misses
// it fails the planted case.
// ---------------------------------------------------------------------------
std::string read_text_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

bool build_from_json(const cyber::json::Value& section, InternedCellularSheaf& sheaf,
                     std::string* err) {
    const cyber::json::Value* nodes = section.find("nodes");
    const cyber::json::Value* edges = section.find("edges");
    if (nodes == nullptr || nodes->kind != cyber::json::Value::Kind::Array || edges == nullptr ||
        edges->kind != cyber::json::Value::Kind::Array) {
        *err = "fixture-missing-nodes-or-edges";
        return false;
    }
    std::map<std::string, std::uint32_t> ids;
    for (const cyber::json::Value& n : nodes->items) {
        std::string id;
        std::string plane;
        double dim = 1.0;
        if (!cyber::json::read_string(n, "id", &id) || id.empty()) {
            *err = "node-without-id";
            return false;
        }
        (void)cyber::json::read_string(n, "plane", &plane);
        (void)cyber::json::read_number(n, "dim", &dim);
        ids[id] = sheaf.intern_node(id, plane, static_cast<uint16_t>(dim));
    }
    const auto read_vec = [](const cyber::json::Value& e, const char* key,
                             std::vector<double>& out) {
        const cyber::json::Value* a = e.find(key);
        if (a == nullptr || a->kind != cyber::json::Value::Kind::Array) return false;
        for (const cyber::json::Value& v : a->items) {
            if (v.kind != cyber::json::Value::Kind::Number) return false;
            out.push_back(v.number);
        }
        return true;
    };
    for (const cyber::json::Value& e : edges->items) {
        std::string label;
        std::string src;
        std::string dst;
        double rows = 0.0;
        double cols = 0.0;
        if (!cyber::json::read_string(e, "src", &src) || !cyber::json::read_string(e, "dst", &dst) ||
            !cyber::json::read_number(e, "rows", &rows) ||
            !cyber::json::read_number(e, "cols", &cols)) {
            *err = "edge-missing-fields";
            return false;
        }
        (void)cyber::json::read_string(e, "label", &label);
        const auto src_it = ids.find(src);
        const auto dst_it = ids.find(dst);
        if (src_it == ids.end() || dst_it == ids.end()) {
            *err = "edge-endpoint-not-declared:" + src;
            return false;
        }
        std::vector<double> rho_src;
        std::vector<double> rho_dst;
        if (!read_vec(e, "rho_src", rho_src) || !read_vec(e, "rho_dst", rho_dst)) {
            *err = "edge-missing-rho";
            return false;
        }
        const auto rows16 = static_cast<uint16_t>(rows);
        const auto cols16 = static_cast<uint16_t>(cols);
        const std::size_t want = static_cast<std::size_t>(rows16) * cols16;
        if (rho_src.size() != want || rho_dst.size() != want) {
            *err = "edge-rho-shape";
            return false;
        }
        const RestrictionMapId ms =
            sheaf.intern_map(std::span<const double>(rho_src), rows16, cols16);
        const RestrictionMapId md =
            sheaf.intern_map(std::span<const double>(rho_dst), rows16, cols16);
        sheaf.add_edge(SheafEdge{src_it->second, dst_it->second, ms, md}, label);
    }
    return true;
}

bool run_case_detect_h1(const std::string& fixture_path) {
    const std::string text = read_text_file(fixture_path);
    check(!text.empty(), "fixture is readable: " + fixture_path);
    if (text.empty()) return false;
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    check(parsed.ok, std::string("fixture parses: ") +
                         cyber::json::parse_error_name(parsed.error));
    if (!parsed.ok) return false;

    double rank_tol = 1e-9;
    double absurd = 1e6;
    (void)cyber::json::read_number(parsed.value, "rank_tol", &rank_tol);
    (void)cyber::json::read_number(parsed.value, "absurd_rank_tol", &absurd);
    const cyber::json::Value* planted = parsed.value.find("planted");
    const cyber::json::Value* control = parsed.value.find("control");
    const cyber::json::Value* expect = parsed.value.find("expect");
    check(planted != nullptr && control != nullptr && expect != nullptr,
          "fixture has planted/control/expect sections");
    if (planted == nullptr || control == nullptr || expect == nullptr) return false;

    InternedCellularSheaf planted_sheaf;
    std::string err;
    check(build_from_json(*planted, planted_sheaf, &err),
          "planted sheaf builds from the fixture: " + err);
    const SheafCohomologyReport r = planted_sheaf.compute_cohomology(rank_tol);

    double min_h1 = 1.0;
    (void)cyber::json::read_number(*expect, "min_dim_h1", &min_h1);
    check(r.dim_h1 >= static_cast<std::uint32_t>(min_h1),
          "planted contradiction: dim_h1 >= " + std::to_string(static_cast<int>(min_h1)) +
              ", got " + std::to_string(r.dim_h1));
    check(!r.obstruction_witnesses.empty(),
          "planted contradiction names an obstruction witness");
    std::vector<std::string> wanted;
    (void)cyber::json::read_strings(*expect, "witness_contains", &wanted);
    for (const std::string& w : wanted) {
        bool found = false;
        for (const std::string& witness : r.obstruction_witnesses) {
            if (witness.find(w) != std::string::npos) found = true;
        }
        check(found, "a witness names " + w);
    }
    check(!r.h1_clamped, "planted contradiction at the fixture tolerance is not clamped");
    check(std::isfinite(r.gap0) && r.gap0 >= 0.0,
          "gap0 is reported finite: " + std::to_string(r.gap0));
    check(std::isfinite(r.gap1) && r.gap1 >= 0.0,
          "gap1 is reported finite: " + std::to_string(r.gap1));
    check(std::isfinite(r.complex_error) && r.complex_error <= 1e-12,
          "complex_error is reported ~0: " + std::to_string(r.complex_error));
    check(!r.receipt_sha256.empty(), "planted report carries a receipt");

    // Honesty: an absurd tolerance must clamp, never claim an exact H^1.
    const SheafCohomologyReport absurd_report = planted_sheaf.compute_cohomology(absurd);
    check(absurd_report.h1_clamped, "absurd rank_tol: h1_clamped is honest (true)");
    check(absurd_report.obstruction_witnesses.empty(),
          "absurd rank_tol: no witness is asserted as an exact conflict");

    InternedCellularSheaf control_sheaf;
    check(build_from_json(*control, control_sheaf, &err),
          "control sheaf builds from the fixture: " + err);
    const SheafCohomologyReport c = control_sheaf.compute_cohomology(rank_tol);
    double control_h1 = 0.0;
    (void)cyber::json::read_number(*expect, "control_dim_h1", &control_h1);
    check(c.dim_h1 == static_cast<std::uint32_t>(control_h1),
          "consistent control: dim_h1 == " + std::to_string(static_cast<int>(control_h1)) +
              ", got " + std::to_string(c.dim_h1));
    check(c.obstruction_witnesses.empty(),
          "consistent control: no obstruction witness is invented");
    return g_failed == 0;
}

// ---------------------------------------------------------------------------
// 7. Workspace interface sheaf: consistent triangle, exact dims.
// ---------------------------------------------------------------------------
constexpr std::uint16_t kWsDim = 4;

FileInterfaceFacts facts_of(const std::string& file, const std::string& module,
                            std::uint64_t seed) {
    FileInterfaceFacts f;
    f.file = file;
    f.module = module;
    f.facets = {seed, seed ^ 0x9e3779b97f4a7c15ull, seed + 3, seed * 7 + 1};
    return f;
}

InterfaceLink id_link(const std::string& from, const std::string& to,
                      const std::string& label) {
    return InterfaceLink{from, to, label, {}};
}

// A coordinate twist: facet a of `from` is declared to be facet (a+1)%4 of `to`.
InterfaceLink twist_link(const std::string& from, const std::string& to,
                         const std::string& label) {
    return InterfaceLink{from, to, label, {{0, 1}, {1, 2}, {2, 3}, {3, 0}}};
}

WorkspaceSheaf make_triangle(bool twist_closing) {
    WorkspaceSheaf s(kWsDim);
    s.set_node(facts_of("include/a.hpp", "mod-a", 11));
    s.set_node(facts_of("include/b.hpp", "mod-b", 22));
    s.set_node(facts_of("include/c.hpp", "mod-c", 33));
    s.set_link(id_link("include/a.hpp", "include/b.hpp", "ab"));
    s.set_link(id_link("include/b.hpp", "include/c.hpp", "bc"));
    s.set_link(twist_closing ? twist_link("include/c.hpp", "include/a.hpp", "ca")
                            : id_link("include/c.hpp", "include/a.hpp", "ca"));
    return s;
}

bool same_solve(const WorkspaceSheafReport& a, const WorkspaceSheafReport& b) {
    return a.dim_h0 == b.dim_h0 && a.dim_h1 == b.dim_h1 && a.rank_d0 == b.rank_d0 &&
           a.rank_d1 == b.rank_d1 && a.face_count == b.face_count &&
           a.edge_coords == b.edge_coords && a.node_coords == b.node_coords &&
           a.components == b.components && a.exact == b.exact &&
           a.euler_verified == b.euler_verified &&
           a.receipt_sha256 == b.receipt_sha256;
}

void test_workspace_consistent() {
    WorkspaceSheaf s = make_triangle(false);
    const WorkspaceSheafReport r = s.report();
    check(r.exact, "workspace consistent: report is exact");
    check(r.euler_verified, "workspace consistent: euler_verified is true");
    check(r.nodata_reason.empty(), "workspace consistent: no NODATA, got " + r.nodata_reason);
    check(r.dim_h1 == 0, "workspace consistent: dim_h1 == 0, got " + std::to_string(r.dim_h1));
    check(r.dim_h0 == 4, "workspace consistent: dim_h0 == 4, got " + std::to_string(r.dim_h0));
    check(r.face_count == 4, "workspace consistent: 4 face rows, got " + std::to_string(r.face_count));
    check(r.rank_d0 == 8, "workspace consistent: rank d0 == 8, got " + std::to_string(r.rank_d0));
    check(r.edge_coords == 12, "workspace consistent: 12 edge coordinates");
    check(r.components == 1, "workspace consistent: one component");
    check(r.broken_cycles.empty(), "workspace consistent: no broken cycle");
    check(!r.receipt_sha256.empty(), "workspace consistent: receipt populated");
    check(r.receipt_sha256 == s.full_report().receipt_sha256,
          "workspace consistent: incremental receipt == batch receipt");
}

// ---------------------------------------------------------------------------
// 8. Injected cross-file contradiction: dim H1 == 1, cycle names the files.
// ---------------------------------------------------------------------------
void test_workspace_injected_contradiction() {
    WorkspaceSheaf s = make_triangle(true);
    const WorkspaceSheafReport r = s.report();
    check(r.exact, "injected contradiction: report is exact");
    check(r.euler_verified, "injected contradiction: euler_verified is true");
    check(r.dim_h1 == 1, "injected contradiction: dim_h1 == 1, got " + std::to_string(r.dim_h1));
    check(r.dim_h0 == 1, "injected contradiction: dim_h0 == 1, got " + std::to_string(r.dim_h0));
    check(r.face_count == 0, "injected contradiction: twisted cycle gets no 2-cell");
    check(r.rank_d0 == 11, "injected contradiction: rank d0 == 11, got " + std::to_string(r.rank_d0));
    check(r.broken_cycles.size() == 1,
          "injected contradiction: exactly one broken cycle, got " +
              std::to_string(r.broken_cycles.size()));
    if (!r.broken_cycles.empty()) {
        const BrokenCycle& bc = r.broken_cycles.front();
        const std::vector<std::string> expected{"include/a.hpp", "include/b.hpp", "include/c.hpp"};
        check(bc.files == expected, "injected contradiction: cycle names exactly the injected files");
        check(bc.minimal, "injected contradiction: cycle is minimal");
        std::set<std::string> links(bc.links.begin(), bc.links.end());
        check(links == std::set<std::string>({"ab", "bc", "ca"}),
              "injected contradiction: cycle names exactly the injected links");
    }
}

// ---------------------------------------------------------------------------
// 9. Patch gate: refuses an H^1-producing plan, accepts a consistent one.
// ---------------------------------------------------------------------------
void test_workspace_gate() {
    WorkspaceSheaf s = make_triangle(false);

    WorkspaceSheafPatch bad;
    bad.upsert_links.push_back(twist_link("include/c.hpp", "include/a.hpp", "ca"));
    const WorkspacePatchVerdict refused = s.gate(bad);
    check(!refused.accepted, "gate: twisted plan is refused");
    check(refused.reason.rfind("REFUSE:sheaf-h1", 0) == 0,
          "gate: typed refusal reason, got " + refused.reason);
    check(refused.reason.find("(LOCALLY_SHORTENED)") != std::string::npos,
          "CW_34_07: gate refusal reports honest LOCALLY_SHORTENED minimality, got " +
              refused.reason);
    check(refused.report.euler_verified,
          "CW_34_07: refused gate report carries euler_verified == true");
    bool named = false;
    for (const BrokenCycle& bc : refused.broken_cycles) {
        const std::vector<std::string> expected{"include/a.hpp", "include/b.hpp", "include/c.hpp"};
        if (bc.files == expected) named = true;
    }
    check(named, "gate: refusal names the minimal broken cycle files");
    check(s.report().dim_h1 == 0, "gate: the source sheaf is unchanged by a refused plan");

    WorkspaceSheafPatch good;
    good.upsert_nodes.push_back(facts_of("include/d.hpp", "mod-d", 44));
    good.upsert_links.push_back(id_link("include/c.hpp", "include/d.hpp", "cd"));
    good.upsert_links.push_back(id_link("include/d.hpp", "include/a.hpp", "da"));
    const WorkspacePatchVerdict accepted = s.gate(good);
    check(accepted.accepted, "gate: consistent plan is accepted, got " + accepted.reason);
    check(accepted.reason.rfind("ACCEPT:sheaf-h1=0", 0) == 0,
          "gate: typed acceptance reason, got " + accepted.reason);
    check(accepted.report.dim_h1 == 0, "gate: accepted plan has dim_h1 == 0");
}

// ---------------------------------------------------------------------------
// 10. Incremental == batch after a sequence of accepts/reverts, and a revert
//     restores the prior dims exactly.
// ---------------------------------------------------------------------------
void test_workspace_incremental_equals_batch() {
    WorkspaceSheaf s = make_triangle(false);
    const WorkspaceSheafReport baseline = s.report();

    std::vector<WorkspaceSheafPatch> sequence;
    {
        WorkspaceSheafPatch p;
        p.upsert_links.push_back(twist_link("include/c.hpp", "include/a.hpp", "ca"));
        sequence.push_back(p);
    }
    {
        WorkspaceSheafPatch p;
        p.upsert_nodes.push_back(facts_of("include/d.hpp", "mod-d", 44));
        p.upsert_links.push_back(id_link("include/c.hpp", "include/d.hpp", "cd"));
        p.upsert_links.push_back(id_link("include/d.hpp", "include/a.hpp", "da"));
        sequence.push_back(p);
    }
    {
        WorkspaceSheafPatch p;
        p.upsert_links.push_back(id_link("include/c.hpp", "include/a.hpp", "ca"));
        sequence.push_back(p);
    }
    {
        WorkspaceSheafPatch p;
        p.remove_links.push_back("bc");
        sequence.push_back(p);
    }

    bool saw_h1 = false;
    for (std::size_t i = 0; i < sequence.size(); ++i) {
        const auto undo = s.apply(sequence[i]);
        const WorkspaceSheafReport inc = s.report();
        const WorkspaceSheafReport batch = s.full_report();
        check(same_solve(inc, batch),
              "incremental == batch after step " + std::to_string(i) + " (inc h1=" +
                  std::to_string(inc.dim_h1) + " batch h1=" + std::to_string(batch.dim_h1) + ")");
        check(inc.incremental, "incremental report is flagged incremental");
        saw_h1 = saw_h1 || inc.dim_h1 > 0;
        s.revert(undo);
        const WorkspaceSheafReport restored = s.report();
        check(restored.receipt_sha256 == baseline.receipt_sha256,
              "revert restores the prior dims at step " + std::to_string(i));
    }
    check(saw_h1, "incremental sequence exercised a nonzero H^1");

    // A longer accept/revert sequence stays bit-identical to the batch path.
    for (int round = 0; round < 20; ++round) {
        WorkspaceSheafPatch p;
        const std::string label = "x" + std::to_string(round);
        p.upsert_links.push_back(id_link("include/a.hpp", "include/b.hpp", label));
        const auto undo = s.apply(p);
        check(same_solve(s.report(), s.full_report()),
              "incremental == batch on repeated accept " + std::to_string(round));
        s.revert(undo);
        check(s.report().receipt_sha256 == baseline.receipt_sha256,
              "revert restores baseline on round " + std::to_string(round));
    }
}

// ---------------------------------------------------------------------------
// 11. Boundedness: a 2000-vertex / 4000-link synthetic graph solves exactly in
//     linear time, with the closed-form ranks.
// ---------------------------------------------------------------------------
void test_workspace_bounded() {
    constexpr std::uint32_t kN = 2000;
    WorkspaceSheaf s(kWsDim);
    for (std::uint32_t i = 0; i < kN; ++i) {
        s.set_node(facts_of("f" + std::to_string(i), "m", i));
    }
    for (std::uint32_t i = 0; i < kN; ++i) {
        s.set_link(id_link("f" + std::to_string(i), "f" + std::to_string((i + 1) % kN),
                           "ring" + std::to_string(i)));
        s.set_link(id_link("f" + std::to_string(i), "f" + std::to_string((i + 7) % kN),
                           "chord" + std::to_string(i)));
    }
    const auto t0 = std::chrono::steady_clock::now();
    const WorkspaceSheafReport r = s.report();
    const double ms =
        std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    check(r.exact, "bounded: synthetic report is exact");
    check(r.dim_h1 == 0, "bounded: consistent synthetic graph has dim_h1 == 0");
    check(r.dim_h0 == 4, "bounded: dim_h0 == 4, got " + std::to_string(r.dim_h0));
    check(r.rank_d0 == static_cast<std::uint32_t>(4 * kN - 4),
          "bounded: rank d0 == 4N-4, got " + std::to_string(r.rank_d0));
    check(r.face_count == static_cast<std::uint32_t>(4 * (2 * kN - kN + 1)),
          "bounded: faces == 4(E-V+1), got " + std::to_string(r.face_count));
    const test_support::TimingBudget budget = timing_budget(3000.0, "bounded 2000/4000 solve");
    budget.report();
    check(!budget.exceeded(ms), "bounded: 2000/4000 solve in " + std::to_string(ms) + " ms < " +
                                    std::to_string(budget.budget_ms()) + " ms");
    std::printf("workspace synthetic: V=%u E=%u dim_h0=%u dim_h1=%u in %.1f ms\n", kN, 2 * kN,
                r.dim_h0, r.dim_h1, ms);
}

// ---------------------------------------------------------------------------
// 12. Real workspace snapshot: the self include/API graph of this repository.
// ---------------------------------------------------------------------------
std::uint64_t fnv1a(const std::string& text) {
    std::uint64_t h = 1469598103934665603ull;
    for (const unsigned char c : text) {
        h ^= c;
        h *= 1099511628211ull;
    }
    return h;
}

std::vector<std::string> parse_includes(const std::string& text) {
    std::vector<std::string> out;
    std::size_t pos = 0;
    while (true) {
        pos = text.find("#include \"", pos);
        if (pos == std::string::npos) break;
        const std::size_t start = pos + 10;
        const std::size_t end = text.find('"', start);
        if (end == std::string::npos) break;
        out.push_back(text.substr(start, end - start));
        pos = end + 1;
    }
    return out;
}

void test_workspace_real_snapshot() {
    const std::filesystem::path base(test_support::harness_root());
    std::error_code ec;
    if (!std::filesystem::is_directory(base / "src", ec) ||
        !std::filesystem::is_directory(base / "include" / "cyber", ec)) {
        std::printf("workspace snapshot: NODATA:no-source-tree (%s)\n", base.string().c_str());
        return;
    }
    constexpr std::size_t kMaxFiles = 2000;
    constexpr std::size_t kMaxLinks = 20000;
    std::vector<std::string> files;
    for (const char* sub : {"src", "include"}) {
        for (std::filesystem::recursive_directory_iterator it(base / sub, ec), end;
             !ec && it != end; it.increment(ec)) {
            if (!it->is_regular_file()) continue;
            const std::string ext = it->path().extension().string();
            if (ext != ".cpp" && ext != ".hpp" && ext != ".h") continue;
            const std::string rel = std::filesystem::relative(it->path(), base, ec).string();
            if (ec) break;
            files.push_back(rel);
            if (files.size() >= kMaxFiles) break;
        }
        if (files.size() >= kMaxFiles) break;
    }
    std::sort(files.begin(), files.end());
    files.erase(std::unique(files.begin(), files.end()), files.end());
    check(!files.empty(), "workspace snapshot: source files were found");
    if (files.empty()) return;

    WorkspaceSheaf s(kWsDim);
    std::size_t links = 0;
    for (const std::string& rel : files) {
        std::ifstream in(base / rel, std::ios::binary);
        std::ostringstream ss;
        ss << in.rdbuf();
        const std::string text = ss.str();
        const std::vector<std::string> incs = parse_includes(text);
        std::vector<std::string> sorted = incs;
        std::sort(sorted.begin(), sorted.end());
        std::string closure;
        for (const std::string& i : sorted) closure += i + ";";
        const std::string module = std::filesystem::path(rel).parent_path().string();
        FileInterfaceFacts f;
        f.file = rel;
        f.module = module;
        f.facets = {fnv1a(rel), fnv1a(closure), fnv1a(module), fnv1a(text)};
        s.set_node(f);
    }
    for (const std::string& rel : files) {
        if (links >= kMaxLinks) break;
        std::ifstream in(base / rel, std::ios::binary);
        std::ostringstream ss;
        ss << in.rdbuf();
        for (const std::string& inc : parse_includes(ss.str())) {
            if (inc.rfind("cyber/", 0) != 0) continue;
            const std::string target = "include/" + inc;
            if (!std::filesystem::exists(base / target, ec)) continue;
            s.set_link(id_link(rel, target, rel + "->" + inc));
            ++links;
            if (links >= kMaxLinks) break;
        }
    }

    const auto t0 = std::chrono::steady_clock::now();
    const WorkspaceSheafReport r = s.report();
    const double ms =
        std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    std::printf("workspace snapshot: V=%zu E=%zu dim_h0=%u dim_h1=%u components=%u in %.1f ms\n",
                s.node_count(), s.link_count(), r.dim_h0, r.dim_h1, r.components, ms);
    check(r.exact, "workspace snapshot: report is exact");
    check(r.nodata_reason.empty(), "workspace snapshot: no NODATA, got " + r.nodata_reason);
    check(r.dim_h1 == 0, "workspace snapshot: include/API sheaf has dim_h1 == 0, got " +
                            std::to_string(r.dim_h1));
    check(same_solve(r, s.full_report()), "workspace snapshot: incremental == batch");
    const test_support::TimingBudget budget = timing_budget(10000.0, "workspace snapshot");
    budget.report();
    check(!budget.exceeded(ms), "workspace snapshot: bounded in " + std::to_string(ms) +
                                    " ms < " + std::to_string(budget.budget_ms()) + " ms");
}

// ---------------------------------------------------------------------------
// 13. Semantic interface extraction: a header declaration and its source
//     definition with a different parameter type is a broken cycle (H1 > 0)
//     naming both files; an agreeing pair is a filled cycle (H1 == 0).
// ---------------------------------------------------------------------------
std::filesystem::path make_scratch(const std::string& tag) {
    const std::filesystem::path base =
        std::filesystem::temp_directory_path() / ("cyber_sheaf_" + tag);
    std::error_code ec;
    std::filesystem::remove_all(base, ec);
    std::filesystem::create_directories(base, ec);
    return base;
}

void write_text(const std::filesystem::path& path, const std::string& text) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << text;
}

std::vector<cyber::kg::InterfaceSymbol> parse_file(const std::filesystem::path& path,
                                                   const std::string& rel) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return cyber::kg::parse_interface_symbols(ss.str(), rel);
}

WorkspaceSheaf sheaf_of(const cyber::kg::InterfaceSheafBuild& b) {
    WorkspaceSheaf s(b.stalk_dim);
    (void)s.apply(b.patch);
    return s;
}

bool names_files(const WorkspaceSheafReport& r, const std::vector<std::string>& files) {
    for (const BrokenCycle& bc : r.broken_cycles) {
        bool all = true;
        for (const std::string& f : files) {
            if (std::find(bc.files.begin(), bc.files.end(), f) == bc.files.end()) all = false;
        }
        if (all) return true;
    }
    return false;
}

void test_interface_signature_mismatch() {
    const auto dir = make_scratch("signature");
    write_text(dir / "a.hpp", "namespace demo {\nint add(int a, int b);\n}\n");
    write_text(dir / "a.cpp",
               "namespace demo {\nint add(int a, long b) { return static_cast<int>(a + b); }\n}\n");
    std::vector<cyber::kg::InterfaceSymbol> symbols = parse_file(dir / "a.hpp", "a.hpp");
    const auto from_cpp = parse_file(dir / "a.cpp", "a.cpp");
    symbols.insert(symbols.end(), from_cpp.begin(), from_cpp.end());
    const std::vector<std::pair<std::string, std::string>> includes{{"a.cpp", "a.hpp"}};

    const cyber::kg::InterfaceSheafBuild bad =
        cyber::kg::build_interface_sheaf(symbols, includes);
    check(bad.exact, "interface mismatch: build is exact");
    check(bad.stalk_dim >= 2, "interface mismatch: canary coordinate was allocated");
    check(bad.shared_symbols == 1, "interface mismatch: one shared qname, got " +
                                       std::to_string(bad.shared_symbols));
    check(bad.mismatched_symbols == 1, "interface mismatch: one mismatched symbol, got " +
                                           std::to_string(bad.mismatched_symbols));
    WorkspaceSheaf s = sheaf_of(bad);
    const WorkspaceSheafReport r = s.report();
    std::printf("interface mismatch: d=%u V=%zu E=%zu dim_h0=%u dim_h1=%u\n", bad.stalk_dim,
                s.node_count(), s.link_count(), r.dim_h0, r.dim_h1);
    for (const BrokenCycle& bc : r.broken_cycles) {
        std::printf("  broken cycle: %s\n", bc.detail.c_str());
        for (const std::string& f : bc.files) std::printf("    file %s\n", f.c_str());
    }
    check(r.exact, "interface mismatch: report is exact");
    check(r.dim_h1 > 0, "interface mismatch: dim_h1 > 0, got " + std::to_string(r.dim_h1));
    check(names_files(r, {"a.hpp", "a.cpp"}),
          "interface mismatch: broken cycle names both a.hpp and a.cpp");
    check(same_solve(r, s.full_report()), "interface mismatch: incremental == batch");

    // Consistent pair: the same declaration and definition agree.
    write_text(dir / "a.cpp",
               "namespace demo {\nint add(int a, int b) { return a + b; }\n}\n");
    std::vector<cyber::kg::InterfaceSymbol> good = parse_file(dir / "a.hpp", "a.hpp");
    const auto good_cpp = parse_file(dir / "a.cpp", "a.cpp");
    good.insert(good.end(), good_cpp.begin(), good_cpp.end());
    const cyber::kg::InterfaceSheafBuild ok =
        cyber::kg::build_interface_sheaf(good, includes);
    check(ok.exact, "interface consistent: build is exact");
    check(ok.mismatched_symbols == 0, "interface consistent: no mismatch, got " +
                                          std::to_string(ok.mismatched_symbols));
    const WorkspaceSheafReport rok = sheaf_of(ok).report();
    check(rok.exact, "interface consistent: report is exact");
    check(rok.dim_h1 == 0, "interface consistent: dim_h1 == 0, got " +
                              std::to_string(rok.dim_h1));
    check(rok.broken_cycles.empty(), "interface consistent: no broken cycle");
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// ---------------------------------------------------------------------------
// 14. Contract identity: same signature, different contract id -> named cycle.
// ---------------------------------------------------------------------------
cyber::kg::InterfaceSymbol interface_symbol(const std::string& file, const std::string& qname,
                                            const std::string& contract) {
    cyber::kg::InterfaceSymbol s;
    s.file = file;
    s.qname = qname;
    s.kind = "function";
    s.return_type = "int";
    s.param_types = {"int"};
    s.contract_id = contract;
    return s;
}

void test_interface_contract_mismatch() {
    const std::vector<cyber::kg::InterfaceSymbol> bad{
        interface_symbol("api.hpp", "f", "contract:v1"),
        interface_symbol("api.cpp", "f", "contract:v2")};
    check(cyber::kg::canonical_interface(bad[0]) != cyber::kg::canonical_interface(bad[1]),
          "contract mismatch: canonical interfaces differ");
    const std::vector<std::pair<std::string, std::string>> includes{{"api.cpp", "api.hpp"}};
    const cyber::kg::InterfaceSheafBuild b = cyber::kg::build_interface_sheaf(bad, includes);
    check(b.exact && b.mismatched_symbols == 1, "contract mismatch: one mismatch");
    const WorkspaceSheafReport r = sheaf_of(b).report();
    check(r.exact && r.dim_h1 > 0,
          "contract mismatch: dim_h1 > 0, got " + std::to_string(r.dim_h1));
    check(names_files(r, {"api.hpp", "api.cpp"}),
          "contract mismatch: cycle names both files");

    const std::vector<cyber::kg::InterfaceSymbol> good{
        interface_symbol("api.hpp", "f", "contract:v1"),
        interface_symbol("api.cpp", "f", "contract:v1")};
    const WorkspaceSheafReport rgood = sheaf_of(
        cyber::kg::build_interface_sheaf(good, includes)).report();
    check(rgood.exact && rgood.dim_h1 == 0,
          "contract consistent: dim_h1 == 0, got " + std::to_string(rgood.dim_h1));

    // A header may declare more overloads than one translation unit defines:
    // the source's set is a subset, so this is not a mismatch.
    cyber::kg::InterfaceSymbol h1 = interface_symbol("api.hpp", "g", "contract:v1");
    cyber::kg::InterfaceSymbol h2 = h1;
    h2.param_types = {"double"};
    cyber::kg::InterfaceSymbol s1 = interface_symbol("api.cpp", "g", "contract:v1");
    const std::vector<cyber::kg::InterfaceSymbol> subset{h1, h2, s1};
    const std::vector<std::pair<std::string, std::string>> sub_includes{{"api.cpp", "api.hpp"}};
    const cyber::kg::InterfaceSheafBuild bsub =
        cyber::kg::build_interface_sheaf(subset, sub_includes);
    check(bsub.exact && bsub.mismatched_symbols == 0,
          "overload subset: not a mismatch, got " + std::to_string(bsub.mismatched_symbols));
    check(sheaf_of(bsub).report().dim_h1 == 0, "overload subset: dim_h1 == 0");
}

// ---------------------------------------------------------------------------
// 15. Incremental apply/revert equality of an extracted patch.
// ---------------------------------------------------------------------------
void test_interface_incremental_revert() {
    const std::vector<cyber::kg::InterfaceSymbol> symbols{
        interface_symbol("api.hpp", "f", "c1"), interface_symbol("api.cpp", "f", "c2")};
    const std::vector<std::pair<std::string, std::string>> includes{{"api.cpp", "api.hpp"}};
    const cyber::kg::InterfaceSheafBuild b = cyber::kg::build_interface_sheaf(symbols, includes);
    WorkspaceSheaf s(b.stalk_dim);
    const auto undo = s.apply(b.patch);
    check(same_solve(s.report(), s.full_report()),
          "interface incremental: incremental == batch after apply");
    s.revert(undo);
    check(s.node_count() == 0 && s.link_count() == 0,
          "interface incremental: revert restores the empty sheaf");
    check(s.report().dim_h1 == 0, "interface incremental: empty sheaf has dim_h1 == 0");
}

// ---------------------------------------------------------------------------
// 16. Negative control: unrelated files never create a cycle or H1.
// ---------------------------------------------------------------------------
void test_interface_negative_control() {
    cyber::kg::InterfaceSymbol a = interface_symbol("a.hpp", "alpha", "c");
    cyber::kg::InterfaceSymbol b = interface_symbol("b.cpp", "beta", "c");
    const std::vector<cyber::kg::InterfaceSymbol> symbols{a, b};
    const std::vector<std::pair<std::string, std::string>> includes{{"b.cpp", "a.hpp"}};
    const cyber::kg::InterfaceSheafBuild build =
        cyber::kg::build_interface_sheaf(symbols, includes);
    check(build.exact, "negative control: build is exact");
    check(build.shared_symbols == 0, "negative control: no shared symbol");
    check(build.patch.upsert_links.empty(), "negative control: no link is invented");
    const WorkspaceSheafReport r = sheaf_of(build).report();
    check(r.exact && r.dim_h1 == 0,
          "negative control: dim_h1 == 0, got " + std::to_string(r.dim_h1));
    check(r.broken_cycles.empty(), "negative control: no broken cycle");
}

// ---------------------------------------------------------------------------
// 17. Real workspace snapshot with the semantic extraction.
// ---------------------------------------------------------------------------
void test_interface_real_snapshot() {
    const std::filesystem::path base(test_support::harness_root());
    std::error_code ec;
    if (!std::filesystem::is_directory(base / "src", ec)) {
        std::printf("interface snapshot: NODATA:no-source-tree\n");
        return;
    }
    std::vector<std::string> files;
    for (const char* sub : {"src", "include"}) {
        for (std::filesystem::recursive_directory_iterator it(base / sub, ec), end;
             !ec && it != end; it.increment(ec)) {
            if (!it->is_regular_file()) continue;
            const std::string ext = it->path().extension().string();
            if (ext != ".cpp" && ext != ".hpp" && ext != ".h") continue;
            files.push_back(std::filesystem::relative(it->path(), base, ec).string());
            if (files.size() >= 2000) break;
        }
    }
    std::sort(files.begin(), files.end());
    files.erase(std::unique(files.begin(), files.end()), files.end());
    check(!files.empty(), "interface snapshot: source files were found");
    if (files.empty()) return;

    const auto t0 = std::chrono::steady_clock::now();
    std::vector<cyber::kg::InterfaceSymbol> symbols;
    std::vector<std::pair<std::string, std::string>> includes;
    std::vector<std::pair<std::string, std::string>> sources;
    for (const std::string& rel : files) {
        std::ifstream in(base / rel, std::ios::binary);
        std::ostringstream ss;
        ss << in.rdbuf();
        const std::string text = ss.str();
        sources.emplace_back(rel, text);
        const auto parsed = cyber::kg::parse_interface_symbols(text, rel);
        symbols.insert(symbols.end(), parsed.begin(), parsed.end());
        for (const std::string& inc : parse_includes(text)) {
            if (inc.rfind("cyber/", 0) != 0) continue;
            const std::string target = "include/" + inc;
            if (!std::filesystem::exists(base / target, ec)) continue;
            includes.emplace_back(rel, target);
        }
    }
    const cyber::kg::InterfaceSheafBuild build =
        cyber::kg::build_interface_sheaf(symbols, includes);
    check(build.exact, "interface snapshot: build is exact");
    if (!build.exact) {
        std::printf("interface snapshot: NODATA %s\n", build.nodata_reason.c_str());
        return;
    }
    /* Alias-aware re-measurement: a mismatch that disappears once `fs::path`
     * is resolved to `std::filesystem::path` was a spelling artifact, not a
     * type disagreement.  A mismatch that survives is genuine. */
    const cyber::kg::WorkspaceAliasIndex aliases =
        cyber::kg::collect_workspace_aliases(sources);
    const cyber::kg::InterfaceSheafBuild abuild =
        cyber::kg::build_interface_sheaf(symbols, includes, aliases);
    std::set<std::string> after_keys;
    for (const auto& m : abuild.mismatch_details) {
        after_keys.insert(m.header + "\x1f" + m.source + "\x1f" + m.qname);
    }
    std::size_t alias_artifacts = 0;
    std::size_t alias_nodata = 0;
    std::vector<cyber::kg::InterfaceMismatch> genuine;
    auto is_alias_nodata = [&abuild](const std::string& qname) {
        for (const std::string& nd : abuild.alias_nodata) {
            if (nd.find(":" + qname + ":NODATA:alias-unresolved:") != std::string::npos) return true;
        }
        return false;
    };
    for (const auto& m : build.mismatch_details) {
        if (after_keys.count(m.header + "\x1f" + m.source + "\x1f" + m.qname) != 0) {
            genuine.push_back(m);
        } else if (is_alias_nodata(m.qname)) {
            ++alias_nodata;
        } else {
            ++alias_artifacts;
        }
    }
    std::printf(
        "interface snapshot aliases: resolved=%u unresolved=%u mismatched_after=%u "
        "before=%u classified=%zu alias_artifacts=%zu alias_nodata=%zu genuine=%zu\n",
        abuild.alias_resolved_symbols, abuild.alias_unresolved_symbols,
        abuild.mismatched_symbols, build.mismatched_symbols, build.mismatch_details.size(),
        alias_artifacts, alias_nodata, genuine.size());
    for (const auto& m : genuine) {
        std::printf("  genuine mismatch: %s:%u <-> %s:%u %s\n", m.header.c_str(), m.header_line,
                    m.source.c_str(), m.source_line, m.qname.c_str());
    }
    for (const std::string& nd : abuild.alias_nodata) {
        std::printf("  alias NODATA: %s\n", nd.c_str());
    }
    check(abuild.exact, "interface snapshot aliases: build is exact");
    check(abuild.mismatched_symbols <= build.mismatched_symbols,
          "interface snapshot aliases: alias resolution increased mismatches (" +
              std::to_string(build.mismatched_symbols) + " -> " +
              std::to_string(abuild.mismatched_symbols) + ")");
    WorkspaceSheaf s = sheaf_of(build);
    const WorkspaceSheafReport r = s.report();
    const double ms =
        std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    std::printf(
        "interface snapshot: symbols=%zu includes=%zu d=%u V=%zu E=%zu shared=%u "
        "mismatched=%u inc_links=%u skipped=%u dim_h0=%u dim_h1=%u components=%u "
        "broken=%zu in %.1f ms\n",
        symbols.size(), includes.size(), build.stalk_dim, s.node_count(), s.link_count(),
        build.shared_symbols, build.mismatched_symbols, build.include_links,
        build.skipped_includes, r.dim_h0, r.dim_h1, r.components, r.broken_cycles.size(), ms);
    for (std::size_t i = 0; i < r.broken_cycles.size() && i < 5; ++i) {
        std::printf("  interface broken[%zu]: %s\n", i, r.broken_cycles[i].detail.c_str());
        for (const std::string& f : r.broken_cycles[i].files) {
            std::printf("    file %s\n", f.c_str());
        }
    }
    check(r.exact, "interface snapshot: report is exact");
    check(r.nodata_reason.empty(), "interface snapshot: no NODATA, got " + r.nodata_reason);
    check(build.mismatched_symbols * 10 <= build.shared_symbols,
          "interface snapshot: mismatches stay a small fraction (" +
              std::to_string(build.mismatched_symbols) + "/" +
              std::to_string(build.shared_symbols) + ")");
    check(same_solve(r, s.full_report()), "interface snapshot: incremental == batch");
    const test_support::TimingBudget budget = timing_budget(20000.0, "interface snapshot");
    budget.report();
    check(!budget.exceeded(ms), "interface snapshot: bounded in " + std::to_string(ms) +
                                    " ms < " + std::to_string(budget.budget_ms()) + " ms");
}

// ---------------------------------------------------------------------------
// 18. Alias resolution: a spelling difference is not a type difference.
// ---------------------------------------------------------------------------
void test_interface_alias_resolution() {
    const auto dir = make_scratch("alias");
    const std::string hdr =
        "#include <filesystem>\nnamespace demo {\nvoid load(std::filesystem::path p);\n}\n";
    const std::string src =
        "#include <filesystem>\nnamespace demo {\nvoid load(fs::path p) { (void)p; }\n}\n";
    write_text(dir / "a.hpp", hdr);
    write_text(dir / "a.cpp", src);
    std::vector<cyber::kg::InterfaceSymbol> symbols = parse_file(dir / "a.hpp", "a.hpp");
    const auto from_cpp = parse_file(dir / "a.cpp", "a.cpp");
    symbols.insert(symbols.end(), from_cpp.begin(), from_cpp.end());
    const std::vector<std::pair<std::string, std::string>> includes{{"a.cpp", "a.hpp"}};

    const cyber::kg::InterfaceSheafBuild before =
        cyber::kg::build_interface_sheaf(symbols, includes);
    check(before.mismatched_symbols == 1,
          "alias baseline: fs::path vs std::filesystem::path is a textual mismatch, got " +
              std::to_string(before.mismatched_symbols));

    const std::vector<std::pair<std::string, std::string>> sources{{"a.hpp", hdr},
                                                                   {"a.cpp", src}};
    const cyber::kg::WorkspaceAliasIndex aliases =
        cyber::kg::collect_workspace_aliases(sources);
    const cyber::kg::InterfaceSheafBuild after =
        cyber::kg::build_interface_sheaf(symbols, includes, aliases);
    check(after.exact, "alias: build is exact");
    check(after.mismatched_symbols == 0,
          "alias: fs::path resolved to std::filesystem::path, got " +
              std::to_string(after.mismatched_symbols) + " mismatches");
    check(after.alias_resolved_symbols > 0, "alias: no symbol was resolved");
    check(after.alias_unresolved_symbols == 0, "alias: unexpected unresolved alias, got " +
                                                   std::to_string(after.alias_unresolved_symbols));
    check(after.alias_nodata.empty(), "alias: unexpected NODATA rows");
    const WorkspaceSheafReport r = sheaf_of(after).report();
    check(r.exact && r.dim_h1 == 0,
          "alias negative control: alias-equal files are not an obstruction, got h1=" +
              std::to_string(r.dim_h1));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// ---------------------------------------------------------------------------
// 19. Alias resolution never hides a genuine type mismatch.
// ---------------------------------------------------------------------------
void test_interface_alias_genuine_mismatch() {
    const auto dir = make_scratch("alias_genuine");
    const std::string hdr = "#include <filesystem>\nvoid load(std::filesystem::path p);\n";
    const std::string src = "#include <filesystem>\nvoid load(std::string p) { (void)p; }\n";
    write_text(dir / "b.hpp", hdr);
    write_text(dir / "b.cpp", src);
    std::vector<cyber::kg::InterfaceSymbol> symbols = parse_file(dir / "b.hpp", "b.hpp");
    const auto from_cpp = parse_file(dir / "b.cpp", "b.cpp");
    symbols.insert(symbols.end(), from_cpp.begin(), from_cpp.end());
    const std::vector<std::pair<std::string, std::string>> includes{{"b.cpp", "b.hpp"}};
    const std::vector<std::pair<std::string, std::string>> sources{{"b.hpp", hdr},
                                                                   {"b.cpp", src}};
    const cyber::kg::WorkspaceAliasIndex aliases =
        cyber::kg::collect_workspace_aliases(sources);
    const cyber::kg::InterfaceSheafBuild b =
        cyber::kg::build_interface_sheaf(symbols, includes, aliases);
    check(b.mismatched_symbols == 1,
          "genuine mismatch: std::string vs std::filesystem::path still differs, got " +
              std::to_string(b.mismatched_symbols));
    const WorkspaceSheafReport r = sheaf_of(b).report();
    check(r.exact && r.dim_h1 > 0, "genuine mismatch: dim_h1 > 0, got " + std::to_string(r.dim_h1));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// ---------------------------------------------------------------------------
// 20. An unresolved alias is a typed NODATA, never equality.
// ---------------------------------------------------------------------------
void test_interface_alias_unresolved() {
    cyber::kg::TypeAliasTable cyclic;
    cyber::kg::collect_type_aliases("using A = B;\nusing B = A;\n", cyclic);
    std::string unresolved;
    const std::string r = cyber::kg::resolve_type_aliases("A", cyclic, &unresolved);
    check(!unresolved.empty(), "cyclic alias was not reported unresolved");
    check(r.rfind("NODATA:alias-unresolved:", 0) == 0,
          "cyclic alias did not produce a typed NODATA: " + r);

    cyber::kg::TypeAliasTable ambiguous;
    cyber::kg::collect_type_aliases("using X = int;\nusing X = long;\n", ambiguous);
    check(ambiguous.ambiguous.count("X") == 1, "conflicting alias declarations not ambiguous");
    std::string u2;
    const std::string r2 = cyber::kg::resolve_type_aliases("X", ambiguous, &u2);
    check(u2 == "X" && r2 == "NODATA:alias-unresolved:X",
          "ambiguous alias did not produce a typed NODATA: " + r2);

    cyber::kg::WorkspaceAliasIndex aliases;
    aliases.per_file["a.hpp"].aliases["X"] = "int";
    aliases.per_file["a.hpp"].ambiguous.insert("X");
    cyber::kg::InterfaceSymbol h = interface_symbol("a.hpp", "f", "c");
    h.return_type = "X";
    cyber::kg::InterfaceSymbol s = interface_symbol("a.cpp", "f", "c");
    const std::vector<cyber::kg::InterfaceSymbol> symbols{h, s};
    const std::vector<std::pair<std::string, std::string>> includes{{"a.cpp", "a.hpp"}};
    const cyber::kg::InterfaceSheafBuild b =
        cyber::kg::build_interface_sheaf(symbols, includes, aliases);
    check(b.alias_unresolved_symbols == 1,
          "unresolved alias: expected one typed NODATA symbol, got " +
              std::to_string(b.alias_unresolved_symbols));
    check(b.mismatched_symbols == 0,
          "unresolved alias was compared as a mismatch: " +
              std::to_string(b.mismatched_symbols));
    check(!b.alias_nodata.empty() &&
              b.alias_nodata.front().find("NODATA:alias-unresolved:X") != std::string::npos,
          "unresolved alias marker missing from alias_nodata");
}

// ---------------------------------------------------------------------------
// 21. Plan 34: Euler self-audit, dual certificates, CW_34_10 tamper rejection,
//     and CW_34_07 cycle-twist refusal with honest minimality label.
// ---------------------------------------------------------------------------
void test_workspace_euler_and_dual_certificates() {
    using cyber::kg::SheafDualCertificate;
    using cyber::kg::sheaf_dual_certificate_sha256;
    using cyber::kg::verify_dual_certificate;

    // Euler audit on isolated nodes, consistent triangle, twisted triangle, and self-loop.
    {
        WorkspaceSheaf isolated(3);
        isolated.set_node(FileInterfaceFacts{"solo.hpp", "solo", {1, 2, 3}});
        const WorkspaceSheafReport ri = isolated.report();
        check(ri.exact && ri.euler_verified && ri.dim_h0 == 3 && ri.dim_h1 == 0,
              "euler audit: isolated node (3 - 0 == 3 - 0 + 0)");
    }
    {
        WorkspaceSheaf loop(2);
        loop.set_node(FileInterfaceFacts{"loop.hpp", "loop", {1, 2}});
        loop.set_link(InterfaceLink{"loop.hpp", "loop.hpp", "self", {{0, 1}}});
        const WorkspaceSheafReport rl = loop.report();
        check(rl.exact && rl.euler_verified && rl.dim_h0 == 1 && rl.dim_h1 == 0,
              "euler audit: twisted self-loop bridge (1 - 0 == 2 - 1 + 0)");
        check(loop.dual_certificates().empty(),
              "dual cert: bridge self-loop (dim_h1 == 0) yields no false certificate");

        loop.set_link(InterfaceLink{"loop.hpp", "loop.hpp", "self2", {{0, 0}}});
        const WorkspaceSheafReport rl2 = loop.report();
        check(rl2.exact && rl2.euler_verified && rl2.dim_h1 == 1,
              "euler audit: fixed self-loop (dim_h1 == 1)");
        const auto lcerts = loop.dual_certificates();
        check(!lcerts.empty() && lcerts.front().exact_verified &&
                  verify_dual_certificate(loop, lcerts.front()),
              "dual cert: fixed self-loop carries a verified dual certificate");
    }

    // Valid dual certificates on twisted triangle (dim_h1 == 1).
    const WorkspaceSheaf twisted = make_triangle(true);
    const WorkspaceSheaf consistent = make_triangle(false);
    const WorkspaceSheafReport rt = twisted.report();
    const WorkspaceSheafReport rc = consistent.report();
    check(rt.exact && rt.euler_verified &&
              (static_cast<int64_t>(rt.dim_h0) - static_cast<int64_t>(rt.dim_h1) ==
               static_cast<int64_t>(rt.node_coords) - static_cast<int64_t>(rt.edge_coords) +
                   static_cast<int64_t>(rt.face_count)),
          "euler audit: twisted triangle identity holds");
    check(rc.exact && rc.euler_verified &&
              (static_cast<int64_t>(rc.dim_h0) - static_cast<int64_t>(rc.dim_h1) ==
               static_cast<int64_t>(rc.node_coords) - static_cast<int64_t>(rc.edge_coords) +
                   static_cast<int64_t>(rc.face_count)),
          "euler audit: consistent triangle identity holds");

    const std::vector<SheafDualCertificate> certs = twisted.dual_certificates();
    check(!certs.empty(), "dual cert: twisted triangle produces dual certificate(s)");
    check(consistent.dual_certificates().empty(),
          "dual cert: consistent triangle produces zero certificates");
    if (!certs.empty()) {
        const SheafDualCertificate& valid = certs.front();
        check(valid.exact_verified, "dual cert: exact_verified == true");
        check(valid.minimality_label == "LOCALLY_SHORTENED",
              "dual cert: honest minimality label LOCALLY_SHORTENED");
        check(valid.certificate_sha256.size() == 64 &&
                  valid.certificate_sha256 == sheaf_dual_certificate_sha256(valid),
              "dual cert: SHA-256 matches canonical digest");
        check(verify_dual_certificate(twisted, valid),
              "dual cert: valid certificate verifies against twisted sheaf");

        // CW_34_10: flip 1 entry in phi -> MUST reject even with recomputed or cleared SHA.
        {
            SheafDualCertificate bad_phi = valid;
            bad_phi.dual_phi[0] += 1;
            check(!verify_dual_certificate(twisted, bad_phi),
                  "CW_34_10: tampered dual_phi entry rejected");
            bad_phi.certificate_sha256 = sheaf_dual_certificate_sha256(bad_phi);
            check(!verify_dual_certificate(twisted, bad_phi),
                  "CW_34_10: tampered dual_phi with recomputed SHA still rejected");
            bad_phi.certificate_sha256.clear();
            check(!verify_dual_certificate(twisted, bad_phi),
                  "CW_34_10: tampered dual_phi with empty SHA still rejected");
        }
        // Tampered cocycle_y -> MUST reject.
        {
            SheafDualCertificate bad_y = valid;
            for (int64_t& v : bad_y.cocycle_y) {
                if (v != 0) {
                    v = 2;
                    break;
                }
            }
            bad_y.certificate_sha256 = sheaf_dual_certificate_sha256(bad_y);
            check(!verify_dual_certificate(twisted, bad_y),
                  "CW_34_10: tampered cocycle_y rejected (phi(y) != 1)");
        }
        // Tampered SHA-256 alone -> MUST reject.
        {
            SheafDualCertificate bad_sha = valid;
            bad_sha.certificate_sha256[0] = (bad_sha.certificate_sha256[0] == '0') ? '1' : '0';
            check(!verify_dual_certificate(twisted, bad_sha),
                  "CW_34_10: tampered certificate_sha256 rejected");
        }
        // Invalid minimality label -> MUST reject.
        {
            SheafDualCertificate bad_label = valid;
            bad_label.minimality_label = "CERTAIN_GLOBAL_MIN";
            bad_label.certificate_sha256 = sheaf_dual_certificate_sha256(bad_label);
            check(!verify_dual_certificate(twisted, bad_label),
                  "CW_34_10: unknown minimality_label rejected");
        }
        // Valid twisted certificate against consistent sheaf -> MUST reject.
        check(!verify_dual_certificate(consistent, valid),
              "CW_34_10: twisted cert rejected against consistent sheaf");
        // Overflow attack -> MUST fail closed.
        {
            SheafDualCertificate ovf = valid;
            ovf.dual_phi.assign(ovf.dual_phi.size(), std::numeric_limits<int64_t>::max());
            ovf.cocycle_y.assign(ovf.cocycle_y.size(), std::numeric_limits<int64_t>::max());
            ovf.certificate_sha256.clear();
            check(!verify_dual_certificate(twisted, ovf),
                  "CW_34_10: integer-overflow attack rejected (fail closed)");
        }
    }

    // Fake certificate on consistent triangle: phi o d0 == 0 and phi(y) == 1,
    // BUT y is NOT in ker(d1) because coordinate 0 has a genuine 2-cell.
    {
        SheafDualCertificate fake;
        fake.cocycle_y.assign(12, 0);
        fake.dual_phi.assign(12, 0);
        // Sorted link labels: ab [0..3], bc [4..7], ca [8..11].
        fake.dual_phi[0] = 1;
        fake.dual_phi[4] = 1;
        fake.dual_phi[8] = 1;
        fake.cocycle_y[8] = 1;
        fake.minimality_label = "LOCALLY_SHORTENED";
        fake.certificate_sha256 = sheaf_dual_certificate_sha256(fake);
        check(!verify_dual_certificate(consistent, fake),
              "dual cert: non-cocycle y on consistent 2-cell rejected (d1(y) != 0)");
    }

    // CW_34_07: patch gate refuses cycle twist with honest minimality label.
    WorkspaceSheaf base = make_triangle(false);
    WorkspaceSheafPatch twist_patch;
    twist_patch.upsert_links.push_back(twist_link("include/c.hpp", "include/a.hpp", "ca"));
    const WorkspacePatchVerdict verdict = base.gate(twist_patch);
    check(!verdict.accepted && verdict.reason.rfind("REFUSE:sheaf-h1", 0) == 0 &&
              verdict.reason.find("(LOCALLY_SHORTENED)") != std::string::npos &&
              verdict.report.euler_verified && !verdict.broken_cycles.empty(),
          "CW_34_07: cycle-twist patch refused with LOCALLY_SHORTENED and euler_verified");
}

// ---------------------------------------------------------------------------
// 22. Wave 4 M1: dual cert witness_cycle/is_proven_minimum,
//     update_seam_incremental() parity + reuse, and advisory sheaf_admm_consensus.
// ---------------------------------------------------------------------------
void test_workspace_seam_incremental_and_admm() {
    using cyber::kg::SheafAdmmConfig;
    using cyber::kg::SheafAdmmReport;
    using cyber::kg::SheafDualCertificate;
    using cyber::kg::sheaf_admm_consensus;
    using cyber::kg::verify_dual_certificate;

    // Dual certificate carries populated witness_cycle and honest is_proven_minimum flag.
    {
        const WorkspaceSheaf twisted = make_triangle(true);
        const auto certs = twisted.dual_certificates();
        check(!certs.empty(), "M1 dual cert: non-empty on twisted triangle");
        if (!certs.empty()) {
            const SheafDualCertificate& c = certs.front();
            check(!c.witness_cycle.empty(), "M1 dual cert: witness_cycle populated");
            check(!c.is_proven_minimum && c.minimality_label == "LOCALLY_SHORTENED",
                  "M1 dual cert: is_proven_minimum matches LOCALLY_SHORTENED");
            SheafDualCertificate mismatch = c;
            mismatch.is_proven_minimum = true;
            check(!verify_dual_certificate(twisted, mismatch),
                  "M1 dual cert: mismatched is_proven_minimum fails closed");
        }
    }

    // Two disjoint components: mutating component A reuses component B and matches full report.
    {
        WorkspaceSheaf ws(kWsDim);
        ws.set_node(facts_of("compA/a.hpp", "A", 1));
        ws.set_node(facts_of("compA/b.hpp", "A", 2));
        ws.set_node(facts_of("compA/c.hpp", "A", 3));
        ws.set_link(id_link("compA/a.hpp", "compA/b.hpp", "A_ab"));
        ws.set_link(id_link("compA/b.hpp", "compA/c.hpp", "A_bc"));
        ws.set_link(id_link("compA/c.hpp", "compA/a.hpp", "A_ca"));

        ws.set_node(facts_of("compB/x.hpp", "B", 10));
        ws.set_node(facts_of("compB/y.hpp", "B", 20));
        ws.set_link(id_link("compB/x.hpp", "compB/y.hpp", "B_xy"));

        const WorkspaceSheafReport seed = ws.report();
        check(seed.exact && seed.components == 2, "M1 incremental: baseline has 2 components");

        WorkspaceSheafPatch p;
        p.upsert_links.push_back(twist_link("compA/c.hpp", "compA/a.hpp", "A_ca"));
        const WorkspaceSheafReport inc = ws.update_seam_incremental(p);
        const WorkspaceSheafReport full = ws.full_report();
        check(same_solve(inc, full), "M1 incremental: update_seam_incremental matches full_report");
        check(inc.dim_h1 == 1, "M1 incremental: detects injected H^1 == 1 in component A");
        check(inc.components_reused == 1 && inc.components_recomputed == 1,
              "M1 incremental: reused 1 untouched component and recomputed 1 touched component");
    }

    // Advisory Sheaf-ADMM consensus: converges on consistent sheaf, NEVER overrides H^1 > 0.
    {
        const WorkspaceSheaf consistent = make_triangle(false);
        const std::vector<double> init_c{
            1.0, 2.0, 3.0, 4.0,
            5.0, 6.0, 7.0, 8.0,
            9.0, 10.0, 11.0, 12.0,
        };
        SheafAdmmConfig cfg;
        cfg.rho = 1.0;
        cfg.max_iters = 400;
        cfg.abs_tol = 1e-7;
        cfg.rel_tol = 1e-5;
        const SheafAdmmReport rc = sheaf_admm_consensus(consistent, init_c, cfg);
        check(rc.advisory_only, "M1 ADMM: consistent report marked advisory_only");
        check(rc.exact_h1_zero && !rc.override_blocked,
              "M1 ADMM: consistent sheaf has exact_h1_zero && !override_blocked");
        check(rc.converged && rc.status == "ADVISORY_CONVERGED",
              "M1 ADMM: converged on consistent triangle, got " + rc.status);
        // Each facet coordinate should converge to the mean across the 3 nodes: (1+5+9)/3 = 5.
        for (std::size_t f = 0; f < 4; ++f) {
            const double expected = (init_c[f] + init_c[f + 4] + init_c[f + 8]) / 3.0;
            check(std::fabs(rc.consensus_x[f] - expected) < 1e-3 &&
                      std::fabs(rc.consensus_x[f + 4] - expected) < 1e-3 &&
                      std::fabs(rc.consensus_x[f + 8] - expected) < 1e-3,
                  "M1 ADMM: facet " + std::to_string(f) + " converged to exact mean");
        }

        const WorkspaceSheaf twisted = make_triangle(true);
        const SheafAdmmReport rt = sheaf_admm_consensus(twisted, init_c, cfg);
        check(rt.advisory_only, "M1 ADMM: twisted report marked advisory_only");
        check(!rt.exact_h1_zero && rt.exact_dim_h1 == 1,
              "M1 ADMM: twisted sheaf preserves exact_dim_h1 == 1");
        check(rt.override_blocked && rt.status == "BLOCKED_BY_EXACT_H1",
              "M1 ADMM: cannot override exact H^1 > 0 obstruction, got " + rt.status);

        // Size mismatch fails closed with typed NODATA.
        const std::vector<double> bad_len{1.0, 2.0};
        const SheafAdmmReport rb = sheaf_admm_consensus(consistent, bad_len, cfg);
        check(rb.override_blocked && rb.status.rfind("NODATA:", 0) == 0,
              "M1 ADMM: mismatched initial_x fails closed with NODATA");
    }
}

} // namespace

int main(int argc, char** argv) {
    std::string case_name;
    std::string fixture;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case" && i + 1 < argc) {
            case_name = argv[++i];
        } else if (arg == "--fixture" && i + 1 < argc) {
            fixture = argv[++i];
        }
    }
    if (!case_name.empty()) {
        if (fixture.empty()) {
            fixture = test_support::harness_root() +
                      "/tests/fixtures/sheaf_h1_contradiction.json";
        }
        if (case_name == "detect_h1_with_gap_witness") {
            if (!run_case_detect_h1(fixture)) {
                std::fprintf(stderr,
                             "RED:sheaf:h1-contradiction-missed-or-symlink-empty-mag: %s\n",
                             fixture.c_str());
                return 1;
            }
            std::printf("PASS detect_h1_with_gap_witness (%s)\n", fixture.c_str());
            return 0;
        }
        std::fprintf(stderr,
                     "RED:sheaf:h1-contradiction-missed-or-symlink-empty-mag: unknown case %s\n",
                     case_name.c_str());
        return 2;
    }

    test_memory_bound();
    test_consistent_graph();
    test_planted_contradiction();
    test_honest_clamping();
    test_worker_determinism();
    test_workspace_consistent();
    test_workspace_injected_contradiction();
    test_workspace_gate();
    test_workspace_incremental_equals_batch();
    test_workspace_bounded();
    test_workspace_real_snapshot();
    test_interface_signature_mismatch();
    test_interface_contract_mismatch();
    test_interface_incremental_revert();
    test_interface_negative_control();
    test_interface_real_snapshot();
    test_interface_alias_resolution();
    test_interface_alias_genuine_mismatch();
    test_interface_alias_unresolved();
    test_workspace_euler_and_dual_certificates();
    test_workspace_seam_incremental_and_admm();

    if (g_failed != 0) {
        std::fprintf(stderr, "test_cellular_sheaf: %d/%d checks failed\n", g_failed, g_checks);
        return 1;
    }
    std::printf("test_cellular_sheaf: %d checks passed\n", g_checks);
    return 0;
}
