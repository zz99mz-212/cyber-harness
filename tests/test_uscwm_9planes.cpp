// tests/test_uscwm_9planes.cpp
//
// Plan 31 §4 / Appendix J / CW_31_19 · Lane P31-USCWM9.
//
// One unified differential test over the shipped `src/uscwm/` modules, each
// plane exercised through its real public API with a small deterministic
// fixture and a concrete hand-derived invariant:
//
//   P1  flat_uast (byte-classifier AVX2 == scalar, scoped cognitive complexity)
//       uscwm_store (CYBUSC01 round-trip + 1-byte mmap tamper fails closed)
//       cas_v3 (strict keyset admission), saturation_pool (ordered commit),
//       diff_closure (hybrid reverse closure, AVX2 == scalar)
//   P2  cfg_dfg (CFG reference edges, reaching-defs reference edges, bitset
//       AVX2 == scalar), build_topology (Tarjan SCC, HLFET order)
//   P3  change_coupling (exact binomial tail vs brute force + Berry-Esseen,
//       coupling ratio arithmetic, giant-merge cap)
//   P4  clone_engine (SA-IS/Kasai vs naive LCP, MinHash accuracy, the full
//       Type 1 / 2 / 3 pair matrix, non-clone rejection)
//   P5  community_drift (Louvain vs exhaustive optimum, modularity_q vs an
//       independent judge, exact temporal drift vs a naive diff),
//       cache_locality (false-sharing detector on real C++ layouts)
//   P6  cache_locality (stride-conflict classifier ST-1 / WS-1 aliasing)
//   P7  fusion_hub (CONTRADICT matrix preserved, O(1) dedup hits, Q16 parity)
//   P8  cellular_sheaf (H1 gap receipt) or NODATA:sheaf-not-in-this-binary
//   P9  online_hnsw_q8 (int8 dot AVX2 == scalar, recall@10 vs brute force,
//       link repair vs tombstone connectivity)
//
// Every AVX2 path is judged by a scalar/reference oracle. A missing module or
// API is a typed NODATA, never a PASS. `--break` deliberately corrupts one
// expected invariant so the run must FAIL: that is the non-vacuity check of
// the harness itself (a test that cannot fail proves nothing).
//
// Private build (never touches the shared build/ objects):
//   scripts/verify/mem_capped.sh g++ -std=c++23 -O3 -mavx2 -mfma
//     -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror -fPIC -Iinclude
//     tests/test_uscwm_9planes.cpp -Lbuild
//     -lcyber_harness -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz
//     -o /tmp/opencode/p31uscwm9_test
//
// Registration hooks (owned by the parent lane; this lane may not edit them):
//   Makefile:      add $(BUILD_DIR)/test_uscwm_9planes to TEST_BINS.
//   CMakeLists.txt: add test_uscwm_9planes to the test list.
//   Plan 31 CW_31_19 canary:
//     ./build/test_uscwm_9planes --case mmap_1byte_tamper_fail_closed

#include "cyber/uscwm_store.hpp"

// The shipped headers each declare a *different* cyber::uscwm::ByteClassCounts
// (flat_uast's 8-delimiter AST scan vs uscwm_store's header/byte classifier).
// No library TU includes both, but this unified test must. The second one is
// renamed locally; return types are not part of the Itanium mangling, so the
// renamed declarations still bind to the shipped symbols.
#define ByteClassCounts FlatUastByteClassCounts
#include "cyber/flat_uast.hpp"
#undef ByteClassCounts

#include "cyber/clone_engine.hpp"
#include "cyber/community_drift.hpp"

// -DCYBER_TEST_FORCE_NO_SHEAF lets a private build exercise the typed-absence
// branch even on a binary that does ship the sheaf.
#if !defined(CYBER_TEST_FORCE_NO_SHEAF) && __has_include("cyber/cellular_sheaf.hpp")
#include "cyber/cellular_sheaf.hpp"

#include "scratch_root.hpp"
#define CYBER_TEST_HAS_SHEAF 1
#else
#define CYBER_TEST_HAS_SHEAF 0
#endif

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <iterator>
#include <limits>
#include <map>
#include <numeric>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

test_support::ScratchRoot g_scratch;

using namespace cyber::uscwm;

using FlatByteCounts = cyber::uscwm::FlatUastByteClassCounts;
using StoreByteCounts = cyber::uscwm::ByteClassCounts;

int  g_passed = 0;
int  g_failed = 0;
int  g_nodata = 0;
bool g_break = false;

void check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::printf("[FAIL] %s\n", message.c_str());
    }
}

void nodata(const char* plane, const std::string& reason) {
    ++g_nodata;
    std::printf("[%s] NODATA:%s\n", plane, reason.c_str());
}

// --break corrupts exactly one expected invariant per plane so the check must
// fail. It is never applied to the actual measurement.
template <class T>
T corrupted(T expected) {
    if (!g_break) return expected;
    std::printf("[BREAK] deliberately corrupting one expected invariant\n");
    if constexpr (std::is_same_v<T, bool>) {
        return !expected;
    } else if constexpr (std::is_integral_v<T>) {
        return static_cast<T>(expected + T{1});
    } else if constexpr (std::is_floating_point_v<T>) {
        return static_cast<T>(expected + 1.0);
    } else {
        return expected;
    }
}

bool close(double a, double b, double tol = 1e-12) {
    return std::fabs(a - b) <= tol * std::max(1.0, std::max(std::fabs(a), std::fabs(b)));
}

/* ========================================================================== */
/* P1 · flat_uast byte classifier (AVX2 vs scalar) + scoped complexity        */
/* ========================================================================== */

FlatByteCounts reference_flat_byte_classes(const std::uint8_t* data, std::size_t len) {
    FlatByteCounts c{};
    for (std::size_t i = 0; i < len; ++i) {
        switch (data[i]) {
            case '{': ++c.open_brace; break;
            case '}': ++c.close_brace; break;
            case '(': ++c.open_paren; break;
            case ')': ++c.close_paren; break;
            case '[': ++c.open_bracket; break;
            case ']': ++c.close_bracket; break;
            case ';': ++c.semicolon; break;
            case ',': ++c.comma; break;
            default: break;
        }
    }
    return c;
}

StoreByteCounts reference_store_byte_classes(const std::uint8_t* data, std::size_t len) {
    StoreByteCounts c{};
    for (std::size_t i = 0; i < len; ++i) {
        switch (data[i]) {
            case '{': ++c.lbrace; break;
            case '}': ++c.rbrace; break;
            case '(': ++c.lparen; break;
            case ')': ++c.rparen; break;
            case ';': ++c.semi; break;
            case '\n': ++c.newline; break;
            case '=': ++c.eq; break;
            case '#': ++c.hash; break;
            default: break;
        }
    }
    return c;
}

std::vector<std::uint8_t> deterministic_bytes(std::size_t n) {
    std::vector<std::uint8_t> data(n);
    // Deterministic non-delimiter filler.
    for (std::size_t i = 0; i < n; ++i) {
        data[i] = static_cast<std::uint8_t>('a' + ((i * 37u + 11u) % 26u));
    }
    // Plant every delimiter class the two classifiers know about.
    const std::string planted = "{}()[];,\n#=";
    for (std::size_t i = 0; i < planted.size() && i * 5 < n; ++i) {
        data[i * 5] = static_cast<std::uint8_t>(planted[i]);
    }
    return data;
}

void check_p1_byte_classifier() {
    std::printf("[P1] byte-classifier AVX2 vs scalar + scoped cognitive complexity\n");
    check(avx2_available(), "P1 AVX2 is attested at runtime (otherwise parity is vacuous)");

    const std::vector<std::uint8_t> data = deterministic_bytes(131);  // 4 full AVX2 chunks + tail
    const FlatByteCounts flat_scalar = structural_scan_scalar(data.data(), data.size());
    const FlatByteCounts flat_avx2   = structural_scan_avx2(data.data(), data.size());
    const FlatByteCounts flat_disp   = structural_scan(data.data(), data.size());
    const FlatByteCounts flat_ref    = reference_flat_byte_classes(data.data(), data.size());
    check(flat_scalar == flat_ref, "P1 flat_uast scalar classifier == independent reference");
    check(flat_avx2 == flat_scalar, "P1 flat_uast AVX2 classifier == scalar oracle");
    check(flat_disp == flat_scalar, "P1 flat_uast runtime dispatch == scalar oracle");
    const std::uint64_t flat_total =
        flat_scalar.open_brace + flat_scalar.close_brace + flat_scalar.open_paren +
        flat_scalar.close_paren + flat_scalar.open_bracket + flat_scalar.close_bracket +
        flat_scalar.semicolon + flat_scalar.comma;
    check(flat_total == 8, "P1 the 8 planted flat_uast delimiters are counted");

    // Short buffer: the AVX2 kernel must defer to the scalar tail.
    const std::vector<std::uint8_t> short_buf{
        static_cast<std::uint8_t>('a'), static_cast<std::uint8_t>('{'),
        static_cast<std::uint8_t>('('), static_cast<std::uint8_t>(';'),
        static_cast<std::uint8_t>('}')};
    check(structural_scan_avx2(short_buf.data(), short_buf.size()) ==
              structural_scan_scalar(short_buf.data(), short_buf.size()),
          "P1 flat_uast AVX2 == scalar below one 32B chunk");

    // uscwm_store's header/byte classifier: use_avx2 == true vs false.
    const StoreByteCounts store_avx2   = scan_structural_bytes(data.data(), data.size(), true);
    const StoreByteCounts store_scalar = scan_structural_bytes(data.data(), data.size(), false);
    const StoreByteCounts store_ref    = reference_store_byte_classes(data.data(), data.size());
    check(store_scalar == store_ref, "P1 uscwm_store scalar classifier == independent reference");
    check(store_avx2 == store_scalar, "P1 uscwm_store AVX2 classifier == scalar oracle");
    check(scan_structural_bytes(nullptr, 0, true) == StoreByteCounts{},
          "P1 the empty input is a typed zero, not a fabricated class");
}

void check_p1_scoped_complexity() {
    FlatUast ast;
    ast.push_node(UastKind::Root, 0, 0, 100, 1);
    ast.push_node(UastKind::Func, 0, 1, 99, 2);
    ast.push_node(UastKind::If, 1, 10, 50, 3);
    ast.push_node(UastKind::Block, 2, 11, 49, 4);
    ast.push_node(UastKind::Loop, 3, 20, 40, 5);
    ast.push_node(UastKind::Block, 4, 21, 39, 6);
    ast.push_node(UastKind::If, 5, 25, 30, 7);
    ast.push_node(UastKind::LogicalOp, 6, 26, 29, 8);
    ast.push_node(UastKind::Return, 1, 60, 70, 9);
    check(ast.validate(), "P1 the hand-built FlatUast is well formed");

    const ComplexityMetrics m = compute_scoped_complexity(ast);
    // 4 condition nodes + the base path; nesting is span-derived:
    // If@1 -> +2, Loop@3 -> +4, If@5 -> +6, LogicalOp -> +1.
    check(m.mccabe_cc == corrupted(std::uint32_t{5}),
          "P1 scoped McCabe == 5 (base 1 + if + loop + if + &&)");
    check(m.cognitive_cc == 13, "P1 depth-weighted cognitive complexity == 13");
    check(m.max_nesting == 6, "P1 max nesting comes from the span stack (6)");
    check(m.return_count == 1, "P1 return count == 1");

    derive_depths(ast);
    const std::vector<std::uint8_t> want_depth{0, 0, 1, 2, 3, 4, 5, 6, 1};
    check(ast.depth == want_depth,
          "P1 derive_depths strictly pops on scope exit (Return depth 1, not 6)");

    // The depth column is advisory: poisoning it must not move a metric.
    ast.depth[6] = 0;
    ast.depth[7] = 0;
    const ComplexityMetrics poisoned = compute_scoped_complexity(ast);
    check(poisoned.mccabe_cc == m.mccabe_cc && poisoned.cognitive_cc == m.cognitive_cc &&
              poisoned.max_nesting == m.max_nesting && poisoned.return_count == m.return_count,
          "P1 scoped complexity never trusts the monotonic depth column");
}

/* ========================================================================== */
/* P1 · uswcwm_store round-trip + 1-byte tamper (CW_31_19)                     */
/* ========================================================================== */

std::filesystem::path scratch_path(const char* name) {
    const std::filesystem::path dir = g_scratch / "p31uscwm9_store";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    const std::filesystem::path p = dir / name;
    std::filesystem::remove(p, ec);
    return p;
}

bool build_small_generation(const std::filesystem::path& path, std::string* err) {
    UscwmStoreBuilder builder(2);
    builder.intern("src/a.cpp");
    builder.intern("symbol");

    UscwmNodeInput n0;
    n0.kind = 1;
    n0.lang = 2;
    n0.plane = 1;
    n0.file_id = 0;
    n0.metrics.cyclomatic_cc = 4;
    n0.metrics.cognitive_cc = 5;
    n0.metrics.max_nesting = 2;
    n0.metrics.loc = 9;
    n0.hashes.wl_hash64 = 0x1122334455667788ULL;
    n0.coord24d[0] = 7;
    n0.coord24d[23] = -3;
    n0.risk_q16 = 1234;
    builder.add_node(n0);

    UscwmNodeInput n1;
    n1.kind = 2;
    n1.lang = 1;
    n1.plane = 9;
    n1.file_id = 1;
    n1.metrics.cyclomatic_cc = 1;
    n1.contract_cov_q16 = 4321;
    builder.add_node(n1);

    UscwmEdge edge;
    edge.dst_node = 1;
    edge.rel_kind = 7;
    edge.family = 3;
    edge.conf_q16 = 60000;
    edge.provenance_id = 42;
    if (!builder.add_edge(0, edge)) return false;

    builder.set_epoch(7);
    std::string hex;
    for (int i = 0; i < 32; ++i) hex += "ab";
    if (!builder.set_generation_root_sha256_hex(hex, err)) return false;
    return builder.write(path, err);
}

void check_p1_store_roundtrip() {
    const std::filesystem::path path = scratch_path("gen_7.uscwm");
    std::string err;
    if (!build_small_generation(path, &err)) {
        nodata("P1", "store-write-failed:" + (err.empty() ? std::string("unknown") : err));
        return;
    }

    UscwmMmapStore store;
    const bool opened = store.open(path, &err);
    check(opened, "P1 CYBUSC01 generation opens: " + err);
    if (!opened) return;

    const UscwmHeader& h = store.header();
    check(std::memcmp(h.magic, kUscwmMagic.data(), kUscwmMagic.size()) == 0,
          "P1 header magic is CYBUSC01");
    check(h.epoch == 7, "P1 header epoch is 7");
    check(h.node_count == 2, "P1 header node_count is 2");
    check(h.fwd_edge_count == 1 && h.rev_edge_count == 1,
          "P1 header carries both forward and reverse edge counts");
    check(h.generation_root_sha256[0] == 0xab && h.generation_root_sha256[31] == 0xab,
          "P1 generation root is the sealed 32-byte digest");
    check(h.string_pool_offset % kUscwmSectionAlign == 0 &&
              h.soa_nodes_offset % kUscwmSectionAlign == 0 &&
              h.fwd_csr_offset % kUscwmSectionAlign == 0 &&
              h.rev_csr_offset % kUscwmSectionAlign == 0,
          "P1 every section is 64B aligned");

    check(store.strings().count == 2 && store.strings().get(0) == "src/a.cpp" &&
              store.strings().get(1) == "symbol",
          "P1 intern table round-trips both strings");

    const UscwmNodeSoAView& nodes = store.nodes();
    check(nodes.count == 2, "P1 SoA view exposes both nodes");
    check(nodes.kind[0] == 1 && nodes.kind[1] == 2, "P1 SoA kind column round-trips");
    check(nodes.metrics[0].cyclomatic_cc == 4 && nodes.metrics[0].cognitive_cc == 5 &&
              nodes.metrics[0].max_nesting == 2 && nodes.metrics[0].loc == 9,
          "P1 SoA metrics column round-trips");
    check(nodes.coord24d[0][0] == 7 && nodes.coord24d[0][23] == -3,
          "P1 SoA 24-D coordinate column round-trips");
    check(nodes.risk_q16[0] == 1234 && nodes.contract_cov_q16[1] == 4321,
          "P1 SoA Q16 risk/contract columns round-trip");

    const UscwmPcsrView& fwd = store.forward();
    check(fwd.node_count == 2 && fwd.edge_count == 1, "P1 forward PCSR shape");
    check(fwd.row_begin(0) == 0 && fwd.row_end(0) == 1 && fwd.row_begin(1) == 1,
          "P1 forward PCSR row pointers");
    check(fwd.edges[0].dst_node == 1 && fwd.edges[0].rel_kind == 7 &&
              fwd.edges[0].family == 3 && fwd.edges[0].conf_q16 == 60000 &&
              fwd.edges[0].provenance_id == 42,
          "P1 forward edge payload round-trips");

    const UscwmPcsrView& rev = store.reverse();
    check(rev.row_begin(1) == 0 && rev.row_end(1) == 1 && rev.edges[0].dst_node == 0,
          "P1 reverse PCSR gives O(deg) predecessor traversal");

    store.close();
    check(!store.is_open(), "P1 close releases the mapping");
}

void check_p1_tamper_fail_closed() {
    const std::filesystem::path path = scratch_path("gen_tamper_source.uscwm");
    std::string err;
    if (!build_small_generation(path, &err)) {
        nodata("P1", "store-write-failed:" + (err.empty() ? std::string("unknown") : err));
        return;
    }

    std::vector<char> bytes;
    {
        std::ifstream in(path, std::ios::binary);
        bytes.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    check(bytes.size() >= kUscwmHeaderBytes, "P1 source generation has a full header");
    if (bytes.size() < kUscwmHeaderBytes) return;

    // One byte inside the epoch field: the CRC32C covers every header byte, so
    // this must be refused, not silently accepted (CW_31_19).
    bytes[16] = static_cast<char>(bytes[16] ^ 0x01);
    const std::filesystem::path tampered = scratch_path("gen_tamper_1byte.uscwm");
    {
        std::ofstream out(tampered, std::ios::binary | std::ios::trunc);
        out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    }

    UscwmMmapStore store;
    const bool opened = store.open(tampered, &err);
    check(!opened, "P1 a single tampered header byte fails closed");
    check(err == "USCWM_HEADER_CRC_MISMATCH",
          "P1 the refusal is the typed CRC reason, got '" + err + "'");
    check(!store.is_open(), "P1 the store stays closed after a tampered open");
}

/* ========================================================================== */
/* P1 · CAS-v3 keyset admission + Saturation-v5 ordered commit                */
/* ========================================================================== */

void check_p1_cas_saturation() {
    const std::string sha_a(64, '1');
    const std::string sha_b(64, '2');
    const std::string sha_c(64, '3');
    const std::string pipeline(64, 'f');

    GenerationAccumulatorV3 acc;
    std::string err;
    check(acc.admit_object("src/a.cpp", sha_a, pipeline, &err),
          "P1 CAS-v3 admits the first object");
    check(acc.count() == 1 && acc.previous_path() == "src/a.cpp",
          "P1 CAS-v3 tracks the O(1) count and previous path");
    check(!acc.admit_object("src/a.cpp", sha_a, pipeline, &err) &&
              err == "CAS_V3_OUT_OF_ORDER_OR_DUPLICATE_PATH",
          "P1 CAS-v3 refuses a duplicate path with a typed reason");
    check(!acc.admit_object("a/earlier.cpp", sha_a, pipeline, &err) &&
              err == "CAS_V3_OUT_OF_ORDER_OR_DUPLICATE_PATH",
          "P1 CAS-v3 refuses a reordered (smaller) path");
    check(acc.admit_object("src/b.cpp", sha_b, pipeline, &err),
          "P1 CAS-v3 admits the next sorted object");
    const std::string root = acc.finalize_root_sha256();
    check(root.size() == 64, "P1 CAS-v3 generation root is a 64-char SHA-256");

    GenerationAccumulatorV3 twin;
    check(twin.admit_object("src/a.cpp", sha_a, pipeline, &err) &&
              twin.admit_object("src/b.cpp", sha_b, pipeline, &err),
          "P1 CAS-v3 twin admits the same sequence");
    check(twin.finalize_root_sha256() == root,
          "P1 CAS-v3 generation root is order-deterministic");

    GenerationAccumulatorV3 ordered;
    SaturationOrderedCommitter committer(4);
    check(committer.submit_and_flush(PendingCommit{1, "src/b.cpp", sha_b, 10}, ordered,
                                     pipeline, &err) == 0,
          "P1 Saturation-v5 buffers an out-of-order completion");
    check(committer.pending_count() == 1 && committer.next_expected_ordinal() == 0,
          "P1 Saturation-v5 still waits for ordinal 0");
    check(committer.submit_and_flush(PendingCommit{0, "src/a.cpp", sha_a, 10}, ordered,
                                     pipeline, &err) == 2,
          "P1 Saturation-v5 flushes the consecutive prefix in order");
    check(ordered.count() == 2 && ordered.previous_path() == "src/b.cpp",
          "P1 the ordered committer feeds CAS-v3 a sorted keyset");
    check(committer.submit_and_flush(PendingCommit{2, "src/c.cpp", sha_c, 10}, ordered,
                                     pipeline, &err) == 1,
          "P1 Saturation-v5 commits the next consecutive ordinal");
    check(committer.submit_and_flush(PendingCommit{4, "src/e.cpp", sha_c, 10}, ordered,
                                     pipeline, &err) == 0,
          "P1 Saturation-v5 holds ordinal 4 until 3 arrives");
    check(committer.submit_and_flush(PendingCommit{4, "src/e.cpp", sha_c, 10}, ordered,
                                     pipeline, &err) == 0 &&
              err == "SATURATION_DUPLICATE_ORDINAL",
          "P1 Saturation-v5 refuses a duplicate pending ordinal");
    check(committer.submit_and_flush(PendingCommit{2, "src/c.cpp", sha_c, 10}, ordered,
                                     pipeline, &err) == 0 &&
              err == "SATURATION_STALE_ORDINAL",
          "P1 Saturation-v5 refuses a stale ordinal");
    check(committer.submit_and_flush(PendingCommit{3, "src/d.cpp", sha_c, 10}, ordered,
                                     pipeline, &err) == 2,
          "P1 Saturation-v5 flushes 3 and the buffered 4 together");
    check(ordered.count() == 5 && ordered.previous_path() == "src/e.cpp",
          "P1 the CAS-v3 chain advanced through the flushed window");

    GenerationAccumulatorV3 window_acc;
    SaturationOrderedCommitter tiny(1);
    check(tiny.submit_and_flush(PendingCommit{5, "src/x.cpp", sha_a, 1}, window_acc,
                                pipeline, &err) == 0,
          "P1 Saturation-v5 accepts one item into a 1-slot window");
    check(tiny.submit_and_flush(PendingCommit{6, "src/y.cpp", sha_b, 1}, window_acc,
                                pipeline, &err) == 0 &&
              err == "SATURATION_WINDOW_FULL",
          "P1 Saturation-v5 enforces the bounded window");
}

/* ========================================================================== */
/* P1 · Differential-v4 hybrid reverse closure (AVX2 vs scalar)              */
/* ========================================================================== */

std::vector<std::uint32_t> reference_reverse_closure(
    std::uint32_t num_nodes, const std::vector<std::uint32_t>& row_ptr,
    const std::vector<UscwmEdge>& edges, const std::vector<std::uint32_t>& seeds) {
    std::vector<bool> seen(num_nodes, false);
    std::vector<std::uint32_t> frontier;
    for (std::uint32_t s : seeds) {
        if (s < num_nodes && !seen[s]) {
            seen[s] = true;
            frontier.push_back(s);
        }
    }
    while (!frontier.empty()) {
        std::vector<std::uint32_t> next;
        for (std::uint32_t u : frontier) {
            for (std::uint32_t e = row_ptr[u]; e < row_ptr[u + 1]; ++e) {
                const std::uint32_t p = edges[e].dst_node;
                if (p < num_nodes && !seen[p]) {
                    seen[p] = true;
                    next.push_back(p);
                }
            }
        }
        frontier = std::move(next);
    }
    std::vector<std::uint32_t> out;
    for (std::uint32_t i = 0; i < num_nodes; ++i) {
        if (seen[i]) out.push_back(i);
    }
    return out;
}

void check_p1_diff_closure() {
    // Reverse CSR over forward edges 3->1, 4->1, 4->2, 5->3.
    const std::uint32_t num_nodes = 8;
    const std::vector<std::uint32_t> row_ptr{0, 0, 2, 3, 4, 4, 4, 4, 4};
    std::vector<UscwmEdge> edges(4);
    edges[0].dst_node = 3;  // predecessor of 1
    edges[1].dst_node = 4;  // predecessor of 1
    edges[2].dst_node = 4;  // predecessor of 2
    edges[3].dst_node = 5;  // predecessor of 3

    const std::vector<std::uint32_t> seeds{4, 1};
    const std::vector<std::uint32_t> want =
        reference_reverse_closure(num_nodes, row_ptr, edges, seeds);
    check(want == std::vector<std::uint32_t>({1, 3, 4, 5}),
          "P1 the reference closure is {1,3,4,5}");
    const ClosureResult avx2 =
        compute_reverse_closure_hybrid(num_nodes, row_ptr.data(), edges.data(), seeds, true);
    const ClosureResult scalar =
        compute_reverse_closure_hybrid(num_nodes, row_ptr.data(), edges.data(), seeds, false);
    check(avx2.impacted_nodes == want, "P1 hybrid closure (AVX2) == reference");
    check(scalar.impacted_nodes == want, "P1 hybrid closure (scalar) == reference");
    check(avx2.impacted_nodes == scalar.impacted_nodes,
          "P1 dense-bitset AVX2 == scalar parity");
    check(avx2.used_dense_avx2, "P1 N=8 makes the frontier exceed N/64, so the dense sweep ran");
    check(!scalar.used_dense_avx2, "P1 the scalar parity path never claims the AVX2 kernel");
    check(avx2.bfs_depth > 1, "P1 the closure is a multi-level BFS, not one hop");

    // Large sparse graph: the frontier never exceeds N/64, so no dense sweep.
    const std::uint32_t wide = 256;
    std::vector<std::uint32_t> wide_row_ptr(wide + 1, 0);
    wide_row_ptr[151] = 1;
    wide_row_ptr[201] = 2;
    std::vector<UscwmEdge> wide_edges(2);
    wide_edges[0].dst_node = 149;  // predecessor of 150
    wide_edges[1].dst_node = 199;  // predecessor of 200
    const ClosureResult sparse = compute_reverse_closure_hybrid(
        wide, wide_row_ptr.data(), wide_edges.data(), {200, 150}, true);
    check(sparse.impacted_nodes == std::vector<std::uint32_t>({149, 150, 199, 200}),
          "P1 sparse-mode closure follows both predecessor chains");
    check(!sparse.used_dense_avx2, "P1 a narrow frontier stays on the sparse sorted-ordinal merge");

    const ClosureResult empty =
        compute_reverse_closure_hybrid(num_nodes, row_ptr.data(), edges.data(), {}, true);
    check(empty.impacted_nodes.empty() && empty.bfs_depth == 0,
          "P1 no seeds is a typed empty closure");
}

void run_p1() {
    check_p1_byte_classifier();
    check_p1_scoped_complexity();
    check_p1_store_roundtrip();
    check_p1_tamper_fail_closed();
    check_p1_cas_saturation();
    check_p1_diff_closure();
}

void run_store_tamper_case() {
    std::printf("[CW_31_19] mmap_1byte_tamper_fail_closed\n");
    check_p1_store_roundtrip();
    check_p1_tamper_fail_closed();
}

/* ========================================================================== */
/* P2 · CFG / DFG reference edges + Tarjan SCC + HLFET order                  */
/* ========================================================================== */

void check_p2_cfg_dfg() {
    std::vector<Stmt> program;
    Stmt assign_x;
    assign_x.kind = StmtKind::Assign;
    assign_x.defs = 1u << 0;
    program.push_back(assign_x);

    Stmt if_stmt;
    if_stmt.kind = StmtKind::If;
    if_stmt.uses = 1u << 0;
    Stmt then_assign;
    then_assign.kind = StmtKind::Assign;
    then_assign.defs = 1u << 1;
    then_assign.uses = 1u << 0;
    if_stmt.body.push_back(then_assign);
    Stmt else_call;
    else_call.kind = StmtKind::Call;
    else_call.uses = 1u << 0;
    if_stmt.else_body.push_back(else_call);
    program.push_back(if_stmt);

    Stmt loop;
    loop.kind = StmtKind::Loop;
    Stmt loop_body;
    loop_body.kind = StmtKind::Assign;
    loop_body.defs = 1u << 0;
    loop.body.push_back(loop_body);
    program.push_back(loop);

    Stmt ret;
    ret.kind = StmtKind::Return;
    ret.uses = 1u << 1;
    program.push_back(ret);

    const Cfg cfg = build_cfg(program);
    check(cfg.ok(), "P2 the CFG builder reports no NODATA");
    check(cfg.entry == 0 && cfg.exit == 6, "P2 entry/exit block ids");
    check(cfg.blocks.size() == 7, "P2 the CFG has 7 basic blocks");
    check(cfg.stmts.size() == 7, "P2 every statement is flattened exactly once");

    const std::vector<CfgEdge> want_edges{
        {0, 1, FlowEdgeKind::BranchTrue},  {0, 2, FlowEdgeKind::BranchFalse},
        {1, 3, FlowEdgeKind::Fallthrough}, {2, 3, FlowEdgeKind::Fallthrough},
        {3, 4, FlowEdgeKind::BranchTrue},  {3, 5, FlowEdgeKind::BranchFalse},
        {4, 3, FlowEdgeKind::Fallthrough}, {5, 6, FlowEdgeKind::Return}};
    check(cfg.edges == want_edges, "P2 CFG reference edge list matches exactly");
    check(cfg.blocks[0].succ == std::vector<std::uint32_t>({1, 2}),
          "P2 the entry block branches to then/else");
    check(cfg.blocks[4].succ == std::vector<std::uint32_t>({3}),
          "P2 the loop body carries the back edge to the header");

    const ReachingDefs dfg = compute_reaching_defs(cfg);
    check(dfg.ok(), "P2 reaching definitions converge");
    check(dfg.def_count == 3, "P2 three definitions (x@0, y@2, x@5)");
    const std::vector<DataFlowEdge> want_flows{
        {0, 1, 0},  // x@0 reaches the if condition
        {0, 2, 0},  // x@0 reaches y = x
        {0, 3, 0},  // x@0 reaches the else-branch call
        {2, 6, 1}   // y@2 reaches return y (variable 1)
    };
    std::string flow_dump;
    for (const DataFlowEdge& e : dfg.data_edges) {
        flow_dump += "(" + std::to_string(e.def_stmt) + "," + std::to_string(e.use_stmt) +
                     "," + std::to_string(e.var) + ")";
    }
    check(dfg.data_edges == want_flows,
          "P2 DFG reference edges match exactly; got " + flow_dump);
}

void check_p2_bitset_parity() {
    std::uint64_t state = 0x123456789abcdef0ULL;
    auto next = [&state]() {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        return state;
    };
    BitSet a(257);  // 5 words: one 256-bit AVX2 chunk + a scalar tail
    BitSet b(257);
    for (std::uint64_t& w : a.words) w = next();
    for (std::uint64_t& w : b.words) w = next();

    BitSet union_avx = a;
    BitSet union_sca = a;
    bitset_union_avx2(union_avx, b);
    bitset_union_scalar(union_sca, b);
    check(union_avx == union_sca, "P2 bitset union AVX2 == scalar oracle");

    BitSet diff_avx = a;
    BitSet diff_sca = a;
    bitset_diff_avx2(diff_avx, b);
    bitset_diff_scalar(diff_sca, b);
    check(diff_avx == diff_sca, "P2 bitset diff AVX2 == scalar oracle");
}

void check_p2_topology() {
    const std::uint32_t n = 5;
    const std::vector<std::vector<std::uint32_t>> adj{{1}, {2}, {0}, {2, 4}, {}};
    const SccResult scc = tarjan_scc(n, adj);
    check(scc.ok(), "P2 Tarjan reports no NODATA");
    check(scc.component_count == corrupted(std::uint32_t{3}),
          "P2 Tarjan finds 3 SCCs on a 3-cycle + two singletons");
    check(scc.component[0] == scc.component[1] && scc.component[1] == scc.component[2],
          "P2 the 3-cycle is one SCC");
    check(scc.component[3] != scc.component[0] && scc.component[4] != scc.component[3],
          "P2 the singletons are distinct SCCs");
    check(!tarjan_scc(3, {{0}}).ok(), "P2 a truncated adjacency is a typed NODATA");

    const std::vector<BuildNode> nodes{
        {0, 10.0, {}}, {1, 5.0, {0}}, {2, 20.0, {0}}, {3, 10.0, {1}}, {4, 10.0, {2}}};
    const BuildSchedule sched = schedule_hlfet_build_order(nodes);
    check(sched.ok(), "P2 HLFET reports no NODATA");
    check(sched.order == std::vector<std::uint32_t>({0, 2, 1, 3, 4}),
          "P2 HLFET order is critical path first, ties to the smallest id");
    const std::vector<double> want_blevel{40.0, 15.0, 30.0, 10.0, 10.0};
    bool blevel_ok = sched.blevel.size() == want_blevel.size();
    if (blevel_ok) {
        for (std::size_t i = 0; i < want_blevel.size(); ++i) {
            blevel_ok = blevel_ok && close(sched.blevel[i], want_blevel[i]);
        }
    }
    check(blevel_ok, "P2 HLFET bottom levels match the hand-computed critical paths");

    const BuildSchedule cyclic =
        schedule_hlfet_build_order({{0, 1.0, {1}}, {1, 1.0, {0}}});
    check(!cyclic.ok(), "P2 a dependency cycle is a typed NODATA, not an order");
}

void run_p2() {
    std::printf("[P2] CFG/DFG reference edges + bitset parity + Tarjan SCC + HLFET\n");
    check_p2_cfg_dfg();
    check_p2_bitset_parity();
    check_p2_topology();
}

/* ========================================================================== */
/* P3 · Binomial reference + change-coupling arithmetic                       */
/* ========================================================================== */

long double exact_binomial_upper(std::uint32_t k, std::uint32_t n, double p) {
    if (k == 0) return 1.0L;
    if (k > n) return 0.0L;
    const long double pp = p;
    const long double qq = 1.0L - pp;
    const long double log_n = std::lgamma(static_cast<long double>(n) + 1.0L);
    long double sum = 0.0L;
    for (std::uint32_t i = k; i <= n; ++i) {
        const long double log_comb = log_n - std::lgamma(static_cast<long double>(i) + 1.0L) -
                                    std::lgamma(static_cast<long double>(n - i) + 1.0L);
        sum += std::exp(log_comb + static_cast<long double>(i) * std::log(pp) +
                        static_cast<long double>(n - i) * std::log(qq));
    }
    return sum;
}

GitCommit commit_of(std::string id, std::vector<std::string> paths) {
    GitCommit commit;
    commit.commit = std::move(id);
    for (std::string& path : paths) {
        commit.files.push_back(NumstatFile{.path = std::move(path)});
    }
    return commit;
}

void check_p3_binomial() {
    // Hand value: P(X >= 7 | n = 10, p = 1/2) = (120 + 45 + 10 + 1) / 1024.
    check(close(binomial_upper_tail_p(7, 10, 0.5), corrupted(176.0 / 1024.0)),
          "P3 binomial upper tail == the hand-computed 176/1024");
    check(binomial_upper_tail_p(0, 37, 0.4) == 1.0, "P3 P(X >= 0) == 1");
    check(binomial_upper_tail_p(11, 10, 0.5) == 0.0, "P3 P(X > n) == 0");

    const std::array<std::array<double, 3>, 4> cases{
        std::array<double, 3>{30, 100, 0.2},
        std::array<double, 3>{50, 100, 0.5},
        std::array<double, 3>{12, 40, 0.3},
        std::array<double, 3>{99, 100, 0.9}};
    for (const auto& c : cases) {
        const double got = binomial_upper_tail_p(
            static_cast<std::uint32_t>(c[0]), static_cast<std::uint32_t>(c[1]), c[2]);
        const double want = static_cast<double>(
            exact_binomial_upper(static_cast<std::uint32_t>(c[0]),
                                 static_cast<std::uint32_t>(c[1]), c[2]));
        check(close(got, want, 1e-9),
              "P3 exact binomial tail matches the long-double reference");
    }
}

void check_p3_coupling() {
    const std::vector<GitCommit> commits{
        commit_of("c1", {"src/a.cpp", "src/b.cpp"}),
        commit_of("c2", {"src/a.cpp", "src/b.cpp", "lib/c.cpp"}),
        commit_of("c3", {"src/a.cpp"}),
    };
    const CouplingGraph graph = build_change_coupling(commits);
    check(graph.paths.size() == 3 && graph.commits == 3,
          "P3 coupling graph interns 3 paths over 3 commits");
    check(graph.change_count == std::vector<std::uint32_t>({3, 2, 1}),
          "P3 per-file change counts are {3,2,1}");

    const std::vector<CouplingEdge> edges = graph.edges();
    check(edges.size() == 3, "P3 the canonical undirected edge list has 3 pairs");
    if (edges.size() != 3) return;
    check(edges[0].file_a == 0 && edges[0].file_b == 1 && edges[0].co_changes == 2,
          "P3 a-b co-change count is 2");
    check(close(edges[0].coupling, 2.0 / 3.0),
          "P3 a-b coupling == co / max(c_a, c_b) == 2/3");
    check(close(edges[1].coupling, 1.0 / 3.0), "P3 a-c coupling == 1/3");
    check(close(edges[2].coupling, 1.0 / 2.0), "P3 b-c coupling == 1/2");

    // p = P(X >= co | n = max(c_a, c_b), p = min / commits), exact branch:
    //   a-b: k=2, n=3, p=2/3 -> 20/27
    //   a-c: k=1, n=3, p=1/3 -> 19/27
    //   b-c: k=1, n=2, p=1/3 -> 5/9
    check(close(edges[0].p_value, 20.0 / 27.0), "P3 a-b binomial p-value == 20/27");
    check(close(edges[1].p_value, 19.0 / 27.0), "P3 a-c binomial p-value == 19/27");
    check(close(edges[2].p_value, 5.0 / 9.0), "P3 b-c binomial p-value == 5/9");

    bool symmetric = true;
    const SparseCsr& csr = graph.coupling;
    for (std::uint32_t i = 0; i < csr.rows(); ++i) {
        for (std::uint32_t e = csr.row_ptr[i]; e < csr.row_ptr[i + 1]; ++e) {
            const std::uint32_t j = csr.col_idx[e];
            bool found = false;
            for (std::uint32_t f = csr.row_ptr[j]; f < csr.row_ptr[j + 1]; ++f) {
                if (csr.col_idx[f] == i) {
                    found = true;
                    symmetric = symmetric && csr.values[f] == csr.values[e];
                }
            }
            symmetric = symmetric && found;
        }
    }
    check(symmetric, "P3 the co-change CSR is symmetric");

    const std::vector<DirectoryCoupling> dirs = aggregate_directory_coupling(graph);
    check(dirs.size() == 1, "P3 one cross-directory coupling pair");
    if (dirs.size() == 1) {
        check(dirs[0].dir_a == "lib" && dirs[0].dir_b == "src",
              "P3 directory pair is canonical (lib, src)");
        check(dirs[0].co_changes == 2, "P3 directory co-change sum is 2");
        check(close(dirs[0].coupling, 2.0 / 5.0), "P3 directory coupling == 2 / max(5,1)");
    }

    const std::vector<HotspotMetric> metrics{
        {"a.cpp", 10.0, 2.0}, {"b.cpp", 0.0, 10.0}, {"c.cpp", 5.0, 6.0}};
    const std::vector<HotspotScore> scores = rank_hotspots(metrics);
    check(scores.size() == 3 && scores[0].path == "c.cpp",
          "P3 hotspot ranking puts c.cpp first");
    check(close(scores[0].score, 0.25), "P3 hotspot score == norm(churn) * norm(cc) == 0.25");
    check(close(scores[1].score, 0.0) && scores[1].path == "a.cpp",
          "P3 zero scores are ordered by path, never faked to 1.0");
}

// Exact binomial coefficient in 128 bits. Valid for n <= 100: the largest
// intermediate (C(100,50) * 100 ~ 1e31) stays below 2^128 (~3.4e38).
unsigned __int128 binomial_coeff_exact(std::uint32_t n, std::uint32_t k) {
    if (k > n) return 0;
    unsigned __int128 r = 1;
    for (std::uint32_t i = 1; i <= k; ++i) r = r * (n - k + i) / i;
    return r;
}

long double ld_from_u128(unsigned __int128 v) {
    const long double high = static_cast<long double>(static_cast<std::uint64_t>(v >> 64));
    const long double low = static_cast<long double>(static_cast<std::uint64_t>(v));
    return high * 18446744073709551616.0L + low;
}

// Brute-force sum_{i>=k} C(n,i) p^i q^(n-i) over exact integer coefficients.
// n <= 100 only (that is exactly the shipped exact branch's domain).
long double brute_binomial_upper(std::uint32_t k, std::uint32_t n, double p) {
    if (k == 0) return 1.0L;
    if (k > n) return 0.0L;
    const long double pp = p;
    const long double qq = 1.0L - pp;
    long double sum = 0.0L;
    for (std::uint32_t i = k; i <= n; ++i) {
        long double term = ld_from_u128(binomial_coeff_exact(n, i));
        term *= std::pow(pp, static_cast<long double>(i)) *
                std::pow(qq, static_cast<long double>(n - i));
        sum += term;
    }
    return sum;
}

// Independent long-double pmf recurrence, renormalized. Unlike the shipped
// branch it never takes logarithms and is valid for any n whose q^n stays
// representable (n <= a few thousand here), so it can judge the n > 100 erf
// approximation as well as the exact branch.
long double recurrence_binomial_upper(std::uint32_t k, std::uint32_t n, double p) {
    if (k == 0) return 1.0L;
    if (k > n) return 0.0L;
    const long double pp = p;
    const long double qq = 1.0L - pp;
    if (!(pp > 0.0L)) return 0.0L;
    if (!(qq > 0.0L)) return 1.0L;
    std::vector<long double> pmf(n + 1, 0.0L);
    pmf[0] = std::pow(qq, static_cast<long double>(n));
    long double total = pmf[0];
    for (std::uint32_t i = 1; i <= n; ++i) {
        pmf[i] = pmf[i - 1] * static_cast<long double>(n - i + 1) /
                 static_cast<long double>(i) * (pp / qq);
        total += pmf[i];
    }
    long double tail = 0.0L;
    for (std::uint32_t i = k; i <= n; ++i) tail += pmf[i];
    return tail / total;
}

void check_p3_binomial_oracle() {
    // (a1) n <= 100: the shipped exact branch vs the independent brute-force
    // coefficient sum, to 1e-12 (both absolute and relative).
    double max_abs = 0.0;
    double max_rel = 0.0;
    std::uint32_t compared = 0;
    for (const std::uint32_t n : {1u, 2u, 5u, 10u, 20u, 37u, 64u, 100u}) {
        for (const double p : {0.01, 0.1, 0.2, 0.3, 0.5, 0.7, 0.9, 0.99}) {
            for (std::uint32_t k = 0; k <= n + 1; ++k) {
                const double got = binomial_upper_tail_p(k, n, p);
                const double want = static_cast<double>(brute_binomial_upper(k, n, p));
                max_abs = std::max(max_abs, std::fabs(got - want));
                if (want > 1e-300) {
                    max_rel = std::max(max_rel, std::fabs(got - want) / want);
                }
                ++compared;
            }
        }
    }
    check((compared == 2040) == corrupted(true),
          "P3 the exact oracle compared the full n<=100 grid (2040 points)");
    check(max_abs <= 1e-12 && max_rel <= 1e-12,
          "P3 exact binomial tail == brute-force coefficient sum to 1e-12 (max_abs " +
              std::to_string(max_abs) + ", max_rel " + std::to_string(max_rel) + ")");

    // Documented typed edges of the exact branch.
    check(binomial_upper_tail_p(0, 100, 0.37) == 1.0, "P3 P(X >= 0) is exactly 1");
    check(binomial_upper_tail_p(101, 100, 0.37) == 0.0, "P3 P(X > n) is exactly 0");
    check(binomial_upper_tail_p(5, 100, 0.0) == 0.0, "P3 p == 0 with k > 0 is exactly 0");
    check(binomial_upper_tail_p(5, 100, 1.0) == 1.0, "P3 p == 1 is exactly 1");

    // (a2) branch boundary: n == 100 is the exact sum, n == 101 is the
    // continuity-corrected erf tail (reproduced here independently).
    const std::uint32_t k_boundary = 40;
    const double p_boundary = 0.37;
    check(close(binomial_upper_tail_p(k_boundary, 100, p_boundary),
                static_cast<double>(brute_binomial_upper(k_boundary, 100, p_boundary)), 1e-12),
          "P3 n == 100 stays on the exact branch");
    const double mean101 = 101.0 * p_boundary;
    const double sd101 = std::sqrt(101.0 * p_boundary * (1.0 - p_boundary));
    const double erf101 =
        0.5 * std::erfc(((static_cast<double>(k_boundary) - 0.5 - mean101) / sd101) /
                        std::sqrt(2.0));
    check(close(binomial_upper_tail_p(k_boundary, 101, p_boundary), erf101, 1e-15),
          "P3 n == 101 switches to the continuity-corrected erf tail");

    // (a3) n > 100: the erf approximation's documented error is the classical
    // Berry-Esseen bound for a binomial CDF, |F_n - Phi| <= C (p^2+q^2)/sqrt(npq)
    // with C = 0.56 (a safe classical constant; the continuity correction only
    // helps). Every sampled point must respect it.
    double worst_ratio = 0.0;
    double worst_abs = 0.0;
    std::uint32_t erf_cases = 0;
    for (const std::uint32_t n : {101u, 128u, 200u, 500u, 1000u}) {
        for (const double p : {0.2, 0.5, 0.8}) {
            const double mean = static_cast<double>(n) * p;
            const double sd = std::sqrt(static_cast<double>(n) * p * (1.0 - p));
            for (const double z : {-3.0, -2.0, -1.0, -0.5, 0.0, 0.5, 1.0, 2.0, 3.0}) {
                const long ki = std::lround(mean + z * sd);
                const std::uint32_t k =
                    static_cast<std::uint32_t>(std::clamp<long>(ki, 0, static_cast<long>(n)));
                const double got = binomial_upper_tail_p(k, n, p);
                const double want = static_cast<double>(recurrence_binomial_upper(k, n, p));
                const double err = std::fabs(got - want);
                const double q = 1.0 - p;
                const double be = 0.56 * (p * p + q * q) / std::sqrt(static_cast<double>(n) * p * q);
                worst_ratio = std::max(worst_ratio, err / be);
                worst_abs = std::max(worst_abs, err);
                ++erf_cases;
            }
        }
    }
    check(erf_cases == 135, "P3 the erf oracle sampled 135 tail points");
    check(worst_ratio <= 1.0,
          "P3 the n>100 erf tail stays inside the Berry-Esseen bound (worst ratio " +
              std::to_string(worst_ratio) + ", worst |err| " + std::to_string(worst_abs) + ")");
    std::printf(
        "[P3] binomial: exact max_abs=%.3e max_rel=%.3e; erf worst|err|/BE=%.3f "
        "worst|err|=%.3e (%u tail points)\n",
        max_abs, max_rel, worst_ratio, worst_abs, erf_cases);
}

void check_p3_coupling_exact() {
    const std::vector<GitCommit> commits{
        commit_of("c1", {"a.cpp", "b.cpp"}),
        commit_of("c2", {"a.cpp", "b.cpp"}),
        commit_of("c3", {"a.cpp", "c.cpp"}),
        commit_of("c4", {"b.cpp", "c.cpp"}),
    };
    const CouplingGraph graph = build_change_coupling(commits);
    check(graph.commits == 4 && graph.paths.size() == 3,
          "P3 the coupling graph sees 4 commits over 3 files");
    check(graph.change_count == std::vector<std::uint32_t>({3, 3, 2}),
          "P3 change counts are a=3, b=3, c=2");

    const std::vector<CouplingEdge> edges = graph.edges();
    check(edges.size() == 3, "P3 three co-changing pairs (a-b, a-c, b-c)");
    // a-b: co=2, max(3,3)=3 -> 2/3. a-c: 1/3. b-c: 1/2.
    bool ratio_exact = true;
    bool p_exact = true;
    for (const CouplingEdge& e : edges) {
        const std::uint32_t n = std::max(e.changes_a, e.changes_b);
        const std::uint32_t m = std::min(e.changes_a, e.changes_b);
        ratio_exact = ratio_exact &&
                      e.coupling == static_cast<double>(e.co_changes) / static_cast<double>(n);
        p_exact = p_exact &&
                  e.p_value == binomial_upper_tail_p(
                                   e.co_changes, n,
                                   static_cast<double>(m) / static_cast<double>(graph.commits));
    }
    check(ratio_exact, "P3 coupling == co / max(c_a, c_b) exactly (bit-identical division)");
    check(p_exact, "P3 p_value is exactly the documented binomial call");
    if (edges.size() == 3) {
        check(edges[0].co_changes == 2 && edges[0].coupling == 2.0 / 3.0,
              "P3 a-b coupling is exactly 2/3");
        check(edges[1].coupling == 1.0 / 3.0, "P3 a-c coupling is exactly 1/3");
        check(edges[2].coupling == 1.0 / 3.0,
              "P3 b-c coupling is exactly co/max(c_b,c_c) == 1/3");
    }

    // (a4) giant merge commit: k > cap contributes co-change pairs only among
    // its first cap sorted paths, and the truncation is recorded, so pair
    // enumeration stays O(cap^2). Paths are still interned, but only the cap's
    // worth carry a change.
    std::vector<std::string> many;
    for (int i = 0; i < 150; ++i) {
        char name[32];
        std::snprintf(name, sizeof(name), "src/f%03d.cpp", i);
        many.emplace_back(name);
    }
    const auto changed = [](const CouplingGraph& g) {
        std::uint32_t count = 0;
        std::uint64_t sum = 0;
        for (std::uint32_t c : g.change_count) {
            if (c > 0) ++count;
            sum += c;
        }
        return std::pair<std::uint32_t, std::uint64_t>(count, sum);
    };
    GitCommit giant = commit_of("m1", many);
    giant.merge = true;
    const CouplingGraph capped = build_change_coupling({giant}, 100);
    check(capped.merge_capped == 1, "P3 the k=150 merge commit is recorded as capped");
    check(changed(capped) == std::pair<std::uint32_t, std::uint64_t>(100, 100),
          "P3 exactly the cap's worth of paths carry a change");
    bool sorted_prefix = true;
    for (std::uint32_t id = 0; id < capped.paths.size(); ++id) {
        char name[32];
        std::snprintf(name, sizeof(name), "src/f%03u.cpp", id);
        sorted_prefix = sorted_prefix && capped.paths[id] == name &&
                        (capped.change_count[id] > 0) == (id < 100);
    }
    check(sorted_prefix, "P3 the cap keeps the sorted prefix f000..f099, not an arbitrary 100");
    check(capped.edges().size() == 100u * 99u / 2u,
          "P3 the capped merge enumerates exactly C(100,2) pairs");

    GitCommit exactly_cap =
        commit_of("m2", std::vector<std::string>(many.begin(), many.begin() + 100));
    exactly_cap.merge = true;
    const CouplingGraph at_cap = build_change_coupling({exactly_cap}, 100);
    check(at_cap.merge_capped == 0 &&
              changed(at_cap) == std::pair<std::uint32_t, std::uint64_t>(100, 100),
          "P3 k == cap is not capped (strict >)");
    GitCommit one_over =
        commit_of("m3", std::vector<std::string>(many.begin(), many.begin() + 101));
    one_over.merge = true;
    const CouplingGraph over = build_change_coupling({one_over}, 100);
    check(over.merge_capped == 1 &&
              changed(over) == std::pair<std::uint32_t, std::uint64_t>(100, 100),
          "P3 k == cap + 1 is capped to exactly the cap");

    GitCommit plain = commit_of("p1", many);
    const CouplingGraph uncapped = build_change_coupling({plain}, 100);
    check(uncapped.merge_capped == 0 &&
              changed(uncapped) == std::pair<std::uint32_t, std::uint64_t>(150, 150) &&
              uncapped.edges().size() == 150u * 149u / 2u,
          "P3 control: a non-merge commit of 150 files is never capped");

    // The streaming parser applies and records the same cap.
    GitLogParser parser(100);
    std::string log = "commit abc123\nMerge: 111 222\n\n    merge message\n";
    for (const std::string& path : many) log += "1\t0\t" + path + "\n";
    parser.feed(log);
    parser.finish();
    const std::vector<GitCommit> parsed = parser.take_commits();
    check(parser.merge_capped_commits() == 1,
          "P3 the streaming parser records one capped merge commit");
    check(parsed.size() == 1 && parsed[0].merge && parsed[0].files.size() == 100,
          "P3 the parser truncates the merge to the cap before the graph sees it");
}

void run_p3() {
    std::printf("[P3] binomial p-value reference + change-coupling arithmetic\n");
    check_p3_binomial();
    check_p3_binomial_oracle();
    check_p3_coupling();
    check_p3_coupling_exact();
}

/* ========================================================================== */
/* P4 · Clone engine Type 1/2/3 + non-clone                                   */
/* ========================================================================== */

enum Kind : std::uint32_t {
    kProgram = 1,
    kFunction = 2,
    kParam = 3,
    kBlock = 4,
    kIf = 5,
    kIdent = 6,
    kReturn = 7,
    kBinOp = 8,
    kLiteral = 9,
    kWhile = 10,
    kCall = 11,
};

std::uint32_t add_node(Ast& ast, std::uint32_t kind, std::uint32_t label, NodeRole role,
                       std::vector<std::uint32_t> children = {}) {
    ast.nodes.push_back(AstNode{kind, label, role, std::move(children)});
    return static_cast<std::uint32_t>(ast.nodes.size() - 1);
}

// Function f(a) { if (a) { return a + <literal>; } }
Ast make_function(std::uint32_t id_a, std::uint32_t literal) {
    Ast ast;
    ast.nodes.push_back(AstNode{kFunction, 1000, NodeRole::Structural, {}});
    const std::uint32_t param = add_node(ast, kParam, id_a, NodeRole::Identifier);
    const std::uint32_t block = add_node(ast, kBlock, 0, NodeRole::Structural);
    const std::uint32_t cond = add_node(ast, kIdent, id_a, NodeRole::Identifier);
    const std::uint32_t then_block = add_node(ast, kBlock, 0, NodeRole::Structural);
    const std::uint32_t ret = add_node(ast, kReturn, 0, NodeRole::Structural);
    const std::uint32_t plus = add_node(ast, kBinOp, 1, NodeRole::Structural);
    const std::uint32_t a1 = add_node(ast, kIdent, id_a, NodeRole::Identifier);
    const std::uint32_t lit = add_node(ast, kLiteral, literal, NodeRole::Literal);
    const std::uint32_t if_node = add_node(ast, kIf, 0, NodeRole::Structural);

    ast.nodes[plus].children = {a1, lit};
    ast.nodes[ret].children = {plus};
    ast.nodes[then_block].children = {ret};
    ast.nodes[if_node].children = {cond, then_block};
    ast.nodes[block].children = {if_node};
    ast.nodes[0].children = {param, block};
    return ast;
}

// Deliberately different shape *and* token alphabet: disjoint node kinds and
// labels, so no Merkle/MinHash filter can legitimately match it.
Ast make_dissimilar() {
    Ast ast;
    ast.nodes.push_back(AstNode{30, 100, NodeRole::Structural, {}});
    const std::uint32_t m1 = add_node(ast, 31, 101, NodeRole::Structural);
    const std::uint32_t m2 = add_node(ast, 32, 102, NodeRole::Identifier);
    const std::uint32_t m3 = add_node(ast, 33, 103, NodeRole::Literal);
    const std::uint32_t m4 = add_node(ast, 34, 104, NodeRole::Identifier);
    const std::uint32_t m5 = add_node(ast, 35, 105, NodeRole::Literal);
    const std::uint32_t m6 = add_node(ast, 31, 106, NodeRole::Structural);
    const std::uint32_t m7 = add_node(ast, 32, 107, NodeRole::Identifier);
    const std::uint32_t m8 = add_node(ast, 33, 108, NodeRole::Literal);
    const std::uint32_t m9 = add_node(ast, 34, 109, NodeRole::Identifier);

    ast.nodes[m2].children = {m4, m5};
    ast.nodes[m1].children = {m2, m3};
    ast.nodes[m6].children = {m7, m8, m9};
    ast.nodes[0].children = {m1, m6};
    return ast;
}

struct Combined {
    Ast ast;
    std::vector<std::uint32_t> roots;
};

Combined combine(std::initializer_list<Ast> parts) {
    Combined out;
    out.ast.nodes.push_back(AstNode{kProgram, 0, NodeRole::Structural, {}});
    for (const Ast& part : parts) {
        const std::uint32_t offset = static_cast<std::uint32_t>(out.ast.nodes.size());
        for (AstNode node : part.nodes) {
            for (std::uint32_t& child : node.children) child += offset;
            out.ast.nodes.push_back(std::move(node));
        }
        out.roots.push_back(offset);
        out.ast.nodes[0].children.push_back(offset);
    }
    return out;
}

const ClonePair* find_pair(const std::vector<ClonePair>& pairs, std::uint32_t a,
                           std::uint32_t b) {
    const std::uint32_t lo = std::min(a, b);
    const std::uint32_t hi = std::max(a, b);
    for (const ClonePair& pair : pairs) {
        if (pair.a == lo && pair.b == hi) return &pair;
    }
    return nullptr;
}

void check_p4_clones() {
    {
        const Combined c = combine({make_function(1, 1), make_function(1, 1)});
        const std::vector<ClonePair> pairs = detect_clones(c.ast);
        const ClonePair* p = find_pair(pairs, c.roots[0], c.roots[1]);
        const bool t1_exact = p != nullptr && p->type == CloneType::Type1;
        check(t1_exact == corrupted(true), "P4 identical functions are Type 1 clones");
    }
    {
        const Combined c = combine({make_function(1, 1), make_function(11, 1)});
        const std::vector<ClonePair> pairs = detect_clones(c.ast);
        const ClonePair* p = find_pair(pairs, c.roots[0], c.roots[1]);
        check(p != nullptr && p->type == CloneType::Type2,
              "P4 identifier-renamed functions are Type 2 clones");
    }
    {
        const Combined c = combine({make_function(1, 1), make_function(1, 42)});
        const std::vector<ClonePair> pairs = detect_clones(c.ast);
        const ClonePair* p = find_pair(pairs, c.roots[0], c.roots[1]);
        check(p != nullptr && p->type == CloneType::Type3,
              "P4 literal-changed functions are Type 3 clones");
    }
    {
        const Combined c = combine({make_function(1, 1), make_dissimilar()});
        const std::vector<ClonePair> pairs = detect_clones(c.ast);
        const ClonePair* p = find_pair(pairs, c.roots[0], c.roots[1]);
        check(p == nullptr,
              "P4 a structurally dissimilar function is not a clone (reported type " +
                  (p == nullptr ? std::string("none")
                                : std::to_string(static_cast<int>(p->type))) +
                  ", jaccard " +
                  (p == nullptr ? std::string("-") : std::to_string(p->jaccard)) + ")");
    }

    // MinHash AVX2 == scalar, bit-exact.
    std::vector<std::uint32_t> tokens(37);
    std::uint64_t state = 0x243f6a8885a308d3ULL;
    for (std::uint32_t& t : tokens) {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        t = static_cast<std::uint32_t>(state >> 32);
    }
    std::uint32_t scalar[64];
    std::uint32_t avx2[64];
    minhash64_scalar(tokens.data(), tokens.size(), scalar);
    minhash64_avx2(tokens.data(), tokens.size(), avx2);
    check(std::equal(std::begin(scalar), std::end(scalar), std::begin(avx2)),
          "P4 MinHash AVX2 signature == scalar oracle");
}

bool suffix_less(const std::vector<std::uint32_t>& s, std::uint32_t a, std::uint32_t b) {
    const std::size_t n = s.size();
    std::size_t i = a;
    std::size_t j = b;
    while (i < n && j < n) {
        if (s[i] != s[j]) return s[i] < s[j];
        ++i;
        ++j;
    }
    return (n - a) < (n - b);  // the proper prefix sorts first
}

void check_p4_sais_kasai() {
    std::uint64_t state = 0x51ed270bULL;
    const auto next = [&state]() {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        return state;
    };
    std::uint32_t adjacent_checked = 0;
    std::uint64_t lcp_sum = 0;
    std::uint32_t lcp_mismatches = 0;
    std::uint32_t sa_mismatches = 0;
    for (int trial = 0; trial < 100; ++trial) {
        const std::size_t n = 1 + (next() >> 33) % 80;
        std::vector<std::uint32_t> s(n);
        for (std::uint32_t& t : s) t = static_cast<std::uint32_t>((next() >> 40) % 7);
        const std::vector<std::uint32_t> sa = sais_suffix_array(s);
        const std::vector<std::uint32_t> lcp = kasai_lcp(s, sa);

        std::vector<std::uint32_t> want(n);
        std::iota(want.begin(), want.end(), 0u);
        std::sort(want.begin(), want.end(),
                  [&s](std::uint32_t a, std::uint32_t b) { return suffix_less(s, a, b); });
        if (sa != want) ++sa_mismatches;

        for (std::size_t i = 1; i < sa.size(); ++i) {
            std::size_t a = sa[i - 1];
            std::size_t b = sa[i];
            std::uint32_t l = 0;
            while (a + l < n && b + l < n && s[a + l] == s[b + l]) ++l;
            ++adjacent_checked;
            lcp_sum += l;
            if (lcp[i] != l) ++lcp_mismatches;
        }
    }
    check((sa_mismatches == 0) == corrupted(true),
          "P4 SA-IS suffix array == brute-force sort on 100 random token sequences");
    check(adjacent_checked > 1000 && lcp_mismatches == 0,
          "P4 Kasai LCP == naive O(n^2) LCP on every adjacent pair (" +
              std::to_string(adjacent_checked) + " pairs)");
    check(lcp_sum > 0, "P4 the repeated tokens make the LCP oracle non-vacuous (sum > 0)");
    std::printf("[P4] kasai: %u adjacent pairs, total LCP %llu, %u LCP mismatches, "
                "%u SA mismatches over 100 sequences\n",
                adjacent_checked, static_cast<unsigned long long>(lcp_sum), lcp_mismatches,
                sa_mismatches);
}

void check_p4_minhash_accuracy() {
    // 5 x 64 = 320 hashes per pair. Each run r applies a run-specific bijection
    // t -> t * odd_r + add_r (odd_r odd, so it is a permutation of uint32) to
    // the token alphabet: set Jaccard is preserved exactly, while the fixed 64
    // hash functions see an effectively independent family per run.
    constexpr int kRuns = 5;
    constexpr int kPairs = 200;
    std::uint64_t state = 0x9e3779b97f4a7c15ULL;
    const auto next = [&state]() {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        return state;
    };
    double abs_sum = 0.0;
    double sq_sum = 0.0;
    double max_err = 0.0;
    std::uint32_t within = 0;
    for (int pair = 0; pair < kPairs; ++pair) {
        std::set<std::uint32_t> a;
        std::set<std::uint32_t> b;
        const std::uint32_t base = 20 + (next() >> 33) % 60;
        for (std::uint32_t i = 0; i < base; ++i) {
            a.insert(static_cast<std::uint32_t>((next() >> 32) % 400));
        }
        for (const std::uint32_t t : a) {
            if ((next() >> 32) % 100 < 60) b.insert(t);
        }
        const std::uint32_t extra = 5 + (next() >> 33) % 40;
        for (std::uint32_t i = 0; i < extra; ++i) {
            b.insert(static_cast<std::uint32_t>(1000 + (next() >> 32) % 400));
        }
        std::vector<std::uint32_t> inter;
        std::vector<std::uint32_t> uni;
        std::set_intersection(a.begin(), a.end(), b.begin(), b.end(), std::back_inserter(inter));
        std::set_union(a.begin(), a.end(), b.begin(), b.end(), std::back_inserter(uni));
        const double exact_j = static_cast<double>(inter.size()) / static_cast<double>(uni.size());

        std::uint32_t matches = 0;
        for (int r = 0; r < kRuns; ++r) {
            const std::uint32_t odd = 2u * (static_cast<std::uint32_t>(r) * 0x9E3779B9u) + 1u;
            const std::uint32_t add = 0x85EBCA6Bu * (static_cast<std::uint32_t>(r) + 1u);
            std::vector<std::uint32_t> ta;
            std::vector<std::uint32_t> tb;
            for (const std::uint32_t t : a) ta.push_back(t * odd + add);
            for (const std::uint32_t t : b) tb.push_back(t * odd + add);
            std::uint32_t sa[64];
            std::uint32_t sb[64];
            minhash64_scalar(ta.data(), ta.size(), sa);
            minhash64_scalar(tb.data(), tb.size(), sb);
            matches += static_cast<std::uint32_t>(minhash_jaccard(sa, sb) * 64.0 + 0.5);
        }
        const double estimate = static_cast<double>(matches) / static_cast<double>(kRuns * 64);
        const double err = std::fabs(estimate - exact_j);
        abs_sum += err;
        sq_sum += err * err;
        max_err = std::max(max_err, err);
        if (err <= 0.05) ++within;
    }
    const double mean_abs = abs_sum / kPairs;
    const double rms = std::sqrt(sq_sum / kPairs);
    check(mean_abs <= 0.05,
          "P4 MinHash Jaccard mean|err| <= 0.05 over 200 pairs x 320 hashes (measured " +
              std::to_string(mean_abs) + ")");
    check(rms <= 0.05,
          "P4 MinHash Jaccard RMS error <= 0.05 (measured " + std::to_string(rms) + ")");
    check(within >= 180,
          "P4 at least 180/200 averaged estimates are within +/-0.05 (measured " +
              std::to_string(within) + ", max " + std::to_string(max_err) + ")");
    std::printf("[P4] minhash 200 pairs x 320 hashes: mean|err|=%.4f rms=%.4f max=%.4f "
                "within +/-0.05: %u/200\n",
                mean_abs, rms, max_err, within);
}

void check_p4_type_matrix() {
    // Five functions: two exact copies, an identifier rename, a literal change,
    // and both at once. The Type is the *best* matching normalized hash, so the
    // matrix pins every pair, not just one example per type.
    const Combined c = combine({make_function(1, 1), make_function(1, 1),
                                make_function(11, 1), make_function(1, 42),
                                make_function(11, 42)});
    const std::vector<ClonePair> pairs = detect_clones(c.ast);

    struct Expect {
        std::uint32_t i;
        std::uint32_t j;
        CloneType type;
        const char* why;
    };
    const Expect want[] = {
        {0, 1, CloneType::Type1, "exact duplicate"},
        {0, 2, CloneType::Type2, "identifier rename"},
        {0, 3, CloneType::Type3, "literal change"},
        {0, 4, CloneType::Type3, "identifier + literal change"},
        {1, 2, CloneType::Type2, "identifier rename of a copy"},
        {1, 3, CloneType::Type3, "literal change of a copy"},
        {1, 4, CloneType::Type3, "identifier + literal change of a copy"},
        {2, 3, CloneType::Type3, "rename vs literal"},
        {2, 4, CloneType::Type3, "rename vs rename+literal"},
        {3, 4, CloneType::Type2, "same literal, identifier normalized away"},
    };
    for (const Expect& e : want) {
        const ClonePair* p = find_pair(pairs, c.roots[e.i], c.roots[e.j]);
        const bool ok = p != nullptr && p->type == e.type;
        check(ok, std::string("P4 ") + std::to_string(e.i) + "-" + std::to_string(e.j) + " (" +
                      e.why + ") is type " + std::to_string(static_cast<int>(e.type)) +
                      (p == nullptr ? " (pair absent)"
                                    : " (got " + std::to_string(static_cast<int>(p->type)) + ")"));
    }

    // Type 3 must be distinguished from Type 2: the literal-changed pair is a
    // Type 3 and never misreported as Type 2, and vice versa.
    const ClonePair* literal_pair = find_pair(pairs, c.roots[0], c.roots[3]);
    const ClonePair* ident_pair = find_pair(pairs, c.roots[0], c.roots[2]);
    check(literal_pair != nullptr && literal_pair->type != CloneType::Type2,
          "P4 a literal-only change is never classified as Type 2");
    check(ident_pair != nullptr && ident_pair->type != CloneType::Type3,
          "P4 an identifier-only change is never classified as Type 3");

    // The Type-1 pair really is token-identical: the shipped MinHash estimate
    // on the two subtree token sequences is exactly 64/64 (the ClonePair
    // jaccard field is a classification sentinel, not a measured estimate).
    {
        const std::vector<std::uint32_t> ta = subtree_tokens(c.ast, c.roots[0]);
        const std::vector<std::uint32_t> tb = subtree_tokens(c.ast, c.roots[1]);
        std::uint32_t sa[64];
        std::uint32_t sb[64];
        minhash64_scalar(ta.data(), ta.size(), sa);
        minhash64_scalar(tb.data(), tb.size(), sb);
        check(std::equal(std::begin(sa), std::end(sa), std::begin(sb)) &&
                  minhash_jaccard(sa, sb) == 1.0,
              "P4 the exact-duplicate pair has an identical 64-hash signature");
    }
}


void run_p4() {
    std::printf("[P4] Type 1/2/3 clone detection + non-clone + MinHash parity\n");
    check_p4_clones();
    check_p4_sais_kasai();
    check_p4_minhash_accuracy();
    check_p4_type_matrix();
}

/* ========================================================================== */
/* P5 · Louvain two-clique split + drift count + false-sharing detector       */
/* ========================================================================== */

std::uint32_t distinct_communities(const std::vector<std::uint32_t>& ids) {
    std::vector<std::uint32_t> copy = ids;
    std::sort(copy.begin(), copy.end());
    copy.erase(std::unique(copy.begin(), copy.end()), copy.end());
    return static_cast<std::uint32_t>(copy.size());
}

void check_p5_louvain_drift() {
    // Barbell: triangles {0,1,2} and {3,4,5} joined by the bridge 2-3.
    const std::vector<std::pair<std::uint32_t, std::uint32_t>> edges{
        {0, 1}, {1, 2}, {0, 2}, {3, 4}, {4, 5}, {3, 5}, {2, 3}};
    const WeightedCsr g = WeightedCsr::from_undirected_edges(6, edges);
    check(g.valid() && g.row_ptr.size() == 7, "P5 the barbell CSR is valid with n+1 rows");

    const DriftReport rep = run_louvain_and_drift(6, g.row_ptr, g.col_idx, g.weights, {});
    check(rep.community_id.size() == 6, "P5 Louvain returns one community id per node");
    check(distinct_communities(rep.community_id) == corrupted(std::uint32_t{2}),
          "P5 Louvain splits the two-clique barbell into exactly 2 communities");
    check(rep.community_id[0] == rep.community_id[1] &&
              rep.community_id[1] == rep.community_id[2],
          "P5 triangle A is one community");
    check(rep.community_id[3] == rep.community_id[4] &&
              rep.community_id[4] == rep.community_id[5],
          "P5 triangle B is one community");
    check(rep.community_id[0] != rep.community_id[3], "P5 the cliques are separated");
    check(rep.modularity_q > 0.3, "P5 barbell modularity is substantial");

    const DriftReport again =
        run_louvain_and_drift(6, g.row_ptr, g.col_idx, g.weights, rep.community_id);
    check(again.migrated_nodes == 0, "P5 zero migration when the previous generation matches");

    std::vector<std::uint32_t> prev = rep.community_id;
    prev[0] = rep.community_id[3];  // plant exactly one migration
    const DriftReport moved =
        run_louvain_and_drift(6, g.row_ptr, g.col_idx, g.weights, prev);
    check(moved.migrated_nodes == 1, "P5 drift counts exactly the one migrated node");

    const DriftReport absent =
        run_louvain_and_drift(6, g.row_ptr, g.col_idx, g.weights, {9, 9});
    check(absent.migrated_nodes == 0 && absent.community_id.size() == 6,
          "P5 a mismatched previous generation leaves migration uncounted (typed absence)");
}

void check_p5_false_sharing() {
    using F = StructFieldLayout;
    const std::vector<F> packed{{"hot", 0, 8, FieldDomain::WriteHot},
                                {"cold", 4, 4, FieldDomain::ReadMostly}};
    const FalseSharingReport r = analyze_false_sharing(packed);
    check(r.conflict_lines == 1, "P5 FS: hot+cold on one line is one conflict line");
    check(r.conflict_pairs == 1, "P5 FS: exactly one domain-differing pair");
    check(!r.conflicts.empty() && r.conflicts[0].domain_a == FieldDomain::WriteHot &&
              r.conflicts[0].domain_b == FieldDomain::ReadMostly,
          "P5 FS: the pair names the WriteHot/ReadMostly domains");

    const std::vector<F> padded{{"hot", 0, 8, FieldDomain::WriteHot},
                                {"cold", 64, 4, FieldDomain::ReadMostly}};
    const FalseSharingReport p = analyze_false_sharing(padded);
    check(p.conflict_lines == 0 && p.conflict_pairs == 0,
          "P5 FS: 64B padding removes the false sharing");

    const std::vector<F> straddle{{"wide", 60, 8, FieldDomain::ReadMostly}};
    check(analyze_false_sharing(straddle).straddling_fields == 1,
          "P5 FS: a field crossing a line boundary is reported");
}

// Independent Newman modularity: Q = sum_c [ in_c/m - gamma (tot_c/2m)^2 ],
// computed directly from the undirected edge list (the shipped version reads a
// directed CSR and sums internal weight twice; this is the judge of that).
double independent_modularity(
    std::uint32_t n, const std::vector<std::pair<std::uint32_t, std::uint32_t>>& edges,
    const std::vector<std::uint32_t>& community_id, double gamma = 1.0) {
    if (community_id.size() != n || edges.empty()) return 0.0;
    const double m = static_cast<double>(edges.size());
    std::vector<double> degree(n, 0.0);
    std::vector<double> total(n, 0.0);
    std::vector<double> internal(n, 0.0);
    for (const auto& [u, v] : edges) {
        degree[u] += 1.0;
        degree[v] += 1.0;
    }
    for (std::uint32_t u = 0; u < n; ++u) total[community_id[u]] += degree[u];
    for (const auto& [u, v] : edges) {
        if (community_id[u] == community_id[v]) internal[community_id[u]] += 1.0;
    }
    double q = 0.0;
    for (std::uint32_t c = 0; c < n; ++c) {
        if (total[c] <= 0.0) continue;
        const double frac = total[c] / (2.0 * m);
        q += internal[c] / m - gamma * frac * frac;
    }
    return q;
}

// Enumerates every set partition (restricted growth strings) and keeps the
// maximum modularity. Bell(8) == 4140, so n <= 8 is exhaustive.
void enumerate_partitions(
    std::uint32_t n, const std::vector<std::pair<std::uint32_t, std::uint32_t>>& edges,
    std::vector<std::uint32_t>& cur, std::uint32_t idx, std::uint32_t max_label,
    double& best, std::uint64_t& count,
    const std::function<void(const std::vector<std::uint32_t>&)>& visit = {}) {
    if (idx == n) {
        ++count;
        best = std::max(best, independent_modularity(n, edges, cur));
        if (visit) visit(cur);
        return;
    }
    // Restricted growth string: the first element is label 0 and each next
    // element may start at most one new block.
    const std::uint32_t limit = idx == 0 ? 0u : max_label + 1u;
    for (std::uint32_t l = 0; l <= limit; ++l) {
        cur[idx] = l;
        enumerate_partitions(n, edges, cur, idx + 1, std::max(max_label, l), best, count, visit);
    }
}

// True when some single-node move strictly improves the partition's modularity.
bool single_node_move_improves(
    std::uint32_t n, const std::vector<std::pair<std::uint32_t, std::uint32_t>>& edges,
    const std::vector<std::uint32_t>& community_id) {
    const double base = independent_modularity(n, edges, community_id);
    std::vector<std::uint32_t> trial = community_id;
    for (std::uint32_t u = 0; u < n; ++u) {
        const std::uint32_t original = trial[u];
        for (std::uint32_t c = 0; c < n; ++c) {
            if (c == original) continue;
            trial[u] = c;
            if (independent_modularity(n, edges, trial) > base + 1e-9) {
                trial[u] = original;
                return true;
            }
        }
        trial[u] = original;
    }
    return false;
}

// Documented tolerance for the Louvain heuristic against the exhaustive
// optimum. Louvain is a local-move + greedy-merge heuristic, not an exact
// solver: the measured worst case is the 8-cycle (gap 0.03125, a local-move
// trap). Anything beyond this tolerance is a real regression, not a heuristic.
constexpr double kLouvainTolerance = 0.05;

void check_p5_louvain_bruteforce() {
    struct Case {
        const char* name;
        std::uint32_t n;
        std::vector<std::pair<std::uint32_t, std::uint32_t>> edges;
    };
    const std::vector<Case> cases{
        {"barbell8",
         8,
         {{0, 1}, {1, 2}, {2, 0}, {0, 3}, {3, 4}, {4, 5}, {5, 3}, {2, 4}, {5, 6}, {6, 7}, {7, 5}}},
        {"ring8",
         8,
         {{0, 1}, {1, 2}, {2, 3}, {3, 4}, {4, 5}, {5, 6}, {6, 7}, {7, 0}}},
        {"two_triangles",
         6,
         {{0, 1}, {0, 2}, {1, 2}, {2, 3}, {3, 4}, {3, 5}, {4, 5}}},
        {"dense8",
         8,
         {{0, 1}, {0, 2}, {0, 3}, {1, 2}, {1, 4}, {2, 3}, {2, 5}, {3, 6},
          {4, 5}, {4, 6}, {5, 6}, {5, 7}, {6, 7}}},
    };

    std::uint32_t exact_optima = 0;
    for (const Case& c : cases) {
        const WeightedCsr g = WeightedCsr::from_undirected_edges(c.n, c.edges);
        const DriftReport rep =
            run_louvain_and_drift(c.n, g.row_ptr, g.col_idx, g.weights, {});
        check(rep.community_id.size() == c.n,
              std::string("P5 Louvain returns n ids for ") + c.name);

        std::vector<std::uint32_t> cur(c.n, 0);
        double best = -1e9;
        std::uint64_t enumerated = 0;
        enumerate_partitions(c.n, c.edges, cur, 0, 0, best, enumerated);
        check(enumerated == (c.n == 8 ? 4140u : 203u),
              std::string("P5 exhaustive Bell(") + std::to_string(c.n) + ") partitions for " +
                  c.name);
        const double gap = best - rep.modularity_q;
        std::printf("[P5] louvain %-13s Q=%.9f exhaustive_best=%.9f gap=%.3e\n", c.name,
                    rep.modularity_q, best, gap);
        check(gap <= kLouvainTolerance,
              std::string("P5 ") + c.name + " Louvain Q within the documented tolerance of the "
              "exhaustive optimum (Q=" + std::to_string(rep.modularity_q) + " best=" +
                  std::to_string(best) + " gap=" + std::to_string(gap) + ")");
        if (gap <= 1e-9) ++exact_optima;

        check(close(rep.modularity_q,
                    independent_modularity(c.n, c.edges, rep.community_id), 1e-12),
              std::string("P5 ") + c.name + " shipped Q == independent edge-list Q");
        check(!single_node_move_improves(c.n, c.edges, rep.community_id),
              std::string("P5 ") + c.name + " Louvain output is a single-move local optimum");
    }
    check(exact_optima >= 3,
          "P5 Louvain reaches the exhaustive optimum on at least 3 of 4 graphs (" +
              std::to_string(exact_optima) + ")");

    // Differential oracle for modularity_q itself over every one of the 4140
    // partitions of the barbell.
    const Case& barbell = cases[0];
    const WeightedCsr g = WeightedCsr::from_undirected_edges(barbell.n, barbell.edges);
    std::uint32_t modularity_mismatches = 0;
    std::vector<std::uint32_t> cur(barbell.n, 0);
    double best = -1e9;
    std::uint64_t enumerated = 0;
    enumerate_partitions(barbell.n, barbell.edges, cur, 0, 0, best, enumerated,
                         [&](const std::vector<std::uint32_t>& part) {
                             const double shipped =
                                 modularity_q(barbell.n, g.row_ptr, g.col_idx, g.weights, part);
                             const double judge =
                                 independent_modularity(barbell.n, barbell.edges, part);
                             if (!close(shipped, judge, 1e-12)) ++modularity_mismatches;
                         });
    check((modularity_mismatches == 0) == corrupted(true),
          "P5 modularity_q == independent Q on all 4140 barbell partitions");
}

void check_p5_drift_naive() {
    const std::uint32_t n = 8;
    const std::vector<std::pair<std::uint32_t, std::uint32_t>> e1{
        {0, 1}, {1, 2}, {2, 0}, {3, 4}, {4, 5}, {5, 3}, {2, 3}};
    // Generation 2 adds two bridges, so the partition genuinely changes.
    std::vector<std::pair<std::uint32_t, std::uint32_t>> e2 = e1;
    e2.push_back({0, 3});
    e2.push_back({1, 4});
    const WeightedCsr g1 = WeightedCsr::from_undirected_edges(n, e1);
    const WeightedCsr g2 = WeightedCsr::from_undirected_edges(n, e2);

    const DriftReport gen1 = run_louvain_and_drift(n, g1.row_ptr, g1.col_idx, g1.weights, {});
    const DriftReport gen2 =
        run_louvain_and_drift(n, g2.row_ptr, g2.col_idx, g2.weights, gen1.community_id);
    std::uint32_t naive = 0;
    for (std::uint32_t u = 0; u < n; ++u) {
        if (gen1.community_id[u] != gen2.community_id[u]) ++naive;
    }
    check(gen1.community_id.size() == n && gen2.community_id.size() == n,
          "P5 both generations are complete");
    check(gen2.migrated_nodes == naive,
          "P5 temporal drift == naive diff of consecutive generations (" +
              std::to_string(naive) + " nodes)");

    // Planted mutation with a known count: relabel exactly four nodes.
    std::vector<std::uint32_t> prev = gen1.community_id;
    std::uint32_t planted = 0;
    for (const std::uint32_t u : {0u, 3u, 5u, 7u}) {
        prev[u] = gen1.community_id[u] + 100;  // ids are < n, so this always differs
        ++planted;
    }
    const DriftReport moved = run_louvain_and_drift(n, g1.row_ptr, g1.col_idx, g1.weights, prev);
    std::uint32_t naive_moved = 0;
    for (std::uint32_t u = 0; u < n; ++u) {
        if (moved.community_id[u] != prev[u]) ++naive_moved;
    }
    check(moved.migrated_nodes == naive_moved && naive_moved == planted,
          "P5 drift counts exactly the 4 planted migrations");

    // Arbitrary (non-canonical, duplicated) previous labels: the count is still
    // the plain equality diff, never a label-renumbering heuristic.
    std::uint64_t state = 0x5eedULL;
    std::vector<std::uint32_t> random_prev(n);
    for (std::uint32_t& v : random_prev) {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        v = static_cast<std::uint32_t>((state >> 33) % 3);
    }
    const DriftReport rnd =
        run_louvain_and_drift(n, g2.row_ptr, g2.col_idx, g2.weights, random_prev);
    std::uint32_t naive_rnd = 0;
    for (std::uint32_t u = 0; u < n; ++u) {
        if (rnd.community_id[u] != random_prev[u]) ++naive_rnd;
    }
    check(rnd.migrated_nodes == naive_rnd,
          "P5 drift == naive diff for arbitrary previous labels (" +
              std::to_string(naive_rnd) + " nodes)");
}

void check_p5_false_sharing_real_layouts() {
    // Real C++ layouts: the compiler places the members, the test only names
    // their update domains.
    struct Packed {
        std::uint64_t hot;
        std::uint32_t cold;
    };
    struct alignas(64) Split {
        std::uint64_t hot;
        alignas(64) std::uint64_t cold;
    };
    constexpr Packed packed{};
    constexpr Split split{};
    check(offsetof(Packed, cold) == 8, "P5 the packed layout puts both fields on line 0");
    check(offsetof(Split, cold) == 64, "P5 alignas(64) moves the second field to line 1");
    check(alignof(Split) == 64, "P5 the aligned struct has 64B alignment");

    const FalseSharingReport packed_report = analyze_false_sharing(
        {{"hot", offsetof(Packed, hot), sizeof(packed.hot), FieldDomain::WriteHot},
         {"cold", offsetof(Packed, cold), sizeof(packed.cold), FieldDomain::ReadMostly}});
    check(packed_report.conflict_lines == 1 && packed_report.conflict_pairs == 1,
          "P5 FS: WriteHot+ReadMostly on one 64B line is flagged");

    const FalseSharingReport split_report = analyze_false_sharing(
        {{"hot", offsetof(Split, hot), sizeof(split.hot), FieldDomain::WriteHot},
         {"cold", offsetof(Split, cold), sizeof(split.cold), FieldDomain::ReadMostly}});
    check(split_report.conflict_lines == 0 && split_report.conflict_pairs == 0,
          "P5 FS: the alignas(64) split is not flagged");

    check(analyze_false_sharing(
              {{"atomic", 0, 8, FieldDomain::Atomic}, {"read", 16, 8, FieldDomain::ReadMostly}})
              .conflict_pairs == 1,
          "P5 FS: Atomic + ReadMostly on one line is flagged");
    check(analyze_false_sharing(
              {{"read1", 0, 8, FieldDomain::ReadMostly}, {"read2", 16, 8, FieldDomain::ReadMostly}})
              .conflict_pairs == 0,
          "P5 FS: two read-mostly fields share a line harmlessly");
    check(analyze_false_sharing(
              {{"w1", 0, 8, FieldDomain::WriteHot}, {"w2", 16, 8, FieldDomain::WriteHot}})
              .conflict_pairs == 0,
          "P5 FS: two fields of the same write domain are not false sharing");
}

void run_p5() {
    std::printf("[P5] Louvain two-clique split + temporal drift + false sharing\n");
    check_p5_louvain_drift();
    check_p5_louvain_bruteforce();
    check_p5_drift_naive();
    check_p5_false_sharing();
    check_p5_false_sharing_real_layouts();
}

/* ========================================================================== */
/* P6 · Stride-conflict classifier                                            */
/* ========================================================================== */

void check_p6_strides() {
    const std::vector<LoopAccess> sequential{{"a", 0, 4, 4, 1024, FieldDomain::ReadMostly}};
    const LoopStrideReport s = classify_loop_strides(sequential);
    check(s.stride_class == StrideClass::Unit, "P6 unit stride classifies as Unit");
    check(!s.stride_conflict, "P6 unit stride has no set conflict");
    check(s.sets == 64, "P6 32 KiB / (64 B * 8) == 64 sets");
    check(s.working_set_bytes == 4096, "P6 the 1024-element span is exactly 4096 B");
    check(!s.working_set_overflow, "P6 a 4 KiB working set fits L1");

    const std::vector<LoopAccess> aliasing{
        {"a", 0, 4096, 4, 1024, FieldDomain::ReadMostly},
        {"b", 0, 4096, 4, 1024, FieldDomain::WriteHot}};
    const LoopStrideReport c = classify_loop_strides(aliasing);
    check(c.stride_conflict == corrupted(true), "P6 4096 B strides conflict on one set");
    check(c.stride_gcd_lines == 64, "P6 the line-stride GCD is 64 == the set count");
    check(c.stride_class == StrideClass::Conflict, "P6 aliasing strides classify as Conflict");
    check(c.conflicting_pairs == std::vector<std::pair<std::size_t, std::size_t>>({{0, 1}}),
          "P6 the conflicting reference pair is (0,1)");
    check(c.working_set_bytes == 8380424, "P6 the summed span is exactly 8380424 B");
    check(c.working_set_overflow, "P6 the aliasing working set overflows L1");

    const std::vector<LoopAccess> single{{"a", 0, 4096, 4, 1024, FieldDomain::ReadMostly}};
    check(classify_loop_strides(single).stride_conflict,
          "P6 a single 4096 B-stride reference self-conflicts");

    const std::vector<LoopAccess> irregular{
        {"a", 0, -64, 4, 16, FieldDomain::ReadMostly},
        {"b", 0, 0, 4, 16, FieldDomain::WriteHot}};
    check(classify_loop_strides(irregular).stride_class == StrideClass::Irregular,
          "P6 mixed sign/zero strides are Irregular, not silently Constant");

    const LoopStrideReport empty = classify_loop_strides({});
    check(!empty.stride_conflict && empty.working_set_bytes == 0,
          "P6 empty input is a typed absence, never a fabricated conflict");
}

void check_p6_stride_aliasing() {
    // 32 KiB / (64 B * 8-way) == 64 sets. A stride that is a multiple of
    // sets * line bytes walks one set forever.
    const std::uint32_t sets =
        classify_loop_strides({{"a", 0, 4, 4, 16, FieldDomain::ReadMostly}}).sets;
    check((sets == 64) == corrupted(true), "P6 the cache geometry is 64 sets");

    const LoopStrideReport two_sets = classify_loop_strides(
        {{"a", 0, static_cast<std::int64_t>(2 * sets * 64), 4, 512, FieldDomain::ReadMostly}});
    check(two_sets.stride_conflict, "P6 stride == 2 * sets * line aliases one set (flagged)");
    check(two_sets.stride_gcd_lines == 2 * sets,
          "P6 the aliasing stride's line advance is exactly 2 * sets");

    const LoopStrideReport two_lines =
        classify_loop_strides({{"a", 0, 128, 4, 512, FieldDomain::ReadMostly}});
    check(!two_lines.stride_conflict,
          "P6 stride == 2 lines is not a multiple of the set count (not flagged)");
    check(two_lines.stride_gcd_lines == 2, "P6 the 128B stride advances exactly 2 lines");
    check(two_lines.stride_class == StrideClass::Constant,
          "P6 a non-aliasing fixed stride classifies as Constant");

    const LoopStrideReport contiguous =
        classify_loop_strides({{"a", 0, 4, 4, 1024, FieldDomain::ReadMostly}});
    check(!contiguous.stride_conflict && contiguous.stride_class == StrideClass::Unit,
          "P6 a contiguous 4B stride is Unit and never flagged");

    // Two references whose line strides share a multiple of the set count
    // conflict pairwise; 2 and 3 lines do not.
    const LoopStrideReport pair_conflict = classify_loop_strides(
        {{"a", 0, 4096, 4, 64, FieldDomain::ReadMostly},
         {"b", 0, 8192, 4, 64, FieldDomain::WriteHot}});
    check(pair_conflict.conflicting_pairs ==
              std::vector<std::pair<std::size_t, std::size_t>>({{0, 1}}),
          "P6 the (64-line, 128-line) pair conflicts on a shared set");
    const LoopStrideReport pair_clean = classify_loop_strides(
        {{"a", 0, 128, 4, 64, FieldDomain::ReadMostly},
         {"b", 0, 192, 4, 64, FieldDomain::WriteHot}});
    check(pair_clean.conflicting_pairs.empty() && !pair_clean.stride_conflict,
          "P6 the (2-line, 3-line) pair has gcd 1 and never conflicts");
}

void run_p6() {
    std::printf("[P6] stride-conflict classifier (ST-1) + working set (WS-1)\n");
    check_p6_strides();
    check_p6_stride_aliasing();
}

/* ========================================================================== */
/* P7 · Fusion Hub: contradiction preserved + O(1) dedup + Q16 parity         */
/* ========================================================================== */

void check_p7_fusion() {
    FusionHub hub;
    hub.add_signal(FusionSignal{"e1", "support", 0.9, +1});
    hub.add_signal(FusionSignal{"e1", "refute", 0.8, -1});
    const FusedEntityVerdict v1 = hub.verdict("e1");
    check(v1.has_contradiction, "P7 contradictory signals are reported, not averaged away");
    check(v1.supporting == 1 && v1.refuting == 1, "P7 both sides are counted");
    check(close(v1.weighted_score, 0.1 / 1.7), "P7 weighted score == (pos-neg)/(pos+neg)");
    check(hub.contradiction_count() == corrupted(std::size_t{1}),
          "P7 exactly one contradictory entity");

    hub.add_signal(FusionSignal{"e1", "support", 0.5, +1});  // same (entity, feeder)
    check(hub.signal_count() == 2, "P7 a duplicate signal does not grow the store");
    check(hub.dedup_hits() == 1, "P7 the duplicate is an O(1) dedup hit");
    check(close(hub.verdict("e1").weighted_score, (0.5 - 0.8) / 1.3),
          "P7 dedup keeps the newest precision in place");

    bool contradict_edge = false;
    for (const FusionEdge& e : hub.edges()) {
        if (e.kind == FusionEdgeKind::Contradicts && e.entity_id == "e1" &&
            e.from_feeder == "support" && e.to_feeder == "refute") {
            contradict_edge = true;
            check(close(e.weight, 0.5 * 0.8), "P7 CONTRADICT edge carries the product weight");
        }
    }
    check(contradict_edge, "P7 CONTRADICT is preserved as an explicit edge");

    hub.add_signal(FusionSignal{"e2", "x", 0.7, +1});
    hub.add_signal(FusionSignal{"e2", "y", 0.6, +1});
    check(!hub.verdict("e2").has_contradiction, "P7 agreeing signals are not a contradiction");
    check(hub.verdict("absent").weighted_score == 0.0,
          "P7 an unknown entity is a typed zero verdict");

    constexpr std::size_t kN = 37;  // odd length exercises the scalar tail
    std::vector<std::int16_t> precision(kN);
    std::vector<std::int8_t> polarity(kN);
    std::uint64_t state = 0xf0510ULL;
    for (std::size_t i = 0; i < kN; ++i) {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        precision[i] = static_cast<std::int16_t>(state % 65536u);
        polarity[i] = (state & 1u) ? std::int8_t{1} : std::int8_t{-1};
    }
    const FusionQ16 avx2 = accumulate_evidence_q16(precision.data(), polarity.data(), kN);
    const FusionQ16 scalar =
        accumulate_evidence_q16_scalar(precision.data(), polarity.data(), kN);
    check(avx2.pos_weight == scalar.pos_weight && avx2.neg_weight == scalar.neg_weight &&
              avx2.q16_score == scalar.q16_score &&
              avx2.contradiction == scalar.contradiction,
          "P7 Q16 evidence accumulation AVX2 == scalar oracle");
}

// Every (supporting, refuting) feeder pair must survive as one CONTRADICT edge:
// a conflict is never silently averaged away or dropped.
std::map<std::pair<std::string, std::string>, double> contradict_edges(
    const FusionHub& hub, const std::string& entity, std::uint32_t& supports,
    std::uint32_t& refutes) {
    std::map<std::pair<std::string, std::string>, double> out;
    supports = 0;
    refutes = 0;
    for (const FusionEdge& e : hub.edges()) {
        if (e.entity_id != entity) continue;
        if (e.kind == FusionEdgeKind::Contradicts) {
            out[{e.from_feeder, e.to_feeder}] = e.weight;
        } else if (e.kind == FusionEdgeKind::Supports) {
            ++supports;
        } else if (e.kind == FusionEdgeKind::Refutes) {
            ++refutes;
        }
    }
    return out;
}

void check_p7_contradiction_matrix() {
    FusionHub hub;
    hub.add_signal(FusionSignal{"e1", "s1", 0.9, +1});
    hub.add_signal(FusionSignal{"e1", "s2", 0.7, +1});
    hub.add_signal(FusionSignal{"e1", "r1", 0.8, -1});
    hub.add_signal(FusionSignal{"e1", "r2", 0.6, -1});
    hub.add_signal(FusionSignal{"e1", "r3", 0.5, -1});

    const FusedEntityVerdict v = hub.verdict("e1");
    check(v.supporting == 2 && v.refuting == 3 && v.has_contradiction,
          "P7 2 supporting vs 3 refuting feeders is a contradiction");
    const double pos = 0.9 + 0.7;
    const double neg = 0.8 + 0.6 + 0.5;
    check(close(v.weighted_score, (pos - neg) / (pos + neg)),
          "P7 weighted score == (sum pos - sum neg) / (sum pos + sum neg)");

    std::uint32_t supports = 0;
    std::uint32_t refutes = 0;
    const auto contra = contradict_edges(hub, "e1", supports, refutes);
    check(supports == 2 && refutes == 3, "P7 one Support/Refute edge per feeder");
    check((contra.size() == 2u * 3u) == corrupted(true),
          "P7 every supporting x refuting pair is one CONTRADICT edge (2*3 == 6)");
    bool weights_ok = true;
    bool all_pairs = true;
    for (const auto& [s, ps] : std::vector<std::pair<std::string, double>>{
             {"s1", 0.9}, {"s2", 0.7}}) {
        for (const auto& [r, pr] : std::vector<std::pair<std::string, double>>{
                 {"r1", 0.8}, {"r2", 0.6}, {"r3", 0.5}}) {
            const auto it = contra.find({s, r});
            all_pairs = all_pairs && it != contra.end();
            if (it != contra.end()) weights_ok = weights_ok && close(it->second, ps * pr);
        }
    }
    check(all_pairs, "P7 no support/refute feeder pair is missing from the edge set");
    check(weights_ok, "P7 each CONTRADICT edge carries the product of the two precisions");

    // O(1) dedup per finding fingerprint: the store never grows and every
    // duplicate is exactly one hit.
    const std::size_t records_before = hub.signal_count();
    for (int i = 0; i < 1000; ++i) {
        hub.add_signal(FusionSignal{"e1", "s1", 0.9, +1});
    }
    check(hub.signal_count() == records_before,
          "P7 1000 duplicate findings never grow the accumulator");
    check(hub.dedup_hits() == 1000, "P7 each duplicate finding is exactly one dedup hit");
    std::uint32_t s_after = 0;
    std::uint32_t r_after = 0;
    check(contradict_edges(hub, "e1", s_after, r_after).size() == 6 &&
              hub.verdict("e1").has_contradiction,
          "P7 the conflict survives 1000 dedup updates");

    // Re-ingesting a feeder with the opposite polarity updates the same record:
    // the conflict is recomputed, never left stale and never duplicated.
    hub.add_signal(FusionSignal{"e1", "s2", 0.7, -1});
    const FusedEntityVerdict flipped = hub.verdict("e1");
    check(flipped.supporting == 1 && flipped.refuting == 4 && flipped.has_contradiction,
          "P7 a flipped feeder updates in place (1 support, 4 refute)");
    check(contradict_edges(hub, "e1", s_after, r_after).size() == 4,
          "P7 the CONTRADICT set tracks the current feeders (1*4 == 4)");
    check(hub.dedup_hits() == 1001, "P7 the polarity update is one more dedup hit");
}


void run_p7() {
    std::printf("[P7] Fusion Hub contradiction-as-edge + O(1) dedup + Q16 parity\n");
    check_p7_fusion();
    check_p7_contradiction_matrix();
}

/* ========================================================================== */
/* P8 · Sheaf H1 gap receipt (or typed NODATA)                                */
/* ========================================================================== */

#if CYBER_TEST_HAS_SHEAF

using cyber::kg::InternedCellularSheaf;
using cyber::kg::RestrictionMapId;
using cyber::kg::SheafCohomologyReport;
using cyber::kg::SheafEdge;

RestrictionMapId intern_sheaf_map(InternedCellularSheaf& sheaf,
                                 std::initializer_list<double> values, std::uint16_t rows,
                                 std::uint16_t cols) {
    const std::vector<double> v(values);
    return sheaf.intern_map(std::span<const double>(v), rows, cols);
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

#endif

void check_p8_sheaf() {
#if CYBER_TEST_HAS_SHEAF
    // kernel.shared (abi) is contracted to schema.contract (schema) by a zero
    // restriction, so the abi value can never satisfy the schema contract. A
    // second consistent edge keeps d0 non-trivial.
    InternedCellularSheaf sheaf;
    const std::uint32_t shared = sheaf.intern_node("kernel.shared", "abi", 1);
    const std::uint32_t schema = sheaf.intern_node("schema.contract", "schema", 1);
    const std::uint32_t runtime = sheaf.intern_node("runtime.contract", "runtime", 1);
    const RestrictionMapId zero = intern_sheaf_map(sheaf, {0.0}, 1, 1);
    const RestrictionMapId one = intern_sheaf_map(sheaf, {1.0}, 1, 1);
    sheaf.add_edge(SheafEdge{shared, schema, zero, zero}, "abi->schema");
    sheaf.add_edge(SheafEdge{shared, runtime, one, one}, "abi->runtime");

    const SheafCohomologyReport r = sheaf.compute_cohomology();
    check(r.dim_h0 == 2,
          "P8 the contradiction complex has H0 == 2 (the zero restriction frees abi+schema)");
    check(r.dim_h1 >= 1, "P8 the planted cross-plane contradiction yields H1 >= 1");
    check(!r.h1_clamped, "P8 the default tolerance is not clamped");
    check(!r.obstruction_witnesses.empty(), "P8 the obstruction names a witness");
    if (!r.obstruction_witnesses.empty()) {
        check(contains(r.obstruction_witnesses.front(), "plane_a=abi") &&
                  contains(r.obstruction_witnesses.front(), "node_a=kernel.shared"),
              "P8 the witness names the abi/kernel.shared conflict");
    }
    check(std::isfinite(r.gap0) && r.gap0 >= 0.0, "P8 gap0 is finite and reported");
    check(std::isfinite(r.gap1) && r.gap1 >= 0.0, "P8 gap1 is finite and reported");
    check(std::isfinite(r.complex_error) && r.complex_error <= 1e-12,
          "P8 the complex error ||d1*d0|| is ~0");
    check(r.nodata_reason.empty(), "P8 the dense solve is inside the work cap");
    check((!r.receipt_sha256.empty()) == corrupted(true),
          "P8 the H1 report carries a receipt digest");

    // Control: a consistent identity triangle must stay at H1 == 0.
    InternedCellularSheaf control;
    const std::uint32_t a = control.intern_node("c.a", "core", 2);
    const std::uint32_t b = control.intern_node("c.b", "core", 2);
    const std::uint32_t c = control.intern_node("c.c", "core", 2);
    const RestrictionMapId id2 = intern_sheaf_map(control, {1.0, 0.0, 0.0, 1.0}, 2, 2);
    control.add_edge(SheafEdge{a, b, id2, id2}, "a->b");
    control.add_edge(SheafEdge{b, c, id2, id2}, "b->c");
    control.add_edge(SheafEdge{c, a, id2, id2}, "c->a");
    const SheafCohomologyReport rc = control.compute_cohomology();
    check(rc.dim_h0 == 2, "P8 the consistent triangle has H0 == 2 (one section per stalk dim)");
    check(rc.dim_h1 == 0, "P8 a consistent graph has H1 == 0 (the detector can say no)");
    check(rc.obstruction_witnesses.empty(), "P8 the control invents no witness");
#else
    nodata("P8", "sheaf-not-in-this-binary");
#endif
}

/* ========================================================================== */
/* P8 · Sparse Chebyshev graph wavelets over CSR (O(K|E|), no dense N x N)     */
/* ========================================================================== */

struct CsrOperator {
    std::uint32_t n{0};
    std::vector<std::uint32_t> row_ptr;
    std::vector<std::uint32_t> col_idx;
    std::vector<double> values;
};

// Combinatorial Laplacian: degree on the diagonal, -1 per incident edge.
CsrOperator make_laplacian_csr(
    std::uint32_t n, const std::vector<std::pair<std::uint32_t, std::uint32_t>>& edges) {
    CsrOperator g;
    g.n = n;
    std::vector<std::vector<std::uint32_t>> adj(n);
    for (const auto& [u, v] : edges) {
        adj[u].push_back(v);
        adj[v].push_back(u);
    }
    g.row_ptr.push_back(0);
    for (std::uint32_t u = 0; u < n; ++u) {
        std::sort(adj[u].begin(), adj[u].end());
        g.col_idx.push_back(u);
        g.values.push_back(static_cast<double>(adj[u].size()));
        for (const std::uint32_t v : adj[u]) {
            if (v == u) continue;
            g.col_idx.push_back(v);
            g.values.push_back(-1.0);
        }
        g.row_ptr.push_back(static_cast<std::uint32_t>(g.col_idx.size()));
    }
    return g;
}

std::vector<double> dense_matrix(const CsrOperator& g) {
    std::vector<double> a(static_cast<std::size_t>(g.n) * g.n, 0.0);
    for (std::uint32_t r = 0; r < g.n; ++r) {
        for (std::uint32_t e = g.row_ptr[r]; e < g.row_ptr[r + 1]; ++e) {
            a[static_cast<std::size_t>(r) * g.n + g.col_idx[e]] += g.values[e];
        }
    }
    return a;
}

std::vector<double> dense_matvec(const std::vector<double>& a, std::uint32_t n,
                                 const std::vector<double>& x) {
    std::vector<double> y(n, 0.0);
    for (std::uint32_t i = 0; i < n; ++i) {
        double acc = 0.0;
        for (std::uint32_t j = 0; j < n; ++j) acc += a[static_cast<std::size_t>(i) * n + j] * x[j];
        y[i] = acc;
    }
    return y;
}

// Dense reference recurrence T_k(L~)f, L~ = (2L - lmax I)/lmax. This is the
// oracle only: the shipped kernel never forms an N x N matrix.
std::vector<double> dense_chebyshev_scales(const CsrOperator& g,
                                           const std::vector<double>& f,
                                           std::uint32_t order, double lmax) {
    const std::uint32_t n = g.n;
    std::vector<double> lt = dense_matrix(g);
    for (std::uint32_t i = 0; i < n; ++i) {
        for (std::uint32_t j = 0; j < n; ++j) lt[static_cast<std::size_t>(i) * n + j] *= 2.0 / lmax;
        lt[static_cast<std::size_t>(i) * n + i] -= 1.0;
    }
    std::vector<std::vector<double>> s(order, std::vector<double>(n));
    s[0] = f;
    if (order > 1) s[1] = dense_matvec(lt, n, s[0]);
    for (std::uint32_t k = 2; k < order; ++k) {
        const std::vector<double> t = dense_matvec(lt, n, s[k - 1]);
        for (std::uint32_t i = 0; i < n; ++i) s[k][i] = 2.0 * t[i] - s[k - 2][i];
    }
    std::vector<double> flat;
    flat.reserve(static_cast<std::size_t>(order) * n);
    for (const auto& scale : s) flat.insert(flat.end(), scale.begin(), scale.end());
    return flat;
}

double max_abs_diff(const std::vector<double>& a, const std::vector<double>& b) {
    double d = 0.0;
    for (std::size_t i = 0; i < a.size(); ++i) d = std::max(d, std::fabs(a[i] - b[i]));
    return d;
}

double norm2(const double* v, std::uint32_t n) {
    double s = 0.0;
    for (std::uint32_t i = 0; i < n; ++i) s += v[i] * v[i];
    return std::sqrt(s);
}

void check_p8_chebyshev_case(const char* label, const CsrOperator& g,
                             const std::vector<double>& f, std::uint32_t order,
                             double lmax) {
    const std::uint32_t n = g.n;
    std::vector<double> avx2(static_cast<std::size_t>(order) * n);
    std::vector<double> scalar(static_cast<std::size_t>(order) * n);
    std::uint64_t touched_avx = 0;
    std::uint64_t touched_scalar = 0;
    chebyshev_wavelet_transform(n, g.row_ptr.data(), g.col_idx.data(), g.values.data(),
                                f.data(), order, lmax, avx2.data(), true, &touched_avx);
    chebyshev_wavelet_transform(n, g.row_ptr.data(), g.col_idx.data(), g.values.data(),
                                f.data(), order, lmax, scalar.data(), false, &touched_scalar);

    const std::uint64_t nnz = g.col_idx.size();
    check(touched_avx == static_cast<std::uint64_t>(order - 1) * nnz &&
              touched_scalar == touched_avx,
          std::string("P8 ") + label + " touches exactly (K-1)*nnz nonzeros (O(K|E|))");
    check(std::memcmp(avx2.data(), scalar.data(), avx2.size() * sizeof(double)) == 0,
          std::string("P8 ") + label + " AVX2 wavelet scales == scalar bit-for-bit");

    const std::vector<double> oracle = dense_chebyshev_scales(g, f, order, lmax);
    check(max_abs_diff(avx2, oracle) <= 1e-12,
          std::string("P8 ") + label + " Chebyshev scales == dense reference recurrence");

    const double f_norm = norm2(f.data(), n);
    bool non_expanding = true;
    for (std::uint32_t k = 0; k < order; ++k) {
        non_expanding = non_expanding &&
                        norm2(avx2.data() + static_cast<std::size_t>(k) * n, n) <=
                            f_norm * (1.0 + 1e-12);
    }
    check(non_expanding, std::string("P8 ") + label + " every |T_k(L~)f| <= |f|");

    std::vector<double> y_avx(n);
    std::vector<double> y_scalar(n);
    csr_spmv_avx2(n, g.row_ptr.data(), g.col_idx.data(), g.values.data(), f.data(),
                  y_avx.data());
    csr_spmv_scalar(n, g.row_ptr.data(), g.col_idx.data(), g.values.data(), f.data(),
                    y_scalar.data());
    check(std::memcmp(y_avx.data(), y_scalar.data(), n * sizeof(double)) == 0,
          std::string("P8 ") + label + " AVX2 CSR SpMV == scalar FMA oracle bit-for-bit");
    const std::vector<double> y_dense = dense_matvec(dense_matrix(g), n, f);
    check(max_abs_diff(y_avx, y_dense) <= 1e-12,
          std::string("P8 ") + label + " CSR SpMV == dense matvec");
}

void check_p8_chebyshev() {
    std::printf("[P8] sparse Chebyshev graph wavelets (O(K|E|) over CSR)\n");

    // 6-cycle: Laplacian spectral radius is exactly 4.
    const CsrOperator c6 = make_laplacian_csr(
        6, {{0, 1}, {1, 2}, {2, 3}, {3, 4}, {4, 5}, {5, 0}});
    const std::vector<double> f6{1.0, -2.0, 3.0, 0.5, -1.0, 4.0};
    check_p8_chebyshev_case("C6", c6, f6, 5, 4.0);

    // Gershgorin auto-selection reproduces the explicit 4.0 exactly on C6.
    std::vector<double> explicit_scales(5 * 6);
    std::vector<double> auto_scales(5 * 6);
    chebyshev_wavelet_transform(6, c6.row_ptr.data(), c6.col_idx.data(), c6.values.data(),
                                f6.data(), 5, 4.0, explicit_scales.data(), true);
    chebyshev_wavelet_transform(6, c6.row_ptr.data(), c6.col_idx.data(), c6.values.data(),
                                f6.data(), 5, 0.0, auto_scales.data(), true);
    check(explicit_scales == auto_scales,
          "P8 the Gershgorin lambda_max equals the exact C6 spectral radius");

    // 4-star: Gershgorin (8) is a valid but loose bound; the recurrence must
    // still match the dense oracle and stay non-expanding.
    const CsrOperator star =
        make_laplacian_csr(5, {{0, 1}, {0, 2}, {0, 3}, {0, 4}});
    const std::vector<double> f5{0.25, -1.0, 2.0, 0.0, 1.5};
    check_p8_chebyshev_case("K1,4", star, f5, 7, 8.0);

    // Order 1 is exactly T_0 == f; a zero signal is a typed zero, not NaN.
    std::vector<double> t0(5);
    chebyshev_wavelet_transform(5, star.row_ptr.data(), star.col_idx.data(),
                                star.values.data(), f5.data(), 1, 0.0, t0.data(), true);
    check(t0 == f5, "P8 order 1 returns exactly T_0 f == f");
}

/* ========================================================================== */
/* P8 · Exact 16-point Q4 FWHT16 + Parseval / Dirichlet receipts              */
/* ========================================================================== */

void check_p8_fwht16() {
    std::printf("[P8] exact 16-pt Q4 FWHT16 (Parseval + Dirichlet receipts)\n");

    std::int64_t in_i[16];
    for (int i = 0; i < 16; ++i) in_i[i] = static_cast<std::int64_t>(i) - 7;  // -7..8

    std::int64_t out_i[16];
    std::int64_t ref_i[16];
    fwht16_scalar_i64(in_i, out_i);
    for (int s = 0; s < 16; ++s) {
        std::int64_t acc = 0;
        for (int x = 0; x < 16; ++x) {
            acc += (__builtin_popcount(static_cast<unsigned>(s & x)) & 1) ? -in_i[x] : in_i[x];
        }
        ref_i[s] = acc;
    }
    check(std::memcmp(out_i, ref_i, sizeof(out_i)) == 0,
          "P8 FWHT16 integer butterfly == direct Hadamard matrix product");

    double in_d[16];
    double out_s[16];
    double out_a[16];
    for (int i = 0; i < 16; ++i) in_d[i] = static_cast<double>(in_i[i]);
    fwht16_scalar_f64(in_d, out_s);
    fwht16_avx2_f64(in_d, out_a);
    check(std::memcmp(out_s, out_a, sizeof(out_s)) == 0,
          "P8 AVX2 FWHT16 butterfly == scalar bit-for-bit");
    bool f64_matches_int = true;
    for (int i = 0; i < 16; ++i) f64_matches_int = f64_matches_int && (out_s[i] == static_cast<double>(out_i[i]));
    check(f64_matches_int, "P8 the f64 butterfly reproduces the exact integer transform");

    const Fwht16Receipt ri = fwht16_receipt_i64(in_i);
    check(ri.parseval_exact == corrupted(true),
          "P8 Parseval receipt: ||H16 x||^2 == 16 ||x||^2 exactly");
    check(ri.norm_out == 16.0 * ri.norm_in, "P8 the receipt reports the exact norm ratio 16");
    double band_sum = 0.0;
    for (const double e : ri.band_energy) band_sum += e;
    check(close(band_sum, ri.norm_in), "P8 band energies sum to ||x||^2");
    check(ri.dirichlet_consistent,
          "P8 Dirichlet energy from the 2|S| spectrum == the 32-edge sum");

    // Q4 Laplacian spectrum: eigenvalue 2|S| with multiplicities 1,4,6,4,1.
    double lap[16][16] = {};
    for (int u = 0; u < 16; ++u) {
        lap[u][u] = 4.0;
        for (int b = 0; b < 4; ++b) lap[u][u ^ (1 << b)] -= 1.0;
    }
    std::array<int, 5> multiplicities{};
    bool eigen_relation = true;
    for (int s = 0; s < 16; ++s) {
        ++multiplicities[static_cast<std::size_t>(__builtin_popcount(static_cast<unsigned>(s)))];
        for (int u = 0; u < 16; ++u) {
            double lu = 0.0;
            for (int v = 0; v < 16; ++v) {
                const double chi = (__builtin_popcount(static_cast<unsigned>(s & v)) & 1) ? -1.0 : 1.0;
                lu += lap[u][v] * chi;
            }
            const double want = 2.0 * __builtin_popcount(static_cast<unsigned>(s)) *
                                ((__builtin_popcount(static_cast<unsigned>(s & u)) & 1) ? -1.0 : 1.0);
            eigen_relation = eigen_relation && std::fabs(lu - want) <= 1e-12;
        }
    }
    check(eigen_relation, "P8 L_Q4 chi_S == 2|S| chi_S for every character");
    check((multiplicities == std::array<int, 5>{1, 4, 6, 4, 1}),
          "P8 the Q4 Laplacian multiplicities are exactly 1,4,6,4,1");

    double g[16] = {0.5, -1.25, 2.0, 0.0, -3.5, 1.0, 0.75, -0.25,
                    4.0, -2.0, 1.5, 0.0, -0.5, 2.5, -1.5, 0.25};
    const Fwht16Receipt rg = fwht16_receipt_f64(g);
    check(rg.parseval_exact, "P8 f64 Parseval residual is inside the receipt tolerance");
    check(rg.dirichlet_consistent, "P8 f64 Dirichlet spectrum == edge sum");
}

/* ========================================================================== */
/* P8 · Bounded F2 Vietoris-Rips persistence (clearing + Euler identity)     */
/* ========================================================================== */

std::vector<double> distance_matrix(const std::vector<std::array<double, 2>>& points) {
    const std::size_t n = points.size();
    std::vector<double> d(n * n, 0.0);
    for (std::size_t i = 0; i < n; ++i) {
        for (std::size_t j = i + 1; j < n; ++j) {
            const double dx = points[i][0] - points[j][0];
            const double dy = points[i][1] - points[j][1];
            const double v = std::sqrt(dx * dx + dy * dy);
            d[i * n + j] = v;
            d[j * n + i] = v;
        }
    }
    return d;
}

std::uint32_t f2_rank_reference(std::vector<std::vector<std::uint64_t>> columns,
                               std::size_t nrows) {
    std::vector<std::vector<std::uint64_t>> basis(nrows);
    std::uint32_t rank = 0;
    for (auto& c : columns) {
        for (;;) {
            const std::uint32_t p = f2_low_bit(c.data(), c.size());
            if (p == 0xFFFFFFFFu) break;
            if (basis[p].empty()) {
                basis[p] = c;
                ++rank;
                break;
            }
            for (std::size_t w = 0; w < c.size(); ++w) c[w] ^= basis[p][w];
        }
    }
    return rank;
}

// Independent judge of the final complex: beta_d = count_d - rank(d) - rank(d+1).
struct ComplexBetti {
    std::array<std::uint32_t, 4> count{};
    std::array<std::uint32_t, 4> beta{};
};

ComplexBetti reference_final_complex_betti(const std::vector<P8Simplex>& simplices) {
    ComplexBetti r;
    std::array<std::map<std::array<std::uint32_t, 4>, std::uint32_t>, 4> index;
    for (const P8Simplex& s : simplices) index[s.dim][s.verts] = 0;
    for (std::uint32_t d = 0; d < 4; ++d) {
        std::uint32_t next = 0;
        for (auto& [verts, pos] : index[d]) {
            pos = next++;
        }
        r.count[d] = next;
    }

    std::array<std::uint32_t, 4> rank{};
    for (std::uint32_t d = 1; d < 4; ++d) {
        const std::size_t words = (r.count[d - 1] + 63) / 64;
        std::vector<std::vector<std::uint64_t>> columns;
        for (const P8Simplex& s : simplices) {
            if (s.dim != d) continue;
            std::vector<std::uint64_t> column(words, 0);
            for (std::uint32_t drop = 0; drop <= d; ++drop) {
                P8Simplex face;
                face.dim = static_cast<std::uint8_t>(d - 1);
                std::uint32_t w = 0;
                for (std::uint32_t k = 0; k <= d; ++k) {
                    if (k != drop) face.verts[w++] = s.verts[k];
                }
                column[index[d - 1].at(face.verts) / 64] |=
                    1ull << (index[d - 1].at(face.verts) % 64);
            }
            columns.push_back(std::move(column));
        }
        rank[d] = f2_rank_reference(std::move(columns), r.count[d - 1]);
    }
    for (std::uint32_t d = 0; d < 4; ++d) {
        const std::uint32_t rank_next = (d < 3) ? rank[d + 1] : 0u;
        r.beta[d] = r.count[d] - rank[d] - rank_next;
    }
    return r;
}

std::uint32_t union_find_components(const std::vector<P8Simplex>& simplices) {
    std::map<std::uint32_t, std::uint32_t> parent;
    const auto find = [&parent](std::uint32_t x) {
        auto it = parent.find(x);
        if (it == parent.end()) return x;
        while (it->second != x) {
            x = it->second;
            it = parent.find(x);
        }
        return x;
    };
    for (const P8Simplex& s : simplices) {
        if (s.dim == 0) parent.emplace(s.verts[0], s.verts[0]);
    }
    for (const P8Simplex& s : simplices) {
        if (s.dim != 1) continue;
        const std::uint32_t a = find(s.verts[0]);
        const std::uint32_t b = find(s.verts[1]);
        if (a != b) parent[a] = b;
    }
    std::uint32_t components = 0;
    for (const auto& [v, p] : parent) {
        (void)p;
        if (find(v) == v) ++components;
    }
    return components;
}

bool same_barcodes(const std::vector<P8PersistenceBar>& a,
                   const std::vector<P8PersistenceBar>& b) {
    if (a.size() != b.size()) return false;
    const auto key = [](const P8PersistenceBar& bar) {
        return std::array<double, 3>{static_cast<double>(bar.dim), bar.birth, bar.death};
    };
    std::vector<std::array<double, 3>> ka;
    std::vector<std::array<double, 3>> kb;
    for (std::size_t i = 0; i < a.size(); ++i) {
        ka.push_back(key(a[i]));
        kb.push_back(key(b[i]));
    }
    std::sort(ka.begin(), ka.end());
    std::sort(kb.begin(), kb.end());
    return ka == kb;
}

void check_p8_persistence_case(const char* label, const std::vector<double>& dist,
                               std::uint32_t n, double threshold,
                               const std::array<std::uint32_t, 4>& want_betti) {
    const std::vector<P8Simplex> simplices = build_vietoris_rips(n, dist.data(), threshold);
    const P8PersistenceReport rep = persistent_cohomology_f2(simplices, true, true);
    check(rep.nodata_reason.empty(), std::string("P8 ") + label + " is a valid filtration");
    check(rep.betti == want_betti, std::string("P8 ") + label + " has the expected Betti vector");
    check(rep.euler_consistent,
          std::string("P8 ") + label + " satisfies chi == b0-b1+b2-b3 identically");

    const ComplexBetti oracle = reference_final_complex_betti(simplices);
    check(oracle.beta == rep.betti,
          std::string("P8 ") + label + " Betti numbers == independent rank oracle");
    check(union_find_components(simplices) == rep.betti[0],
          std::string("P8 ") + label + " beta0 == streaming union-find judge");

    const P8PersistenceReport control = persistent_cohomology_f2(simplices, false, true);
    check(control.betti == rep.betti && same_barcodes(control.bars, rep.bars),
          std::string("P8 ") + label + " clearing changes no barcode");
    check(control.columns_cleared == 0,
          std::string("P8 ") + label + " the no-clearing control never clears");

    const P8PersistenceReport scalar = persistent_cohomology_f2(simplices, true, false);
    check(scalar.betti == rep.betti && same_barcodes(scalar.bars, rep.bars),
          std::string("P8 ") + label + " AVX2 XOR reduction == scalar barcode");
}

void check_p8_vr_persistence() {
    std::printf("[P8] bounded F2 Vietoris-Rips persistence (clearing + Euler identity)\n");

    // Planted non-trivial cycle: unit square, threshold below the diagonals.
    const std::vector<std::array<double, 2>> square = {{0, 0}, {1, 0}, {1, 1}, {0, 1}};
    const std::vector<double> d_square = distance_matrix(square);
    check_p8_persistence_case("square@1.1", d_square, 4, 1.1, {1, 1, 0, 0});

    // Contractible control: equilateral triangle fills at threshold 1.1.
    const std::vector<std::array<double, 2>> tri = {{0, 0}, {1, 0}, {0.5, std::sqrt(3.0) / 2.0}};
    const std::vector<double> d_tri = distance_matrix(tri);
    check_p8_persistence_case("triangle@1.1", d_tri, 3, 1.1, {1, 0, 0, 0});

    // Hollow octahedron (6 points on the axes): the VR complex is S^2, so
    // beta2 == 1 and no 3-simplex can exist.
    std::vector<double> d_octa(static_cast<std::size_t>(6) * 6, 0.0);
    // Distances between all pairs are sqrt(2) except the three antipodal
    // pairs, which are 2.
    for (int i = 0; i < 6; ++i) {
        for (int j = i + 1; j < 6; ++j) {
            const bool antipodal = (i / 2 == j / 2) && (i % 2 != j % 2);
            const double v = antipodal ? 2.0 : std::sqrt(2.0);
            d_octa[static_cast<std::size_t>(i) * 6 + j] = v;
            d_octa[static_cast<std::size_t>(j) * 6 + i] = v;
        }
    }
    check_p8_persistence_case("octahedron@1.5", d_octa, 6, 1.5, {1, 0, 1, 0});

    // Same square above the diagonal: the H1 class is born at 1.0 and dies at
    // the diagonal sqrt(2), leaving beta1 == 0. This checks the pairing, not
    // just the final Betti numbers.
    const P8PersistenceReport filled = persistent_cohomology_f2(
        build_vietoris_rips(4, d_square.data(), 1.5), true, true);
    check(filled.betti[1] == 0, "P8 the square fills in: beta1 == 0 above the diagonal");
    bool paired = false;
    for (const P8PersistenceBar& bar : filled.bars) {
        if (bar.dim == 1 && !bar.essential() && close(bar.birth, 1.0)) {
            paired = true;
            check(close(bar.death, std::sqrt(2.0)),
                  "P8 the H1 class is paired birth=1.0 -> death=sqrt(2)");
        }
    }
    check(paired, "P8 the H1 class dies with a finite persistence pair");

    // Clearing is non-vacuous on the octahedron complex.
    const std::vector<P8Simplex> octa_simplices = build_vietoris_rips(6, d_octa.data(), 1.5);
    const P8PersistenceReport cleared = persistent_cohomology_f2(octa_simplices, true, true);
    check(cleared.columns_cleared > 0,
          "P8 clearing actually skips columns on the octahedron (non-vacuous)");

    // Typed absence: above the bounded work cap the reduction refuses.
    std::vector<double> d_big(static_cast<std::size_t>(30) * 30, 1.0);
    for (int i = 0; i < 30; ++i) d_big[static_cast<std::size_t>(i) * 30 + i] = 0.0;
    const P8PersistenceReport too_big = persistent_cohomology_f2(
        build_vietoris_rips(30, d_big.data(), 1.5), true, true);
    check(!too_big.nodata_reason.empty() &&
              too_big.nodata_reason == "NODATA:complex-exceeds-bounded-simplex-cap",
          "P8 an unbounded complex is typed NODATA, never a fake zero");

    // 256-bit XOR parity on a ragged word count.
    std::uint64_t xa[13];
    std::uint64_t xb[13];
    std::uint64_t xc[13];
    std::uint64_t state = 0xabcdef01u;
    for (int i = 0; i < 13; ++i) {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        xa[i] = state;
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        xb[i] = state;
        xc[i] = xa[i];
    }
    f2_xor_scalar(xa, xb, 13);
    f2_xor_avx2(xc, xb, 13);
    check(std::memcmp(xa, xc, sizeof(xa)) == 0,
          "P8 256-bit F2 column XOR == scalar over a ragged word count");
}

void run_p8() {
    std::printf("[P8] interned cellular sheaf H1 gap receipt\n");
    check_p8_sheaf();
    check_p8_chebyshev();
    check_p8_fwht16();
    check_p8_vr_persistence();
}

/* ========================================================================== */
/* P9 · int8 dot AVX2 == scalar + link repair after delete                    */
/* ========================================================================== */

std::int8_t next_i8(std::uint64_t& state) {
    state = state * 6364136223846793005ULL + 1442695040888963407ULL;
    return static_cast<std::int8_t>(state & 0xffu);
}

void check_p9_dot_parity() {
    std::uint64_t state = 0x1234u;
    for (const std::size_t dim :
         {std::size_t{1}, std::size_t{7}, std::size_t{31}, std::size_t{32},
          std::size_t{33}, std::size_t{64}, std::size_t{127}, std::size_t{256}}) {
        std::vector<std::int8_t> a(dim);
        std::vector<std::int8_t> b(dim);
        for (std::size_t i = 0; i < dim; ++i) {
            a[i] = next_i8(state);
            b[i] = next_i8(state);
        }
        check(OnlineHnswQ8::dot_i8_avx2(a.data(), b.data(), dim) ==
                  OnlineHnswQ8::dot_i8_scalar(a.data(), b.data(), dim),
              "P9 int8 dot AVX2 == scalar at dim " + std::to_string(dim));
    }

    std::vector<std::int8_t> a(33);
    std::vector<std::int8_t> b(33);
    for (std::size_t i = 0; i < a.size(); ++i) {
        a[i] = next_i8(state);
        b[i] = next_i8(state);
    }
    check(OnlineHnswQ8::dot_i8_avx2(a.data(), b.data(), a.size()) ==
              corrupted(OnlineHnswQ8::dot_i8_scalar(a.data(), b.data(), a.size())),
          "P9 the odd-length int8 dot is bit-exact under AVX2");
}

struct RepairMetrics {
    bool   removed{false};
    bool   contained_after{false};
    bool   hub_excised{false};
    bool   tombstone_kept_hub{false};
    std::size_t alive{0};
    std::size_t search_results{0};
    bool   search_clean{false};
};

RepairMetrics run_link_repair(Q8DeletePolicy policy) {
    constexpr std::uint32_t kDim = 8;
    constexpr std::uint32_t kCluster = 18;
    constexpr std::uint32_t kHub = 0;

    std::vector<std::vector<std::int8_t>> data;
    data.push_back(std::vector<std::int8_t>(kDim, 0));  // hub at the origin
    for (std::uint32_t i = 0; i < kCluster; ++i) {
        data.push_back(std::vector<std::int8_t>(
            kDim, static_cast<std::int8_t>(-100 + static_cast<int>(i % 5))));
    }
    for (std::uint32_t i = 0; i < kCluster; ++i) {
        data.push_back(std::vector<std::int8_t>(
            kDim, static_cast<std::int8_t>(100 - static_cast<int>(i % 5))));
    }

    Q8HnswConfig cfg;
    cfg.dim = kDim;
    cfg.M = 4;
    cfg.Mmax0 = 8;
    cfg.ef_construction = 64;
    cfg.ef_search = 64;
    cfg.seed = 0x9999u;
    cfg.delete_policy = policy;

    OnlineHnswQ8 index(cfg);
    bool inserted = true;
    for (std::uint32_t i = 0; i < data.size(); ++i) {
        inserted = index.upsert(i, data[i].data()) && inserted;
    }

    RepairMetrics m;
    m.removed = inserted && index.remove(kHub);
    m.contained_after = index.contains(kHub);
    m.alive = index.size();

    bool excised = true;
    bool retained = false;
    for (std::uint32_t id = 1; id < data.size(); ++id) {
        for (std::uint32_t nb : index.neighbors(id)) {
            if (nb != kHub) continue;
            if (policy == Q8DeletePolicy::Repair) {
                excised = false;
            } else {
                retained = true;
            }
        }
    }
    m.hub_excised = excised;
    m.tombstone_kept_hub = retained;

    const auto hits = index.search(data[1].data(), 4);
    m.search_results = hits.size();
    m.search_clean = std::none_of(hits.begin(), hits.end(),
                                  [](const std::pair<std::uint32_t, std::int32_t>& hit) {
                                      return hit.first == kHub;
                                  });
    return m;
}

void check_p9_repair() {
    const RepairMetrics repair = run_link_repair(Q8DeletePolicy::Repair);
    const RepairMetrics tombstone = run_link_repair(Q8DeletePolicy::Tombstone);

    check(repair.removed && !repair.contained_after,
          "P9 the hub is physically removed and no longer contained");
    check(repair.alive == 36 && tombstone.alive == 36,
          "P9 both policies drop the hub from the live count");
    check(repair.hub_excised, "P9 repair excises the hub from every surviving adjacency list");
    check(tombstone.tombstone_kept_hub,
          "P9 non-vacuity: the tombstone oracle leaves the dead hub link in place");
    check(repair.search_results == 4 && repair.search_clean,
          "P9 search after repair returns k live neighbours and never the victim");
}

struct Dsu {
    std::vector<std::uint32_t> parent;
    explicit Dsu(std::uint32_t n) : parent(n) { std::iota(parent.begin(), parent.end(), 0u); }
    std::uint32_t find(std::uint32_t x) {
        while (parent[x] != x) {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        return x;
    }
    void unite(std::uint32_t a, std::uint32_t b) {
        a = find(a);
        b = find(b);
        if (a != b) parent[a] = b;
    }
};

struct Connectivity {
    std::uint32_t alive{0};
    std::uint32_t components{0};
    std::uint32_t largest{0};
};

// Connected components of the level-0 graph over live ids. A dead node is not
// a hop (it is excluded from the vertex set, so its links are ignored).
Connectivity measure_connectivity(const OnlineHnswQ8& index, std::uint32_t node_count,
                                  std::uint32_t exclude = 0xFFFFFFFFu) {
    std::map<std::uint32_t, std::uint32_t> pos;
    for (std::uint32_t id = 0; id < node_count; ++id) {
        if (id == exclude || !index.contains(id)) continue;
        pos[id] = static_cast<std::uint32_t>(pos.size());
    }
    Connectivity out;
    out.alive = static_cast<std::uint32_t>(pos.size());
    Dsu dsu(out.alive);
    for (const auto& [id, p] : pos) {
        for (const std::uint32_t nb : index.neighbors(id, 0)) {
            const auto it = pos.find(nb);
            if (it != pos.end()) dsu.unite(p, it->second);
        }
    }
    std::map<std::uint32_t, std::uint32_t> sizes;
    for (std::uint32_t i = 0; i < out.alive; ++i) ++sizes[dsu.find(i)];
    out.components = static_cast<std::uint32_t>(sizes.size());
    for (const auto& [root, size] : sizes) {
        (void)root;
        out.largest = std::max(out.largest, size);
    }
    return out;
}

void check_p9_recall() {
    constexpr std::uint32_t kDim = 32;
    constexpr std::uint32_t kN = 2000;
    constexpr std::uint32_t kQueries = 100;
    constexpr std::size_t kK = 10;

    Q8HnswConfig cfg;
    cfg.dim = kDim;
    cfg.M = 8;
    cfg.Mmax0 = 16;
    cfg.ef_construction = 64;
    cfg.ef_search = 64;
    cfg.seed = 42;
    OnlineHnswQ8 index(cfg);

    // Symmetric int8 quantization of float vectors: scale = 127 / max|x|.
    std::vector<std::vector<std::int8_t>> data(kN, std::vector<std::int8_t>(kDim));
    std::uint64_t state = 12345;
    for (std::uint32_t i = 0; i < kN; ++i) {
        std::vector<double> f(kDim);
        double max_abs = 0.0;
        for (double& x : f) {
            state = state * 6364136223846793005ULL + 1442695040888963407ULL;
            x = static_cast<double>(state >> 11) * (1.0 / 9007199254740992.0) * 2.0 - 1.0;
            max_abs = std::max(max_abs, std::fabs(x));
        }
        const double scale = max_abs > 0.0 ? 127.0 / max_abs : 0.0;
        for (std::uint32_t d = 0; d < kDim; ++d) {
            data[i][d] = static_cast<std::int8_t>(
                std::clamp<long>(std::lround(f[d] * scale), -127, 127));
        }
    }
    bool inserted = true;
    for (std::uint32_t i = 0; i < kN; ++i) inserted = inserted && index.upsert(i, data[i].data());
    check(inserted && index.size() == kN,
          "P9 all 2000 quantized vectors are in the HNSW index");

    std::uint32_t hits = 0;
    bool results_valid = true;
    for (std::uint32_t qi = 0; qi < kQueries; ++qi) {
        const std::uint32_t q = (qi * 37 + 11) % kN;
        std::vector<std::pair<std::int32_t, std::uint32_t>> all;
        all.reserve(kN);
        for (std::uint32_t i = 0; i < kN; ++i) {
            all.emplace_back(
                OnlineHnswQ8::dot_i8_scalar(data[q].data(), data[i].data(), kDim), i);
        }
        std::partial_sort(all.begin(), all.begin() + kK, all.end(),
                          [](const auto& a, const auto& b) {
                              if (a.first != b.first) return a.first > b.first;
                              return a.second < b.second;
                          });
        std::set<std::uint32_t> truth;
        for (std::size_t i = 0; i < kK; ++i) truth.insert(all[i].second);

        const auto found = index.search(data[q].data(), kK);
        std::set<std::uint32_t> seen;
        for (const auto& [id, score] : found) {
            (void)score;
            if (!index.contains(id) || !seen.insert(id).second) results_valid = false;
            if (truth.count(id)) ++hits;
        }
    }
    const double recall = static_cast<double>(hits) / (kQueries * kK);
    check(results_valid, "P9 every returned neighbour is live and distinct");
    check((recall >= 0.90) == corrupted(true),
          "P9 int8 HNSW recall@10 >= 0.90 vs brute force on 2000 vectors (measured " +
              std::to_string(recall) + ")");
    std::printf("[P9] recall@10 = %.4f over %u queries x %zu neighbours\n", recall, kQueries,
                kK);
}

void check_p9_connectivity() {
    constexpr std::uint32_t kDim = 8;
    constexpr std::uint32_t kCluster = 8;
    constexpr std::uint32_t kHub = 8;  // ids 0..7 A, 8 hub, 9..16 B
    constexpr std::uint32_t kNodes = 2 * kCluster + 1;

    std::vector<std::vector<std::int8_t>> data;
    for (std::uint32_t i = 0; i < kCluster; ++i) {
        data.emplace_back(kDim, static_cast<std::int8_t>(-100 + static_cast<int>(i % 3)));
    }
    data.emplace_back(kDim, 0);
    for (std::uint32_t i = 0; i < kCluster; ++i) {
        data.emplace_back(kDim, static_cast<std::int8_t>(100 - static_cast<int>(i % 3)));
    }

    const auto build = [&](Q8DeletePolicy policy) {
        Q8HnswConfig cfg;
        cfg.dim = kDim;
        cfg.M = 4;
        cfg.Mmax0 = 8;
        cfg.ef_construction = 32;
        cfg.ef_search = 32;
        cfg.seed = 0x321;
        cfg.delete_policy = policy;
        OnlineHnswQ8 index(cfg);
        for (std::uint32_t i = 0; i < kNodes; ++i) index.upsert(i, data[i].data());
        return index;
    };

    OnlineHnswQ8 before_index = build(Q8DeletePolicy::Repair);
    const Connectivity before = measure_connectivity(before_index, kNodes);
    check(before.alive == kNodes && before.components == 1,
          "P9 the fixture graph is connected before the delete");

    // Independent articulation-point search: a vertex whose removal increases
    // the component count.
    std::vector<std::uint32_t> articulation;
    for (std::uint32_t v = 0; v < kNodes; ++v) {
        if (measure_connectivity(before_index, kNodes, v).components > before.components) {
            articulation.push_back(v);
        }
    }
    check(articulation == std::vector<std::uint32_t>({kHub}),
          "P9 the hub is the unique articulation point of the fixture");

    OnlineHnswQ8 repair = build(Q8DeletePolicy::Repair);
    OnlineHnswQ8 tombstone = build(Q8DeletePolicy::Tombstone);
    check(repair.remove(kHub) && tombstone.remove(kHub),
          "P9 both policies report the hub as removed");
    check(!repair.contains(kHub) && !tombstone.contains(kHub),
          "P9 the hub is not contained after either delete");

    const Connectivity repaired = measure_connectivity(repair, kNodes);
    const Connectivity tombstoned = measure_connectivity(tombstone, kNodes);
    check(repaired.alive == kNodes - 1 && repaired.components == 1 &&
              repaired.largest == repaired.alive,
          "P9 repair keeps the graph connected: every survivor reachable (" +
              std::to_string(repaired.largest) + "/" + std::to_string(repaired.alive) +
              ", components=" + std::to_string(repaired.components) + ")");
    check(tombstoned.alive == kNodes - 1 && tombstoned.components >= 2 &&
              tombstoned.largest < tombstoned.alive,
          "P9 the tombstone control fragments the graph (" + std::to_string(tombstoned.largest) +
              "/" + std::to_string(tombstoned.alive) +
              ", components=" + std::to_string(tombstoned.components) + ")");

    // Non-vacuity: the tombstone oracle leaves links to the dead hub, repair
    // excises them.
    const auto dead_links = [&](const OnlineHnswQ8& index) {
        std::uint32_t count = 0;
        for (std::uint32_t id = 0; id < kNodes; ++id) {
            if (id == kHub || !index.contains(id)) continue;
            for (const std::uint32_t nb : index.neighbors(id, 0)) {
                if (nb == kHub) ++count;
            }
        }
        return count;
    };
    check(dead_links(repair) == 0 && dead_links(tombstone) > 0,
          "P9 repair excises dead links while the tombstone oracle retains them");
    std::printf("[P9] connectivity after hub delete: repair %u/%u components=%u; "
                "tombstone %u/%u components=%u\n",
                repaired.largest, repaired.alive, repaired.components, tombstoned.largest,
                tombstoned.alive, tombstoned.components);
}

void run_p9() {
    std::printf("[P9] int8 dot AVX2 == scalar + link repair after delete\n");
    check_p9_dot_parity();
    check_p9_repair();
    check_p9_recall();
    check_p9_connectivity();
}

/* ========================================================================== */
/* Case dispatch                                                              */
/* ========================================================================== */

struct CaseEntry {
    const char* name;
    void (*fn)();
    bool in_default_run;
};

const CaseEntry kCases[] = {
    {"P1", run_p1, true},
    {"P2", run_p2, true},
    {"P3", run_p3, true},
    {"P4", run_p4, true},
    {"P5", run_p5, true},
    {"P6", run_p6, true},
    {"P7", run_p7, true},
    {"P8", run_p8, true},
    {"P9", run_p9, true},
    {"mmap_1byte_tamper_fail_closed", run_store_tamper_case, false},
};

const CaseEntry* find_case(std::string_view name) {
    for (const CaseEntry& entry : kCases) {
        if (name == entry.name) return &entry;
    }
    // Accept p1..p9 in any case.
    std::string upper(name);
    for (char& c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    for (const CaseEntry& entry : kCases) {
        if (upper == entry.name) return &entry;
    }
    return nullptr;
}

}  // namespace

int main(int argc, char** argv) {
    std::string selected;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--case" && i + 1 < argc) {
            selected = argv[++i];
        } else if (arg == "--break") {
            g_break = true;
        } else if (arg == "--help") {
            std::printf(
                "usage: %s [--case P1..P9|mmap_1byte_tamper_fail_closed] [--break]\n",
                argv[0]);
            return 0;
        } else {
            std::printf("unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    if (!selected.empty()) {
        const CaseEntry* entry = find_case(selected);
        if (entry == nullptr) {
            std::printf("unknown case: %s\n", selected.c_str());
            return 2;
        }
        entry->fn();
    } else {
        for (const CaseEntry& entry : kCases) {
            if (entry.in_default_run) entry.fn();
        }
    }

    std::printf("SUMMARY passed=%d failed=%d nodata=%d\n", g_passed, g_failed, g_nodata);
    return g_failed == 0 ? 0 : 1;
}
