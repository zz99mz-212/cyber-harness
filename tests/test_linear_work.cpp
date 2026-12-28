// G13 linear-work gate + loop-scoped %ymm audit (Plan 30 §11.5.2 / §11.5.3,
// REQ-30-48).
//
// Part 1 - clock-free linear work
//   For a set of shipped kernels, measure a deterministic WORK count (never a
//   wall clock) at n = 1, 16, 64, 256, 1024 and assert work(n) <= C*n + c with
//   the C documented next to each kernel.  Work comes from a library counter
//   when one exists (InternedCellularSheaf::assembly_ops), from exact loop-body
//   accounting derived from shipped accessors (PcsrGraph PMA generation bumps +
//   BFS slot scans), or from the library's own static roofline accounting
//   (substrate12d roofline_counts x invocations).
//   Non-vacuity: a planted O(n^2) helper MUST fail the same checker, a planted
//   linear helper MUST pass, and a constant helper MUST fail the growth rung.
//
// Part 2 - loop-scoped %ymm audit
//   Disassembles the linked libcyber_harness.so (located through dladdr, never
//   a hardcoded path) and asserts that %ymm instructions appear ONLY inside
//   symbols the source annotates with __attribute__((target("avx2,fma"))).
//   The allowlist is derived from the annotations found in src/, cross-checked
//   against a maintained file -> namespace table (a new annotated file without
//   an entry is a RED, not a silent skip).  Positive control: annotated kernel
//   symbols that exist must actually contain %ymm.  Negative control: a real
//   compiled unannotated %ymm helper in this TU must be flagged.
//
// objdump unavailable -> NODATA:objdump-unavailable (exit 2), never a pass.
//
// Build (private build dir; never the shared build/):
//   make BUILD_DIR=build/lw -j build/lw/libcyber_harness.so
//   g++ -std=c++23 -O2 -mavx2 -mfma -fno-fast-math -ffp-contract=off
//       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_linear_work.cpp
//       -Wl,-rpath,'$ORIGIN' -Lbuild/lw -lcyber_harness
//       -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz -o build/lw/test_linear_work

#include <immintrin.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <unistd.h>
#include <utility>
#include <vector>

#include <cxxabi.h>

#include "cyber/cellular_sheaf.hpp"
#include "cyber/core.hpp"

#include "scratch_root.hpp"
#include "cyber/storage.hpp"
#include "cyber/substrate12d.hpp"
#include "harness_root.hpp"

namespace {

test_support::ScratchRoot g_scratch;
const std::string kScratch = g_scratch.path().string();

/* ==========================================================================
 * Shared plumbing
 * ======================================================================== */

int g_failures = 0;

void expect(bool ok, const std::string& label, const std::string& detail = {}) {
    std::printf("[%s] %s%s%s\n", ok ? "PASS" : "FAIL", label.c_str(),
                detail.empty() ? "" : " - ", detail.c_str());
    if (!ok) ++g_failures;
}

std::string json_escape(std::string_view in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (const char ch : in) {
        switch (ch) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(ch) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(ch));
                    out += buf;
                } else {
                    out += ch;
                }
        }
    }
    return out;
}

/* ==========================================================================
 * Part 1 - clock-free linear work
 * ======================================================================== */

constexpr std::array<uint64_t, 5> kRungs{1, 16, 64, 256, 1024};

struct WorkPoint {
    uint64_t n = 0;
    uint64_t work = 0;
};

struct WorkCurve {
    std::string           name;
    std::string           basis; // where the work number comes from
    double                C = 0.0; // documented linear coefficient
    double                c = 0.0; // documented constant allowance
    std::vector<WorkPoint> points;
};

/* A curve is accepted only when ALL of the following hold:
 *   1. it has exactly one point at every rung of kRungs;
 *   2. work(n) <= C*n + c at every rung (this is what refutes O(n^2));
 *   3. the measurement is non-vacuous: work(1024) > c (the linear term is
 *      actually exercised) and work(1024) >= 8 * work(64) > 0 (the kernel
 *      actually grows with n; a constant kernel cannot pass). */
bool check_linear(const WorkCurve& curve, std::string& why) {
    if (curve.points.size() != kRungs.size()) {
        why = "expected " + std::to_string(kRungs.size()) + " rungs, got " +
              std::to_string(curve.points.size());
        return false;
    }
    for (size_t i = 0; i < kRungs.size(); ++i) {
        if (curve.points[i].n != kRungs[i]) {
            why = "rung mismatch at index " + std::to_string(i);
            return false;
        }
    }
    for (const WorkPoint& p : curve.points) {
        const double bound = curve.C * static_cast<double>(p.n) + curve.c;
        const bool   ok    = static_cast<double>(p.work) <= bound;
        std::printf("  [work] %-24s n=%-4llu work=%-10llu bound=%-12.1f %s\n",
                    curve.name.c_str(), static_cast<unsigned long long>(p.n),
                    static_cast<unsigned long long>(p.work), bound, ok ? "ok" : "OVER");
        if (!ok) {
            why = "work(" + std::to_string(p.n) + ")=" + std::to_string(p.work) +
                  " > C*n+c=" + std::to_string(bound);
            return false;
        }
    }
    const uint64_t w1024 = curve.points.back().work;
    const uint64_t w64   = curve.points[2].work;
    if (w1024 == 0) {
        why = "vacuous: work(1024) == 0";
        return false;
    }
    if (static_cast<double>(w1024) <= curve.c) {
        why = "vacuous: work(1024) does not exceed the constant allowance c";
        return false;
    }
    if (w64 == 0 || w1024 < 8 * w64) {
        why = "vacuous: no growth with n (work(64)=" + std::to_string(w64) +
              ", work(1024)=" + std::to_string(w1024) + ")";
        return false;
    }
    why.clear();
    return true;
}

template <typename Fn>
WorkCurve measure_curve(std::string name, std::string basis, double C, double c, Fn fn) {
    WorkCurve curve;
    curve.name  = std::move(name);
    curve.basis = std::move(basis);
    curve.C     = C;
    curve.c     = c;
    for (const uint64_t n : kRungs) curve.points.push_back(WorkPoint{n, fn(n)});
    return curve;
}

/* ---- planted controls (the checker itself must not be vacuous) ---------- */

uint64_t planted_linear(uint64_t n) {
    volatile uint64_t acc = 0;
    uint64_t          ops = 0;
    for (uint64_t i = 0; i < n; ++i) {
        acc = acc + i; // volatile keeps the loop body from being folded away
        ++ops;
    }
    return ops ^ (acc == ~uint64_t{0} ? 1u : 0u);
}

uint64_t planted_quadratic(uint64_t n) {
    volatile uint64_t acc = 0;
    uint64_t          ops = 0;
    for (uint64_t i = 0; i < n; ++i) {
        for (uint64_t j = 0; j < n; ++j) {
            acc = acc + (i ^ j);
            ++ops;
        }
    }
    return ops ^ (acc == ~uint64_t{0} ? 1u : 0u);
}

uint64_t planted_constant(uint64_t) {
    return 7;
}

/* ---- shipped kernel 1: InternedCellularSheaf edge assembly --------------
 * assembly_ops() is the library's own clock-free work counter: one tick per
 * interned node, per interned restriction map and per stored edge.  A ring of
 * n nodes and n edges therefore performs exactly n + n + 1 operations.
 * Documented bound: C = 2, c = 2. */
uint64_t sheaf_assembly_work(uint64_t n) {
    cyber::kg::InternedCellularSheaf sheaf;
    const double                   identity[1] = {1.0};
    const cyber::kg::RestrictionMapId rho =
        sheaf.intern_map(std::span<const double>(identity, 1), 1, 1);
    for (uint64_t i = 0; i < n; ++i) sheaf.intern_node("v" + std::to_string(i), "p", 1);
    for (uint64_t i = 0; i < n; ++i) {
        cyber::kg::SheafEdge edge;
        edge.src_node = static_cast<uint32_t>(i);
        edge.dst_node = static_cast<uint32_t>((i + 1) % n);
        edge.rho_src  = rho;
        edge.rho_dst  = rho;
        sheaf.add_edge(edge);
    }
    return sheaf.assembly_ops();
}

/* ---- shipped kernel 2: PCSR PMA insert + k-hop BFS ----------------------
 * Work is the exact number of inner-loop iterations the shipped code performs:
 *   - insert: one PMA generation bump per accepted edge (graph_epoch delta);
 *   - BFS:    for every visited node u the inner loop scans exactly
 *             offsets()[u+1] - offsets()[u] edge slots, plus one visited mark.
 * A ring of n nodes / n edges yields n bumps + 2n scanned slots (each node owns
 * exactly 2 PMA slots) + n visited marks.  Documented bound: C = 4, c = 2. */
uint64_t pcsr_insert_bfs_work(uint64_t n) {
    const std::string path = kScratch + "/lw/pcsr_" + std::to_string(n) + ".db";
    std::error_code   ec;
    std::filesystem::create_directories(kScratch + "/lw", ec);
    std::remove(path.c_str());

    cyber::storage::PcsrGraph graph;
    if (!graph.create(path, static_cast<uint32_t>(n), static_cast<uint32_t>(2 * n))) return 0;
    const uint64_t epoch0 = graph.graph_epoch();
    for (uint64_t i = 0; i < n; ++i) {
        if (!graph.insert_edge(static_cast<uint32_t>(i), static_cast<uint32_t>((i + 1) % n))) {
            graph.close();
            std::remove(path.c_str());
            return 0;
        }
    }
    const uint64_t insert_work = graph.graph_epoch() - epoch0;

    cyber::core::BumpArena arena(1u << 20); // 1 MiB: bitset + two N-entry queues
    std::vector<uint32_t>    out(n, 0);
    const uint32_t           got =
        graph.bfs_k_hops(0, static_cast<uint32_t>(n), arena, out.data(), static_cast<uint32_t>(n));
    uint64_t scan_work = 0;
    for (uint32_t k = 0; k < got; ++k) {
        scan_work += graph.offsets()[out[k] + 1] - graph.offsets()[out[k]];
    }
    graph.close();
    std::remove(path.c_str());
    return insert_work + scan_work + got;
}

/* ---- shipped kernel 3: 12-D FWHT batch ----------------------------------
 * roofline_counts(Fwht4096).ops is the library's exact static arithmetic
 * count per 4096-element cube: 12 stages x 2048 butterflies x (add + sub).
 * Work = ops x number of cubes.  Documented bound: C = 49152, c = 0. */
uint64_t fwht_batch_work(uint64_t n) {
    std::vector<int32_t> data(static_cast<size_t>(n) * cyber::substrate::kCubeSize, 1);
    for (uint64_t i = 0; i < n; ++i) {
        cyber::substrate::fwht4096_avx2(data.data() + i * cyber::substrate::kCubeSize);
    }
    const uint64_t per_cube =
        cyber::substrate::roofline_counts(cyber::substrate::SubstrateKernel::Fwht4096).ops;
    return n * per_cube;
}

/* ---- shipped kernel 4: 66-plane bivector apply batch --------------------
 * roofline_counts(BivectorApply).ops = 2 * 12 * 12 multiply-accumulates per
 * apply.  Work = ops x applies.  Documented bound: C = 288, c = 0. */
uint64_t bivector_batch_work(uint64_t n) {
    cyber::substrate::Bivector12 B;
    for (uint32_t p = 0; p < cyber::substrate::kPlaneCount; ++p) {
        B.w[p] = static_cast<int32_t>(p * 3u + 1u);
    }
    int32_t v[cyber::substrate::kAxes];
    for (uint32_t i = 0; i < cyber::substrate::kAxes; ++i) v[i] = static_cast<int32_t>(i) + 1;
    alignas(32) int32_t out[cyber::substrate::kAxes];
    volatile int32_t    sink = 0;
    for (uint64_t i = 0; i < n; ++i) {
        cyber::substrate::apply_bivector(B, v, out);
        sink = sink ^ out[static_cast<uint32_t>(i) % cyber::substrate::kAxes];
    }
    const uint64_t per_apply =
        cyber::substrate::roofline_counts(cyber::substrate::SubstrateKernel::BivectorApply).ops;
    return n * per_apply + (sink == 0x7fffffff ? 1u : 0u);
}

void run_linear_work_part() {
    std::printf("\n== Part 1: clock-free linear work (n = 1, 16, 64, 256, 1024) ==\n");

    std::string why;
    const WorkCurve sheaf = measure_curve(
        "sheaf_edge_assembly", "InternedCellularSheaf::assembly_ops counter", 2.0, 2.0,
        sheaf_assembly_work);
    expect(check_linear(sheaf, why), "linear work: sheaf edge assembly", why);

    const WorkCurve pcsr = measure_curve(
        "pcsr_insert_bfs", "PMA generation bumps + BFS slot scans + visited marks", 4.0, 2.0,
        pcsr_insert_bfs_work);
    expect(check_linear(pcsr, why), "linear work: PCSR insert + BFS", why);

    const WorkCurve fwht = measure_curve("fwht4096_batch",
                                        "roofline_counts(Fwht4096).ops x cubes", 49152.0, 0.0,
                                        fwht_batch_work);
    expect(check_linear(fwht, why), "linear work: FWHT4096 batch", why);

    const WorkCurve biv = measure_curve("bivector_apply_batch",
                                       "roofline_counts(BivectorApply).ops x applies", 288.0, 0.0,
                                       bivector_batch_work);
    expect(check_linear(biv, why), "linear work: bivector apply batch", why);

    /* Non-vacuity of the checker: linear control passes, quadratic fails. */
    const WorkCurve plant_lin =
        measure_curve("planted_linear_control", "explicit ++ops in loop body", 1.0, 0.0,
                      planted_linear);
    expect(check_linear(plant_lin, why), "planted linear control passes", why);

    const WorkCurve plant_quad =
        measure_curve("planted_quadratic_control", "explicit ++ops in nested loop body", 1.0, 0.0,
                      planted_quadratic);
    const bool quad_ok = check_linear(plant_quad, why);
    expect(!quad_ok, "planted O(n^2) control is REFUTED by the same checker", why);

    const WorkCurve plant_const =
        measure_curve("planted_constant_control", "constant 7", 100.0, 0.0, planted_constant);
    const bool const_ok = check_linear(plant_const, why);
    expect(!const_ok, "planted constant control is REFUTED (no growth)", why);
}

/* ==========================================================================
 * Part 2 - loop-scoped %ymm audit
 * ======================================================================== */

struct ObjdumpSymbol {
    std::string raw;
    std::string name;
    uint64_t    insns = 0;
    uint64_t    ymm = 0;
    uint64_t    ymm_arith = 0;
    uint64_t    ymm_in_loop = 0;
    uint64_t    calls = 0;
};

std::string shell_quote(const std::string& s) {
    std::string out = "'";
    for (const char ch : s) {
        if (ch == '\'') out += "'\\''";
        else out += ch;
    }
    out += "'";
    return out;
}

std::string demangle(const std::string& raw) {
    int   status = 0;
    char* buf    = abi::__cxa_demangle(raw.c_str(), nullptr, nullptr, &status);
    std::string out = (status == 0 && buf != nullptr) ? std::string(buf) : raw;
    std::free(buf);
    return out;
}

/* Strip GCC clone suffixes so a clone still matches its parent entry, and
 * drop the "(anonymous namespace)::" scope so the unqualified-name and
 * namespace-prefix matchers see a plain chain. */
std::string clean_name(std::string name) {
    for (const char* marker : {" [clone", ".part.", ".isra.", ".constprop.", ".cold", ".llvm."}) {
        const auto pos = name.find(marker);
        if (pos != std::string::npos) name.resize(pos);
    }
    const std::string anon = "(anonymous namespace)::";
    for (auto pos = name.find(anon); pos != std::string::npos; pos = name.find(anon)) {
        name.erase(pos, anon.size());
    }
    return name;
}

/* The suffix is outside the mangling, so the demangler rejects the full name:
 * remove it from the raw symbol first. */
std::string strip_raw_suffix(std::string raw) {
    for (const char* marker : {".part.", ".isra.", ".constprop.", ".cold", ".llvm."}) {
        const auto pos = raw.find(marker);
        if (pos != std::string::npos) raw.resize(pos);
    }
    return raw;
}

std::string unqualified(const std::string& name) {
    const auto paren = name.find('(');
    const std::string head = (paren == std::string::npos) ? name : name.substr(0, paren);
    const auto colons = head.rfind("::");
    return (colons == std::string::npos) ? head : head.substr(colons + 2);
}

bool starts_with_namespace(const std::string& name, const std::string& ns) {
    if (name.rfind(ns, 0) != 0) return false;
    return name.size() == ns.size() || name.compare(ns.size(), 2, "::") == 0;
}

bool all_hex(const std::string& s) {
    if (s.empty()) return false;
    for (const char ch : s) {
        if (!std::isxdigit(static_cast<unsigned char>(ch))) return false;
    }
    return true;
}

bool parse_symbol_header(const std::string& line, std::string& name) {
    if (line.empty() || line.back() != ':') return false;
    const auto lt = line.find('<');
    const auto gt = line.rfind('>');
    if (lt == std::string::npos || gt == std::string::npos || gt < lt) return false;
    std::string addr = line.substr(0, lt);
    while (!addr.empty() && std::isspace(static_cast<unsigned char>(addr.back()))) addr.pop_back();
    if (!all_hex(addr)) return false;
    name = line.substr(lt + 1, gt - lt - 1);
    return true;
}

bool parse_instruction(const std::string& line, uint64_t& addr, std::string& text) {
    size_t i = 0;
    while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i]))) ++i;
    const size_t start = i;
    while (i < line.size() && std::isxdigit(static_cast<unsigned char>(line[i]))) ++i;
    if (i == start || i >= line.size() || line[i] != ':') return false;
    addr = std::strtoull(line.substr(start, i - start).c_str(), nullptr, 16);
    ++i;
    while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i]))) ++i;
    text = line.substr(i);
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back()))) text.pop_back();
    return !text.empty();
}

std::string mnemonic_of(const std::string& text) {
    size_t i = 0;
    while (i < text.size() && !std::isspace(static_cast<unsigned char>(text[i]))) ++i;
    return text.substr(0, i);
}

bool is_ymm_arithmetic(const std::string& mnemonic) {
    static const char* const kArith[] = {
        "add", "sub", "mul", "div", "sqrt", "fma", "fmadd", "fmsub", "fnmadd", "fnmsub",
        "max", "min", "cmp", "and", "or", "xor", "blend", "shuffle", "perm", "hadd",
        "hsub", "dp", "madd", "sad", "abs", "avg", "ceil", "floor", "round", "rcp",
        "rsqrt", "test", "unpack", "pack", "align",
    };
    if (mnemonic.empty() || mnemonic[0] != 'v') return false;
    for (const char* needle : kArith) {
        if (mnemonic.find(needle) != std::string::npos) return true;
    }
    return false;
}

struct PendingInsn {
    uint64_t    addr = 0;
    bool        ymm = false;
    bool        arith = false;
    bool        jump = false;
    bool        call = false;
    uint64_t    target = 0;
};

void finalize_symbol(const std::string& raw, std::vector<PendingInsn>& pending,
                     std::map<std::string, ObjdumpSymbol>& out) {
    if (pending.empty()) return;
    std::vector<std::pair<uint64_t, uint64_t>> loops; // [target, branch]
    for (const PendingInsn& insn : pending) {
        if (insn.jump && insn.target <= insn.addr) loops.emplace_back(insn.target, insn.addr);
    }
    ObjdumpSymbol& sym = out[raw];
    if (sym.raw.empty()) {
        sym.raw  = raw;
        sym.name = clean_name(demangle(strip_raw_suffix(raw)));
    }
    for (const PendingInsn& insn : pending) {
        ++sym.insns;
        if (insn.call) ++sym.calls;
        if (!insn.ymm) continue;
        ++sym.ymm;
        if (insn.arith) ++sym.ymm_arith;
        for (const auto& range : loops) {
            if (insn.addr >= range.first && insn.addr <= range.second) {
                ++sym.ymm_in_loop;
                break;
            }
        }
    }
    pending.clear();
}

bool parse_objdump(const std::string& path, std::map<std::string, ObjdumpSymbol>& out,
                   std::string& err) {
    const std::string cmd = "objdump -d --no-show-raw-insn " + shell_quote(path) + " 2>/dev/null";
    FILE*             pipe = ::popen(cmd.c_str(), "r");
    if (pipe == nullptr) {
        err = "popen-failed";
        return false;
    }
    std::string            current;
    std::vector<PendingInsn> pending;
    char*                  line = nullptr;
    size_t                 cap  = 0;
    ssize_t                len  = 0;
    while ((len = ::getline(&line, &cap, pipe)) != -1) {
        std::string text(line, static_cast<size_t>(len));
        while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
        std::string name;
        if (parse_symbol_header(text, name)) {
            finalize_symbol(current, pending, out);
            current = std::move(name);
            continue;
        }
        uint64_t    addr = 0;
        std::string insn;
        if (!parse_instruction(text, addr, insn)) continue;
        PendingInsn p;
        p.addr    = addr;
        p.ymm     = insn.find("%ymm") != std::string::npos;
        const std::string mnemonic = mnemonic_of(insn);
        p.arith   = is_ymm_arithmetic(mnemonic);
        p.call    = mnemonic == "call" || mnemonic == "callq";
        p.jump    = !mnemonic.empty() && mnemonic[0] == 'j';
        if (p.jump) {
            size_t i = mnemonic.size();
            while (i < insn.size() && std::isspace(static_cast<unsigned char>(insn[i]))) ++i;
            const size_t start = i;
            while (i < insn.size() && std::isxdigit(static_cast<unsigned char>(insn[i]))) ++i;
            if (i > start) p.target = std::strtoull(insn.substr(start, i - start).c_str(), nullptr, 16);
            else p.jump = false;
        }
        pending.push_back(p);
    }
    finalize_symbol(current, pending, out);
    std::free(line);
    const int rc = ::pclose(pipe);
    if (rc != 0) {
        err = "objdump-exit-" + std::to_string(rc);
        return false;
    }
    return true;
}

/* An allowlist entry: a function the source annotates with target("avx2,fma").
 * `qualifier` is the class/namespace scope written before the function name in
 * the declaration (e.g. "MetaGNN" for `MetaGNN::forward_avx2`), empty for a free
 * function; it keeps two same-named methods of different classes apart. */
struct Annotated {
    std::string ns;
    std::string qualifier;
    std::string fn;
    std::string source;
};

/* Maintained file -> namespace table for the AVX2-annotated TUs.  A new
 * annotated file that is absent here is a RED (allowlist stale), never a skip. */
const std::map<std::string, std::string>& file_namespace() {
    static const std::map<std::string, std::string> table = {
        {"include/cyber/conformal_q32.hpp", "cyber::metrology"},
        {"include/cyber/embedding_bridge.hpp", "cyber::bridge"},
        {"include/cyber/frontier_split_radix_fft.hpp", "cyber::frontier"},
        {"include/cyber/frontier_ternary.hpp", "cyber::frontier"},
        {"include/cyber/frontier_superposition.hpp", "cyber::frontier"},
        {"include/cyber/frontier_tempering.hpp", "cyber::frontier"},
        {"include/cyber/plan13_base60.hpp", "cyber::base60"},
        {"include/cyber/plan13_sdm_integer.hpp", "cyber::plan13::integer"},
        {"src/adapter/workspace_index.cpp", "cyber::workspace"},
        {"src/cognitive/bivector_curvature.cpp", "cyber::hpc"},
        {"src/cognitive/embedding_bridge.cpp", "cyber::bridge"},
        {"src/cognitive/frontier_clifford_hdc.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_ctqw.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_dm_vne.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_fisher_cbf.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_floquet.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_hopf.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_pimc.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_p2_math_quant.cpp", "cyber::frontier::p2"},
        {"src/cognitive/frontier_p2m2_math_quant.cpp", "cyber::frontier::p2m2"},
        {"src/cognitive/frontier_plan34_extra_kernels.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_planner.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_plan34_kernels.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_plasma.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_sb_qubo.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_sinkhorn_conformal.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_spectral_codec.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_split_radix_fft.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_superposition.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_tempering.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_ternary.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_tropical_tda.cpp", "cyber::frontier"},
        {"src/cognitive/frontier_wilson.cpp", "cyber::frontier"},
        {"src/cognitive/gnn_avx2.cpp", "cyber::cognitive"},
        {"src/cognitive/hdc_kernels.cpp", "cyber::hdc"},
        {"src/cognitive/hnsw.cpp", "cyber::ann"},
        {"src/cognitive/model_lab.cpp", "cyber::modellab"},
        {"src/cognitive/science.cpp", "cyber::science"},
        {"src/cognitive/substrate12d.cpp", "cyber::substrate"},
        {"src/control/phase_scheduler.cpp", "cyber::sched"},
        {"src/core/core.cpp", "cyber::core"},
        {"src/kg/hyper_kg.cpp", "cyber::kg"},
        {"src/kg/tesseract_root.cpp", "cyber::tesseract"},
        {"src/metrology/minimax_gan.cpp", "cyber::minimax"},
        {"src/net_search/webl_avx2.cpp", "cyber::net_search"},
        {"src/physics_latent/syntergic_field.cpp", "cyber::synfield"},
        {"src/surfaces/harness_abi.cpp", "abi_detail"},
        {"src/uscwm/cfg_dfg.cpp", "cyber::uscwm"},
        {"src/uscwm/clone_engine.cpp", "cyber::uscwm"},
        {"src/uscwm/diff_closure.cpp", "cyber::uscwm"},
        {"src/uscwm/flat_uast.cpp", "cyber::uscwm"},
        {"src/uscwm/fusion_hub.cpp", "cyber::uscwm"},
        {"src/uscwm/online_hnsw_q8.cpp", "cyber::uscwm"},
        {"src/uscwm/uscwm_store.cpp", "cyber::uscwm"},
    };
    return table;
}

/* Scan src/ for `#define NAME ... target("avx2...)` macros, then collect the
 * function name that follows each use of such a macro:
 *     CYBER_SUB_AVX2 void fwht4096_avx2(int32_t* data) noexcept {  -> fwht4096_avx2
 *     CYBER_HDC_AVX2 Hv bind(const Hv& a, const Hv& b) noexcept {  -> bind
 * A use line that contains the macro but no `name(` is a RED (cannot parse). */
bool collect_annotated(const std::string& root, std::vector<Annotated>& out, std::string& err) {
    namespace fs = std::filesystem;
    const fs::path src = fs::path(root) / "src";
    if (!fs::is_directory(src)) {
        err = "NODATA:src-unavailable:" + src.string();
        return false;
    }
    std::vector<fs::path> files;
    for (const auto& entry : fs::recursive_directory_iterator(src)) {
        if (entry.is_regular_file() && entry.path().extension() == ".cpp") files.push_back(entry.path());
    }
    const fs::path inc = fs::path(root) / "include" / "cyber";
    if (fs::is_directory(inc)) {
        for (const auto& entry : fs::recursive_directory_iterator(inc)) {
            if (entry.is_regular_file() && entry.path().extension() == ".hpp") files.push_back(entry.path());
        }
    }
    std::sort(files.begin(), files.end());

    for (const fs::path& file : files) {
        std::ifstream in(file);
        if (!in) continue;
        std::vector<std::string> lines;
        for (std::string line; std::getline(in, line);) lines.push_back(std::move(line));

        std::vector<std::string> macros;
        bool has_direct_attr = false;
        bool scan_block_comment = false;
        for (const std::string& line : lines) {
            const auto first = line.find_first_not_of(" \t");
            if (scan_block_comment) {
                if (line.find("*/") != std::string::npos) scan_block_comment = false;
                continue;
            }
            if (first != std::string::npos && line.compare(first, 2, "/*") == 0) {
                if (line.find("*/", first + 2) == std::string::npos) scan_block_comment = true;
                continue;
            }
            if (first != std::string::npos && line.compare(first, 2, "//") == 0) continue;
            if (line.find("target(\"avx2") == std::string::npos) continue;
            if (line.find("#define") != std::string::npos) {
                const auto def = line.find("#define");
                size_t     i   = def + 7;
                while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i]))) ++i;
                const size_t start = i;
                while (i < line.size() &&
                       (std::isalnum(static_cast<unsigned char>(line[i])) || line[i] == '_')) {
                    ++i;
                }
                if (i > start) macros.push_back(line.substr(start, i - start));
            } else if (line.find("__attribute__") != std::string::npos) {
                has_direct_attr = true;
            }
        }
        if (macros.empty() && !has_direct_attr) continue;

        const std::string rel = fs::relative(file, root).generic_string();
        const auto        ns_it = file_namespace().find(rel);
        if (ns_it == file_namespace().end()) {
            err = "allowlist-stale:namespace-unmapped:" + rel;
            return false;
        }

        auto extract_fn_from = [&](const std::string& text, size_t start_pos) -> bool {
            size_t i = start_pos;
            while (i < text.size()) {
                while (i < text.size() &&
                       !(std::isalpha(static_cast<unsigned char>(text[i])) || text[i] == '_')) {
                    ++i;
                }
                const size_t start = i;
                while (i < text.size() &&
                       (std::isalnum(static_cast<unsigned char>(text[i])) || text[i] == '_')) {
                    ++i;
                }
                if (i == start) break;
                const std::string tok = text.substr(start, i - start);
                size_t j = i;
                while (j < text.size() && std::isspace(static_cast<unsigned char>(text[j]))) ++j;
                if (tok == "__attribute__" && j < text.size() && text[j] == '(') {
                    int depth = 0;
                    while (j < text.size()) {
                        if (text[j] == '(') ++depth;
                        else if (text[j] == ')') {
                            --depth;
                            if (depth == 0) { ++j; break; }
                        }
                        ++j;
                    }
                    i = j;
                    continue;
                }
                if (j < text.size() && text[j] == '(') {
                    size_t begin = start;
                    while (begin > 0 &&
                           (std::isalnum(static_cast<unsigned char>(text[begin - 1])) ||
                            text[begin - 1] == '_' || text[begin - 1] == ':')) {
                        --begin;
                    }
                    std::string qualifier = text.substr(begin, start - begin);
                    while (!qualifier.empty() && qualifier.back() == ':') qualifier.pop_back();
                    out.push_back(Annotated{ns_it->second, qualifier, tok, rel});
                    return true;
                }
            }
            return false;
        };

        bool in_block_comment = false;
        for (size_t li = 0; li < lines.size(); ++li) {
            const std::string& line = lines[li];
            const auto first = line.find_first_not_of(" \t");
            if (in_block_comment) {
                if (line.find("*/") != std::string::npos) in_block_comment = false;
                continue;
            }
            if (first != std::string::npos && line.compare(first, 2, "/*") == 0) {
                if (line.find("*/", first + 2) == std::string::npos) in_block_comment = true;
                continue;
            }
            if (first != std::string::npos && line[first] == '#') continue; // preprocessor line
            if (first != std::string::npos && line.compare(first, 2, "//") == 0) continue;

            const auto attr_pos = line.find("__attribute__");
            if (attr_pos != std::string::npos && line.find("target(\"avx2") != std::string::npos) {
                if (!extract_fn_from(line, attr_pos) && li + 1 < lines.size()) {
                    (void)extract_fn_from(lines[li + 1], 0);
                }
                continue;
            }

            for (const std::string& macro : macros) {
                const auto use = line.find(macro);
                if (use == std::string::npos) continue;
                if (!extract_fn_from(line, use + macro.size()) &&
                    !(li + 1 < lines.size() && extract_fn_from(lines[li + 1], 0))) {
                    err = "allowlist-stale:cannot-parse-annotation:" + rel + ":" + macro;
                    return false;
                }
                break;
            }
        }
    }
    std::sort(out.begin(), out.end(), [](const Annotated& a, const Annotated& b) {
        return std::tie(a.ns, a.qualifier, a.fn) < std::tie(b.ns, b.qualifier, b.fn);
    });
    out.erase(std::unique(out.begin(), out.end(),
                          [](const Annotated& a, const Annotated& b) {
                              return a.ns == b.ns && a.qualifier == b.qualifier && a.fn == b.fn;
                          }),
              out.end());
    return true;
}

struct AuditVerdict {
    bool                      ok = false;
    uint64_t                  offenders = 0;       // symbols with ymm outside the allowlist
    uint64_t                  offender_ymm = 0;    // their %ymm instruction count
    uint64_t                  annotated_present = 0;
    uint64_t                  annotated_ymm = 0;
    uint64_t                  annotated_in_loop_ymm = 0;
    std::vector<std::string>  reasons;
    std::vector<std::pair<uint64_t, std::string>> worst; // (ymm, name), sorted desc
};

AuditVerdict audit_symbols(const std::map<std::string, ObjdumpSymbol>& symbols,
                           const std::vector<Annotated>&               allowlist,
                           bool                                       require_positive_control) {
    AuditVerdict verdict;
    auto head_of = [](const std::string& name) {
        const auto paren = name.find('(');
        return (paren == std::string::npos) ? name : name.substr(0, paren);
    };
    auto matches = [&head_of](const std::string& name, const Annotated& a) {
        if (!starts_with_namespace(name, a.ns)) return false;
        const std::string head = head_of(name);
        const std::string tail =
            a.qualifier.empty() ? ("::" + a.fn) : ("::" + a.qualifier + "::" + a.fn);
        return head.size() >= tail.size() &&
               head.compare(head.size() - tail.size(), tail.size(), tail) == 0;
    };
    /* The positive control is aggregated per allowlist entry: a parent symbol
     * and its [clone .cold] sibling are separate symbols, and only the parent
     * is expected to carry %ymm.  An entry whose whole body is a call into the
     * real kernel (e.g. FWHTDebyeFieldMPNN::fwht256_batch_avx2) is a dispatcher,
     * not a smokescreen, so it is exempt when it contains calls. */
    std::vector<uint64_t> entry_ymm(allowlist.size(), 0);
    std::vector<uint64_t> entry_hits(allowlist.size(), 0);
    std::vector<uint64_t> entry_calls(allowlist.size(), 0);
    for (const auto& [raw, sym] : symbols) {
        (void)raw;
        const std::string& name = sym.name;
        bool allowed = false;
        for (size_t e = 0; e < allowlist.size(); ++e) {
            if (matches(name, allowlist[e])) {
                allowed = true;
                ++entry_hits[e];
                entry_ymm[e] += sym.ymm;
                entry_calls[e] += sym.calls;
                break;
            }
        }
        if (allowed) {
            ++verdict.annotated_present;
            verdict.annotated_ymm += sym.ymm;
            verdict.annotated_in_loop_ymm += sym.ymm_in_loop;
        } else if (sym.ymm > 0) {
            ++verdict.offenders;
            verdict.offender_ymm += sym.ymm;
            verdict.worst.emplace_back(sym.ymm, name);
        }
    }
    for (size_t e = 0; e < allowlist.size(); ++e) {
        if (entry_hits[e] > 0 && entry_ymm[e] == 0 && entry_calls[e] == 0) {
            verdict.reasons.push_back("avx2-kernel-missing-ymm:" + allowlist[e].ns + "::" +
                                      (allowlist[e].qualifier.empty()
                                           ? ""
                                           : allowlist[e].qualifier + "::") +
                                      allowlist[e].fn);
        }
    }
    std::sort(verdict.worst.begin(), verdict.worst.end(),
              [](const auto& a, const auto& b) { return a.first > b.first; });
    if (!verdict.worst.empty()) {
        verdict.reasons.push_back("unannotated-ymm:" + std::to_string(verdict.offenders) +
                                  "-symbols");
    }
    if (require_positive_control && verdict.annotated_ymm == 0) {
        verdict.reasons.push_back("positive-control-failed:no-annotated-symbol-emits-ymm");
    }
    verdict.ok = verdict.reasons.empty();
    return verdict;
}

/* Real compiled %ymm helper that is deliberately NOT on the library's
 * source-derived allowlist: the negative control for the audit.  It carries its
 * own target attribute so it also compiles in a baseline-safe build, but the
 * allowlist only ever contains annotations found in the library's src/. */
__attribute__((target("avx2,fma"), noinline)) float
planted_unannotated_ymm_helper(const float* a, const float* b, size_t n) noexcept {
    __m256 acc = _mm256_setzero_ps();
    size_t i   = 0;
    const size_t vec = n & ~size_t{7};
    for (; i < vec; i += 8) {
        acc = _mm256_fmadd_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i), acc);
    }
    alignas(32) float lanes[8];
    _mm256_store_ps(lanes, acc);
    float sum = 0.0f;
    for (const float lane : lanes) sum += lane;
    for (; i < n; ++i) sum += a[i] * b[i];
    return sum;
}

std::string locate_library() {
    if (const char* env = std::getenv("CYBER_LW_LIB"); env != nullptr && env[0] != '\0') {
        return env;
    }
    Dl_info info{};
    void*   addr = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(&cyber::substrate::fwht4096_avx2));
    if (dladdr(addr, &info) != 0 && info.dli_fname != nullptr) return info.dli_fname;
    return {};
}

std::string self_executable() {
    std::array<char, 4096> buf{};
    const ssize_t         len = ::readlink("/proc/self/exe", buf.data(), buf.size() - 1);
    if (len <= 0) return {};
    return std::string(buf.data(), static_cast<size_t>(len));
}

bool objdump_available() {
    const int rc = std::system("objdump --version >/dev/null 2>&1");
    return rc == 0;
}

struct YmmReport {
    bool     audited = false;
    bool     passed = false;
    uint64_t scalar_ymm = 0; // %ymm instructions outside the allowlist
    std::string library;
    std::string nodata;
};

YmmReport run_ymm_audit() {
    YmmReport report;
    std::printf("\n== Part 2: loop-scoped %%ymm audit ==\n");

    if (!objdump_available()) {
        report.nodata = "NODATA:objdump-unavailable";
        std::printf("[NODATA] %s\n", report.nodata.c_str());
        return report;
    }

    std::vector<Annotated> allowlist;
    std::string            err;
    const std::string      root = test_support::harness_root();
    if (!collect_annotated(root, allowlist, err)) {
        if (err.rfind("NODATA:", 0) == 0) {
            report.nodata = err;
            std::printf("[NODATA] %s\n", report.nodata.c_str());
        } else {
            expect(false, "allowlist in sync with src/ annotations", err);
        }
        return report;
    }
    std::printf("[info] allowlist: %zu annotated kernel(s) from src/ annotations\n", allowlist.size());
    for (const Annotated& a : allowlist) {
        std::printf("  [allow] %-18s %s::%s%s (%s)\n", a.ns.c_str(), a.ns.c_str(),
                    a.qualifier.empty() ? "" : (a.qualifier + "::").c_str(), a.fn.c_str(),
                    a.source.c_str());
    }

    std::string lib = locate_library();
    if (lib.empty()) {
        report.nodata = "NODATA:library-not-locatable";
        std::printf("[NODATA] %s\n", report.nodata.c_str());
        return report;
    }
    std::error_code ec;
    const std::string canonical = std::filesystem::weakly_canonical(lib, ec).string();
    lib = ec ? lib : canonical;
    report.library = lib;
    std::printf("[info] library: %s\n", lib.c_str());

    std::map<std::string, ObjdumpSymbol> symbols;
    if (!parse_objdump(lib, symbols, err)) {
        expect(false, "objdump parses libcyber_harness.so", err);
        return report;
    }
    report.audited = true;

    const AuditVerdict verdict = audit_symbols(symbols, allowlist, true);
    report.passed     = verdict.ok;
    report.scalar_ymm = verdict.offender_ymm;
    std::printf("[info] symbols=%zu annotated-present=%llu annotated-ymm=%llu "
                "annotated-in-loop-ymm=%llu\n",
                symbols.size(), static_cast<unsigned long long>(verdict.annotated_present),
                static_cast<unsigned long long>(verdict.annotated_ymm),
                static_cast<unsigned long long>(verdict.annotated_in_loop_ymm));
    std::printf("[info] unannotated-ymm symbols=%llu instructions=%llu\n",
                static_cast<unsigned long long>(verdict.offenders),
                static_cast<unsigned long long>(verdict.offender_ymm));
    for (size_t i = 0; i < verdict.worst.size() && i < 20; ++i) {
        std::printf("  [offender] %6llu ymm  %s\n",
                    static_cast<unsigned long long>(verdict.worst[i].first),
                    verdict.worst[i].second.c_str());
    }
    for (const std::string& reason : verdict.reasons) {
        std::printf("  [reason] %s\n", reason.c_str());
    }
    expect(verdict.ok, "ymm only inside source-annotated kernels",
           verdict.ok ? "" : "see offenders above");

    /* Negative control: a real compiled, unannotated %ymm helper must be
     * flagged by the same classifier.  Call it first so it is emitted. */
    alignas(32) float control_a[64];
    alignas(32) float control_b[64];
    for (size_t i = 0; i < 64; ++i) {
        control_a[i] = static_cast<float>(i) * 0.5f;
        control_b[i] = static_cast<float>(i) + 1.0f;
    }
    volatile float control_sink = planted_unannotated_ymm_helper(control_a, control_b, 64);
    (void)control_sink;

    const std::string self = self_executable();
    if (self.empty()) {
        expect(false, "planted unannotated ymm helper flagged", "NODATA:self-executable");
    } else {
        std::map<std::string, ObjdumpSymbol> self_symbols;
        std::string                         self_err;
        if (!parse_objdump(self, self_symbols, self_err)) {
            expect(false, "planted unannotated ymm helper flagged",
                   "NODATA:objdump-self-failed:" + self_err);
        } else {
            const ObjdumpSymbol* planted = nullptr;
            for (const auto& [raw, sym] : self_symbols) {
                (void)raw;
                if (unqualified(sym.name) == "planted_unannotated_ymm_helper") {
                    planted = &sym;
                    break;
                }
            }
            if (planted == nullptr) {
                std::string seen;
                for (const auto& [raw, sym] : self_symbols) {
                    (void)raw;
                    if (sym.name.find("planted") != std::string::npos) {
                        seen += "[" + sym.name + "]";
                    }
                }
                expect(false, "planted unannotated ymm helper flagged",
                       "helper symbol not found in test binary; planted symbols: " + seen);
            } else {
                std::map<std::string, ObjdumpSymbol> one;
                one[planted->raw] = *planted;
                const AuditVerdict planted_verdict = audit_symbols(one, allowlist, false);
                expect(planted->ymm > 0 && !planted_verdict.ok &&
                           planted_verdict.offenders == 1,
                       "planted unannotated ymm helper flagged",
                       "ymm=" + std::to_string(planted->ymm));
            }
        }
    }
    return report;
}

} // namespace

int main() {
    run_linear_work_part();
    const bool linear_ok = g_failures == 0;
    const YmmReport ymm = run_ymm_audit();

    const bool passed = ymm.audited && ymm.passed;

    std::printf("\n== Summary ==\n");
    std::printf(
        "{\"test\":\"linear_work\",\"status\":\"%s\",\"linear_work_gate_passed\":%s,"
        "\"ymm_audit_passed\":%s,\"scalar_ymm_instructions\":%llu,"
        "\"library\":\"%s\",\"nodata\":\"%s\"}\n",
        passed && linear_ok ? "PASS" : (ymm.nodata.empty() ? "FAIL" : "NODATA"),
        linear_ok ? "true" : "false", passed ? "true" : "false",
        static_cast<unsigned long long>(ymm.scalar_ymm), json_escape(ymm.library).c_str(),
        json_escape(ymm.nodata).c_str());

    if (!ymm.nodata.empty()) return 2;
    return (linear_ok && passed) ? 0 : 1;
}
