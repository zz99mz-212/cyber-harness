#include "cyber/hpc_kg.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <unistd.h>

namespace fs = std::filesystem;
using namespace cyber::hpc;

namespace {

test_support::ScratchRoot g_scratch;

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const char* msg) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::fprintf(stderr, "[FAIL] %s\n", msg);
    }
}

bool float_bit_equal(float a, float b) noexcept {
    uint32_t ua = 0, ub = 0;
    std::memcpy(&ua, &a, sizeof(ua));
    std::memcpy(&ub, &b, sizeof(ub));
    return ua == ub;
}

bool starts_with_nodata(const std::string& s) {
    return s.rfind("NODATA:", 0) == 0;
}

fs::path find_repo_root(int argc, char** argv) {
    if (argc > 1 && argv[1] != nullptr && argv[1][0] != '\0') {
        fs::path p(argv[1]);
        if (fs::exists(p / "include" / "cyber")) return p;
    }
    fs::path cur = fs::current_path();
    for (int depth = 0; depth < 5; ++depth) {
        if (fs::exists(cur / "include" / "cyber")) return cur;
        if (!cur.has_parent_path() || cur == cur.parent_path()) break;
        cur = cur.parent_path();
    }
    return fs::current_path();
}

// Directory holding this executable (and therefore the build directory that
// produced it: the private build dir when run from build/<lane>, else build/).
fs::path executable_dir() {
    std::error_code ec;
    fs::path exe = fs::read_symlink("/proc/self/exe", ec);
    if (ec || exe.empty()) return fs::current_path();
    return exe.parent_path();
}

// Locate a kernel object in the build tree. The Make build keeps objects flat
// in the build directory (gnn_avx2.o); CMake keeps the same object under
// CMakeFiles/cyber_harness.dir/src/... with the source suffix
// (gnn_avx2.cpp.o). Both layouts are legitimate, so search recursively and
// accept only an unambiguous match: a missing or duplicated object is a
// failure, never a silent skip of the ISA audit.
std::optional<fs::path> find_kernel_object(const fs::path& build_dir,
                                          const std::string& filename) {
    std::error_code ec;
    const fs::path flat = build_dir / filename;
    if (fs::is_regular_file(flat, ec)) return flat;
    std::string stem = filename;
    if (stem.size() > 2 && stem.compare(stem.size() - 2, 2, ".o") == 0) {
        stem.resize(stem.size() - 2);
    }
    std::vector<fs::path> matches;
    for (fs::recursive_directory_iterator
             it(build_dir, fs::directory_options::skip_permission_denied, ec),
         end;
         !ec && it != end; it.increment(ec)) {
        std::error_code fec;
        if (!it->is_regular_file(fec) || fec) continue;
        const std::string name = it->path().filename().string();
        const bool is_object =
            name == filename ||
            (name.size() > stem.size() + 3 && name.rfind(stem + ".", 0) == 0 &&
             name.compare(name.size() - 2, 2, ".o") == 0);
        if (is_object) matches.push_back(it->path());
    }
    if (matches.size() == 1) return matches.front();
    return std::nullopt;
}

std::string_view trim_view(std::string_view s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) --e;
    return s.substr(b, e - b);
}

bool parse_hex_u64(std::string_view s, uint64_t& v) {
    v = 0;
    bool any = false;
    for (char c : s) {
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else break;
        v = (v << 4) | static_cast<uint64_t>(d);
        any = true;
    }
    return any;
}

std::string shell_quote(const std::string& s) {
    std::string out = "'";
    for (char c : s) {
        if (c == '\'') out += "'\\''";
        else out += c;
    }
    out += "'";
    return out;
}

bool run_capture(const std::string& cmd, std::string& out) {
    FILE* p = ::popen(cmd.c_str(), "r");
    if (p == nullptr) return false;
    char buf[65536];
    size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof(buf), p)) > 0) out.append(buf, n);
    int rc = ::pclose(p);
    return rc == 0;
}

std::string read_text_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

size_t count_substr(const std::string& hay, const std::string& needle) {
    if (needle.empty()) return 0;
    size_t n = 0;
    for (size_t pos = hay.find(needle); pos != std::string::npos;
         pos = hay.find(needle, pos + needle.size())) {
        ++n;
    }
    return n;
}

fs::path scratch_dir() {
    return g_scratch.path();
}

// One disassembled instruction of an object file.
struct InsnRecord {
    uint64_t addr = 0;
    bool has_ymm = false;
    bool is_branch = false;
    uint64_t branch_target = 0;
};

// ISA audit of one function symbol, derived from `objdump -d`.
struct FuncIsaAudit {
    std::string symbol;
    std::vector<InsnRecord> insns;
    size_t ymm_total = 0;     // %ymm instructions anywhere in the function
    size_t ymm_in_loops = 0;  // %ymm instructions inside a backward-branch loop body
    size_t loop_count = 0;    // merged backward-branch loop ranges
};

using ObjectIsaAudit = std::map<std::string, FuncIsaAudit>;

// Disassemble one object file and aggregate per-symbol %ymm usage, separating
// instructions that sit inside a loop (a backward branch range) from prologue /
// epilogue / straight-line setup.
bool audit_object_file(const fs::path& obj, ObjectIsaAudit& out, std::string& err) {
    std::string text;
    if (!run_capture("objdump -d --no-show-raw-insn " + shell_quote(obj.string()), text)) {
        err = "objdump failed on " + obj.string();
        return false;
    }
    std::istringstream in(text);
    std::string line;
    FuncIsaAudit* cur = nullptr;
    while (std::getline(in, line)) {
        std::string_view ln(line);
        if (!ln.empty() && ln.back() == ':') {
            size_t lt = ln.find('<');
            size_t gt = ln.rfind('>');
            if (lt != std::string_view::npos && gt != std::string_view::npos && gt > lt + 1) {
                std::string sym(ln.substr(lt + 1, gt - lt - 1));
                cur = &out[sym];
                cur->symbol = sym;
                continue;
            }
        }
        if (cur == nullptr) continue;
        std::string_view t = trim_view(ln);
        size_t colon = t.find(':');
        if (colon == std::string_view::npos) continue;
        uint64_t addr = 0;
        if (!parse_hex_u64(t.substr(0, colon), addr)) continue;
        std::string_view rest = trim_view(t.substr(colon + 1));
        if (rest.empty()) continue;
        size_t sp = rest.find_first_of(" \t");
        std::string_view mnem = (sp == std::string_view::npos) ? rest : rest.substr(0, sp);
        std::string_view ops = (sp == std::string_view::npos)
                                   ? std::string_view{}
                                   : trim_view(rest.substr(sp + 1));

        InsnRecord rec;
        rec.addr = addr;
        rec.has_ymm = ln.find("%ymm") != std::string_view::npos;
        const bool branch_mnem = !mnem.empty() && mnem.front() == 'j';
        if (branch_mnem || mnem == "loop" || mnem == "loope" || mnem == "loopne") {
            size_t osp = ops.find_first_of(" \t");
            std::string_view tgt = (osp == std::string_view::npos) ? ops : ops.substr(0, osp);
            uint64_t tval = 0;
            if (parse_hex_u64(tgt, tval)) {
                rec.is_branch = true;
                rec.branch_target = tval;
            }
        }
        cur->insns.push_back(rec);
        if (rec.has_ymm) ++cur->ymm_total;
    }

    for (auto& [name, fa] : out) {
        std::vector<std::pair<uint64_t, uint64_t>> ranges;
        for (const auto& r : fa.insns) {
            if (r.is_branch && r.branch_target < r.addr) ranges.emplace_back(r.branch_target, r.addr);
        }
        std::sort(ranges.begin(), ranges.end());
        std::vector<std::pair<uint64_t, uint64_t>> merged;
        for (const auto& rg : ranges) {
            if (!merged.empty() && rg.first <= merged.back().second) {
                if (rg.second > merged.back().second) merged.back().second = rg.second;
            } else {
                merged.push_back(rg);
            }
        }
        fa.loop_count = merged.size();
        for (const auto& r : fa.insns) {
            if (!r.has_ymm) continue;
            for (const auto& rg : merged) {
                if (r.addr >= rg.first && r.addr <= rg.second) {
                    ++fa.ymm_in_loops;
                    break;
                }
            }
        }
    }
    return true;
}

// Symbols containing `needle`, ignoring compiler-generated partitions (.cold,
// .isra, .constprop, .part) so a kernel and its twin resolve uniquely.
std::vector<std::string> find_isa_symbols(const ObjectIsaAudit& obj, const std::string& needle) {
    std::vector<std::string> found;
    for (const auto& [name, fa] : obj) {
        if (name.find(needle) == std::string::npos) continue;
        if (name.find(".cold") != std::string::npos || name.find(".isra") != std::string::npos ||
            name.find(".constprop") != std::string::npos || name.find(".part") != std::string::npos) {
            continue;
        }
        if (fa.insns.empty()) continue;
        found.push_back(name);
    }
    return found;
}

void test_bivector_algebra_and_avx2_parity() {
    std::printf("--- Test 1: 12D/66-Plane Bivector Algebra & Bit-Identical AVX2 Parity ---\n");
    uint64_t rng = 0x123456789ABCDEF0ULL;
    auto next_f = [&]() -> float {
        rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
        uint32_t u = static_cast<uint32_t>(rng >> 40);
        return (static_cast<float>(u) / static_cast<float>(1u << 23)) - 1.0f;
    };

    bool all_wedge_exact = true;
    bool all_norm_exact = true;
    bool all_antisym = true;
    bool all_nilpotent = true;

    for (int trial = 0; trial < 100; ++trial) {
        State12D u{}, v{};
        for (uint32_t d = 0; d < kStateDim; ++d) {
            u[d] = next_f();
            v[d] = next_f();
        }
        Bivector66 uv_sc = wedge_scalar(u, v);
        Bivector66 uv_av = wedge_avx2(u, v);
        Bivector66 vu_av = wedge_avx2(v, u);
        Bivector66 uu_av = wedge_avx2(u, u);

        if (std::memcmp(uv_sc.b.data(), uv_av.b.data(), sizeof(uv_sc.b)) != 0) {
            all_wedge_exact = false;
        }
        for (uint32_t p = 0; p < kBivectorPlanes; ++p) {
            if (uv_av[p] != -vu_av[p]) all_antisym = false;
            if (uu_av[p] != 0.0f) all_nilpotent = false;
        }
        float n_sc = bivector_norm_scalar(uv_sc);
        float n_av = bivector_norm_avx2(uv_av);
        if (!float_bit_equal(n_sc, n_av)) {
            all_norm_exact = false;
        }
    }

    // Verify plane_index(i, j) maps bijectively to 0..65
    uint32_t expected_idx = 0;
    bool plane_idx_ok = true;
    for (uint32_t i = 0; i < kStateDim; ++i) {
        for (uint32_t j = i + 1; j < kStateDim; ++j) {
            if (Bivector66::plane_index(i, j) != expected_idx++) plane_idx_ok = false;
        }
    }
    check(expected_idx == 66 && plane_idx_ok, "Bivector66::plane_index maps C(12,2)=66 bijectively");
    check(all_wedge_exact, "wedge_avx2 is bit-identical (0 ULP) to wedge_scalar across 100 trials");
    check(all_norm_exact, "bivector_norm_avx2 is bit-identical (0 ULP) to bivector_norm_scalar");
    check(all_antisym, "wedge product satisfies exact antisymmetry u^v == -(v^u)");
    check(all_nilpotent, "wedge product satisfies exact nilpotency u^u == 0");
}

void test_synthetic_hpc_antipatterns_and_curvature() {
    std::printf("--- Test 2: Synthetic Cache-Line Straddle, False Sharing, Hot-Loop & Cycle Holonomy ---\n");
    const std::string synth_hdr = R"CPP(
#pragma once
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#define HOT_BATCH_SIZE 64

namespace synth {

using CountT = uint64_t;

struct SmallPair {
    uint32_t a;
    uint32_t b;
};

struct StraddleStruct {
    uint8_t   pad_head[60];
    SmallPair straddler;
    uint32_t  tail_flag;
};

struct FalseSharingStruct {
    std::atomic<uint64_t> counter_a;
    std::atomic<uint64_t> counter_b;
};

struct Node {
    Node* next;
    int value;
};

class BaseEngine {
public:
    virtual void step() noexcept;
};

class DerivedEngine : public BaseEngine {
public:
    inline void clean_leaf(int x) noexcept {
        int y = x + 1;
        (void)y;
    }

    void hazardous_loop(int n, int fd, Node* head, std::mutex& mtx) {
        uint64_t big_stack[1024];
        std::vector<int> vals;
        std::string acc;
        for (int i = 0; i < n; ++i) {
            void* p = malloc(128);
            vals.push_back(i);
            acc += "x";
            write(fd, &i, sizeof(i));
            std::lock_guard<std::mutex> lk(mtx);
            if (head && head->next) {
                head = head->next->next;
            }
            big_stack[i & 1023] = reinterpret_cast<uint64_t>(p);
        }
    }
};

void cyc_a();
void cyc_b();
void cyc_c();

void cyc_a() { cyc_b(); }
void cyc_b() { cyc_c(); }
void cyc_c() { cyc_a(); }

} // namespace synth
)CPP";

    DeepSymbolGraph g;
    DeepSymbolGraphIngestor ing;
    ing.ingest_source(g, "synth_fixture.hpp", synth_hdr);
    g.compute_include_fanout();

    // Verify struct layout & cache-line straddle
    auto straddle_id = g.find_by_qname("synth::StraddleStruct");
    check(straddle_id.has_value(), "Parsed synth::StraddleStruct");
    if (straddle_id.has_value()) {
        const auto& lay = g.nodes[*straddle_id].layout;
        check(lay.fields.size() == 3, "StraddleStruct has 3 fields");
        check(lay.straddle_field_count >= 1, "Detected 64-byte cache-line straddle in StraddleStruct");
        check(lay.cache_line_span >= 2, "StraddleStruct spans >= 2 cache lines");
    }

    // Verify false sharing
    auto fs_id = g.find_by_qname("synth::FalseSharingStruct");
    check(fs_id.has_value(), "Parsed synth::FalseSharingStruct");
    if (fs_id.has_value()) {
        check(g.nodes[*fs_id].layout.has_false_sharing_risk, "Detected false-sharing risk on adjacent atomics");
    }

    // Verify INHERITS edge
    bool found_inherits = false;
    for (const auto& e : g.edges) {
        if (e.kind == EdgeKind::Inherits) found_inherits = true;
    }
    check(found_inherits, "Extracted INHERITS edge for DerivedEngine -> BaseEngine");

    // Verify Macro & TypeAlias
    check(g.find_by_qname("macro:HOT_BATCH_SIZE").has_value(), "Extracted #define HOT_BATCH_SIZE macro");
    check(g.find_by_qname("synth::CountT").has_value(), "Extracted using CountT type alias");

    // Verify all hot-loop anti-patterns
    auto has_ap = [&](AntiPatternKind k) {
        for (const auto& ap : g.antipatterns) {
            if (ap.kind == k) return true;
        }
        return false;
    };
    check(has_ap(AntiPatternKind::CacheLineStraddle), "AntiPattern: CacheLineStraddle emitted");
    check(has_ap(AntiPatternKind::FalseSharingRisk), "AntiPattern: FalseSharingRisk emitted");
    check(has_ap(AntiPatternKind::LoopHeapAlloc), "AntiPattern: LoopHeapAlloc (malloc) emitted");
    check(has_ap(AntiPatternKind::LoopUnreservedGrow), "AntiPattern: LoopUnreservedGrow (push_back) emitted");
    check(has_ap(AntiPatternKind::LoopStringConcat), "AntiPattern: LoopStringConcat (+=) emitted");
    check(has_ap(AntiPatternKind::LoopSyscallIo), "AntiPattern: LoopSyscallIo (write) emitted");
    check(has_ap(AntiPatternKind::LoopLockAcquire), "AntiPattern: LoopLockAcquire (lock_guard) emitted");
    check(has_ap(AntiPatternKind::PointerChaseAos), "AntiPattern: PointerChaseAos (->next->next) emitted");
    check(has_ap(AntiPatternKind::LargeStackFrame), "AntiPattern: LargeStackFrame (8192B) emitted");

    // Verify 3-hop directed cycle detection & non-zero holonomy curvature
    HpcMetaGnnScorer scorer;
    auto rep_avx2 = scorer.score_avx2(g);
    auto rep_scal = scorer.score_scalar(g);

    check(rep_avx2.curvature.directed_cycle_count >= 1, "GraphCurvatureEngine detected 3-hop directed cycle cyc_a->cyc_b->cyc_c->cyc_a");
    check(!rep_avx2.curvature.bottleneck_edges.empty(), "GraphCurvatureEngine identified negative Forman-Ricci bottleneck edges");

    // Verify hazardous_loop scores higher io_mem_risk than clean_leaf
    auto haz_id = g.find_by_qname("synth::DerivedEngine::hazardous_loop");
    auto cln_id = g.find_by_qname("synth::DerivedEngine::clean_leaf");
    check(haz_id.has_value() && cln_id.has_value(), "Parsed hazardous_loop and clean_leaf methods");
    if (haz_id.has_value() && cln_id.has_value()) {
        float haz_risk = rep_avx2.scores[*haz_id].io_mem_risk;
        float cln_risk = rep_avx2.scores[*cln_id].io_mem_risk;
        float haz_roi  = rep_avx2.scores[*haz_id].hpc_opt_roi;
        float cln_roi  = rep_avx2.scores[*cln_id].hpc_opt_roi;
        check(haz_risk > cln_risk, "hazardous_loop has strictly higher io_mem_risk than clean_leaf");
        check(haz_roi > cln_roi, "hazardous_loop has strictly higher hpc_opt_roi than clean_leaf");
    }

    // Verify bit-identical AVX2 vs Scalar GNN parity on synthetic graph
    bool gnn_exact = (rep_avx2.scores.size() == rep_scal.scores.size());
    for (size_t i = 0; i < rep_avx2.scores.size() && gnn_exact; ++i) {
        if (!float_bit_equal(rep_avx2.scores[i].hpc_opt_roi, rep_scal.scores[i].hpc_opt_roi) ||
            !float_bit_equal(rep_avx2.scores[i].io_mem_risk, rep_scal.scores[i].io_mem_risk) ||
            !float_bit_equal(rep_avx2.scores[i].max_bivector_shear, rep_scal.scores[i].max_bivector_shear)) {
            gnn_exact = false;
        }
    }
    check(gnn_exact, "HpcMetaGnnScorer score_avx2 is bit-identical (0 ULP) to score_scalar on synthetic graph");
}

void test_real_repo_telemetry_and_gnn(const fs::path& repo_root) {
    std::printf("--- Test 3: Real Repo Ingestion, Compiler -fopt-info, ELF/Disasm, /proc & AVX2 GNN ---\n");
    DeepSymbolGraph g;
    DeepSymbolGraphIngestor ing;

    size_t hdr_count = ing.ingest_directory(g, (repo_root / "include" / "cyber").string(), true);
    size_t src_cog_count = ing.ingest_directory(g, (repo_root / "src" / "cognitive").string(), true);
    size_t src_kg_count = ing.ingest_directory(g, (repo_root / "src" / "kg").string(), true);
    g.compute_include_fanout();

    std::printf("  Ingested files: headers=%zu, src/cognitive=%zu, src/kg=%zu | nodes=%zu, edges=%zu, antipatterns=%zu\n",
                hdr_count, src_cog_count, src_kg_count, g.nodes.size(), g.edges.size(), g.antipatterns.size());

    check(hdr_count >= 10, "Ingested real headers from include/cyber/");
    check(src_cog_count >= 3, "Ingested real sources from src/cognitive/");
    check(src_kg_count >= 4, "Ingested real sources from src/kg/");
    check(g.nodes.size() >= 200, "Extracted >= 200 fine-grained real symbols");
    check(g.edges.size() >= 300, "Extracted >= 300 fine-grained real edges");

    // Verify transitive include fan-out > 0 on real headers/sources
    uint32_t max_fanout = 0;
    for (const auto& nd : g.nodes) {
        if (nd.include_fanout > max_fanout) max_fanout = nd.include_fanout;
    }
    check(max_fanout >= 3, "Computed real transitive include fan-out >= 3");

    // Verify HyperKG bridge & CSR view
    auto csr = g.to_csr_view();
    check(csr.num_nodes == g.nodes.size(), "to_csr_view() matches DeepSymbolGraph node count");
    cyber::kg::HyperKG hkg;
    size_t exported = g.export_to_hyper_kg(hkg, "cyber_harness_wave2");
    check(exported >= 100, "export_to_hyper_kg() exported >= 100 real nodes");

    // Real g++ -fopt-info on src/cognitive/bivector_curvature.cpp
    fs::path target_cpp = repo_root / "src" / "cognitive" / "bivector_curvature.cpp";
    fs::path inc_dir = repo_root / "include";
    auto opt_res = ing.ingest_compiler_opt_info(target_cpp.string(), inc_dir.string(), &g);
    std::printf("  Compiler -fopt-info (%s): status=%s, optimized=%u, missed=%u, events=%zu\n",
                target_cpp.filename().c_str(), opt_res.status.c_str(),
                opt_res.optimized_count, opt_res.missed_count, opt_res.events.size());
    check(opt_res.ok && opt_res.status == "OK", "ingest_compiler_opt_info succeeded on real C++23 source");
    check((opt_res.optimized_count + opt_res.missed_count) > 0, "Parsed real g++ vectorization events");

    // Verify NODATA handling on missing source
    auto bad_opt = ing.ingest_compiler_opt_info((repo_root / "does_not_exist_xyz.cpp").string(), inc_dir.string());
    check(!bad_opt.ok && bad_opt.status.rfind("NODATA:", 0) == 0,
          "ingest_compiler_opt_info returns typed NODATA:<reason> on missing source");

    // Real ELF + objdump disassembly on the libcyber_harness.so this run links
    // against (executable's build dir), falling back to build/ if not found.
    fs::path lib_so = repo_root / "build" / "libcyber_harness.so";
    {
        fs::path exe_lib = executable_dir() / "libcyber_harness.so";
        std::error_code ec;
        if (fs::exists(exe_lib, ec)) lib_so = exe_lib;
    }
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
    /* The sanitized libcyber_harness.so is ~1.4 GiB of DWARF + redzones; an
     * objdump -d sweep over it exceeds the 900 s sweep budget (measured
     * TIMED_OUT at 900 s). Exercise the same real ELF/nm/objdump path on a
     * representative instrumented object (core.o: 98 symbols, real scalar/ISA
     * instructions) so the correctness checks stay meaningful and bounded. */
    {
        const fs::path obj = executable_dir() / "core.o";
        std::error_code ec;
        if (fs::exists(obj, ec)) {
            lib_so = obj;
            std::cout << "  [INFO] sanitizer ELF/disasm target: " << obj.string() << "\n";
        }
    }
#endif
    auto elf_res = ing.ingest_elf_and_disasm(lib_so.string(), &g, 150000);
    std::printf("  ELF/Disasm (%s): status=%s, symbols=%u, avx2_fma=%llu, scalar=%llu, indirect=%llu\n",
                lib_so.filename().c_str(), elf_res.status.c_str(), elf_res.total_symbols_parsed,
                static_cast<unsigned long long>(elf_res.total_avx2_fma_insns),
                static_cast<unsigned long long>(elf_res.total_scalar_insns),
                static_cast<unsigned long long>(elf_res.total_indirect_branches));
    check(elf_res.ok && elf_res.status == "OK",
          "ingest_elf_and_disasm succeeded on real ELF target");
    check(elf_res.total_symbols_parsed >= 50,
          "Parsed >= 50 ELF symbols from the ELF target");
    // The aggregate-SIMD-count assertion is deliberately NOT made here: Plan 30
    // REQ-30-29 mandates no global -mavx2/-mfma, so ISA presence is proven per
    // kernel (target attribute) in test_kernel_level_isa_proof() instead.
    check(elf_res.total_scalar_insns > 0, "Detected real scalar instructions in libcyber_harness.so");

    // Real /proc/self/* + getrusage telemetry
    auto proc_tel = DeepSymbolGraphIngestor::ingest_live_proc_telemetry();
    std::printf("  LiveProcTelemetry: status=%s, rss_kb=%llu, pss_kb=%llu, rchar=%llu, syscr=%llu, minflt=%lld\n",
                proc_tel.status.c_str(),
                static_cast<unsigned long long>(proc_tel.rss_kb),
                static_cast<unsigned long long>(proc_tel.pss_kb),
                static_cast<unsigned long long>(proc_tel.rchar),
                static_cast<unsigned long long>(proc_tel.syscr),
                static_cast<long long>(proc_tel.ru_minflt));
    check(proc_tel.io_ok && proc_tel.smaps_ok && proc_tel.rusage_ok, "LiveProcTelemetry read /proc/self/io, smaps_rollup, getrusage");
    check(proc_tel.rss_kb > 0, "LiveProcTelemetry rss_kb > 0");
    check(proc_tel.rchar > 0 && proc_tel.syscr > 0, "LiveProcTelemetry rchar > 0 and syscr > 0");

    // Run 2-layer AVX2 vs Scalar Meta-GNN over the full real graph
    HpcMetaGnnScorer scorer;
    auto rep_avx2 = scorer.score_avx2(g, &proc_tel);
    auto rep_scal = scorer.score_scalar(g, &proc_tel);

    check(rep_avx2.scores.size() == g.nodes.size(), "HpcMetaGnnScorer produced score for every real symbol");
    check(!rep_avx2.findings.empty(), "HpcMetaGnnScorer emitted ranked real HpcFindings");

    bool real_parity = (rep_avx2.scores.size() == rep_scal.scores.size()) &&
                       (rep_avx2.findings.size() == rep_scal.findings.size());
    bool bounds_ok = true;
    for (size_t i = 0; i < rep_avx2.scores.size(); ++i) {
        const auto& a = rep_avx2.scores[i];
        const auto& b = rep_scal.scores[i];
        if (a.hpc_opt_roi <= 0.0f || a.hpc_opt_roi >= 1.0f ||
            a.io_mem_risk <= 0.0f || a.io_mem_risk >= 1.0f) {
            bounds_ok = false;
        }
        if (!float_bit_equal(a.hpc_opt_roi, b.hpc_opt_roi) ||
            !float_bit_equal(a.io_mem_risk, b.io_mem_risk) ||
            !float_bit_equal(a.mean_incident_curvature, b.mean_incident_curvature) ||
            !float_bit_equal(a.max_bivector_shear, b.max_bivector_shear)) {
            real_parity = false;
        }
    }
    check(bounds_ok, "All real symbol hpc_opt_roi and io_mem_risk scores are strictly within (0, 1)");
    check(real_parity, "HpcMetaGnnScorer score_avx2 is bit-identical (0 ULP) to score_scalar on real repo graph");

    std::printf("  Curvature: edges=%zu, bottlenecks=%zu, min_ricci=%.2f, mean_ricci=%.2f, directed_cycles=%u\n",
                rep_avx2.curvature.edge_curvatures.size(),
                rep_avx2.curvature.bottleneck_edges.size(),
                static_cast<double>(rep_avx2.curvature.min_forman_ricci),
                static_cast<double>(rep_avx2.curvature.mean_forman_ricci),
                rep_avx2.curvature.directed_cycle_count);
    std::printf("  Top 5 ranked findings (of %zu total):\n", rep_avx2.findings.size());
    for (size_t i = 0; i < std::min<size_t>(5, rep_avx2.findings.size()); ++i) {
        const auto& f = rep_avx2.findings[i];
        std::printf("    [%zu] [%s] roi=%.3f %s @ %s:%u (%s) -- %s\n",
                    i + 1, severity_name(f.severity).data(), static_cast<double>(f.roi),
                    f.category.c_str(), f.symbol.c_str(), f.line,
                    fs::path(f.file_path).filename().c_str(), f.evidence.c_str());
    }
}

void test_mem_io_measurement_roofline_and_kg() {
    std::printf("--- Test 4: Memory/IO Measurement, Roofline Classification & KG Supersession ---\n");

    // 1. Zero-regex fixture parsing.
    MemIoRawSample s;
    const std::string status_txt =
        "Name:\tcyber_test\nVmHWM:\t  4096 kB\nVmRSS:\t  2048 kB\nVmSwap:\t     0 kB\n";
    check(parse_proc_status(status_txt, s), "parse /proc/self/status fixture");
    check(s.status_ok && s.vm_rss_kb == 2048 && s.vm_hwm_kb == 4096 && s.vm_swap_kb == 0,
          "status fixture yields VmRSS=2048, VmHWM=4096, VmSwap=0");

    const std::string io_txt =
        "rchar: 1000\nwchar: 500\nsyscr: 10\nsyscw: 5\nread_bytes: 800\nwrite_bytes: 400\n";
    check(parse_proc_io(io_txt, s), "parse /proc/self/io fixture");
    check(s.io_ok && s.rchar == 1000 && s.read_bytes == 800 && s.syscr == 10,
          "io fixture yields rchar=1000, read_bytes=800, syscr=10");

    const std::string statm_txt = "5000 2000 300 100 0 400 0\n";
    check(parse_proc_statm(statm_txt, s), "parse /proc/self/statm fixture");
    check(s.statm_ok && s.statm_size == 5000 && s.statm_resident == 2000 && s.statm_shared == 300,
          "statm fixture yields size=5000 resident=2000 shared=300");

    const std::string smaps_txt = "Rss:  2048 kB\nPss:  1500 kB\nPrivate_Dirty:  700 kB\nSwap:  0 kB\n";
    check(parse_proc_smaps_rollup(smaps_txt, s), "parse /proc/self/smaps_rollup fixture");
    check(s.smaps_ok && s.pss_kb == 1500 && s.private_dirty_kb == 700,
          "smaps fixture yields Pss=1500, Private_Dirty=700");

    const std::string vmstat_txt = "pgfault 12345\npgmajfault 67\npswpin 1\npswpout 2\n";
    check(parse_proc_vmstat(vmstat_txt, s), "parse /proc/vmstat fixture");
    check(s.vmstat_ok && s.pgfault == 12345 && s.pgmajfault == 67, "vmstat fixture yields pgfault=12345");

    // Malformed input is typed NODATA, never a zero-valued "measurement".
    MemIoRawSample bad;
    check(!parse_proc_io("this is not /proc/self/io", bad), "malformed io fixture rejected");
    check(!bad.io_ok, "malformed io fixture leaves io_ok=false (NODATA)");

    // 2. Delta and rates over a 2 s window.
    MemIoRawSample prev, cur;
    prev.ts_ns = 1'000'000'000ull;
    cur.ts_ns  = 3'000'000'000ull;
    parse_proc_status("VmRSS:  1024 kB\nVmHWM:  1024 kB\nVmSwap:  0 kB\n", prev);
    parse_proc_status("VmRSS:  1536 kB\nVmHWM:  2048 kB\nVmSwap:  0 kB\n", cur);
    parse_proc_io("rchar: 1000\nwchar: 500\nsyscr: 10\nsyscw: 5\nread_bytes: 800\nwrite_bytes: 400\n", prev);
    parse_proc_io("rchar: 3000\nwchar: 1500\nsyscr: 30\nsyscw: 15\nread_bytes: 1800\nwrite_bytes: 1400\n", cur);
    parse_proc_vmstat("pgfault 100\npgmajfault 2\npswpin 0\npswpout 0\n", prev);
    parse_proc_vmstat("pgfault 300\npgmajfault 12\npswpin 0\npswpout 0\n", cur);
    prev.rusage_ok = true; prev.cpu_seconds = 0.5;
    cur.rusage_ok  = true; cur.cpu_seconds  = 1.5;

    cyber::hardware::HardwareCaps caps{};
    caps.physical_cores = 8;
    caps.max_freq_mhz   = 3000;
    caps.avx2           = true;
    caps.fma            = true;
    caps.caches[static_cast<size_t>(cyber::hardware::CacheId::L1d)] = {32768, 64, 8, 2, true};
    caps.caches[static_cast<size_t>(cyber::hardware::CacheId::L2)]  = {262144, 64, 8, 2, true};
    caps.caches[static_cast<size_t>(cyber::hardware::CacheId::L3)]  = {8388608, 64, 16, 8, true};

    std::vector<KernelMemIoCount> mem_kernel = {{"touch_1mib", 1'000'000, 1'000'000, true, 1'000'000}};
    auto snap_mem = make_mem_io_snapshot(prev, cur, mem_kernel, caps, 100.0);
    check(snap_mem.delta.valid && snap_mem.delta.io_valid, "delta window is valid and io counters computed");
    check(std::abs(snap_mem.delta.window_seconds - 2.0) < 1e-9, "window = 2.0 s");
    check(snap_mem.delta.rchar == 2000 && std::abs(snap_mem.delta.rchar_per_s - 1000.0) < 1e-9,
          "rchar delta=2000, rate=1000 B/s");
    check(snap_mem.delta.read_bytes == 1000 && std::abs(snap_mem.delta.read_bytes_per_s - 500.0) < 1e-9,
          "read_bytes delta=1000, rate=500 B/s");
    check(snap_mem.delta.vm_rss_kb == 512 && std::abs(snap_mem.delta.rss_kb_per_s - 256.0) < 1e-9,
          "VmRSS delta=512 KiB, rate=256 KiB/s");
    check(snap_mem.delta.pgfault == 200 && snap_mem.delta.pgmajfault == 10,
          "pgfault delta=200, pgmajfault delta=10");
    check(std::abs(snap_mem.delta.cpu_seconds - 1.0) < 1e-9, "CPU seconds delta = 1.0 s");

    // Machine balance: 384 GFLOP/s MODEL / 100 GB/s measured = 3.84 flop/byte.
    check(std::abs(snap_mem.balance.peak_gflops - 384.0) < 1e-6,
          "MODEL peak = 8 cores * 3 GHz * 16 flop/cycle = 384 GFLOP/s");
    check(std::abs(snap_mem.balance.balance_flops_per_byte - 3.84) < 1e-9,
          "machine balance = 384 GFLOP/s / 100 GB/s = 3.84 flop/byte");

    // 3. Memory-bound vs compute-bound classification.
    check(snap_mem.classification.cls == MemIoStallClass::MemoryBound,
          "intensity 1.0 < balance 3.84 classifies memory-bound");
    check(snap_mem.recommendation.action == MemIoPolicyAction::ReduceWorkers,
          "memory-bound recommends reduce_workers");
    check(snap_mem.recommendation.advisory_only, "recommendation is advisory only");
    check(snap_mem.kernels.size() == 1 && snap_mem.kernels[0].cache_level == 3,
          "1 MiB working set attributed to L3 (level 3)");

    std::vector<KernelMemIoCount> compute_kernel = {{"flops_1mib", 1'000'000, 100'000'000, true, 1'000'000}};
    auto snap_compute = make_mem_io_snapshot(prev, cur, compute_kernel, caps, 100.0);
    check(snap_compute.classification.cls == MemIoStallClass::ComputeBound,
          "intensity 100 > balance 3.84 classifies compute-bound");
    check(snap_compute.recommendation.action == MemIoPolicyAction::IncreaseBatchSize,
          "strong compute-bound headroom recommends increase_batch_size");

    // No ops and no PMU -> typed NODATA, not a fabricated classification.
    auto snap_unknown = make_mem_io_snapshot(prev, cur, {}, caps, 0.0);
    check(snap_unknown.classification.cls == MemIoStallClass::Unknown &&
              starts_with_nodata(snap_unknown.classification.label),
          "without ops/PMU the classification is typed NODATA");
    check(snap_unknown.balance.state.rfind("NODATA:", 0) == 0,
          "without measured bandwidth the machine balance is NODATA");

    // 4. PMU absence is typed, never a fabricated counter.
    auto pmu = read_pmu_counters();
    check(pmu.ok || starts_with_nodata(pmu.status),
          "PMU counters are either read or typed NODATA:<reason>");
    if (!pmu.ok && pmu.status == "NODATA:pmu-unprivileged") {
        check(pmu.cycles == 0 && pmu.instructions == 0,
              "unprivileged PMU leaves counters at zero (no invented values)");
    }

    // 5. Deterministic snapshot digest.
    auto snap_again = make_mem_io_snapshot(prev, cur, mem_kernel, caps, 100.0);
    check(snap_mem.sha256 == snap_again.sha256 && snap_mem.sha256.size() == 64,
          "identical inputs produce the same 64-hex snapshot SHA-256");

    // 6. KG ingestion: repeat supersedes by generation, never duplicates.
    cyber::kg::HyperKG hkg;
    auto kg1 = ingest_mem_io_snapshot(hkg, snap_mem, 1);
    check(kg1.ok && kg1.snapshot_assertion.verdict == cyber::kg::AssertionVerdict::Accepted,
          "generation 1 snapshot edge Accepted");
    const size_t nodes_after_1 = hkg.total_node_count();
    const size_t edges_after_1 = hkg.edge_count();

    auto kg1b = ingest_mem_io_snapshot(hkg, snap_mem, 1);
    check(kg1b.snapshot_assertion.verdict == cyber::kg::AssertionVerdict::Duplicate,
          "same snapshot at same generation is Duplicate");
    check(hkg.total_node_count() == nodes_after_1 && hkg.edge_count() == edges_after_1,
          "duplicate ingestion adds no node or edge");

    auto kg2 = ingest_mem_io_snapshot(hkg, snap_compute, 2);
    check(kg2.snapshot_assertion.verdict == cyber::kg::AssertionVerdict::Superseded,
          "higher generation Supersedes the incumbent snapshot edge");
    check(hkg.total_node_count() == nodes_after_1 && hkg.edge_count() == edges_after_1,
          "supersede updates in place (no duplicate node/edge)");
    check(hkg.assertion_history(kg1.snapshot_assertion.edge_index).size() == 2,
          "assertion history records incumbent + superseding assertion");

    auto kg2b = ingest_mem_io_snapshot(hkg, snap_mem, 2);
    check(kg2b.snapshot_assertion.verdict == cyber::kg::AssertionVerdict::ConflictEqualGeneration,
          "same generation with different evidence is a typed conflict");
    check(hkg.assertion_conflicts().size() == 2,
          "typed conflicts recorded for snapshot and policy edges, incumbent kept");

    auto kg0 = ingest_mem_io_snapshot(hkg, snap_unknown, 0);
    check(kg0.snapshot_assertion.verdict == cyber::kg::AssertionVerdict::StaleGeneration,
          "lower generation is StaleGeneration (incumbent kept)");

    // 7. Real sample table from this host.
    auto t0 = sample_mem_io_raw();
    std::vector<uint64_t> touch(1u << 20, 7);
    uint64_t acc = 0;
    for (size_t i = 0; i < touch.size(); i += 8) { touch[i] += i; acc += touch[i]; }
    auto t1 = sample_mem_io_raw();
    std::vector<KernelMemIoCount> real_kernel = {
        {"touch_8mib", static_cast<uint64_t>(touch.size()) * sizeof(uint64_t),
         static_cast<uint64_t>(touch.size()), true,
         static_cast<uint64_t>(touch.size()) * sizeof(uint64_t)}};
    auto real_caps = cyber::hardware::detect_hardware();
    // Real bandwidth probe: the best measured roofline point supplies the
    // bandwidth half of the machine balance (FLOP/s stays an explicit MODEL).
    const auto roofline = cyber::hardware::measure_roofline(real_caps);
    double measured_peak_gbps = 0.0;
    for (const auto& p : roofline.points) {
        if (p.gbps > measured_peak_gbps) measured_peak_gbps = p.gbps;
    }
    auto real_snap = make_mem_io_snapshot(t0, t1, real_kernel, real_caps, measured_peak_gbps);

    std::printf("  Real /proc snapshot (window %.6f s):\n", real_snap.delta.window_seconds);
    std::printf("    %-18s %-14s %-14s %-14s %-14s\n", "source", "field", "value", "delta", "rate/s");
    std::printf("    %-18s %-14s %-14llu %-14llu %-14.1f\n", "/proc/self/status", "VmRSS KiB",
                static_cast<unsigned long long>(t1.vm_rss_kb),
                static_cast<unsigned long long>(real_snap.delta.vm_rss_kb),
                real_snap.delta.rss_kb_per_s);
    std::printf("    %-18s %-14s %-14llu %-14llu %-14.1f\n", "/proc/self/status", "VmHWM KiB",
                static_cast<unsigned long long>(t1.vm_hwm_kb),
                static_cast<unsigned long long>(real_snap.delta.vm_hwm_kb), 0.0);
    std::printf("    %-18s %-14s %-14llu %-14llu %-14.1f\n", "/proc/self/io", "rchar",
                static_cast<unsigned long long>(t1.rchar),
                static_cast<unsigned long long>(real_snap.delta.rchar),
                real_snap.delta.rchar_per_s);
    std::printf("    %-18s %-14s %-14llu %-14llu %-14.1f\n", "/proc/self/io", "read_bytes",
                static_cast<unsigned long long>(t1.read_bytes),
                static_cast<unsigned long long>(real_snap.delta.read_bytes),
                real_snap.delta.read_bytes_per_s);
    std::printf("    %-18s %-14s %-14llu %-14llu %-14.1f\n", "/proc/self/io", "write_bytes",
                static_cast<unsigned long long>(t1.write_bytes),
                static_cast<unsigned long long>(real_snap.delta.write_bytes),
                real_snap.delta.write_bytes_per_s);
    std::printf("    %-18s %-14s %-14llu %-14llu %-14.1f\n", "/proc/self/smaps", "Pss KiB",
                static_cast<unsigned long long>(t1.pss_kb),
                static_cast<unsigned long long>(real_snap.delta.pss_kb), 0.0);
    std::printf("    %-18s %-14s %-14llu %-14llu %-14.1f\n", "/proc/vmstat", "pgfault",
                static_cast<unsigned long long>(t1.pgfault),
                static_cast<unsigned long long>(real_snap.delta.pgfault), 0.0);
    std::printf("    %-18s %-14s %-14s\n", "PMU", "status", t1.pmu_status.c_str());
    std::printf("    %-18s %-14s %-14.3f GB/s, %-14.3f GFLOP/s, balance %-8.3f (%s / %s)\n",
                "roofline", "touch_8mib", real_snap.kernels[0].gbps,
                real_snap.kernels[0].gops, real_snap.balance.balance_flops_per_byte,
                real_snap.balance.flops_basis.c_str(),
                real_snap.balance.bandwidth_basis.c_str());
    std::printf("    classification: %s (%s)\n", real_snap.classification.label.c_str(),
                real_snap.classification.reason.c_str());
    std::printf("    recommendation: %s -- %s\n", real_snap.recommendation.action_name.c_str(),
                real_snap.recommendation.reason.c_str());
    check(real_snap.delta.valid && real_snap.delta.window_seconds > 0.0,
          "real sampling window is positive");
    check(real_snap.sample.status_ok && real_snap.sample.io_ok,
          "real /proc/self/status and /proc/self/io were readable");
    check(acc != 0, "real memory touch produced a non-zero sink");
}

void test_kernel_level_isa_proof(const fs::path& repo_root) {
    std::printf("--- Test 5: Kernel-Level ISA Proof (Plan 30 REQ-30-29: per-function target attr, no global -mavx2) ---\n");

    const fs::path build_dir = executable_dir();
    std::printf("  Build dir under audit: %s\n", build_dir.string().c_str());

    struct KernelPair {
        const char* object;
        const char* kernel_needle;
        const char* twin_needle;
        const char* label;
    };
    static const KernelPair kPairs[] = {
        {"gnn_avx2.o", "FWHTDebyeFieldMPNN12fwht256_avx2", "FWHTDebyeFieldMPNN14fwht256_scalar", "FWHTDebyeFieldMPNN::fwht256"},
        {"gnn_avx2.o", "MetaGNN20propagate_width_avx2", "MetaGNN22propagate_width_scalar", "MetaGNN::propagate_width"},
        {"substrate12d.o", "substrate19apply_bivector_avx2", "substrate21apply_bivector_scalar", "substrate::apply_bivector"},
        {"substrate12d.o", "substrate13fwht4096_avx2", "substrate15fwht4096_scalar", "substrate::fwht4096"},
        {"hdc_kernels.o", "hdc7hamming", "hdc14hamming_scalar", "hdc::hamming"},
        {"hdc_kernels.o", "hdc7permute", "hdc14permute_scalar", "hdc::permute"},
    };

    std::map<std::string, ObjectIsaAudit> audits;
    for (const auto& p : kPairs) {
        std::string objname = p.object;
        if (audits.count(objname) != 0) continue;
        const std::optional<fs::path> obj = find_kernel_object(build_dir, objname);
        if (!obj) {
            check(false, (std::string("kernel object present and unique: ") + objname).c_str());
            continue;
        }
        std::printf("  Kernel object %s -> %s\n", objname.c_str(), obj->string().c_str());
        ObjectIsaAudit audit;
        std::string err;
        bool ok = audit_object_file(*obj, audit, err);
        check(ok, (std::string("objdump audit succeeded on ") + objname).c_str());
        if (ok) audits.emplace(objname, std::move(audit));
    }

    // The exact predicate used for (a); reused verbatim for the non-vacuity probe (d).
    auto kernel_has_in_loop_ymm = [](const ObjectIsaAudit& obj, const std::vector<std::string>& syms) {
        return syms.size() == 1 && obj.at(syms[0]).ymm_in_loops > 0;
    };

    for (const auto& p : kPairs) {
        auto ait = audits.find(p.object);
        if (ait == audits.end()) continue;
        const ObjectIsaAudit& obj = ait->second;

        auto kernels = find_isa_symbols(obj, p.kernel_needle);
        auto twins = find_isa_symbols(obj, p.twin_needle);
        const FuncIsaAudit* k = (kernels.size() == 1) ? &obj.at(kernels[0]) : nullptr;
        const FuncIsaAudit* t = (twins.size() == 1) ? &obj.at(twins[0]) : nullptr;

        std::printf("    %-16s %-30s kernel in-loop ymm=%-3zu loops=%-2zu whole=%-3zu | twin in-loop ymm=%-3zu loops=%-2zu whole=%-3zu\n",
                    p.object, p.label,
                    k ? k->ymm_in_loops : 0, k ? k->loop_count : 0, k ? k->ymm_total : 0,
                    t ? t->ymm_in_loops : 0, t ? t->loop_count : 0, t ? t->ymm_total : 0);

        // (a) the AVX2-targeted kernel really emits %ymm inside its loop.
        check(kernel_has_in_loop_ymm(obj, kernels),
              (std::string("(a) AVX2 kernel emits in-loop %ymm: ") + p.label).c_str());
        // (b) its scalar twin emits ZERO in-loop %ymm, and has a loop to be in.
        bool twin_ok = twins.size() == 1 && t->loop_count >= 1 && t->ymm_in_loops == 0 && t->ymm_total == 0;
        check(twin_ok, (std::string("(b) scalar twin emits zero in-loop %ymm: ") + p.label).c_str());
    }

    // (d1) Non-vacuity of (a): the same predicate must FAIL on a scalar-only
    // kernel, so a kernel that lost its %ymm could never pass (a) vacuously.
    bool non_vacuous_kernel = false;
    if (auto it = audits.find("hdc_kernels.o"); it != audits.end()) {
        auto scalar_only = find_isa_symbols(it->second, "hdc14hamming_scalar");
        non_vacuous_kernel = scalar_only.size() == 1 && !kernel_has_in_loop_ymm(it->second, scalar_only);
        std::printf("  Non-vacuity (kernel loses %%ymm): scalar-only %s -> predicate=%s (expected false/FAIL)\n",
                    scalar_only.size() == 1 ? scalar_only[0].c_str() : "<not-found>",
                    non_vacuous_kernel ? "false" : "true");
    }
    check(non_vacuous_kernel, "(d1) Non-vacuity: in-loop %ymm predicate rejects a scalar-only kernel");

    // (c) Plan 30 rule: the top-level build files must not carry a global ISA flag.
    const std::string makefile_text = read_text_file(repo_root / "Makefile");
    const std::string cmake_text = read_text_file(repo_root / "CMakeLists.txt");
    const size_t mk_avx2 = count_substr(makefile_text, "-mavx2");
    const size_t cm_avx2 = count_substr(cmake_text, "-mavx2");
    const size_t mk_fma = count_substr(makefile_text, "-mfma");
    const size_t cm_fma = count_substr(cmake_text, "-mfma");
    std::printf("  Global ISA flag audit (Plan 30 rule: per-TU target attributes only): "
                "Makefile -mavx2=%zu -mfma=%zu | CMakeLists -mavx2=%zu -mfma=%zu\n",
                mk_avx2, mk_fma, cm_avx2, cm_fma);
    check(mk_avx2 == 0 && cm_avx2 == 0,
          "(c) No global -mavx2 in top-level Makefile/CMakeLists (Plan 30 REQ-30-29)");
    check(mk_fma == 0 && cm_fma == 0,
          "(c) No global -mfma in top-level Makefile/CMakeLists (Plan 30 REQ-30-29)");

    // (d2) Non-vacuity of (c): reintroduce the global flag into a temp Makefile
    // copy; the same count must then reject it.
    fs::path tampered = scratch_dir() / ("w2_ax_global_flag_probe_" +
        std::to_string(static_cast<unsigned long long>(::getpid())) + ".mk");
    {
        std::ofstream out(tampered, std::ios::binary | std::ios::trunc);
        out << makefile_text << "\nCXXFLAGS += -mavx2 -mfma\n";
    }
    const std::string tampered_text = read_text_file(tampered);
    const size_t tampered_avx2 = count_substr(tampered_text, "-mavx2");
    const bool tampered_would_pass = (tampered_avx2 == 0);
    std::printf("  Non-vacuity (global -mavx2 reintroduced): temp copy %s -> -mavx2 count=%zu, rule would %s (expected FAIL)\n",
                tampered.filename().c_str(), tampered_avx2, tampered_would_pass ? "PASS" : "FAIL");
    check(!tampered_would_pass,
          "(d2) Non-vacuity: reintroduced global -mavx2 is detected on a temp Makefile copy");
    std::error_code ec;
    fs::remove(tampered, ec);
}

} // namespace

int main(int argc, char** argv) {
    fs::path repo_root = find_repo_root(argc, argv);
    test_bivector_algebra_and_avx2_parity();
    test_synthetic_hpc_antipatterns_and_curvature();
    test_real_repo_telemetry_and_gnn(repo_root);
    test_mem_io_measurement_roofline_and_kg();
    test_kernel_level_isa_proof(repo_root);

    std::printf("\n=== test_hpc_bivector_kg summary: %d passed, %d failed ===\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
