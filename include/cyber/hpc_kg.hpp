#pragma once

// Compile-time poison check for CW_REGEX_IN_KG
#if defined(_GLIBCXX_REGEX) || defined(_LIBCPP_REGEX) || defined(_REGEX_) || defined(_REGEX_H)
#error "CW_REGEX_IN_KG VIOLATION: regular expression headers are strictly forbidden in cyber/hpc_kg"
#endif

#include "cyber/cognitive.hpp"
#include "cyber/core.hpp"
#include "cyber/hardware.hpp"
#include "cyber/kg.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace cyber::hpc {

/* ============================================================================
 * 1. Deep Fine-Grained Symbol, Struct/Cache-Line & Anti-Pattern Graph
 * ========================================================================== */

enum class SymbolKind : uint8_t {
    File      = 0,
    Header    = 1,
    Namespace = 2,
    Class     = 3,
    Struct    = 4,
    Union     = 5,
    Enum      = 6,
    Field     = 7,
    Method    = 8,
    Function  = 9,
    Template  = 10,
    Macro     = 11,
    TypeAlias = 12
};

enum class EdgeKind : uint8_t {
    Includes  = 0,
    Inherits  = 1,
    HasField  = 2,
    HasMethod = 3,
    Calls     = 4,
    UsesType  = 5,
    DefinedIn = 6,
    Contains  = 7
};

enum class AntiPatternKind : uint8_t {
    LoopHeapAlloc      = 0,
    LoopUnreservedGrow = 1,
    LoopStringConcat   = 2,
    LoopSyscallIo      = 3,
    LoopLockAcquire    = 4,
    PointerChaseAos    = 5,
    LargeStackFrame    = 6,
    CacheLineStraddle  = 7,
    FalseSharingRisk   = 8
};

enum class Severity : uint8_t {
    Info     = 0,
    Low      = 1,
    Medium   = 2,
    High     = 3,
    Critical = 4
};

std::string_view symbol_kind_name(SymbolKind k) noexcept;
std::string_view edge_kind_name(EdgeKind k) noexcept;
std::string_view antipattern_kind_name(AntiPatternKind k) noexcept;
std::string_view severity_name(Severity s) noexcept;

struct FieldLayout {
    std::string name;
    std::string type_name;
    uint32_t    line                 = 0;
    uint32_t    size_bytes           = 0;
    uint32_t    align_bytes          = 1;
    uint32_t    byte_offset          = 0;
    uint32_t    padding_before       = 0;
    bool        is_atomic_or_mutex   = false;
    bool        is_pointer_or_ref    = false;
    bool        straddles_cache_line = false;
};

struct TypeLayoutInfo {
    uint32_t                 total_size_bytes       = 0;
    uint32_t                 max_align_bytes        = 1;
    uint32_t                 internal_padding_bytes = 0;
    uint32_t                 tail_padding_bytes     = 0;
    uint32_t                 cache_line_span        = 0;
    uint32_t                 straddle_field_count   = 0;
    uint32_t                 explicit_alignas       = 0;
    bool                     has_false_sharing_risk = false;
    std::vector<FieldLayout> fields;
};

struct FunctionMetrics {
    std::string return_type;
    uint32_t    param_count           = 0;
    bool        is_inline             = false;
    bool        is_constexpr          = false;
    bool        is_noexcept           = false;
    bool        is_virtual            = false;
    bool        is_static             = false;
    uint32_t    max_loop_depth        = 0;
    uint32_t    branch_count          = 0;
    uint32_t    estimated_stack_bytes = 0;
    uint32_t    loop_alloc_count      = 0;
    uint32_t    loop_io_syscall_count = 0;
    uint32_t    loop_lock_count       = 0;
    uint32_t    pointer_chase_count   = 0;
};

struct AntiPatternHit {
    AntiPatternKind kind        = AntiPatternKind::LoopHeapAlloc;
    uint32_t        symbol_id   = 0;
    std::string     file_path;
    std::string     symbol_qname;
    uint32_t        line        = 0;
    uint32_t        loop_depth  = 0;
    std::string     detail;
};

struct DeepSymbolNode {
    uint32_t        id                      = 0;
    SymbolKind      kind                    = SymbolKind::Function;
    std::string     name;
    std::string     qname;
    std::string     file_path;
    uint32_t        start_line              = 0;
    uint32_t        end_line                = 0;
    bool            is_header               = false;
    bool            is_template             = false;
    uint32_t        include_fanout          = 0;
    float           header_bloat_score      = 0.0f;
    TypeLayoutInfo  layout{};
    FunctionMetrics fn{};
    std::string     extra_detail;

    // Raw compiler & ELF/ISA telemetry mapped onto this symbol
    uint32_t        vec_optimized_count     = 0;
    uint32_t        vec_missed_count        = 0;
    uint64_t        elf_size_bytes          = 0;
    uint32_t        avx2_fma_insn_count     = 0;
    uint32_t        scalar_insn_count       = 0;
    uint32_t        indirect_branch_count   = 0;
    float           simd_utilization_ratio  = 0.0f;
};

struct DeepSymbolEdge {
    uint32_t src    = 0;
    uint32_t dst    = 0;
    EdgeKind kind   = EdgeKind::Calls;
    float    weight = 1.0f;
    uint32_t line   = 0;
};

struct DeepSymbolGraph {
    std::vector<DeepSymbolNode>               nodes;
    std::vector<DeepSymbolEdge>               edges;
    std::vector<AntiPatternHit>               antipatterns;
    std::unordered_map<std::string, uint32_t> qname_to_id;
    std::unordered_map<std::string, uint32_t> file_to_id;

    uint32_t add_or_get_node(const DeepSymbolNode& node);
    void     add_edge(uint32_t src, uint32_t dst, EdgeKind kind,
                      float weight = 1.0f, uint32_t line = 0);

    std::optional<uint32_t> find_by_qname(std::string_view qname) const;
    std::optional<uint32_t> find_enclosing_function(std::string_view file_path,
                                                    uint32_t line) const;

    // Computes transitive include fan-out & header bloat score across INCLUDES edges
    void compute_include_fanout();

    // Bridges to existing cyber::cognitive::CsrGraphView and cyber::kg::HyperKG
    cyber::cognitive::CsrGraphView to_csr_view() const;
    size_t export_to_hyper_kg(cyber::kg::HyperKG& kg, std::string_view repo_name) const;
};

/* ============================================================================
 * 2. Real Raw Compiler, ELF/ISA & OS Telemetry Structures
 * ========================================================================== */

struct CompilerVecEvent {
    std::string file_path;
    uint32_t    line              = 0;
    uint32_t    col               = 0;
    bool        optimized         = false;
    std::string message;
    std::string enclosing_symbol;
    uint32_t    enclosing_node_id = UINT32_MAX;
};

struct CompilerOptInfoResult {
    bool                          ok              = false;
    std::string                   status; // "OK" or "NODATA:<reason>"
    std::string                   source_path;
    uint32_t                      optimized_count = 0;
    uint32_t                      missed_count    = 0;
    std::vector<CompilerVecEvent> events;
};

struct ElfSymbolIsaStats {
    std::string demangled_name;
    uint64_t    size_bytes             = 0;
    uint32_t    avx2_fma_insns         = 0;
    uint32_t    scalar_fp_int_insns    = 0;
    uint32_t    indirect_branch_insns  = 0;
    uint32_t    total_insns            = 0;
    float       simd_utilization_ratio = 0.0f;
};

struct ElfDisasmResult {
    bool                           ok                      = false;
    std::string                    status; // "OK" or "NODATA:<reason>"
    std::string                    binary_path;
    uint32_t                       total_symbols_parsed    = 0;
    uint64_t                       total_avx2_fma_insns    = 0;
    uint64_t                       total_scalar_insns      = 0;
    uint64_t                       total_indirect_branches = 0;
    std::vector<ElfSymbolIsaStats> symbols;
};

struct LiveProcTelemetry {
    bool        io_ok            = false;
    bool        smaps_ok         = false;
    bool        rusage_ok        = false;
    std::string status;

    // /proc/self/io
    uint64_t    rchar            = 0;
    uint64_t    wchar            = 0;
    uint64_t    syscr            = 0;
    uint64_t    syscw            = 0;
    uint64_t    read_bytes       = 0;
    uint64_t    write_bytes      = 0;

    // /proc/self/smaps_rollup (KiB)
    uint64_t    rss_kb           = 0;
    uint64_t    pss_kb           = 0;
    uint64_t    private_dirty_kb = 0;
    uint64_t    swap_kb          = 0;

    // getrusage(RUSAGE_SELF)
    int64_t     ru_minflt        = 0;
    int64_t     ru_majflt        = 0;
    int64_t     ru_nvcsw         = 0;
    int64_t     ru_nivcsw        = 0;
};

class DeepSymbolGraphIngestor {
public:
    DeepSymbolGraphIngestor() = default;

    // Zero-regex C/C++23 structural parser for headers (.h/.hpp) and sources (.cpp/.cc)
    void   ingest_source(DeepSymbolGraph& graph,
                         std::string_view file_path,
                         std::string_view content) const;
    bool   ingest_file(DeepSymbolGraph& graph, const std::string& file_path) const;
    size_t ingest_directory(DeepSymbolGraph& graph,
                            const std::string& dir_path,
                            bool recursive = true) const;

    // Real g++ -fopt-info-vec-optimized -fopt-info-vec-missed via fork/exec + pipe
    CompilerOptInfoResult ingest_compiler_opt_info(const std::string& cpp_path,
                                                   const std::string& include_dir,
                                                   DeepSymbolGraph* graph = nullptr) const;

    // Real nm -C -S --size-sort + objdump -d --demangle via fork/exec + pipe
    ElfDisasmResult ingest_elf_and_disasm(const std::string& binary_path,
                                          DeepSymbolGraph* graph = nullptr,
                                          size_t max_disasm_lines = 250000) const;

    // Real /proc/self/io, /proc/self/smaps_rollup, getrusage(RUSAGE_SELF)
    static LiveProcTelemetry ingest_live_proc_telemetry();
};

/* ============================================================================
 * 2b. Memory/IO measurement, roofline accounting and KG ingestion
 *
 * Every number is either measured from the OS or typed NODATA.  The PMU
 * (perf_event_open) is used only when the kernel permits it; a permission
 * block (EPERM/EACCES, e.g. perf_event_paranoid) leaves the counters at zero
 * with status "NODATA:pmu-paranoid" (never a made-up value).  Deltas are
 * computed over a sampling window; a counter reset is a typed NODATA for that
 * group, not a negative rate.
 * ========================================================================== */

/* One raw sample of every source.  A `*_ok == false` source leaves its
 * fields at zero and is reported as NODATA by the snapshot state. */
struct MemIoRawSample {
    uint64_t ts_ns = 0;

    // /proc/self/status
    bool     status_ok       = false;
    uint64_t vm_rss_kb       = 0;
    uint64_t vm_hwm_kb       = 0;
    uint64_t vm_swap_kb      = 0;

    // /proc/self/io
    bool     io_ok           = false;
    uint64_t rchar           = 0;
    uint64_t wchar           = 0;
    uint64_t syscr           = 0;
    uint64_t syscw           = 0;
    uint64_t read_bytes      = 0;
    uint64_t write_bytes     = 0;

    // /proc/self/statm (pages)
    bool     statm_ok        = false;
    uint64_t statm_size      = 0;
    uint64_t statm_resident  = 0;
    uint64_t statm_shared    = 0;

    // /proc/self/smaps_rollup (KiB)
    bool     smaps_ok        = false;
    uint64_t smaps_rss_kb    = 0;
    uint64_t pss_kb          = 0;
    uint64_t private_dirty_kb = 0;
    uint64_t smaps_swap_kb   = 0;

    // /proc/vmstat (system wide)
    bool     vmstat_ok       = false;
    uint64_t pgfault         = 0;
    uint64_t pgmajfault      = 0;
    uint64_t pswpin          = 0;
    uint64_t pswpout         = 0;

    // getrusage(RUSAGE_SELF)
    bool     rusage_ok       = false;
    int64_t  minflt          = 0;
    int64_t  majflt          = 0;
    int64_t  nvcsw           = 0;
    int64_t  nivcsw          = 0;
    double   cpu_seconds     = 0.0;

    // perf_event_open / __rdpmc counters (only when permitted)
    bool        pmu_ok       = false;
    std::string pmu_status   = "NODATA:pmu-unprivileged";
    uint64_t    pmu_cycles   = 0;
    uint64_t    pmu_instructions = 0;
    uint64_t    pmu_cache_references = 0;
    uint64_t    pmu_cache_misses    = 0;
    uint64_t    pmu_stalled_cycles_mem = 0;
};

/* Delta and rates over one sampling window.  `valid` is false when the window
 * is unusable (zero/negative time) or a counter went backwards. */
struct MemIoDelta {
    bool        valid          = false;
    std::string state          = "NODATA:no-window";
    double      window_seconds = 0.0;

    bool     io_valid          = false;
    uint64_t rchar             = 0;
    uint64_t wchar             = 0;
    uint64_t read_bytes        = 0;
    uint64_t write_bytes       = 0;
    uint64_t syscr             = 0;
    uint64_t syscw             = 0;
    double   rchar_per_s       = 0.0;
    double   wchar_per_s       = 0.0;
    double   read_bytes_per_s  = 0.0;
    double   write_bytes_per_s = 0.0;
    double   iops              = 0.0;
    double   bytes_per_s       = 0.0;

    bool     memory_valid      = false;
    int64_t  vm_rss_kb         = 0;
    int64_t  vm_hwm_kb         = 0;
    int64_t  vm_swap_kb        = 0;
    int64_t  pss_kb            = 0;
    int64_t  private_dirty_kb  = 0;
    double   rss_kb_per_s      = 0.0;

    bool     faults_valid      = false;
    uint64_t pgfault           = 0;
    uint64_t pgmajfault         = 0;
    uint64_t pswpin            = 0;
    uint64_t pswpout           = 0;

    bool     cpu_valid         = false;
    double   cpu_seconds       = 0.0;
};

/* Static traffic for one kernel invocation, supplied by the caller (the
 * kernel definition owns these counts, not the PMU). */
struct KernelMemIoCount {
    std::string kernel;
    uint64_t    bytes_moved       = 0;
    uint64_t    ops               = 0;
    bool        ops_measured      = false;
    uint64_t    working_set_bytes = 0;
};

/* Per-kernel roofline point: achieved GB/s and arithmetic intensity over the
 * sampling window.  `cache_level` follows hardware.hpp (1=L1d .. 4=memory,
 * 0=unknown). */
struct KernelRooflinePoint {
    std::string kernel;
    uint32_t    cache_level          = 0;
    uint64_t    working_set_bytes    = 0;
    uint64_t    bytes_moved          = 0;
    uint64_t    ops                  = 0;
    bool        ops_measured         = false;
    double      seconds              = 0.0;
    double      gbps                 = 0.0;
    double      gops                 = 0.0;
    double      arithmetic_intensity = 0.0;
    std::string state                = "NODATA:unmeasured";
};

/* Machine balance derived from hardware.hpp.  Peak FLOP/s is a MODEL from
 * cores * clock * lanes (explicitly not a measurement).  Peak bandwidth is
 * MEASURED only when a roofline probe is supplied. */
struct MachineBalance {
    std::string state                  = "NODATA:unmeasured";
    double      peak_gflops            = 0.0;
    double      peak_gbps              = 0.0;
    double      balance_flops_per_byte = 0.0;
    std::string flops_basis            = "NODATA:flops-unmodeled";
    std::string bandwidth_basis        = "NODATA:bandwidth-unmeasured";
};

enum class MemIoStallClass : uint8_t {
    Unknown = 0,
    MemoryBound,
    ComputeBound
};

struct MemIoClassification {
    MemIoStallClass cls                     = MemIoStallClass::Unknown;
    std::string     label                   = "NODATA:unclassified";
    double          arithmetic_intensity    = 0.0;
    bool            intensity_measured     = false;
    double          machine_balance        = 0.0;
    std::string     reason;
};

enum class MemIoPolicyAction : uint8_t {
    Hold = 0,
    ReduceWorkers,
    ReduceBatchSize,
    IncreaseBatchSize
};

/* Advisory only.  `advisory_only` is always true: the snapshot never changes
 * behaviour by itself, it reports the recommendation and its reason. */
struct MemIoRecommendation {
    MemIoPolicyAction action        = MemIoPolicyAction::Hold;
    std::string       action_name   = "hold";
    std::string       reason;
    bool              advisory_only = true;
};

struct MemIoSnapshot {
    uint64_t                      ts_ns = 0;
    MemIoRawSample                sample;
    MemIoDelta                    delta;
    std::vector<KernelRooflinePoint> kernels;
    MachineBalance                balance;
    MemIoClassification           classification;
    MemIoRecommendation           recommendation;
    std::string                   state = "NODATA:unmeasured";
    std::string                   sha256;
    std::string                   payload;

    uint64_t total_bytes_moved() const noexcept;
};

/* Zero-regex parsers.  A fixture (or a real file's contents) is parsed into
 * `out`; the matching `*_ok` flag is set only when at least one expected
 * field parsed.  Malformed text leaves the flag false. */
bool parse_proc_status(std::string_view text, MemIoRawSample& out);
bool parse_proc_io(std::string_view text, MemIoRawSample& out);
bool parse_proc_statm(std::string_view text, MemIoRawSample& out);
bool parse_proc_smaps_rollup(std::string_view text, MemIoRawSample& out);
bool parse_proc_vmstat(std::string_view text, MemIoRawSample& out);

/* PMU counters, read only when perf_event_open is permitted. */
struct PmuCounters {
    bool        ok     = false;
    std::string status = "NODATA:pmu-unprivileged";
    uint64_t    cycles = 0;
    uint64_t    instructions = 0;
    uint64_t    cache_references = 0;
    uint64_t    cache_misses = 0;
    uint64_t    stalled_cycles_mem = 0;
};
PmuCounters read_pmu_counters();

/* Real sample: /proc/self/{status,io,statm,smaps_rollup}, /proc/vmstat,
 * getrusage and (when permitted) the PMU.  `ts_ns == 0` uses now_ns(). */
MemIoRawSample sample_mem_io_raw(uint64_t ts_ns = 0);

/* Peak FLOP/s model + optional measured bandwidth -> machine balance. */
MachineBalance derive_machine_balance(const hardware::HardwareCaps& caps,
                                      double measured_peak_gbps = 0.0);

/* Build a snapshot from two samples (prev -> cur), the per-kernel traffic and
 * the machine envelope.  Deterministic for identical inputs. */
MemIoSnapshot make_mem_io_snapshot(const MemIoRawSample& prev,
                                  const MemIoRawSample& cur,
                                  const std::vector<KernelMemIoCount>& kernels,
                                  const hardware::HardwareCaps& caps,
                                  double measured_peak_gbps = 0.0);

/* Result of one snapshot ingestion.  The stream / snapshot / policy nodes are
 * stable, so a repeated ingestion asserts the same logical edges and the
 * generation ledger decides accepted / superseded / duplicate / conflict. */
struct MemIoKgResult {
    bool                       ok = false;
    uint32_t                   stream_node   = 0xFFFFFFFFu;
    uint32_t                   snapshot_node = 0xFFFFFFFFu;
    uint32_t                   policy_node   = 0xFFFFFFFFu;
    kg::AssertionOutcome       snapshot_assertion{};
    kg::AssertionOutcome       policy_assertion{};
    size_t                     node_count = 0;
    size_t                     edge_count = 0;
};

MemIoKgResult ingest_mem_io_snapshot(kg::HyperKG& kg,
                                     const MemIoSnapshot& snap,
                                     uint32_t generation,
                                     std::string_view stream_name = "mem_io:stream");

/* ============================================================================
 * 3. 12D 66-Plane Exterior Algebra Bivector, Curvature & AVX2 Meta-GNN Engine
 * ========================================================================== */

inline constexpr uint32_t kStateDim       = 12;
inline constexpr uint32_t kBivectorPlanes = 66; // C(12, 2) = 66

enum StateAxis : uint32_t {
    ComputeIntensity   = 0,
    MemBwPressure      = 1,
    CacheStraddleRisk  = 2,
    IoSyscallDensity   = 3,
    AllocChurn         = 4,
    VecCoverage        = 5,
    BranchEntropy      = 6,
    IncludeFanout      = 7,
    CouplingCentrality = 8,
    DefectDensity      = 9,
    AuthorityDistance  = 10,
    Staleness          = 11
};

struct alignas(32) State12D {
    std::array<float, kStateDim> v{};

    constexpr float&       operator[](uint32_t idx) noexcept { return v[idx]; }
    constexpr const float& operator[](uint32_t idx) const noexcept { return v[idx]; }
};

struct alignas(32) Bivector66 {
    std::array<float, kBivectorPlanes> b{};

    constexpr float&       operator[](uint32_t idx) noexcept { return b[idx]; }
    constexpr const float& operator[](uint32_t idx) const noexcept { return b[idx]; }

    static constexpr uint32_t plane_index(uint32_t i, uint32_t j) noexcept {
        // Requires 0 <= i < j < 12
        return i * (2u * kStateDim - 1u - i) / 2u + (j - i - 1u);
    }
};

// Exact 66-plane antisymmetric wedge product u ^ v (B_ij = u_i*v_j - u_j*v_i)
// Bit-identical AVX2 and scalar twins under -fno-fast-math -ffp-contract=off
Bivector66 wedge_scalar(const State12D& u, const State12D& v) noexcept;
Bivector66 wedge_avx2(const State12D& u, const State12D& v) noexcept;

float bivector_norm_scalar(const Bivector66& bv) noexcept;
float bivector_norm_avx2(const Bivector66& bv) noexcept;

struct EdgeCurvature {
    uint32_t edge_index     = 0;
    uint32_t src            = 0;
    uint32_t dst            = 0;
    EdgeKind kind           = EdgeKind::Calls;
    float    forman_ricci   = 0.0f;
    float    bivector_shear = 0.0f;
};

struct CycleHolonomy {
    std::array<uint32_t, 3> nodes{};
    float                   holonomy_norm     = 0.0f;
    bool                    is_directed_cycle = false;
    EdgeKind                dominant_kind     = EdgeKind::Calls;
};

struct CurvatureReport {
    std::vector<EdgeCurvature> edge_curvatures;
    std::vector<CycleHolonomy> cycles;
    std::vector<uint32_t>      bottleneck_edges;
    float                      min_forman_ricci     = 0.0f;
    float                      mean_forman_ricci    = 0.0f;
    uint32_t                   directed_cycle_count = 0;
};

class GraphCurvatureEngine {
public:
    static CurvatureReport analyze(const DeepSymbolGraph& graph,
                                   const std::vector<State12D>& states,
                                   bool use_avx2 = true);
};

struct SymbolHpcScore {
    uint32_t    node_id                 = 0;
    std::string qname;
    std::string file_path;
    uint32_t    line                    = 0;
    float       hpc_opt_roi             = 0.0f; // [0, 1]
    float       io_mem_risk             = 0.0f; // [0, 1]
    float       mean_incident_curvature = 0.0f;
    float       max_bivector_shear      = 0.0f;
    State12D    state{};
};

struct HpcFinding {
    std::string file_path;
    std::string symbol;
    uint32_t    line     = 0;
    std::string category;
    Severity    severity = Severity::Medium;
    float       roi      = 0.0f;
    std::string evidence;
};

struct HpcGnnReport {
    std::vector<State12D>       node_states;
    CurvatureReport             curvature;
    std::vector<SymbolHpcScore> scores;
    std::vector<HpcFinding>     findings;
};

class HpcMetaGnnScorer {
public:
    explicit HpcMetaGnnScorer(uint64_t seed = 0x51A7E12DULL);

    static std::vector<State12D> extract_node_states(
        const DeepSymbolGraph& graph,
        const LiveProcTelemetry* proc = nullptr);

    // 2-layer message-passing GNN (AVX2 + bit-identical scalar twin)
    HpcGnnReport score_avx2(const DeepSymbolGraph& graph,
                            const LiveProcTelemetry* proc = nullptr) const;
    HpcGnnReport score_scalar(const DeepSymbolGraph& graph,
                              const LiveProcTelemetry* proc = nullptr) const;

private:
    static constexpr uint32_t kHiddenDim = 16;

    // Layer 1: 12 -> 16 (self + neighbor message)
    alignas(32) std::array<float, kHiddenDim * kStateDim>  w1_self_{};
    alignas(32) std::array<float, kHiddenDim * kStateDim>  w1_msg_{};
    alignas(32) std::array<float, kHiddenDim>              b1_{};

    // Layer 2: 16 -> 16 (self + neighbor message)
    alignas(32) std::array<float, kHiddenDim * kHiddenDim> w2_self_{};
    alignas(32) std::array<float, kHiddenDim * kHiddenDim> w2_msg_{};
    alignas(32) std::array<float, kHiddenDim>              b2_{};

    // Readout heads: 16 -> 2 (hpc_opt_roi, io_mem_risk)
    alignas(32) std::array<float, kHiddenDim>              w_roi_{};
    alignas(32) std::array<float, kHiddenDim>              w_risk_{};
    float                                                  b_roi_  = 0.0f;
    float                                                  b_risk_ = 0.0f;

    HpcGnnReport score_impl(const DeepSymbolGraph& graph,
                            const LiveProcTelemetry* proc,
                            bool use_avx2) const;
};

} // namespace cyber::hpc
