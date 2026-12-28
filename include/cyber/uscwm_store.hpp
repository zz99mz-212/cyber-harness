// include/cyber/uscwm_store.hpp
//
// Plan 31 · Wave 8 · Lane L8.2 (REQ-31-15..18, CW_31_19).
//
// The CYBUSC01 immutable generation store: a 64B-aligned mmap arena with an
// exact 128B sealed header, a SoA node arena, a dual forward/reverse PCSR and
// the CAS-v3 / Differential-v4 / Saturation-v5 pieces that feed it.
//
// Invariants honoured here:
//   * Region 0 is exactly 128 bytes (two cache lines) and 64B aligned.
//   * A single tampered header byte fails closed: the header CRC32C covers
//     every byte of the header (the CRC field itself is treated as zero).
//   * All section offsets are 64B aligned, monotone and inside the file.
//   * Missing/corrupt material is refused with a typed error string, never
//     silently accepted or treated as zero.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::uscwm {

// ---------------------------------------------------------------------------
// Region 0 · Header
// ---------------------------------------------------------------------------

inline constexpr std::array<char, 8> kUscwmMagic{{'C', 'Y', 'B', 'U', 'S', 'C', '0', '1'}};
inline constexpr uint32_t kUscwmHeaderVersion = 1;
inline constexpr size_t   kUscwmHeaderBytes   = 128;
inline constexpr size_t   kUscwmSectionAlign  = 64;
inline constexpr uint32_t kUscwmFlagSealed    = 1u << 0;

// Exact byte layout (128B, alignas(64)):
//    0  magic[8]
//    8  version:u32        12 flags:u32
//   16  epoch:u64          24 node_count:u64
//   32  fwd_edge_count    40 rev_edge_count
//   48  string_pool_offset 56 soa_nodes_offset
//   64  fwd_csr_offset    72 rev_csr_offset
//   80  aux_section_offset (Region 5/6 HNSW+topology when present, 0 = absent)
//   88  generation_root_sha256[32]
//  120  header_crc32c:u32 124 reserved_pad:u32
struct alignas(64) UscwmHeader {
    char     magic[8]{};
    uint32_t version{0};
    uint32_t flags{0};
    uint64_t epoch{0};
    uint64_t node_count{0};
    uint64_t fwd_edge_count{0};
    uint64_t rev_edge_count{0};
    uint64_t string_pool_offset{0};
    uint64_t soa_nodes_offset{0};
    uint64_t fwd_csr_offset{0};
    uint64_t rev_csr_offset{0};
    uint64_t aux_section_offset{0};
    uint8_t  generation_root_sha256[32]{};
    uint32_t header_crc32c{0};
    uint32_t reserved_pad{0};
};

static_assert(sizeof(UscwmHeader) == kUscwmHeaderBytes,
              "CYBUSC01 header must be exactly 2 cache lines");
static_assert(alignof(UscwmHeader) == kUscwmSectionAlign,
              "CYBUSC01 header must be 64B aligned");
static_assert(offsetof(UscwmHeader, generation_root_sha256) == 88);
static_assert(offsetof(UscwmHeader, header_crc32c) == 120);

// CRC32C over all 128 header bytes with header_crc32c treated as zero.
uint32_t compute_header_crc32c(const UscwmHeader& header) noexcept;
// Stamps magic/version and the CRC. Offsets/counts must already be final.
void seal_header(UscwmHeader& header) noexcept;
// Magic + version + reserved + CRC + section alignment/order/bounds.
// Writes a typed USCWM_* reason on failure.
bool validate_header(const UscwmHeader& header, uint64_t file_bytes,
                     std::string* err_out = nullptr);

// ---------------------------------------------------------------------------
// Edges, node metrics and node hashes
// ---------------------------------------------------------------------------

struct alignas(16) UscwmEdge {
    uint32_t dst_node{0};
    uint16_t rel_kind{0};
    uint8_t  family{0};
    uint8_t  flags{0};
    uint16_t conf_q16{65535};
    uint16_t gen_epoch_low{0};
    uint32_t provenance_id{0};
};
static_assert(sizeof(UscwmEdge) == 16, "UscwmEdge must be exactly 16B");
static_assert(alignof(UscwmEdge) == 16, "UscwmEdge must be 16B aligned");

struct NodeMetrics {
    uint16_t cyclomatic_cc{1};
    uint16_t cognitive_cc{0};
    uint16_t max_nesting{0};
    uint16_t loc{0};
    uint16_t param_count{0};
    uint16_t return_count{0};
    uint32_t git_churn_90d{0};
};

struct NodeHashes {
    uint64_t wl_hash64{0};
    uint64_t t1_exact64{0};
    uint64_t t2_norm_id64{0};
    uint64_t t3_norm_lit64{0};
    uint64_t cfg_sig64{0};
};

// One node as handed to the arena builder. The builder lays the columns out
// as SoA; this aggregate is only the input form.
struct UscwmNodeInput {
    uint32_t kind{0};
    uint32_t lang{0};
    uint32_t plane{0};
    uint32_t evidence{0};
    uint32_t community_id{0};
    uint32_t scc_id{0};
    uint32_t file_id{0};
    uint32_t span_start{0};
    uint32_t span_end{0};
    uint32_t span_line0{0};
    uint32_t span_line1{0};
    NodeMetrics metrics{};
    NodeHashes  hashes{};
    std::array<int16_t, 24> coord24d{};
    uint16_t risk_q16{0};
    uint16_t bug_prob_q16{0};
    uint16_t contract_cov_q16{0};
};

// Read-only SoA view over a mapped generation. Every pointer is 64B-section
// relative and valid for `count` elements while the store is open.
struct UscwmNodeSoAView {
    uint64_t count{0};
    const uint32_t* kind{nullptr};
    const uint32_t* lang{nullptr};
    const uint32_t* plane{nullptr};
    const uint32_t* evidence{nullptr};
    const uint32_t* community_id{nullptr};
    const uint32_t* scc_id{nullptr};
    const uint32_t* file_id{nullptr};
    const uint32_t* span_start{nullptr};
    const uint32_t* span_end{nullptr};
    const uint32_t* span_line0{nullptr};
    const uint32_t* span_line1{nullptr};
    const NodeMetrics* metrics{nullptr};
    const NodeHashes*  hashes{nullptr};
    const int16_t (*coord24d)[24]{nullptr};
    const uint16_t* risk_q16{nullptr};
    const uint16_t* bug_prob_q16{nullptr};
    const uint16_t* contract_cov_q16{nullptr};
};

// Region 2 writer: stores inputs, serializes parallel columns.
class UscwmNodeArenaBuilder {
public:
    void add(const UscwmNodeInput& node) { nodes_.push_back(node); }
    size_t size() const noexcept { return nodes_.size(); }
    size_t serialized_size() const noexcept;
    bool   serialize(uint8_t* dst, size_t cap) const noexcept;

private:
    std::vector<UscwmNodeInput> nodes_;
};

// ---------------------------------------------------------------------------
// Region 1 · Intern table
// ---------------------------------------------------------------------------

class UscwmStringPoolBuilder {
public:
    uint32_t intern(std::string_view value);
    uint32_t size() const noexcept { return static_cast<uint32_t>(strings_.size()); }
    size_t   serialized_size() const noexcept;
    bool     serialize(uint8_t* dst, size_t cap) const noexcept;

private:
    std::vector<std::string> strings_;
};

struct UscwmStringPoolView {
    const uint32_t* offsets{nullptr};
    uint32_t count{0};
    const char* bytes{nullptr};
    uint32_t bytes_length{0};

    std::string_view get(uint32_t index) const noexcept {
        if (offsets == nullptr || bytes == nullptr || index >= count) return {};
        const uint32_t begin = offsets[index];
        const uint32_t end = (index + 1 < count) ? offsets[index + 1] : bytes_length;
        if (begin > end || end > bytes_length) return {};
        return std::string_view(bytes + begin, end - begin);
    }
};

// ---------------------------------------------------------------------------
// Region 3 · Dual forward/reverse PCSR
// ---------------------------------------------------------------------------

struct UscwmPcsrView {
    uint32_t node_count{0};
    uint32_t edge_count{0};
    const uint32_t*  row_ptr{nullptr};
    const UscwmEdge* edges{nullptr};

    uint32_t row_begin(uint32_t node) const noexcept { return row_ptr[node]; }
    uint32_t row_end(uint32_t node) const noexcept { return row_ptr[node + 1]; }
};

class UscwmPcsrBuilder {
public:
    explicit UscwmPcsrBuilder(uint32_t node_count) : node_count_(node_count) {}

    // `edge.dst_node` is the destination. src and dst must be < node_count().
    bool add_edge(uint32_t src, const UscwmEdge& edge);
    uint32_t node_count() const noexcept { return node_count_; }
    uint32_t edge_count() const noexcept { return static_cast<uint32_t>(raw_.size()); }

    size_t forward_serialized_size() const noexcept;
    size_t reverse_serialized_size() const noexcept;
    bool   serialize_forward(uint8_t* dst, size_t cap) const;
    bool   serialize_reverse(uint8_t* dst, size_t cap) const;

private:
    struct RawEdge {
        uint32_t src;
        UscwmEdge edge;
    };
    void build(uint32_t* row_ptr, UscwmEdge* edges, bool reverse) const;

    uint32_t node_count_;
    std::vector<RawEdge> raw_;
};

// ---------------------------------------------------------------------------
// Region 0-3 assembly and read-only mapping
// ---------------------------------------------------------------------------

class UscwmStoreBuilder {
public:
    explicit UscwmStoreBuilder(uint32_t node_count) : node_count_(node_count), pcsr_(node_count) {}

    uint32_t intern(std::string_view value) { return strings_.intern(value); }
    void     add_node(const UscwmNodeInput& node) { nodes_.add(node); }
    bool     add_edge(uint32_t src, const UscwmEdge& edge) { return pcsr_.add_edge(src, edge); }

    void set_epoch(uint64_t epoch) noexcept { epoch_ = epoch; }
    // 64 lowercase/uppercase hex characters -> 32 binary bytes.
    bool set_generation_root_sha256_hex(std::string_view hex, std::string* err_out = nullptr);
    void set_generation_root_sha256(const uint8_t (&root)[32]) noexcept;

    uint32_t node_count() const noexcept { return node_count_; }
    uint64_t edge_count() const noexcept { return pcsr_.edge_count(); }

    // Writes header + intern table + SoA + forward PCSR + reverse PCSR through
    // a sibling ".tmp" file and renames it into place.
    bool write(const std::filesystem::path& path, std::string* err_out = nullptr) const;

private:
    uint32_t node_count_;
    uint64_t epoch_{0};
    std::array<uint8_t, 32> generation_root_{};
    UscwmStringPoolBuilder strings_;
    UscwmNodeArenaBuilder  nodes_;
    UscwmPcsrBuilder       pcsr_;
};

class UscwmMmapStore {
public:
    UscwmMmapStore() = default;
    ~UscwmMmapStore();
    UscwmMmapStore(const UscwmMmapStore&) = delete;
    UscwmMmapStore& operator=(const UscwmMmapStore&) = delete;
    UscwmMmapStore(UscwmMmapStore&&) = delete;
    UscwmMmapStore& operator=(UscwmMmapStore&&) = delete;

    // Opens read-only and validates header + all section bounds. On failure the
    // store stays closed and `err_out` carries a typed USCWM_* reason.
    bool open(const std::filesystem::path& path, std::string* err_out = nullptr);
    void close() noexcept;

    bool is_open() const noexcept { return base_ != nullptr; }
    uint64_t file_bytes() const noexcept { return size_; }
    const UscwmHeader& header() const noexcept { return header_; }
    const UscwmStringPoolView& strings() const noexcept { return strings_; }
    const UscwmNodeSoAView& nodes() const noexcept { return nodes_; }
    const UscwmPcsrView& forward() const noexcept { return fwd_; }
    const UscwmPcsrView& reverse() const noexcept { return rev_; }

private:
    int fd_{-1};
    const uint8_t* base_{nullptr};
    uint64_t size_{0};
    UscwmHeader header_{};
    UscwmStringPoolView strings_{};
    UscwmNodeSoAView nodes_{};
    UscwmPcsrView fwd_{};
    UscwmPcsrView rev_{};
};

// ---------------------------------------------------------------------------
// CAS-v3 · O(1)-RAM streaming generation accumulator
// ---------------------------------------------------------------------------

// Admits objects in strictly increasing normalized-path order and folds each
// into a fixed-size SHA-256 digest chain. Memory is O(1) in the number of
// admitted objects (one previous path + one 32B-chain digest). Not thread-safe:
// the Saturation-v5 coordinator is the single writer.
class GenerationAccumulatorV3 {
public:
    bool admit_object(std::string_view normalized_path,
                      std::string_view source_sha256,
                      std::string_view pipeline_sha256,
                      std::string* err_out = nullptr);

    uint64_t count() const noexcept { return admitted_count_; }
    std::string_view previous_path() const noexcept { return prev_path_; }
    std::string finalize_root_sha256() const;

private:
    std::string prev_path_;
    uint64_t    admitted_count_{0};
    std::string rolling_digest_;
};

// ---------------------------------------------------------------------------
// Differential-v4 · Hybrid reverse closure
// ---------------------------------------------------------------------------

struct ClosureResult {
    std::vector<uint32_t> impacted_nodes;
    bool                  used_dense_avx2{false};
    uint32_t              bfs_depth{0};
};

// Reverse-dependency closure from `seed_changed_nodes` over a reverse CSR.
// Sparse sorted-ordinal levels switch to a 256-bit dense bitset once the
// frontier exceeds num_nodes/64. `allow_avx2=false` is the scalar parity path.
ClosureResult compute_reverse_closure_hybrid(uint32_t num_nodes,
                                             const uint32_t* rev_row_ptr,
                                             const UscwmEdge* rev_edges,
                                             const std::vector<uint32_t>& seed_changed_nodes,
                                             bool allow_avx2);

// ---------------------------------------------------------------------------
// Saturation-v5 · Bounded-window monotonic ordered-commit coordinator
// ---------------------------------------------------------------------------

struct PendingCommit {
    uint64_t    ordinal{0};
    std::string normalized_path;
    std::string source_sha256;
    size_t      approx_bytes{0};
};

class SaturationOrderedCommitter {
public:
    explicit SaturationOrderedCommitter(size_t max_window_items = 256)
        : max_window_(max_window_items) {}

    bool can_accept() const noexcept { return pending_.size() < max_window_; }
    uint64_t next_expected_ordinal() const noexcept { return next_commit_; }
    size_t   pending_count() const noexcept { return pending_.size(); }

    // Buffers an out-of-order worker completion and flushes every consecutive
    // ordinal starting at next_commit_. Returns the number committed. A stale,
    // duplicate or over-window submission is refused with a typed reason.
    size_t submit_and_flush(PendingCommit item,
                            GenerationAccumulatorV3& acc,
                            std::string_view pipeline_sha256,
                            std::string* err_out = nullptr);

private:
    size_t                     max_window_{256};
    uint64_t                   next_commit_{0};
    std::vector<PendingCommit> pending_;  // sorted by ordinal, bounded
};

// ---------------------------------------------------------------------------
// AVX2 8-way structural byte classifier
// ---------------------------------------------------------------------------

struct ByteClassCounts {
    uint64_t lbrace{0}, rbrace{0}, lparen{0}, rparen{0};
    uint64_t semi{0}, newline{0}, eq{0}, hash{0};

    bool operator==(const ByteClassCounts&) const = default;
};

// Counts { } ( ) ; \n = # in one pass. `use_avx2=true` takes the 256-bit path
// when the CPU supports AVX2 and len >= 32; otherwise the scalar oracle runs.
ByteClassCounts scan_structural_bytes(const uint8_t* data, size_t len,
                                      bool use_avx2) noexcept;

// ---------------------------------------------------------------------------
// P8 · Sparse Chebyshev graph wavelets over CSR (O(K|E|), no dense N x N)
// ---------------------------------------------------------------------------

// Square CSR operator: row_ptr[n+1] offsets into col_idx[nnz]/values[nnz].
// y = A x. The AVX2 path keeps four independent row accumulators with FMA; the
// scalar oracle performs the identical per-row FMA sequence (std::fma), so the
// two agree bit-for-bit on an FMA host. A non-FMA host falls back to scalar.
void csr_spmv_scalar(uint32_t n, const uint32_t* row_ptr, const uint32_t* col_idx,
                     const double* values, const double* x, double* y) noexcept;
void csr_spmv_avx2(uint32_t n, const uint32_t* row_ptr, const uint32_t* col_idx,
                   const double* values, const double* x, double* y) noexcept;

// Applies T_k(L~) to `signal` for k = 0..order-1, where L~ = (2L - lambda_max I)/
// lambda_max maps the Laplacian spectrum into [-1, 1]. `lambda_max <= 0` asks for
// a Gershgorin estimate. out_scales is order*n doubles, scale-major. Work is
// exactly O(order * nnz): every scale above T_0 costs one SpMV, and no N x N
// matrix is ever materialised. nnz_touched_out (when non-null) receives the
// exact nonzero count (order - 1) * nnz.
void chebyshev_wavelet_transform(uint32_t n, const uint32_t* row_ptr,
                                const uint32_t* col_idx, const double* values,
                                const double* signal, uint32_t order,
                                double lambda_max, double* out_scales,
                                bool allow_avx2,
                                uint64_t* nnz_touched_out = nullptr) noexcept;

// ---------------------------------------------------------------------------
// P8 · Exact 16-point Q4 Walsh-Hadamard transform (F_2^4 characters)
// ---------------------------------------------------------------------------

// Unnormalised H16: out[S] = sum_x in[x] * (-1)^popcount(S & x); H16*H16 = 16 I.
// The integer butterfly is exact (no rounding); the f64 twin matches it bit
// for bit because the butterfly only reorders exact IEEE additions.
void fwht16_scalar_i64(const int64_t in[16], int64_t out[16]) noexcept;
void fwht16_scalar_f64(const double in[16], double out[16]) noexcept;
void fwht16_avx2_f64(const double in[16], double out[16]) noexcept;

// Exact receipts for one 16-point transform.
//   * Parseval: sum_S out[S]^2 == 16 * sum_x in[x]^2. The integer path is
//     exact (and valid only while the norms fit int64, |x| < 2^27).
//   * Band energy: E_s = sum_{|S|=s} out[S]^2 / 16, so sum_s E_s == ||in||^2.
//   * Dirichlet: the Q4 Laplacian has eigenvalues 2|S| with multiplicities
//     1,4,6,4,1, hence <in, L in> == sum_s 2s E_s; the direct sum over the 32
//     hypercube edges is the independent judge.
struct Fwht16Receipt {
    double  norm_in{0.0};
    double  norm_out{0.0};
    double  parseval_residual{0.0};   // |norm_out - 16 * norm_in|
    bool    parseval_exact{false};    // integer path: exact 128-bit equality
    std::array<double, 5> band_energy{};
    double  dirichlet_spectral{0.0};
    double  dirichlet_direct{0.0};
    bool    dirichlet_consistent{false};
};
Fwht16Receipt fwht16_receipt_i64(const int64_t in[16]) noexcept;
Fwht16Receipt fwht16_receipt_f64(const double in[16]) noexcept;

// ---------------------------------------------------------------------------
// P8 · Bounded F2 Vietoris-Rips persistence (clearing + exact Euler identity)
// ---------------------------------------------------------------------------

// One simplex of the bounded VR complex (dimension <= 3). verts[0..dim] are
// strictly ascending vertex labels; the remaining entries are zero.
struct P8Simplex {
    uint8_t                dim{0};
    std::array<uint32_t, 4> verts{};
    double                 filtration{0.0};
};

struct P8PersistenceBar {
    uint8_t dim{0};
    double  birth{0.0};
    double  death{std::numeric_limits<double>::infinity()};
    bool essential() const noexcept {
        return death == std::numeric_limits<double>::infinity();
    }
};

struct P8PersistenceReport {
    std::array<uint32_t, 4> betti{};         // beta_0..beta_3 of the final complex
    std::array<uint32_t, 4> simplex_count{}; // simplices per dimension
    std::array<uint32_t, 4> finite_pairs{};  // birth/death pairs per dimension
    int64_t  euler_complex{0};               // V - E + F - T
    int64_t  euler_betti{0};                 // b0 - b1 + b2 - b3
    bool     euler_consistent{false};        // the two are identically equal
    uint32_t rank{0};
    uint32_t zero_columns{0};                // m - rank
    uint32_t columns_cleared{0};             // skipped by the twist/clearing pass
    bool     avx2_used{false};
    std::string nodata_reason;              // typed absence on invalid input
    std::vector<P8PersistenceBar> bars;
};

// Vietoris-Rips complex of `n` points from a dense symmetric distance matrix
// (row-major n x n; only the upper triangle is read), truncated at
// max_distance and to the 3-skeleton. A vertex enters at 0 and a simplex enters
// at the maximum pairwise distance of its vertices.
std::vector<P8Simplex> build_vietoris_rips(uint32_t n, const double* dist,
                                           double max_distance);

// Exact F2 boundary reduction with twist/clearing. `use_clearing=false` is the
// differential control: the same barcode, but no column is skipped. beta_d is
// the number of essential classes, and chi = V-E+F-T is checked against
// b0-b1+b2-b3 identically (a mismatch is CW_31_27 RED). Invalid input
// (unsorted vertices, a missing face, a filtration inversion, duplicates or a
// complex above the bounded work cap) is typed absence, never a fake zero.
P8PersistenceReport persistent_cohomology_f2(std::vector<P8Simplex> simplices,
                                             bool use_clearing, bool use_avx2);

// Bounded work cap: above this simplex count the reduction is NODATA instead
// of an unbounded O(m^2/64) allocation.
inline constexpr uint32_t kMaxPersistenceSimplices = 16384;

// 256-bit F2 column XOR: dst ^= src over nwords 64-bit words. The AVX2 path
// consumes four words per _mm256_xor_si256; the scalar twin is the oracle.
void f2_xor_scalar(uint64_t* dst, const uint64_t* src, size_t nwords) noexcept;
void f2_xor_avx2(uint64_t* dst, const uint64_t* src, size_t nwords) noexcept;
// Lowest set bit index across the words, or UINT32_MAX for the zero column.
uint32_t f2_low_bit(const uint64_t* words, size_t nwords) noexcept;

}  // namespace cyber::uscwm
