// src/uscwm/uscwm_store.cpp
//
// Plan 31 · Wave 8 · Lane L8.2. CYBUSC01 header sealing/validation, SoA node
// arena, dual forward/reverse PCSR, the immutable mmap store and the AVX2
// 8-way structural byte classifier (with its scalar oracle).

#include "cyber/uscwm_store.hpp"

#include "cyber/cognitive.hpp"
#include "cyber/core.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <fstream>
#include <limits>
#include <system_error>
#include <unordered_map>
#include <utility>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__x86_64__)
#include <immintrin.h>
#if defined(__GNUC__) || defined(__clang__)
/* Per-function ISA annotation; the TU baseline stays scalar. */
#define CYBER_USCWM_AVX2 __attribute__((target("avx2,fma")))
#else
#define CYBER_USCWM_AVX2
#endif
#endif

namespace cyber::uscwm {

namespace {

constexpr size_t align_up(size_t value, size_t alignment) noexcept {
    return (value + alignment - 1) & ~(alignment - 1);
}

constexpr uint64_t align_up64(uint64_t value, uint64_t alignment) noexcept {
    return (value + alignment - 1) & ~(alignment - 1);
}

bool fail(std::string* err_out, const char* reason) {
    if (err_out != nullptr) *err_out = reason;
    return false;
}

int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

}  // namespace

// ---------------------------------------------------------------------------
// Region 0 · Header
// ---------------------------------------------------------------------------

uint32_t compute_header_crc32c(const UscwmHeader& header) noexcept {
    UscwmHeader copy = header;
    copy.header_crc32c = 0;
    return cyber::core::crc32c_scalar(&copy, sizeof(copy), 0);
}

void seal_header(UscwmHeader& header) noexcept {
    std::memcpy(header.magic, kUscwmMagic.data(), kUscwmMagic.size());
    header.version = kUscwmHeaderVersion;
    header.reserved_pad = 0;
    header.header_crc32c = 0;
    header.header_crc32c = compute_header_crc32c(header);
}

bool validate_header(const UscwmHeader& header, uint64_t file_bytes, std::string* err_out) {
    if (std::memcmp(header.magic, kUscwmMagic.data(), kUscwmMagic.size()) != 0) {
        return fail(err_out, "USCWM_BAD_MAGIC");
    }
    if (header.version != kUscwmHeaderVersion) {
        return fail(err_out, "USCWM_BAD_VERSION");
    }
    if (header.reserved_pad != 0) {
        return fail(err_out, "USCWM_RESERVED_NOT_ZERO");
    }
    if (header.header_crc32c != compute_header_crc32c(header)) {
        return fail(err_out, "USCWM_HEADER_CRC_MISMATCH");
    }
    if (file_bytes < kUscwmHeaderBytes) {
        return fail(err_out, "USCWM_FILE_TOO_SMALL");
    }

    const uint64_t offsets[] = {
        header.string_pool_offset, header.soa_nodes_offset,
        header.fwd_csr_offset,     header.rev_csr_offset,
    };
    for (uint64_t off : offsets) {
        if (off % kUscwmSectionAlign != 0) return fail(err_out, "USCWM_SECTION_UNALIGNED");
        if (off < kUscwmHeaderBytes || off > file_bytes) {
            return fail(err_out, "USCWM_SECTION_OUT_OF_BOUNDS");
        }
    }
    if (!(header.string_pool_offset <= header.soa_nodes_offset &&
          header.soa_nodes_offset <= header.fwd_csr_offset &&
          header.fwd_csr_offset <= header.rev_csr_offset)) {
        return fail(err_out, "USCWM_SECTION_ORDER");
    }
    if (header.aux_section_offset != 0) {
        if (header.aux_section_offset % kUscwmSectionAlign != 0 ||
            header.aux_section_offset < header.rev_csr_offset ||
            header.aux_section_offset > file_bytes) {
            return fail(err_out, "USCWM_AUX_SECTION_BAD");
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Region 1 · Intern table
// ---------------------------------------------------------------------------

uint32_t UscwmStringPoolBuilder::intern(std::string_view value) {
    for (size_t i = 0; i < strings_.size(); ++i) {
        if (strings_[i] == value) return static_cast<uint32_t>(i);
    }
    strings_.emplace_back(value);
    return static_cast<uint32_t>(strings_.size() - 1);
}

size_t UscwmStringPoolBuilder::serialized_size() const noexcept {
    size_t bytes = 0;
    for (const auto& s : strings_) bytes += s.size();
    // count:u32, bytes_length:u32, offsets:u32[count], bytes
    return 8 + 4 * strings_.size() + bytes;
}

bool UscwmStringPoolBuilder::serialize(uint8_t* dst, size_t cap) const noexcept {
    const size_t need = serialized_size();
    if (dst == nullptr || cap < need) return false;
    const uint32_t count = static_cast<uint32_t>(strings_.size());
    size_t bytes = 0;
    for (const auto& s : strings_) bytes += s.size();
    const uint32_t bytes_length = static_cast<uint32_t>(bytes);
    std::memcpy(dst, &count, 4);
    std::memcpy(dst + 4, &bytes_length, 4);
    uint32_t cursor = 0;
    size_t write = 8;
    for (const auto& s : strings_) {
        std::memcpy(dst + write, &cursor, 4);
        write += 4;
        cursor += static_cast<uint32_t>(s.size());
    }
    for (const auto& s : strings_) {
        std::memcpy(dst + write, s.data(), s.size());
        write += s.size();
    }
    return true;
}

// ---------------------------------------------------------------------------
// Region 2 · SoA node arena
// ---------------------------------------------------------------------------

namespace {

struct NodeColumnLayout {
    size_t kind, lang, plane, evidence, community_id, scc_id, file_id;
    size_t span_start, span_end, span_line0, span_line1;
    size_t metrics, hashes, coord24d, risk, bug, contract;
    size_t total;
};

NodeColumnLayout node_column_layout(size_t n) noexcept {
    NodeColumnLayout l{};
    size_t cursor = 0;
    auto take = [&](size_t elem_size, size_t alignment) {
        cursor = align_up(cursor, alignment);
        const size_t offset = cursor;
        cursor += elem_size * n;
        return offset;
    };
    l.kind         = take(sizeof(uint32_t), alignof(uint32_t));
    l.lang         = take(sizeof(uint32_t), alignof(uint32_t));
    l.plane        = take(sizeof(uint32_t), alignof(uint32_t));
    l.evidence     = take(sizeof(uint32_t), alignof(uint32_t));
    l.community_id = take(sizeof(uint32_t), alignof(uint32_t));
    l.scc_id       = take(sizeof(uint32_t), alignof(uint32_t));
    l.file_id      = take(sizeof(uint32_t), alignof(uint32_t));
    l.span_start   = take(sizeof(uint32_t), alignof(uint32_t));
    l.span_end     = take(sizeof(uint32_t), alignof(uint32_t));
    l.span_line0   = take(sizeof(uint32_t), alignof(uint32_t));
    l.span_line1   = take(sizeof(uint32_t), alignof(uint32_t));
    l.metrics      = take(sizeof(NodeMetrics), alignof(NodeMetrics));
    l.hashes       = take(sizeof(NodeHashes), alignof(NodeHashes));
    l.coord24d     = take(sizeof(int16_t) * 24, alignof(int16_t));
    l.risk         = take(sizeof(uint16_t), alignof(uint16_t));
    l.bug          = take(sizeof(uint16_t), alignof(uint16_t));
    l.contract     = take(sizeof(uint16_t), alignof(uint16_t));
    l.total        = cursor;
    return l;
}

}  // namespace

size_t UscwmNodeArenaBuilder::serialized_size() const noexcept {
    return node_column_layout(nodes_.size()).total;
}

bool UscwmNodeArenaBuilder::serialize(uint8_t* dst, size_t cap) const noexcept {
    const size_t n = nodes_.size();
    const NodeColumnLayout l = node_column_layout(n);
    if (dst == nullptr && l.total != 0) return false;
    if (cap < l.total) return false;
    if (l.total != 0) std::memset(dst, 0, l.total);

    for (size_t i = 0; i < n; ++i) {
        const UscwmNodeInput& node = nodes_[i];
        auto put = [&](size_t offset, const void* src, size_t bytes) {
            std::memcpy(dst + offset + i * bytes, src, bytes);
        };
        put(l.kind, &node.kind, sizeof(uint32_t));
        put(l.lang, &node.lang, sizeof(uint32_t));
        put(l.plane, &node.plane, sizeof(uint32_t));
        put(l.evidence, &node.evidence, sizeof(uint32_t));
        put(l.community_id, &node.community_id, sizeof(uint32_t));
        put(l.scc_id, &node.scc_id, sizeof(uint32_t));
        put(l.file_id, &node.file_id, sizeof(uint32_t));
        put(l.span_start, &node.span_start, sizeof(uint32_t));
        put(l.span_end, &node.span_end, sizeof(uint32_t));
        put(l.span_line0, &node.span_line0, sizeof(uint32_t));
        put(l.span_line1, &node.span_line1, sizeof(uint32_t));
        put(l.metrics, &node.metrics, sizeof(NodeMetrics));
        put(l.hashes, &node.hashes, sizeof(NodeHashes));
        std::memcpy(dst + l.coord24d + i * sizeof(int16_t) * 24, node.coord24d.data(),
                    sizeof(int16_t) * 24);
        put(l.risk, &node.risk_q16, sizeof(uint16_t));
        put(l.bug, &node.bug_prob_q16, sizeof(uint16_t));
        put(l.contract, &node.contract_cov_q16, sizeof(uint16_t));
    }
    return true;
}

// ---------------------------------------------------------------------------
// Region 3 · Dual forward/reverse PCSR
// ---------------------------------------------------------------------------

namespace {

size_t pcsr_edges_offset(uint32_t node_count) noexcept {
    return align_up((static_cast<size_t>(node_count) + 1) * sizeof(uint32_t),
                    alignof(UscwmEdge));
}

size_t pcsr_serialized_size(uint32_t node_count, uint32_t edge_count) noexcept {
    return pcsr_edges_offset(node_count) + static_cast<size_t>(edge_count) * sizeof(UscwmEdge);
}

}  // namespace

bool UscwmPcsrBuilder::add_edge(uint32_t src, const UscwmEdge& edge) {
    if (src >= node_count_ || edge.dst_node >= node_count_) return false;
    raw_.push_back(RawEdge{src, edge});
    return true;
}

size_t UscwmPcsrBuilder::forward_serialized_size() const noexcept {
    return pcsr_serialized_size(node_count_, edge_count());
}

size_t UscwmPcsrBuilder::reverse_serialized_size() const noexcept {
    return pcsr_serialized_size(node_count_, edge_count());
}

void UscwmPcsrBuilder::build(uint32_t* row_ptr, UscwmEdge* edges, bool reverse) const {
    const uint32_t n = node_count_;
    std::vector<uint32_t> degree(n, 0);
    for (const RawEdge& raw : raw_) {
        const uint32_t owner = reverse ? raw.edge.dst_node : raw.src;
        ++degree[owner];
    }
    row_ptr[0] = 0;
    for (uint32_t i = 0; i < n; ++i) row_ptr[i + 1] = row_ptr[i] + degree[i];

    std::vector<uint32_t> cursor(row_ptr, row_ptr + n);
    for (const RawEdge& raw : raw_) {
        const uint32_t owner = reverse ? raw.edge.dst_node : raw.src;
        UscwmEdge edge = raw.edge;
        if (reverse) edge.dst_node = raw.src;
        edges[cursor[owner]++] = edge;
    }

    // Deterministic sorted-ordinal rows: the sparse closure merge relies on it.
    for (uint32_t i = 0; i < n; ++i) {
        std::sort(edges + row_ptr[i], edges + row_ptr[i + 1],
                  [](const UscwmEdge& a, const UscwmEdge& b) {
                      if (a.dst_node != b.dst_node) return a.dst_node < b.dst_node;
                      if (a.rel_kind != b.rel_kind) return a.rel_kind < b.rel_kind;
                      return a.provenance_id < b.provenance_id;
                  });
    }
}

bool UscwmPcsrBuilder::serialize_forward(uint8_t* dst, size_t cap) const {
    const size_t need = forward_serialized_size();
    if (dst == nullptr || cap < need) return false;
    std::memset(dst, 0, need);
    auto* row_ptr = reinterpret_cast<uint32_t*>(dst);
    auto* edges = reinterpret_cast<UscwmEdge*>(dst + pcsr_edges_offset(node_count_));
    build(row_ptr, edges, /*reverse=*/false);
    return true;
}

bool UscwmPcsrBuilder::serialize_reverse(uint8_t* dst, size_t cap) const {
    const size_t need = reverse_serialized_size();
    if (dst == nullptr || cap < need) return false;
    std::memset(dst, 0, need);
    auto* row_ptr = reinterpret_cast<uint32_t*>(dst);
    auto* edges = reinterpret_cast<UscwmEdge*>(dst + pcsr_edges_offset(node_count_));
    build(row_ptr, edges, /*reverse=*/true);
    return true;
}

// ---------------------------------------------------------------------------
// Store assembly
// ---------------------------------------------------------------------------

bool UscwmStoreBuilder::set_generation_root_sha256_hex(std::string_view hex,
                                                       std::string* err_out) {
    if (hex.size() != 64) return fail(err_out, "USCWM_GENERATION_ROOT_BAD_LENGTH");
    std::array<uint8_t, 32> root{};
    for (size_t i = 0; i < 32; ++i) {
        const int hi = hex_nibble(hex[i * 2]);
        const int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return fail(err_out, "USCWM_GENERATION_ROOT_BAD_HEX");
        root[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    generation_root_ = root;
    return true;
}

void UscwmStoreBuilder::set_generation_root_sha256(const uint8_t (&root)[32]) noexcept {
    std::memcpy(generation_root_.data(), root, generation_root_.size());
}

bool UscwmStoreBuilder::write(const std::filesystem::path& path, std::string* err_out) const {
    if (nodes_.size() != node_count_) return fail(err_out, "USCWM_NODE_COUNT_MISMATCH");

    const size_t string_raw = strings_.serialized_size();
    const size_t soa_raw    = nodes_.serialized_size();
    const size_t fwd_raw    = pcsr_.forward_serialized_size();
    const size_t rev_raw    = pcsr_.reverse_serialized_size();

    const uint64_t string_off = kUscwmHeaderBytes;
    const uint64_t soa_off    = string_off + align_up64(string_raw, kUscwmSectionAlign);
    const uint64_t fwd_off    = soa_off + align_up64(soa_raw, kUscwmSectionAlign);
    const uint64_t rev_off    = fwd_off + align_up64(fwd_raw, kUscwmSectionAlign);
    const uint64_t total      = rev_off + align_up64(rev_raw, kUscwmSectionAlign);

    UscwmHeader header{};
    header.flags              = kUscwmFlagSealed;
    header.epoch              = epoch_;
    header.node_count         = node_count_;
    header.fwd_edge_count     = pcsr_.edge_count();
    header.rev_edge_count     = pcsr_.edge_count();
    header.string_pool_offset = string_off;
    header.soa_nodes_offset   = soa_off;
    header.fwd_csr_offset     = fwd_off;
    header.rev_csr_offset     = rev_off;
    header.aux_section_offset = 0;
    std::memcpy(header.generation_root_sha256, generation_root_.data(),
                generation_root_.size());
    seal_header(header);

    if (!validate_header(header, total, err_out)) return false;

    std::filesystem::path tmp = path;
    tmp += ".tmp";
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    if (!out) return fail(err_out, "USCWM_OPEN_FAILED");

    out.write(reinterpret_cast<const char*>(&header), sizeof(header));

    auto write_section = [&](uint64_t offset, size_t raw_size,
                             auto&& serializer) -> bool {
        std::vector<uint8_t> buffer(align_up(raw_size, kUscwmSectionAlign), 0);
        if (!serializer(buffer.data(), raw_size)) return false;
        out.seekp(static_cast<std::streamoff>(offset));
        out.write(reinterpret_cast<const char*>(buffer.data()),
                  static_cast<std::streamsize>(buffer.size()));
        return static_cast<bool>(out);
    };

    if (!write_section(string_off, string_raw,
                       [&](uint8_t* dst, size_t cap) { return strings_.serialize(dst, cap); }) ||
        !write_section(soa_off, soa_raw,
                       [&](uint8_t* dst, size_t cap) { return nodes_.serialize(dst, cap); }) ||
        !write_section(fwd_off, fwd_raw,
                       [&](uint8_t* dst, size_t cap) { return pcsr_.serialize_forward(dst, cap); }) ||
        !write_section(rev_off, rev_raw,
                       [&](uint8_t* dst, size_t cap) { return pcsr_.serialize_reverse(dst, cap); })) {
        out.close();
        std::error_code ignored;
        std::filesystem::remove(tmp, ignored);
        return fail(err_out, "USCWM_WRITE_FAILED");
    }

    out.flush();
    out.close();
    if (!out) {
        std::error_code ignored;
        std::filesystem::remove(tmp, ignored);
        return fail(err_out, "USCWM_WRITE_FAILED");
    }

    std::error_code ec;
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        std::filesystem::remove(tmp, ec);
        return fail(err_out, "USCWM_RENAME_FAILED");
    }
    return true;
}

// ---------------------------------------------------------------------------
// Read-only mmap store
// ---------------------------------------------------------------------------

namespace {

bool map_string_pool(const uint8_t* base, uint64_t offset, uint64_t end,
                     UscwmStringPoolView& out, std::string* err_out) {
    const uint64_t span = end - offset;
    if (span < 8) return fail(err_out, "USCWM_STRING_POOL_TRUNCATED");
    uint32_t count = 0;
    uint32_t bytes_length = 0;
    std::memcpy(&count, base + offset, 4);
    std::memcpy(&bytes_length, base + offset + 4, 4);
    const uint64_t table = 8ull + 4ull * count;
    if (table > span) return fail(err_out, "USCWM_STRING_POOL_OVERRUN");
    const auto* offsets = reinterpret_cast<const uint32_t*>(base + offset + 8);
    uint32_t previous = 0;
    for (uint32_t i = 0; i < count; ++i) {
        if (offsets[i] < previous) return fail(err_out, "USCWM_STRING_POOL_BAD_OFFSETS");
        if (offsets[i] > bytes_length) return fail(err_out, "USCWM_STRING_POOL_BAD_OFFSETS");
        previous = offsets[i];
    }
    if (bytes_length > span - table) return fail(err_out, "USCWM_STRING_POOL_OVERRUN");
    out.offsets = offsets;
    out.count = count;
    out.bytes = reinterpret_cast<const char*>(base + offset + table);
    out.bytes_length = bytes_length;
    return true;
}

bool map_node_arena(const uint8_t* base, uint64_t offset, uint64_t end, uint64_t count,
                    UscwmNodeSoAView& out, std::string* err_out) {
    if constexpr (sizeof(size_t) < sizeof(uint64_t)) {
        if (count > std::numeric_limits<size_t>::max()) {
            return fail(err_out, "USCWM_NODE_COUNT_OVERFLOW");
        }
    }
    const NodeColumnLayout l = node_column_layout(static_cast<size_t>(count));
    if (l.total > end - offset) return fail(err_out, "USCWM_NODE_ARENA_OVERRUN");
    const uint8_t* p = base + offset;
    out.count        = count;
    out.kind         = reinterpret_cast<const uint32_t*>(p + l.kind);
    out.lang         = reinterpret_cast<const uint32_t*>(p + l.lang);
    out.plane        = reinterpret_cast<const uint32_t*>(p + l.plane);
    out.evidence     = reinterpret_cast<const uint32_t*>(p + l.evidence);
    out.community_id = reinterpret_cast<const uint32_t*>(p + l.community_id);
    out.scc_id       = reinterpret_cast<const uint32_t*>(p + l.scc_id);
    out.file_id      = reinterpret_cast<const uint32_t*>(p + l.file_id);
    out.span_start   = reinterpret_cast<const uint32_t*>(p + l.span_start);
    out.span_end     = reinterpret_cast<const uint32_t*>(p + l.span_end);
    out.span_line0   = reinterpret_cast<const uint32_t*>(p + l.span_line0);
    out.span_line1   = reinterpret_cast<const uint32_t*>(p + l.span_line1);
    out.metrics      = reinterpret_cast<const NodeMetrics*>(p + l.metrics);
    out.hashes       = reinterpret_cast<const NodeHashes*>(p + l.hashes);
    out.coord24d     = reinterpret_cast<const int16_t (*)[24]>(p + l.coord24d);
    out.risk_q16     = reinterpret_cast<const uint16_t*>(p + l.risk);
    out.bug_prob_q16 = reinterpret_cast<const uint16_t*>(p + l.bug);
    out.contract_cov_q16 = reinterpret_cast<const uint16_t*>(p + l.contract);
    return true;
}

bool map_pcsr(const uint8_t* base, uint64_t offset, uint64_t end, uint32_t node_count,
              uint32_t edge_count, UscwmPcsrView& out, std::string* err_out) {
    const uint64_t rows = 4ull * (static_cast<uint64_t>(node_count) + 1);
    const uint64_t edges_offset = align_up64(rows, alignof(UscwmEdge));
    const uint64_t need = edges_offset + 16ull * edge_count;
    if (need > end - offset) return fail(err_out, "USCWM_CSR_OVERRUN");

    const auto* row_ptr = reinterpret_cast<const uint32_t*>(base + offset);
    if (row_ptr[0] != 0) return fail(err_out, "USCWM_CSR_BAD_ROW0");
    for (uint32_t i = 0; i < node_count; ++i) {
        if (row_ptr[i + 1] < row_ptr[i] || row_ptr[i + 1] > edge_count) {
            return fail(err_out, "USCWM_CSR_NON_MONOTONE");
        }
    }
    if (row_ptr[node_count] != edge_count) {
        return fail(err_out, "USCWM_CSR_EDGE_COUNT_MISMATCH");
    }
    const auto* edges = reinterpret_cast<const UscwmEdge*>(base + offset + edges_offset);
    for (uint32_t e = 0; e < edge_count; ++e) {
        if (edges[e].dst_node >= node_count) {
            return fail(err_out, "USCWM_CSR_DST_OUT_OF_RANGE");
        }
    }
    out.node_count = node_count;
    out.edge_count = edge_count;
    out.row_ptr = row_ptr;
    out.edges = edges;
    return true;
}

}  // namespace

UscwmMmapStore::~UscwmMmapStore() { close(); }

void UscwmMmapStore::close() noexcept {
    if (base_ != nullptr) {
        ::munmap(const_cast<uint8_t*>(base_), static_cast<size_t>(size_));
        base_ = nullptr;
    }
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    size_ = 0;
    header_ = UscwmHeader{};
    strings_ = UscwmStringPoolView{};
    nodes_ = UscwmNodeSoAView{};
    fwd_ = UscwmPcsrView{};
    rev_ = UscwmPcsrView{};
}

bool UscwmMmapStore::open(const std::filesystem::path& path, std::string* err_out) {
    close();
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return fail(err_out, "USCWM_OPEN_FAILED");

    struct stat st {};
    if (::fstat(fd, &st) != 0 || st.st_size < 0) {
        ::close(fd);
        return fail(err_out, "USCWM_STAT_FAILED");
    }
    const uint64_t bytes = static_cast<uint64_t>(st.st_size);
    if (bytes < kUscwmHeaderBytes) {
        ::close(fd);
        return fail(err_out, "USCWM_FILE_TOO_SMALL");
    }

    void* mapping = ::mmap(nullptr, static_cast<size_t>(bytes), PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapping == MAP_FAILED) {
        ::close(fd);
        return fail(err_out, "USCWM_MMAP_FAILED");
    }
    const auto* base = static_cast<const uint8_t*>(mapping);

    UscwmHeader header{};
    std::memcpy(&header, base, sizeof(header));
    // Copy the reason before unmapping: `err_out` may be the very buffer we
    // would otherwise assign from.
    auto reject = [&](std::string reason) {
        ::munmap(mapping, static_cast<size_t>(bytes));
        ::close(fd);
        return fail(err_out, reason.c_str());
    };
    if (!validate_header(header, bytes, err_out)) {
        ::munmap(mapping, static_cast<size_t>(bytes));
        ::close(fd);
        return false;
    }

    UscwmStringPoolView strings{};
    UscwmNodeSoAView nodes{};
    UscwmPcsrView fwd{};
    UscwmPcsrView rev{};
    const uint64_t rev_end = header.aux_section_offset != 0 ? header.aux_section_offset : bytes;

    if (!map_string_pool(base, header.string_pool_offset, header.soa_nodes_offset,
                         strings, err_out)) {
        return reject(err_out != nullptr ? *err_out : std::string("USCWM_STRING_POOL_BAD"));
    }
    if (!map_node_arena(base, header.soa_nodes_offset, header.fwd_csr_offset,
                        header.node_count, nodes, err_out)) {
        return reject(err_out != nullptr ? *err_out : std::string("USCWM_NODE_ARENA_BAD"));
    }
    if (header.fwd_edge_count > std::numeric_limits<uint32_t>::max() ||
        header.rev_edge_count > std::numeric_limits<uint32_t>::max() ||
        header.node_count > std::numeric_limits<uint32_t>::max()) {
        return reject("USCWM_COUNT_OVERFLOW");
    }
    if (!map_pcsr(base, header.fwd_csr_offset, header.rev_csr_offset,
                  static_cast<uint32_t>(header.node_count),
                  static_cast<uint32_t>(header.fwd_edge_count), fwd, err_out)) {
        return reject(err_out != nullptr ? *err_out : std::string("USCWM_FWD_CSR_BAD"));
    }
    if (!map_pcsr(base, header.rev_csr_offset, rev_end,
                  static_cast<uint32_t>(header.node_count),
                  static_cast<uint32_t>(header.rev_edge_count), rev, err_out)) {
        return reject(err_out != nullptr ? *err_out : std::string("USCWM_REV_CSR_BAD"));
    }

    fd_ = fd;
    base_ = base;
    size_ = bytes;
    header_ = header;
    strings_ = strings;
    nodes_ = nodes;
    fwd_ = fwd;
    rev_ = rev;
    return true;
}

// ---------------------------------------------------------------------------
// AVX2 8-way structural byte classifier
// ---------------------------------------------------------------------------

namespace {

ByteClassCounts scan_structural_bytes_scalar(const uint8_t* data, size_t len) noexcept {
    ByteClassCounts counts{};
    for (size_t i = 0; i < len; ++i) {
        switch (data[i]) {
            case '{':  ++counts.lbrace;  break;
            case '}':  ++counts.rbrace;  break;
            case '(':  ++counts.lparen;  break;
            case ')':  ++counts.rparen;  break;
            case ';':  ++counts.semi;    break;
            case '\n': ++counts.newline; break;
            case '=':  ++counts.eq;      break;
            case '#':  ++counts.hash;    break;
            default: break;
        }
    }
    return counts;
}

}  // namespace

#if defined(__x86_64__)
namespace detail {

CYBER_USCWM_AVX2 ByteClassCounts scan_structural_bytes_avx2(const uint8_t* data, size_t len) noexcept {
    ByteClassCounts counts{};
    const __m256i v_lbrace  = _mm256_set1_epi8('{');
    const __m256i v_rbrace  = _mm256_set1_epi8('}');
    const __m256i v_lparen  = _mm256_set1_epi8('(');
    const __m256i v_rparen  = _mm256_set1_epi8(')');
    const __m256i v_semi    = _mm256_set1_epi8(';');
    const __m256i v_newline = _mm256_set1_epi8('\n');
    const __m256i v_eq      = _mm256_set1_epi8('=');
    const __m256i v_hash    = _mm256_set1_epi8('#');
    size_t i = 0;
    for (; i + 32 <= len; i += 32) {
        const __m256i x = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(data + i));
        counts.lbrace  += static_cast<uint64_t>(__builtin_popcount(
            static_cast<unsigned>(_mm256_movemask_epi8(_mm256_cmpeq_epi8(x, v_lbrace)))));
        counts.rbrace  += static_cast<uint64_t>(__builtin_popcount(
            static_cast<unsigned>(_mm256_movemask_epi8(_mm256_cmpeq_epi8(x, v_rbrace)))));
        counts.lparen  += static_cast<uint64_t>(__builtin_popcount(
            static_cast<unsigned>(_mm256_movemask_epi8(_mm256_cmpeq_epi8(x, v_lparen)))));
        counts.rparen  += static_cast<uint64_t>(__builtin_popcount(
            static_cast<unsigned>(_mm256_movemask_epi8(_mm256_cmpeq_epi8(x, v_rparen)))));
        counts.semi    += static_cast<uint64_t>(__builtin_popcount(
            static_cast<unsigned>(_mm256_movemask_epi8(_mm256_cmpeq_epi8(x, v_semi)))));
        counts.newline += static_cast<uint64_t>(__builtin_popcount(
            static_cast<unsigned>(_mm256_movemask_epi8(_mm256_cmpeq_epi8(x, v_newline)))));
        counts.eq      += static_cast<uint64_t>(__builtin_popcount(
            static_cast<unsigned>(_mm256_movemask_epi8(_mm256_cmpeq_epi8(x, v_eq)))));
        counts.hash    += static_cast<uint64_t>(__builtin_popcount(
            static_cast<unsigned>(_mm256_movemask_epi8(_mm256_cmpeq_epi8(x, v_hash)))));
    }
    const ByteClassCounts tail = scan_structural_bytes_scalar(data + i, len - i);
    counts.lbrace  += tail.lbrace;
    counts.rbrace  += tail.rbrace;
    counts.lparen  += tail.lparen;
    counts.rparen  += tail.rparen;
    counts.semi    += tail.semi;
    counts.newline += tail.newline;
    counts.eq      += tail.eq;
    counts.hash    += tail.hash;
    return counts;
}
#endif

}  // namespace detail

ByteClassCounts scan_structural_bytes(const uint8_t* data, size_t len,
                                      bool use_avx2) noexcept {
    if (data == nullptr || len == 0) return ByteClassCounts{};
#if defined(__x86_64__)
    if (use_avx2 && len >= 32 && cyber::cognitive::avx2_attested()) {
        return detail::scan_structural_bytes_avx2(data, len);
    }
#else
    (void)use_avx2;
#endif
    return scan_structural_bytes_scalar(data, len);
}

/* ==========================================================================
 * P8 · Chebyshev graph wavelets + Q4 FWHT16 + bounded F2 VR persistence
 *
 * Plan 31 §4.3 plane P8. Every kernel is exact: the wavelet recurrence is one
 * CSR SpMV per scale (O(K|E|), never a dense N x N matrix), the FWHT16 butterfly
 * is exact integer / bit-reordered IEEE arithmetic with Parseval and Dirichlet
 * receipts, and the persistence reduction is F2 linear algebra whose Betti
 * numbers must satisfy the Euler identity chi = b0 - b1 + b2 - b3.
 * ========================================================================== */

// ---------------------------------------------------------------------------
// Sparse Chebyshev graph wavelets
// ---------------------------------------------------------------------------

void csr_spmv_scalar(uint32_t n, const uint32_t* row_ptr, const uint32_t* col_idx,
                     const double* values, const double* x, double* y) noexcept {
    if (n == 0) return;
    for (uint32_t r = 0; r < n; ++r) {
        double acc = 0.0;
        for (uint32_t e = row_ptr[r]; e < row_ptr[r + 1]; ++e) {
            acc = std::fma(values[e], x[col_idx[e]], acc);
        }
        y[r] = acc;
    }
}

#if defined(__x86_64__)
namespace detail {

// Four row accumulators in four lanes: lane r accumulates row r in CSR order.
// The scalar oracle performs the identical fma sequence per row, so the results
// are bit-for-bit equal. Inactive lanes add fma(0, 0, acc) == acc exactly.
CYBER_USCWM_AVX2 void csr_spmv_avx2_kernel(uint32_t n, const uint32_t* row_ptr,
                                           const uint32_t* col_idx,
                                           const double* values, const double* x,
                                           double* y) noexcept {
    uint32_t r = 0;
    for (; r + 4 <= n; r += 4) {
        const uint32_t b0 = row_ptr[r], e0 = row_ptr[r + 1];
        const uint32_t b1 = row_ptr[r + 1], e1 = row_ptr[r + 2];
        const uint32_t b2 = row_ptr[r + 2], e2 = row_ptr[r + 3];
        const uint32_t b3 = row_ptr[r + 3], e3 = row_ptr[r + 4];
        const uint32_t l0 = e0 - b0, l1 = e1 - b1, l2 = e2 - b2, l3 = e3 - b3;
        const uint32_t lmax = std::max(std::max(l0, l1), std::max(l2, l3));
        __m256d acc = _mm256_setzero_pd();
        for (uint32_t t = 0; t < lmax; ++t) {
            const bool a0 = t < l0, a1 = t < l1, a2 = t < l2, a3 = t < l3;
            const __m128i idx = _mm_set_epi32(
                a3 ? static_cast<int>(col_idx[b3 + t]) : 0,
                a2 ? static_cast<int>(col_idx[b2 + t]) : 0,
                a1 ? static_cast<int>(col_idx[b1 + t]) : 0,
                a0 ? static_cast<int>(col_idx[b0 + t]) : 0);
            const __m256d mask = _mm256_set_pd(a3 ? -1.0 : 0.0, a2 ? -1.0 : 0.0,
                                              a1 ? -1.0 : 0.0, a0 ? -1.0 : 0.0);
            const __m256d val = _mm256_set_pd(a3 ? values[b3 + t] : 0.0,
                                             a2 ? values[b2 + t] : 0.0,
                                             a1 ? values[b1 + t] : 0.0,
                                             a0 ? values[b0 + t] : 0.0);
            const __m256d xg =
                _mm256_mask_i32gather_pd(_mm256_setzero_pd(), x, idx, mask, 8);
            acc = _mm256_fmadd_pd(val, xg, acc);
        }
        _mm256_storeu_pd(y + r, acc);
    }
    if (r < n) csr_spmv_scalar(n - r, row_ptr + r, col_idx, values, x, y + r);
}

}  // namespace detail
#endif

void csr_spmv_avx2(uint32_t n, const uint32_t* row_ptr, const uint32_t* col_idx,
                   const double* values, const double* x, double* y) noexcept {
#if defined(__x86_64__)
    if (cyber::cognitive::avx2_attested() && __builtin_cpu_supports("fma")) {
        detail::csr_spmv_avx2_kernel(n, row_ptr, col_idx, values, x, y);
        return;
    }
#endif
    csr_spmv_scalar(n, row_ptr, col_idx, values, x, y);
}

void chebyshev_wavelet_transform(uint32_t n, const uint32_t* row_ptr,
                                const uint32_t* col_idx, const double* values,
                                const double* signal, uint32_t order,
                                double lambda_max, double* out_scales,
                                bool allow_avx2,
                                uint64_t* nnz_touched_out) noexcept {
    if (nnz_touched_out != nullptr) *nnz_touched_out = 0;
    if (n == 0 || order == 0 || row_ptr == nullptr || col_idx == nullptr ||
        values == nullptr || signal == nullptr || out_scales == nullptr) {
        return;
    }

    const uint32_t nnz = row_ptr[n];
    double lmax = lambda_max;
    if (!(lmax > 0.0)) {
        // Gershgorin bound on the spectral radius of a symmetric operator.
        lmax = 0.0;
        for (uint32_t r = 0; r < n; ++r) {
            double row_sum = 0.0;
            for (uint32_t e = row_ptr[r]; e < row_ptr[r + 1]; ++e) {
                row_sum += std::fabs(values[e]);
            }
            lmax = std::max(lmax, row_sum);
        }
        if (!(lmax > 0.0)) lmax = 1.0;  // zero operator: L~ = -I, still in [-1, 1]
    }

    const auto spmv = [&](const double* in, double* out) {
        if (allow_avx2) {
            csr_spmv_avx2(n, row_ptr, col_idx, values, in, out);
        } else {
            csr_spmv_scalar(n, row_ptr, col_idx, values, in, out);
        }
    };

    std::vector<double> prev(n), cur(n), lap(n), next(n);
    uint64_t touched = 0;

    // T_0(L~) f = f.
    std::copy(signal, signal + n, out_scales);
    if (order == 1) {
        if (nnz_touched_out != nullptr) *nnz_touched_out = touched;
        return;
    }

    // T_1(L~) f = (2 / lmax) L f - f.
    spmv(signal, lap.data());
    touched += nnz;
    for (uint32_t i = 0; i < n; ++i) {
        cur[i] = (2.0 / lmax) * lap[i] - signal[i];
    }
    std::copy(cur.begin(), cur.end(), out_scales + n);
    std::copy(signal, signal + n, prev.begin());

    for (uint32_t k = 2; k < order; ++k) {
        spmv(cur.data(), lap.data());
        touched += nnz;
        // T_k = 2 L~ T_{k-1} - T_{k-2} = (4 / lmax) L T_{k-1} - 2 T_{k-1} - T_{k-2}.
        for (uint32_t i = 0; i < n; ++i) {
            next[i] = (4.0 / lmax) * lap[i] - 2.0 * cur[i] - prev[i];
        }
        std::copy(next.begin(), next.end(), out_scales + static_cast<size_t>(k) * n);
        prev.swap(cur);
        cur.swap(next);
    }
    if (nnz_touched_out != nullptr) *nnz_touched_out = touched;
}

// ---------------------------------------------------------------------------
// Exact 16-point Q4 Walsh-Hadamard transform
// ---------------------------------------------------------------------------

void fwht16_scalar_i64(const int64_t in[16], int64_t out[16]) noexcept {
    for (int i = 0; i < 16; ++i) out[i] = in[i];
    for (uint32_t h = 1; h < 16; h <<= 1) {
        for (uint32_t i = 0; i < 16; i += h << 1) {
            for (uint32_t j = i; j < i + h; ++j) {
                // Unsigned arithmetic: the butterfly is exact modulo 2^64 and
                // never invokes signed-overflow UB.
                const uint64_t a = static_cast<uint64_t>(out[j]);
                const uint64_t b = static_cast<uint64_t>(out[j + h]);
                out[j] = static_cast<int64_t>(a + b);
                out[j + h] = static_cast<int64_t>(a - b);
            }
        }
    }
}

void fwht16_scalar_f64(const double in[16], double out[16]) noexcept {
    for (int i = 0; i < 16; ++i) out[i] = in[i];
    for (uint32_t h = 1; h < 16; h <<= 1) {
        for (uint32_t i = 0; i < 16; i += h << 1) {
            for (uint32_t j = i; j < i + h; ++j) {
                const double a = out[j];
                const double b = out[j + h];
                out[j] = a + b;
                out[j + h] = a - b;
            }
        }
    }
}

#if defined(__x86_64__)
namespace detail {

// 16 doubles in four ymm registers. Each stage uses only adds, subtracts,
// permutes and blends, in exactly the scalar stage's pair order, so the result
// is bit-identical to fwht16_scalar_f64.
CYBER_USCWM_AVX2 void fwht16_avx2_f64_kernel(const double in[16], double out[16]) noexcept {
    __m256d a0 = _mm256_loadu_pd(in + 0);
    __m256d a1 = _mm256_loadu_pd(in + 4);
    __m256d a2 = _mm256_loadu_pd(in + 8);
    __m256d a3 = _mm256_loadu_pd(in + 12);

    // Stage h = 1: pairs at distance 1 inside every register.
    {
        const __m256d t = _mm256_permute_pd(a0, 0b0101);
        const __m256d s = _mm256_add_pd(a0, t);
        const __m256d d = _mm256_sub_pd(t, a0);
        a0 = _mm256_blend_pd(s, d, 0b1010);
    }
    {
        const __m256d t = _mm256_permute_pd(a1, 0b0101);
        const __m256d s = _mm256_add_pd(a1, t);
        const __m256d d = _mm256_sub_pd(t, a1);
        a1 = _mm256_blend_pd(s, d, 0b1010);
    }
    {
        const __m256d t = _mm256_permute_pd(a2, 0b0101);
        const __m256d s = _mm256_add_pd(a2, t);
        const __m256d d = _mm256_sub_pd(t, a2);
        a2 = _mm256_blend_pd(s, d, 0b1010);
    }
    {
        const __m256d t = _mm256_permute_pd(a3, 0b0101);
        const __m256d s = _mm256_add_pd(a3, t);
        const __m256d d = _mm256_sub_pd(t, a3);
        a3 = _mm256_blend_pd(s, d, 0b1010);
    }

    // Stage h = 2: pairs at distance 2 inside every register.
    {
        const __m256d t = _mm256_permute2f128_pd(a0, a0, 0x01);
        const __m256d s = _mm256_add_pd(a0, t);
        const __m256d d = _mm256_sub_pd(t, a0);
        a0 = _mm256_blend_pd(s, d, 0b1100);
    }
    {
        const __m256d t = _mm256_permute2f128_pd(a1, a1, 0x01);
        const __m256d s = _mm256_add_pd(a1, t);
        const __m256d d = _mm256_sub_pd(t, a1);
        a1 = _mm256_blend_pd(s, d, 0b1100);
    }
    {
        const __m256d t = _mm256_permute2f128_pd(a2, a2, 0x01);
        const __m256d s = _mm256_add_pd(a2, t);
        const __m256d d = _mm256_sub_pd(t, a2);
        a2 = _mm256_blend_pd(s, d, 0b1100);
    }
    {
        const __m256d t = _mm256_permute2f128_pd(a3, a3, 0x01);
        const __m256d s = _mm256_add_pd(a3, t);
        const __m256d d = _mm256_sub_pd(t, a3);
        a3 = _mm256_blend_pd(s, d, 0b1100);
    }

    // Stage h = 4: register pairs (a0, a1) and (a2, a3).
    {
        const __m256d s = _mm256_add_pd(a0, a1);
        const __m256d d = _mm256_sub_pd(a0, a1);
        a0 = s;
        a1 = d;
    }
    {
        const __m256d s = _mm256_add_pd(a2, a3);
        const __m256d d = _mm256_sub_pd(a2, a3);
        a2 = s;
        a3 = d;
    }

    // Stage h = 8: register pairs (a0, a2) and (a1, a3).
    {
        const __m256d s = _mm256_add_pd(a0, a2);
        const __m256d d = _mm256_sub_pd(a0, a2);
        a0 = s;
        a2 = d;
    }
    {
        const __m256d s = _mm256_add_pd(a1, a3);
        const __m256d d = _mm256_sub_pd(a1, a3);
        a1 = s;
        a3 = d;
    }

    _mm256_storeu_pd(out + 0, a0);
    _mm256_storeu_pd(out + 4, a1);
    _mm256_storeu_pd(out + 8, a2);
    _mm256_storeu_pd(out + 12, a3);
}

}  // namespace detail
#endif

void fwht16_avx2_f64(const double in[16], double out[16]) noexcept {
#if defined(__x86_64__)
    if (cyber::cognitive::avx2_attested()) {
        detail::fwht16_avx2_f64_kernel(in, out);
        return;
    }
#endif
    fwht16_scalar_f64(in, out);
}

namespace {

// Band index s = popcount(S) for the natural Hadamard order.
std::array<double, 5> fwht16_band_energies(const double out[16]) noexcept {
    std::array<double, 5> energy{};
    for (int s = 0; s < 16; ++s) {
        energy[static_cast<size_t>(__builtin_popcount(static_cast<unsigned>(s)))] +=
            out[s] * out[s] / 16.0;
    }
    return energy;
}

double fwht16_dirichlet_direct(const double in[16]) noexcept {
    double direct = 0.0;
    for (int u = 0; u < 16; ++u) {
        for (int b = 0; b < 4; ++b) {
            const int v = u ^ (1 << b);
            if (u < v) {
                const double diff = in[u] - in[v];
                direct += diff * diff;
            }
        }
    }
    return direct;
}

}  // namespace

Fwht16Receipt fwht16_receipt_f64(const double in[16]) noexcept {
    Fwht16Receipt r;
    double out[16];
    fwht16_scalar_f64(in, out);

    double norm_in = 0.0;
    double norm_out = 0.0;
    for (int i = 0; i < 16; ++i) {
        norm_in += in[i] * in[i];
        norm_out += out[i] * out[i];
    }
    r.norm_in = norm_in;
    r.norm_out = norm_out;
    r.parseval_residual = std::fabs(norm_out - 16.0 * norm_in);
    r.parseval_exact = r.parseval_residual <= 1e-12 * std::max(1.0, 16.0 * norm_in);

    r.band_energy = fwht16_band_energies(out);
    for (size_t s = 0; s < r.band_energy.size(); ++s) {
        r.dirichlet_spectral += 2.0 * static_cast<double>(s) * r.band_energy[s];
    }
    r.dirichlet_direct = fwht16_dirichlet_direct(in);
    r.dirichlet_consistent =
        std::fabs(r.dirichlet_spectral - r.dirichlet_direct) <=
        1e-12 * std::max(1.0, r.dirichlet_direct);
    return r;
}

Fwht16Receipt fwht16_receipt_i64(const int64_t in[16]) noexcept {
    Fwht16Receipt r;
    int64_t out[16];
    fwht16_scalar_i64(in, out);

    unsigned __int128 norm_in = 0;
    unsigned __int128 norm_out = 0;
    for (int i = 0; i < 16; ++i) {
        // Magnitude without signed overflow (0 - u is exact modulo 2^64).
        const uint64_t ai = static_cast<uint64_t>(in[i]);
        const uint64_t bi = static_cast<uint64_t>(out[i]);
        const unsigned __int128 a = static_cast<unsigned __int128>(
            in[i] < 0 ? 0ull - ai : ai);
        const unsigned __int128 b = static_cast<unsigned __int128>(
            out[i] < 0 ? 0ull - bi : bi);
        norm_in += a * a;
        norm_out += b * b;
    }
    r.norm_in = static_cast<double>(norm_in);
    r.norm_out = static_cast<double>(norm_out);
    const unsigned __int128 residual =
        norm_out > 16 * norm_in ? norm_out - 16 * norm_in : 16 * norm_in - norm_out;
    r.parseval_residual = static_cast<double>(residual);
    r.parseval_exact = (norm_out == 16 * norm_in);

    double out_d[16];
    for (int i = 0; i < 16; ++i) out_d[i] = static_cast<double>(out[i]);
    r.band_energy = fwht16_band_energies(out_d);
    for (size_t s = 0; s < r.band_energy.size(); ++s) {
        r.dirichlet_spectral += 2.0 * static_cast<double>(s) * r.band_energy[s];
    }
    double in_d[16];
    for (int i = 0; i < 16; ++i) in_d[i] = static_cast<double>(in[i]);
    r.dirichlet_direct = fwht16_dirichlet_direct(in_d);
    r.dirichlet_consistent =
        std::fabs(r.dirichlet_spectral - r.dirichlet_direct) <=
        1e-9 * std::max(1.0, r.dirichlet_direct);
    return r;
}

// ---------------------------------------------------------------------------
// F2 column primitives
// ---------------------------------------------------------------------------

void f2_xor_scalar(uint64_t* dst, const uint64_t* src, size_t nwords) noexcept {
    for (size_t w = 0; w < nwords; ++w) dst[w] ^= src[w];
}

#if defined(__x86_64__)
namespace detail {

CYBER_USCWM_AVX2 void f2_xor_avx2_kernel(uint64_t* dst, const uint64_t* src,
                                        size_t nwords) noexcept {
    size_t w = 0;
    for (; w + 4 <= nwords; w += 4) {
        const __m256i a = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + w));
        const __m256i b = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + w));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + w), _mm256_xor_si256(a, b));
    }
    for (; w < nwords; ++w) dst[w] ^= src[w];
}

}  // namespace detail
#endif

void f2_xor_avx2(uint64_t* dst, const uint64_t* src, size_t nwords) noexcept {
#if defined(__x86_64__)
    if (cyber::cognitive::avx2_attested()) {
        detail::f2_xor_avx2_kernel(dst, src, nwords);
        return;
    }
#endif
    f2_xor_scalar(dst, src, nwords);
}

uint32_t f2_low_bit(const uint64_t* words, size_t nwords) noexcept {
    for (size_t w = 0; w < nwords; ++w) {
        if (words[w] != 0) {
            return static_cast<uint32_t>(w * 64 + static_cast<size_t>(__builtin_ctzll(words[w])));
        }
    }
    return 0xFFFFFFFFu;
}

// ---------------------------------------------------------------------------
// Bounded F2 Vietoris-Rips persistence
// ---------------------------------------------------------------------------

namespace {

constexpr uint32_t kP8NoIndex = 0xFFFFFFFFu;

uint64_t pack_simplex(const P8Simplex& s) noexcept {
    return (static_cast<uint64_t>(s.dim) << 62) |
           static_cast<uint64_t>(s.verts[0]) |
           (static_cast<uint64_t>(s.verts[1]) << 16) |
           (static_cast<uint64_t>(s.verts[2]) << 32) |
           (static_cast<uint64_t>(s.verts[3]) << 48);
}

bool simplex_less(const P8Simplex& a, const P8Simplex& b) noexcept {
    if (a.filtration != b.filtration) return a.filtration < b.filtration;
    if (a.dim != b.dim) return a.dim < b.dim;
    return a.verts < b.verts;
}

}  // namespace

std::vector<P8Simplex> build_vietoris_rips(uint32_t n, const double* dist,
                                            double max_distance) {
    std::vector<P8Simplex> out;
    if (dist == nullptr || n == 0) return out;
    const auto d = [&](uint32_t i, uint32_t j) noexcept {
        return (i < j) ? dist[static_cast<size_t>(i) * n + j]
                       : dist[static_cast<size_t>(j) * n + i];
    };

    for (uint32_t i = 0; i < n; ++i) {
        out.push_back(P8Simplex{0, {i, 0, 0, 0}, 0.0});
    }
    for (uint32_t i = 0; i < n; ++i) {
        for (uint32_t j = i + 1; j < n; ++j) {
            const double f = d(i, j);
            if (f <= max_distance) out.push_back(P8Simplex{1, {i, j, 0, 0}, f});
        }
    }
    for (uint32_t i = 0; i < n; ++i) {
        for (uint32_t j = i + 1; j < n; ++j) {
            for (uint32_t k = j + 1; k < n; ++k) {
                const double f = std::max(std::max(d(i, j), d(i, k)), d(j, k));
                if (f <= max_distance) out.push_back(P8Simplex{2, {i, j, k, 0}, f});
            }
        }
    }
    for (uint32_t i = 0; i < n; ++i) {
        for (uint32_t j = i + 1; j < n; ++j) {
            for (uint32_t k = j + 1; k < n; ++k) {
                for (uint32_t l = k + 1; l < n; ++l) {
                    const double f = std::max(
                        std::max(std::max(d(i, j), d(i, k)), std::max(d(i, l), d(j, k))),
                        std::max(d(j, l), d(k, l)));
                    if (f <= max_distance) out.push_back(P8Simplex{3, {i, j, k, l}, f});
                }
            }
        }
    }
    std::sort(out.begin(), out.end(), simplex_less);
    return out;
}

P8PersistenceReport persistent_cohomology_f2(std::vector<P8Simplex> simplices,
                                             bool use_clearing, bool use_avx2) {
    P8PersistenceReport rep;
    const uint32_t m = static_cast<uint32_t>(simplices.size());
    if (m > kMaxPersistenceSimplices) {
        rep.nodata_reason = "NODATA:complex-exceeds-bounded-simplex-cap";
        return rep;
    }

    // ---- structural validation -------------------------------------------
    for (const P8Simplex& s : simplices) {
        if (s.dim > 3) {
            rep.nodata_reason = "NODATA:dimension-above-3";
            return rep;
        }
        if (!std::isfinite(s.filtration)) {
            rep.nodata_reason = "NODATA:non-finite-filtration";
            return rep;
        }
        for (uint32_t d = 0; d <= s.dim; ++d) {
            if (s.verts[d] >= 65536) {
                rep.nodata_reason = "NODATA:vertex-label-above-16-bits";
                return rep;
            }
            if (d > 0 && s.verts[d - 1] >= s.verts[d]) {
                rep.nodata_reason = "NODATA:vertices-not-strictly-ascending";
                return rep;
            }
        }
        for (uint32_t d = s.dim + 1; d < 4; ++d) {
            if (s.verts[d] != 0) {
                rep.nodata_reason = "NODATA:non-canonical-vertex-padding";
                return rep;
            }
        }
    }

    std::sort(simplices.begin(), simplices.end(), simplex_less);

    std::unordered_map<uint64_t, uint32_t> position;
    position.reserve(static_cast<size_t>(m) * 2 + 8);
    for (uint32_t j = 0; j < m; ++j) {
        if (!position.emplace(pack_simplex(simplices[j]), j).second) {
            rep.nodata_reason = "NODATA:duplicate-simplex";
            return rep;
        }
    }

    // The boundary of simplex j must reference strictly earlier positions.
    for (uint32_t j = 0; j < m; ++j) {
        const P8Simplex& s = simplices[j];
        if (s.dim == 0) continue;
        for (uint32_t drop = 0; drop <= s.dim; ++drop) {
            P8Simplex face;
            face.dim = static_cast<uint8_t>(s.dim - 1);
            uint32_t w = 0;
            for (uint32_t d = 0; d <= s.dim; ++d) {
                if (d != drop) face.verts[w++] = s.verts[d];
            }
            const auto it = position.find(pack_simplex(face));
            if (it == position.end()) {
                rep.nodata_reason = "NODATA:missing-face";
                return rep;
            }
            if (it->second >= j) {
                rep.nodata_reason = "NODATA:filtration-inversion";
                return rep;
            }
        }
    }

    // ---- boundary columns over F2 ----------------------------------------
    const size_t words = (static_cast<size_t>(m) + 63) / 64;
    std::vector<std::vector<uint64_t>> columns(
        m, std::vector<uint64_t>(words, 0));
    for (uint32_t j = 0; j < m; ++j) {
        const P8Simplex& s = simplices[j];
        ++rep.simplex_count[s.dim];
        for (uint32_t drop = 0; drop <= s.dim && s.dim > 0; ++drop) {
            P8Simplex face;
            face.dim = static_cast<uint8_t>(s.dim - 1);
            uint32_t w = 0;
            for (uint32_t d = 0; d <= s.dim; ++d) {
                if (d != drop) face.verts[w++] = s.verts[d];
            }
            const uint32_t p = position.find(pack_simplex(face))->second;
            columns[j][p >> 6] |= (1ull << (p & 63));
        }
    }

    rep.avx2_used = use_avx2 && cyber::cognitive::avx2_attested();

    // ---- reverse-order reduction with twist/clearing ---------------------
    std::vector<uint32_t> low(m, kP8NoIndex);
    std::vector<uint32_t> pivot_column(m, kP8NoIndex);
    std::vector<uint8_t> cleared(m, 0);
    for (int64_t jj = static_cast<int64_t>(m) - 1; jj >= 0; --jj) {
        const uint32_t j = static_cast<uint32_t>(jj);
        if (use_clearing && cleared[j] != 0) {
            ++rep.columns_cleared;
            continue;
        }
        std::vector<uint64_t>& col = columns[j];
        uint32_t p = f2_low_bit(col.data(), words);
        while (p != kP8NoIndex && pivot_column[p] != kP8NoIndex) {
            const std::vector<uint64_t>& killer = columns[pivot_column[p]];
            if (rep.avx2_used) {
                f2_xor_avx2(col.data(), killer.data(), words);
            } else {
                f2_xor_scalar(col.data(), killer.data(), words);
            }
            p = f2_low_bit(col.data(), words);
        }
        if (p != kP8NoIndex) {
            low[j] = p;
            pivot_column[p] = j;
            if (use_clearing) cleared[p] = 1;
            ++rep.rank;
        }
    }
    rep.zero_columns = m - rep.rank;

    // ---- barcode + Betti numbers -----------------------------------------
    for (uint32_t j = 0; j < m; ++j) {
        if (low[j] != kP8NoIndex) {
            P8PersistenceBar bar;
            bar.dim = simplices[low[j]].dim;
            bar.birth = simplices[low[j]].filtration;
            bar.death = simplices[j].filtration;
            ++rep.finite_pairs[bar.dim];
            rep.bars.push_back(bar);
        } else if (pivot_column[j] == kP8NoIndex) {
            // A zero column whose row was never a pivot is an essential class.
            P8PersistenceBar bar;
            bar.dim = simplices[j].dim;
            bar.birth = simplices[j].filtration;
            ++rep.betti[bar.dim];
            rep.bars.push_back(bar);
        }
    }

    // ---- Euler characteristic identity -----------------------------------
    rep.euler_complex = 0;
    rep.euler_betti = 0;
    for (uint32_t d = 0; d < 4; ++d) {
        const int64_t count = static_cast<int64_t>(rep.simplex_count[d]);
        const int64_t beta = static_cast<int64_t>(rep.betti[d]);
        rep.euler_complex += (d % 2 == 0) ? count : -count;
        rep.euler_betti += (d % 2 == 0) ? beta : -beta;
    }
    rep.euler_consistent = (rep.euler_complex == rep.euler_betti);
    return rep;
}

}  // namespace cyber::uscwm
