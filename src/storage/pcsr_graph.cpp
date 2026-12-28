#include "cyber/storage.hpp"

#include <algorithm>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace cyber::storage {

namespace fs = std::filesystem;

/* ============================================================================
 * Incremental PCSR metadata (Plan 03 §2, R36).
 *
 * The on-disk header is fixed (storage.hpp owns its ABI), so the incremental
 * bookkeeping lives in an extra 64B-aligned region appended after the
 * embedding block inside the same mmap. Its location is derived purely from
 * the header (embeds_byte_off + node_count*16*int16), so no new header field
 * is required; `CyberPcsrHeader::reserved` carries a presence magic.
 *
 * Contents:
 *   PcsrMetaHeader (64B)   generation / compaction / tombstone counters
 *   uint32_t[N]            per-node free-list head (kFreeNil = empty)
 *   uint32_t[N]            per-node generation stamp (monotonic)
 *   uint32_t[E_cap]        per-slot free-list link
 *
 * A free slot is a PMA gap (dst_cid == kPcsrGapSentinel). Freeing a slot
 * pushes it on its owning node's list; allocation pops in O(1). This turns
 * add/remove into in-place edits instead of recreating the whole graph.
 * ========================================================================== */

namespace {

constexpr uint32_t kFreeNil    = 0xFFFFFFFFu;
constexpr uint32_t kMetaMagic  = 0x4D455441u; /* "META" */
constexpr uint32_t kMetaVersion = 1u;

/* PcsrMetaHeader::reserved carries the sealed edge-array CRC32C. The top bit is
 * a presence marker so a legacy (unsealed) file reads as "no CRC", never as a
 * false mismatch. save() reseals after every mutation batch. */
constexpr uint64_t kEdgeCrcSealed = 1ULL << 63u;

inline uint32_t edge_array_crc32c(const CyberPcsrEdge* edges, uint32_t capacity) noexcept {
    return cyber::core::crc32c_hw(edges, static_cast<size_t>(capacity) * sizeof(CyberPcsrEdge), 0);
}

inline bool edge_key_less(const CyberPcsrEdge& a, const CyberPcsrEdge& b) noexcept {
    if (a.dst_cid != b.dst_cid) return a.dst_cid < b.dst_cid;
    return a.rel_id < b.rel_id;
}

struct alignas(64) PcsrMetaHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t node_count;
    uint32_t edge_capacity;
    uint64_t generation;
    uint64_t compaction_count;
    uint64_t tombstone_count;
    uint64_t reserved;
};
static_assert(sizeof(PcsrMetaHeader) == 64, "PcsrMetaHeader must be 64 bytes");

struct PcsrMetaView {
    PcsrMetaHeader* hdr = nullptr;
    uint32_t* free_head = nullptr;       /* [N] */
    uint32_t* node_generation = nullptr; /* [N] */
    uint32_t* free_next = nullptr;       /* [E_cap] */
    bool valid() const noexcept { return hdr != nullptr; }
};

inline uint64_t align64_up(uint64_t v) noexcept { return (v + 63ULL) & ~63ULL; }

inline uint64_t meta_offset(const CyberPcsrHeader& h) noexcept {
    return align64_up(h.embeds_byte_off +
                      static_cast<uint64_t>(h.node_count) * 16ULL * sizeof(int16_t));
}

inline uint64_t meta_bytes(uint32_t n, uint32_t cap) noexcept {
    return sizeof(PcsrMetaHeader) + static_cast<uint64_t>(n) * 8ULL +
           static_cast<uint64_t>(cap) * 4ULL;
}

/* Build a view without validating the metadata magic (used when initialising). */
PcsrMetaView meta_view_unchecked(uint8_t* base, const CyberPcsrHeader* h) noexcept {
    PcsrMetaView v;
    if (!base || !h) return v;
    const uint64_t off = meta_offset(*h);
    v.hdr = reinterpret_cast<PcsrMetaHeader*>(base + off);
    uint8_t* p = base + off + sizeof(PcsrMetaHeader);
    v.free_head = reinterpret_cast<uint32_t*>(p);
    p += static_cast<uint64_t>(h->node_count) * 4ULL;
    v.node_generation = reinterpret_cast<uint32_t*>(p);
    p += static_cast<uint64_t>(h->node_count) * 4ULL;
    v.free_next = reinterpret_cast<uint32_t*>(p);
    return v;
}

PcsrMetaView meta_view(uint8_t* base, size_t mapped, CyberPcsrHeader* h) noexcept {
    PcsrMetaView v;
    if (!base || !h || h->reserved != kMetaMagic) return v;
    const uint64_t off = meta_offset(*h);
    if (off + meta_bytes(h->node_count, h->edge_capacity) > mapped) return v;
    auto* mh = reinterpret_cast<PcsrMetaHeader*>(base + off);
    if (mh->magic != kMetaMagic || mh->version != kMetaVersion ||
        mh->node_count != h->node_count || mh->edge_capacity != h->edge_capacity) {
        return v;
    }
    return meta_view_unchecked(base, h);
}

inline void free_list_push(PcsrMetaView& m, uint32_t node, uint32_t slot) noexcept {
    if (!m.valid()) return;
    m.free_next[slot] = m.free_head[node];
    m.free_head[node] = slot;
}

void rebuild_free_list(PcsrMetaView& m, const uint32_t* offs,
                       const CyberPcsrEdge* eds, uint32_t node) noexcept {
    if (!m.valid()) return;
    uint32_t head = kFreeNil;
    for (uint32_t s = offs[node]; s < offs[node + 1u]; ++s) {
        if (eds[s].dst_cid == kPcsrGapSentinel) {
            m.free_next[s] = head;
            head = s;
        }
    }
    m.free_head[node] = head;
}

void rebuild_all_free_lists(PcsrMetaView& m, const uint32_t* offs,
                            const CyberPcsrEdge* eds, uint32_t n) noexcept {
    if (!m.valid()) return;
    for (uint32_t u = 0; u < n; ++u) rebuild_free_list(m, offs, eds, u);
}

uint32_t acquire_slot(PcsrMetaView& m, const uint32_t* offs,
                      const CyberPcsrEdge* eds, uint32_t node) noexcept {
    if (m.valid()) {
        uint32_t s = m.free_head[node];
        while (s != kFreeNil && eds[s].dst_cid != kPcsrGapSentinel) {
            s = m.free_next[s]; /* defensive: drop stale links */
        }
        if (s != kFreeNil) {
            m.free_head[node] = m.free_next[s];
            return s;
        }
    }
    for (uint32_t s = offs[node]; s < offs[node + 1u]; ++s) {
        if (eds[s].dst_cid == kPcsrGapSentinel) {
            if (m.valid()) {
                rebuild_free_list(m, offs, eds, node);
                uint32_t t = m.free_head[node];
                if (t != kFreeNil) {
                    m.free_head[node] = m.free_next[t];
                    return t;
                }
            }
            return s;
        }
    }
    return kFreeNil;
}

void init_meta(PcsrMetaView& m, uint32_t n, uint32_t cap, const uint32_t* offs,
               const CyberPcsrEdge* eds, uint64_t generation) noexcept {
    if (!m.valid()) return;
    m.hdr->magic = kMetaMagic;
    m.hdr->version = kMetaVersion;
    m.hdr->node_count = n;
    m.hdr->edge_capacity = cap;
    m.hdr->generation = generation;
    m.hdr->compaction_count = 0;
    m.hdr->tombstone_count = 0;
    m.hdr->reserved = 0;
    for (uint32_t u = 0; u < n; ++u) {
        m.node_generation[u] = 0;
        m.free_head[u] = kFreeNil;
    }
    rebuild_all_free_lists(m, offs, eds, n);
}

inline void bump_generation(CyberPcsrHeader* hdr, PcsrMetaView& m,
                            uint32_t node) noexcept {
    ++hdr->graph_epoch;
    if (m.valid()) {
        ++m.node_generation[node];
        m.hdr->generation = hdr->graph_epoch;
    }
}

/* ============================================================================
 * Reverse CSR + attribute columns (Plan 31 USCWM Region 3).
 *
 * Like the incremental metadata above, this block is appended after the
 * existing sections and located purely from the forward header, so the
 * CyberPcsrHeader ABI (and CYBCSR03) is untouched: a pre-reverse reader simply
 * ignores the trailing bytes. A pre-reverse FILE opened read-write is upgraded
 * in place; opened read-only it stays query-capable and reports
 * NODATA:legacy-layout for the reverse index.
 *
 * Layout behind the meta region:
 *   PcsrExtHeader (64B)   magic/version/counts, section offsets, sealed
 *                         generation, reverse + attribute CRC32C
 *   uint32_t[N+1]         reverse CSR offsets (one PMA span per destination)
 *   CyberPcsrRevEdge[E]   reverse slots (src cid + relation), PMA gaps
 *   CyberPcsrEdgeAttr[E]  attribute column keyed by forward edge slot
 *   CyberPcsrNodeAttr[N]  attribute column keyed by node id
 * ========================================================================== */

constexpr uint32_t kExtMagic   = 0x45585431u; /* "EXT1" */
constexpr uint32_t kExtVersion = 1u;

struct alignas(64) PcsrExtHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t node_count;
    uint32_t edge_capacity;
    uint64_t reverse_offsets_off;
    uint64_t reverse_edges_off;
    uint64_t edge_attrs_off;
    uint64_t node_attrs_off;
    uint64_t generation;        /* sealed generation (0 = never sealed) */
    uint32_t reverse_crc32c;
    uint32_t attr_crc32c;
};
static_assert(sizeof(PcsrExtHeader) == 64, "PcsrExtHeader must be 64 bytes");

struct PcsrExtView {
    PcsrExtHeader* hdr = nullptr;
    uint32_t* rev_offsets = nullptr;
    CyberPcsrRevEdge* rev_edges = nullptr;
    CyberPcsrEdgeAttr* edge_attrs = nullptr;
    CyberPcsrNodeAttr* node_attrs = nullptr;
    bool valid() const noexcept { return hdr != nullptr; }
};

inline uint64_t ext_offset(const CyberPcsrHeader& h) noexcept {
    return align64_up(meta_offset(h) + meta_bytes(h.node_count, h.edge_capacity));
}

/* The reverse index gets its own capacity, 2x the forward edge capacity. The
 * reverse PMA can concentrate all live edges in one destination span, so
 * matching the forward capacity is not enough to guarantee every span a gap
 * after a rebuild. This is a layout property only; the ext header still
 * records the forward capacity for validation. */
inline uint32_t reverse_capacity(uint32_t forward_cap) noexcept {
    return forward_cap * 2u;
}

inline void ext_region_offsets(uint64_t ext_off, uint32_t n, uint32_t cap,
                              uint64_t& rev_offs, uint64_t& rev_eds,
                              uint64_t& eattrs, uint64_t& nattrs,
                              uint64_t& end) noexcept {
    const uint64_t rev_cap = reverse_capacity(cap);
    rev_offs = align64_up(ext_off + sizeof(PcsrExtHeader));
    rev_eds  = align64_up(rev_offs + (static_cast<uint64_t>(n) + 1ULL) * sizeof(uint32_t));
    eattrs   = align64_up(rev_eds + rev_cap * sizeof(CyberPcsrRevEdge));
    nattrs   = align64_up(eattrs + static_cast<uint64_t>(cap) * sizeof(CyberPcsrEdgeAttr));
    end      = align64_up(nattrs + static_cast<uint64_t>(n) * sizeof(CyberPcsrNodeAttr));
}

/* Map the extension region without validating its header (fresh init path). */
PcsrExtView ext_view_raw(uint8_t* base, const CyberPcsrHeader* h) noexcept {
    PcsrExtView v;
    if (!base || !h) return v;
    const uint64_t off = ext_offset(*h);
    uint64_t ro, re, ea, na, end;
    ext_region_offsets(off, h->node_count, h->edge_capacity, ro, re, ea, na, end);
    v.hdr = reinterpret_cast<PcsrExtHeader*>(base + off);
    v.rev_offsets = reinterpret_cast<uint32_t*>(base + ro);
    v.rev_edges = reinterpret_cast<CyberPcsrRevEdge*>(base + re);
    v.edge_attrs = reinterpret_cast<CyberPcsrEdgeAttr*>(base + ea);
    v.node_attrs = reinterpret_cast<CyberPcsrNodeAttr*>(base + na);
    return v;
}

/* Map + validate the extension region. An absent/invalid header yields an
 * empty view (typed NODATA at the API), never a partially-trusted one. */
PcsrExtView ext_view(uint8_t* base, size_t mapped, const CyberPcsrHeader* h) noexcept {
    PcsrExtView v;
    if (!base || !h) return v;
    const uint64_t off = ext_offset(*h);
    if (off + sizeof(PcsrExtHeader) > mapped) return v;
    auto* eh = reinterpret_cast<PcsrExtHeader*>(base + off);
    if (eh->magic != kExtMagic || eh->version != kExtVersion ||
        eh->node_count != h->node_count || eh->edge_capacity != h->edge_capacity) {
        return v;
    }
    uint64_t ro, re, ea, na, end;
    ext_region_offsets(off, h->node_count, h->edge_capacity, ro, re, ea, na, end);
    if (end > mapped) return v;
    if (eh->reverse_offsets_off != ro || eh->reverse_edges_off != re ||
        eh->edge_attrs_off != ea || eh->node_attrs_off != na) {
        return v;
    }
    v.hdr = eh;
    v.rev_offsets = reinterpret_cast<uint32_t*>(base + ro);
    v.rev_edges = reinterpret_cast<CyberPcsrRevEdge*>(base + re);
    v.edge_attrs = reinterpret_cast<CyberPcsrEdgeAttr*>(base + ea);
    v.node_attrs = reinterpret_cast<CyberPcsrNodeAttr*>(base + na);
    return v;
}

inline uint32_t reverse_crc(const PcsrExtView& v, uint32_t n, uint32_t cap) noexcept {
    uint32_t c = cyber::core::crc32c_hw(v.rev_offsets,
                                        (static_cast<size_t>(n) + 1u) * sizeof(uint32_t), 0);
    return cyber::core::crc32c_hw(v.rev_edges,
                                  static_cast<size_t>(reverse_capacity(cap)) *
                                      sizeof(CyberPcsrRevEdge), c);
}

inline uint32_t attr_crc(const PcsrExtView& v, uint32_t n, uint32_t cap) noexcept {
    uint32_t c = cyber::core::crc32c_hw(v.edge_attrs,
                                        static_cast<size_t>(cap) * sizeof(CyberPcsrEdgeAttr), 0);
    return cyber::core::crc32c_hw(v.node_attrs,
                                  static_cast<size_t>(n) * sizeof(CyberPcsrNodeAttr), c);
}

inline void seal_ext_into(PcsrExtView& v, const CyberPcsrHeader* h) noexcept {
    if (!v.valid()) return;
    v.hdr->generation = h->graph_epoch;
    v.hdr->reverse_crc32c = reverse_crc(v, h->node_count, h->edge_capacity);
    v.hdr->attr_crc32c = attr_crc(v, h->node_count, h->edge_capacity);
}

inline bool rev_key_less(const CyberPcsrRevEdge& a, const CyberPcsrRevEdge& b) noexcept {
    if (a.src_cid != b.src_cid) return a.src_cid < b.src_cid;
    return a.rel_id < b.rel_id;
}

inline void clear_rev_slot(CyberPcsrRevEdge& e) noexcept {
    e.src_cid = kPcsrGapSentinel;
    e.rel_id = 0;
    e.family_id = 0;
    e.confidence_q8 = 0;
}

void normalize_reverse_span(PcsrExtView& v, uint32_t node) noexcept {
    if (!v.valid() || node >= v.hdr->node_count) return;
    const uint32_t begin = v.rev_offsets[node];
    const uint32_t end   = v.rev_offsets[node + 1u];
    uint32_t write = begin;
    for (uint32_t read = begin; read < end; ++read) {
        if (v.rev_edges[read].src_cid != kPcsrGapSentinel) {
            if (write != read) v.rev_edges[write] = v.rev_edges[read];
            ++write;
        }
    }
    for (uint32_t s = write; s < end; ++s) clear_rev_slot(v.rev_edges[s]);
    std::sort(v.rev_edges + begin, v.rev_edges + write, rev_key_less);
}

/* Rebuild the reverse index from the forward edges with a PMA partition
 * proportional to in-degree. O(E_cap + E_live log deg); invoked on create,
 * open-upgrade, capacity growth and reverse-overflow, never in a BFS. */
void rebuild_reverse_into(PcsrExtView& v, const uint32_t* foffs,
                          const CyberPcsrEdge* feds, uint32_t n,
                          uint32_t forward_cap) {
    if (!v.valid() || n == 0) return;
    const uint32_t cap = reverse_capacity(forward_cap);
    std::vector<uint32_t> counts(n, 0);
    uint32_t live = 0;
    for (uint32_t u = 0; u < n; ++u) {
        for (uint32_t s = foffs[u]; s < foffs[u + 1u]; ++s) {
            const uint32_t dst = feds[s].dst_cid;
            if (dst != kPcsrGapSentinel && dst < n) {
                ++counts[dst];
                ++live;
            }
        }
    }
    if (live > cap) return; /* cannot represent; caller guards capacity */

    uint32_t free_slots = cap - live;
    uint32_t cur = 0;
    for (uint32_t u = 0; u < n; ++u) {
        v.rev_offsets[u] = cur;
        cur += counts[u];
        const uint32_t extra = free_slots / (n - u);
        cur += extra;
        free_slots -= extra;
    }
    v.rev_offsets[n] = cap;

    for (uint32_t s = 0; s < cap; ++s) clear_rev_slot(v.rev_edges[s]);

    std::fill(counts.begin(), counts.end(), 0);
    for (uint32_t u = 0; u < n; ++u) {
        for (uint32_t s = foffs[u]; s < foffs[u + 1u]; ++s) {
            const CyberPcsrEdge& e = feds[s];
            if (e.dst_cid == kPcsrGapSentinel || e.dst_cid >= n) continue;
            const uint32_t slot = v.rev_offsets[e.dst_cid] + counts[e.dst_cid]++;
            v.rev_edges[slot].src_cid = u;
            v.rev_edges[slot].rel_id = e.rel_id;
            v.rev_edges[slot].family_id = e.family_id;
            v.rev_edges[slot].confidence_q8 = e.confidence_q8;
        }
    }
    for (uint32_t u = 0; u < n; ++u) {
        std::sort(v.rev_edges + v.rev_offsets[u],
                  v.rev_edges + v.rev_offsets[u] + counts[u], rev_key_less);
    }
}

void init_ext(uint8_t* base, CyberPcsrHeader* h, const uint32_t* foffs,
              const CyberPcsrEdge* feds) {
    PcsrExtView v = ext_view_raw(base, h);
    if (!v.valid()) return;
    const uint64_t off = ext_offset(*h);
    uint64_t ro, re, ea, na, end;
    ext_region_offsets(off, h->node_count, h->edge_capacity, ro, re, ea, na, end);
    v.hdr->magic = kExtMagic;
    v.hdr->version = kExtVersion;
    v.hdr->node_count = h->node_count;
    v.hdr->edge_capacity = h->edge_capacity;
    v.hdr->reverse_offsets_off = ro;
    v.hdr->reverse_edges_off = re;
    v.hdr->edge_attrs_off = ea;
    v.hdr->node_attrs_off = na;
    v.hdr->generation = 0;
    v.hdr->reverse_crc32c = 0;
    v.hdr->attr_crc32c = 0;
    rebuild_reverse_into(v, foffs, feds, h->node_count, h->edge_capacity);
    for (uint32_t i = 0; i < h->node_count; ++i) v.node_attrs[i] = CyberPcsrNodeAttr{};
    for (uint32_t i = 0; i < h->edge_capacity; ++i) v.edge_attrs[i] = CyberPcsrEdgeAttr{};
    seal_ext_into(v, h);
}

bool reverse_insert_into(PcsrExtView& v, uint32_t dst,
                         const CyberPcsrRevEdge& e) noexcept {
    if (!v.valid() || dst >= v.hdr->node_count) return false;
    const uint32_t begin = v.rev_offsets[dst];
    const uint32_t end   = v.rev_offsets[dst + 1u];
    for (uint32_t s = begin; s < end; ++s) {
        if (v.rev_edges[s].src_cid == e.src_cid && v.rev_edges[s].rel_id == e.rel_id) {
            v.rev_edges[s] = e;
            return true;
        }
    }
    for (uint32_t s = begin; s < end; ++s) {
        if (v.rev_edges[s].src_cid == kPcsrGapSentinel) {
            v.rev_edges[s] = e;
            normalize_reverse_span(v, dst);
            return true;
        }
    }
    return false;
}

bool reverse_remove_into(PcsrExtView& v, uint32_t dst, uint32_t src,
                         uint16_t rel) noexcept {
    if (!v.valid() || dst >= v.hdr->node_count) return false;
    const uint32_t begin = v.rev_offsets[dst];
    const uint32_t end   = v.rev_offsets[dst + 1u];
    for (uint32_t s = begin; s < end; ++s) {
        if (v.rev_edges[s].src_cid == src && v.rev_edges[s].rel_id == rel) {
            clear_rev_slot(v.rev_edges[s]);
            normalize_reverse_span(v, dst);
            return true;
        }
    }
    return false;
}

void reverse_clear_node(PcsrExtView& v, uint32_t node) noexcept {
    if (!v.valid() || node >= v.hdr->node_count) return;
    for (uint32_t s = v.rev_offsets[node]; s < v.rev_offsets[node + 1u]; ++s) {
        clear_rev_slot(v.rev_edges[s]);
    }
}

/* Insert one live edge into an already-sorted span in place: shift live
 * entries right by one into the gap at the tail, then drop the edge at its
 * sorted position. Attributes move with their edge. No heap allocation. */
void insert_sorted_span(PcsrMetaView& m, PcsrExtView& x, uint32_t* offs,
                        CyberPcsrEdge* eds, uint32_t node,
                        const CyberPcsrEdge& e, const CyberPcsrEdgeAttr& a) noexcept {
    CyberPcsrEdgeAttr* attrs = x.valid() ? x.edge_attrs : nullptr;
    const uint32_t begin = offs[node];
    const uint32_t end   = offs[node + 1u];
    /* A tombstone can leave gaps in the middle of a span, so restore the
     * live-prefix invariant first (order-preserving, allocation-free). */
    uint32_t live_end = begin;
    for (uint32_t read = begin; read < end; ++read) {
        if (eds[read].dst_cid != kPcsrGapSentinel) {
            if (live_end != read) {
                eds[live_end] = eds[read];
                if (attrs) attrs[live_end] = attrs[read];
            }
            ++live_end;
        }
    }
    uint32_t pos = begin;
    while (pos < live_end && edge_key_less(eds[pos], e)) ++pos;
    for (uint32_t i = live_end; i > pos; --i) {
        eds[i] = eds[i - 1u];
        if (attrs) attrs[i] = attrs[i - 1u];
    }
    eds[pos] = e;
    if (attrs) attrs[pos] = a;
    for (uint32_t s = live_end + 1u; s < end; ++s) {
        eds[s].dst_cid       = kPcsrGapSentinel;
        eds[s].rel_id        = 0;
        eds[s].family_id     = 0;
        eds[s].confidence_q8 = 0;
        if (attrs) attrs[s] = CyberPcsrEdgeAttr{};
    }
    rebuild_free_list(m, offs, eds, node);
}

/* Compact a span after a deletion: live entries keep their (sorted) order and
 * move to the front, gaps go to the tail, attributes follow. No allocation. */
void compact_span(PcsrMetaView& m, PcsrExtView& x, uint32_t* offs,
                  CyberPcsrEdge* eds, uint32_t node) noexcept {
    CyberPcsrEdgeAttr* attrs = x.valid() ? x.edge_attrs : nullptr;
    const uint32_t begin = offs[node];
    const uint32_t end   = offs[node + 1u];
    uint32_t write = begin;
    for (uint32_t read = begin; read < end; ++read) {
        if (eds[read].dst_cid != kPcsrGapSentinel) {
            if (write != read) {
                eds[write] = eds[read];
                if (attrs) attrs[write] = attrs[read];
            }
            ++write;
        }
    }
    for (uint32_t s = write; s < end; ++s) {
        eds[s].dst_cid       = kPcsrGapSentinel;
        eds[s].rel_id        = 0;
        eds[s].family_id     = 0;
        eds[s].confidence_q8 = 0;
        if (attrs) attrs[s] = CyberPcsrEdgeAttr{};
    }
    rebuild_free_list(m, offs, eds, node);
}

/*
 * In-place compaction: repartition the existing PMA proportionally to each
 * node's live degree (plus at least one gap per node) and rebuild every free
 * list. O(E_cap) but allocation-free with respect to the mmap; the file is never
 * remapped or recreated and no live edge is lost. It is only invoked from
 * insert_edge when a node span is full, local rebalance failed, and at least
 * one global free slot per node exists (see insert_edge). If even that cannot
 * satisfy the insert, grow_capacity is the documented full-rebuild fallback.
 */
bool compact_in_place(uint8_t* base, CyberPcsrHeader* hdr, PcsrMetaView& m,
                      PcsrExtView& x) {
    const uint32_t n = hdr->node_count;
    const uint32_t cap = hdr->edge_capacity;
    if (n == 0 || cap == 0) return false;
    auto* offs = reinterpret_cast<uint32_t*>(base + hdr->offsets_byte_off);
    auto* eds = reinterpret_cast<CyberPcsrEdge*>(base + hdr->edges_byte_off);
    CyberPcsrEdgeAttr* attrs = x.valid() ? x.edge_attrs : nullptr;

    std::vector<uint32_t> counts(n, 0);
    std::vector<CyberPcsrEdge> live;
    std::vector<CyberPcsrEdgeAttr> live_attr;
    live.reserve(hdr->edge_live_count);
    if (attrs) live_attr.reserve(hdr->edge_live_count);
    for (uint32_t u = 0; u < n; ++u) {
        for (uint32_t s = offs[u]; s < offs[u + 1u]; ++s) {
            if (eds[s].dst_cid != kPcsrGapSentinel) {
                live.push_back(eds[s]);
                if (attrs) live_attr.push_back(attrs[s]);
                ++counts[u];
            }
        }
    }

    /* PMA partition that preserves every live edge: each node gets its live
     * count plus a share of the free slots (the caller guarantees at least one
     * free slot per node). An even partition is wrong: a hot node with more
     * than cap/N live edges would overflow its neighbour and lose edges. */
    uint32_t cur = 0;
    uint32_t free_slots = cap - static_cast<uint32_t>(live.size());
    for (uint32_t u = 0; u < n; ++u) {
        offs[u] = cur;
        cur += counts[u];
        const uint32_t extra = free_slots / (n - u);
        cur += extra;
        free_slots -= extra;
    }
    offs[n] = cap;
    for (uint32_t s = 0; s < cap; ++s) {
        eds[s].dst_cid = kPcsrGapSentinel;
        eds[s].rel_id = 0;
        eds[s].family_id = 0;
        eds[s].confidence_q8 = 0;
        if (attrs) attrs[s] = CyberPcsrEdgeAttr{};
    }

    size_t cursor = 0;
    for (uint32_t u = 0; u < n; ++u) {
        uint32_t dst = offs[u];
        for (uint32_t k = 0; k < counts[u]; ++k) {
            eds[dst] = live[cursor];
            if (attrs) attrs[dst] = live_attr[cursor];
            ++dst;
            ++cursor;
        }
    }
    hdr->edge_live_count = static_cast<uint32_t>(live.size());
    ++hdr->graph_epoch;
    if (m.valid()) {
        ++m.hdr->compaction_count;
        m.hdr->generation = hdr->graph_epoch;
    }
    rebuild_all_free_lists(m, offs, eds, n);
    return true;
}

} // namespace

const char* pcsr_open_status_name(PcsrOpenStatus status) noexcept {
    switch (status) {
        case PcsrOpenStatus::Ok:                  return "Ok";
        case PcsrOpenStatus::OpenFailed:          return "OpenFailed";
        case PcsrOpenStatus::ShortFile:           return "ShortFile";
        case PcsrOpenStatus::BadMagic:            return "BadMagic";
        case PcsrOpenStatus::BadVersion:          return "BadVersion";
        case PcsrOpenStatus::HeaderCrcMismatch:   return "HeaderCrcMismatch";
        case PcsrOpenStatus::HeaderFieldMismatch: return "HeaderFieldMismatch";
        case PcsrOpenStatus::MisalignedSection:   return "MisalignedSection";
        case PcsrOpenStatus::BoundsViolation:     return "BoundsViolation";
        case PcsrOpenStatus::InvalidOffsets:      return "InvalidOffsets";
        case PcsrOpenStatus::EdgeCrcMismatch:     return "EdgeCrcMismatch";
        case PcsrOpenStatus::ExtCrcMismatch:      return "ExtCrcMismatch";
    }
    return "Unknown";
}

PcsrGraph::~PcsrGraph() {
    close();
}

uint32_t PcsrGraph::compute_header_crc(const CyberPcsrHeader& h) noexcept {
    return cyber::core::crc32c_hw(&h, offsetof(CyberPcsrHeader, header_crc32c), 0);
}

CyberPcsrHeader* PcsrGraph::mut_header() noexcept {
    return reinterpret_cast<CyberPcsrHeader*>(base_);
}

const CyberPcsrHeader* PcsrGraph::header() const noexcept {
    return reinterpret_cast<const CyberPcsrHeader*>(base_);
}

uint32_t* PcsrGraph::mut_offsets() noexcept {
    return reinterpret_cast<uint32_t*>(base_ + mut_header()->offsets_byte_off);
}

const uint32_t* PcsrGraph::offsets() const noexcept {
    return reinterpret_cast<const uint32_t*>(base_ + header()->offsets_byte_off);
}

CyberPcsrEdge* PcsrGraph::mut_edges() noexcept {
    return reinterpret_cast<CyberPcsrEdge*>(base_ + mut_header()->edges_byte_off);
}

const CyberPcsrEdge* PcsrGraph::edges() const noexcept {
    return reinterpret_cast<const CyberPcsrEdge*>(base_ + header()->edges_byte_off);
}

int16_t* PcsrGraph::mut_embeds() noexcept {
    return reinterpret_cast<int16_t*>(base_ + mut_header()->embeds_byte_off);
}

const int16_t* PcsrGraph::embeds() const noexcept {
    return reinterpret_cast<const int16_t*>(base_ + header()->embeds_byte_off);
}

uint32_t PcsrGraph::node_count() const noexcept {
    return base_ ? header()->node_count : 0;
}

uint32_t PcsrGraph::edge_capacity() const noexcept {
    return base_ ? header()->edge_capacity : 0;
}

uint32_t PcsrGraph::edge_live_count() const noexcept {
    return base_ ? header()->edge_live_count : 0;
}

uint64_t PcsrGraph::graph_epoch() const noexcept {
    return base_ ? header()->graph_epoch : 0;
}

bool PcsrGraph::create(const std::string& path, uint32_t node_count, uint32_t edge_capacity) {
    close();
    open_status_ = PcsrOpenStatus::OpenFailed;
    if (node_count == 0) return false;
    if (edge_capacity < node_count * 2u) {
        edge_capacity = node_count * 2u;
    }

    fs::path p(path);
    if (p.has_parent_path()) {
        std::error_code ec;
        fs::create_directories(p.parent_path(), ec);
    }

    uint64_t offsets_off = align64(sizeof(CyberPcsrHeader));
    uint64_t offsets_len = static_cast<uint64_t>(node_count + 1u) * sizeof(uint32_t);
    uint64_t edges_off   = align64(offsets_off + offsets_len);
    uint64_t edges_len   = static_cast<uint64_t>(edge_capacity) * sizeof(CyberPcsrEdge);
    uint64_t embeds_off  = align64(edges_off + edges_len);
    uint64_t embeds_len  = static_cast<uint64_t>(node_count) * 16ULL * sizeof(int16_t);
    uint64_t meta_off    = align64_up(embeds_off + embeds_len);
    uint64_t ext_off     = align64_up(meta_off + meta_bytes(node_count, edge_capacity));
    uint64_t ext_end     = 0;
    {
        uint64_t ro, re, ea, na;
        ext_region_offsets(ext_off, node_count, edge_capacity, ro, re, ea, na, ext_end);
    }
    uint64_t total_bytes = align64_up(ext_end);

    int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return false;

    if (::ftruncate(fd, static_cast<off_t>(total_bytes)) != 0) {
        ::close(fd);
        return false;
    }

    void* ptr = ::mmap(nullptr, static_cast<size_t>(total_bytes),
                       PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ptr == MAP_FAILED) {
        ::close(fd);
        return false;
    }

    path_ = path;
    fd_ = fd;
    base_ = static_cast<uint8_t*>(ptr);
    mapped_bytes_ = static_cast<size_t>(total_bytes);
    read_only_ = false;

    std::memset(base_, 0, mapped_bytes_);

    auto* hdr = mut_header();
    std::memcpy(hdr->magic, "CYBCSR03", 8);
    hdr->version          = kPcsrVersion;
    hdr->node_count       = node_count;
    hdr->edge_capacity    = edge_capacity;
    hdr->edge_live_count  = 0;
    hdr->graph_epoch      = 1;
    hdr->offsets_byte_off = offsets_off;
    hdr->edges_byte_off   = edges_off;
    hdr->embeds_byte_off  = embeds_off;
    hdr->reserved         = kMetaMagic;

    /* Evenly partition PMA edge slots across nodes so every node starts with gap headroom. */
    uint32_t* offs = mut_offsets();
    for (uint32_t i = 0; i <= node_count; ++i) {
        offs[i] = static_cast<uint32_t>((static_cast<uint64_t>(i) * edge_capacity) / node_count);
    }

    CyberPcsrEdge* eds = mut_edges();
    for (uint32_t i = 0; i < edge_capacity; ++i) {
        eds[i].dst_cid       = kPcsrGapSentinel;
        eds[i].rel_id        = 0;
        eds[i].family_id     = 0;
        eds[i].confidence_q8 = 0;
    }

    PcsrMetaView m = meta_view_unchecked(base_, hdr);
    init_meta(m, node_count, edge_capacity, offs, eds, hdr->graph_epoch);
    m.hdr->reserved = kEdgeCrcSealed | edge_array_crc32c(eds, edge_capacity);
    init_ext(base_, hdr, offs, eds);

    hdr->header_crc32c = compute_header_crc(*hdr);
    if (::msync(base_, mapped_bytes_, MS_SYNC) != 0) return false;
    open_status_ = PcsrOpenStatus::Ok;
    return true;
}

bool PcsrGraph::open(const std::string& path, bool read_only) {
    close();
    open_status_ = PcsrOpenStatus::OpenFailed;
    int flags = read_only ? O_RDONLY : O_RDWR;
    int fd = ::open(path.c_str(), flags);
    if (fd < 0) return false;

    struct stat st{};
    if (::fstat(fd, &st) != 0 || st.st_size < static_cast<off_t>(sizeof(CyberPcsrHeader))) {
        ::close(fd);
        open_status_ = PcsrOpenStatus::ShortFile;
        return false;
    }

    int prot = read_only ? PROT_READ : (PROT_READ | PROT_WRITE);
    void* ptr = ::mmap(nullptr, static_cast<size_t>(st.st_size), prot, MAP_SHARED, fd, 0);
    if (ptr == MAP_FAILED) {
        ::close(fd);
        return false;
    }

    const size_t mapped = static_cast<size_t>(st.st_size);
    auto* hdr = reinterpret_cast<CyberPcsrHeader*>(ptr);
    auto reject = [&](PcsrOpenStatus status) {
        open_status_ = status;
        ::munmap(ptr, mapped);
        ::close(fd);
        return false;
    };

    if (std::memcmp(hdr->magic, "CYBCSR03", 8) != 0) {
        return reject(PcsrOpenStatus::BadMagic);
    }
    if (hdr->version != kPcsrVersion) {
        return reject(PcsrOpenStatus::BadVersion);
    }
    if (hdr->header_crc32c != compute_header_crc(*hdr)) {
        return reject(PcsrOpenStatus::HeaderCrcMismatch);
    }
    if ((hdr->offsets_byte_off & 63ULL) != 0 ||
        (hdr->edges_byte_off & 63ULL) != 0 ||
        (hdr->embeds_byte_off & 63ULL) != 0) {
        return reject(PcsrOpenStatus::MisalignedSection);
    }

    /* CW_PCSR_OPEN_BOUNDS: never trust a CRC-valid header's counts/offsets. */
    const uint64_t n = hdr->node_count;
    const uint64_t cap = hdr->edge_capacity;
    const uint64_t offsets_end = hdr->offsets_byte_off + (n + 1ULL) * sizeof(uint32_t);
    const uint64_t edges_end = hdr->edges_byte_off + cap * sizeof(CyberPcsrEdge);
    const uint64_t embeds_end = hdr->embeds_byte_off + n * 16ULL * sizeof(int16_t);
    if (n == 0 || cap == 0 ||
        offsets_end > mapped || edges_end > mapped || embeds_end > mapped) {
        return reject(PcsrOpenStatus::BoundsViolation);
    }
    const auto* check_offs = reinterpret_cast<const uint32_t*>(
        static_cast<uint8_t*>(ptr) + hdr->offsets_byte_off);
    if (check_offs[0] != 0 || check_offs[n] > cap) {
        return reject(PcsrOpenStatus::InvalidOffsets);
    }
    for (uint64_t u = 0; u < n; ++u) {
        if (check_offs[u] > check_offs[u + 1]) {
            return reject(PcsrOpenStatus::InvalidOffsets);
        }
    }

    uint8_t* base = static_cast<uint8_t*>(ptr);

    /* A plausible meta header behind a header `reserved` field that lost its
     * magic is tamper, not legacy: repairing would silently overwrite evidence. */
    const uint64_t meta_off = meta_offset(*hdr);
    if (hdr->reserved != kMetaMagic && meta_off + sizeof(PcsrMetaHeader) <= mapped) {
        const auto* mh = reinterpret_cast<const PcsrMetaHeader*>(base + meta_off);
        if (mh->magic == kMetaMagic && mh->version == kMetaVersion &&
            mh->node_count == hdr->node_count && mh->edge_capacity == hdr->edge_capacity) {
            return reject(PcsrOpenStatus::HeaderFieldMismatch);
        }
    }

    PcsrMetaView m = meta_view(base, mapped, hdr);
    if (m.valid() && (m.hdr->reserved & kEdgeCrcSealed) != 0) {
        const auto* mapped_edges =
            reinterpret_cast<const CyberPcsrEdge*>(base + hdr->edges_byte_off);
        if (static_cast<uint32_t>(m.hdr->reserved) !=
            edge_array_crc32c(mapped_edges, hdr->edge_capacity)) {
            return reject(PcsrOpenStatus::EdgeCrcMismatch);
        }
    }

    /* Optional reverse/attribute extension: validate offsets and the sealed
     * CRC when present. An absent extension is legacy, not tamper. */
    PcsrExtView x = ext_view(base, mapped, hdr);
    if (x.valid()) {
        const uint64_t rev_cap = reverse_capacity(hdr->edge_capacity);
        if (x.rev_offsets[0] != 0 || x.rev_offsets[n] > rev_cap) {
            return reject(PcsrOpenStatus::InvalidOffsets);
        }
        for (uint64_t u = 0; u < n; ++u) {
            if (x.rev_offsets[u] > x.rev_offsets[u + 1u]) {
                return reject(PcsrOpenStatus::InvalidOffsets);
            }
        }
        if (x.hdr->reverse_crc32c != reverse_crc(x, hdr->node_count, hdr->edge_capacity) ||
            x.hdr->attr_crc32c != attr_crc(x, hdr->node_count, hdr->edge_capacity)) {
            return reject(PcsrOpenStatus::ExtCrcMismatch);
        }
    } else if (ext_offset(*hdr) + sizeof(PcsrExtHeader) <= mapped) {
        /* There is room for the extension but its header is not valid: that is
         * tamper (or a truncated write), not a legacy file, which ends exactly
         * at the extension offset. */
        return reject(PcsrOpenStatus::HeaderFieldMismatch);
    }

    path_ = path;
    fd_ = fd;
    base_ = base;
    mapped_bytes_ = mapped;
    read_only_ = read_only;

    if (!read_only) {
        /* Legacy file (or metadata/extension truncated): append/repair the
         * incremental and reverse regions in place. A read-only legacy file
         * stays fully query-capable and reports NODATA:legacy-layout for the
         * reverse index. */
        const bool need_meta = !m.valid();
        uint64_t ext_end = 0;
        {
            uint64_t ro, re, ea, na;
            ext_region_offsets(ext_offset(*hdr), hdr->node_count, hdr->edge_capacity,
                               ro, re, ea, na, ext_end);
        }
        const bool need_ext = ext_end > mapped_bytes_ || !ext_view(base_, mapped_bytes_, hdr).valid();

        uint64_t need = mapped_bytes_;
        if (need_meta) {
            need = std::max(need, align64_up(meta_offset(*hdr) +
                                            meta_bytes(hdr->node_count, hdr->edge_capacity)));
        }
        if (need_ext) need = std::max(need, ext_end);

        if (need > mapped_bytes_) {
            ::munmap(base_, mapped_bytes_);
            base_ = nullptr;
            if (::ftruncate(fd_, static_cast<off_t>(need)) != 0) {
                ::close(fd_);
                fd_ = -1;
                open_status_ = PcsrOpenStatus::OpenFailed;
                return false;
            }
            void* grown = ::mmap(nullptr, static_cast<size_t>(need),
                                 PROT_READ | PROT_WRITE, MAP_SHARED, fd_, 0);
            if (grown == MAP_FAILED) {
                ::close(fd_);
                fd_ = -1;
                open_status_ = PcsrOpenStatus::OpenFailed;
                return false;
            }
            base_ = static_cast<uint8_t*>(grown);
            mapped_bytes_ = static_cast<size_t>(need);
            hdr = mut_header();
        }
        if (need_meta) {
            std::memset(base_ + meta_offset(*hdr), 0,
                        meta_bytes(hdr->node_count, hdr->edge_capacity));
            hdr->reserved = kMetaMagic;
            PcsrMetaView fresh = meta_view_unchecked(base_, hdr);
            init_meta(fresh, hdr->node_count, hdr->edge_capacity,
                      mut_offsets(), mut_edges(), hdr->graph_epoch);
            fresh.hdr->reserved = kEdgeCrcSealed |
                                  edge_array_crc32c(mut_edges(), hdr->edge_capacity);
        }
        if (!ext_view(base_, mapped_bytes_, hdr).valid()) {
            init_ext(base_, hdr, mut_offsets(), mut_edges());
        }
        hdr->header_crc32c = compute_header_crc(*hdr);
        ::msync(base_, mapped_bytes_, MS_SYNC);
    }
    open_status_ = PcsrOpenStatus::Ok;
    return true;
}

bool PcsrGraph::save() {
    if (!base_ || read_only_) return false;
    auto* hdr = mut_header();
    hdr->header_crc32c = compute_header_crc(*hdr);
    PcsrMetaView m = meta_view(base_, mapped_bytes_, hdr);
    if (m.valid()) {
        m.hdr->reserved = kEdgeCrcSealed | edge_array_crc32c(edges(), hdr->edge_capacity);
    }
    PcsrExtView x = ext_view(base_, mapped_bytes_, hdr);
    if (x.valid()) seal_ext_into(x, hdr);
    return ::msync(base_, mapped_bytes_, MS_SYNC) == 0;
}

void PcsrGraph::close() {
    if (base_) {
        if (!read_only_) {
            save();
        }
        ::munmap(base_, mapped_bytes_);
        base_ = nullptr;
        mapped_bytes_ = 0;
    }
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    read_only_ = false;
}

bool PcsrGraph::is_tombstoned(uint32_t cid) const noexcept {
    if (!base_ || cid >= header()->node_count) return true;
    return embeds()[static_cast<size_t>(cid) * 16u + 15u] == kPcsrTombstoneMarker;
}

bool PcsrGraph::rebalance_local(uint32_t pivot_cid) {
    auto* hdr = mut_header();
    const uint32_t N = hdr->node_count;
    uint32_t* offs = mut_offsets();
    CyberPcsrEdge* eds = mut_edges();
    PcsrMetaView meta = meta_view(base_, mapped_bytes_, hdr);
    PcsrExtView ext = ext_view(base_, mapped_bytes_, hdr);
    CyberPcsrEdgeAttr* attrs = ext.valid() ? ext.edge_attrs : nullptr;

    uint32_t radius = 2;
    while (true) {
        uint32_t lo = (pivot_cid > radius) ? (pivot_cid - radius) : 0u;
        uint32_t hi = std::min<uint32_t>(N - 1u, pivot_cid + radius);

        uint32_t slot_start = offs[lo];
        uint32_t slot_end   = offs[hi + 1u];
        uint32_t window_cap = slot_end - slot_start;

        uint32_t live_in_window = 0;
        for (uint32_t s = slot_start; s < slot_end; ++s) {
            if (eds[s].dst_cid != kPcsrGapSentinel) {
                ++live_in_window;
            }
        }

        /* Need at least 1 free slot for pivot_cid plus room for each node in the window. */
        uint32_t nodes_in_window = hi - lo + 1u;
        if (window_cap > live_in_window + 1u &&
            (live_in_window + 1u) * 10u <= window_cap * 9u) {
            /* Collect live edges per node in [lo..hi]. */
            std::vector<uint32_t> per_node_counts(nodes_in_window, 0);
            std::vector<CyberPcsrEdge> compact;
            std::vector<CyberPcsrEdgeAttr> compact_attr;
            compact.reserve(live_in_window);
            if (attrs) compact_attr.reserve(live_in_window);

            for (uint32_t u = lo; u <= hi; ++u) {
                uint32_t cnt = 0;
                for (uint32_t s = offs[u]; s < offs[u + 1u]; ++s) {
                    if (eds[s].dst_cid != kPcsrGapSentinel) {
                        compact.push_back(eds[s]);
                        if (attrs) compact_attr.push_back(attrs[s]);
                        ++cnt;
                    }
                }
                per_node_counts[u - lo] = cnt;
            }

            /* Clear window to gap sentinels. */
            for (uint32_t s = slot_start; s < slot_end; ++s) {
                eds[s].dst_cid = kPcsrGapSentinel;
                eds[s].rel_id = 0;
                eds[s].family_id = 0;
                eds[s].confidence_q8 = 0;
                if (attrs) attrs[s] = CyberPcsrEdgeAttr{};
            }

            /* Redistribute free slots proportionally, guaranteeing >=1 free slot for pivot_cid. */
            uint32_t free_slots = window_cap - live_in_window;
            uint32_t cur_slot = slot_start;
            size_t edge_cursor = 0;

            for (uint32_t i = 0; i < nodes_in_window; ++i) {
                uint32_t u = lo + i;
                offs[u] = cur_slot;
                uint32_t cnt = per_node_counts[i];
                for (uint32_t k = 0; k < cnt; ++k) {
                    eds[cur_slot] = compact[edge_cursor];
                    if (attrs) attrs[cur_slot] = compact_attr[edge_cursor];
                    ++cur_slot;
                    ++edge_cursor;
                }
                uint32_t remaining_nodes = nodes_in_window - i;
                uint32_t extra = 0;
                if (u == pivot_cid && free_slots > 0) {
                    extra = std::max<uint32_t>(1u, free_slots / remaining_nodes);
                } else if (free_slots > (u < pivot_cid ? 1u : 0u)) {
                    uint32_t avail = free_slots - (u < pivot_cid ? 1u : 0u);
                    extra = avail / remaining_nodes;
                }
                if (extra > free_slots) extra = free_slots;
                cur_slot += extra;
                free_slots -= extra;
            }
            offs[hi + 1u] = slot_end;
            if (meta.valid()) {
                for (uint32_t u = lo; u <= hi; ++u) {
                    rebuild_free_list(meta, offs, eds, u);
                }
            }
            return true;
        }

        if (lo == 0 && hi == N - 1u) {
            return false; /* Whole array too dense; caller will compact or grow. */
        }
        radius = (radius > N / 2u) ? N : (radius * 2u);
    }
}

bool PcsrGraph::grow_capacity(uint32_t new_edge_capacity) {
    if (!base_ || read_only_) return false;
    const uint32_t N = header()->node_count;
    const uint64_t epoch = header()->graph_epoch;

    PcsrMetaView old_meta = meta_view(base_, mapped_bytes_, mut_header());
    std::vector<uint32_t> old_generation;
    if (old_meta.valid()) {
        old_generation.assign(old_meta.node_generation,
                             old_meta.node_generation + N);
    }
    PcsrExtView old_ext = ext_view(base_, mapped_bytes_, mut_header());
    CyberPcsrEdgeAttr* old_attrs = old_ext.valid() ? old_ext.edge_attrs : nullptr;
    std::vector<CyberPcsrNodeAttr> old_node_attr;
    if (old_ext.valid()) old_node_attr.assign(old_ext.node_attrs, old_ext.node_attrs + N);

    /* Snapshot live edges per node and embeddings before remapping. */
    std::vector<uint32_t> counts(N, 0);
    std::vector<CyberPcsrEdge> live_edges;
    std::vector<CyberPcsrEdgeAttr> live_attr;
    live_edges.reserve(header()->edge_live_count);
    if (old_attrs) live_attr.reserve(header()->edge_live_count);

    const uint32_t* old_offs = offsets();
    const CyberPcsrEdge* old_eds = edges();
    for (uint32_t u = 0; u < N; ++u) {
        uint32_t cnt = 0;
        for (uint32_t s = old_offs[u]; s < old_offs[u + 1u]; ++s) {
            if (old_eds[s].dst_cid != kPcsrGapSentinel) {
                live_edges.push_back(old_eds[s]);
                if (old_attrs) live_attr.push_back(old_attrs[s]);
                ++cnt;
            }
        }
        counts[u] = cnt;
    }

    std::vector<int16_t> old_embeds(static_cast<size_t>(N) * 16u);
    std::memcpy(old_embeds.data(), embeds(), old_embeds.size() * sizeof(int16_t));

    if (new_edge_capacity < live_edges.size() * 2u + N) {
        new_edge_capacity = static_cast<uint32_t>(live_edges.size() * 2u + N);
    }

    uint64_t offsets_off = align64(sizeof(CyberPcsrHeader));
    uint64_t offsets_len = static_cast<uint64_t>(N + 1u) * sizeof(uint32_t);
    uint64_t edges_off   = align64(offsets_off + offsets_len);
    uint64_t edges_len   = static_cast<uint64_t>(new_edge_capacity) * sizeof(CyberPcsrEdge);
    uint64_t embeds_off  = align64(edges_off + edges_len);
    uint64_t embeds_len  = static_cast<uint64_t>(N) * 16ULL * sizeof(int16_t);
    uint64_t meta_off    = align64_up(embeds_off + embeds_len);
    uint64_t ext_off     = align64_up(meta_off + meta_bytes(N, new_edge_capacity));
    uint64_t ext_end     = 0;
    {
        uint64_t ro, re, ea, na;
        ext_region_offsets(ext_off, N, new_edge_capacity, ro, re, ea, na, ext_end);
    }
    uint64_t total_bytes = align64_up(ext_end);

    ::munmap(base_, mapped_bytes_);
    base_ = nullptr;
    mapped_bytes_ = 0;

    if (::ftruncate(fd_, static_cast<off_t>(total_bytes)) != 0) {
        return false;
    }

    void* ptr = ::mmap(nullptr, static_cast<size_t>(total_bytes),
                       PROT_READ | PROT_WRITE, MAP_SHARED, fd_, 0);
    if (ptr == MAP_FAILED) {
        return false;
    }

    base_ = static_cast<uint8_t*>(ptr);
    mapped_bytes_ = static_cast<size_t>(total_bytes);
    std::memset(base_, 0, mapped_bytes_);

    auto* hdr = mut_header();
    std::memcpy(hdr->magic, "CYBCSR03", 8);
    hdr->version          = kPcsrVersion;
    hdr->node_count       = N;
    hdr->edge_capacity    = new_edge_capacity;
    hdr->edge_live_count  = static_cast<uint32_t>(live_edges.size());
    hdr->graph_epoch      = epoch + 1;
    hdr->offsets_byte_off = offsets_off;
    hdr->edges_byte_off   = edges_off;
    hdr->embeds_byte_off  = embeds_off;
    hdr->reserved         = kMetaMagic;

    uint32_t* new_offs = mut_offsets();
    CyberPcsrEdge* new_eds = mut_edges();
    for (uint32_t i = 0; i < new_edge_capacity; ++i) {
        new_eds[i].dst_cid = kPcsrGapSentinel;
    }

    uint32_t free_slots = new_edge_capacity - static_cast<uint32_t>(live_edges.size());
    uint32_t cur = 0;
    size_t edge_cursor = 0;
    for (uint32_t u = 0; u < N; ++u) {
        new_offs[u] = cur;
        for (uint32_t k = 0; k < counts[u]; ++k) {
            new_eds[cur++] = live_edges[edge_cursor++];
        }
        uint32_t extra = free_slots / (N - u);
        cur += extra;
        free_slots -= extra;
    }
    new_offs[N] = new_edge_capacity;

    std::memcpy(mut_embeds(), old_embeds.data(), old_embeds.size() * sizeof(int16_t));

    PcsrMetaView m = meta_view_unchecked(base_, hdr);
    init_meta(m, N, new_edge_capacity, new_offs, new_eds, hdr->graph_epoch);
    for (uint32_t i = 0; i < N && i < old_generation.size(); ++i) {
        m.node_generation[i] = old_generation[i];
    }

    init_ext(base_, hdr, new_offs, new_eds);

    /* Restore attribute columns by logical edge/node identity: forward spans
     * were rewritten in the same per-node order as the snapshot. */
    PcsrExtView x = ext_view(base_, mapped_bytes_, hdr);
    if (x.valid() && old_attrs) {
        size_t cursor = 0;
        for (uint32_t u = 0; u < N; ++u) {
            for (uint32_t s = new_offs[u]; s < new_offs[u + 1u]; ++s) {
                if (new_eds[s].dst_cid != kPcsrGapSentinel) {
                    x.edge_attrs[s] = live_attr[cursor++];
                }
            }
        }
        for (uint32_t i = 0; i < N && i < old_node_attr.size(); ++i) {
            x.node_attrs[i] = old_node_attr[i];
        }
        seal_ext_into(x, hdr);
    }

    hdr->header_crc32c = compute_header_crc(*hdr);
    return true;
}

bool PcsrGraph::insert_edge(uint32_t src_cid,
                            uint32_t dst_cid,
                            uint16_t rel_id,
                            uint8_t family_id,
                            uint8_t confidence_q8) {
    if (!base_ || read_only_) return false;
    auto* hdr = mut_header();
    if (src_cid >= hdr->node_count || dst_cid >= hdr->node_count) return false;
    if (is_tombstoned(src_cid) || is_tombstoned(dst_cid)) return false;

    uint32_t* offs = mut_offsets();
    CyberPcsrEdge* eds = mut_edges();
    PcsrMetaView meta = meta_view(base_, mapped_bytes_, hdr);
    PcsrExtView ext = ext_view(base_, mapped_bytes_, hdr);

    /* In-place update of an existing logical edge (no capacity churn). */
    for (uint32_t s = offs[src_cid]; s < offs[src_cid + 1u]; ++s) {
        if (eds[s].dst_cid == dst_cid && eds[s].rel_id == rel_id) {
            eds[s].family_id = family_id;
            eds[s].confidence_q8 = confidence_q8;
            if (ext.valid()) {
                reverse_insert_into(ext, dst_cid,
                                    CyberPcsrRevEdge{src_cid, rel_id, family_id,
                                                     confidence_q8});
            }
            bump_generation(hdr, meta, src_cid);
            return true;
        }
    }

    uint32_t slot = acquire_slot(meta, offs, eds, src_cid);
    if (slot == kFreeNil) {
        if (rebalance_local(src_cid)) {
            hdr = mut_header();
            offs = mut_offsets();
            eds = mut_edges();
            meta = meta_view(base_, mapped_bytes_, hdr);
            ext = ext_view(base_, mapped_bytes_, hdr);
            slot = acquire_slot(meta, offs, eds, src_cid);
        }
    }
    if (slot == kFreeNil) {
        /* Compaction threshold: a span is full, local rebalance failed, but
         * the graph as a whole still holds at least one free slot per node.
         * Repartition in place instead of remapping/growing. Otherwise grow. */
        const uint32_t free_slots = hdr->edge_capacity - hdr->edge_live_count;
        if (free_slots >= hdr->node_count && compact_in_place(base_, hdr, meta, ext)) {
            offs = mut_offsets();
            eds = mut_edges();
            ext = ext_view(base_, mapped_bytes_, hdr);
            slot = acquire_slot(meta, offs, eds, src_cid);
        }
    }
    if (slot == kFreeNil) {
        if (!grow_capacity(hdr->edge_capacity * 2u)) return false;
        hdr = mut_header();
        offs = mut_offsets();
        eds = mut_edges();
        meta = meta_view(base_, mapped_bytes_, hdr);
        ext = ext_view(base_, mapped_bytes_, hdr);
        slot = acquire_slot(meta, offs, eds, src_cid);
    }
    if (slot == kFreeNil) return false;

    /* Reverse index first: if its PMA cannot host the entry, rebuild and
     * retry; on failure release the forward slot so the two directions never
     * diverge. */
    if (ext.valid()) {
        const CyberPcsrRevEdge rev{src_cid, rel_id, family_id, confidence_q8};
        if (!reverse_insert_into(ext, dst_cid, rev)) {
            if (!rebuild_reverse() ||
                !reverse_insert_into(ext, dst_cid, rev)) {
                rebuild_free_list(meta, offs, eds, src_cid);
                return false;
            }
        }
    }

    hdr->edge_live_count++;
    bump_generation(hdr, meta, src_cid);
    /* Keep the span canonical: live edges sorted by (dst, rel), gaps at the
     * tail. PMA rebalances preserve this invariant, so lookup is a sorted scan
     * and the differential reference stays exact. */
    insert_sorted_span(meta, ext, offs, eds, src_cid,
                       CyberPcsrEdge{dst_cid, rel_id, family_id, confidence_q8},
                       CyberPcsrEdgeAttr{});
    return true;
}

bool PcsrGraph::tombstone_node(uint32_t cid) {
    if (!base_ || read_only_) return false;
    auto* hdr = mut_header();
    if (cid >= hdr->node_count) return false;

    mut_embeds()[static_cast<size_t>(cid) * 16u + 15u] = kPcsrTombstoneMarker;

    uint32_t* offs = mut_offsets();
    CyberPcsrEdge* eds = mut_edges();
    PcsrMetaView meta = meta_view(base_, mapped_bytes_, hdr);
    PcsrExtView ext = ext_view(base_, mapped_bytes_, hdr);
    CyberPcsrEdgeAttr* attrs = ext.valid() ? ext.edge_attrs : nullptr;

    /* Clear outgoing edges of cid in place, returning slots to its free list. */
    bool reverse_ok = true;
    for (uint32_t s = offs[cid]; s < offs[cid + 1u]; ++s) {
        if (eds[s].dst_cid != kPcsrGapSentinel) {
            if (ext.valid()) {
                reverse_ok &= reverse_remove_into(ext, eds[s].dst_cid, cid, eds[s].rel_id);
            }
            eds[s].dst_cid = kPcsrGapSentinel;
            eds[s].rel_id = 0;
            eds[s].family_id = 0;
            eds[s].confidence_q8 = 0;
            if (attrs) attrs[s] = CyberPcsrEdgeAttr{};
            free_list_push(meta, cid, s);
            if (hdr->edge_live_count > 0) hdr->edge_live_count--;
        }
    }

    /* Clear incoming edges targeting cid. The owner of slot s advances
     * monotonically with s, so this is a single bounded O(E_cap) sweep. The
     * reverse span of cid is cleared wholesale at the end. */
    uint32_t owner = 0;
    const uint32_t cap = hdr->edge_capacity;
    for (uint32_t s = 0; s < cap; ++s) {
        while (owner + 1u < hdr->node_count && s >= offs[owner + 1u]) ++owner;
        if (eds[s].dst_cid == cid) {
            eds[s].dst_cid = kPcsrGapSentinel;
            eds[s].rel_id = 0;
            eds[s].family_id = 0;
            eds[s].confidence_q8 = 0;
            if (attrs) attrs[s] = CyberPcsrEdgeAttr{};
            free_list_push(meta, owner, s);
            if (hdr->edge_live_count > 0) hdr->edge_live_count--;
        }
    }
    if (ext.valid()) reverse_clear_node(ext, cid);
    if (ext.valid() && !reverse_ok) rebuild_reverse();

    bump_generation(hdr, meta, cid);
    if (meta.valid()) ++meta.hdr->tombstone_count;
    return true;
}

/* ---------------------------------------------------------------------------
 * Reverse CSR, attribute columns and generation sealing.
 * ------------------------------------------------------------------------- */

bool PcsrGraph::rebuild_reverse() {
    if (!base_ || read_only_) return false;
    PcsrExtView ext = ext_view(base_, mapped_bytes_, mut_header());
    if (!ext.valid()) return false;
    rebuild_reverse_into(ext, offsets(), edges(), node_count(), edge_capacity());
    return true;
}

bool PcsrGraph::reverse_insert(uint32_t dst_cid, uint32_t src_cid, uint16_t rel_id,
                               uint8_t family_id, uint8_t confidence_q8) {
    if (!base_ || read_only_) return false;
    PcsrExtView ext = ext_view(base_, mapped_bytes_, mut_header());
    return reverse_insert_into(ext, dst_cid,
                               CyberPcsrRevEdge{src_cid, rel_id, family_id,
                                                confidence_q8});
}

bool PcsrGraph::reverse_remove(uint32_t dst_cid, uint32_t src_cid, uint16_t rel_id) {
    if (!base_ || read_only_) return false;
    PcsrExtView ext = ext_view(base_, mapped_bytes_, mut_header());
    return reverse_remove_into(ext, dst_cid, src_cid, rel_id);
}

bool PcsrGraph::seal_ext() {
    if (!base_ || read_only_) return false;
    auto* hdr = mut_header();
    PcsrExtView ext = ext_view(base_, mapped_bytes_, hdr);
    if (!ext.valid()) return false;
    seal_ext_into(ext, hdr);
    return true;
}

bool PcsrGraph::remove_edge(uint32_t src_cid, uint32_t dst_cid, uint16_t rel_id) {
    if (!base_ || read_only_) return false;
    auto* hdr = mut_header();
    if (src_cid >= hdr->node_count || dst_cid >= hdr->node_count) return false;

    uint32_t* offs = mut_offsets();
    CyberPcsrEdge* eds = mut_edges();
    PcsrMetaView meta = meta_view(base_, mapped_bytes_, hdr);
    PcsrExtView ext = ext_view(base_, mapped_bytes_, hdr);

    for (uint32_t s = offs[src_cid]; s < offs[src_cid + 1u]; ++s) {
        if (eds[s].dst_cid == dst_cid && eds[s].rel_id == rel_id) {
            eds[s].dst_cid = kPcsrGapSentinel;
            eds[s].rel_id = 0;
            eds[s].family_id = 0;
            eds[s].confidence_q8 = 0;
            bool reverse_ok = true;
            if (ext.valid()) {
                if (ext.edge_attrs) ext.edge_attrs[s] = CyberPcsrEdgeAttr{};
                reverse_ok = reverse_remove_into(ext, dst_cid, src_cid, rel_id);
            }
            if (hdr->edge_live_count > 0) hdr->edge_live_count--;
            bump_generation(hdr, meta, src_cid);
            compact_span(meta, ext, offs, eds, src_cid);
            if (ext.valid() && !reverse_ok) rebuild_reverse();
            return true;
        }
    }
    return false;
}

uint32_t PcsrGraph::reverse_neighbors(uint32_t cid, uint32_t* out_cids,
                                     uint32_t out_cap) const noexcept {
    if (!base_ || cid >= node_count()) return 0;
    PcsrExtView ext = ext_view(base_, mapped_bytes_, header());
    if (!ext.valid()) return 0;
    uint32_t count = 0;
    for (uint32_t s = ext.rev_offsets[cid]; s < ext.rev_offsets[cid + 1u]; ++s) {
        if (ext.rev_edges[s].src_cid == kPcsrGapSentinel) continue;
        if (out_cids && count < out_cap) out_cids[count] = ext.rev_edges[s].src_cid;
        ++count;
    }
    return count;
}

bool PcsrGraph::has_reverse() const noexcept {
    if (!base_) return false;
    return ext_view(base_, mapped_bytes_, header()).valid();
}

const char* PcsrGraph::reverse_status() const noexcept {
    if (!base_) return "NODATA:not-open";
    return has_reverse() ? "OK" : "NODATA:legacy-layout";
}

uint32_t PcsrGraph::reverse_edge_count() const noexcept {
    if (!base_) return 0;
    PcsrExtView ext = ext_view(base_, mapped_bytes_, header());
    if (!ext.valid()) return 0;
    uint32_t live = 0;
    for (uint32_t u = 0; u < ext.hdr->node_count; ++u) {
        for (uint32_t s = ext.rev_offsets[u]; s < ext.rev_offsets[u + 1u]; ++s) {
            if (ext.rev_edges[s].src_cid != kPcsrGapSentinel) ++live;
        }
    }
    return live;
}

bool PcsrGraph::set_edge_attr(uint32_t src_cid, uint32_t dst_cid, uint16_t rel_id,
                             const CyberPcsrEdgeAttr& attr) {
    if (!base_ || read_only_) return false;
    PcsrExtView ext = ext_view(base_, mapped_bytes_, mut_header());
    if (!ext.valid()) return false;
    const uint32_t* offs = offsets();
    const CyberPcsrEdge* eds = edges();
    if (src_cid >= node_count()) return false;
    for (uint32_t s = offs[src_cid]; s < offs[src_cid + 1u]; ++s) {
        if (eds[s].dst_cid == dst_cid && eds[s].rel_id == rel_id) {
            ext.edge_attrs[s] = attr;
            return true;
        }
    }
    return false;
}

CyberPcsrEdgeAttr PcsrGraph::edge_attr(uint32_t src_cid, uint32_t dst_cid,
                                      uint16_t rel_id, bool* found) const noexcept {
    if (found) *found = false;
    if (!base_ || src_cid >= node_count()) return CyberPcsrEdgeAttr{};
    PcsrExtView ext = ext_view(base_, mapped_bytes_, header());
    if (!ext.valid()) return CyberPcsrEdgeAttr{};
    const uint32_t* offs = offsets();
    const CyberPcsrEdge* eds = edges();
    for (uint32_t s = offs[src_cid]; s < offs[src_cid + 1u]; ++s) {
        if (eds[s].dst_cid == dst_cid && eds[s].rel_id == rel_id) {
            if (found) *found = true;
            return ext.edge_attrs[s];
        }
    }
    return CyberPcsrEdgeAttr{};
}

const CyberPcsrEdgeAttr* PcsrGraph::edge_attrs() const noexcept {
    if (!base_) return nullptr;
    PcsrExtView ext = ext_view(base_, mapped_bytes_, header());
    return ext.valid() ? ext.edge_attrs : nullptr;
}

bool PcsrGraph::set_node_attr(uint32_t cid, const CyberPcsrNodeAttr& attr) {
    if (!base_ || read_only_ || cid >= node_count()) return false;
    PcsrExtView ext = ext_view(base_, mapped_bytes_, mut_header());
    if (!ext.valid()) return false;
    ext.node_attrs[cid] = attr;
    return true;
}

CyberPcsrNodeAttr PcsrGraph::node_attr(uint32_t cid, bool* found) const noexcept {
    if (found) *found = false;
    if (!base_ || cid >= node_count()) return CyberPcsrNodeAttr{};
    PcsrExtView ext = ext_view(base_, mapped_bytes_, header());
    if (!ext.valid()) return CyberPcsrNodeAttr{};
    if (found) *found = true;
    return ext.node_attrs[cid];
}

const CyberPcsrNodeAttr* PcsrGraph::node_attrs() const noexcept {
    if (!base_) return nullptr;
    PcsrExtView ext = ext_view(base_, mapped_bytes_, header());
    return ext.valid() ? ext.node_attrs : nullptr;
}

uint64_t PcsrGraph::generation() const noexcept {
    if (!base_) return 0;
    PcsrExtView ext = ext_view(base_, mapped_bytes_, header());
    return ext.valid() ? ext.hdr->generation : 0;
}

bool PcsrGraph::seal_generation() {
    return seal_ext();
}

uint32_t PcsrGraph::bfs_k_hops(uint32_t root_cid,
                               uint32_t max_hops,
                               cyber::core::BumpArena& arena,
                               uint32_t* out_cids,
                               uint32_t out_cap) const noexcept {
    if (!base_ || !out_cids || out_cap == 0) return 0;
    const uint32_t N = header()->node_count;
    if (root_cid >= N || is_tombstoned(root_cid)) return 0;

    const size_t bitset_words = (static_cast<size_t>(N) + 63u) / 64u;
    auto* visited = static_cast<uint64_t*>(arena.alloc(bitset_words * sizeof(uint64_t), 64));
    auto* cur_q   = static_cast<uint32_t*>(arena.alloc(static_cast<size_t>(N) * sizeof(uint32_t), 64));
    auto* next_q  = static_cast<uint32_t*>(arena.alloc(static_cast<size_t>(N) * sizeof(uint32_t), 64));
    if (!visited || !cur_q || !next_q) return 0;

    std::memset(visited, 0, bitset_words * sizeof(uint64_t));

    auto mark_visited = [visited](uint32_t cid) noexcept -> bool {
        uint64_t& word = visited[cid >> 6u];
        uint64_t mask  = 1ULL << (cid & 63u);
        if (word & mask) return false;
        word |= mask;
        return true;
    };

    const uint32_t* offs = offsets();
    const CyberPcsrEdge* eds = edges();

    mark_visited(root_cid);
    uint32_t out_count = 0;
    out_cids[out_count++] = root_cid;

    uint32_t cur_len = 0;
    cur_q[cur_len++] = root_cid;

    for (uint32_t hop = 0; hop < max_hops && cur_len > 0 && out_count < out_cap; ++hop) {
        uint32_t next_len = 0;
        for (uint32_t i = 0; i < cur_len; ++i) {
            uint32_t u = cur_q[i];
            uint32_t s_beg = offs[u];
            uint32_t s_end = offs[u + 1u];
            for (uint32_t s = s_beg; s < s_end; ++s) {
                uint32_t v = eds[s].dst_cid;
                if (v == kPcsrGapSentinel || v >= N) continue;
                if (is_tombstoned(v)) continue;
                if (mark_visited(v)) {
                    if (out_count < out_cap) {
                        out_cids[out_count++] = v;
                    }
                    next_q[next_len++] = v;
                }
            }
        }
        std::swap(cur_q, next_q);
        cur_len = next_len;
    }

    return out_count;
}

} // namespace cyber::storage
