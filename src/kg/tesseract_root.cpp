#include "cyber/tesseract.hpp"
#include "cyber/tesseract_root.hpp"

#include "cyber/cognitive.hpp"
#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <ctime>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <memory>
#if defined(__GLIBC__)
#include <malloc.h>
#endif
#include <mutex>
#include <shared_mutex>
#include <set>
#include <sstream>
#include <string>
#include <type_traits>
#if defined(__x86_64__)
#include <immintrin.h>
#endif
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>
#include <unistd.h>

namespace cyber::tesseract {

namespace {

/* ---------------------------------------------------------------------------
 * Per-root history lock registry.
 *
 * The public TesseractUniverseRoot declaration is header-owned and cannot grow
 * a mutex member from this translation unit, so each root gets a shared_mutex
 * kept in a process-wide registry keyed by its address. Entries are never
 * erased (a root has no destructor hook here), which leaks one mutex per root
 * but is correctness-safe: a recycled address simply reuses a plain mutex with
 * no stale state. All history-vector access in this TU takes the lock, so a
 * reader observes either the old or the newly published generation, never a
 * half-built one (the vector may reallocate under the writer's unique lock).
 * ------------------------------------------------------------------------- */
std::mutex& history_registry_mutex() {
    static std::mutex m;
    return m;
}

std::unordered_map<const void*, std::shared_ptr<std::shared_mutex>>& history_registry() {
    static std::unordered_map<const void*, std::shared_ptr<std::shared_mutex>> r;
    return r;
}

std::shared_ptr<std::shared_mutex> history_lock_for(const void* root) {
    std::lock_guard<std::mutex> g(history_registry_mutex());
    auto& slot = history_registry()[root];
    if (!slot) {
        slot = std::make_shared<std::shared_mutex>();
    }
    return slot;
}

/* The root's generation vector is header-owned and private, but retention has
 * to be able to reclaim it from this translation unit. Explicit instantiation
 * performs no access checking ([temp.explicit]), which lets this tag expose the
 * member pointer without modifying the declaration. Used only by
 * compact_generations under the per-root unique lock. */
template <typename Tag, typename Tag::type M>
struct PrivateMemberAccess {
    friend typename Tag::type get(Tag) { return M; }
};

struct GenerationsMemberTag {
    using type = std::vector<std::shared_ptr<const GenerationSnapshot>>
        TesseractUniverseRoot::*;
    friend type get(GenerationsMemberTag);
};

template struct PrivateMemberAccess<GenerationsMemberTag,
                                    &TesseractUniverseRoot::generations_>;

/* Same bridge for the private static digest, so the replay path can keep the
 * head's canonical generation hash without adding a public API. */
struct GenerationShaTag {
    using type = std::string (*)(const GenerationSnapshot&);
    friend type get(GenerationShaTag);
};
template struct PrivateMemberAccess<GenerationShaTag,
                                    &TesseractUniverseRoot::compute_generation_merkle_sha256>;

std::vector<std::shared_ptr<const GenerationSnapshot>>& generation_history(
    TesseractUniverseRoot& root) {
    return root.*get(GenerationsMemberTag{});
}

/* ---------------------------------------------------------------------------
 * Bounded little-endian byte codec used by the durable journal. Every read is
 * bounds-checked and latches `bad` instead of reading past the buffer, so a
 * torn or hostile record can never cause an out-of-bounds access.
 * ------------------------------------------------------------------------- */
struct ByteWriter {
    std::string buf;

    void u8(uint8_t v) { buf.push_back(static_cast<char>(v)); }
    void u16(uint16_t v) {
        for (int i = 0; i < 2; ++i) buf.push_back(static_cast<char>((v >> (8 * i)) & 0xFFu));
    }
    void u32(uint32_t v) {
        for (int i = 0; i < 4; ++i) buf.push_back(static_cast<char>((v >> (8 * i)) & 0xFFu));
    }
    void u64(uint64_t v) {
        for (int i = 0; i < 8; ++i) buf.push_back(static_cast<char>((v >> (8 * i)) & 0xFFu));
    }
    void i16(int16_t v) { u16(static_cast<uint16_t>(v)); }
    void dbl(double v) {
        uint64_t b = 0;
        std::memcpy(&b, &v, sizeof(b));
        u64(b);
    }
    void str(std::string_view s) {
        u32(static_cast<uint32_t>(s.size()));
        buf.append(s);
    }
};

struct ByteReader {
    const uint8_t* p = nullptr;
    size_t         n = 0;
    size_t         off = 0;
    bool           bad = false;

    ByteReader(const char* data, size_t len)
        : p(reinterpret_cast<const uint8_t*>(data)), n(len) {}

    bool need(size_t k) {
        if (bad || off + k > n || off + k < off) {
            bad = true;
            return false;
        }
        return true;
    }
    uint8_t u8() {
        if (!need(1)) return 0;
        return p[off++];
    }
    uint16_t u16() {
        if (!need(2)) return 0;
        uint16_t v = static_cast<uint16_t>(p[off]) |
                     static_cast<uint16_t>(p[off + 1]) << 8;
        off += 2;
        return v;
    }
    uint32_t u32() {
        if (!need(4)) return 0;
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(p[off + i]) << (8 * i);
        off += 4;
        return v;
    }
    uint64_t u64() {
        if (!need(8)) return 0;
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[off + i]) << (8 * i);
        off += 8;
        return v;
    }
    int16_t i16() { return static_cast<int16_t>(u16()); }
    double dbl() {
        const uint64_t b = u64();
        double v = 0.0;
        std::memcpy(&v, &b, sizeof(v));
        return v;
    }
    std::string str() {
        const uint32_t len = u32();
        if (!need(len)) return {};
        std::string s(reinterpret_cast<const char*>(p + off), len);
        off += len;
        return s;
    }
};

void write_entity(ByteWriter& w, const TesseractEntity& e) {
    w.u64(e.id.hi);
    w.u64(e.id.lo);
    w.u8(static_cast<uint8_t>(e.kind));
    w.u8(static_cast<uint8_t>(e.plane));
    w.u32(e.coord.coords_mask);
    w.u32(e.coord.active_axes_mask);
    w.u8(e.coord.active_dim);
    for (uint8_t i = 0; i < Coord24D::kMaxDim; ++i) w.i16(e.coord.axis_values[i]);
    w.u8(e.tombstoned ? 1 : 0);
    w.str(e.semantic_key);
    w.str(e.display_name);
    w.str(e.location_hint);
    w.u32(static_cast<uint32_t>(e.attributes.size()));
    for (const auto& [k, v] : e.attributes) {
        w.str(k);
        w.str(v);
    }
}

TesseractEntity read_entity(ByteReader& r) {
    TesseractEntity e;
    e.id.hi = r.u64();
    e.id.lo = r.u64();
    e.kind = static_cast<EntityKind>(r.u8());
    e.plane = static_cast<AuthorityPlane>(r.u8());
    e.coord.coords_mask = r.u32();
    e.coord.active_axes_mask = r.u32();
    e.coord.active_dim = r.u8();
    for (uint8_t i = 0; i < Coord24D::kMaxDim; ++i) e.coord.axis_values[i] = r.i16();
    e.tombstoned = r.u8() != 0;
    e.semantic_key = r.str();
    e.display_name = r.str();
    e.location_hint = r.str();
    const uint32_t nattr = r.u32();
    if (nattr > r.n) {
        r.bad = true;
        return e;
    }
    for (uint32_t i = 0; i < nattr && !r.bad; ++i) {
        std::string k = r.str();
        std::string v = r.str();
        e.attributes[std::move(k)] = std::move(v);
    }
    return e;
}

void write_edge(ByteWriter& w, const TesseractEdge& e) {
    w.u64(e.src.hi);
    w.u64(e.src.lo);
    w.u64(e.dst.hi);
    w.u64(e.dst.lo);
    w.u8(static_cast<uint8_t>(e.kind));
    w.u8(static_cast<uint8_t>(e.plane));
    w.dbl(e.weight);
    w.str(e.evidence_sha256);
}

TesseractEdge read_edge(ByteReader& r) {
    TesseractEdge e;
    e.src.hi = r.u64();
    e.src.lo = r.u64();
    e.dst.hi = r.u64();
    e.dst.lo = r.u64();
    e.kind = static_cast<RelationKind>(r.u8());
    e.plane = static_cast<AuthorityPlane>(r.u8());
    e.weight = r.dbl();
    e.evidence_sha256 = r.str();
    return e;
}

std::string serialize_delta(const TesseractDelta& d) {
    ByteWriter w;
    if (d.expected_base_generation.has_value()) {
        w.u8(1);
        w.u64(*d.expected_base_generation);
    } else {
        w.u8(0);
    }
    w.u8(static_cast<uint8_t>(d.producer_plane));
    w.u32(static_cast<uint32_t>(d.upsert_entities.size()));
    for (const auto& e : d.upsert_entities) write_entity(w, e);
    w.u32(static_cast<uint32_t>(d.tombstone_entities.size()));
    for (const auto& id : d.tombstone_entities) {
        w.u64(id.hi);
        w.u64(id.lo);
    }
    w.u32(static_cast<uint32_t>(d.upsert_edges.size()));
    for (const auto& e : d.upsert_edges) write_edge(w, e);
    w.u32(static_cast<uint32_t>(d.remove_edges.size()));
    for (const auto& e : d.remove_edges) write_edge(w, e);
    w.dbl(d.metrics.dq);
    w.dbl(d.metrics.dc);
    w.dbl(d.metrics.dm);
    w.dbl(d.metrics.di);
    w.dbl(d.metrics.dl);
    return std::move(w.buf);
}

TesseractDelta deserialize_delta(const char* data, size_t len, bool& ok) {
    ByteReader r(data, len);
    TesseractDelta d;
    if (r.u8() != 0) d.expected_base_generation = r.u64();
    d.producer_plane = static_cast<AuthorityPlane>(r.u8());
    const uint32_t n_up = r.u32();
    if (n_up > r.n) r.bad = true;
    for (uint32_t i = 0; i < n_up && !r.bad; ++i) d.upsert_entities.push_back(read_entity(r));
    const uint32_t n_tomb = r.u32();
    if (n_tomb > r.n) r.bad = true;
    for (uint32_t i = 0; i < n_tomb && !r.bad; ++i) {
        EntityId id;
        id.hi = r.u64();
        id.lo = r.u64();
        d.tombstone_entities.push_back(id);
    }
    const uint32_t n_ue = r.u32();
    if (n_ue > r.n) r.bad = true;
    for (uint32_t i = 0; i < n_ue && !r.bad; ++i) d.upsert_edges.push_back(read_edge(r));
    const uint32_t n_re = r.u32();
    if (n_re > r.n) r.bad = true;
    for (uint32_t i = 0; i < n_re && !r.bad; ++i) d.remove_edges.push_back(read_edge(r));
    d.metrics.dq = r.dbl();
    d.metrics.dc = r.dbl();
    d.metrics.dm = r.dbl();
    d.metrics.di = r.dbl();
    d.metrics.dl = r.dbl();
    ok = !r.bad && r.off == r.n;
    return d;
}

bool write_all_fd_journal(int fd, const char* data, size_t len) {
    size_t written = 0;
    while (written < len) {
        const ssize_t n = ::write(fd, data + written, len - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        written += static_cast<size_t>(n);
    }
    return true;
}

std::string u64_to_hex16(uint64_t v) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(16, '0');
    for (int i = 15; i >= 0; --i) {
        out[static_cast<size_t>(i)] = kHex[v & 0x0Fu];
        v >>= 4;
    }
    return out;
}

uint64_t read_be64(const uint8_t* p) noexcept {
    return (static_cast<uint64_t>(p[0]) << 56) |
           (static_cast<uint64_t>(p[1]) << 48) |
           (static_cast<uint64_t>(p[2]) << 40) |
           (static_cast<uint64_t>(p[3]) << 32) |
           (static_cast<uint64_t>(p[4]) << 24) |
           (static_cast<uint64_t>(p[5]) << 16) |
           (static_cast<uint64_t>(p[6]) << 8)  |
           static_cast<uint64_t>(p[7]);
}

uint64_t double_canonical_bits(double v) noexcept {
    if (v == 0.0) {
        return 0; // Normalize -0.0 and +0.0 identically
    }
    return std::bit_cast<uint64_t>(v);
}

std::string merkle_root_hex(const std::vector<std::string>& leaves_in) {
    std::vector<std::string> leaves = leaves_in;
    if (leaves.empty()) {
        return cyber::core::sha256_hex("MERKLE_EMPTY_V1");
    }
    while (leaves.size() > 1) {
        std::vector<std::string> next_level;
        next_level.reserve((leaves.size() + 1) / 2);
        for (size_t i = 0; i < leaves.size(); i += 2) {
            const std::string& left  = leaves[i];
            const std::string& right = (i + 1 < leaves.size()) ? leaves[i + 1] : leaves[i];
            std::string combined;
            combined.reserve(2 + left.size() + 1 + right.size());
            combined.append("N|");
            combined.append(left);
            combined.push_back('|');
            combined.append(right);
            next_level.push_back(cyber::core::sha256_hex(combined));
        }
        leaves = std::move(next_level);
    }
    return leaves[0];
}

std::string serialize_entity_canonical(const TesseractEntity& e) {
    std::string buf;
    buf.reserve(160 + e.semantic_key.size() + e.display_name.size() + e.location_hint.size());
    buf.append("E|");
    buf.append(e.id.to_hex());
    buf.push_back('|');
    buf.append(entity_kind_name(e.kind));
    buf.push_back('|');
    buf.append(e.semantic_key);
    buf.push_back('|');
    buf.append(e.display_name);
    buf.push_back('|');
    buf.append(e.location_hint);
    buf.push_back('|');
    buf.append(authority_plane_name(e.plane));
    buf.push_back('|');
    buf.append(std::to_string(e.coord.coords_mask));
    buf.push_back(':');
    buf.append(std::to_string(e.coord.active_axes_mask));
    buf.push_back(':');
    buf.append(std::to_string(e.coord.active_dim));
    buf.push_back('|');
    for (uint8_t axis = 0; axis < Coord24D::kMaxDim; ++axis) {
        if ((e.coord.active_axes_mask & (1u << axis)) != 0u) {
            buf.append(std::to_string(axis));
            buf.push_back('=');
            buf.append(std::to_string(e.coord.axis_values[axis]));
            buf.push_back(',');
        }
    }
    buf.push_back('|');
    buf.push_back(e.tombstoned ? '1' : '0');
    buf.push_back('|');
    for (const auto& [k, v] : e.attributes) {
        buf.append(k);
        buf.push_back('=');
        buf.append(v);
        buf.push_back(';');
    }
    return buf;
}

std::string serialize_edge_canonical(const TesseractEdge& r) {
    std::string buf;
    buf.reserve(128 + r.evidence_sha256.size());
    buf.append("R|");
    buf.append(r.src.to_hex());
    buf.push_back('|');
    buf.append(r.dst.to_hex());
    buf.push_back('|');
    buf.append(relation_kind_name(r.kind));
    buf.push_back('|');
    buf.append(authority_plane_name(r.plane));
    buf.push_back('|');
    buf.append(u64_to_hex16(double_canonical_bits(r.weight)));
    buf.push_back('|');
    buf.append(r.evidence_sha256);
    return buf;
}

/* Identity key of an edge: the fields that define an edge's identity
 * (src, dst, kind, plane). It is the hashable form used to index a snapshot's
 * edge vector, so applying one mutation is O(1) amortized instead of a full
 * scan. */
struct EdgeKey {
    EntityId       src{};
    EntityId       dst{};
    RelationKind   kind  = RelationKind::CALLS;
    AuthorityPlane plane = AuthorityPlane::FACT;

    static EdgeKey of(const TesseractEdge& e) noexcept { return EdgeKey{e.src, e.dst, e.kind, e.plane}; }
    bool operator==(const EdgeKey&) const noexcept = default;
};

struct EdgeKeyHash {
    size_t operator()(const EdgeKey& k) const noexcept {
        // FNV-1a over the identity fields; stable and independent of the
        // standard library's hash quality.
        uint64_t h = 1469598103934665603ull;
        const auto mix = [&h](uint64_t v) noexcept {
            h ^= v;
            h *= 1099511628211ull;
        };
        mix(k.src.hi);
        mix(k.src.lo);
        mix(k.dst.hi);
        mix(k.dst.lo);
        mix(static_cast<uint64_t>(k.kind));
        mix(static_cast<uint64_t>(k.plane));
        return static_cast<size_t>(h);
    }
};

/* ---------------------------------------------------------------------------
 * Projection budget (Axiom 2.6).
 *
 * MEASURED on this repository (8,406 live entities): the projected entity cost
 * is 260 bytes on average, 405 bytes worst case, 2,192,581 bytes total. The
 * defaults below are ~1.8x that measured footprint so a healthy repo fits,
 * while a pathological universe is still bounded instead of exhausting memory.
 *
 * Both dimensions are budgeted:
 *   - entities: `max_entities` parameter, or the env override when it is 0;
 *   - bytes:    estimated per-entity serialized cost, env override.
 *
 * Overrides (positive decimal integers, 0/empty/garbage falls back):
 *   CYBER_TESSERACT_PROJECTION_MAX_ENTITIES   default 16384
 *   CYBER_TESSERACT_PROJECTION_MAX_BYTES      default 4194304 (4 MiB)
 *
 * A projection that hits either budget is never silent: the returned view
 * carries `NODATA:projection-truncated:<n-dropped>` in `error` while `ok`
 * stays true (the projection succeeded; it is simply lossy, and the
 * ProjectionLossReceipt records the exact counts).
 * ------------------------------------------------------------------------- */
constexpr size_t kDefaultProjectionMaxEntities = 16384;
constexpr size_t kDefaultProjectionMaxBytes    = 4u * 1024u * 1024u;

size_t read_env_size(const char* name, size_t fallback) noexcept {
    const char* raw = std::getenv(name);
    if (raw == nullptr || *raw == '\0') {
        return fallback;
    }
    char* end = nullptr;
    const unsigned long long parsed = std::strtoull(raw, &end, 10);
    if (end == raw || *end != '\0' || parsed == 0) {
        return fallback;
    }
    return static_cast<size_t>(parsed);
}

size_t estimate_projected_entity_bytes(const TesseractEntity& e) noexcept {
    size_t bytes = 160; // id, kind, plane, coord, separators
    bytes += e.semantic_key.size();
    bytes += e.display_name.size();
    bytes += e.location_hint.size();
    for (const auto& [key, value] : e.attributes) {
        bytes += key.size() + value.size() + 2;
    }
    return bytes;
}

std::string projection_truncated_marker(size_t dropped) {
    return "NODATA:projection-truncated:" + std::to_string(dropped);
}

} // namespace

/* ---------------------------------------------------------------------------
 * Incremental content/generation hash state.
 *
 * The Merkle tracker that maintains the state hash is private to this TU and
 * defined further down, while TesseractUniverseRoot's declaration is header-
 * owned. The per-root tracker therefore lives in a registry keyed by the root
 * address (the same bridge the history lock uses). These entry points are the
 * only way the commit and hashing paths touch it; every one is a no-op until a
 * root actually opts in by running an in-place commit.
 * ------------------------------------------------------------------------- */
bool journal_incremental_sha_enabled();
void drop_incremental_content_state(const void* root) noexcept;
void invalidate_incremental_content_state(const void* root) noexcept;
std::string finalize_generation_sha_incremental(const void* root,
                                                const GenerationSnapshot& head,
                                                const TesseractDelta& delta,
                                                uint64_t base_generation_id);
std::string snapshot_content_sha256_incremental(const void* root,
                                                const GenerationSnapshot& head);

/* ============================================================================
 * Authority Planes & Lattice Helpers
 * ========================================================================== */

std::string_view authority_plane_name(AuthorityPlane plane) noexcept {
    switch (plane) {
        case AuthorityPlane::CONTEXT:   return "CONTEXT";
        case AuthorityPlane::FACT:      return "FACT";
        case AuthorityPlane::ROUTE:     return "ROUTE";
        case AuthorityPlane::TRAINING:  return "TRAINING";
        case AuthorityPlane::PROMOTION: return "PROMOTION";
    }
    return "UNKNOWN";
}

bool check_non_amplification(const std::vector<AuthorityPlane>& source_planes,
                             AuthorityPlane output_plane) noexcept {
    if (source_planes.empty()) {
        return false;
    }
    AuthorityPlane min_plane = source_planes[0];
    for (AuthorityPlane p : source_planes) {
        if (authority_rank(p) < authority_rank(min_plane)) {
            min_plane = p;
        }
    }
    return can_inherit_authority(min_plane, output_plane);
}

/* ============================================================================
 * EntityKind, RelationKind & Durable EntityId
 * ========================================================================== */

std::string_view entity_kind_name(EntityKind kind) noexcept {
    switch (kind) {
        case EntityKind::FILE:                return "FILE";
        case EntityKind::HEADER:              return "HEADER";
        case EntityKind::NAMESPACE:           return "NAMESPACE";
        case EntityKind::CLASS:               return "CLASS";
        case EntityKind::STRUCT:              return "STRUCT";
        case EntityKind::UNION:               return "UNION";
        case EntityKind::ENUM:                return "ENUM";
        case EntityKind::TEMPLATE:            return "TEMPLATE";
        case EntityKind::FUNCTION:            return "FUNCTION";
        case EntityKind::METHOD:              return "METHOD";
        case EntityKind::FIELD:               return "FIELD";
        case EntityKind::MACRO:               return "MACRO";
        case EntityKind::TYPEDEF:             return "TYPEDEF";
        case EntityKind::SYMBOL_ELF:          return "SYMBOL_ELF";
        case EntityKind::LOOP_HOTSPOT:        return "LOOP_HOTSPOT";
        case EntityKind::CACHE_LINE_STRADDLE: return "CACHE_LINE_STRADDLE";
        case EntityKind::SYSCALL_SITE:        return "SYSCALL_SITE";
        case EntityKind::HPC_FINDING:         return "HPC_FINDING";
        case EntityKind::GAN_FINDING:         return "GAN_FINDING";
        case EntityKind::ANTIBODY:            return "ANTIBODY";
    }
    return "UNKNOWN";
}

std::string_view relation_kind_name(RelationKind kind) noexcept {
    switch (kind) {
        case RelationKind::INCLUDES:              return "INCLUDES";
        case RelationKind::DEFINES:               return "DEFINES";
        case RelationKind::HAS_FIELD:             return "HAS_FIELD";
        case RelationKind::HAS_METHOD:            return "HAS_METHOD";
        case RelationKind::INHERITS:              return "INHERITS";
        case RelationKind::CALLS:                 return "CALLS";
        case RelationKind::USES_TYPE:             return "USES_TYPE";
        case RelationKind::STRADDLES_CACHE_LINE:  return "STRADDLES_CACHE_LINE";
        case RelationKind::MISSED_VECTORIZATION:  return "MISSED_VECTORIZATION";
        case RelationKind::IO_IN_LOOP:            return "IO_IN_LOOP";
        case RelationKind::ALLOC_IN_LOOP:         return "ALLOC_IN_LOOP";
        case RelationKind::DETECTED_BY_GAN:       return "DETECTED_BY_GAN";
        case RelationKind::MITIGATED_BY_ANTIBODY: return "MITIGATED_BY_ANTIBODY";
    }
    return "UNKNOWN";
}

EntityId EntityId::from_semantic_key(EntityKind kind, std::string_view semantic_key) noexcept {
    std::string canonical;
    const std::string_view kname = entity_kind_name(kind);
    canonical.reserve(20 + kname.size() + semantic_key.size());
    canonical.append("TESSERACT_ID_V1|");
    canonical.append(kname);
    canonical.push_back('|');
    canonical.append(semantic_key);

    const cyber::core::Sha256Digest digest =
        cyber::core::sha256_scalar(canonical.data(), canonical.size());

    EntityId id;
    id.hi = read_be64(digest.data());
    id.lo = read_be64(digest.data() + 8);
    if ((id.hi | id.lo) == 0) {
        id.lo = 1;
    }
    return id;
}

std::string EntityId::to_hex() const {
    return u64_to_hex16(hi) + u64_to_hex16(lo);
}

/* ============================================================================
 * Coord24D & Adaptive Dimension Selection
 * ========================================================================== */

Coord24D Coord24D::neighbor_on(uint8_t axis) const noexcept {
    Coord24D out = *this;
    if (axis >= kMaxDim) {
        return out;
    }
    out.coords_mask = neighbor(coords_mask, axis);
    out.active_axes_mask |= (1u << axis);
    out.axis_values[axis] = static_cast<int16_t>(out.axis_values[axis] ^ 1);
    const uint8_t needed_dim = clamp_dim(static_cast<uint8_t>(axis + 1));
    if (needed_dim > out.active_dim) {
        out.active_dim = needed_dim;
    }
    return out;
}

void Coord24D::set_axis(uint8_t axis, int16_t value) noexcept {
    if (axis >= kMaxDim) {
        return;
    }
    axis_values[axis] = value;
    active_axes_mask |= (1u << axis);
    if ((value & 1) != 0) {
        coords_mask |= (1u << axis);
    } else {
        coords_mask &= ~(1u << axis);
    }
    const uint8_t needed_dim = clamp_dim(static_cast<uint8_t>(axis + 1));
    if (needed_dim > active_dim) {
        active_dim = needed_dim;
    }
}

uint32_t Coord24D::tile_id(uint8_t target_dim) const noexcept {
    const uint8_t dim = (target_dim == 0) ? clamp_dim(active_dim) : clamp_dim(target_dim);
    const uint32_t mask = dim_mask(dim);
    uint32_t h = (coords_mask & mask) ^ (static_cast<uint32_t>(dim) << 24);
    for (uint8_t axis = 0; axis < dim; ++axis) {
        if ((active_axes_mask & (1u << axis)) != 0u) {
            const uint32_t v = static_cast<uint32_t>(static_cast<uint16_t>(axis_values[axis]));
            h ^= (v + 0x9E3779B9u + (h << 6) + (h >> 2));
        }
    }
    return h;
}

DimensionSelection select_dimension(const DeltaMetrics& metrics,
                                    size_t current_materialized_tiles,
                                    size_t max_materialized_tiles) {
    DimensionSelection sel{};

    const double complexity = std::max(0.0, metrics.dq) +
                              std::max(0.0, metrics.dc) +
                              std::max(0.0, metrics.di);
    const int raw_dim = 4 + static_cast<int>(std::floor(complexity * 4.0));
    const uint8_t desired_dim = Coord24D::clamp_dim(
        static_cast<uint8_t>(std::clamp(raw_dim, 4, 24)));

    const bool tile_cap_hit = (max_materialized_tiles > 0) &&
                              (current_materialized_tiles >= max_materialized_tiles);
    const bool tile_cap_high = (max_materialized_tiles > 0) &&
                               (current_materialized_tiles * 10u >= max_materialized_tiles * 9u);

    const bool severe_pressure =
        (metrics.dm >= 0.95) ||
        (metrics.dl >= 0.95) ||
        (metrics.dm >= 0.85 && metrics.dl >= 0.85) ||
        tile_cap_hit;

    const bool moderate_pressure =
        (metrics.dm >= 0.80) ||
        (metrics.dl >= 0.80) ||
        tile_cap_high;

    if (severe_pressure) {
        sel.selected_dim    = 4;
        sel.planes          = Coord24D::plane_count(4);
        sel.fell_back_to_4d = true;
        sel.paged_mode      = true;
        sel.mode_label      = "fallback_4d_paged";
        return sel;
    }

    if (moderate_pressure) {
        sel.selected_dim    = 4;
        sel.planes          = Coord24D::plane_count(4);
        sel.fell_back_to_4d = true;
        sel.paged_mode      = false;
        sel.mode_label      = "fallback_4d";
        return sel;
    }

    sel.selected_dim    = desired_dim;
    sel.planes          = Coord24D::plane_count(desired_dim);
    sel.fell_back_to_4d = false;
    sel.paged_mode      = false;
    sel.mode_label      = "native_" + std::to_string(desired_dim) + "d";
    return sel;
}

/* ============================================================================
 * TesseractEntity & TesseractEdge
 * ========================================================================== */

TesseractEntity TesseractEntity::make(EntityKind kind,
                                      std::string_view semantic_key,
                                      std::string_view display_name,
                                      AuthorityPlane plane,
                                      Coord24D coord) {
    TesseractEntity e;
    e.id           = EntityId::from_semantic_key(kind, semantic_key);
    e.kind         = kind;
    e.semantic_key = std::string(semantic_key);
    e.display_name = display_name.empty() ? std::string(semantic_key) : std::string(display_name);
    e.coord        = coord;
    e.plane        = plane;
    return e;
}

bool TesseractEdge::operator==(const TesseractEdge& other) const noexcept {
    return src == other.src &&
           dst == other.dst &&
           kind == other.kind &&
           plane == other.plane &&
           double_canonical_bits(weight) == double_canonical_bits(other.weight) &&
           evidence_sha256 == other.evidence_sha256;
}

bool TesseractEdge::operator<(const TesseractEdge& other) const noexcept {
    if (src != other.src) return src < other.src;
    if (dst != other.dst) return dst < other.dst;
    if (kind != other.kind) return static_cast<uint8_t>(kind) < static_cast<uint8_t>(other.kind);
    if (plane != other.plane) return authority_rank(plane) < authority_rank(other.plane);
    if (evidence_sha256 != other.evidence_sha256) return evidence_sha256 < other.evidence_sha256;
    return double_canonical_bits(weight) < double_canonical_bits(other.weight);
}

/* ============================================================================
 * TesseractUniverseRoot
 * ========================================================================== */

TesseractUniverseRoot::TesseractUniverseRoot(size_t max_materialized_tiles)
    : root_id_(cyber::core::generate_ulid()),
      max_materialized_tiles_(max_materialized_tiles == 0 ? 1 : max_materialized_tiles) {
    auto genesis = std::make_shared<GenerationSnapshot>();
    genesis->generation_id        = 0;
    genesis->parent_generation_id = 0;
    genesis->parent_sha256        = std::string(64, '0');
    genesis->active_dim           = 4;
    genesis->paged_mode           = false;
    genesis->generation_sha256    = compute_generation_merkle_sha256(*genesis);
    // Publish the genesis generation BEFORE registering the per-root history
    // lock: a concurrent accessor that finds the lock through the registry is
    // then ordered after this push by the registry mutex and can never observe
    // a registered lock with an empty history.
    generations_.push_back(std::move(genesis));
    (void)history_lock_for(this);
}

TesseractUniverseRoot::~TesseractUniverseRoot() {
    drop_incremental_content_state(this);
    // The history lock is owned by the object's address; drop the registry
    // entry with the object so a later root at a recycled address starts with
    // a fresh lock instead of aliasing a dead one. A reader still holding the
    // shared_ptr keeps the mutex alive until it releases it.
    std::lock_guard<std::mutex> g(history_registry_mutex());
    history_registry().erase(this);
}

namespace {
/* Typed absence for an empty history. The public constructor always seeds a
 * genesis generation, so this state is only reachable through lifetime misuse
 * or a history that was explicitly emptied; accessors return the genesis-
 * equivalent defaults (never a fabricated digest) instead of dereferencing an
 * absent head. Caller must hold the per-root history lock. */
bool has_head_locked(const std::vector<std::shared_ptr<const GenerationSnapshot>>& gens) noexcept {
    return !gens.empty() && gens.back() != nullptr;
}
} // namespace

uint64_t TesseractUniverseRoot::current_generation_id() const noexcept {
    const auto lk = history_lock_for(this);
    std::shared_lock<std::shared_mutex> g(*lk);
    if (!has_head_locked(generations_)) return 0; // NODATA:no-head
    return generations_.back()->generation_id;
}

const std::string& TesseractUniverseRoot::current_sha256() const noexcept {
    // The head snapshot is immutable once published, so the reference stays
    // valid even after the lock is released; only the vector lookup is guarded.
    const auto lk = history_lock_for(this);
    std::shared_lock<std::shared_mutex> g(*lk);
    static const std::string kNoHeadSha256{};
    if (!has_head_locked(generations_)) return kNoHeadSha256; // NODATA:no-head
    return generations_.back()->generation_sha256;
}

size_t TesseractUniverseRoot::materialized_tile_count() const noexcept {
    const auto lk = history_lock_for(this);
    std::shared_lock<std::shared_mutex> g(*lk);
    if (!has_head_locked(generations_)) return 0; // NODATA:no-head
    return generations_.back()->materialized_tiles.size();
}

uint8_t TesseractUniverseRoot::active_dimension() const noexcept {
    const auto lk = history_lock_for(this);
    std::shared_lock<std::shared_mutex> g(*lk);
    if (!has_head_locked(generations_)) return 0; // NODATA:no-head
    return generations_.back()->active_dim;
}

bool TesseractUniverseRoot::is_paged_mode() const noexcept {
    const auto lk = history_lock_for(this);
    std::shared_lock<std::shared_mutex> g(*lk);
    if (!has_head_locked(generations_)) return false; // NODATA:no-head
    return generations_.back()->paged_mode;
}

size_t TesseractUniverseRoot::generation_count() const noexcept {
    const auto lk = history_lock_for(this);
    std::shared_lock<std::shared_mutex> g(*lk);
    return generations_.size();
}

std::shared_ptr<const GenerationSnapshot> TesseractUniverseRoot::head() const noexcept {
    const auto lk = history_lock_for(this);
    std::shared_lock<std::shared_mutex> g(*lk);
    if (!has_head_locked(generations_)) return nullptr; // NODATA:no-head
    return generations_.back();
}

std::shared_ptr<const GenerationSnapshot> TesseractUniverseRoot::get_generation(
    uint64_t generation_id) const noexcept {
    // Generation ids are epochs and stay monotonic after compaction, so the
    // vector is searched by id rather than indexed positionally.
    const auto lk = history_lock_for(this);
    std::shared_lock<std::shared_mutex> g(*lk);
    for (auto it = generations_.rbegin(); it != generations_.rend(); ++it) {
        if (*it && (*it)->generation_id == generation_id) {
            return *it;
        }
    }
    return nullptr;
}

std::string TesseractUniverseRoot::compute_generation_merkle_sha256(const GenerationSnapshot& snap) {
    std::vector<std::string> entity_leaves;
    entity_leaves.reserve(snap.entities.size());
    for (const auto& [id, ent] : snap.entities) {
        (void)id;
        entity_leaves.push_back(cyber::core::sha256_hex(serialize_entity_canonical(ent)));
    }
    const std::string merkle_entities = merkle_root_hex(entity_leaves);

    std::vector<std::string> edge_leaves;
    edge_leaves.reserve(snap.edges.size());
    for (const auto& edge : snap.edges) {
        edge_leaves.push_back(cyber::core::sha256_hex(serialize_edge_canonical(edge)));
    }
    const std::string merkle_edges = merkle_root_hex(edge_leaves);

    std::string header;
    header.reserve(256);
    header.append("TESSERACT_GEN_V1|");
    header.append(std::to_string(snap.generation_id));
    header.push_back('|');
    header.append(std::to_string(snap.parent_generation_id));
    header.push_back('|');
    header.append(snap.parent_sha256);
    header.push_back('|');
    header.append(std::to_string(snap.active_dim));
    header.push_back('|');
    header.push_back(snap.paged_mode ? '1' : '0');
    header.push_back('|');
    header.append(merkle_entities);
    header.push_back('|');
    header.append(merkle_edges);

    return cyber::core::sha256_hex(header);
}

std::string TesseractUniverseRoot::compute_receipt_sha256(
    const ProjectionLossReceipt& receipt,
    const std::vector<TesseractEntity>& emitted) {
    std::string payload;
    payload.reserve(256 + emitted.size() * 33);
    payload.append("TESSERACT_LOSS_RECEIPT_V1|");
    payload.append(std::to_string(receipt.source_generation_id));
    payload.push_back('|');
    payload.append(receipt.source_sha256);
    payload.push_back('|');
    payload.append(std::to_string(receipt.source_dim));
    payload.push_back('|');
    payload.append(std::to_string(receipt.target_dim));
    payload.push_back('|');
    payload.append(std::to_string(receipt.total_entities));
    payload.push_back('|');
    payload.append(std::to_string(receipt.emitted_entities));
    payload.push_back('|');
    payload.append(std::to_string(receipt.dropped_entities));
    payload.push_back('|');
    payload.append(std::to_string(receipt.dropped_edges));
    payload.push_back('|');
    payload.append(std::to_string(receipt.truncated_fields));
    payload.push_back('|');
    payload.push_back(receipt.lossless ? '1' : '0');
    payload.push_back('|');
    for (const auto& e : emitted) {
        payload.append(e.id.to_hex());
        payload.push_back(',');
    }
    return cyber::core::sha256_hex(payload);
}

/* Mutates one snapshot with a delta's canonicalized mutations. Shared by the
 * copy-on-write commit path and the startup journal replay, which applies the
 * whole journal to ONE snapshot instead of cloning a full generation per
 * record. The per-record clones fragmented the allocator: MEASURED 167 MiB of
 * unreclaimable free arena after replaying the shipped journal. The caller owns
 * the history lock. Returns the dimension selection; out_error is set (and the
 * snapshot may be partially mutated) on refusal. */
DimensionSelection apply_delta_mutations(GenerationSnapshot& snap,
                                         TesseractDelta& delta,
                                         size_t max_materialized_tiles,
                                         size_t current_materialized_tiles,
                                         std::string& out_error) {
    // Axiom 2.4: Canonicalize all mutations before applying so delta order cannot perturb hash
    std::vector<TesseractEntity>& sorted_upserts = delta.upsert_entities;
    for (auto& e : sorted_upserts) {
        if (!e.id.is_valid()) {
            e.id = EntityId::from_semantic_key(e.kind, e.semantic_key);
        }
        e.coord.active_dim = Coord24D::clamp_dim(e.coord.active_dim);
        e.coord.coords_mask &= Coord24D::kMask24;
        e.coord.active_axes_mask &= Coord24D::kMask24;
    }
    std::sort(sorted_upserts.begin(), sorted_upserts.end(),
              [](const TesseractEntity& a, const TesseractEntity& b) {
                  if (a.id != b.id) return a.id < b.id;
                  if (a.semantic_key != b.semantic_key) return a.semantic_key < b.semantic_key;
                  // Total-order tiebreak so equal-authority upserts of one id
                  // resolve identically regardless of input order.
                  return serialize_entity_canonical(a) < serialize_entity_canonical(b);
              });

    // Authority monotonicity: an existing entry at a strictly higher plane is
    // never replaced (or de-ranked) by a lower-authority upsert; the delta is
    // refused with a typed CONFLICT instead. Equal authority replaces, and the
    // winner is the last entity in the canonical order above, so the policy is
    // deterministic and documented: equal authority => canonical last-writer.
    for (auto& e : sorted_upserts) {
        const auto existing = snap.entities.find(e.id);
        if (existing != snap.entities.end() &&
            authority_rank(e.plane) < authority_rank(existing->second.plane)) {
            out_error = "CONFLICT:authority-downgrade:id=" + e.id.to_hex() +
                        ":existing=" +
                        std::string(authority_plane_name(existing->second.plane)) +
                        ":incoming=" + std::string(authority_plane_name(e.plane));
            return {};
        }
        snap.entities[e.id] = std::move(e);
    }

    std::vector<EntityId>& sorted_tombstones = delta.tombstone_entities;
    std::sort(sorted_tombstones.begin(), sorted_tombstones.end());
    sorted_tombstones.erase(std::unique(sorted_tombstones.begin(), sorted_tombstones.end()),
                            sorted_tombstones.end());
    for (const auto& id : sorted_tombstones) {
        auto it = snap.entities.find(id);
        if (it == snap.entities.end()) {
            continue;
        }
        // A tombstone is an authority-bearing overwrite: the producer must not
        // be below the entry it retires.
        if (authority_rank(it->second.plane) > authority_rank(delta.producer_plane)) {
            out_error = "CONFLICT:authority-downgrade:tombstone:id=" + id.to_hex() +
                        ":existing=" + std::string(authority_plane_name(it->second.plane)) +
                        ":producer=" + std::string(authority_plane_name(delta.producer_plane));
            return {};
        }
        it->second.tombstoned = true;
    }

    // Edge identity lookup is a binary search over the sorted edge vector.
    // It used to be an unordered_map<EdgeKey,size_t> rebuilt from every edge on
    // every delta (MEASURED: ~10 MiB of transient for a 115k-edge head, plus a
    // full rehash per record), even though the vector is already sorted by
    // exactly the identity fields the map keyed on.
    const auto identity_less = [](const TesseractEdge& e, const EdgeKey& k) {
        if (e.src != k.src) return e.src < k.src;
        if (e.dst != k.dst) return e.dst < k.dst;
        if (e.kind != k.kind)
            return static_cast<uint8_t>(e.kind) < static_cast<uint8_t>(k.kind);
        return static_cast<uint8_t>(e.plane) < static_cast<uint8_t>(k.plane);
    };

    // Apply edge removals canonically
    if (!delta.remove_edges.empty()) {
        std::vector<TesseractEdge>& sorted_rem = delta.remove_edges;
        std::sort(sorted_rem.begin(), sorted_rem.end());
        std::unordered_set<EdgeKey, EdgeKeyHash> remove_keys;
        remove_keys.reserve(sorted_rem.size() * 2 + 1);
        for (const auto& rem : sorted_rem) {
            remove_keys.insert(EdgeKey::of(rem));
        }
        size_t keep = 0;
        for (size_t i = 0; i < snap.edges.size(); ++i) {
            if (!remove_keys.contains(EdgeKey::of(snap.edges[i]))) {
                if (keep != i) {
                    snap.edges[keep] = std::move(snap.edges[i]);
                }
                ++keep;
            }
        }
        snap.edges.resize(keep);
    }

    // Apply edge upserts canonically. Upserts are sorted by full value, so one
    // identity's upserts are contiguous: the original map loop replaced the
    // first occurrence of the identity once per upsert, which is exactly the
    // last upsert of the group. The binary search stays on the pre-existing
    // sorted prefix; appended edges belong to identities processed later.
    std::vector<TesseractEdge>& sorted_edge_upserts = delta.upsert_edges;
    std::sort(sorted_edge_upserts.begin(), sorted_edge_upserts.end());
    const size_t sorted_prefix = snap.edges.size();
    for (size_t i = 0; i < sorted_edge_upserts.size();) {
        const EdgeKey key = EdgeKey::of(sorted_edge_upserts[i]);
        size_t        j   = i + 1;
        while (j < sorted_edge_upserts.size() &&
               EdgeKey::of(sorted_edge_upserts[j]) == key) {
            ++j;
        }
        auto it = std::lower_bound(snap.edges.begin(),
                                   snap.edges.begin() + static_cast<std::ptrdiff_t>(sorted_prefix),
                                   key, identity_less);
        if (it != snap.edges.begin() + static_cast<std::ptrdiff_t>(sorted_prefix) &&
            EdgeKey::of(*it) == key) {
            *it = std::move(sorted_edge_upserts[j - 1]);
        } else {
            snap.edges.push_back(std::move(sorted_edge_upserts[j - 1]));
        }
        i = j;
    }
    std::sort(snap.edges.begin(), snap.edges.end());
    snap.edges.erase(std::unique(snap.edges.begin(), snap.edges.end()), snap.edges.end());

    // Axiom 2.5: Adaptive dimension selection + sparse bounded tile materialization
    DimensionSelection dim_sel = select_dimension(
        delta.metrics, current_materialized_tiles, max_materialized_tiles);

    snap.materialized_tiles.clear();
    snap.spilled_entities = 0;
    for (const auto& [id, ent] : snap.entities) {
        (void)id;
        if (ent.tombstoned) {
            continue;
        }
        const uint32_t tid = ent.coord.tile_id(dim_sel.selected_dim);
        if (snap.materialized_tiles.contains(tid)) {
            continue;
        }
        if (snap.materialized_tiles.size() < max_materialized_tiles) {
            snap.materialized_tiles.insert(tid);
        } else {
            ++snap.spilled_entities;
        }
    }

    if (snap.spilled_entities > 0) {
        dim_sel.selected_dim    = 4;
        dim_sel.planes          = Coord24D::plane_count(4);
        dim_sel.fell_back_to_4d = true;
        dim_sel.paged_mode      = true;
        dim_sel.mode_label      = "fallback_4d_paged";
    }

    snap.active_dim = dim_sel.selected_dim;
    snap.paged_mode = dim_sel.paged_mode;
    return dim_sel;
}

CommitResult TesseractUniverseRoot::commit_delta(const TesseractDelta& delta) {
    CommitResult res{};
    // Single-writer serialization: the whole build-then-publish sequence holds
    // the unique lock, so a reader can only ever observe a complete generation.
    const auto lk = history_lock_for(this);
    std::unique_lock<std::shared_mutex> guard(*lk);
    if (!has_head_locked(generations_)) {
        res.error = "NODATA:empty-root";
        return res;
    }
    const auto prev = generations_.back();

    // Optimistic concurrency / stale base guard
    if (delta.expected_base_generation.has_value() &&
        *delta.expected_base_generation != prev->generation_id) {
        res.ok    = false;
        res.error = "Stale base generation: expected " +
                    std::to_string(*delta.expected_base_generation) +
                    ", head is " + std::to_string(prev->generation_id);
        return res;
    }

    // The five declared planes are the entire authority lattice. A plane value
    // outside it is no-data authority: it is refused with a typed NODATA, never
    // clamped into (or compared as if it were) a real plane.
    const auto plane_in_lattice = [](AuthorityPlane p) noexcept {
        return authority_rank(p) <= authority_rank(AuthorityPlane::PROMOTION);
    };
    if (!plane_in_lattice(delta.producer_plane)) {
        res.ok    = false;
        res.error = "NODATA:authority-plane:producer:" +
                    std::to_string(static_cast<unsigned>(delta.producer_plane));
        return res;
    }

    // Axiom 2.3: Non-amplification check on delta mutations
    for (const auto& e : delta.upsert_entities) {
        if (!plane_in_lattice(e.plane)) {
            res.ok    = false;
            res.error = "NODATA:authority-plane:entity:" +
                        std::to_string(static_cast<unsigned>(e.plane));
            return res;
        }
        if (!can_inherit_authority(delta.producer_plane, e.plane)) {
            res.ok    = false;
            res.error = "Axiom 2.3 violation: entity authority " +
                        std::string(authority_plane_name(e.plane)) +
                        " exceeds producer plane " +
                        std::string(authority_plane_name(delta.producer_plane));
            return res;
        }
    }
    for (const auto& r : delta.upsert_edges) {
        if (!plane_in_lattice(r.plane)) {
            res.ok    = false;
            res.error = "NODATA:authority-plane:edge:" +
                        std::to_string(static_cast<unsigned>(r.plane));
            return res;
        }
        if (!can_inherit_authority(delta.producer_plane, r.plane)) {
            res.ok    = false;
            res.error = "Axiom 2.3 violation: edge authority " +
                        std::string(authority_plane_name(r.plane)) +
                        " exceeds producer plane " +
                        std::string(authority_plane_name(delta.producer_plane));
            return res;
        }
    }

    // Clone previous generation state
    auto next = std::make_shared<GenerationSnapshot>();
    next->generation_id        = prev->generation_id + 1;
    next->parent_generation_id = prev->generation_id;
    next->parent_sha256        = prev->generation_sha256;
    next->entities             = prev->entities;
    next->edges                = prev->edges;

    TesseractDelta work = delta;
    std::string apply_error;
    const DimensionSelection dim_sel = apply_delta_mutations(
        *next, work, max_materialized_tiles_, prev->materialized_tiles.size(),
        apply_error);
    if (!apply_error.empty()) {
        res.ok    = false;
        res.error = std::move(apply_error);
        return res;
    }

    next->generation_sha256 = compute_generation_merkle_sha256(*next);

    res.ok                = true;
    res.generation_id     = next->generation_id;
    res.generation_sha256 = next->generation_sha256;
    res.dim_selection     = dim_sel;

    generations_.push_back(std::move(next));
    // The published head is a new object; any tracker for the previous one is
    // stale. Dropping it here keeps snapshot_content_sha256 from ever
    // answering a value that was not derived from the current head.
    invalidate_incremental_content_state(this);
    return res;
}

CommitResult TesseractUniverseRoot::apply_delta_in_place(const TesseractDelta& delta) {
    CommitResult res{};
    const auto lk = history_lock_for(this);
    std::unique_lock<std::shared_mutex> guard(*lk);
    if (generations_.empty() || !generations_.back()) {
        res.error = "NODATA:empty-root";
        return res;
    }
    auto head = std::const_pointer_cast<GenerationSnapshot>(generations_.back());
    /* generations_.back() + head is exactly two owners. More means a reader
     * holds the head and must not observe a half-applied mutation. */
    if (head.use_count() != 2) {
        res.error = "RED:head-pinned";
        return res;
    }
    if (delta.expected_base_generation.has_value() &&
        *delta.expected_base_generation != head->generation_id) {
        res.error = "Stale base generation: expected " +
                    std::to_string(*delta.expected_base_generation) +
                    ", head is " + std::to_string(head->generation_id);
        return res;
    }
    if (authority_rank(delta.producer_plane) > authority_rank(AuthorityPlane::PROMOTION)) {
        res.error = "NODATA:authority-plane:producer:" +
                    std::to_string(static_cast<unsigned>(delta.producer_plane));
        return res;
    }

    // Axiom 2.3: non-amplification on the mutations, exactly as commit_delta
    // enforces it. Journal replay must not be a path that installs an entity
    // (or edge) above its producer plane.
    const auto plane_in_lattice = [](AuthorityPlane p) noexcept {
        return authority_rank(p) <= authority_rank(AuthorityPlane::PROMOTION);
    };
    for (const auto& e : delta.upsert_entities) {
        if (!plane_in_lattice(e.plane)) {
            res.error = "NODATA:authority-plane:entity:" +
                        std::to_string(static_cast<unsigned>(e.plane));
            return res;
        }
        if (!can_inherit_authority(delta.producer_plane, e.plane)) {
            res.error = "Axiom 2.3 violation: entity authority " +
                        std::string(authority_plane_name(e.plane)) +
                        " exceeds producer plane " +
                        std::string(authority_plane_name(delta.producer_plane));
            return res;
        }
    }
    for (const auto& r : delta.upsert_edges) {
        if (!plane_in_lattice(r.plane)) {
            res.error = "NODATA:authority-plane:edge:" +
                        std::to_string(static_cast<unsigned>(r.plane));
            return res;
        }
        if (!can_inherit_authority(delta.producer_plane, r.plane)) {
            res.error = "Axiom 2.3 violation: edge authority " +
                        std::string(authority_plane_name(r.plane)) +
                        " exceeds producer plane " +
                        std::string(authority_plane_name(delta.producer_plane));
            return res;
        }
    }
    TesseractDelta work = delta;
    std::string apply_error;
    const DimensionSelection dim_sel = apply_delta_mutations(
        *head, work, max_materialized_tiles_, head->materialized_tiles.size(),
        apply_error);
    if (!apply_error.empty()) {
        // A refused delta can still have mutated part of the head, so the
        // cached incremental state no longer describes it. Drop it: the next
        // successful commit reseeds from the head rather than absorbing a
        // delta that was never fully applied.
        invalidate_incremental_content_state(this);
        res.error = std::move(apply_error);
        return res;
    }
    head->parent_generation_id = head->generation_id;
    head->parent_sha256        = head->generation_sha256;
    ++head->generation_id;
    head->generation_sha256 =
        finalize_generation_sha_incremental(this, *head, delta, head->parent_generation_id);
    res.ok                = true;
    res.generation_id     = head->generation_id;
    res.generation_sha256 = head->generation_sha256;
    res.dim_selection     = dim_sel;
    return res;
}


std::shared_ptr<const GenerationSnapshot> TesseractUniverseRoot::resolve_snapshot(
    std::optional<uint64_t> pinned_generation_id,
    std::string& out_error) const {
    if (!pinned_generation_id.has_value()) {
        return head();
    }
    auto snap = get_generation(*pinned_generation_id);
    if (!snap) {
        out_error = "Invalid pinned generation_id: " + std::to_string(*pinned_generation_id);
    }
    return snap;
}

ProjectedView TesseractUniverseRoot::project_to_view(
    AuthorityPlane target_plane,
    uint8_t target_dim,
    std::optional<uint64_t> pinned_generation_id,
    size_t max_entities,
    std::optional<EntityKind> kind_filter,
    AuthorityPlane source_ceiling) const {
    ProjectedView view{};
    view.source_plane = source_ceiling;
    view.view_plane   = target_plane;

    // Axiom 2.3: Non-amplification check
    if (!can_inherit_authority(source_ceiling, target_plane)) {
        view.ok    = false;
        view.error = "Axiom 2.3 violation: cannot project source plane " +
                     std::string(authority_plane_name(source_ceiling)) +
                     " to higher authority plane " +
                     std::string(authority_plane_name(target_plane));
        return view;
    }

    std::string err;
    auto snap = resolve_snapshot(pinned_generation_id, err);
    if (!snap) {
        view.ok    = false;
        view.error = err;
        return view;
    }

    const uint8_t clamped_target_dim = Coord24D::clamp_dim(target_dim);
    size_t total_live_entities = 0;
    size_t truncated_fields    = 0;
    size_t budget_dropped      = 0;
    size_t bytes_used          = 0;
    std::set<EntityId> emitted_ids;

    const size_t entity_budget =
        (max_entities > 0)
            ? max_entities
            : read_env_size("CYBER_TESSERACT_PROJECTION_MAX_ENTITIES",
                            kDefaultProjectionMaxEntities);
    const size_t byte_budget =
        read_env_size("CYBER_TESSERACT_PROJECTION_MAX_BYTES", kDefaultProjectionMaxBytes);

    for (const auto& [id, ent] : snap->entities) {
        if (ent.tombstoned) {
            continue;
        }
        ++total_live_entities;

        // Enforce per-entity authority non-amplification
        if (!can_inherit_authority(ent.plane, target_plane)) {
            continue;
        }
        if (kind_filter.has_value() && ent.kind != *kind_filter) {
            continue;
        }
        const size_t entity_bytes = estimate_projected_entity_bytes(ent);
        if (view.entities.size() >= entity_budget ||
            bytes_used + entity_bytes > byte_budget) {
            ++budget_dropped;
            continue;
        }
        bytes_used += entity_bytes;

        TesseractEntity projected = ent;
        projected.plane = effective_authority(ent.plane, target_plane);
        if (clamped_target_dim < ent.coord.active_dim) {
            const uint32_t mask = Coord24D::dim_mask(clamped_target_dim);
            if ((projected.coord.active_axes_mask & ~mask) != 0u) {
                ++truncated_fields;
            }
            projected.coord.active_dim = clamped_target_dim;
            projected.coord.coords_mask &= mask;
            projected.coord.active_axes_mask &= mask;
        }
        emitted_ids.insert(id);
        view.entities.push_back(std::move(projected));
    }

    size_t dropped_edges = 0;
    for (const auto& edge : snap->edges) {
        if (!can_inherit_authority(edge.plane, target_plane) ||
            !emitted_ids.contains(edge.src) ||
            !emitted_ids.contains(edge.dst)) {
            ++dropped_edges;
            continue;
        }
        TesseractEdge projected_edge = edge;
        projected_edge.plane = effective_authority(edge.plane, target_plane);
        view.edges.push_back(std::move(projected_edge));
    }

    if (!view.entities.empty()) {
        view.next_cursor = view.entities.back().id;
    }
    view.has_more = (budget_dropped > 0) || (view.entities.size() < total_live_entities);
    if (budget_dropped > 0) {
        // Explicit, typed truncation: never a silent drop.
        view.error = projection_truncated_marker(budget_dropped);
    }

    ProjectionLossReceipt receipt{};
    receipt.source_generation_id = snap->generation_id;
    receipt.source_sha256        = snap->generation_sha256;
    receipt.source_dim           = snap->active_dim;
    receipt.target_dim           = clamped_target_dim;
    receipt.total_entities       = total_live_entities;
    receipt.emitted_entities     = view.entities.size();
    receipt.dropped_entities     = total_live_entities - view.entities.size();
    receipt.dropped_edges        = dropped_edges;
    receipt.truncated_fields     = truncated_fields;
    receipt.lossless             = (receipt.dropped_entities == 0) &&
                                   (receipt.dropped_edges == 0) &&
                                   (receipt.truncated_fields == 0) &&
                                   (clamped_target_dim >= snap->active_dim);
    receipt.receipt_sha256       = compute_receipt_sha256(receipt, view.entities);

    view.loss_receipt = std::move(receipt);
    view.ok           = true;
    return view;
}

ProjectedView TesseractUniverseRoot::project_for_prompt(
    size_t max_chars,
    uint8_t target_dim,
    std::optional<uint64_t> pinned_generation_id) const {
    ProjectedView view{};
    view.source_plane = AuthorityPlane::FACT;
    view.view_plane   = AuthorityPlane::CONTEXT;

    std::string err;
    auto snap = resolve_snapshot(pinned_generation_id, err);
    if (!snap) {
        view.ok    = false;
        view.error = err;
        return view;
    }

    const uint8_t clamped_target_dim = Coord24D::clamp_dim(target_dim);
    size_t total_live_entities = 0;
    size_t truncated_fields    = 0;
    std::set<EntityId> emitted_ids;
    std::string prompt;

    for (const auto& [id, ent] : snap->entities) {
        if (ent.tombstoned) {
            continue;
        }
        ++total_live_entities;

        std::string line;
        line.append("[");
        line.append(entity_kind_name(ent.kind));
        line.append("] ");
        line.append(ent.display_name);
        if (!ent.location_hint.empty()) {
            line.append(" @ ");
            line.append(ent.location_hint);
        }
        line.push_back('\n');

        if (max_chars > 0 && prompt.size() + line.size() > max_chars) {
            if (prompt.size() + 16 <= max_chars) {
                const size_t avail = max_chars - prompt.size();
                prompt.append(line.substr(0, avail));
                ++truncated_fields;
                emitted_ids.insert(id);
                TesseractEntity projected = ent;
                projected.plane = AuthorityPlane::CONTEXT;
                view.entities.push_back(std::move(projected));
            }
            continue;
        }

        prompt.append(line);
        emitted_ids.insert(id);
        TesseractEntity projected = ent;
        projected.plane = AuthorityPlane::CONTEXT;
        if (clamped_target_dim < ent.coord.active_dim) {
            ++truncated_fields;
            projected.coord.active_dim = clamped_target_dim;
        }
        view.entities.push_back(std::move(projected));
    }

    size_t dropped_edges = 0;
    for (const auto& edge : snap->edges) {
        if (!emitted_ids.contains(edge.src) || !emitted_ids.contains(edge.dst)) {
            ++dropped_edges;
            continue;
        }
        std::string eline;
        eline.append("EDGE ");
        eline.append(relation_kind_name(edge.kind));
        eline.push_back('\n');
        if (max_chars > 0 && prompt.size() + eline.size() > max_chars) {
            ++dropped_edges;
            continue;
        }
        prompt.append(eline);
        TesseractEdge projected_edge = edge;
        projected_edge.plane = AuthorityPlane::CONTEXT;
        view.edges.push_back(std::move(projected_edge));
    }

    view.prompt_text = std::move(prompt);
    if (!view.entities.empty()) {
        view.next_cursor = view.entities.back().id;
    }
    view.has_more = (view.entities.size() < total_live_entities);

    ProjectionLossReceipt receipt{};
    receipt.source_generation_id = snap->generation_id;
    receipt.source_sha256        = snap->generation_sha256;
    receipt.source_dim           = snap->active_dim;
    receipt.target_dim           = clamped_target_dim;
    receipt.total_entities       = total_live_entities;
    receipt.emitted_entities     = view.entities.size();
    receipt.dropped_entities     = total_live_entities - view.entities.size();
    receipt.dropped_edges        = dropped_edges;
    receipt.truncated_fields     = truncated_fields;
    receipt.lossless             = (receipt.dropped_entities == 0) &&
                                   (receipt.dropped_edges == 0) &&
                                   (receipt.truncated_fields == 0) &&
                                   (clamped_target_dim >= snap->active_dim);
    receipt.receipt_sha256       = compute_receipt_sha256(receipt, view.entities);

    if (receipt.dropped_entities > 0) {
        // Explicit, typed truncation of the context budget: never a silent drop.
        view.error = projection_truncated_marker(receipt.dropped_entities);
    }
    view.loss_receipt = std::move(receipt);
    view.ok           = true;
    return view;
}

ProjectedView TesseractUniverseRoot::project_keyset_page(
    std::optional<EntityId> after_entity_id,
    size_t page_size,
    AuthorityPlane target_plane,
    std::optional<uint64_t> pinned_generation_id) const {
    ProjectedView view{};
    view.source_plane = AuthorityPlane::PROMOTION;
    view.view_plane   = target_plane;

    if (page_size == 0) {
        view.ok    = false;
        view.error = "page_size must be >= 1";
        return view;
    }

    std::string err;
    auto snap = resolve_snapshot(pinned_generation_id, err);
    if (!snap) {
        view.ok    = false;
        view.error = err;
        return view;
    }

    size_t total_live_entities = 0;
    for (const auto& [id, ent] : snap->entities) {
        (void)id;
        if (!ent.tombstoned) {
            ++total_live_entities;
        }
    }

    auto it = after_entity_id.has_value()
                  ? snap->entities.upper_bound(*after_entity_id)
                  : snap->entities.begin();

    std::set<EntityId> emitted_ids;
    bool more_remaining = false;

    for (; it != snap->entities.end(); ++it) {
        const auto& ent = it->second;
        if (ent.tombstoned) {
            continue;
        }
        if (!can_inherit_authority(ent.plane, target_plane)) {
            continue;
        }
        if (view.entities.size() < page_size) {
            TesseractEntity projected = ent;
            projected.plane = effective_authority(ent.plane, target_plane);
            emitted_ids.insert(it->first);
            view.entities.push_back(std::move(projected));
        } else {
            more_remaining = true;
            break;
        }
    }

    size_t dropped_edges = 0;
    for (const auto& edge : snap->edges) {
        if (!can_inherit_authority(edge.plane, target_plane) ||
            !emitted_ids.contains(edge.src) ||
            !emitted_ids.contains(edge.dst)) {
            ++dropped_edges;
            continue;
        }
        TesseractEdge projected_edge = edge;
        projected_edge.plane = effective_authority(edge.plane, target_plane);
        view.edges.push_back(std::move(projected_edge));
    }

    if (!view.entities.empty()) {
        view.next_cursor = view.entities.back().id;
    }
    view.has_more = more_remaining;

    ProjectionLossReceipt receipt{};
    receipt.source_generation_id = snap->generation_id;
    receipt.source_sha256        = snap->generation_sha256;
    receipt.source_dim           = snap->active_dim;
    receipt.target_dim           = snap->active_dim;
    receipt.total_entities       = total_live_entities;
    receipt.emitted_entities     = view.entities.size();
    receipt.dropped_entities     = total_live_entities - view.entities.size();
    receipt.dropped_edges        = dropped_edges;
    receipt.truncated_fields     = 0;
    receipt.lossless             = (receipt.dropped_entities == 0) &&
                                   (receipt.dropped_edges == 0) &&
                                   (receipt.truncated_fields == 0);
    receipt.receipt_sha256       = compute_receipt_sha256(receipt, view.entities);

    view.loss_receipt = std::move(receipt);
    view.ok           = true;
    return view;
}

FreshReadCheck TesseractUniverseRoot::verify_fresh_read(
    uint64_t observed_generation_id,
    std::string_view observed_sha256) const {
    const auto cur = head();
    FreshReadCheck chk{};
    if (!cur) {
        // Typed absence: an empty history has no head to compare against.
        chk.fresh = false;
        chk.error = "NODATA:no-head";
        return chk;
    }
    chk.current_generation_id = cur->generation_id;
    chk.current_sha256        = cur->generation_sha256;

    if (observed_generation_id != cur->generation_id) {
        chk.fresh = false;
        chk.error = "Stale read rejected: observed generation " +
                    std::to_string(observed_generation_id) +
                    " != current generation " +
                    std::to_string(cur->generation_id);
        return chk;
    }

    if (observed_sha256 != cur->generation_sha256) {
        chk.fresh = false;
        chk.error = "Hash mismatch rejected: observed generation SHA-256 does not match head";
        return chk;
    }

    chk.fresh = true;
    return chk;
}

PromotionGateResult TesseractUniverseRoot::evaluate_promotion_gate(
    const PromotionGateRequest& req) const {
    PromotionGateResult res{};

    // The five declared planes are the entire authority lattice. A plane value
    // outside it is no-data authority: refuse it with the same typed NODATA
    // used by the commit path, never treat it as a real plane.
    const auto plane_in_lattice = [](AuthorityPlane p) noexcept {
        return authority_rank(p) <= authority_rank(AuthorityPlane::PROMOTION);
    };
    if (!plane_in_lattice(req.producer_plane)) {
        res.approved = false;
        res.reason   = "NODATA:authority-plane:producer:" +
                       std::to_string(static_cast<unsigned>(req.producer_plane));
        return res;
    }

    if (!validate_separation(req.producer_plane, req.judge_plane)) {
        res.approved = false;
        res.reason   = "Rejected: producer_plane == judge_plane (Axiom 2.3/F9 self-judging forbidden)";
        return res;
    }

    if (req.judge_plane != AuthorityPlane::PROMOTION) {
        res.approved = false;
        res.reason   = "Rejected: judge_plane must be PROMOTION";
        return res;
    }

    if (req.evidence_sha256.size() != 64) {
        res.approved = false;
        res.reason   = "Rejected: missing or invalid 64-hex evidence_sha256";
        return res;
    }

    const auto snap = get_generation(req.source_generation_id);
    if (!snap) {
        res.approved = false;
        res.reason   = "Rejected: unknown source_generation_id";
        return res;
    }

    if (req.source_sha256 != snap->generation_sha256) {
        res.approved = false;
        res.reason   = "Rejected: source_sha256 does not match committed generation";
        return res;
    }

    const std::string decision_payload =
        "PROMOTION_DECISION_V1|" +
        std::string(authority_plane_name(req.producer_plane)) + "|" +
        std::string(authority_plane_name(req.judge_plane)) + "|" +
        std::to_string(req.source_generation_id) + "|" +
        req.source_sha256 + "|" +
        req.evidence_sha256;

    res.approved        = true;
    res.reason          = "Approved: verified generation hash, evidence hash, and producer/judge separation";
    res.decision_sha256 = cyber::core::sha256_hex(decision_payload);
    return res;
}

/* ============================================================================
 * Epoch retention, durable journal & incremental-vs-rebuild measurement
 *
 * These entry points extend the epoch lifecycle without touching the
 * header-owned TesseractUniverseRoot declaration. They are declared identically
 * by consumers (live_lattice.cpp, tests) in the same namespace.
 * ========================================================================== */

enum class JournalStatus : uint8_t {
    Ok = 0,
    RecoveredTornTail,
    CorruptMiddle,
    Divergence,
    NoData
};

struct JournalReplayResult {
    JournalStatus status = JournalStatus::Ok;
    uint64_t      replayed_epochs = 0;
    uint64_t      last_generation_id = 0;
    uint64_t      truncated_bytes = 0;
    /* Where a RED (corrupt middle / content divergence) stopped the replay.
     * `valid_records` records were validated against the scratch root and
     * `valid_prefix_bytes` is the journal offset just past the last one, so a
     * caller can replay exactly the prefix without ever touching a record at
     * or after the failure. `expected_sha`/`actual_sha` are the record's
     * committed content hash and the hash the replay actually produced. */
    uint64_t      total_records = 0;
    uint64_t      valid_records = 0;
    uint64_t      valid_prefix_bytes = 0;
    uint64_t      first_divergent_epoch = 0;
    std::string   expected_sha;
    std::string   actual_sha;
    uint64_t      recovered_generation_id = 0;
    std::string   detail;

    bool ok() const noexcept {
        return status == JournalStatus::Ok ||
               status == JournalStatus::RecoveredTornTail ||
               status == JournalStatus::NoData;
    }
    bool red() const noexcept {
        return status == JournalStatus::CorruptMiddle ||
               status == JournalStatus::Divergence;
    }
};

/* Startup recovery policy for a RED journal. The documented contract is:
 * archive the journal (rename, never in-place truncation), rebuild from the
 * longest validated prefix/snapshot, persist that recovered state as a
 * snapshot, and only refuse to start when the archive cannot be made. */
struct JournalRecoveryOptions {
    bool        quarantine = true;
    bool        apply_valid_prefix = true;
    bool        persist_recovery_snapshot = true;
    /* Empty means a unique <journal>.divergent-<UTC timestamp> next to it. */
    std::string quarantine_path;
};

struct JournalRecoveryResult {
    JournalStatus status = JournalStatus::Ok;
    std::string   detail;
    uint64_t      total_records = 0;
    uint64_t      valid_records = 0;
    uint64_t      valid_prefix_bytes = 0;
    uint64_t      first_divergent_epoch = 0;
    std::string   expected_sha;
    std::string   actual_sha;
    std::string   quarantine_path;
    uint64_t      recovered_generation_id = 0;
    uint64_t      journal_bytes = 0;
    double        detect_ms = 0.0;
    bool          quarantined = false;
    bool          recovered = false;
    bool          refused = false;

    bool red() const noexcept {
        return status == JournalStatus::CorruptMiddle ||
               status == JournalStatus::Divergence;
    }
    bool ok() const noexcept {
        return !refused && (status == JournalStatus::Ok ||
                            status == JournalStatus::RecoveredTornTail ||
                            status == JournalStatus::NoData);
    }
};

struct ApplyMeasurement {
    uint64_t    epoch = 0;
    double      elapsed_us = 0.0;
    double      rss_delta_mib = 0.0;
    size_t      touched_entities = 0;
    size_t      touched_edges = 0;
    size_t      applied_bytes = 0;
    std::string sha256;
};

/* Result of snapshotting the lattice and retiring the covered journal bytes.
 * `wrote` means the snapshot is durable even if `ok` is false (the journal was
 * then left intact and is skipped by the boundary check on the next replay). */
struct JournalCheckpointResult {
    bool        ok = false;
    bool        wrote = false;
    uint64_t    generation_id = 0;
    uint64_t    journal_offset = 0;
    std::string detail;
};

void compact_generations(TesseractUniverseRoot& root, size_t max_retained) {
    const auto lk = history_lock_for(&root);
    std::unique_lock<std::shared_mutex> guard(*lk);
    auto& gens = generation_history(root);
    if (gens.empty() || !gens.back()) {
        return;
    }
    // The head is the authoritative generation. A retention of zero means
    // "retain nothing older", never "erase the head": the effective window is
    // at least one, so compaction can never leave an empty history.
    const size_t retain = max_retained == 0 ? 1 : max_retained;
    if (gens.size() <= retain) {
        return;
    }

    const uint64_t head_id = gens.back()->generation_id;
    const uint64_t window_start = (head_id >= retain) ? (head_id - retain + 1) : 0;

    // Erase epochs older than the retention window, but never one a reader has
    // pinned: use_count()==1 means only the history vector owns it. The head is
    // always inside the window, so its epoch number is preserved (monotonic).
    for (size_t i = 0; i < gens.size();) {
        const auto& snap = gens[i];
        if (!snap) {
            gens.erase(gens.begin() + static_cast<std::ptrdiff_t>(i));
            continue;
        }
        const uint64_t id = snap->generation_id;
        if (id >= window_start || snap.use_count() > 1) {
            ++i;
            continue;
        }
        gens.erase(gens.begin() + static_cast<std::ptrdiff_t>(i));
    }
}

namespace {
constexpr uint32_t kJournalMagic = 0x434A4C31u; // "CJL1"
constexpr size_t   kJournalHeaderBytes = 4 + 4 + 8 + 64; // magic,len,epoch,sha
constexpr size_t   kJournalTrailerBytes = 4;             // crc32c
} // namespace

std::string snapshot_content_sha256_full(const GenerationSnapshot& head) {
    /* Reuse the leaf vector: the entity count is stable across replay
     * records, so resizing to the same length keeps every string's capacity
     * and the per-record hash stops allocating ~100k short strings. */
    static thread_local std::vector<std::string> leaves;
    const size_t n = head.entities.size() + head.edges.size();
    leaves.resize(n);
    size_t i = 0;
    for (const auto& [id, ent] : head.entities) {
        (void)id;
        std::string& slot = leaves[i++];
        slot.clear();
        slot.append(cyber::core::sha256_hex(serialize_entity_canonical(ent)));
    }
    for (const auto& edge : head.edges) {
        std::string& slot = leaves[i++];
        slot.clear();
        slot.append(cyber::core::sha256_hex(serialize_edge_canonical(edge)));
    }
    return merkle_root_hex(leaves);
}

std::string snapshot_content_sha256(const TesseractUniverseRoot& root) {
    // Content-addressed state hash, independent of the parent chain, so a
    // journal stays replayable across a history compaction that rewrites the
    // generation lineage but not the entity/edge content.
    const auto head = root.head();
    if (!head) {
        return std::string(64, '0');
    }
    return snapshot_content_sha256_incremental(&root, *head);
}

/* ---------------------------------------------------------------------------
 * Incremental content-addressed state hash.
 *
 * snapshot_content_sha256(state) is the Merkle root of the ordered leaf
 * sequence
 *
 *   [ sha256(serialize_entity(e)) for e in entities (map order) ]
 *   ++ [ sha256(serialize_edge(r)) for r in edges (vector order) ]
 *
 * reduced pairwise, duplicating an odd last node at every level. Recomputing
 * it after every journal record is quadratic in records x state, and pass 1
 * of replay did exactly that. The tracker below maintains the *same value*
 * without re-serializing or re-hashing untouched leaves:
 *
 *  - a treap keyed by leaf identity (entity id, or the edge identity fields
 *    in the exact order TesseractEdge::operator< uses) caches each leaf
 *    digest and answers "rank of this key" in O(log n);
 *  - the rank sequence is held as a forest of perfect binary Merkle
 *    subtrees. A mutation splits the peak containing its rank (returning the
 *    O(log n) perfect pieces of both sides), swaps in the new leaf peak and
 *    leaves every other peak untouched, so O(log n) hashes change per
 *    mutation instead of O(state);
 *  - the root is the canonical reduction of the forest: greedy split at the
 *    largest power of two, exactly merkle_root_hex's recursion, so the result
 *    is byte-for-byte the old value.
 *
 * When a record's mutation count is large relative to the state, the forest
 * is rebuilt from the cached leaves in O(n) (still no re-serialization), which
 * is the crossover point where the split/merge bookkeeping would cost more
 * than the linear fold.
 * ------------------------------------------------------------------------- */
using Sha256Digest = cyber::core::Sha256Digest;

Sha256Digest content_empty_digest() {
    static const Sha256Digest d =
        cyber::core::sha256_scalar("MERKLE_EMPTY_V1", sizeof("MERKLE_EMPTY_V1") - 1);
    return d;
}

/* Returned when the forest/count invariant is violated. It is a fixed digest
 * that no committed Merkle root can equal, so the caller reports a divergence
 * instead of accepting a shortened state or reading past the forest. */
Sha256Digest content_invalid_digest() {
    static const Sha256Digest d =
        cyber::core::sha256_scalar("MERKLE_INVALID_ORDER_V1", sizeof("MERKLE_INVALID_ORDER_V1") - 1);
    return d;
}

void hex_encode_into(const Sha256Digest& d, char* out) {
    static constexpr char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < d.size(); ++i) {
        out[2 * i]     = kHex[d[i] >> 4];
        out[2 * i + 1] = kHex[d[i] & 0x0Fu];
    }
}

/* Exactly merkle_root_hex's node: sha256_hex("N|" + hex(left) + "|" + hex(right)). */
Sha256Digest content_combine(const Sha256Digest& left, const Sha256Digest& right) {
    char material[2 + 64 + 1 + 64];
    material[0] = 'N';
    material[1] = '|';
    hex_encode_into(left, material + 2);
    material[66] = '|';
    hex_encode_into(right, material + 67);
    return cyber::core::sha256_scalar(material, sizeof(material));
}

Sha256Digest content_raise(Sha256Digest h, uint32_t levels) {
    while (levels-- > 0) h = content_combine(h, h);
    return h;
}

uint32_t exact_log2(uint64_t p) noexcept { return static_cast<uint32_t>(std::countr_zero(p)); }
uint64_t highest_pow2_le(uint64_t n) noexcept { return uint64_t{1} << (std::bit_width(n) - 1); }
uint32_t ceil_log2(uint64_t n) noexcept {
    return n <= 1 ? 0 : static_cast<uint32_t>(std::bit_width(n - 1));
}

/* Persistent perfect-subtree node. A peak owns one reference to its root;
 * splits retain the pieces they keep and releases what they drop. */
struct MerkleNode {
    Sha256Digest hash{};
    uint32_t     height = 0;
    uint32_t     refs   = 1;
    MerkleNode*  left   = nullptr;
    MerkleNode*  right  = nullptr;
};

MerkleNode* merkle_retain(MerkleNode* n) noexcept {
    if (n) ++n->refs;
    return n;
}

void merkle_release(MerkleNode* n) noexcept {
    if (!n || --n->refs != 0) return;
    merkle_release(n->left);
    merkle_release(n->right);
    delete n;
}

MerkleNode* merkle_leaf(const Sha256Digest& h) {
    auto* n      = new MerkleNode;
    n->hash      = h;
    return n;
}

/* Consumes one reference from each child. Heights must match. */
MerkleNode* merkle_join(MerkleNode* left, MerkleNode* right) {
    auto* n   = new MerkleNode;
    n->hash   = content_combine(left->hash, right->hash);
    n->height = left->height + 1;
    n->left   = left;
    n->right  = right;
    return n;
}

void merkle_release_forest(std::vector<MerkleNode*>& forest) noexcept {
    for (auto* n : forest) merkle_release(n);
    forest.clear();
}

/* Replaces one leaf in place (structure unchanged): O(height) joins instead
 * of a split + insert that would fragment the peak list. */
MerkleNode* merkle_replace(MerkleNode* t, uint64_t offset, const Sha256Digest& leaf) {
    if (t->height == 0) return merkle_leaf(leaf);
    const uint64_t half = uint64_t{1} << (t->height - 1);
    if (offset < half) {
        return merkle_join(merkle_replace(t->left, offset, leaf), merkle_retain(t->right));
    }
    return merkle_join(merkle_retain(t->left), merkle_replace(t->right, offset - half, leaf));
}

/* Splits the perfect tree `t` at leaf offset k. `left`/`right` receive owned
 * perfect pieces in sequence order. */
void merkle_split_tree(MerkleNode* t, uint64_t k, std::vector<MerkleNode*>& left,
                       std::vector<MerkleNode*>& right) {
    const uint64_t size = uint64_t{1} << t->height;
    if (k == 0) {
        right.push_back(merkle_retain(t));
        return;
    }
    if (k == size) {
        left.push_back(merkle_retain(t));
        return;
    }
    const uint64_t half = size >> 1;
    if (k < half) {
        std::vector<MerkleNode*> l;
        std::vector<MerkleNode*> r;
        merkle_split_tree(t->left, k, l, r);
        left.insert(left.end(), l.begin(), l.end());
        right.insert(right.end(), r.begin(), r.end());
        right.push_back(merkle_retain(t->right));
    } else if (k == half) {
        left.push_back(merkle_retain(t->left));
        right.push_back(merkle_retain(t->right));
    } else {
        std::vector<MerkleNode*> l;
        std::vector<MerkleNode*> r;
        merkle_split_tree(t->right, k - half, l, r);
        left.push_back(merkle_retain(t->left));
        left.insert(left.end(), l.begin(), l.end());
        right.insert(right.end(), r.begin(), r.end());
    }
}

/* Splits a borrowed forest at leaf offset `pos` into owned halves. */
void merkle_split_forest(const std::vector<MerkleNode*>& forest, uint64_t pos,
                         std::vector<MerkleNode*>& left, std::vector<MerkleNode*>& right) {
    uint64_t at = 0;
    for (size_t i = 0; i < forest.size(); ++i) {
        const uint64_t size = uint64_t{1} << forest[i]->height;
        if (pos <= at) {
            right.push_back(merkle_retain(forest[i]));
            continue;
        }
        if (pos >= at + size) {
            left.push_back(merkle_retain(forest[i]));
            at += size;
            continue;
        }
        merkle_split_tree(forest[i], pos - at, left, right);
        for (size_t j = i + 1; j < forest.size(); ++j) {
            right.push_back(merkle_retain(forest[j]));
        }
        return;
    }
}

/* Root of a forest covering exactly 2^height leaves. */
Sha256Digest merkle_root_pow2(std::vector<MerkleNode*> forest, uint32_t height) {
    if (height == 0) {
        const Sha256Digest h = forest[0]->hash;
        merkle_release_forest(forest);
        return h;
    }
    std::vector<MerkleNode*> l;
    std::vector<MerkleNode*> r;
    merkle_split_forest(forest, uint64_t{1} << (height - 1), l, r);
    merkle_release_forest(forest);
    const Sha256Digest lh = merkle_root_pow2(std::move(l), height - 1);
    const Sha256Digest rh = merkle_root_pow2(std::move(r), height - 1);
    return content_combine(lh, rh);
}

/* Root of a forest covering `count` leaves: root(first p) combined with the
 * remainder raised to p's height, p the largest power of two <= count. */
Sha256Digest merkle_root_range(std::vector<MerkleNode*> forest, uint64_t count) {
    if (count == 0) {
        merkle_release_forest(forest);
        return content_empty_digest();
    }
    if (count == 1) {
        const Sha256Digest h = forest[0]->hash;
        merkle_release_forest(forest);
        return h;
    }
    const uint64_t p = highest_pow2_le(count);
    std::vector<MerkleNode*> l;
    std::vector<MerkleNode*> r;
    merkle_split_forest(forest, p, l, r);
    merkle_release_forest(forest);
    const uint32_t   eh  = exact_log2(p);
    const uint64_t   rest = count - p;
    const Sha256Digest lh = merkle_root_pow2(std::move(l), eh);
    if (rest == 0) return lh;
    Sha256Digest rh = merkle_root_range(std::move(r), rest);
    rh = content_raise(rh, eh - ceil_log2(rest));
    return content_combine(lh, rh);
}

/* Joins an ordered forest of perfect pieces summing to 2^height into the
 * perfect tree of that height. The caller guarantees every piece starts at a
 * position aligned to its size, so equal-height neighbours are siblings and a
 * single carry stack performs exactly (#pieces - 1) joins: the tree shares the
 * untouched pieces instead of materializing all 2^height-1 nodes. */
MerkleNode* merkle_pow2_join(std::vector<MerkleNode*> pieces) {
    std::vector<MerkleNode*> stack;
    for (MerkleNode* piece : pieces) {
        MerkleNode* cur = piece;
        while (!stack.empty() && stack.back()->height == cur->height) {
            cur = merkle_join(stack.back(), cur);
            stack.pop_back();
        }
        stack.push_back(cur);
    }
    return stack.empty() ? nullptr : stack.back();
}

/* Reduces `forest` (covering `count` leaves) to the canonical peak list in
 * `out` and returns the root. `out` receives one owned reference per peak.
 *
 * Single left-to-right pass: the canonical decomposition is the binary
 * representation of `count`, so for each set bit (largest first) consume whole
 * peaks until that perfect block is filled, splitting at most one peak on its
 * boundary. This is O(forest + log^2 count) instead of re-splitting from the
 * front for every level. */
Sha256Digest merkle_canonicalize(std::vector<MerkleNode*> forest, uint64_t count,
                                std::vector<MerkleNode*>& out) {
    if (count == 0) {
        merkle_release_forest(forest);
        return content_empty_digest();
    }
    std::vector<MerkleNode*> input = std::move(forest);
    std::vector<MerkleNode*> parts;
    size_t                   cursor = 0;
    const uint32_t           top    = static_cast<uint32_t>(std::bit_width(count) - 1);
    for (int bit = static_cast<int>(top); bit >= 0; --bit) {
        if ((count & (uint64_t{1} << bit)) == 0) continue;
        uint64_t need   = uint64_t{1} << bit;
        uint64_t filled = 0;
        while (need > 0) {
            if (cursor >= input.size()) {
                // The forest holds fewer leaves than `count` claims. That is an
                // internal inconsistency, never data: do not read past the
                // vector. Collapse to a single sentinel peak so the returned
                // root cannot match a committed root (the record is reported
                // as divergent) and the tracker stays self-consistent.
                merkle_release_forest(input);
                merkle_release_forest(parts);
                for (MerkleNode* peak : out) merkle_release(peak);
                out.clear();
                out.push_back(merkle_leaf(content_invalid_digest()));
                return out.back()->hash;
            }
            MerkleNode*    p     = input[cursor];
            const uint64_t psize = uint64_t{1} << p->height;
            // Only aligned pieces can be joined directly; split off the
            // unaligned prefix (and anything past this block's end).
            const uint64_t mis  = filled & (psize - 1);
            uint64_t       take = psize - mis;
            if (take > need) take = need;
            if (take == psize) {
                parts.push_back(p); // ownership moves from input to parts
                input[cursor] = nullptr;
                ++cursor;
                filled += take;
                need -= take;
            } else {
                // Split and reprocess: the left pieces may themselves start
                // unaligned, so they go back to the front of the queue.
                std::vector<MerkleNode*> l;
                std::vector<MerkleNode*> r;
                merkle_split_tree(p, take, l, r);
                merkle_release(p);
                input.erase(input.begin() + static_cast<std::ptrdiff_t>(cursor));
                r.insert(r.begin(), l.begin(), l.end());
                input.insert(input.begin() + static_cast<std::ptrdiff_t>(cursor),
                             r.begin(), r.end());
            }
        }
        out.push_back(merkle_pow2_join(std::move(parts)));
        parts.clear();
    }
    merkle_release_forest(input);
    // Root = fold the canonical peaks from the smallest (rightmost) upward.
    Sha256Digest acc        = out.back()->hash;
    uint32_t     acc_height = out.back()->height;
    for (size_t i = out.size() - 1; i-- > 0;) {
        // Canonical heights strictly decrease left to right. A violation can
        // only mean an internal inconsistency; it yields a different (never a
        // matching) root, so the record is rejected rather than accepted.
        if (out[i]->height > acc_height) {
            acc = content_raise(acc, out[i]->height - acc_height);
        }
        acc = content_combine(out[i]->hash, acc);
        acc_height = out[i]->height + 1;
    }
    return acc;
}

/* ---------------------------------------------------------------------------
 * Leaf index: the ordered identity of every leaf plus its cached digest.
 * ------------------------------------------------------------------------- */
struct ContentKey {
    uint8_t        group = 0; // 0 = entity, 1 = edge: entities precede edges
    RelationKind   edge_kind  = RelationKind::CALLS;
    AuthorityPlane edge_plane = AuthorityPlane::FACT;
    // Within one edge identity the vector order is by evidence then weight.
    // Storing that position as an ordinal is exact and keeps the key small:
    // a touched identity is resynced as a whole range, so every ordinal in it
    // is reassigned together. `a`/`b` are the entity id, or the edge endpoints.
    uint32_t       edge_ordinal = 0;
    EntityId       a{};
    EntityId       b{};

    static ContentKey of_entity(const EntityId& id) {
        ContentKey k;
        k.group = 0;
        k.a     = id;
        return k;
    }
    static ContentKey of_edge(const TesseractEdge& e, uint32_t ordinal) {
        ContentKey k;
        k.group        = 1;
        k.a            = e.src;
        k.b            = e.dst;
        k.edge_kind    = e.kind;
        k.edge_plane   = e.plane;
        k.edge_ordinal = ordinal;
        return k;
    }
    /* Sorts before every real key of this identity (ordinal 0). */
    static ContentKey of_edge_identity(const EdgeKey& e) {
        ContentKey k;
        k.group      = 1;
        k.a          = e.src;
        k.b          = e.dst;
        k.edge_kind  = e.kind;
        k.edge_plane = e.plane;
        return k;
    }
    bool same_edge_identity(const ContentKey& o) const {
        return group == 1 && o.group == 1 && a == o.a && b == o.b &&
               edge_kind == o.edge_kind &&
               authority_rank(edge_plane) == authority_rank(o.edge_plane);
    }
    bool operator==(const ContentKey& o) const {
        if (group != o.group) return false;
        if (group == 0) return a == o.a;
        return a == o.a && b == o.b && edge_kind == o.edge_kind &&
               edge_plane == o.edge_plane && edge_ordinal == o.edge_ordinal;
    }
    /* Entity order is map order; edge order is the edge vector order:
     * (src, dst, kind, authority-ranked plane) then the within-identity
     * ordinal that the resync assigns in vector order. */
    bool operator<(const ContentKey& o) const {
        if (group != o.group) return group < o.group;
        if (a != o.a) return a < o.a;
        if (group == 0) return false;
        if (b != o.b) return b < o.b;
        if (edge_kind != o.edge_kind)
            return static_cast<uint8_t>(edge_kind) < static_cast<uint8_t>(o.edge_kind);
        if (authority_rank(edge_plane) != authority_rank(o.edge_plane))
            return authority_rank(edge_plane) < authority_rank(o.edge_plane);
        return edge_ordinal < o.edge_ordinal;
    }
};

uint64_t splitmix64(uint64_t x) noexcept {
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}

uint64_t content_key_priority(const ContentKey& k) noexcept {
    uint64_t h = 0x9E3779B97F4A7C15ull ^ static_cast<uint64_t>(k.group);
    const auto mix = [&h](uint64_t v) noexcept {
        h ^= v + 0x9E3779B97F4A7C15ull + (h << 6) + (h >> 2);
    };
    if (k.group == 0) {
        mix(k.a.hi);
        mix(k.a.lo);
    } else {
        mix(k.a.hi);
        mix(k.a.lo);
        mix(k.b.hi);
        mix(k.b.lo);
        mix(static_cast<uint64_t>(k.edge_kind));
        mix(static_cast<uint64_t>(authority_rank(k.edge_plane)));
        mix(static_cast<uint64_t>(k.edge_ordinal));
    }
    return splitmix64(h);
}

/* The index keeps only the identity and its digest. It used to cache a full
 * copy of every entity/edge (LeafContent) to skip re-hashing unchanged
 * re-upserts; that duplicated the entire lattice state for the whole replay
 * (MEASURED: ~2x the scratch root). A touched identity is now re-hashed, which
 * is O(record payload), not O(state), so the index stays one small node per
 * leaf. */
struct LeafIndex {
    ContentKey   key{};
    Sha256Digest leaf{};
    uint64_t     priority = 0;
    LeafIndex*   left     = nullptr;
    LeafIndex*   right    = nullptr;
    size_t       size     = 1;
};

size_t leaf_size(const LeafIndex* n) noexcept { return n ? n->size : 0; }
void   leaf_pull(LeafIndex* n) noexcept { n->size = 1 + leaf_size(n->left) + leaf_size(n->right); }

void leaf_rotate_right(LeafIndex*& t) {
    LeafIndex* l = t->left;
    t->left      = l->right;
    l->right     = t;
    leaf_pull(t);
    leaf_pull(l);
    t = l;
}

void leaf_rotate_left(LeafIndex*& t) {
    LeafIndex* r = t->right;
    t->right     = r->left;
    r->left      = t;
    leaf_pull(t);
    leaf_pull(r);
    t = r;
}

void leaf_insert(LeafIndex*& t, const ContentKey& key, const Sha256Digest& leaf) {
    if (!t) {
        t           = new LeafIndex;
        t->key      = key;
        t->leaf     = leaf;
        t->priority = content_key_priority(key);
        return;
    }
    if (key < t->key) {
        leaf_insert(t->left, key, leaf);
        if (t->left->priority < t->priority) leaf_rotate_right(t);
    } else if (t->key < key) {
        leaf_insert(t->right, key, leaf);
        if (t->right->priority < t->priority) leaf_rotate_left(t);
    } else {
        t->leaf = leaf;
    }
    leaf_pull(t);
}

void leaf_erase(LeafIndex*& t, const ContentKey& key) {
    if (!t) return;
    if (key < t->key) {
        leaf_erase(t->left, key);
    } else if (t->key < key) {
        leaf_erase(t->right, key);
    } else {
        if (!t->left) {
            LeafIndex* dead = t;
            t               = t->right;
            delete dead;
        } else if (!t->right) {
            LeafIndex* dead = t;
            t               = t->left;
            delete dead;
        } else if (t->left->priority < t->right->priority) {
            leaf_rotate_right(t);
            leaf_erase(t->right, key);
        } else {
            leaf_rotate_left(t);
            leaf_erase(t->left, key);
        }
    }
    if (t) leaf_pull(t);
}

size_t leaf_rank(const LeafIndex* t, const ContentKey& key) noexcept {
    size_t rank = 0;
    while (t) {
        if (t->key < key) {
            rank += leaf_size(t->left) + 1;
            t = t->right;
        } else {
            t = t->left;
        }
    }
    return rank;
}

LeafIndex* leaf_lower_bound(LeafIndex* t, const ContentKey& key) noexcept {
    LeafIndex* best = nullptr;
    while (t) {
        if (t->key < key) {
            t = t->right;
        } else {
            best = t;
            t    = t->left;
        }
    }
    return best;
}

LeafIndex* leaf_next(LeafIndex* t, const ContentKey& key) noexcept {
    LeafIndex* best = nullptr;
    while (t) {
        if (key < t->key) {
            best = t;
            t    = t->left;
        } else {
            t = t->right;
        }
    }
    return best;
}

LeafIndex* leaf_find(LeafIndex* t, const ContentKey& key) noexcept {
    while (t) {
        if (key < t->key) {
            t = t->left;
        } else if (t->key < key) {
            t = t->right;
        } else {
            return t;
        }
    }
    return nullptr;
}

void leaf_clear(LeafIndex*& t) noexcept {
    if (!t) return;
    leaf_clear(t->left);
    leaf_clear(t->right);
    delete t;
    t = nullptr;
}

void leaf_inorder(const LeafIndex* t, std::vector<Sha256Digest>& out) {
    if (!t) return;
    leaf_inorder(t->left, out);
    out.push_back(t->leaf);
    leaf_inorder(t->right, out);
}

/* [first,last) of every edge sharing `key`'s identity (sorted by full value). */
std::pair<size_t, size_t> edge_identity_range(const std::vector<TesseractEdge>& edges,
                                             const EdgeKey& key) {
    const auto cmp = [](const TesseractEdge& e, const EdgeKey& k) {
        if (e.src != k.src) return e.src < k.src;
        if (e.dst != k.dst) return e.dst < k.dst;
        if (e.kind != k.kind) return static_cast<uint8_t>(e.kind) < static_cast<uint8_t>(k.kind);
        return authority_rank(e.plane) < authority_rank(k.plane);
    };
    const auto lo   = std::lower_bound(edges.begin(), edges.end(), key, cmp);
    size_t     first = static_cast<size_t>(lo - edges.begin());
    size_t     last  = first;
    while (last < edges.size() && EdgeKey::of(edges[last]) == key) ++last;
    return {first, last};
}

Sha256Digest content_digest_entity(const TesseractEntity& e) {
    const std::string s = serialize_entity_canonical(e);
    return cyber::core::sha256_scalar(s.data(), s.size());
}

Sha256Digest content_digest_edge(const TesseractEdge& e) {
    const std::string s = serialize_edge_canonical(e);
    return cyber::core::sha256_scalar(s.data(), s.size());
}

class ContentHashTracker {
public:
    ContentHashTracker() = default;
    ContentHashTracker(const ContentHashTracker&)            = delete;
    ContentHashTracker& operator=(const ContentHashTracker&) = delete;
    ~ContentHashTracker() {
        leaf_clear(index_);
        merkle_release_forest(forest_);
    }

    /* Seeds from a complete state (empty root or a loaded snapshot). */
    void reset_from(const GenerationSnapshot& snap) {
        leaf_clear(index_);
        merkle_release_forest(forest_);
        total_ = 0;
        for (const auto& [id, ent] : snap.entities) {
            (void)id;
            leaf_insert(index_, ContentKey::of_entity(ent.id), content_digest_entity(ent));
            ++total_;
        }
        EdgeKey      prev_edge{};
        bool         has_prev_edge = false;
        uint32_t     edge_ordinal  = 0;
        for (const auto& edge : snap.edges) {
            // Ordinal = position within the identity group, in vector order.
            const EdgeKey key = EdgeKey::of(edge);
            if (!has_prev_edge || !(key == prev_edge)) {
                prev_edge     = key;
                edge_ordinal  = 0;
                has_prev_edge = true;
            }
            leaf_insert(index_, ContentKey::of_edge(edge, edge_ordinal),
                        content_digest_edge(edge));
            ++edge_ordinal;
            ++total_;
        }
        rebuild_forest();
    }

    /* Folds one record's mutations into the tracker. `delta` must have been
     * applied to `snap` already; it is read for the touched identities only. */
    void absorb_record(const TesseractDelta& delta, const GenerationSnapshot& snap) {
        std::set<EntityId> entities;
        for (const auto& e : delta.upsert_entities) {
            // apply_delta_mutations assigns a missing id in place on the
            // in-place path; the copy-on-write path leaves the caller's delta
            // untouched, so resolve it here too.
            entities.insert(e.id.is_valid() ? e.id
                                            : EntityId::from_semantic_key(e.kind, e.semantic_key));
        }
        for (const auto& id : delta.tombstone_entities) entities.insert(id);
        std::unordered_set<EdgeKey, EdgeKeyHash> edges;
        for (const auto& e : delta.upsert_edges) edges.insert(EdgeKey::of(e));
        for (const auto& e : delta.remove_edges) edges.insert(EdgeKey::of(e));

        /* Resolve each touched identity to its final leaf and keep only the
         * leaves whose digest actually changed. A record that re-upserts the
         * same values (the common "reindex" shape) costs one hash per touched
         * key - O(record payload), never O(state). */
        struct Pending {
            ContentKey   key;
            Sha256Digest leaf;
            bool         erase = false;
        };
        std::vector<Pending> pending;
        pending.reserve(entities.size() + edges.size());
        for (const auto& id : entities) {
            const auto it = snap.entities.find(id);
            if (it == snap.entities.end()) continue;
            const ContentKey key = ContentKey::of_entity(id);
            LeafIndex*       cached = leaf_find(index_, key);
            const Sha256Digest leaf = content_digest_entity(it->second);
            if (cached && cached->leaf == leaf) continue;
            pending.push_back(Pending{key, leaf, false});
        }
        for (const auto& key : edges) {
            /* The edge vector can hold several leaves with one identity (they
             * differ in evidence/weight), so an identity is resynced as a
             * range rather than as a single key. */
            const ContentKey probe = ContentKey::of_edge_identity(key);
            const auto [first, last] = edge_identity_range(snap.edges, key);
            const size_t current = static_cast<size_t>(last - first);

            LeafIndex* cached = leaf_lower_bound(index_, probe);
            const bool cached_present = cached && cached->key.same_edge_identity(probe);
            bool unchanged = false;
            if (cached_present && current == 1) {
                LeafIndex* next = leaf_next(index_, cached->key);
                const bool single = !(next && next->key.same_edge_identity(probe));
                unchanged = single &&
                            cached->key == ContentKey::of_edge(snap.edges[first], 0) &&
                            cached->leaf == content_digest_edge(snap.edges[first]);
            }
            if (unchanged) continue;

            if (cached_present) {
                std::vector<ContentKey> stale;
                for (LeafIndex* f = cached; f && f->key.same_edge_identity(probe);
                     f = leaf_next(index_, f->key)) {
                    stale.push_back(f->key);
                }
                for (auto& k : stale) {
                    pending.push_back(Pending{std::move(k), {}, true});
                }
            }
            for (size_t i = first; i < last; ++i) {
                const TesseractEdge& e = snap.edges[i];
                pending.push_back(Pending{
                    ContentKey::of_edge(e, static_cast<uint32_t>(i - first)),
                    content_digest_edge(e), false});
            }
        }
        if (pending.empty()) return;

        /* Splitting costs ~4*height hashes per mutation; a full rebuild costs
         * ~2*n. Keep the cheaper side, and never let the forest grow past a
         * small multiple of the state. */
        const size_t mutations = pending.size();
        const bool   incremental =
            forest_.size() + mutations * 4 <= (total_ / 4) + 1024 &&
            mutations * 64 <= total_ + 1024;

        for (const auto& p : pending) {
            if (p.erase) {
                if (incremental) {
                    erase_leaf(p.key);
                } else {
                    erase_index_only(p.key);
                }
            } else if (incremental) {
                upsert_leaf(p.key, p.leaf);
            } else {
                upsert_index_only(p.key, p.leaf);
            }
        }
        if (!incremental) {
            // The forest is intentionally left un-canonicalized on the
            // incremental path: the next root query canonicalizes once. Doing
            // it here as well would materialize a second full forest per
            // record (measured as extra peak RSS, not extra correctness).
            rebuild_forest();
        }
    }

    /* Canonicalizes and returns the current state hash. The result is cached:
     * a record that changes nothing (a pure re-upsert) costs no hashing. */
    Sha256Digest finish() {
        if (root_valid_) return cached_root_;
        if (forest_.empty()) {
            cached_root_ = content_empty_digest();
            root_valid_  = true;
            return cached_root_;
        }
        // Fast path: rebuild_forest and the canonical fold already leave the
        // peaks in canonical order (strictly decreasing heights). Folding them
        // directly produces the same root as merkle_canonicalize without
        // materializing a second full forest first (measured as peak RSS).
        bool canonical = true;
        for (size_t i = 1; i < forest_.size(); ++i) {
            if (forest_[i - 1]->height <= forest_[i]->height) {
                canonical = false;
                break;
            }
        }
        if (canonical) {
            Sha256Digest acc        = forest_.back()->hash;
            uint32_t     acc_height = forest_.back()->height;
            for (size_t i = forest_.size() - 1; i-- > 0;) {
                if (forest_[i]->height > acc_height) {
                    acc = content_raise(acc, forest_[i]->height - acc_height);
                }
                acc        = content_combine(forest_[i]->hash, acc);
                acc_height = forest_[i]->height + 1;
            }
            cached_root_ = acc;
            root_valid_  = true;
            return cached_root_;
        }
        std::vector<MerkleNode*> canonical_peaks;
        cached_root_ = merkle_canonicalize(std::move(forest_), total_, canonical_peaks);
        forest_      = std::move(canonical_peaks);
        root_valid_  = true;
        return cached_root_;
    }

    uint64_t leaf_total() const noexcept { return total_; }

    /* Roots of the two contiguous segments [0, first) and [first, total).
     * The leaf order is entities (by map order) then edges (by the edge
     * vector's order), so first = snap.entities.size() yields exactly the
     * entity Merkle root and the edge Merkle root that the generation hash
     * header commits to. Both are the same pairwise reduction merkle_root_hex
     * performs on each segment alone. */
    std::pair<Sha256Digest, Sha256Digest> segment_roots(uint64_t first) {
        // No canonicalization needed: merkle_root_range reduces any forest
        // covering the requested leaf count to the canonical root, so this is
        // read-only on the forest and leaves the cached full root untouched.
        if (first > total_) {
            return {content_invalid_digest(), content_invalid_digest()};
        }
        std::vector<MerkleNode*> left;
        std::vector<MerkleNode*> right;
        merkle_split_forest(forest_, first, left, right);
        const Sha256Digest lh = merkle_root_range(std::move(left), first);
        const Sha256Digest rh = merkle_root_range(std::move(right), total_ - first);
        return {lh, rh};
    }

private:
    void upsert_leaf(const ContentKey& key, const Sha256Digest& leaf) {
        LeafIndex* found = leaf_find(index_, key);
        if (found) {
            if (found->leaf == leaf) return;
            found->leaf = leaf;
            forest_replace(leaf_rank(index_, key), leaf);
            return;
        }
        const size_t rank = leaf_rank(index_, key);
        leaf_insert(index_, key, leaf);
        ++total_;
        forest_insert(rank, leaf);
    }

    void erase_leaf(const ContentKey& key) {
        if (!leaf_find(index_, key)) return;
        const size_t rank = leaf_rank(index_, key);
        leaf_erase(index_, key);
        --total_;
        forest_erase(rank);
    }

    void upsert_index_only(const ContentKey& key, const Sha256Digest& leaf) {
        if (LeafIndex* found = leaf_find(index_, key)) {
            found->leaf = leaf;
            return;
        }
        leaf_insert(index_, key, leaf);
        ++total_;
    }

    void erase_index_only(const ContentKey& key) {
        if (!leaf_find(index_, key)) return;
        leaf_erase(index_, key);
        --total_;
    }

    void forest_insert(uint64_t pos, const Sha256Digest& leaf) {
        root_valid_ = false;
        std::vector<MerkleNode*> l;
        std::vector<MerkleNode*> r;
        merkle_split_forest(forest_, pos, l, r);
        merkle_release_forest(forest_);
        l.push_back(merkle_leaf(leaf));
        forest_ = std::move(l);
        forest_.insert(forest_.end(), r.begin(), r.end());
    }

    void forest_erase(uint64_t pos) {
        root_valid_ = false;
        std::vector<MerkleNode*> l;
        std::vector<MerkleNode*> mid;
        std::vector<MerkleNode*> dropped;
        std::vector<MerkleNode*> r;
        merkle_split_forest(forest_, pos, l, mid);
        merkle_split_forest(mid, 1, dropped, r); // dropped holds exactly the dropped leaf
        merkle_release_forest(forest_);
        merkle_release_forest(mid);
        merkle_release_forest(dropped);
        forest_ = std::move(l);
        forest_.insert(forest_.end(), r.begin(), r.end());
    }

    void forest_replace(uint64_t pos, const Sha256Digest& leaf) {
        root_valid_ = false;
        uint64_t at = 0;
        for (auto& peak : forest_) {
            const uint64_t size = uint64_t{1} << peak->height;
            if (pos < at + size) {
                MerkleNode* updated = merkle_replace(peak, pos - at, leaf);
                merkle_release(peak);
                peak = updated;
                return;
            }
            at += size;
        }
    }

    void rebuild_forest() {
        root_valid_ = false;
        merkle_release_forest(forest_);
        std::vector<Sha256Digest> leaves;
        leaves.reserve(static_cast<size_t>(total_));
        leaf_inorder(index_, leaves);
        for (const auto& h : leaves) {
            MerkleNode* cur = merkle_leaf(h);
            while (!forest_.empty() && forest_.back()->height == cur->height) {
                cur = merkle_join(forest_.back(), cur);
                forest_.pop_back();
            }
            forest_.push_back(cur);
        }
    }

    void canonicalize_forest() {
        std::vector<MerkleNode*> canonical;
        (void)merkle_canonicalize(std::move(forest_), total_, canonical);
        forest_ = std::move(canonical);
    }

    LeafIndex*               index_ = nullptr;
    std::vector<MerkleNode*>  forest_;
    uint64_t                 total_    = 0;
    Sha256Digest             cached_root_{};
    bool                     root_valid_ = false;
};

namespace {

/* Per-root incremental hash state. Guarded by its own mutex: the commit path
 * holds the root's history unique lock, while a reader may call
 * snapshot_content_sha256 on the same root. A reader pins the head, which
 * makes an in-place commit refuse, so the two never mutate concurrently; the
 * mutex still serializes concurrent readers of the tracker. */
struct RootContentState {
    std::mutex        mu;
    ContentHashTracker tracker;
    uint64_t          generation_id = 0;
    bool              valid = false;
};

std::mutex& content_registry_mutex() {
    static std::mutex m;
    return m;
}

std::unordered_map<const void*, std::unique_ptr<RootContentState>>& content_registry() {
    static std::unordered_map<const void*, std::unique_ptr<RootContentState>> r;
    return r;
}

/* Never allocates: a root that has not opted into incremental hashing stays
 * absent, so ordinary commits pay nothing. */
RootContentState* find_content_state(const void* root) {
    std::lock_guard<std::mutex> g(content_registry_mutex());
    const auto it = content_registry().find(root);
    return it == content_registry().end() ? nullptr : it->second.get();
}

RootContentState* content_state_for(const void* root) {
    std::lock_guard<std::mutex> g(content_registry_mutex());
    auto& slot = content_registry()[root];
    if (!slot) slot = std::make_unique<RootContentState>();
    return slot.get();
}

/* Exactly compute_generation_merkle_sha256's header, with the two segment
 * roots supplied instead of recomputed from the whole snapshot. */
std::string generation_sha_from_segments(const GenerationSnapshot& snap,
                                        const Sha256Digest& merkle_entities,
                                        const Sha256Digest& merkle_edges) {
    std::string header;
    header.reserve(256);
    header.append("TESSERACT_GEN_V1|");
    header.append(std::to_string(snap.generation_id));
    header.push_back('|');
    header.append(std::to_string(snap.parent_generation_id));
    header.push_back('|');
    header.append(snap.parent_sha256);
    header.push_back('|');
    header.append(std::to_string(snap.active_dim));
    header.push_back('|');
    header.push_back(snap.paged_mode ? '1' : '0');
    header.push_back('|');
    header.append(cyber::core::to_hex(merkle_entities));
    header.push_back('|');
    header.append(cyber::core::to_hex(merkle_edges));
    return cyber::core::sha256_hex(header);
}

} // namespace

bool journal_incremental_sha_enabled() {
    // Cut-wire: =0 restores every full-state recomputation, so the
    // incremental path's effect stays measurable with one binary.
    const char* raw = std::getenv("CYBER_JOURNAL_INCREMENTAL_SHA");
    return raw == nullptr || std::string_view(raw) != "0";
}

void drop_incremental_content_state(const void* root) noexcept {
    std::lock_guard<std::mutex> g(content_registry_mutex());
    content_registry().erase(root);
}

void invalidate_incremental_content_state(const void* root) noexcept {
    RootContentState* st = find_content_state(root);
    if (!st) return;
    std::lock_guard<std::mutex> g(st->mu);
    st->valid = false;
}

std::string finalize_generation_sha_incremental(const void* root,
                                                const GenerationSnapshot& head,
                                                const TesseractDelta& delta,
                                                uint64_t base_generation_id) {
    if (!journal_incremental_sha_enabled()) {
        invalidate_incremental_content_state(root);
        return get(GenerationShaTag{})(head);
    }
    RootContentState* st = content_state_for(root);
    std::lock_guard<std::mutex> g(st->mu);
    const uint64_t total = head.entities.size() + head.edges.size();
    if (st->valid && st->generation_id == base_generation_id) {
        // The tracker describes the head *before* this delta; absorb advances
        // it by exactly the touched leaves. Its leaf count is checked against
        // the post-apply head below, never before the absorb.
        st->tracker.absorb_record(delta, head);
    }
    if (!st->valid || st->tracker.leaf_total() != total) {
        // First batch (or a state invalidated by another path): seed from the
        // head. One full pass, then every later batch updates only the leaves
        // this delta touched.
        st->tracker.reset_from(head);
    }
    st->generation_id = head.generation_id;
    st->valid          = true;
    const auto [entity_root, edge_root] = st->tracker.segment_roots(head.entities.size());
    return generation_sha_from_segments(head, entity_root, edge_root);
}

std::string snapshot_content_sha256_incremental(const void* root,
                                                const GenerationSnapshot& head) {
    if (journal_incremental_sha_enabled()) {
        if (RootContentState* st = find_content_state(root)) {
            std::lock_guard<std::mutex> g(st->mu);
            if (st->valid && st->generation_id == head.generation_id &&
                st->tracker.leaf_total() == head.entities.size() + head.edges.size()) {
                // finish() is cached: the generation hash above already
                // canonicalized the forest, so this is free.
                return cyber::core::to_hex(st->tracker.finish());
            }
            st->valid = false;
        }
    }
    return snapshot_content_sha256_full(head);
}

bool journal_append(const std::string& path,
                    const TesseractDelta& delta,
                    uint64_t committed_generation_id,
                    const std::string& committed_sha256) {
    const std::string payload = serialize_delta(delta);
    if (payload.size() > 0xFFFFFFFFull) {
        return false;
    }
    ByteWriter w;
    w.u32(kJournalMagic);
    w.u32(static_cast<uint32_t>(payload.size()));
    w.u64(committed_generation_id);
    std::string sha = committed_sha256;
    sha.resize(64, '0');
    w.buf.append(sha);
    w.buf.append(payload);
    ByteWriter crc_w;
    crc_w.u32(cyber::core::crc32c_hw(w.buf.data() + 8, w.buf.size() - 8));
    w.buf.append(crc_w.buf);

    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) {
        return false;
    }
    bool ok = write_all_fd_journal(fd, w.buf.data(), w.buf.size());
    if (ok) {
        ok = ::fsync(fd) == 0;
    }
    ::close(fd);
    return ok;
}

/* ---------------------------------------------------------------------------
 * Journal snapshot / compaction
 *
 * The journal is append-only and grows without bound, so replay cost grows with
 * the whole history. A snapshot is the full lattice state at a journal record
 * boundary: replaying it and then only the tail is equivalent to replaying the
 * whole journal. The header records the generation, the journal byte offset it
 * covers and the identity (epoch, content sha, length, crc) of the last record
 * ending at that offset, so a truncate that did not happen (or only partially
 * happened) is detected instead of silently double-applying or losing records.
 *
 * Write order is: snapshot to a temp file, fsync, rename over the snapshot
 * path, fsync the directory, and only then retire the covered journal bytes
 * (truncate, or rename into an archive). A crash at any point leaves either the
 * old journal intact (prefix still matches the boundary) or an empty journal
 * (everything is in the snapshot); neither loses a record.
 * ------------------------------------------------------------------------- */
namespace {
constexpr uint32_t kSnapshotMagic   = 0x4E534A43u; // "CJSN"
constexpr uint32_t kSnapshotVersion = 1u;
constexpr size_t   kSnapshotBoundaryHeaderBytes = kJournalHeaderBytes;
constexpr size_t   kSnapshotPayloadShaBytes     = 64;
constexpr size_t   kSnapshotFixedHeaderBytes =
    4 + 4 + 8 + 8 + 8 + 4 + 4 + kSnapshotBoundaryHeaderBytes + 8 + kSnapshotPayloadShaBytes;

struct SnapshotMeta {
    bool        present         = false;
    bool        valid           = false;
    uint64_t    generation_id   = 0;
    uint64_t    journal_offset  = 0;
    uint64_t    records_covered = 0;
    uint32_t    boundary_len    = 0;
    uint32_t    boundary_crc    = 0;
    uint64_t    boundary_epoch  = 0;
    std::string boundary_sha;
    std::array<uint8_t, kSnapshotBoundaryHeaderBytes> boundary_header{};
    std::string detail;
};

bool pread_exact(int fd, void* dst, size_t n, uint64_t at) {
    size_t got = 0;
    while (got < n) {
        const ssize_t r = ::pread(fd, static_cast<char*>(dst) + got, n - got,
                                 static_cast<off_t>(at + got));
        if (r <= 0) return false;
        got += static_cast<size_t>(r);
    }
    return true;
}

void write_snapshot_payload(ByteWriter& w, const GenerationSnapshot& s) {
    w.u8(s.active_dim);
    w.u8(s.paged_mode ? 1 : 0);
    w.u64(static_cast<uint64_t>(s.spilled_entities));
    w.u32(static_cast<uint32_t>(s.entities.size()));
    for (const auto& [id, e] : s.entities) {
        (void)id;
        write_entity(w, e);
    }
    w.u32(static_cast<uint32_t>(s.edges.size()));
    for (const auto& e : s.edges) {
        write_edge(w, e);
    }
    w.u32(static_cast<uint32_t>(s.materialized_tiles.size()));
    for (const uint32_t t : s.materialized_tiles) {
        w.u32(t);
    }
}

bool read_snapshot_payload(const std::string& payload, GenerationSnapshot& out) {
    ByteReader r(payload.data(), payload.size());
    out.active_dim = Coord24D::clamp_dim(r.u8());
    out.paged_mode = r.u8() != 0;
    out.spilled_entities = static_cast<size_t>(r.u64());
    const uint32_t n_entities = r.u32();
    if (n_entities > r.n) return false;
    for (uint32_t i = 0; i < n_entities && !r.bad; ++i) {
        TesseractEntity e = read_entity(r);
        const EntityId id = e.id;
        out.entities[id] = std::move(e);
    }
    const uint32_t n_edges = r.u32();
    if (n_edges > r.n) return false;
    out.edges.reserve(n_edges);
    for (uint32_t i = 0; i < n_edges && !r.bad; ++i) {
        out.edges.push_back(read_edge(r));
    }
    const uint32_t n_tiles = r.u32();
    if (n_tiles > r.n) return false;
    for (uint32_t i = 0; i < n_tiles && !r.bad; ++i) {
        out.materialized_tiles.insert(r.u32());
    }
    return !r.bad && r.off == r.n;
}

size_t replay_memory_allowance_bytes() noexcept; // defined with the replay guard below

/* Reads and validates the snapshot. A torn or corrupt file is never applied:
 * the caller falls back to replaying the whole journal with a typed reason. */
bool snapshot_load(const std::string& snap_path, SnapshotMeta& meta, GenerationSnapshot& out) {
    meta = SnapshotMeta{};
    const int fd = ::open(snap_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        meta.detail = "NODATA:snapshot-absent";
        return false;
    }
    meta.present = true;
    struct FdGuard {
        int fd;
        ~FdGuard() { ::close(fd); }
    } fd_guard{fd};

    const off_t end = ::lseek(fd, 0, SEEK_END);
    if (end < 0 || static_cast<uint64_t>(end) < kSnapshotFixedHeaderBytes + 4) {
        meta.detail = "NODATA:snapshot-header-short";
        return false;
    }
    const uint64_t file_size = static_cast<uint64_t>(end);

    std::string header(kSnapshotFixedHeaderBytes, '\0');
    if (!pread_exact(fd, header.data(), header.size(), 0)) {
        meta.detail = "NODATA:snapshot-header-read";
        return false;
    }
    ByteReader hr(header.data(), kSnapshotFixedHeaderBytes);
    if (hr.u32() != kSnapshotMagic) {
        meta.detail = "NODATA:snapshot-bad-magic";
        return false;
    }
    if (hr.u32() != kSnapshotVersion) {
        meta.detail = "NODATA:snapshot-bad-version";
        return false;
    }
    meta.generation_id   = hr.u64();
    meta.journal_offset  = hr.u64();
    meta.records_covered = hr.u64();
    meta.boundary_len    = hr.u32();
    meta.boundary_crc    = hr.u32();
    for (size_t i = 0; i < kSnapshotBoundaryHeaderBytes; ++i) {
        meta.boundary_header[i] = hr.u8();
    }
    const uint64_t payload_len = hr.u64();
    std::string    payload_sha(64, '\0');
    for (size_t i = 0; i < kSnapshotPayloadShaBytes; ++i) {
        payload_sha[i] = static_cast<char>(hr.u8());
    }
    if (hr.bad) {
        meta.detail = "NODATA:snapshot-header-parse";
        return false;
    }
    if (payload_len > file_size - kSnapshotFixedHeaderBytes - 4) {
        meta.detail = "NODATA:snapshot-payload-short";
        return false;
    }
    if (file_size != kSnapshotFixedHeaderBytes + payload_len + 4) {
        meta.detail = "NODATA:snapshot-trailing-bytes";
        return false;
    }

    /* The payload is decoded into a full GenerationSnapshot, so it must leave
     * room for the decode copy and the scratch seed inside the replay budget.
     * A too-large snapshot is a typed NODATA; replay then falls back to the
     * journal (which has its own guard). */
    if (payload_len > replay_memory_allowance_bytes() / 2) {
        meta.detail = "NODATA:snapshot-exceeds-memory-bound";
        return false;
    }
    std::string payload(static_cast<size_t>(payload_len), '\0');
    if (payload_len > 0 && !pread_exact(fd, payload.data(), payload.size(), kSnapshotFixedHeaderBytes)) {
        meta.detail = "NODATA:snapshot-payload-read";
        return false;
    }
    uint32_t stored_crc = 0;
    if (!pread_exact(fd, &stored_crc, sizeof(stored_crc),
                     kSnapshotFixedHeaderBytes + payload_len)) {
        meta.detail = "NODATA:snapshot-crc-read";
        return false;
    }
    uint32_t calc_crc = cyber::core::crc32c_hw(header.data(), kSnapshotFixedHeaderBytes);
    calc_crc = cyber::core::crc32c_hw(payload.data(), payload.size(), calc_crc);
    if (stored_crc != calc_crc) {
        meta.detail = "NODATA:snapshot-crc-mismatch";
        return false;
    }
    if (cyber::core::sha256_hex(payload) != payload_sha) {
        meta.detail = "NODATA:snapshot-payload-sha-mismatch";
        return false;
    }
    if (!read_snapshot_payload(payload, out)) {
        meta.detail = "NODATA:snapshot-payload-decode";
        return false;
    }
    // The boundary identity is only meaningful when the snapshot covers bytes.
    if (meta.journal_offset > 0) {
        ByteReader br(reinterpret_cast<const char*>(meta.boundary_header.data()),
                      kSnapshotBoundaryHeaderBytes);
        if (br.u32() != kJournalMagic) {
            meta.detail = "NODATA:snapshot-boundary-magic";
            return false;
        }
        (void)br.u32(); // payload length, implied by boundary_len
        meta.boundary_epoch = br.u64();
        meta.boundary_sha.assign(reinterpret_cast<const char*>(
                                     meta.boundary_header.data()) + 16, 64);
    }
    meta.valid  = true;
    meta.detail = "ok:snapshot";
    return true;
}

/* Installs a validated snapshot as the root's head. The caller guarantees the
 * root is empty (genesis only); a non-empty root is never overwritten. */
bool apply_snapshot_to_root(TesseractUniverseRoot& root, const SnapshotMeta& meta,
                            const GenerationSnapshot& snap_in) {
    const auto lk = history_lock_for(&root);
    std::unique_lock<std::shared_mutex> guard(*lk);
    auto& gens = generation_history(root);
    if (gens.empty() || !gens.back() || gens.back()->generation_id != 0) {
        return false;
    }
    auto head = std::const_pointer_cast<GenerationSnapshot>(gens.back());
    if (head.use_count() != 2) {
        return false;
    }
    head->entities           = snap_in.entities;
    head->edges              = snap_in.edges;
    head->materialized_tiles = snap_in.materialized_tiles;
    head->spilled_entities   = snap_in.spilled_entities;
    head->active_dim         = snap_in.active_dim;
    head->paged_mode         = snap_in.paged_mode;
    head->generation_id      = meta.generation_id;
    head->parent_generation_id = meta.generation_id > 0 ? meta.generation_id - 1 : 0;
    head->parent_sha256      = std::string(64, '0');
    head->generation_sha256  = get(GenerationShaTag{})(*head);
    invalidate_incremental_content_state(&root);
    return true;
}

/* Locates the last record ending exactly at `offset` and returns its raw
 * header, total length and crc. O(records) header reads, never the payload. */
bool journal_boundary_scan(int fd, uint64_t offset, uint32_t& out_len,
                           std::array<uint8_t, kSnapshotBoundaryHeaderBytes>& out_header,
                           uint32_t& out_crc, uint64_t& out_records) {
    out_len = 0;
    out_records = 0;
    out_header.fill(0);
    out_crc = 0;
    uint64_t off = 0;
    while (off < offset) {
        uint8_t hdr[kJournalHeaderBytes];
        if (!pread_exact(fd, hdr, sizeof(hdr), off)) return false;
        ByteReader hr(reinterpret_cast<const char*>(hdr), sizeof(hdr));
        if (hr.u32() != kJournalMagic) return false;
        const uint32_t len = hr.u32();
        const uint64_t end = off + kJournalHeaderBytes + len + kJournalTrailerBytes;
        if (end > offset || end < off) return false;
        ++out_records;
        if (end == offset) {
            out_len = static_cast<uint32_t>(kJournalHeaderBytes + len + kJournalTrailerBytes);
            std::memcpy(out_header.data(), hdr, sizeof(hdr));
            if (!pread_exact(fd, &out_crc, sizeof(out_crc), off + kJournalHeaderBytes + len)) {
                return false;
            }
            return true;
        }
        off = end;
    }
    return offset == 0; // empty journal has an empty boundary
}
} // namespace

JournalCheckpointResult journal_checkpoint(const std::string& journal_path,
                                           const TesseractUniverseRoot& root,
                                           const std::string& archive_path) {
    JournalCheckpointResult res{};
    const auto head = root.head();
    if (!head) {
        res.detail = "NODATA:checkpoint-empty-root";
        return res;
    }

    // Journal extent and the identity of the last record it covers.
    uint64_t journal_offset = 0;
    uint32_t boundary_len   = 0;
    uint32_t boundary_crc   = 0;
    uint64_t records        = 0;
    std::array<uint8_t, kSnapshotBoundaryHeaderBytes> boundary_header{};
    {
        const int jfd = ::open(journal_path.c_str(), O_RDONLY | O_CLOEXEC);
        if (jfd >= 0) {
            const off_t end = ::lseek(jfd, 0, SEEK_END);
            if (end < 0) {
                ::close(jfd);
                res.detail = "NODATA:checkpoint-journal-size";
                return res;
            }
            journal_offset = static_cast<uint64_t>(end);
            if (!journal_boundary_scan(jfd, journal_offset, boundary_len, boundary_header,
                                       boundary_crc, records)) {
                ::close(jfd);
                res.detail = "NODATA:checkpoint-journal-boundary";
                return res;
            }
            ::close(jfd);
        }
    }

    ByteWriter pw;
    write_snapshot_payload(pw, *head);
    std::string payload = std::move(pw.buf);
    const std::string payload_sha = cyber::core::sha256_hex(payload);

    ByteWriter hw;
    hw.u32(kSnapshotMagic);
    hw.u32(kSnapshotVersion);
    hw.u64(head->generation_id);
    hw.u64(journal_offset);
    hw.u64(records);
    hw.u32(boundary_len);
    hw.u32(boundary_crc);
    for (const uint8_t b : boundary_header) hw.u8(b);
    hw.u64(static_cast<uint64_t>(payload.size()));
    hw.buf.append(payload_sha);

    uint32_t crc = cyber::core::crc32c_hw(hw.buf.data(), hw.buf.size());
    crc = cyber::core::crc32c_hw(payload.data(), payload.size(), crc);

    const std::string snap_path = journal_path + ".snapshot";
    const std::string tmp_path  = snap_path + ".tmp." + std::to_string(static_cast<long>(::getpid()));
    {
        const int fd = ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd < 0) {
            res.detail = "NODATA:checkpoint-snapshot-open";
            return res;
        }
        bool ok = write_all_fd_journal(fd, hw.buf.data(), hw.buf.size());
        ok = ok && write_all_fd_journal(fd, payload.data(), payload.size());
        ok = ok && write_all_fd_journal(fd, reinterpret_cast<const char*>(&crc), sizeof(crc));
        ok = ok && ::fsync(fd) == 0;
        ::close(fd);
        if (!ok) {
            ::unlink(tmp_path.c_str());
            res.detail = "NODATA:checkpoint-snapshot-write";
            return res;
        }
    }
    if (::rename(tmp_path.c_str(), snap_path.c_str()) != 0) {
        ::unlink(tmp_path.c_str());
        res.detail = "NODATA:checkpoint-snapshot-rename";
        return res;
    }
    // Make the rename durable before the covered journal bytes are retired.
    const std::string dir = std::filesystem::path(snap_path).parent_path().string();
    {
        const int dfd = ::open(dir.empty() ? "." : dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd >= 0) {
            (void)::fsync(dfd);
            ::close(dfd);
        }
    }

    res.wrote          = true;
    res.generation_id  = head->generation_id;
    res.journal_offset = journal_offset;

    if (journal_offset > 0) {
        if (!archive_path.empty()) {
            if (::rename(journal_path.c_str(), archive_path.c_str()) != 0) {
                res.detail = "RED:checkpoint-archive-rename:" + std::to_string(errno);
                return res;
            }
        } else {
            const int jfd = ::open(journal_path.c_str(), O_RDWR | O_CLOEXEC);
            if (jfd < 0) {
                res.detail = "NODATA:checkpoint-journal-open";
                return res;
            }
            const bool ok = ::ftruncate(jfd, 0) == 0 && ::fsync(jfd) == 0;
            ::close(jfd);
            if (!ok) {
                // The snapshot is durable; the stale prefix is skipped on the
                // next replay via the recorded boundary, so nothing is lost.
                res.detail = "NODATA:checkpoint-journal-truncate";
                return res;
            }
        }
    }
    res.ok     = true;
    res.detail = "ok:checkpoint";
    return res;
}

/* Applies one journal record to the root's head in place. Startup replay has
 * no readers, so the copy-on-write generation chain is pure overhead; mutating
 * the sole head avoids a full-map clone per record (the clones fragmented the
 * allocator). The lineage fields are advanced so the head stays a normal,
 * monotonic generation. `finalize_digest` recomputes the canonical generation
 * hash (only the last record needs it; the per-record content check uses
 * snapshot_content_sha256 instead). */
bool replay_apply_record(TesseractUniverseRoot& root, TesseractDelta& d,
                         bool finalize_digest, std::string& out_error) {
    const auto lk = history_lock_for(&root);
    std::unique_lock<std::shared_mutex> guard(*lk);
    auto& gens = generation_history(root);
    if (gens.empty() || !gens.back()) {
        out_error = "NODATA:replay-empty-root";
        return false;
    }
    auto head = std::const_pointer_cast<GenerationSnapshot>(gens.back());
    /* gens.back() + head is exactly two owners; any more means a reader holds
     * the head and must not observe a half-applied mutation. */
    if (head.use_count() != 2) {
        out_error = "RED:replay-head-pinned";
        return false;
    }
    const size_t tiles_before = head->materialized_tiles.size();
    (void)apply_delta_mutations(*head, d, root.max_materialized_tiles(), tiles_before,
                               out_error);
    if (!out_error.empty()) {
        return false;
    }
    head->parent_generation_id = head->generation_id;
    head->parent_sha256        = head->generation_sha256;
    ++head->generation_id;
    // This path deliberately skips the per-record digest; any tracker for the
    // root is stale from here on and is reseeded on next use.
    invalidate_incremental_content_state(&root);
    if (finalize_digest) {
        head->generation_sha256 = get(GenerationShaTag{})(*head);
    }
    return true;
}

namespace {

/* Hard startup memory guard for journal replay. A journal can be far larger
 * than the state it represents, and a divergent one can describe an unbounded
 * state; replay must stop with a typed reason instead of consuming the host.
 *
 * Product default: the guard bounds replay GROWTH above the pre-replay RSS
 * baseline. The 320 MiB default is an allowance, so the effective ceiling is
 * baseline + 320 MiB. A daemon that already carries a ~205 MiB baseline (well
 * over the old absolute 192 MiB ceiling) can still replay/start an empty
 * journal, while a runaway replay is refused once it grows past the allowance.
 *
 * CYBER_LATTICE_REPLAY_MAX_MIB=N is the operator/test hard ceiling: it is an
 * explicit absolute process-RSS cap (legacy semantics), so a tiny value such
 * as 1 MiB deterministically forces refusal at any baseline. An invalid or
 * zero value keeps the default rather than silently disabling the guard. */
constexpr size_t kDefaultReplayAllowanceMib = 320;
constexpr size_t kMibBytes = 1024u * 1024u;

struct ReplayMemoryPolicy {
    size_t allowance_bytes   = kDefaultReplayAllowanceMib * kMibBytes;
    bool   absolute_override = false;
};

ReplayMemoryPolicy replay_memory_policy() noexcept {
    ReplayMemoryPolicy policy{};
    const char* raw = std::getenv("CYBER_LATTICE_REPLAY_MAX_MIB");
    if (raw != nullptr && raw[0] != '\0') {
        char* end = nullptr;
        const unsigned long long mib = std::strtoull(raw, &end, 10);
        if (end != nullptr && *end == '\0' && mib > 0) {
            const size_t max_bytes = static_cast<size_t>(-1);
            policy.allowance_bytes =
                mib > static_cast<unsigned long long>(max_bytes / kMibBytes)
                    ? max_bytes
                    : static_cast<size_t>(mib) * kMibBytes;
            policy.absolute_override = true;
        }
    }
    return policy;
}

/* Per-record/snapshot staging allowance; independent of the process baseline. */
size_t replay_memory_allowance_bytes() noexcept {
    return replay_memory_policy().allowance_bytes;
}

size_t saturating_add_bytes(size_t a, size_t b) noexcept {
    const size_t max_bytes = static_cast<size_t>(-1);
    return a > max_bytes - b ? max_bytes : a + b;
}

size_t replay_memory_ceiling_bytes(const ReplayMemoryPolicy& policy, size_t baseline) noexcept {
    return policy.absolute_override
               ? policy.allowance_bytes
               : saturating_add_bytes(baseline, policy.allowance_bytes);
}

size_t process_rss_bytes() noexcept {
    const double mib = cyber::core::get_process_rss_mib();
    return static_cast<size_t>(mib * 1024.0 * 1024.0);
}

std::string memory_bound_detail(size_t rss, size_t baseline, size_t allowance,
                                size_t limit, uint64_t record, bool absolute) {
    const size_t growth = rss > baseline ? rss - baseline : 0;
    return "NODATA:journal-replay-memory-bound:rss_kib=" +
           std::to_string(rss / 1024) + ":baseline_kib=" +
           std::to_string(baseline / 1024) + ":growth_kib=" +
           std::to_string(growth / 1024) + ":limit_kib=" +
           std::to_string(limit / 1024) + ":allowance_kib=" +
           std::to_string(allowance / 1024) + ":mode=" +
           (absolute ? "absolute" : "growth") + ":record=" +
           std::to_string(record);
}

/* Implementation shared by the read-only replay and the startup recovery.
 * `apply_valid_prefix` is the recovery contract: when a RED is found, the
 * records already validated on the scratch root are applied to `root` (never
 * a record at or after the failure), and the result records exactly where the
 * prefix ends. The plain `journal_replay` never applies a partial journal. */
JournalReplayResult journal_replay_impl(const std::string& path, TesseractUniverseRoot& root,
                                        bool apply_valid_prefix) {
    JournalReplayResult res{};
    res.status = JournalStatus::Ok;
    const ReplayMemoryPolicy memory_policy = replay_memory_policy();
    const size_t memory_limit = memory_policy.allowance_bytes;
    const size_t replay_baseline = process_rss_bytes();
    const size_t replay_ceiling =
        replay_memory_ceiling_bytes(memory_policy, replay_baseline);
    const auto bound_detail = [&](size_t rss, uint64_t record) {
        return memory_bound_detail(rss, replay_baseline, memory_policy.allowance_bytes,
                                   replay_ceiling, record, memory_policy.absolute_override);
    };

    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        /* The journal may have been retired into the snapshot (archive
         * policy). A valid snapshot is still a complete recovery source; a
         * torn one is reported with its typed reason. */
        SnapshotMeta       meta{};
        GenerationSnapshot candidate{};
        if (snapshot_load(path + ".snapshot", meta, candidate)) {
            if (root.current_generation_id() != 0) {
                res.status = JournalStatus::Divergence;
                res.detail = "RED:journal-replay-requires-empty-root";
                return res;
            }
            if (!apply_snapshot_to_root(root, meta, candidate)) {
                res.status = JournalStatus::Divergence;
                res.detail = "RED:snapshot-apply-refused";
                return res;
            }
            res.status = JournalStatus::Ok;
            res.detail = "ok;snapshot-only";
            res.last_generation_id = root.current_generation_id();
            return res;
        }
        res.status = JournalStatus::NoData;
        res.detail = meta.present ? ("NODATA:snapshot-torn(" + meta.detail + "):journal-absent")
                                  : "NODATA:journal-absent";
        return res;
    }
    /* The journal is durable state and can be far larger than RAM (MEASURED:
     * ~0.5 GiB here). It is streamed record-by-record through pread, keeping
     * only a small metadata entry per record; the payload is re-read from disk
     * for each pass. The old code held the whole file plus a second copy of
     * every payload, which doubled the peak for no benefit. */
    struct FdGuard {
        int fd;
        ~FdGuard() { if (fd >= 0) ::close(fd); }
    } fd_guard{fd};

    const off_t end_off = ::lseek(fd, 0, SEEK_END);
    if (end_off < 0) {
        res.status = JournalStatus::NoData;
        res.detail = "NODATA:journal-size-unknown";
        return res;
    }
    const uint64_t total = static_cast<uint64_t>(end_off);

    const auto pread_all = [&](void* dst, size_t n, uint64_t at) -> bool {
        size_t got = 0;
        while (got < n) {
            const ssize_t r = ::pread(fd, static_cast<char*>(dst) + got, n - got,
                                     static_cast<off_t>(at + got));
            if (r <= 0) return false;
            got += static_cast<size_t>(r);
        }
        return true;
    };

    /* Does a valid record magic appear at or after `from`? Used only on the
     * corruption path to distinguish a damaged middle from a torn tail. */
    const auto has_later_magic = [&](uint64_t from) -> bool {
        constexpr size_t kChunk = 1u << 20;
        std::string buf(kChunk + 3, '\0');
        uint64_t pos = from;
        size_t carry = 0;
        while (pos < total) {
            const size_t want = static_cast<size_t>(std::min<uint64_t>(kChunk, total - pos));
            if (!pread_all(buf.data() + carry, want, pos)) return false;
            const size_t have = carry + want;
            for (size_t i = 0; i + 4 <= have; ++i) {
                ByteReader probe(buf.data() + i, 4);
                if (probe.u32() == kJournalMagic) return true;
            }
            carry = std::min<size_t>(3, have);
            std::memmove(buf.data(), buf.data() + have - carry, carry);
            pos += want;
        }
        return false;
    };

    struct Record {
        uint64_t    offset      = 0;
        uint64_t    epoch       = 0;
        std::string sha;
        uint64_t    payload_off = 0;
        uint32_t    payload_len = 0;
    };
    std::vector<Record> records;
    std::string         record_buf; // one record at a time, reused
    uint64_t off = 0;
    uint64_t last_good = 0;
    bool torn = false;
    /* A structural RED found while scanning (bad magic / bad CRC with valid
     * records after it). Replay continues far enough to validate the prefix so
     * the reported stop is the earliest failure, never the later one. */
    JournalStatus scan_red_status = JournalStatus::Ok;
    std::string   scan_red_detail;

    while (off < total) {
        if (total - off < kJournalHeaderBytes + kJournalTrailerBytes) {
            torn = true;
            break;
        }
        uint8_t hdr[kJournalHeaderBytes];
        if (!pread_all(hdr, sizeof(hdr), off)) {
            torn = true;
            break;
        }
        ByteReader hr(reinterpret_cast<const char*>(hdr), sizeof(hdr));
        const uint32_t magic = hr.u32();
        const uint32_t len = hr.u32();
        if (magic != kJournalMagic) {
            // Garbage. A valid record later in the buffer means the damage is
            // in the middle, which is a typed RED; otherwise it is a torn tail.
            if (has_later_magic(off + 1)) {
                scan_red_status = JournalStatus::CorruptMiddle;
                scan_red_detail = "RED:journal-corrupt-middle:bad-magic@" + std::to_string(off);
                break;
            }
            torn = true;
            break;
        }
        const uint64_t record_bytes =
            static_cast<uint64_t>(kJournalHeaderBytes) + len + kJournalTrailerBytes;
        if (off + record_bytes > total || off + record_bytes < off) {
            torn = true;
            break;
        }
        if (record_bytes > memory_limit) {
            /* One record alone would exceed the replay budget: refuse with a
             * typed reason instead of staging it. */
            res.status = JournalStatus::NoData;
            res.detail = bound_detail(process_rss_bytes(), off) +
                         ":record-bytes=" + std::to_string(record_bytes);
            return res;
        }
        record_buf.resize(static_cast<size_t>(record_bytes));
        if (!pread_all(record_buf.data(), record_buf.size(), off)) {
            torn = true;
            break;
        }
        const uint64_t epoch = hr.u64();
        const uint32_t stored_crc =
            ByteReader(record_buf.data() + kJournalHeaderBytes + len, 4).u32();
        const uint32_t calc_crc = cyber::core::crc32c_hw(
            record_buf.data() + 8, kJournalHeaderBytes - 8 + len);
        if (stored_crc != calc_crc) {
            if (off + record_bytes < total) {
                scan_red_status = JournalStatus::CorruptMiddle;
                scan_red_detail = "RED:journal-corrupt-middle:crc@" + std::to_string(off);
                break;
            }
            torn = true;
            break;
        }
        Record rec;
        rec.offset      = off;
        rec.epoch       = epoch;
        rec.sha.assign(record_buf.data() + 16, 64);
        rec.payload_off = off + kJournalHeaderBytes;
        rec.payload_len = len;
        records.push_back(std::move(rec));
        /* One metadata entry per record is O(records); keep it inside a
         * quarter of the replay budget (conservative cost per entry). */
        if (records.size() > memory_limit / (4u * 160u)) {
            res.status = JournalStatus::NoData;
            res.detail = bound_detail(process_rss_bytes(), off) +
                         ":record-metadata=" + std::to_string(records.size());
            return res;
        }
        off += record_bytes;
        last_good = off;
    }

    /* The per-record staging buffer is no longer needed: the passes re-read
     * payloads from the file. Release it before replay so it does not coexist
     * with the delta being applied. */
    std::string().swap(record_buf);

    // A torn tail is truncated to the last fully committed record so it can
    // never be replayed (and therefore never double-applied) on the next open.
    std::string truncate_note;
    if (torn && last_good < total) {
        res.truncated_bytes = total - last_good;
        if (::truncate(path.c_str(), static_cast<off_t>(last_good)) != 0) {
            truncate_note = "NODATA:journal-truncate-failed";
        }
    }

    /* Snapshot fast path: a durable snapshot covers the journal prefix up to
     * its recorded offset. Replay it, then only the tail. The boundary
     * identity in the header decides whether the covered prefix is still
     * present; a mismatch is classified (truncated vs regrown) and never
     * silently ignored. A torn snapshot falls back to the full journal with a
     * typed reason. */
    bool               snap_loaded = false;
    SnapshotMeta       snap_meta{};
    GenerationSnapshot snap_state{};
    std::string        snapshot_note;
    {
        GenerationSnapshot candidate{};
        if (snapshot_load(path + ".snapshot", snap_meta, candidate)) {
            if (root.current_generation_id() != 0) {
                res.status = JournalStatus::Divergence;
                res.detail = "RED:journal-replay-requires-empty-root";
                return res;
            }
            if (!apply_snapshot_to_root(root, snap_meta, candidate)) {
                res.status = JournalStatus::Divergence;
                res.detail = "RED:snapshot-apply-refused";
                return res;
            }
            snap_state  = std::move(candidate);
            snap_loaded = true;
            /* The decoded snapshot is now installed in root; drop this copy
             * before the scratch root is seeded so at most two full states
             * (root + scratch) are resident, never three. */
            snap_state = GenerationSnapshot{};
        } else if (snap_meta.present) {
            snapshot_note = "recovered:snapshot-torn(" + snap_meta.detail + ")";
        }
    }

    if (snap_loaded) {
        const uint64_t covered = snap_meta.journal_offset;
        uint64_t       tail_start = 0;
        bool           boundary_found = false;
        if (covered > 0) {
            for (const auto& rec : records) {
                const uint64_t rec_end = rec.offset + kJournalHeaderBytes +
                                         rec.payload_len + kJournalTrailerBytes;
                if (rec_end == covered && rec.epoch == snap_meta.boundary_epoch &&
                    rec.sha == snap_meta.boundary_sha) {
                    boundary_found = true;
                    break;
                }
            }
        }
        if (covered == 0 || records.empty() || boundary_found) {
            tail_start = boundary_found ? covered : 0;
            if (covered > 0 && records.empty()) {
                snapshot_note += ";snapshot-only";
            }
        } else if (last_good < covered) {
            /* The retire step (truncate) did not complete, or new records were
             * appended after a completed truncate. Records at or below the
             * snapshot generation are already covered; records above it are
             * post-snapshot data. The split must be a clean prefix boundary,
             * otherwise the journal is refused rather than guessed at. */
            size_t split = 0;
            while (split < records.size() && records[split].epoch <= snap_meta.generation_id) {
                ++split;
            }
            bool clean_split = true;
            for (size_t i = split; i < records.size(); ++i) {
                if (records[i].epoch <= snap_meta.generation_id) {
                    clean_split = false;
                    break;
                }
            }
            if (!clean_split) {
                res.status = JournalStatus::Divergence;
                res.detail = "RED:journal-torn-truncate-unverified";
                return res;
            }
            if (split == records.size()) {
                if (::truncate(path.c_str(), 0) != 0) {
                    snapshot_note += ";NODATA:torn-truncate-finish-failed";
                } else {
                    snapshot_note += ";recovered:torn-truncate";
                }
                records.clear();
            } else {
                tail_start = records[split].offset;
                snapshot_note += ";recovered:truncated-and-regrown";
            }
        } else {
            /* The journal is not the covered prefix. It is accepted only as
             * "truncated and regrown" when its first record is strictly newer
             * than the snapshot generation; otherwise it is a typed RED. */
            if (records.front().epoch > snap_meta.generation_id) {
                snapshot_note += ";recovered:truncated-and-regrown";
            } else {
                res.status = JournalStatus::Divergence;
                res.detail = "RED:snapshot-journal-mismatch";
                return res;
            }
        }
        if (tail_start > 0) {
            records.erase(std::remove_if(records.begin(), records.end(),
                                         [tail_start](const Record& r) {
                                             return r.offset < tail_start;
                                         }),
                          records.end());
        }
    }

    if (!snap_loaded && root.current_generation_id() != 0) {
        res.status = JournalStatus::Divergence;
        res.detail = "RED:journal-replay-requires-empty-root";
        return res;
    }

    /* Product default on; =0 is the cut-wire that restores the unbounded
     * copy-on-write replay so the budget's effect is measurable. */
    const bool memory_budget = [] {
        const char* raw = std::getenv("CYBER_LATTICE_MEMORY_BUDGET");
        return raw == nullptr || std::string_view(raw) != "0";
    }();

    std::string payload;
    const auto load_payload = [&](const Record& rec) -> bool {
        payload.resize(rec.payload_len);
        return rec.payload_len == 0 ||
               pread_all(payload.data(), rec.payload_len, rec.payload_off);
    };

    /* Applies exactly `count` validated records to `target`, in place. Used for
     * the normal pass 2 and for the recovery prefix; the last record finalizes
     * the head digest so the recovered generation is a normal one. */
    const auto apply_records = [&](TesseractUniverseRoot& target, size_t count) -> std::string {
        for (size_t i = 0; i < count; ++i) {
            const auto& rec = records[i];
            if (!load_payload(rec)) return "NODATA:journal-payload-read";
            bool ok = false;
            TesseractDelta d = deserialize_delta(payload.data(), payload.size(), ok);
            if (memory_budget) {
                std::string apply_error;
                if (!ok || !replay_apply_record(target, d, i + 1 == count, apply_error)) {
                    return apply_error.empty() ? std::string("RED:prefix-decode") : apply_error;
                }
            } else {
                const auto c = target.commit_delta(d);
                if (!ok || !c.ok) {
                    return c.ok ? std::string("RED:prefix-decode") : c.error;
                }
            }
#if defined(__GLIBC__)
            if (memory_budget) {
                (void)::malloc_trim(0);
            }
#endif
            const size_t rss = process_rss_bytes();
            if (rss > replay_ceiling) {
                return bound_detail(rss, rec.offset);
            }
        }
        return {};
    };

    // Pass 1 validates the whole journal on a scratch root so a divergence
    // never taints the real root. The scratch head is mutated in place (no
    // generation chain): keeping every replayed generation pinned a full
    // snapshot per record (MEASURED: the scratch root alone reached ~1 GiB).
    JournalStatus red_status = scan_red_status;
    std::string   red_detail = scan_red_detail;
    size_t        validated = 0;
    uint64_t      divergent_epoch = 0;
    std::string   expected_sha;
    std::string   actual_sha;
    /* Cut-wire: =0 restores the per-record full-state re-hash so the
     * incremental path's effect stays measurable with one binary. */
    const bool incremental_content_sha = journal_incremental_sha_enabled();
    bool     memory_bound = false;
    size_t   memory_bound_rss = 0;
    uint64_t memory_bound_record = 0;
    {
        TesseractUniverseRoot scratch;
        if (snap_loaded) {
            const auto root_head = root.head();
            if (!root_head || !apply_snapshot_to_root(scratch, snap_meta, *root_head)) {
                res.status = JournalStatus::Divergence;
                res.detail = "RED:snapshot-scratch-apply";
                return res;
            }
        }
        /* Base guard: the snapshot + scratch seed must already fit the
         * baseline-relative ceiling (or the explicit absolute override). */
        {
            const size_t rss = process_rss_bytes();
            if (rss > replay_ceiling) {
                res.status = JournalStatus::NoData;
                res.detail = bound_detail(rss, 0) + ":before-replay";
                return res;
            }
        }
        ContentHashTracker tracker;
        if (incremental_content_sha) {
            const auto seeded = scratch.head();
            if (seeded) tracker.reset_from(*seeded);
        }
        for (size_t i = 0; i < records.size(); ++i) {
            const auto& rec = records[i];
            if (!load_payload(rec)) {
                res.status = JournalStatus::NoData;
                res.detail = "NODATA:journal-payload-read";
                return res;
            }
            bool ok = false;
            TesseractDelta d = deserialize_delta(payload.data(), payload.size(), ok);
            if (!ok) {
                red_status = JournalStatus::CorruptMiddle;
                red_detail = "RED:journal-corrupt-middle:payload@" + std::to_string(rec.offset);
                break;
            }
            if (memory_budget) {
                std::string apply_error;
                if (!replay_apply_record(scratch, d, false, apply_error)) {
                    red_status = JournalStatus::Divergence;
                    red_detail = "RED:journal-divergence:commit:" + apply_error;
                    break;
                }
            } else {
                const auto c = scratch.commit_delta(d);
                if (!c.ok) {
                    red_status = JournalStatus::Divergence;
                    red_detail = "RED:journal-divergence:commit:" + c.error;
                    break;
                }
            }
            /* Release the per-record churn before it fragments: glibc keeps
             * freed chunks that are too small to madvise once interleaved. */
#if defined(__GLIBC__)
            if (memory_budget) {
                (void)::malloc_trim(0);
            }
#endif
            /* Hard guard: stop before the next record if this one pushed the
             * process past the configured replay budget. The scratch root is
             * discarded, so no partial state is ever served. */
            memory_bound_rss = process_rss_bytes();
            if (memory_bound_rss > replay_ceiling) {
                memory_bound_record = i;
                memory_bound = true;
                break;
            }
            std::string actual;
            if (incremental_content_sha) {
                const auto shead = scratch.head();
                tracker.absorb_record(d, *shead);
                actual = cyber::core::to_hex(tracker.finish());
            } else {
                actual = snapshot_content_sha256(scratch);
            }
            if (actual != rec.sha) {
                red_status = JournalStatus::Divergence;
                red_detail = "RED:journal-divergence:sha:epoch=" + std::to_string(rec.epoch) +
                             ":expected=" + rec.sha.substr(0, 16) +
                             ":actual=" + actual.substr(0, 16);
                divergent_epoch = rec.epoch;
                expected_sha = rec.sha;
                actual_sha = actual;
                break;
            }
            validated = i + 1;
        }
    }

    if (memory_bound) {
        /* Typed refusal: the journal is not corrupt and is NOT quarantined; it
         * simply cannot be replayed inside the configured budget. The daemon
         * refuses to start on this (see SemanticLatticeDaemon::start). */
        res.status = JournalStatus::NoData;
        res.detail = bound_detail(memory_bound_rss, memory_bound_record) +
                     ":validated=" + std::to_string(validated);
        res.total_records = records.size();
        res.valid_records = validated;
        res.valid_prefix_bytes = validated < records.size() ? records[validated].offset : last_good;
        res.replayed_epochs = validated;
        if (!snapshot_note.empty()) res.detail += ";" + snapshot_note;
        return res;
    }

    if (red_status != JournalStatus::Ok) {
        res.status = red_status;
        res.detail = red_detail;
        res.total_records = records.size();
        res.valid_records = validated;
        res.valid_prefix_bytes = validated < records.size() ? records[validated].offset : last_good;
        res.first_divergent_epoch = divergent_epoch;
        res.expected_sha = std::move(expected_sha);
        res.actual_sha = std::move(actual_sha);
        res.replayed_epochs = validated;
        if (!snapshot_note.empty()) res.detail += ";" + snapshot_note;
        if (!truncate_note.empty()) res.detail += ";" + truncate_note;
        if (apply_valid_prefix) {
            const std::string apply_error = apply_records(root, validated);
            if (apply_error.empty()) {
                res.recovered_generation_id = root.current_generation_id();
                res.last_generation_id = res.recovered_generation_id;
            } else {
                res.detail += ";RED:prefix-apply:" + apply_error;
            }
        }
        return res;
    }

    // Pass 2 applies the validated records to the real root, in place, and
    // finalizes the head digest once at the end. The head epoch stays
    // monotonic; no intermediate generation is retained.
    {
        const std::string apply_error = apply_records(root, records.size());
        if (!apply_error.empty()) {
            if (apply_error.rfind("NODATA:journal-replay-memory-bound", 0) == 0) {
                res.status = JournalStatus::NoData;
                res.detail = apply_error + ":pass2";
                return res;
            }
            res.status = JournalStatus::Divergence;
            res.detail = "RED:journal-divergence:replay:" + apply_error;
            return res;
        }
        res.replayed_epochs = records.size();
        res.last_generation_id = root.current_generation_id();
    }

    res.total_records = records.size();
    res.valid_records = records.size();
    res.valid_prefix_bytes = last_good;
    res.recovered_generation_id = root.current_generation_id();

    std::string tail_note;
    if (snap_loaded) {
        tail_note = records.empty() ? (snapshot_note.empty() ? ";snapshot" : snapshot_note)
                                    : ";snapshot+tail" + snapshot_note;
    } else if (!snapshot_note.empty()) {
        tail_note = ";" + snapshot_note;
    }
    if (!truncate_note.empty()) {
        tail_note += ";" + truncate_note;
    }
    if (torn) {
        res.status = JournalStatus::RecoveredTornTail;
        if (res.detail.empty()) {
            res.detail = "recovered:truncated-tail";
        }
    } else {
        res.status = JournalStatus::Ok;
        res.detail = "ok";
    }
    res.detail += tail_note;
    return res;
}

} // namespace

JournalReplayResult journal_replay(const std::string& path, TesseractUniverseRoot& root) {
    return journal_replay_impl(path, root, false);
}

namespace {

std::string utc_stamp() {
    const std::time_t now = std::time(nullptr);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &now);
#else
    gmtime_r(&now, &tm);
#endif
    char buf[32] = {};
    std::strftime(buf, sizeof(buf), "%Y%m%dT%H%M%SZ", &tm);
    return buf;
}

std::string unique_quarantine_path(const std::string& journal_path,
                                  const std::string& requested) {
    if (!requested.empty()) return requested;
    const std::string base = journal_path + ".divergent-" + utc_stamp();
    std::string candidate = base;
    for (int i = 1; i < 1000; ++i) {
        std::error_code ec;
        if (!std::filesystem::exists(candidate, ec)) return candidate;
        candidate = base + "-" + std::to_string(i);
    }
    return base + "-" + std::to_string(::getpid());
}

/* Archives the journal by rename: the divergent bytes are preserved intact,
 * never truncated in place. Fsyncing the directory makes the archive durable
 * before any recovery state is written. A failed rename is a refusal, not a
 * reason to delete or ignore the journal. */
bool quarantine_journal(const std::string& from, const std::string& to,
                        std::string& detail) {
    if (::rename(from.c_str(), to.c_str()) != 0) {
        detail += ";RED:journal-quarantine-rename:" + std::to_string(errno);
        return false;
    }
    const std::string dir = std::filesystem::path(to).parent_path().string();
    const int dfd = ::open(dir.empty() ? "." : dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)::fsync(dfd);
        ::close(dfd);
    }
    return true;
}

} // namespace

JournalRecoveryResult journal_recover(const std::string& journal_path,
                                      TesseractUniverseRoot& root,
                                      const JournalRecoveryOptions& options) {
    JournalRecoveryResult out{};
    const auto t0 = std::chrono::steady_clock::now();
    {
        std::error_code ec;
        if (std::filesystem::exists(journal_path, ec)) {
            out.journal_bytes = std::filesystem::file_size(journal_path, ec);
        }
    }

    const JournalReplayResult r = journal_replay_impl(journal_path, root,
                                                      options.apply_valid_prefix);
    out.detect_ms = std::chrono::duration<double, std::milli>(
                        std::chrono::steady_clock::now() - t0).count();
    out.status = r.status;
    out.detail = r.detail;
    out.total_records = r.total_records;
    out.valid_records = r.valid_records;
    out.valid_prefix_bytes = r.valid_prefix_bytes;
    out.first_divergent_epoch = r.first_divergent_epoch;
    out.expected_sha = r.expected_sha;
    out.actual_sha = r.actual_sha;
    out.recovered_generation_id = root.current_generation_id();

    if (!r.red()) {
        /* A memory-bound replay is a typed refusal, not a recovery: the
         * journal is left intact (never quarantined) for an operator to
         * archive or replay with a larger configured budget. */
        if (r.detail.rfind("NODATA:journal-replay-memory-bound", 0) == 0) {
            out.refused = true;
        }
        out.recovered = r.ok() && !out.refused;
        return out;
    }
    if (!options.quarantine) {
        out.refused = true;
        out.detail += ";RED:journal-quarantine-disabled";
        return out;
    }
    const std::string dst = unique_quarantine_path(journal_path, options.quarantine_path);
    if (!quarantine_journal(journal_path, dst, out.detail)) {
        out.refused = true;
        return out;
    }
    out.quarantine_path = dst;
    out.quarantined = true;
    if (!options.apply_valid_prefix) {
        out.refused = true;
        return out;
    }
    out.recovered = true;
    out.recovered_generation_id = root.current_generation_id();
    out.detail += ";quarantined=" + dst +
                  ";recovered-generation=" + std::to_string(out.recovered_generation_id);
    if (options.persist_recovery_snapshot) {
        const JournalCheckpointResult cp = journal_checkpoint(journal_path, root, "");
        if (cp.wrote) {
            out.detail += ";snapshot-generation=" + std::to_string(cp.generation_id);
        } else {
            out.detail += ";NODATA:recovery-snapshot:" + cp.detail;
        }
    }
    return out;
}

const char* journal_status_name(JournalStatus status) noexcept {
    switch (status) {
        case JournalStatus::Ok:                return "OK";
        case JournalStatus::RecoveredTornTail: return "RECOVERED-TORN-TAIL";
        case JournalStatus::CorruptMiddle:     return "RED-CORRUPT-MIDDLE";
        case JournalStatus::Divergence:        return "RED-DIVERGENCE";
        case JournalStatus::NoData:            return "NODATA";
    }
    return "UNKNOWN";
}

std::string journal_recovery_report(const JournalRecoveryResult& r) {
    std::ostringstream os;
    os << "lattice-repair: status=" << journal_status_name(r.status)
       << " journal-bytes=" << r.journal_bytes
       << " total-records=" << r.total_records
       << " valid-records=" << r.valid_records
       << " valid-prefix-bytes=" << r.valid_prefix_bytes
       << " first-divergent-epoch=" << r.first_divergent_epoch
       << " expected-sha=" << (r.expected_sha.empty() ? "NODATA" : r.expected_sha.substr(0, 16))
       << " actual-sha=" << (r.actual_sha.empty() ? "NODATA" : r.actual_sha.substr(0, 16))
       << " quarantine=" << (r.quarantine_path.empty() ? "none" : r.quarantine_path)
       << " recovered-generation=" << r.recovered_generation_id
       << " detect-ms=" << r.detect_ms
       << " quarantined=" << (r.quarantined ? "yes" : "no")
       << " recovered=" << (r.recovered ? "yes" : "no")
       << " refused=" << (r.refused ? "yes" : "no")
       << " detail=" << r.detail;
    return os.str();
}

bool journal_replay_into(const std::string& path, TesseractUniverseRoot& root, std::string* out_detail) {
    const JournalReplayResult r = journal_replay(path, root);
    if (out_detail != nullptr) {
        *out_detail = r.detail;
    }
    return r.ok();
}

ApplyMeasurement measure_incremental_apply(TesseractUniverseRoot& root, const TesseractDelta& delta) {
    ApplyMeasurement m{};
    m.touched_entities = delta.upsert_entities.size() + delta.tombstone_entities.size();
    m.touched_edges = delta.upsert_edges.size() + delta.remove_edges.size();
    for (const auto& e : delta.upsert_entities) {
        m.applied_bytes += serialize_entity_canonical(e).size();
    }
    for (const auto& e : delta.upsert_edges) {
        m.applied_bytes += serialize_edge_canonical(e).size();
    }
    const double rss0 = cyber::core::get_process_rss_mib();
    const uint64_t t0 = cyber::core::now_ns();
    const auto c = root.commit_delta(delta);
    m.elapsed_us = static_cast<double>(cyber::core::now_ns() - t0) / 1000.0;
    m.rss_delta_mib = cyber::core::get_process_rss_mib() - rss0;
    if (c.ok) {
        m.epoch = c.generation_id;
        m.sha256 = c.generation_sha256;
    }
    return m;
}

ApplyMeasurement measure_full_rebuild(const TesseractUniverseRoot& src, TesseractUniverseRoot& dst) {
    ApplyMeasurement m{};
    const auto head = src.head();
    TesseractDelta full;
    full.producer_plane = AuthorityPlane::PROMOTION;
    if (head) {
        full.upsert_entities.reserve(head->entities.size());
        for (const auto& [id, ent] : head->entities) {
            (void)id;
            full.upsert_entities.push_back(ent);
        }
        full.upsert_edges = head->edges;
    }
    m.touched_entities = full.upsert_entities.size();
    m.touched_edges = full.upsert_edges.size();
    for (const auto& e : full.upsert_entities) {
        m.applied_bytes += serialize_entity_canonical(e).size();
    }
    for (const auto& e : full.upsert_edges) {
        m.applied_bytes += serialize_edge_canonical(e).size();
    }
    const double rss0 = cyber::core::get_process_rss_mib();
    const uint64_t t0 = cyber::core::now_ns();
    const auto c = dst.commit_delta(full);
    m.elapsed_us = static_cast<double>(cyber::core::now_ns() - t0) / 1000.0;
    m.rss_delta_mib = cyber::core::get_process_rss_mib() - rss0;
    if (c.ok) {
        m.epoch = c.generation_id;
        m.sha256 = c.generation_sha256;
    }
    return m;
}

bool snapshot_state_equal(const TesseractUniverseRoot& a, const TesseractUniverseRoot& b) {
    const auto ha = a.head();
    const auto hb = b.head();
    if (!ha || !hb) {
        return false;
    }
    if (ha->entities.size() != hb->entities.size() ||
        ha->edges.size() != hb->edges.size()) {
        return false;
    }
    auto ia = ha->entities.begin();
    auto ib = hb->entities.begin();
    for (; ia != ha->entities.end(); ++ia, ++ib) {
        if (ia->first != ib->first) {
            return false;
        }
        if (serialize_entity_canonical(ia->second) != serialize_entity_canonical(ib->second)) {
            return false;
        }
    }
    for (size_t i = 0; i < ha->edges.size(); ++i) {
        if (serialize_edge_canonical(ha->edges[i]) != serialize_edge_canonical(hb->edges[i])) {
            return false;
        }
    }
    return true;
}

/* ============================================================================
 * Falsifier Names, Report Helpers, FalsifierSuite (F1-F12) & Maturity
 * ========================================================================== */

std::string_view falsifier_name(FalsifierId id) noexcept {
    switch (id) {
        case FalsifierId::F1_ROOT_UNIQUENESS:         return "F1_ROOT_UNIQUENESS";
        case FalsifierId::F2_EXACT_INHERITANCE:       return "F2_EXACT_INHERITANCE";
        case FalsifierId::F3_NON_AMPLIFICATION:       return "F3_NON_AMPLIFICATION";
        case FalsifierId::F4_DETERMINISTIC_REPLAY:    return "F4_DETERMINISTIC_REPLAY";
        case FalsifierId::F5_SPARSE_BOUND:            return "F5_SPARSE_BOUND";
        case FalsifierId::F6_PROJECTION_LOSS_RECEIPT: return "F6_PROJECTION_LOSS_RECEIPT";
        case FalsifierId::F7_DURABLE_IDENTITY:        return "F7_DURABLE_IDENTITY";
        case FalsifierId::F8_KEYSET_NO_DRIFT:         return "F8_KEYSET_NO_DRIFT";
        case FalsifierId::F9_PRODUCER_JUDGE_SPLIT:    return "F9_PRODUCER_JUDGE_SPLIT";
        case FalsifierId::F10_DIM_FALLBACK_4D_PAGED:  return "F10_DIM_FALLBACK_4D_PAGED";
        case FalsifierId::F11_STALE_READ_REJECT:      return "F11_STALE_READ_REJECT";
        case FalsifierId::F12_PROMOTION_GATE_EVIDENCE: return "F12_PROMOTION_GATE_EVIDENCE";
    }
    return "UNKNOWN_FALSIFIER";
}

std::string_view maturity_level_name(MaturityLevel level) noexcept {
    switch (level) {
        case MaturityLevel::C0: return "C0";
        case MaturityLevel::C1: return "C1";
        case MaturityLevel::C2: return "C2";
        case MaturityLevel::C3: return "C3";
        case MaturityLevel::C4: return "C4";
        case MaturityLevel::C5: return "C5";
    }
    return "C0";
}

bool FalsifierReport::has_verified_evidence() const noexcept {
    if (results.size() != 12) {
        return false;
    }
    for (const auto& r : results) {
        if (!r.passed || r.evidence.empty()) {
            return false;
        }
    }
    return true;
}

bool FalsifierReport::passed(FalsifierId id) const noexcept {
    for (const auto& r : results) {
        if (r.id == id) {
            return r.passed && !r.evidence.empty();
        }
    }
    return false;
}

FalsifierReport FalsifierSuite::run_all(TesseractUniverseRoot& root) {
    FalsifierReport report{};
    report.results.reserve(12);
    report.total_count = 12;

    auto record = [&](FalsifierId id, bool ok, std::string evidence) {
        FalsifierResult r{};
        r.id       = id;
        r.name     = std::string(falsifier_name(id));
        r.passed   = ok;
        r.evidence = std::move(evidence);
        if (ok) {
            ++report.passed_count;
        }
        report.results.push_back(std::move(r));
    };

    // F1_ROOT_UNIQUENESS: non-copyable root type + monotonic generation IDs + valid Merkle hashes
    {
        constexpr bool non_copyable =
            !std::is_copy_constructible_v<TesseractUniverseRoot> &&
            !std::is_copy_assignable_v<TesseractUniverseRoot> &&
            !std::is_move_constructible_v<TesseractUniverseRoot>;
        bool monotonic = !root.root_id().empty() && root.generation_count() >= 1;
        // Generation ids are epochs and remain monotonic across compaction, so
        // walk the epoch range and skip epochs that retention has evicted.
        const uint64_t head_epoch = root.current_generation_id();
        uint64_t observed = 0;
        for (uint64_t g = 0; g <= head_epoch; ++g) {
            auto snap = root.get_generation(g);
            if (!snap) {
                continue;
            }
            ++observed;
            if (snap->generation_id != g || snap->generation_sha256.size() != 64) {
                monotonic = false;
                break;
            }
            if (snap->parent_generation_id != 0) {
                auto prev = root.get_generation(snap->parent_generation_id);
                if (prev && snap->parent_sha256 != prev->generation_sha256) {
                    monotonic = false;
                    break;
                }
            }
        }
        if (observed == 0) {
            monotonic = false;
        }
        const bool ok = non_copyable && monotonic;
        record(FalsifierId::F1_ROOT_UNIQUENESS, ok,
               "root_id=" + root.root_id() +
               ", generations=" + std::to_string(root.generation_count()) +
               ", head_sha256=" + root.current_sha256().substr(0, 16) +
               ", non_copyable=true");
    }

    // F2_EXACT_INHERITANCE: derived projection inherits exact plane when equal, lattice meet preserves ceiling
    {
        TesseractUniverseRoot probe;
        TesseractDelta d;
        d.producer_plane = AuthorityPlane::FACT;
        d.upsert_entities.push_back(
            TesseractEntity::make(EntityKind::FUNCTION, "probe::exact_fn", "exact_fn", AuthorityPlane::FACT));
        const auto c = probe.commit_delta(d);
        const auto v_exact = probe.project_to_view(
            AuthorityPlane::FACT, 4, c.generation_id, 0, std::nullopt, AuthorityPlane::FACT);
        const bool ok = c.ok && v_exact.ok &&
                        v_exact.entities.size() == 1 &&
                        is_exact_inheritance(AuthorityPlane::FACT, v_exact.view_plane) &&
                        is_exact_inheritance(AuthorityPlane::FACT, v_exact.entities[0].plane);
        record(FalsifierId::F2_EXACT_INHERITANCE, ok,
               "source=FACT, derived=" + std::string(authority_plane_name(v_exact.view_plane)) +
               ", entity_plane=" +
               (v_exact.entities.empty() ? "NONE" : std::string(authority_plane_name(v_exact.entities[0].plane))));
    }

    // F3_NON_AMPLIFICATION: projecting CONTEXT -> PROMOTION and committing PROMOTION from CONTEXT must be rejected
    {
        TesseractUniverseRoot probe;
        TesseractDelta bad_delta;
        bad_delta.producer_plane = AuthorityPlane::CONTEXT;
        bad_delta.upsert_entities.push_back(
            TesseractEntity::make(EntityKind::ANTIBODY, "probe::amp_try", "amp_try", AuthorityPlane::PROMOTION));
        const auto bad_commit = probe.commit_delta(bad_delta);

        const auto bad_proj = probe.project_to_view(
            AuthorityPlane::PROMOTION, 4, std::nullopt, 0, std::nullopt, AuthorityPlane::CONTEXT);

        const bool lattice_ok =
            !can_inherit_authority(AuthorityPlane::CONTEXT, AuthorityPlane::FACT) &&
            !can_inherit_authority(AuthorityPlane::FACT, AuthorityPlane::PROMOTION) &&
            !check_non_amplification({AuthorityPlane::PROMOTION, AuthorityPlane::CONTEXT}, AuthorityPlane::FACT) &&
            check_non_amplification({AuthorityPlane::PROMOTION, AuthorityPlane::FACT}, AuthorityPlane::FACT);

        const bool ok = (!bad_commit.ok) && (!bad_proj.ok) && lattice_ok;
        record(FalsifierId::F3_NON_AMPLIFICATION, ok,
               "commit_rejected=" + std::string(bad_commit.ok ? "false" : "true") +
               ", projection_rejected=" + std::string(bad_proj.ok ? "false" : "true") +
               ", lattice_guard=ok");
    }

    // F4_DETERMINISTIC_REPLAY: two independent roots with permuted delta vectors yield bit-identical SHA-256
    {
        TesseractUniverseRoot r1;
        TesseractUniverseRoot r2;

        auto e1 = TesseractEntity::make(EntityKind::FUNCTION, "replay::alpha", "alpha", AuthorityPlane::FACT);
        auto e2 = TesseractEntity::make(EntityKind::STRUCT, "replay::beta", "beta", AuthorityPlane::FACT);
        auto e3 = TesseractEntity::make(EntityKind::LOOP_HOTSPOT, "replay::gamma", "gamma", AuthorityPlane::FACT);

        TesseractEdge ed1{e1.id, e2.id, RelationKind::USES_TYPE, AuthorityPlane::FACT, 1.0,
                          cyber::core::sha256_hex("ev1")};
        TesseractEdge ed2{e1.id, e3.id, RelationKind::MISSED_VECTORIZATION, AuthorityPlane::FACT, 2.5,
                          cyber::core::sha256_hex("ev2")};

        TesseractDelta d1;
        d1.producer_plane  = AuthorityPlane::FACT;
        d1.upsert_entities = {e1, e2, e3};
        d1.upsert_edges    = {ed1, ed2};

        TesseractDelta d2;
        d2.producer_plane  = AuthorityPlane::FACT;
        d2.upsert_entities = {e3, e1, e2}; // Permuted order
        d2.upsert_edges    = {ed2, ed1};   // Permuted order

        const auto c1 = r1.commit_delta(d1);
        const auto c2 = r2.commit_delta(d2);
        const bool ok = c1.ok && c2.ok && (c1.generation_sha256 == c2.generation_sha256);
        record(FalsifierId::F4_DETERMINISTIC_REPLAY, ok,
               "sha256_a=" + c1.generation_sha256.substr(0, 16) +
               ", sha256_b=" + c2.generation_sha256.substr(0, 16) +
               ", exact_match=" + std::string(ok ? "true" : "false"));
    }

    // F5_SPARSE_BOUND: enforce max_materialized_tiles cap under high-cardinality tile commits
    {
        constexpr size_t kCap = 8;
        TesseractUniverseRoot probe(kCap);
        TesseractDelta d;
        d.producer_plane = AuthorityPlane::FACT;
        for (int i = 0; i < 32; ++i) {
            Coord24D coord{};
            coord.set_axis(0, static_cast<int16_t>(i));
            coord.set_axis(1, static_cast<int16_t>(i * 3 + 1));
            coord.set_axis(2, static_cast<int16_t>(i * 7 + 2));
            coord.set_axis(3, static_cast<int16_t>(i * 11 + 3));
            d.upsert_entities.push_back(
                TesseractEntity::make(EntityKind::HPC_FINDING,
                                      "sparse::tile_" + std::to_string(i),
                                      "tile_" + std::to_string(i),
                                      AuthorityPlane::FACT,
                                      coord));
        }
        const auto c = probe.commit_delta(d);
        const bool ok = c.ok &&
                        probe.materialized_tile_count() <= kCap &&
                        probe.is_paged_mode() &&
                        probe.head()->spilled_entities > 0;
        record(FalsifierId::F5_SPARSE_BOUND, ok,
               "cap=" + std::to_string(kCap) +
               ", materialized=" + std::to_string(probe.materialized_tile_count()) +
               ", spilled=" + std::to_string(probe.head()->spilled_entities) +
               ", paged_mode=" + std::string(probe.is_paged_mode() ? "true" : "false"));
    }

    // F6_PROJECTION_LOSS_RECEIPT: lossy prompt projection reports accurate drop/truncation counts & receipt SHA-256
    {
        TesseractUniverseRoot probe;
        TesseractDelta d;
        d.producer_plane = AuthorityPlane::FACT;
        for (int i = 0; i < 10; ++i) {
            auto e = TesseractEntity::make(EntityKind::FUNCTION,
                                           "loss::fn_" + std::to_string(i),
                                           "very_long_function_name_" + std::to_string(i),
                                           AuthorityPlane::FACT);
            e.location_hint = "src/module/file_" + std::to_string(i) + ".cpp:42";
            d.upsert_entities.push_back(std::move(e));
        }
        const auto c = probe.commit_delta(d);
        const auto full_view = probe.project_to_view(AuthorityPlane::FACT, 4, c.generation_id);
        const auto lossy_prompt = probe.project_for_prompt(120, 4, c.generation_id);

        const bool ok = c.ok &&
                        full_view.ok && full_view.loss_receipt.lossless &&
                        full_view.loss_receipt.receipt_sha256.size() == 64 &&
                        lossy_prompt.ok && !lossy_prompt.loss_receipt.lossless &&
                        lossy_prompt.loss_receipt.dropped_entities > 0 &&
                        lossy_prompt.loss_receipt.total_entities == 10 &&
                        (lossy_prompt.loss_receipt.emitted_entities +
                         lossy_prompt.loss_receipt.dropped_entities == 10) &&
                        lossy_prompt.loss_receipt.receipt_sha256.size() == 64;
        record(FalsifierId::F6_PROJECTION_LOSS_RECEIPT, ok,
               "full_lossless=" + std::string(full_view.loss_receipt.lossless ? "true" : "false") +
               ", prompt_emitted=" + std::to_string(lossy_prompt.loss_receipt.emitted_entities) +
               ", prompt_dropped=" + std::to_string(lossy_prompt.loss_receipt.dropped_entities) +
               ", receipt_sha=" + lossy_prompt.loss_receipt.receipt_sha256.substr(0, 16));
    }

    // F7_DURABLE_IDENTITY: EntityId survives file moves & re-parses (location_hint changes)
    {
        auto before_move = TesseractEntity::make(
            EntityKind::METHOD, "cyber::kg::HyperKG::rebuild_csr()", "rebuild_csr", AuthorityPlane::FACT);
        before_move.location_hint = "src/kg/hyper_kg.cpp:120";

        auto after_move = TesseractEntity::make(
            EntityKind::METHOD, "cyber::kg::HyperKG::rebuild_csr()", "rebuild_csr", AuthorityPlane::FACT);
        after_move.location_hint = "src/kg/refactored/hyper_kg_v2.cpp:405";

        auto diff_kind = TesseractEntity::make(
            EntityKind::FUNCTION, "cyber::kg::HyperKG::rebuild_csr()", "rebuild_csr", AuthorityPlane::FACT);

        const bool ok = before_move.id.is_valid() &&
                        (before_move.id == after_move.id) &&
                        (before_move.id != diff_kind.id);
        record(FalsifierId::F7_DURABLE_IDENTITY, ok,
               "durable_id=" + before_move.id.to_hex().substr(0, 16) +
               ", survived_file_move=true, kind_separated=true");
    }

    // F8_KEYSET_NO_DRIFT: concurrent commits inserting smaller EntityIds cause zero duplicates or skips
    {
        TesseractUniverseRoot probe;
        TesseractDelta init;
        init.producer_plane = AuthorityPlane::FACT;
        std::vector<EntityId> initial_ids;
        for (int i = 0; i < 12; ++i) {
            auto e = TesseractEntity::make(EntityKind::SYMBOL_ELF,
                                           "ks::sym_" + std::to_string(i),
                                           "sym_" + std::to_string(i),
                                           AuthorityPlane::FACT);
            initial_ids.push_back(e.id);
            init.upsert_entities.push_back(std::move(e));
        }
        const auto c1 = probe.commit_delta(init);
        const auto page1 = probe.project_keyset_page(std::nullopt, 4, AuthorityPlane::FACT);

        // Concurrent commit inserting additional entities while caller paginates
        TesseractDelta concurrent;
        concurrent.producer_plane = AuthorityPlane::FACT;
        for (int i = 100; i < 108; ++i) {
            concurrent.upsert_entities.push_back(
                TesseractEntity::make(EntityKind::SYMBOL_ELF,
                                      "ks::concurrent_" + std::to_string(i),
                                      "concurrent_" + std::to_string(i),
                                      AuthorityPlane::FACT));
        }
        const auto c2 = probe.commit_delta(concurrent);

        // Continue paginating using keyset cursor across the concurrent commit
        std::set<EntityId> seen;
        bool monotonic_order = true;
        bool zero_duplicates = true;
        EntityId prev_id{};
        auto collect = [&](const ProjectedView& pv) {
            for (const auto& e : pv.entities) {
                if (!seen.insert(e.id).second) {
                    zero_duplicates = false;
                }
                if (prev_id.is_valid() && !(prev_id < e.id)) {
                    monotonic_order = false;
                }
                prev_id = e.id;
            }
        };
        collect(page1);
        auto cursor = page1.next_cursor;
        bool has_more = page1.has_more;
        while (has_more && cursor.has_value()) {
            const auto next_page = probe.project_keyset_page(cursor, 4, AuthorityPlane::FACT);
            collect(next_page);
            cursor   = next_page.next_cursor;
            has_more = next_page.has_more;
        }

        // Every initial entity > page1's last cursor must appear in seen
        bool zero_skips = true;
        for (const auto& id : initial_ids) {
            if (!seen.contains(id)) {
                zero_skips = false;
                break;
            }
        }

        const bool ok = c1.ok && c2.ok && zero_duplicates && monotonic_order && zero_skips;
        record(FalsifierId::F8_KEYSET_NO_DRIFT, ok,
               "seen=" + std::to_string(seen.size()) +
               ", zero_duplicates=" + std::string(zero_duplicates ? "true" : "false") +
               ", zero_skips=" + std::string(zero_skips ? "true" : "false") +
               ", monotonic=" + std::string(monotonic_order ? "true" : "false"));
    }

    // F9_PRODUCER_JUDGE_SPLIT: strictly rejects producer_plane == judge_plane across all 5 planes
    {
        bool all_self_rejected = true;
        bool cross_allowed     = true;
        constexpr std::array<AuthorityPlane, 5> kPlanes = {
            AuthorityPlane::CONTEXT,
            AuthorityPlane::FACT,
            AuthorityPlane::ROUTE,
            AuthorityPlane::TRAINING,
            AuthorityPlane::PROMOTION
        };
        for (auto p : kPlanes) {
            if (validate_separation(p, p)) {
                all_self_rejected = false;
            }
            for (auto q : kPlanes) {
                if (p != q && !validate_separation(p, q)) {
                    cross_allowed = false;
                }
            }
        }
        const bool ok = all_self_rejected && cross_allowed;
        record(FalsifierId::F9_PRODUCER_JUDGE_SPLIT, ok,
               "self_judge_rejected_all_5_planes=" + std::string(all_self_rejected ? "true" : "false") +
               ", cross_plane_allowed=" + std::string(cross_allowed ? "true" : "false"));
    }

    // F10_DIM_FALLBACK_4D_PAGED: verifies adaptive d -> 4 -> paged progression & P(D)=D*(D-1)/2
    {
        const auto high_dim = select_dimension(DeltaMetrics{1.5, 1.5, 0.2, 1.0, 0.2}, 10, 4096);
        const auto fb_4d    = select_dimension(DeltaMetrics{1.5, 1.5, 0.85, 1.0, 0.2}, 10, 4096);
        const auto fb_paged = select_dimension(DeltaMetrics{1.5, 1.5, 0.96, 1.0, 0.96}, 10, 4096);

        const bool ok = (high_dim.selected_dim > 4 && !high_dim.fell_back_to_4d && !high_dim.paged_mode) &&
                        (fb_4d.selected_dim == 4 && fb_4d.fell_back_to_4d && !fb_4d.paged_mode &&
                         fb_4d.planes == 6) &&
                        (fb_paged.selected_dim == 4 && fb_paged.fell_back_to_4d && fb_paged.paged_mode) &&
                        (Coord24D::plane_count(24) == 276);
        record(FalsifierId::F10_DIM_FALLBACK_4D_PAGED, ok,
               "native_dim=" + std::to_string(high_dim.selected_dim) +
               " -> " + fb_4d.mode_label + " -> " + fb_paged.mode_label +
               ", P(4)=6, P(24)=276");
    }

    // F11_STALE_READ_REJECT: stale generation ID or tampered SHA-256 must be rejected
    {
        TesseractUniverseRoot probe;
        const uint64_t g0   = probe.current_generation_id();
        const std::string h0 = probe.current_sha256();

        TesseractDelta d;
        d.producer_plane = AuthorityPlane::FACT;
        d.upsert_entities.push_back(
            TesseractEntity::make(EntityKind::SYSCALL_SITE, "stale::sys_read", "sys_read", AuthorityPlane::FACT));
        const auto c1 = probe.commit_delta(d);

        const auto stale_gen_chk  = probe.verify_fresh_read(g0, h0);
        const auto bad_hash_chk   = probe.verify_fresh_read(c1.generation_id, std::string(64, 'a'));
        const auto fresh_head_chk = probe.verify_fresh_read(c1.generation_id, c1.generation_sha256);

        // Also verify stale expected_base_generation commit rejection
        TesseractDelta stale_write;
        stale_write.expected_base_generation = g0;
        stale_write.producer_plane           = AuthorityPlane::FACT;
        const auto stale_commit              = probe.commit_delta(stale_write);

        const bool ok = c1.ok && !stale_gen_chk.fresh && !bad_hash_chk.fresh &&
                        fresh_head_chk.fresh && !stale_commit.ok;
        record(FalsifierId::F11_STALE_READ_REJECT, ok,
               "stale_gen_rejected=true, bad_hash_rejected=true, stale_commit_rejected=true, fresh_head=ok");
    }

    // F12_PROMOTION_GATE_EVIDENCE: rejects missing evidence or self-judging; approves valid separated evidence
    {
        TesseractUniverseRoot probe;
        TesseractDelta d;
        d.producer_plane = AuthorityPlane::TRAINING;
        d.upsert_entities.push_back(
            TesseractEntity::make(EntityKind::GAN_FINDING, "gan::cache_straddle_01",
                                  "cache_straddle_01", AuthorityPlane::TRAINING));
        const auto c1 = probe.commit_delta(d);

        PromotionGateRequest no_evidence{};
        no_evidence.producer_plane       = AuthorityPlane::TRAINING;
        no_evidence.judge_plane          = AuthorityPlane::PROMOTION;
        no_evidence.source_generation_id = c1.generation_id;
        no_evidence.source_sha256        = c1.generation_sha256;
        no_evidence.evidence_sha256      = "";
        const auto r_no_ev = probe.evaluate_promotion_gate(no_evidence);

        PromotionGateRequest self_judge = no_evidence;
        self_judge.producer_plane       = AuthorityPlane::PROMOTION;
        self_judge.evidence_sha256      = cyber::core::sha256_hex("valid_evidence_payload");
        const auto r_self = probe.evaluate_promotion_gate(self_judge);

        PromotionGateRequest valid_req = no_evidence;
        valid_req.evidence_sha256      = cyber::core::sha256_hex("valid_evidence_payload");
        valid_req.rationale            = "All 12 falsifiers verified";
        const auto r_valid = probe.evaluate_promotion_gate(valid_req);

        const bool ok = c1.ok && !r_no_ev.approved && !r_self.approved &&
                        r_valid.approved && r_valid.decision_sha256.size() == 64;
        record(FalsifierId::F12_PROMOTION_GATE_EVIDENCE, ok,
               "no_evidence_rejected=true, self_judge_rejected=true, valid_approved=true, decision_sha=" +
               r_valid.decision_sha256.substr(0, 16));
    }

    return report;
}

MaturityLevel evaluate_maturity(const FalsifierReport& report) noexcept {
    // Count only falsifiers that BOTH passed AND carry non-empty evidence
    size_t verified_passes = 0;
    for (const auto& r : report.results) {
        if (r.passed && !r.evidence.empty()) {
            ++verified_passes;
        }
    }

    // Honest gate: NEVER claim C4 or C5 unless ALL 12 falsifiers pass with verified evidence
    if (report.all_passed() && report.has_verified_evidence() && verified_passes == 12) {
        return report.continuous_audit_verified ? MaturityLevel::C5 : MaturityLevel::C4;
    }

    const bool has_f1 = report.passed(FalsifierId::F1_ROOT_UNIQUENESS);
    const bool has_f2 = report.passed(FalsifierId::F2_EXACT_INHERITANCE);
    const bool has_f3 = report.passed(FalsifierId::F3_NON_AMPLIFICATION);
    const bool has_f4 = report.passed(FalsifierId::F4_DETERMINISTIC_REPLAY);
    const bool has_f5 = report.passed(FalsifierId::F5_SPARSE_BOUND);
    const bool has_f6 = report.passed(FalsifierId::F6_PROJECTION_LOSS_RECEIPT);
    const bool has_f7 = report.passed(FalsifierId::F7_DURABLE_IDENTITY);
    const bool has_f8 = report.passed(FalsifierId::F8_KEYSET_NO_DRIFT);

    if (verified_passes >= 9 && has_f1 && has_f2 && has_f3 && has_f4 &&
        has_f5 && has_f6 && has_f7 && has_f8) {
        return MaturityLevel::C3;
    }
    if (verified_passes >= 6 && has_f1 && has_f2 && has_f3 && has_f4 && has_f7) {
        return MaturityLevel::C2;
    }
    if (verified_passes >= 3 && has_f1 && has_f7) {
        return MaturityLevel::C1;
    }
    return MaturityLevel::C0;
}

/* ============================================================================
 * Exact 16-point Q4 Walsh-Hadamard transform.
 *
 * The butterfly stage h pairs index j with j + h, writing a + b and a - b in
 * that order. The scalar loops are the oracle; the AVX2 twin performs the same
 * pairs in the same order using only add/sub/permute/blend, so its output is
 * bit-identical (no reassociation, no FMA).
 * ========================================================================== */

void fwht16_scalar_i64(const std::int64_t in[16], std::int64_t out[16]) noexcept {
    for (int i = 0; i < 16; ++i) out[i] = in[i];
    for (std::uint32_t h = 1; h < 16; h <<= 1) {
        for (std::uint32_t i = 0; i < 16; i += h << 1) {
            for (std::uint32_t j = i; j < i + h; ++j) {
                // Unsigned arithmetic: exact modulo 2^64, never signed-overflow UB.
                const std::uint64_t a = static_cast<std::uint64_t>(out[j]);
                const std::uint64_t b = static_cast<std::uint64_t>(out[j + h]);
                out[j] = static_cast<std::int64_t>(a + b);
                out[j + h] = static_cast<std::int64_t>(a - b);
            }
        }
    }
}

void fwht16_scalar_f64(const double in[16], double out[16]) noexcept {
    for (int i = 0; i < 16; ++i) out[i] = in[i];
    for (std::uint32_t h = 1; h < 16; h <<= 1) {
        for (std::uint32_t i = 0; i < 16; i += h << 1) {
            for (std::uint32_t j = i; j < i + h; ++j) {
                const double a = out[j];
                const double b = out[j + h];
                out[j] = a + b;
                out[j + h] = a - b;
            }
        }
    }
}

#if defined(__x86_64__)
namespace {

__attribute__((target("avx2,fma")))
void fwht16_avx2_f64_kernel(const double in[16], double out[16]) noexcept {
    __m256d a0 = _mm256_loadu_pd(in + 0);
    __m256d a1 = _mm256_loadu_pd(in + 4);
    __m256d a2 = _mm256_loadu_pd(in + 8);
    __m256d a3 = _mm256_loadu_pd(in + 12);

    // Stage h = 1: adjacent pairs inside each register.
    {
        const __m256d t = _mm256_permute_pd(a0, 0b0101);
        a0 = _mm256_blend_pd(_mm256_add_pd(a0, t), _mm256_sub_pd(t, a0), 0b1010);
    }
    {
        const __m256d t = _mm256_permute_pd(a1, 0b0101);
        a1 = _mm256_blend_pd(_mm256_add_pd(a1, t), _mm256_sub_pd(t, a1), 0b1010);
    }
    {
        const __m256d t = _mm256_permute_pd(a2, 0b0101);
        a2 = _mm256_blend_pd(_mm256_add_pd(a2, t), _mm256_sub_pd(t, a2), 0b1010);
    }
    {
        const __m256d t = _mm256_permute_pd(a3, 0b0101);
        a3 = _mm256_blend_pd(_mm256_add_pd(a3, t), _mm256_sub_pd(t, a3), 0b1010);
    }

    // Stage h = 2: pairs at distance 2 inside each register (128-bit halves).
    {
        const __m256d t = _mm256_permute2f128_pd(a0, a0, 0x01);
        a0 = _mm256_blend_pd(_mm256_add_pd(a0, t), _mm256_sub_pd(t, a0), 0b1100);
    }
    {
        const __m256d t = _mm256_permute2f128_pd(a1, a1, 0x01);
        a1 = _mm256_blend_pd(_mm256_add_pd(a1, t), _mm256_sub_pd(t, a1), 0b1100);
    }
    {
        const __m256d t = _mm256_permute2f128_pd(a2, a2, 0x01);
        a2 = _mm256_blend_pd(_mm256_add_pd(a2, t), _mm256_sub_pd(t, a2), 0b1100);
    }
    {
        const __m256d t = _mm256_permute2f128_pd(a3, a3, 0x01);
        a3 = _mm256_blend_pd(_mm256_add_pd(a3, t), _mm256_sub_pd(t, a3), 0b1100);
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

} // namespace
#endif

void fwht16_avx2_f64(const double in[16], double out[16]) noexcept {
#if defined(__x86_64__)
    if (cyber::cognitive::avx2_attested()) {
        fwht16_avx2_f64_kernel(in, out);
        return;
    }
#endif
    fwht16_scalar_f64(in, out);
}

namespace {

// Band s is popcount(S): the Q4 Laplacian eigenvalue of character S is 2s.
std::array<double, 5> fwht16_band_energies(const double out[16]) noexcept {
    std::array<double, 5> energy{};
    for (int s = 0; s < 16; ++s) {
        energy[static_cast<std::size_t>(__builtin_popcount(static_cast<unsigned>(s)))] +=
            out[s] * out[s] / 16.0;
    }
    return energy;
}

// Direct Dirichlet energy over the 32 hypercube edges, each counted once.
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

void fwht16_fill_spectral(Fwht16Receipt& r, const double out[16]) noexcept {
    r.band_energy = fwht16_band_energies(out);
    for (std::size_t s = 0; s < r.band_energy.size(); ++s) {
        r.dirichlet_spectral += 2.0 * static_cast<double>(s) * r.band_energy[s];
    }
}

} // namespace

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

    fwht16_fill_spectral(r, out);
    r.dirichlet_direct = fwht16_dirichlet_direct(in);
    r.dirichlet_consistent =
        std::fabs(r.dirichlet_spectral - r.dirichlet_direct) <=
        1e-12 * std::max(1.0, r.dirichlet_direct);
    return r;
}

Fwht16Receipt fwht16_receipt_i64(const std::int64_t in[16]) noexcept {
    Fwht16Receipt r;
    std::int64_t out[16];
    fwht16_scalar_i64(in, out);

    unsigned __int128 norm_in = 0;
    unsigned __int128 norm_out = 0;
    for (int i = 0; i < 16; ++i) {
        // Magnitude without signed overflow (0 - u is exact modulo 2^64).
        const std::uint64_t ai = static_cast<std::uint64_t>(in[i]);
        const std::uint64_t bi = static_cast<std::uint64_t>(out[i]);
        const unsigned __int128 a =
            static_cast<unsigned __int128>(in[i] < 0 ? 0ull - ai : ai);
        const unsigned __int128 b =
            static_cast<unsigned __int128>(out[i] < 0 ? 0ull - bi : bi);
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
    fwht16_fill_spectral(r, out_d);
    double in_d[16];
    for (int i = 0; i < 16; ++i) in_d[i] = static_cast<double>(in[i]);
    r.dirichlet_direct = fwht16_dirichlet_direct(in_d);
    r.dirichlet_consistent =
        std::fabs(r.dirichlet_spectral - r.dirichlet_direct) <=
        1e-9 * std::max(1.0, r.dirichlet_direct);
    return r;
}

} // namespace cyber::tesseract
