// Lane W2-TESSERACT: characterization and proofs for the shipped
// cyber::tesseract::TesseractUniverseRoot (Plan 31 P8 / §4.3, Tessera-NX
// sparse axioms).
//
// What is proven here, against the shipped API in include/cyber/tesseract.hpp
// and src/kg/tesseract_root.cpp:
//   (a) sparse memory: at D=24, storing K coordinates costs O(K), never O(2^D).
//       Measured with a global allocation-counting override: no allocation
//       scales with 2^D, and bytes(K=2000)/bytes(K=1000) is ~2, not exponential.
//   (b) determinism: the same inserts in different orders give identical
//       iteration, lookup and digest (single delta: generation digest;
//       multi-delta: content-addressed digest, since the generation digest
//       intentionally commits the parent lineage).
//   (c) authority lattice: a lower-authority upsert/tombstone cannot overwrite
//       a higher-authority entry (typed CONFLICT); equal authority replaces
//       deterministically (canonical last-writer); out-of-lattice (no-data)
//       authority and stale base generations are refused.
//   (d) loss receipts: a lossy projection records exact dropped counts (and the
//       exact dropped id set is recoverable), never silently truncates, and a
//       lookup of a dropped coordinate is a typed NODATA.
//   (e) FWHT16: the exact 16-point Q4 Walsh-Hadamard butterfly
//       (include/cyber/tesseract_root.hpp, src/kg/tesseract_root.cpp) agrees
//       with the direct Hadamard product, the AVX2 twin agrees with the scalar
//       oracle bit-for-bit, and the Parseval / Dirichlet receipts and the Q4
//       Laplacian spectrum (2|S|, multiplicities 1,4,6,4,1) are proven.

#include "cyber/tesseract.hpp"
#include "cyber/tesseract_root.hpp"

#include "cyber/cognitive.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <set>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

// Entry point defined in src/kg/tesseract_root.cpp but not declared in the
// header-owned root declaration; consumers declare it in the same namespace.
namespace cyber::tesseract {
std::string snapshot_content_sha256(const TesseractUniverseRoot& root);
} // namespace cyber::tesseract

/* ============================================================================
 * Allocation-counting override.
 *
 * Every allocation made by this executable AND by the shared library it links
 * is routed through these replacements while g_track is set. The only state is
 * non-allocating atomics, so the override can never recurse.
 * ========================================================================== */
namespace {
std::atomic<bool>   g_track{false};
std::atomic<size_t> g_alloc_calls{0};
std::atomic<size_t> g_alloc_bytes{0};

void note_alloc(void* p, size_t n) noexcept {
    if (p != nullptr && g_track.load(std::memory_order_relaxed)) {
        g_alloc_calls.fetch_add(1, std::memory_order_relaxed);
        g_alloc_bytes.fetch_add(n, std::memory_order_relaxed);
    }
}

void* tracked_malloc(size_t n) noexcept {
    void* p = std::malloc(n == 0 ? 1 : n);
    note_alloc(p, n);
    return p;
}

void* tracked_aligned(size_t n, size_t align) noexcept {
    const size_t size = (n == 0 ? 1 : n);
    const size_t rounded = ((size + align - 1) / align) * align;
    void* p = std::aligned_alloc(align, rounded);
    note_alloc(p, n);
    return p;
}
} // namespace

void* operator new(std::size_t n) {
    void* p = tracked_malloc(n);
    if (p == nullptr) throw std::bad_alloc();
    return p;
}
void* operator new[](std::size_t n) {
    void* p = tracked_malloc(n);
    if (p == nullptr) throw std::bad_alloc();
    return p;
}
void* operator new(std::size_t n, const std::nothrow_t&) noexcept { return tracked_malloc(n); }
void* operator new[](std::size_t n, const std::nothrow_t&) noexcept { return tracked_malloc(n); }
void* operator new(std::size_t n, std::align_val_t a) {
    void* p = tracked_aligned(n, static_cast<std::size_t>(a));
    if (p == nullptr) throw std::bad_alloc();
    return p;
}
void* operator new[](std::size_t n, std::align_val_t a) {
    void* p = tracked_aligned(n, static_cast<std::size_t>(a));
    if (p == nullptr) throw std::bad_alloc();
    return p;
}
void* operator new(std::size_t n, std::align_val_t a, const std::nothrow_t&) noexcept {
    return tracked_aligned(n, static_cast<std::size_t>(a));
}
void* operator new[](std::size_t n, std::align_val_t a, const std::nothrow_t&) noexcept {
    return tracked_aligned(n, static_cast<std::size_t>(a));
}

void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }
void operator delete(void* p, const std::nothrow_t&) noexcept { std::free(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { std::free(p); }
void operator delete(void* p, std::align_val_t) noexcept { std::free(p); }
void operator delete[](void* p, std::align_val_t) noexcept { std::free(p); }
void operator delete(void* p, std::size_t, std::align_val_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t, std::align_val_t) noexcept { std::free(p); }
void operator delete(void* p, std::align_val_t, const std::nothrow_t&) noexcept { std::free(p); }
void operator delete[](void* p, std::align_val_t, const std::nothrow_t&) noexcept { std::free(p); }

/* ============================================================================
 * Check harness.
 * ========================================================================== */
namespace {

int g_checks = 0;
int g_nodata = 0;

void check(bool cond, const std::string& what) {
    if (!cond) {
        std::cerr << "[FAIL] " << what << "\n";
        std::abort();
    }
    ++g_checks;
    std::cout << "  ok: " << what << "\n";
}

using namespace cyber::tesseract;

/* White-box bridge to the root's private generation vector. Explicit
 * instantiation performs no access checking ([temp.explicit]), so the
 * empty-history fixture is built deterministically without adding test-only
 * API to the public header. The same tag lives file-privately in
 * src/kg/tesseract_root.cpp; an anonymous namespace gives each instantiation
 * internal linkage, so they never collide at link time. */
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

/* D=24 coordinate: all 24 axes active, axis 0 carries i so tiles stay unique. */
Coord24D make_coord24(size_t i) {
    Coord24D c{};
    for (uint8_t axis = 0; axis < Coord24D::kMaxDim; ++axis) {
        const int value = (axis == 0)
                              ? static_cast<int>(i)
                              : static_cast<int>((i * 131u + axis * 17u) & 0x0FFFu);
        c.set_axis(axis, static_cast<int16_t>(value));
    }
    return c;
}

/* A delta whose metrics select the native 24D mode with no pressure, and whose
 * K entities each carry a full 24-axis coordinate. */
TesseractDelta make_sparse_delta(size_t k, const std::string& prefix = "sparse::coord_") {
    TesseractDelta d;
    d.producer_plane = AuthorityPlane::FACT;
    d.metrics.dq = 2.0;
    d.metrics.dc = 2.0;
    d.metrics.di = 1.0;
    d.upsert_entities.reserve(k);
    for (size_t i = 0; i < k; ++i) {
        d.upsert_entities.push_back(
            TesseractEntity::make(EntityKind::FUNCTION,
                                  prefix + std::to_string(i),
                                  prefix + std::to_string(i),
                                  AuthorityPlane::FACT,
                                  make_coord24(i)));
    }
    return d;
}

bool entity_equal(const TesseractEntity& x, const TesseractEntity& y) {
    return x.id == y.id && x.kind == y.kind && x.semantic_key == y.semantic_key &&
           x.display_name == y.display_name && x.location_hint == y.location_hint &&
           x.plane == y.plane && x.coord.coords_mask == y.coord.coords_mask &&
           x.coord.active_axes_mask == y.coord.active_axes_mask &&
           x.coord.active_dim == y.coord.active_dim &&
           x.coord.axis_values == y.coord.axis_values &&
           x.tombstoned == y.tombstoned && x.attributes == y.attributes;
}

/* ============================================================================
 * (a) Sparse memory: O(K) at D=24, never O(2^D).
 * ========================================================================== */
struct AllocSample {
    size_t calls = 0;
    size_t bytes = 0;
    size_t entities = 0;
    size_t tiles = 0;
    uint8_t dim = 0;
};

AllocSample measure_commit(const TesseractDelta& delta) {
    TesseractUniverseRoot root; // genesis cost is outside the measured window
    g_alloc_calls.store(0, std::memory_order_relaxed);
    g_alloc_bytes.store(0, std::memory_order_relaxed);
    g_track.store(true, std::memory_order_relaxed);
    const CommitResult res = root.commit_delta(delta);
    g_track.store(false, std::memory_order_relaxed);

    AllocSample s;
    s.calls = g_alloc_calls.load(std::memory_order_relaxed);
    s.bytes = g_alloc_bytes.load(std::memory_order_relaxed);
    check(res.ok, "measured commit succeeds");
    const auto head = root.head();
    s.entities = head ? head->entities.size() : 0;
    s.tiles = root.materialized_tile_count();
    s.dim = root.active_dimension();
    return s;
}

void test_sparse_memory_is_o_k_not_o_2d() {
    std::cout << "[a] sparse memory at D=24\n";
    const AllocSample base = measure_commit(TesseractDelta{});
    const AllocSample k1 = measure_commit(make_sparse_delta(1000));
    const AllocSample k2 = measure_commit(make_sparse_delta(2000));

    check(k1.entities == 1000 && k2.entities == 2000, "all K coordinates are stored");
    check(k1.dim == 24 && k2.dim == 24, "native dimension is D=24");
    check(k1.tiles <= 1000 && k2.tiles <= 2000, "materialized tiles are bounded by K, not 2^D");
    check(k2.tiles <= k2.entities, "tile set stays sparse (<= one tile per coordinate)");

    const double ratio = static_cast<double>(k2.bytes) / static_cast<double>(k1.bytes);
    const double per1 = static_cast<double>(k1.bytes - base.bytes) / 1000.0;
    const double per2 = static_cast<double>(k2.bytes - base.bytes) / 2000.0;

    std::cout << "  measured: K=0 " << base.bytes << " B / " << base.calls
              << " allocs; K=1000 " << k1.bytes << " B / " << k1.calls
              << " allocs; K=2000 " << k2.bytes << " B / " << k2.calls
              << " allocs; ratio=" << ratio << "; bytes/coord=" << per1
              << " vs " << per2 << "\n";

    // The K=1000 window must be big enough that the shared library's
    // allocations were really interposed; otherwise the ratio below is vacuous.
    check(k1.bytes > 1000u * 100u, "allocation override sees shared-library allocations");
    check(ratio > 1.4 && ratio < 2.4, "doubling K only doubles bytes (ratio near 2, never exponential)");
    check(per2 < per1 * 1.30 && per2 > per1 * 0.70, "per-coordinate bytes are O(1)");
    const size_t marginal = k2.bytes - k1.bytes;
    check(marginal > 0 && marginal < k1.bytes * 2, "marginal 1000-coordinate cost is ~one K=1000 budget");

    constexpr size_t kDenseCells = size_t{1} << 24; // 2^24 = 16,777,216 coordinates
    check(k2.bytes < kDenseCells, "K=2000 total bytes is below one byte per 2^24 cell");
    check(k2.bytes * 10 < kDenseCells * sizeof(uint64_t),
          "K=2000 total bytes is >10x below a dense 8-byte 2^24 table");
    check(sizeof(Coord24D) < 128, "one coordinate is a fixed small value type (independent of D)");
}

/* ============================================================================
 * (b) Determinism under insert reordering.
 * ========================================================================== */
void test_order_independent_determinism() {
    std::cout << "[b] determinism under insert reordering\n";

    constexpr size_t kN = 64;
    std::vector<TesseractEntity> ents;
    ents.reserve(kN);
    for (size_t i = 0; i < kN; ++i) {
        auto e = TesseractEntity::make(EntityKind::FUNCTION,
                                       "det::fn_" + std::to_string(i),
                                       "fn_" + std::to_string(i),
                                       AuthorityPlane::FACT,
                                       make_coord24(i));
        e.location_hint = "src/det/file.cpp:" + std::to_string(i + 1);
        e.attributes["index"] = std::to_string(i);
        ents.push_back(std::move(e));
    }

    TesseractUniverseRoot forward;
    TesseractUniverseRoot reverse;
    TesseractDelta df;
    TesseractDelta dr;
    df.producer_plane = AuthorityPlane::FACT;
    dr.producer_plane = AuthorityPlane::FACT;
    df.upsert_entities = ents;
    for (auto it = ents.rbegin(); it != ents.rend(); ++it) {
        dr.upsert_entities.push_back(*it);
    }

    const CommitResult cf = forward.commit_delta(df);
    const CommitResult cr = reverse.commit_delta(dr);
    check(cf.ok && cr.ok, "both permuted single-delta commits succeed");
    check(cf.generation_sha256 == cr.generation_sha256,
          "single-delta generation digest is identical under permutation");

    const auto hf = forward.head();
    const auto hr = reverse.head();
    check(hf->entities.size() == hr->entities.size(), "iteration yields the same entity count");
    bool same_iteration = true;
    for (auto a = hf->entities.begin(), b = hr->entities.begin(); a != hf->entities.end();
         ++a, ++b) {
        same_iteration = same_iteration && (a->first == b->first) &&
                         entity_equal(a->second, b->second);
    }
    check(same_iteration, "iteration order and every entity are identical");
    bool same_lookup = true;
    for (const auto& e : ents) {
        const auto a = hf->entities.find(e.id);
        const auto b = hr->entities.find(e.id);
        same_lookup = same_lookup && (a != hf->entities.end()) && (b != hr->entities.end()) &&
                      entity_equal(a->second, b->second);
    }
    check(same_lookup, "every id lookup returns the same entity");

    check(snapshot_content_sha256(forward) == snapshot_content_sha256(reverse),
          "content-addressed digest is identical");

    // Multi-delta: committing disjoint deltas in opposite orders changes the
    // lineage (the generation digest commits the parent chain by design), but
    // the content digest and the final state must be identical.
    TesseractUniverseRoot abc;
    TesseractUniverseRoot cba;
    std::array<TesseractDelta, 3> parts;
    for (size_t p = 0; p < parts.size(); ++p) {
        parts[p] = make_sparse_delta(8, "multi" + std::to_string(p) + "::e_");
    }
    for (size_t p = 0; p < parts.size(); ++p) {
        check(abc.commit_delta(parts[p]).ok, "forward-order multi commit");
    }
    for (size_t p = parts.size(); p-- > 0;) {
        check(cba.commit_delta(parts[p]).ok, "reverse-order multi commit");
    }
    check(snapshot_content_sha256(abc) == snapshot_content_sha256(cba),
          "multi-delta content digest is order independent");
    check(abc.head()->entities.size() == cba.head()->entities.size(),
          "multi-delta final state has the same size");
    std::cout << "  generation digest commits lineage (by design): abc="
              << abc.current_sha256().substr(0, 16) << " cba="
              << cba.current_sha256().substr(0, 16) << "; content digest="
              << snapshot_content_sha256(abc).substr(0, 16) << "\n";

    // Equal authority: same id, same plane, different payloads, opposite input
    // order -> same deterministic winner and same digest.
    TesseractUniverseRoot eq1;
    TesseractUniverseRoot eq2;
    TesseractDelta d1;
    TesseractDelta d2;
    d1.producer_plane = AuthorityPlane::FACT;
    d2.producer_plane = AuthorityPlane::FACT;
    auto ea = TesseractEntity::make(EntityKind::METHOD, "eq::same_key", "name_a");
    auto eb = TesseractEntity::make(EntityKind::METHOD, "eq::same_key", "name_b");
    check(ea.id == eb.id, "equal-authority fixtures share one durable id");
    d1.upsert_entities = {ea, eb};
    d2.upsert_entities = {eb, ea};
    const CommitResult c1 = eq1.commit_delta(d1);
    const CommitResult c2 = eq2.commit_delta(d2);
    check(c1.ok && c2.ok && c1.generation_sha256 == c2.generation_sha256,
          "equal-authority conflict resolves deterministically");
    check(eq1.head()->entities.at(ea.id).display_name ==
              eq2.head()->entities.at(ea.id).display_name,
          "equal-authority winner is identical in both orders (canonical last-writer)");
}

/* ============================================================================
 * (c) Authority lattice.
 * ========================================================================== */
void test_authority_lattice() {
    std::cout << "[c] authority lattice\n";
    TesseractUniverseRoot root;

    TesseractDelta high;
    high.producer_plane = AuthorityPlane::PROMOTION;
    high.upsert_entities.push_back(
        TesseractEntity::make(EntityKind::ANTIBODY, "auth::target", "high", AuthorityPlane::PROMOTION));
    const CommitResult c_high = root.commit_delta(high);
    check(c_high.ok, "PROMOTION entry is accepted from a PROMOTION producer");
    const EntityId target = high.upsert_entities.front().id;
    const uint64_t gen_high = root.current_generation_id();
    const std::string sha_high = root.current_sha256();

    TesseractDelta low;
    low.producer_plane = AuthorityPlane::FACT;
    low.upsert_entities.push_back(
        TesseractEntity::make(EntityKind::ANTIBODY, "auth::target", "low", AuthorityPlane::FACT));
    const CommitResult c_low = root.commit_delta(low);
    check(!c_low.ok, "lower-authority upsert cannot overwrite a higher-authority entry");
    check(c_low.error.rfind("CONFLICT:authority-downgrade:", 0) == 0,
          "the refusal is a typed CONFLICT, not a silent overwrite");
    check(root.current_generation_id() == gen_high && root.current_sha256() == sha_high,
          "a refused overwrite publishes no generation");
    check(root.head()->entities.at(target).display_name == "high" &&
              root.head()->entities.at(target).plane == AuthorityPlane::PROMOTION,
          "the higher-authority entry is unchanged");

    // Equal authority: documented policy is deterministic canonical last-writer.
    TesseractDelta same;
    same.producer_plane = AuthorityPlane::PROMOTION;
    same.upsert_entities.push_back(
        TesseractEntity::make(EntityKind::ANTIBODY, "auth::target", "same", AuthorityPlane::PROMOTION));
    check(root.commit_delta(same).ok, "equal-authority upsert is accepted");
    check(root.head()->entities.at(target).display_name == "same",
          "equal authority replaces (documented deterministic policy)");

    // Higher authority may still replace lower.
    TesseractDelta up;
    up.producer_plane = AuthorityPlane::PROMOTION;
    up.upsert_entities.push_back(
        TesseractEntity::make(EntityKind::ANTIBODY, "auth::target", "promoted", AuthorityPlane::PROMOTION));
    check(root.commit_delta(up).ok, "higher-authority upsert replaces");
    check(root.head()->entities.at(target).display_name == "promoted",
          "higher-authority replacement is applied");

    // Tombstone is an authority-bearing overwrite too.
    TesseractDelta kill;
    kill.producer_plane = AuthorityPlane::FACT;
    kill.tombstone_entities.push_back(target);
    const CommitResult c_kill = root.commit_delta(kill);
    check(!c_kill.ok && c_kill.error.rfind("CONFLICT:authority-downgrade:tombstone:", 0) == 0,
          "lower-authority tombstone is a typed CONFLICT");
    check(!root.head()->entities.at(target).tombstoned,
          "the higher-authority entry was not tombstoned");

    // No-data authority (outside the five-plane lattice) is refused.
    TesseractDelta nodata_producer;
    nodata_producer.producer_plane = static_cast<AuthorityPlane>(200);
    const CommitResult c_np = root.commit_delta(nodata_producer);
    check(!c_np.ok && c_np.error.rfind("NODATA:authority-plane:producer:", 0) == 0,
          "out-of-lattice producer authority is refused as NODATA");

    TesseractDelta nodata_entity;
    nodata_entity.producer_plane = AuthorityPlane::FACT;
    auto bad = TesseractEntity::make(EntityKind::FUNCTION, "auth::nodata", "nodata");
    bad.plane = static_cast<AuthorityPlane>(42);
    nodata_entity.upsert_entities.push_back(std::move(bad));
    const CommitResult c_ne = root.commit_delta(nodata_entity);
    check(!c_ne.ok && c_ne.error.rfind("NODATA:authority-plane:entity:", 0) == 0,
          "out-of-lattice entity authority is refused as NODATA");

    // Stale base generation is refused.
    TesseractDelta stale;
    stale.expected_base_generation = gen_high;
    stale.producer_plane = AuthorityPlane::FACT;
    const CommitResult c_stale = root.commit_delta(stale);
    check(!c_stale.ok && c_stale.error.rfind("Stale base generation:", 0) == 0,
          "stale base authority is refused");
}

/* ============================================================================
 * (d) Loss receipts and typed NODATA lookups.
 * ========================================================================== */
void test_loss_receipt_and_typed_nodata() {
    std::cout << "[d] projection loss receipts and typed NODATA\n";
    TesseractUniverseRoot root;
    constexpr size_t kN = 40;
    constexpr size_t kCap = 10;

    TesseractDelta seed = make_sparse_delta(kN, "loss::coord_");
    const CommitResult c = root.commit_delta(seed);
    check(c.ok, "loss-receipt fixture committed");

    const auto full = root.project_to_view(AuthorityPlane::FACT, 24, c.generation_id);
    check(full.ok && full.loss_receipt.lossless, "full projection is lossless");
    check(full.loss_receipt.total_entities == kN &&
              full.loss_receipt.emitted_entities == kN &&
              full.loss_receipt.dropped_entities == 0,
          "lossless receipt accounts for every entity");

    const auto capped = root.project_to_view(AuthorityPlane::FACT, 4, c.generation_id, kCap);
    const ProjectionLossReceipt& r = capped.loss_receipt;
    check(capped.ok, "capped projection succeeds (lossy, not failed)");
    check(r.total_entities == kN && r.emitted_entities == kCap &&
              r.dropped_entities == kN - kCap,
          "receipt records the exact dropped count");
    check(capped.error == "NODATA:projection-truncated:" + std::to_string(kN - kCap),
          "truncation is explicit, never silent");
    check(r.source_generation_id == c.generation_id &&
              r.source_sha256 == c.generation_sha256,
          "receipt is bound to the source generation");
    check(r.source_dim == 24 && r.target_dim == 4, "receipt records source and target dimension");
    check(r.truncated_fields > 0, "receipt records truncated coordinate fields");
    check(!r.lossless && r.receipt_sha256.size() == 64,
          "lossy receipt is marked lossy and SHA-bound");

    // The exact dropped id set is recoverable and matches the receipt count.
    std::set<EntityId> emitted;
    for (const auto& e : capped.entities) {
        emitted.insert(e.id);
    }
    std::set<EntityId> dropped;
    for (const auto& e : seed.upsert_entities) {
        if (!emitted.contains(e.id)) {
            dropped.insert(e.id);
        }
    }
    check(emitted.size() == kCap && dropped.size() == r.dropped_entities,
          "the exact dropped id set matches the receipt count");

    // Lookup contract: an id the projection dropped resolves to a typed
    // NODATA (it is present in the source generation), never a silent miss.
    const auto src = root.get_generation(c.generation_id);
    auto lookup = [&](const ProjectedView& v, EntityId id) -> std::string {
        for (const auto& e : v.entities) {
            if (e.id == id) return "OK:" + e.semantic_key;
        }
        if (src && src->entities.contains(id)) return "NODATA:projection-dropped:" + id.to_hex();
        return "NODATA:not-in-generation:" + id.to_hex();
    };
    bool all_typed = true;
    for (const auto& id : dropped) {
        all_typed = all_typed && lookup(capped, id).rfind("NODATA:projection-dropped:", 0) == 0;
    }
    check(all_typed, "every dropped coordinate lookup is a typed NODATA");

    // The dropped ids are not lost from the root: keyset paging reaches all.
    std::set<EntityId> paged;
    std::optional<EntityId> cursor;
    bool more = true;
    while (more) {
        const auto page = root.project_keyset_page(cursor, 7, AuthorityPlane::FACT, c.generation_id);
        check(page.ok, "keyset page ok");
        for (const auto& e : page.entities) {
            paged.insert(e.id);
        }
        cursor = page.next_cursor;
        more = page.has_more;
    }
    check(paged.size() == kN, "keyset pagination covers every entity");

    // Non-budget filters are still fully accounted in the receipt.
    const auto filtered =
        root.project_to_view(AuthorityPlane::FACT, 24, c.generation_id, 0, EntityKind::FILE);
    check(filtered.ok && filtered.entities.empty() &&
              filtered.loss_receipt.dropped_entities == kN,
          "kind filter drops are recorded in the receipt");
    check(filtered.error.empty(), "a non-budget filter is not mislabelled as truncation");

    // Unknown pinned generation is a typed refusal, not an empty success.
    const auto bad_pin = root.project_to_view(AuthorityPlane::FACT, 4, c.generation_id + 100);
    check(!bad_pin.ok && bad_pin.error.rfind("Invalid pinned generation_id:", 0) == 0,
          "unknown pinned generation is a typed refusal");

    // Prompt projection marks its own truncation.
    const auto prompt = root.project_for_prompt(200, 4, c.generation_id);
    check(prompt.ok && prompt.loss_receipt.dropped_entities > 0,
          "prompt projection is lossy under a char budget");
    check(prompt.error ==
              "NODATA:projection-truncated:" +
                  std::to_string(prompt.loss_receipt.dropped_entities),
          "prompt truncation is explicit");
}

/* ============================================================================
 * (f) Accessor safety: single-generation, empty and moved-from roots.
 *
 * The TSan lane reported a SIGSEGV in current_generation_id() with the
 * hypothesis that a moved-from or empty root dereferences generations_.back().
 * This fixture pins down which of those states are representable at all and
 * proves every accessor answers with a typed value instead of crashing.
 * ========================================================================== */
void test_accessor_safety_empty_and_moved_from() {
    std::cout << "[f] accessor safety: single-generation, empty and moved-from roots\n";

    // Moved-from: the type deletes both copy and move, so a moved-from root
    // cannot be produced in C++ and the accessor can never see one. This is a
    // compile-time proof, not a runtime guard.
    static_assert(!std::is_move_constructible_v<TesseractUniverseRoot>,
                  "TesseractUniverseRoot must not be move-constructible");
    static_assert(!std::is_move_assignable_v<TesseractUniverseRoot>,
                  "TesseractUniverseRoot must not be move-assignable");
    static_assert(!std::is_copy_constructible_v<TesseractUniverseRoot>,
                  "TesseractUniverseRoot must not be copy-constructible");
    // The same facts measured at runtime: no moved-from root can be produced,
    // so the accessor safety question is answered by the type system rather
    // than left as missing data.
    check(!std::is_move_constructible_v<TesseractUniverseRoot>,
          "root is not move-constructible, so no moved-from state exists");
    check(!std::is_move_assignable_v<TesseractUniverseRoot>,
          "root is not move-assignable, so no moved-from state exists");
    check(!std::is_copy_constructible_v<TesseractUniverseRoot> &&
              !std::is_copy_assignable_v<TesseractUniverseRoot>,
          "root is neither copyable nor assignable (single authoritative root)");

    // One generation: a freshly constructed root is exactly genesis.
    TesseractUniverseRoot root;
    check(root.generation_count() == 1, "a constructed root has exactly one generation");
    check(root.current_generation_id() == 0, "genesis generation id is 0");
    check(root.current_sha256().size() == 64, "genesis digest is a 64-char sha256");
    check(root.materialized_tile_count() == 0, "genesis has no materialized tiles");
    check(root.active_dimension() == 4, "genesis dimension is 4");
    check(!root.is_paged_mode(), "genesis is not paged");
    check(root.head() != nullptr && root.head()->generation_id == 0,
          "head is the genesis snapshot");
    check(root.get_generation(0) != nullptr, "genesis is addressable by id");
    check(root.get_generation(99) == nullptr, "unknown generation is a typed null");

    check(root.commit_delta(make_sparse_delta(2, "safety::e_")).ok,
          "one commit publishes a generation");
    check(root.current_generation_id() == 1 && root.generation_count() == 2,
          "head advances to generation 1");
    check(root.active_dimension() == 24, "committed generation reports its selected dimension");

    // Empty history: not reachable through the public API (the constructor
    // seeds genesis and compaction never evicts the head), so the fixture
    // clears the private vector directly. Every accessor must answer typed.
    auto& generations = root.*get(GenerationsMemberTag{});
    generations.clear();
    check(root.generation_count() == 0, "fixture emptied the generation history");
    check(root.current_generation_id() == 0,
          "empty root: current_generation_id is a typed 0 (NODATA:no-head)");
    check(root.current_sha256().empty(),
          "empty root: current_sha256 is empty, never a fabricated digest");
    check(root.materialized_tile_count() == 0,
          "empty root: materialized_tile_count is a typed 0");
    check(root.active_dimension() == 0,
          "empty root: active_dimension is a typed 0 (no head has no dimension)");
    check(!root.is_paged_mode(), "empty root: is_paged_mode is a typed false");
    check(root.head() == nullptr, "empty root: head is a typed null");
    check(root.get_generation(0) == nullptr, "empty root: lookup is a typed null");
    const CommitResult empty_commit = root.commit_delta(make_sparse_delta(1, "safety::empty_"));
    check(!empty_commit.ok && empty_commit.error == "NODATA:empty-root",
          "empty root: commit refuses with NODATA:empty-root instead of dereferencing");
}

/* ============================================================================
 * (e) FWHT16 over Q4: exact butterfly, scalar/SIMD agreement, spectrum,
 *     Parseval and Dirichlet receipts.
 * ========================================================================== */
void test_fwht16_q4_spectrum() {
    std::cout << "[e] FWHT16 over Q4\n";

    std::int64_t in_i[16];
    for (int i = 0; i < 16; ++i) in_i[i] = static_cast<std::int64_t>(i) - 7;  // -7..8

    // Oracle 1: the butterfly must equal the direct Hadamard product.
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
          "integer butterfly == direct Hadamard matrix product");

    // Oracle 2: H16 is an involution up to the factor 16.
    std::int64_t twice[16];
    fwht16_scalar_i64(out_i, twice);
    bool involution = true;
    for (int i = 0; i < 16; ++i) involution = involution && twice[i] == 16 * in_i[i];
    check(involution, "the integer transform is an involution up to the factor 16");

    // Oracle 3: the dispatched entry point is the scalar oracle bit-for-bit,
    // and on an AVX2-attesting host the vector butterfly is actually compared.
    double in_d[16];
    double out_s[16];
    double out_a[16];
    for (int i = 0; i < 16; ++i) in_d[i] = static_cast<double>(in_i[i]);
    fwht16_scalar_f64(in_d, out_s);
    fwht16_avx2_f64(in_d, out_a);
    check(std::memcmp(out_s, out_a, sizeof(out_s)) == 0,
          "dispatched FWHT16 entry point == the scalar oracle bit-for-bit");
    if (cyber::cognitive::avx2_attested()) {
        check(std::memcmp(out_s, out_a, sizeof(out_s)) == 0,
              "AVX2 FWHT16 butterfly == scalar bit-for-bit (attested)");
    } else {
        ++g_nodata;
        std::cout << "  NODATA:fwht16-avx2-not-attested "
                     "(host lacks AVX2; scalar oracle still exercised)\n";
    }
    bool f64_matches_int = true;
    for (int i = 0; i < 16; ++i) {
        f64_matches_int = f64_matches_int && (out_s[i] == static_cast<double>(out_i[i]));
    }
    check(f64_matches_int, "the f64 butterfly reproduces the exact integer transform");

    // Exact-integer receipt: Parseval in unsigned __int128.
    const Fwht16Receipt ri = fwht16_receipt_i64(in_i);
    check(ri.parseval_exact, "Parseval receipt: ||H16 x||^2 == 16 ||x||^2 exactly");
    check(ri.norm_out == 16.0 * ri.norm_in, "the receipt reports the exact norm ratio 16");
    double band_sum = 0.0;
    for (const double e : ri.band_energy) band_sum += e;
    check(std::fabs(band_sum - ri.norm_in) <= 1e-12 * std::max(1.0, ri.norm_in),
          "band energies sum to ||x||^2");
    check(ri.dirichlet_consistent,
          "Dirichlet energy from the 2|S| spectrum == the 32-edge sum");

    // Q4 Laplacian: eigenvalue 2|S| with multiplicities 1,4,6,4,1.
    double lap[16][16] = {};
    for (int u = 0; u < 16; ++u) {
        lap[u][u] = 4.0;
        for (int b = 0; b < 4; ++b) lap[u][u ^ (1 << b)] -= 1.0;
    }
    std::array<int, 5> multiplicities{};
    bool eigen_relation = true;
    for (int s = 0; s < 16; ++s) {
        ++multiplicities[static_cast<std::size_t>(
            __builtin_popcount(static_cast<unsigned>(s)))];
        for (int u = 0; u < 16; ++u) {
            double lu = 0.0;
            for (int v = 0; v < 16; ++v) {
                const double chi =
                    (__builtin_popcount(static_cast<unsigned>(s & v)) & 1) ? -1.0 : 1.0;
                lu += lap[u][v] * chi;
            }
            const double want = 2.0 *
                                __builtin_popcount(static_cast<unsigned>(s)) *
                                ((__builtin_popcount(static_cast<unsigned>(s & u)) & 1)
                                     ? -1.0
                                     : 1.0);
            eigen_relation = eigen_relation && std::fabs(lu - want) <= 1e-12;
        }
    }
    check(eigen_relation, "L_Q4 chi_S == 2|S| chi_S for every character");
    check((multiplicities == std::array<int, 5>{1, 4, 6, 4, 1}),
          "the Q4 Laplacian multiplicities are exactly 1,4,6,4,1");

    // IEEE receipt on a generic signal.
    double g[16] = {0.5, -1.25, 2.0, 0.0, -3.5, 1.0, 0.75, -0.25,
                    4.0, -2.0, 1.5, 0.0, -0.5, 2.5, -1.5, 0.25};
    const Fwht16Receipt rg = fwht16_receipt_f64(g);
    check(rg.parseval_exact, "f64 Parseval residual is inside the receipt tolerance");
    check(rg.dirichlet_consistent, "f64 Dirichlet spectrum == edge sum");
}

/* ============================================================================
 * (g) Authority hardening regressions.
 *
 * Three defects found by the W12-TESSERACT invariant audit:
 *   1. evaluate_promotion_gate accepted a producer plane outside the five-plane
 *      lattice (no-data authority) instead of the typed NODATA refusal used by
 *      every other authority path.
 *   2. apply_delta_in_place skipped the entity non-amplification check that
 *      commit_delta performs, so journal replay could install an entity above
 *      its producer plane.
 *   3. verify_fresh_read dereferenced an absent head on an empty history.
 *
 * The checks below are the counterexamples as durable assertions. They are
 * accumulated rather than aborting one-by-one so a pre-fix run reports every
 * violation it can reach; the empty-history case is last because the pre-fix
 * code dereferences null there.
 * ========================================================================== */
void test_authority_hardening_regressions() {
    std::cout << "[g] authority hardening regressions\n";
    int failures = 0;
    auto expect = [&](bool cond, const std::string& what) {
        if (!cond) {
            std::cerr << "[FAIL] " << what << "\n";
            ++failures;
        } else {
            ++g_checks;
            std::cout << "  ok: " << what << "\n";
        }
    };

    TesseractUniverseRoot root;
    TesseractDelta seed;
    seed.producer_plane = AuthorityPlane::TRAINING;
    seed.upsert_entities.push_back(TesseractEntity::make(
        EntityKind::GAN_FINDING, "harden::seed", "seed", AuthorityPlane::TRAINING));
    const CommitResult c = root.commit_delta(seed);
    expect(c.ok, "hardening fixture committed");

    // 1. Promotion gate: out-of-lattice producer authority is typed NODATA.
    PromotionGateRequest req;
    req.producer_plane       = static_cast<AuthorityPlane>(200);
    req.judge_plane          = AuthorityPlane::PROMOTION;
    req.source_generation_id = c.generation_id;
    req.source_sha256        = c.generation_sha256;
    req.evidence_sha256      = std::string(64, 'a');
    const PromotionGateResult gate = root.evaluate_promotion_gate(req);
    expect(!gate.approved, "promotion gate rejects out-of-lattice producer authority");
    expect(gate.reason.rfind("NODATA:authority-plane:producer:", 0) == 0,
           "promotion gate refusal is the typed NODATA authority-plane reason");

    // Control: the same request with an in-lattice producer is still approved.
    PromotionGateRequest good = req;
    good.producer_plane = AuthorityPlane::TRAINING;
    const PromotionGateResult good_gate = root.evaluate_promotion_gate(good);
    expect(good_gate.approved && good_gate.decision_sha256.size() == 64,
           "promotion gate control: in-lattice producer is still approved");

    // 2. apply_delta_in_place: entity non-amplification is enforced.
    TesseractDelta amp;
    amp.producer_plane = AuthorityPlane::FACT;
    amp.upsert_entities.push_back(TesseractEntity::make(
        EntityKind::ANTIBODY, "harden::amp", "amp", AuthorityPlane::PROMOTION));
    const uint64_t epoch_before = root.current_generation_id();
    const CommitResult inplace = root.apply_delta_in_place(amp);
    expect(!inplace.ok, "apply_delta_in_place rejects an entity above its producer plane");
    expect(inplace.error.rfind("Axiom 2.3 violation: entity authority", 0) == 0,
           "apply_delta_in_place refusal is the Axiom 2.3 violation");
    expect(root.current_generation_id() == epoch_before,
           "apply_delta_in_place refusal publishes no generation");

    // Control: the ordinary commit path agrees on the same delta.
    TesseractUniverseRoot control;
    const CommitResult committed = control.commit_delta(amp);
    expect(!committed.ok &&
               committed.error.rfind("Axiom 2.3 violation: entity authority", 0) == 0,
           "commit_delta control agrees on the same delta");

    // 3. verify_fresh_read on an empty history is typed, not a null deref.
    TesseractUniverseRoot empty;
    auto& generations = empty.*get(GenerationsMemberTag{});
    generations.clear();
    const FreshReadCheck fresh = empty.verify_fresh_read(0, "");
    expect(!fresh.fresh && fresh.error == "NODATA:no-head",
           "verify_fresh_read on empty history returns typed NODATA:no-head");

    check(failures == 0, "authority hardening regressions all held");
}

} // namespace

int main() {
    std::cout << "W2-TESSERACT: TesseractUniverseRoot characterization & sparse proofs\n";
    test_sparse_memory_is_o_k_not_o_2d();
    test_order_independent_determinism();
    test_authority_lattice();
    test_loss_receipt_and_typed_nodata();
    test_accessor_safety_empty_and_moved_from();
    test_authority_hardening_regressions();
    test_fwht16_q4_spectrum();
    std::cout << "ALL CHECKS PASSED (" << g_checks << " assertions, " << g_nodata
              << " NODATA)\n";
    return 0;
}
