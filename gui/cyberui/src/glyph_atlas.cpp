// cyberui - subpixel glyph atlas with a fixed arena and an LRU glyph cache
// (Plan 31 Wave 13, lane L13.5).
//
// Ownership: this lane owns only this translation unit, so the test surface is
// declared and defined here and mirrored (prototypes only) in
// tests/test_zero_alloc_hotpaths.cpp. The ABI is deliberately primitive-only:
// opaque void* handles, caller-provided storage, and out-parameters.
//
// Design:
//   * Every byte lives in caller storage handed to cyberui_glyph_atlas_init().
//     The metadata and the coverage arena share that one block, so after init a
//     lookup is a pure cache probe - it can never reach operator new.
//   * The cache key is (codepoint, pixel size, subpixel bucket). The bucket
//     selects a horizontal phase of 0, 1/4, 1/2 or 3/4 px, and the rasteriser
//     applies it, so the four bitmaps for one glyph genuinely differ. A test
//     that only ever looks at bucket 0 would prove nothing.
//   * The cache is 64 sets x 4 ways with per-set LRU. Eviction recycles the
//     victim's arena cell in place; there is no free list and no fragmentation.
//   * The rasteriser is a deterministic procedural stub: an anti-aliased
//     ellipse (optionally a ring) whose radii come from the codepoint bits.
//     It returns 8-bit coverage bitmaps, which is the contract a real font
//     rasteriser will satisfy later.

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace {

constexpr std::uint32_t kMagic = 0x474C5946u;  // "GLYF"
constexpr std::uint32_t kSets = 64;
constexpr std::uint32_t kWays = 4;
constexpr std::uint32_t kSlots = kSets * kWays;
constexpr std::uint32_t kSubpixelBuckets = 4;
constexpr std::uint32_t kMinGlyphPx = 6;
constexpr std::uint32_t kMaxGlyphPx = 32;
constexpr std::uint32_t kCellBytes = kMaxGlyphPx * kMaxGlyphPx;
constexpr std::uint32_t kStorageAlign = 16;

struct GlyphEntry {
    std::uint32_t codepoint;
    std::uint32_t width;
    std::uint32_t height;
    std::uint32_t stride;
    std::uint64_t age;
    std::uint16_t px_size;
    std::uint8_t bucket;
    std::uint8_t valid;
};

struct GlyphAtlas {
    std::uint32_t magic;
    std::uint32_t slots;
    std::uint64_t clock;
    std::uint64_t lookups;
    std::uint64_t hits;
    std::uint64_t misses;
    std::uint64_t evictions;
    GlyphEntry entries[kSlots];
    alignas(16) std::uint8_t arena[kSlots][kCellBytes];
};

static_assert((kSets & (kSets - 1u)) == 0, "set count must be a power of two");
static_assert(kWays > 0, "the cache needs at least one way per set");

GlyphAtlas* as_atlas(void* handle) {
    auto* atlas = static_cast<GlyphAtlas*>(handle);
    if (atlas == nullptr || atlas->magic != kMagic) return nullptr;
    return atlas;
}

const GlyphAtlas* as_atlas(const void* handle) {
    const auto* atlas = static_cast<const GlyphAtlas*>(handle);
    if (atlas == nullptr || atlas->magic != kMagic) return nullptr;
    return atlas;
}

std::uint32_t mix_key(std::uint32_t codepoint, std::uint16_t px_size, std::uint8_t bucket) {
    std::uint32_t h = codepoint * 0x9E3779B1u;
    h ^= static_cast<std::uint32_t>(px_size) * 0x85EBCA77u;
    h ^= static_cast<std::uint32_t>(bucket) * 0xC2B2AE3Du;
    h ^= h >> 16;
    h *= 0x7FEB352Du;
    h ^= h >> 15;
    return h;
}

// Deterministic procedural coverage rasteriser. The subpixel bucket shifts the
// shape horizontally by bucket/4 px, which is exactly the phase a real
// rasteriser would bake into the bitmap.
void rasterize(std::uint32_t codepoint, std::uint16_t px_size, std::uint8_t bucket,
               std::uint8_t* out, std::uint32_t& width, std::uint32_t& height,
               std::uint32_t& stride) {
    width = std::clamp<std::uint32_t>(px_size, kMinGlyphPx, kMaxGlyphPx);
    height = width;
    stride = width;
    std::memset(out, 0, kCellBytes);

    const std::uint32_t bits = codepoint == 0 ? 0x5A5Au : codepoint;
    const float phase = static_cast<float>(bucket) * 0.25f;
    const float cx = (static_cast<float>(width) - 1.0f) * 0.5f + phase;
    const float cy = (static_cast<float>(height) - 1.0f) * 0.5f;
    const float rx = std::max(1.5f, (0.30f + 0.05f * static_cast<float>(bits & 3u)) *
                                       static_cast<float>(width));
    const float ry = std::max(1.5f, (0.30f + 0.05f * static_cast<float>((bits >> 2) & 3u)) *
                                       static_cast<float>(height));
    const bool ring = ((bits >> 4) & 1u) != 0;
    const float inner = ring ? 0.55f : 0.0f;
    const float aa = static_cast<float>(width) * 0.5f;

    for (std::uint32_t y = 0; y < height; ++y) {
        for (std::uint32_t x = 0; x < width; ++x) {
            const float dx = (static_cast<float>(x) - cx) / rx;
            const float dy = (static_cast<float>(y) - cy) / ry;
            const float d = std::sqrt(dx * dx + dy * dy);
            float coverage = std::clamp((1.0f - d) * aa, 0.0f, 1.0f);
            if (ring) coverage *= std::clamp((d - inner) * aa, 0.0f, 1.0f);
            out[y * stride + x] = static_cast<std::uint8_t>(coverage * 255.0f + 0.5f);
        }
    }
}

}  // namespace

extern "C" {

// Bytes the caller must provide. Includes alignment padding, so a buffer of
// this size works from any address.
std::size_t cyberui_glyph_atlas_storage_bytes() {
    return sizeof(GlyphAtlas) + kStorageAlign - 1u;
}

// Reserves the arena. `storage_bytes` must be at least storage_bytes().
void* cyberui_glyph_atlas_init(void* storage, std::size_t storage_bytes) {
    if (storage == nullptr) return nullptr;
    const auto base = reinterpret_cast<std::uintptr_t>(storage);
    const std::uintptr_t aligned = (base + kStorageAlign - 1u) & ~(std::uintptr_t{kStorageAlign} - 1u);
    const std::size_t padding = aligned - base;
    if (storage_bytes < padding + sizeof(GlyphAtlas)) return nullptr;
    auto* atlas = reinterpret_cast<GlyphAtlas*>(aligned);
    std::memset(atlas, 0, sizeof(GlyphAtlas));
    atlas->magic = kMagic;
    atlas->slots = kSlots;
    return atlas;
}

// Drops every cached glyph. Not a hot path.
void cyberui_glyph_atlas_reset(void* handle) {
    GlyphAtlas* atlas = as_atlas(handle);
    if (atlas == nullptr) return;
    std::memset(atlas, 0, sizeof(GlyphAtlas));
    atlas->magic = kMagic;
    atlas->slots = kSlots;
}

// One cache probe. Returns the coverage bitmap (stride bytes per row) or
// nullptr for an invalid handle / size / bucket. The pointer stays valid until
// the same cache set evicts the entry, so callers copy or draw immediately.
const std::uint8_t* cyberui_glyph_lookup(void* handle, std::uint32_t codepoint,
                                        std::uint16_t px_size, std::uint8_t subpixel_bucket,
                                        std::uint32_t* out_width, std::uint32_t* out_height,
                                        std::uint32_t* out_stride) {
    GlyphAtlas* atlas = as_atlas(handle);
    if (atlas == nullptr || subpixel_bucket >= kSubpixelBuckets) return nullptr;
    if (px_size < kMinGlyphPx || px_size > kMaxGlyphPx) return nullptr;

    ++atlas->lookups;
    const std::uint32_t set = mix_key(codepoint, px_size, subpixel_bucket) & (kSets - 1u);
    GlyphEntry* ways = &atlas->entries[set * kWays];

    std::uint32_t victim = 0;
    std::uint64_t oldest = UINT64_MAX;
    for (std::uint32_t i = 0; i < kWays; ++i) {
        GlyphEntry& entry = ways[i];
        if (entry.valid != 0 && entry.codepoint == codepoint && entry.px_size == px_size &&
            entry.bucket == subpixel_bucket) {
            entry.age = ++atlas->clock;
            ++atlas->hits;
            if (out_width != nullptr) *out_width = entry.width;
            if (out_height != nullptr) *out_height = entry.height;
            if (out_stride != nullptr) *out_stride = entry.stride;
            return atlas->arena[set * kWays + i];
        }
        if (entry.valid == 0) {
            if (oldest != 0) {
                oldest = 0;
                victim = i;
            }
        } else if (entry.age < oldest) {
            oldest = entry.age;
            victim = i;
        }
    }

    ++atlas->misses;
    GlyphEntry& entry = ways[victim];
    if (entry.valid != 0) ++atlas->evictions;
    std::uint8_t* cell = atlas->arena[set * kWays + victim];
    entry.valid = 0;
    rasterize(codepoint, px_size, subpixel_bucket, cell, entry.width, entry.height, entry.stride);
    entry.codepoint = codepoint;
    entry.px_size = px_size;
    entry.bucket = subpixel_bucket;
    entry.age = ++atlas->clock;
    entry.valid = 1;
    if (out_width != nullptr) *out_width = entry.width;
    if (out_height != nullptr) *out_height = entry.height;
    if (out_stride != nullptr) *out_stride = entry.stride;
    return cell;
}

// hits, misses, evictions, lookups. A miss means "rasterised", never "heap".
void cyberui_glyph_atlas_stats(const void* handle, std::uint64_t out[4]) {
    const GlyphAtlas* atlas = as_atlas(handle);
    if (out == nullptr) return;
    if (atlas == nullptr) {
        out[0] = out[1] = out[2] = out[3] = 0;
        return;
    }
    out[0] = atlas->hits;
    out[1] = atlas->misses;
    out[2] = atlas->evictions;
    out[3] = atlas->lookups;
}

std::uint32_t cyberui_glyph_atlas_slots() { return kSlots; }
std::uint32_t cyberui_glyph_atlas_subpixel_buckets() { return kSubpixelBuckets; }

}  // extern "C"
