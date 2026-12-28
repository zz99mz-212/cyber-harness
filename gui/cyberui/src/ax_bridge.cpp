// cyberui - fixed-capacity accessibility tree snapshot (Plan 31 Wave 13,
// lane L13.5).
//
// Ownership: only this translation unit is owned by the lane, so the test
// surface is declared and defined here and mirrored (prototypes only) in
// tests/test_zero_alloc_hotpaths.cpp.
//
// A frame is: begin() -> add_node()* -> commit(). The snapshot is a flat,
// fixed array of 256 nodes with parent indices, so reading it back is a pointer
// walk - never a heap allocation, never a std::string, never a std::vector.
// Labels are copied into fixed 48-byte fields and truncation is counted, not
// hidden. Every rejection is typed:
//   0                     accepted
//   CYBERUI_EINVAL (-1)   null handle, bad parent, bad index, tree shape
//   CYBERUI_ECAP  (-4)    the 256-node capacity is exhausted (overflow++)
// commit() validates the shape (node 0 is the root, parent < child index) and
// only then bumps generation/frame, so a rejected frame is never half-published.

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "cyberui/cyberui.h"

namespace {

constexpr std::uint32_t kMagic = 0x4158534Eu;  // "AXSN"
constexpr std::uint32_t kMaxNodes = 256;
constexpr std::uint32_t kLabelBytes = 48;
constexpr std::uint16_t kNoParent = 0xFFFFu;
constexpr std::uint32_t kStorageAlign = 16;

enum AxRole : std::uint8_t {
    kRoleRoot = 0,
    kRolePanel = 1,
    kRoleButton = 2,
    kRoleText = 3,
    kRoleSlider = 4,
    kRoleCanvas = 5,
    kRoleCheckbox = 6,
    kRoleList = 7,
    kRoleUnknown = 255,
};

struct AxNode {
    float bounds[4];
    char label[kLabelBytes];
    std::uint16_t parent;
    std::uint8_t role;
    std::uint8_t depth;
    std::uint8_t visible;
};

// Double-buffered: add_node() edits `staging`; commit() validates it and only
// then copies it over `nodes`. A rejected frame therefore never destroys the
// previously committed one (see the contract in cyberui.h).
struct AxSnapshot {
    std::uint32_t magic;
    std::uint32_t count;              // committed
    std::uint32_t overflow;           // committed
    std::uint32_t generation;
    std::uint64_t frame;
    std::uint64_t label_truncations;   // committed
    std::uint32_t staging_count;
    std::uint32_t staging_overflow;
    std::uint32_t in_frame;
    std::uint64_t staging_label_truncations;
    AxNode nodes[kMaxNodes];          // committed
    AxNode staging[kMaxNodes];        // in-progress frame
};

static_assert(kMaxNodes <= (kNoParent - 1u), "parent sentinel must not collide with a node index");

AxSnapshot* as_snapshot(void* handle) {
    auto* snapshot = static_cast<AxSnapshot*>(handle);
    if (snapshot == nullptr || snapshot->magic != kMagic) return nullptr;
    return snapshot;
}

const AxSnapshot* as_snapshot(const void* handle) {
    const auto* snapshot = static_cast<const AxSnapshot*>(handle);
    if (snapshot == nullptr || snapshot->magic != kMagic) return nullptr;
    return snapshot;
}

// Bounded copy of a NUL-terminated label into a fixed field. Returns the number
// of bytes dropped (0 when it fit).
std::uint32_t copy_label(char* dst, std::uint32_t capacity, const char* src) {
    if (capacity == 0) return src == nullptr ? 0 : static_cast<std::uint32_t>(std::strlen(src));
    if (src == nullptr) {
        dst[0] = '\0';
        return 0;
    }
    std::uint32_t i = 0;
    while (i + 1u < capacity && src[i] != '\0') {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
    return static_cast<std::uint32_t>(std::strlen(src + i));
}

std::uint64_t fnv1a(std::uint64_t hash, const void* data, std::size_t bytes) {
    const auto* p = static_cast<const std::uint8_t*>(data);
    for (std::size_t i = 0; i < bytes; ++i) {
        hash ^= p[i];
        hash *= 0x100000001B3ull;
    }
    return hash;
}

}  // namespace

extern "C" {

std::size_t cyberui_ax_snapshot_storage_bytes() { return sizeof(AxSnapshot) + kStorageAlign - 1u; }

void* cyberui_ax_snapshot_init(void* storage, std::size_t storage_bytes) {
    if (storage == nullptr) return nullptr;
    const auto base = reinterpret_cast<std::uintptr_t>(storage);
    const std::uintptr_t aligned = (base + kStorageAlign - 1u) & ~(std::uintptr_t{kStorageAlign} - 1u);
    const std::size_t padding = aligned - base;
    if (storage_bytes < padding + sizeof(AxSnapshot)) return nullptr;
    auto* snapshot = reinterpret_cast<AxSnapshot*>(aligned);
    std::memset(snapshot, 0, sizeof(AxSnapshot));
    snapshot->magic = kMagic;
    return snapshot;
}

// Starts a frame. The previous committed generation stays readable until
// commit() publishes the new one: begin() only resets the staging buffer.
void cyberui_ax_snapshot_begin(void* handle) {
    AxSnapshot* snapshot = as_snapshot(handle);
    if (snapshot == nullptr) return;
    snapshot->staging_count = 0;
    snapshot->staging_overflow = 0;
    snapshot->staging_label_truncations = 0;
    snapshot->in_frame = 1;
}

// Appends one node. `parent` is kNoParent (0xFFFF) for the root or an index of
// an already-added node. Returns a CYBERUI_* status.
int cyberui_ax_add_node(void* handle, std::uint16_t parent, std::uint8_t role, const char* label,
                        float x, float y, float w, float h) {
    AxSnapshot* snapshot = as_snapshot(handle);
    if (snapshot == nullptr) return CYBERUI_EINVAL;
    if (!snapshot->in_frame) {
        // add_node() without begin() continues the committed frame (the
        // historical behaviour): seed staging from it and open a frame.
        std::memcpy(snapshot->staging, snapshot->nodes,
                    snapshot->count * sizeof(AxNode));
        snapshot->staging_count = snapshot->count;
        snapshot->staging_overflow = snapshot->overflow;
        snapshot->staging_label_truncations = snapshot->label_truncations;
        snapshot->in_frame = 1;
    }
    if (parent != kNoParent && parent >= snapshot->staging_count) return CYBERUI_EINVAL;
    if (snapshot->staging_count >= kMaxNodes) {
        ++snapshot->staging_overflow;
        return CYBERUI_ECAP;
    }
    AxNode& node = snapshot->staging[snapshot->staging_count];
    node.parent = parent;
    node.role = role;
    node.depth = parent == kNoParent
                     ? 0
                     : static_cast<std::uint8_t>(snapshot->staging[parent].depth + 1u);
    node.bounds[0] = x;
    node.bounds[1] = y;
    node.bounds[2] = w;
    node.bounds[3] = h;
    node.visible = 1;
    snapshot->staging_label_truncations += copy_label(node.label, kLabelBytes, label);
    ++snapshot->staging_count;
    return CYBERUI_OK;
}

// Validates and publishes the frame. Returns the node count, or CYBERUI_EINVAL
// when the tree is malformed (nothing is published in that case).
int cyberui_ax_snapshot_commit(void* handle) {
    AxSnapshot* snapshot = as_snapshot(handle);
    if (snapshot == nullptr) return CYBERUI_EINVAL;
    if (snapshot->in_frame) {
        const std::uint32_t n = snapshot->staging_count;
        bool valid = true;
        if (n > 0) {
            if (snapshot->staging[0].parent != kNoParent) valid = false;
            for (std::uint32_t i = 1; valid && i < n; ++i) {
                if (snapshot->staging[i].parent >= i) valid = false;
            }
        }
        if (!valid) {
            // A rejected frame is terminal: drop staging so every readback
            // keeps seeing the previously committed frame, never the rejected
            // one.
            snapshot->in_frame = 0;
            return CYBERUI_EINVAL;
        }
        std::memcpy(snapshot->nodes, snapshot->staging, n * sizeof(AxNode));
        snapshot->count = n;
        snapshot->overflow = snapshot->staging_overflow;
        snapshot->label_truncations = snapshot->staging_label_truncations;
        snapshot->in_frame = 0;
    }
    ++snapshot->generation;
    ++snapshot->frame;
    return static_cast<int>(snapshot->count);
}

std::uint32_t cyberui_ax_node_count(const void* handle) {
    const AxSnapshot* snapshot = as_snapshot(handle);
    return snapshot == nullptr ? 0 : snapshot->count;
}

std::uint32_t cyberui_ax_overflow_count(const void* handle) {
    const AxSnapshot* snapshot = as_snapshot(handle);
    if (snapshot == nullptr) return 0;
    // While a frame is being built its overflow is the live one; after commit
    // (or a rejection) the committed frame's value is reported.
    return snapshot->in_frame ? snapshot->staging_overflow : snapshot->overflow;
}

std::uint32_t cyberui_ax_generation(const void* handle) {
    const AxSnapshot* snapshot = as_snapshot(handle);
    return snapshot == nullptr ? 0 : snapshot->generation;
}

std::uint32_t cyberui_ax_label_truncations(const void* handle) {
    const AxSnapshot* snapshot = as_snapshot(handle);
    if (snapshot == nullptr) return 0;
    const std::uint64_t value = snapshot->in_frame ? snapshot->staging_label_truncations
                                                  : snapshot->label_truncations;
    return static_cast<std::uint32_t>(value);
}

std::uint32_t cyberui_ax_capacity() { return kMaxNodes; }

// Reads one node back. `label_out` may be null; when non-null it is always
// NUL-terminated within label_capacity. `bounds_out` receives x, y, w, h.
int cyberui_ax_node_get(const void* handle, std::uint32_t index, std::uint16_t* out_parent,
                        std::uint8_t* out_role, char* label_out, std::uint32_t label_capacity,
                        float bounds_out[4]) {
    const AxSnapshot* snapshot = as_snapshot(handle);
    // Readback is of the committed frame: commit() is the publish point, so an
    // in-progress or rejected frame is never observable here.
    if (snapshot == nullptr || index >= snapshot->count) return CYBERUI_EINVAL;
    const AxNode& node = snapshot->nodes[index];
    if (out_parent != nullptr) *out_parent = node.parent;
    if (out_role != nullptr) *out_role = node.role;
    if (bounds_out != nullptr) {
        bounds_out[0] = node.bounds[0];
        bounds_out[1] = node.bounds[1];
        bounds_out[2] = node.bounds[2];
        bounds_out[3] = node.bounds[3];
    }
    if (label_out != nullptr && label_capacity > 0) {
        std::uint32_t i = 0;
        while (i + 1u < label_capacity && node.label[i] != '\0') {
            label_out[i] = node.label[i];
            ++i;
        }
        label_out[i] = '\0';
    }
    return CYBERUI_OK;
}

// Visibility is a per-node flag: hidden nodes stay in the tree (the host may
// still need their geometry) but an assistive client must not announce them.
int cyberui_ax_set_node_visible(void* handle, std::uint32_t index, int visible) {
    AxSnapshot* snapshot = as_snapshot(handle);
    if (snapshot == nullptr || index >= snapshot->count) return CYBERUI_EINVAL;
    snapshot->nodes[index].visible = visible != 0 ? 1u : 0u;
    return CYBERUI_OK;
}

int cyberui_ax_node_visible(const void* handle, std::uint32_t index) {
    const AxSnapshot* snapshot = as_snapshot(handle);
    if (snapshot == nullptr || index >= snapshot->count) return 0;
    return snapshot->nodes[index].visible != 0 ? 1 : 0;
}

// Deterministic 128-bit FNV-1a digest over the committed node array. Used by
// tests (and future damage tracking) to compare frames without heap strings.
void cyberui_ax_snapshot_digest(const void* handle, std::uint64_t out[2]) {
    const AxSnapshot* snapshot = as_snapshot(handle);
    if (out == nullptr) return;
    if (snapshot == nullptr) {
        out[0] = out[1] = 0;
        return;
    }
    std::uint64_t a = 0xCBF29CE484222325ull;
    std::uint64_t b = 0x84222325CBF29CE4ull;
    a = fnv1a(a, &snapshot->count, sizeof snapshot->count);
    b = fnv1a(b, &snapshot->overflow, sizeof snapshot->overflow);
    for (std::uint32_t i = 0; i < snapshot->count; ++i) {
        const AxNode& node = snapshot->nodes[i];
        a = fnv1a(a, &node.parent, sizeof node.parent);
        a = fnv1a(a, &node.role, sizeof node.role);
        a = fnv1a(a, &node.visible, sizeof node.visible);
        a = fnv1a(a, node.bounds, sizeof node.bounds);
        b = fnv1a(b, node.label, sizeof node.label);
    }
    out[0] = a;
    out[1] = b;
}

// Static role spelling for logs and tests (never allocates).
const char* cyberui_ax_role_name(std::uint8_t role) {
    switch (role) {
        case kRoleRoot: return "root";
        case kRolePanel: return "panel";
        case kRoleButton: return "button";
        case kRoleText: return "text";
        case kRoleSlider: return "slider";
        case kRoleCanvas: return "canvas";
        case kRoleCheckbox: return "checkbox";
        case kRoleList: return "list";
        default: return "unknown";
    }
}

}  // extern "C"
