/* cyberui - stable C ABI (foundation subset).
 *
 * This header is the contract a future C# binding (or any FFI host) compiles
 * against. Handles are opaque; strings are UTF-8 and owned by cyberui unless
 * documented otherwise. The ABI is versioned: cyberui_abi_version() returns
 * (major << 16 | minor). Additive changes bump minor, breaking changes major.
 */
#ifndef CYBERUI_C_H
#define CYBERUI_C_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CYBERUI_ABI_MAJOR 0
#define CYBERUI_ABI_MINOR 1

typedef struct CyberUISurface CyberUISurface;

typedef struct CyberUIColor {
    uint8_t r, g, b, a;
} CyberUIColor;

typedef struct CyberUIRect {
    float x, y, w, h;
} CyberUIRect;

/* Packed colour: 0xRRGGBBAA (red in the high byte, alpha in the low byte). */
typedef uint32_t CyberUIRGBA;

uint32_t cyberui_abi_version(void);
const char* cyberui_version_string(void);
const char* cyberui_backend_nodata(const char* backend_name);

CyberUISurface* cyberui_surface_create(int width, int height);
void cyberui_surface_destroy(CyberUISurface* surface);
int cyberui_surface_width(const CyberUISurface* surface);
int cyberui_surface_height(const CyberUISurface* surface);
void cyberui_surface_clear(CyberUISurface* surface, CyberUIRGBA color);
int cyberui_surface_write_ppm(const CyberUISurface* surface, const char* path);

void cyberui_fill_rect(CyberUISurface* surface, CyberUIRect rect, CyberUIRGBA color);
void cyberui_fill_rounded_rect(CyberUISurface* surface, CyberUIRect rect, float radius,
                              CyberUIRGBA color);
void cyberui_fill_rect_linear_gradient(CyberUISurface* surface, CyberUIRect rect,
                                      float x0, float y0, float x1, float y1,
                                      CyberUIRGBA c0, CyberUIRGBA c1);
void cyberui_draw_text(CyberUISurface* surface, const char* utf8, float x, float y,
                       float size, CyberUIRGBA color);

/* Last error message for the current thread, or "" when the last call
 * succeeded. Never NULL. */
const char* cyberui_last_error(void);

/* ==========================================================================
 * Cockpit scene ABI (Plan 30 §7.9.2): retained-mode canvas widgets for
 * direct Avalonia cockpit parity, damage-rect dirty rendering and a
 * deterministic surface digest.
 *
 * Status codes are typed and never a silent success:
 *   0  CYBERUI_OK
 *  -1  CYBERUI_EINVAL   null handle / invalid argument
 *  -2  CYBERUI_EIO      file missing or unreadable
 *  -3  CYBERUI_ESCHEMA  tokens.v1.json does not match the v1 schema
 *  -4  CYBERUI_ECAP    fixed-capacity scene exhausted
 *  -5  CYBERUI_ELIMIT  input exceeds a documented bound
 * Fragments of a render return the number of damage rects written (>= 0).
 * ========================================================================== */
#define CYBERUI_OK 0
#define CYBERUI_EINVAL (-1)
#define CYBERUI_EIO (-2)
#define CYBERUI_ESCHEMA (-3)
#define CYBERUI_ECAP (-4)
#define CYBERUI_ELIMIT (-5)
/* The requested capability is not built into this library. The companion
 * status query carries the typed "NODATA:<reason>" string. */
#define CYBERUI_ENODATA (-6)

typedef struct CyberUIScene CyberUIScene;

/* The cockpit scene stanza is an additive ABI family with its own version:
 * cyberui_abi_version() stays the foundation-surface version pinned by
 * tests/test_backends.cpp, while callers of the scene API negotiate with
 * cyberui_scene_abi_version(). */
uint32_t cyberui_scene_abi_version(void);

/* Design tokens loaded from the shared tokens.v1.json SSOT
 * (gui/avalonia/Assets/tokens.v1.json). Colours are packed 0xRRGGBBAA. */
typedef struct CyberUITokensV1 {
    uint32_t bg_canvas;
    uint32_t bg_rail;
    uint32_t bg_card;
    uint32_t border_subtle;
    uint32_t text_primary;
    uint32_t text_muted;
    uint32_t accent_live;
    uint32_t accent_nodata;
    uint32_t accent_red;
    uint32_t accent_pulse;
    int32_t  reduced_motion_ms;
    float    question_pulse_hz;
} CyberUITokensV1;

/* One damage rect is four uint32 words: x, y, w, h. */
#define CYBERUI_MAX_DAMAGE_RECTS 16
#define CYBERUI_DAMAGE_WORDS_PER_RECT 4

/* Key codes for cyberui_scene_dispatch_key: printable ASCII keys use their
 * character value; non-printing keys live above 0x1000. */
#define CYBERUI_KEY_UP 0x1001u
#define CYBERUI_KEY_DOWN 0x1002u
#define CYBERUI_KEY_LEFT 0x1003u
#define CYBERUI_KEY_RIGHT 0x1004u
#define CYBERUI_KEY_BACKSPACE 0x1005u
#define CYBERUI_KEY_ESCAPE 0x1006u
#define CYBERUI_KEY_TAB 0x1007u
#define CYBERUI_MOD_CTRL 0x0001u
#define CYBERUI_MOD_SHIFT 0x0002u
#define CYBERUI_MOD_ALT 0x0004u

/* Scene lifecycle. The scene owns no surface; rendering targets a caller
 * surface of the same size (or larger). */
CyberUIScene* cyberui_scene_create(int width, int height);
void cyberui_scene_destroy(CyberUIScene* scene);

/* Parses the tokens.v1.json SSOT into `out_tokens`. The document is bounded to
 * 1 MiB: larger input returns CYBERUI_ELIMIT instead of being slurped. */
int cyberui_tokens_load_v1(const char* json_path, CyberUITokensV1* out_tokens);

/* Widget registration (retained mode). Each returns a CYBERUI_* status. */
int cyberui_scene_add_collapsible_rail(CyberUIScene* s, int32_t x, int32_t y, int32_t w, int32_t h);
int cyberui_scene_add_dyson_canvas(CyberUIScene* s, int32_t x, int32_t y, int32_t w, int32_t h);
/* `cov12x12` is a row-major 12x12 covariance; `out_pr` receives the
 * participation ratio (sum(lambda))^2 / sum(lambda^2) in [1, 12]. */
int cyberui_scene_add_rotor12d_canvas(CyberUIScene* s, const float cov12x12[144], float* out_pr);
int cyberui_scene_add_omnibox_bar(CyberUIScene* s, const char* tokens_json_path);
int cyberui_scene_add_slide_up_hud(CyberUIScene* s, int32_t x, int32_t y, int32_t w, int32_t h);
int cyberui_scene_add_glass_box_inspector(CyberUIScene* s, int32_t x, int32_t y, int32_t w,
                                         int32_t h);

/* Routes one key. Ctrl+K toggles the omnibox palette, printable keys edit the
 * omnibox text, arrows move the rail selection, Enter activates the focused
 * widget (collapse a card / toggle the HUD drawer), Escape closes overlays. */
int cyberui_scene_dispatch_key(CyberUIScene* s, uint32_t keycode, uint32_t mods);

/* Repaints dirty widgets into `surf` and writes up to CYBERUI_MAX_DAMAGE_RECTS
 * rects (4 uint32 each) into `out_damage_rects`, which must hold at least
 * CYBERUI_MAX_DAMAGE_RECTS * CYBERUI_DAMAGE_WORDS_PER_RECT words. Widgets that
 * do not fit stay dirty for the next call. Returns the rect count or a
 * CYBERUI_E* status. The render path performs no heap allocation. */
int cyberui_surface_render_dirty(CyberUIScene* s, CyberUISurface* surf,
                                uint32_t* out_damage_rects);

/* Deterministic golden proof: lowercase hex SHA-256 (64 chars + NUL) of the
 * surface's premultiplied RGBA8888 bytes. */
int cyberui_surface_sha256(const CyberUISurface* surf, char out_hex[65]);

/* ==========================================================================
 * Glass-box inspector ABI (Plan 31 L13.4): four file-backed retained panels
 * mirroring the Avalonia cockpit inspectors (Fleet, Model-Isomorphism,
 * Frontier Arena, Immune Console).
 *
 * A panel is a fixed-capacity value, never a heap graph: at most
 * CYBERUI_MAX_PANEL_ROWS rows of CYBERUI_PANEL_COLUMNS cells. The *_load
 * functions read the same artifacts the Avalonia panels read (bounded to
 * CYBERUI_PANEL_MAX_FILE_BYTES) and encode the source outcome in `state` and
 * `chip`:
 *   LIVE              the document parsed
 *   NODATA:<reason>   absent, oversized or malformed; row_count is 0
 *   ERROR:<reason>    the file exists but could not be read
 * A loader never seeds a row: absence is a typed string, not a zero.
 * Loading is setup-time (it may allocate while reading the file); rendering
 * and cell updates are allocation-free.
 * ========================================================================== */
#define CYBERUI_MAX_PANEL_ROWS 16
#define CYBERUI_PANEL_COLUMNS 6
#define CYBERUI_PANEL_CELL_CHARS 48
#define CYBERUI_PANEL_MAX_FILE_BYTES (8L * 1024L * 1024L)

typedef enum CyberUIPanelKind {
    CYBERUI_PANEL_FLEET = 1,
    CYBERUI_PANEL_MODEL_ISO = 2,
    CYBERUI_PANEL_FRONTIER = 3,
    CYBERUI_PANEL_IMMUNE = 4
} CyberUIPanelKind;

typedef enum CyberUIPanelState {
    CYBERUI_PANEL_LIVE = 0,
    CYBERUI_PANEL_NODATA = 1,
    CYBERUI_PANEL_ERROR = 2
} CyberUIPanelState;

typedef struct CyberUIPanelRow {
    char cell[CYBERUI_PANEL_COLUMNS][CYBERUI_PANEL_CELL_CHARS];
} CyberUIPanelRow;

typedef struct CyberUIPanel {
    uint32_t kind;
    uint32_t state;
    uint32_t row_count;
    uint32_t reserved;
    /* "LIVE · <path>" / "NODATA:<reason> · <path>" / "ERROR:<reason> · <path>" */
    char chip[96];
    /* One-line measured summary; badges (CMBEI, canary catch, freeze, Merkle
     * root, ...) live here as typed substrings. */
    char summary[128];
    /* Row-area placeholder when row_count == 0, else the row-count status. */
    char empty_text[64];
    CyberUIPanelRow rows[CYBERUI_MAX_PANEL_ROWS];
} CyberUIPanel;

/* File-backed loaders. `out_panel` is always filled when it is non-NULL, and
 * the return value is CYBERUI_OK for a produced panel (including a typed
 * NODATA/ERROR panel); CYBERUI_EINVAL is returned only for a NULL output. */
int cyberui_fleet_inspector_load(const char* snapshot_path, const char* receipt_path,
                                 CyberUIPanel* out_panel);
int cyberui_model_iso_load(const char* receipt_path, CyberUIPanel* out_panel);
int cyberui_frontier_arena_load(const char* bars_path, CyberUIPanel* out_panel);
int cyberui_immune_console_load(const char* receipt_path, const char* audit_path,
                                CyberUIPanel* out_panel);

/* Retained-mode widget: copies the fixed-capacity panel into the scene.
 * `panel` is validated (kind, row_count) and never retained by reference. */
int cyberui_scene_add_glass_panel(CyberUIScene* s, const CyberUIPanel* panel, int32_t x,
                                  int32_t y, int32_t w, int32_t h);
/* Number of glass panels in paint order, or CYBERUI_EINVAL for a NULL scene. */
int cyberui_scene_glass_panel_count(const CyberUIScene* s);
/* Copies the `index`-th panel (paint order) out. CYBERUI_EINVAL for a NULL
 * argument or an out-of-range index. */
int cyberui_scene_glass_panel_get(const CyberUIScene* s, int index, CyberUIPanel* out_panel);
/* Rebinds one retained cell. Only that cell becomes damage; an unchanged
 * string dirties nothing. CYBERUI_ELIMIT when the text does not fit. */
int cyberui_scene_panel_set_cell(CyberUIScene* s, int panel_index, int row, int col,
                                 const char* text);
/* Geometry of one cell in scene coordinates (x, y, w, h), clipped to the
 * panel box. CYBERUI_EINVAL for an out-of-range cell or a NULL argument. */
int cyberui_scene_panel_cell_rect(const CyberUIScene* s, int panel_index, int row, int col,
                                  uint32_t out_xywh[4]);

/* ==========================================================================
 * Hot-path ABI (Plan 31 §9 item 6 / lane L13.5): live window/event loop seam,
 * subpixel glyph atlas and fixed-capacity accessibility tree snapshot.
 *
 * These are additive families: the foundation version cyberui_abi_version()
 * stays 0.1 (pinned by the Avalonia ABI manifest), and callers negotiate these
 * with cyberui_hotpath_abi_version(). Every handle is opaque, every buffer is
 * caller-owned and every per-frame path is fixed-capacity: after the caller's
 * startup arena exists, no entry point here allocates heap memory.
 * ========================================================================== */
uint32_t cyberui_hotpath_abi_version(void);

/* --- Event loop seam ------------------------------------------------------
 * A non-blocking pump with an injectable event source. The headless backend is
 * the injection queue itself; X11/Wayland native polling is compiled only when
 * the build defines CYBERUI_X11_EVENT_BACKEND / CYBERUI_WAYLAND_EVENT_BACKEND.
 * Without those macros the backend still exists and reports a typed
 * "NODATA:backend-not-enabled:<name>" - it never links Xlib/libwayland and is
 * never a silent no-op. */
#define CYBERUI_BACKEND_HEADLESS 0u
#define CYBERUI_BACKEND_X11 1u
#define CYBERUI_BACKEND_WAYLAND 2u

#define CYBERUI_EVENT_KEY_DOWN 1u
#define CYBERUI_EVENT_KEY_UP 2u
#define CYBERUI_EVENT_POINTER_DOWN 3u
#define CYBERUI_EVENT_POINTER_UP 4u
#define CYBERUI_EVENT_POINTER_MOVE 5u
#define CYBERUI_EVENT_RESIZE 6u
#define CYBERUI_EVENT_EXPOSE 7u
#define CYBERUI_EVENT_CLOSE 8u

/* Bytes the caller must provide for cyberui_event_loop_init (alignment-safe
 * from any address). */
size_t cyberui_event_loop_storage_bytes(void);
/* `scene` may be NULL: the loop still drains and counts, it just cannot route
 * keys. Returns NULL when storage is too small. */
void* cyberui_event_loop_init(void* storage, size_t storage_bytes, CyberUIScene* scene);
/* Selects CYBERUI_BACKEND_*; returns CYBERUI_EINVAL for an unknown id. */
int cyberui_event_loop_set_backend(void* handle, uint32_t backend);
/* Attaches the platform connection (Display* / wl_display*); NULL detaches. */
int cyberui_event_loop_set_backend_state(void* handle, void* state);
/* Queues one host event. Returns CYBERUI_OK or CYBERUI_ECAP when the fixed
 * 128-slot queue is full (the event is dropped, never overwritten). */
int cyberui_event_loop_inject(void* handle, uint32_t kind, uint32_t key, uint32_t mods,
                              int32_t x, int32_t y, uint32_t w, uint32_t h);
/* Pops at most `budget` events and routes them. Always returns: it stops on an
 * empty injection queue and on an idle or NODATA backend. */
uint32_t cyberui_event_loop_drain(void* handle, uint32_t budget);
/* "OK:<backend>" or a typed "NODATA:<reason>". */
const char* cyberui_event_loop_status(const void* handle);
/* injected, pumped, dispatched, failed, unrouted, idle_polls, high_water,
 * closed. Pointer events are accepted-but-unrouted (the scene ABI has no
 * pointer entry point) and are counted in `unrouted`, never as routed. */
void cyberui_event_loop_stats(const void* handle, uint64_t out[8]);
/* kind, key, mods, x, y, w, h, result of the most recently drained event. */
void cyberui_event_loop_last_event(const void* handle, int64_t out[8]);
uint32_t cyberui_event_loop_queue_capacity(void);

/* --- Subpixel glyph atlas ------------------------------------------------
 * Fixed 64-set x 4-way LRU cache (256 cells) whose metadata and 8-bit coverage
 * arena live entirely in caller storage. The cache key is (codepoint, pixel
 * size, subpixel bucket): bucket 0..3 selects a horizontal phase of 0, 1/4,
 * 1/2 or 3/4 px and genuinely changes the bitmap. `cyberui_glyph_lookup`
 * returns a stride x height coverage bitmap owned by the atlas and valid until
 * that cache set evicts it, or NULL for an invalid handle, size (< 6 or > 32)
 * or bucket (>= 4). */
size_t cyberui_glyph_atlas_storage_bytes(void);
void* cyberui_glyph_atlas_init(void* storage, size_t storage_bytes);
void cyberui_glyph_atlas_reset(void* handle);
const uint8_t* cyberui_glyph_lookup(void* handle, uint32_t codepoint, uint16_t px_size,
                                   uint8_t subpixel_bucket, uint32_t* out_width,
                                   uint32_t* out_height, uint32_t* out_stride);
/* hits, misses, evictions, lookups. A miss means "rasterised", never "heap". */
void cyberui_glyph_atlas_stats(const void* handle, uint64_t out[4]);
uint32_t cyberui_glyph_atlas_slots(void);
uint32_t cyberui_glyph_atlas_subpixel_buckets(void);

/* --- Accessibility tree snapshot -----------------------------------------
 * A frame is begin() -> add_node()* -> commit(). The snapshot is a flat,
 * fixed array of 256 nodes with parent indices (the node index is its id for
 * the frame), 48-byte labels and a visibility flag. Labels are truncated and
 * the truncation is counted, never hidden. add_node returns CYBERUI_EINVAL for
 * a null handle / bad parent index and CYBERUI_ECAP when the capacity is
 * exhausted (overflow_count() reports it). commit validates the shape (node 0
 * is the root, every parent precedes its child) and only then publishes the
 * frame, returning the node count. Every rejection is typed and leaves the
 * previously committed frame readable. */
#define CYBERUI_AX_NO_PARENT 0xFFFFu

typedef enum CyberUIAxRole {
    CYBERUI_AX_ROLE_ROOT = 0,
    CYBERUI_AX_ROLE_PANEL = 1,
    CYBERUI_AX_ROLE_BUTTON = 2,
    CYBERUI_AX_ROLE_TEXT = 3,
    CYBERUI_AX_ROLE_SLIDER = 4,
    CYBERUI_AX_ROLE_CANVAS = 5,
    CYBERUI_AX_ROLE_CHECKBOX = 6,
    CYBERUI_AX_ROLE_LIST = 7,
    CYBERUI_AX_ROLE_UNKNOWN = 255
} CyberUIAxRole;

size_t cyberui_ax_snapshot_storage_bytes(void);
void* cyberui_ax_snapshot_init(void* storage, size_t storage_bytes);
void cyberui_ax_snapshot_begin(void* handle);
int cyberui_ax_add_node(void* handle, uint16_t parent, uint8_t role, const char* label, float x,
                        float y, float w, float h);
int cyberui_ax_snapshot_commit(void* handle);
uint32_t cyberui_ax_node_count(const void* handle);
uint32_t cyberui_ax_overflow_count(const void* handle);
uint32_t cyberui_ax_generation(const void* handle);
uint32_t cyberui_ax_label_truncations(const void* handle);
uint32_t cyberui_ax_capacity(void);
/* Reads one node back; any out pointer may be NULL. `label_out` is always
 * NUL-terminated within `label_capacity`; `bounds_out` receives x, y, w, h. */
int cyberui_ax_node_get(const void* handle, uint32_t index, uint16_t* out_parent,
                        uint8_t* out_role, char* label_out, uint32_t label_capacity,
                        float bounds_out[4]);
/* Sets the visibility flag of an already-added node (default visible). */
int cyberui_ax_set_node_visible(void* handle, uint32_t index, int visible);
/* 1 when the node is visible, 0 when hidden or out of range. */
int cyberui_ax_node_visible(const void* handle, uint32_t index);
/* Bridges the retained cockpit scene into one AX frame: begins, emits a root
 * plus one child per widget in paint order, and commits. Fixed capacity and
 * heap-free; returns the committed node count or a CYBERUI_E* status. */
int cyberui_ax_emit_scene(CyberUIScene* scene, void* ax_snapshot);
/* Deterministic 128-bit FNV-1a digest of the committed node array. */
void cyberui_ax_snapshot_digest(const void* handle, uint64_t out[2]);
/* Static role spelling; never allocates. */
const char* cyberui_ax_role_name(uint8_t role);

/* --- Platform accessibility bridge (AT-SPI on Linux) ----------------------
 * The in-process AX snapshot above is the source of truth; this family is the
 * seam that would publish its committed frame to assistive technology.
 *
 * Capability bits (cyberui_ax_platform_capabilities). A bit is set only when
 * the bridge is built AND exercised against a real AT-SPI client - header
 * presence alone is not a capability:
 *   0                    no platform bridge in this build
 *   CYBERUI_AX_PLATFORM_CAP_ATSPI  the AT-SPI provider can publish frames
 *
 * cyberui_ax_platform_status() always returns a non-empty typed string:
 *   "OK:at-spi:<frame>"                              a frame is published
 *   "NODATA:platform-ax-bridge-unbuilt:<reason>"     no bridge, with the exact
 *       reason: no-atspi-headers | no-dbus-headers | no-session-bus |
 *       atspi-provider-staged
 * It never returns "" and never claims success for an unbuilt bridge.
 *
 * cyberui_ax_platform_publish() publishes the currently committed AX frame.
 * It returns CYBERUI_OK only when a provider actually accepted the frame,
 * CYBERUI_EINVAL for a NULL snapshot, and CYBERUI_ENODATA when the bridge is
 * not built (the status query carries the reason). */
#define CYBERUI_AX_PLATFORM_CAP_ATSPI 0x1u

uint32_t cyberui_ax_platform_capabilities(void);
const char* cyberui_ax_platform_status(void);
int cyberui_ax_platform_publish(const void* ax_snapshot);

#ifdef __cplusplus
}  /* extern "C" */
#endif

#endif /* CYBERUI_C_H */
