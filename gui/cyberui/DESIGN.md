# cyberui - in-house cross-platform UI foundation

`cyberui` is the harness's own GUI library: a C++23 core with a stable C ABI,
designed so the Avalonia cockpit can eventually be replaced without a rewrite.
This document states what exists today and what is deliberately staged.

## 1. Goals and non-goals

Goals:

- **Own the stack.** No UI framework dependency, no text-shaping dependency, no
  managed runtime in the core.
- **Deterministic rendering.** The same scene on the same machine produces the
  same bytes. The offscreen backend is the reference; golden hashes guard it.
- **Honest platforms.** A backend exists only if it is built and exercised.
  Anything else reports `NODATA:backend-not-implemented:<name>`.
- **Small and fast.** A CPU rasterizer with AVX2 span kernels and a scalar
  oracle that must agree bit-for-bit.
- **A stable FFI boundary.** The C ABI (`include/cyberui/cyberui.h`) is the
  contract for a future C# binding; the C++ headers stay the rich interface.

Non-goals for this slice: full CSS semantics, GPU rendering, text shaping,
platform accessibility bridges (the in-process AX tree exists), IME, and
non-X11 window backends.

## 2. Layering

```
+--------------------------------------------------------------+
| app / demo / cockpit                                         |  C# or C++
+--------------------------------------------------------------+
| C ABI  (include/cyberui/cyberui.h)                            |
+--------------------------------------------------------------+
| core     geometry, color, path, scene, layout, events, focus  |
| raster   surface, coverage rasterizer, gradients, span kernels|
| text     built-in stroke font                                |
| backends offscreen (deterministic), X11 (real), NODATA others|
+--------------------------------------------------------------+
```

- `include/cyberui/core` - `Vec2`, `Rect`, `Affine`, `Color` (RGBA8 with
  linear-light interpolation), `Path`, `SceneNode`, box-model layout, input
  events, hit testing and focus routing.
- `include/cyberui/raster` - premultiplied RGBA8888 `Surface`, `ClipStack`,
  `Rasterizer`, `Paint` (solid/linear/radial), and the span kernel API.
- `include/cyberui/text` - the built-in stroke font.
- `include/cyberui/backends` - the `Backend`/`Window` interface, the
  deterministic `OffscreenBackend`, and the real `X11Backend`.
- `include/cyberui/util` - SHA-256 for golden hashes.
- `src/` mirrors the headers; `demo/main.cpp` renders the cockpit panel;
  `tests/` holds the test binaries.

## 3. Colour and compositing

- Framebuffer storage is **premultiplied RGBA8888**. Source-over is then
  `dst = src + dst * (255 - src.a) / 255`, one multiply-add per channel.
- `Color` is straight-alpha RGBA8 at the API boundary. `Surface::pixel()`
  unpremultiplies for readback; PPM export writes the stored channels (over an
  opaque background they equal straight colour).
- Gradient and `lerp_linear` interpolation happens in **linear light**
  (sRGB transfer functions, IEC 61966-2-1), because naive sRGB lerps between
  saturated colours are visibly wrong.
- Rounding everywhere uses the exact `round(x*y/255)` integer identity
  `t = x*y + 128; (t + (t >> 8)) >> 8`, which is what makes the AVX2 and scalar
  kernels bit-identical.

## 4. Rasterizer

- Paths are flattened adaptively (de Casteljau subdivision, flatness measured
  as control-point distance from the chord, capped depth).
- Coverage is computed with **4x vertical supersampling and exact horizontal
  span coverage**: four sub-scanlines per pixel row, crossings sorted per
  sub-scanline, winding accumulated for nonzero (or parity for even-odd), and
  each span's horizontal overlap added at 1/4 weight. Coverage is quantised to
  8 bits per pixel.
- Clipping is a rectangular `ClipStack`; pushes intersect with the previous
  rect, and spans are clipped to the top of the stack.
- Fills: arbitrary paths, rectangles, rounded rectangles (cubic-approximated
  corners, kappa = 0.5522847), circles, and stroke polylines (butt caps plus
  joint squares).
- Gradients are baked into a 256-entry premultiplied LUT per span row; linear
  and radial parameterisations are clamped to `[0, 1]`.

### Span kernels and parity

`src/raster/span_ops.cpp` holds the scalar oracle and runtime dispatch;
`src/raster/span_ops_avx2.cpp` holds the AVX2 kernels. The AVX2 file is compiled
without a global `-mavx2`: every function carries
`__attribute__((target("avx2")))`, so the library stays baseline-safe and the
CPU is checked at runtime with `__builtin_cpu_supports("avx2")`. On non-x86
hosts the AVX2 symbols delegate to the oracle (they are never selected).

The parity test (`tests/test_span_parity.cpp`) runs 400 randomised cases for
blend/fill/erase, including non-multiple-of-4 tails, and requires **exact byte
equality** between the two implementations.

## 5. Text

`StrokeFont::builtin()` is a hand-authored single-stroke (Hershey-style) font
on a 4x6 grid: uppercase A-Z, digits, and a curated punctuation set; lowercase
maps to uppercase and unknown characters to `?`. It is expanded to thin quads
and filled by the rasterizer, so there is **zero text dependency**.

Real shaping (OpenType, bidi, fallback), hinting and SDF glyph caches are a
later phase; the `StrokeFont` interface is intentionally small so a shaping
engine can sit behind it.

## 6. Scene, layout and events

- `SceneNode` owns children, layout inputs (direction, padding, margin, gap,
  px/percent/auto width and height, min/max) and paint inputs. Frames are
  absolute after layout. Dirty flags (`Paint`, `Layout`) propagate to ancestors.
- `Layout::solve` measures bottom-up and arranges top-down: row/column flow,
  padding/margin/gap, percent against the containing block, min/max clamping,
  auto sizing from children. It is idempotent (tested).
- `hit_test` walks children topmost-first (z-order honoured), supports overflow
  visible children and `clip_children`, and returns the deepest hit node.
- `FocusChain` is the Tab order (depth-first, stable by `tab_index`, negative
  indices skipped, wrapping next/prev). `EventRouter` resolves pointer targets,
  captures on press, routes keys to the focused node and bubbles both through
  the ancestor chain until a handler consumes the event.

## 7. Backends

| Backend | Status | Notes |
|---|---|---|
| Offscreen | implemented | deterministic buffer, used by tests and the demo |
| X11 | implemented | `XOpenDisplay`, window, expose/resize/close, key/mouse mapping, `XImage`/`XPutImage` blit |
| Wayland | staged | interface declared, returns `NODATA:backend-not-implemented:wayland` |
| Win32 | staged | `NODATA:backend-not-implemented:win32` |
| macOS (Cocoa/Metal) | staged | `NODATA:backend-not-implemented:macos` |

X11 details: the window selects exposure, structure, key, button and motion
events; `WM_DELETE_WINDOW` is honoured; key events are mapped from keysyms
(`key_from_keysym`), modifiers from the X11 state mask, and mouse buttons from
X11 button numbers. Present converts the premultiplied surface into the
server's TrueColor masks. MIT-SHM is a planned optimisation (the image path is
correct today). No backend ever fabricates a window: unbuilt platforms return
`nullptr` from `open()` and a typed `NODATA` status.

## 8. C ABI

`include/cyberui/cyberui.h` is versioned (`major << 16 | minor`), opaque-handle
based and dependency-free (only `<stdint.h>`/`<stddef.h>`). Today it covers surface
creation, clear/fill/rounded/gradient/text, PPM export and last-error reporting,
plus the cockpit scene family (Plan 30 §7.9.2) and the hot-path family
(Plan 31 §9 item 6). Additive changes bump the relevant family's minor version:
the foundation version stays 0.1 (pinned by the Avalonia ABI manifest), the scene
family negotiates with `cyberui_scene_abi_version()` and the hot-path family
with `cyberui_hotpath_abi_version()`. A C# binding would P/Invoke this header.

## 8b. Hot-path ABI (Plan 31 §9 item 6, lane L13.5)

Three fixed-capacity, caller-storage subsystems extend the cockpit toward the
unified next-gen spec. None of them allocates heap memory on its per-frame path;
the tests prove that with a counting `operator new` override (the C `malloc`
path is not interposed, so the claim is exactly "no C++ heap allocation").

- **Event loop seam** (`src/x11_wayland_loop.cpp`). A non-blocking pump over a
  128-slot injection queue with an injectable backend. Key-down events route
  into the attached `CyberUIScene`; key-up is drained but never re-dispatched;
  pointer events are counted `unrouted` (the scene ABI has no pointer entry
  point); resize/expose are accepted; close latches. Native X11 polling
  (`XPending`/`XNextEvent`) is compiled only with
  `-DCYBERUI_X11_EVENT_BACKEND`; Wayland only with
  `-DCYBERUI_WAYLAND_EVENT_BACKEND`. Without them the backend still exists and
  reports `NODATA:backend-not-enabled:<name>` - never a silent no-op and no
  link dependency on Xlib/libwayland. `tests/seam/x11_seam.cpp` compiles the
  loop with the X11 macro and drives a live `Display` (headless hosts print
  `NODATA:no-x11-display`).
- **Subpixel glyph atlas** (`src/glyph_atlas.cpp`). A 64-set x 4-way LRU cache
  (256 cells) whose metadata and 8-bit coverage arena live in caller storage.
  The key is `(codepoint, px size, subpixel bucket)`; buckets 0..3 are the
  horizontal phases 0, 1/4, 1/2, 3/4 px and produce genuinely different
  bitmaps. The rasteriser is a deterministic procedural anti-aliased ellipse
  stub - a placeholder for a real font rasteriser, not a shaping engine.
  Coverage is deterministic for a given build/target (IEEE float, no
  fast-math), not claimed bit-identical across architectures.
- **Accessibility snapshot** (`src/ax_bridge.cpp`). A flat, fixed array of 256
  nodes with parent indices (the index is the node id for the frame), 48-byte
  labels (truncation counted), bounds, role and a visibility flag. A frame is
  `begin -> add_node* -> commit`; `commit` validates the shape and publishes
  atomically, returning the node count. Rejections are typed (`EINVAL`,
  `ECAP`). `cyberui_ax_emit_scene` bridges the retained cockpit tree into one
  frame (root plus one node per widget, static labels). Readback
  (`cyberui_ax_node_get`) always observes the committed frame, never staging.
- **Platform accessibility bridge** (`src/ax_platform.cpp`). The C ABI entry
  points are `cyberui_ax_platform_capabilities`, `cyberui_ax_platform_status`
  and `cyberui_ax_platform_publish`. The bridge (AT-SPI on Linux) is staged, so
  no capability bit is claimed: `CYBERUI_AX_PLATFORM_CAP_ATSPI` is defined but
  capabilities() returns 0, and `publish()` returns `CYBERUI_ENODATA` (or
  `CYBERUI_EINVAL` for a NULL snapshot) - never a silent success. The status is
  always a non-empty typed string,
  `NODATA:platform-ax-bridge-unbuilt:<reason>`, with the exact first blocker:
  `no-atspi-headers`, `no-dbus-headers`, `no-session-bus` (checked at runtime
  from `DBUS_SESSION_BUS_ADDRESS` / the systemd user socket) or
  `atspi-provider-staged` when the inputs exist but the provider has not been
  exercised against a real AT-SPI client. Header availability comes from
  pkg-config at build time (`CYBERUI_HAVE_ATSPI`, `CYBERUI_HAVE_DBUS`; visible
  via `make config` or the CMake configure log) and is a precondition, not a
  capability.

## 8c. Glass-box inspector ABI (Plan 31 L13.4)

`CyberUIPanel` is the fixed-capacity retained value behind the four cockpit
inspectors that mirror the Avalonia views: Fleet (`.cyber/cockpit/kg_snapshot.json`
plus the certify receipt for CMBEI), Model-Isomorphism and Immune Console
(`.cyber/certify-v2/receipt.json`; the console also reads
`.cyber/lockdown_audit.md`) and Frontier Arena (`.cyber/frontier_bars.toml`).
Each panel holds at most 16 rows of 6 cells of 48 bytes, so a panel is a plain
value with no heap graph.

The `cyberui_*_load` entry points are setup-time: they read the caller's path
(bounded to 8 MiB), parse it with a bounded in-place JSON tree or the
`[[bars]]` TOML subset, and encode the outcome in `state`/`chip` as
`LIVE`, `NODATA:<reason>` (absent, oversized, malformed) or `ERROR:<reason>`
(read failure). A missing or malformed document yields zero rows and a typed
string - never a seeded row or a zero that looks measured. Fields the source
does not carry (pid, RSS, LCB, cliff, drift, arena status, oracle/null flags,
TOST effect, canary catch, freeze, Merkle root) are typed `NODATA:<field>`
strings.

`cyberui_scene_add_glass_panel` copies a panel into the retained scene;
`cyberui_surface_render_dirty` then repaints it allocation-free. A cell rebound
with `cyberui_scene_panel_set_cell` dirties only that cell, and the damage rects
reported for the frame are exactly the repainted cells (an unchanged frame
reports none). `cyberui_scene_panel_cell_rect` exposes the same geometry the
renderer uses.

## 8d. Shared design tokens and Avalonia panel parity (Plan 31 §9 item 5)

`gui/avalonia/Assets/tokens.v1.json` is the single design-token SSOT, read-only
from `gui/cyberui`. `include/cyberui/design/tokens.hpp` parses the `dark` and
`high_contrast` themes into a fixed-capacity `TokenSet` and self-audits every
registry name: a token absent from a theme is `NODATA:token-absent:<name>`, and
a lookup outside the registry is `NODATA:token-unknown:<name>` - neither ever
returns a compiled default colour. The flat C ABI `CyberUITokensV1` stays the
dark-theme projection and is assigned only after the audit passes.

The four glass-box panels mirror the Avalonia inspector field order (Fleet 7,
Model-Iso 5, Frontier 6, Immune 5 fields). The six-column panel ABI carries the
leading fields byte-for-byte; Fleet's seventh field is `NODATA:column-cap-6`,
and the tail cells of shorter rows are `NODATA:column-absent`.
`tests/test_glass_panel_parity.cpp` reads the Avalonia `DataTemplate` bindings
(read-only) to derive that order, asserts every cell against the fixtures, and
re-proves the zero-allocation frame, single-cell damage rect and deterministic
golden digest. `tests/test_shared_tokens_parity.cpp` checks both themes against
a hand-written expected table and an independent scan of the raw document.

## 9. Build and test

```bash
cd gui/cyberui
make -j"$(nproc)"      # build/libcyberui.a and build/cyberui_demo
make test             # builds and runs every test binary
# or: cmake -S . -B build/cmake && cmake --build build/cmake -j && ctest --test-dir build/cmake
```

System dependency: X11 (headers + libX11) for the X11 backend. Nothing else.
AT-SPI (`atspi-2`) and D-Bus (`dbus-1`) headers are optional and only feed the
platform-AX feature detection; the bridge is staged, so their absence changes
the typed NODATA reason, not the honesty of the result.

Tests: geometry and colour, path flattening, layout invariants, AVX2/scalar
parity, clipping/AA/gradients, hit testing/focus/event routing/X11 mapping,
offscreen backend + C ABI, backend honesty (table-driven over every
`BackendKind`: built-and-exercised or an exact typed NODATA reason), SHA-256
known-answer vectors (the golden hashes are only as good as the hash), and
offscreen determinism with a golden SHA-256,
plus the cockpit scene ABI (damage rects, golden digest, zero-alloc frame) and
the hot-path family (event-loop routing and typed NODATA, glyph-atlas
determinism, AX snapshot capacity, zero-alloc proofs). The platform-AX test
pins committed-frame-only readback and the exact typed bridge status (never an
empty string, never a fake pass). `make test` also builds and runs the live X11
event-seam test when X11 is available.

## 10. Roadmap

Implemented now (foundation): geometry, colour, path flattening, scene tree,
box-model layout, hit testing, focus/event routing, AA rasterizer with clipping
and gradients, AVX2 span kernels with parity, stroke font, offscreen and X11
backends, demo and tests.

Staged, in rough order:

1. **Damage tracking and incremental paint** driven by the existing dirty flags.
2. **Text shaping + glyph atlas** (HarfBuzz behind an optional adapter, SDF
   cache), keeping the stroke font as the zero-dependency fallback. *A
   fixed-capacity subpixel coverage atlas with a procedural stub rasteriser
   exists now; shaping and a real font rasteriser do not.*
3. **Widgets** (buttons, lists, splitters, text fields) and an input method path.
4. **Wayland backend** (`xdg-shell`, SHM buffers, `wl_seat` input), then Win32
   and macOS.
5. **GPU present path** behind the same `Window` interface.
6. **C ABI expansion**: scene/event handles for the C# cockpit binding.
7. **Accessibility** and clipboard/drag-and-drop. *The in-process fixed AX
   snapshot and its C ABI exist; the platform AT-SPI/UIA bridge has its C ABI
   seam (`cyberui_ax_platform_*`) but reports a typed NODATA until it is
   implemented and exercised against a real assistive client.*

## 11. Fidelity notes

This is a high-fidelity *foundation*, not a finished toolkit. The rasterizer is
analytic in x and supersampled in y (a documented trade-off, not a claim of
exact area coverage). Text is a stroke font. Only X11 is a real window backend.
Every one of those limits is stated rather than hidden, and each has a test or a
typed `NODATA` status where it matters.
