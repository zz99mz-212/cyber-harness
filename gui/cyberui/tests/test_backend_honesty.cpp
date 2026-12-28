// Backend honesty rule (DESIGN §1/§7): "A backend exists only if it is built
// and exercised. Anything else reports NODATA:backend-not-implemented:<name>."
//
// This is table-driven over the WHOLE BackendKind enum: every row is checked,
// and the table must have one row per enumerator (static_assert against the
// Count sentinel), so adding a backend without deciding its honesty class
// breaks the build. For each kind:
//   * Offscreen must be available and its window must actually open, present,
//     poll and close;
//   * X11 is exercised for real when a display is reachable, otherwise it must
//     report a typed NODATA reason and refuse to open a window (never a
//     fabricated one);
//   * Wayland/Win32/macOS must report exactly NODATA:backend-not-implemented:<name>
//     and open() must return nullptr.
#include <cstdio>
#include <cstring>
#include <memory>

#include "cyberui/backends/backend.hpp"
#include "cyberui/backends/offscreen.hpp"
#include "cyberui/backends/x11.hpp"
#include "cyberui/core/color.hpp"
#include "cyberui/raster/rasterizer.hpp"
#include "cyberui/raster/surface.hpp"
#include "test_util.hpp"

using namespace cyberui;

namespace {

enum class Honesty {
    MustExercise,    // built: status available + a real window round-trip
    ExerciseOrNoData,  // platform-dependent (X11): one of the two, never "available but dead"
    MustNoData,      // not built: exact typed NODATA + no window
};

struct Row {
    BackendKind kind;
    const char* name;
    Honesty honesty;
};

const Row kRows[] = {
    {BackendKind::Offscreen, "offscreen", Honesty::MustExercise},
    {BackendKind::X11, "x11", Honesty::ExerciseOrNoData},
    {BackendKind::Wayland, "wayland", Honesty::MustNoData},
    {BackendKind::Win32, "win32", Honesty::MustNoData},
    {BackendKind::MacOS, "macos", Honesty::MustNoData},
};

static_assert(sizeof(kRows) / sizeof(kRows[0]) == static_cast<std::size_t>(kBackendKindCount),
              "every BackendKind needs exactly one honesty row");

std::unique_ptr<Backend> make_backend(BackendKind kind) {
    switch (kind) {
        case BackendKind::Offscreen: return std::make_unique<OffscreenBackend>();
        case BackendKind::X11: return std::make_unique<X11Backend>();
        default: return make_unavailable_backend(kind);
    }
}

// A real window round-trip: open, query, present a rasterised frame, drain
// events (must not block), retitle and close.
void exercise(Backend& backend, const char* name) {
    WindowDesc desc;
    desc.title = "cyberui honesty";
    desc.width = 16;
    desc.height = 8;
    auto win = backend.open(desc);
    CHECK(win != nullptr);
    if (win == nullptr) return;
    CHECK_NEAR(win->size().w, 16.0, 1e-6);
    CHECK_NEAR(win->size().h, 8.0, 1e-6);

    Surface surface(16, 8);
    surface.clear(Color{12, 34, 56, 255});
    Rasterizer r(surface);
    r.fill_rect({2, 2, 4, 4}, Paint::solid(Color{200, 100, 50, 255}));
    win->present(surface);
    const auto events = win->poll_events();  // non-blocking; may legitimately be empty
    (void)events;
    win->set_title("cyberui honesty (renamed)");
    win->close();
    CHECK(win->closed());
    std::printf("backend %s: exercised\n", name);
}

}  // namespace

void run() {
    for (int i = 0; i < kBackendKindCount; ++i) {
        const Row& row = kRows[i];
        CHECK(static_cast<int>(row.kind) == i);  // table covers the enum in order
        CHECK(std::strcmp(backend_name(row.kind), row.name) == 0);
        // Names are unique, so the NODATA reasons cannot collide.
        for (int j = 0; j < i; ++j) CHECK(std::strcmp(kRows[j].name, row.name) != 0);

        auto backend = make_backend(row.kind);
        CHECK(backend != nullptr);
        if (backend == nullptr) continue;
        const BackendStatus status = backend->status();
        CHECK(status.kind == row.kind);

        WindowDesc desc;
        desc.width = 16;
        desc.height = 8;

        if (row.honesty == Honesty::MustNoData) {
            CHECK(!status.available);
            CHECK(status.detail == nodata_backend(row.kind));
            CHECK(status.detail.rfind("NODATA:", 0) == 0);
            CHECK(backend->open(desc) == nullptr);
            continue;
        }

        if (!status.available) {
            // Only X11 may be absent (no display); a built backend cannot be
            // silently unavailable and still count as implemented.
            CHECK(row.kind == BackendKind::X11);
            CHECK(status.detail.rfind("NODATA:", 0) == 0);
            CHECK(backend->open(desc) == nullptr);
            std::printf("backend %s: %s\n", row.name, status.detail.c_str());
            continue;
        }

        // Available means usable: never an "OK" status with a dead open().
        CHECK(status.detail.rfind("ok:", 0) == 0);
        exercise(*backend, row.name);
    }

    // The X11 typed reason, when there is no display, is specific and not a
    // generic "not implemented" (X11 IS implemented; the host just lacks one).
    const char* reason = nullptr;
    if (!X11Backend::display_available(&reason)) {
        CHECK(reason != nullptr && std::strncmp(reason, "NODATA:x11-", 11) == 0);
        std::printf("x11: %s\n", reason);
    }
}
TEST_MAIN()
