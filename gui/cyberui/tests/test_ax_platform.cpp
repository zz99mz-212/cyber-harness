// Platform accessibility bridge honesty (AT-SPI on Linux).
//
// The in-process AX tree is real; the platform bridge may not be. This test
// pins the two rules that keep that distinction honest:
//   * AX readback observes only the committed frame - never the staging buffer
//     that a begin()/add_node() pair has edited but not committed;
//   * the platform status is always a non-empty typed string. If the bridge is
//     not built it is exactly NODATA:platform-ax-bridge-unbuilt:<reason>, and
//     publish() is CYBERUI_ENODATA - never a silent success.
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "cyberui/cyberui.h"
#include "test_util.hpp"

namespace {

alignas(16) unsigned char g_pool[512 * 1024];

void test_ax_readback_is_committed_frame_only() {
    void* ax = cyberui_ax_snapshot_init(g_pool, cyberui_ax_snapshot_storage_bytes());
    CHECK(ax != nullptr);
    if (ax == nullptr) return;

    CHECK(cyberui_ax_snapshot_commit(ax) == 0);  // empty committed frame
    CHECK(cyberui_ax_node_count(ax) == 0u);

    cyberui_ax_snapshot_begin(ax);
    CHECK(cyberui_ax_add_node(ax, CYBERUI_AX_NO_PARENT, CYBERUI_AX_ROLE_ROOT, "committed", 0, 0,
                              10, 10) == CYBERUI_OK);
    CHECK(cyberui_ax_snapshot_commit(ax) == 1);

    // Stage a replacement but do not commit it.
    cyberui_ax_snapshot_begin(ax);
    CHECK(cyberui_ax_add_node(ax, CYBERUI_AX_NO_PARENT, CYBERUI_AX_ROLE_ROOT, "staged", 1, 2, 3,
                              4) == CYBERUI_OK);
    char label[48] = {};
    float bounds[4] = {};
    CHECK(cyberui_ax_node_count(ax) == 1u);
    CHECK(cyberui_ax_node_get(ax, 0, nullptr, nullptr, label, sizeof label, bounds) == CYBERUI_OK);
    CHECK(std::strcmp(label, "committed") == 0);
    CHECK(bounds[0] == 0.0f && bounds[1] == 0.0f && bounds[2] == 10.0f && bounds[3] == 10.0f);

    // commit() is the only publish point.
    CHECK(cyberui_ax_snapshot_commit(ax) == 1);
    CHECK(cyberui_ax_node_get(ax, 0, nullptr, nullptr, label, sizeof label, bounds) == CYBERUI_OK);
    CHECK(std::strcmp(label, "staged") == 0);
    CHECK(bounds[0] == 1.0f && bounds[1] == 2.0f && bounds[2] == 3.0f && bounds[3] == 4.0f);
}

void test_platform_status_is_typed() {
    const char* status = cyberui_ax_platform_status();
    CHECK(status != nullptr);
    if (status == nullptr) return;
    CHECK(status[0] != '\0');
    const bool typed = std::strncmp(status, "NODATA:", 7) == 0 ||
                       std::strncmp(status, "OK:", 3) == 0;
    CHECK(typed);
    std::printf("platform AX status: %s\n", status);

    const std::uint32_t caps = cyberui_ax_platform_capabilities();
    std::printf("platform AX capabilities: 0x%x\n", caps);
    // Capability bits are only ever the documented AT-SPI bit.
    CHECK((caps & ~CYBERUI_AX_PLATFORM_CAP_ATSPI) == 0u);

    void* ax = cyberui_ax_snapshot_init(g_pool, cyberui_ax_snapshot_storage_bytes());
    CHECK(ax != nullptr);
    if (ax == nullptr) return;
    cyberui_ax_snapshot_begin(ax);
    CHECK(cyberui_ax_add_node(ax, CYBERUI_AX_NO_PARENT, CYBERUI_AX_ROLE_ROOT, "cockpit", 0, 0,
                              64, 64) == CYBERUI_OK);
    CHECK(cyberui_ax_snapshot_commit(ax) == 1);

    // A NULL snapshot is an argument error, never a NODATA.
    CHECK(cyberui_ax_platform_publish(nullptr) == CYBERUI_EINVAL);

#if defined(CYBERUI_HAVE_ATSPI) && CYBERUI_HAVE_ATSPI
    // Headers present: the status must still name a concrete blocker or an
    // actual published frame. It is never the empty string and never an
    // unqualified success.
    if (std::strncmp(status, "OK:", 3) == 0) {
        CHECK(caps == CYBERUI_AX_PLATFORM_CAP_ATSPI);
        CHECK(cyberui_ax_platform_publish(ax) == CYBERUI_OK);
    } else {
        CHECK(std::strncmp(status, "NODATA:platform-ax-bridge-unbuilt:", 35) == 0);
        CHECK(cyberui_ax_platform_publish(ax) == CYBERUI_ENODATA);
    }
#else
    // This build has no AT-SPI headers: the exact reason is pinned, and no
    // capability bit is claimed.
    CHECK(caps == 0u);
    CHECK(std::strcmp(status, "NODATA:platform-ax-bridge-unbuilt:no-atspi-headers") == 0);
    CHECK(cyberui_ax_platform_publish(ax) == CYBERUI_ENODATA);
#endif

    // The status is stable across calls (static, allocation-free).
    CHECK(std::strcmp(status, cyberui_ax_platform_status()) == 0);
}

}  // namespace

void run() {
    test_ax_readback_is_committed_frame_only();
    test_platform_status_is_typed();
}
TEST_MAIN()
