// Glass-box inspector panel proof (Plan 31 L13.4):
//   (a) each panel binds a populated fixture with the exact row count and text,
//   (b) absent and malformed files produce typed NODATA with zero rows,
//   (c) a full frame of all four panels performs ZERO heap allocations
//       (counting operator new override, with an allocating negative control),
//   (d) damage-rect dirty rendering: an unchanged frame reports no damage and
//       one changed cell reports exactly that cell, with the pixel diff
//       confined to it,
//   (e) the offscreen surface digest is deterministic across two independent
//       builds (golden SHA-256 compared run-to-run, never hardcoded).
#include <algorithm>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <vector>

#include "cyberui/cyberui.h"
#include "test_util.hpp"

// --- Counting global allocator (zero-alloc frame proof) ---------------------
namespace {
bool g_count_allocations = false;
unsigned long long g_allocation_count = 0;
}  // namespace

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"

void* operator new(std::size_t size) {
    if (g_count_allocations) ++g_allocation_count;
    void* p = std::malloc(size != 0 ? size : 1);
    if (p == nullptr) throw std::bad_alloc();
    return p;
}
void* operator new[](std::size_t size) { return operator new(size); }
void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
    if (g_count_allocations) ++g_allocation_count;
    return std::malloc(size != 0 ? size : 1);
}
void* operator new[](std::size_t size, const std::nothrow_t& tag) noexcept {
    return operator new(size, tag);
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }
void operator delete(void* p, const std::nothrow_t&) noexcept { std::free(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { std::free(p); }

#pragma GCC diagnostic pop

namespace {

constexpr int kWidth = 900;
constexpr int kHeight = 620;
constexpr const char* kDot = "\xC2\xB7";

constexpr const char* kKgPath = "/tmp/opencode/cyberui_glass_kg.json";
constexpr const char* kReceiptPath = "/tmp/opencode/cyberui_glass_receipt.json";
constexpr const char* kFrontierPath = "/tmp/opencode/cyberui_glass_frontier.toml";
constexpr const char* kAuditPath = "/tmp/opencode/cyberui_glass_audit.md";
constexpr const char* kBadJsonPath = "/tmp/opencode/cyberui_glass_bad.json";
constexpr const char* kBadTomlPath = "/tmp/opencode/cyberui_glass_bad.toml";
constexpr const char* kAbsentPath = "/tmp/opencode/cyberui_glass_absent.dat";
constexpr const char* kPpmAPath = "/tmp/opencode/cyberui_glass_a.ppm";
constexpr const char* kPpmBPath = "/tmp/opencode/cyberui_glass_b.ppm";

constexpr const char* kKgJson =
    "{\n"
    "  \"schema\": \"cyber.cockpit.snapshot.v2\",\n"
    "  \"mag\": {\"telemetry.rss_mib\": \"NODATA:abi-v1-no-rss-mib\"},\n"
    "  \"seal\": {\"state\": \"OK\", \"cycles\": 9, \"sealed\": 4, \"refused\": 5},\n"
    "  \"synthesis\": [\n"
    "    {\"task_class\": \"pipeline.synthesis\", \"provider\": \"subq\", \"model\": "
    "\"subq-savant-1.4\", \"finish_reason\": \"sealed\", \"tokens_in\": 10, "
    "\"tokens_out\": 20, \"recovered\": \"false\", \"outcome\": \"sealed\", "
    "\"pid\": 4242, \"peak_rss_mib\": 512},\n"
    "    {\"task_class\": \"pipeline.repair\", \"provider\": \"subq\", \"model\": "
    "\"subq-savant-1.4\", \"finish_reason\": \"rejected\", \"tokens_in\": 3, "
    "\"tokens_out\": 4, \"recovered\": \"2\", \"outcome\": \"rejected\", "
    "\"last_error\": \"RED:MUTATION_BELOW_85PCT\"},\n"
    "    {\"task_class\": \"pipeline.seal\", \"provider\": \"subq\", \"model\": "
    "\"subq-snap-1.3\", \"finish_reason\": \"sealed\", \"tokens_in\": 1, "
    "\"tokens_out\": 2, \"recovered\": \"false\", \"outcome\": \"sealed\"}\n"
    "  ]\n"
    "}\n";

constexpr const char* kReceiptJson =
    "{\n"
    "  \"schema\": \"certify_v2_receipt.v1\",\n"
    "  \"blocks_passed\": 18, \"blocks_total\": 24, \"failed\": 6, \"nodata\": 0,\n"
    "  \"all_gates_passed\": false, \"certified_v2\": false,\n"
    "  \"canary_catch_rate\": \"0.997\", \"freeze\": \"false\",\n"
    "  \"merkle_root\": \"sha256:abc123\", \"cmbei_latest\": \"0.74\",\n"
    "  \"gates\": [\n"
    "    {\"id\": \"G14\", \"title\": \"Hostile Red-Team\", \"exit_code\": 0, "
    "\"wall_ms\": 231, \"status\": \"PASS\", \"artifact\": \".cyber/certify-v1/G14.json\", "
    "\"canary_catch\": \"0.981\"},\n"
    "    {\"id\": \"G17\", \"title\": \"Cross-model isomorphism\", \"exit_code\": 0, "
    "\"wall_ms\": 6, \"status\": \"PASS\", \"artifact\": \"\", \"capability_lcb\": "
    "\"0.71\", \"effective_cliff\": \"0.93\", \"drift_alarm\": \"false\", "
    "\"cmbei\": \"0.74\"},\n"
    "    {\"id\": \"G22\", \"title\": \"0-token W16 skills\", \"exit_code\": 0, "
    "\"wall_ms\": 3700, \"status\": \"PASS\", \"artifact\": \"\", \"capability_lcb\": "
    "\"0.66\", \"effective_cliff\": \"0.81\", \"drift_alarm\": \"true\"},\n"
    "    {\"id\": \"G24\", \"title\": \"Hostile red-team v2\", \"exit_code\": 0, "
    "\"wall_ms\": 1154, \"status\": \"PASS\", \"artifact\": \".cyber/certify-v1/G24.json\"}\n"
    "  ]\n"
    "}\n";

constexpr const char* kFrontierToml =
    "# fixture\n"
    "[[bars]]\n"
    "dimension = \"Correctness\"\n"
    "metric_id = \"verify.test_pass_rate\"\n"
    "direction = \"MAX\"\n"
    "t0_floor = 0.95\n"
    "t2_frontier = 1.00\n"
    "t3_stretch = 1.00\n"
    "arena_status = \"PROD_FRONTIER\"\n"
    "oracle = \"PASS\"\n"
    "null_ablation = \"FAIL\"\n"
    "tost_effect = \"0.012\"\n"
    "producer_rule = \"Hermetic P5\"\n"
    "\n"
    "[[bars]]\n"
    "dimension = \"Memory Envelope\"\n"
    "metric_id = \"hw.harness_rss_mib\"\n"
    "direction = \"MIN\"\n"
    "t0_floor = 512.00\n"
    "t2_frontier = 250.00\n"
    "t3_stretch = 128.00\n"
    "arena_status = \"EXP_CANDIDATE\"\n"
    "oracle = \"PASS\"\n"
    "null_ablation = \"PASS\"\n"
    "tost_effect = \"0.240\"\n"
    "producer_rule = \"Live /proc\"\n";

constexpr const char* kAuditMd =
    "# Lockdown audit\n"
    "line two\n"
    "line three";

struct PanelSet {
    CyberUIPanel fleet;
    CyberUIPanel iso;
    CyberUIPanel frontier;
    CyberUIPanel immune;
};

void write_file(const char* path, const char* text, std::size_t len) {
    std::FILE* f = std::fopen(path, "wb");
    CHECK(f != nullptr);
    if (f == nullptr) return;
    CHECK(std::fwrite(text, 1, len, f) == len);
    std::fclose(f);
}

void write_file(const char* path, const char* text) {
    write_file(path, text, std::strlen(text));
}

std::vector<std::uint8_t> read_file(const char* path) {
    std::vector<std::uint8_t> out;
    std::FILE* f = std::fopen(path, "rb");
    CHECK(f != nullptr);
    if (f == nullptr) return out;
    CHECK(std::fseek(f, 0, SEEK_END) == 0);
    const long size = std::ftell(f);
    CHECK(size >= 0);
    CHECK(std::fseek(f, 0, SEEK_SET) == 0);
    if (size > 0) {
        out.resize(static_cast<std::size_t>(size));
        CHECK(std::fread(out.data(), 1, out.size(), f) == out.size());
    }
    std::fclose(f);
    return out;
}

std::size_t ppm_pixel_offset(const std::vector<std::uint8_t>& ppm) {
    std::size_t newlines = 0;
    for (std::size_t i = 0; i < ppm.size(); ++i) {
        if (ppm[i] == '\n' && ++newlines == 3) return i + 1;
    }
    return 0;
}

void expect_cell(const CyberUIPanel& p, int row, int col, const char* expected) {
    if (row >= static_cast<int>(p.row_count)) {
        CHECK(false);
        return;
    }
    const char* got = p.rows[row].cell[col];
    if (std::strcmp(got, expected) != 0) {
        std::fprintf(stderr, "cell[%d][%d]: got \"%s\" expected \"%s\"\n", row, col, got,
                     expected);
        CHECK(false);
    }
}

bool load_fixtures(PanelSet* out) {
    write_file(kKgPath, kKgJson);
    write_file(kReceiptPath, kReceiptJson);
    write_file(kFrontierPath, kFrontierToml);
    write_file(kAuditPath, kAuditMd, std::strlen(kAuditMd));
    return cyberui_fleet_inspector_load(kKgPath, kReceiptPath, &out->fleet) == CYBERUI_OK &&
           cyberui_model_iso_load(kReceiptPath, &out->iso) == CYBERUI_OK &&
           cyberui_frontier_arena_load(kFrontierPath, &out->frontier) == CYBERUI_OK &&
           cyberui_immune_console_load(kReceiptPath, kAuditPath, &out->immune) == CYBERUI_OK;
}

CyberUIScene* build_scene(const PanelSet& panels) {
    CyberUIScene* scene = cyberui_scene_create(kWidth, kHeight);
    CHECK(scene != nullptr);
    if (scene == nullptr) return nullptr;
    CHECK(cyberui_scene_add_glass_panel(scene, &panels.fleet, 8, 8, 430, 300) == CYBERUI_OK);
    CHECK(cyberui_scene_add_glass_panel(scene, &panels.iso, 450, 8, 430, 300) == CYBERUI_OK);
    CHECK(cyberui_scene_add_glass_panel(scene, &panels.frontier, 8, 316, 430, 300) == CYBERUI_OK);
    CHECK(cyberui_scene_add_glass_panel(scene, &panels.immune, 450, 316, 430, 300) == CYBERUI_OK);
    return scene;
}

bool sha_of(CyberUISurface* surf, char out[65]) {
    out[0] = '\0';
    if (cyberui_surface_sha256(surf, out) != CYBERUI_OK) return false;
    return std::strlen(out) == 64;
}

// (a) Populated fixtures bind the exact rows and render four panel damage rects.
void test_populated_fixtures(const PanelSet& p) {
    CHECK(p.fleet.state == CYBERUI_PANEL_LIVE);
    CHECK(p.fleet.row_count == 3u);
    CHECK(std::strncmp(p.fleet.chip, "LIVE", 4) == 0);
    expect_cell(p.fleet, 0, 0, "pipeline.synthesis");
    expect_cell(p.fleet, 0, 1, "sealed");
    expect_cell(p.fleet, 0, 2, "NODATA:no-pid");
    expect_cell(p.fleet, 0, 3, "NODATA:no-diff");
    expect_cell(p.fleet, 0, 4, "false");
    expect_cell(p.fleet, 0, 5, "NODATA:no-rss");
    expect_cell(p.fleet, 1, 0, "pipeline.repair");
    expect_cell(p.fleet, 1, 1, "rejected");
    expect_cell(p.fleet, 1, 2, "NODATA:no-pid");
    expect_cell(p.fleet, 1, 3, "NODATA:no-diff");
    expect_cell(p.fleet, 1, 4, "2");
    expect_cell(p.fleet, 1, 5, "NODATA:no-rss");
    expect_cell(p.fleet, 2, 0, "pipeline.seal");
    CHECK(std::strstr(p.fleet.summary, "seal=OK sealed=4/9 refused=5") != nullptr);
    CHECK(std::strstr(p.fleet.summary, "CMBEI: PASS") != nullptr);

    CHECK(p.iso.state == CYBERUI_PANEL_LIVE);
    CHECK(p.iso.row_count == 2u);
    expect_cell(p.iso, 0, 0, "G17 Cross-model isomorphism");
    expect_cell(p.iso, 0, 1, "PASS");
    expect_cell(p.iso, 0, 2, "wall 6 ms");
    expect_cell(p.iso, 0, 3, "exit 0");
    expect_cell(p.iso, 0, 4, "");
    expect_cell(p.iso, 0, 5, "NODATA:column-absent");
    expect_cell(p.iso, 1, 0, "G22 0-token W16 skills");
    expect_cell(p.iso, 1, 1, "PASS");
    expect_cell(p.iso, 1, 2, "wall 3700 ms");
    expect_cell(p.iso, 1, 3, "exit 0");
    expect_cell(p.iso, 1, 4, "");
    expect_cell(p.iso, 1, 5, "NODATA:column-absent");
    CHECK(std::strstr(p.iso.summary, "certify-v2 18/24 blocks") != nullptr);

    CHECK(p.frontier.state == CYBERUI_PANEL_LIVE);
    CHECK(p.frontier.row_count == 2u);
    expect_cell(p.frontier, 0, 0, "verify.test_pass_rate");
    expect_cell(p.frontier, 0, 1, "MAX \xC2\xB7 Correctness");
    expect_cell(p.frontier, 0, 2, "T0 0.95");
    expect_cell(p.frontier, 0, 3, "T2 1.00");
    expect_cell(p.frontier, 0, 4, "T3 1.00");
    expect_cell(p.frontier, 0, 5, "Hermetic P5");
    expect_cell(p.frontier, 1, 0, "hw.harness_rss_mib");
    expect_cell(p.frontier, 1, 1, "MIN \xC2\xB7 Memory Envelope");
    CHECK(std::strstr(p.frontier.summary, "2 frontier bar(s)") != nullptr);

    CHECK(p.immune.state == CYBERUI_PANEL_LIVE);
    CHECK(p.immune.row_count == 4u);  // G22, G14, G24 + lockdown audit
    expect_cell(p.immune, 0, 0, "G22");
    expect_cell(p.immune, 0, 3, "exit 0 \xC2\xB7 wall 3700 ms");
    expect_cell(p.immune, 0, 4, "");
    expect_cell(p.immune, 1, 0, "G14");
    expect_cell(p.immune, 1, 4, ".cyber/certify-v1/G14.json");
    expect_cell(p.immune, 2, 0, "G24");
    expect_cell(p.immune, 3, 0, "lockdown-audit");
    expect_cell(p.immune, 3, 1, "Read-only lockdown audit");
    expect_cell(p.immune, 3, 2, "PRESENT");
    expect_cell(p.immune, 3, 3, "3 line(s)");
    expect_cell(p.immune, 3, 4, ".cyber/lockdown_audit.md");
    expect_cell(p.immune, 3, 5, "NODATA:column-absent");
    CHECK(std::strstr(p.immune.summary, "canary=0.997") != nullptr);
    CHECK(std::strstr(p.immune.summary, "freeze=false") != nullptr);
    CHECK(std::strstr(p.immune.summary, "merkle=sha256:abc123") != nullptr);

    CyberUIScene* scene = build_scene(p);
    CyberUISurface* surf = cyberui_surface_create(kWidth, kHeight);
    CHECK(surf != nullptr);
    cyberui_surface_clear(surf, 0x000000FFu);
    std::uint32_t damage[CYBERUI_MAX_DAMAGE_RECTS * CYBERUI_DAMAGE_WORDS_PER_RECT] = {};
    CHECK(cyberui_surface_render_dirty(scene, surf, damage) == 4);
    const std::uint32_t expected[4][4] = {
        {8u, 8u, 430u, 300u}, {450u, 8u, 430u, 300u},
        {8u, 316u, 430u, 300u}, {450u, 316u, 430u, 300u}};
    for (int i = 0; i < 4; ++i) {
        for (int j = 0; j < 4; ++j) CHECK(damage[i * 4 + j] == expected[i][j]);
    }
    char sha[65];
    CHECK(sha_of(surf, sha));
    cyberui_surface_destroy(surf);
    cyberui_scene_destroy(scene);
}

// (b) Absent and malformed files: typed NODATA, zero rows, no seeded values.
void test_absent_and_malformed() {
    std::remove(kAbsentPath);
    CyberUIPanel panel;
    CHECK(cyberui_fleet_inspector_load(kAbsentPath, kAbsentPath, &panel) == CYBERUI_OK);
    CHECK(panel.state == CYBERUI_PANEL_NODATA);
    CHECK(panel.row_count == 0u);
    CHECK(std::strncmp(panel.chip, "NODATA:", 7) == 0);
    CHECK(std::strstr(panel.chip, "file-absent") != nullptr);
    CHECK(std::strncmp(panel.empty_text, "NODATA", 6) == 0);

    CHECK(cyberui_model_iso_load(kAbsentPath, &panel) == CYBERUI_OK);
    CHECK(panel.state == CYBERUI_PANEL_NODATA && panel.row_count == 0u);
    CHECK(std::strstr(panel.chip, "file-absent") != nullptr);
    CHECK(std::strstr(panel.summary, "NODATA") != nullptr);

    CHECK(cyberui_frontier_arena_load(kAbsentPath, &panel) == CYBERUI_OK);
    CHECK(panel.state == CYBERUI_PANEL_NODATA && panel.row_count == 0u);

    CHECK(cyberui_immune_console_load(kAbsentPath, kAuditPath, &panel) == CYBERUI_OK);
    CHECK(panel.state == CYBERUI_PANEL_NODATA && panel.row_count == 0u);
    CHECK(std::strstr(panel.summary, "NODATA") != nullptr);

    // Malformed documents: parsed-and-rejected, never partially seeded.
    write_file(kBadJsonPath, "{ this is not json");
    write_file(kBadTomlPath, "this is not a bars table\n");
    CHECK(cyberui_fleet_inspector_load(kBadJsonPath, kReceiptPath, &panel) == CYBERUI_OK);
    CHECK(panel.state == CYBERUI_PANEL_NODATA && panel.row_count == 0u);
    CHECK(std::strstr(panel.chip, "parse-error") != nullptr);

    CHECK(cyberui_model_iso_load(kBadJsonPath, &panel) == CYBERUI_OK);
    CHECK(panel.state == CYBERUI_PANEL_NODATA && panel.row_count == 0u);
    CHECK(std::strstr(panel.chip, "parse-error") != nullptr);

    // A malformed receipt yields no immune rows even when the audit is readable.
    CHECK(cyberui_immune_console_load(kBadJsonPath, kAuditPath, &panel) == CYBERUI_OK);
    CHECK(panel.state == CYBERUI_PANEL_NODATA && panel.row_count == 0u);

    CHECK(cyberui_frontier_arena_load(kBadTomlPath, &panel) == CYBERUI_OK);
    CHECK(panel.state == CYBERUI_PANEL_NODATA && panel.row_count == 0u);
    CHECK(std::strstr(panel.chip, "no-bars-entries") != nullptr);

    // Argument validation.
    CHECK(cyberui_model_iso_load(kReceiptPath, nullptr) == CYBERUI_EINVAL);
    CHECK(cyberui_scene_add_glass_panel(nullptr, &panel, 0, 0, 10, 10) == CYBERUI_EINVAL);
    CHECK(cyberui_scene_glass_panel_count(nullptr) == CYBERUI_EINVAL);
}

// (c) A full frame of all four panels allocates nothing; the counter is proven
// non-vacuous by an allocating negative control.
void test_zero_alloc_frame(const PanelSet& panels) {
    {   // warm-up frame: any lazily initialised runtime state happens here
        CyberUIScene* warm = build_scene(panels);
        CyberUISurface* warm_surf = cyberui_surface_create(kWidth, kHeight);
        CHECK(warm_surf != nullptr);
        cyberui_surface_clear(warm_surf, 0x000000FFu);
        std::uint32_t damage[CYBERUI_MAX_DAMAGE_RECTS * CYBERUI_DAMAGE_WORDS_PER_RECT] = {};
        CHECK(cyberui_surface_render_dirty(warm, warm_surf, damage) == 4);
        cyberui_surface_destroy(warm_surf);
        cyberui_scene_destroy(warm);
    }

    CyberUIScene* scene = build_scene(panels);
    CyberUISurface* surf = cyberui_surface_create(kWidth, kHeight);
    CHECK(surf != nullptr);
    cyberui_surface_clear(surf, 0x000000FFu);
    std::uint32_t damage[CYBERUI_MAX_DAMAGE_RECTS * CYBERUI_DAMAGE_WORDS_PER_RECT] = {};

    g_allocation_count = 0;
    g_count_allocations = true;
    const int rects = cyberui_surface_render_dirty(scene, surf, damage);
    g_count_allocations = false;
    CHECK(rects == 4);
    CHECK(g_allocation_count == 0);
    std::printf("allocs/full glass frame: %llu\n", g_allocation_count);

    cyberui_surface_destroy(surf);
    cyberui_scene_destroy(scene);

    // Negative control: the counter must observe a real heap allocation.
    g_allocation_count = 0;
    g_count_allocations = true;
    {
        std::string probe(4096, 'x');
        volatile char first = probe[0];
        (void)first;
    }
    g_count_allocations = false;
    CHECK(g_allocation_count > 0);
    std::printf("allocs/negative control: %llu\n", g_allocation_count);
}

// (d) Damage rects are exactly the repainted regions.
void test_damage_rects(const PanelSet& panels) {
    CyberUIScene* scene = build_scene(panels);
    CyberUISurface* surf = cyberui_surface_create(kWidth, kHeight);
    CHECK(surf != nullptr);
    cyberui_surface_clear(surf, 0x000000FFu);
    std::uint32_t damage[CYBERUI_MAX_DAMAGE_RECTS * CYBERUI_DAMAGE_WORDS_PER_RECT] = {};
    CHECK(cyberui_surface_render_dirty(scene, surf, damage) == 4);
    CHECK(cyberui_surface_render_dirty(scene, surf, damage) == 0);  // unchanged frame

    std::uint32_t rect[4] = {};
    CHECK(cyberui_scene_panel_cell_rect(scene, 0, 0, 0, rect) == CYBERUI_OK);
    CHECK(cyberui_scene_panel_set_cell(scene, 0, 0, 0, "CHANGED-LANE") == CYBERUI_OK);
    CHECK(cyberui_surface_render_dirty(scene, surf, damage) == 1);
    for (int j = 0; j < 4; ++j) CHECK(damage[j] == rect[j]);
    CHECK(cyberui_surface_render_dirty(scene, surf, damage) == 0);

    // Rebinding the identical text dirties nothing.
    CHECK(cyberui_scene_panel_set_cell(scene, 0, 0, 0, "CHANGED-LANE") == CYBERUI_OK);
    CHECK(cyberui_surface_render_dirty(scene, surf, damage) == 0);

    // Pixel proof: snapshot, change one cell of another panel, compare. The
    // bounding box of changed pixels must stay inside the reported cell.
    CHECK(cyberui_surface_write_ppm(surf, kPpmAPath) == 1);
    std::vector<std::uint8_t> before = read_file(kPpmAPath);
    std::uint32_t rect2[4] = {};
    CHECK(cyberui_scene_panel_cell_rect(scene, 2, 1, 3, rect2) == CYBERUI_OK);
    CHECK(cyberui_scene_panel_set_cell(scene, 2, 1, 3, "TOST-0.999") == CYBERUI_OK);
    CHECK(cyberui_surface_render_dirty(scene, surf, damage) == 1);
    for (int j = 0; j < 4; ++j) CHECK(damage[j] == rect2[j]);
    CHECK(cyberui_surface_write_ppm(surf, kPpmBPath) == 1);
    std::vector<std::uint8_t> after = read_file(kPpmBPath);
    CHECK(before.size() == after.size());
    const std::size_t offset = ppm_pixel_offset(before);
    CHECK(offset > 0 && offset == ppm_pixel_offset(after));
    int min_x = INT_MAX, min_y = INT_MAX, max_x = -1, max_y = -1;
    for (int y = 0; y < kHeight; ++y) {
        for (int x = 0; x < kWidth; ++x) {
            const std::size_t i = offset + (static_cast<std::size_t>(y) * kWidth + x) * 3;
            if (i + 2 >= before.size()) continue;
            if (before[i] == after[i] && before[i + 1] == after[i + 1] &&
                before[i + 2] == after[i + 2]) {
                continue;
            }
            min_x = std::min(min_x, x);
            min_y = std::min(min_y, y);
            max_x = std::max(max_x, x);
            max_y = std::max(max_y, y);
        }
    }
    CHECK(max_x >= min_x && max_y >= min_y);  // something actually changed
    CHECK(min_x >= static_cast<int>(rect2[0]) && min_y >= static_cast<int>(rect2[1]));
    CHECK(max_x < static_cast<int>(rect2[0] + rect2[2]));
    CHECK(max_y < static_cast<int>(rect2[1] + rect2[3]));
    std::printf("damage cell: x=%u y=%u w=%u h=%u; changed bbox: %d,%d..%d,%d\n", rect2[0],
                rect2[1], rect2[2], rect2[3], min_x, min_y, max_x, max_y);

    CHECK(cyberui_scene_panel_set_cell(scene, 0, 0, 0, std::string(64, 'z').c_str()) ==
          CYBERUI_ELIMIT);
    CHECK(cyberui_scene_panel_set_cell(scene, 0, 99, 0, "x") == CYBERUI_EINVAL);
    CHECK(cyberui_scene_panel_set_cell(scene, 99, 0, 0, "x") == CYBERUI_EINVAL);

    cyberui_surface_destroy(surf);
    cyberui_scene_destroy(scene);
}

// (e) Deterministic golden digest: two independent runs agree.
void test_deterministic_golden() {
    PanelSet a{};
    PanelSet b{};
    CHECK(load_fixtures(&a));
    CHECK(load_fixtures(&b));
    CyberUIScene* sa = build_scene(a);
    CyberUIScene* sb = build_scene(b);
    CyberUISurface* fa = cyberui_surface_create(kWidth, kHeight);
    CyberUISurface* fb = cyberui_surface_create(kWidth, kHeight);
    CHECK(fa != nullptr && fb != nullptr);
    cyberui_surface_clear(fa, 0x000000FFu);
    cyberui_surface_clear(fb, 0x000000FFu);
    std::uint32_t damage[CYBERUI_MAX_DAMAGE_RECTS * CYBERUI_DAMAGE_WORDS_PER_RECT] = {};
    CHECK(cyberui_surface_render_dirty(sa, fa, damage) == 4);
    CHECK(cyberui_surface_render_dirty(sb, fb, damage) == 4);
    char sha_a[65] = {};
    char sha_b[65] = {};
    CHECK(sha_of(fa, sha_a));
    CHECK(sha_of(fb, sha_b));
    CHECK(std::strcmp(sha_a, sha_b) == 0);

    // Non-vacuity: the frame is not a blank surface.
    CyberUISurface* blank = cyberui_surface_create(kWidth, kHeight);
    CHECK(blank != nullptr);
    cyberui_surface_clear(blank, 0x000000FFu);
    char sha_blank[65] = {};
    CHECK(sha_of(blank, sha_blank));
    CHECK(std::strcmp(sha_a, sha_blank) != 0);
    std::printf("glass-panel golden sha256: %s\n", sha_a);

    cyberui_surface_destroy(blank);
    cyberui_surface_destroy(fa);
    cyberui_surface_destroy(fb);
    cyberui_scene_destroy(sa);
    cyberui_scene_destroy(sb);
}

}  // namespace

void run() {
    PanelSet panels{};
    CHECK(load_fixtures(&panels));
    test_populated_fixtures(panels);
    test_absent_and_malformed();
    test_zero_alloc_frame(panels);
    test_damage_rects(panels);
    test_deterministic_golden();
}
TEST_MAIN()
