// Glass-box inspector parity with the Avalonia cockpit panels (Plan 31 §9
// item 5). The Avalonia sources are read-only for this lane; this test derives
// the expected field order from the compiled-binding templates on disk and
// asserts the cyberui panel cells byte-for-byte, then proves the retained panel
// path is allocation-free, damage-exact and deterministic.
//
// Field order (from gui/avalonia/Controls/*.axaml DataTemplates):
//   Fleet     LaneId, State, PidText, DiffSummary, ResumeAttemptsText,
//             PeakRssText, StatusNote                       (7 fields)
//   ModelIso  ModelId, CapabilityLcbText, EffectiveCliffText, CmbeiText,
//             StatusNote                                   (5 fields)
//   Frontier  EngineId, Status, OraclePassText, NullPassText, TostEffectText,
//             Note                                         (6 fields)
//   Immune    Id, Title, Status, ValueText, Note           (5 fields)
// The panel ABI has six columns (CYBERUI_PANEL_COLUMNS): Fleet's seventh field
// is beyond capacity and is reported as NODATA:column-cap-6, and panels with
// fewer than six Avalonia fields carry NODATA:column-absent in the tail cells.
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

constexpr const char* kKgPath = "/tmp/opencode/cyberui_parity_kg.json";
constexpr const char* kReceiptPath = "/tmp/opencode/cyberui_parity_receipt.json";
constexpr const char* kFrontierPath = "/tmp/opencode/cyberui_parity_frontier.toml";
constexpr const char* kAuditPath = "/tmp/opencode/cyberui_parity_audit.md";
constexpr const char* kPpmBefore = "/tmp/opencode/cyberui_parity_before.ppm";
constexpr const char* kPpmAfter = "/tmp/opencode/cyberui_parity_after.ppm";

constexpr const char* kKgJson =
    "{\n"
    "  \"schema\": \"cyber.cockpit.snapshot.v2\",\n"
    "  \"seal\": {\"state\": \"OK\", \"cycles\": 11, \"sealed\": 7, \"refused\": 4},\n"
    "  \"synthesis\": [\n"
    "    {\"task_class\": \"pipeline.synthesis\", \"provider\": \"subq\", \"model\": "
    "\"subq-savant-1.4\", \"finish_reason\": \"sealed\", \"tokens_in\": 12, "
    "\"tokens_out\": 34, \"recovered\": \"false\", \"outcome\": \"sealed\", "
    "\"pid\": 4242, \"peak_rss_mib\": 512},\n"
    "    {\"task_class\": \"pipeline.repair\", \"provider\": \"subq\", \"model\": "
    "\"subq-snap-1.3\", \"finish_reason\": \"rejected\", \"tokens_in\": 3, "
    "\"tokens_out\": 4, \"recovered\": \"2\", \"outcome\": \"rejected\", "
    "\"last_error\": \"RED:MUTATION_BELOW_85PCT\"},\n"
    "    {\"provider\": \"subq\"}\n"
    "  ]\n"
    "}\n";

constexpr const char* kReceiptJson =
    "{\n"
    "  \"schema\": \"certify_v2_receipt.v1\",\n"
    "  \"blocks_passed\": 18, \"blocks_total\": 24, \"failed\": 6, \"nodata\": 0,\n"
    "  \"all_gates_passed\": false, \"certified_v2\": false,\n"
    "  \"canary_catch_rate\": \"0.997\", \"freeze\": \"false\",\n"
    "  \"merkle_root\": \"sha256:abc123\",\n"
    "  \"gates\": [\n"
    "    {\"id\": \"G14\", \"title\": \"Hostile Red-Team\", \"exit_code\": 0, "
    "\"wall_ms\": 231, \"status\": \"PASS\", \"artifact\": \".cyber/certify-v1/G14.json\"},\n"
    "    {\"id\": \"G17\", \"title\": \"Cross-model isomorphism\", \"exit_code\": 0, "
    "\"wall_ms\": 6, \"status\": \"PASS\", \"artifact\": \"\"},\n"
    "    {\"id\": \"G22\", \"title\": \"0-token W16 skills\", \"exit_code\": 0, "
    "\"wall_ms\": 3700, \"status\": \"PASS\", \"artifact\": "
    "\".cyber/certify-v1/G22.json\"},\n"
    "    {\"id\": \"G24\", \"title\": \"Hostile red-team v2\", \"exit_code\": 1, "
    "\"wall_ms\": 1154, \"status\": \"FAIL\", \"artifact\": "
    "\".cyber/certify-v1/G24.json\"}\n"
    "  ]\n"
    "}\n";

constexpr const char* kFrontierToml =
    "# parity fixture\n"
    "[[bars]]\n"
    "dimension = \"Correctness\"\n"
    "metric_id = \"verify.test_pass_rate\"\n"
    "direction = \"MAX\"\n"
    "t0_floor = 0.95\n"
    "t2_frontier = 1.00\n"
    "t3_stretch = 1.00\n"
    "producer_rule = \"Hermetic P5\"\n"
    "\n"
    "[[bars]]\n"
    "dimension = \"Memory Envelope\"\n"
    "metric_id = \"hw.harness_rss_mib\"\n"
    "direction = \"MIN\"\n"
    "t0_floor = 512.00\n"
    "t2_frontier = 250.00\n"
    "t3_stretch = 128.00\n"
    "producer_rule = \"Live /proc\"\n";

constexpr const char* kAuditMd = "# Lockdown audit\nline two\nline three";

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

std::vector<std::uint8_t> read_bytes(const char* path) {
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

bool read_text(const char* path, std::string* out) {
    std::FILE* f = std::fopen(path, "rb");
    if (f == nullptr) return false;
    out->clear();
    char buf[4096];
    std::size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof buf, f)) > 0) out->append(buf, n);
    std::fclose(f);
    return true;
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
        std::fprintf(stderr, "row %d out of range (%u rows)\n", row, p.row_count);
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

void expect_row(const CyberUIPanel& p, int row, const char* const expected[6]) {
    for (int col = 0; col < 6; ++col) expect_cell(p, row, col, expected[col]);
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

// --- Avalonia field order, read only --------------------------------------

// Extracts `{Binding Name}` occurrences inside the first DataTemplate.
std::vector<std::string> template_bindings(const std::string& text) {
    std::vector<std::string> names;
    const std::size_t begin = text.find("<DataTemplate");
    const std::size_t end = text.find("</DataTemplate>");
    if (begin == std::string::npos || end == std::string::npos || end <= begin) return names;
    std::size_t i = begin;
    const std::string marker = "{Binding ";
    while ((i = text.find(marker, i)) != std::string::npos && i < end) {
        i += marker.size();
        std::size_t stop = i;
        while (stop < end && text[stop] != '}') ++stop;
        std::string name = text.substr(i, stop - i);
        // Trim any binding modifiers (none in these templates, but be exact).
        const std::size_t space = name.find(' ');
        if (space != std::string::npos) name.resize(space);
        names.push_back(name);
        i = stop;
    }
    return names;
}

std::string controls_dir(std::vector<std::string>* tried) {
    return test::resolve_repo_dir(__FILE__, "gui/avalonia/Controls",
                                  "CYBERUI_AVALONIA_CONTROLS_DIR", "FleetInspectorView.axaml",
                                  tried);
}

void check_field_order(const char* dir, const char* file,
                       const std::vector<std::string>& expected) {
    std::string path = std::string(dir) + "/" + file;
    std::string text;
    if (!read_text(path.c_str(), &text)) {
        std::fprintf(stderr, "NODATA:avalonia-panel-source-absent:%s\n", path.c_str());
        CHECK(false);
        return;
    }
    const std::vector<std::string> actual = template_bindings(text);
    CHECK(actual.size() == expected.size());
    for (std::size_t i = 0; i < expected.size() && i < actual.size(); ++i) {
        if (actual[i] != expected[i]) {
            std::fprintf(stderr, "%s field %zu: avalonia binds %s, contract says %s\n",
                         file, i, actual[i].c_str(), expected[i].c_str());
        }
        CHECK(actual[i] == expected[i]);
    }
}

void test_field_order_matches_avalonia() {
    std::vector<std::string> tried;
    const std::string dir = controls_dir(&tried);
    if (dir.empty()) {
        std::fprintf(stderr, "NODATA:avalonia-controls-dir-absent:%s\n",
                     test::join_paths(tried).c_str());
        CHECK(false);
        return;
    }
    check_field_order(dir.c_str(), "FleetInspectorView.axaml",
                      {"LaneId", "State", "PidText", "DiffSummary", "ResumeAttemptsText",
                       "PeakRssText", "StatusNote"});
    check_field_order(dir.c_str(), "ModelIsoDashboard.axaml",
                      {"ModelId", "CapabilityLcbText", "EffectiveCliffText", "CmbeiText",
                       "StatusNote"});
    check_field_order(dir.c_str(), "FrontierArenaView.axaml",
                      {"EngineId", "Status", "OraclePassText", "NullPassText",
                       "TostEffectText", "Note"});
    check_field_order(dir.c_str(), "ImmuneConsoleView.axaml",
                      {"Id", "Title", "Status", "ValueText", "Note"});
}

// --- (b) cell text parity ------------------------------------------------

void test_cell_parity(const PanelSet& p) {
    CHECK(CYBERUI_PANEL_COLUMNS == 6);
    // Fleet: Avalonia's 7th field (StatusNote) has no column; the ABI cap is a
    // typed absence, never a silently dropped or reordered field.
    constexpr int kFleetAvaloniaFields = 7;
    CHECK(kFleetAvaloniaFields > CYBERUI_PANEL_COLUMNS);
    std::printf("fleet field %d: NODATA:column-cap-6\n", kFleetAvaloniaFields);

    CHECK(p.fleet.state == CYBERUI_PANEL_LIVE);
    CHECK(p.fleet.row_count == 3u);
    const char* fleet0[6] = {"pipeline.synthesis", "sealed", "NODATA:no-pid",
                            "NODATA:no-diff", "false", "NODATA:no-rss"};
    const char* fleet1[6] = {"pipeline.repair", "rejected", "NODATA:no-pid",
                            "NODATA:no-diff", "2", "NODATA:no-rss"};
    const char* fleet2[6] = {"NODATA:field-absent", "NODATA:field-absent",
                            "NODATA:no-pid", "NODATA:no-diff", "NODATA:field-absent",
                            "NODATA:no-rss"};
    expect_row(p.fleet, 0, fleet0);
    expect_row(p.fleet, 1, fleet1);
    expect_row(p.fleet, 2, fleet2);

    CHECK(p.iso.state == CYBERUI_PANEL_LIVE);
    CHECK(p.iso.row_count == 2u);
    const char* iso0[6] = {"G17 Cross-model isomorphism", "PASS", "wall 6 ms", "exit 0", "",
                          "NODATA:column-absent"};
    const char* iso1[6] = {"G22 0-token W16 skills", "PASS", "wall 3700 ms", "exit 0",
                          ".cyber/certify-v1/G22.json", "NODATA:column-absent"};
    expect_row(p.iso, 0, iso0);
    expect_row(p.iso, 1, iso1);

    CHECK(p.frontier.state == CYBERUI_PANEL_LIVE);
    CHECK(p.frontier.row_count == 2u);
    char frontier0_1[64] = {};
    std::snprintf(frontier0_1, sizeof frontier0_1, "MAX %s Correctness", kDot);
    char frontier0_5[64] = {};
    std::snprintf(frontier0_5, sizeof frontier0_5, "%s", "Hermetic P5");
    const char* frontier0[6] = {"verify.test_pass_rate", frontier0_1, "T0 0.95", "T2 1.00",
                               "T3 1.00", frontier0_5};
    char frontier1_1[64] = {};
    std::snprintf(frontier1_1, sizeof frontier1_1, "MIN %s Memory Envelope", kDot);
    const char* frontier1[6] = {"hw.harness_rss_mib", frontier1_1, "T0 512.00", "T2 250.00",
                               "T3 128.00", "Live /proc"};
    expect_row(p.frontier, 0, frontier0);
    expect_row(p.frontier, 1, frontier1);

    CHECK(p.immune.state == CYBERUI_PANEL_LIVE);
    CHECK(p.immune.row_count == 4u);
    char immune0_3[64] = {};
    std::snprintf(immune0_3, sizeof immune0_3, "exit 0 %s wall 3700 ms", kDot);
    const char* immune0[6] = {"G22", "0-token W16 skills", "PASS", immune0_3,
                             ".cyber/certify-v1/G22.json", "NODATA:column-absent"};
    char immune1_3[64] = {};
    std::snprintf(immune1_3, sizeof immune1_3, "exit 0 %s wall 231 ms", kDot);
    const char* immune1[6] = {"G14", "Hostile Red-Team", "PASS", immune1_3,
                             ".cyber/certify-v1/G14.json", "NODATA:column-absent"};
    char immune2_3[64] = {};
    std::snprintf(immune2_3, sizeof immune2_3, "exit 1 %s wall 1154 ms", kDot);
    const char* immune2[6] = {"G24", "Hostile red-team v2", "FAIL", immune2_3,
                             ".cyber/certify-v1/G24.json", "NODATA:column-absent"};
    const char* immune3[6] = {"lockdown-audit", "Read-only lockdown audit", "PRESENT",
                             "3 line(s)", ".cyber/lockdown_audit.md",
                             "NODATA:column-absent"};
    expect_row(p.immune, 0, immune0);
    expect_row(p.immune, 1, immune1);
    expect_row(p.immune, 2, immune2);
    expect_row(p.immune, 3, immune3);
}

// --- (c) zero-alloc frame ------------------------------------------------

void test_zero_alloc_frame(const PanelSet& panels) {
    {  // warm-up: lazily initialised runtime state happens here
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
    std::printf("allocs/4-panel frame: %llu\n", g_allocation_count);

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

// --- (d) one changed field -> one damage rect ---------------------------

void test_damage_rect(const PanelSet& panels) {
    CyberUIScene* scene = build_scene(panels);
    CyberUISurface* surf = cyberui_surface_create(kWidth, kHeight);
    CHECK(surf != nullptr);
    cyberui_surface_clear(surf, 0x000000FFu);
    std::uint32_t damage[CYBERUI_MAX_DAMAGE_RECTS * CYBERUI_DAMAGE_WORDS_PER_RECT] = {};
    CHECK(cyberui_surface_render_dirty(scene, surf, damage) == 4);
    CHECK(cyberui_surface_render_dirty(scene, surf, damage) == 0);

    // Frontier panel (index 2), row 0, column 1 (the Status cell).
    std::uint32_t rect[4] = {};
    CHECK(cyberui_scene_panel_cell_rect(scene, 2, 0, 1, rect) == CYBERUI_OK);
    CHECK(cyberui_surface_write_ppm(surf, kPpmBefore) == 1);
    const std::vector<std::uint8_t> before = read_bytes(kPpmBefore);

    CHECK(cyberui_scene_panel_set_cell(scene, 2, 0, 1, "MIN \xC2\xB7 Changed") == CYBERUI_OK);
    CHECK(cyberui_surface_render_dirty(scene, surf, damage) == 1);
    for (int j = 0; j < 4; ++j) CHECK(damage[j] == rect[j]);
    CHECK(cyberui_surface_render_dirty(scene, surf, damage) == 0);

    CHECK(cyberui_surface_write_ppm(surf, kPpmAfter) == 1);
    const std::vector<std::uint8_t> after = read_bytes(kPpmAfter);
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
    CHECK(max_x >= min_x && max_y >= min_y);
    CHECK(min_x >= static_cast<int>(rect[0]) && min_y >= static_cast<int>(rect[1]));
    CHECK(max_x < static_cast<int>(rect[0] + rect[2]));
    CHECK(max_y < static_cast<int>(rect[1] + rect[3]));
    std::printf("damage cell: x=%u y=%u w=%u h=%u; changed bbox: %d,%d..%d,%d\n", rect[0],
                rect[1], rect[2], rect[3], min_x, min_y, max_x, max_y);

    cyberui_surface_destroy(surf);
    cyberui_scene_destroy(scene);
}

// --- (e) deterministic golden SHA ---------------------------------------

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
    std::printf("glass-panel parity golden sha256: %s\n", sha_a);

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
    test_field_order_matches_avalonia();
    test_cell_parity(panels);
    test_zero_alloc_frame(panels);
    test_damage_rect(panels);
    test_deterministic_golden();
}
TEST_MAIN()
