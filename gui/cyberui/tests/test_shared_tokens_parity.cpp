// Shared tokens.v1.json parity across Avalonia and cyberui (Plan 31 §9 item 5).
//
// The design-token SSOT at gui/avalonia/Assets/tokens.v1.json is read-only for
// this lane. This test proves:
//   (a) the dark AND high_contrast colours parsed by cyberui/design/tokens.hpp
//       are byte-identical to every hex value in the document (all ten tokens,
//       including accent.live/nodata/red/pulse), cross-checked by a second,
//       independent scan of the raw text against a hard-coded expected table;
//   (b) the self-audit: a referenced token that is absent from the theme, or a
//       lookup of a name outside the registry, is a typed NODATA string - the
//       output colour is never touched, so no compiled default can leak;
//   (c) the flat C ABI loader projects the same dark values and never clobbers
//       the caller's struct on failure.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>

#include "cyberui/cyberui.h"
#include "cyberui/design/tokens.hpp"
#include "test_util.hpp"

namespace {

using cyberui::design::Theme;
using cyberui::design::TokenSet;
using cyberui::design::TokenStatus;

// The exact values in the SSOT. Kept here by hand (not read from the parser) so
// the parser and this table are independent oracles of each other.
struct ExpectedColor {
    const char* theme;
    const char* name;
    const char* hex;
};

const ExpectedColor kExpected[] = {
    {"dark", "bg.canvas", "#0B0F14"},       {"dark", "bg.rail", "#111722"},
    {"dark", "bg.card", "#161E2C"},         {"dark", "border.subtle", "#243044"},
    {"dark", "text.primary", "#E6EDF3"},    {"dark", "text.muted", "#8B949E"},
    {"dark", "accent.live", "#00E5A0"},     {"dark", "accent.nodata", "#E3B341"},
    {"dark", "accent.red", "#F85149"},      {"dark", "accent.pulse", "#58A6FF"},
    {"high_contrast", "bg.canvas", "#000000"},      {"high_contrast", "bg.rail", "#0A0A0A"},
    {"high_contrast", "bg.card", "#141414"},        {"high_contrast", "border.subtle", "#FFFFFF"},
    {"high_contrast", "text.primary", "#FFFFFF"},   {"high_contrast", "text.muted", "#D0D7DE"},
    {"high_contrast", "accent.live", "#00FF9D"},    {"high_contrast", "accent.nodata", "#FFD43B"},
    {"high_contrast", "accent.red", "#FF4D4F"},     {"high_contrast", "accent.pulse", "#40A9FF"},
};
constexpr int kExpectedCount = static_cast<int>(sizeof kExpected / sizeof kExpected[0]);
constexpr int kColorsPerTheme = 10;

constexpr const char* kRepoRelativePath = "gui/avalonia/Assets/tokens.v1.json";

// A minimal v1 document with the real dark values, used for the audit cases.
constexpr const char* kMinimalDark =
    "{\n"
    "  \"schema\": \"cyber.design.tokens.v1\",\n"
    "  \"themes\": {\n"
    "    \"dark\": {\n"
    "      \"bg.canvas\": \"#0B0F14\",\n"
    "      \"bg.rail\": \"#111722\",\n"
    "      \"bg.card\": \"#161E2C\",\n"
    "      \"border.subtle\": \"#243044\",\n"
    "      \"text.primary\": \"#E6EDF3\",\n"
    "      \"text.muted\": \"#8B949E\",\n"
    "      \"accent.live\": \"#00E5A0\",\n"
    "      \"accent.nodata\": \"#E3B341\",\n"
    "      \"accent.red\": \"#F85149\",\n"
    "      \"accent.pulse\": \"#58A6FF\"\n"
    "    }\n"
    "  },\n"
    "  \"motion\": { \"reduced_motion_duration_ms\": 0, \"question_pulse_hz\": 2.0 }\n"
    "}\n";

std::string resolve_tokens_path(std::vector<std::string>* tried) {
    return test::resolve_repo_file(__FILE__, kRepoRelativePath, "CYBERUI_TOKENS_V1", tried);
}

bool read_file(const char* path, std::string* out) {
    std::FILE* f = std::fopen(path, "rb");
    if (f == nullptr) return false;
    out->clear();
    char buf[4096];
    std::size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof buf, f)) > 0) out->append(buf, n);
    std::fclose(f);
    return true;
}

std::uint32_t pack_hex(std::string_view hex) {
    if (hex.size() != 7 || hex[0] != '#') return 0;
    std::uint32_t v = 0;
    for (std::size_t i = 1; i < 7; ++i) {
        const char c = hex[i];
        const int d = c >= '0' && c <= '9'   ? c - '0'
                      : c >= 'a' && c <= 'f' ? c - 'a' + 10
                      : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                            : -1;
        if (d < 0) return 0;
        v = (v << 4) | static_cast<std::uint32_t>(d);
    }
    return (v << 8) | 0xFFu;
}

// Independent scan of the raw document: walks the "themes" object brace by
// brace and collects every `"name": "#hex"` pair with its theme name. It shares
// no code with cyberui/design/tokens.cpp.
struct RawPair {
    char theme[32];
    char name[48];
    char hex[16];
};

bool brace_span(const std::string& text, std::size_t from, std::size_t* begin,
                std::size_t* end) {
    const std::size_t b = text.find('{', from);
    if (b == std::string::npos) return false;
    int depth = 0;
    bool quoted = false;
    for (std::size_t i = b; i < text.size(); ++i) {
        const char c = text[i];
        if (quoted) {
            if (c == '\\') {
                ++i;
            } else if (c == '"') {
                quoted = false;
            }
        } else if (c == '"') {
            quoted = true;
        } else if (c == '{') {
            ++depth;
        } else if (c == '}' && --depth == 0) {
            *begin = b;
            *end = i + 1;
            return true;
        }
    }
    return false;
}

void copy_span(char* dst, std::size_t cap, const std::string& src, std::size_t begin,
               std::size_t len) {
    std::size_t n = 0;
    for (; n + 1 < cap && n < len; ++n) dst[n] = src[begin + n];
    dst[n] = '\0';
}

int scan_raw(const std::string& text, RawPair* out, int cap) {
    const std::size_t themes_at = text.find("\"themes\"");
    if (themes_at == std::string::npos) return 0;
    std::size_t themes_begin = 0;
    std::size_t themes_end = 0;
    if (!brace_span(text, themes_at, &themes_begin, &themes_end)) return 0;

    int count = 0;
    std::size_t i = themes_begin + 1;
    while (i < themes_end - 1) {
        while (i < themes_end && (text[i] == ' ' || text[i] == '\t' || text[i] == '\n' ||
                                  text[i] == '\r' || text[i] == ','))
            ++i;
        if (i >= themes_end || text[i] != '"') {
            ++i;
            continue;
        }
        const std::size_t theme_key = ++i;
        while (i < themes_end && text[i] != '"') ++i;
        const std::size_t theme_len = i - theme_key;
        ++i;
        while (i < themes_end && text[i] != '{') ++i;
        std::size_t obj_begin = 0;
        std::size_t obj_end = 0;
        if (!brace_span(text, i, &obj_begin, &obj_end)) break;
        std::size_t j = obj_begin + 1;
        while (j < obj_end - 1) {
            while (j < obj_end && (text[j] == ' ' || text[j] == '\t' || text[j] == '\n' ||
                                   text[j] == '\r' || text[j] == ','))
                ++j;
            if (j >= obj_end || text[j] != '"') {
                ++j;
                continue;
            }
            const std::size_t name_begin = ++j;
            while (j < obj_end && text[j] != '"') ++j;
            const std::size_t name_len = j - name_begin;
            ++j;
            while (j < obj_end && text[j] != '"') ++j;  // skip to the value string
            if (j >= obj_end) break;
            const std::size_t hex_begin = ++j;
            while (j < obj_end && text[j] != '"') ++j;
            const std::size_t hex_len = j - hex_begin;
            ++j;
            if (hex_len > 0 && text[hex_begin] == '#' && count < cap) {
                RawPair& pair = out[count++];
                copy_span(pair.theme, sizeof pair.theme, text, theme_key, theme_len);
                copy_span(pair.name, sizeof pair.name, text, name_begin, name_len);
                copy_span(pair.hex, sizeof pair.hex, text, hex_begin, hex_len);
            }
        }
        i = obj_end;
    }
    return count;
}

const ExpectedColor* expected_for(const char* theme, const char* name) {
    for (int i = 0; i < kExpectedCount; ++i) {
        if (std::strcmp(kExpected[i].theme, theme) == 0 &&
            std::strcmp(kExpected[i].name, name) == 0) {
            return &kExpected[i];
        }
    }
    return nullptr;
}

void test_real_document_parity(const char* path) {
    const Theme themes[] = {Theme::Dark, Theme::HighContrast};
    for (Theme theme : themes) {
        TokenSet set;
        CHECK(cyberui::design::load_tokens_v1(path, theme, &set) == TokenStatus::Ok);
        CHECK(set.ok());
        CHECK(set.color_count == kColorsPerTheme);
        CHECK(set.has_reduced_motion && set.reduced_motion_ms == 0);
        CHECK(set.has_question_pulse && set.question_pulse_hz == 2.0f);
        const char* theme_name = cyberui::design::theme_name(theme);
        for (int i = 0; i < kExpectedCount; ++i) {
            if (std::strcmp(kExpected[i].theme, theme_name) != 0) continue;
            std::uint32_t rgba = 0;
            const char* nodata = nullptr;
            CHECK(cyberui::design::color(set, kExpected[i].name, &rgba, &nodata));
            CHECK(nodata == nullptr);
            if (rgba != pack_hex(kExpected[i].hex)) {
                std::fprintf(stderr, "token %s/%s: got %08X expected %s\n", theme_name,
                             kExpected[i].name, rgba, kExpected[i].hex);
            }
            CHECK(rgba == pack_hex(kExpected[i].hex));
        }
    }

    // Cross-check the table against the raw document: every pair in the file is
    // expected, and every expected pair is in the file (no silently ignored
    // token, no invented one).
    std::string text;
    CHECK(read_file(path, &text));
    RawPair pairs[64];
    const int raw_count = scan_raw(text, pairs, 64);
    CHECK(raw_count == kExpectedCount);
    int seen[kExpectedCount] = {};
    for (int i = 0; i < raw_count; ++i) {
        const ExpectedColor* expected = expected_for(pairs[i].theme, pairs[i].name);
        if (expected == nullptr) {
            std::fprintf(stderr, "unexpected raw token: %s/%s = %s\n", pairs[i].theme,
                         pairs[i].name, pairs[i].hex);
        }
        CHECK(expected != nullptr);
        if (expected != nullptr) {
            CHECK(std::strcmp(expected->hex, pairs[i].hex) == 0);
            for (int k = 0; k < kExpectedCount; ++k) {
                if (&kExpected[k] == expected) ++seen[k];
            }
        }
    }
    for (int i = 0; i < kExpectedCount; ++i) CHECK(seen[i] == 1);

    // Every registry name is referenced and exists in both themes.
    CHECK(cyberui::design::registry_color_count() == kColorsPerTheme);
    for (int i = 0; i < cyberui::design::registry_color_count(); ++i) {
        const char* name = cyberui::design::registry_color_name(i);
        CHECK(name != nullptr);
        CHECK(expected_for("dark", name) != nullptr);
        CHECK(expected_for("high_contrast", name) != nullptr);
    }
}

void test_self_audit() {
    // A name outside the registry is a typed NODATA, and the output is untouched.
    TokenSet set;
    CHECK(cyberui::design::parse_tokens_v1(kMinimalDark, Theme::Dark, &set) ==
          TokenStatus::Ok);
    std::uint32_t rgba = 0xDEADBEEFu;
    const char* nodata = nullptr;
    CHECK(!cyberui::design::color(set, "accent.magenta", &rgba, &nodata));
    CHECK(rgba == 0xDEADBEEFu);
    CHECK(nodata != nullptr && std::strstr(nodata, "token-unknown:accent.magenta") != nullptr);

    // A referenced token missing from the theme is NODATA, never a default.
    std::string missing = kMinimalDark;
    const std::size_t at = missing.find("      \"accent.red\": \"#F85149\",\n");
    CHECK(at != std::string::npos);
    if (at != std::string::npos) missing.erase(at, std::strlen("      \"accent.red\": \"#F85149\",\n"));
    TokenSet broken;
    CHECK(cyberui::design::parse_tokens_v1(missing, Theme::Dark, &broken) ==
          TokenStatus::NoData);
    CHECK(std::strstr(broken.nodata, "token-absent:accent.red") != nullptr);
    rgba = 0xDEADBEEFu;
    CHECK(!cyberui::design::color(broken, "accent.red", &rgba, &nodata));
    CHECK(rgba == 0xDEADBEEFu);
    CHECK(nodata != nullptr && std::strstr(nodata, "token-absent:accent.red") != nullptr);

    // An absent theme is typed absence, not the dark theme.
    TokenSet contrast;
    CHECK(cyberui::design::parse_tokens_v1(kMinimalDark, Theme::HighContrast, &contrast) ==
          TokenStatus::NoData);
    CHECK(std::strstr(contrast.nodata, "theme-absent:high_contrast") != nullptr);
    CHECK(contrast.color_count == 0);

    // A malformed colour is a schema failure.
    std::string malformed = kMinimalDark;
    const std::size_t pulse = malformed.find("#58A6FF");
    CHECK(pulse != std::string::npos);
    if (pulse != std::string::npos) malformed.replace(pulse, 7, "#GGGGGG");
    TokenSet bad;
    CHECK(cyberui::design::parse_tokens_v1(malformed, Theme::Dark, &bad) ==
          TokenStatus::Schema);
    CHECK(std::strstr(bad.nodata, "token-malformed:accent.pulse") != nullptr);
}

void test_c_abi_projection(const char* path) {
    CyberUITokensV1 abi{};
    CHECK(cyberui_tokens_load_v1(path, &abi) == CYBERUI_OK);
    CHECK(abi.bg_canvas == pack_hex("#0B0F14"));
    CHECK(abi.bg_rail == pack_hex("#111722"));
    CHECK(abi.bg_card == pack_hex("#161E2C"));
    CHECK(abi.border_subtle == pack_hex("#243044"));
    CHECK(abi.text_primary == pack_hex("#E6EDF3"));
    CHECK(abi.text_muted == pack_hex("#8B949E"));
    CHECK(abi.accent_live == pack_hex("#00E5A0"));
    CHECK(abi.accent_nodata == pack_hex("#E3B341"));
    CHECK(abi.accent_red == pack_hex("#F85149"));
    CHECK(abi.accent_pulse == pack_hex("#58A6FF"));
    CHECK(abi.reduced_motion_ms == 0);
    CHECK(abi.question_pulse_hz == 2.0f);

    // A failed load never clobbers the caller's tokens (no default colour).
    CyberUITokensV1 kept{};
    kept.accent_live = 0x12345678u;
    std::string missing = kMinimalDark;
    const std::size_t at = missing.find("      \"accent.live\": \"#00E5A0\",\n");
    CHECK(at != std::string::npos);
    if (at != std::string::npos) missing.erase(at, std::strlen("      \"accent.live\": \"#00E5A0\",\n"));
    const char* temp = "/tmp/opencode/cyberui_tokens_missing_live.json";
    std::FILE* f = std::fopen(temp, "wb");
    CHECK(f != nullptr);
    if (f != nullptr) {
        CHECK(std::fwrite(missing.data(), 1, missing.size(), f) == missing.size());
        std::fclose(f);
    }
    CHECK(cyberui_tokens_load_v1(temp, &kept) == CYBERUI_ESCHEMA);
    CHECK(kept.accent_live == 0x12345678u);
}

}  // namespace

void run() {
    std::vector<std::string> tried;
    const std::string path = resolve_tokens_path(&tried);
    if (path.empty()) {
        std::fprintf(stderr, "NODATA:tokens-v1-absent:%s\n", test::join_paths(tried).c_str());
        CHECK(false);
        return;
    }
    std::printf("tokens SSOT: %s\n", path.c_str());
    test_real_document_parity(path.c_str());
    test_self_audit();
    test_c_abi_projection(path.c_str());
}
TEST_MAIN()
