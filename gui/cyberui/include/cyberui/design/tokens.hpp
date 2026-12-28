// cyberui - shared design-token SSOT (tokens.v1.json) with a self-audit.
//
// The document at gui/avalonia/Assets/tokens.v1.json is the single source of
// truth for the cockpit palette, shared read-only with gui/cyberui. This header
// is the C++ half of that contract:
//
//   * every registry token name is looked up in the requested theme; an absent
//     name yields a typed NODATA:token-absent:<name>, never a compiled default;
//   * a lookup of a name that is not in the registry yields
//     NODATA:token-unknown:<name>, never a compiled default;
//   * a malformed value is a schema error, not a silently skipped token.
//
// The C ABI (cyberui.h, CyberUITokensV1) stays the flat dark-theme structure it
// always was; this richer view is C++-only so the ABI layout does not move.
#ifndef CYBERUI_DESIGN_TOKENS_HPP
#define CYBERUI_DESIGN_TOKENS_HPP

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace cyberui::design {

// The token document is small; anything larger is not the SSOT.
inline constexpr std::size_t kMaxTokensBytes = 1u << 20;

inline constexpr int kTokenColorCap = 16;
inline constexpr int kMaxTokenName = 40;
inline constexpr int kMaxTokenNodata = 96;

enum class Theme : std::uint8_t { Dark = 0, HighContrast = 1 };

enum class TokenStatus : std::uint8_t {
    Ok = 0,
    NoData,  // a registry token is absent from the theme (typed absence)
    Schema,  // malformed document / value
    Io,      // the file could not be read
    Limit    // the file exceeds kMaxTokensBytes
};

struct TokenColor {
    char name[kMaxTokenName];
    std::uint32_t rgba;  // 0xRRGGBBAA
};

// A fixed-capacity view of one theme: no heap, no string graph.
struct TokenSet {
    Theme theme = Theme::Dark;
    TokenStatus status = TokenStatus::NoData;
    char nodata[kMaxTokenNodata] = {};  // typed reason when status != Ok
    int color_count = 0;
    TokenColor colors[kTokenColorCap] = {};
    std::int32_t reduced_motion_ms = 0;
    float question_pulse_hz = 0.0f;
    bool has_reduced_motion = false;
    bool has_question_pulse = false;

    bool ok() const { return status == TokenStatus::Ok; }
};

const char* theme_name(Theme theme);
Theme theme_from_name(std::string_view name, bool* known);

// The token names this code references. A name outside this registry is
// unknown by construction.
int registry_color_count();
const char* registry_color_name(int index);

// Parses the v1 document. `text` is the whole file; `out` always receives a
// deterministic value (an all-zero set with a typed `nodata` on failure).
TokenStatus parse_tokens_v1(std::string_view text, Theme theme, TokenSet* out);

// Reads the file (bounded to kMaxTokensBytes) and parses it.
TokenStatus load_tokens_v1(const char* path, Theme theme, TokenSet* out);

// Self-audit lookup for one colour:
//   true  -> *out_rgba is the exact 0xRRGGBBAA value from the document
//   false -> *out_rgba untouched; *out_nodata is a typed NODATA:... string
bool color(const TokenSet& set, const char* name, std::uint32_t* out_rgba,
           const char** out_nodata);

// Packs "#RRGGBB" (7 bytes, upper or lower case) into 0xRRGGBBAA.
bool parse_hex_color(std::string_view text, std::uint32_t* out_rgba);

}  // namespace cyberui::design

#endif  // CYBERUI_DESIGN_TOKENS_HPP
