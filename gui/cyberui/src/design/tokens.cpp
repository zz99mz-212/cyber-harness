// cyberui - shared design-token SSOT parser and self-audit (see tokens.hpp).
//
// This is deliberately a small, dependency-free reader for the exact shape the
// SSOT uses (nested objects of string/number scalars), not a general JSON
// parser: unknown structure is skipped, but a registry token that is absent or
// malformed is a typed failure rather than a default.
#include "cyberui/design/tokens.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>

namespace cyberui::design {
namespace {

constexpr const char* kSchemaTag = "cyber.design.tokens.v1";

const char* const kRegistryColors[] = {
    "bg.canvas",     "bg.rail",       "bg.card",        "border.subtle", "text.primary",
    "text.muted",    "accent.live",   "accent.nodata",  "accent.red",    "accent.pulse",
};
constexpr int kRegistryColorCount =
    static_cast<int>(sizeof kRegistryColors / sizeof kRegistryColors[0]);

constexpr const char* kMotionField = "reduced_motion_duration_ms";
constexpr const char* kPulseField = "question_pulse_hz";

struct Entry {
    char name[kMaxTokenName];
    char value[64];
};

bool is_ws(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }

int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool find_quoted(std::string_view text, std::string_view key, std::size_t from,
                 std::size_t* value_pos) {
    if (key.size() + 2u > 128u) return false;
    char pat[130];
    pat[0] = '"';
    std::memcpy(pat + 1, key.data(), key.size());
    pat[key.size() + 1] = '"';
    const std::size_t pos = text.find(std::string_view(pat, key.size() + 2u), from);
    if (pos == std::string_view::npos) return false;
    *value_pos = pos + key.size() + 2u;
    return true;
}

// Span of the first {...} object at or after `from`, honouring JSON strings.
bool object_span(std::string_view text, std::size_t from, std::size_t* begin,
                 std::size_t* end) {
    const std::size_t b = text.find('{', from);
    if (b == std::string_view::npos) return false;
    int depth = 0;
    bool in_string = false;
    for (std::size_t i = b; i < text.size(); ++i) {
        const char c = text[i];
        if (in_string) {
            if (c == '\\') {
                ++i;
            } else if (c == '"') {
                in_string = false;
            }
            continue;
        }
        if (c == '"') {
            in_string = true;
        } else if (c == '{') {
            ++depth;
        } else if (c == '}') {
            if (--depth == 0) {
                *begin = b;
                *end = i + 1;
                return true;
            }
        }
    }
    return false;
}

void copy_bounded(char* dst, std::size_t cap, std::string_view src) {
    std::size_t n = 0;
    for (; n + 1 < cap && n < src.size(); ++n) dst[n] = src[n];
    dst[n] = '\0';
}

// Flattens one object into scalar entries (last duplicate wins is NOT applied;
// duplicates are kept so the audit can reject them).
int scan_entries(std::string_view obj, Entry* out, int cap) {
    int n = 0;
    if (obj.size() < 2) return 0;
    std::size_t i = 1;
    const std::size_t end = obj.size() - 1;
    while (i < end) {
        while (i < end && (is_ws(obj[i]) || obj[i] == ',')) ++i;
        if (i >= end || obj[i] != '"') {
            ++i;
            continue;
        }
        const std::size_t key_begin = ++i;
        while (i < end && obj[i] != '"') {
            if (obj[i] == '\\' && i + 1 < end) ++i;
            ++i;
        }
        const std::string_view key = obj.substr(key_begin, i - key_begin);
        if (i < end) ++i;
        while (i < end && is_ws(obj[i])) ++i;
        if (i >= end || obj[i] != ':') continue;
        ++i;
        while (i < end && is_ws(obj[i])) ++i;
        std::string_view value;
        if (i < end && obj[i] == '"') {
            const std::size_t value_begin = ++i;
            while (i < end && obj[i] != '"') {
                if (obj[i] == '\\' && i + 1 < end) ++i;
                ++i;
            }
            value = obj.substr(value_begin, i - value_begin);
            if (i < end) ++i;
        } else {
            const std::size_t value_begin = i;
            while (i < end && obj[i] != ',' && obj[i] != '}') ++i;
            std::size_t value_end = i;
            while (value_end > value_begin && is_ws(obj[value_end - 1])) --value_end;
            value = obj.substr(value_begin, value_end - value_begin);
        }
        if (n < cap && key.size() < kMaxTokenName && value.size() < sizeof out[n].value) {
            copy_bounded(out[n].name, sizeof out[n].name, key);
            copy_bounded(out[n].value, sizeof out[n].value, value);
            ++n;
        }
    }
    return n;
}

const Entry* find_entry(const Entry* entries, int count, const char* name) {
    for (int i = 0; i < count; ++i) {
        if (std::strcmp(entries[i].name, name) == 0) return &entries[i];
    }
    return nullptr;
}

void set_failure(TokenSet* out, TokenStatus status, const char* prefix, std::string_view name) {
    if (out->status != TokenStatus::Ok || out->nodata[0] != '\0') return;  // first failure wins
    std::string reason(prefix);
    reason.append(name.data(), name.size());
    copy_bounded(out->nodata, sizeof out->nodata, reason);
    out->status = status;
}

}  // namespace

const char* theme_name(Theme theme) {
    switch (theme) {
        case Theme::Dark: return "dark";
        case Theme::HighContrast: return "high_contrast";
    }
    return "unknown";
}

Theme theme_from_name(std::string_view name, bool* known) {
    if (name == "dark") {
        if (known != nullptr) *known = true;
        return Theme::Dark;
    }
    if (name == "high_contrast") {
        if (known != nullptr) *known = true;
        return Theme::HighContrast;
    }
    if (known != nullptr) *known = false;
    return Theme::Dark;
}

int registry_color_count() { return kRegistryColorCount; }

const char* registry_color_name(int index) {
    return index >= 0 && index < kRegistryColorCount ? kRegistryColors[index] : nullptr;
}

bool parse_hex_color(std::string_view text, std::uint32_t* out_rgba) {
    if (text.size() != 7 || text[0] != '#') return false;
    std::uint32_t v = 0;
    for (int i = 1; i <= 6; ++i) {
        const int d = hex_digit(text[static_cast<std::size_t>(i)]);
        if (d < 0) return false;
        v = (v << 4) | static_cast<std::uint32_t>(d);
    }
    if (out_rgba != nullptr) *out_rgba = (v << 8) | 0xFFu;
    return true;
}

TokenStatus parse_tokens_v1(std::string_view text, Theme theme, TokenSet* out) {
    if (out == nullptr) return TokenStatus::Schema;
    *out = TokenSet{};
    out->theme = theme;
    out->status = TokenStatus::Ok;  // provisional; a failure overwrites it

    if (text.find(kSchemaTag) == std::string_view::npos) {
        set_failure(out, TokenStatus::Schema, "NODATA:schema-tag-absent:", {});
        return out->status;
    }

    std::size_t themes_pos = 0;
    std::size_t themes_begin = 0;
    std::size_t themes_end = 0;
    if (!find_quoted(text, "themes", 0, &themes_pos) ||
        !object_span(text, themes_pos, &themes_begin, &themes_end)) {
        set_failure(out, TokenStatus::Schema, "NODATA:themes-object-absent:", {});
        return out->status;
    }
    const std::string_view themes =
        text.substr(themes_begin, themes_end - themes_begin);

    const char* name = theme_name(theme);
    std::size_t theme_pos = 0;
    std::size_t theme_begin = 0;
    std::size_t theme_end = 0;
    if (!find_quoted(themes, name, 0, &theme_pos) ||
        !object_span(themes, theme_pos, &theme_begin, &theme_end)) {
        set_failure(out, TokenStatus::NoData, "NODATA:theme-absent:", name);
        return out->status;
    }
    const std::string_view theme_obj =
        themes.substr(theme_begin, theme_end - theme_begin);

    Entry entries[24];
    const int count = scan_entries(theme_obj, entries, 24);

    for (const char* const registry_name : kRegistryColors) {
        const Entry* entry = find_entry(entries, count, registry_name);
        if (entry == nullptr) {
            set_failure(out, TokenStatus::NoData, "NODATA:token-absent:", registry_name);
            continue;
        }
        int occurrences = 0;
        for (int i = 0; i < count; ++i) {
            if (std::strcmp(entries[i].name, registry_name) == 0) ++occurrences;
        }
        if (occurrences > 1) {
            set_failure(out, TokenStatus::Schema, "NODATA:token-duplicate:", registry_name);
            continue;
        }
        std::uint32_t rgba = 0;
        if (!parse_hex_color(entry->value, &rgba)) {
            set_failure(out, TokenStatus::Schema, "NODATA:token-malformed:", registry_name);
            continue;
        }
        if (out->color_count < kTokenColorCap) {
            TokenColor& slot = out->colors[out->color_count++];
            copy_bounded(slot.name, sizeof slot.name, registry_name);
            slot.rgba = rgba;
        }
    }

    // Motion fields live in the top-level "motion" object, not in the themes.
    std::size_t motion_pos = 0;
    std::size_t motion_begin = 0;
    std::size_t motion_end = 0;
    Entry motion[8];
    int motion_count = 0;
    if (find_quoted(text, "motion", 0, &motion_pos) &&
        object_span(text, motion_pos, &motion_begin, &motion_end)) {
        motion_count =
            scan_entries(text.substr(motion_begin, motion_end - motion_begin), motion, 8);
    }
    const Entry* motion_entry = find_entry(motion, motion_count, kMotionField);
    if (motion_entry == nullptr) {
        set_failure(out, TokenStatus::NoData, "NODATA:token-absent:", kMotionField);
    } else {
        char* endp = nullptr;
        const long v = std::strtol(motion_entry->value, &endp, 10);
        if (endp == motion_entry->value) {
            set_failure(out, TokenStatus::Schema, "NODATA:token-malformed:", kMotionField);
        } else {
            out->reduced_motion_ms = static_cast<std::int32_t>(v);
            out->has_reduced_motion = true;
        }
    }
    const Entry* pulse_entry = find_entry(motion, motion_count, kPulseField);
    if (pulse_entry == nullptr) {
        set_failure(out, TokenStatus::NoData, "NODATA:token-absent:", kPulseField);
    } else {
        char* endp = nullptr;
        const float v = std::strtof(pulse_entry->value, &endp);
        if (endp == pulse_entry->value) {
            set_failure(out, TokenStatus::Schema, "NODATA:token-malformed:", kPulseField);
        } else {
            out->question_pulse_hz = v;
            out->has_question_pulse = true;
        }
    }

    if (out->nodata[0] != '\0') out->status = out->status == TokenStatus::Ok ? TokenStatus::NoData
                                                                            : out->status;
    return out->status;
}

TokenStatus load_tokens_v1(const char* path, Theme theme, TokenSet* out) {
    if (out == nullptr) return TokenStatus::Schema;
    *out = TokenSet{};
    out->theme = theme;
    if (path == nullptr) {
        out->status = TokenStatus::Io;
        copy_bounded(out->nodata, sizeof out->nodata, "ERROR:path-null");
        return out->status;
    }
    std::FILE* f = std::fopen(path, "rb");
    if (f == nullptr) {
        out->status = TokenStatus::Io;
        copy_bounded(out->nodata, sizeof out->nodata,
                     errno == ENOENT ? "NODATA:file-absent" : "ERROR:read-failed");
        return out->status;
    }
    if (std::fseek(f, 0, SEEK_END) != 0) {
        std::fclose(f);
        out->status = TokenStatus::Io;
        copy_bounded(out->nodata, sizeof out->nodata, "ERROR:read-failed");
        return out->status;
    }
    const long size = std::ftell(f);
    if (size < 0 || std::fseek(f, 0, SEEK_SET) != 0) {
        std::fclose(f);
        out->status = TokenStatus::Io;
        copy_bounded(out->nodata, sizeof out->nodata, "ERROR:read-failed");
        return out->status;
    }
    if (static_cast<std::size_t>(size) > kMaxTokensBytes) {
        std::fclose(f);
        out->status = TokenStatus::Limit;
        copy_bounded(out->nodata, sizeof out->nodata, "NODATA:file-too-large");
        return out->status;
    }
    std::string text(static_cast<std::size_t>(size), '\0');
    const std::size_t got = text.empty() ? 0 : std::fread(text.data(), 1, text.size(), f);
    std::fclose(f);
    if (got != text.size()) {
        out->status = TokenStatus::Io;
        copy_bounded(out->nodata, sizeof out->nodata, "ERROR:read-failed");
        return out->status;
    }
    return parse_tokens_v1(text, theme, out);
}

bool color(const TokenSet& set, const char* name, std::uint32_t* out_rgba,
           const char** out_nodata) {
    static thread_local std::string nodata;
    if (name == nullptr) {
        nodata = "NODATA:token-name-null";
        if (out_nodata != nullptr) *out_nodata = nodata.c_str();
        return false;
    }
    bool known = false;
    for (const char* const registry_name : kRegistryColors) {
        if (std::strcmp(registry_name, name) == 0) {
            known = true;
            break;
        }
    }
    if (!known) {
        nodata = std::string("NODATA:token-unknown:") + name;
        if (out_nodata != nullptr) *out_nodata = nodata.c_str();
        return false;
    }
    for (int i = 0; i < set.color_count; ++i) {
        if (std::strcmp(set.colors[i].name, name) == 0) {
            if (out_rgba != nullptr) *out_rgba = set.colors[i].rgba;
            if (out_nodata != nullptr) *out_nodata = nullptr;
            return true;
        }
    }
    nodata = std::string("NODATA:token-absent:") + name;
    if (out_nodata != nullptr) *out_nodata = nodata.c_str();
    return false;
}

}  // namespace cyberui::design
