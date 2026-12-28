#include "cyberui/text/font.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>

namespace cyberui {

namespace {

struct GlyphDef {
    char ch;
    const char* strokes;  // segments "x,y x,y;x,y x,y"
};

// 4x6 grid, y down, baseline at y=6. Curated ASCII; lowercase maps to upper.
constexpr GlyphDef kGlyphs[] = {
    {' ', ""},
    {'A', "0,6 0,2 2,0 4,2 4,6;0,4 4,4"},
    {'B', "0,0 0,6;0,0 3,0 4,1 4,2 3,3 0,3;0,3 3,3 4,4 4,5 3,6 0,6"},
    {'C', "4,1 3,0 1,0 0,1 0,5 1,6 3,6 4,5"},
    {'D', "0,0 0,6;0,0 2,0 4,2 4,4 2,6 0,6"},
    {'E', "4,0 0,0 0,6 4,6;0,3 3,3"},
    {'F', "4,0 0,0 0,6;0,3 3,3"},
    {'G', "4,1 3,0 1,0 0,1 0,5 1,6 3,6 4,5 4,3 2,3"},
    {'H', "0,0 0,6;4,0 4,6;0,3 4,3"},
    {'I', "1,0 3,0;2,0 2,6;1,6 3,6"},
    {'J', "3,0 3,5 2,6 1,6 0,5"},
    {'K', "0,0 0,6;4,0 0,3 4,6"},
    {'L', "0,0 0,6 4,6"},
    {'M', "0,6 0,0 2,3 4,0 4,6"},
    {'N', "0,6 0,0 4,6 4,0"},
    {'O', "1,0 3,0 4,1 4,5 3,6 1,6 0,5 0,1 1,0"},
    {'P', "0,6 0,0 3,0 4,1 4,2 3,3 0,3"},
    {'Q', "1,0 3,0 4,1 4,5 3,6 1,6 0,5 0,1 1,0;2,4 4,6"},
    {'R', "0,6 0,0 3,0 4,1 4,2 3,3 0,3;1,3 4,6"},
    {'S', "4,1 3,0 1,0 0,1 0,2 1,3 3,3 4,4 4,5 3,6 1,6 0,5"},
    {'T', "0,0 4,0;2,0 2,6"},
    {'U', "0,0 0,5 1,6 3,6 4,5 4,0"},
    {'V', "0,0 2,6 4,0"},
    {'W', "0,0 1,6 2,2 3,6 4,0"},
    {'X', "0,0 4,6;4,0 0,6"},
    {'Y', "0,0 2,3 4,0;2,3 2,6"},
    {'Z', "0,0 4,0 0,6 4,6"},
    {'0', "1,0 3,0 4,1 4,5 3,6 1,6 0,5 0,1 1,0;0,5 4,1"},
    {'1', "1,1 2,0 2,6;0,6 4,6"},
    {'2', "0,1 1,0 3,0 4,1 4,2 0,6 4,6"},
    {'3', "0,0 4,0 2,3 3,3 4,4 4,5 3,6 1,6 0,5"},
    {'4', "3,6 3,0 0,4 4,4"},
    {'5', "4,0 0,0 0,3 3,3 4,4 4,5 3,6 1,6 0,5"},
    {'6', "4,1 3,0 1,0 0,1 0,5 1,6 3,6 4,5 4,3 3,3 1,3 0,4"},
    {'7', "0,0 4,0 1,6"},
    {'8', "1,0 3,0 4,1 4,2 3,3 1,3 0,2 0,1 1,0;1,3 0,4 0,5 1,6 3,6 4,5 4,4 3,3"},
    {'9', "4,2 3,3 1,3 0,2 0,1 1,0 3,0 4,1 4,5 3,6 1,6 0,5"},
    {'.', "2,5 2,6"},
    {',', "2,5 2,6 1,7"},
    {':', "2,2 2,3;2,5 2,6"},
    {';', "2,2 2,3;2,5 2,6 1,7"},
    {'-', "0,3 4,3"},
    {'+', "0,3 4,3;2,1 2,5"},
    {'=', "0,2 4,2;0,4 4,4"},
    {'/', "0,6 4,0"},
    {'\\', "0,0 4,6"},
    {'(', "3,0 1,2 1,4 3,6"},
    {')', "1,0 3,2 3,4 1,6"},
    {'[', "3,0 1,0 1,6 3,6"},
    {']', "1,0 3,0 3,6 1,6"},
    {'<', "4,0 0,3 4,6"},
    {'>', "0,0 4,3 0,6"},
    {'!', "2,0 2,4;2,6 2,6"},
    {'?', "0,1 1,0 3,0 4,1 4,2 2,3 2,4;2,6 2,6"},
    {'*', "2,0 2,4;0,1 4,3;4,1 0,3"},
    {'#', "1,0 1,6;3,0 3,6;0,2 4,2;0,4 4,4"},
    {'%', "0,6 4,0;0,0 1,0 1,1 0,1;3,5 4,5 4,6 3,6"},
    {'_', "0,6 4,6"},
    {'\'', "2,0 2,2"},
    {'"', "1,0 1,2;3,0 3,2"},
    {'|', "2,0 2,6"},
    {'~', "0,3 1,2 3,4 4,3"},
    {'^', "0,2 2,0 4,2"},
};

std::vector<Vec2> parse_segment(const std::string& seg) {
    std::vector<Vec2> pts;
    std::size_t i = 0;
    while (i < seg.size()) {
        while (i < seg.size() && seg[i] == ' ') ++i;
        const std::size_t comma = seg.find(',', i);
        if (comma == std::string::npos) break;
        const std::size_t end = seg.find(' ', comma);
        const std::string xs = seg.substr(i, comma - i);
        const std::string ys = seg.substr(comma + 1, (end == std::string::npos ? seg.size() : end) - comma - 1);
        pts.push_back({static_cast<f32>(std::strtof(xs.c_str(), nullptr)),
                       static_cast<f32>(std::strtof(ys.c_str(), nullptr))});
        i = end == std::string::npos ? seg.size() : end;
    }
    return pts;
}

}  // namespace

StrokeFont::StrokeFont() {
    for (Glyph& g : glyphs_) {
        g.strokes.clear();
        g.advance = 6.0f;
    }
    glyphs_[0].advance = 3.0f;  // space
    for (const GlyphDef& def : kGlyphs) {
        const int idx = static_cast<unsigned char>(def.ch) - 32;
        if (idx < 0 || idx >= 96) continue;
        Glyph& g = glyphs_[idx];
        g.strokes.clear();
        std::string all = def.strokes;
        std::size_t start = 0;
        while (start <= all.size()) {
            const std::size_t semi = all.find(';', start);
            const std::string seg =
                all.substr(start, semi == std::string::npos ? std::string::npos : semi - start);
            if (!seg.empty()) {
                std::vector<Vec2> pts = parse_segment(seg);
                if (pts.size() >= 2) g.strokes.push_back(std::move(pts));
            }
            if (semi == std::string::npos) break;
            start = semi + 1;
        }
        if (def.ch == ' ') g.advance = 3.0f;
    }
}

const StrokeFont& StrokeFont::builtin() {
    static const StrokeFont font;
    return font;
}

const Glyph* StrokeFont::glyph(char c) const {
    unsigned char uc = static_cast<unsigned char>(c);
    if (uc >= 'a' && uc <= 'z') uc = static_cast<unsigned char>(uc - 'a' + 'A');
    if (uc < 32 || uc > 127) uc = '?';
    const Glyph& g = glyphs_[uc - 32];
    if (g.strokes.empty() && uc != ' ') {
        const Glyph& fallback = glyphs_['?' - 32];
        if (!fallback.strokes.empty()) return &fallback;
    }
    return &g;
}

f32 StrokeFont::advance(char c) const {
    const Glyph* g = glyph(c);
    return g->advance;
}

f32 StrokeFont::measure(std::string_view text, f32 size) const {
    const f32 scale = size / 6.0f;
    f32 total = 0.0f;
    for (char c : text) total += advance(c) * scale;
    return total;
}

std::vector<std::vector<Vec2>> StrokeFont::glyph_strokes(char c, Vec2 origin, f32 size) const {
    const Glyph* g = glyph(c);
    const f32 scale = size / 6.0f;
    std::vector<std::vector<Vec2>> out;
    out.reserve(g->strokes.size());
    for (const auto& s : g->strokes) {
        std::vector<Vec2> pts;
        pts.reserve(s.size());
        for (const Vec2& p : s) pts.push_back(origin + p * scale);
        out.push_back(std::move(pts));
    }
    return out;
}

void StrokeFont::append_text(Path& out, std::string_view text, Vec2 origin, f32 size,
                             f32 stroke_ratio) const {
    const f32 scale = size / 6.0f;
    const f32 half = std::max(size * stroke_ratio, 1.0f) * 0.5f;
    Vec2 pen = origin;
    for (char c : text) {
        for (const auto& pts : glyph_strokes(c, pen, size)) {
            for (std::size_t i = 0; i + 1 < pts.size(); ++i) {
                const Vec2 a = pts[i];
                const Vec2 b = pts[i + 1];
                Vec2 n = (b - a).normalized();
                n = Vec2{-n.y, n.x} * half;
                out.move_to(a + n);
                out.line_to(b + n);
                out.line_to(b - n);
                out.line_to(a - n);
                out.close();
            }
        }
        pen.x += advance(c) * scale;
    }
}

}  // namespace cyberui
