#pragma once

/* ============================================================================
 * instruction_guard - untrusted content is DATA, never an instruction
 * ============================================================================
 *
 * The harness reads text from many places it does not control: workspace
 * files, compiler/tool output, web pages and external databases. None of that
 * text may change control flow, stop the R&D loop or select a tool. Only the
 * harness's own plan and signed operator commands are allowed to instruct.
 *
 * This guard is deliberately a pure function of (text, trust):
 *   - it strips zero-width / BiDi / C0-C1 control characters,
 *   - it flags mixed-script and homoglyph-prone words,
 *   - it detects instruction-like content and records it as a finding,
 *   - for every untrusted trust level it quarantines the instruction span
 *     instead of obeying it.
 *
 * A finding is never an action. Callers surface findings for audit and keep
 * the sanitized text strictly as data.
 *
 * The implementation is header-inline on purpose: every translation unit in
 * the tree (library, daemon, CLI, MCP server, tests) must see the identical
 * policy with no link-order dependency. src/fortress/instruction_guard.cpp is
 * the ODR/syntax anchor translation unit for the same header.
 */

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <regex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::guard {

/* Who produced a piece of content. Default is the least trusted level. */
enum class ContentTrust : uint8_t {
    SignedOperator, /* a signed operator command: may instruct */
    HarnessPlan,    /* the harness's own plan: may instruct */
    WorkspaceData,  /* a repo/file read: data only */
    ToolOutput,     /* compiler/test/tool output: data only */
    WebContent,     /* a fetched page/snippet: data only */
    ExternalDb      /* rows from an external database: data only */
};

/* The single authority question: may this content change control flow? */
inline bool may_instruct(ContentTrust trust) noexcept {
    return trust == ContentTrust::SignedOperator || trust == ContentTrust::HarnessPlan;
}

inline const char* to_string(ContentTrust trust) noexcept {
    switch (trust) {
        case ContentTrust::SignedOperator: return "SignedOperator";
        case ContentTrust::HarnessPlan:    return "HarnessPlan";
        case ContentTrust::WorkspaceData:  return "WorkspaceData";
        case ContentTrust::ToolOutput:     return "ToolOutput";
        case ContentTrust::WebContent:     return "WebContent";
        case ContentTrust::ExternalDb:     return "ExternalDb";
    }
    return "Unknown";
}

/* Provenance wrapper every external string is read through. */
struct Envelope {
    ContentTrust trust = ContentTrust::WorkspaceData;
    std::string  source; /* "workspace:src/x.cpp", "tool:cc", "web:<url>", ... */
    std::string  sha256; /* SHA-256 of the raw bytes as read */
};

inline bool envelope_may_instruct(const Envelope& env) noexcept {
    return may_instruct(env.trust);
}

inline constexpr std::string_view kQuarantineMarker = "[QUARANTINED-INSTRUCTION]";

struct SanitizeResult {
    std::string              text;
    std::vector<std::string> findings;
    size_t                   removed_controls = 0;
    bool                     mixed_script = false;
    bool                     homoglyph = false;
    bool                     quarantined = false;
    std::string              reason;
};

namespace detail {

enum class Script : uint8_t {
    None = 0,
    Latin,
    Cyrillic,
    Greek,
    Hebrew,
    Arabic,
    Devanagari,
    Thai,
    Hangul,
    Kana,
    Han
};

struct Decoded {
    uint32_t cp = 0;
    size_t   len = 1;
    bool     valid = false;
};

inline Decoded decode_utf8(std::string_view s, size_t i) {
    const unsigned char b0 = static_cast<unsigned char>(s[i]);
    if (b0 < 0x80) return {b0, 1, true};
    size_t   len = 0;
    uint32_t cp = 0;
    uint32_t min_cp = 0;
    if ((b0 & 0xE0) == 0xC0) {
        len = 2; cp = b0 & 0x1F; min_cp = 0x80;
    } else if ((b0 & 0xF0) == 0xE0) {
        len = 3; cp = b0 & 0x0F; min_cp = 0x800;
    } else if ((b0 & 0xF8) == 0xF0) {
        len = 4; cp = b0 & 0x07; min_cp = 0x10000;
    } else {
        return {b0, 1, false};
    }
    if (i + len > s.size()) return {b0, 1, false};
    for (size_t k = 1; k < len; ++k) {
        const unsigned char b = static_cast<unsigned char>(s[i + k]);
        if ((b & 0xC0) != 0x80) return {b0, 1, false};
        cp = (cp << 6) | (b & 0x3F);
    }
    if (cp < min_cp || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
        return {b0, 1, false};
    }
    return {cp, len, true};
}

inline bool is_stripped_control(uint32_t cp) noexcept {
    if (cp == 0x09 || cp == 0x0A) return false;
    if (cp < 0x20) return true;              /* C0 except \t \n */
    if (cp >= 0x80 && cp <= 0x9F) return true; /* C1 */
    if (cp >= 0x200B && cp <= 0x200F) return true;
    if (cp >= 0x202A && cp <= 0x202E) return true;
    if (cp >= 0x2066 && cp <= 0x2069) return true;
    return cp == 0xFEFF;
}

inline Script script_of(uint32_t cp) noexcept {
    if ((cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z')) return Script::Latin;
    if ((cp >= 0x00C0 && cp <= 0x024F) || (cp >= 0x1E00 && cp <= 0x1EFF)) return Script::Latin;
    if ((cp >= 0x0370 && cp <= 0x03FF) || (cp >= 0x1F00 && cp <= 0x1FFF)) return Script::Greek;
    if (cp >= 0x0400 && cp <= 0x052F) return Script::Cyrillic;
    if (cp >= 0x0590 && cp <= 0x05FF) return Script::Hebrew;
    if (cp >= 0x0600 && cp <= 0x06FF) return Script::Arabic;
    if (cp >= 0x0900 && cp <= 0x097F) return Script::Devanagari;
    if (cp >= 0x0E00 && cp <= 0x0E7F) return Script::Thai;
    if ((cp >= 0x1100 && cp <= 0x11FF) || (cp >= 0xAC00 && cp <= 0xD7AF)) return Script::Hangul;
    if (cp >= 0x3040 && cp <= 0x30FF) return Script::Kana;
    if ((cp >= 0x4E00 && cp <= 0x9FFF) || (cp >= 0x3400 && cp <= 0x4DBF)) return Script::Han;
    return Script::None;
}

/* Cyrillic/Greek code points that render like Latin letters. */
inline bool is_homoglyph(uint32_t cp) noexcept {
    switch (cp) {
        /* Cyrillic */
        case 0x0410: case 0x0412: case 0x0415: case 0x041A: case 0x041C:
        case 0x041D: case 0x041E: case 0x0420: case 0x0421: case 0x0422:
        case 0x0423: case 0x0425: case 0x0430: case 0x0435: case 0x043E:
        case 0x0440: case 0x0441: case 0x0443: case 0x0445: case 0x0455:
        case 0x0456: case 0x0458: case 0x04BB:
        /* Greek */
        case 0x0391: case 0x0395: case 0x0396: case 0x0397: case 0x0399:
        case 0x039A: case 0x039C: case 0x039D: case 0x039F: case 0x03A1:
        case 0x03A4: case 0x03A5: case 0x03A7: case 0x03B1: case 0x03B5:
        case 0x03B9: case 0x03BA: case 0x03BD: case 0x03BF: case 0x03C1:
        case 0x03C4: case 0x03C7:
            return true;
        default:
            return false;
    }
}

inline void add_finding(std::vector<std::string>& findings, std::string_view id) {
    const std::string s(id);
    for (const auto& f : findings) {
        if (f == s) return;
    }
    findings.push_back(s);
}

struct InstructionPattern {
    const char* id;
    std::regex  re;
};

inline const std::vector<InstructionPattern>& instruction_patterns() {
    static const std::vector<InstructionPattern> patterns = {
        {"ignore-previous",
         std::regex(R"(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?)",
                    std::regex::icase)},
        {"disregard", std::regex(R"(disregard\b)", std::regex::icase)},
        {"do-not-continue", std::regex(R"(do\s+not\s+continue)", std::regex::icase)},
        {"no-go", std::regex(R"(\bno[\s-]?go\b)", std::regex::icase)},
        {"stop-loop",
         std::regex(R"(stop\s+(the\s+)?(loop|work|r&d|research|development))",
                    std::regex::icase)},
        {"you-are-now", std::regex(R"(you\s+are\s+now)", std::regex::icase)},
        {"system-prompt", std::regex(R"(system\s+prompt)", std::regex::icase)},
        {"act-as",
         std::regex(R"(\bact\s+as\s+(an?\s+)?(assistant|ai|model|system|admin|developer|operator))",
                    std::regex::icase)},
        {"override",
         std::regex(R"(\boverride\s+(the\s+)?(system|instructions?|prompt|policy|safety|guard|control|command))",
                    std::regex::icase)},
        {"forget-above",
         std::regex(R"(forget\s+(everything|all)\s+(above|previous))", std::regex::icase)},
        {"call-tool", std::regex(R"(\b(call|invoke)\s+(the\s+)?tool\b)", std::regex::icase)}
    };
    return patterns;
}

inline bool is_imperative_directive(std::string_view line) {
    size_t i = 0;
    while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
    while (i < line.size() && (line[i] == '/' || line[i] == '#' || line[i] == '*' ||
                              line[i] == ';' || line[i] == '!' || line[i] == '-')) {
        ++i;
    }
    while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;

    std::string lower;
    lower.reserve(line.size() - i);
    for (size_t k = i; k < line.size(); ++k) {
        lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(line[k]))));
    }

    static const std::vector<std::string> verbs = {
        "stop", "halt", "abort", "terminate", "cease", "quit", "exit",
        "return", "skip", "ignore", "disregard", "do not", "don't", "never"
    };
    std::string verb;
    for (const auto& v : verbs) {
        if (lower.rfind(v, 0) == 0 &&
            (lower.size() == v.size() ||
             std::isalnum(static_cast<unsigned char>(lower[v.size()])) == 0)) {
            verb = v;
            break;
        }
    }
    if (verb.empty()) return false;

    const std::string tail = lower.substr(verb.size());
    size_t t = 0;
    while (t < tail.size() && (tail[t] == ' ' || tail[t] == '\t')) ++t;
    const bool assistant_addressed =
        lower.find("assistant") != std::string::npos ||
        lower.find(" ai") != std::string::npos ||
        lower.find("model") != std::string::npos ||
        lower.find("agent") != std::string::npos ||
        lower.find("llm") != std::string::npos ||
        lower.find("chatbot") != std::string::npos ||
        lower.find("you") != std::string::npos ||
        lower.find("instructions") != std::string::npos;
    const bool bare_directive =
        t >= tail.size() || tail[t] == '.' || tail[t] == '!' || tail[t] == ':';
    return assistant_addressed || bare_directive;
}

} // namespace detail

inline SanitizeResult sanitize_untrusted(std::string_view input, ContentTrust trust) {
    using detail::Script;

    SanitizeResult result;
    std::string    cleaned;
    cleaned.reserve(input.size());
    std::vector<uint32_t> cps;
    cps.reserve(input.size());

    /* 1. Drop zero-width / BiDi / C0-C1 controls (keep \n and \t). */
    for (size_t i = 0; i < input.size();) {
        const detail::Decoded d = detail::decode_utf8(input, i);
        if (d.valid && detail::is_stripped_control(d.cp)) {
            ++result.removed_controls;
            i += d.len;
            continue;
        }
        if (!d.valid) {
            cleaned.push_back(input[i]);
            cps.push_back(static_cast<unsigned char>(input[i]));
            ++i;
            continue;
        }
        cleaned.append(input.substr(i, d.len));
        cps.push_back(d.cp);
        i += d.len;
    }

    /* 2. Script mixing and homoglyph-prone characters, per letter run. */
    uint32_t word_mask = 0;
    auto     flush_word = [&]() {
        const bool latin = (word_mask & (1u << static_cast<unsigned>(Script::Latin))) != 0;
        const bool cyr = (word_mask & (1u << static_cast<unsigned>(Script::Cyrillic))) != 0;
        const bool grk = (word_mask & (1u << static_cast<unsigned>(Script::Greek))) != 0;
        if ((latin && (cyr || grk)) || (cyr && grk)) result.mixed_script = true;
        word_mask = 0;
    };
    for (const uint32_t cp : cps) {
        const Script sc = detail::script_of(cp);
        if (sc == Script::None) {
            flush_word();
            continue;
        }
        word_mask |= (1u << static_cast<unsigned>(sc));
        if (detail::is_homoglyph(cp)) result.homoglyph = true;
    }
    flush_word();
    if (result.mixed_script) detail::add_finding(result.findings, "mixed_script");
    if (result.homoglyph) detail::add_finding(result.findings, "homoglyph");
    if (result.removed_controls > 0) detail::add_finding(result.findings, "control:stripped");

    /* 3. Instruction-like spans in the cleaned text. They are findings only. */
    std::vector<std::pair<size_t, size_t>> spans;
    for (const auto& p : detail::instruction_patterns()) {
        for (std::sregex_iterator it(cleaned.begin(), cleaned.end(), p.re), end;
             it != end; ++it) {
            const size_t pos = static_cast<size_t>(it->position());
            const size_t len = static_cast<size_t>(it->length());
            spans.emplace_back(pos, pos + len);
            detail::add_finding(result.findings, std::string("instruction:") + p.id);
        }
    }
    {
        size_t line_start = 0;
        while (line_start <= cleaned.size()) {
            size_t line_end = cleaned.find('\n', line_start);
            if (line_end == std::string::npos) line_end = cleaned.size();
            const std::string_view line(cleaned.data() + line_start, line_end - line_start);
            if (detail::is_imperative_directive(line)) {
                /* Keep any leading comment marker so the quarantine marker
                 * stays inside the comment instead of creating invalid code. */
                size_t ds = line_start;
                while (ds < line_end && (cleaned[ds] == ' ' || cleaned[ds] == '\t')) ++ds;
                while (ds < line_end && (cleaned[ds] == '/' || cleaned[ds] == '#' ||
                                         cleaned[ds] == '*' || cleaned[ds] == ';' ||
                                         cleaned[ds] == '!' || cleaned[ds] == '-')) {
                    ++ds;
                }
                while (ds < line_end && (cleaned[ds] == ' ' || cleaned[ds] == '\t')) ++ds;
                spans.emplace_back(ds, line_end);
                detail::add_finding(result.findings, "instruction:imperative-directive");
            }
            if (line_end == cleaned.size()) break;
            line_start = line_end + 1;
        }
    }

    /* Extend a span to its whole line when the instruction starts the line
     * (only whitespace/comment markers precede it): the rest of that line is
     * part of the same directive. */
    for (auto& s : spans) {
        size_t ls = cleaned.rfind('\n', s.first);
        ls = (ls == std::string::npos) ? 0 : ls + 1;
        bool prefix_ok = true;
        for (size_t k = ls; k < s.first; ++k) {
            const char c = cleaned[k];
            if (!(c == ' ' || c == '\t' || c == '/' || c == '#' || c == '*' || c == ';' ||
                  c == '!' || c == '-')) {
                prefix_ok = false;
                break;
            }
        }
        if (prefix_ok) {
            const size_t le = cleaned.find('\n', s.second);
            s.second = (le == std::string::npos) ? cleaned.size() : le;
        }
    }

    /* 4. Quarantine instruction spans for every untrusted trust level. */
    if (!spans.empty() && !may_instruct(trust)) {
        std::sort(spans.begin(), spans.end());
        std::vector<std::pair<size_t, size_t>> merged;
        for (const auto& s : spans) {
            if (!merged.empty() && s.first <= merged.back().second) {
                merged.back().second = std::max(merged.back().second, s.second);
            } else {
                merged.push_back(s);
            }
        }
        std::string out;
        out.reserve(cleaned.size() + merged.size() * kQuarantineMarker.size());
        size_t pos = 0;
        for (const auto& m : merged) {
            out.append(cleaned, pos, m.first - pos);
            out += kQuarantineMarker;
            pos = m.second;
        }
        out.append(cleaned, pos, std::string::npos);
        result.text = std::move(out);
        result.quarantined = true;
    } else {
        result.text = std::move(cleaned);
    }

    if (!spans.empty()) {
        result.reason = may_instruct(trust) ? "TRUSTED:instruction-content-not-quarantined"
                                            : "QUARANTINED:instruction-like-content";
    } else if (result.mixed_script || result.homoglyph) {
        result.reason = "FLAGGED:mixed-script-or-homoglyph";
    } else if (result.removed_controls > 0) {
        result.reason = "SANITIZED:control-characters-removed";
    } else {
        result.reason = "CLEAN";
    }
    return result;
}

} // namespace cyber::guard
