/*
 * secret_scan.cpp - Plan 30 F10 / §1.10 #29.
 *
 * Single forward pass shape detector + redactor.  See secret_scan.hpp for the
 * documented shape catalogue, token alphabet, minimum tails, line-break rule
 * and complexity argument.
 *
 * The scanner is a small hand-written DFA-ish loop: at each byte it tries the
 * multi-line PEM header, the case-insensitive Bearer / sudo phrases and the
 * fixed key prefixes; on a hit it jumps `i` past the consumed span.  On a miss
 * it copies one byte and advances by one.  Because `i` is monotonic and a hit
 * always moves it forward past bytes it just examined, total work is O(N).
 *
 * Production caller: cyber::fortress::screen_external_text (src/fortress/
 * airlock.cpp) screens every external string with this module before framing.
 * A hit is redacted to its fixed marker in the payload and quarantines an
 * untrusted origin.  Detection keeps offsets only and allocates nothing on the
 * clean path (the span vector stays empty); redaction allocates exactly one
 * O(N) output string and is the only added allocation on a hit.
 */

#include "cyber/secret_scan.hpp"

#include "cyber/secret_families.hpp"

#include <array>
#include <cstddef>
#include <string>
#include <string_view>

namespace cyber::fortress {
namespace {

/* ASCII-only helpers: bytes >= 0x80 are never folded and never token bytes,
 * which is what keeps surrounding UTF-8 byte-exact. */
constexpr bool is_token_byte(unsigned char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           c == '_' || c == '-' || c == '.' || c == '+' || c == '/' || c == '=' || c == '~';
}

constexpr bool is_word_byte(unsigned char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

/* A known prefix only starts a shape at an identifier boundary: "risk-based"
 * and "task-sk-rotation" contain "sk-" but are prose, not keys.  '=' / ':' /
 * '"' / whitespace still allow "key=sk-..." and friends. */
constexpr bool continues_identifier(unsigned char c) noexcept {
    return is_word_byte(c) || c == '-';
}

constexpr char lower_ascii(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

/* ASCII case-insensitive literal match at a fixed offset. */
bool icase_at(std::string_view s, std::size_t i, std::string_view lit) noexcept {
    if (i > s.size() || s.size() - i < lit.size()) return false;
    for (std::size_t k = 0; k < lit.size(); ++k) {
        if (lower_ascii(s[i + k]) != lower_ascii(lit[k])) return false;
    }
    return true;
}

/* Provider family -> this detector's coarse redaction class.  The family and
 * prefix identity come from the shared table in secret_families.hpp; only the
 * marker vocabulary is local. */
constexpr SecretKind kind_for(cyber::secret_families::Family family) noexcept {
    using Family = cyber::secret_families::Family;
    switch (family) {
    case Family::Aws: return SecretKind::AwsKey;
    case Family::Github: return SecretKind::GithubToken;
    case Family::Slack: return SecretKind::SlackToken;
    case Family::Gitlab: return SecretKind::GitlabToken;
    case Family::Google: return SecretKind::GoogleKey;
    case Family::Subq: return SecretKind::SubqKey;
    case Family::OpenAi:
    case Family::Anthropic:
    case Family::Stripe: return SecretKind::ApiKey;
    }
    return SecretKind::ApiKey;
}

/* The shape detector is deliberately permissive, so it keeps the tail floors
 * it shipped with for already-recognised prefixes instead of raising them to
 * the audit floor.  New families use the shared audit floor.  This is a
 * compatibility override keyed by an existing shared prefix - it never adds a
 * prefix of its own. */
struct LegacyFloor {
    std::string_view prefix;
    std::size_t floor;
};

constexpr std::array<LegacyFloor, 12> kLegacyShapeFloors{{
    {"sk-", 8},
    {"subq_", 6},
    {"ghp_", 8},
    {"gho_", 8},
    {"github_pat_", 8},
    {"AIza", 8},
    {"AKIA", 12},
    {"xoxb-", 8},
    {"xoxa-", 8},
    {"xoxp-", 8},
    {"xoxr-", 8},
    {"xoxs-", 8},
}};

constexpr std::size_t shape_floor(const cyber::secret_families::PrefixRule& rule) noexcept {
    for (const LegacyFloor& legacy : kLegacyShapeFloors) {
        if (legacy.prefix == rule.prefix) return legacy.floor;
    }
    return rule.min_body_audit;
}

constexpr std::size_t kMinBearerTail = 8;
constexpr std::size_t kMinInlineTail = 3;

constexpr bool pem_header_at(std::string_view s, std::size_t i) noexcept {
    if (i > s.size() || s.size() - i < 11) return false;
    if (s.substr(i, 11) != "-----BEGIN ") return false;
    /* "PRIVATE KEY" must appear in the marker line, near the header. */
    const std::size_t window = (s.size() - i < 40) ? s.size() - i : 40;
    return s.substr(i, window).find("PRIVATE KEY") != std::string_view::npos;
}

template <bool kRecord>
SecretScanReport scan_impl(std::string_view in, std::string* out) {
    SecretScanReport rep;
    const std::size_t n = in.size();
    if (out != nullptr) out->reserve(n);
    std::size_t i = 0;

    auto token_end = [&](std::size_t from) noexcept {
        std::size_t j = from;
        while (j < n && is_token_byte(static_cast<unsigned char>(in[j]))) ++j;
        return j;
    };
    auto record = [&](SecretKind kind, std::size_t start, std::size_t end) {
        ++rep.hits;
        if constexpr (kRecord) rep.spans.push_back(SecretSpan{start, end - start, kind});
    };

    while (i < n) {
        /* 1. PEM private-key block: header line through the END line.  The
         *    block is consumed whole, so its bytes are scanned at most once. */
        if (in[i] == '-' && pem_header_at(in, i)) {
            const std::size_t end_marker = in.find("-----END ", i);
            std::size_t stop = n;
            if (end_marker != std::string_view::npos) {
                const std::size_t eol = in.find('\n', end_marker);
                stop = (eol == std::string_view::npos) ? n : eol + 1;
            }
            if (out != nullptr) out->append(redaction_marker(SecretKind::PemPrivateKey));
            record(SecretKind::PemPrivateKey, i, stop);
            i = stop;
            continue;
        }

        /* 2. Bearer <token>.  Keep the scheme label, redact the token. */
        if ((in[i] == 'b' || in[i] == 'B') && icase_at(in, i, "bearer") &&
            (i == 0 || !is_word_byte(static_cast<unsigned char>(in[i - 1])))) {
            std::size_t j = i + 6;
            const std::size_t ws = j;
            while (j < n && (in[j] == ' ' || in[j] == '\t')) ++j;
            const std::size_t b = j;
            j = token_end(j);
            if (j > ws && j - b >= kMinBearerTail) {
                if (out != nullptr) {
                    out->append(in.substr(i, b - i)); /* "Bearer " + spacing */
                    out->append(redaction_marker(SecretKind::BearerToken));
                }
                record(SecretKind::BearerToken, b, j);
                i = j;
                continue;
            }
        }

        /* 3. Inline conversational credentials.  Keep the phrase, redact the
         *    token.  Boundary check rejects "pseudo is ...". */
        if ((in[i] == 's' || in[i] == 'S') &&
            (i == 0 || !is_word_byte(static_cast<unsigned char>(in[i - 1])))) {
            std::size_t pfx = 0;
            if (icase_at(in, i, "sudo password is ")) {
                pfx = 17;
            } else if (icase_at(in, i, "sudo is ")) {
                pfx = 8;
            } else if (icase_at(in, i, "sudo:")) {
                pfx = 5;
            }
            if (pfx != 0) {
                std::size_t j = i + pfx;
                while (j < n && (in[j] == ' ' || in[j] == '\t' || in[j] == ':' || in[j] == '=')) {
                    ++j;
                }
                const std::size_t b = j;
                j = token_end(j);
                if (j - b >= kMinInlineTail) {
                    if (out != nullptr) {
                        out->append(in.substr(i, b - i));
                        out->append(redaction_marker(SecretKind::InlineCredential));
                    }
                    record(SecretKind::InlineCredential, b, j);
                    i = j;
                    continue;
                }
            }
        }

        /* 4. Provider prefixes from the shared family table.  The longest
         *    matching prefix that clears its floor wins, so overlapping forms
         *    (sk-proj- before sk-, sk_live_ before sk-) keep their specific
         *    identity.  A failed minimum-tail check falls through to copying
         *    one byte; the token run is not rescanned. */
        if (i == 0 || !continues_identifier(static_cast<unsigned char>(in[i - 1]))) {
            const cyber::secret_families::PrefixRule* best = nullptr;
            std::size_t best_len = 0;
            for (const cyber::secret_families::PrefixRule& rule :
                 cyber::secret_families::kPrefixRules) {
                if (rule.prefix.size() <= best_len) continue;
                if (in[i] != rule.prefix[0]) continue;
                if (in.compare(i, rule.prefix.size(), rule.prefix) != 0) continue;
                const std::size_t j = token_end(i + rule.prefix.size());
                if (j - (i + rule.prefix.size()) < shape_floor(rule)) continue;
                best = &rule;
                best_len = rule.prefix.size();
            }
            if (best != nullptr) {
                const std::size_t j = token_end(i + best->prefix.size());
                const SecretKind kind = kind_for(best->family);
                if (out != nullptr) out->append(redaction_marker(kind));
                record(kind, i, j);
                i = j;
                continue;
            }
        }

        if (out != nullptr) out->push_back(in[i]);
        ++i;
    }
    return rep;
}

} // namespace

std::string_view redaction_marker(SecretKind kind) noexcept {
    switch (kind) {
    case SecretKind::ApiKey: return "[REDACTED:api_key]";
    case SecretKind::SubqKey: return "[REDACTED:subq]";
    case SecretKind::BearerToken: return "[REDACTED:bearer]";
    case SecretKind::GithubToken: return "[REDACTED:github_token]";
    case SecretKind::GoogleKey: return "[REDACTED:google_key]";
    case SecretKind::AwsKey: return "[REDACTED:aws_key]";
    case SecretKind::SlackToken: return "[REDACTED:slack_token]";
    case SecretKind::GitlabToken: return "[REDACTED:gitlab_token]";
    case SecretKind::PemPrivateKey: return "[REDACTED:private_key]";
    case SecretKind::InlineCredential: return "[REDACTED:credential]";
    }
    return "[REDACTED]";
}

bool SecretScanReport::has(SecretKind kind) const noexcept {
    for (const SecretSpan& s : spans) {
        if (s.kind == kind) return true;
    }
    return false;
}

SecretScanReport scan_secrets(std::string_view text) { return scan_impl<true>(text, nullptr); }

std::string redact_secrets(std::string_view text) {
    std::string out;
    (void)scan_impl<false>(text, &out);
    return out;
}

bool contains_secret(std::string_view text) { return scan_impl<false>(text, nullptr).hits != 0; }

} // namespace cyber::fortress
