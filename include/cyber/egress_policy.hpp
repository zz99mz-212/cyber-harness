#pragma once

#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

/*
 * Provider egress / data-class / escalation policy (Plan 36).
 *
 * Two deterministic, provider-agnostic policies live here:
 *
 *   1. Egress policy (REQ-36-13 / REQ-36-20, CW_36_09):
 *      classifies the OUTBOUND payload, merges that with the signed structural
 *      data class, and decides whether a provider may receive it. A restricted
 *      class never reaches a non-ZDR cloud surface (or a batch surface, which is
 *      never ZDR-eligible), and an unknown ZDR eligibility is a block, not a
 *      guess. Detected credentials are redacted before egress when allowed.
 *
 *   2. Escalation control (REQ-36-16, arXiv:2610.07354):
 *      explicit allow/deny/escalate with rights default-deny, provider
 *      selection restrictions, a privacy re-check, an audit receipt, and a
 *      paired ROC / matched-control evaluation that refuses to credit an
 *      escalation signal that does not beat the difficulty-only baseline.
 *
 * Honesty rules: every decision carries a typed status ("MODEL:...",
 * "NODATA:<reason>", "RED:<reason>" or "BLOCK:<gate>"), never a bare boolean.
 * Payload content is never copied into a receipt: only its SHA-256 and the
 * detected marker KINDS are recorded. Nothing here performs I/O.
 *
 * Requirement binding for this module:
 *   REQ-36-02  typed reason on 100% of decisions (never a silent yes/no)
 *   REQ-36-09  zero secrets in receipts/logs (SHA + marker kinds, redaction)
 *   REQ-36-12  cut-wire reproduces the legacy route (redact=false, defaults)
 *   REQ-36-13  privacy/ZDR gate blocks non-ZDR batch/cloud for restricted data
 *   REQ-36-16  escalation signals evaluated against a difficulty-only control
 *   REQ-36-20  hard ZDR/privacy block gate is fail-closed pre-egress
 *   REQ-36-21  escalation reads signed metadata + matrix rows only
 */

namespace cyber::policy {

/* ===================== Data classes ==================================== */

/* Ordered by fail-closed severity: a merge takes the stricter class. Unknown
 * is the strictest because an unparsable class must never be treated as
 * public. */
enum class DataClass : uint8_t {
    Public       = 0,
    Internal     = 1,
    Pii          = 2,
    Confidential = 3,
    Restricted   = 4,
    Secret       = 5,
    Quarantine   = 6,
    Unknown      = 7,
};

inline const char* data_class_name(DataClass cls) noexcept {
    switch (cls) {
        case DataClass::Public: return "public";
        case DataClass::Internal: return "internal";
        case DataClass::Pii: return "pii";
        case DataClass::Confidential: return "confidential";
        case DataClass::Restricted: return "restricted";
        case DataClass::Secret: return "secret";
        case DataClass::Quarantine: return "quarantine";
        case DataClass::Unknown: return "unknown";
    }
    return "unknown";
}

inline DataClass parse_data_class(std::string_view text) noexcept {
    std::string lowered;
    lowered.reserve(text.size());
    for (const char c : text) {
        lowered.push_back((c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c);
    }
    if (lowered == "public") return DataClass::Public;
    if (lowered == "internal") return DataClass::Internal;
    if (lowered == "pii") return DataClass::Pii;
    if (lowered == "confidential") return DataClass::Confidential;
    if (lowered == "restricted") return DataClass::Restricted;
    if (lowered == "secret") return DataClass::Secret;
    if (lowered == "quarantine" || lowered == "quarantined" ||
        lowered.find("quarantine") != std::string::npos) {
        return DataClass::Quarantine;
    }
    return DataClass::Unknown;
}

inline uint8_t data_class_rank(DataClass cls) noexcept {
    return static_cast<uint8_t>(cls);
}

inline DataClass strictest(DataClass a, DataClass b) noexcept {
    return data_class_rank(a) >= data_class_rank(b) ? a : b;
}

/* Public and Internal may leave a machine under ordinary retention.
 * Everything else (including Unknown) is restricted. */
inline bool data_class_restricted(DataClass cls) noexcept {
    return cls != DataClass::Public && cls != DataClass::Internal;
}

namespace detail {

inline char ascii_lower_char(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

inline std::string ascii_lower(std::string_view text) {
    std::string out(text);
    for (char& c : out) c = ascii_lower_char(c);
    return out;
}

inline bool is_token_char(char c) noexcept {
    const unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) != 0 || c == '_' || c == '-' || c == '.';
}

inline std::size_t find_ci(std::string_view haystack, std::string_view needle,
                           std::size_t from = 0) noexcept {
    if (needle.empty() || haystack.size() < needle.size()) {
        return std::string_view::npos;
    }
    for (std::size_t i = from; i + needle.size() <= haystack.size(); ++i) {
        bool match = true;
        for (std::size_t j = 0; j < needle.size(); ++j) {
            if (ascii_lower_char(haystack[i + j]) != ascii_lower_char(needle[j])) {
                match = false;
                break;
            }
        }
        if (match) return i;
    }
    return std::string_view::npos;
}

inline std::string json_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (const char raw : text) {
        const unsigned char c = static_cast<unsigned char>(raw);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(raw);
                }
                break;
        }
    }
    return out;
}

} // namespace detail

/* ===================== Payload classification ========================= */

/* Detected marker KINDS only (e.g. "openai-key"), never the matched bytes. */
struct PayloadClassification {
    DataClass                data_class = DataClass::Public;
    std::vector<std::string> markers;
};

inline PayloadClassification classify_payload(std::string_view payload) {
    PayloadClassification out;
    const auto note = [&out](DataClass cls, const char* marker) {
        out.data_class = strictest(out.data_class, cls);
        for (const std::string& existing : out.markers) {
            if (existing == marker) return;
        }
        out.markers.emplace_back(marker);
    };

    bool        in_private_key = false;
    std::size_t line_start     = 0;
    while (line_start <= payload.size()) {
        std::size_t line_end = payload.find('\n', line_start);
        const bool  has_nl   = line_end != std::string_view::npos;
        if (!has_nl) line_end = payload.size();
        const std::string_view line = payload.substr(line_start, line_end - line_start);

        if (in_private_key) {
            if (line.find("PRIVATE KEY-----") != std::string_view::npos &&
                line.find("END") != std::string_view::npos) {
                in_private_key = false;
            }
        } else if (line.find("PRIVATE KEY-----") != std::string_view::npos &&
                   line.find("BEGIN") != std::string_view::npos) {
            note(DataClass::Secret, "private-key");
            in_private_key = true;
            if (line.find("END") != std::string_view::npos) in_private_key = false;
        } else {
            const auto scan_prefixed = [&](std::string_view prefix, std::size_t min_len,
                                           const char* marker, bool case_insensitive) {
                std::size_t pos = 0;
                while (pos < line.size()) {
                    const std::size_t hit =
                        case_insensitive
                            ? detail::find_ci(line, prefix, pos)
                            : line.find(prefix, pos);
                    if (hit == std::string_view::npos) return;
                    std::size_t value = hit + prefix.size();
                    const std::size_t begin = value;
                    while (value < line.size() && detail::is_token_char(line[value])) {
                        ++value;
                    }
                    if (value - begin >= min_len) {
                        note(DataClass::Secret, marker);
                        return;
                    }
                    pos = hit + prefix.size();
                }
            };
            scan_prefixed("sk-", 16, "openai-key", true);
            scan_prefixed("AKIA", 12, "aws-access-key", false);
            scan_prefixed("ghp_", 20, "github-token", false);
            scan_prefixed("xoxb-", 10, "slack-token", false);
            scan_prefixed("Bearer ", 12, "bearer-token", false);

            static constexpr const char* kAssignments[] = {
                "api_key=", "apikey=", "client_secret=", "access_token=",
                "secret=", "password=", "passwd=", "token=",
            };
            for (const char* marker : kAssignments) {
                std::size_t pos = 0;
                while ((pos = detail::find_ci(line, marker, pos)) !=
                       std::string_view::npos) {
                    std::size_t value = pos + std::string_view(marker).size();
                    while (value < line.size() &&
                           (line[value] == ' ' || line[value] == '\t' ||
                            line[value] == '"' || line[value] == '\'')) {
                        ++value;
                    }
                    const std::size_t begin = value;
                    while (value < line.size() &&
                           !std::isspace(static_cast<unsigned char>(line[value])) &&
                           line[value] != '"' && line[value] != '\'' &&
                           line[value] != ',' && line[value] != ';') {
                        ++value;
                    }
                    if (value - begin >= 6) {
                        note(DataClass::Secret, "credential-assignment");
                        break;
                    }
                    pos += std::string_view(marker).size();
                }
            }

            for (std::size_t at = line.find('@'); at != std::string_view::npos;
                 at = line.find('@', at + 1)) {
                std::size_t begin = at;
                while (begin > 0 &&
                       (std::isalnum(static_cast<unsigned char>(line[begin - 1])) != 0 ||
                        line[begin - 1] == '.' || line[begin - 1] == '_' ||
                        line[begin - 1] == '+' || line[begin - 1] == '-')) {
                    --begin;
                }
                std::size_t end = at + 1;
                while (end < line.size() &&
                       (std::isalnum(static_cast<unsigned char>(line[end])) != 0 ||
                        line[end] == '.' || line[end] == '-')) {
                    ++end;
                }
                const std::string_view domain = line.substr(at + 1, end - at - 1);
                const std::size_t      dot    = domain.rfind('.');
                if (begin < at && dot != std::string_view::npos &&
                    dot + 2 < domain.size()) {
                    note(DataClass::Pii, "email-address");
                    break;
                }
            }
        }

        if (!has_nl) break;
        line_start = line_end + 1;
    }
    return out;
}

/* Replaces detected credentials / private-key blocks / e-mail addresses with
 * typed placeholders. The input is never echoed through a marker. */
inline std::string redact_sensitive_payload(std::string_view payload,
                                           uint64_t*         redactions = nullptr) {
    if (redactions != nullptr) *redactions = 0;
    uint64_t count = 0;

    /* Private-key blocks span lines: they are dropped as a whole. */
    std::string without_keys;
    without_keys.reserve(payload.size());
    bool        in_block = false;
    std::size_t start    = 0;
    while (start <= payload.size()) {
        std::size_t end    = payload.find('\n', start);
        const bool  has_nl = end != std::string_view::npos;
        if (!has_nl) end = payload.size();
        const std::string_view line = payload.substr(start, end - start);
        if (in_block) {
            if (line.find("PRIVATE KEY-----") != std::string_view::npos &&
                line.find("END") != std::string_view::npos) {
                in_block = false;
                ++count;
            }
        } else if (line.find("PRIVATE KEY-----") != std::string_view::npos &&
                   line.find("BEGIN") != std::string_view::npos) {
            in_block = true;
            without_keys += "[REDACTED:private-key]";
            if (has_nl) without_keys += '\n';
            if (line.find("END") != std::string_view::npos) {
                in_block = false;
                ++count;
            }
        } else {
            without_keys.append(line.data(), line.size());
            if (has_nl) without_keys += '\n';
        }
        if (!has_nl) break;
        start = end + 1;
    }

    std::string text = std::move(without_keys);

    const auto redact_prefixed = [&count, &text](std::string_view prefix,
                                                std::string_view placeholder,
                                                std::size_t min_len,
                                                bool        case_insensitive) {
        std::size_t pos = 0;
        while (pos < text.size()) {
            const std::size_t hit =
                case_insensitive ? detail::find_ci(text, prefix, pos)
                                 : text.find(prefix, pos);
            if (hit == std::string_view::npos) return;
            std::size_t value = hit + prefix.size();
            const std::size_t begin = value;
            while (value < text.size() && detail::is_token_char(text[value])) ++value;
            if (value - begin < min_len) {
                pos = hit + prefix.size();
                continue;
            }
            text.replace(begin, value - begin, placeholder);
            ++count;
            pos = begin + placeholder.size();
        }
    };
    redact_prefixed("sk-", "[REDACTED:openai-key]", 16, true);
    redact_prefixed("AKIA", "[REDACTED:aws-key]", 12, false);
    redact_prefixed("ghp_", "[REDACTED:github-token]", 20, false);
    redact_prefixed("xoxb-", "[REDACTED:slack-token]", 10, false);
    redact_prefixed("Bearer ", "[REDACTED:bearer-token]", 12, false);

    static constexpr const char* kAssignments[] = {
        "api_key=", "apikey=", "client_secret=", "access_token=",
        "secret=", "password=", "passwd=", "token=",
    };
    for (const char* marker : kAssignments) {
        const std::string_view needle(marker);
        std::size_t            pos = 0;
        while ((pos = detail::find_ci(text, needle, pos)) != std::string_view::npos) {
            std::size_t value = pos + needle.size();
            while (value < text.size() &&
                   (text[value] == ' ' || text[value] == '\t' ||
                    text[value] == '"' || text[value] == '\'')) {
                ++value;
            }
            const std::size_t begin = value;
            while (value < text.size() &&
                   !std::isspace(static_cast<unsigned char>(text[value])) &&
                   text[value] != '"' && text[value] != '\'' &&
                   text[value] != ',' && text[value] != ';') {
                ++value;
            }
            if (value - begin >= 6) {
                /* Replace the marker too: leaving "password=" in front of the
                 * placeholder would be re-classified as a credential on the
                 * next pass, so redaction could never lower the gating class. */
                static constexpr std::string_view kPlaceholder = "[REDACTED:credential]";
                text.replace(pos, value - pos, kPlaceholder);
                ++count;
                pos += kPlaceholder.size();
            } else {
                pos += needle.size();
            }
        }
    }

    for (std::size_t at = text.find('@'); at != std::string::npos;
         at = text.find('@', at + 1)) {
        std::size_t begin = at;
        while (begin > 0 &&
               (std::isalnum(static_cast<unsigned char>(text[begin - 1])) != 0 ||
                text[begin - 1] == '.' || text[begin - 1] == '_' ||
                text[begin - 1] == '+' || text[begin - 1] == '-')) {
            --begin;
        }
        std::size_t end = at + 1;
        while (end < text.size() &&
               (std::isalnum(static_cast<unsigned char>(text[end])) != 0 ||
                text[end] == '.' || text[end] == '-')) {
            ++end;
        }
        const std::string_view domain(text.data() + at + 1, end - at - 1);
        const std::size_t      dot = domain.rfind('.');
        if (begin < at && dot != std::string_view::npos && dot + 2 < domain.size()) {
            static constexpr std::string_view kPlaceholder = "[REDACTED:email]";
            text.replace(begin, end - begin, kPlaceholder);
            ++count;
            at = begin + kPlaceholder.size();
        }
    }

    if (redactions != nullptr) *redactions = count;
    return text;
}

/* ===================== Egress policy ================================== */

enum class RetentionMode : uint8_t { Unknown, Standard, ZeroRetention, NoStore };

inline const char* retention_mode_name(RetentionMode mode) noexcept {
    switch (mode) {
        case RetentionMode::Unknown: return "unknown";
        case RetentionMode::Standard: return "standard";
        case RetentionMode::ZeroRetention: return "zero-retention";
        case RetentionMode::NoStore: return "no-store";
    }
    return "unknown";
}

/* The retention STRENGTH a data class requires from an endpoint, ordered from
 * weakest to strongest. This is the data-class distinction: ZDR is enough for
 * ordinary private data, but a credential class needs no-store, and a
 * rights-quarantined class never leaves at all. A provider that can only prove
 * ZDR is therefore NOT interchangeable with one that proves no-store. */
enum class RetentionFloor : uint8_t {
    Standard = 0,
    ZeroRetention = 1,
    NoStore = 2,
    Never = 3,
};

inline const char* retention_floor_name(RetentionFloor floor) noexcept {
    switch (floor) {
        case RetentionFloor::Standard: return "standard";
        case RetentionFloor::ZeroRetention: return "zero-retention";
        case RetentionFloor::NoStore: return "no-store";
        case RetentionFloor::Never: return "never";
    }
    return "never";
}

inline RetentionFloor retention_floor_for(DataClass cls) noexcept {
    switch (cls) {
        case DataClass::Public:
        case DataClass::Internal: return RetentionFloor::Standard;
        case DataClass::Pii:
        case DataClass::Confidential:
        case DataClass::Restricted:
        case DataClass::Unknown: return RetentionFloor::ZeroRetention;
        case DataClass::Secret: return RetentionFloor::NoStore;
        case DataClass::Quarantine: return RetentionFloor::Never;
    }
    return RetentionFloor::NoStore; /* unreachable: fail closed */
}

inline uint8_t retention_mode_rank(RetentionMode mode) noexcept {
    switch (mode) {
        case RetentionMode::Unknown: return 0;
        case RetentionMode::Standard: return 1;
        case RetentionMode::ZeroRetention: return 2;
        case RetentionMode::NoStore: return 3;
    }
    return 0;
}

/* The declared facts of one endpoint. zdr_eligible is tri-state: nullopt is
 * "not evidenced" and is a block for a restricted class, never a pass. */
struct ProviderEgressProfile {
    std::string         provider;
    std::string         locality = "unknown"; /* "local" | "cloud" | "unknown" */
    std::optional<bool> zdr_eligible;
    bool                batch_surface = false;
    std::optional<int>  retention_days;
};

struct RetentionFacts {
    RetentionMode mode               = RetentionMode::Unknown;
    /* A positive retention declaration contradicts a ZDR claim. The worse
     * fact wins: a conflict is never resolved optimistically. */
    bool          retention_conflict = false;
};

inline RetentionFacts retention_facts_for(const ProviderEgressProfile& profile) noexcept {
    RetentionFacts facts;
    if (profile.batch_surface) {
        facts.mode = RetentionMode::Standard; /* batches are never ZDR */
        return facts;
    }
    if (profile.retention_days.has_value()) {
        if (*profile.retention_days == 0) {
            facts.mode = RetentionMode::NoStore;
            return facts;
        }
        facts.retention_conflict =
            profile.zdr_eligible.has_value() && *profile.zdr_eligible;
        facts.mode = RetentionMode::Standard;
        return facts;
    }
    if (!profile.zdr_eligible.has_value()) return facts; /* Unknown */
    facts.mode = *profile.zdr_eligible ? RetentionMode::ZeroRetention
                                      : RetentionMode::Standard;
    return facts;
}

inline RetentionMode retention_mode_for(const ProviderEgressProfile& profile) noexcept {
    return retention_facts_for(profile).mode;
}

/* One class-admission verdict, shared by the egress gate and the router so the
 * two can never disagree about which class an endpoint may receive. */
struct ClassAdmission {
    bool           allowed            = false;
    DataClass      data_class         = DataClass::Unknown;
    RetentionMode  mode               = RetentionMode::Unknown;
    RetentionFloor required           = RetentionFloor::NoStore;
    bool           local              = false;
    bool           retention_conflict = false;
    std::string    status; /* BLOCK:<gate> when refused, empty when allowed */
    std::string    reason; /* typed MODEL/NODATA reason */
};

/* Options shared by every admission call.
 *
 * explicit_zero_retention_status: the egress gate has historically reported
 * BLOCK:privacy:zero-retention-required when the caller explicitly required
 * ZDR on a non-ZDR surface, while the router reported
 * BLOCK:privacy:non-zdr-surface for the same block. The decision is identical;
 * the typed reason differs, so each surface keeps its established string. */
struct ClassAdmissionOptions {
    bool require_zero_retention         = false;
    bool explicit_zero_retention_status = false;
};

inline ClassAdmission evaluate_class_admission(const ProviderEgressProfile& profile,
                                               DataClass data_class,
                                               ClassAdmissionOptions options = {}) {
    ClassAdmission out;
    out.data_class = data_class;
    out.local      = detail::ascii_lower(profile.locality) == "local";
    const RetentionFacts facts = retention_facts_for(profile);
    out.mode               = facts.mode;
    out.retention_conflict = facts.retention_conflict;
    out.required           = retention_floor_for(data_class);

    const std::string provider =
        profile.provider.empty() ? std::string("unnamed") : profile.provider;
    const uint8_t mode_rank = retention_mode_rank(out.mode);

    if (out.local) {
        out.allowed = true;
        out.reason  = "MODEL:egress-allowed:local";
        return out;
    }
    if (out.required == RetentionFloor::Never) {
        out.status = "BLOCK:privacy:quarantine-egress-denied";
        out.reason = "NODATA:rights-quarantine-egress:" + provider;
        return out;
    }
    if (profile.batch_surface && out.required != RetentionFloor::Standard) {
        out.status = "BLOCK:privacy:non-zdr-batch-surface";
        out.reason = "NODATA:privacy-zdr-blocked:" + provider + ":non-zdr-batch-surface";
        return out;
    }
    if (mode_rank < retention_mode_rank(RetentionMode::ZeroRetention) &&
        out.required != RetentionFloor::Standard) {
        out.status = "BLOCK:privacy:non-zdr-surface";
        out.reason = "NODATA:privacy-zdr-blocked:" + provider +
                     (out.mode == RetentionMode::Unknown ? ":non-local-zdr-unknown"
                                                         : ":non-zdr");
        return out;
    }
    if (mode_rank < retention_mode_rank(RetentionMode::NoStore) &&
        out.required == RetentionFloor::NoStore) {
        out.status = "BLOCK:privacy:retention-insufficient";
        out.reason = "NODATA:privacy-no-store-required:" + provider + ":" +
                     std::string(data_class_name(data_class));
        return out;
    }
    if (options.require_zero_retention &&
        mode_rank < retention_mode_rank(RetentionMode::ZeroRetention)) {
        if (options.explicit_zero_retention_status) {
            out.status = "BLOCK:privacy:zero-retention-required";
            out.reason = "NODATA:privacy-zdr-blocked:" + provider + ":zdr-required";
        } else {
            out.status = "BLOCK:privacy:non-zdr-surface";
            out.reason = "NODATA:privacy-zdr-blocked:" + provider +
                         (profile.batch_surface ? ":non-zdr-batch-surface"
                          : out.mode == RetentionMode::Unknown
                              ? ":non-local-zdr-unknown"
                              : ":non-zdr");
        }
        return out;
    }
    out.allowed = true;
    out.reason  = std::string("MODEL:egress-allowed:") +
                 (out.mode == RetentionMode::Unknown
                      ? std::string("unknown")
                      : std::string(retention_mode_name(out.mode)));
    return out;
}

/* Convenience overload for callers (the router) that only carry the boolean
 * hard-gate request and keep the non-ZDR framing. */
inline ClassAdmission evaluate_class_admission(const ProviderEgressProfile& profile,
                                               DataClass data_class,
                                               bool      require_zero_retention) {
    ClassAdmissionOptions options;
    options.require_zero_retention = require_zero_retention;
    return evaluate_class_admission(profile, data_class, options);
}

struct EgressRequest {
    ProviderEgressProfile provider;
    std::string           declared_data_class; /* empty = not declared */
    std::string           payload;
    bool                  require_zero_retention = false;
    bool                  redact                 = true;
};

struct EgressDecision {
    bool        allowed = false;
    std::string status; /* ALLOW[:redacted] | BLOCK:<gate> */
    std::string reason; /* typed MODEL/NODATA reason */
    DataClass   declared_data_class = DataClass::Internal;
    DataClass   detected_data_class = DataClass::Public;
    DataClass   effective_data_class = DataClass::Internal;
    bool        zdr_satisfied    = false;
    bool        retention_blocked = false;
    RetentionMode  retention_mode     = RetentionMode::Unknown;
    RetentionFloor required_retention = RetentionFloor::NoStore;
    bool           retention_conflict = false;
    /* True when redaction lowered the gating class (declared class unchanged). */
    bool        sanitized_redaction = false;
    uint64_t    redactions       = 0;
    std::string payload_sha256;
    std::string redacted_payload; /* only when allowed */
    std::string receipt_json;
};

struct EgressMetrics {
    std::atomic<uint64_t> evaluations{0};
    std::atomic<uint64_t> allowed{0};
    std::atomic<uint64_t> blocked{0};
    std::atomic<uint64_t> redacted_payloads{0};
    std::atomic<uint64_t> redaction_spans{0};
    std::array<std::atomic<uint64_t>, 8> by_class{};

    EgressMetrics() {
        for (auto& counter : by_class) counter.store(0);
    }
};

inline EgressMetrics& egress_metrics() {
    static EgressMetrics metrics;
    return metrics;
}

inline void reset_egress_metrics() {
    EgressMetrics& metrics = egress_metrics();
    metrics.evaluations.store(0);
    metrics.allowed.store(0);
    metrics.blocked.store(0);
    metrics.redacted_payloads.store(0);
    metrics.redaction_spans.store(0);
    for (auto& counter : metrics.by_class) counter.store(0);
}

inline std::string egress_metrics_json() {
    const EgressMetrics& metrics = egress_metrics();
    std::string out = "{\"schema\":\"cyber.egress_policy.metrics.v1\"";
    out += ",\"evaluations\":" + std::to_string(metrics.evaluations.load());
    out += ",\"allowed\":" + std::to_string(metrics.allowed.load());
    out += ",\"blocked\":" + std::to_string(metrics.blocked.load());
    out += ",\"redacted_payloads\":" + std::to_string(metrics.redacted_payloads.load());
    out += ",\"redaction_spans\":" + std::to_string(metrics.redaction_spans.load());
    out += ",\"by_class\":{";
    for (std::size_t i = 0; i < metrics.by_class.size(); ++i) {
        if (i != 0) out += ',';
        out += '"';
        out += data_class_name(static_cast<DataClass>(i));
        out += "\":" + std::to_string(metrics.by_class[i].load());
    }
    out += "}}";
    return out;
}

inline EgressDecision evaluate_egress(const EgressRequest& request) {
    EgressDecision decision;
    decision.declared_data_class =
        request.declared_data_class.empty() ? DataClass::Internal
                                           : parse_data_class(request.declared_data_class);
    const PayloadClassification detected = classify_payload(request.payload);
    decision.detected_data_class = detected.data_class;
    decision.effective_data_class =
        strictest(decision.declared_data_class, detected.data_class);
    decision.payload_sha256 = cyber::core::sha256_hex(request.payload);

    /* Redaction-before-egress: when enabled, the class that gates egress is
     * the class of the SANITIZED payload. A declared restricted class is
     * metadata authority and is never lowered. With redaction off (the
     * cut-wire) the detected class stands and a restricted payload blocks. */
    std::string redacted_payload;
    uint64_t    redactions = 0;
    if (request.redact) {
        redacted_payload = redact_sensitive_payload(request.payload, &redactions);
        if (redactions > 0) {
            const PayloadClassification after = classify_payload(redacted_payload);
            const DataClass sanitized_class =
                strictest(decision.declared_data_class, after.data_class);
            if (data_class_rank(sanitized_class) <
                data_class_rank(decision.effective_data_class)) {
                decision.effective_data_class = sanitized_class;
                decision.sanitized_redaction  = true;
            }
        }
    }

    const std::string locality = detail::ascii_lower(request.provider.locality);
    const bool        local    = locality == "local";
    const ClassAdmission admission = evaluate_class_admission(
        request.provider, decision.effective_data_class,
        ClassAdmissionOptions{request.require_zero_retention, true});
    decision.retention_mode     = admission.mode;
    decision.required_retention = admission.required;
    decision.retention_conflict = admission.retention_conflict;
    decision.zdr_satisfied =
        local ||
        retention_mode_rank(admission.mode) >=
            retention_mode_rank(RetentionMode::ZeroRetention);
    if (!admission.allowed) {
        decision.retention_blocked = true;
        decision.status            = admission.status;
        decision.reason            = admission.reason;
    }

    decision.allowed = decision.status.empty();
    if (decision.allowed) {
        decision.redactions       = redactions;
        decision.redacted_payload = request.redact ? std::move(redacted_payload)
                                                   : request.payload;
        decision.status = decision.redactions > 0 ? "ALLOW:redacted" : "ALLOW";
        decision.reason = admission.reason;
    } else {
        decision.redacted_payload.clear();
    }

    EgressMetrics& metrics = egress_metrics();
    metrics.evaluations.fetch_add(1);
    metrics.by_class[static_cast<std::size_t>(decision.effective_data_class)].fetch_add(1);
    if (decision.allowed) metrics.allowed.fetch_add(1);
    else metrics.blocked.fetch_add(1);
    if (decision.allowed && decision.redactions > 0) {
        metrics.redacted_payloads.fetch_add(1);
        metrics.redaction_spans.fetch_add(decision.redactions);
    }

    std::string markers = "[";
    for (std::size_t i = 0; i < detected.markers.size(); ++i) {
        if (i != 0) markers += ',';
        markers += '"' + detail::json_escape(detected.markers[i]) + '"';
    }
    markers += ']';

    decision.receipt_json =
        "{\"schema\":\"cyber.egress_policy.receipt.v2\",\"policy_version\":\"plan36.zdr.data-class.v1\",\"provider\":\"" +
        detail::json_escape(request.provider.provider) + "\",\"locality\":\"" +
        detail::json_escape(request.provider.locality) + "\",\"zdr_eligible\":";
    if (request.provider.zdr_eligible.has_value()) {
        decision.receipt_json += *request.provider.zdr_eligible ? "true" : "false";
    } else {
        decision.receipt_json += "\"NODATA:zdr-eligibility-unknown\"";
    }
    decision.receipt_json += ",\"retention_mode\":\"" +
                             std::string(retention_mode_name(decision.retention_mode)) +
                             "\",\"required_retention\":\"" +
                             std::string(retention_floor_name(decision.required_retention)) +
                             "\",\"retention_conflict\":";
    decision.receipt_json += decision.retention_conflict ? "true" : "false";
    decision.receipt_json += ",\"batch_surface\":";
    decision.receipt_json += request.provider.batch_surface ? "true" : "false";
    decision.receipt_json += ",\"declared_data_class\":\"" +
                             std::string(data_class_name(decision.declared_data_class)) +
                             "\",\"detected_data_class\":\"" +
                             std::string(data_class_name(decision.detected_data_class)) +
                             "\",\"effective_data_class\":\"" +
                             std::string(data_class_name(decision.effective_data_class)) +
                             "\",\"sanitized\":";
    decision.receipt_json += decision.sanitized_redaction ? "true" : "false";
    decision.receipt_json += ",\"detected_markers\":" + markers +
                             ",\"require_zero_retention\":";
    decision.receipt_json += request.require_zero_retention ? "true" : "false";
    decision.receipt_json += ",\"allowed\":";
    decision.receipt_json += decision.allowed ? "true" : "false";
    decision.receipt_json += ",\"status\":\"" + detail::json_escape(decision.status) +
                             "\",\"reason\":\"" + detail::json_escape(decision.reason) +
                             "\",\"redactions\":" + std::to_string(decision.redactions) +
                             ",\"payload_sha256\":\"" + decision.payload_sha256 + "\"}";
    return decision;
}

/* ===================== Escalation control ============================= */

/* arXiv:2610.07354 escalation discipline: an escalation is a rights-checked,
 * budgeted, privacy-rechecked act with an audit receipt - never an implicit
 * fallback. difficulty is the difficulty-only matched-control prediction; a
 * signal that is fully explained by it does NOT authorize an escalation. */
enum class EscalationAction : uint8_t { NotRequested, Allow, Deny, Escalate };

inline const char* escalation_action_name(EscalationAction action) noexcept {
    switch (action) {
        case EscalationAction::NotRequested: return "not-requested";
        case EscalationAction::Allow: return "allow";
        case EscalationAction::Deny: return "deny";
        case EscalationAction::Escalate: return "escalate";
    }
    return "not-requested";
}

struct EscalationInput {
    bool                     requested = false;
    std::string              current_provider;
    std::vector<std::string> permitted_providers;
    bool                     rights_default_deny = true;
    bool                     provider_local = false;
    bool                     provider_zdr_eligible = false;
    bool                     provider_batch_surface = false;
    std::string              data_class;
    uint32_t                 level = 0;
    uint32_t                 max_level = 1;
    bool                     verifier_failed = false;
    double                   confidence = 1.0;
    double                   threshold = 0.5;
    double                   difficulty = 0.0;
    double                   difficulty_margin = 0.0;
};

struct EscalationDecision {
    EscalationAction action = EscalationAction::NotRequested;
    std::string      status;
    std::string      reason;
    std::string      selected_provider;
    bool             rights_denied    = false;
    bool             privacy_denied   = false;
    bool             budget_denied    = false;
    bool             difficulty_explained = false;
    std::string      receipt_json;
};

struct EscalationMetrics {
    std::atomic<uint64_t> evaluations{0};
    std::atomic<uint64_t> allow{0};
    std::atomic<uint64_t> deny{0};
    std::atomic<uint64_t> escalate{0};
    std::atomic<uint64_t> difficulty_explained{0};

    EscalationMetrics();
    EscalationMetrics(const EscalationMetrics&) = delete;
    EscalationMetrics& operator=(const EscalationMetrics&) = delete;
};

inline EscalationMetrics::EscalationMetrics() = default;

inline EscalationMetrics& escalation_metrics() {
    static EscalationMetrics metrics;
    return metrics;
}

inline void reset_escalation_metrics() {
    EscalationMetrics& metrics = escalation_metrics();
    metrics.evaluations.store(0);
    metrics.allow.store(0);
    metrics.deny.store(0);
    metrics.escalate.store(0);
    metrics.difficulty_explained.store(0);
}

inline std::string escalation_metrics_json() {
    const EscalationMetrics& metrics = escalation_metrics();
    return "{\"schema\":\"cyber.escalation_policy.metrics.v1\",\"evaluations\":" +
           std::to_string(metrics.evaluations.load()) +
           ",\"allow\":" + std::to_string(metrics.allow.load()) +
           ",\"deny\":" + std::to_string(metrics.deny.load()) +
           ",\"escalate\":" + std::to_string(metrics.escalate.load()) +
           ",\"difficulty_explained\":" +
           std::to_string(metrics.difficulty_explained.load()) + "}";
}

inline EscalationDecision evaluate_escalation(const EscalationInput& input) {
    EscalationDecision decision;
    if (!input.requested) {
        decision.action = EscalationAction::NotRequested;
        decision.status = "MODEL:escalation-not-requested";
        decision.reason = "MODEL:escalation-not-requested";
    } else {
        const DataClass data_class = input.data_class.empty()
                                         ? DataClass::Internal
                                         : parse_data_class(input.data_class);
        ProviderEgressProfile profile;
        profile.provider       = input.current_provider;
        profile.locality       = input.provider_local ? "local" : "cloud";
        profile.zdr_eligible   = input.provider_zdr_eligible;
        profile.batch_surface  = input.provider_batch_surface;
        const ClassAdmission admission =
            evaluate_class_admission(profile, data_class);

        if (!admission.allowed) {
            decision.action         = EscalationAction::Deny;
            decision.privacy_denied = true;
            decision.status         = admission.status;
            decision.reason         = admission.reason;
        } else if (input.rights_default_deny) {
            const bool permitted =
                !input.permitted_providers.empty() &&
                std::find(input.permitted_providers.begin(),
                          input.permitted_providers.end(),
                          input.current_provider) != input.permitted_providers.end();
            if (!permitted) {
                decision.action        = EscalationAction::Deny;
                decision.rights_denied = true;
                decision.status        = "NODATA:rights-denied";
                decision.reason =
                    input.permitted_providers.empty()
                        ? std::string("NODATA:rights-allowlist-absent")
                        : "NODATA:rights-denied:" + input.current_provider;
            }
        }

        if (decision.action != EscalationAction::Deny) {
            const bool wants_escalation =
                input.verifier_failed || input.confidence < input.threshold;
            if (!wants_escalation) {
                decision.action = EscalationAction::Allow;
                decision.status = "MODEL:escalation-not-needed";
                decision.reason = "MODEL:escalation-not-needed";
            } else {
                /* The difficulty-only control predicts failure from
                 * `difficulty`. The model-specific residual is how much more
                 * failure the model's own confidence implies:
                 *   residual = (1 - confidence) - difficulty
                 * A residual at or below the margin is attributable to task
                 * difficulty, so it does NOT authorize escalation. */
                const double residual = (1.0 - input.confidence) - input.difficulty;
                if (!input.verifier_failed && residual <= input.difficulty_margin) {
                    decision.action               = EscalationAction::Allow;
                    decision.difficulty_explained = true;
                    decision.status =
                        "MODEL:difficulty-only-control-explains-signal";
                    decision.reason =
                        "MODEL:difficulty-only-control-explains-signal";
                } else if (input.level >= input.max_level) {
                    decision.action        = EscalationAction::Deny;
                    decision.budget_denied = true;
                    decision.status        = "NODATA:escalation-budget-exhausted";
                    decision.reason        = "NODATA:escalation-budget-exhausted:" +
                                             std::to_string(input.level) + "/" +
                                             std::to_string(input.max_level);
                } else {
                    for (const std::string& candidate : input.permitted_providers) {
                        if (candidate != input.current_provider) {
                            decision.selected_provider = candidate;
                            break;
                        }
                    }
                    if (decision.selected_provider.empty()) {
                        decision.action = EscalationAction::Deny;
                        decision.status = "NODATA:no-escalation-target";
                        decision.reason = "NODATA:no-escalation-target";
                    } else {
                        decision.action = EscalationAction::Escalate;
                        decision.status = "MODEL:escalation-admitted";
                        decision.reason = "MODEL:escalation-admitted:" +
                                          decision.selected_provider;
                    }
                }
            }
        }
    }

    EscalationMetrics& metrics = escalation_metrics();
    metrics.evaluations.fetch_add(1);
    switch (decision.action) {
        case EscalationAction::Allow: metrics.allow.fetch_add(1); break;
        case EscalationAction::Deny: metrics.deny.fetch_add(1); break;
        case EscalationAction::Escalate: metrics.escalate.fetch_add(1); break;
        case EscalationAction::NotRequested: break;
    }
    if (decision.difficulty_explained) metrics.difficulty_explained.fetch_add(1);

    decision.receipt_json =
        "{\"schema\":\"cyber.escalation_policy.receipt.v1\",\"requested\":";
    decision.receipt_json += input.requested ? "true" : "false";
    decision.receipt_json += ",\"action\":\"" +
                             std::string(escalation_action_name(decision.action)) +
                             "\",\"status\":\"" + detail::json_escape(decision.status) +
                             "\",\"reason\":\"" + detail::json_escape(decision.reason) +
                             "\",\"current_provider\":\"" +
                             detail::json_escape(input.current_provider) +
                             "\",\"selected_provider\":\"" +
                             detail::json_escape(decision.selected_provider) +
                             "\",\"level\":" + std::to_string(input.level) +
                             ",\"max_level\":" + std::to_string(input.max_level) +
                             ",\"rights_denied\":";
    decision.receipt_json += decision.rights_denied ? "true" : "false";
    decision.receipt_json += ",\"privacy_denied\":";
    decision.receipt_json += decision.privacy_denied ? "true" : "false";
    decision.receipt_json += ",\"budget_denied\":";
    decision.receipt_json += decision.budget_denied ? "true" : "false";
    decision.receipt_json += ",\"difficulty_explained\":";
    decision.receipt_json += decision.difficulty_explained ? "true" : "false";
    decision.receipt_json += "}";
    return decision;
}

/* ===================== ROC matched control ============================ */

/* One paired sample: the model-specific escalation signal and the
 * difficulty-only control are scored on the SAME task, so the comparison
 * cannot be won by an unequal sample or an unequal budget. */
struct EscalationRocSample {
    bool   requires_escalation = false;
    double signal_score        = 0.0;
    double difficulty_score    = 0.0;
};

struct EscalationRocReport {
    bool        valid = false;
    std::size_t positives = 0;
    std::size_t negatives = 0;
    double      signal_auc = 0.0;
    double      difficulty_auc = 0.0;
    double      auc_delta = 0.0;
    std::string status;
    std::string verdict;
};

inline double roc_auc_pairwise(const std::vector<EscalationRocSample>& samples,
                              bool                                   signal) {
    double      wins  = 0.0;
    std::size_t pairs = 0;
    for (const EscalationRocSample& positive : samples) {
        if (!positive.requires_escalation) continue;
        for (const EscalationRocSample& negative : samples) {
            if (negative.requires_escalation) continue;
            ++pairs;
            const double a = signal ? positive.signal_score : positive.difficulty_score;
            const double b = signal ? negative.signal_score : negative.difficulty_score;
            if (a > b) wins += 1.0;
            else if (a == b) wins += 0.5;
        }
    }
    return pairs == 0 ? 0.0 : wins / static_cast<double>(pairs);
}

inline EscalationRocReport evaluate_escalation_roc(
    const std::vector<EscalationRocSample>& samples, double min_margin = 0.0) {
    EscalationRocReport report;
    for (const EscalationRocSample& sample : samples) {
        if (sample.requires_escalation) ++report.positives;
        else ++report.negatives;
    }
    if (report.positives == 0 || report.negatives == 0) {
        report.valid   = false;
        report.status  = "NODATA:roc-single-class";
        report.verdict = report.status;
        return report;
    }
    report.valid          = true;
    report.signal_auc     = roc_auc_pairwise(samples, true);
    report.difficulty_auc = roc_auc_pairwise(samples, false);
    report.auc_delta      = report.signal_auc - report.difficulty_auc;
    if (report.signal_auc < 0.5) {
        report.status = "RED:escalation-signal-inverted";
    } else if (report.signal_auc + min_margin < report.difficulty_auc) {
        report.status = "RED:escalation-worse-than-difficulty";
    } else if (report.signal_auc > report.difficulty_auc + min_margin) {
        report.status = "MODEL:escalation-beats-difficulty";
    } else {
        report.status = "NODATA:escalation-not-distinguishable-from-difficulty";
    }
    report.verdict = report.status;
    return report;
}

} // namespace cyber::policy
