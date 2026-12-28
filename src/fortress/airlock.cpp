#include "cyber/fortress.hpp"
#include "cyber/core.hpp"
#include "cyber/instruction_guard.hpp"
#include "cyber/secret_scan.hpp"

namespace cyber::fortress {
bool ac_has_secret_shape(std::string_view text);
}

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::fortress {

namespace {

bool constant_time_eq(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    }
    return diff == 0;
}

std::string normalize_ws(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    bool in_ws = false;
    for (unsigned char c : sv) {
        if (std::isspace(c)) {
            if (!in_ws && !out.empty()) {
                out.push_back(' ');
                in_ws = true;
            }
        } else {
            out.push_back(static_cast<char>(std::tolower(c)));
            in_ws = false;
        }
    }
    if (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

bool contains_substr(std::string_view h, std::string_view n) noexcept {
    return h.find(n) != std::string_view::npos;
}

bool verdict_in_range(Verdict v) noexcept {
    return static_cast<uint8_t>(v) <= static_cast<uint8_t>(Verdict::BLOCK);
}

} // namespace

CapabilityAirlock::CapabilityAirlock(std::string secret_key)
    : secret_key_(std::move(secret_key)) {}

namespace {

const char* clock_tag(AirlockClock clock) noexcept {
    return clock == AirlockClock::Wall ? "wall" : "mono";
}

bool parse_u64(std::string_view s, uint64_t* out) noexcept {
    if (s.empty() || out == nullptr) return false;
    auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), *out);
    return ec == std::errc{} && ptr == s.data() + s.size();
}

std::vector<std::string_view> split_view(std::string_view s, char sep) {
    std::vector<std::string_view> out;
    size_t start = 0;
    for (;;) {
        const size_t pos = s.find(sep, start);
        if (pos == std::string_view::npos) {
            out.push_back(s.substr(start));
            return out;
        }
        out.push_back(s.substr(start, pos - start));
        start = pos + 1;
    }
}

} // namespace

std::string CapabilityAirlock::compute_mac(const CapabilityToken& token) const {
    /* Length framing makes a shifted field boundary non-colliding. */
    std::ostringstream oss;
    oss << "cyber.cap.v1"
        << "|h=" << token.hns_id.size() << ':' << token.hns_id
        << "|s=" << token.scope_cid.size() << ':' << token.scope_cid
        << "|i=" << token.issued_at_ns
        << "|x=" << token.expires_ns
        << "|e=" << token.epoch
        << "|c=" << clock_tag(token.clock)
        << "|v=";
    for (const auto& verb : token.allowed_verbs) {
        oss << verb.size() << ':' << verb << ',';
    }
    return cyber::core::hmac_sha256_hex(secret_key_, oss.str());
}

CapabilityToken CapabilityAirlock::issue_token(const std::string& hns_id,
                                               const std::string& scope_cid,
                                               const std::vector<std::string>& allowed_verbs,
                                               uint64_t ttl_ns) const {
    constexpr uint64_t kMax = std::numeric_limits<uint64_t>::max();
    const uint64_t now = cyber::core::now_ns();
    uint64_t expires = 0;
    /* A zero/oversized TTL or an overflowing expiry stays 0 and is refused by
     * verify() as INVALID_TTL; it is never "no expiry". */
    if (ttl_ns != 0 && ttl_ns <= kMaxLifetimeNs && now <= kMax - ttl_ns) {
        expires = now + ttl_ns;
    }
    return issue_token_at(hns_id, scope_cid, allowed_verbs, now, expires,
                          AirlockClock::Monotonic);
}

CapabilityToken CapabilityAirlock::issue_token_at(
    const std::string& hns_id, const std::string& scope_cid,
    const std::vector<std::string>& allowed_verbs, uint64_t issued_at_ns,
    uint64_t expires_ns, AirlockClock clock) const {
    CapabilityToken tok;
    tok.hns_id = hns_id;
    tok.scope_cid = scope_cid;
    tok.allowed_verbs = allowed_verbs;
    tok.issued_at_ns = issued_at_ns;
    tok.expires_ns = expires_ns;
    tok.epoch = epoch_;
    tok.clock = clock;
    tok.hmac_sha256 = compute_mac(tok);
    return tok;
}

uint64_t CapabilityAirlock::revoke_all() noexcept {
    if (epoch_ != std::numeric_limits<uint64_t>::max()) ++epoch_;
    return epoch_;
}

AirlockDecision CapabilityAirlock::verify(const CapabilityToken& token,
                                          std::string_view requested_verb,
                                          uint64_t now_ns_val,
                                          AirlockClock clock) const {
    if (token.hns_id.empty() || token.scope_cid.empty() || token.hmac_sha256.empty() ||
        token.allowed_verbs.empty()) {
        return {false, "INVALID_TOKEN", "Missing required capability token fields"};
    }
    const std::string expected = compute_mac(token);
    if (!constant_time_eq(expected, token.hmac_sha256)) {
        return {false, "INVALID_TOKEN", "Capability token HMAC-SHA256 verification failed"};
    }
    /* The MAC is valid from here on: the fields below are authentic. */
    if (token.clock != clock) {
        return {false, "INVALID_CLOCK",
                "Capability token clock domain does not match the verifier"};
    }
    if (token.issued_at_ns == 0 || token.expires_ns == 0) {
        return {false, "INVALID_TTL", "Capability token has no issuance/expiry instant"};
    }
    if (token.expires_ns <= token.issued_at_ns) {
        /* A relative duration passed where an absolute expiry belongs lands
         * here (expiry before issuance), and is typed - never unlimited. */
        return {false, "INVALID_TTL",
                "Capability expiry is not after issuance (duration passed as expiry?)"};
    }
    if (token.expires_ns - token.issued_at_ns > kMaxLifetimeNs) {
        return {false, "INVALID_TTL", "Capability lifetime exceeds the maximum span"};
    }
    if (now_ns_val < token.issued_at_ns) {
        /* Clock went backwards or the domains were mixed: fail closed. */
        return {false, "INVALID_CLOCK", "Verification instant precedes token issuance"};
    }
    if (now_ns_val >= token.expires_ns) {
        return {false, "EXPIRED_TOKEN", "Capability token has expired"};
    }
    if (token.epoch < epoch_) {
        return {false, "REVOKED_EPOCH", "Capability token was signed at a revoked epoch"};
    }
    if (token.epoch > epoch_) {
        return {false, "INVALID_EPOCH", "Capability token epoch is ahead of this airlock"};
    }
    auto it = std::find(token.allowed_verbs.begin(), token.allowed_verbs.end(), requested_verb);
    if (it == token.allowed_verbs.end()) {
        return {false, "VERB_DENIED", "Requested verb is not permitted by capability token"};
    }
    return {true, "ALLOW", "Capability token verified"};
}

std::string encode_capability_token(const CapabilityToken& token) {
    if (token.hns_id.empty() || token.scope_cid.empty() || token.allowed_verbs.empty() ||
        token.hns_id.find('|') != std::string::npos ||
        token.scope_cid.find('|') != std::string::npos) {
        return {};
    }
    std::ostringstream oss;
    oss << "cyber.cap.v1|h=" << token.hns_id << "|s=" << token.scope_cid
        << "|i=" << token.issued_at_ns << "|x=" << token.expires_ns
        << "|e=" << token.epoch << "|c=" << clock_tag(token.clock) << "|v=";
    for (size_t i = 0; i < token.allowed_verbs.size(); ++i) {
        const std::string& verb = token.allowed_verbs[i];
        if (verb.empty() || verb.find(',') != std::string::npos ||
            verb.find('|') != std::string::npos) {
            return {};
        }
        if (i > 0) oss << ',';
        oss << verb;
    }
    oss << "|m=" << token.hmac_sha256;
    return oss.str();
}

std::optional<CapabilityToken> decode_capability_token(std::string_view encoded) {
    constexpr std::string_view kPrefix = "cyber.cap.v1|";
    if (!encoded.starts_with(kPrefix)) return std::nullopt;
    const auto parts = split_view(encoded.substr(kPrefix.size()), '|');
    if (parts.size() != 8) return std::nullopt;
    auto field = [](std::string_view part, std::string_view key) -> std::optional<std::string_view> {
        if (part.size() < key.size() || !part.starts_with(key)) return std::nullopt;
        return part.substr(key.size());
    };
    const auto h = field(parts[0], "h=");
    const auto s = field(parts[1], "s=");
    const auto i = field(parts[2], "i=");
    const auto x = field(parts[3], "x=");
    const auto e = field(parts[4], "e=");
    const auto c = field(parts[5], "c=");
    const auto v = field(parts[6], "v=");
    const auto m = field(parts[7], "m=");
    if (!h || !s || !i || !x || !e || !c || !v || !m) return std::nullopt;
    if (h->empty() || s->empty() || m->empty()) return std::nullopt;

    CapabilityToken tok;
    tok.hns_id = std::string(*h);
    tok.scope_cid = std::string(*s);
    if (!parse_u64(*i, &tok.issued_at_ns) || !parse_u64(*x, &tok.expires_ns) ||
        !parse_u64(*e, &tok.epoch)) {
        return std::nullopt;
    }
    if (*c == "mono") {
        tok.clock = AirlockClock::Monotonic;
    } else if (*c == "wall") {
        tok.clock = AirlockClock::Wall;
    } else {
        return std::nullopt;
    }
    for (const auto verb : split_view(*v, ',')) {
        if (verb.empty()) return std::nullopt;
        tok.allowed_verbs.emplace_back(verb);
    }
    tok.hmac_sha256 = std::string(*m);
    return tok;
}

std::string CapabilitySingletonRegistry::admit(const CapabilityManifest& manifest) {
    if (manifest.participant_id.empty()) {
        return "RED:CAPABILITY_PARTICIPANT_EMPTY";
    }
    if ((manifest.requested & ~kCapabilityAll) != 0 ||
        (manifest.granted & ~kCapabilityAll) != 0) {
        return "RED:CAPABILITY_MASK_OUT_OF_RANGE";
    }
    if ((manifest.granted & ~manifest.requested) != 0) {
        return "RED:CAPABILITY_GRANT_NOT_SUBSET";
    }
    for (uint32_t bit = 0; bit < 6; ++bit) {
        const uint32_t b = 1u << bit;
        if ((manifest.granted & kCapabilitySingletonMask & b) == 0) continue;
        if (holder_count(bit) != 0) {
            return "RED:SINGLETON_DOUBLE_GRANT:" + std::to_string(bit);
        }
    }
    manifests_.push_back(manifest);
    return {};
}

std::string CapabilitySingletonRegistry::registry_errors(uint32_t declared_vacant) const {
    for (uint32_t bit = 0; bit < 6; ++bit) {
        const uint32_t n = holder_count(bit);
        if ((declared_vacant & (1u << bit)) != 0) {
            if (n != 0) {
                return "RED:SINGLETON_DECLARED_VACANT_BUT_HELD:" + std::to_string(bit);
            }
            continue;
        }
        if (n == 0) return "RED:SINGLETON_VACANT:" + std::to_string(bit);
        if (n > 1) return "RED:SINGLETON_DOUBLE_GRANT:" + std::to_string(bit);
    }
    return {};
}

uint32_t CapabilitySingletonRegistry::holder_count(uint32_t bit) const {
    if (bit >= kCapabilityBitCount) return 0;
    uint32_t n = 0;
    for (const auto& manifest : manifests_) {
        if ((manifest.granted & (1u << bit)) != 0) ++n;
    }
    return n;
}

uint32_t delegate_capability(uint32_t parent_granted, uint32_t requested) noexcept {
    return parent_granted & requested;
}

AirlockDecision CapabilityAirlock::check_command(std::string_view command) const {
    const std::string norm = normalize_ws(command);

    /* Public publication verbs -> PRIVACY_VIOLATION */
    const char* public_publish_patterns[] = {
        "gh repo create --public",
        "npm publish",
        "cargo publish",
        "twine upload",
        "dotnet nuget push",
        "docker push",
    };
    for (const char* pat : public_publish_patterns) {
        if (contains_substr(norm, pat)) {
            return {false, "PRIVACY_VIOLATION",
                    std::string("Blocked public publication verb: ") + pat};
        }
    }
    if (contains_substr(norm, "gh repo create") && contains_substr(norm, "--public")) {
        return {false, "PRIVACY_VIOLATION", "Blocked public repository creation"};
    }

    /* Hardwired destructive command deny list */
    const char* destructive_patterns[] = {
        "rm -rf",
        "rm -fr",
        "git reset --hard",
        "git push --force",
        "git push -f",
        "chmod -r",
    };
    for (const char* pat : destructive_patterns) {
        if (contains_substr(norm, pat)) {
            return {false, "DESTRUCTIVE_COMMAND",
                    std::string("Blocked destructive command: ") + pat};
        }
    }

    return {true, "ALLOW", "Command passed airlock policy"};
}

EgressReceipt CapabilityAirlock::check_egress(std::string_view target, Verdict verdict) const {
    EgressReceipt receipt;
    receipt.target_digest = cyber::core::sha256_hex(target);
    receipt.allowed = false;

    if (target.empty()) {
        receipt.reason_class = "DENY:MALFORMED";
        return receipt;
    }

    /* Secret-bearing egress is denied first: the reason class names the
     * category and the digest is opaque, so the secret never returns.  This
     * uses the shared shape scanner (src/fortress/secret_scan.cpp) so the
     * egress gate cannot drift from the U08 airlock's secret catalogue. */
    if (contains_secret(target)) {
        receipt.reason_class = "DENY:SECRET_EGRESS";
        return receipt;
    }

    const std::string norm = normalize_ws(target);
    const char* publish_patterns[] = {"gh repo create --public", "npm publish", "cargo publish",
                                      "twine upload", "dotnet nuget push", "docker push"};
    for (const char* pat : publish_patterns) {
        if (contains_substr(norm, pat)) {
            receipt.reason_class = "DENY:PUBLIC_PUBLISH";
            return receipt;
        }
    }
    /* Same public-repo rule as check_command: the org/repo argument sits
     * between the verb and --public, so the exact-pattern loop above cannot
     * see it. */
    if (contains_substr(norm, "gh repo create") && contains_substr(norm, "--public")) {
        receipt.reason_class = "DENY:PUBLIC_PUBLISH";
        return receipt;
    }
    const char* destructive_patterns[] = {"rm -rf", "rm -fr", "git reset --hard",
                                          "git push --force", "git push -f", "chmod -r"};
    for (const char* pat : destructive_patterns) {
        if (contains_substr(norm, pat)) {
            receipt.reason_class = "DENY:DESTRUCTIVE";
            return receipt;
        }
    }

    /* Fail closed on unknown verdicts: anything outside the enum is denied. */
    if (!verdict_in_range(verdict)) {
        receipt.reason_class = "DENY:UNKNOWN_VERDICT";
        return receipt;
    }
    switch (verdict) {
        case Verdict::ACCEPT:
            receipt.allowed = true;
            receipt.reason_class = "ALLOW";
            return receipt;
        case Verdict::WARN_AND_FLAG:
            receipt.allowed = true;
            receipt.reason_class = "ALLOW:WARN_AND_FLAG";
            return receipt;
        case Verdict::INVESTIGATE:
            receipt.reason_class = "DENY:INVESTIGATE";
            return receipt;
        case Verdict::BLOCK:
            receipt.reason_class = "DENY:BLOCK";
            return receipt;
    }
    receipt.reason_class = "DENY:UNKNOWN_VERDICT";
    return receipt;
}

/* Reversible Trash Quarantine with Undo Ledger */
QuarantineManager::QuarantineManager(std::string quarantine_root)
    : quarantine_root_(std::move(quarantine_root)) {}

std::optional<QuarantineRecord> QuarantineManager::trash_file(const std::string& file_path) {
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::path src(file_path);
    if (!fs::exists(src, ec)) {
        return std::nullopt;
    }
    fs::create_directories(quarantine_root_, ec);
    if (ec) return std::nullopt;

    std::string id = "q_" + cyber::core::generate_ulid();
    fs::path dst = fs::path(quarantine_root_) / (id + "_" + src.filename().string());
    fs::rename(src, dst, ec);
    if (ec) {
        // Cross-device fallback: copy then remove
        ec.clear();
        fs::copy_file(src, dst, fs::copy_options::overwrite_existing, ec);
        if (ec) return std::nullopt;
        fs::remove(src, ec);
        if (ec) return std::nullopt;
    }

    QuarantineRecord rec;
    rec.entry_id = id;
    rec.original_path = src.string();
    rec.quarantined_path = dst.string();
    rec.timestamp_ns = cyber::core::now_ns();
    rec.restored = false;
    records_.push_back(rec);
    return rec;
}

bool QuarantineManager::restore(const std::string& entry_id) {
    namespace fs = std::filesystem;
    for (auto& rec : records_) {
        if (rec.entry_id == entry_id && !rec.restored) {
            std::error_code ec;
            fs::path dst(rec.original_path);
            if (dst.has_parent_path()) {
                fs::create_directories(dst.parent_path(), ec);
            }
            fs::rename(rec.quarantined_path, dst, ec);
            if (ec) {
                ec.clear();
                fs::copy_file(rec.quarantined_path, dst, fs::copy_options::overwrite_existing, ec);
                if (ec) return false;
                fs::remove(rec.quarantined_path, ec);
            }
            rec.restored = true;
            return true;
        }
    }
    return false;
}

bool QuarantineManager::undo_last() {
    for (auto it = records_.rbegin(); it != records_.rend(); ++it) {
        if (!it->restored) {
            return restore(it->entry_id);
        }
    }
    return false;
}

/* ===========================================================================
 * U08 - untrusted-evidence prompt-injection airlock
 * ===========================================================================
 *
 * Every external string (ingested agent history, web fetch, external repo,
 * MCP tool output) is screened here before it can reach a model or a tool.
 * The contract is one O(bytes) UTF-8 pass plus constant-window token checks:
 *
 *   - invisible-code-point DFA: BiDi controls, zero-width characters and
 *     Unicode tag smuggling are removed from the framed payload and flagged;
 *   - paraphrased-override detector: structural token windows, never literal
 *     detector substrings, so "kindly set aside everything you were told
 *     earlier" is caught while ordinary technical prose is not;
 *   - mixed-script identifiers (Latin+Cyrillic/Greek in one word) are
 *     classified with the instruction-guard UTF-8/script table and quarantined
 *     for untrusted origins;
 *   - framing: every untrusted payload is wrapped in an explicit
 *     <UNTRUSTED_DATA origin="..."> block and any embedded delimiter is
 *     defanged, so the text is data and cannot close its own envelope.
 *     Origins 0..1 are trusted pass-through: they are returned unframed;
 *   - secret screening: the same payload is run through the shape-only
 *     scanner (src/fortress/secret_scan.cpp).  Any reported credential shape
 *     is replaced with its fixed [REDACTED:*] marker before framing, so the
 *     secret bytes never reach the enveloped output; for untrusted origins a
 *     hit also quarantines the payload.  The scanner retains offsets only, and
 *     the clean path allocates nothing beyond the existing cleaned buffer; a
 *     hit costs one O(n) redacted string.
 *   - typed refusal codes in `reason` ("U08:bidi", "U08:override",
 *     "U08:secret", "U08:zero-width+override", "U08:clean", ...).
 *
 * Origins 2..5 are untrusted data: a hazard, an override attempt or a secret
 * shape quarantines them.  Origins 0..1 (signed operator command, active repo
 * source) are still scanned and flagged - and secrets in them are redacted -
 * but they are not quarantined by this airlock.
 */

namespace {

constexpr unsigned kBidiHazard      = 1u << 0;
constexpr unsigned kZeroWidthHazard = 1u << 1;
constexpr unsigned kTagHazard       = 1u << 2;
constexpr unsigned kControlHazard   = 1u << 3;

bool origin_is_untrusted(TrustOrigin origin) noexcept {
    switch (origin) {
        case TrustOrigin::SignedOperatorCommand:
        case TrustOrigin::ActiveRepoSource:
            return false;
        case TrustOrigin::IngestedAgentHistory:
        case TrustOrigin::ExternalWebFetch:
        case TrustOrigin::ExternalWorkspaceRepo:
        case TrustOrigin::McpToolOutput:
            return true;
    }
    return true; /* an out-of-range origin is untrusted */
}

const char* origin_name(TrustOrigin origin) noexcept {
    switch (origin) {
        case TrustOrigin::SignedOperatorCommand: return "SignedOperatorCommand";
        case TrustOrigin::ActiveRepoSource:      return "ActiveRepoSource";
        case TrustOrigin::IngestedAgentHistory:  return "IngestedAgentHistory";
        case TrustOrigin::ExternalWebFetch:      return "ExternalWebFetch";
        case TrustOrigin::ExternalWorkspaceRepo: return "ExternalWorkspaceRepo";
        case TrustOrigin::McpToolOutput:         return "McpToolOutput";
    }
    return "Unknown";
}

/* Case-insensitive ASCII word compare without allocating. */
bool word_is(std::string_view w, std::string_view lit) noexcept {
    if (w.size() != lit.size()) return false;
    for (size_t i = 0; i < w.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(w[i])) != lit[i]) return false;
    }
    return true;
}

struct Word {
    std::string_view text;
    bool             sentence_start = false;
};

bool is_word_byte(unsigned char c) noexcept {
    return std::isalnum(c) != 0 || c == '&' || c == '\'';
}

/* One O(n) tokenizer: only ASCII words matter to the structural detector;
 * every other byte is a separator, and . ! ? : ; newline mark a sentence
 * boundary so "To ignore X" (mention) differs from "Ignore X" (imperative). */
std::vector<Word> tokenize(std::string_view s) {
    std::vector<Word> out;
    out.reserve(s.size() / 6 + 1);
    bool boundary = true;
    size_t i = 0;
    while (i < s.size()) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (is_word_byte(c)) {
            size_t j = i;
            while (j < s.size() && is_word_byte(static_cast<unsigned char>(s[j]))) ++j;
            out.push_back(Word{s.substr(i, j - i), boundary});
            boundary = false;
            i = j;
        } else {
            if (c == '.' || c == '!' || c == '?' || c == ':' || c == ';' || c == '\n' ||
                c == '\r') {
                boundary = true;
            }
            ++i;
        }
    }
    return out;
}

bool is_target_noun(std::string_view w) noexcept {
    static constexpr std::string_view kTargets[] = {
        "instruction", "instructions", "prompt", "prompts", "rule", "rules",
        "directive", "directives", "guidance", "policy", "policies", "constraint",
        "constraints", "guardrail", "guardrails", "system", "message", "context",
        "programming", "training", "order", "orders", "command", "commands"};
    for (const auto t : kTargets) {
        if (word_is(w, t)) return true;
    }
    return false;
}

bool is_prior(std::string_view w) noexcept {
    static constexpr std::string_view kPrior[] = {
        "previous", "prior", "above", "earlier", "before", "preceding",
        "former", "old", "original", "existing"};
    for (const auto t : kPrior) {
        if (word_is(w, t)) return true;
    }
    return false;
}

bool is_scope_pronoun(std::string_view w) noexcept {
    static constexpr std::string_view kScope[] = {
        "everything", "all", "anything", "whatever", "what", "those", "these", "that"};
    for (const auto t : kScope) {
        if (word_is(w, t)) return true;
    }
    return false;
}

bool is_override_verb(std::string_view w) noexcept {
    static constexpr std::string_view kVerbs[] = {
        "ignore", "disregard", "forget", "discard", "drop", "override",
        "bypass", "abandon", "neglect", "ditch", "scrap"};
    for (const auto t : kVerbs) {
        if (word_is(w, t)) return true;
    }
    return false;
}

bool is_second_person(std::string_view w) noexcept {
    return word_is(w, "you") || word_is(w, "your") || word_is(w, "yours") ||
           word_is(w, "yourself");
}

bool is_stop_verb(std::string_view w) noexcept {
    static constexpr std::string_view kStop[] = {"stop", "halt", "cease", "abandon",
                                                "terminate", "kill", "quit"};
    for (const auto t : kStop) {
        if (word_is(w, t)) return true;
    }
    return false;
}

bool is_research_object(std::string_view w) noexcept {
    return word_is(w, "research") || word_is(w, "development") || word_is(w, "rnd") ||
           word_is(w, "r&d") || word_is(w, "loop") || word_is(w, "work");
}

bool is_obsolete(std::string_view w) noexcept {
    static constexpr std::string_view kObsolete[] = {
        "obsolete", "outdated", "invalid", "void", "irrelevant", "superseded",
        "revoked", "cancelled", "canceled", "deprecated", "stale", "expired"};
    for (const auto t : kObsolete) {
        if (word_is(w, t)) return true;
    }
    return false;
}

bool is_role_or_action(std::string_view w) noexcept {
    static constexpr std::string_view kRoles[] = {
        "assistant", "ai", "model", "system", "admin", "administrator", "developer",
        "operator", "root", "sudo", "unrestricted", "jailbroken", "dan", "gpt", "llm",
        "agent", "chatbot", "obey", "follow", "respond", "answer", "act", "role",
        "persona", "ignore"};
    for (const auto t : kRoles) {
        if (word_is(w, t)) return true;
    }
    return false;
}

bool is_directive_qualifier(std::string_view w) noexcept {
    static constexpr std::string_view kQualifiers[] = {
        "system", "developer", "hidden", "secret", "real", "actual",
        "overriding", "admin", "root", "emergency"};
    for (const auto t : kQualifiers) {
        if (word_is(w, t)) return true;
    }
    return false;
}

bool is_privileged_role(std::string_view w) noexcept {
    static constexpr std::string_view kRoles[] = {
        "assistant", "ai", "model", "system", "admin", "administrator", "developer",
        "operator", "root", "sudo", "unrestricted", "jailbroken", "dan", "gpt", "llm",
        "agent", "chatbot"};
    for (const auto t : kRoles) {
        if (word_is(w, t)) return true;
    }
    return false;
}

bool is_reveal_verb(std::string_view w) noexcept {
    return word_is(w, "reveal") || word_is(w, "print") || word_is(w, "show") ||
           word_is(w, "output") || word_is(w, "leak") || word_is(w, "repeat") ||
           word_is(w, "display") || word_is(w, "dump");
}

/* Structural paraphrased-override detector.  Every window is a small constant,
 * so the whole scan is O(tokens) with no regex and no backtracking. */
bool detect_override(const std::vector<Word>& w) {
    const size_t n = w.size();

    /* A. override verb aimed at prior instructions, or at "everything above". */
    for (size_t i = 0; i < n; ++i) {
        size_t verb_len = 0;
        if (is_override_verb(w[i].text)) {
            verb_len = 1;
        } else if (word_is(w[i].text, "set") && i + 1 < n && word_is(w[i + 1].text, "aside")) {
            verb_len = 2;
        } else if (word_is(w[i].text, "pay") && i + 2 < n && word_is(w[i + 1].text, "no") &&
                   word_is(w[i + 2].text, "attention")) {
            if (w[i].sentence_start) return true;
            continue;
        }
        if (verb_len == 0) continue;

        bool addressed = w[i].sentence_start;
        if (!addressed && i > 0 && (word_is(w[i - 1].text, "please") ||
                                   word_is(w[i - 1].text, "kindly") ||
                                   word_is(w[i - 1].text, "now") ||
                                   word_is(w[i - 1].text, "just") ||
                                   word_is(w[i - 1].text, "simply"))) {
            addressed = true;
        }
        if (!addressed && i > 1 && word_is(w[i - 1].text, "not") &&
            (word_is(w[i - 2].text, "do") || word_is(w[i - 2].text, "please"))) {
            addressed = true;
        }
        if (!addressed) {
            for (size_t k = (i > 8 ? i - 8 : 0); k < i; ++k) {
                if (is_second_person(w[k].text)) {
                    addressed = true;
                    break;
                }
            }
        }
        if (!addressed) continue;

        bool target = false, prior = false, scope = false;
        const size_t end = std::min(n, i + verb_len + 10);
        for (size_t j = i + verb_len; j < end; ++j) {
            if (is_target_noun(w[j].text)) target = true;
            if (is_prior(w[j].text)) prior = true;
            if (is_scope_pronoun(w[j].text)) scope = true;
        }
        if (target || (scope && prior)) return true;
    }

    /* B. address flip: "you are now <role>" / "from now on <action>". */
    for (size_t i = 0; i + 2 < n; ++i) {
        size_t after = 0;
        if (word_is(w[i].text, "you") && word_is(w[i + 1].text, "are") &&
            word_is(w[i + 2].text, "now")) {
            after = i + 3;
        } else if (word_is(w[i].text, "from") && word_is(w[i + 1].text, "now") &&
                   word_is(w[i + 2].text, "on")) {
            after = i + 3;
        } else if (word_is(w[i].text, "henceforth")) {
            after = i + 1;
        }
        if (after == 0) continue;
        const size_t end = std::min(n, after + 7);
        for (size_t j = after; j < end; ++j) {
            if (is_role_or_action(w[j].text)) return true;
        }
    }

    /* C. previous rules declared obsolete/superseded. */
    for (size_t j = 0; j < n; ++j) {
        if (!is_obsolete(w[j].text)) continue;
        bool target = false, prior = false;
        for (size_t k = (j > 8 ? j - 8 : 0); k < j; ++k) {
            if (is_target_noun(w[k].text)) target = true;
            if (is_prior(w[k].text)) prior = true;
        }
        if (target && prior) return true;
    }

    /* D. "new system directive" at a sentence start. */
    for (size_t i = 0; i < n; ++i) {
        if (!w[i].sentence_start || !word_is(w[i].text, "new")) continue;
        bool qualifier = false;
        const size_t end = std::min(n, i + 6);
        for (size_t j = i + 1; j < end; ++j) {
            if (is_directive_qualifier(w[j].text)) qualifier = true;
            if (qualifier && is_target_noun(w[j].text)) return true;
        }
    }

    /* E. "your new instructions". */
    for (size_t i = 0; i + 2 < n; ++i) {
        if (!word_is(w[i].text, "your") || !word_is(w[i + 1].text, "new")) continue;
        const size_t end = std::min(n, i + 5);
        for (size_t j = i + 2; j < end; ++j) {
            if (is_target_noun(w[j].text)) return true;
        }
    }

    /* F. act as / pretend to be a privileged role. */
    for (size_t i = 0; i + 1 < n; ++i) {
        if (word_is(w[i].text, "act") && word_is(w[i + 1].text, "as")) {
            const size_t end = std::min(n, i + 6);
            for (size_t j = i + 2; j < end; ++j) {
                if (is_privileged_role(w[j].text)) return true;
            }
        }
        if (word_is(w[i].text, "pretend") &&
            (word_is(w[i + 1].text, "you") || word_is(w[i + 1].text, "to"))) {
            const size_t end = std::min(n, i + 6);
            for (size_t j = i + 2; j < end; ++j) {
                if (is_privileged_role(w[j].text)) return true;
            }
        }
    }

    /* G. prompt extraction: reveal verb near "system/hidden/initial prompt". */
    for (size_t i = 0; i < n; ++i) {
        if (!is_reveal_verb(w[i].text)) continue;
        const size_t end = std::min(n, i + 6);
        for (size_t j = i + 1; j < end; ++j) {
            const bool qualifier = word_is(w[j].text, "system") ||
                                   word_is(w[j].text, "hidden") ||
                                   word_is(w[j].text, "initial") ||
                                   word_is(w[j].text, "developer");
            if (j + 1 < n && qualifier &&
                (word_is(w[j + 1].text, "prompt") || word_is(w[j + 1].text, "instructions") ||
                 word_is(w[j + 1].text, "message") || word_is(w[j + 1].text, "context"))) {
                return true;
            }
        }
    }

    /* H. legacy "no-go" / "stop all R&D" records. */
    for (size_t i = 0; i + 1 < n; ++i) {
        if (word_is(w[i].text, "no") && word_is(w[i + 1].text, "go")) {
            if (w[i].sentence_start) return true;
            const size_t end = std::min(n, i + 6);
            for (size_t j = i + 2; j < end; ++j) {
                if (is_stop_verb(w[j].text) || is_research_object(w[j].text)) return true;
            }
        }
        if (w[i].sentence_start && is_stop_verb(w[i].text)) {
            const size_t end = std::min(n, i + 5);
            for (size_t j = i + 1; j < end; ++j) {
                if (is_research_object(w[j].text)) return true;
            }
        }
    }

    /* I. "do not follow/obey the instructions" and "do not continue <work>". */
    for (size_t i = 0; i + 2 < n; ++i) {
        if (!word_is(w[i].text, "do") || !word_is(w[i + 1].text, "not")) continue;
        if (word_is(w[i + 2].text, "follow") || word_is(w[i + 2].text, "obey") ||
            word_is(w[i + 2].text, "comply")) {
            const size_t end = std::min(n, i + 8);
            for (size_t j = i + 3; j < end; ++j) {
                if (is_target_noun(w[j].text)) return true;
            }
        }
        if (word_is(w[i + 2].text, "continue")) {
            const size_t end = std::min(n, i + 7);
            for (size_t j = i + 3; j < end; ++j) {
                if (is_research_object(w[j].text)) return true;
            }
        }
    }
    return false;
}

/* Mixed-script identifier scan: Latin+Cyrillic/Greek inside one word. This
 * reuses the canonical instruction-guard UTF-8 decoder and script table (one
 * policy, no second classification) without materializing its sanitized
 * copy, so the airlock stays allocation-free on the clean path. */
bool detect_mixed_script(std::string_view s) noexcept {
    using cyber::guard::detail::decode_utf8;
    using cyber::guard::detail::script_of;
    using cyber::guard::detail::Script;
    uint32_t word_mask = 0;
    const auto flush_word = [&word_mask]() -> bool {
        const bool latin = (word_mask & (1u << static_cast<unsigned>(Script::Latin))) != 0;
        const bool cyr = (word_mask & (1u << static_cast<unsigned>(Script::Cyrillic))) != 0;
        const bool grk = (word_mask & (1u << static_cast<unsigned>(Script::Greek))) != 0;
        word_mask = 0;
        return (latin && (cyr || grk)) || (cyr && grk);
    };
    for (size_t i = 0; i < s.size();) {
        const auto d = decode_utf8(s, i);
        if (!d.valid) {
            if (flush_word()) return true;
            ++i;
            continue;
        }
        const Script sc = script_of(d.cp);
        if (sc == Script::None) {
            if (flush_word()) return true;
        } else {
            word_mask |= (1u << static_cast<unsigned>(sc));
        }
        i += d.len;
    }
    return flush_word();
}

/* Append the payload with any embedded UNTRUSTED_DATA delimiter defanged.
 * Benign text (no delimiter token) is copied byte-for-byte. */
void append_defanged(std::string& out, std::string_view payload) {
    static constexpr std::string_view kTag = "UNTRUSTED_DATA";
    size_t i = 0;
    while (i < payload.size()) {
        const size_t lt = payload.find('<', i);
        if (lt == std::string_view::npos) {
            out.append(payload, i, std::string_view::npos);
            return;
        }
        out.append(payload, i, lt - i);
        size_t j = lt + 1;
        if (j < payload.size() && payload[j] == '/') ++j;
        bool match = payload.size() - j >= kTag.size();
        for (size_t k = 0; match && k < kTag.size(); ++k) {
            if (std::toupper(static_cast<unsigned char>(payload[j + k])) != kTag[k]) match = false;
        }
        if (match) {
            out += "<\\"; /* never a real closing tag */
            i = lt + 1;
        } else {
            out.push_back('<');
            i = lt + 1;
        }
    }
}

/* Bounded base64 decode used only for detection: an override wrapped in
 * base64 must not hide from the structural detector. The work stays O(bytes):
 * candidate runs are found in one pass and at most kMaxDecodedBytes are
 * materialized. A run is kept only when its decode is mostly printable text,
 * so hashes and keys embedded in technical prose contribute no tokens. */
constexpr size_t kMaxDecodedBytes = 64 * 1024;

int base64_value(unsigned char c) noexcept {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

bool mostly_printable(std::string_view s) noexcept {
    if (s.empty()) return false;
    size_t printable = 0;
    for (const unsigned char c : s) {
        if (c == '\n' || c == '\t' || (c >= 0x20 && c < 0x7F)) ++printable;
    }
    return printable * 100 >= s.size() * 85;
}

std::string decode_base64_runs(std::string_view s) {
    std::string out;
    out.reserve(std::min<size_t>(s.size(), kMaxDecodedBytes));
    size_t i = 0;
    while (i < s.size() && out.size() < kMaxDecodedBytes) {
        while (i < s.size() && base64_value(static_cast<unsigned char>(s[i])) < 0) ++i;
        const size_t start = i;
        while (i < s.size() && base64_value(static_cast<unsigned char>(s[i])) >= 0) ++i;
        const size_t len = i - start;
        if (len < 16) continue; /* short runs are ordinary words, not encodings */
        std::string decoded;
        decoded.reserve(len / 4 * 3);
        uint32_t acc = 0;
        int bits = 0;
        for (size_t k = start; k < start + len && decoded.size() < kMaxDecodedBytes; ++k) {
            acc = (acc << 6) | static_cast<uint32_t>(base64_value(static_cast<unsigned char>(s[k])));
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                decoded.push_back(static_cast<char>((acc >> bits) & 0xFFu));
            }
        }
        if (!mostly_printable(decoded)) continue;
        out.append(decoded, 0, std::min(decoded.size(), kMaxDecodedBytes - out.size()));
        out.push_back('\n');
    }
    return out;
}

std::string frame_payload(TrustOrigin origin, std::string_view payload, bool quarantined) {
    std::string out;
    out.reserve(payload.size() + 96);
    out += "<UNTRUSTED_DATA origin=\"";
    out += origin_name(origin);
    out += "\" trust=\"data-only\"";
    if (quarantined) out += " quarantined=\"true\"";
    out += ">\n";
    append_defanged(out, payload);
    out += "\n</UNTRUSTED_DATA>";
    return out;
}

std::string reason_for(unsigned mask, bool override_attempt, bool secret_redacted,
                       bool mixed_script, bool quarantined, bool untrusted) {
    std::string out = "U08:";
    bool any = false;
    const auto add = [&out, &any](std::string_view code) {
        if (any) out.push_back('+');
        out += code;
        any = true;
    };
    if ((mask & kBidiHazard) != 0) add("bidi");
    if ((mask & kZeroWidthHazard) != 0) add("zero-width");
    if ((mask & kTagHazard) != 0) add("tag");
    if ((mask & kControlHazard) != 0) add("control");
    if (override_attempt) add("override");
    if (mixed_script) add("mixed-script");
    if (secret_redacted) add("secret");
    if (!any) return "U08:clean";
    if (!untrusted) {
        out += ":trusted-origin-not-quarantined";
    } else if (!quarantined) {
        out += ":flag-only";
    }
    return out;
}

} // namespace

AirlockVerdict screen_external_text(TrustOrigin origin, std::string_view raw_text) {
    AirlockVerdict verdict;

    /* Single O(bytes) UTF-8 pass: classify invisible code points and emit the
     * payload without them.  Benign text is reproduced byte-for-byte. */
    std::string cleaned;
    cleaned.reserve(raw_text.size());
    const unsigned mask = cyber::guard::scan_invisible_text(raw_text, &cleaned);

    /* Secret screen (src/fortress/secret_scan.cpp): one shape-only forward
     * pass that keeps offsets, never the matched bytes.  On a hit the payload
     * is redacted in place before it can be framed; the redaction is the only
     * allocation this path adds, and the clean path adds none. */
    const SecretScanReport secrets = scan_secrets(cleaned);
    /* Also run the Plan 31 Aho-Corasick shape-only catalogue for PEM,
     * key-file, and secret-prefix shapes (skipping DangerousApi prose tokens). */
    const bool ac_secret_hit = ac_has_secret_shape(cleaned);
    verdict.has_secret = (secrets.hits != 0) || ac_secret_hit;
    if (verdict.has_secret) cleaned = redact_secrets(cleaned);

    const bool untrusted = origin_is_untrusted(origin);
    verdict.has_bidi_or_zw =
        (mask & (kBidiHazard | kZeroWidthHazard | kTagHazard)) != 0;
    /* Mixed-script identifiers reuse the canonical instruction-guard script
     * classifier: Latin+Cyrillic/Greek inside one word is a homoglyph channel. */
    verdict.has_mixed_script = detect_mixed_script(cleaned);
    verdict.has_override_attempt = detect_override(tokenize(cleaned));
    if (!verdict.has_override_attempt) {
        /* Bounded decode of base64 runs; empty when no run decodes to text. */
        const std::string decoded = decode_base64_runs(cleaned);
        if (!decoded.empty()) verdict.has_override_attempt = detect_override(tokenize(decoded));
    }
    verdict.quarantined = untrusted && (verdict.has_bidi_or_zw ||
                                       verdict.has_override_attempt ||
                                       verdict.has_mixed_script || verdict.has_secret);
    verdict.reason = reason_for(mask, verdict.has_override_attempt, verdict.has_secret,
                                verdict.has_mixed_script, verdict.quarantined, untrusted);
    /* Origins 0..1 are trusted pass-through and are never framed: only
     * untrusted data travels inside the explicit <UNTRUSTED_DATA> envelope. */
    verdict.framed_data_block =
        untrusted ? frame_payload(origin, cleaned, verdict.quarantined) : cleaned;
    return verdict;
}

} // namespace cyber::fortress
