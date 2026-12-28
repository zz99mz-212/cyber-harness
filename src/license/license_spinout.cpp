#include "cyber/license.hpp"
#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/secret_scan.hpp"
#include "cyber/secret_families.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <string_view>

/*
 * Commercial spinout / release gate (SUP-09, REQ-30-51, CW_30_11).
 *
 * export_private_product() copies the shippable source roots and then runs
 * three fail-closed gates over the resulting bundle:
 *
 *   1. Rights / quarantine deny. Every exported path resolves to a rights
 *      class from the release rights manifest
 *      (<src_root>/.cyber/rights_manifest.json). Anything that resolves to
 *      UnknownQuarantine - explicitly, by an unrecognised rights string, or
 *      because a QUARANTINE marker covers it - stops the export. Absence of a
 *      manifest means the operator is exporting their own tree; the default is
 *      OwnerAuthorized and third-party subtrees MUST be declared.
 *
 *   2. Third-party attribution. Every ThirdParty path must carry a licence
 *      and an attribution notice (on its entry or on a matching attribution
 *      record). The bundle receives .cyber/THIRD_PARTY_ATTRIBUTION.json, a
 *      human-readable .cyber/NOTICE, a compact .cyber/RIGHTS_MANIFEST.json and
 *      a .cyber/SPINOUT_RECEIPT.json binding the manifest and bundle digests,
 *      so the release is self-describing and independently checkable.
 *
 *   3. Secret scan. A provider-prefixed token (sk-, AKIA, ghp_, glpat-,
 *      AIza, xoxb-, ...), a real PEM private-key block, a JWT, or a hard-coded
 *      secret assignment is RED. Only high-confidence, high-entropy bodies are
 *      flagged: a short word-like tail after a provider prefix is not a
 *      credential and is not reported. Harness verdict labels (RED:, NODATA:,
 *      EREJECT:, EDENY_) are diagnostics, not credentials, and are not
 *      reported either. Hits never store the secret itself - only a kind label.
 *
 * The pre-existing forbidden-domain-token scan (CW_SPINOUT_LEAK) is kept.
 */

namespace cyber::license {

namespace fs = std::filesystem;

namespace {

/* ===========================================================================
 * Common helpers
 * ========================================================================= */

std::string to_lower_str(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (char c : sv) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

bool ends_with(std::string_view s, std::string_view suffix) {
    return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool read_file_bounded(const fs::path& p, std::string& out) {
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) return false;
    out.assign(std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
    return ifs.good() || ifs.eof();
}

std::string json_escape(std::string_view in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (const char c : in) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned>(static_cast<unsigned char>(c)));
                    out += buf;
                } else {
                    out.push_back(c);
                }
        }
    }
    return out;
}

bool should_strip(const std::string& rel_posix, const std::vector<std::string>& strip_prefixes) {
    for (const auto& pref : strip_prefixes) {
        if (pref.empty()) continue;
        if (rel_posix == pref) return true;
        if (rel_posix.size() > pref.size() &&
            rel_posix.compare(0, pref.size(), pref) == 0 &&
            (pref.back() == '/' || rel_posix[pref.size()] == '/')) {
            return true;
        }
    }
    return false;
}

bool is_text_scannable(const fs::path& p) {
    const std::string ext = to_lower_str(p.extension().string());
    static const char* kBinExts[] = {".o", ".so", ".a", ".png", ".jpg", ".zip", ".gz", ".bin", ".exe"};
    for (const char* b : kBinExts) {
        if (ext == b) return false;
    }
    return true;
}

/* Generated build output is not source: it embeds absolute paths and resolved
 * package references. A commercial spinout must neither ship it nor scan it. */
bool is_generated_rel_path(std::string_view rel) {
    std::string p = "/";
    p.append(rel);
    if (p.back() != '/') p.push_back('/');
    static const char* kDirs[] = {"/obj/", "/bin/", "/build/", "/.git/", "/node_modules/", "/.vs/"};
    for (const char* d : kDirs) {
        if (p.find(d) != std::string::npos) return true;
    }
    return false;
}

std::string canonical_license_body(const LicensePayload& p) {
    std::ostringstream oss;
    oss << p.license_id << '|' << p.customer << '|' << p.hardware_fingerprint_sha256
        << '|' << p.tier << '|' << p.expires_epoch_sec;
    return oss.str();
}

/* ===========================================================================
 * SUP-09: rights manifest
 * ========================================================================= */

enum class BundleRights : uint8_t {
    OwnerAuthorized = 0,
    Permissive      = 1,
    ThirdParty      = 2,
    Copyleft        = 3,
    UnknownQuarantine = 4,
};

const char* bundle_rights_name(BundleRights rights) noexcept {
    switch (rights) {
        case BundleRights::OwnerAuthorized:   return "OwnerAuthorized";
        case BundleRights::Permissive:        return "PermissiveOss";
        case BundleRights::ThirdParty:        return "ThirdParty";
        case BundleRights::Copyleft:          return "CopyleftGpl";
        case BundleRights::UnknownQuarantine: return "UnknownQuarantine";
    }
    return "UnknownQuarantine";
}

/* Any rights string that is not an explicit measured class is quarantine.
 * Absence of a licence is never permission. */
BundleRights parse_bundle_rights(std::string_view text) {
    std::string s = to_lower_str(text);
    s.erase(std::remove_if(s.begin(), s.end(),
                           [](char c) { return c == '-' || c == '_' || c == ' '; }),
            s.end());
    if (s == "ownerauthorized" || s == "owner") return BundleRights::OwnerAuthorized;
    if (s == "permissiveoss" || s == "permissive" || s == "mit" || s == "apache" ||
        s == "bsd" || s == "isc") {
        return BundleRights::Permissive;
    }
    if (s == "thirdparty" || s == "vendored") return BundleRights::ThirdParty;
    if (s == "copyleftgpl" || s == "copyleft" || s == "gpl" || s == "gpl2" ||
        s == "gpl3" || s == "agpl" || s == "lgpl") {
        return BundleRights::Copyleft;
    }
    return BundleRights::UnknownQuarantine;
}

/* Permissive and vendored components both need an attribution notice.
 * Copyleft is governed by the copyleft boundary in v1: a GPL-only bundle is
 * a lawful GPL distribution and must not be forced to invent an attribution.
 * A v2 manifest is strict: every third-party class, Copyleft included, must
 * carry a complete attribution record (license id + source uri + sha256). */
bool rights_needs_attribution(BundleRights rights, bool strict) noexcept {
    if (rights == BundleRights::Permissive || rights == BundleRights::ThirdParty) return true;
    return strict && rights == BundleRights::Copyleft;
}

struct RightsEntry {
    std::string  path;        /* rel posix prefix (entries) */
    BundleRights rights = BundleRights::UnknownQuarantine;
    std::string  license;
    std::string  attribution;
    std::string  component;
    std::string  source_uri;   /* v2: provenance of the third-party input */
    std::string  sha256;       /* v2: digest the attribution is bound to */
};

struct RightsManifest {
    bool                      present = false;
    bool                      strict_attribution = false; /* schema v2 */
    BundleRights              default_rights = BundleRights::OwnerAuthorized;
    std::string               target_license; /* v2: licence of the released product */
    std::vector<RightsEntry>  entries;
    std::vector<RightsEntry>  attributions;
    std::string               error; /* empty when usable */
};

bool manifest_path_ok(std::string_view p) {
    if (p.empty()) return false;
    if (p.front() == '/') return false;
    if (p.size() >= 2 && p[1] == ':') return false; /* drive letter */
    std::size_t start = 0;
    while (start <= p.size()) {
        const std::size_t slash = p.find('/', start);
        const std::size_t end = slash == std::string_view::npos ? p.size() : slash;
        const std::string_view part = p.substr(start, end - start);
        if (part == "..") return false;
        if (slash == std::string_view::npos) break;
        start = slash + 1;
    }
    return true;
}

const cyber::json::Value* find_field(const cyber::json::Value& object, std::string_view key) {
    return object.find(key);
}

std::string field_string(const cyber::json::Value& object, std::string_view key) {
    std::string out;
    (void)cyber::json::read_string(object, key, &out);
    return out;
}

bool parse_rights_entries(const cyber::json::Value& array, std::vector<RightsEntry>& out,
                          std::string& err) {
    if (array.kind != cyber::json::Value::Kind::Array) {
        err = "NODATA:rights-manifest-entries-not-array";
        return false;
    }
    for (const cyber::json::Value& item : array.items) {
        if (item.kind != cyber::json::Value::Kind::Object) {
            err = "NODATA:rights-manifest-entry-not-object";
            return false;
        }
        RightsEntry e;
        e.path = field_string(item, "path");
        if (!manifest_path_ok(e.path)) {
            err = "NODATA:rights-manifest-path-invalid:" + e.path;
            return false;
        }
        const std::string rights = field_string(item, "rights");
        e.rights = rights.empty() ? BundleRights::UnknownQuarantine : parse_bundle_rights(rights);
        e.license = field_string(item, "license");
        e.attribution = field_string(item, "attribution");
        e.component = field_string(item, "component");
        e.source_uri = field_string(item, "source_uri");
        e.sha256 = field_string(item, "sha256");
        out.push_back(std::move(e));
    }
    return true;
}

RightsManifest load_rights_manifest(const fs::path& src_root) {
    RightsManifest m;
    std::error_code ec;
    const fs::path p = src_root / ".cyber" / "rights_manifest.json";
    if (!fs::is_regular_file(p, ec)) {
        /* No manifest: the operator is exporting their own tree. */
        m.present = false;
        return m;
    }
    m.present = true;
    std::string text;
    if (!read_file_bounded(p, text)) {
        m.error = "NODATA:rights-manifest-unreadable:" + p.string();
        return m;
    }
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) {
        m.error = std::string("NODATA:rights-manifest-parse:") +
                  cyber::json::parse_error_name(parsed.error) + "@" + std::to_string(parsed.offset);
        return m;
    }
    if (parsed.value.kind != cyber::json::Value::Kind::Object) {
        m.error = "NODATA:rights-manifest-not-object";
        return m;
    }
    const std::string schema = field_string(parsed.value, "schema");
    if (schema != "sup09-rights-manifest.v1" && schema != "sup09-rights-manifest.v2") {
        m.error = "NODATA:rights-manifest-schema:" + schema;
        return m;
    }
    m.strict_attribution = schema == "sup09-rights-manifest.v2";
    m.target_license = field_string(parsed.value, "target_license");
    const std::string def = field_string(parsed.value, "default_rights");
    if (!def.empty()) m.default_rights = parse_bundle_rights(def);

    if (const cyber::json::Value* entries = find_field(parsed.value, "entries"); entries != nullptr) {
        if (!parse_rights_entries(*entries, m.entries, m.error)) return m;
    }
    if (const cyber::json::Value* attributions = find_field(parsed.value, "attributions");
        attributions != nullptr) {
        if (!parse_rights_entries(*attributions, m.attributions, m.error)) return m;
    }
    return m;
}

bool path_prefix_match(std::string_view rel, std::string_view prefix) {
    if (prefix.empty()) return false;
    if (rel == prefix) return true;
    return rel.size() > prefix.size() && rel.compare(0, prefix.size(), prefix) == 0 &&
           rel[prefix.size()] == '/';
}

/* Longest matching prefix wins; ties are impossible because paths are unique. */
const RightsEntry* resolve_entry(const std::vector<RightsEntry>& entries, std::string_view rel) {
    const RightsEntry* best = nullptr;
    for (const RightsEntry& e : entries) {
        if (!path_prefix_match(rel, e.path)) continue;
        if (best == nullptr || e.path.size() > best->path.size()) best = &e;
    }
    return best;
}

BundleRights resolved_rights(const RightsManifest& m, std::string_view rel,
                             const RightsEntry** entry_out) {
    const RightsEntry* e = resolve_entry(m.entries, rel);
    if (entry_out != nullptr) *entry_out = e;
    return e != nullptr ? e->rights : m.default_rights;
}

/* The attribution record that covers an entry: an exact component, licence or
 * path match carrying non-empty attribution text. */
const RightsEntry* find_attribution_record(const RightsManifest& m, const RightsEntry& e) {
    for (const RightsEntry& a : m.attributions) {
        if (a.attribution.empty()) continue;
        if (!e.component.empty() && a.component == e.component) return &a;
        if (!e.license.empty() && a.license == e.license) return &a;
        if (!e.path.empty() && a.path == e.path) return &a;
    }
    return nullptr;
}

bool attribution_covered(const RightsManifest& m, const RightsEntry& e) {
    if (!e.attribution.empty()) return true;
    return find_attribution_record(m, e) != nullptr;
}

/* Merge the covering record into the entry so the emitted NOTICE and
 * attribution JSON describe the real attribution, never an empty prefix. */
RightsEntry resolved_attribution(const RightsManifest& m, RightsEntry e) {
    if (const RightsEntry* a = find_attribution_record(m, e); a != nullptr) {
        if (e.attribution.empty()) e.attribution = a->attribution;
        if (e.component.empty()) e.component = a->component;
        if (e.license.empty()) e.license = a->license;
    }
    return e;
}

bool is_quarantine_marker_name(std::string_view name) {
    const std::string lower = to_lower_str(name);
    return name == "QUARANTINE" || lower == ".quarantine" || ends_with(lower, ".quarantine");
}

/* ===========================================================================
 * SUP-09: high-confidence secret scan
 * ========================================================================= */

double shannon_entropy(std::string_view s) {
    if (s.empty()) return 0.0;
    std::array<std::size_t, 256> counts{};
    for (const char c : s) ++counts[static_cast<unsigned char>(c)];
    double h = 0.0;
    const double n = static_cast<double>(s.size());
    for (const std::size_t c : counts) {
        if (c == 0) continue;
        const double p = static_cast<double>(c) / n;
        h -= p * std::log2(p);
    }
    return h;
}

bool token_byte(char c) {
    const unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) != 0 || c == '_' || c == '-' || c == '.' || c == '+' || c == '/' || c == '=';
}

/* A provider-prefixed body is a secret only when it is long, mixed and
 * high-entropy. This keeps "sk-lookup-unavailable" (a task id) and other
 * word-like tails out of the report. */
bool high_confidence_body(std::string_view body, std::size_t min_len) {
    if (body.size() < min_len) return false;
    if (shannon_entropy(body) < 3.5) return false;
    bool digit = false;
    bool alpha = false;
    for (const char c : body) {
        if (std::isdigit(static_cast<unsigned char>(c)) != 0) digit = true;
        if (std::isalpha(static_cast<unsigned char>(c)) != 0) alpha = true;
    }
    return digit && alpha;
}

/* Provider prefixes come from the shared family table
 * (include/cyber/secret_families.hpp) so this scanner and the V58 agent-config
 * auditor cannot drift apart. The comment above kPrefixRules documents why
 * the export body floor is longer than the audit floor. */

constexpr std::array<std::string_view, 15> kSecretNames = {
    "SECRET", "TOKEN", "PASSWORD", "PASSWD", "API_KEY", "APIKEY", "PRIVATE_KEY",
    "ACCESS_KEY", "AUTH_TOKEN", "ACCESS_TOKEN", "CREDENTIAL", "CLIENT_SECRET",
    "SIGNING_KEY", "ENCRYPTION_KEY", "MASTER_KEY",
};

/* Split an identifier into upper-cased word components on non-alphanumerics,
 * digit runs and camelCase boundaries:
 *   kv_per_token -> [KV, PER, TOKEN]   apiKey   -> [API, KEY]
 *   tokenizer    -> [TOKENIZER]        tokens_per_second -> [TOKENS, PER, SECOND]
 * A secret name is matched against these components, never against the raw
 * substring, so `TOKEN` cannot match inside `TOKENIZER` or `TOKENS`. */
std::vector<std::string> identifier_components(std::string_view id) {
    std::vector<std::string> out;
    std::string cur;
    auto flush = [&] {
        if (cur.empty()) return;
        for (char& c : cur) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        out.push_back(cur);
        cur.clear();
    };
    for (std::size_t k = 0; k < id.size(); ++k) {
        const char c = id[k];
        const unsigned char u = static_cast<unsigned char>(c);
        if (std::isalnum(u) == 0) {
            flush();
            continue;
        }
        const bool upper = std::isupper(u) != 0;
        const bool digit = std::isdigit(u) != 0;
        if (!cur.empty()) {
            const char p = cur.back();
            const bool prev_upper = std::isupper(static_cast<unsigned char>(p)) != 0;
            const bool prev_lower = std::islower(static_cast<unsigned char>(p)) != 0;
            const bool prev_digit = std::isdigit(static_cast<unsigned char>(p)) != 0;
            const bool next_lower =
                k + 1 < id.size() &&
                std::islower(static_cast<unsigned char>(id[k + 1])) != 0;
            /* lower->Upper, digit<->alpha, and the APIKey -> API|Key split. */
            if ((upper && (prev_lower || prev_digit)) ||
                (upper && prev_upper && next_lower) || (digit && !prev_digit) ||
                (!digit && prev_digit)) {
                flush();
            }
        }
        cur.push_back(c);
    }
    flush();
    return out;
}

/* True only when `name` is a whole component sequence of `identifier`.
 * A multi-word name (API_KEY, CLIENT_SECRET, AUTH_TOKEN, ACCESS_TOKEN) is
 * specific enough to match beside qualifiers (`my_api_key`).  A single-word
 * name (TOKEN, SECRET, PASSWORD) must be the *entire* identifier - otherwise
 * `kv_per_token`, `per_token`, `token_count` and `token_budget` would all be
 * mistaken for credentials. */
bool identifier_has_secret_name(std::string_view identifier, std::string_view name) {
    const std::vector<std::string> id = identifier_components(identifier);
    const std::vector<std::string> nm = identifier_components(name);
    if (id.empty() || nm.empty() || nm.size() > id.size()) return false;
    for (std::size_t start = 0; start + nm.size() <= id.size(); ++start) {
        bool same = true;
        for (std::size_t j = 0; j < nm.size(); ++j) {
            if (id[start + j] != nm[j]) {
                same = false;
                break;
            }
        }
        if (!same) continue;
        if (nm.size() >= 2 || id.size() == 1) return true;
    }
    return false;
}

bool identifier_byte(char c) {
    const unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) != 0 || c == '_';
}

/* The identifier surrounding a candidate match is the maximal run of
 * [A-Za-z0-9_] bytes.  Extending on both sides is what makes `TOKEN` inside
 * `kv_per_token` or `TOKENS` resolve to the full identifier before the
 * component test runs. */
bool secret_name_is_whole_word(std::string_view line, std::size_t pos, std::size_t len) {
    std::size_t begin = pos;
    while (begin > 0 && identifier_byte(line[begin - 1])) --begin;
    std::size_t end = pos + len;
    while (end < line.size() && identifier_byte(line[end])) ++end;
    return identifier_has_secret_name(line.substr(begin, end - begin), line.substr(pos, len));
}

/* Harness diagnostic vocabulary, not credentials: a value that starts with
 * the RED-token convention ("RED:") or one of its typed siblings
 * ("NODATA:", "EREJECT:", "EDENY_") is a machine-readable verdict label.
 * Only the exact uppercase prefix counts - the convention is uppercase - and
 * only at position 0, so a real secret that merely contains "RED" somewhere
 * in its body is still scanned. */
bool is_harness_label(std::string_view value) {
    static constexpr std::array<std::string_view, 4> kLabels = {
        "RED:", "NODATA:", "EREJECT:", "EDENY_",
    };
    for (const std::string_view label : kLabels) {
        if (value.rfind(label, 0) == 0) return true;
    }
    return false;
}

bool looks_like_env_lookup(std::string_view value) {
    const std::string lower = to_lower_str(value);
    static const char* kNotAValue[] = {
        "getenv(", "environ", "${", "process.env", "os.getenv", "std::getenv",
        "<", "(", "%s", "...",
    };
    for (const char* needle : kNotAValue) {
        if (lower.find(needle) != std::string::npos) return true;
    }
    return false;
}

/* The one value policy for a secret-named assignment, shared by the line-local
 * and the bounded multiline form: a real credential value starts with a body
 * character, is at least 24 bytes, is not a harness verdict label or an
 * environment lookup, and is long/mixed/high-entropy.  The entropy floor is
 * 3.5, the same floor V58's assignment rule uses. */
bool assignment_value_is_secret(std::string_view value) {
    const bool starts_like_secret =
        !value.empty() &&
        (std::isalnum(static_cast<unsigned char>(value.front())) != 0 ||
         value.front() == '_');
    return value.size() >= 24 && starts_like_secret && !is_harness_label(value) &&
           !looks_like_env_lookup(value) && high_confidence_body(value, 24);
}

void scan_line_for_secrets(std::string_view line, std::size_t lineno,
                           std::vector<TokenHit>& hits, const std::string& rel) {
    /* 1. Provider-prefixed tokens. */
    for (const cyber::secret_families::PrefixRule& rule :
         cyber::secret_families::kPrefixRules) {
        std::size_t pos = 0;
        while ((pos = line.find(rule.prefix, pos)) != std::string_view::npos) {
            std::size_t end = pos + rule.prefix.size();
            while (end < line.size() && token_byte(line[end])) ++end;
            const std::string_view body = line.substr(pos + rule.prefix.size(),
                                                      end - pos - rule.prefix.size());
            if (high_confidence_body(body, rule.min_body_export)) {
                hits.push_back(TokenHit{rel, lineno, "SECRET:provider-token:" + std::string(rule.prefix)});
                break;
            }
            pos = end > pos ? end : pos + 1;
        }
    }

    /* 2. JWT: eyJ header, base64url segments, at least two dots. */
    {
        std::size_t pos = 0;
        while ((pos = line.find("eyJ", pos)) != std::string_view::npos) {
            std::size_t end = pos;
            while (end < line.size() && (token_byte(line[end]) || line[end] == '.')) ++end;
            const std::string_view jwt = line.substr(pos, end - pos);
            const std::size_t dots = static_cast<std::size_t>(std::count(jwt.begin(), jwt.end(), '.'));
            if (jwt.size() >= 60 && dots >= 2 && shannon_entropy(jwt) >= 3.5) {
                hits.push_back(TokenHit{rel, lineno, "SECRET:jwt"});
                break;
            }
            pos = end > pos ? end : pos + 1;
        }
    }

    /* 3. Hard-coded secret assignment: NAME = "high-entropy-value". */
    {
        std::string upper = to_lower_str(line);
        for (char& c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        for (const std::string_view name : kSecretNames) {
            std::size_t pos = 0;
            while ((pos = upper.find(name, pos)) != std::string::npos) {
                if (!secret_name_is_whole_word(line, pos, name.size())) {
                    pos = pos + 1;
                    continue;
                }
                std::size_t i = pos + name.size();
                while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i])) != 0) ++i;
                if (i >= line.size() || (line[i] != '=' && line[i] != ':')) {
                    pos = i;
                    continue;
                }
                ++i;
                while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i])) != 0) ++i;
                const char quote = (i < line.size() && (line[i] == '"' || line[i] == '\'')) ? line[i] : '\0';
                if (quote != '\0') ++i;
                const std::size_t start = i;
                while (i < line.size()) {
                    const char c = line[i];
                    if (quote != '\0') {
                        if (c == quote) break;
                    } else if (std::isspace(static_cast<unsigned char>(c)) != 0 || c == ';' ||
                               c == ',' || c == ')' || c == '}') {
                        break;
                    }
                    ++i;
                }
                const std::string_view value = line.substr(start, i - start);
                /* A real credential value starts with a body character. The
                 * pattern table in sbom_cve_ac.cpp writes "private_key=" as a
                 * literal: the quote after '=' is a closing quote, so the text
                 * that follows starts with ',' - not a secret. */
                if (assignment_value_is_secret(value)) {
                    hits.push_back(TokenHit{rel, lineno, "SECRET:hardcoded-assignment:" +
                                                              std::string(name)});
                    break;
                }
                pos = i > pos ? i : pos + 1;
            }
        }
    }
}

/* Bounded multiline form of the assignment rule.  V58 allows the value to sit
 * up to two newlines below `token =`; the same bound applies here so a stray
 * `token =` can never be joined to a quote far below it.  Only the value is
 * carried forward - never the whole file - so the scan stays streaming. */
struct PendingAssignment {
    std::string name;
    std::size_t lineno = 0;
    char quote = '\0';
    int lines_left = 0;
};

constexpr int kMaxValueLookaheadLines = 2;

/* True when this line opens a secret-named assignment whose value did not
 * complete on the line (`token =` or `token = "`).  A line with a complete
 * value is already handled by scan_line_for_secrets. */
bool pending_assignment_opener(std::string_view line, PendingAssignment& out) {
    std::string upper = to_lower_str(line);
    for (char& c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    for (const std::string_view name : kSecretNames) {
        std::size_t pos = 0;
        while ((pos = upper.find(name, pos)) != std::string::npos) {
            if (!secret_name_is_whole_word(line, pos, name.size())) {
                pos = pos + 1;
                continue;
            }
            std::size_t i = pos + name.size();
            while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i])) != 0) ++i;
            if (i >= line.size() || (line[i] != '=' && line[i] != ':')) {
                pos = i;
                continue;
            }
            ++i;
            while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i])) != 0) ++i;
            if (i >= line.size()) {
                out.name.assign(name);
                out.quote = '\0';
                out.lines_left = kMaxValueLookaheadLines;
                return true;
            }
            const char c = line[i];
            if ((c == '"' || c == '\'') && line.find(c, i + 1) == std::string_view::npos) {
                out.name.assign(name);
                out.quote = c;
                out.lines_left = kMaxValueLookaheadLines;
                return true;
            }
            pos = i;
        }
    }
    return false;
}

/* Extract the first value token on a continuation line.  A quote opened on
 * the assignment line is honoured; otherwise an optional leading quote is
 * accepted.  No value crosses more than one line. */
bool continuation_value(std::string_view line, const PendingAssignment& pending,
                        std::string_view& value) {
    std::size_t i = 0;
    while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i])) != 0) ++i;
    char quote = pending.quote;
    if (quote == '\0' && i < line.size() && (line[i] == '"' || line[i] == '\'')) {
        quote = line[i];
        ++i;
    }
    const std::size_t start = i;
    if (quote != '\0') {
        const std::size_t close = line.find(quote, i);
        if (close == std::string_view::npos) return false;
        value = line.substr(start, close - start);
    } else {
        while (i < line.size()) {
            const char c = line[i];
            if (std::isspace(static_cast<unsigned char>(c)) != 0 || c == ';' || c == ',' ||
                c == ')' || c == '}') {
                break;
            }
            ++i;
        }
        value = line.substr(start, i - start);
    }
    return !value.empty();
}

/* A real PEM header line (leading indentation allowed) is itself a pre-flight
 * refusal: a private key must never be exported even if its body was elided.
 * A code string literal such as b.add_pem("...", "-----BEGIN PRIVATE KEY-----")
 * is not a header line (it does not start the line), so scanner source that
 * merely names the marker is not mistaken for key material. */
bool is_pem_header_line(std::string_view line) {
    std::size_t i = 0;
    while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i])) != 0) ++i;
    return line.substr(i).rfind("-----BEGIN", 0) == 0 &&
           line.find("PRIVATE KEY-----", i) != std::string_view::npos;
}

void scan_file_for_secrets(const fs::path& file, const std::string& rel,
                           std::vector<TokenHit>& hits) {
    std::ifstream ifs(file);
    if (!ifs) return;
    std::string line;
    std::size_t lineno = 0;
    bool in_pem = false;
    bool pem_body = false;
    bool pem_header_hit = false;
    PendingAssignment pending;
    while (std::getline(ifs, line)) {
        ++lineno;
        if (!in_pem && is_pem_header_line(line)) {
            pending = PendingAssignment{};
            in_pem = true;
            pem_body = false;
            pem_header_hit = true;
            hits.push_back(TokenHit{rel, lineno, "SECRET:pem-private-key-header"});
            continue;
        }
        if (in_pem) {
            if (line.find("-----END") != std::string::npos) {
                if (pem_body && !pem_header_hit) {
                    hits.push_back(TokenHit{rel, lineno, "SECRET:pem-private-key"});
                }
                in_pem = false;
                pem_body = false;
                pem_header_hit = false;
                continue;
            }
            std::size_t b64 = 0;
            for (const char c : line) {
                if (std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '+' || c == '/' || c == '=') ++b64;
                else break;
            }
            if (b64 >= 32) pem_body = true;
            continue;
        }

        /* Continue a `token =` assignment for at most two following lines. */
        if (pending.lines_left > 0) {
            std::string_view value;
            if (continuation_value(line, pending, value) && assignment_value_is_secret(value)) {
                hits.push_back(TokenHit{rel, pending.lineno, "SECRET:hardcoded-assignment:" +
                                                                 pending.name});
                pending.lines_left = 0;
            } else {
                --pending.lines_left;
            }
        }

        scan_line_for_secrets(line, lineno, hits, rel);

        if (pending.lines_left <= 0) {
            PendingAssignment next;
            if (pending_assignment_opener(line, next)) {
                next.lineno = lineno;
                pending = next;
            }
        }
    }
    /* Unterminated PEM block with a body is still a leak. */
    if (in_pem && pem_body && !pem_header_hit) {
        hits.push_back(TokenHit{rel, lineno, "SECRET:pem-private-key"});
    }
}

/* Stable pattern class for a hit label.  This is the only secret descriptor a
 * receipt or refusal ever carries: never the matched bytes. */
std::string secret_class_name(std::string_view label) {
    if (label.find("pem") != std::string_view::npos) return "private_key";
    if (label.find("subq") != std::string_view::npos) return "subq_key";
    if (label.find(":sk") != std::string_view::npos) return "api_key";
    if (label.find("ghp") != std::string_view::npos ||
        label.find("gho") != std::string_view::npos ||
        label.find("github") != std::string_view::npos) {
        return "github_token";
    }
    if (label.find("AKIA") != std::string_view::npos) return "aws_key";
    if (label.find("xox") != std::string_view::npos) return "slack_token";
    if (label.find("AIza") != std::string_view::npos) return "google_key";
    if (label.find("bearer") != std::string_view::npos) return "bearer_token";
    if (label.find("jwt") != std::string_view::npos) return "jwt";
    return "credential";
}

/* The fortress shape scanner is the shared authority for the credential
 * shapes the spinout heuristic does not cover (Bearer, Google AIza, the full
 * Slack family).  Its shape detector is deliberately permissive, so a span is
 * only promoted to a spinout hit when the body also passes the same
 * length/entropy confidence test used above; a short prose look-alike stays
 * clean.  Offsets are converted to a line number and no bytes are retained. */
void scan_file_for_fortress_secrets(const fs::path& file, const std::string& rel,
                                    std::vector<TokenHit>& hits) {
    std::string text;
    if (!read_file_bounded(file, text)) return;
    const cyber::fortress::SecretScanReport rep = cyber::fortress::scan_secrets(text);
    for (const cyber::fortress::SecretSpan& span : rep.spans) {
        std::string_view token = std::string_view(text).substr(span.offset, span.length);
        std::size_t min_body = 8;
        std::string label;
        switch (span.kind) {
            case cyber::fortress::SecretKind::BearerToken:
                label = "SECRET:bearer-token";
                break;
            case cyber::fortress::SecretKind::GoogleKey:
                label = "SECRET:provider-token:AIza";
                token.remove_prefix(token.size() >= 4 ? 4 : token.size());
                break;
            case cyber::fortress::SecretKind::SlackToken:
                label = "SECRET:provider-token:xox";
                break;
            default:
                continue;
        }
        if (!high_confidence_body(token, min_body)) continue;
        const std::size_t line = static_cast<std::size_t>(
            std::count(text.begin(), text.begin() + static_cast<std::ptrdiff_t>(span.offset), '\n')) + 1;
        hits.push_back(TokenHit{rel, line, label});
    }
}

} // namespace

std::string compute_hardware_fingerprint(std::string_view machine_id,
                                         std::string_view cpu_model) {
    std::string combined;
    combined.reserve(machine_id.size() + cpu_model.size() + 1);
    combined.append(machine_id);
    combined.push_back(':');
    combined.append(cpu_model);
    return cyber::core::sha256_hex(combined);
}

std::string sign_license_payload(const LicensePayload& payload,
                                 std::string_view secret_key) {
    return cyber::core::hmac_sha256_hex(secret_key, canonical_license_body(payload));
}

bool verify_offline_license(const LicensePayload& payload,
                            std::string_view current_hw_fingerprint,
                            uint64_t now_epoch_sec,
                            std::string_view verify_key,
                            std::string& out_reason) {
    if (payload.license_id.empty() || payload.signature_hex.empty()) {
        out_reason = "missing-license-fields";
        return false;
    }
    if (payload.expires_epoch_sec < now_epoch_sec) {
        out_reason = "license-expired";
        return false;
    }
    if (payload.hardware_fingerprint_sha256 != current_hw_fingerprint) {
        out_reason = "hardware-fingerprint-mismatch";
        return false;
    }
    const std::string expected = sign_license_payload(payload, verify_key);
    if (payload.signature_hex != expected) {
        out_reason = "invalid-offline-signature";
        return false;
    }
    out_reason = "ok";
    return true;
}

std::vector<TokenHit> scan_tree_for_tokens(const std::string& root_dir,
                                           const std::vector<std::string>& forbidden_tokens) {
    std::vector<TokenHit> hits;
    if (forbidden_tokens.empty() || !fs::exists(root_dir)) {
        return hits;
    }

    std::vector<std::string> lower_tokens;
    lower_tokens.reserve(forbidden_tokens.size());
    for (const auto& t : forbidden_tokens) {
        if (!t.empty()) {
            lower_tokens.push_back(to_lower_str(t));
        }
    }

    std::error_code ec;
    for (auto it = fs::recursive_directory_iterator(root_dir, ec);
         it != fs::recursive_directory_iterator(); it.increment(ec)) {
        if (ec || !it->is_regular_file()) continue;
        if (!is_text_scannable(it->path())) continue;

        std::ifstream ifs(it->path());
        if (!ifs) continue;

        const std::string rel = fs::relative(it->path(), root_dir, ec).generic_string();
        if (is_generated_rel_path(rel)) {
            if (it->is_directory()) it.disable_recursion_pending();
            continue;
        }
        std::string line;
        size_t lineno = 0;
        while (std::getline(ifs, line)) {
            ++lineno;
            const std::string lower_line = to_lower_str(line);
            for (size_t ti = 0; ti < lower_tokens.size(); ++ti) {
                if (lower_line.find(lower_tokens[ti]) != std::string::npos) {
                    hits.push_back(TokenHit{rel, lineno, forbidden_tokens[ti]});
                }
            }
        }
    }
    return hits;
}

SpinoutReport export_private_product(const std::string& src_root,
                                     const std::string& out_dir,
                                     const SpinoutConfig& cfg) {
    SpinoutReport rep;
    std::error_code ec;

    if (!fs::exists(src_root, ec)) {
        rep.success = false;
        rep.error_code = "IO_ERROR";
        rep.detail = "Source root does not exist: " + src_root;
        return rep;
    }

    /* The bundle is assembled in a sibling staging directory and only renamed
     * into place after every gate passes. A refused export therefore leaves
     * zero exported bytes at out_dir - not even a partial tree. */
    std::string out_norm = out_dir;
    while (out_norm.size() > 1 && out_norm.back() == '/') out_norm.pop_back();
    const fs::path out_path(out_norm);
    fs::path staging = out_path;
    staging += ".staging";

    fs::remove_all(out_path, ec);
    ec.clear();
    fs::remove_all(staging, ec);
    ec.clear();
    const fs::path receipt_path(std::string(out_norm) + ".receipt.json");
    fs::remove(receipt_path, ec);
    ec.clear();
    fs::create_directories(staging, ec);
    if (ec) {
        rep.success = false;
        rep.error_code = "IO_ERROR";
        rep.detail = "Failed to create staging directory: " + staging.string();
        return rep;
    }

    std::vector<std::string> copied;
    std::vector<std::string> quarantine_markers;
    std::map<BundleRights, std::size_t> rights_counts;

    /* Receipt state.  Every refusal path emits the same machine-readable
     * receipt as an accepted bundle; only `allowed` and the reason list
     * differ.  The receipt never carries matched secret bytes. */
    std::vector<std::string> rcpt_quarantined;
    std::vector<std::pair<std::string, std::string>> rcpt_secrets; /* file, class */
    bool rcpt_attribution_complete = false;
    std::vector<std::string> rcpt_reasons;
    std::string rcpt_manifest_sha;
    std::string rcpt_bundle_sha;

    auto rights_counts_json = [&]() {
        std::string out;
        bool first = true;
        for (const BundleRights rights : {BundleRights::OwnerAuthorized, BundleRights::Permissive,
                                          BundleRights::ThirdParty, BundleRights::Copyleft,
                                          BundleRights::UnknownQuarantine}) {
            if (!first) out += ',';
            first = false;
            out += "\"";
            out += bundle_rights_name(rights);
            out += "\":";
            out += std::to_string(rights_counts[rights]);
        }
        return out;
    };

    auto build_receipt = [&](bool allowed) {
        std::string quarantined_json;
        for (std::size_t i = 0; i < rcpt_quarantined.size(); ++i) {
            if (i != 0) quarantined_json += ',';
            quarantined_json += "\"" + json_escape(rcpt_quarantined[i]) + "\"";
        }
        std::string secrets_json;
        for (std::size_t i = 0; i < rcpt_secrets.size(); ++i) {
            if (i != 0) secrets_json += ',';
            secrets_json += "{\"file\":\"" + json_escape(rcpt_secrets[i].first) +
                            "\",\"class\":\"" + json_escape(rcpt_secrets[i].second) + "\"}";
        }
        std::string reasons_json;
        for (std::size_t i = 0; i < rcpt_reasons.size(); ++i) {
            if (i != 0) reasons_json += ',';
            reasons_json += "\"" + json_escape(rcpt_reasons[i]) + "\"";
        }
        std::string receipt = "{\"schema\":\"sup09-spinout-receipt.v1\",\"allowed\":";
        receipt += allowed ? "true" : "false";
        receipt += ",\"verdict\":\"";
        receipt += allowed ? "OK" : "RED";
        receipt += "\",\"files_checked\":";
        receipt += std::to_string(copied.size());
        receipt += ",\"files_total\":";
        receipt += std::to_string(copied.size());
        receipt += ",\"quarantined\":[";
        receipt += quarantined_json;
        receipt += "],\"secrets\":[";
        receipt += secrets_json;
        receipt += "],\"attribution_complete\":";
        receipt += rcpt_attribution_complete ? "true" : "false";
        receipt += ",\"reasons\":[";
        receipt += reasons_json;
        receipt += "],\"rights_manifest_sha256\":\"";
        receipt += rcpt_manifest_sha;
        receipt += "\",\"bundle_sha256\":\"";
        receipt += rcpt_bundle_sha;
        receipt += "\",\"counts\":{";
        receipt += rights_counts_json();
        receipt += "}}\n";
        return receipt;
    };

    auto write_receipt = [&](const fs::path& p, bool allowed) {
        std::ofstream ofs(p, std::ios::binary);
        ofs << build_receipt(allowed);
        ofs.flush();
        return static_cast<bool>(ofs);
    };

    /* The rights manifest is read before anything is copied: a malformed or
     * unknown-schema manifest is a fail-closed configuration error. */
    const RightsManifest manifest = load_rights_manifest(src_root);
    if (!manifest.error.empty()) {
        fs::remove_all(staging, ec);
        rep.success = false;
        rep.error_code = "SUP09_RIGHTS_MANIFEST_ERROR";
        rep.detail = manifest.error;
        rep.files_refused = 1;
        rcpt_reasons.push_back("RED:rights-denied:manifest:" + manifest.error);
        (void)write_receipt(receipt_path, false);
        return rep;
    }

    static const char* kExportRoots[] = {"include", "src", "packs", "gui"};
    for (const char* sub : kExportRoots) {
        const fs::path sub_src = fs::path(src_root) / sub;
        if (!fs::exists(sub_src, ec)) continue;

        for (auto it = fs::recursive_directory_iterator(sub_src, ec);
             it != fs::recursive_directory_iterator(); it.increment(ec)) {
            if (ec) break;
            const std::string rel = fs::relative(it->path(), src_root, ec).generic_string();
            if (should_strip(rel, cfg.strip_rel_paths)) {
                if (it->is_regular_file()) {
                    ++rep.files_stripped;
                }
                if (it->is_directory()) {
                    it.disable_recursion_pending();
                }
                continue;
            }
            /* A symlink is an unmeasured edge out of the product tree: the
             * target's content would be exported under a product path. */
            if (it->is_symlink()) {
                fs::remove_all(staging, ec);
                rep.success = false;
                rep.error_code = "SUP09_SYMLINK_DENY";
                rep.detail = "NODATA:symlink-in-export-tree:" + rel;
                rep.files_refused = 1;
                rcpt_reasons.push_back("RED:rights-denied:symlink:" + rel);
                (void)write_receipt(receipt_path, false);
                return rep;
            }
            if (it->is_directory() && is_generated_rel_path(rel)) {
                it.disable_recursion_pending();
                continue;
            }
            if (it->is_regular_file()) {
                if (is_generated_rel_path(rel)) continue;
                /* QUARANTINE markers are never shipped; they poison what they
                 * name so the rights gate below can deny it. */
                if (is_quarantine_marker_name(it->path().filename().string())) {
                    std::string covered = rel;
                    const std::string lower = to_lower_str(it->path().filename().string());
                    if (ends_with(lower, ".quarantine")) {
                        covered.resize(covered.size() - std::string(".quarantine").size());
                    } else {
                        covered = fs::path(rel).parent_path().generic_string();
                    }
                    quarantine_markers.push_back(covered);
                    continue;
                }
                const fs::path dst = staging / rel;
                fs::create_directories(dst.parent_path(), ec);
                fs::copy_file(it->path(), dst, fs::copy_options::overwrite_existing, ec);
                if (!ec) {
                    copied.push_back(rel);
                } else {
                    fs::remove_all(staging, ec);
                    rep.success = false;
                    rep.error_code = "IO_ERROR";
                    rep.detail = "Failed to stage file: " + rel;
                    return rep;
                }
            }
        }
    }

    /* Deterministic order: the emitted manifest SHA must not depend on
     * directory iteration order. */
    std::sort(copied.begin(), copied.end());

    /* Refusal helper: no bundle is published, no exported byte remains.  A
     * sidecar receipt records the machine-readable verdict outside out_dir. */
    auto refuse = [&](std::string code, std::string detail, std::size_t refused) {
        std::error_code rec;
        fs::remove_all(staging, rec);
        rep.success = false;
        rep.error_code = std::move(code);
        rep.detail = std::move(detail);
        rep.files_copied = 0;
        rep.files_refused = refused;
        rep.manifest_sha256.clear();
        rep.bundle_sha256.clear();
        (void)write_receipt(receipt_path, false);
        return rep;
    };

    /* ---- SUP-09 gate 1: rights classification + quarantine deny ---------- */
    std::vector<std::string> quarantined;
    std::vector<std::pair<std::string, RightsEntry>> attributed;
    std::vector<std::string> copyleft_files;
    std::vector<std::string> non_copyleft_files;
    for (const std::string& rel : copied) {
        const RightsEntry* entry = nullptr;
        const BundleRights rights = resolved_rights(manifest, rel, &entry);
        ++rights_counts[rights];
        bool quarantined_path = rights == BundleRights::UnknownQuarantine;
        for (const std::string& marker : quarantine_markers) {
            if (marker.empty() || path_prefix_match(rel, marker)) quarantined_path = true;
        }
        if (quarantined_path) {
            quarantined.push_back(rel);
            continue;
        }
        if (rights == BundleRights::Copyleft) {
            copyleft_files.push_back(rel);
        } else {
            non_copyleft_files.push_back(rel);
        }
        if (rights_needs_attribution(rights, manifest.strict_attribution)) {
            RightsEntry e = entry != nullptr ? *entry : RightsEntry{};
            e.path = rel;
            e.rights = rights;
            attributed.emplace_back(rel, resolved_attribution(manifest, std::move(e)));
        }
    }
    if (!quarantined.empty()) {
        std::sort(quarantined.begin(), quarantined.end());
        rcpt_quarantined = quarantined;
        for (const std::string& rel : quarantined) {
            rep.leaked_hits.push_back(TokenHit{rel, 0, "RIGHTS:UnknownQuarantine"});
        }
        rcpt_reasons.push_back("RED:quarantine-export:files=" +
                               std::to_string(quarantined.size()) + ":first=" +
                               quarantined.front());
        return refuse("SUP09_QUARANTINE_DENY",
                      "NODATA:rights-quarantined:files=" + std::to_string(quarantined.size()) +
                          ":first=" + quarantined.front(),
                      quarantined.size());
    }

    /* ---- SUP-09 gate 2: copyleft boundary -------------------------------- */
    /* A GPL file may ship inside a GPL distribution, but it may not be mixed
     * into an otherwise closed/proprietary bundle.  A v2 manifest states the
     * target licence explicitly; a non-GPL target is closed to copyleft. */
    const bool gpl_target =
        manifest.strict_attribution
            ? to_lower_str(manifest.target_license).find("gpl") != std::string::npos
            : non_copyleft_files.empty();
    if (!copyleft_files.empty() &&
        (!non_copyleft_files.empty() || (manifest.strict_attribution && !gpl_target))) {
        std::sort(copyleft_files.begin(), copyleft_files.end());
        for (const std::string& rel : copyleft_files) {
            rep.leaked_hits.push_back(TokenHit{rel, 0, "RIGHTS:CopyleftBoundary"});
        }
        rcpt_reasons.push_back("RED:rights-denied:copyleft-into-non-gpl-target:files=" +
                               std::to_string(copyleft_files.size()) + ":target=" +
                               (manifest.target_license.empty() ? std::string("closed")
                                                                : manifest.target_license));
        return refuse("SUP09_COPYLEFT_BOUNDARY",
                      "NODATA:copyleft-boundary:copyleft=" +
                          std::to_string(copyleft_files.size()) + ":non_copyleft=" +
                          std::to_string(non_copyleft_files.size()) + ":first=" +
                          copyleft_files.front(),
                      copyleft_files.size());
    }

    /* ---- SUP-09 gate 3: third-party attribution ------------------------- */
    /* v2 requires a complete record per third-party input: licence id, source
     * uri and the sha256 the attribution is bound to. */
    auto sha256_shape = [](std::string_view s) {
        if (s.size() != 64) return false;
        for (const char c : s) {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
                return false;
            }
        }
        return true;
    };
    std::vector<std::string> unattributed;
    std::vector<std::string> unlicensed;
    std::vector<std::string> incomplete;
    for (const auto& [rel, entry] : attributed) {
        if (!attribution_covered(manifest, entry)) {
            unattributed.push_back(rel);
        } else if (entry.license.empty()) {
            /* Attribution text without a licence is not full attribution. */
            unlicensed.push_back(rel);
        } else if (manifest.strict_attribution &&
                   (entry.source_uri.empty() || !sha256_shape(entry.sha256))) {
            incomplete.push_back(rel);
        }
    }
    if (!unattributed.empty()) {
        std::sort(unattributed.begin(), unattributed.end());
        for (const std::string& rel : unattributed) {
            rep.leaked_hits.push_back(TokenHit{rel, 0, "ATTRIB:missing"});
        }
        rcpt_reasons.push_back("RED:rights-denied:attribution-missing:first=" +
                               unattributed.front());
        return refuse("SUP09_ATTRIBUTION_MISSING",
                      "NODATA:third-party-attribution-missing:files=" +
                          std::to_string(unattributed.size()) + ":first=" +
                          unattributed.front(),
                      unattributed.size());
    }
    if (!unlicensed.empty()) {
        std::sort(unlicensed.begin(), unlicensed.end());
        for (const std::string& rel : unlicensed) {
            rep.leaked_hits.push_back(TokenHit{rel, 0, "ATTRIB:missing-license"});
        }
        rcpt_reasons.push_back("RED:rights-denied:license-missing:first=" + unlicensed.front());
        return refuse("SUP09_LICENSE_MISSING",
                      "NODATA:third-party-license-missing:files=" +
                          std::to_string(unlicensed.size()) + ":first=" +
                          unlicensed.front(),
                      unlicensed.size());
    }
    if (!incomplete.empty()) {
        std::sort(incomplete.begin(), incomplete.end());
        for (const std::string& rel : incomplete) {
            rep.leaked_hits.push_back(TokenHit{rel, 0, "ATTRIB:incomplete"});
        }
        rcpt_reasons.push_back("RED:rights-denied:attribution-incomplete:first=" +
                               incomplete.front());
        return refuse("SUP09_ATTRIBUTION_INCOMPLETE",
                      "NODATA:third-party-attribution-incomplete:files=" +
                          std::to_string(incomplete.size()) + ":first=" +
                          incomplete.front(),
                      incomplete.size());
    }
    rcpt_attribution_complete = true;

    /* ---- existing CW_SPINOUT_LEAK scan ----------------------------------- */
    rep.leaked_hits = scan_tree_for_tokens(staging.string(), cfg.forbidden_tokens);
    if (!rep.leaked_hits.empty()) {
        rcpt_reasons.push_back("RED:rights-denied:forbidden-token:count=" +
                               std::to_string(rep.leaked_hits.size()));
        return refuse("CW_SPINOUT_LEAK",
                      "Detected " + std::to_string(rep.leaked_hits.size()) +
                          " leaked domain token(s)",
                      rep.leaked_hits.size());
    }

    /* ---- SUP-09 gate 4: secret scan ------------------------------------- */
    /* Two complementary detectors run over every exported text file: the
     * high-confidence provider/assignment heuristic and the shared fortress
     * shape scanner (Bearer, AIza and the full Slack family).  A hit is
     * recorded as {file, class}; the value is never stored or echoed. */
    std::vector<TokenHit> secret_hits;
    for (const std::string& rel : copied) {
        if (!is_text_scannable(fs::path(rel))) continue;
        scan_file_for_secrets(staging / rel, rel, secret_hits);
        scan_file_for_fortress_secrets(staging / rel, rel, secret_hits);
    }
    if (!secret_hits.empty()) {
        for (const TokenHit& hit : secret_hits) {
            const std::string cls = secret_class_name(hit.matched_token);
            bool seen = false;
            for (const auto& [f, c] : rcpt_secrets) {
                if (f != hit.rel_path) continue;
                /* One token can trip both the provider rule and the generic
                 * assignment rule; the provider class is the precise one. */
                if (c == cls || cls == "credential") { seen = true; break; }
            }
            if (!seen) {
                rcpt_secrets.emplace_back(hit.rel_path, cls);
                rcpt_reasons.push_back("RED:secret-scan:file=" + hit.rel_path +
                                       ":class=" + cls);
            }
        }
        /* The detail carries only the path, line and a kind label - never the
         * secret value itself. */
        rep.detail = "NODATA:secret-scan-hit:files=" + std::to_string(secret_hits.size()) +
                     ":first=" + secret_hits.front().rel_path + ":" +
                     std::to_string(secret_hits.front().line_number) + ":" +
                     secret_hits.front().matched_token;
        rep.leaked_hits = std::move(secret_hits);
        return refuse("SUP09_SECRET_SCAN_HIT", rep.detail, rep.leaked_hits.size());
    }

    /* ---- bundle manifests (only a bundle that passed every gate ships) -- */
    const fs::path marker_dir = staging / ".cyber";
    fs::create_directories(marker_dir, ec);
    if (ec) {
        return refuse("IO_ERROR", "Failed to create bundle manifest directory", copied.size());
    }

    std::string attribution_json =
        "{\"schema\":\"sup09-third-party-attribution.v1\",\"entries\":[";
    {
        bool first = true;
        for (const auto& [rel, entry] : attributed) {
            if (!first) attribution_json += ',';
            first = false;
            attribution_json += "{\"path\":\"" + json_escape(rel) + "\",\"component\":\"" +
                                json_escape(entry.component) + "\",\"license\":\"" +
                                json_escape(entry.license) + "\",\"source_uri\":\"" +
                                json_escape(entry.source_uri) + "\",\"sha256\":\"" +
                                json_escape(entry.sha256) + "\",\"attribution\":\"" +
                                json_escape(entry.attribution) + "\"}";
        }
        attribution_json += "]}\n";
    }

    std::string notice_text = "THIRD-PARTY NOTICES\n===================\n\n";
    if (attributed.empty()) {
        notice_text += "No third-party components are included in this bundle.\n";
    } else {
        for (const auto& [rel, entry] : attributed) {
            notice_text += entry.component.empty() ? rel : entry.component;
            notice_text += "\n  License: ";
            notice_text += entry.license.empty() ? "NODATA:license-absent" : entry.license;
            notice_text += "\n  File: ";
            notice_text += rel;
            notice_text += "\n  Attribution: ";
            notice_text += entry.attribution;
            notice_text += "\n\n";
        }
    }

    /* Per-file record: every exported file carries its SHA-256 and the rights
     * class that authorized it. This is what makes the bundle self-describing
     * and independently checkable. */
    struct FileRecord {
        std::string  rel;
        BundleRights rights = BundleRights::UnknownQuarantine;
        std::string  license;
        std::string  sha256;
    };
    std::vector<FileRecord> records;
    records.reserve(copied.size());
    for (const std::string& rel : copied) {
        std::string bytes;
        if (!read_file_bounded(staging / rel, bytes)) {
            return refuse("IO_ERROR", "Failed to hash exported file: " + rel, copied.size());
        }
        const RightsEntry* entry = nullptr;
        const BundleRights rights = resolved_rights(manifest, rel, &entry);
        records.push_back(FileRecord{rel, rights,
                                     entry != nullptr ? entry->license : std::string(),
                                     cyber::core::sha256_hex(bytes)});
    }

    std::string manifest_json =
        "{\"schema\":\"sup09-bundle-rights-manifest.v1\",\"default_rights\":\"";
    manifest_json += bundle_rights_name(manifest.default_rights);
    manifest_json += "\",\"files_total\":";
    manifest_json += std::to_string(copied.size());
    manifest_json += ",\"counts\":{";
    manifest_json += rights_counts_json();
    manifest_json += "},\"files\":[";
    {
        bool first = true;
        for (const FileRecord& r : records) {
            if (!first) manifest_json += ',';
            first = false;
            manifest_json += "{\"path\":\"" + json_escape(r.rel) + "\",\"rights\":\"";
            manifest_json += bundle_rights_name(r.rights);
            manifest_json += "\",\"license\":\"";
            manifest_json += json_escape(r.license);
            manifest_json += "\",\"sha256\":\"";
            manifest_json += r.sha256;
            manifest_json += "\"}";
        }
    }
    manifest_json += "]}\n";

    /* Attribution text is operator-supplied and enters the bundle for the
     * first time here. Scan it exactly like source before writing it. */
    {
        std::vector<TokenHit> generated_hits;
        auto scan_generated = [&](const std::string& text, const std::string& label) {
            std::istringstream iss(text);
            std::string line;
            std::size_t lineno = 0;
            while (std::getline(iss, line)) {
                ++lineno;
                scan_line_for_secrets(line, lineno, generated_hits, label);
            }
        };
        scan_generated(attribution_json, ".cyber/THIRD_PARTY_ATTRIBUTION.json");
        scan_generated(notice_text, ".cyber/NOTICE");
        if (!generated_hits.empty()) {
            rep.detail = "NODATA:secret-scan-hit:files=" +
                         std::to_string(generated_hits.size()) + ":first=" +
                         generated_hits.front().rel_path + ":" +
                         std::to_string(generated_hits.front().line_number) + ":" +
                         generated_hits.front().matched_token;
            rep.leaked_hits = std::move(generated_hits);
            return refuse("SUP09_SECRET_SCAN_HIT", rep.detail, rep.leaked_hits.size());
        }
        for (const std::string& token : cfg.forbidden_tokens) {
            if (token.empty()) continue;
            const std::string lower_token = to_lower_str(token);
            if (to_lower_str(attribution_json).find(lower_token) != std::string::npos ||
                to_lower_str(notice_text).find(lower_token) != std::string::npos) {
                rep.leaked_hits.push_back(TokenHit{".cyber/attribution", 0, token});
                return refuse("CW_SPINOUT_LEAK",
                              "Leaked domain token in generated attribution metadata", 1);
            }
        }
    }

    auto write_bundle_text = [](const fs::path& p, const std::string& text) {
        std::ofstream ofs(p, std::ios::binary);
        ofs << text;
        ofs.flush();
        return static_cast<bool>(ofs);
    };

    if (cfg.enforce_private_only &&
        !write_bundle_text(marker_dir / "PRIVATE_ONLY",
                           "visibility=PRIVATE_ONLY\nexport_policy=clean_commercial_spinout\n")) {
        return refuse("IO_ERROR", "Failed to write bundle marker", copied.size());
    }
    if (!write_bundle_text(marker_dir / "THIRD_PARTY_ATTRIBUTION.json", attribution_json) ||
        !write_bundle_text(marker_dir / "NOTICE", notice_text) ||
        !write_bundle_text(marker_dir / "RIGHTS_MANIFEST.json", manifest_json)) {
        return refuse("IO_ERROR", "Failed to write bundle manifest", copied.size());
    }

    const std::string manifest_sha256 = cyber::core::sha256_hex(manifest_json);

    /* Bundle digest: every regular file in the bundle except the receipt
     * itself, in sorted path order as "<rel>\0<file-sha256>\n". The receipt
     * can therefore bind the exact exported bytes without hashing itself. */
    std::vector<std::string> bundle_files;
    for (auto it = fs::recursive_directory_iterator(staging, ec);
         it != fs::recursive_directory_iterator(); it.increment(ec)) {
        if (ec) break;
        if (!it->is_regular_file()) continue;
        bundle_files.push_back(fs::relative(it->path(), staging, ec).generic_string());
    }
    std::sort(bundle_files.begin(), bundle_files.end());
    std::string bundle_payload;
    for (const std::string& rel : bundle_files) {
        std::string bytes;
        if (!read_file_bounded(staging / rel, bytes)) {
            return refuse("IO_ERROR", "Failed to hash bundle file: " + rel, copied.size());
        }
        bundle_payload += rel;
        bundle_payload.push_back('\0');
        bundle_payload += cyber::core::sha256_hex(bytes);
        bundle_payload.push_back('\n');
    }
    const std::string bundle_sha256 = cyber::core::sha256_hex(bundle_payload);

    rcpt_manifest_sha = manifest_sha256;
    rcpt_bundle_sha = bundle_sha256;
    const std::string receipt_json = build_receipt(true);
    if (!write_bundle_text(marker_dir / "SPINOUT_RECEIPT.json", receipt_json)) {
        return refuse("IO_ERROR", "Failed to write spinout receipt", copied.size());
    }

    /* Publish atomically. */
    fs::remove_all(out_path, ec);
    ec.clear();
    fs::rename(staging, out_path, ec);
    if (ec) {
        std::error_code rec;
        fs::remove_all(staging, rec);
        rep.success = false;
        rep.error_code = "IO_ERROR";
        rep.detail = "Failed to publish bundle to " + out_dir;
        rep.files_copied = 0;
        rep.files_refused = copied.size();
        rcpt_bundle_sha.clear();
        rcpt_manifest_sha.clear();
        rcpt_reasons.push_back("NODATA:io-error:publish-failed");
        (void)write_receipt(receipt_path, false);
        return rep;
    }

    (void)write_receipt(receipt_path, true);

    rep.success = true;
    rep.files_copied = copied.size();
    rep.files_refused = 0;
    rep.manifest_sha256 = manifest_sha256;
    rep.bundle_sha256 = bundle_sha256;
    rep.error_code = "OK";
    rep.detail = "Private commercial product exported with zero leaked tokens, "
                 "zero quarantine and full third-party attribution";
    return rep;
}

} // namespace cyber::license
