#include "cyber/domain_pack_abi_v2.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/sandbox.hpp"

#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

/*
 * Declarative domain-pack loader for CYBER_DOMAIN_PACK_ABI_V2 (Plan 31 §10.2,
 * Appendix G).
 *
 * Fail-closed order:
 *   1. the catalog bytes are bounded and strictly parsed;
 *   2. every pack is validated for required fields, ABI bounds, rights policy,
 *      isolation bits and mandatory exclusion globs;
 *   3. the C manifest is checked for abi_version/struct_size identity before
 *      any field is read (a one-bit size mismatch is a different ABI);
 *   4. runtime checks (offline fixture, toolchain confinement, write guard,
 *      secret preflight) each return a typed reason on the first violation.
 *
 * Nothing here guesses: an absent value is a typed error, never a default grant.
 */

namespace cyber::domain::v2 {
namespace {

namespace fs = std::filesystem;

constexpr const char* kMandatoryExcludedPrefixes[] = {
    "vendor", "venv", "node_modules", ".opencode/state/cwm",
};

struct IsolationFlagName {
    const char*  name;
    std::uint32_t bit;
};

constexpr IsolationFlagName kIsolationFlagNames[] = {
    {"REQUIRE_OFFLINE_FIXTURE", CYBER_ISO_REQUIRE_OFFLINE_FIXTURE},
    {"DENY_HOST_BLOCKDEV_WRITE", CYBER_ISO_DENY_HOST_BLOCKDEV_WRITE},
    {"DENY_LIVE_NET_ACTUATION", CYBER_ISO_DENY_LIVE_NET_ACTUATION},
    {"REQUIRE_HUMAN_CONSENT", CYBER_ISO_REQUIRE_HUMAN_CONSENT},
    {"NO_HOST_INSMOD", CYBER_ISO_NO_HOST_INSMOD},
    {"ENFORCE_SECRET_PREFLIGHT", CYBER_ISO_ENFORCE_SECRET_PREFLIGHT},
    {"DENY_PARENT_DIR_WRITES", CYBER_ISO_DENY_PARENT_DIR_WRITES},
};

constexpr const char* kRightsPolicyNames[] = {
    "QUARANTINE", "OPERATOR_OWNED", "PERMISSIVE_OSS", "COPYLEFT_GPL",
};

bool fail(std::string* err, const std::string& reason) {
    if (err != nullptr) *err = reason;
    return false;
}

void pass(std::string* err) {
    if (err != nullptr) err->clear();
}

std::string trim(std::string_view text) {
    std::size_t begin = 0;
    std::size_t end = text.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(text[begin])) != 0) ++begin;
    while (end > begin && std::isspace(static_cast<unsigned char>(text[end - 1])) != 0) --end;
    return std::string(text.substr(begin, end - begin));
}

std::vector<std::string> split_csv(std::string_view csv) {
    std::vector<std::string> out;
    std::size_t start = 0;
    for (;;) {
        const std::size_t comma = csv.find(',', start);
        std::string item =
            trim(csv.substr(start, comma == std::string_view::npos ? std::string_view::npos : comma - start));
        if (!item.empty()) out.push_back(std::move(item));
        if (comma == std::string_view::npos) break;
        start = comma + 1;
    }
    return out;
}

std::string join(const std::vector<std::string>& items, std::string_view sep) {
    std::string out;
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i != 0) out.append(sep);
        out.append(items[i]);
    }
    return out;
}

std::string lower(std::string text) {
    for (char& c : text) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return text;
}

bool has_dotdot(const fs::path& path) {
    for (const fs::path& part : path) {
        if (part == "..") return true;
    }
    return false;
}

/* Lexical containment: path == root or path lives below root.  Both sides are
 * normalised, so "a/b/../c" cannot masquerade as an inside path. */
bool path_under(const std::string& path, const std::string& root) {
    std::string p = fs::path(path).lexically_normal().string();
    std::string r = fs::path(root).lexically_normal().string();
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    while (r.size() > 1 && r.back() == '/') r.pop_back();
    if (r.empty()) return false;
    if (r == "/") return !p.empty() && p.front() == '/';
    if (p == r) return true;
    if (p.size() <= r.size()) return false;
    if (p.compare(0, r.size(), r) != 0) return false;
    return p[r.size()] == '/';
}

bool valid_toolchain_root(const std::string& root) {
    if (root.empty()) return false;
    const fs::path p(root);
    if (!p.is_absolute()) return false;
    if (has_dotdot(p)) return false;
    return p.lexically_normal() != fs::path("/");
}

bool valid_pack_id(std::string_view id) {
    if (id.size() < 5) return false;
    if (id[0] != 'P') return false;
    if (std::isdigit(static_cast<unsigned char>(id[1])) == 0) return false;
    if (std::isdigit(static_cast<unsigned char>(id[2])) == 0) return false;
    if (id[3] != ':') return false;
    for (const char c : id) {
        if (std::isspace(static_cast<unsigned char>(c)) != 0) return false;
    }
    return true;
}

bool is_block_device_arg(const std::string& arg) {
    static constexpr const char* kDevices[] = {
        "/dev/sd", "/dev/hd", "/dev/vd", "/dev/nvme", "/dev/mmcblk",
        "/dev/loop", "/dev/dm-", "/dev/disk/",
    };
    for (const char* prefix : kDevices) {
        if (arg.rfind(prefix, 0) == 0) return true;
    }
    return false;
}

/* One whitespace-free token reduced to the path it names: quotes stripped, a
 * leading `--flag=` dropped, a `-I/opt/x` style flag reduced to `/opt/x`. */
std::string path_of_token(std::string token) {
    if (token.size() >= 2 &&
        ((token.front() == '"' && token.back() == '"') ||
         (token.front() == '\'' && token.back() == '\''))) {
        token = token.substr(1, token.size() - 2);
    }
    const std::size_t eq = token.find('=');
    if (eq != std::string::npos && eq + 1 < token.size() && token[eq + 1] == '/') {
        token = token.substr(eq + 1);
    } else if (!token.empty() && token.front() == '-') {
        const std::size_t slash = token.find('/');
        if (slash != std::string::npos) token = token.substr(slash);
    }
    return token;
}

/*
 * Glob matcher: `*` stays inside one path segment, `**` crosses separators,
 * `?` matches one non-separator character.  Paths are short and globs are
 * small, so the simple recursive form is preferred over a compiled matcher.
 */
bool glob_match(std::string_view pattern, std::string_view text) {
    if (pattern.empty()) return text.empty();
    if (pattern.size() >= 2 && pattern[0] == '*' && pattern[1] == '*') {
        const std::string_view rest = pattern.substr(2);
        if (!rest.empty() && rest.front() == '/') {
            if (glob_match(rest.substr(1), text)) return true;
        }
        for (std::size_t i = 0; i <= text.size(); ++i) {
            if (glob_match(rest, text.substr(i))) return true;
        }
        return false;
    }
    if (pattern.front() == '*') {
        const std::string_view rest = pattern.substr(1);
        for (std::size_t i = 0; i <= text.size(); ++i) {
            if (i > 0 && text[i - 1] == '/') break;
            if (glob_match(rest, text.substr(i))) return true;
        }
        return false;
    }
    if (text.empty()) return false;
    if (pattern.front() == '?') {
        return text.front() != '/' && glob_match(pattern.substr(1), text.substr(1));
    }
    return pattern.front() == text.front() && glob_match(pattern.substr(1), text.substr(1));
}

std::string normalize_rel(std::string_view path) {
    std::string out(path);
    while (out.rfind("./", 0) == 0) out.erase(0, 2);
    while (!out.empty() && out.front() == '/') out.erase(0, 1);
    while (out.size() > 1 && out.back() == '/') out.pop_back();
    return out;
}

std::string json_escape(std::string_view text) {
    std::string out;
    for (const unsigned char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    return out;
}

std::string stages_to_json(const std::vector<PackStageV2>& stages) {
    std::string out = "[";
    for (std::size_t i = 0; i < stages.size(); ++i) {
        const PackStageV2& stage = stages[i];
        if (i != 0) out += ',';
        out += "{\"name\":\"" + json_escape(stage.name) + "\",\"argv\":[";
        for (std::size_t j = 0; j < stage.argv.size(); ++j) {
            if (j != 0) out += ',';
            out += '"' + json_escape(stage.argv[j]) + '"';
        }
        out += ']';
        if (!stage.on_ext.empty()) {
            out += ",\"on_ext\":[";
            for (std::size_t j = 0; j < stage.on_ext.size(); ++j) {
                if (j != 0) out += ',';
                out += '"' + json_escape(stage.on_ext[j]) + '"';
            }
            out += ']';
        }
        if (!stage.when_present.empty()) {
            out += ",\"when_present\":\"" + json_escape(stage.when_present) + '"';
        }
        if (stage.optional_nodata) out += ",\"optional_nodata\":true";
        out += '}';
    }
    out += ']';
    return out;
}

bool require_string(const json::Value& object, const char* key, std::string* out,
                    std::string* err) {
    if (!json::read_string(object, key, out)) {
        return fail(err, std::string("DOMAIN_PACK_V2_MISSING_FIELD:") + key);
    }
    return true;
}

bool require_strings(const json::Value& object, const char* key,
                     std::vector<std::string>* out, std::string* err) {
    if (!json::read_strings(object, key, out)) {
        return fail(err, std::string("DOMAIN_PACK_V2_MISSING_FIELD:") + key);
    }
    return true;
}

bool require_size(const json::Value& object, const char* key, std::size_t* out,
                  std::string* err) {
    if (!json::read_size(object, key, out)) {
        return fail(err, std::string("DOMAIN_PACK_V2_MISSING_FIELD:") + key);
    }
    return true;
}

/* Shared field validation for both the owning pack and the C manifest. */
bool validate_fields(std::string_view pack_id, std::string_view language_set,
                     std::string_view stages_json, std::string_view globs_csv,
                     std::string_view toolchain_csv, std::uint32_t rights,
                     std::uint32_t flags, std::uint64_t rss, std::uint32_t worktrees,
                     std::string* err) {
    if (pack_id.empty()) return fail(err, "DOMAIN_PACK_V2_MISSING_PACK_ID");
    if (!valid_pack_id(pack_id)) {
        return fail(err, "DOMAIN_PACK_V2_BAD_PACK_ID:" + std::string(pack_id));
    }
    if (language_set.empty()) return fail(err, "DOMAIN_PACK_V2_MISSING_LANGUAGE_SET");
    if (stages_json.empty()) return fail(err, "DOMAIN_PACK_V2_MISSING_STAGES");
    const json::ParseResult stages = json::parse(stages_json);
    if (!stages.ok || stages.value.kind != json::Value::Kind::Array ||
        stages.value.items.empty()) {
        return fail(err, "DOMAIN_PACK_V2_BAD_STAGES_JSON");
    }
    if (globs_csv.empty()) return fail(err, "DOMAIN_PACK_V2_MISSING_EXCLUDED_GLOBS");
    for (const char* required : kMandatoryExcludedPrefixes) {
        if (!excluded_globs_cover(globs_csv, required)) {
            return fail(err, std::string("DOMAIN_PACK_V2_EXCLUDED_GLOB_MISSING:") + required);
        }
    }
    if (rights > CYBER_RIGHTS_COPYLEFT_GPL) {
        return fail(err, "DOMAIN_PACK_V2_UNKNOWN_RIGHTS_POLICY:" + std::to_string(rights));
    }
    if ((flags & ~kAllIsolationFlags) != 0u) {
        return fail(err, "DOMAIN_PACK_V2_UNKNOWN_ISOLATION_FLAG:" + std::to_string(flags));
    }
    if (rss == 0 || rss > kMaxManifestRss) {
        return fail(err, "DOMAIN_PACK_V2_BAD_MAX_RSS:" + std::to_string(rss));
    }
    if (worktrees == 0 || worktrees > kMaxWorktrees) {
        return fail(err, "DOMAIN_PACK_V2_BAD_MAX_WORKTREES:" + std::to_string(worktrees));
    }
    for (const std::string& root : split_csv(toolchain_csv)) {
        if (!valid_toolchain_root(root)) {
            return fail(err, "DOMAIN_PACK_V2_TOOLCHAIN_ROOT_INVALID:" + root);
        }
    }
    pass(err);
    return true;
}

/* Flags that make certain argv tokens illegal by declaration. */
bool static_argv_allowed(const DomainPackV2& pack, std::string* err) {
    for (const PackStageV2& stage : pack.stages) {
        for (const std::string& arg : stage.argv) {
            if ((pack.isolation_flags & CYBER_ISO_NO_HOST_INSMOD) != 0u &&
                (arg == "insmod" || arg == "modprobe" || arg == "rmmod")) {
                return fail(err, "DOMAIN_PACK_FORBIDDEN_STAGE_ARGV:" + arg);
            }
            if ((pack.isolation_flags & CYBER_ISO_DENY_HOST_BLOCKDEV_WRITE) != 0u &&
                is_block_device_arg(arg)) {
                return fail(err, "DOMAIN_PACK_HOST_BLOCKDEV_WRITE:" + arg);
            }
            if ((pack.isolation_flags & CYBER_ISO_DENY_LIVE_NET_ACTUATION) != 0u &&
                arg.find("://") != std::string::npos) {
                return fail(err, "DOMAIN_PACK_LIVE_NET_ACTUATION:" + arg);
            }
        }
    }
    return true;
}

bool validate_pack(const DomainPackV2& pack, std::string* err) {
    if (!validate_fields(pack.pack_id, pack.language_set, pack.stages_json,
                         pack.excluded_globs_csv, pack.allowed_toolchain_roots_csv,
                         static_cast<std::uint32_t>(pack.rights_policy),
                         pack.isolation_flags, pack.max_rss_bytes, pack.max_worktrees,
                         err)) {
        return false;
    }
    if (pack.stages.empty()) return fail(err, "DOMAIN_PACK_V2_MISSING_STAGES");
    if (pack.stages.size() > kMaxStageCount) {
        return fail(err, "DOMAIN_PACK_V2_TOO_MANY_STAGES");
    }
    std::vector<std::string> names;
    for (const PackStageV2& stage : pack.stages) {
        if (stage.name.empty()) return fail(err, "DOMAIN_PACK_V2_BAD_FIELD:stages[].name");
        if (stage.argv.empty()) return fail(err, "DOMAIN_PACK_V2_BAD_FIELD:stages[].argv");
        if (std::find(names.begin(), names.end(), stage.name) != names.end()) {
            return fail(err, "DOMAIN_PACK_V2_DUPLICATE_STAGE:" + stage.name);
        }
        names.push_back(stage.name);
    }
    if (!static_argv_allowed(pack, err)) return false;
    pass(err);
    return true;
}

bool parse_stage(const json::Value& item, PackStageV2* stage, std::string* err) {
    if (item.kind != json::Value::Kind::Object) {
        return fail(err, "DOMAIN_PACK_V2_BAD_FIELD:stages[]");
    }
    if (!require_string(item, "name", &stage->name, err)) return false;
    if (stage->name.empty()) return fail(err, "DOMAIN_PACK_V2_BAD_FIELD:stages[].name");
    if (!require_strings(item, "argv", &stage->argv, err)) return false;
    if (stage->argv.empty()) return fail(err, "DOMAIN_PACK_V2_BAD_FIELD:stages[].argv");
    if (item.find("on_ext") != nullptr) {
        std::vector<std::string> on_ext;
        if (!json::read_strings(item, "on_ext", &on_ext)) {
            return fail(err, "DOMAIN_PACK_V2_BAD_FIELD:stages[].on_ext");
        }
        stage->on_ext = std::move(on_ext);
    }
    if (item.find("when_present") != nullptr) {
        if (!json::read_string(item, "when_present", &stage->when_present)) {
            return fail(err, "DOMAIN_PACK_V2_BAD_FIELD:stages[].when_present");
        }
    }
    if (item.find("optional_nodata") != nullptr) {
        if (!json::read_bool(item, "optional_nodata", &stage->optional_nodata)) {
            return fail(err, "DOMAIN_PACK_V2_BAD_FIELD:stages[].optional_nodata");
        }
    }
    return true;
}

bool parse_pack(const json::Value& item, const std::vector<std::string>& defaults,
                DomainPackV2* pack, std::string* err) {
    if (item.kind != json::Value::Kind::Object) {
        return fail(err, "DOMAIN_PACK_V2_BAD_FIELD:packs[]");
    }
    if (!require_string(item, "pack_id", &pack->pack_id, err)) return false;

    std::string rights;
    if (!require_string(item, "rights_policy", &rights, err)) return false;
    if (!parse_rights_policy(rights, &pack->rights_policy)) {
        return fail(err, "DOMAIN_PACK_V2_UNKNOWN_RIGHTS_POLICY:" + rights);
    }

    std::vector<std::string> flags;
    if (!require_strings(item, "isolation_flags", &flags, err)) return false;
    if (!parse_isolation_flags(flags, &pack->isolation_flags, err)) return false;

    std::vector<std::string> languages;
    if (!require_strings(item, "languages", &languages, err)) return false;
    if (languages.empty()) return fail(err, "DOMAIN_PACK_V2_BAD_FIELD:languages");
    pack->language_set = join(languages, ",");

    std::size_t rss = 0;
    if (!require_size(item, "max_rss_bytes", &rss, err)) return false;
    pack->max_rss_bytes = static_cast<std::uint64_t>(rss);

    std::size_t worktrees = 0;
    if (!require_size(item, "max_worktrees", &worktrees, err)) return false;
    pack->max_worktrees = static_cast<std::uint32_t>(worktrees);

    const json::Value* stages = item.find("stages");
    if (stages == nullptr || stages->kind != json::Value::Kind::Array ||
        stages->items.empty()) {
        return fail(err, "DOMAIN_PACK_V2_MISSING_FIELD:stages");
    }
    if (stages->items.size() > kMaxStageCount) {
        return fail(err, "DOMAIN_PACK_V2_TOO_MANY_STAGES");
    }
    for (const json::Value& stage_item : stages->items) {
        PackStageV2 stage;
        if (!parse_stage(stage_item, &stage, err)) return false;
        pack->stages.push_back(std::move(stage));
    }
    pack->stages_json = stages_to_json(pack->stages);

    std::vector<std::string> roots;
    if (item.find("allowed_toolchain_roots") != nullptr) {
        if (!json::read_strings(item, "allowed_toolchain_roots", &roots)) {
            return fail(err, "DOMAIN_PACK_V2_BAD_FIELD:allowed_toolchain_roots");
        }
    }
    pack->allowed_toolchain_roots_csv = join(roots, ",");

    /* Optional: a pack that declares no repo globs simply serves no workspace
     * repository, and coverage reports it rather than assuming an assignment. */
    if (item.find("repo_globs") != nullptr) {
        if (!json::read_strings(item, "repo_globs", &pack->repo_globs)) {
            return fail(err, "DOMAIN_PACK_V2_BAD_FIELD:repo_globs");
        }
        for (const std::string& glob : pack->repo_globs) {
            if (glob.empty()) return fail(err, "DOMAIN_PACK_V2_BAD_FIELD:repo_globs[]");
        }
    }

    std::vector<std::string> globs = defaults;
    if (item.find("excluded_globs") != nullptr) {
        std::vector<std::string> extra;
        if (!json::read_strings(item, "excluded_globs", &extra)) {
            return fail(err, "DOMAIN_PACK_V2_BAD_FIELD:excluded_globs");
        }
        globs.insert(globs.end(), extra.begin(), extra.end());
    }
    pack->excluded_globs_csv = join(globs, ",");

    return validate_pack(*pack, err);
}

std::string read_head(const fs::path& path, std::size_t cap) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    std::string buffer(cap, '\0');
    in.read(buffer.data(), static_cast<std::streamsize>(cap));
    buffer.resize(static_cast<std::size_t>(in.gcount()));
    return buffer;
}

/* Shape-only: name, extension and at most the first 64 KiB.  The file is never
 * interpreted, executed or copied. */
std::string secret_reason(const fs::path& path) {
    const std::string name = lower(path.filename().string());
    const std::string ext = lower(path.extension().string());

    /* Dotenv files are secret by name (the shape of their contents is not
     * inspected): ".env" and every ".env.<variant>". */
    if (name == ".env" || name.rfind(".env.", 0) == 0) return "dotenv-file:" + name;
    if (ext == ".pem") return "private-key-extension:pem";
    if (ext == ".key") return "operator-key-extension:key";
    if (ext == ".p12" || ext == ".pfx" || ext == ".jks" || ext == ".keystore" ||
        ext == ".kdbx" || ext == ".ppk") {
        return "key-material-extension:" + ext.substr(1);
    }
    if (name == "id_rsa" || name == "id_dsa" || name == "id_ecdsa" ||
        name == "id_ed25519") {
        return "ssh-private-key:" + name;
    }
    if (name == "cookies.txt") return "session-cookie-jar";
    if (name == ".netrc") return "netrc-credentials";
    if (name == "verso.key" || name == "operator.key" || name == "operator_key") {
        return "operator-key-file:" + name;
    }
    if (name.rfind("service-account", 0) == 0 && ext == ".json") {
        return "service-account-json";
    }
    if (name == "credentials.json") return "credentials-json";

    const std::string head = read_head(path, 64u << 10);
    if (head.empty()) return {};
    if (head.find("BEGIN OPENSSH PRIVATE KEY") != std::string::npos) {
        return "private-key-material:openssh";
    }
    if (head.find("BEGIN RSA PRIVATE KEY") != std::string::npos) {
        return "private-key-material:rsa";
    }
    if (head.find("BEGIN EC PRIVATE KEY") != std::string::npos) {
        return "private-key-material:ec";
    }
    if (head.find("-----BEGIN PRIVATE KEY-----") != std::string::npos) {
        return "private-key-material:pkcs8";
    }
    if (head.find("aws_secret_access_key") != std::string::npos) {
        return "cloud-credential:aws";
    }
    if (head.find("\"private_key\"") != std::string::npos) {
        return "cloud-credential:service-account";
    }
    if (head.find("\"client_secret\"") != std::string::npos) {
        return "oauth-client-secret";
    }
    return {};
}

std::atomic<uint64_t> g_v2_scratch_counter{0};

std::string v2_scratch_path() {
    std::error_code ec;
    const char* tmpdir = std::getenv("TMPDIR");
    fs::path base = (tmpdir != nullptr && tmpdir[0] != '\0')
                        ? fs::path(tmpdir)
                        : fs::temp_directory_path(ec);
    if (ec || base.empty()) { ec.clear(); base = std::filesystem::temp_directory_path(ec).string(); }
    const uint64_t seq = g_v2_scratch_counter.fetch_add(1, std::memory_order_relaxed);
    return (base / ("cyber_v2_stage_scratch_" +
                    std::to_string(static_cast<long long>(::getpid())) + "_" +
                    std::to_string(seq)))
        .string();
}

std::string v2_manifest_sha256(const DomainPackV2& pack) {
    std::string canonical;
    auto add = [&](std::string_view part) {
        canonical += std::to_string(part.size());
        canonical.push_back(':');
        canonical.append(part);
        canonical.push_back('|');
    };
    add(pack.pack_id);
    add(pack.language_set);
    add(pack.stages_json);
    add(pack.excluded_globs_csv);
    add(pack.allowed_toolchain_roots_csv);
    add(std::to_string(static_cast<uint32_t>(pack.rights_policy)));
    add(std::to_string(pack.isolation_flags));
    add(std::to_string(pack.max_rss_bytes));
    add(std::to_string(pack.max_worktrees));
    return cyber::core::sha256_hex(canonical);
}

struct V2ScratchCleanup {
    std::string path;
    ~V2ScratchCleanup() {
        if (!path.empty()) {
            std::error_code ec;
            fs::remove_all(path, ec);
        }
    }
};

} // namespace

CyberPackManifestV2 DomainPackV2::manifest() const noexcept {
    CyberPackManifestV2 m{};
    m.abi_version = CYBER_DOMAIN_PACK_ABI_V2;
    m.struct_size = static_cast<uint32_t>(sizeof(CyberPackManifestV2));
    m.pack_id = pack_id.c_str();
    m.language_set = language_set.c_str();
    m.stages_json = stages_json.c_str();
    m.excluded_globs_csv = excluded_globs_csv.c_str();
    m.allowed_toolchain_roots =
        allowed_toolchain_roots_csv.empty() ? nullptr : allowed_toolchain_roots_csv.c_str();
    m.rights_policy = static_cast<uint32_t>(rights_policy);
    m.isolation_flags = isolation_flags;
    m.max_rss_bytes = max_rss_bytes;
    m.max_worktrees = max_worktrees;
    m.reserved_pad = 0;
    return m;
}

PackAbiRevision detect_pack_abi(std::uint32_t abi_version) noexcept {
    /* The first field of every manifest revision is abi_version, so this
     * dispatch never reads a field whose offset depends on the revision. */
    if (abi_version == CYBER_DOMAIN_PACK_ABI_V2) return PackAbiRevision::V2;
    if (abi_version == 1u) return PackAbiRevision::V1; /* CYBER_DOMAIN_PACK_ABI_V1 */
    return PackAbiRevision::Unknown;
}

const char* pack_abi_revision_name(PackAbiRevision revision) noexcept {
    switch (revision) {
        case PackAbiRevision::V1: return "V1";
        case PackAbiRevision::V2: return "V2";
        case PackAbiRevision::Unknown: break;
    }
    return "UNKNOWN";
}

const char* rights_policy_name(CyberPackRightsPolicyV2 policy) noexcept {
    const auto index = static_cast<std::uint32_t>(policy);
    if (index >= (sizeof(kRightsPolicyNames) / sizeof(kRightsPolicyNames[0]))) {
        return "UNKNOWN";
    }
    return kRightsPolicyNames[index];
}

bool parse_rights_policy(std::string_view name, CyberPackRightsPolicyV2* out) noexcept {
    if (out == nullptr) return false;
    for (std::uint32_t i = 0; i < 4; ++i) {
        if (name == kRightsPolicyNames[i]) {
            *out = static_cast<CyberPackRightsPolicyV2>(i);
            return true;
        }
    }
    return false;
}

bool may_copy_source(CyberPackRightsPolicyV2 from,
                     CyberPackRightsPolicyV2 to) noexcept {
    if (from == CYBER_RIGHTS_QUARANTINE) return false;
    if (from == CYBER_RIGHTS_COPYLEFT_GPL) return to == CYBER_RIGHTS_COPYLEFT_GPL;
    return true;
}

std::string copy_refusal_reason(CyberPackRightsPolicyV2 from,
                                CyberPackRightsPolicyV2 to) {
    if (may_copy_source(from, to)) return {};
    const char* token =
        from == CYBER_RIGHTS_COPYLEFT_GPL ? "DOMAIN_PACK_COPYLEFT_GPL_EGRESS"
                                          : "DOMAIN_PACK_QUARANTINE_EGRESS";
    return std::string(token) + ":" + rights_policy_name(from) + "->" +
           rights_policy_name(to);
}

TransferAuthorization authorize_transfer(const DomainPackV2& source,
                                         const DomainPackV2& target) {
    TransferAuthorization out;
    if (!may_copy_source(source.rights_policy, target.rights_policy)) {
        out.allowed = false;
        out.reason =
            source.rights_policy == CYBER_RIGHTS_COPYLEFT_GPL
                ? "RED:copyleft-gpl-egress"
                : (source.rights_policy == CYBER_RIGHTS_QUARANTINE
                       ? "RED:quarantine-egress"
                       : "RED:rights-egress");
        /* Zero work: a refused transfer exposes no stage at all. */
        return out;
    }
    out.allowed = true;
    for (const PackStageV2& stage : target.stages) out.stages.push_back(stage.name);
    return out;
}

const char* isolation_flag_name(std::uint32_t flag) noexcept {
    for (const IsolationFlagName& entry : kIsolationFlagNames) {
        if (entry.bit == flag) return entry.name;
    }
    return nullptr;
}

bool parse_isolation_flags(const std::vector<std::string>& names,
                           std::uint32_t* out_flags, std::string* err) {
    if (out_flags == nullptr) return fail(err, "DOMAIN_PACK_V2_NULL_OUT");
    std::uint32_t flags = 0;
    for (const std::string& name : names) {
        bool found = false;
        for (const IsolationFlagName& entry : kIsolationFlagNames) {
            if (name == entry.name) {
                flags |= entry.bit;
                found = true;
                break;
            }
        }
        if (!found) return fail(err, "DOMAIN_PACK_V2_UNKNOWN_ISOLATION_FLAG:" + name);
    }
    *out_flags = flags;
    pass(err);
    return true;
}

bool validate_manifest_v2(const CyberPackManifestV2& manifest, std::string* err) {
    /* Identity first: no field below may be read across an ABI mismatch.  The
     * reason token is shared with the V1 loader: a wrong revision and a wrong
     * struct size are one refusal, never a reinterpretation. */
    if (manifest.abi_version != CYBER_DOMAIN_PACK_ABI_V2 ||
        manifest.struct_size != static_cast<uint32_t>(sizeof(CyberPackManifestV2))) {
        return fail(err, "ABI_VERSION_OR_SIZE_MISMATCH");
    }
    if (manifest.reserved_pad != 0u) {
        return fail(err, "ABI_RESERVED_PAD_NONZERO:" + std::to_string(manifest.reserved_pad));
    }
    return validate_fields(
        manifest.pack_id != nullptr ? std::string_view(manifest.pack_id) : std::string_view{},
        manifest.language_set != nullptr ? std::string_view(manifest.language_set)
                                         : std::string_view{},
        manifest.stages_json != nullptr ? std::string_view(manifest.stages_json)
                                        : std::string_view{},
        manifest.excluded_globs_csv != nullptr ? std::string_view(manifest.excluded_globs_csv)
                                               : std::string_view{},
        manifest.allowed_toolchain_roots != nullptr
            ? std::string_view(manifest.allowed_toolchain_roots)
            : std::string_view{},
        manifest.rights_policy, manifest.isolation_flags, manifest.max_rss_bytes,
        manifest.max_worktrees, err);
}

bool parse_catalog_json(std::string_view text, CatalogV2* out, std::string* err) {
    if (out == nullptr) return fail(err, "DOMAIN_PACK_V2_NULL_OUT");
    *out = CatalogV2{};

    const json::ParseResult parsed = json::parse(text);
    if (!parsed.ok) {
        return fail(err, "DOMAIN_PACK_V2_JSON:" +
                             std::string(json::parse_error_name(parsed.error)) + "@" +
                             std::to_string(parsed.offset));
    }
    const json::Value& root = parsed.value;
    if (root.kind != json::Value::Kind::Object) {
        return fail(err, "DOMAIN_PACK_V2_BAD_ROOT");
    }
    if (!require_string(root, "schema_version", &out->schema_version, err)) return false;
    if (out->schema_version != "2.0") {
        return fail(err, "DOMAIN_PACK_V2_SCHEMA_VERSION:" + out->schema_version);
    }
    std::size_t abi = 0;
    if (!require_size(root, "abi_version", &abi, err)) return false;
    if (abi != CYBER_DOMAIN_PACK_ABI_V2) {
        return fail(err, "DOMAIN_PACK_V2_ABI_VERSION:" + std::to_string(abi));
    }
    out->abi_version = static_cast<std::uint32_t>(abi);

    if (!require_strings(root, "default_excluded_globs", &out->default_excluded_globs, err)) {
        return false;
    }
    const json::Value* packs = root.find("packs");
    if (packs == nullptr || packs->kind != json::Value::Kind::Array ||
        packs->items.empty()) {
        return fail(err, "DOMAIN_PACK_V2_MISSING_FIELD:packs");
    }
    std::vector<std::string> seen;
    for (const json::Value& item : packs->items) {
        DomainPackV2 pack;
        if (!parse_pack(item, out->default_excluded_globs, &pack, err)) return false;
        if (std::find(seen.begin(), seen.end(), pack.pack_id) != seen.end()) {
            return fail(err, "DOMAIN_PACK_V2_DUPLICATE_PACK_ID:" + pack.pack_id);
        }
        seen.push_back(pack.pack_id);
        out->packs.push_back(std::move(pack));
    }
    pass(err);
    return true;
}

LoadCatalogResult load_catalog_v2(const std::filesystem::path& catalog_path) {
    LoadCatalogResult out;
    std::error_code ec;
    const std::uintmax_t size = std::filesystem::file_size(catalog_path, ec);
    if (ec) {
        out.error = "DOMAIN_PACK_V2_READ_FAILED:" + ec.message();
        return out;
    }
    if (size > kMaxCatalogBytes) {
        out.error = "DOMAIN_PACK_V2_TOO_LARGE";
        return out;
    }
    std::ifstream in(catalog_path, std::ios::binary);
    if (!in) {
        out.error = "DOMAIN_PACK_V2_READ_FAILED:open";
        return out;
    }
    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    if (in.bad()) {
        out.error = "DOMAIN_PACK_V2_READ_FAILED:read";
        return out;
    }
    out.ok = parse_catalog_json(text, &out.catalog, &out.error);
    return out;
}

RepoCoverage compute_repo_coverage(const CatalogV2& catalog,
                                   const std::vector<std::string>& repos) {
    RepoCoverage out;

    /* One canonical name per repository: sorted and de-duplicated, so a
     * repeated or "./"-prefixed entry cannot inflate the denominator. */
    std::vector<std::string> normalized;
    for (const std::string& repo : repos) {
        const std::string name = normalize_rel(repo);
        if (name.empty()) continue;
        if (std::find(normalized.begin(), normalized.end(), name) == normalized.end()) {
            normalized.push_back(name);
        }
    }
    std::sort(normalized.begin(), normalized.end());
    out.repos_total = static_cast<std::uint32_t>(normalized.size());

    const auto pack_serves = [](const DomainPackV2& pack, const std::string& repo) {
        for (const std::string& glob : pack.repo_globs) {
            if (glob_match(glob, repo)) return true;
        }
        return false;
    };

    out.per_pack.reserve(catalog.packs.size());
    for (const DomainPackV2& pack : catalog.packs) {
        std::uint32_t count = 0;
        for (const std::string& repo : normalized) {
            if (pack_serves(pack, repo)) ++count;
        }
        out.per_pack.push_back(RepoPackCount{pack.pack_id, count});
    }

    for (const std::string& repo : normalized) {
        std::uint32_t matches = 0;
        for (const DomainPackV2& pack : catalog.packs) {
            if (pack_serves(pack, repo)) ++matches;
        }
        if (matches == 0) {
            out.uncovered.push_back(repo); /* never silently covered */
        } else {
            ++out.repos_covered;
            if (matches > 1) out.multi_covered.push_back(repo);
        }
    }
    return out;
}

std::string RepoCoverage::to_json() const {
    std::string out = "{\"schema_version\":\"2.0\",\"repos_total\":" +
                      std::to_string(repos_total) +
                      ",\"repos_covered\":" + std::to_string(repos_covered) +
                      ",\"full\":" + (full() ? "true" : "false") + ",\"uncovered\":[";
    for (std::size_t i = 0; i < uncovered.size(); ++i) {
        if (i != 0) out += ',';
        out += '"' + json_escape(uncovered[i]) + '"';
    }
    out += "],\"multi_covered\":[";
    for (std::size_t i = 0; i < multi_covered.size(); ++i) {
        if (i != 0) out += ',';
        out += '"' + json_escape(multi_covered[i]) + '"';
    }
    out += "],\"per_pack\":[";
    for (std::size_t i = 0; i < per_pack.size(); ++i) {
        if (i != 0) out += ',';
        out += "{\"pack_id\":\"" + json_escape(per_pack[i].pack_id) +
               "\",\"repos\":" + std::to_string(per_pack[i].repos) + '}';
    }
    out += "]}";
    return out;
}

bool path_is_excluded(const DomainPackV2& pack, std::string_view rel_path) noexcept {
    const std::string rel = normalize_rel(rel_path);
    for (const std::string& glob : split_csv(pack.excluded_globs_csv)) {
        if (glob_match(glob, rel)) return true;
        /* A directory itself is excluded by a trailing double-star glob. */
        if (glob.size() > 3 && glob.compare(glob.size() - 3, 3, "/**") == 0) {
            const std::string base = glob.substr(0, glob.size() - 3);
            if (rel == base || (rel.size() > base.size() &&
                                rel.compare(0, base.size(), base) == 0 &&
                                rel[base.size()] == '/')) {
                return true;
            }
        }
    }
    return false;
}

bool excluded_globs_cover(std::string_view globs_csv,
                          std::string_view required_prefix) noexcept {
    const std::string required = normalize_rel(required_prefix);
    for (const std::string& glob : split_csv(globs_csv)) {
        std::string base = glob;
        while (base.size() > 1 && base.back() == '/') base.pop_back();
        if (base.size() > 3 && base.compare(base.size() - 3, 3, "/**") == 0) {
            base.resize(base.size() - 3);
        }
        if (base.empty()) continue;
        if (base == required) return true;
        if (required.size() > base.size() && required.compare(0, base.size(), base) == 0 &&
            required[base.size()] == '/') {
            return true;
        }
    }
    return false;
}

bool check_isolation(const DomainPackV2& pack,
                     const std::filesystem::path& worktree_root,
                     std::string* err) {
    const std::string root = worktree_root.lexically_normal().string();
    const std::vector<std::string> roots = split_csv(pack.allowed_toolchain_roots_csv);
    for (const std::string& allowed : roots) {
        if (!valid_toolchain_root(allowed)) {
            return fail(err, "DOMAIN_PACK_TOOLCHAIN_ROOT_INVALID:" + allowed);
        }
        if (path_under(allowed, root)) {
            return fail(err, "DOMAIN_PACK_TOOLCHAIN_ROOT_INSIDE_WORKTREE:" + allowed);
        }
    }

    if ((pack.isolation_flags & CYBER_ISO_REQUIRE_OFFLINE_FIXTURE) != 0u) {
        std::error_code ec;
        const bool fixture =
            std::filesystem::is_directory(worktree_root / "tests" / "fixtures", ec) ||
            std::filesystem::is_directory(worktree_root / "fixtures", ec) ||
            std::filesystem::is_directory(worktree_root / "testdata" / "fixtures", ec);
        if (!fixture) return fail(err, "DOMAIN_PACK_OFFLINE_FIXTURE_MISSING:" + root);
    }

    for (const PackStageV2& stage : pack.stages) {
        for (const std::string& arg : stage.argv) {
            if (arg.find("://") != std::string::npos) {
                /* Offline-fixture takes precedence: a pack that promised a
                 * fixture-only run may not carry a network-shaped argument at
                 * all, even if it did not also set DENY_LIVE_NET_ACTUATION. */
                if ((pack.isolation_flags & CYBER_ISO_REQUIRE_OFFLINE_FIXTURE) != 0u) {
                    return fail(err, "DOMAIN_PACK_OFFLINE_FIXTURE_VIOLATION:" + arg);
                }
                if ((pack.isolation_flags & CYBER_ISO_DENY_LIVE_NET_ACTUATION) != 0u) {
                    return fail(err, "DOMAIN_PACK_LIVE_NET_ACTUATION:" + arg);
                }
                continue;
            }
            const std::string token = path_of_token(arg);
            if (token.empty() || token.front() != '/') continue;
            const std::string path = std::filesystem::path(token).lexically_normal().string();
            if (path_under(path, root)) continue;
            bool allowed = false;
            for (const std::string& candidate : roots) {
                if (path_under(path, candidate)) {
                    allowed = true;
                    break;
                }
            }
            if (!allowed) return fail(err, "DOMAIN_PACK_TOOLCHAIN_ROOT_DENIED:" + path);
        }
    }

    if (!static_argv_allowed(pack, err)) return false;
    pass(err);
    return true;
}

StageRunReport run_stages(const DomainPackV2& pack,
                          const std::filesystem::path& worktree_root,
                          StageTransportFn transport, void* context) {
    StageRunReport out;
    out.receipt.pack_id = pack.pack_id;
    out.receipt.manifest_sha256 = v2_manifest_sha256(pack);
    out.receipt.observed_syscalls = "NODATA:no-syscall-tracer";
    out.receipt.requested_mask =
        CYBER_PACK_CAP_FS_READ | CYBER_PACK_CAP_FS_WRITE_SCRATCH | CYBER_PACK_CAP_EXEC;
    out.receipt.granted_mask = out.receipt.requested_mask;
    if (transport == nullptr) {
        out.error = "DOMAIN_PACK_NULL_TRANSPORT";
        out.receipt.verdict = "NODATA:DOMAIN_PACK_NULL_TRANSPORT";
        return out;
    }
    /* The whole pack is checked before the first stage: a violation anywhere
     * means zero transport calls, never a partially executed DAG. */
    std::string iso_error;
    if (!check_isolation(pack, worktree_root, &iso_error)) {
        out.error = iso_error;
        out.receipt.verdict = "NODATA:" + iso_error;
        out.receipt.detail = "isolation refusal before any stage ran";
        return out;
    }

    /* Every stage runs inside the composed Landlock + seccomp-BPF no-network
     * jail.  A pack is untrusted code, not configuration. */
    cyber::sandbox::SandboxPolicy policy;
    policy.landlock.block_network = true;
    policy.landlock.enforce_abi6_scope = true;
    policy.enable_seccomp = true;
    policy.seccomp_mode = cyber::sandbox::SeccompMode::Allowlist;
    policy.enable_rlimits = false;
    policy.require_landlock = true;
    policy.require_seccomp = true;
    policy.require_rlimits = false;
    policy.allow_degraded = false;
    std::error_code ec;
    if (fs::exists(worktree_root, ec) && !ec) {
        policy.landlock.read_only_paths.push_back(worktree_root.lexically_normal().string());
    }
    for (const std::string& root : split_csv(pack.allowed_toolchain_roots_csv)) {
        std::error_code rec;
        if (fs::exists(root, rec) && !rec) {
            policy.landlock.read_only_paths.push_back(fs::path(root).lexically_normal().string());
        }
    }
    V2ScratchCleanup cleanup{v2_scratch_path()};
    policy.scratch_paths = {cleanup.path};

    for (const PackStageV2& stage : pack.stages) {
        ++out.stages_run;
        const auto exec = cyber::sandbox::run_in_sandbox_jail(
            policy, [&]() -> int {
                errno = 0;
                return transport(context, stage);
            });
        out.receipt.spawn_latency_ms = exec.spawn_latency_ms;
        out.receipt.exit_code = exec.exit_code;
        const cyber::sandbox::SandboxCapability cap =
            cyber::sandbox::sandbox_capability(policy);
        out.receipt.landlock_enforced = cap.landlock_fs.enforced;
        out.receipt.seccomp_enforced = cap.seccomp.enforced;
        out.receipt.sandbox_enforced = exec.sandbox_enforced;
        if (!exec.ok) {
            out.ok = false;
            out.error = "DOMAIN_PACK_SANDBOX_UNAVAILABLE:" +
                        (exec.error.empty() ? std::string("sandbox-setup-failed") : exec.error);
            out.receipt.verdict = "NODATA:pack-sandbox-unavailable:" +
                                  (exec.error.empty() ? std::string("sandbox-setup-failed")
                                                      : exec.error);
            out.receipt.detail = "stage transport was not invoked outside the jail";
            return out;
        }
        ++out.transport_calls;
        if (exec.exit_code != 0) {
            out.ok = false;
            if (exec.exit_code == -EPERM || exec.exit_code == -EACCES ||
                exec.child_errno == EPERM || exec.child_errno == EACCES) {
                out.error = "RED:PACK_ESCAPE";
                out.receipt.verdict = "RED:PACK_ESCAPE";
                out.receipt.detail = "stage attempted a denied network/filesystem syscall";
            } else {
                out.error = "DOMAIN_PACK_STAGE_FAILED:" + stage.name;
                out.receipt.verdict = "RED:PACK_STAGE_FAILED:" + stage.name;
                out.receipt.detail = "stage transport returned nonzero inside the jail";
            }
            return out;
        }
    }
    out.ok = true;
    out.error.clear();
    out.receipt.verdict = "OK";
    out.receipt.detail = "all stages ran inside the Landlock+seccomp no-net jail";
    return out;
}

DiscoveryResult discover_sources(const DomainPackV2& pack,
                                 const std::filesystem::path& worktree_root) {
    DiscoveryResult out;
    std::error_code ec;
    if (!std::filesystem::is_directory(worktree_root, ec)) {
        out.error = "DOMAIN_PACK_DISCOVERY_ROOT_MISSING:" + worktree_root.string();
        return out;
    }
    std::filesystem::recursive_directory_iterator it(
        worktree_root, std::filesystem::directory_options::skip_permission_denied, ec);
    const std::filesystem::recursive_directory_iterator end;
    if (ec) {
        out.error = "DOMAIN_PACK_DISCOVERY_FAILED:" + ec.message();
        return out;
    }
    while (it != end) {
        const std::filesystem::directory_entry& entry = *it;
        const std::string rel =
            entry.path().lexically_relative(worktree_root).generic_string();
        std::error_code entry_ec;
        if (entry.is_symlink(entry_ec)) {
            /* Never follow a link out of the tree. */
            it.increment(ec);
            if (ec) break;
            continue;
        }
        if (entry.is_directory(entry_ec)) {
            if (path_is_excluded(pack, rel)) it.disable_recursion_pending();
        } else if (entry.is_regular_file(entry_ec) && !path_is_excluded(pack, rel)) {
            out.files.push_back(rel);
        }
        it.increment(ec);
        if (ec) break;
    }
    if (ec) {
        out.files.clear();
        out.error = "DOMAIN_PACK_DISCOVERY_FAILED:" + ec.message();
        return out;
    }
    std::sort(out.files.begin(), out.files.end());
    out.ok = true;
    return out;
}

ReadResult read_within_toolchain_roots(const DomainPackV2& pack,
                                       const std::filesystem::path& worktree_root,
                                       const std::filesystem::path& target) {
    ReadResult out;
    std::filesystem::path path = target;
    if (path.is_relative()) path = worktree_root / path;
    if (has_dotdot(path)) {
        out.error = "DOMAIN_PACK_READ_PATH_DOTDOT:" + path.string();
        return out;
    }
    path = path.lexically_normal();

    const std::string root = worktree_root.lexically_normal().string();
    const std::vector<std::string> roots = split_csv(pack.allowed_toolchain_roots_csv);
    bool allowed = path_under(path.string(), root);
    for (const std::string& toolchain : roots) {
        if (!valid_toolchain_root(toolchain)) {
            out.error = "DOMAIN_PACK_TOOLCHAIN_ROOT_INVALID:" + toolchain;
            return out;
        }
        /* A "read-only" root nested inside the writable worktree would grant
         * nothing and hide a configuration error. */
        if (path_under(toolchain, root)) {
            out.error = "DOMAIN_PACK_TOOLCHAIN_ROOT_INSIDE_WORKTREE:" + toolchain;
            return out;
        }
        if (path_under(path.string(), toolchain)) allowed = true;
    }
    if (!allowed) {
        out.error = "DOMAIN_PACK_TOOLCHAIN_ROOT_DENIED:" + path.string();
        return out;
    }

    /* Re-check after resolving every symlink in the existing prefix: a link
     * inside an allowed root that points outside must not widen the read. */
    std::error_code ec;
    const std::filesystem::path resolved = std::filesystem::weakly_canonical(path, ec);
    if (ec) {
        out.error = "DOMAIN_PACK_READ_FAILED:" + ec.message();
        return out;
    }
    bool resolved_allowed = path_under(resolved.string(), root);
    for (const std::string& toolchain : roots) {
        if (path_under(resolved.string(), toolchain)) resolved_allowed = true;
    }
    if (!resolved_allowed) {
        out.error = "DOMAIN_PACK_TOOLCHAIN_ROOT_DENIED:" + resolved.string();
        return out;
    }

    if (!std::filesystem::is_regular_file(path, ec)) {
        out.error = "DOMAIN_PACK_READ_FAILED:not-regular-file";
        return out;
    }
    const std::uintmax_t size = std::filesystem::file_size(path, ec);
    if (ec) {
        out.error = "DOMAIN_PACK_READ_FAILED:" + ec.message();
        return out;
    }
    if (size > kMaxReadBytes) {
        out.error = "DOMAIN_PACK_READ_TOO_LARGE";
        return out;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        out.error = "DOMAIN_PACK_READ_FAILED:open";
        return out;
    }
    out.content.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    if (in.bad()) {
        out.error = "DOMAIN_PACK_READ_FAILED:read";
        out.content.clear();
        return out;
    }
    out.ok = true;
    return out;
}

bool guard_write_path(const DomainPackV2& pack,
                      const std::filesystem::path& worktree_root,
                      const std::filesystem::path& target,
                      std::string* err) {
    const std::string path = target.lexically_normal().string();
    if (has_dotdot(target)) return fail(err, "DOMAIN_PACK_PARENT_DIR_WRITE:" + path);
    /* A declared toolchain root is read-only regardless of the parent-dir bit:
     * the more specific refusal wins so the reason is never ambiguous. */
    for (const std::string& toolchain : split_csv(pack.allowed_toolchain_roots_csv)) {
        if (path_under(path, toolchain)) {
            return fail(err, "DOMAIN_PACK_TOOLCHAIN_ROOT_READ_ONLY:" + path);
        }
    }
    if ((pack.isolation_flags & CYBER_ISO_DENY_PARENT_DIR_WRITES) == 0u) {
        pass(err);
        return true;
    }
    const std::string root = worktree_root.lexically_normal().string();
    if (!path_under(path, root)) return fail(err, "DOMAIN_PACK_PARENT_DIR_WRITE:" + path);
    pass(err);
    return true;
}

SecretPreflightResult preflight_secrets(const DomainPackV2& pack,
                                        const std::filesystem::path& worktree_root) {
    SecretPreflightResult out;
    out.enforced = (pack.isolation_flags & CYBER_ISO_ENFORCE_SECRET_PREFLIGHT) != 0u;
    if (!out.enforced) return out;

    std::error_code ec;
    if (!std::filesystem::is_directory(worktree_root, ec)) {
        out.clean = false;
        out.quarantined.push_back({worktree_root.string(), "worktree-missing"});
        return out;
    }

    std::filesystem::recursive_directory_iterator it(
        worktree_root, std::filesystem::directory_options::skip_permission_denied, ec);
    const std::filesystem::recursive_directory_iterator end;
    if (ec) {
        out.clean = false;
        out.quarantined.push_back({worktree_root.string(), "walk-failed:" + ec.message()});
        return out;
    }
    while (it != end) {
        const std::filesystem::directory_entry& entry = *it;
        const std::string rel =
            entry.path().lexically_relative(worktree_root).generic_string();
        std::error_code entry_ec;
        if (entry.is_symlink(entry_ec)) {
            it.increment(ec);
            if (ec) break;
            continue;
        }
        if (entry.is_directory(entry_ec)) {
            if (path_is_excluded(pack, rel)) it.disable_recursion_pending();
        } else if (entry.is_regular_file(entry_ec) && !path_is_excluded(pack, rel)) {
            std::string reason = secret_reason(entry.path());
            if (!reason.empty()) out.quarantined.push_back({rel, std::move(reason)});
        }
        it.increment(ec);
        if (ec) break;
    }
    std::sort(out.quarantined.begin(), out.quarantined.end(),
              [](const SecretFinding& a, const SecretFinding& b) {
                  return a.path < b.path;
              });
    out.clean = out.quarantined.empty();
    return out;
}

} // namespace cyber::domain::v2
