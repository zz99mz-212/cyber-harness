#include "cyber/auth_store.hpp"

#include "cyber/json_lite.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <vector>

namespace cyber::auth {

namespace {

const char* env_or_empty(const char* name) {
    const char* v = std::getenv(name);
    return v == nullptr ? "" : v;
}

/* Documented mapping: provider id -> <UPPER_SNAKE>_API_KEY. */
std::string key_env_for(const std::string& provider) {
    std::string out;
    out.reserve(provider.size() + 8);
    bool last_sep = false;
    for (const unsigned char c : provider) {
        if (std::isalnum(c) != 0) {
            out.push_back(static_cast<char>(std::toupper(c)));
            last_sep = false;
        } else if (!last_sep && !out.empty()) {
            out.push_back('_');
            last_sep = true;
        }
    }
    while (!out.empty() && out.back() == '_') out.pop_back();
    out += "_API_KEY";
    return out;
}

/* Every environment name one store entry exports. The canonical mapping is
 * first; a provider whose surface reads a different documented name gets all
 * of them so either config works.
 *
 *   opencode    -> OPENCODE_API_KEY (canonical) and OPENCODE_ZEN_API_KEY
 *   opencode-go -> OPENCODE_GO_API_KEY
 *
 * config/providers.toml reads OPENCODE_ZEN_API_KEY for the opencode-zen
 * surface, while the installed store names the entry "opencode"; exporting
 * only the canonical name would leave that provider keyless. The OpenCode Go
 * surface reads OPENCODE_GO_API_KEY from the "opencode-go" entry. These ids
 * are pinned explicitly instead of relying on the generic transform, so a
 * rename of either surface cannot silently drop an alias. */
std::vector<std::string> key_env_names_for(const std::string& provider) {
    if (provider == "opencode") {
        return {"OPENCODE_API_KEY", "OPENCODE_ZEN_API_KEY"};
    }
    if (provider == "opencode-go") {
        return {"OPENCODE_GO_API_KEY"};
    }
    return {key_env_for(provider)};
}

} // namespace

std::string default_auth_path() {
    const std::string explicit_path = env_or_empty("OPENCODE_AUTH_PATH");
    if (!explicit_path.empty()) return explicit_path;
    const std::string xdg = env_or_empty("XDG_DATA_HOME");
    if (!xdg.empty()) return xdg + "/opencode/auth.json";
    const std::string home = env_or_empty("HOME");
    if (!home.empty()) return home + "/.local/share/opencode/auth.json";
    return {};
}

ResolveResult resolve_opencode_auth(const std::string& path) {
    ResolveResult r;
    const std::string resolved = path.empty() ? default_auth_path() : path;
    if (resolved.empty()) {
        r.source = "NODATA:no-home";
        r.nodata = "NODATA:auth-store-path-unknown";
        return r;
    }
    r.source = resolved;

    std::ifstream in(resolved, std::ios::binary);
    if (!in) {
        /* Typed absence, never an empty success and never a fabricated key.
         * The attempted path stays in nodata so an operator can see what was
         * probed; source reports that nothing was read. */
        r.source = "NODATA:missing";
        r.nodata = "NODATA:auth-store-unreadable:" + resolved;
        return r;
    }
    std::ostringstream buf;
    buf << in.rdbuf();
    const json::ParseResult parsed = json::parse(buf.str());
    if (!parsed.ok) {
        r.nodata = std::string("NODATA:auth-store-malformed:") +
                   json::parse_error_name(parsed.error);
        return r;
    }
    if (parsed.value.kind != json::Value::Kind::Object) {
        r.nodata = "NODATA:auth-store-not-object";
        return r;
    }

    for (const auto& [provider, entry] : parsed.value.fields) {
        if (entry.kind != json::Value::Kind::Object) {
            ++r.skipped;
            continue;
        }
        std::string key;
        if (!json::read_string(entry, "key", &key) || key.empty()) {
            ++r.skipped;
            continue;
        }
        const std::vector<std::string> env_names = key_env_names_for(provider);
        if (env_names.front() == "_API_KEY") {
            ++r.skipped;
            continue;
        }
        bool any_set_now = false;
        bool any_present = false;
        for (const std::string& env_name : env_names) {
            const char* existing = std::getenv(env_name.c_str());
            if (existing != nullptr && existing[0] != '\0') {
                any_present = true;
                /* The operator value wins; record only where it came from. */
                r.resolutions.push_back(AuthResolution{provider, env_name, "env"});
                continue;
            }
            /* The value is the secret: set it, never echo it. */
            (void)::setenv(env_name.c_str(), key.c_str(), 1);
            any_set_now = true;
            r.resolutions.push_back(AuthResolution{provider, env_name, "auth-store"});
        }
        if (any_set_now) {
            r.providers.push_back(provider);
            ++r.imported;
        } else if (any_present) {
            /* Every documented variable was already an explicit value. */
            ++r.already_set;
        }
    }
    std::sort(r.providers.begin(), r.providers.end());
    std::sort(r.resolutions.begin(), r.resolutions.end(),
              [](const AuthResolution& a, const AuthResolution& b) {
                  if (a.provider != b.provider) return a.provider < b.provider;
                  return a.env_var < b.env_var;
              });
    if (r.imported == 0 && r.already_set == 0 && r.skipped == 0) {
        r.nodata = "NODATA:auth-store-empty";
    }
    return r;
}

ImportResult import_opencode_auth(const std::string& path) {
    const ResolveResult resolved = resolve_opencode_auth(path);
    ImportResult r;
    r.source      = resolved.source;
    r.imported    = resolved.imported;
    r.already_set = resolved.already_set;
    r.skipped     = resolved.skipped;
    r.providers   = resolved.providers;
    r.nodata      = resolved.nodata;
    return r;
}

} // namespace cyber::auth
