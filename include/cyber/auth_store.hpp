#pragma once

/*
 * Credential bridge: the installed OpenCode auth store
 * ====================================================
 *
 * OpenCode keeps provider credentials in one JSON file:
 *   $XDG_DATA_HOME/opencode/auth.json  (default ~/.local/share/opencode/auth.json)
 * Each entry is {"<provider-id>": {"type": "...", "key": "..."}}.
 *
 * The harness already reads keys from the process environment (or a mode-600
 * .env). This bridge exports a store entry into that environment ONLY when the
 * variable is not already set, so an explicit .env/operator value always wins.
 *
 * Mapping (documented, not guessed): a provider id is upper-cased and every
 * non-alphanumeric run becomes '_', then "_API_KEY" is appended:
 *   opencode-go -> OPENCODE_GO_API_KEY
 *   lmstudio    -> LMSTUDIO_API_KEY
 *   openrouter  -> OPENROUTER_API_KEY
 *
 * Honesty rules:
 *   - A key is never returned, printed, logged or written anywhere. The result
 *     names providers, never values.
 *   - A missing/unreadable/malformed store is a typed NODATA, never an empty
 *     success and never a crash.
 *   - An entry without a non-empty string key is skipped and counted.
 */

#include <cstddef>
#include <string>
#include <vector>

namespace cyber::auth {

/* Where the store lives: an explicit path, else $OPENCODE_AUTH_PATH, else
 * $XDG_DATA_HOME/opencode/auth.json, else ~/.local/share/opencode/auth.json. */
std::string default_auth_path();

struct ImportResult {
    std::string              source;      /* path read, or NODATA:<reason> */
    std::size_t              imported    = 0; /* variables set from the store */
    std::size_t              already_set = 0; /* present in env; never overwritten */
    std::size_t              skipped     = 0; /* entry without a usable key */
    std::vector<std::string> providers;   /* imported ids, sorted; NEVER keys */
    std::string              nodata;     /* typed reason when nothing was read */
};

/* One exported credential binding. It names the store entry, the environment
 * variable and where the value came from - NEVER the value itself.
 *
 *   source == "auth-store"  this call set the variable from the store
 *   source == "env"         the variable was already set; never overwritten
 */
struct AuthResolution {
    std::string provider; /* store entry id, e.g. "opencode" */
    std::string env_var;  /* e.g. "OPENCODE_ZEN_API_KEY" */
    std::string source;   /* "auth-store" | "env" */
};

struct ResolveResult {
    std::string                 source;      /* path read, or NODATA:<reason> */
    std::size_t                 imported    = 0;
    std::size_t                 already_set = 0;
    std::size_t                 skipped     = 0;
    std::vector<std::string>    providers;   /* imported ids, sorted; NEVER keys */
    std::vector<AuthResolution> resolutions; /* env var name + source only */
    std::string                 nodata;     /* typed reason when nothing was read */
};

/* Imports the store into the process environment (setenv, overwrite=false for
 * already-present variables) and reports one AuthResolution per examined
 * variable. Never throws, never returns or logs a key. */
ResolveResult resolve_opencode_auth(const std::string& path = {});

/* Imports the store into the process environment (setenv, overwrite=false for
 * already-present variables). Never throws. */
ImportResult import_opencode_auth(const std::string& path = {});

} // namespace cyber::auth
