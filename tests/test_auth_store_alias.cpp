/*
 * P30-AUTHSTORE: the installed OpenCode auth store alias mapping.
 *
 * A throwaway HOME holds a synthetic auth.json (fake values only - this file
 * never touches a real credential). The test proves:
 *
 *   - auth.json["opencode"]    populates BOTH OPENCODE_API_KEY and
 *                              OPENCODE_ZEN_API_KEY (only when each is unset)
 *   - auth.json["opencode-go"] populates OPENCODE_GO_API_KEY
 *   - an existing environment value is never overwritten
 *   - non-vacuity: with OPENCODE_API_KEY already set, ZEN is filled by the
 *     alias alone; without the alias it would stay NODATA (this is the exact
 *     regression the pre-alias code had)
 *   - a sibling entry ("opencode-go") never invents the ZEN alias
 *   - a missing file / missing entry is typed NODATA, never a fake key
 *   - the returned struct carries metadata only: its serialized form contains
 *     none of the secret bytes.
 */

#include "cyber/auth_store.hpp"

#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << message << '\n';
    }
}

/* Save/restore one environment variable so the test cannot leak state. */
struct EnvGuard {
    std::string name;
    std::string saved;
    bool        had = false;
    explicit EnvGuard(std::string n) : name(std::move(n)) {
        const char* v = std::getenv(name.c_str());
        had = v != nullptr;
        if (had) saved = v;
    }
    ~EnvGuard() {
        if (had) {
            (void)::setenv(name.c_str(), saved.c_str(), 1);
        } else {
            (void)::unsetenv(name.c_str());
        }
    }
};

std::string env_value(const std::string& name) {
    const char* v = std::getenv(name.c_str());
    return v == nullptr ? std::string{} : std::string(v);
}

void clear_keys() {
    for (const char* name :
         {"OPENCODE_API_KEY", "OPENCODE_ZEN_API_KEY", "OPENCODE_GO_API_KEY"}) {
        (void)::unsetenv(name);
    }
}

/* Exactly what ImportResult exposes: names, counts and typed absence. If a
 * secret ever leaks into one of these fields this serialization carries it. */
std::string serialize_metadata(const cyber::auth::ImportResult& r) {
    std::ostringstream out;
    out << "source=" << r.source << " imported=" << r.imported
        << " already_set=" << r.already_set << " skipped=" << r.skipped
        << " nodata=" << r.nodata << " providers=";
    for (const std::string& p : r.providers) out << p << ',';
    return out.str();
}

void write_store(const fs::path& store, const std::string& body) {
    std::ofstream out(store, std::ios::trunc);
    out << body;
}

} // namespace

int run_suite() {
    const fs::path home =
        fs::path("/tmp/opencode") / ("auth_alias_home_" + std::to_string(::getpid()));
    const fs::path store_dir = home / ".local" / "share" / "opencode";
    const fs::path store = store_dir / "auth.json";
    std::error_code ec;
    fs::remove_all(home, ec);
    fs::create_directories(store_dir, ec);

    /* Fake values only. Shaped like a real key so a leak is easy to spot. */
    const std::string oc_secret = "fake-opencode-secret-0001";
    const std::string go_secret = "fake-opencode-go-secret-0002";
    write_store(store,
                "{\"opencode\":{\"type\":\"api\",\"key\":\"" + oc_secret + "\"},"
                "\"opencode-go\":{\"type\":\"api\",\"key\":\"" + go_secret + "\"}}");

    EnvGuard home_guard("HOME");
    EnvGuard xdg_guard("XDG_DATA_HOME");
    EnvGuard path_guard("OPENCODE_AUTH_PATH");
    EnvGuard oc_guard("OPENCODE_API_KEY");
    EnvGuard zen_guard("OPENCODE_ZEN_API_KEY");
    EnvGuard go_guard("OPENCODE_GO_API_KEY");
    (void)::setenv("HOME", home.c_str(), 1);
    (void)::unsetenv("XDG_DATA_HOME");
    (void)::unsetenv("OPENCODE_AUTH_PATH");
    clear_keys();

    check(cyber::auth::default_auth_path() == store.string(),
          "a temp HOME resolves to $HOME/.local/share/opencode/auth.json");

    /* 1. Both aliases of "opencode" resolve, and "opencode-go" maps to GO. */
    const cyber::auth::ImportResult first = cyber::auth::import_opencode_auth();
    check(first.nodata.empty(), "a usable store is not NODATA: " + first.nodata);
    check(first.imported == 2, "two providers import (got " +
                                   std::to_string(first.imported) + ")");
    check(env_value("OPENCODE_API_KEY") == oc_secret,
          "auth.json[\"opencode\"] populates OPENCODE_API_KEY");
    check(env_value("OPENCODE_ZEN_API_KEY") == oc_secret,
          "auth.json[\"opencode\"] populates OPENCODE_ZEN_API_KEY");
    check(env_value("OPENCODE_GO_API_KEY") == go_secret,
          "auth.json[\"opencode-go\"] populates OPENCODE_GO_API_KEY");

    /* 2. An existing environment/.env value is never overwritten. */
    (void)::setenv("OPENCODE_ZEN_API_KEY", "operator-value", 1);
    (void)::unsetenv("OPENCODE_API_KEY");
    (void)::unsetenv("OPENCODE_GO_API_KEY");
    const cyber::auth::ImportResult second = cyber::auth::import_opencode_auth();
    check(env_value("OPENCODE_ZEN_API_KEY") == "operator-value",
          "an explicit OPENCODE_ZEN_API_KEY is preserved");
    check(env_value("OPENCODE_API_KEY") == oc_secret,
          "the unset canonical name is still filled");
    check(env_value("OPENCODE_GO_API_KEY") == go_secret,
          "the unset GO name is still filled");
    /* A provider with one name filled and one preserved counts as imported:
     * at least one documented variable was exported by this call. */
    check(second.imported == 2 && second.already_set == 0,
          "the result reports 2 imported / 0 fully-already-set");

    /* 3. Non-vacuity: canonical is pre-set, ZEN is absent. Only the alias can
     *    fill ZEN here; with the alias removed it would remain NODATA. */
    write_store(store, "{\"opencode\":{\"type\":\"api\",\"key\":\"" + oc_secret + "\"}}");
    (void)::unsetenv("OPENCODE_ZEN_API_KEY");
    (void)::setenv("OPENCODE_API_KEY", "canonical-only", 1);
    (void)::unsetenv("OPENCODE_GO_API_KEY");
    check(env_value("OPENCODE_ZEN_API_KEY").empty(),
          "control: ZEN is NODATA before the alias import");
    const cyber::auth::ImportResult third = cyber::auth::import_opencode_auth();
    check(env_value("OPENCODE_ZEN_API_KEY") == oc_secret,
          "non-vacuity: the alias fills ZEN even when canonical is already set");
    check(env_value("OPENCODE_API_KEY") == "canonical-only",
          "non-vacuity: the pre-set canonical value is not overwritten");
    check(third.imported == 1, "only the alias name is imported in the control");

    /* 4. Control: a sibling provider never invents the ZEN alias. */
    write_store(store, "{\"opencode-go\":{\"type\":\"api\",\"key\":\"" + go_secret + "\"}}");
    (void)::unsetenv("OPENCODE_ZEN_API_KEY");
    (void)::unsetenv("OPENCODE_GO_API_KEY");
    const cyber::auth::ImportResult sibling = cyber::auth::import_opencode_auth();
    check(env_value("OPENCODE_GO_API_KEY") == go_secret,
          "the sibling entry still populates its own name");
    check(env_value("OPENCODE_ZEN_API_KEY").empty(),
          "control: opencode-go does not populate OPENCODE_ZEN_API_KEY");
    check(sibling.imported == 1, "the sibling import is non-empty but single-name");

    /* 5. Missing file: typed NODATA and no fabricated key. */
    clear_keys();
    const cyber::auth::ImportResult absent =
        cyber::auth::import_opencode_auth(home / "absent.json");
    check(absent.source == "NODATA:missing",
          "a missing file reports source=NODATA:missing");
    check(absent.nodata.rfind("NODATA:", 0) == 0 && !absent.nodata.empty(),
          "a missing file is typed absence: " + absent.nodata);
    check(env_value("OPENCODE_API_KEY").empty() &&
              env_value("OPENCODE_ZEN_API_KEY").empty() &&
              env_value("OPENCODE_GO_API_KEY").empty(),
          "a missing file never fabricates a key");

    /* 6. Missing entry: an empty store is typed NODATA, not a silent success. */
    write_store(store, "{}");
    const cyber::auth::ImportResult empty = cyber::auth::import_opencode_auth();
    check(empty.nodata == "NODATA:auth-store-empty",
          "an entry-less store is NODATA: " + empty.nodata);
    check(empty.imported == 0, "an entry-less store imports nothing");
    check(env_value("OPENCODE_API_KEY").empty() &&
              env_value("OPENCODE_ZEN_API_KEY").empty(),
          "an entry-less store leaves both aliases NODATA");

    /* 7. The returned struct contains metadata, never secret bytes. */
    write_store(store,
                "{\"opencode\":{\"type\":\"api\",\"key\":\"" + oc_secret + "\"},"
                "\"opencode-go\":{\"type\":\"api\",\"key\":\"" + go_secret + "\"}}");
    clear_keys();
    const cyber::auth::ImportResult leak = cyber::auth::import_opencode_auth();
    const std::string meta = serialize_metadata(leak);
    check(meta.find(oc_secret) == std::string::npos,
          "the serialized result never contains the opencode secret");
    check(meta.find(go_secret) == std::string::npos,
          "the serialized result never contains the opencode-go secret");
    bool provider_leak = false;
    for (const std::string& p : leak.providers) {
        if (p.find(oc_secret) != std::string::npos || p.find(go_secret) != std::string::npos) {
            provider_leak = true;
        }
    }
    check(!provider_leak, "provider names never carry key bytes");

    fs::remove_all(home, ec);
    std::cout << "auth_store_alias: " << g_passed << " passed, " << g_failed
              << " failed\n";
    return g_failed == 0 ? 0 : 1;
}

int main() { return run_suite(); }
