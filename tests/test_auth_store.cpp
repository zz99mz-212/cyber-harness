/*
 * Credential-bridge tests: a temp OpenCode auth store, fake keys only.
 * Covers the documented provider-id -> env mapping, env-wins precedence,
 * skip counting, and the typed absence paths. Never prints a key.
 */

#include "cyber/auth_store.hpp"

#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "harness_root.hpp"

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

/* The only serialization an AuthResolution may ever have: provider, env var
 * name and source.  A test scans this text for the fixture secrets. */
std::string serialize_resolutions(const std::vector<cyber::auth::AuthResolution>& rows) {
    std::string out;
    for (const auto& r : rows) {
        out += "{\"provider\":\"" + r.provider + "\",\"env_var\":\"" + r.env_var +
               "\",\"source\":\"" + r.source + "\"}";
    }
    return out;
}

const cyber::auth::AuthResolution* find_resolution(
    const std::vector<cyber::auth::AuthResolution>& rows, const std::string& env_var,
    const std::string& source) {
    for (const auto& r : rows) {
        if (r.env_var == env_var && r.source == source) return &r;
    }
    return nullptr;
}

} // namespace

int run_suite() {
    const fs::path dir = fs::path("/tmp/opencode") /
                         ("auth_store_test_" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    const fs::path store = dir / "auth.json";

    {
        std::ofstream out(store);
        out << R"JSON({"alpha-go":{"type":"api","key":"fake-alpha"},
                       "lmstudio":{"type":"api","key":"fake-lm"},
                       "opencode":{"type":"api","key":"fake-oc"},
                       "empty":{"type":"api","key":""},
                       "notobj":"x"})JSON";
    }

    EnvGuard alpha("ALPHA_GO_API_KEY");
    EnvGuard lm("LMSTUDIO_API_KEY");
    EnvGuard oc("OPENCODE_API_KEY");
    EnvGuard oc_zen("OPENCODE_ZEN_API_KEY");
    EnvGuard auth_path("OPENCODE_AUTH_PATH");
    (void)::unsetenv("ALPHA_GO_API_KEY");
    (void)::unsetenv("LMSTUDIO_API_KEY");
    (void)::unsetenv("OPENCODE_API_KEY");
    (void)::unsetenv("OPENCODE_ZEN_API_KEY");
    (void)::setenv("OPENCODE_AUTH_PATH", store.c_str(), 1);

    check(cyber::auth::default_auth_path() == store.string(),
          "OPENCODE_AUTH_PATH is the documented override");

    const cyber::auth::ImportResult first = cyber::auth::import_opencode_auth();
    check(first.imported == 3, "three provider keys are imported: " + first.source);
    check(first.skipped == 2, "an empty key and a non-object entry are skipped");
    check(first.providers.size() == 3 && first.providers[0] == "alpha-go" &&
              first.providers[1] == "lmstudio" && first.providers[2] == "opencode",
          "providers are named (sorted) and never include a key");
    check(env_value("ALPHA_GO_API_KEY") == "fake-alpha",
          "opencode-go style id maps to <ID>_API_KEY");
    check(env_value("LMSTUDIO_API_KEY") == "fake-lm",
          "lmstudio maps to LMSTUDIO_API_KEY");
    check(env_value("OPENCODE_API_KEY") == "fake-oc",
          "the opencode entry exports its canonical OPENCODE_API_KEY");
    check(env_value("OPENCODE_ZEN_API_KEY") == "fake-oc",
          "the opencode entry also exports OPENCODE_ZEN_API_KEY (providers.toml reads it)");

    const cyber::auth::ImportResult second = cyber::auth::import_opencode_auth();
    check(second.imported == 0 && second.already_set == 3,
          "a second import never overwrites an existing variable");

    (void)::setenv("ALPHA_GO_API_KEY", "operator-value", 1);
    const cyber::auth::ImportResult third = cyber::auth::import_opencode_auth();
    check(env_value("ALPHA_GO_API_KEY") == "operator-value",
          "an explicit environment/.env value always wins");
    check(third.already_set == 3, "every provider is reported as already set");

    /* Partial presence: one alias already set, the other missing.  The
     * missing one is filled and the present one is never overwritten. */
    (void)::unsetenv("OPENCODE_API_KEY");
    const cyber::auth::ImportResult fourth = cyber::auth::import_opencode_auth();
    check(fourth.imported == 1, "a partially-present alias set still imports the missing name");
    check(env_value("OPENCODE_API_KEY") == "fake-oc", "the missing alias is filled");
    check(env_value("OPENCODE_ZEN_API_KEY") == "fake-oc", "the present alias is untouched");

    check(cyber::auth::import_opencode_auth(dir / "missing.json").nodata.find(
              "NODATA:auth-store-unreadable") == 0,
          "a missing store is a typed NODATA");

    {
        std::ofstream bad(dir / "bad.json");
        bad << "{not json";
    }
    check(cyber::auth::import_opencode_auth(dir / "bad.json").nodata.find(
              "NODATA:auth-store-malformed") == 0,
          "malformed JSON is a typed NODATA");

    {
        std::ofstream arr(dir / "array.json");
        arr << "[1,2]";
    }
    check(cyber::auth::import_opencode_auth(dir / "array.json").nodata ==
              "NODATA:auth-store-not-object",
          "a non-object store is refused");

    fs::remove_all(dir, ec);
    std::cout << "auth_store: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}

/* The exact red token from src/metrology/contract_registry.cpp (CW_30_04). */
constexpr const char* kRedAuth = "RED:auth:opencode-zen-key-mismatch";

/* CW_30_04: the "opencode" store entry populates BOTH documented names, and a
 * missing key is typed absence rather than a silent success. */
int run_opencode_alias_case() {
    const fs::path fixture =
        fs::path(test_support::harness_root()) / "tests" / "fixtures" / "mock_auth_opencode.json";
    check(fs::is_regular_file(fixture), "fixture exists: " + fixture.string());
    if (!fs::is_regular_file(fixture)) {
        std::cout << kRedAuth << "\n";
        return 1;
    }

    const fs::path dir =
        fs::path("/tmp/opencode") / ("p30cwa_auth_" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    EnvGuard oc("OPENCODE_API_KEY");
    EnvGuard oc_zen("OPENCODE_ZEN_API_KEY");
    EnvGuard oc_go("OPENCODE_GO_API_KEY");
    EnvGuard lm("LMSTUDIO_API_KEY");
    EnvGuard auth_path("OPENCODE_AUTH_PATH");
    for (const char* name :
         {"OPENCODE_API_KEY", "OPENCODE_ZEN_API_KEY", "OPENCODE_GO_API_KEY", "LMSTUDIO_API_KEY"}) {
        (void)::unsetenv(name);
    }
    (void)::setenv("OPENCODE_AUTH_PATH", fixture.c_str(), 1);

    check(cyber::auth::default_auth_path() == fixture.string(),
          "OPENCODE_AUTH_PATH discovers the fixture store");

    /* Control: the canonical-only mapping (the pre-alias behavior) exports just
     * one name, so OPENCODE_ZEN_API_KEY stays absent. */
    (void)::setenv("OPENCODE_API_KEY", "canonical-only", 1);
    check(env_value("OPENCODE_ZEN_API_KEY").empty(),
          "control: canonical-only export leaves OPENCODE_ZEN_API_KEY absent");
    (void)::unsetenv("OPENCODE_API_KEY");

    const cyber::auth::ImportResult first = cyber::auth::import_opencode_auth();
    check(first.imported == 3,
          "three provider keys import (imported=" + std::to_string(first.imported) + ")");
    check(first.skipped == 2, "an empty key and a non-object entry are skipped");
    check(env_value("OPENCODE_API_KEY") == "fake-opencode-key", "OPENCODE_API_KEY is populated");
    check(env_value("OPENCODE_ZEN_API_KEY") == "fake-opencode-key",
          "the same entry populates OPENCODE_ZEN_API_KEY");
    check(env_value("OPENCODE_GO_API_KEY") == "fake-opencode-go-key",
          "opencode-go maps to OPENCODE_GO_API_KEY");
    check(env_value("LMSTUDIO_API_KEY") == "fake-lmstudio-key",
          "lmstudio maps to LMSTUDIO_API_KEY");
    const std::vector<std::string> expected = {"lmstudio", "opencode", "opencode-go"};
    check(first.providers == expected, "providers are discovered sorted and never include a key");

    const cyber::auth::ImportResult second = cyber::auth::import_opencode_auth();
    check(second.imported == 0 && second.already_set == 3,
          "a second import never overwrites an existing variable");

    /* Missing/empty key: skipped, and neither alias is invented. */
    const fs::path empty_store = dir / "empty_key.json";
    {
        std::ofstream out(empty_store);
        out << R"JSON({"opencode":{"type":"api","key":""}})JSON";
    }
    (void)::unsetenv("OPENCODE_API_KEY");
    (void)::unsetenv("OPENCODE_ZEN_API_KEY");
    const cyber::auth::ImportResult empty = cyber::auth::import_opencode_auth(empty_store);
    check(empty.imported == 0 && empty.skipped == 1, "an empty key is a skip, never an export");
    check(env_value("OPENCODE_API_KEY").empty() && env_value("OPENCODE_ZEN_API_KEY").empty(),
          "neither alias is set from an empty key");

    /* A missing store is typed absence, not an empty success. */
    const cyber::auth::ImportResult absent = cyber::auth::import_opencode_auth(dir / "absent.json");
    check(absent.nodata.rfind("NODATA:auth-store-unreadable", 0) == 0,
          "a missing store is typed absence: " + absent.nodata);

    /* ---- resolution: env var name + source only, never the secret ---- */
    for (const char* name :
         {"OPENCODE_API_KEY", "OPENCODE_ZEN_API_KEY", "OPENCODE_GO_API_KEY", "LMSTUDIO_API_KEY"}) {
        (void)::unsetenv(name);
    }
    const cyber::auth::ResolveResult resolved = cyber::auth::resolve_opencode_auth(fixture);
    check(resolved.source == fixture.string(), "resolve names the store it read");
    check(resolved.imported == 3,
          "resolve imports three providers (imported=" + std::to_string(resolved.imported) + ")");
    check(env_value("OPENCODE_API_KEY") == "fake-opencode-key",
          "resolve populates OPENCODE_API_KEY");
    check(env_value("OPENCODE_ZEN_API_KEY") == "fake-opencode-key",
          "resolve populates OPENCODE_ZEN_API_KEY from the same entry");
    check(env_value("OPENCODE_GO_API_KEY") == "fake-opencode-go-key",
          "resolve maps opencode-go to OPENCODE_GO_API_KEY");
    check(find_resolution(resolved.resolutions, "OPENCODE_API_KEY", "auth-store") != nullptr,
          "AuthResolution for OPENCODE_API_KEY names source auth-store");
    check(find_resolution(resolved.resolutions, "OPENCODE_ZEN_API_KEY", "auth-store") != nullptr,
          "AuthResolution for OPENCODE_ZEN_API_KEY names source auth-store");
    check(find_resolution(resolved.resolutions, "OPENCODE_GO_API_KEY", "auth-store") != nullptr,
          "AuthResolution for OPENCODE_GO_API_KEY names source auth-store");

    const std::string serialized = serialize_resolutions(resolved.resolutions);
    std::cout << "  serialized resolutions: " << serialized << "\n";
    for (const char* secret :
         {"fake-opencode-key", "fake-opencode-go-key", "fake-lmstudio-key"}) {
        check(serialized.find(secret) == std::string::npos,
              std::string("serialized resolutions never contain the secret: ") + secret);
    }

    /* An existing environment value is never overwritten; the resolution
     * reports source "env" for that name while filling the missing alias. */
    (void)::setenv("OPENCODE_ZEN_API_KEY", "operator-zen", 1);
    (void)::unsetenv("OPENCODE_API_KEY");
    const cyber::auth::ResolveResult partial = cyber::auth::resolve_opencode_auth(fixture);
    check(env_value("OPENCODE_ZEN_API_KEY") == "operator-zen",
          "an existing env value is never overwritten");
    check(env_value("OPENCODE_API_KEY") == "fake-opencode-key",
          "the missing alias is still filled");
    check(find_resolution(partial.resolutions, "OPENCODE_ZEN_API_KEY", "env") != nullptr,
          "AuthResolution reports source env for the preserved value");
    check(find_resolution(partial.resolutions, "OPENCODE_API_KEY", "auth-store") != nullptr,
          "AuthResolution reports source auth-store for the filled value");
    const std::string partial_serialized = serialize_resolutions(partial.resolutions);
    check(partial_serialized.find("fake-opencode-key") == std::string::npos,
          "partial resolution output never contains the secret");

    fs::remove_all(dir, ec);
    if (g_failed == 0) {
        std::cout << "PASS:verify-opencode-alias-and-discover\n";
        return 0;
    }
    std::cout << kRedAuth << "\n";
    return 1;
}

int main(int argc, char** argv) {
    bool alias_case = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--verify-opencode-alias-and-discover") {
            alias_case = true;
        } else {
            std::cerr << "unknown argument: " << arg << '\n';
            return 2;
        }
    }
    if (alias_case) return run_opencode_alias_case();
    return run_suite();
}
