/*
 * U31 + W23 tests (Plan 31 Wave 9, REQ-31-51, CW_31_09).
 *
 * Every case asserts a verified fact or reports a typed NODATA; no case is a
 * bare "did not crash". The anti-smokescreen case corrupts a real
 * compile_commands.json and points the healer at a crashing LSP wrapper, then
 * requires a validated regenerated database, a quarantined LSP and a bounded
 * wall time.
 */

#include "cyber/core.hpp"
#include "cyber/env_healer.hpp"
#include "cyber/hermetic_env.hpp"
#include "cyber/obj_cache.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::env;

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg) \
                      << "\n";                                                     \
            return false;                                                          \
        }                                                                          \
    } while (0)

bool is_hex64(const std::string& text) {
    if (text.size() != 64) return false;
    for (char c : text) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!hex) return false;
    }
    return true;
}

std::string read_text(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void write_text(const fs::path& path, const std::string& data) {
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
}

void make_executable(const fs::path& path) {
    std::error_code ec;
    fs::permissions(path,
                    fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec |
                        fs::perms::others_read | fs::perms::others_exec,
                    fs::perm_options::replace, ec);
}

class TempDir {
public:
    TempDir() {
        static std::atomic<uint64_t> counter{0};
        std::error_code ec;
        path_ = fs::temp_directory_path(ec) /
                ("p31l96_test-" + std::to_string(::getpid()) + "-" +
                 std::to_string(counter.fetch_add(1)));
        fs::remove_all(path_, ec);
        fs::create_directories(path_, ec);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path_, ec);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    const fs::path& path() const { return path_; }

private:
    fs::path path_;
};

/* Flip exactly one byte (two hex chars) of the pinned compiler hash (or of the
 * first 64-hex pin when the compiler is absent). A single byte is the smallest
 * mutation the plan's cut-wire names; any change to the pinned SHA must be
 * caught, and the U21 object-cache key derived from the pins must move too. */
bool mutate_one_pinned_byte(std::string& text) {
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    const auto mutate_at = [&](size_t value_pos) {
        if (value_pos == std::string::npos || value_pos + 64 > text.size()) return false;
        std::string value = text.substr(value_pos, 64);
        if (!is_hex64(value)) return false;
        int byte = (nibble(value[0]) << 4) | nibble(value[1]);
        byte ^= 0x01;
        static constexpr char kHex[] = "0123456789abcdef";
        value[0] = kHex[(byte >> 4) & 0xf];
        value[1] = kHex[byte & 0xf];
        text.replace(value_pos, 64, value);
        return true;
    };
    const std::string key = "\ncxx_bin_sha256=";
    const size_t key_pos = text.find(key);
    if (key_pos != std::string::npos && mutate_at(key_pos + key.size())) return true;
    for (size_t pos = text.find('='); pos != std::string::npos; pos = text.find('=', pos + 1)) {
        if (mutate_at(pos + 1)) return true;
    }
    return false;
}

/* A deliberately shallow verifier: it checks that every pin is present and
 * that the pinned compiler path exists, but never compares a hash. It accepts
 * the mutated lock - which is exactly why the hash comparison is not vacuous. */
bool presence_only_check(const fs::path& lock_path) {
    const auto pins = parse_toolchain_lock(read_text(lock_path));
    if (pins.empty()) return false;
    for (const auto& [key, value] : pins) {
        if (key == "approved_drift") continue;
        if (value.empty()) return false;
        if (key == "cxx_path" && value.rfind("NODATA:", 0) != 0) {
            std::error_code ec;
            if (!fs::exists(value, ec)) return false;
        }
    }
    return true;
}

/* ------------------------------------------------------------- U31 tests */

bool test_manifest_is_deterministic() {
    const ToolchainManifest a = capture_toolchain_manifest();
    const ToolchainManifest b = capture_toolchain_manifest();
    CHECK(is_hex64(a.composite_env_sha256), "composite is not 64 hex chars");
    CHECK(a.composite_env_sha256 == b.composite_env_sha256,
          "same tree produced two composite SHAs");
    std::cout << "  composite_env_sha256=" << a.composite_env_sha256 << "\n";
    CHECK(!a.kernel_release.empty(), "kernel release unobserved");
    if (a.landlock_abi_version == 0) {
        CHECK(a.nodata.count("landlock_abi") != 0, "abi 0 without a typed NODATA marker");
        std::cout << "  [NODATA] landlock-unavailable\n";
    } else {
        CHECK(a.nodata.count("landlock_abi") == 0, "abi present but marked NODATA");
    }
    return true;
}

bool test_file_hash_cache_matches_plain_sha() {
    TempDir dir;
    const fs::path file = dir.path() / "blob.bin";
    const std::string first = "hermetic-env-payload";
    write_text(file, first);
    const std::string expected = cyber::core::sha256_hex(first);
    CHECK(file_sha256_cached(file) == expected, "cached hash != plain SHA-256");
    CHECK(file_sha256_cached(file) == expected, "second cached hash changed");
    write_text(file, first + "-mutated");
    CHECK(file_sha256_cached(file) != expected, "cache ignored a content change");
    CHECK(file_sha256_cached(dir.path() / "absent.bin").empty(),
          "absent file must hash to the empty typed absence");
    return true;
}

bool test_lock_unchanged_ok() {
    TempDir dir;
    const fs::path lock = dir.path() / "toolchain.lock";
    write_text(lock, render_toolchain_lock(capture_toolchain_manifest()));
    const auto verified = verify_against_lock(lock);
    CHECK(verified.has_value(), std::string("unchanged lock rejected: ") + verified.error());
    CHECK(*verified, "unchanged lock did not verify");
    return true;
}

bool test_lock_1bit_flip_invalidates_u21() {
    TempDir dir;
    const fs::path lock = dir.path() / "toolchain.lock";
    std::string text = render_toolchain_lock(capture_toolchain_manifest());
    const std::string original = text;
    CHECK(mutate_one_pinned_byte(text), "no 64-hex pin available to mutate");
    write_text(lock, text);
    const auto verified = verify_against_lock(lock);
    CHECK(!verified.has_value(), "mutated lock was accepted");
    CHECK(verified.error().rfind("RED:toolchain-drift", 0) == 0,
          std::string("expected RED:toolchain-drift, got ") + verified.error());
    CHECK(verified.error().find(":pinned=") != std::string::npos &&
              verified.error().find(":actual=") != std::string::npos,
          "drift error is not typed with pinned/actual values: " + verified.error());
    CHECK(read_text(lock) == text, "verification mutated the lock file (repair must not happen)");
    std::cout << "  mutated 1 byte -> " << verified.error() << "\n";

    /* U21 invalidation: the object-cache key is derived from the pins, so the
     * mutated lock must address a different cache slot - a previously stored
     * object is a miss, never a stale hit. */
    const std::string key_before = object_cache_key_for_pins(parse_toolchain_lock(original));
    const std::string key_after = object_cache_key_for_pins(parse_toolchain_lock(text));
    CHECK(is_hex64(key_before) && is_hex64(key_after), "cache key is not 64 hex chars");
    CHECK(key_before != key_after, "1-byte pin mutation did not change the U21 cache key");
    std::cout << "  u21 key " << key_before.substr(0, 16) << " -> " << key_after.substr(0, 16)
              << "\n";

    cyber::control::ObjCacheConfig config;
    config.root = dir.path() / "objcache";
    cyber::control::ObjCache cache(config);
    const auto stored = cache.store(cyber::control::ObjectKind::OracleBaseObject, key_before,
                                    "cached-object-payload");
    CHECK(stored.has_value(), std::string("cache store failed: ") +
                                  (stored.has_value() ? std::string() : stored.error()));
    CHECK(cache.lookup_bytes(cyber::control::ObjectKind::OracleBaseObject, key_before).has_value(),
          "cached object is not reachable under the original key");
    CHECK(!cache.lookup_bytes(cyber::control::ObjectKind::OracleBaseObject, key_after).has_value(),
          "mutated toolchain hit a stale cached object");
    return true;
}

bool test_non_vacuity_presence_only_check_accepts_mutated_lock() {
    TempDir dir;
    const fs::path lock = dir.path() / "toolchain.lock";
    std::string text = render_toolchain_lock(capture_toolchain_manifest());
    CHECK(mutate_one_pinned_byte(text), "no 64-hex pin available to mutate");
    write_text(lock, text);
    CHECK(presence_only_check(lock),
          "presence-only check rejected the mutated lock (non-vacuity claim broken)");
    const auto verified = verify_against_lock(lock);
    CHECK(!verified.has_value(), "hash-checking verifier accepted the mutated lock");
    std::cout << "  mutated lock passes presence-only check, fails hash check\n";
    return true;
}

bool test_missing_and_empty_lock_are_typed_nodata() {
    TempDir dir;
    const auto missing = verify_against_lock(dir.path() / "absent.lock");
    CHECK(!missing.has_value(), "missing lock accepted");
    CHECK(missing.error() == "NODATA:toolchain-lock-absent",
          std::string("expected NODATA:toolchain-lock-absent, got ") + missing.error());

    const fs::path empty = dir.path() / "empty.lock";
    write_text(empty, "# only a comment\n\n");
    const auto empty_result = verify_against_lock(empty);
    CHECK(!empty_result.has_value(), "empty lock accepted");
    CHECK(empty_result.error() == "NODATA:toolchain-lock-empty",
          std::string("expected NODATA:toolchain-lock-empty, got ") + empty_result.error());
    return true;
}

bool test_unknown_key_and_approved_drift() {
    TempDir dir;
    const ToolchainManifest manifest = capture_toolchain_manifest();
    const fs::path unknown = dir.path() / "unknown.lock";
    write_text(unknown, "composite_env_sha256=" + manifest.composite_env_sha256 +
                            "\nbogus_pin=1\n");
    const auto rejected = verify_against_lock(unknown);
    CHECK(!rejected.has_value(), "unknown pin accepted");
    CHECK(rejected.error() == "NODATA:toolchain-lock-unknown-key",
          std::string("expected NODATA:toolchain-lock-unknown-key, got ") + rejected.error());

    const fs::path malformed = dir.path() / "malformed.lock";
    write_text(malformed, "composite_env_sha256=" + manifest.composite_env_sha256 +
                              "\nnot a pin line\n");
    const auto malformed_result = verify_against_lock(malformed);
    CHECK(!malformed_result.has_value(), "malformed lock accepted");
    CHECK(malformed_result.error() == "NODATA:toolchain-lock-malformed",
          std::string("expected NODATA:toolchain-lock-malformed, got ") +
              malformed_result.error());

    const fs::path approved = dir.path() / "approved.lock";
    std::string hex(64, '0');
    hex[0] = 'a';
    write_text(approved, "cxx_bin_sha256=" + hex +
                             "\ncomposite_env_sha256=" + manifest.composite_env_sha256 +
                             "\napproved_drift=cxx_bin_sha256\n");
    const auto allowed = verify_against_lock(approved);
    CHECK(allowed.has_value(), std::string("approved drift rejected: ") + allowed.error());
    return true;
}

/* ------------------------------------------------------------- W23 tests */

bool test_missing_lock_pins_env() {
    TempDir dir;
    const fs::path repo = dir.path() / "repo";
    const fs::path scratch = dir.path() / "scratch";
    write_text(repo / "main.cpp", "int main() { return 0; }\n");

    HealOptions options;
    options.repo_root = repo;
    options.scratch_root = scratch;
    options.lock_path = dir.path() / "absent.lock";
    options.compile_timeout_ms = 10000;

    const EnvHealReceipt receipt = heal_environment(options);
    CHECK(receipt.toolchain_status == "NODATA:toolchain-lock-absent",
          "missing lock not typed: " + receipt.toolchain_status);
    CHECK(receipt.verdict == "PINNED_LKG_ENV",
          "unverifiable toolchain did not pin the environment: " + receipt.verdict);
    return true;
}

bool test_compdb_validator_rejects_corrupt() {
    TempDir dir;
    const fs::path corrupt = dir.path() / "compile_commands.json";
    write_text(corrupt, "{ this is not json\n");
    const auto rejected = validate_compile_commands(corrupt);
    CHECK(!rejected.has_value(), "corrupt compile_commands.json accepted");
    CHECK(rejected.error().rfind("RED:", 0) == 0, "corrupt compdb not a RED");
    return true;
}

bool test_corrupt_compdb_and_crashing_lsp_healed() {
    TempDir dir;
    const fs::path repo = dir.path() / "repo";
    const fs::path scratch = dir.path() / "scratch";
    write_text(repo / "include" / "answer.hpp",
               "#pragma once\ninline int answer() { return 42; }\n");
    write_text(repo / "src" / "main.cpp",
               "#include \"answer.hpp\"\nint main() { return answer() == 42 ? 0 : 1; }\n");
    write_text(repo / "compile_commands.json", "{ this is not json\n");

    const fs::path crashing = dir.path() / "lsp_crash.sh";
    write_text(crashing, "#!/bin/sh\nexit 3\n");
    make_executable(crashing);

    HealOptions options;
    options.repo_root = repo;
    options.scratch_root = scratch;
    options.lsp_wrapper = crashing;
    options.lsp_probe_timeout_ms = 250;
    options.lsp_crash_threshold = 2;
    options.compile_timeout_ms = 10000;

    const auto started = std::chrono::steady_clock::now();
    const EnvHealReceipt receipt = heal_environment(options);
    const uint64_t wall_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - started)
            .count());

    CHECK(wall_ms < 20000, "heal exceeded its bounded wall budget");
    std::cout << "  compdb=" << receipt.compdb_status << "\n"
              << "  lsp=" << receipt.lsp_status << " probes=" << receipt.lsp_probes
              << " crashes=" << receipt.lsp_crashes << "\n"
              << "  sandbox=" << receipt.sandbox_status << " verdict=" << receipt.verdict
              << " wall_ms=" << wall_ms << "\n"
              << "  before=" << receipt.before_env_sha256 << "\n"
              << "  after =" << receipt.after_env_sha256 << "\n"
              << "  receipt_sha256=" << receipt.receipt_sha256 << "\n";
    CHECK(receipt.lsp_status.rfind("NODATA:lsp-quarantined", 0) == 0,
          "crashing LSP was not quarantined: " + receipt.lsp_status);
    CHECK(receipt.lsp_status.size() > std::string("NODATA:lsp-quarantined").size(),
          "quarantine status did not name the LSP: " + receipt.lsp_status);
    CHECK(receipt.lsp_crashes >= 2, "crash loop was not observed twice");
    CHECK(receipt.compdb_status.rfind("REGENERATED:", 0) == 0,
          "compdb was not regenerated: " + receipt.compdb_status);
    CHECK(receipt.verdict == "PINNED_LKG_ENV", "unexpected verdict: " + receipt.verdict);
    CHECK(receipt.decision == "PIN_LKG", "unexpected decision: " + receipt.decision);
    CHECK(receipt.reproducible_build_ok, "shadow build was not proven");
    CHECK(receipt.repos_healed == 1, "repo was not counted as healed");
    CHECK(receipt.before_env_sha256 != receipt.after_env_sha256,
          "before/after env SHA did not change after a repair");
    CHECK(is_hex64(receipt.receipt_sha256), "receipt SHA is not 64 hex chars");
    CHECK(!receipt.regenerated_compdb_path.empty(), "no regenerated compdb path");
    CHECK(fs::exists(receipt.regenerated_compdb_path), "regenerated compdb was not persisted");
    CHECK(validate_compile_commands(receipt.regenerated_compdb_path).has_value(),
          "regenerated compdb is not valid");
    CHECK(validate_compile_commands(repo / "compile_commands.json").has_value(),
          "repo compdb was not replaced with a valid database");
    CHECK(!receipt.quarantine_path.empty() && fs::exists(receipt.quarantine_path),
          "quarantine marker missing");

    const bool saw_compdb =
        std::find(receipt.detected_kinds.begin(), receipt.detected_kinds.end(),
                  EnvDriftKind::CompdbStale) != receipt.detected_kinds.end();
    const bool saw_lsp =
        std::find(receipt.detected_kinds.begin(), receipt.detected_kinds.end(),
                  EnvDriftKind::LspCrashLoop) != receipt.detected_kinds.end();
    CHECK(saw_compdb && saw_lsp, "both drifts were not classified");
    return true;
}

bool test_lsp_hang_is_bounded_and_quarantined() {
    TempDir dir;
    const fs::path repo = dir.path() / "repo";
    const fs::path scratch = dir.path() / "scratch";
    write_text(repo / "main.cpp", "int main() { return 0; }\n");

    const fs::path hanging = dir.path() / "lsp_hang.sh";
    write_text(hanging, "#!/bin/sh\nsleep 60\n");
    make_executable(hanging);

    HealOptions options;
    options.repo_root = repo;
    options.scratch_root = scratch;
    options.lsp_wrapper = hanging;
    options.lsp_probe_timeout_ms = 150;
    options.lsp_crash_threshold = 2;
    options.compile_timeout_ms = 10000;

    const auto started = std::chrono::steady_clock::now();
    const EnvHealReceipt receipt = heal_environment(options);
    const uint64_t wall_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - started)
            .count());

    CHECK(wall_ms < 5000, "hanging LSP was not killed within the probe budget");
    CHECK(receipt.lsp_status.rfind("NODATA:lsp-quarantined", 0) == 0,
          "hanging LSP was not quarantined: " + receipt.lsp_status);
    CHECK(receipt.lsp_probes >= 2 && receipt.lsp_crashes >= 2,
          "hang was not counted as a crash loop");
    return true;
}

bool test_landlock_canary_denies_write_outside_scratch() {
    const uint32_t abi = landlock_abi_version();
    if (abi == 0) {
        std::cout << "  [NODATA] landlock-unavailable\n";
        return true;
    }
    TempDir dir;
    const fs::path scratch = dir.path() / "scratch";
    fs::create_directories(scratch);
    const fs::path outside = dir.path() / "escape.txt";
    std::error_code ec;
    fs::remove(outside, ec);
    const std::string command = "echo probe > '" + outside.string() + "'";

    const auto control = cyber::env::detail::run_bounded({"/bin/sh", "-c", command},
                                                         scratch, 2000);
    CHECK(control.exit_code == 0, "control write failed; canary is inconclusive");
    CHECK(fs::exists(outside), "control write did not create the file");
    fs::remove(outside, ec);

    const auto jailed = cyber::env::detail::run_bounded({"/bin/sh", "-c", command},
                                                        scratch, 2000, scratch);
    CHECK(!fs::exists(outside), "Landlock jail allowed a write outside the scratch tree");
    CHECK(jailed.exit_code != 0, "jailed write unexpectedly succeeded");
    return true;
}

} // namespace

int main(int argc, char** argv) {
    struct Test {
        const char* name;
        bool (*fn)();
    };
    const Test tests[] = {
        {"manifest_is_deterministic", test_manifest_is_deterministic},
        {"file_hash_cache_matches_plain_sha", test_file_hash_cache_matches_plain_sha},
        {"lock_unchanged_ok", test_lock_unchanged_ok},
        {"lock_1bit_flip_invalidates_u21", test_lock_1bit_flip_invalidates_u21},
        {"non_vacuity_presence_only_check_accepts_mutated_lock",
         test_non_vacuity_presence_only_check_accepts_mutated_lock},
        {"missing_and_empty_lock_are_typed_nodata", test_missing_and_empty_lock_are_typed_nodata},
        {"unknown_key_and_approved_drift", test_unknown_key_and_approved_drift},
        {"missing_lock_pins_env", test_missing_lock_pins_env},
        {"compdb_validator_rejects_corrupt", test_compdb_validator_rejects_corrupt},
        {"corrupt_compdb_and_crashing_lsp_healed", test_corrupt_compdb_and_crashing_lsp_healed},
        {"lsp_hang_is_bounded_and_quarantined", test_lsp_hang_is_bounded_and_quarantined},
        {"landlock_canary_denies_write_outside_scratch",
         test_landlock_canary_denies_write_outside_scratch},
    };

    std::string only;
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--case" && i + 1 < argc) only = argv[++i];
    }
    bool found = only.empty();
    for (const Test& test : tests) {
        if (!only.empty() && only != test.name) continue;
        found = true;
        if (test.fn()) {
            ++g_passed;
            std::cout << "[PASS] " << test.name << "\n";
        } else {
            ++g_failed;
        }
    }
    if (!found) {
        std::cerr << "unknown case: " << only << "\n";
        return 2;
    }
    std::cout << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
