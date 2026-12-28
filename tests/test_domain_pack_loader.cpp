/*
 * CYBER_DOMAIN_PACK_ABI_V1 native loader - ABI, pin, honesty floor, rights.
 *
 * A small fixture shared object is built in-test against the shipped header.
 * Its manifest reads a handful of environment variables at call time, so one
 * pinned .so drives every leg through the real dlopen path:
 *   - a valid manifest loads with the exact ABI version and struct_size;
 *   - a wrong abi_version or struct_size is ABI_VERSION_OR_SIZE_MISMATCH;
 *   - a -fsyntax-only or `true` test_cmd is
 *     HONESTY_FLOOR_REJECTED_SYNTAX_ONLY_TEST_CMD;
 *   - a SHA-256 pin mismatch is DOMAIN_PACK_SHA256_MISMATCH;
 *   - a QUARANTINE pack is refused for a host project (worktree_root) and,
 *     with no host root, may only be held (never exported).
 *
 * Scratch lives under /tmp/opencode.
 */

#include "cyber/domain_pack_abi.hpp"
#include "cyber/domain_pack_loader.hpp"

#include "cyber/core.hpp" // sha256_hex
#include "cyber/sandbox.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

namespace fs = std::filesystem;

namespace {

test_support::ScratchRoot g_scratch;

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& name, const std::string& detail = {}) {
    if (condition) {
        ++g_passed;
        std::printf("[PASS] %s\n", name.c_str());
    } else {
        ++g_failed;
        std::printf("[FAIL] %s", name.c_str());
        if (!detail.empty()) std::printf(" (%s)", detail.c_str());
        std::printf("\n");
    }
}

std::string read_all(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void write_text(const fs::path& path, const std::string& text) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << text;
}

/* The fixture manifest is env-driven so one built .so covers every leg. */
const char* const kFixtureSource = R"SRC(
#include "cyber/domain_pack_abi.hpp"
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

extern "C" {

static unsigned env_u32(const char* name, unsigned fallback) {
    const char* value = std::getenv(name);
    return value != nullptr ? static_cast<unsigned>(std::strtoul(value, nullptr, 10))
                            : fallback;
}

static const char* env_str(const char* name, const char* fallback) {
    const char* value = std::getenv(name);
    return value != nullptr && *value != '\0' ? value : fallback;
}

static bool probe_is(const char* probe, const char* expected) {
    return probe != nullptr && std::strcmp(probe, expected) == 0;
}

const CyberPackManifestV1* cyber_domain_pack_manifest_v1(void) {
    static CyberPackManifestV1 manifest;
    manifest.abi_version   = env_u32("W2_ABI", CYBER_DOMAIN_PACK_ABI_V1);
    const char* size = std::getenv("W2_STRUCT_SIZE");
    manifest.struct_size   = size != nullptr
                                 ? static_cast<uint32_t>(std::strtoul(size, nullptr, 10))
                                 : static_cast<uint32_t>(sizeof(CyberPackManifestV1));
    manifest.pack_id       = "w2.test.cpp23";
    manifest.language_set  = "cpp";
    manifest.build_cmd     = env_str("W2_BUILD_CMD", "g++ -std=c++23 -c pack.cpp");
    manifest.test_cmd      = env_str("W2_TEST_CMD", "ctest --output-on-failure");
    manifest.bench_cmd     = nullptr;
    manifest.rights_policy = env_str("W2_RIGHTS", "OPERATOR_OWNED");
    manifest.max_rss_bytes = 0;
    manifest.max_worktrees = 1;
    manifest.reserved_flags = 0;

    const char* probe = std::getenv("R89_PROBE");
    if (probe_is(probe, "socket_inet")) {
        errno = 0;
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd >= 0) {
            ::close(fd);
            manifest.pack_id = "w2.test.breach.socket";
        } else if (errno == EPERM || errno == EACCES) {
            manifest.pack_id = "w2.test.denied.socket";
        } else {
            manifest.pack_id = "w2.test.errno.socket";
        }
    } else if (probe_is(probe, "outside_read")) {
        const char* path = std::getenv("R89_OUTSIDE_PATH");
        errno = 0;
        int fd = path != nullptr ? ::open(path, O_RDONLY) : -1;
        if (fd >= 0) {
            ::close(fd);
            manifest.pack_id = "w2.test.breach.outside_read";
        } else if (path == nullptr) {
            manifest.pack_id = "w2.test.missing.path";
        } else if (errno == EPERM || errno == EACCES) {
            manifest.pack_id = "w2.test.denied.outside_read";
        } else {
            manifest.pack_id = "w2.test.errno.outside_read";
        }
    } else if (probe_is(probe, "outside_write")) {
        const char* path = std::getenv("R89_OUTSIDE_PATH");
        errno = 0;
        int fd = path != nullptr ? ::open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644) : -1;
        if (fd >= 0) {
            const ssize_t ignored = ::write(fd, "X", 1);
            (void)ignored;
            ::close(fd);
            manifest.pack_id = "w2.test.breach.outside_write";
        } else if (path == nullptr) {
            manifest.pack_id = "w2.test.missing.path";
        } else if (errno == EPERM || errno == EACCES) {
            manifest.pack_id = "w2.test.denied.outside_write";
        } else {
            manifest.pack_id = "w2.test.errno.outside_write";
        }
    } else if (probe_is(probe, "env")) {
        const char* secret = std::getenv("R89_PROBE_SECRET");
        const char* key = std::getenv("R89_PROBE_API_KEY");
        const char* allowed = std::getenv("R89_ALLOWED_VALUE");
        if (secret != nullptr || key != nullptr) {
            manifest.pack_id = "w2.test.env.leak";
        } else if (allowed != nullptr && std::strcmp(allowed, "visible") == 0) {
            manifest.pack_id = "w2.test.env.sanitized";
        } else {
            manifest.pack_id = "w2.test.env.allowed-missing";
        }
    }
    return &manifest;
}

int32_t cyber_domain_pack_verify_v1(const char* wt, const char* changed,
                                    CyberOracleVerdictV1* out) {
    (void)wt;
    (void)changed;
    const char* probe = std::getenv("R89_PROBE");
    if (probe_is(probe, "verify_socket")) {
        errno = 0;
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd >= 0) {
            ::close(fd);
            if (out != nullptr) {
                out->exit_code = 0;
                out->metric_name = "r89.verify.socket";
                out->reason_code = "OK";
            }
            return 0;
        }
        if (out != nullptr) {
            out->exit_code = -errno;
            out->metric_name = "r89.verify.socket";
            out->reason_code = "FAIL:socket-denied";
        }
        return -errno;
    }
    if (out != nullptr) {
        out->exit_code = 0;
        out->metric_value = 0.0;
        out->metric_name = "r89.verify";
        out->reason_code = "OK";
    }
    return 0;
}

} // extern "C"
)SRC";

/* Locate the repository root from the test working directory. */
fs::path find_source_root() {
    fs::path dir = fs::current_path();
    for (;;) {
        if (fs::exists(dir / "include" / "cyber" / "domain_pack_abi.hpp")) return dir;
        if (!dir.has_parent_path()) return {};
        dir = dir.parent_path();
    }
}

cyber::domain::LoadedDomainPack load(const fs::path& so, const std::string& pin,
                                     const std::string& computed = {},
                                     const fs::path&     root     = {}) {
    return cyber::domain::load_native_domain_pack(so, pin, computed, root);
}

void unset_all() {
    for (const char* name : {"W2_ABI", "W2_STRUCT_SIZE", "W2_BUILD_CMD", "W2_TEST_CMD",
                             "W2_RIGHTS"}) {
        ::unsetenv(name);
    }
}

void unset_probe_env() {
    for (const char* name : {"R89_PROBE", "R89_OUTSIDE_PATH", "R89_PROBE_SECRET",
                             "R89_PROBE_API_KEY", "R89_ALLOWED_VALUE"}) {
        ::unsetenv(name);
    }
}

bool same_policy(const cyber::sandbox::SandboxPolicy& a,
                 const cyber::sandbox::SandboxPolicy& b) {
    return a.landlock.read_only_paths == b.landlock.read_only_paths &&
           a.landlock.read_write_paths == b.landlock.read_write_paths &&
           a.landlock.write_only_paths == b.landlock.write_only_paths &&
           a.landlock.block_network == b.landlock.block_network &&
           a.landlock.enforce_abi6_scope == b.landlock.enforce_abi6_scope &&
           a.landlock.allow_ro_fallback_on_enosys ==
               b.landlock.allow_ro_fallback_on_enosys &&
           a.scratch_paths == b.scratch_paths &&
           a.enable_seccomp == b.enable_seccomp &&
           a.seccomp_mode == b.seccomp_mode &&
           a.allow_perf_event_open == b.allow_perf_event_open &&
           a.enable_rlimits == b.enable_rlimits &&
           a.rlimits.address_space_bytes == b.rlimits.address_space_bytes &&
           a.rlimits.cpu_seconds == b.rlimits.cpu_seconds &&
           a.rlimits.file_size_bytes == b.rlimits.file_size_bytes &&
           a.rlimits.open_files == b.rlimits.open_files &&
           a.require_landlock == b.require_landlock &&
           a.require_seccomp == b.require_seccomp &&
           a.require_rlimits == b.require_rlimits &&
           a.allow_degraded == b.allow_degraded;
}

struct AbiOverrideGuard {
    explicit AbiOverrideGuard(int abi) {
        cyber::sandbox::set_landlock_abi_probe_override_for_test(abi);
    }
    ~AbiOverrideGuard() {
        cyber::sandbox::set_landlock_abi_probe_override_for_test(0);
    }
    AbiOverrideGuard(const AbiOverrideGuard&) = delete;
    AbiOverrideGuard& operator=(const AbiOverrideGuard&) = delete;
};

std::string pack_id_of(const cyber::domain::LoadedDomainPack& pack) {
    return pack.manifest.pack_id != nullptr ? std::string(pack.manifest.pack_id)
                                            : std::string();
}

} // namespace

int main() {
    const fs::path root = find_source_root();
    if (root.empty()) {
        std::printf("NODATA:source-root-not-found\n");
        return 2;
    }

    const fs::path scratch = g_scratch / "w2_domain_pack";
    std::error_code ec;
    fs::remove_all(scratch, ec);
    fs::create_directories(scratch / "host", ec);
    check(!ec, "scratch directory is creatable", ec.message());

    const fs::path src = scratch / "pack.cpp";
    const fs::path so  = scratch / "pack.so";
    write_text(src, kFixtureSource);
    const std::string build = "g++ -std=c++23 -shared -fPIC -O1 -I'" +
                              (root / "include").string() + "' -o '" + so.string() + "' '" +
                              src.string() + "' 2>/dev/null";
    check(std::system(build.c_str()) == 0, "fixture domain pack builds", build);
    if (!fs::exists(so)) {
        std::printf("NODATA:fixture-pack-not-built\n");
        return 2;
    }

    const std::string sha = cyber::core::sha256_hex(read_all(so));
    check(sha.size() == 64, "fixture pack has a SHA-256 pin", sha);

    unset_all();

    /* Positive control: the valid manifest loads with the exact ABI shape. */
    {
        const auto pack = load(so, sha, {}, scratch / "host");
        check(pack.load_error.empty(), "valid pack loads into a host project",
              pack.load_error);
        check(pack.manifest.abi_version == CYBER_DOMAIN_PACK_ABI_V1,
              "manifest abi_version is exactly the ABI version",
              std::to_string(pack.manifest.abi_version));
        check(pack.manifest.struct_size == sizeof(CyberPackManifestV1),
              "manifest struct_size is exactly sizeof(CyberPackManifestV1)",
              std::to_string(pack.manifest.struct_size));
        check(pack.pack_sha256 == sha, "loaded pack records the verified pin");
    }

    /* Wrong abi_version. */
    {
        ::setenv("W2_ABI", "2", 1);
        const auto pack = load(so, sha, {}, scratch / "host");
        check(pack.load_error == "ABI_VERSION_OR_SIZE_MISMATCH",
              "abi_version=2 is refused with a typed error", pack.load_error);
        ::unsetenv("W2_ABI");
    }

    /* Wrong struct_size (one byte short). */
    {
        const std::string wrong = std::to_string(sizeof(CyberPackManifestV1) - 1);
        ::setenv("W2_STRUCT_SIZE", wrong.c_str(), 1);
        const auto pack = load(so, sha, {}, scratch / "host");
        check(pack.load_error == "ABI_VERSION_OR_SIZE_MISMATCH",
              "a 1-byte struct_size tamper is refused", pack.load_error);
        ::unsetenv("W2_STRUCT_SIZE");
    }

    /* Honesty floor: a compile-only or vacuous test command is not an oracle. */
    {
        ::setenv("W2_TEST_CMD", "-fsyntax-only", 1);
        const auto pack = load(so, sha, {}, scratch / "host");
        check(pack.load_error == "HONESTY_FLOOR_REJECTED_SYNTAX_ONLY_TEST_CMD",
              "-fsyntax-only test_cmd is refused", pack.load_error);
        ::unsetenv("W2_TEST_CMD");
    }
    {
        ::setenv("W2_TEST_CMD", "true", 1);
        const auto pack = load(so, sha, {}, scratch / "host");
        check(pack.load_error == "HONESTY_FLOOR_REJECTED_SYNTAX_ONLY_TEST_CMD",
              "vacuous `true` test_cmd is refused", pack.load_error);
        ::unsetenv("W2_TEST_CMD");
    }

    /* SHA-256 pin mismatch, both the pin and the caller-computed digest. */
    {
        const auto pack = load(so, "deadbeef", {}, scratch / "host");
        check(pack.load_error == "DOMAIN_PACK_SHA256_MISMATCH",
              "a wrong pin is DOMAIN_PACK_SHA256_MISMATCH", pack.load_error);
    }
    {
        const auto pack = load(so, sha, "deadbeef", scratch / "host");
        check(pack.load_error == "DOMAIN_PACK_SHA256_MISMATCH",
              "a wrong caller-computed digest is refused", pack.load_error);
    }

    /* QUARANTINE: held without a host root, refused for a host project. */
    {
        ::setenv("W2_RIGHTS", "QUARANTINE", 1);
        const auto held = load(so, sha);
        check(held.load_error.empty(), "QUARANTINE pack is held without a host root",
              held.load_error);
        const auto policy =
            cyber::domain::domain_pack_rights_policy(held.manifest.rights_policy);
        check(!cyber::domain::domain_pack_may_export(policy),
              "a held QUARANTINE pack may never export");

        const auto refused = load(so, sha, {}, scratch / "host");
        check(refused.load_error == "DOMAIN_PACK_QUARANTINE_FOR_HOST_PROJECT",
              "QUARANTINE pack is refused for a host project", refused.load_error);
        ::unsetenv("W2_RIGHTS");
    }

    /* Plan 08: the loader delegates policy composition to the unified preset
     * and has no private divergent Landlock/seccomp/rlimit fields. */
    {
        const std::vector<std::string> ro = {"/core/tree", "/declared/tables"};
        const std::vector<std::string> wo = {"/declared/drop"};
        const std::string scratch_path = "/tmp/opencode/r89-pack-scratch";
        const auto from_loader =
            cyber::domain::domain_pack_loader_sandbox_policy(ro, wo, scratch_path);
        cyber::sandbox::DomainPackSandboxConfig cfg;
        cfg.read_only_paths = ro;
        cfg.write_only_paths = wo;
        cfg.scratch_path = scratch_path;
        const auto preset = cyber::sandbox::domain_pack_sandbox_preset(cfg);
        check(same_policy(from_loader, preset),
              "Plan 08: loader policy equals domain_pack_sandbox_preset() output");
        check(!from_loader.allow_degraded && from_loader.require_landlock &&
                  from_loader.require_seccomp && from_loader.require_rlimits,
              "Plan 08: loader policy is fail-closed strict (no degraded fallback)");
        check(from_loader.landlock.block_network &&
                  from_loader.landlock.enforce_abi6_scope &&
                  !from_loader.landlock.allow_ro_fallback_on_enosys,
              "Plan 08: loader policy blocks network, requires ABI6 scope, no RO chmod fallback");
        check(from_loader.enable_seccomp &&
                  from_loader.seccomp_mode == cyber::sandbox::SeccompMode::Allowlist &&
                  !from_loader.allow_perf_event_open,
              "Plan 08: loader policy uses seccomp allowlist and denies perf_event_open");
        check(from_loader.enable_rlimits &&
                  from_loader.rlimits.address_space_bytes > 0 &&
                  from_loader.rlimits.cpu_seconds > 0 &&
                  from_loader.rlimits.file_size_bytes > 0 &&
                  from_loader.rlimits.open_files > 0,
              "Plan 08: loader policy carries conservative non-zero rlimits");
        check(from_loader.landlock.read_only_paths == ro &&
                  from_loader.landlock.write_only_paths == wo &&
                  from_loader.scratch_paths == std::vector<std::string>{scratch_path},
              "Plan 08: loader policy preserves exact allowlists and scratch path");

        const std::string loader_src =
            read_all(root / "src" / "core" / "domain_pack_loader.cpp");
        check(loader_src.find("domain_pack_sandbox_preset") != std::string::npos,
              "Plan 08: loader source calls unified domain_pack_sandbox_preset()");
        check(loader_src.find("pack_sandbox_policy") == std::string::npos,
              "Plan 08: loader has no private pack_sandbox_policy composer");
        const bool no_private_fields =
            loader_src.find("allow_degraded =") == std::string::npos &&
            loader_src.find("seccomp_mode =") == std::string::npos &&
            loader_src.find("block_network =") == std::string::npos &&
            loader_src.find("enforce_abi6_scope =") == std::string::npos &&
            loader_src.find("allow_perf_event_open =") == std::string::npos &&
            loader_src.find("require_seccomp =") == std::string::npos &&
            loader_src.find("require_landlock =") == std::string::npos &&
            loader_src.find("require_rlimits =") == std::string::npos &&
            loader_src.find("allow_ro_fallback_on_enosys =") == std::string::npos &&
            loader_src.find("rlimits.") == std::string::npos;
        check(no_private_fields,
              "Plan 08: loader source sets no private sandbox policy fields");
    }

    /* Plan 08: an allowed pack loads through the unified preset and emits the
     * full enforcement receipt. */
    {
        unset_probe_env();
        const auto pack = load(so, sha, {}, scratch / "host");
        check(pack.load_error.empty(), "Plan 08: allowed pack loads through unified preset",
              pack.load_error);
        check(pack.receipt.verdict == "OK", "Plan 08: allowed pack receipt verdict is OK",
              pack.receipt.verdict);
        check(pack.receipt.sandbox_enforced && pack.receipt.landlock_enforced &&
                  pack.receipt.seccomp_enforced,
              "Plan 08: receipt records Landlock + seccomp enforcement");
        check(pack.receipt.detail.find("Landlock ABI") != std::string::npos &&
                  pack.receipt.detail.find("seccomp allowlist") != std::string::npos,
              "Plan 08: receipt detail names Landlock ABI and seccomp allowlist",
              pack.receipt.detail);
    }

    /* Plan 08: unsupported Landlock (ENOSYS) and ABI too low (3) fail closed
     * with typed NODATA and never dlopen outside the jail. */
    for (const int bad_abi : {-ENOSYS, 3}) {
        AbiOverrideGuard guard(bad_abi);
        const auto blocked = load(so, sha, {}, scratch / "host");
        const std::string label = bad_abi == 3 ? "abi=3" : "ENOSYS";
        check(blocked.load_error.rfind("NODATA:pack-sandbox-unavailable:", 0) == 0,
              "Plan 08: " + label + " load fails closed typed NODATA", blocked.load_error);
        check(blocked.dl_handle == nullptr && blocked.verify_fn == nullptr,
              "Plan 08: " + label + " performs no unjailed dlopen");
        check(blocked.receipt.verdict.rfind("NODATA:pack-sandbox-unavailable:", 0) == 0,
              "Plan 08: " + label + " failure receipt is typed NODATA",
              blocked.receipt.verdict);
        check(!blocked.receipt.sandbox_enforced,
              "Plan 08: " + label + " never reports sandbox_enforced");
    }

    /* Plan 08: verify path also fails closed typed NODATA without calling
     * verify_fn when Landlock is unavailable. */
    {
        const auto pack = load(so, sha, {}, scratch / "host");
        check(pack.load_error.empty(), "Plan 08: verify-closed deps pack loads", pack.load_error);
        {
            AbiOverrideGuard guard(-ENOSYS);
            const auto blocked =
                cyber::domain::run_native_domain_pack_verify(pack, scratch / "host", "[]");
            check(!blocked.ok &&
                      blocked.error.rfind("NODATA:pack-sandbox-unavailable:", 0) == 0,
                  "Plan 08: verify fails closed typed NODATA on ENOSYS", blocked.error);
            check(blocked.receipt.verdict.rfind("NODATA:pack-sandbox-unavailable:", 0) == 0,
                  "Plan 08: verify receipt is typed NODATA", blocked.receipt.verdict);
            check(blocked.verdict.reason_code == nullptr ||
                      blocked.verdict.reason_code[0] == '\0',
                  "Plan 08: verify_fn is never called when jail setup fails");
        }
    }

    /* Plan 08: forbidden read/write outside pack+worktree and AF_INET socket
     * are denied inside the loader jail. */
    {
        const fs::path outside_dir = g_scratch / "r89_outside";
        std::error_code oec;
        fs::remove_all(outside_dir, oec);
        fs::create_directories(outside_dir, oec);
        write_text(outside_dir / "secret.txt", "SECRET\n");

        unset_probe_env();
        ::setenv("R89_PROBE", "outside_read", 1);
        ::setenv("R89_OUTSIDE_PATH", (outside_dir / "secret.txt").string().c_str(), 1);
        const auto denied_read = load(so, sha, {}, scratch / "host");
        check(denied_read.load_error.empty(), "Plan 08: outside-read probe pack loads",
              denied_read.load_error);
        check(pack_id_of(denied_read) == "w2.test.denied.outside_read",
              "Plan 08: loader denies read outside declared pack paths",
              pack_id_of(denied_read));
        ::setenv("R89_PROBE", "outside_write", 1);
        const fs::path breach = outside_dir / "breach.txt";
        ::setenv("R89_OUTSIDE_PATH", breach.string().c_str(), 1);
        const auto denied_write = load(so, sha, {}, scratch / "host");
        check(denied_write.load_error.empty(), "Plan 08: outside-write probe pack loads",
              denied_write.load_error);
        check(pack_id_of(denied_write) == "w2.test.denied.outside_write",
              "Plan 08: loader denies write outside declared pack paths",
              pack_id_of(denied_write));
        check(!fs::exists(breach), "Plan 08: outside breach file was never created");

        ::setenv("R89_PROBE", "socket_inet", 1);
        const auto denied_socket = load(so, sha, {}, scratch / "host");
        check(denied_socket.load_error.empty(), "Plan 08: socket probe pack loads",
              denied_socket.load_error);
        check(pack_id_of(denied_socket) == "w2.test.denied.socket",
              "Plan 08: loader denies AF_INET socket in manifest call",
              pack_id_of(denied_socket));
        unset_probe_env();
    }

    /* Plan 08: network denied inside verify_fn too (RED:PACK_ESCAPE), with
     * unjailed negative control. */
    {
        unset_probe_env();
        const auto pack = load(so, sha, {}, scratch / "host");
        check(pack.load_error.empty(), "Plan 08: verify-escape pack loads", pack.load_error);
        ::setenv("R89_PROBE", "verify_socket", 1);
        const auto blocked =
            cyber::domain::run_native_domain_pack_verify(pack, scratch / "host", "[]");
        check(!blocked.ok && blocked.error == "RED:PACK_ESCAPE",
              "Plan 08: verify AF_INET socket is RED:PACK_ESCAPE", blocked.error);
        check(blocked.receipt.verdict == "RED:PACK_ESCAPE",
              "Plan 08: verify escape receipt is RED:PACK_ESCAPE", blocked.receipt.verdict);
        CyberOracleVerdictV1 direct{};
        const int32_t direct_rc =
            pack.verify_fn != nullptr
                ? pack.verify_fn((scratch / "host").string().c_str(), "[]", &direct)
                : -1;
        check(direct_rc == 0,
              "Plan 08: unjailed verify negative control opens AF_INET socket",
              std::to_string(direct_rc));
        unset_probe_env();
    }

    /* Plan 08: child environment hygiene strips denied variables while pack
     * code runs and restores them afterwards; allowed variables stay. */
    {
        unset_probe_env();
        ::setenv("R89_PROBE", "env", 1);
        ::setenv("R89_PROBE_SECRET", "top-secret", 1);
        ::setenv("R89_PROBE_API_KEY", "api-key", 1);
        ::setenv("R89_ALLOWED_VALUE", "visible", 1);
        const auto pack = load(so, sha, {}, scratch / "host");
        check(pack.load_error.empty(), "Plan 08: env probe pack loads", pack.load_error);
        check(pack_id_of(pack) == "w2.test.env.sanitized",
              "Plan 08: loader strips *_SECRET/*_API_KEY env while keeping allowed env",
              pack_id_of(pack));
        const char* restored_secret = std::getenv("R89_PROBE_SECRET");
        const char* restored_key = std::getenv("R89_PROBE_API_KEY");
        check(restored_secret != nullptr && std::string(restored_secret) == "top-secret",
              "Plan 08: denied env binding is restored after pack jail");
        check(restored_key != nullptr && std::string(restored_key) == "api-key",
              "Plan 08: API key env binding is restored after pack jail");
        unset_probe_env();
    }

    /* The environment really is the signal: after every negative leg the
     * unchanged .so loads again (no check passed because the signal was stuck). */
    {
        const auto pack = load(so, sha, {}, scratch / "host");
        check(pack.load_error.empty(), "valid pack loads again after the negatives",
              pack.load_error);
    }

    std::printf("\n%d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
