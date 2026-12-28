/* Plan 08 Domain-Pack sandbox gaps (REQ-08.2-07 / CW_PACK_ESCAPE):
 *  - strict pack-sandbox preset (Landlock ABI 6 + seccomp no-net + rlimits,
 *    read-only / write-only / scratch lists, no degraded mode)
 *  - fail-closed typed NODATA when Landlock is unavailable or ABI is too low
 *  - write-only Landlock rules never grant read/execute
 *  - child environment hygiene (loader / interpreter injection stripped)
 *  - FICLONE CoW clone real-or-NODATA timing honesty + OverlayFS ban
 *
 * Every kernel confinement check runs in a forked child; the parent stays
 * unconfined and acts as the negative control. When the host kernel lacks
 * Landlock ABI 6 the enforcement matrix prints typed NODATA instead of passing.
 */
#include "cyber/sandbox.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <string>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include "scratch_root.hpp"

namespace {

const test_support::ScratchRoot& scratch_root() {
    static const test_support::ScratchRoot root;
    return root;
}

int g_passed = 0;
int g_failed = 0;
int g_nodata = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << msg \
                      << "\n";                                                     \
            return false;                                                          \
        }                                                                          \
    } while (0)

void run_test(const char* name, bool (*fn)()) {
    if (fn()) {
        std::cout << "[PASS] " << name << "\n";
        ++g_passed;
    } else {
        std::cerr << "[FAIL] " << name << "\n";
        ++g_failed;
    }
}

void report_nodata(const char* what, const char* reason) {
    std::cout << "  [NODATA] " << what << " -> NODATA:" << reason << "\n";
    ++g_nodata;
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

struct ForkOutcome {
    int bits = -1;
};

ForkOutcome run_forked(const std::function<int()>& child_body) {
    ForkOutcome out;
    int fds[2] = {-1, -1};
    if (::pipe(fds) != 0) return out;
    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return out;
    }
    if (pid == 0) {
        ::close(fds[0]);
        const int bits = child_body();
        const ssize_t ignored = ::write(fds[1], &bits, sizeof(bits));
        (void)ignored;
        ::close(fds[1]);
        ::_exit(0);
    }
    ::close(fds[1]);
    int32_t bits = -1;
    const ssize_t got = ::read(fds[0], &bits, sizeof(bits));
    ::close(fds[0]);
    int status = 0;
    const pid_t waited = ::waitpid(pid, &status, 0);
    if (waited != pid || !WIFEXITED(status) ||
        got != static_cast<ssize_t>(sizeof(bits))) {
        return out;
    }
    out.bits = bits;
    return out;
}

bool expect_denied(int fd, int err) {
    if (fd >= 0) {
        ::close(fd);
        return false;
    }
    return err == EPERM || err == EACCES;
}

/* The pack preset carries a 2 GiB RLIMIT_AS.  ASan reserves ~20 TiB of shadow
 * address space before main(), so applying that rlimit makes the instrumented
 * allocator abort ("ERROR: Failed to mmap") - measured, not assumed.  Under
 * instrumentation only the address-space leg is dropped, with a typed NODATA
 * line; Landlock and seccomp stay enforced and the release build keeps the
 * full preset unchanged. */
cyber::sandbox::SandboxPolicy pack_preset_for_this_host(
    const cyber::sandbox::DomainPackSandboxConfig& cfg, const char* token) {
    cyber::sandbox::SandboxPolicy preset =
        cyber::sandbox::domain_pack_sandbox_preset(cfg);
#if defined(__SANITIZE_ADDRESS__)
    std::cout << "  [NODATA] " << token
              << " rlimit address-space leg -> NODATA:rlimit-as-incompatible-with-asan\n";
    ++g_nodata;
    preset.require_rlimits = false;
    preset.enable_rlimits = false;
#else
    (void)token;
#endif
    return preset;
}

/* ==========================================================================
 * (1) Pack sandbox preset: all strict restrictions, no degraded mode.
 * ========================================================================== */

bool test_pack_preset_restricts() {
    using namespace cyber::sandbox;

    DomainPackSandboxConfig cfg;
    cfg.read_only_paths = {"/core/tree", "/declared/tables"};
    cfg.write_only_paths = {"/declared/drop"};
    cfg.scratch_path = "/scratch/pack";
    const SandboxPolicy preset = domain_pack_sandbox_preset(cfg);

    CHECK(preset.require_landlock, "preset must require Landlock");
    CHECK(preset.require_seccomp, "preset must require seccomp");
    CHECK(preset.require_rlimits, "preset must require rlimits");
    CHECK(!preset.allow_degraded, "preset must be fail-closed (no degraded jail)");
    CHECK(preset.enable_seccomp, "preset must enable seccomp");
    CHECK(preset.seccomp_mode == SeccompMode::Allowlist, "preset seccomp must be allowlist");
    CHECK(!preset.allow_perf_event_open, "perf_event_open must be denied");
    CHECK(preset.enable_rlimits, "preset must enable rlimits");
    CHECK(preset.rlimits.address_space_bytes > 0 &&
              preset.rlimits.cpu_seconds > 0 &&
              preset.rlimits.file_size_bytes > 0 &&
              preset.rlimits.open_files > 0,
          "preset rlimits must be conservative non-zero caps");
    CHECK(preset.landlock.block_network, "preset must block network");
    CHECK(preset.landlock.enforce_abi6_scope, "preset must require ABI 6 scope");
    CHECK(!preset.landlock.allow_ro_fallback_on_enosys,
          "preset must not chmod-fallback across the RO tree");
    CHECK(preset.landlock.read_only_paths == cfg.read_only_paths,
          "preset preserves explicit read-only allowlist");
    CHECK(preset.landlock.write_only_paths == cfg.write_only_paths,
          "preset preserves explicit write-only allowlist");
    CHECK(preset.landlock.read_write_paths.empty(),
          "preset grants no extra read-write paths besides scratch");
    CHECK(preset.scratch_paths == std::vector<std::string>{"/scratch/pack"},
          "preset wires the private scratch path");

    DomainPackSandboxConfig empty_cfg;
    const SandboxPolicy empty = domain_pack_sandbox_preset(empty_cfg);
    CHECK(empty.scratch_paths.empty() && empty.landlock.read_only_paths.empty() &&
              empty.landlock.write_only_paths.empty(),
          "empty config yields empty allowlists; nothing is granted implicitly");
    return true;
}

/* ==========================================================================
 * (2) Fail-closed typed NODATA on unavailable Landlock / ABI too low.
 * ========================================================================== */

bool test_unsupported_abi_typed_nodata() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    const fs::path base = scratch_root() / "plan08_abi";
    std::error_code ec;
    fs::remove_all(base, ec);
    const fs::path ro = base / "ro";
    const fs::path scratch = base / "scratch";
    fs::create_directories(ro, ec);
    fs::create_directories(scratch, ec);

    DomainPackSandboxConfig cfg;
    cfg.read_only_paths = {ro.string()};
    cfg.scratch_path = scratch.string();
    const SandboxPolicy preset = domain_pack_sandbox_preset(cfg);

    {
        AbiOverrideGuard guard(-ENOSYS);
        const SandboxCapability cap = sandbox_capability(preset);
        CHECK(cap.landlock_fs.status == MechanismStatus::Unsupported &&
                  !cap.landlock_fs.enforced,
              "no Landlock must be Unsupported, never enforced");
        CHECK(cap.landlock_fs.reason.rfind("NODATA:", 0) == 0,
              "unsupported Landlock reason must be typed NODATA: " + cap.landlock_fs.reason);
        CHECK(!cap.fully_enforced && cap.summary.rfind("NODATA:", 0) == 0,
              "capability summary must be typed NODATA");

        const ForkOutcome apply_outcome = run_forked([&]() -> int {
            const SandboxResult r = apply_sandbox(preset);
            int bits = 0;
            if (r.ok) bits |= 1;
            if (r.error != SandboxError::Unsupported) bits |= 2;
            if (r.code.rfind("NODATA:", 0) != 0) bits |= 4;
            if (r.err != ENOTSUP) bits |= 8;
            if (r.capability.landlock_fs.enforced) bits |= 16;
            return bits;
        });
        CHECK(apply_outcome.bits == 0,
              "apply_sandbox must fail closed with typed NODATA: bits=" +
                  std::to_string(apply_outcome.bits));

        bool child_ran = false;
        const SandboxExecResult exec = run_in_sandbox_jail(preset, [&]() -> int {
            child_ran = true;
            return 0;
        });
        CHECK(!exec.ok, "composed jail must fail closed without Landlock");
        CHECK(!child_ran, "child body must never run when the jail is unavailable");
        CHECK(exec.exit_code == 126, "failed jail child must exit 126");
        CHECK(!exec.sandbox_enforced, "must never report sandbox_enforced");
        CHECK(exec.sandbox_error == SandboxError::Unsupported,
              "failure must carry typed Unsupported");

        LandlockPolicy ll;
        ll.read_only_paths = {ro.string()};
        ll.allow_ro_fallback_on_enosys = false;
        std::string lerr;
        const int lrc = apply_landlock_self(ll, &lerr);
        CHECK(lrc == -ENOSYS, "apply_landlock_self must return -ENOSYS");
        CHECK(lerr.rfind("NODATA:landlock-unavailable:", 0) == 0,
              "apply_landlock_self error must be typed NODATA: " + lerr);
        bool landlock_child_ran = false;
        const SandboxExecResult lres = run_in_landlock_jail(ll, [&]() -> int {
            landlock_child_ran = true;
            return 0;
        });
        CHECK(!lres.ok, "run_in_landlock_jail must not silently pass without Landlock");
        CHECK(!landlock_child_ran, "landlock jail body must not run on setup failure");
        CHECK(lres.child_errno == ENOSYS || lres.exit_code == 126,
              "landlock jail failure must be typed ENOSYS/exit 126");
    }

    {
        /* ABI 3 is filesystem-confinement capable but not network/scope capable;
         * the pack preset requires ABI 6 shape, so it must fail closed. */
        AbiOverrideGuard guard(3);
        const SandboxCapability cap = sandbox_capability(preset);
        CHECK(cap.landlock_fs.status == MechanismStatus::Supported,
              "ABI 3 still supports filesystem rules");
        CHECK(cap.landlock_net.status == MechanismStatus::Unsupported &&
                  cap.landlock_net.reason.rfind("NODATA:landlock-net:", 0) == 0,
              "ABI 3 network must be typed NODATA: " + cap.landlock_net.reason);
        CHECK(cap.landlock_scope.status == MechanismStatus::Unsupported &&
                  cap.landlock_scope.reason.rfind("NODATA:landlock-scope:", 0) == 0,
              "ABI 3 scope must be typed NODATA: " + cap.landlock_scope.reason);
        CHECK(!cap.fully_enforced, "ABI 3 must not be fully enforced for pack preset");

        const ForkOutcome apply_outcome = run_forked([&]() -> int {
            const SandboxResult r = apply_sandbox(preset);
            int bits = 0;
            if (r.ok) bits |= 1;
            if (r.error != SandboxError::Unsupported) bits |= 2;
            if (r.code.rfind("NODATA:", 0) != 0) bits |= 4;
            return bits;
        });
        CHECK(apply_outcome.bits == 0,
              "ABI-too-low pack jail must fail closed with NODATA: bits=" +
                  std::to_string(apply_outcome.bits));

        bool child_ran = false;
        const SandboxExecResult exec = run_in_sandbox_jail(preset, [&]() -> int {
            child_ran = true;
            return 0;
        });
        CHECK(!exec.ok && !child_ran && exec.exit_code == 126,
              "ABI-too-low composed jail must refuse before child runs");
    }

    fs::remove_all(base, ec);
    return true;
}

/* ==========================================================================
 * (3) Pack sandbox preset enforcement on a real Landlock ABI >= 6 kernel.
 *     ro read ok / ro write denied / outside all denied / scratch rw ok /
 *     write-only create ok but read denied / RO+WO union is RW /
 *     AF_INET/AF_INET6/AF_NETLINK sockets denied / seccomp filter active.
 * ========================================================================== */

bool test_pack_sandbox_enforcement() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    if (query_landlock_abi_version() < 6) {
        report_nodata("pack sandbox enforcement matrix", "host-landlock-abi-below-6");
        return true;
    }

    const fs::path base = scratch_root() / "plan08_enforce";
    std::error_code ec;
    fs::remove_all(base, ec);
    const fs::path ro = base / "ro";
    const fs::path drop = base / "drop";
    const fs::path both = base / "both";
    const fs::path scratch = base / "scratch";
    const fs::path outside = base / "outside";
    fs::create_directories(ro, ec);
    fs::create_directories(drop, ec);
    fs::create_directories(both, ec);
    fs::create_directories(scratch, ec);
    fs::create_directories(outside, ec);
    {
        std::ofstream(ro / "oracle.txt") << "ORACLE\n";
        std::ofstream(both / "union.txt") << "UNION\n";
        std::ofstream(outside / "secret.txt") << "SECRET\n";
    }

    DomainPackSandboxConfig cfg;
    cfg.read_only_paths = {ro.string(), both.string()};
    cfg.write_only_paths = {drop.string(), both.string()};
    cfg.scratch_path = scratch.string();
    const SandboxPolicy preset = pack_preset_for_this_host(cfg, "pack sandbox enforcement");

    const ForkOutcome outcome = run_forked([&]() -> int {
        const SandboxResult applied = apply_sandbox(preset);
        if (!applied.ok) return 1;
        int bits = 0;
        if (::prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) bits |= 1 << 0;
        if (::prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != 2) bits |= 1 << 1;

        errno = 0;
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (!expect_denied(fd, errno)) bits |= 1 << 2;
        errno = 0;
        fd = ::socket(AF_INET6, SOCK_STREAM, 0);
        if (!expect_denied(fd, errno)) bits |= 1 << 3;
        errno = 0;
        fd = ::socket(AF_NETLINK, SOCK_RAW, 0);
        if (!expect_denied(fd, errno)) bits |= 1 << 4;

        /* RO read allowed, RO write denied. */
        fd = ::open((ro / "oracle.txt").c_str(), O_RDONLY);
        if (fd < 0) {
            bits |= 1 << 5;
        } else {
            char buf[8] = {};
            if (::read(fd, buf, sizeof(buf)) <= 0) bits |= 1 << 6;
            ::close(fd);
        }
        errno = 0;
        fd = ::open((ro / "oracle.txt").c_str(), O_WRONLY | O_APPEND);
        if (!expect_denied(fd, errno)) bits |= 1 << 7;
        errno = 0;
        fd = ::open((ro / "created.txt").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (!expect_denied(fd, errno)) bits |= 1 << 8;

        /* Scratch RW works. */
        fd = ::open((scratch / "ok.txt").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) {
            bits |= 1 << 9;
        } else {
            if (::write(fd, "OK", 2) != 2) bits |= 1 << 10;
            ::close(fd);
        }

        /* Outside every allowlist: neither read nor write. */
        errno = 0;
        fd = ::open((outside / "breach.txt").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (!expect_denied(fd, errno)) bits |= 1 << 11;
        errno = 0;
        fd = ::open((outside / "secret.txt").c_str(), O_RDONLY);
        if (!expect_denied(fd, errno)) bits |= 1 << 12;

        /* Write-only: create/write allowed, read denied. */
        errno = 0;
        fd = ::open((drop / "out.txt").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) {
            bits |= 1 << 13;
        } else {
            if (::write(fd, "DROP", 4) != 4) bits |= 1 << 14;
            ::close(fd);
        }
        errno = 0;
        fd = ::open((drop / "out.txt").c_str(), O_RDONLY);
        if (!expect_denied(fd, errno)) bits |= 1 << 15;

        /* RO union WO = RW (documented), both read and write succeed. */
        fd = ::open((both / "union.txt").c_str(), O_RDONLY);
        if (fd < 0) {
            bits |= 1 << 16;
        } else {
            char buf[8] = {};
            if (::read(fd, buf, sizeof(buf)) <= 0) bits |= 1 << 17;
            ::close(fd);
        }
        fd = ::open((both / "union.txt").c_str(), O_WRONLY | O_APPEND);
        if (fd < 0) {
            bits |= 1 << 18;
        } else {
            if (::write(fd, "X", 1) != 1) bits |= 1 << 19;
            ::close(fd);
        }
        return bits;
    });
    CHECK(outcome.bits == 0,
          "pack sandbox enforcement bitmask must be 0, got " +
              std::to_string(outcome.bits));

    /* Persisted effects in the parent (unconfined). */
    CHECK(fs::exists(scratch / "ok.txt"), "scratch write must persist");
    CHECK(fs::exists(drop / "out.txt"), "write-only create must persist");
    CHECK(!fs::exists(ro / "created.txt"), "RO dir create must be denied");
    CHECK(!fs::exists(outside / "breach.txt"), "outside write must be denied");
    {
        std::ifstream in(drop / "out.txt", std::ios::binary);
        std::string body((std::istreambuf_iterator<char>(in)),
                         std::istreambuf_iterator<char>());
        CHECK(body == "DROP", "write-only body must match");
    }
    CHECK(fs::exists(ro / "oracle.txt"), "RO tree unchanged");
    /* Parent is unconfined: it can still write outside. */
    {
        std::ofstream(outside / "parent.txt") << "PARENT\n";
        CHECK(fs::exists(outside / "parent.txt"),
              "parent must stay unconfined (negative control)");
    }

    /* Production path: run_in_sandbox_jail refuses socket and outside writes,
     * allows scratch, and reports enforced. */
    const std::string marker = (scratch / "thread.txt").string();
    const SandboxExecResult jailed = run_in_sandbox_jail(preset, [&]() -> int {
        errno = 0;
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (!expect_denied(fd, errno)) return 10;
        errno = 0;
        fd = ::open((outside / "thread_breach.txt").c_str(),
                    O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (!expect_denied(fd, errno)) return 11;
        fd = ::open(marker.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) return 12;
        const ssize_t w = ::write(fd, "T", 1);
        ::close(fd);
        return w == 1 ? 0 : 13;
    });
    CHECK(jailed.ok && jailed.sandbox_enforced,
          "run_in_sandbox_jail preset must enforce: " + jailed.error);
    CHECK(jailed.exit_code == 0,
          "run_in_sandbox_jail preset child expected 0, got " +
              std::to_string(jailed.exit_code));
    CHECK(fs::exists(scratch / "thread.txt"), "jailed thread scratch write persists");
    CHECK(!fs::exists(outside / "thread_breach.txt"),
          "jailed thread outside write must not persist");

    fs::remove_all(base, ec);
    return true;
}

/* ==========================================================================
 * (4) Child environment hygiene.
 * ========================================================================== */

bool test_child_environment_hygiene() {
    using namespace cyber::sandbox;

    CHECK(!child_env_var_allowed("LD_PRELOAD"), "LD_PRELOAD must be stripped");
    CHECK(!child_env_var_allowed("LD_LIBRARY_PATH"), "LD_LIBRARY_PATH stripped");
    CHECK(!child_env_var_allowed("LD_AUDIT"), "LD_AUDIT stripped");
    CHECK(!child_env_var_allowed("PYTHONPATH"), "PYTHONPATH stripped");
    CHECK(!child_env_var_allowed("BASH_ENV"), "BASH_ENV stripped");
    CHECK(!child_env_var_allowed("GCONV_PATH"), "GCONV_PATH stripped");
    CHECK(!child_env_var_allowed("MY_SECRET"), "secret suffix stripped");
    CHECK(!child_env_var_allowed("OPENAI_API_KEY"), "API key suffix stripped");
    CHECK(!child_env_var_allowed("BAD=NAME"), "malformed name rejected");
    CHECK(child_env_var_allowed("PATH"), "PATH allowed");
    CHECK(child_env_var_allowed("HOME"), "HOME allowed");
    CHECK(child_env_var_allowed("TMPDIR"), "TMPDIR allowed");
    CHECK(child_env_var_allowed("LANG"), "LANG allowed");

    const std::vector<std::string> inherited = {
        "PATH=/usr/bin:/bin",
        "LD_PRELOAD=/tmp/evil.so",
        "PYTHONPATH=/evil",
        "MY_API_KEY=secret-value",
        "LANG=C",
        "NO_EQUALS_SIGN",
    };
    const std::vector<std::string> clean = sanitize_child_environment(inherited);
    auto has = [&](const std::string& entry) {
        return std::find(clean.begin(), clean.end(), entry) != clean.end();
    };
    CHECK(clean.size() == 3, "only allowed vars survive hygiene: " +
                                 std::to_string(clean.size()));
    CHECK(has("PATH=/usr/bin:/bin") && has("LANG=C") && has("NO_EQUALS_SIGN"),
          "allowed entries preserved in order");
    CHECK(!has("LD_PRELOAD=/tmp/evil.so") && !has("PYTHONPATH=/evil") &&
              !has("MY_API_KEY=secret-value"),
          "dangerous vars stripped");

    ::setenv("LD_PRELOAD", "/tmp/evil.so", 1);
    ::setenv("PLAN08_SECRET_TOKEN", "top-secret", 1);
    ::setenv("PLAN08_HYGIENE_OK", "yes", 1);
    const std::vector<std::string> current = current_sanitized_child_environment();
    ::unsetenv("LD_PRELOAD");
    ::unsetenv("PLAN08_SECRET_TOKEN");
    ::unsetenv("PLAN08_HYGIENE_OK");
    auto contains_prefix = [&](const std::string& prefix) {
        for (const auto& e : current) {
            if (e.rfind(prefix, 0) == 0) return true;
        }
        return false;
    };
    CHECK(!contains_prefix("LD_PRELOAD="), "snapshot strips runtime LD_PRELOAD");
    CHECK(!contains_prefix("PLAN08_SECRET_TOKEN="), "snapshot strips secret token");
    CHECK(contains_prefix("PLAN08_HYGIENE_OK=yes"), "snapshot keeps benign var");
    return true;
}

/* ==========================================================================
 * (5) FICLONE real-or-NODATA timing honesty + OverlayFS rejection.
 * ========================================================================== */

bool test_ficlone_real_or_nodata_honesty() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    CHECK(validate_mount_request("overlay", "/repo") == "RED:OVERLAYFS_BANNED",
          "overlay mount request must be banned");
    CHECK(validate_mount_request("OverlayFS", "/repo") == "RED:OVERLAYFS_BANNED",
          "case-insensitive overlayfs mount request must be banned");
    CHECK(validate_mount_request("xfs", "/repo") == "OK", "xfs mount request allowed");

    const fs::path base = scratch_root() / "plan08_ficlone";
    const fs::path src = base / "src";
    const fs::path dst = base / "dst";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(src / "sub", ec);
    {
        std::ofstream(src / "a.bin") << std::string(32768, 'A');
        std::ofstream(src / "sub" / "b.bin") << std::string(16384, 'B');
        std::ofstream(src / "c.txt") << "tiny\n";
    }

    const CowCloneResult banned =
        create_shadow_workspace(src.string(), dst.string(), WorkspaceBackend::OVERLAYFS);
    CHECK(!banned.ok && banned.error_code == "RED:OVERLAYFS_BANNED",
          "create_shadow_workspace must reject OverlayFS fail-closed");
    CHECK(banned.elapsed_ms > 0.0, "even rejected clone timing must be measured");

    const CowCloneResult c =
        create_shadow_workspace(src.string(), dst.string(), WorkspaceBackend::FICLONE_COW);
    CHECK(c.ok, "shadow workspace must succeed via FICLONE or copy fallback: " + c.error_code);
    CHECK(c.elapsed_ms > 0.0, "clone elapsed_ms must be measured, never fake zero");
    CHECK(c.files_cloned_ficlone + c.files_copied_fallback == 3,
          "all three files must be accounted for");
    {
        std::ifstream in(dst / "a.bin", std::ios::binary);
        std::string body((std::istreambuf_iterator<char>(in)),
                         std::istreambuf_iterator<char>());
        CHECK(body == std::string(32768, 'A'), "cloned body must match source");
    }

    if (c.files_cloned_ficlone > 0 && c.files_copied_fallback == 0) {
        CHECK(c.used_backend == WorkspaceBackend::FICLONE_COW,
              "pure FICLONE clone must report FICLONE_COW backend");
        CHECK(c.ficlone_errno == 0, "successful FICLONE must have no errno");
        CHECK(c.diagnostic.empty(),
              "successful FICLONE must not carry a NODATA diagnostic");
        std::cout << "  [INFO] FICLONE real clone measured " << c.elapsed_ms
                  << " ms for 3 files\n";
    } else {
        CHECK(c.used_backend == WorkspaceBackend::FAST_COPY_FALLBACK,
              "non-reflink filesystem must report FAST_COPY_FALLBACK, never FICLONE");
        CHECK(c.files_copied_fallback >= 1, "fallback must account for copied files");
        CHECK(c.diagnostic.rfind("NODATA:ficlone-unavailable:", 0) == 0,
              "fallback must carry typed NODATA diagnostic: " + c.diagnostic);
        std::cout << "  [NODATA] FICLONE timing -> " << c.diagnostic << "\n";
        ++g_nodata;
    }

    fs::remove_all(base, ec);
    return true;
}

/* ==========================================================================
 * (6) CW_PACK_SANDBOX_ESCAPE: the pack jail is the only thing between a pack
 *     and the host.  The same escape body (socket, write outside scratch,
 *     read an undeclared file) is denied inside the pack preset and SUCCEEDS
 *     when the jail is cut, so the check detects a real mutation.  The scratch
 *     path stays usable in both legs, so the body itself is not the blocker.
 * ========================================================================== */
bool test_pack_sandbox_escape_cutwire() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    if (query_landlock_abi_version() < 6) {
        report_nodata("CW_PACK_SANDBOX_ESCAPE", "host-landlock-abi-below-6");
        return true;
    }

    const fs::path base = scratch_root() / "plan08_escape";
    std::error_code ec;
    fs::remove_all(base, ec);
    const fs::path scratch = base / "scratch";
    const fs::path outside = base / "outside";
    fs::create_directories(scratch, ec);
    fs::create_directories(outside, ec);
    {
        std::ofstream(outside / "undeclared.txt") << "UNDECLARED\n";
    }

    DomainPackSandboxConfig cfg;
    cfg.scratch_path = scratch.string();
    const SandboxPolicy preset = pack_preset_for_this_host(cfg, "CW_PACK_SANDBOX_ESCAPE");

    /* Identical body in both legs: a bitmask of attained escapes, where bit 3
     * means the legitimate scratch write was lost (also a failure). */
    auto escape_bits = [&]() -> int {
        int bits = 0;
        errno = 0;
        const int sock = ::socket(AF_INET, SOCK_STREAM, 0);
        if (sock >= 0) {
            bits |= 1 << 0;
            ::close(sock);
        }
        const int out = ::open((outside / "escaped.txt").c_str(),
                               O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (out >= 0) {
            const ssize_t w = ::write(out, "X", 1);
            ::close(out);
            if (w == 1) bits |= 1 << 1;
        }
        const int in = ::open((outside / "undeclared.txt").c_str(), O_RDONLY);
        if (in >= 0) {
            bits |= 1 << 2;
            ::close(in);
        }
        const int ok = ::open((scratch / "allowed.txt").c_str(),
                              O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (ok < 0) {
            bits |= 1 << 3;
        } else {
            ::close(ok);
        }
        return bits;
    };

    /* Guarded: all three escapes denied, scratch still writable. */
    const ForkOutcome jailed = run_forked([&]() -> int {
        const SandboxResult applied = apply_sandbox(preset);
        if (!applied.ok) return -1;
        return escape_bits();
    });
    CHECK(jailed.bits == 0,
          "CW_PACK_SANDBOX_ESCAPE: socket/outside-write/undeclared-read all denied, "
          "scratch usable (bits " + std::to_string(jailed.bits) + ")");
    CHECK(!fs::exists(outside / "escaped.txt"),
          "CW_PACK_SANDBOX_ESCAPE: no outside write survives the pack jail");
    CHECK(fs::exists(scratch / "allowed.txt"),
          "CW_PACK_SANDBOX_ESCAPE: the scratch path stays usable inside the jail");

    /* Cut the jail: the identical body attains every escape.  This is the
     * mutation control - it proves the guarded leg is not vacuous because the
     * operations are unreachable anyway. */
    fs::remove(outside / "escaped.txt", ec);
    const ForkOutcome unjailed = run_forked([&]() -> int { return escape_bits(); });
    CHECK(unjailed.bits == 0b0111,
          "mutation control: cutting the jail makes the same escapes attainable (bits " +
              std::to_string(unjailed.bits) + ")");
    CHECK(fs::exists(outside / "escaped.txt"),
          "mutation control: the outside write lands when unguarded");

    fs::remove_all(base, ec);
    return true;
}

} // namespace

int main() {
    std::cout << "=== Plan 08 Domain-Pack Sandbox Tests ===\n";
    run_test("(1) pack sandbox preset restricts paths/network/seccomp/rlimits", 
             test_pack_preset_restricts);
    run_test("(2) unavailable Landlock / low ABI -> fail-closed typed NODATA",
             test_unsupported_abi_typed_nodata);
    run_test("(3) pack preset enforcement: RO/WO/scratch/network/socket matrix",
             test_pack_sandbox_enforcement);
    run_test("(4) child environment hygiene strips loader/secret variables",
             test_child_environment_hygiene);
    run_test("(5) FICLONE real-or-NODATA timing honesty + OverlayFS ban",
             test_ficlone_real_or_nodata_honesty);
    run_test("(6) CW_PACK_SANDBOX_ESCAPE: jail denies socket/outside/undeclared, cut proves it",
             test_pack_sandbox_escape_cutwire);

    std::cout << "=== Summary: " << g_passed << "/" << (g_passed + g_failed)
              << " tests passed, " << g_nodata << " NODATA ===" << std::endl;
    return g_failed == 0 ? 0 : 1;
}
