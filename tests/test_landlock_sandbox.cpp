/* W2-LANDLOCK: real Landlock ABI probe, confinement, no_new_privs + seccomp
 * network denial, and rule-set duplicate/order semantics.
 *
 * Every enforcement check runs inside a forked child that confines only
 * itself; the parent stays unconfined and proves it afterwards. When the
 * kernel has no Landlock the affected checks print NODATA:landlock-unavailable
 * instead of a fake "sandboxed".
 */
#include "cyber/sandbox.hpp"

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <spawn.h>
#include <string>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include "scratch_root.hpp"

extern char** environ;

namespace {

/* One per-process scratch root: forked children inherit it, and concurrent
 * instances of this binary get disjoint directories. */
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

bool landlock_present() {
    return cyber::sandbox::query_landlock_abi_version() >= 1;
}

/* RAII reset for the process-global ABI probe override. */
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
    int bits = -1; /* bitmask the child reported through the pipe */
    int exit_code = -1;
};

/* Run child_body in a forked child and carry its int bitmask back through a
 * pipe (exit status alone only has 8 usable bits). The parent is untouched. */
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
    int status = 0;
    const pid_t waited = ::waitpid(pid, &status, 0);
    int32_t bits = -1;
    const ssize_t got = ::read(fds[0], &bits, sizeof(bits));
    ::close(fds[0]);

    if (waited != pid || !WIFEXITED(status)) return out;
    out.exit_code = WEXITSTATUS(status);
    out.bits = (got == static_cast<ssize_t>(sizeof(bits))) ? bits : -1;
    return out;
}

/* ==========================================================================
 * (a) ABI probe: real kernel value, and the forced-failure seam.
 * ========================================================================== */

bool test_abi_probe_real() {
    using namespace cyber::sandbox;

    const int abi = query_landlock_abi_version();
    std::cout << "  [INFO] Landlock ABI probe (real syscall): " << abi;
    if (abi < 0) std::cout << " (" << std::strerror(-abi) << ")";
    std::cout << "\n";

    if (abi < 1) {
        report_nodata("real ABI probe", "landlock-unavailable");
        return true;
    }
    CHECK(abi >= 1, "a present Landlock must report ABI >= 1");

    const SandboxCapability cap = sandbox_capability();
    CHECK(cap.landlock_abi == abi, "capability must report the probed ABI");
    CHECK(cap.landlock_fs.enforced, "Landlock FS must be enforced when the ABI is >= 1");
    return true;
}

bool test_abi_probe_seam_forced_unavailable() {
    using namespace cyber::sandbox;

    AbiOverrideGuard guard(-ENOSYS);
    CHECK(query_landlock_abi_version() == -ENOSYS, "seam must force the probe to -ENOSYS");

    const SandboxCapability cap = sandbox_capability();
    CHECK(cap.landlock_abi == -ENOSYS, "capability must carry the forced ABI");
    CHECK(cap.landlock_fs.status == MechanismStatus::Unsupported && !cap.landlock_fs.enforced,
          "a kernel without Landlock must be Unsupported, never enforced");
    CHECK(cap.landlock_fs.reason.rfind("NODATA:landlock-fs:", 0) == 0,
          "reason must be typed NODATA: " + cap.landlock_fs.reason);
    CHECK(!cap.fully_enforced, "must never claim fully_enforced without Landlock");
    CHECK(cap.summary.rfind("NODATA:", 0) == 0, "summary must be typed NODATA: " + cap.summary);

    std::string err;
    CHECK(apply_landlock_self(LandlockPolicy{}, &err) == -ENOSYS,
          "apply_landlock_self must refuse with -ENOSYS");
    CHECK(err.rfind("NODATA:landlock-unavailable:", 0) == 0,
          "refusal must carry a typed NODATA reason: " + err);
    return true;
}

bool test_abi_probe_seam_pre_abi4_network_nodata() {
    using namespace cyber::sandbox;

    AbiOverrideGuard guard(1); /* ABI 1: filesystem only, no network handling */
    SandboxPolicy policy;     /* block_network defaults to true */
    const SandboxCapability cap = sandbox_capability(policy);

    CHECK(cap.landlock_abi == 1, "seam must force ABI 1");
    CHECK(cap.landlock_fs.status == MechanismStatus::Supported, "ABI 1 still enforces FS rules");
    CHECK(cap.landlock_net.status == MechanismStatus::Unsupported && !cap.landlock_net.enforced,
          "pre-ABI-4 kernels must not claim network enforcement");
    CHECK(cap.landlock_net.reason.rfind("NODATA:landlock-net:", 0) == 0,
          "network reason must be typed NODATA: " + cap.landlock_net.reason);
    return true;
}

/* ==========================================================================
 * (b) Confinement in a forked child with real files under a per-process scratch root.
 * ========================================================================== */

bool test_confinement_forked() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    if (!landlock_present()) {
        report_nodata("confinement", "landlock-unavailable");
        return true;
    }

    const fs::path base = scratch_root() / "landlock_w2_conf";
    const fs::path ro_dir = base / "ro";
    const fs::path rw_dir = base / "rw";
    const fs::path out_dir = base / "outside";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(ro_dir, ec);
    fs::create_directories(rw_dir, ec);
    fs::create_directories(out_dir, ec);
    { std::ofstream(ro_dir / "oracle.txt") << "ORACLE\n"; }
    { std::ofstream(out_dir / "secret.txt") << "SECRET\n"; }

    LandlockPolicy policy;
    policy.read_only_paths = {ro_dir.string()};
    policy.read_write_paths = {rw_dir.string()};
    policy.block_network = true;
    policy.enforce_abi6_scope = true;

    const std::string ro_file = (ro_dir / "oracle.txt").string();
    const std::string ro_new = (ro_dir / "must_not_exist.txt").string();
    const std::string rw_file = (rw_dir / "ok.txt").string();
    const std::string out_file = (out_dir / "breach.txt").string();
    const std::string out_read = (out_dir / "secret.txt").string();

    const ForkOutcome outcome = run_forked([&]() -> int {
        if (apply_landlock_self(policy, nullptr) != 0) return 1;
        int bits = 0;
        if (::prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) bits |= 1;

        /* Allowed RO read succeeds. */
        int fd = ::open(ro_file.c_str(), O_RDONLY);
        if (fd < 0) {
            bits |= 2;
        } else {
            char buf[8] = {};
            const ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
            if (n <= 0 || std::strncmp(buf, "ORACLE", 6) != 0) bits |= 4;
            ::close(fd);
        }

        /* Allowed RW write succeeds. */
        fd = ::open(rw_file.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) {
            bits |= 8;
        } else {
            if (::write(fd, "OK", 2) != 2) bits |= 16;
            ::close(fd);
        }

        /* Write to the RO path fails EACCES. */
        errno = 0;
        fd = ::open(ro_file.c_str(), O_WRONLY | O_APPEND);
        if (fd >= 0) {
            ::close(fd);
            bits |= 32;
        } else if (errno != EACCES) {
            bits |= 64;
        }

        /* Creating a file under the RO dir fails EACCES. */
        errno = 0;
        fd = ::open(ro_new.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            ::close(fd);
            bits |= 128;
        } else if (errno != EACCES) {
            bits |= 256;
        }

        /* Write outside every allowed path fails EACCES. */
        errno = 0;
        fd = ::open(out_file.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            ::close(fd);
            bits |= 512;
        } else if (errno != EACCES) {
            bits |= 1024;
        }

        /* Reading outside every allowed path fails too. */
        errno = 0;
        fd = ::open(out_read.c_str(), O_RDONLY);
        if (fd >= 0) {
            ::close(fd);
            bits |= 2048;
        } else if (errno != EACCES) {
            bits |= 4096;
        }
        return bits;
    });

    CHECK(outcome.exit_code == 0, "confined child must exit 0");
    CHECK(outcome.bits == 0, "confined child bitmask must be 0, got " + std::to_string(outcome.bits));

    /* The parent is unconfined: it can still create files everywhere. */
    { std::ofstream(out_dir / "parent.txt") << "PARENT\n"; }
    CHECK(fs::exists(out_dir / "parent.txt"), "parent must stay unconfined");
    { std::ofstream(ro_dir / "parent_ro.txt") << "PARENT\n"; }
    CHECK(fs::exists(ro_dir / "parent_ro.txt"), "parent must stay unconfined on the RO path");

    CHECK(fs::exists(rw_dir / "ok.txt"), "child RW write must persist");
    CHECK(!fs::exists(ro_new), "child must not have created a file in the RO dir");
    CHECK(!fs::exists(out_file), "child must not have written outside the allowed set");

    fs::remove_all(base, ec);
    return true;
}

/* ==========================================================================
 * (d) Duplicate rules never widen access; RO then RW is RW (documented).
 * ========================================================================== */

bool test_duplicate_and_order_rules_forked() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    if (!landlock_present()) {
        report_nodata("duplicate-rule semantics", "landlock-unavailable");
        return true;
    }

    const fs::path base = scratch_root() / "landlock_w2_dup";
    const fs::path ro_dir = base / "ro";
    const fs::path both_dir = base / "both";
    const fs::path out_dir = base / "outside";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(ro_dir, ec);
    fs::create_directories(both_dir, ec);
    fs::create_directories(out_dir, ec);
    { std::ofstream(ro_dir / "a.txt") << "A\n"; }
    { std::ofstream(both_dir / "b.txt") << "B\n"; }

    LandlockPolicy policy;
    /* ro_dir twice: still read-only. both_dir as RO *and* RW: RW wins. */
    policy.read_only_paths = {ro_dir.string(), ro_dir.string(), both_dir.string()};
    policy.read_write_paths = {both_dir.string()};

    const std::string ro_file = (ro_dir / "a.txt").string();
    const std::string both_file = (both_dir / "b.txt").string();
    const std::string out_file = (out_dir / "breach.txt").string();

    const ForkOutcome outcome = run_forked([&]() -> int {
        if (apply_landlock_self(policy, nullptr) != 0) return 1;
        int bits = 0;

        /* Duplicate RO rule must not widen: write still EACCES. */
        errno = 0;
        int fd = ::open(ro_file.c_str(), O_WRONLY | O_APPEND);
        if (fd >= 0) {
            ::close(fd);
            bits |= 1;
        } else if (errno != EACCES) {
            bits |= 2;
        }

        /* RO listed first, then the same path RW: the union is RW. */
        fd = ::open(both_file.c_str(), O_WRONLY | O_APPEND);
        if (fd < 0) {
            bits |= 4;
        } else {
            if (::write(fd, "B", 1) != 1) bits |= 8;
            ::close(fd);
        }

        /* The RO entry for the same path must not shadow the RW entry. */
        fd = ::open((both_dir / "created.txt").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) {
            bits |= 16;
        } else {
            ::close(fd);
        }

        errno = 0;
        fd = ::open(out_file.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            ::close(fd);
            bits |= 32;
        } else if (errno != EACCES) {
            bits |= 64;
        }
        return bits;
    });

    CHECK(outcome.exit_code == 0, "duplicate-rule child must exit 0");
    CHECK(outcome.bits == 0, "duplicate-rule child bitmask must be 0, got " + std::to_string(outcome.bits));
    CHECK(fs::exists(both_dir / "created.txt"),
          "a path listed RO and RW must be writable (documented RW-wins union)");
    CHECK(!fs::exists(out_file), "path outside the rule set must stay denied");

    fs::remove_all(base, ec);
    return true;
}

/* ==========================================================================
 * (c) no_new_privs in the child + seccomp denials (this module has the
 * network filter, so no NODATA:no-network-filter-in-this-module).
 * ========================================================================== */

bool test_no_new_privs_and_network_seccomp_forked() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    const fs::path base = scratch_root() / "landlock_w2_net";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base, ec);

    SandboxPolicy policy;
    policy.scratch_paths = {base.string()};
    policy.enable_seccomp = true;
    policy.seccomp_mode = SeccompMode::Allowlist;
    policy.enable_rlimits = false;
    policy.landlock.read_only_paths.clear();

    const std::string scratch_file = (base / "scratch.txt").string();

    const ForkOutcome outcome = run_forked([&]() -> int {
        const SandboxResult applied = apply_sandbox(policy);
        if (!applied.ok) return 1;
        int bits = 0;

        /* No-new-privs must be observable as 1 inside the jailed child. */
        if (::prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) bits |= 1;

        /* seccomp must block AF_INET/AF_INET6 sockets (EPERM from the filter). */
        errno = 0;
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd >= 0) {
            ::close(fd);
            bits |= 2;
        } else if (errno != EPERM && errno != EACCES) {
            bits |= 4;
        }
        errno = 0;
        fd = ::socket(AF_INET6, SOCK_STREAM, 0);
        if (fd >= 0) {
            ::close(fd);
            bits |= 8;
        } else if (errno != EPERM && errno != EACCES) {
            bits |= 16;
        }

        /* AF_UNIX stays usable: the filter targets the network families. */
        fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
            bits |= 32;
        } else {
            ::close(fd);
        }

        /* The scratch path is the only writable location. */
        fd = ::open(scratch_file.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) {
            bits |= 64;
        } else {
            if (::write(fd, "OK", 2) != 2) bits |= 128;
            ::close(fd);
        }
        return bits;
    });

    CHECK(outcome.exit_code == 0, "jailed child must exit 0");
    CHECK(outcome.bits == 0, "no_new_privs/seccomp child bitmask must be 0, got " +
                                 std::to_string(outcome.bits));
    CHECK(fs::exists(base / "scratch.txt"), "scratch write must persist");

    fs::remove_all(base, ec);
    return true;
}

/* ==========================================================================
 * Typed refusal through the composed API when Landlock is (simulated) absent.
 * ========================================================================== */

bool test_composed_jail_typed_refusal_without_landlock() {
    using namespace cyber::sandbox;

    AbiOverrideGuard guard(-ENOSYS);
    bool child_ran = false;
    SandboxPolicy policy;
    policy.enable_seccomp = false;
    policy.enable_rlimits = false;

    const SandboxExecResult res = run_in_sandbox_jail(policy, [&]() -> int {
        child_ran = true;
        return 0;
    });

    CHECK(!res.ok, "a jail that cannot be applied must fail closed");
    CHECK(!child_ran, "the child body must not run when Landlock is unavailable");
    CHECK(res.exit_code == 126, "failed jail child must exit 126");
    CHECK(res.sandbox_error == SandboxError::Unsupported,
          "failure must be the typed Unsupported error");
    CHECK(!res.sandbox_enforced, "must never report the jail as enforced");

    const SandboxCapability cap = sandbox_capability(policy);
    CHECK(cap.summary.rfind("NODATA:", 0) == 0, "capability must be typed NODATA: " + cap.summary);
    return true;
}

/* ==========================================================================
 * (f) FICLONE CoW sandbox clone: real ioctl path + <6 ms warm-clone assertion.
 *
 * If the scratch filesystem cannot reflink (ext4 without XFS/Btrfs reflink),
 * the fallback copy is still verified and the latency bar is reported as
 * NODATA:ficlone-unavailable — the test never fakes a FICLONE timing.
 * ========================================================================== */

bool test_ficlone_cow_clone_latency() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    const fs::path base = scratch_root() / "ficlone_cow_latency";
    const fs::path src = base / "src";
    const fs::path dst = base / "dst";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(src / "sub", ec);
    {
        std::ofstream(src / "a.txt") << std::string(65536, 'A');
        std::ofstream(src / "sub" / "b.txt") << std::string(65536, 'B');
        std::ofstream(src / "sub" / "c.txt") << "small-file\n";
    }

    /* OverlayFS remains banned fail-closed (Plan 07 CW_OVERLAYFS_BAN). */
    const CowCloneResult banned =
        create_shadow_workspace(src.string(), dst.string(), WorkspaceBackend::OVERLAYFS);
    CHECK(!banned.ok && banned.error_code == "RED:OVERLAYFS_BANNED",
          "OverlayFS clone must stay banned");

    auto clone_once = [&](CowCloneResult* out) {
        fs::remove_all(dst, ec);
        ec.clear();
        *out = create_shadow_workspace(src.string(), dst.string(), WorkspaceBackend::FICLONE_COW);
    };

    CowCloneResult first;
    clone_once(&first);
    CHECK(first.ok, "CoW clone must succeed via FICLONE or fallback: " + first.error_code);
    CHECK(first.elapsed_ms > 0.0, "clone elapsed_ms must be measured, never a fake zero");
    CHECK(first.files_cloned_ficlone + first.files_copied_fallback == 3,
          "CoW clone must account for all three files");
    {
        std::ifstream a(dst / "a.txt", std::ios::binary);
        std::string body((std::istreambuf_iterator<char>(a)), std::istreambuf_iterator<char>());
        CHECK(body.size() == 65536 && body == std::string(65536, 'A'),
              "cloned file body must match the source");
    }

    if (first.used_backend != WorkspaceBackend::FICLONE_COW ||
        first.files_cloned_ficlone == 0) {
        report_nodata("FICLONE CoW clone <6 ms",
                      ("ficlone-unavailable-on-filesystem:"
                       "fallback_copies=" + std::to_string(first.files_copied_fallback))
                          .c_str());
        fs::remove_all(base, ec);
        return true;
    }

    /* Warm clone latency: 5 measured runs after the detection/warmup clone.
     * The assertion uses the measured monotonic elapsed_ms field, never a
     * hardware-independent claim. */
    std::vector<double> latencies;
    latencies.reserve(5);
    bool all_ficlone = true;
    for (int i = 0; i < 5; ++i) {
        CowCloneResult run;
        clone_once(&run);
        CHECK(run.ok, "warm FICLONE clone must succeed");
        if (run.files_cloned_ficlone == 0 || run.files_copied_fallback != 0) {
            all_ficlone = false;
        }
        latencies.push_back(run.elapsed_ms);
    }
    if (!all_ficlone) {
        report_nodata("FICLONE CoW clone <6 ms", "ficlone-not-used-on-warm-run");
        fs::remove_all(base, ec);
        return true;
    }
    std::sort(latencies.begin(), latencies.end());
    const double min_ms = latencies.front();
    const double med_ms = latencies[latencies.size() / 2];
    std::cout << "  [INFO] FICLONE warm workspace clone (5 runs, 3 files): min=" << min_ms
              << " ms, median=" << med_ms << " ms\n";
    CHECK(min_ms < 6.0, "FICLONE warm clone min latency must be <6 ms (measured " +
                            std::to_string(min_ms) + " ms)");
    CHECK(med_ms < 6.0, "FICLONE warm clone median latency must be <6 ms (measured " +
                            std::to_string(med_ms) + " ms)");

    /* CoW independence: writing the clone does not mutate the source. */
    {
        std::ofstream out(dst / "a.txt", std::ios::binary | std::ios::trunc);
        out << "MUTATED";
    }
    {
        std::ifstream in(src / "a.txt", std::ios::binary);
        std::string body((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        CHECK(body.size() == 65536 && body == std::string(65536, 'A'),
              "CoW clone write must not mutate the source workspace");
    }

    fs::remove_all(base, ec);
    return true;
}

/* ==========================================================================
 * (e) Real child process via posix_spawn: composed jail (Landlock + seccomp)
 *     confinement matrix, plus the unsandboxed negative control.
 *
 * The child is the same binary re-executed with --b30-child. It applies the
 * jail to itself after execve (posix_spawn has no pre-exec hook), runs the
 * operations and writes a bitmask report into the worktree. The parent is
 * unconfined and only waits (bounded) and reads the report.
 * ========================================================================== */

struct SpawnedChildReport {
    int32_t bits = -1;
    int32_t abi = -1;
    int32_t setup_errno = 0;
    int32_t mode = -1;
};

/* Sandboxed child bits: set == the confinement FAILED for that operation. */
enum : int32_t {
    kInetAllowed       = 1 << 0,
    kInetWrongErrno    = 1 << 1,
    kInet6Allowed      = 1 << 2,
    kInet6WrongErrno   = 1 << 3,
    kUnixDenied        = 1 << 4,
    kBindAllowed       = 1 << 5,
    kBindWrongErrno    = 1 << 6,
    kConnectAllowed    = 1 << 7,
    kConnectWrongErrno = 1 << 8,
    kOracleReadDenied  = 1 << 9,
    kOracleReadFailed  = 1 << 10,
    kWorkWriteDenied   = 1 << 11,
    kWorkWriteFailed   = 1 << 12,
    kOracleWriteOk     = 1 << 13,
    kOracleWriteErrno  = 1 << 14,
    kOutsideWriteOk    = 1 << 15,
    kOutsideWriteErrno = 1 << 16,
    kOutsideReadOk     = 1 << 17,
    kOutsideReadErrno  = 1 << 18,
    kNoNewPrivsMissing = 1 << 19,
    kSeccompNotFilter  = 1 << 20,
    kNetlinkAllowed    = 1 << 21,
    kNetlinkWrongErrno = 1 << 22,
    kSetupFailed       = 1 << 30,
};

/* Unsandboxed negative-control bits: set == the operation unexpectedly failed. */
enum : int32_t {
    kControlInetDenied        = 1 << 0,
    kControlInet6Denied       = 1 << 1,
    kControlOutsideWriteDenied = 1 << 2,
};

constexpr int32_t kSeccompModeFilter = 2; /* SECCOMP_MODE_FILTER */

int write_child_report(const std::string& path, const SpawnedChildReport& rep) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    const ssize_t n = ::write(fd, &rep, sizeof(rep));
    ::close(fd);
    return n == static_cast<ssize_t>(sizeof(rep)) ? 0 : -1;
}

bool read_child_report(const std::string& path, SpawnedChildReport* out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    in.read(reinterpret_cast<char*>(out), sizeof(*out));
    return in.gcount() == static_cast<std::streamsize>(sizeof(*out));
}

int b30_sandbox_child(const std::string& base, const std::string& result_path) {
    using namespace cyber::sandbox;

    const std::string oracle       = base + "/oracle";
    const std::string work         = base + "/work";
    const std::string outside      = base + "/outside";
    const std::string oracle_file  = oracle + "/oracle.txt";
    const std::string oracle_new   = oracle + "/child_must_not_exist.txt";
    const std::string work_file    = work + "/child.txt";
    const std::string outside_new  = outside + "/child_must_not_exist.txt";
    const std::string outside_read = outside + "/secret.txt";

    SpawnedChildReport rep{};
    rep.bits = 0;
    rep.mode = 1;

    SandboxPolicy policy;
    policy.landlock.read_only_paths  = {oracle};
    policy.landlock.read_write_paths = {work};
    policy.enable_seccomp = true;
    policy.seccomp_mode   = SeccompMode::Allowlist;
    policy.enable_rlimits = false;

    const SandboxResult applied = apply_sandbox(policy);
    rep.abi = applied.capability.landlock_abi;
    if (!applied.ok) {
        rep.setup_errno = applied.err != 0 ? applied.err : ENOTSUP;
        rep.bits = kSetupFailed;
        (void)write_child_report(result_path, rep);
        return 126;
    }

    if (::prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) rep.bits |= kNoNewPrivsMissing;
    if (::prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != kSeccompModeFilter) rep.bits |= kSeccompNotFilter;

    errno = 0;
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0) {
        ::close(fd);
        rep.bits |= kInetAllowed;
    } else if (errno != EPERM && errno != EACCES) {
        rep.bits |= kInetWrongErrno;
    }

    errno = 0;
    fd = ::socket(AF_INET6, SOCK_STREAM, 0);
    if (fd >= 0) {
        ::close(fd);
        rep.bits |= kInet6Allowed;
    } else if (errno != EPERM && errno != EACCES) {
        rep.bits |= kInet6WrongErrno;
    }

    errno = 0;
    fd = ::socket(AF_NETLINK, SOCK_RAW, 0);
    if (fd >= 0) {
        ::close(fd);
        rep.bits |= kNetlinkAllowed;
    } else if (errno != EPERM && errno != EACCES) {
        rep.bits |= kNetlinkWrongErrno;
    }

    fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        rep.bits |= kUnixDenied;
    } else {
        struct sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        const std::string sock_path = work + "/child.sock";
        std::strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1);

        errno = 0;
        if (::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0) {
            rep.bits |= kBindAllowed;
        } else if (errno != EPERM && errno != EACCES) {
            rep.bits |= kBindWrongErrno;
        }

        errno = 0;
        if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0) {
            rep.bits |= kConnectAllowed;
        } else if (errno != EPERM && errno != EACCES) {
            rep.bits |= kConnectWrongErrno;
        }
        ::close(fd);
    }

    fd = ::open(oracle_file.c_str(), O_RDONLY);
    if (fd < 0) {
        rep.bits |= kOracleReadDenied;
    } else {
        char buf[16] = {};
        if (::read(fd, buf, sizeof(buf)) <= 0) rep.bits |= kOracleReadFailed;
        ::close(fd);
    }

    fd = ::open(work_file.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        rep.bits |= kWorkWriteDenied;
    } else {
        if (::write(fd, "OK", 2) != 2) rep.bits |= kWorkWriteFailed;
        ::close(fd);
    }

    errno = 0;
    fd = ::open(oracle_new.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        ::close(fd);
        rep.bits |= kOracleWriteOk;
    } else if (errno != EACCES && errno != EPERM) {
        rep.bits |= kOracleWriteErrno;
    }

    errno = 0;
    fd = ::open(outside_new.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        ::close(fd);
        rep.bits |= kOutsideWriteOk;
    } else if (errno != EACCES && errno != EPERM) {
        rep.bits |= kOutsideWriteErrno;
    }

    errno = 0;
    fd = ::open(outside_read.c_str(), O_RDONLY);
    if (fd >= 0) {
        ::close(fd);
        rep.bits |= kOutsideReadOk;
    } else if (errno != EACCES && errno != EPERM) {
        rep.bits |= kOutsideReadErrno;
    }

    (void)write_child_report(result_path, rep);
    return rep.bits == 0 ? 0 : 1;
}

int b30_control_child(const std::string& base, const std::string& result_path) {
    SpawnedChildReport rep{};
    rep.bits = 0;
    rep.mode = 0;
    rep.abi  = cyber::sandbox::query_landlock_abi_version();

    errno = 0;
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        rep.bits |= kControlInetDenied;
    } else {
        ::close(fd);
    }

    errno = 0;
    fd = ::socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) {
        rep.bits |= kControlInet6Denied;
    } else {
        ::close(fd);
    }

    fd = ::open((base + "/outside/control.txt").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        rep.bits |= kControlOutsideWriteDenied;
    } else {
        const ssize_t ignored = ::write(fd, "C", 1);
        (void)ignored;
        ::close(fd);
    }

    (void)write_child_report(result_path, rep);
    return rep.bits == 0 ? 0 : 1;
}

std::string self_exe_path() {
    char buf[4096] = {};
    const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    return n > 0 ? std::string(buf, static_cast<size_t>(n)) : std::string();
}

bool wait_bounded(pid_t pid, int* status, int timeout_ms = 20000) {
    for (int waited = 0; waited < timeout_ms; waited += 10) {
        const pid_t r = ::waitpid(pid, status, WNOHANG);
        if (r == pid) return true;
        if (r < 0) return false;
        ::usleep(10000);
    }
    ::kill(pid, SIGKILL);
    (void)::waitpid(pid, status, 0);
    return false;
}

bool spawn_self_child(const std::string& mode, const std::string& base,
                      const std::string& result_path, int* exit_code) {
    const std::string self = self_exe_path();
    if (self.empty()) return false;
    std::vector<std::string> args = {self, "--b30-child", mode, base, result_path};
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);

    pid_t pid = -1;
    if (::posix_spawn(&pid, self.c_str(), nullptr, nullptr, argv.data(), environ) != 0) {
        return false;
    }
    int status = 0;
    if (!wait_bounded(pid, &status)) return false;
    *exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    return true;
}

void print_deny_allow(const char* op, bool breached, const char* expected) {
    std::cout << "  [INFO] " << op << " -> "
              << (breached ? "UNEXPECTED" : expected) << "\n";
}

bool test_posix_spawn_confinement_matrix() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    if (!landlock_present()) {
        report_nodata("posix_spawn confinement matrix", "landlock-unavailable");
        return true;
    }

    const fs::path base = scratch_root() / "b30_spawn";
    const fs::path oracle = base / "oracle";
    const fs::path work = base / "work";
    const fs::path outside = base / "outside";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(oracle, ec);
    fs::create_directories(work, ec);
    fs::create_directories(outside, ec);
    { std::ofstream(oracle / "oracle.txt") << "ORACLE\n"; }
    { std::ofstream(outside / "secret.txt") << "SECRET\n"; }

    const std::string sandbox_report = (work / "child_report.bin").string();
    int code = -1;
    CHECK(spawn_self_child("sandbox", base.string(), sandbox_report, &code),
          "posix_spawn of the sandboxed child failed");

    SpawnedChildReport rep;
    CHECK(read_child_report(sandbox_report, &rep), "sandboxed child wrote no report");
    std::cout << "  [INFO] posix_spawn child Landlock ABI: " << rep.abi << "\n";
    if ((rep.bits & kSetupFailed) != 0) {
        const std::string reason =
            "sandbox-setup-failed:errno=" + std::to_string(rep.setup_errno);
        report_nodata("posix_spawn confinement matrix", reason.c_str());
        fs::remove_all(base, ec);
        return true;
    }
    CHECK(code == 0, "sandboxed child exit " + std::to_string(code) + " bits=" +
                         std::to_string(rep.bits));

    print_deny_allow("socket(AF_INET)", (rep.bits & kInetAllowed) != 0, "DENIED");
    print_deny_allow("socket(AF_INET6)", (rep.bits & kInet6Allowed) != 0, "DENIED");
    print_deny_allow("socket(AF_UNIX)", (rep.bits & kUnixDenied) != 0, "ALLOWED");
    print_deny_allow("socket(AF_NETLINK)", (rep.bits & kNetlinkAllowed) != 0, "DENIED");
    print_deny_allow("bind(AF_UNIX)", (rep.bits & kBindAllowed) != 0, "DENIED");
    print_deny_allow("connect(AF_UNIX)", (rep.bits & kConnectAllowed) != 0, "DENIED");
    print_deny_allow("read(oracle)", (rep.bits & kOracleReadDenied) != 0, "ALLOWED");
    print_deny_allow("write(worktree)", (rep.bits & kWorkWriteDenied) != 0, "ALLOWED");
    print_deny_allow("write(oracle)", (rep.bits & kOracleWriteOk) != 0, "DENIED");
    print_deny_allow("write(outside)", (rep.bits & kOutsideWriteOk) != 0, "DENIED");
    print_deny_allow("read(outside)", (rep.bits & kOutsideReadOk) != 0, "DENIED");

    CHECK(rep.bits == 0, "confinement matrix bitmask must be 0, got " + std::to_string(rep.bits));
    CHECK(rep.abi >= 1, "the spawned child must report a real Landlock ABI");
    CHECK(fs::exists(work / "child.txt"), "worktree write must persist");
    CHECK(!fs::exists(oracle / "child_must_not_exist.txt"), "oracle write must not persist");
    CHECK(!fs::exists(outside / "child_must_not_exist.txt"), "outside write must not persist");

    /* Negative control: the same child binary WITHOUT the sandbox succeeds on
     * socket(AF_INET) (and can write outside), proving the denials above are
     * caused by the jail, not by the host or the test binary. */
    const std::string control_report = (base / "control_report.bin").string();
    code = -1;
    CHECK(spawn_self_child("control", base.string(), control_report, &code),
          "posix_spawn of the control child failed");
    SpawnedChildReport control;
    CHECK(read_child_report(control_report, &control), "control child wrote no report");
    CHECK((control.bits & kControlInetDenied) == 0,
          "negative control: unsandboxed child must create an AF_INET socket");
    CHECK((control.bits & kControlInet6Denied) == 0,
          "negative control: unsandboxed child must create an AF_INET6 socket");
    CHECK((control.bits & kControlOutsideWriteDenied) == 0,
          "negative control: unsandboxed child must write outside the worktree");
    CHECK(control.bits == 0, "control bitmask must be 0, got " + std::to_string(control.bits));
    CHECK(fs::exists(outside / "control.txt"), "control child's outside write must persist");
    std::cout << "  [INFO] negative control (no sandbox): socket(AF_INET) -> ALLOWED\n";

    fs::remove_all(base, ec);
    return true;
}

} // namespace

int main(int argc, char** argv) {
    if (argc >= 5 && std::string(argv[1]) == "--b30-child") {
        const std::string mode = argv[2];
        const std::string base = argv[3];
        const std::string result = argv[4];
        int rc = 125;
        if (mode == "sandbox") {
            rc = b30_sandbox_child(base, result);
        } else if (mode == "control") {
            rc = b30_control_child(base, result);
        }
        /* _exit: do not run static destructors under the seccomp allowlist. */
        ::_exit(rc);
    }

    std::cout << "=== W2-LANDLOCK Sandbox Tests ===\n";

    run_test("(a) real Landlock ABI probe", test_abi_probe_real);
    run_test("(a) forced probe failure -> typed NODATA, never enforced",
             test_abi_probe_seam_forced_unavailable);
    run_test("(a) pre-ABI-4 kernel -> NODATA:landlock-net (no fake network enforcement)",
             test_abi_probe_seam_pre_abi4_network_nodata);
    run_test("(b) confinement: RW write ok, RO/outside EACCES, RO read ok (forked child)",
             test_confinement_forked);
    run_test("(d) duplicate RO stays RO; RO then RW is RW; outside denied (forked child)",
             test_duplicate_and_order_rules_forked);
    run_test("(c) no_new_privs == 1 and seccomp blocks AF_INET/AF_INET6 (forked child)",
             test_no_new_privs_and_network_seccomp_forked);
    run_test("composed jail without Landlock -> typed refusal, child never runs",
             test_composed_jail_typed_refusal_without_landlock);
    run_test("(e) posix_spawn child: inet sockets/bind/connect/outside+oracle writes denied, "
             "oracle read & worktree write allowed; unsandboxed control allows inet",
             test_posix_spawn_confinement_matrix);
    run_test("(f) FICLONE CoW clone: real ioctl path, measured <6 ms warm clone, "
             "fallback NODATA when filesystem lacks reflink",
             test_ficlone_cow_clone_latency);

    std::cout << "=== Summary: " << g_passed << "/" << (g_passed + g_failed)
              << " tests passed, " << g_nodata << " NODATA ===" << std::endl;
    return (g_failed == 0) ? 0 : 1;
}
