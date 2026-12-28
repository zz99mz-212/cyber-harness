#include "cyber/core.hpp"
#include "cyber/platform.hpp"
#include "cyber/sandbox.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <memory>
#include <sstream>
#include <thread>
#include <utility>
#include <vector>

/* Linux is the only measured sandbox backend.  Every kernel header below is
 * guarded so a Windows/macOS build still compiles this TU: the exported
 * functions then return a typed `NODATA:unsupported-platform:<os>` until the
 * OS backend lands. */
#if defined(__linux__)
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/fs.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#if defined(__linux__) || defined(__unix__) || defined(__APPLE__)
extern char** environ;
#endif

namespace cyber::sandbox {

namespace {
/* Test seam override for the Landlock ABI probe (0 = real kernel probe). */
std::atomic<int> g_landlock_abi_probe_override{0};
} // namespace

void set_landlock_abi_probe_override_for_test(int abi) noexcept {
    g_landlock_abi_probe_override.store(abi, std::memory_order_relaxed);
}

int landlock_abi_probe_override_for_test() noexcept {
    return g_landlock_abi_probe_override.load(std::memory_order_relaxed);
}

#if defined(__linux__)

namespace {

/* ABI 6 binary-compatible ruleset_attr layout (Linux 6.12+) */
struct LandlockRulesetAttrV6 {
    __u64 handled_access_fs;
    __u64 handled_access_net;
    __u64 scoped;
};

/* ABI 3..6 flags (safe on older userspace linux/landlock.h headers) */
constexpr uint64_t kFsExecute    = LANDLOCK_ACCESS_FS_EXECUTE;
constexpr uint64_t kFsWriteFile  = LANDLOCK_ACCESS_FS_WRITE_FILE;
constexpr uint64_t kFsReadFile   = LANDLOCK_ACCESS_FS_READ_FILE;
constexpr uint64_t kFsReadDir    = LANDLOCK_ACCESS_FS_READ_DIR;
constexpr uint64_t kFsRemoveDir  = LANDLOCK_ACCESS_FS_REMOVE_DIR;
constexpr uint64_t kFsRemoveFile = LANDLOCK_ACCESS_FS_REMOVE_FILE;
constexpr uint64_t kFsMakeChar   = LANDLOCK_ACCESS_FS_MAKE_CHAR;
constexpr uint64_t kFsMakeDir    = LANDLOCK_ACCESS_FS_MAKE_DIR;
constexpr uint64_t kFsMakeReg    = LANDLOCK_ACCESS_FS_MAKE_REG;
constexpr uint64_t kFsMakeSock   = LANDLOCK_ACCESS_FS_MAKE_SOCK;
constexpr uint64_t kFsMakeFifo   = LANDLOCK_ACCESS_FS_MAKE_FIFO;
constexpr uint64_t kFsMakeBlock  = LANDLOCK_ACCESS_FS_MAKE_BLOCK;
constexpr uint64_t kFsMakeSym    = LANDLOCK_ACCESS_FS_MAKE_SYM;
constexpr uint64_t kFsRefer      = (1ULL << 13); /* ABI 2 */
constexpr uint64_t kFsTruncate   = (1ULL << 14); /* ABI 3 */
constexpr uint64_t kFsIoctlDev   = (1ULL << 15); /* ABI 5 */

constexpr uint64_t kNetBindTcp    = (1ULL << 0); /* ABI 4 */
constexpr uint64_t kNetConnectTcp = (1ULL << 1); /* ABI 4 */

constexpr uint64_t kScopeAbstractUnix = (1ULL << 0); /* ABI 6 */
constexpr uint64_t kScopeSignal       = (1ULL << 1); /* ABI 6 */

constexpr uint64_t kDirOnlyFsMask =
    kFsReadDir | kFsRemoveDir | kFsRemoveFile |
    kFsMakeChar | kFsMakeDir | kFsMakeReg |
    kFsMakeSock | kFsMakeFifo | kFsMakeBlock |
    kFsMakeSym | kFsRefer;

/* Rights handled per ABI: 1 = base filesystem set; 2 adds REFER; 3 adds
 * TRUNCATE; 5 adds IOCTL_DEV (4 adds network handling, 6 adds scope - both are
 * ruleset fields, not filesystem rights). A kernel reporting ABI > 6 is treated
 * as ABI 6: rights added by newer ABIs stay unhandled and are therefore not
 * confined by this backend (a documented limitation, not a claimed pass). */
uint64_t all_fs_flags_for_abi(int abi) noexcept {
    uint64_t mask = kFsExecute | kFsWriteFile | kFsReadFile | kFsReadDir |
                    kFsRemoveDir | kFsRemoveFile | kFsMakeChar | kFsMakeDir |
                    kFsMakeReg | kFsMakeSock | kFsMakeFifo | kFsMakeBlock |
                    kFsMakeSym;
    if (abi >= 2) mask |= kFsRefer;
    if (abi >= 3) mask |= kFsTruncate;
    if (abi >= 5) mask |= kFsIoctlDev;
    return mask;
}

int add_path_rule(int ruleset_fd,
                  const std::string& path,
                  uint64_t allowed_access,
                  uint64_t handled_fs) noexcept {
    int fd = ::open(path.c_str(), O_PATH | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }

    struct stat st{};
    if (::fstat(fd, &st) != 0) {
        int err = errno;
        ::close(fd);
        return -err;
    }

    uint64_t access = allowed_access & handled_fs;
    if (!S_ISDIR(st.st_mode)) {
        access &= ~kDirOnlyFsMask;
    }

    struct landlock_path_beneath_attr path_attr{};
    path_attr.allowed_access = access;
    path_attr.parent_fd = fd;

    long rc = ::syscall(SYS_landlock_add_rule, ruleset_fd,
                        LANDLOCK_RULE_PATH_BENEATH, &path_attr, 0);
    int saved = (rc < 0) ? errno : 0;
    ::close(fd);
    return (rc < 0) ? -saved : 0;
}

/* Ordered, de-duplicated rule list: read-only rules first, then write-only,
 * then read-write. Landlock unions the rights of every rule covering a path,
 * so duplicates can never widen access. The effective access for a path is
 * the union of all lists it appears in:
 *  - RW anywhere -> ReadWrite
 *  - RO + WO     -> ReadWrite (union of read and write rights)
 *  - WO only     -> WriteOnly
 *  - RO only     -> ReadOnly
 * Each path is emitted once in the documented order. */
enum class RuleAccess : uint8_t { ReadOnly, WriteOnly, ReadWrite };

struct OrderedRule {
    const std::string* path = nullptr;
    RuleAccess         access = RuleAccess::ReadOnly;
};

std::vector<OrderedRule> ordered_rule_set(const LandlockPolicy& policy) {
    std::vector<OrderedRule> rules;
    std::vector<std::string> emitted;
    auto contains = [](const std::vector<std::string>& list, const std::string& p) {
        return std::find(list.begin(), list.end(), p) != list.end();
    };
    auto emit = [&](const std::string& p) {
        if (std::find(emitted.begin(), emitted.end(), p) != emitted.end()) return;
        emitted.push_back(p);
        const bool ro = contains(policy.read_only_paths, p);
        const bool wo = contains(policy.write_only_paths, p);
        const bool rw = contains(policy.read_write_paths, p);
        RuleAccess access = RuleAccess::ReadOnly;
        if (rw || (ro && wo)) {
            access = RuleAccess::ReadWrite;
        } else if (wo) {
            access = RuleAccess::WriteOnly;
        }
        rules.push_back({&p, access});
    };
    for (const auto& p : policy.read_only_paths) emit(p);
    for (const auto& p : policy.write_only_paths) emit(p);
    for (const auto& p : policy.read_write_paths) emit(p);
    return rules;
}

struct ChildReport {
    uint64_t jailed_ts_ns = 0;
    int32_t  exit_code = -1;
    int32_t  child_errno = 0;
    int32_t  landlock_abi = -1;
    int32_t  setup_err = 0;
    int32_t  sandbox_error = 0;
    uint8_t  used_ro_fallback = 0;
};

/* RAII guard that strips write bits from read_only_paths when kernel lacks Landlock, and restores on destruction */
class ScopedReadOnlyLock {
public:
    explicit ScopedReadOnlyLock(const std::vector<std::string>& paths) {
        namespace fs = std::filesystem;
        std::error_code ec;
        for (const auto& root : paths) {
            if (!fs::exists(root, ec)) continue;
            if (fs::is_directory(root, ec)) {
                /* Lock children first, then directory itself */
                for (const auto& entry : fs::recursive_directory_iterator(root, ec)) {
                    lock_one(entry.path().string());
                }
            }
            lock_one(root);
        }
    }

    ~ScopedReadOnlyLock() {
        /* Restore in reverse order (directories first, then files inside them) */
        for (auto it = saved_.rbegin(); it != saved_.rend(); ++it) {
            (void)::chmod(it->first.c_str(), it->second);
        }
    }

    ScopedReadOnlyLock(const ScopedReadOnlyLock&) = delete;
    ScopedReadOnlyLock& operator=(const ScopedReadOnlyLock&) = delete;

private:
    void lock_one(const std::string& p) {
        struct stat st{};
        if (::stat(p.c_str(), &st) == 0) {
            saved_.emplace_back(p, st.st_mode & 07777);
            mode_t ro_mode = (st.st_mode & 07777) & static_cast<mode_t>(~0222);
            (void)::chmod(p.c_str(), ro_mode);
        }
    }

    std::vector<std::pair<std::string, mode_t>> saved_;
};

bool copy_file_fallback(int src_fd, int dst_fd) noexcept {
    char buf[65536];
    for (;;) {
        ssize_t n = ::read(src_fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) {
            return true;
        }
        ssize_t written = 0;
        while (written < n) {
            ssize_t w = ::write(dst_fd, buf + written, static_cast<size_t>(n - written));
            if (w < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            written += w;
        }
    }
}

} // namespace

int query_landlock_abi_version() noexcept {
    const int override_abi = landlock_abi_probe_override_for_test();
    if (override_abi != 0) {
        return override_abi;
    }
    long abi = ::syscall(SYS_landlock_create_ruleset, nullptr, 0,
                         LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0) {
        return -errno;
    }
    return static_cast<int>(abi);
}

int apply_landlock_self(const LandlockPolicy& policy, std::string* err_out) noexcept {
    const int abi = query_landlock_abi_version();
    if (abi < 1) {
        if (err_out) {
            const int why = (abi < 0) ? -abi : ENOTSUP;
            *err_out = std::string("NODATA:landlock-unavailable:") + std::strerror(why);
        }
        return abi;
    }

    LandlockRulesetAttrV6 attr{};
    attr.handled_access_fs = all_fs_flags_for_abi(abi);

    size_t attr_size = sizeof(__u64); /* ABI 1..3: handled_access_fs only */
    if (abi >= 4) {
        attr_size = sizeof(__u64) * 2;
        if (policy.block_network) {
            attr.handled_access_net = kNetBindTcp | kNetConnectTcp;
        }
    }
    if (abi >= 6) {
        attr_size = sizeof(LandlockRulesetAttrV6);
        if (policy.enforce_abi6_scope) {
            attr.scoped = kScopeAbstractUnix | kScopeSignal;
        }
    }

    long ruleset_fd_l = ::syscall(SYS_landlock_create_ruleset, &attr, attr_size, 0);
    if (ruleset_fd_l < 0) {
        int err = errno;
        if (err_out) *err_out = std::string("landlock_create_ruleset failed: ") + std::strerror(err);
        return -err;
    }
    const int ruleset_fd = static_cast<int>(ruleset_fd_l);

    const uint64_t ro_rights = kFsReadFile | kFsReadDir | kFsExecute;
    /* Write-only never grants READ_FILE, READ_DIR or EXECUTE. */
    const uint64_t wo_rights = kFsWriteFile | kFsTruncate | kFsMakeReg |
                               kFsMakeDir | kFsRemoveDir | kFsRemoveFile |
                               kFsMakeSock | kFsMakeFifo | kFsMakeSym |
                               kFsRefer;
    const uint64_t rw_rights = attr.handled_access_fs;

    for (const auto& rule : ordered_rule_set(policy)) {
        const uint64_t rights = rule.access == RuleAccess::ReadWrite
                                    ? rw_rights
                                    : (rule.access == RuleAccess::WriteOnly ? wo_rights
                                                                            : ro_rights);
        const char* label = rule.access == RuleAccess::ReadWrite
                                ? "RW"
                                : (rule.access == RuleAccess::WriteOnly ? "WO" : "RO");
        const int rc = add_path_rule(ruleset_fd, *rule.path, rights, attr.handled_access_fs);
        if (rc < 0) {
            ::close(ruleset_fd);
            if (err_out) {
                *err_out = std::string("landlock_add_rule(") + label + ") failed on " +
                           *rule.path + ": " + std::strerror(-rc);
            }
            return rc;
        }
    }

    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        int err = errno;
        ::close(ruleset_fd);
        if (err_out) *err_out = std::string("prctl(PR_SET_NO_NEW_PRIVS) failed: ") + std::strerror(err);
        return -err;
    }

    if (::syscall(SYS_landlock_restrict_self, ruleset_fd, 0) != 0) {
        int err = errno;
        ::close(ruleset_fd);
        if (err_out) *err_out = std::string("landlock_restrict_self failed: ") + std::strerror(err);
        return -err;
    }

    ::close(ruleset_fd);
    return 0;
}

SandboxExecResult run_in_landlock_jail(const LandlockPolicy& policy,
                                       const std::function<int()>& child_fn) {
    SandboxExecResult res;
    const int host_abi = query_landlock_abi_version();
    res.landlock_abi = host_abi;

    const bool need_ro_fallback = (host_abi == -ENOSYS || host_abi == -EOPNOTSUPP) &&
                                  policy.allow_ro_fallback_on_enosys;

    /* If host kernel lacks CONFIG_SECURITY_LANDLOCK, apply scoped RO permission lock around child execution */
    std::unique_ptr<ScopedReadOnlyLock> ro_guard;
    if (need_ro_fallback) {
        ro_guard = std::make_unique<ScopedReadOnlyLock>(policy.read_only_paths);
    }

    int pipefd[2] = {-1, -1};
    if (::pipe(pipefd) != 0) {
        res.ok = false;
        res.error = std::string("pipe failed: ") + std::strerror(errno);
        return res;
    }

    const uint64_t t0_ns = cyber::core::now_ns();

    /* Landlock and seccomp are per-thread and inherited by children, so the
     * jailed body runs on a short-lived thread instead of a forked process:
     * no raw fork, no fork-in-a-threaded-process hazard. A crash in child_fn
     * is not isolated the way a process would be; callers keep it bounded. */
    ChildReport rep{};
    {
        std::thread jailed([&] {
            rep.landlock_abi = query_landlock_abi_version();

            int rc = apply_landlock_self(policy, nullptr);
            if ((rc == -ENOSYS || rc == -EOPNOTSUPP) && policy.allow_ro_fallback_on_enosys) {
                /* Enforce PR_SET_NO_NEW_PRIVS even on kernels without Landlock LSM */
                if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
                    rc = -errno;
                } else {
                    rc = 0;
                    rep.used_ro_fallback = 1;
                }
            }

            rep.jailed_ts_ns = cyber::core::now_ns();
            if (rc < 0) {
                rep.setup_err = -rc;
                rep.exit_code = 126;
                rep.child_errno = -rc;
            } else {
                errno = 0;
                rep.exit_code = child_fn ? child_fn() : 0;
                rep.child_errno = errno;
            }

            const ssize_t ignored = ::write(pipefd[1], &rep, sizeof(rep));
            (void)ignored;
            ::close(pipefd[1]);
        });
        jailed.join();
    }

    ssize_t got = 0;
    while (got < static_cast<ssize_t>(sizeof(rep))) {
        ssize_t n = ::read(pipefd[0], reinterpret_cast<char*>(&rep) + got,
                           sizeof(rep) - static_cast<size_t>(got));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        got += n;
    }
    ::close(pipefd[0]);

    if (got == static_cast<ssize_t>(sizeof(rep))) {
        res.landlock_abi = rep.landlock_abi;
        res.exit_code = rep.exit_code;
        res.child_errno = rep.child_errno;
        res.used_ro_fallback = (rep.used_ro_fallback != 0);
        if (rep.jailed_ts_ns >= t0_ns) {
            res.spawn_latency_ms = static_cast<double>(rep.jailed_ts_ns - t0_ns) / 1.0e6;
        }
        if (rep.setup_err != 0) {
            res.ok = false;
            res.error = std::string("Landlock setup error: ") + std::strerror(rep.setup_err);
        } else {
            res.ok = true;
        }
    } else {
        res.ok = false;
        res.error = "Failed to read child report from pipe";
    }

    return res;
}

#endif // __linux__

/* ==========================================================================
 * Composed jail: seccomp-BPF program construction
 * ========================================================================== */

#if defined(__linux__)

namespace {

constexpr uint32_t kErrnoEperm = SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA);
constexpr uint32_t kErrnoEnosys = SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA);

struct BpfProgram {
    std::vector<sock_filter> insns;

    void stmt(uint16_t code, uint32_t k) {
        insns.push_back(sock_filter{code, 0, 0, k});
    }
    void jump(uint16_t code, uint32_t k, uint8_t jt, uint8_t jf) {
        insns.push_back(sock_filter{code, jt, jf, k});
    }
    void allow() { stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW); }
    void deny() { stmt(BPF_RET | BPF_K, kErrnoEperm); }
};

/* arch guard + load syscall nr */
void append_prologue(BpfProgram& p) {
    p.stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    p.jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0);
    p.stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    p.stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
}

/* socket(domain, ...) / socketpair(domain, ...): AF_UNIX only.
 *
 * AF_INET, AF_INET6 and every other family (AF_PACKET, AF_NETLINK, ...) return
 * EPERM. Restricting to AF_UNIX instead of only rejecting the INET families
 * closes the raw/netlink side doors. bind()/connect() are denied separately,
 * so an AF_UNIX socket can be created but not bound or connected; the LSP
 * transport is stdio (pipes) and needs neither. */
void append_unix_only_socket_rule(BpfProgram& p, int nr, bool allow_unix) {
    const size_t j = p.insns.size();
    p.jump(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(nr), 0, 0);
    p.stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args)); /* arg0 low word */
    if (allow_unix) {
        p.jump(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 1, 0);
    }
    p.deny();
    p.allow();
    p.insns[j].jf = static_cast<uint8_t>(p.insns.size() - (j + 1));
}

/* clone(flags, ...): reject namespace creation; clone3 -> ENOSYS so libc
 * falls back to clone where the flags are inspectable. */
void append_clone_rule(BpfProgram& p) {
#ifdef __NR_clone3
    p.jump(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(__NR_clone3), 0, 1);
    p.stmt(BPF_RET | BPF_K, kErrnoEnosys);
#endif
    constexpr uint32_t kNamespaceMask =
        CLONE_NEWNS | CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWPID |
        CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWCGROUP;
    const size_t j = p.insns.size();
    p.jump(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(__NR_clone), 0, 0);
    p.stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args));
    p.stmt(BPF_ALU | BPF_AND | BPF_K, kNamespaceMask);
    p.jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1);
    p.allow();
    p.deny();
    p.insns[j].jf = static_cast<uint8_t>(p.insns.size() - (j + 1));
}

void append_allow_syscall(BpfProgram& p, int nr) {
    p.jump(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(nr), 0, 1);
    p.allow();
}

/* Explicit allowlist of what harness children legitimately need. Anything not
 * listed (network connect, ptrace, mount, bpf, userfaultfd, ...) is EPERM. */
std::vector<int> allowlisted_syscalls() {
    std::vector<int> v = {
        __NR_read, __NR_write, __NR_readv, __NR_writev, __NR_pread64, __NR_pwrite64,
        __NR_open, __NR_openat, __NR_creat, __NR_close, __NR_lseek,
        __NR_stat, __NR_fstat, __NR_lstat, __NR_newfstatat,
        __NR_access, __NR_faccessat, __NR_readlink, __NR_readlinkat,
        __NR_getdents64, __NR_getcwd, __NR_chdir, __NR_fchdir,
        __NR_mmap, __NR_munmap, __NR_mremap, __NR_mprotect, __NR_msync, __NR_madvise,
        __NR_brk, __NR_mincore, __NR_mlock, __NR_munlock, __NR_mlockall, __NR_munlockall,
        __NR_futex, __NR_set_robust_list, __NR_get_robust_list,
        __NR_clone, __NR_fork, __NR_execve, __NR_execveat, __NR_wait4, __NR_waitid,
        __NR_exit, __NR_exit_group,
        __NR_poll, __NR_ppoll, __NR_select, __NR_pselect6,
        __NR_epoll_create, __NR_epoll_create1, __NR_epoll_ctl, __NR_epoll_wait, __NR_epoll_pwait,
        __NR_eventfd, __NR_eventfd2, __NR_pipe, __NR_pipe2,
        __NR_nanosleep, __NR_clock_nanosleep, __NR_clock_gettime, __NR_clock_getres,
        __NR_gettimeofday, __NR_time, __NR_times,
        __NR_getpid, __NR_getppid, __NR_gettid, __NR_getuid, __NR_geteuid,
        __NR_getgid, __NR_getegid, __NR_getpgid, __NR_setpgid, __NR_getsid,
        __NR_setsid, __NR_getpgrp,
        __NR_rt_sigaction, __NR_rt_sigprocmask, __NR_rt_sigreturn, __NR_rt_sigtimedwait,
        __NR_rt_sigpending, __NR_rt_sigqueueinfo, __NR_sigaltstack,
        __NR_kill, __NR_tgkill, __NR_tkill,
        __NR_getrandom, __NR_uname, __NR_sysinfo,
        __NR_sched_yield, __NR_sched_getaffinity, __NR_sched_setaffinity,
        __NR_sched_getparam, __NR_sched_getscheduler,
        __NR_prlimit64, __NR_getrlimit, __NR_setrlimit,
        __NR_prctl, __NR_arch_prctl, __NR_set_tid_address,
        __NR_dup, __NR_dup2, __NR_dup3, __NR_fcntl, __NR_ioctl,
        __NR_fsync, __NR_fdatasync, __NR_sync_file_range,
        __NR_unlink, __NR_unlinkat, __NR_rename, __NR_renameat, __NR_mkdir, __NR_mkdirat,
        __NR_rmdir, __NR_link, __NR_linkat, __NR_symlink, __NR_symlinkat,
        __NR_chmod, __NR_fchmod, __NR_fchmodat, __NR_chown, __NR_fchown, __NR_fchownat,
        __NR_utimensat, __NR_truncate, __NR_ftruncate,
        __NR_getpeername, __NR_getsockname, __NR_shutdown,
        __NR_statfs, __NR_fstatfs, __NR_umask, __NR_membarrier, __NR_restart_syscall,
        __NR_fadvise64, __NR_sendfile,
    };
#ifdef __NR_openat2
    v.push_back(__NR_openat2);
#endif
#ifdef __NR_statx
    v.push_back(__NR_statx);
#endif
#ifdef __NR_faccessat2
    v.push_back(__NR_faccessat2);
#endif
#ifdef __NR_close_range
    v.push_back(__NR_close_range);
#endif
#ifdef __NR_preadv
    v.push_back(__NR_preadv);
    v.push_back(__NR_pwritev);
#endif
#ifdef __NR_preadv2
    v.push_back(__NR_preadv2);
    v.push_back(__NR_pwritev2);
#endif
#ifdef __NR_rseq
    v.push_back(__NR_rseq);
#endif
#ifdef __NR_memfd_create
    v.push_back(__NR_memfd_create);
#endif
#ifdef __NR_mlock2
    v.push_back(__NR_mlock2);
#endif
#ifdef __NR_futex_waitv
    v.push_back(__NR_futex_waitv);
#endif
#ifdef __NR_sched_getattr
    v.push_back(__NR_sched_getattr);
    v.push_back(__NR_sched_setattr);
#endif
    return v;
}

std::vector<int> denylisted_syscalls(bool allow_perf) {
    std::vector<int> v = {
        __NR_ptrace, __NR_mount, __NR_umount2, __NR_pivot_root, __NR_chroot,
        __NR_bpf, __NR_userfaultfd, __NR_keyctl, __NR_add_key, __NR_request_key,
        __NR_init_module, __NR_finit_module, __NR_delete_module, __NR_reboot,
        __NR_swapon, __NR_swapoff, __NR_unshare, __NR_setns, __NR_acct, __NR_quotactl,
        __NR_open_by_handle_at, __NR_name_to_handle_at,
        __NR_process_vm_readv, __NR_process_vm_writev, __NR_personality,
        __NR_connect, __NR_bind, __NR_seccomp,
        __NR_setuid, __NR_setgid, __NR_setreuid, __NR_setregid,
        __NR_setresuid, __NR_setresgid, __NR_setfsuid, __NR_setfsgid, __NR_capset,
    };
    if (!allow_perf) v.push_back(__NR_perf_event_open);
#ifdef __NR_kexec_load
    v.push_back(__NR_kexec_load);
#endif
#ifdef __NR_kexec_file_load
    v.push_back(__NR_kexec_file_load);
#endif
#ifdef __NR_io_uring_setup
    v.push_back(__NR_io_uring_setup);
    v.push_back(__NR_io_uring_enter);
    v.push_back(__NR_io_uring_register);
#endif
    return v;
}

void build_allowlist(BpfProgram& p, bool allow_perf) {
    append_prologue(p);
    append_unix_only_socket_rule(p, __NR_socket, /*allow_unix=*/true);
#ifdef __NR_socketpair
    append_unix_only_socket_rule(p, __NR_socketpair, /*allow_unix=*/true);
#endif
    append_clone_rule(p);
    for (int nr : allowlisted_syscalls()) {
        if (nr == __NR_socket || nr == __NR_clone) continue;
#ifdef __NR_clone3
        if (nr == __NR_clone3) continue;
#endif
        if (!allow_perf && nr == __NR_perf_event_open) continue;
        append_allow_syscall(p, nr);
    }
    if (allow_perf) append_allow_syscall(p, __NR_perf_event_open);
    p.deny();
}

void build_denylist(BpfProgram& p, bool allow_perf) {
    append_prologue(p);
    append_unix_only_socket_rule(p, __NR_socket, /*allow_unix=*/true);
#ifdef __NR_socketpair
    append_unix_only_socket_rule(p, __NR_socketpair, /*allow_unix=*/true);
#endif
    append_clone_rule(p);
    for (int nr : denylisted_syscalls(allow_perf)) {
        p.jump(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(nr), 0, 1);
        p.deny();
    }
    p.allow();
}

const char* sandbox_error_name(SandboxError e) noexcept {
    switch (e) {
        case SandboxError::None: return "NONE";
        case SandboxError::Unsupported: return "UNSUPPORTED";
        case SandboxError::LandlockFilesystem: return "LANDLOCK_FS";
        case SandboxError::LandlockNetwork: return "LANDLOCK_NET";
        case SandboxError::Seccomp: return "SECCOMP";
        case SandboxError::NoNewPrivs: return "NO_NEW_PRIVS";
        case SandboxError::Rlimit: return "RLIMIT";
        case SandboxError::ScratchDir: return "SCRATCH";
        case SandboxError::AlreadyApplied: return "ALREADY_APPLIED";
        case SandboxError::AfterExec: return "AFTER_EXEC";
    }
    return "UNKNOWN";
}

int set_one_rlimit(int resource, uint64_t requested) noexcept {
    if (requested == 0) return 0;
    struct rlimit cur{};
    if (::getrlimit(resource, &cur) != 0) return -errno;
    rlim_t want = static_cast<rlim_t>(requested);
    if (cur.rlim_max != RLIM_INFINITY && want > cur.rlim_max) want = cur.rlim_max;
    struct rlimit next{};
    next.rlim_cur = want;
    next.rlim_max = cur.rlim_max;
    if (::setrlimit(resource, &next) != 0) return -errno;
    return 0;
}

} // namespace

#endif // __linux__

MechanismReport classify_mechanism(std::string_view name, bool requested, bool supported,
                                   int kernel_errno, std::string_view detail) {
    MechanismReport r;
    r.name = std::string(name);
    r.kernel_errno = kernel_errno;
    if (!requested) {
        r.status = MechanismStatus::NotRequested;
        r.enforced = false;
        return r;
    }
    if (supported) {
        r.status = MechanismStatus::Supported;
        r.enforced = true;
        r.reason = "ENFORCED:" + r.name;
        return r;
    }
    r.status = MechanismStatus::Unsupported;
    r.enforced = false;
    std::string why;
    if (!detail.empty()) {
        why = std::string(detail);
    } else if (kernel_errno != 0) {
        why = std::strerror(kernel_errno);
    } else {
        why = "unsupported";
    }
    r.reason = "NODATA:" + r.name + ":" + why;
    return r;
}

SandboxPolicy domain_pack_sandbox_preset(const DomainPackSandboxConfig& config) {
    SandboxPolicy p;
    p.landlock.read_only_paths = config.read_only_paths;
    p.landlock.write_only_paths = config.write_only_paths;
    p.landlock.read_write_paths.clear();
    p.landlock.block_network = true;
    p.landlock.enforce_abi6_scope = true;
    /* Fail closed: never fall back to process-wide chmod for a pack. */
    p.landlock.allow_ro_fallback_on_enosys = false;
    if (!config.scratch_path.empty()) {
        p.scratch_paths = {config.scratch_path};
    }
    p.enable_seccomp = true;
    p.seccomp_mode = SeccompMode::Allowlist;
    p.allow_perf_event_open = false;
    p.enable_rlimits = true;
    p.rlimits.address_space_bytes = 2ull << 30;
    p.rlimits.cpu_seconds = 60;
    p.rlimits.file_size_bytes = 256ull << 20;
    p.rlimits.open_files = 1024;
    p.require_landlock = true;
    p.require_seccomp = true;
    p.require_rlimits = true;
    p.allow_degraded = false;
    return p;
}

bool child_env_var_allowed(std::string_view name) noexcept {
    if (name.empty() || name.find('=') != std::string_view::npos) return false;
    std::string upper;
    upper.reserve(name.size());
    for (unsigned char c : name) {
        upper.push_back(static_cast<char>(std::toupper(c)));
    }
    static constexpr const char* kDeniedExact[] = {
        "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_DEBUG", "LD_PROFILE",
        "LD_SHOW_AUXV", "LD_ORIGIN_PATH", "LD_DYNAMIC_WEAK", "LD_ASSUME_KERNEL",
        "LD_BIND_NOW", "LD_BIND_NOT", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH", "DYLD_FALLBACK_LIBRARY_PATH", "PYTHONPATH",
        "PYTHONSTARTUP", "PYTHONINSPECT", "PYTHONHOME", "PERL5LIB", "PERL5OPT",
        "PERLLIB", "RUBYLIB", "RUBYOPT", "NODE_OPTIONS", "NODE_PATH",
        "BASH_ENV", "ENV", "IFS", "GCONV_PATH", "HOSTALIASES", "LOCALDOMAIN",
        "RES_OPTIONS", "SHELLOPTS", "PS4", "MALLOC_TRACE", "GLIBC_TUNABLES",
    };
    for (const char* denied : kDeniedExact) {
        if (upper == denied) return false;
    }
    static constexpr const char* kDeniedPrefix[] = {
        "LD_", "DYLD_", "PYTHON", "PERL5", "PERL_", "RUBY", "NODE_",
        "BASH_FUNC_", "MALLOC_",
    };
    for (const char* prefix : kDeniedPrefix) {
        if (upper.rfind(prefix, 0) == 0) return false;
    }
    static constexpr const char* kDeniedSuffix[] = {
        "_API_KEY", "_ACCESS_KEY", "_SECRET", "_SECRET_KEY", "_TOKEN",
        "_AUTH_TOKEN", "_SESSION_TOKEN", "_PASSWORD", "_PASSWD",
        "_CREDENTIALS", "_PRIVATE_KEY",
    };
    for (const char* suffix : kDeniedSuffix) {
        const size_t slen = std::strlen(suffix);
        if (upper.size() >= slen &&
            upper.compare(upper.size() - slen, slen, suffix) == 0) {
            return false;
        }
    }
    return true;
}

std::vector<std::string> sanitize_child_environment(
    const std::vector<std::string>& inherited) {
    std::vector<std::string> out;
    out.reserve(inherited.size());
    for (const std::string& entry : inherited) {
        const size_t eq = entry.find('=');
        const std::string_view name =
            eq == std::string::npos ? std::string_view(entry)
                                    : std::string_view(entry).substr(0, eq);
        if (child_env_var_allowed(name)) out.push_back(entry);
    }
    return out;
}

std::vector<std::string> current_sanitized_child_environment() {
    std::vector<std::string> env;
#if defined(__linux__) || defined(__unix__) || defined(__APPLE__)
    if (::environ != nullptr) {
        for (char** e = ::environ; *e != nullptr; ++e) env.emplace_back(*e);
    }
#endif
    return sanitize_child_environment(env);
}

#if defined(__linux__)

SandboxCapability sandbox_capability() {
    return sandbox_capability(SandboxPolicy{});
}

SandboxCapability sandbox_capability(const SandboxPolicy& policy) {
    SandboxCapability cap;
    const int abi = query_landlock_abi_version();
    cap.landlock_abi = abi;

    const std::string abi_err = abi < 0 ? std::string(std::strerror(-abi)) : std::string();
    cap.landlock_fs = classify_mechanism("landlock-fs", true, abi >= 1,
                                         abi < 0 ? -abi : 0, abi_err);

    const bool net_req = policy.landlock.block_network;
    cap.landlock_net = classify_mechanism("landlock-net", net_req, abi >= 4,
                                          abi >= 4 ? 0 : ENOTSUP,
                                          abi >= 4 ? "" : "kernel landlock ABI < 4");

    const bool scope_req = policy.landlock.enforce_abi6_scope;
    cap.landlock_scope = classify_mechanism("landlock-scope", scope_req, abi >= 6,
                                            abi >= 6 ? 0 : ENOTSUP,
                                            abi >= 6 ? "" : "kernel landlock ABI < 6");

    bool seccomp_ok = false;
    int seccomp_err = 0;
    {
        uint32_t action = SECCOMP_RET_ERRNO;
        if (::syscall(SYS_seccomp, SECCOMP_GET_ACTION_AVAIL, 0, &action) == 0) {
            seccomp_ok = true;
        } else {
            seccomp_err = errno;
        }
    }
    cap.seccomp = classify_mechanism("seccomp", policy.enable_seccomp, seccomp_ok,
                                     seccomp_err, seccomp_ok ? "" : "seccomp filter unavailable");

    const bool nnp_ok = ::prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) >= 0;
    cap.no_new_privs = classify_mechanism("no-new-privs", true, nnp_ok,
                                          nnp_ok ? 0 : errno,
                                          nnp_ok ? "" : "prctl(PR_GET_NO_NEW_PRIVS) unavailable");

    struct rlimit rl{};
    const bool rlim_ok = ::getrlimit(RLIMIT_AS, &rl) == 0;
    cap.rlimits = classify_mechanism("rlimits", policy.enable_rlimits, rlim_ok,
                                     rlim_ok ? 0 : errno,
                                     rlim_ok ? "" : "getrlimit unavailable");

    cap.fully_enforced =
        cap.landlock_fs.enforced &&
        (!net_req || cap.landlock_net.enforced) &&
        (!scope_req || cap.landlock_scope.enforced) &&
        (!policy.enable_seccomp || cap.seccomp.enforced) &&
        cap.no_new_privs.enforced &&
        (!policy.enable_rlimits || cap.rlimits.enforced);

    std::string enforced;
    std::string nodata;
    auto add = [&](const MechanismReport& m) {
        if (m.status == MechanismStatus::Supported) {
            if (!enforced.empty()) enforced += ",";
            enforced += m.name;
        } else if (m.status == MechanismStatus::Unsupported) {
            if (!nodata.empty()) nodata += ";";
            nodata += m.reason;
        }
    };
    add(cap.landlock_fs);
    add(cap.landlock_net);
    add(cap.landlock_scope);
    add(cap.seccomp);
    add(cap.no_new_privs);
    add(cap.rlimits);
    cap.summary = nodata.empty() ? ("ENFORCED:" + enforced) : ("NODATA:" + nodata);
    return cap;
}

SandboxResult apply_sandbox(const SandboxPolicy& policy, std::string* err_out) noexcept {
    SandboxResult res;

    auto fail = [&](SandboxError e, int err, std::string msg) -> SandboxResult {
        res.ok = false;
        res.error = e;
        res.err = err;
        if (e == SandboxError::Unsupported) {
            res.code = msg.rfind("NODATA:", 0) == 0 ? msg : ("NODATA:" + msg);
        } else {
            res.code = std::string("RED:") + sandbox_error_name(e);
        }
        res.message = std::move(msg);
        if (err_out) *err_out = res.message;
        return res;
    };

    /* Per-thread, not per-process: run_in_*_jail executes the jailed body on a
     * short-lived thread (there is no forked child image), so a fresh thread
     * starts clean exactly like a fresh process did. Within one jail a second
     * apply is still typed AlreadyApplied. */
    thread_local bool applied = false;
    if (applied) {
        return fail(SandboxError::AlreadyApplied, EALREADY,
                    "sandbox already applied in this process image");
    }
    applied = true;
    if (::prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1 ||
        ::prctl(PR_GET_SECCOMP, 0, 0, 0, 0) > 0) {
        return fail(SandboxError::AfterExec, EPERM,
                    "sandbox state inherited across execve; refusing to claim a fresh jail");
    }

    res.capability = sandbox_capability(policy);

    /* Scratch-only writable dirs are created before the jail and mounted RW. */
    SandboxPolicy effective = policy;
    for (const auto& scratch : policy.scratch_paths) {
        std::error_code ec;
        std::filesystem::create_directories(scratch, ec);
        if (ec) {
            return fail(SandboxError::ScratchDir, ec.value(),
                        "cannot create scratch dir " + scratch + ": " + ec.message());
        }
        effective.landlock.read_write_paths.push_back(scratch);
    }

    auto unsupported = [&](const MechanismReport& m, bool required) {
        return m.status == MechanismStatus::Unsupported && required && !policy.allow_degraded;
    };
    if (unsupported(res.capability.landlock_fs, policy.require_landlock))
        return fail(SandboxError::Unsupported, ENOTSUP, res.capability.landlock_fs.reason);
    if (policy.landlock.block_network &&
        unsupported(res.capability.landlock_net, policy.require_landlock))
        return fail(SandboxError::Unsupported, ENOTSUP, res.capability.landlock_net.reason);
    if (policy.landlock.enforce_abi6_scope &&
        unsupported(res.capability.landlock_scope, policy.require_landlock))
        return fail(SandboxError::Unsupported, ENOTSUP, res.capability.landlock_scope.reason);
    if (unsupported(res.capability.seccomp, policy.require_seccomp))
        return fail(SandboxError::Unsupported, ENOTSUP, res.capability.seccomp.reason);
    if (policy.enable_rlimits &&
        unsupported(res.capability.rlimits, policy.require_rlimits))
        return fail(SandboxError::Unsupported, ENOTSUP, res.capability.rlimits.reason);

    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return fail(SandboxError::NoNewPrivs, errno, "prctl(PR_SET_NO_NEW_PRIVS) failed");
    }

    if (res.capability.landlock_fs.enforced) {
        std::string lerr;
        const int rc = apply_landlock_self(effective.landlock, &lerr);
        if (rc < 0 && !(policy.allow_degraded &&
                        (rc == -ENOSYS || rc == -EOPNOTSUPP))) {
            return fail(SandboxError::LandlockFilesystem, -rc, "landlock: " + lerr);
        }
    } else if (!policy.allow_degraded) {
        return fail(SandboxError::Unsupported, ENOTSUP, res.capability.landlock_fs.reason);
    }

    if (policy.enable_rlimits) {
        struct RlimitSpec {
            int         resource;
            uint64_t    value;
            const char* name;
        };
        const RlimitSpec specs[] = {
            {RLIMIT_AS, policy.rlimits.address_space_bytes, "RLIMIT_AS"},
            {RLIMIT_CPU, policy.rlimits.cpu_seconds, "RLIMIT_CPU"},
            {RLIMIT_FSIZE, policy.rlimits.file_size_bytes, "RLIMIT_FSIZE"},
            {RLIMIT_NOFILE, policy.rlimits.open_files, "RLIMIT_NOFILE"},
        };
        for (const auto& spec : specs) {
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
            /* A finite RLIMIT_AS is incompatible with a sanitizer's shadow
             * address-space reservation: lowering the process-wide limit makes
             * the instrumented allocator abort ("ERROR: Failed to mmap") when
             * it grows shadow/redzone state, e.g. inside the domain-pack jail.
             * Skip only the address-space leg under instrumentation; the other
             * rlimits remain enforced and the release build keeps RLIMIT_AS. */
            if (spec.resource == RLIMIT_AS && spec.value != 0) continue;
#endif
            const int rc = set_one_rlimit(spec.resource, spec.value);
            if (rc < 0) {
                return fail(SandboxError::Rlimit, -rc,
                            std::string("setrlimit(") + spec.name + ") failed");
            }
        }
    }

    /* seccomp last: it must not be able to block our own setup syscalls. */
    if (policy.enable_seccomp && res.capability.seccomp.enforced) {
        BpfProgram prog;
        if (policy.seccomp_mode == SeccompMode::Allowlist) {
            build_allowlist(prog, policy.allow_perf_event_open);
        } else {
            build_denylist(prog, policy.allow_perf_event_open);
        }
        struct sock_fprog fprog{};
        fprog.len = static_cast<unsigned short>(prog.insns.size());
        fprog.filter = prog.insns.data();
        if (::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog) != 0) {
            return fail(SandboxError::Seccomp, errno, "prctl(PR_SET_SECCOMP) failed");
        }
    }

    res.ok = true;
    res.error = SandboxError::None;
    res.err = 0;
    res.code = res.capability.fully_enforced ? "ENFORCED" : "NODATA:degraded";
    res.message = res.capability.summary;
    if (err_out) *err_out = res.message;
    return res;
}

SandboxExecResult run_in_sandbox_jail(const SandboxPolicy& policy,
                                     const std::function<int()>& child_fn) {
    SandboxExecResult res;

    int pipefd[2] = {-1, -1};
    if (::pipe(pipefd) != 0) {
        res.error = std::string("pipe failed: ") + std::strerror(errno);
        return res;
    }

    const uint64_t t0_ns = cyber::core::now_ns();

    /* Same reasoning as run_in_landlock_jail: Landlock, seccomp and
     * no_new_privs are per-thread, so the jailed body runs on a short-lived
     * thread. rlimits are process-wide, so they are snapshotted before the
     * jail and restored by the parent thread afterwards. */
    ChildReport rep{};
    constexpr int kResourceCount = 4;
    const int resources[kResourceCount] = {RLIMIT_AS, RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_NOFILE};
    rlimit saved_limits[kResourceCount] {};
    bool   have_limits[kResourceCount] = {false, false, false, false};
    {
        std::thread jailed([&] {
            for (int i = 0; i < kResourceCount; ++i) {
                have_limits[i] = ::getrlimit(resources[i], &saved_limits[i]) == 0;
            }
            const SandboxResult sr = apply_sandbox(policy);
            rep.landlock_abi = sr.capability.landlock_abi;
            rep.sandbox_error = static_cast<int32_t>(sr.error);
            rep.jailed_ts_ns = cyber::core::now_ns();
            if (!sr.ok) {
                rep.setup_err = (sr.err != 0) ? sr.err : ENOTSUP;
                rep.exit_code = 126;
                rep.child_errno = rep.setup_err;
            } else {
                errno = 0;
                rep.exit_code = child_fn ? child_fn() : 0;
                rep.child_errno = errno;
            }
            const ssize_t ignored = ::write(pipefd[1], &rep, sizeof(rep));
            (void)ignored;
            ::close(pipefd[1]);
        });
        jailed.join();
    }
    for (int i = 0; i < kResourceCount; ++i) {
        if (have_limits[i]) (void)::setrlimit(resources[i], &saved_limits[i]);
    }

    ssize_t got = 0;
    while (got < static_cast<ssize_t>(sizeof(rep))) {
        const ssize_t n = ::read(pipefd[0], reinterpret_cast<char*>(&rep) + got,
                                 sizeof(rep) - static_cast<size_t>(got));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        got += n;
    }
    ::close(pipefd[0]);

    if (got == static_cast<ssize_t>(sizeof(rep))) {
        res.landlock_abi = rep.landlock_abi;
        res.exit_code = rep.exit_code;
        res.child_errno = rep.child_errno;
        res.sandbox_error = static_cast<SandboxError>(rep.sandbox_error);
        res.sandbox_enforced = (rep.setup_err == 0);
        if (rep.jailed_ts_ns >= t0_ns) {
            res.spawn_latency_ms = static_cast<double>(rep.jailed_ts_ns - t0_ns) / 1.0e6;
        }
        if (rep.setup_err != 0) {
            res.ok = false;
            res.error = std::string("sandbox setup error: ") + std::strerror(rep.setup_err);
        } else {
            res.ok = true;
        }
    } else {
        res.ok = false;
        res.error = "Failed to read child report from pipe";
    }
    return res;
}

#endif // __linux__

std::string validate_mount_request(std::string_view fstype, std::string_view target_path) {
    (void)target_path;
    std::string lower;
    lower.reserve(fstype.size());
    for (unsigned char c : fstype) {
        lower.push_back(static_cast<char>(std::tolower(c)));
    }
    if (lower == "overlay" || lower == "overlayfs" || lower.find("overlay") != std::string::npos) {
        return "RED:OVERLAYFS_BANNED";
    }
    return "OK";
}

CowCloneResult create_shadow_workspace(const std::string& src_dir,
                                       const std::string& dst_dir,
                                       WorkspaceBackend requested) {
    CowCloneResult res;
    const uint64_t t0_ns = cyber::core::now_ns();
    struct ElapsedGuard {
        CowCloneResult* out;
        uint64_t        start_ns;
        ~ElapsedGuard() {
            const uint64_t end_ns = cyber::core::now_ns();
            if (end_ns >= start_ns) {
                out->elapsed_ms = static_cast<double>(end_ns - start_ns) / 1.0e6;
            }
        }
    } elapsed_guard{&res, t0_ns};

    /* Explicit runtime OverlayFS ban (CW_OVERLAYFS_BAN) */
    if (requested == WorkspaceBackend::OVERLAYFS) {
        res.ok = false;
        res.used_backend = WorkspaceBackend::OVERLAYFS;
        res.error_code = "RED:OVERLAYFS_BANNED";
        res.diagnostic = "OverlayFS lowerdir mounts are strictly banned on live workspaces";
        return res;
    }

#if !defined(__linux__)
    /* The OverlayFS ban above is portable and still enforced; the CoW clone
     * itself needs the Linux FICLONE ioctl. */
    (void)src_dir;
    (void)dst_dir;
    res.ok = false;
    res.used_backend = requested;
    res.error_code = platform::unsupported_platform_reason();
    res.diagnostic = "shadow workspace requires the Linux FICLONE/copy backend";
    return res;
#else

    namespace fs = std::filesystem;
    std::error_code ec;
    if (!fs::exists(src_dir, ec) || !fs::is_directory(src_dir, ec)) {
        res.ok = false;
        res.error_code = "SRC_DIR_INVALID";
        res.diagnostic = "Source directory does not exist: " + src_dir;
        return res;
    }

    fs::create_directories(dst_dir, ec);
    if (ec) {
        res.ok = false;
        res.error_code = "DST_DIR_CREATE_FAILED";
        res.diagnostic = ec.message();
        return res;
    }

    for (const auto& entry : fs::recursive_directory_iterator(src_dir, ec)) {
        if (ec) {
            res.ok = false;
            res.error_code = "WALK_FAILED";
            res.diagnostic = ec.message();
            return res;
        }

        const fs::path rel = fs::relative(entry.path(), src_dir, ec);
        const fs::path target = fs::path(dst_dir) / rel;

        if (entry.is_directory(ec)) {
            fs::create_directories(target, ec);
            continue;
        }

        if (!entry.is_regular_file(ec)) {
            continue;
        }

        fs::create_directories(target.parent_path(), ec);

        int src_fd = ::open(entry.path().c_str(), O_RDONLY | O_CLOEXEC);
        if (src_fd < 0) {
            res.ok = false;
            res.error_code = "OPEN_SRC_FAILED";
            res.diagnostic = std::strerror(errno);
            return res;
        }

        struct stat st{};
        ::fstat(src_fd, &st);

        int dst_fd = ::open(target.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                            st.st_mode & 0777);
        if (dst_fd < 0) {
            int err = errno;
            ::close(src_fd);
            res.ok = false;
            res.error_code = "OPEN_DST_FAILED";
            res.diagnostic = std::strerror(err);
            return res;
        }

        bool cloned = false;
        if (requested == WorkspaceBackend::FICLONE_COW) {
            if (::ioctl(dst_fd, FICLONE, src_fd) == 0) {
                cloned = true;
                ++res.files_cloned_ficlone;
            } else if (res.ficlone_errno == 0) {
                res.ficlone_errno = errno;
            }
        }

        if (!cloned) {
            if (!copy_file_fallback(src_fd, dst_fd)) {
                int err = errno;
                ::close(src_fd);
                ::close(dst_fd);
                res.ok = false;
                res.error_code = "COPY_FALLBACK_FAILED";
                res.diagnostic = std::strerror(err);
                return res;
            }
            ++res.files_copied_fallback;
        }

        ::close(src_fd);
        ::close(dst_fd);
    }

    res.ok = true;
    res.used_backend = (res.files_cloned_ficlone > 0 && res.files_copied_fallback == 0)
                           ? WorkspaceBackend::FICLONE_COW
                           : WorkspaceBackend::FAST_COPY_FALLBACK;
    if (res.used_backend == WorkspaceBackend::FAST_COPY_FALLBACK) {
        const int why = res.ficlone_errno != 0 ? res.ficlone_errno : EOPNOTSUPP;
        res.diagnostic = std::string("NODATA:ficlone-unavailable:") + std::strerror(why);
    }
    return res;
#endif
}

DiffCutwireResult verify_diff_cutwire(
    const std::string& workspace_dir,
    const std::function<bool(const std::string&)>& apply_patch,
    const std::function<bool(const std::string&)>& revert_patch,
    const std::function<bool(const std::string&)>& run_tests) {
    DiffCutwireResult res;

    if (!apply_patch || !apply_patch(workspace_dir)) {
        res.status = DiffCutwireStatus::PATCH_APPLY_FAILED;
        res.status_code = "PATCH_APPLY_FAILED";
        return res;
    }

    res.patched_green = run_tests && run_tests(workspace_dir);
    if (!res.patched_green) {
        res.status = DiffCutwireStatus::PATCH_TESTS_RED;
        res.status_code = "PATCH_TESTS_RED";
        return res;
    }

    if (!revert_patch || !revert_patch(workspace_dir)) {
        res.status = DiffCutwireStatus::REVERT_FAILED;
        res.status_code = "REVERT_FAILED";
        return res;
    }

    const bool reverted_green = run_tests && run_tests(workspace_dir);
    res.reverted_red = !reverted_green;

    if (!res.reverted_red) {
        res.status = DiffCutwireStatus::DIFF_CUTWIRE_FAILED;
        res.status_code = "DIFF_CUTWIRE_FAILED";
        return res;
    }

    res.status = DiffCutwireStatus::PASSED;
    res.status_code = "PASSED";
    return res;
}

#if !defined(__linux__)

/* Non-Linux backend stubs: the OverlayFS ban, mechanism classification,
 * mount validation and diff-cutwire above stay real; everything that needs
 * Landlock/seccomp/prctl reports a typed NODATA instead of a fake success. */

int query_landlock_abi_version() noexcept {
    const int override_abi = landlock_abi_probe_override_for_test();
    return override_abi != 0 ? override_abi : -ENOSYS;
}

int apply_landlock_self(const LandlockPolicy&, std::string* err_out) noexcept {
    if (err_out != nullptr) *err_out = platform::unsupported_platform_reason();
    return -ENOSYS;
}

SandboxExecResult run_in_landlock_jail(const LandlockPolicy&,
                                       const std::function<int()>&) {
    SandboxExecResult res;
    res.ok = false;
    res.sandbox_error = SandboxError::Unsupported;
    res.error = platform::unsupported_platform_reason();
    return res;
}

SandboxCapability sandbox_capability() { return sandbox_capability(SandboxPolicy{}); }

SandboxCapability sandbox_capability(const SandboxPolicy& policy) {
    SandboxCapability cap;
    cap.landlock_abi = -1;
    const std::string reason = platform::unsupported_platform_reason();
    cap.landlock_fs = classify_mechanism("landlock-fs", true, false, ENOTSUP, reason);
    cap.landlock_net =
        classify_mechanism("landlock-net", policy.landlock.block_network, false, ENOTSUP, reason);
    cap.landlock_scope = classify_mechanism("landlock-scope", policy.landlock.enforce_abi6_scope,
                                           false, ENOTSUP, reason);
    cap.seccomp = classify_mechanism("seccomp", policy.enable_seccomp, false, ENOTSUP, reason);
    cap.no_new_privs = classify_mechanism("no-new-privs", true, false, ENOTSUP, reason);
    cap.rlimits = classify_mechanism("rlimits", policy.enable_rlimits, false, ENOTSUP, reason);
    cap.fully_enforced = false;
    cap.summary = reason;
    return cap;
}

SandboxResult apply_sandbox(const SandboxPolicy& policy, std::string* err_out) noexcept {
    SandboxResult res;
    res.ok = false;
    res.error = SandboxError::Unsupported;
    res.code = platform::unsupported_platform_reason();
    res.message = "no sandbox backend for this OS";
    res.capability = sandbox_capability(policy);
    if (err_out != nullptr) *err_out = res.code;
    return res;
}

SandboxExecResult run_in_sandbox_jail(const SandboxPolicy&,
                                      const std::function<int()>&) {
    SandboxExecResult res;
    res.ok = false;
    res.sandbox_error = SandboxError::Unsupported;
    res.error = platform::unsupported_platform_reason();
    return res;
}

#endif // !__linux__

} // namespace cyber::sandbox
