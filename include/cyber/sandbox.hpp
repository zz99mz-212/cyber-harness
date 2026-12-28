#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::sandbox {

/* Static OverlayFS ban (Plan 07 §4, CW_OVERLAYFS_BAN) */
inline constexpr bool kAllowOverlayFs = false;
static_assert(!kAllowOverlayFs, "OverlayFS is strictly banned on live workspaces");

enum class WorkspaceBackend : uint8_t {
    FICLONE_COW = 0,
    FAST_COPY_FALLBACK = 1,
    OVERLAYFS = 2 /* Always rejected fail-closed with RED:OVERLAYFS_BANNED */
};

/* Rule-set semantics for apply_landlock_self():
 *  - Rules are applied read-only first, then write-only, then read-write
 *    (a stable order).
 *  - Landlock unions the rights of every rule that covers a path, so the order
 *    is not security-relevant and duplicates can never widen access.
 *  - A path listed twice as read-only stays read-only (identical rights union).
 *  - A path listed both read-only and read-write is applied once as
 *    read-write: RO then RW is RW, which is what the kernel would grant
 *    anyway. It is deliberately not a refusal.
 *  - A path listed both read-only and write-only is applied once as read-write
 *    (RO union WO = RW). A path listed read-write wins over every other list.
 *  - Write-only grants create/write/truncate/remove/mkdir/rename rights but
 *    never READ_FILE, READ_DIR or EXECUTE.
 *  - Every handled access not covered by any rule is denied (default deny). */
struct LandlockPolicy {
    std::vector<std::string> read_only_paths;  /* e.g. protected_oracles: tests/, goldens/ */
    std::vector<std::string> read_write_paths; /* e.g. CoW scratch workspace */
    std::vector<std::string> write_only_paths; /* e.g. pack output drop dirs */
    bool                     block_network = true;
    bool                     enforce_abi6_scope = true;
    /* When kernel lacks CONFIG_SECURITY_LANDLOCK (ENOSYS/EOPNOTSUPP), allow PR_SET_NO_NEW_PRIVS + RO chmod fallback */
    bool                     allow_ro_fallback_on_enosys = true;
};

/* Plan 08 Domain-Pack sandbox configuration.  A Domain Pack is untrusted
 * code, not configuration: the preset below is fail-closed (no degraded
 * mode), requires Landlock ABI 6 scope + network denial, seccomp allowlist
 * with no network families, and conservative rlimits. */
struct DomainPackSandboxConfig {
    std::vector<std::string> read_only_paths;  /* core tree + declared pack tables */
    std::vector<std::string> write_only_paths; /* declared output drop directories */
    std::string              scratch_path;     /* private writable scratch dir */
};

/* ==========================================================================
 * Composed jail: Landlock + seccomp-BPF + no_new_privs + rlimits + scratch.
 * Every mechanism either reports ENFORCED or a typed NODATA:<reason>.  There
 * is no silent "sandboxed" state: apply_sandbox() is fail-closed by default.
 * ========================================================================== */

enum class MechanismStatus : uint8_t {
    NotRequested = 0, /* policy did not ask for it */
    Supported    = 1, /* kernel advertises it and it is enforced */
    Unsupported  = 2  /* kernel cannot enforce it -> typed NODATA */
};

/* One mechanism's availability/enforcement report. */
struct MechanismReport {
    std::string     name;
    MechanismStatus status = MechanismStatus::NotRequested;
    bool            enforced = false;
    int             kernel_errno = 0;
    std::string     reason; /* "ENFORCED:<name>" or "NODATA:<name>:<reason>" */
};

/* What is really enforced after probing the running kernel. */
struct SandboxCapability {
    int             landlock_abi = -1;
    MechanismReport landlock_fs;
    MechanismReport landlock_net;
    MechanismReport landlock_scope;
    MechanismReport seccomp;
    MechanismReport no_new_privs;
    MechanismReport rlimits;
    bool            fully_enforced = false;
    std::string     summary; /* "ENFORCED:<list>" or "NODATA:<list>" */
};

struct SandboxRlimits {
    /* 0 means "inherit / do not change". Defaults are a conservative cap for
     * a leaf worker; callers may lower or (with 0) leave the inherited limit. */
    uint64_t address_space_bytes = 2ull * 1024 * 1024 * 1024; /* RLIMIT_AS */
    uint64_t cpu_seconds = 60;                                /* RLIMIT_CPU */
    uint64_t file_size_bytes = 512ull * 1024 * 1024;          /* RLIMIT_FSIZE */
    uint64_t open_files = 1024;                               /* RLIMIT_NOFILE */
};

enum class SeccompMode : uint8_t {
    Allowlist = 0, /* default-deny: only explicitly allowed syscalls pass */
    Denylist  = 1  /* default-allow: only explicitly denied syscalls fail */
};

/* Network confinement applied by BOTH seccomp modes (and by Landlock ABI >= 4
 * when LandlockPolicy::block_network is set):
 *  - socket()/socketpair() succeed only for AF_UNIX (local IPC). AF_INET,
 *    AF_INET6, AF_PACKET, AF_NETLINK and every other family return EPERM.
 *  - bind() and connect() are denied (EPERM) in both modes. An AF_UNIX socket
 *    can therefore be created but not bound or connected; the LSP transport is
 *    stdio (pipes) and needs neither.
 *  - Landlock network rules additionally deny TCP bind/connect.
 *  - On non-Linux hosts every entry point returns a typed
 *    `NODATA:unsupported-platform:<os>`; there is no silent pass. */

struct SandboxPolicy {
    LandlockPolicy           landlock;
    std::vector<std::string> scratch_paths; /* created and mounted read-write */
    bool                     enable_seccomp = true;
    SeccompMode              seccomp_mode = SeccompMode::Allowlist;
    bool                     allow_perf_event_open = false;
    bool                     enable_rlimits = true;
    SandboxRlimits           rlimits;
    bool                     require_landlock = true;
    bool                     require_seccomp = true;
    bool                     require_rlimits = true;
    /* Explicit opt-in to a degraded jail: unsupported mechanisms become typed
     * NODATA instead of a hard failure. Default is fail-closed. */
    bool                     allow_degraded = false;
};

/* Production-callable strict preset for Domain-Pack execution (Plan 08):
 * Landlock ABI 6 + network denial + seccomp allowlist + rlimits, no degraded
 * mode, explicit read-only/write-only/scratch lists. A pack that needs an
 * undeclared path is denied by the kernel, not granted. */
SandboxPolicy domain_pack_sandbox_preset(const DomainPackSandboxConfig& config);

/* Child environment hygiene (Plan 08 pack sandbox): strip loader/interpreter
 * injection variables and likely secret carrier variables before spawning a
 * child or pack. Pure and deterministic; never mutates the environment. */
bool child_env_var_allowed(std::string_view name) noexcept;
std::vector<std::string> sanitize_child_environment(
    const std::vector<std::string>& inherited);
/* Snapshot of the current process environment after hygiene filtering,
 * suitable as envp= for execve/posix_spawn of a child process or pack. */
std::vector<std::string> current_sanitized_child_environment();

enum class SandboxError : uint8_t {
    None = 0,
    Unsupported,
    LandlockFilesystem,
    LandlockNetwork,
    Seccomp,
    NoNewPrivs,
    Rlimit,
    ScratchDir,
    AlreadyApplied, /* apply_sandbox() called twice in one process image */
    AfterExec       /* sandbox state inherited across execve() */
};

struct SandboxExecResult {
    bool         ok = false;
    int          exit_code = -1;
    int          child_errno = 0;
    int          landlock_abi = -1;
    bool         used_ro_fallback = false;
    bool         sandbox_enforced = false;
    SandboxError sandbox_error = SandboxError::None;
    double       spawn_latency_ms = 0.0;
    std::string  error;
};

struct SandboxResult {
    bool              ok = false;
    SandboxError      error = SandboxError::None;
    int               err = 0;
    std::string       code; /* "ENFORCED" | "NODATA:<...>" | "RED:<...>" */
    std::string       message;
    SandboxCapability capability;
};

struct CowCloneResult {
    bool             ok = false;
    WorkspaceBackend used_backend = WorkspaceBackend::FICLONE_COW;
    uint64_t         files_cloned_ficlone = 0;
    uint64_t         files_copied_fallback = 0;
    /* Wall-clock time of the clone operation measured with the monotonic
     * clock. This is a MEASURED value from create_shadow_workspace; callers
     * report it or a typed NODATA when the filesystem cannot reflink. */
    double           elapsed_ms = 0.0;
    int              ficlone_errno = 0; /* first FICLONE ioctl failure errno, 0 if cloned */
    std::string      error_code; /* Empty on success; "RED:OVERLAYFS_BANNED" on overlay attempt */
    std::string      diagnostic; /* "NODATA:ficlone-unavailable:<err>" when fallback used */
};

enum class DiffCutwireStatus : uint8_t {
    PASSED = 0,
    PATCH_APPLY_FAILED,
    PATCH_TESTS_RED,
    REVERT_FAILED,
    DIFF_CUTWIRE_FAILED /* Reverted code still passed tests -> tests not coupled to diff */
};

struct DiffCutwireResult {
    DiffCutwireStatus status = DiffCutwireStatus::DIFF_CUTWIRE_FAILED;
    std::string       status_code;
    bool              patched_green = false;
    bool              reverted_red = false;
};

/* Query live Linux kernel Landlock ABI version (returns >=1 on supported kernels, <0 on ENOSYS/EOPNOTSUPP) */
int query_landlock_abi_version() noexcept;

/* Test seam: force the ABI probe result (0 = use the real kernel probe). A
 * negative errno such as -ENOSYS simulates a kernel without Landlock so the
 * typed NODATA path is exercisable on hosts that do support it. The override
 * can never turn a capability into "enforced". Process-global; callers reset
 * it to 0. */
void set_landlock_abi_probe_override_for_test(int abi) noexcept;
int  landlock_abi_probe_override_for_test() noexcept;

/* Apply Landlock ruleset + PR_SET_NO_NEW_PRIVS to the calling process (returns 0 on success, -errno on error) */
int apply_landlock_self(const LandlockPolicy& policy, std::string* err_out = nullptr) noexcept;

/* Fork a child process, enforce Landlock jail, run child_fn, and return exit code, child errno, and latency */
SandboxExecResult run_in_landlock_jail(const LandlockPolicy& policy,
                                       const std::function<int()>& child_fn);

/* Classify one mechanism. Deterministic and side-effect free so the typed
 * NODATA contract can be unit-tested without a particular kernel. */
MechanismReport classify_mechanism(std::string_view name, bool requested, bool supported,
                                   int kernel_errno, std::string_view detail);

/* Probe the running kernel for every mechanism (all requested). */
SandboxCapability sandbox_capability();

/* Probe only the mechanisms a policy actually asks for. */
SandboxCapability sandbox_capability(const SandboxPolicy& policy);

/* Fail-closed: compose and apply the jail to the calling process. Returns a
 * typed error on the first failure; callers must not exec on !ok. */
SandboxResult apply_sandbox(const SandboxPolicy& policy, std::string* err_out = nullptr) noexcept;

/* Fork, apply the composed jail, and run child_fn only if the jail applied.
 * On failure the child exits 126 and child_fn is never invoked. */
SandboxExecResult run_in_sandbox_jail(const SandboxPolicy& policy,
                                     const std::function<int()>& child_fn);

/* Runtime OverlayFS mount guard (returns "RED:OVERLAYFS_BANNED" if fstype is overlay/overlayfs, else "OK") */
std::string validate_mount_request(std::string_view fstype, std::string_view target_path);

/* Create a shadow CoW workspace using ioctl(FICLONE) with fast copy fallback (rejects OVERLAYFS fail-closed) */
CowCloneResult create_shadow_workspace(const std::string& src_dir,
                                       const std::string& dst_dir,
                                       WorkspaceBackend requested = WorkspaceBackend::FICLONE_COW);

/* Diff-Cutwire verification helper: apply patch -> test GREEN -> revert -> test flips RED */
DiffCutwireResult verify_diff_cutwire(
    const std::string& workspace_dir,
    const std::function<bool(const std::string&)>& apply_patch,
    const std::function<bool(const std::string&)>& revert_patch,
    const std::function<bool(const std::string&)>& run_tests);

} // namespace cyber::sandbox
