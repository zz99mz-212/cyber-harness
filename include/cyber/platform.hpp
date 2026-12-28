#pragma once

/* ============================================================================
 * Cross-platform portability seam (TARGET: Linux, Windows, macOS).
 *
 * Linux is the only measured platform today. Every OS-specific surface lives
 * behind this header and `src/core/platform.cpp`; unsupported platforms return
 * a typed `NODATA:unsupported-platform:<os>` reason instead of a fake success.
 *
 * Shared-memory semantics (POSIX branch): the object is created with
 * `shm_open(O_CREAT | O_RDWR)` and is NOT unlinked by `unmap_shared`, so it
 * persists in the kernel namespace until the owner calls `shm_unlink(name)`.
 * A second `map_shared` of the same name therefore observes the first
 * mapping's bytes.
 * ========================================================================== */

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

namespace cyber::platform {

/* ---------------------------------------------------------------- OS ---- */

enum class Os { Linux, Windows, MacOS, Unknown };

const char* to_string(Os os) noexcept;

/* Compile-time detection of the host we were built for.
 *
 * Test-only simulation: a build may define exactly one of
 * CYBER_PLATFORM_FORCE_OS_WINDOWS / CYBER_PLATFORM_FORCE_OS_MACOS /
 * CYBER_PLATFORM_FORCE_OS_UNKNOWN to make this report that OS even on a Linux
 * host, so the unsupported-platform branches can be exercised. Production
 * builds define none. The simulation changes only the route the seam takes,
 * never which backend was compiled. */
Os current_os() noexcept;

/* Typed reason for an OS route that has no backend yet:
 * "NODATA:unsupported-platform:<os>" (e.g. "NODATA:unsupported-platform:macos").
 * Never a fake success and never a silent default. */
std::string unsupported_platform_reason(Os os = current_os());

/* ------------------------------------------------- process identity ---- */

/* Absolute path of the running executable.
 * Linux: readlink("/proc/self/exe").  Every other OS returns false with a
 * typed `NODATA:unsupported-platform:<os>` in `err` until its backend lands.
 * `out` is only written on success. */
bool self_exe_path(std::string* out, std::string* err);

/* Snapshot of the kernel status pseudo-file as text.
 * Linux: "/proc/self/status".  Other OSes: typed NODATA (no pseudo-file). */
bool self_status_text(std::string* out, std::string* err);

/* One numeric field of the status snapshot, in KiB (e.g. "VmRSS", "VmSize").
 * A field that is absent is `NODATA:proc-field-absent:<key>`, never a zero. */
bool self_status_kib(const std::string& key, std::uint64_t* out_kib, std::string* err);

/* Read a /proc-style pseudo-file by explicit path. An absent, unreadable or
 * empty file is a typed NODATA (`NODATA:proc-unreadable:<path>` /
 * `NODATA:proc-empty:<path>`), never a silent success. `out` is only written
 * on success. */
bool proc_text(const std::string& path, std::string* out, std::string* err);

/* One numeric field (KiB) of a /proc-style status file at `path`. A field that
 * is absent is `NODATA:proc-field-absent:<key>`, never a zero; `out_kib` is
 * only written on success. */
bool proc_status_kib(const std::string& path, const std::string& key,
                     std::uint64_t* out_kib, std::string* err);

/* ------------------------------------------------------------ sysfs ---- */

/* The one sysfs root authority. Returns `CYBER_SYSFS_ROOT` when it is set and
 * non-empty (tests point it at a fixture tree), otherwise "/sys". Callers build
 * a sysfs path as sysfs_root() + "/class/...", never a literal "/sys/...". */
std::string sysfs_root();

/* Read a sysfs attribute by explicit path.
 * Linux: opens exactly `path` (after the caller applied sysfs_root()).
 * Other OSes: typed `NODATA:unsupported-platform:<os>`.
 * An absent, unreadable or empty file is a typed NODATA
 * (`NODATA:sysfs-unreadable:<path>` / `NODATA:sysfs-empty:<path>`), never a
 * silent success. `out` is only written on success. */
bool sysfs_text(const std::string& path, std::string* out, std::string* err);

/* One unsigned decimal attribute of a sysfs file (leading whitespace ignored,
 * trailing unit text/newline ignored). The unit is the file's own: KiB for
 * memory nodes, uJ for energy_uj, kHz for cpufreq, and so on - no scaling is
 * applied, the caller interprets it. Named for symmetry with proc_status_kib.
 * An absent file or a non-numeric value is typed NODATA, never a zero;
 * `out_kib` is only written on success. */
bool sysfs_kib(const std::string& path, std::uint64_t* out_kib, std::string* err);

/* Durability barrier for one descriptor (fsync).
 * Linux today; other OSes return a typed NODATA until their backend lands. */
bool sync_fd(int fd, std::string* err);

/* ---------------------------------------------------------------- clock --- */

/* Monotonic nanoseconds (steady clock): non-decreasing, for durations only.
 * Portable on every OS. */
std::uint64_t monotonic_ns() noexcept;

/* Wall-clock nanoseconds since the Unix epoch (system clock). Portable, but
 * may jump when the system clock is adjusted; use monotonic_ns for intervals. */
std::uint64_t wall_ns() noexcept;

/* Local hour [0,23] of a wall-clock instant (ns since the epoch), honouring the
 * process timezone. Linux: localtime_r(); callers that change TZ must call
 * tzset() first. Other OSes: typed NODATA until their backend lands.
 * `out_hour` is only written on success. */
bool local_hour(std::uint64_t wall_ns, int* out_hour, std::string* err);

/* -------------------------------------------------------- durable files -- */

/* Create `path` and missing parents. Idempotent: succeeds when the directory
 * already exists. Portable (std::filesystem). */
bool ensure_directory(const std::string& path, std::string* err);

/* Crash-safe replace of `path` with `content`: write a sibling temp file,
 * fsync it, rename it over the target, then fsync the parent directory.
 * On any failure before the rename the target is untouched (old bytes or
 * absent) and the temp file is removed. Linux today; other OSes return a
 * typed NODATA until their backend lands. */
bool atomic_write_file(const std::string& path, std::string_view content,
                       std::string* err);

/* ------------------------------------------------- shared memory -------- */

struct MappedRegion {
    void*         addr  = nullptr;
    std::uint64_t bytes = 0;
};

/* Map `bytes` of shared memory under `name` (a POSIX shm name; a leading '/'
 * is added when absent). `bytes == 0` is refused with `NODATA:zero-bytes`.
 * On unsupported platforms returns false with
 * `NODATA:unsupported-platform:<os>`. `out` is only populated on success. */
bool map_shared(const std::string& name, std::uint64_t bytes, MappedRegion* out,
                std::string* err);

/* Unmap a region (does not destroy the underlying shm object). Safe on an
 * empty/already-unmapped region. */
void unmap_shared(MappedRegion* region);

/* ------------------------------------------------- file watching -------- */

using WatchCallback = std::function<void(const std::string& path)>;

/* Recursive directory watcher. Linux uses inotify on a non-blocking fd plus a
 * worker thread; `stop()` signals the thread and joins it. Other platforms
 * fail `start` with `NODATA:unsupported-platform:<os>`. */
class FileWatcher {
public:
    /* Opaque implementation type (defined in platform.cpp). Public only so the
     * file-local worker helpers can name it; the pointer stays private. */
    struct Impl;

    explicit FileWatcher(Os os = current_os());
    ~FileWatcher();

    FileWatcher(const FileWatcher&)            = delete;
    FileWatcher& operator=(const FileWatcher&) = delete;

    bool start(const std::string& root, WatchCallback cb, std::string* err);
    void stop();

    Os os() const noexcept { return os_; }
    bool running() const noexcept { return impl_ != nullptr; }

private:
    Impl* impl_ = nullptr;
    Os    os_;
};

/* ------------------------------------------------------ sandbox --------- */

/* `enforced` means the mechanism is available and can be enforced on this
 * host (the real kernel probe succeeded) - never "unsandboxed is ok".
 * On Linux `mechanism` is `landlock:abi<N>`; elsewhere it is `none` and
 * `nodata_reason` is `NODATA:unsupported-platform:<os>`. */
struct SandboxCapability {
    bool        enforced = false;
    std::string mechanism;
    std::string nodata_reason;
};

SandboxCapability sandbox_capability(Os os = current_os());

/* ------------------------------------------------- path helpers --------- */

/* Backslash -> forward slash. */
std::string normalize_separators(std::string path);

/* True for `/x`, `C:\x`, `C:/x` and UNC `\\server\share`. */
bool is_absolute_path(const std::string& path);

} // namespace cyber::platform
