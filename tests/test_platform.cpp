#include "cyber/platform.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#if defined(__linux__)
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const char* message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::printf("[FAIL] %s\n", message);
    }
}

/* Simulation build: current_os() may have been forced to a non-Linux value
 * (see platform.hpp). Feature tests branch on the runtime OS so they behave
 * identically in a normal Linux build and in a simulated one. */
bool on_linux() { return cyber::platform::current_os() == cyber::platform::Os::Linux; }

std::string simulated_reason() {
    return std::string("NODATA:unsupported-platform:") +
           cyber::platform::to_string(cyber::platform::current_os());
}

std::filesystem::path scratch_dir(const char* tag) {
    std::error_code ec;
    const std::filesystem::path base =
        std::filesystem::temp_directory_path(ec) /
        ("cyber_platform_" + std::string(tag) + "_" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(base, ec);
    return base;
}

std::vector<std::string> entries(const std::filesystem::path& dir) {
    std::vector<std::string> names;
    std::error_code         ec;
    for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
        names.push_back(entry.path().filename().string());
    }
    return names;
}

#if defined(__linux__)
/* Independent oracle: the same real Landlock probe the harness uses. */
int host_landlock_abi() {
#if defined(SYS_landlock_create_ruleset)
    const long abi = ::syscall(SYS_landlock_create_ruleset, nullptr,
                               static_cast<size_t>(0), 1u << 0);
    return abi < 0 ? -errno : static_cast<int>(abi);
#else
    return -ENOSYS;
#endif
}

/* Independent oracle for one KiB field of a status snapshot. */
bool oracle_status_kib(const std::string& text, const char* key, std::uint64_t* out) {
    std::size_t       pos    = 0;
    const std::string prefix = std::string(key) + ":";
    while (pos < text.size()) {
        const std::size_t eol = text.find('\n', pos);
        const std::string line =
            text.substr(pos, eol == std::string::npos ? std::string::npos : eol - pos);
        if (line.rfind(prefix, 0) == 0) {
            unsigned long long value = 0;
            if (std::sscanf(line.c_str() + prefix.size(), " %llu", &value) != 1) return false;
            *out = static_cast<std::uint64_t>(value);
            return true;
        }
        if (eol == std::string::npos) break;
        pos = eol + 1;
    }
    return false;
}

/* Independent oracle: is this address inside any mapping in /proc/self/maps? */
bool address_is_mapped(const void* p) {
    std::ifstream in("/proc/self/maps");
    if (!in) return false;
    const auto       target = reinterpret_cast<std::uintptr_t>(p);
    std::string      line;
    std::uintptr_t   lo = 0;
    std::uintptr_t   hi = 0;
    while (std::getline(in, line)) {
        if (std::sscanf(line.c_str(), "%lx-%lx", &lo, &hi) == 2 && target >= lo &&
            target < hi) {
            return true;
        }
    }
    return false;
}
#endif

void test_os() {
    using namespace cyber::platform;
#if defined(CYBER_PLATFORM_FORCE_OS_WINDOWS)
    check(current_os() == Os::Windows, "current_os() honours the forced Windows seam");
#elif defined(CYBER_PLATFORM_FORCE_OS_MACOS)
    check(current_os() == Os::MacOS, "current_os() honours the forced macOS seam");
#elif defined(CYBER_PLATFORM_FORCE_OS_UNKNOWN)
    check(current_os() == Os::Unknown, "current_os() honours the forced Unknown seam");
#elif defined(__linux__)
    check(current_os() == Os::Linux, "current_os() is Linux on this host");
#else
    check(current_os() != Os::Linux, "a non-Linux host never claims the Linux backend");
#endif
    check(std::string(to_string(Os::Linux)) == "linux", "to_string(Linux)");
    check(std::string(to_string(Os::Windows)) == "windows", "to_string(Windows)");
    check(std::string(to_string(Os::MacOS)) == "macos", "to_string(MacOS)");
    check(std::string(to_string(Os::Unknown)) == "unknown", "to_string(Unknown)");
    check(unsupported_platform_reason(Os::MacOS) == "NODATA:unsupported-platform:macos",
          "unsupported_platform_reason is a typed NODATA");
    check(unsupported_platform_reason(Os::Unknown) == "NODATA:unsupported-platform:unknown",
          "unknown OS is named, not defaulted to success");
}

void test_paths() {
    using namespace cyber::platform;

    check(normalize_separators("C:\\a\\b") == "C:/a/b", "backslashes normalise to slashes");
    check(normalize_separators("a/b") == "a/b", "forward slashes are preserved");
    check(normalize_separators("") == "", "empty path stays empty");
    check(normalize_separators("\\\\server\\share") == "//server/share",
          "UNC separators normalise");

    check(is_absolute_path("/a/b"), "POSIX path is absolute");
    check(is_absolute_path("/"), "POSIX root is absolute");
    check(is_absolute_path("C:\\a\\b"), "Windows drive path is absolute");
    check(is_absolute_path("C:/a/b"), "Windows drive path with slash is absolute");
    check(is_absolute_path("\\\\server\\share"), "UNC path is absolute");
    check(!is_absolute_path("a/b"), "relative path is not absolute");
    check(!is_absolute_path("C:"), "bare drive letter is not absolute");
    check(!is_absolute_path(""), "empty path is not absolute");
    check(!is_absolute_path("1:\\x"), "non-alpha drive prefix is not absolute");
}

/* Portable on every OS: runs in both the normal and the simulated build. */
void test_clock() {
    using namespace cyber::platform;

    const std::uint64_t first = monotonic_ns();
    check(first != 0, "monotonic_ns is readable");

    std::uint64_t prev       = first;
    int           regressions = 0;
    std::uint64_t sink       = 0;
    for (int i = 0; i < 1000000; ++i) {
        const std::uint64_t now = monotonic_ns();
        if (now < prev) ++regressions;
        prev = now;
        /* Real work between samples, so the clock is observed under load. */
        sink += (now ^ static_cast<std::uint64_t>(i));
        if ((i & 4095) == 0) {
            const std::string chunk(32, 'x');
            sink += chunk.size();
        }
    }
    check(regressions == 0, "monotonic_ns never regressed over 1,000,000 samples");
    check(sink != 0, "the 1M-sample loop did observable work");

    int distinct = 0;
    std::uint64_t last = monotonic_ns();
    for (int i = 0; i < 1000; ++i) {
        const std::uint64_t now = monotonic_ns();
        if (now != last) ++distinct;
        last = now;
    }
    check(distinct > 0, "monotonic_ns has sub-second resolution");

    const std::uint64_t w   = wall_ns();
    const std::uint64_t sys = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
    const std::uint64_t five_s = 5000000000ull;
    check(w > sys - five_s && w < sys + five_s, "wall_ns tracks system_clock");
}

void test_local_hour() {
    using namespace cyber::platform;
    int         hour = -1;
    std::string err;

    if (!on_linux()) {
        check(!local_hour(0, &hour, &err), "local_hour is not claimed on a simulated OS");
        check(err == simulated_reason(), "local_hour has a typed NODATA reason");
        return;
    }

    check(!local_hour(wall_ns(), nullptr, &err) && err == "ERR:null-out",
          "local_hour refuses a null out");

    const char* old_tz_raw = std::getenv("TZ");
    const std::string old_tz = old_tz_raw != nullptr ? old_tz_raw : std::string();

    constexpr std::uint64_t kWinterNoonUtc = 1797422400ull * 1000000000ull; /* 2026-12-16T12:00Z */
    constexpr std::uint64_t kSummerNoonUtc = 1782907200ull * 1000000000ull; /* 2026-07-01T12:00Z */

    ::setenv("TZ", "UTC", 1);
    ::tzset();
    check(local_hour(kWinterNoonUtc, &hour, &err) && hour == 12,
          "TZ=UTC converts 12:00Z to hour 12");

    ::setenv("TZ", "America/Denver", 1);
    ::tzset();
    check(local_hour(kWinterNoonUtc, &hour, &err) && hour == 5,
          "TZ=America/Denver converts 12:00Z in December to hour 5 (MST)");
    check(local_hour(kSummerNoonUtc, &hour, &err) && hour == 6,
          "TZ=America/Denver converts 12:00Z in July to hour 6 (MDT, DST honoured)");

    if (old_tz_raw != nullptr) {
        ::setenv("TZ", old_tz.c_str(), 1);
    } else {
        ::unsetenv("TZ");
    }
    ::tzset();
}

void test_process_identity() {
    using namespace cyber::platform;
    std::string out;
    std::string err;

    check(!self_exe_path(nullptr, &err) && err == "ERR:null-out",
          "self_exe_path refuses a null out");

    if (!on_linux()) {
        check(!self_exe_path(&out, &err), "self_exe_path is not claimed on a simulated OS");
        check(err == simulated_reason(), "self_exe_path has a typed NODATA reason");
        check(out.empty(), "self_exe_path does not write out on failure");
        return;
    }

    check(self_exe_path(&out, &err), "self_exe_path succeeds on Linux");
    check(!out.empty() && out.front() == '/', "self_exe_path is absolute");
    std::error_code ec;
    check(std::filesystem::exists(out, ec) && !ec, "self_exe_path names a real file");
#if defined(__linux__)
    const std::filesystem::path oracle = std::filesystem::read_symlink("/proc/self/exe", ec);
    check(!ec && oracle.string() == out, "self_exe_path matches readlink(/proc/self/exe)");
#endif
}

void test_proc_readers() {
    using namespace cyber::platform;
    std::string text;
    std::string err;

    check(!proc_text("", &text, &err) && err == "ERR:empty-path",
          "proc_text refuses an empty path");
    check(!proc_text("/proc/self/cyber-does-not-exist", &text, &err),
          "proc_text fails on an absent /proc file");
    check(err.rfind("NODATA:proc-unreadable:", 0) == 0,
          "absent /proc file is a typed NODATA, not an empty success");

    /* An existing but empty pseudo-file is typed NODATA, never an empty success. */
    const std::filesystem::path empty_base  = scratch_dir("proc_empty");
    const std::filesystem::path empty_file  = empty_base / "empty.txt";
    { std::ofstream create_empty(empty_file); }
    std::string empty_out = "sentinel";
    check(!proc_text(empty_file.string(), &empty_out, &err),
          "proc_text refuses an empty pseudo-file");
    check(err == "NODATA:proc-empty:" + empty_file.string(),
          "an empty pseudo-file is typed NODATA");
    check(empty_out == "sentinel", "a failed proc_text never writes an empty success");
    std::error_code empty_ec;
    std::filesystem::remove_all(empty_base, empty_ec);

    check(!self_status_text(nullptr, &err) && err == "ERR:null-out",
          "self_status_text refuses a null out");

    const std::uint64_t sentinel = 424242;
    std::uint64_t       kib      = sentinel;
    check(!proc_status_kib("/proc/self/cyber-does-not-exist", "VmRSS", &kib, &err),
          "proc_status_kib fails on an absent /proc file");
    check(err.rfind("NODATA:proc-unreadable:", 0) == 0,
          "absent status file is a typed NODATA");
    check(kib == sentinel, "a failed /proc read never writes a zero");

    if (!on_linux()) {
        check(!self_status_text(&text, &err), "self_status_text is not claimed on a simulated OS");
        check(err == simulated_reason(), "self_status_text has a typed NODATA reason");
        check(!self_status_kib("VmRSS", &kib, &err),
              "self_status_kib is not claimed on a simulated OS");
        check(err == simulated_reason(), "self_status_kib has a typed NODATA reason");
        return;
    }

    check(!self_status_kib("", &kib, &err) && err == "ERR:empty-key",
          "self_status_kib refuses an empty key on Linux");

    check(self_status_text(&text, &err), "self_status_text reads /proc/self/status");
    check(text.find("Name:") != std::string::npos, "status snapshot carries the process name");

    check(self_status_kib("VmRSS", &kib, &err), "self_status_kib reads VmRSS");
    check(kib > 0, "VmRSS is a positive KiB count");
#if defined(__linux__)
    /* Freeze one snapshot so the parser and the independent oracle see the
     * exact same bytes (live RSS moves between two reads). */
    std::string snapshot;
    {
        std::ifstream in("/proc/self/status");
        snapshot.assign(std::istreambuf_iterator<char>(in),
                        std::istreambuf_iterator<char>());
    }
    const std::filesystem::path proc_base = scratch_dir("proc");
    const std::filesystem::path frozen    = proc_base / "status.txt";
    {
        std::ofstream out(frozen);
        out << snapshot;
    }
    std::uint64_t parsed = 0;
    std::uint64_t oracle = 0;
    check(proc_status_kib(frozen.string(), "VmRSS", &parsed, &err),
          "proc_status_kib parses a frozen snapshot");
    check(oracle_status_kib(snapshot, "VmRSS", &oracle), "oracle could parse VmRSS");
    check(parsed == oracle,
          "proc_status_kib matches the independent oracle on identical bytes");
    std::error_code proc_ec;
    std::filesystem::remove_all(proc_base, proc_ec);

    /* Other modules now consume these exact pseudo-files through the seam
     * (tost_pmu reads /proc/loadavg, load_profile reads /proc/meminfo), so a
     * successful read here pins the path they depend on. */
    {
        std::string loadavg;
        check(proc_text("/proc/loadavg", &loadavg, &err),
              "proc_text reads /proc/loadavg (the tost_pmu seam)");
        std::string meminfo;
        check(proc_text("/proc/meminfo", &meminfo, &err),
              "proc_text reads /proc/meminfo (the load_profile seam)");
        check(meminfo.find("MemTotal:") != std::string::npos,
              "the meminfo snapshot carries MemTotal");
    }
#endif

    kib = sentinel;
    check(!self_status_kib("NoSuchField_cyber", &kib, &err),
          "an absent status field fails");
    check(err == "NODATA:proc-field-absent:NoSuchField_cyber",
          "absent field is typed NODATA, never a zero");
    check(kib == sentinel, "an absent field never writes a zero");
}

/* The sysfs seam: exact-path reads on Linux, typed NODATA everywhere else,
 * and CYBER_SYSFS_ROOT as the one root authority for fixture trees. */
void test_sysfs_readers() {
    using namespace cyber::platform;
    std::string text;
    std::string err;

    const char* env_root = std::getenv("CYBER_SYSFS_ROOT");
    check(sysfs_root() == "/sys" || (env_root != nullptr && *env_root != '\0'),
          "sysfs_root defaults to /sys or honours the override");

    check(!sysfs_text("", &text, &err) && err == "ERR:empty-path",
          "sysfs_text refuses an empty path");
    check(!sysfs_text("/nonexistent/cyber-harness/sysfs", &text, &err),
          "sysfs_text fails on an absent file");
    check(err.rfind("NODATA:sysfs-unreadable:", 0) == 0,
          "absent sysfs file is a typed NODATA, not an empty success");

    if (!on_linux()) {
        check(!sysfs_text("/sys/class/thermal", &text, &err),
              "sysfs_text is not claimed on a simulated OS");
        check(err == simulated_reason(), "sysfs_text has a typed NODATA reason");
        std::uint64_t kib = 0;
        check(!sysfs_kib("/sys/class/thermal", &kib, &err),
              "sysfs_kib is not claimed on a simulated OS");
        check(err == simulated_reason(), "sysfs_kib has a typed NODATA reason");
        return;
    }

    /* Fixture tree reached through the one root authority. */
    const std::filesystem::path base = scratch_dir("sysfs");
    std::filesystem::create_directories(base / "class" / "thermal" / "thermal_zone0");
    {
        std::ofstream out(base / "class" / "thermal" / "thermal_zone0" / "temp");
        out << "42500\n";
    }
    const std::string saved_root = env_root != nullptr ? env_root : std::string();
    ::setenv("CYBER_SYSFS_ROOT", base.string().c_str(), 1);
    check(sysfs_root() == base.string(), "sysfs_root honours CYBER_SYSFS_ROOT");
    const std::string temp_path = sysfs_root() + "/class/thermal/thermal_zone0/temp";
    check(sysfs_text(temp_path, &text, &err), "sysfs_text reads a fixture attribute");
    check(text == "42500\n", "sysfs_text returns the exact fixture bytes");
    std::uint64_t milli = 0;
    check(sysfs_kib(temp_path, &milli, &err) && milli == 42500,
          "sysfs_kib parses the fixture value");
    if (env_root != nullptr) {
        ::setenv("CYBER_SYSFS_ROOT", saved_root.c_str(), 1);
    } else {
        ::unsetenv("CYBER_SYSFS_ROOT");
    }

    /* An existing but empty attribute is typed NODATA, never an empty success. */
    const std::filesystem::path empty_file = base / "empty";
    { std::ofstream create_empty(empty_file); }
    std::string sentinel = "sentinel";
    check(!sysfs_text(empty_file.string(), &sentinel, &err),
          "sysfs_text refuses an empty attribute");
    check(err == "NODATA:sysfs-empty:" + empty_file.string(),
          "an empty sysfs attribute is typed NODATA");
    check(sentinel == "sentinel", "a failed sysfs_text never writes an empty success");

    std::uint64_t nonnumeric = 424242;
    const std::filesystem::path junk = base / "junk";
    {
        std::ofstream out(junk);
        out << "not-a-number\n";
    }
    check(!sysfs_kib(junk.string(), &nonnumeric, &err),
          "sysfs_kib refuses a non-numeric attribute");
    check(err == "NODATA:sysfs-nonnumeric:" + junk.string(),
          "a non-numeric attribute is typed NODATA");
    check(nonnumeric == 424242, "a failed sysfs_kib never writes a zero");

    std::error_code ec;
    std::filesystem::remove_all(base, ec);
}

void test_shared_memory() {
    using namespace cyber::platform;
    std::string err;

    const std::string name =
        "/cyber_platform_test_" +
        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());

    MappedRegion probe;
    check(!map_shared(name, 4096, nullptr, &err) && err == "ERR:null-out",
          "map_shared refuses a null out");
    check(!map_shared("", 4096, &probe, &err) && err == "ERR:empty-name",
          "map_shared refuses an empty name");
    check(!map_shared(name, 0, &probe, &err) && err == "NODATA:zero-bytes",
          "map_shared refuses zero bytes with typed NODATA");
    check(probe.addr == nullptr && probe.bytes == 0,
          "a refused mapping leaves the region empty");

    if (!on_linux()) {
        check(!map_shared(name, 4096, &probe, &err),
              "map_shared is not claimed on a simulated OS");
        check(err == simulated_reason(), "map_shared has a typed NODATA reason");
        check(probe.addr == nullptr && probe.bytes == 0, "no region is reported on failure");
        return;
    }

    MappedRegion first;
    check(map_shared(name, 4096, &first, &err), "map_shared first mapping");
    check(first.addr != nullptr && first.bytes == 4096, "first region is populated");

    if (first.addr != nullptr) {
        auto* bytes = static_cast<unsigned char*>(first.addr);
        bytes[0]    = 0x5A;
        check(bytes[0] == 0x5A, "byte visible through the same region");
        bytes[4095] = 0x7E;
        check(bytes[4095] == 0x7E, "the full requested length is mapped");
#if defined(__linux__)
        check(address_is_mapped(first.addr), "the region is present in /proc/self/maps");
#endif
    }

    MappedRegion second;
    check(map_shared(name, 4096, &second, &err), "map_shared second mapping");
    if (second.addr != nullptr) {
        check(static_cast<unsigned char*>(second.addr)[0] == 0x5A,
              "second mapping sees the byte (shm persists until shm_unlink)");
    }

    unmap_shared(&second);
    check(second.addr == nullptr && second.bytes == 0, "unmap clears the second region");
    void* first_addr = first.addr;
    unmap_shared(&first);
    check(first.addr == nullptr && first.bytes == 0, "unmap clears the first region");
#if defined(__linux__)
    if (first_addr != nullptr) {
        check(!address_is_mapped(first_addr), "unmap removed the region from /proc/self/maps");
    }
#endif
    unmap_shared(nullptr); /* documented no-op */
    MappedRegion empty;
    unmap_shared(&empty);
    check(empty.addr == nullptr && empty.bytes == 0, "unmap is safe on an empty region");

#if defined(__linux__)
    ::shm_unlink(name.c_str());
#endif
}

void test_sync_fd() {
    using namespace cyber::platform;
    std::string err;

    if (!on_linux()) {
        check(!sync_fd(1, &err), "sync_fd is not claimed on a simulated OS");
        check(err == simulated_reason(), "sync_fd has a typed NODATA reason");
        return;
    }

    check(!sync_fd(-1, &err) && err == "ERR:bad-fd", "sync_fd rejects a negative fd");

    const std::filesystem::path base = scratch_dir("sync");
    const std::string           file = (base / "fd.txt").string();
#if defined(__linux__)
    const int fd = ::open(file.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    check(fd >= 0, "temporary fd opened for fsync");
    if (fd >= 0) {
        check(sync_fd(fd, &err), "sync_fd fsyncs a real descriptor");
        ::close(fd);
        check(!sync_fd(fd, &err) && err.rfind("ERR:fsync:", 0) == 0,
              "sync_fd reports a typed error for a closed descriptor");
    }
#endif
    std::error_code ec;
    std::filesystem::remove_all(base, ec);
}

void test_durable_directory() {
    using namespace cyber::platform;
    std::string err;

    const std::filesystem::path base = scratch_dir("dirs");
    const std::filesystem::path deep = base / "a" / "b" / "c";

    check(!ensure_directory("", &err) && err == "ERR:empty-path",
          "ensure_directory refuses an empty path");
    check(ensure_directory(deep.string(), &err), "ensure_directory creates missing parents");
    check(std::filesystem::is_directory(deep), "the deep directory exists");
    check(ensure_directory(deep.string(), &err), "ensure_directory is idempotent (2nd call)");
    check(ensure_directory(deep.string(), &err), "ensure_directory is idempotent (3rd call)");

    const std::string file = (base / "plain.txt").string();
    {
        std::ofstream out(file);
        out << "x";
    }
    check(!ensure_directory(file, &err), "ensure_directory refuses a regular file");
    check(err.rfind("ERR:mkdir:", 0) == 0 || err.rfind("ERR:not-a-directory:", 0) == 0,
          "the file conflict is a typed error");

    std::error_code ec;
    std::filesystem::remove_all(base, ec);
}

void test_durable_atomic() {
    using namespace cyber::platform;
    std::string err;

    const std::filesystem::path base = scratch_dir("atomic");
    const std::filesystem::path target = base / "target.txt";

    check(!atomic_write_file("", "x", &err) && err == "ERR:empty-path",
          "atomic_write_file refuses an empty path");

    if (!on_linux()) {
        check(!atomic_write_file(target.string(), "x", &err),
              "atomic_write_file is not claimed on a simulated OS");
        check(err == simulated_reason(), "atomic_write_file has a typed NODATA reason");
        check(!std::filesystem::exists(target), "no target is created on a simulated OS");
        std::error_code ec;
        std::filesystem::remove_all(base, ec);
        return;
    }

    check(atomic_write_file(target.string(), "hello", &err), "atomic_write_file creates a file");
    {
        std::ifstream in(target);
        std::string   got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        check(got == "hello", "the target holds exactly the written bytes");
    }
    check(entries(base).size() == 1, "no temp file survives a successful write");

    check(atomic_write_file(target.string(), "world", &err), "atomic_write_file replaces a file");
    {
        std::ifstream in(target);
        std::string   got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        check(got == "world", "the replacement is complete, never partial");
    }
    check(entries(base).size() == 1, "no temp file survives a replacement");

    check(atomic_write_file((base / "empty.txt").string(), "", &err),
          "atomic_write_file accepts empty content");
    check(std::filesystem::exists(base / "empty.txt"), "empty content still creates the target");

    /* Injected failure before the rename: the temp file is written and fsynced,
     * then rename() fails because the target is a directory. */
    const std::filesystem::path blocked = base / "blocked";
    std::filesystem::create_directories(blocked);
    check(!atomic_write_file(blocked.string(), "partial", &err),
          "atomic_write_file fails when the target is a directory");
    check(err.rfind("ERR:rename:", 0) == 0, "the rename failure is typed");
    check(std::filesystem::is_directory(blocked), "the failed target is untouched");
    check(!std::filesystem::exists(blocked / "partial"), "no partial target exists");
    check(entries(blocked).empty(), "the failed target directory stays empty");
    check(entries(base).size() == 3, "no temp file survives a failed rename");

    /* Injected failure at temp creation: the parent directory is absent. */
    const std::filesystem::path missing = base / "no-such-dir" / "f.txt";
    check(!atomic_write_file(missing.string(), "x", &err),
          "atomic_write_file fails when the parent is missing");
    check(err.rfind("ERR:open-temp:", 0) == 0, "the temp-open failure is typed");
    check(!std::filesystem::exists(missing), "no target is left behind");

    std::error_code ec;
    std::filesystem::remove_all(base, ec);
}

void test_sandbox_capability() {
    using namespace cyber::platform;

    const SandboxCapability windows = sandbox_capability(Os::Windows);
    check(!windows.enforced, "Windows sandbox is not claimed enforced");
    check(windows.mechanism == "none", "Windows sandbox mechanism is none");
    check(windows.nodata_reason == "NODATA:unsupported-platform:windows",
          "Windows sandbox has a typed NODATA reason");

    const SandboxCapability macos = sandbox_capability(Os::MacOS);
    check(!macos.enforced, "macOS sandbox is not claimed enforced");
    check(macos.mechanism == "none", "macOS sandbox mechanism is none");
    check(macos.nodata_reason == "NODATA:unsupported-platform:macos",
          "macOS sandbox has a typed NODATA reason");

    const SandboxCapability unknown = sandbox_capability(Os::Unknown);
    check(!unknown.enforced, "Unknown OS sandbox is not claimed enforced");
    check(unknown.nodata_reason == "NODATA:unsupported-platform:unknown",
          "Unknown OS sandbox has a typed NODATA reason");

    if (!on_linux()) {
        const SandboxCapability sim = sandbox_capability();
        check(!sim.enforced && sim.mechanism == "none",
              "the default sandbox probe is not claimed on a simulated OS");
        check(sim.nodata_reason == simulated_reason(),
              "the default sandbox probe has a typed NODATA reason");
        return;
    }

    const SandboxCapability linux_cap = sandbox_capability(Os::Linux);
#if defined(__linux__)
    const int abi = host_landlock_abi();
    check(linux_cap.enforced == (abi >= 1),
          "Linux sandbox capability matches the real kernel probe");
    if (abi >= 1) {
        check(linux_cap.mechanism == "landlock:abi" + std::to_string(abi),
              "Landlock receipt names the exact ABI the kernel probe returned");
        check(linux_cap.nodata_reason.empty(), "no NODATA when the probe succeeds");
    } else {
        check(linux_cap.mechanism == "none", "no mechanism when the probe fails");
        check(linux_cap.nodata_reason.rfind("NODATA:landlock", 0) == 0,
              "failed probe is a typed Landlock NODATA reason");
    }
#else
    check(!linux_cap.enforced && linux_cap.mechanism == "none" &&
              linux_cap.nodata_reason == "NODATA:unsupported-platform:linux",
          "Linux sandbox on a non-Linux build is typed NODATA");
#endif
}

void test_file_watcher() {
    using namespace cyber::platform;

    const std::filesystem::path base = scratch_dir("watch");

    std::string err;
    FileWatcher watcher;
    check(!watcher.start("", [](const std::string&) {}, &err) && err == "ERR:empty-root",
          "FileWatcher refuses an empty root");
    check(!watcher.start(base.string(), WatchCallback{}, &err) && err == "ERR:empty-callback",
          "FileWatcher refuses an empty callback");

    if (!on_linux()) {
        check(!watcher.start(base.string(), [](const std::string&) {}, &err),
              "FileWatcher is not claimed on a simulated OS");
        check(err == simulated_reason(), "FileWatcher has a typed NODATA reason");
        check(!watcher.running(), "the simulated watcher is not running");
        std::error_code ec;
        std::filesystem::remove_all(base, ec);
        return;
    }

    std::mutex        mu;
    std::string       seen_path;
    std::atomic<bool> seen{false};

    const bool started = watcher.start(
        base.string(),
        [&](const std::string& path) {
            std::lock_guard<std::mutex> lock(mu);
            seen_path = path;
            seen.store(true, std::memory_order_release);
        },
        &err);

    if (started) {
        check(!watcher.start(base.string(), [](const std::string&) {}, &err) &&
                  err == "ERR:already-started",
              "a second start is refused");
        {
            std::ofstream out(base / "probe.txt");
            out << "x";
        }
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!seen.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        check(seen.load(std::memory_order_acquire), "inotify delivered an event within 5 s");

        bool named_probe = false;
        {
            std::lock_guard<std::mutex> lock(mu);
            named_probe = seen_path.find("probe.txt") != std::string::npos;
        }
        check(named_probe, "callback path names the created file");

        watcher.stop();
        check(!watcher.running(), "stop() joins the worker and clears the watcher");
    } else {
        check(err.rfind("NODATA:", 0) == 0,
              "watch failure is a typed NODATA reason, not a hang");
    }

    /* Explicit non-Linux OS: the unsupported branch must be taken even on Linux. */
    FileWatcher windows_watcher(Os::Windows);
    std::string windows_err;
    const bool  windows_started =
        windows_watcher.start(base.string(), [](const std::string&) {}, &windows_err);
    check(!windows_started, "FileWatcher(Windows) refuses to start");
    check(windows_err == "NODATA:unsupported-platform:windows",
          "Windows watcher has a typed NODATA reason");
    windows_watcher.stop();

    FileWatcher macos_watcher(Os::MacOS);
    std::string macos_err;
    check(!macos_watcher.start(base.string(), [](const std::string&) {}, &macos_err),
          "FileWatcher(macOS) refuses to start");
    check(macos_err == "NODATA:unsupported-platform:macos",
          "macOS watcher has a typed NODATA reason, not an empty success");
    macos_watcher.stop();

    std::error_code ec;
    std::filesystem::remove_all(base, ec);
}

} // namespace

int main() {
    test_os();
    test_paths();
    test_clock();
    test_local_hour();
    test_process_identity();
    test_proc_readers();
    test_sysfs_readers();
    test_shared_memory();
    test_sync_fd();
    test_durable_directory();
    test_durable_atomic();
    test_sandbox_capability();
    test_file_watcher();

    std::printf("\n=== test_platform summary: %d passed, %d failed ===\n", g_passed,
                g_failed);
    return g_failed == 0 ? 0 : 1;
}
