#include "cyber/platform.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cctype>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>

#if defined(__linux__)
#include <fcntl.h>
#include <poll.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace cyber::platform {

namespace {

std::string unsupported(Os os) {
    return std::string("NODATA:unsupported-platform:") + to_string(os);
}

#if (defined(CYBER_PLATFORM_FORCE_OS_WINDOWS) + defined(CYBER_PLATFORM_FORCE_OS_MACOS) + \
     defined(CYBER_PLATFORM_FORCE_OS_UNKNOWN)) > 1
#error "define at most one CYBER_PLATFORM_FORCE_OS_* macro"
#endif

/* The OS this translation unit was configured for. A test build may force a
 * non-Linux value (see platform.hpp) to exercise the unsupported branches. */
constexpr Os compiled_os() noexcept {
#if defined(CYBER_PLATFORM_FORCE_OS_WINDOWS)
    return Os::Windows;
#elif defined(CYBER_PLATFORM_FORCE_OS_MACOS)
    return Os::MacOS;
#elif defined(CYBER_PLATFORM_FORCE_OS_UNKNOWN)
    return Os::Unknown;
#elif defined(_WIN32)
    return Os::Windows;
#elif defined(__APPLE__)
    return Os::MacOS;
#elif defined(__linux__)
    return Os::Linux;
#else
    return Os::Unknown;
#endif
}

#if defined(__linux__)

/* Mirrors cyber::sandbox::query_landlock_abi_version() (the real probe in
 * src/sandbox/landlock_sandbox.cpp) so this seam stays link-independent while
 * reporting the same kernel ABI. Returns -errno when unsupported. */
int landlock_abi_probe() noexcept {
#if defined(SYS_landlock_create_ruleset)
    constexpr unsigned kCreateRulesetVersion = 1u << 0;
    const long abi = ::syscall(SYS_landlock_create_ruleset, nullptr,
                               static_cast<size_t>(0), kCreateRulesetVersion);
    if (abi < 0) return -errno;
    return static_cast<int>(abi);
#else
    return -ENOSYS;
#endif
}

#endif // __linux__

} // namespace

/* ---------------------------------------------------------------- OS ---- */

const char* to_string(Os os) noexcept {
    switch (os) {
        case Os::Linux: return "linux";
        case Os::Windows: return "windows";
        case Os::MacOS: return "macos";
        case Os::Unknown: break;
    }
    return "unknown";
}

Os current_os() noexcept { return compiled_os(); }

std::string unsupported_platform_reason(Os os) { return unsupported(os); }

/* ------------------------------------------------- process identity ---- */

bool self_exe_path(std::string* out, std::string* err) {
    if (err) err->clear();
    if (out == nullptr) {
        if (err) *err = "ERR:null-out";
        return false;
    }
#if defined(__linux__)
    if (current_os() == Os::Linux) {
        std::error_code ec;
        const std::filesystem::path self =
            std::filesystem::read_symlink("/proc/self/exe", ec);
        if (ec || self.empty()) {
            if (err)
                *err = "NODATA:proc-self-exe:" + (ec ? ec.message() : std::string("empty"));
            return false;
        }
        *out = self.string();
        return true;
    }
#endif
    if (err) *err = unsupported(current_os());
    return false;
}

bool proc_text(const std::string& path, std::string* out, std::string* err) {
    if (err) err->clear();
    if (out == nullptr) {
        if (err) *err = "ERR:null-out";
        return false;
    }
    if (path.empty()) {
        if (err) *err = "ERR:empty-path";
        return false;
    }
    std::ifstream in(path);
    if (!in) {
        if (err) *err = "NODATA:proc-unreadable:" + path;
        return false;
    }
    std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (text.empty()) {
        if (err) *err = "NODATA:proc-empty:" + path;
        return false;
    }
    *out = std::move(text);
    return true;
}

bool proc_status_kib(const std::string& path, const std::string& key,
                     std::uint64_t* out_kib, std::string* err) {
    if (err) err->clear();
    if (out_kib == nullptr) {
        if (err) *err = "ERR:null-out";
        return false;
    }
    if (key.empty()) {
        if (err) *err = "ERR:empty-key";
        return false;
    }
    std::string text;
    if (!proc_text(path, &text, err)) return false;
    const std::string prefix = key + ":";
    std::size_t pos = 0;
    while (pos < text.size()) {
        const std::size_t eol = text.find('\n', pos);
        const std::string_view line(text.data() + pos,
                                    (eol == std::string::npos ? text.size() : eol) - pos);
        if (line.rfind(prefix, 0) == 0) {
            const std::size_t digits = line.find_first_of("0123456789");
            if (digits == std::string_view::npos) {
                if (err) *err = "NODATA:proc-field-nonnumeric:" + key;
                return false;
            }
            std::uint64_t value = 0;
            for (std::size_t i = digits; i < line.size(); ++i) {
                const char c = line[i];
                if (c < '0' || c > '9') break;
                value = value * 10 + static_cast<std::uint64_t>(c - '0');
            }
            *out_kib = value;
            return true;
        }
        if (eol == std::string::npos) break;
        pos = eol + 1;
    }
    if (err) *err = "NODATA:proc-field-absent:" + key;
    return false;
}

bool self_status_text(std::string* out, std::string* err) {
    if (err) err->clear();
    if (out == nullptr) {
        if (err) *err = "ERR:null-out";
        return false;
    }
#if defined(__linux__)
    if (current_os() == Os::Linux) return proc_text("/proc/self/status", out, err);
#endif
    if (err) *err = unsupported(current_os());
    return false;
}

bool self_status_kib(const std::string& key, std::uint64_t* out_kib, std::string* err) {
    if (err) err->clear();
    if (out_kib == nullptr) {
        if (err) *err = "ERR:null-out";
        return false;
    }
#if defined(__linux__)
    if (current_os() == Os::Linux) {
        return proc_status_kib("/proc/self/status", key, out_kib, err);
    }
#endif
    if (err) *err = unsupported(current_os());
    return false;
}

/* ---------------------------------------------------------------- sysfs --- */

std::string sysfs_root() {
    const char* env = std::getenv("CYBER_SYSFS_ROOT");
    if (env != nullptr && *env != '\0') return env;
    return "/sys";
}

bool sysfs_text(const std::string& path, std::string* out, std::string* err) {
    if (err) err->clear();
    if (out == nullptr) {
        if (err) *err = "ERR:null-out";
        return false;
    }
    if (path.empty()) {
        if (err) *err = "ERR:empty-path";
        return false;
    }
#if defined(__linux__)
    if (current_os() == Os::Linux) {
        std::ifstream in(path);
        if (!in) {
            if (err) *err = "NODATA:sysfs-unreadable:" + path;
            return false;
        }
        std::string text((std::istreambuf_iterator<char>(in)),
                         std::istreambuf_iterator<char>());
        if (text.empty()) {
            if (err) *err = "NODATA:sysfs-empty:" + path;
            return false;
        }
        *out = std::move(text);
        return true;
    }
#endif
    if (err) *err = unsupported(current_os());
    return false;
}

bool sysfs_kib(const std::string& path, std::uint64_t* out_kib, std::string* err) {
    if (err) err->clear();
    if (out_kib == nullptr) {
        if (err) *err = "ERR:null-out";
        return false;
    }
    std::string text;
    if (!sysfs_text(path, &text, err)) return false;
    std::size_t i = 0;
    while (i < text.size() && (text[i] == ' ' || text[i] == '\t')) ++i;
    std::uint64_t value = 0;
    bool any = false;
    while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
        value = value * 10 + static_cast<std::uint64_t>(text[i] - '0');
        ++i;
        any = true;
    }
    if (!any) {
        if (err) *err = "NODATA:sysfs-nonnumeric:" + path;
        return false;
    }
    *out_kib = value;
    return true;
}

bool sync_fd(int fd, std::string* err) {
    if (err) err->clear();
#if defined(__linux__)
    if (current_os() == Os::Linux) {
        if (fd < 0) {
            if (err) *err = "ERR:bad-fd";
            return false;
        }
        if (::fsync(fd) != 0) {
            if (err) *err = "ERR:fsync:" + std::to_string(errno);
            return false;
        }
        return true;
    }
#else
    (void)fd;
#endif
    if (err) *err = unsupported(current_os());
    return false;
}

/* ---------------------------------------------------------------- clock --- */

std::uint64_t monotonic_ns() noexcept {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

std::uint64_t wall_ns() noexcept {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

bool local_hour(std::uint64_t wall_ns, int* out_hour, std::string* err) {
    if (err) err->clear();
    if (out_hour == nullptr) {
        if (err) *err = "ERR:null-out";
        return false;
    }
#if defined(__linux__)
    if (current_os() == Os::Linux) {
        const std::time_t t = static_cast<std::time_t>(wall_ns / 1000000000ull);
        std::tm tm{};
        if (::localtime_r(&t, &tm) == nullptr) {
            if (err) *err = "ERR:localtime:" + std::to_string(errno);
            return false;
        }
        *out_hour = tm.tm_hour;
        return true;
    }
#else
    (void)wall_ns;
#endif
    if (err) *err = unsupported(current_os());
    return false;
}

/* -------------------------------------------------------- durable files -- */

bool ensure_directory(const std::string& path, std::string* err) {
    if (err) err->clear();
    if (path.empty()) {
        if (err) *err = "ERR:empty-path";
        return false;
    }
    std::error_code ec;
    if (std::filesystem::is_directory(path, ec) && !ec) return true;
    std::filesystem::create_directories(path, ec);
    if (ec) {
        if (err) *err = "ERR:mkdir:" + ec.message();
        return false;
    }
    if (!std::filesystem::is_directory(path, ec) || ec) {
        if (err) *err = "ERR:not-a-directory:" + path;
        return false;
    }
    return true;
}

bool atomic_write_file(const std::string& path, std::string_view content,
                       std::string* err) {
    if (err) err->clear();
    if (path.empty()) {
        if (err) *err = "ERR:empty-path";
        return false;
    }
#if defined(__linux__)
    if (current_os() == Os::Linux) {
        const std::filesystem::path target(path);
        std::filesystem::path parent = target.parent_path();
        if (parent.empty()) parent = ".";

        static std::atomic<std::uint64_t> counter{0};
        const std::string tmp =
            (parent / (target.filename().string() + ".tmp." + std::to_string(::getpid()) +
                       "." + std::to_string(counter.fetch_add(1, std::memory_order_relaxed))))
                .string();

        const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd < 0) {
            if (err) *err = "ERR:open-temp:" + std::to_string(errno);
            return false;
        }

        bool   ok       = true;
        int    saved    = 0;
        std::size_t off = 0;
        while (off < content.size()) {
            const ssize_t n = ::write(fd, content.data() + off, content.size() - off);
            if (n < 0) {
                if (errno == EINTR) continue;
                ok    = false;
                saved = errno;
                break;
            }
            if (n == 0) { /* no progress on a non-empty buffer is a failure */
                ok    = false;
                saved = EIO;
                break;
            }
            off += static_cast<std::size_t>(n);
        }
        if (ok && ::fsync(fd) != 0) {
            ok    = false;
            saved = errno;
        }
        if (::close(fd) != 0 && ok) {
            ok    = false;
            saved = errno;
        }
        if (!ok) {
            ::unlink(tmp.c_str());
            if (err)
                *err = std::string("ERR:write-temp:") + std::to_string(saved);
            return false;
        }

        if (::rename(tmp.c_str(), path.c_str()) != 0) {
            saved = errno;
            ::unlink(tmp.c_str());
            if (err) *err = "ERR:rename:" + std::to_string(saved);
            return false;
        }

        const int dfd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd < 0) {
            if (err) *err = "ERR:open-dir:" + std::to_string(errno);
            return false;
        }
        if (::fsync(dfd) != 0) {
            saved = errno;
            ::close(dfd);
            if (err) *err = "ERR:fsync-dir:" + std::to_string(saved);
            return false;
        }
        ::close(dfd);
        return true;
    }
#endif
    (void)content;
    if (err) *err = unsupported(current_os());
    return false;
}

/* ------------------------------------------------- shared memory -------- */

bool map_shared(const std::string& name, std::uint64_t bytes, MappedRegion* out,
                std::string* err) {
    if (err) err->clear();
    if (out == nullptr) {
        if (err) *err = "ERR:null-out";
        return false;
    }
    *out = MappedRegion{};
    if (name.empty()) {
        if (err) *err = "ERR:empty-name";
        return false;
    }
    if (bytes == 0) {
        if (err) *err = "NODATA:zero-bytes";
        return false;
    }

#if defined(__linux__)
    if (current_os() == Os::Linux) {
        if (bytes > static_cast<std::uint64_t>(std::numeric_limits<off_t>::max())) {
            if (err) *err = "ERR:size-too-large";
            return false;
        }
        std::string shm_name = name;
        if (shm_name.front() != '/') shm_name.insert(shm_name.begin(), '/');

        const int fd = ::shm_open(shm_name.c_str(), O_CREAT | O_RDWR, 0600);
        if (fd < 0) {
            if (err) *err = "ERR:shm_open:" + std::to_string(errno);
            return false;
        }
        if (::ftruncate(fd, static_cast<off_t>(bytes)) != 0) {
            const int saved = errno;
            ::close(fd);
            if (err) *err = "ERR:ftruncate:" + std::to_string(saved);
            return false;
        }
        void* addr = ::mmap(nullptr, static_cast<size_t>(bytes), PROT_READ | PROT_WRITE,
                            MAP_SHARED, fd, 0);
        const int saved = errno;
        ::close(fd);
        if (addr == MAP_FAILED) {
            if (err) *err = "ERR:mmap:" + std::to_string(saved);
            return false;
        }
        out->addr  = addr;
        out->bytes = bytes;
        return true;
    }
#endif
    if (err) *err = unsupported(current_os());
    return false;
}

void unmap_shared(MappedRegion* region) {
    if (region == nullptr) return;
#if defined(__linux__)
    if (current_os() == Os::Linux && region->addr != nullptr && region->bytes != 0) {
        ::munmap(region->addr, static_cast<size_t>(region->bytes));
    }
#endif
    region->addr  = nullptr;
    region->bytes = 0;
}

/* ------------------------------------------------- file watching -------- */

struct FileWatcher::Impl {
    std::string       root;
    WatchCallback     cb;
    std::atomic<bool> stop{false};
    std::thread       worker;
#if defined(__linux__)
    int                                     fd = -1;
    std::mutex                              wd_mu;
    std::unordered_map<int, std::string>     wd_paths;
#endif
};

FileWatcher::FileWatcher(Os os) : os_(os) {}

FileWatcher::~FileWatcher() { stop(); }

#if defined(__linux__)

namespace {

bool add_watch_tree(FileWatcher::Impl& impl, const std::string& dir,
                    std::string* err) {
    const int wd = ::inotify_add_watch(
        impl.fd, dir.c_str(),
        IN_CREATE | IN_MODIFY | IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM |
            IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF | IN_ATTRIB);
    if (wd < 0) {
        if (err) *err = "NODATA:inotify-watch:" + std::to_string(errno);
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(impl.wd_mu);
        impl.wd_paths[wd] = dir;
    }

    std::error_code ec;
    std::filesystem::recursive_directory_iterator it(
        dir, std::filesystem::directory_options::skip_permission_denied, ec);
    const std::filesystem::recursive_directory_iterator end;
    for (; !ec && it != end; it.increment(ec)) {
        std::error_code type_ec;
        if (!it->is_directory(type_ec) || type_ec) continue;
        const std::string sub = it->path().string();
        const int sub_wd = ::inotify_add_watch(
            impl.fd, sub.c_str(),
            IN_CREATE | IN_MODIFY | IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM |
                IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF | IN_ATTRIB);
        if (sub_wd < 0) {
            if (err) *err = "NODATA:inotify-watch:" + std::to_string(errno);
            return false;
        }
        std::lock_guard<std::mutex> lock(impl.wd_mu);
        impl.wd_paths[sub_wd] = sub;
    }
    return true;
}

void watch_loop(FileWatcher::Impl& impl) {
    while (!impl.stop.load(std::memory_order_acquire)) {
        pollfd pfd{};
        pfd.fd     = impl.fd;
        pfd.events = POLLIN;
        const int ready = ::poll(&pfd, 1, 50);
        if (ready <= 0) continue;

        alignas(inotify_event) char buffer[4096];
        const ssize_t n = ::read(impl.fd, buffer, sizeof(buffer));
        if (n <= 0) continue;

        for (char* p = buffer; p < buffer + n;) {
            auto* ev = reinterpret_cast<inotify_event*>(p);
            std::string base;
            {
                std::lock_guard<std::mutex> lock(impl.wd_mu);
                const auto found = impl.wd_paths.find(ev->wd);
                if (found != impl.wd_paths.end()) base = found->second;
            }
            if (!base.empty()) {
                std::string path = base;
                if (ev->len > 0) {
                    path.push_back('/');
                    path.append(ev->name);
                }
                if ((ev->mask & IN_ISDIR) != 0 &&
                    (ev->mask & (IN_CREATE | IN_MOVED_TO)) != 0) {
                    std::string ignored;
                    (void)add_watch_tree(impl, path, &ignored);
                }
                const WatchCallback cb = impl.cb;
                if (cb) cb(path);
            }
            p += sizeof(inotify_event) + ev->len;
        }
    }
}

} // namespace

#endif // __linux__

bool FileWatcher::start(const std::string& root, WatchCallback cb,
                        std::string* err) {
    if (err) err->clear();
    if (impl_ != nullptr) {
        if (err) *err = "ERR:already-started";
        return false;
    }
    if (root.empty()) {
        if (err) *err = "ERR:empty-root";
        return false;
    }
    if (!cb) {
        if (err) *err = "ERR:empty-callback";
        return false;
    }

#if defined(__linux__)
    if (os_ == Os::Linux) {
        std::error_code ec;
        if (!std::filesystem::is_directory(root, ec) || ec) {
            if (err) *err = "ERR:root-not-directory";
            return false;
        }
        const int fd = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        if (fd < 0) {
            if (err) *err = "NODATA:inotify-init:" + std::to_string(errno);
            return false;
        }
        auto* impl  = new Impl();
        impl->root  = root;
        impl->cb    = std::move(cb);
        impl->fd    = fd;
        std::string watch_err;
        if (!add_watch_tree(*impl, root, &watch_err)) {
            ::close(fd);
            delete impl;
            if (err) *err = watch_err;
            return false;
        }
        impl_ = impl;
        impl_->worker = std::thread([impl] { watch_loop(*impl); });
        return true;
    }
#endif

    if (err) *err = unsupported(os_);
    return false;
}

void FileWatcher::stop() {
    if (impl_ == nullptr) return;
    impl_->stop.store(true, std::memory_order_release);
    if (impl_->worker.joinable()) impl_->worker.join();
#if defined(__linux__)
    if (impl_->fd >= 0) ::close(impl_->fd);
#endif
    delete impl_;
    impl_ = nullptr;
}

/* ------------------------------------------------------ sandbox --------- */

SandboxCapability sandbox_capability(Os os) {
    SandboxCapability cap;
    if (os != Os::Linux) {
        cap.enforced      = false;
        cap.mechanism     = "none";
        cap.nodata_reason = unsupported(os);
        return cap;
    }

#if defined(__linux__)
    const int abi = landlock_abi_probe();
    if (abi >= 1) {
        cap.enforced  = true;
        cap.mechanism = "landlock:abi" + std::to_string(abi);
    } else {
        cap.enforced  = false;
        cap.mechanism = "none";
        if (abi == -ENOSYS) {
            cap.nodata_reason = "NODATA:landlock-enosys";
        } else if (abi == -EOPNOTSUPP) {
            cap.nodata_reason = "NODATA:landlock-eopnotsupp";
        } else {
            cap.nodata_reason = "NODATA:landlock-probe-failed:" + std::to_string(abi);
        }
    }
    return cap;
#else
    cap.enforced      = false;
    cap.mechanism     = "none";
    cap.nodata_reason = unsupported(Os::Linux);
    return cap;
#endif
}

/* ------------------------------------------------- path helpers --------- */

std::string normalize_separators(std::string path) {
    for (char& c : path) {
        if (c == '\\') c = '/';
    }
    return path;
}

bool is_absolute_path(const std::string& path) {
    if (path.empty()) return false;
    if (path.front() == '/') return true;
    if (path.size() >= 2 && path[0] == '\\' && path[1] == '\\') {
        return true; /* UNC */
    }
    if (path.size() >= 3 && std::isalpha(static_cast<unsigned char>(path[0])) != 0 &&
        path[1] == ':' && (path[2] == '\\' || path[2] == '/')) {
        return true; /* drive-qualified */
    }
    return false;
}

} // namespace cyber::platform
