#include "cyber/dev_mode.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <poll.h>
#include <set>
#include <signal.h>
#include <spawn.h>
#include <span>
#include <sstream>
#include <string_view>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <fcntl.h>
#include <unistd.h>

#include <sqlite3.h>

#include "cyber/child_env.hpp"
#include "cyber/harness_abi.h"
#include "cyber/json_lite.hpp"

namespace fs = std::filesystem;

extern char** environ;

/* ==========================================================================
 * Shared bounded-exec / JSON primitives (Plan 30 L5.2).
 *
 * They live in `cyber::detail` because two owned TUs need the exact same
 * implementation without a header change: src/control/dev_mode.cpp defines
 * them here and src/control/bootstrap.cpp repeats the matching declarations
 * (primitive parameter types only, so no struct crosses the TU boundary).
 * ========================================================================== */
namespace cyber::detail {

namespace {

constexpr std::size_t kExecTailCap = 8192;

void append_tail(std::string* out, const char* data, std::size_t n) {
    out->append(data, n);
    if (out->size() > kExecTailCap) out->erase(0, out->size() - kExecTailCap);
}

void set_nonblocking(int fd) {
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

void drain_fd(int fd, std::string* out) {
    char buf[4096];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n > 0) {
            append_tail(out, buf, static_cast<std::size_t>(n));
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        break;
    }
}

/* Locate the value token of `"key":` outside of any JSON string. */
bool scan_key(std::string_view text, std::string_view key, std::size_t* value_pos) {
    const std::string needle = "\"" + std::string(key) + "\"";
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] != '"') continue;
        if (text.compare(i, needle.size(), needle) == 0) {
            std::size_t j = i + needle.size();
            while (j < text.size() &&
                   std::isspace(static_cast<unsigned char>(text[j])) != 0) {
                ++j;
            }
            if (j < text.size() && text[j] == ':') {
                ++j;
                while (j < text.size() &&
                       std::isspace(static_cast<unsigned char>(text[j])) != 0) {
                    ++j;
                }
                *value_pos = j;
                return true;
            }
        }
        /* Skip the rest of this string literal (escapes included). */
        ++i;
        while (i < text.size() && text[i] != '"') {
            if (text[i] == '\\') ++i;
            ++i;
        }
    }
    return false;
}

} // namespace

/* fork + setpgid + execvp, bounded by `timeout_ms`. On timeout the WHOLE
 * process group is SIGKILLed (never just the leader), so a hung build/test
 * shell cannot outlive its budget. stdout/stderr are captured as bounded
 * tails. Returns the exit code (124 when the timeout fired), or -1 when the
 * command could not be started. */
int run_process_group_bounded(const std::vector<std::string>& argv,
                              const std::string& cwd,
                              uint64_t timeout_ms,
                              bool* timed_out_sigkilled,
                              uint64_t* elapsed_ms,
                              std::string* stdout_tail,
                              std::string* stderr_tail,
                              const std::string& stdin_data) {
    if (timed_out_sigkilled != nullptr) *timed_out_sigkilled = false;
    if (elapsed_ms != nullptr) *elapsed_ms = 0;
    if (stdout_tail != nullptr) stdout_tail->clear();
    if (stderr_tail != nullptr) stderr_tail->clear();
    if (argv.empty()) {
        if (stdout_tail != nullptr) *stdout_tail = "EINVAL:empty-argv";
        return -1;
    }

    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    int in_pipe[2] = {-1, -1};
    if (::pipe(out_pipe) != 0 || ::pipe(err_pipe) != 0) {
        if (out_pipe[0] >= 0) { ::close(out_pipe[0]); ::close(out_pipe[1]); }
        if (err_pipe[0] >= 0) { ::close(err_pipe[0]); ::close(err_pipe[1]); }
        if (stdout_tail != nullptr) *stdout_tail = std::string("pipe-failed:") + std::strerror(errno);
        return -1;
    }
    const bool feed_stdin = !stdin_data.empty();
    if (feed_stdin && ::pipe(in_pipe) != 0) {
        ::close(out_pipe[0]); ::close(out_pipe[1]);
        ::close(err_pipe[0]); ::close(err_pipe[1]);
        if (stdout_tail != nullptr) *stdout_tail = std::string("pipe-failed:") + std::strerror(errno);
        return -1;
    }

    const auto t0 = std::chrono::steady_clock::now();

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        for (const int fd : {out_pipe[0], out_pipe[1], err_pipe[0], err_pipe[1], in_pipe[0], in_pipe[1]}) {
            if (fd >= 0) ::close(fd);
        }
        if (stdout_tail != nullptr) *stdout_tail = "spawn-file-actions-failed";
        return -1;
    }
    (void)posix_spawn_file_actions_adddup2(&actions, out_pipe[1], STDOUT_FILENO);
    (void)posix_spawn_file_actions_adddup2(&actions, err_pipe[1], STDERR_FILENO);
    if (feed_stdin) {
        (void)posix_spawn_file_actions_adddup2(&actions, in_pipe[0], STDIN_FILENO);
    } else {
        (void)posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    }
    for (const int fd : {out_pipe[0], out_pipe[1], err_pipe[0], err_pipe[1], in_pipe[0], in_pipe[1]}) {
        if (fd >= 0) (void)posix_spawn_file_actions_addclose(&actions, fd);
    }
    if (!cwd.empty()) (void)posix_spawn_file_actions_addchdir_np(&actions, cwd.c_str());

    posix_spawnattr_t attr;
    pid_t pid = -1;
    int spawn_rc = posix_spawnattr_init(&attr);
    if (spawn_rc == 0) {
        /* Own process group: a timeout kills the whole branch tree. */
        (void)posix_spawnattr_setpgroup(&attr, 0);
        (void)posix_spawnattr_setflags(&attr, static_cast<short>(POSIX_SPAWN_SETPGROUP));

        std::vector<char*> cargv;
        cargv.reserve(argv.size() + 1);
        for (const std::string& a : argv) cargv.push_back(const_cast<char*>(a.c_str()));
        cargv.push_back(nullptr);
        /* Zero-trust child environment: inherited SKIP_* escape hatches are
         * dropped here, in the one bounded-exec helper shared by DevMode and
         * Bootstrap. Everything else (PATH, HOME, locale, ...) is preserved. */
        const cyber::childenv::ChildEnv child_env(environ);
        spawn_rc = posix_spawnp(&pid, cargv[0], &actions, &attr, cargv.data(),
                               child_env.data());
        posix_spawnattr_destroy(&attr);
    }
    posix_spawn_file_actions_destroy(&actions);
    if (spawn_rc != 0) {
        for (const int fd : {out_pipe[0], out_pipe[1], err_pipe[0], err_pipe[1], in_pipe[0], in_pipe[1]}) {
            if (fd >= 0) ::close(fd);
        }
        if (stdout_tail != nullptr) {
            *stdout_tail = std::string("spawn-failed:") + std::strerror(spawn_rc);
        }
        return -1;
    }

    /* Race-safe grouping: the child already called setpgid(0,0); this closes
     * the window where the parent signals before the child runs. */
    (void)::setpgid(pid, pid);
    ::close(out_pipe[1]);
    ::close(err_pipe[1]);
    if (feed_stdin) {
        ::close(in_pipe[0]);
        std::size_t off = 0;
        while (off < stdin_data.size()) {
            const ssize_t n = ::write(in_pipe[1], stdin_data.data() + off, stdin_data.size() - off);
            if (n > 0) {
                off += static_cast<std::size_t>(n);
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        ::close(in_pipe[1]);
    }
    set_nonblocking(out_pipe[0]);
    set_nonblocking(err_pipe[0]);

    const auto deadline = t0 + std::chrono::milliseconds(timeout_ms);
    int fds[2] = {out_pipe[0], err_pipe[0]};
    std::string out;
    std::string err;
    std::string* sinks[2] = {&out, &err};
    int status = 0;
    bool leader_exited = false;
    bool killed = false;
    std::chrono::steady_clock::time_point leader_exit_at{};
    for (;;) {
        for (int i = 0; i < 2; ++i) {
            if (fds[i] < 0) continue;
            char buf[4096];
            for (;;) {
                const ssize_t n = ::read(fds[i], buf, sizeof(buf));
                if (n > 0) {
                    append_tail(sinks[i], buf, static_cast<std::size_t>(n));
                    continue;
                }
                if (n == 0) {
                    ::close(fds[i]);
                    fds[i] = -1;
                }
                break;
            }
        }
        const auto now = std::chrono::steady_clock::now();
        if (!leader_exited) {
            const pid_t r = ::waitpid(pid, &status, WNOHANG);
            if (r == pid || (r < 0 && errno != EINTR)) {
                leader_exited = true;
                leader_exit_at = now;
            }
        }
        if (leader_exited && fds[0] < 0 && fds[1] < 0) break;
        if (!leader_exited && now >= deadline) {
            (void)::kill(-pid, SIGKILL);
            (void)::kill(pid, SIGKILL);
            killed = true;
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
            }
            leader_exited = true;
            for (int i = 0; i < 2; ++i) {
                if (fds[i] >= 0) {
                    drain_fd(fds[i], sinks[i]);
                    ::close(fds[i]);
                    fds[i] = -1;
                }
            }
            break;
        }
        /* The leader is gone but a descendant still holds a pipe: kill the
         * surviving group before detaching, so a backgrounded grandchild can
         * never outlive its build. */
        if (leader_exited && now - leader_exit_at > std::chrono::milliseconds(200)) {
            (void)::kill(-pid, SIGKILL);
            break;
        }

        struct pollfd pfd[2];
        nfds_t nfds = 0;
        for (int i = 0; i < 2; ++i) {
            if (fds[i] < 0) continue;
            pfd[nfds].fd = fds[i];
            pfd[nfds].events = POLLIN | POLLHUP;
            pfd[nfds].revents = 0;
            ++nfds;
        }
        if (nfds == 0) break;
        int wait_ms = 20;
        if (!leader_exited) {
            const auto remaining =
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
            if (remaining < wait_ms) wait_ms = remaining > 0 ? static_cast<int>(remaining) : 0;
        }
        (void)::poll(pfd, nfds, wait_ms);
    }
    for (int i = 0; i < 2; ++i) {
        if (fds[i] >= 0) {
            drain_fd(fds[i], sinks[i]);
            ::close(fds[i]);
        }
    }
    if (!leader_exited) {
        while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
    }

    if (stdout_tail != nullptr) *stdout_tail = std::move(out);
    if (stderr_tail != nullptr) *stderr_tail = std::move(err);
    if (timed_out_sigkilled != nullptr) *timed_out_sigkilled = killed;
    if (elapsed_ms != nullptr) {
        *elapsed_ms = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0)
                .count());
    }
    if (killed) return 124;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return -1;
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (const char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

/* Precision-preserving uint64 read from the RAW token: json_lite stores numbers
 * as double and would round a nanosecond deadline. Accepts 123 or "123". */
bool json_raw_u64(std::string_view text, std::string_view key, uint64_t* out) {
    std::size_t pos = 0;
    if (!scan_key(text, key, &pos)) return false;
    if (pos < text.size() && text[pos] == '"') ++pos;
    uint64_t v = 0;
    std::size_t digits = 0;
    while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
        const uint64_t d = static_cast<uint64_t>(text[pos] - '0');
        if (v > (UINT64_MAX - d) / 10) return false;
        v = v * 10 + d;
        ++pos;
        ++digits;
    }
    if (digits == 0) return false;
    if (pos < text.size() && (text[pos] == '.' || text[pos] == 'e' || text[pos] == 'E')) return false;
    *out = v;
    return true;
}

/* Replace the boolean token of `key` in place, preserving every other byte
 * (so uint64 fields keep full precision). Fails typed when the key is absent or
 * not a boolean - it never appends a guessed value. */
bool json_patch_bool(std::string_view text, std::string_view key, bool value, std::string* out) {
    std::size_t pos = 0;
    if (!scan_key(text, key, &pos)) return false;
    std::size_t end = pos;
    if (text.compare(pos, 4, "true") == 0) {
        end = pos + 4;
    } else if (text.compare(pos, 5, "false") == 0) {
        end = pos + 5;
    } else {
        return false;
    }
    std::string patched(text);
    patched.replace(pos, end - pos, value ? "true" : "false");
    if (out != nullptr) *out = std::move(patched);
    return true;
}

/* Atomic write: temp file in the same directory, fsync the file, rename over
 * the target, fsync the directory. Readers see the old or the new bytes only,
 * so a torn write can never replace an existing file. */
bool atomic_write_file(const std::string& path, std::string_view data, std::string* err) {
    std::error_code ec;
    const fs::path dst(path);
    if (!dst.parent_path().empty()) fs::create_directories(dst.parent_path(), ec);
    if (ec) {
        if (err != nullptr) *err = "mkdir:" + ec.message();
        return false;
    }
    const std::string tmp =
        path + ".tmp." + std::to_string(static_cast<long long>(::getpid())) + "." +
        std::to_string(static_cast<unsigned long long>(
            std::chrono::steady_clock::now().time_since_epoch().count()));
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        if (err != nullptr) *err = std::string("open-failed:") + std::strerror(errno);
        return false;
    }
    std::size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n > 0) {
            off += static_cast<std::size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (err != nullptr) *err = std::string("write-failed:") + std::strerror(errno);
        ::close(fd);
        ::unlink(tmp.c_str());
        return false;
    }
    if (::fsync(fd) != 0) {
        if (err != nullptr) *err = std::string("fsync-failed:") + std::strerror(errno);
        ::close(fd);
        ::unlink(tmp.c_str());
        return false;
    }
    ::close(fd);
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        if (err != nullptr) *err = std::string("rename-failed:") + std::strerror(errno);
        ::unlink(tmp.c_str());
        return false;
    }
    const std::string dir = dst.parent_path().string();
    const int dfd = ::open(dir.empty() ? "." : dir.c_str(), O_RDONLY | O_DIRECTORY);
    if (dfd >= 0) {
        (void)::fsync(dfd);
        ::close(dfd);
    }
    return true;
}

} // namespace cyber::detail

namespace cyber::dev {
namespace {

constexpr std::size_t kLogTailBytes = 2000;

std::string read_file(const std::string& path, bool* ok) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (ok) *ok = false;
        return {};
    }
    std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (ok) *ok = true;
    return data;
}

std::string file_sha256(const std::string& path, bool* ok) {
    bool read_ok = false;
    const std::string data = read_file(path, &read_ok);
    if (!read_ok) {
        if (ok) *ok = false;
        return {};
    }
    if (ok) *ok = true;
    return cyber::core::sha256_hex(std::string_view(data));
}

bool file_exists(const std::string& path) {
    std::error_code ec;
    return fs::is_regular_file(path, ec);
}

/* Atomic write: temp file in the same directory, fsync the file, rename over
 * the target, fsync the directory. Readers see the old or the new bytes only. */
bool atomic_write(const std::string& path, std::string_view data, std::string* err) {
    return cyber::detail::atomic_write_file(path, data, err);
}

std::string tail_of(const std::string& s) {
    if (s.size() <= kLogTailBytes) return s;
    return "..." + s.substr(s.size() - kLogTailBytes);
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (const char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

/* ---- glob matching ------------------------------------------------------ */

/* One path segment: '*' any run, '?' one character. */
bool match_segment(std::string_view pat, std::string_view name) {
    std::size_t p = 0;
    std::size_t n = 0;
    std::size_t star = std::string_view::npos;
    std::size_t mark = 0;
    while (n < name.size()) {
        if (p < pat.size() && (pat[p] == '?' || pat[p] == name[n])) {
            ++p;
            ++n;
        } else if (p < pat.size() && pat[p] == '*') {
            star = p++;
            mark = n;
        } else if (star != std::string_view::npos) {
            p = star + 1;
            n = ++mark;
        } else {
            return false;
        }
    }
    while (p < pat.size() && pat[p] == '*') ++p;
    return p == pat.size();
}

std::vector<std::string_view> split_path(std::string_view s) {
    std::vector<std::string_view> parts;
    std::size_t start = 0;
    while (start <= s.size()) {
        const std::size_t slash = s.find('/', start);
        const std::size_t end = slash == std::string_view::npos ? s.size() : slash;
        if (end > start) parts.push_back(s.substr(start, end - start));
        if (slash == std::string_view::npos) break;
        start = slash + 1;
    }
    return parts;
}

bool match_segments(const std::vector<std::string_view>& ps, std::size_t pi,
                    const std::vector<std::string_view>& ss, std::size_t si) {
    if (pi == ps.size()) return si == ss.size();
    if (ps[pi] == "**") {
        if (match_segments(ps, pi + 1, ss, si)) return true;
        for (std::size_t k = si; k < ss.size(); ++k) {
            if (match_segments(ps, pi + 1, ss, k + 1)) return true;
        }
        return false;
    }
    if (si == ss.size()) return false;
    if (!match_segment(ps[pi], ss[si])) return false;
    return match_segments(ps, pi + 1, ss, si + 1);
}

bool glob_match(std::string_view pattern, std::string_view path) {
    const std::vector<std::string_view> ps = split_path(pattern);
    const std::vector<std::string_view> ss = split_path(path);
    return match_segments(ps, 0, ss, 0);
}

std::string normalized(const std::string& p) {
    std::error_code ec;
    fs::path abs = fs::absolute(fs::path(p), ec);
    if (ec) abs = fs::path(p);
    return abs.lexically_normal().string();
}

} // namespace

/* ========================================================================== */

namespace {

/* Hard ceiling for one dev-mode command. A build/verify/launch that exceeds it
 * is SIGKILLed as a whole process group and reported as exit 124, so
 * DevMode::tick types `NODATA:timeout:<stage>` instead of blocking forever in
 * waitpid. Operators can lower it with CYBER_DEV_CMD_TIMEOUT_MS.
 */
uint64_t dev_command_timeout_ms() {
    constexpr uint64_t kDefault = 600000;
    const char* env = std::getenv("CYBER_DEV_CMD_TIMEOUT_MS");
    if (env == nullptr || *env == '\0') return kDefault;
    char* end = nullptr;
    const unsigned long long v = std::strtoull(env, &end, 10);
    if (end == env || end == nullptr || *end != '\0' || v == 0) return kDefault;
    return static_cast<uint64_t>(v);
}

} // namespace

Runner shell_runner() {
    return [](const std::string& cmd, const std::string& cwd) -> CommandResult {
        CommandResult r;
        if (cmd.empty()) {
            r.exit_code = -1;
            r.output = "empty command";
            return r;
        }
        const std::vector<std::string> argv{"/bin/sh", "-c", cmd};
        bool killed = false;
        uint64_t elapsed = 0;
        std::string out;
        std::string err;
        const int rc = cyber::detail::run_process_group_bounded(
            argv, cwd, dev_command_timeout_ms(), &killed, &elapsed, &out, &err, std::string());
        r.output = out + err;
        r.elapsed_ms = elapsed;
        r.exit_code = killed ? 124 : rc;
        return r;
    };
}

std::vector<Change> scan(const ArtifactSpec& spec) {
    std::vector<Change> changes;
    if (spec.source_root.empty()) return changes;

    std::error_code ec;
    const std::string root = normalized(spec.source_root);
    if (!fs::is_directory(root, ec)) return changes;

    std::vector<std::string> excluded;
    for (const std::string& p : {spec.build_dir, spec.backup_dir, spec.artifact_path}) {
        if (!p.empty()) excluded.push_back(normalized(p));
    }
    const auto is_excluded = [&excluded](const std::string& p) {
        for (const std::string& e : excluded) {
            if (p == e || p.rfind(e + "/", 0) == 0) return true;
        }
        return false;
    };

    for (fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied),
         end;
         it != end; ++it) {
        const fs::directory_entry& de = *it;
        const std::string abs = de.path().lexically_normal().string();
        if (de.is_directory(ec)) {
            const std::string name = de.path().filename().string();
            if (name == ".git" || is_excluded(abs)) it.disable_recursion_pending();
            continue;
        }
        if (!de.is_regular_file(ec)) continue;
        if (is_excluded(abs)) continue;

        const fs::path rel = de.path().lexically_relative(root);
        const std::string rel_generic = rel.generic_string();
        if (!spec.watch_globs.empty()) {
            bool matched = false;
            for (const std::string& g : spec.watch_globs) {
                if (glob_match(g, rel_generic)) {
                    matched = true;
                    break;
                }
            }
            if (!matched) continue;
        }

        bool ok = false;
        const std::string sha = file_sha256(de.path().string(), &ok);
        if (!ok) continue;

        Change c;
        c.path = rel_generic;
        c.sha256 = sha;
        const fs::file_time_type mtime = de.last_write_time(ec);
        c.mtime_ns = ec ? 0
                        : static_cast<uint64_t>(
                              std::chrono::duration_cast<std::chrono::nanoseconds>(
                                  mtime.time_since_epoch())
                                  .count());
        changes.push_back(std::move(c));
    }

    std::sort(changes.begin(), changes.end(),
              [](const Change& a, const Change& b) { return a.path < b.path; });
    return changes;
}

const char* state_name(DevCycleResult::State state) noexcept {
    switch (state) {
        case DevCycleResult::State::NoChange: return "NoChange";
        case DevCycleResult::State::Built: return "Built";
        case DevCycleResult::State::Verified: return "Verified";
        case DevCycleResult::State::Swapped: return "Swapped";
        case DevCycleResult::State::Relaunched: return "Relaunched";
        case DevCycleResult::State::RolledBack: return "RolledBack";
        case DevCycleResult::State::Failed: return "Failed";
        case DevCycleResult::State::NoData: return "NoData";
    }
    return "NoData";
}

DevMode::DevMode(ArtifactSpec spec, Runner runner)
    : spec_(std::move(spec)), runner_(std::move(runner)) {}

std::string DevMode::candidate_path() const {
    if (spec_.build_dir.empty()) return spec_.artifact_path;
    return (fs::path(spec_.build_dir) / fs::path(spec_.artifact_path).filename()).string();
}

std::string DevMode::source_digest() const {
    const std::vector<Change> changes = scan(spec_);
    std::ostringstream oss;
    for (const Change& c : changes) oss << c.path << '\0' << c.sha256 << '\n';
    return cyber::core::sha256_hex(oss.str());
}

void DevMode::append_ledger(const DevCycleResult& r) {
    std::ostringstream oss;
    oss << "{\"cycle\":" << cycle_count_ << ",\"old_sha\":\"" << json_escape(r.old_sha)
        << "\",\"new_sha\":\"" << json_escape(r.new_sha) << "\",\"state\":\""
        << state_name(r.state) << "\",\"reason\":\"" << json_escape(r.reason)
        << "\",\"elapsed_ms\":" << r.elapsed_ms << "}\n";
    ledger_lines_.push_back(oss.str());
}

DevCycleResult DevMode::tick(bool force) {
    std::unique_lock<std::mutex> lock(mu_, std::try_to_lock);
    DevCycleResult r;
    if (!lock.owns_lock()) {
        r.state = DevCycleResult::State::NoData;
        r.reason = "busy:cycle-in-flight";
        return r;
    }
    if (paused_) {
        r.state = DevCycleResult::State::NoChange;
        r.reason = "paused";
        return r;
    }

    const std::string digest = source_digest();

    if (digest == last_good_digest_) {
        pending_digest_.clear();
        r.state = DevCycleResult::State::NoChange;
        r.reason = "no-change";
        return r;
    }
    if (!force && digest == attempted_digest_) {
        pending_digest_.clear();
        r.state = DevCycleResult::State::NoChange;
        r.reason = "retry-suppressed:awaiting-new-change";
        return r;
    }
    if (!force && digest != pending_digest_) {
        /* Debounce: a change waits for one more tick with the same digest, so
         * rapid consecutive edits coalesce into one cycle. */
        pending_digest_ = digest;
        r.state = DevCycleResult::State::NoChange;
        r.reason = "debounce:pending";
        return r;
    }
    pending_digest_.clear();

    ++cycle_count_;
    std::string trace;
    uint64_t elapsed = 0;
    bool old_exists = false;
    r.old_sha = file_sha256(spec_.artifact_path, &old_exists);
    if (!old_exists) r.old_sha.clear();

    const auto stage = [&trace](std::string_view s) {
        if (!trace.empty()) trace += " > ";
        trace += s;
    };
    const auto finish = [&](DevCycleResult::State state, std::string why) {
        r.state = state;
        r.reason = trace.empty() ? std::move(why) : trace + " | " + why;
        r.elapsed_ms = elapsed;
        append_ledger(r);
        return r;
    };
    const auto suppress_retry = [&]() { attempted_digest_ = digest; };

    /* ---- build ---- */
    if (!runner_ || spec_.build_cmd.empty()) {
        return finish(DevCycleResult::State::NoData, "NODATA:no-build-command");
    }
    const CommandResult build = runner_(spec_.build_cmd, spec_.source_root);
    elapsed += build.elapsed_ms;
    r.build_log_tail = tail_of(build.output);
    if (build.elapsed_ms > spec_.build_timeout_ms || build.exit_code == 124) {
        stage("build-timeout");
        suppress_retry();
        return finish(DevCycleResult::State::NoData, "NODATA:timeout:build");
    }
    if (build.exit_code != 0) {
        stage("build-failed");
        suppress_retry();
        return finish(DevCycleResult::State::Failed,
                      "build-failed:exit=" + std::to_string(build.exit_code));
    }
    stage("build-ok");

    /* ---- verify (a distinct judge from the build) ---- */
    if (!spec_.verify_cmd.empty()) {
        const CommandResult verify = runner_(spec_.verify_cmd, spec_.source_root);
        elapsed += verify.elapsed_ms;
        r.verify_log_tail = tail_of(verify.output);
        if (verify.elapsed_ms > spec_.verify_timeout_ms || verify.exit_code == 124) {
            stage("verify-timeout");
            suppress_retry();
            return finish(DevCycleResult::State::NoData, "NODATA:timeout:verify");
        }
        if (verify.exit_code != 0) {
            stage("verify-failed");
            suppress_retry();
            return finish(DevCycleResult::State::Failed,
                          "verify-failed:exit=" + std::to_string(verify.exit_code));
        }
        stage("verify-ok");
    }

    /* ---- snapshot the live artifact (never delete) ---- */
    const std::string candidate = candidate_path();
    bool cand_ok = false;
    const std::string cand_bytes = read_file(candidate, &cand_ok);
    if (!cand_ok) {
        suppress_retry();
        return finish(DevCycleResult::State::NoData, "NODATA:candidate-unreadable");
    }
    const std::string new_sha = cyber::core::sha256_hex(std::string_view(cand_bytes));

    std::string snapshot_path;
    bool have_backup = false;
    if (file_exists(spec_.artifact_path)) {
        bool old_ok = false;
        const std::string old_bytes = read_file(spec_.artifact_path, &old_ok);
        if (!old_ok) {
            suppress_retry();
            return finish(DevCycleResult::State::NoData, "NODATA:live-artifact-unreadable");
        }
        std::error_code ec;
        fs::create_directories(spec_.backup_dir, ec);
        if (ec) {
            suppress_retry();
            return finish(DevCycleResult::State::Failed, "backup-dir-unwritable");
        }
        snapshot_path = (fs::path(spec_.backup_dir) / "last-known-good").string();
        std::string err;
        if (!atomic_write(snapshot_path, old_bytes, &err)) {
            suppress_retry();
            return finish(DevCycleResult::State::Failed, "snapshot-failed:" + err);
        }
        if (!r.old_sha.empty()) {
            const std::string audit =
                (fs::path(spec_.backup_dir) / ("lkg-" + r.old_sha)).string();
            if (!file_exists(audit)) (void)atomic_write(audit, old_bytes, &err);
        }
        have_backup = true;
    }

    /* ---- atomic swap (temp + rename + fsync) ---- */
    std::string swap_err;
    if (!atomic_write(spec_.artifact_path, cand_bytes, &swap_err)) {
        suppress_retry();
        return finish(DevCycleResult::State::Failed, "swap-failed:" + swap_err);
    }
    bool swapped_ok = false;
    const std::string swapped_sha = file_sha256(spec_.artifact_path, &swapped_ok);
    if (!swapped_ok || swapped_sha != new_sha) {
        if (have_backup) {
            bool bk = false;
            const std::string back = read_file(snapshot_path, &bk);
            std::string err;
            if (bk) (void)atomic_write(spec_.artifact_path, back, &err);
        }
        suppress_retry();
        return finish(DevCycleResult::State::Failed, "RED:swap-sha-mismatch");
    }
    r.new_sha = new_sha;
    stage("swap-ok");

    const auto restore_backup = [&](std::string* restored_sha) {
        if (!have_backup) return false;
        bool bk = false;
        const std::string back = read_file(snapshot_path, &bk);
        if (!bk) return false;
        std::string err;
        if (!atomic_write(spec_.artifact_path, back, &err)) return false;
        bool ok = false;
        *restored_sha = file_sha256(spec_.artifact_path, &ok);
        return ok && *restored_sha == r.old_sha;
    };

    /* ---- relaunch ---- */
    if (!spec_.launch_cmd.empty()) {
        const CommandResult launch = runner_(spec_.launch_cmd, spec_.source_root);
        elapsed += launch.elapsed_ms;
        const bool timeout =
            launch.elapsed_ms > spec_.launch_timeout_ms || launch.exit_code == 124;
        if (timeout || launch.exit_code != 0) {
            std::string restored;
            if (restore_backup(&restored)) {
                r.new_sha = restored;
                stage(timeout ? "launch-timeout" : "launch-failed");
                suppress_retry();
                return finish(DevCycleResult::State::RolledBack,
                              "rolled-back:" + std::string(timeout ? "NODATA:timeout:launch"
                                                                   : "launch-failed"));
            }
            suppress_retry();
            stage(timeout ? "launch-timeout" : "launch-failed");
            return finish(timeout ? DevCycleResult::State::NoData
                                  : DevCycleResult::State::Failed,
                          timeout ? "NODATA:timeout:launch:no-backup"
                                  : "launch-failed:no-backup");
        }
        stage("relaunch-ok");
        last_good_digest_ = digest;
        last_good_sha_ = new_sha;
        attempted_digest_.clear();
        return finish(DevCycleResult::State::Relaunched, "relaunched");
    }

    last_good_digest_ = digest;
    last_good_sha_ = new_sha;
    attempted_digest_.clear();
    return finish(DevCycleResult::State::Swapped, "swapped:no-launch-command");
}

bool DevMode::paused() const {
    std::lock_guard<std::mutex> lock(mu_);
    return paused_;
}

void DevMode::pause() {
    std::lock_guard<std::mutex> lock(mu_);
    paused_ = true;
}

void DevMode::resume() {
    std::lock_guard<std::mutex> lock(mu_);
    paused_ = false;
}

std::string DevMode::ledger() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::string out;
    for (const std::string& line : ledger_lines_) out += line;
    return out;
}

} // namespace cyber::dev

/* ==========================================================================
 * Plan 30 §6.9 (U09) drain-and-checkpoint and §7.7 bounded process-group
 * runner (lane L5.2). Header declarations live outside this lane's ownership:
 * the parent integrator adds them to include/cyber/upgrade.hpp.
 * ========================================================================== */
namespace cyber::upgrade {

struct BoundedExecResult {
    int      exit_code{-1};
    bool     timed_out_sigkilled{false};
    uint64_t elapsed_ms{0};
    std::string stdout_tail;
    std::string stderr_tail;
};

BoundedExecResult run_with_pgroup_timeout(std::span<const std::string> argv,
                                          const std::filesystem::path& cwd,
                                          uint64_t timeout_ms) {
    std::vector<std::string> args(argv.begin(), argv.end());
    BoundedExecResult r;
    const int rc = cyber::detail::run_process_group_bounded(
        args, cwd.string(), timeout_ms, &r.timed_out_sigkilled, &r.elapsed_ms,
        &r.stdout_tail, &r.stderr_tail, std::string());
    r.exit_code = r.timed_out_sigkilled ? 124 : rc;
    return r;
}

struct HandoffCheckpoint {
    std::string              handoff_sha256;
    std::string              active_project_id;
    std::string              active_dag_id;
    std::vector<std::string> parked_node_ids;
    std::string              lkg_backup_dir;
    std::string              candidate_sha256;
    uint64_t                 sla_deadline_ns{0};
    uint64_t                 cycles_used{0};
    bool                     pending_canary{true};
};

struct DrainInputs {
    std::vector<std::string> db_paths;
    CyberSpscRing*           spsc_ring{nullptr};
    HandoffCheckpoint        checkpoint{};
    /* Bounded drain hook: returns true when in-flight work is parked. */
    std::function<bool(uint64_t remaining_ms)> quiesce{};
};

namespace {

bool read_text_file(const std::string& path, std::string* out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    *out = std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return true;
}

struct WalCheckpoint {
    std::string db;
    int         busy           = 0;
    int         log_frames     = -1;
    int         checkpointed   = -1;
    uint64_t    wal_bytes_after = 0;
};

std::expected<WalCheckpoint, std::string> checkpoint_db(const std::string& db,
                                                        uint64_t busy_timeout_ms) {
    WalCheckpoint out;
    out.db = db;
    sqlite3* h = nullptr;
    if (sqlite3_open_v2(db.c_str(), &h, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK) {
        const std::string why = h != nullptr ? sqlite3_errmsg(h) : "open-failed";
        if (h != nullptr) sqlite3_close(h);
        return std::unexpected("NODATA:db-open-failed:" + db + ":" + why);
    }
    sqlite3_busy_timeout(h, static_cast<int>(busy_timeout_ms > 60000 ? 60000 : busy_timeout_ms));
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(h, "PRAGMA wal_checkpoint(TRUNCATE);", -1, &st, nullptr) != SQLITE_OK) {
        const std::string why = sqlite3_errmsg(h);
        sqlite3_close(h);
        return std::unexpected("NODATA:wal-checkpoint-prepare:" + db + ":" + why);
    }
    const int step = sqlite3_step(st);
    if (step == SQLITE_ROW) {
        out.busy         = sqlite3_column_int(st, 0);
        out.log_frames   = sqlite3_column_int(st, 1);
        out.checkpointed = sqlite3_column_int(st, 2);
    } else if (step != SQLITE_DONE) {
        const std::string why = sqlite3_errmsg(h);
        sqlite3_finalize(st);
        sqlite3_close(h);
        return std::unexpected("NODATA:wal-checkpoint-step:" + db + ":" + why);
    }
    sqlite3_finalize(st);
    sqlite3_close(h);
    if (out.busy != 0) return std::unexpected("RED:wal-checkpoint-busy:" + db);
    if (out.log_frames >= 0 && out.checkpointed != out.log_frames) {
        return std::unexpected("RED:wal-checkpoint-incomplete:" + db);
    }
    std::error_code ec;
    const std::string wal = db + "-wal";
    if (std::filesystem::is_regular_file(wal, ec)) {
        out.wal_bytes_after = static_cast<uint64_t>(std::filesystem::file_size(wal, ec));
        if (ec) out.wal_bytes_after = UINT64_MAX; /* NODATA:unreadable */
    }
    if (out.wal_bytes_after != 0) return std::unexpected("RED:wal-not-truncated:" + db);
    return out;
}

/* One per-node handoff entry. A known deadline is written as an exact decimal
 * integer plus its canonical text witness; an unknown deadline is a typed
 * NODATA string and NO numeric field, so a consumer can never mistake it for
 * 0. */
std::string handoff_node_json(const cyber::dev::ParkedNode& n) {
    std::ostringstream o;
    o << "{\"node_id\":\"" << cyber::detail::json_escape(n.node_id) << "\""
      << ",\"project_id\":\"" << cyber::detail::json_escape(n.project_id) << "\""
      << ",\"cycles_used\":" << n.cycles_used;
    if (n.sla_known && n.sla_deadline_ns != 0) {
        o << ",\"sla_deadline_ns\":" << n.sla_deadline_ns
          << ",\"sla_deadline_ns_text\":\"" << n.sla_deadline_ns << "\"";
    } else {
        const std::string reason =
            n.sla_reason.empty() ? std::string("NODATA:sla-unset") : n.sla_reason;
        o << ",\"sla\":\"" << cyber::detail::json_escape(reason) << "\"";
    }
    o << "}";
    return o.str();
}

/* The registry is authoritative; ids that only appear in the legacy
 * checkpoint list are added with the checkpoint's project-wide values (and a
 * typed NODATA deadline when that value is unset) so nothing in flight is
 * silently dropped from the handoff. */
std::vector<cyber::dev::ParkedNode> merged_parked_nodes(const HandoffCheckpoint& c) {
    std::vector<cyber::dev::ParkedNode> nodes = cyber::dev::parked_nodes();
    for (const std::string& id : c.parked_node_ids) {
        bool seen = false;
        for (const auto& n : nodes) {
            if (n.node_id == id) {
                seen = true;
                break;
            }
        }
        if (seen) continue;
        cyber::dev::ParkedNode n;
        n.node_id     = id;
        n.project_id  = c.active_project_id;
        n.cycles_used = c.cycles_used;
        n.sla_known   = c.sla_deadline_ns != 0;
        n.sla_deadline_ns = c.sla_deadline_ns;
        n.sla_reason  = "NODATA:sla-unset";
        nodes.push_back(std::move(n));
    }
    return nodes;
}

std::string handoff_nodes_json(const std::vector<cyber::dev::ParkedNode>& nodes) {
    std::ostringstream o;
    o << ",\"nodes\":[";
    for (std::size_t i = 0; i < nodes.size(); ++i) {
        if (i != 0) o << ",";
        o << handoff_node_json(nodes[i]);
    }
    o << "]";
    return o.str();
}

std::string handoff_body(const HandoffCheckpoint& c, const std::string& extra) {
    std::ostringstream o;
    o << "{\"schema\":\"cyber.upgrade.handoff.v1\""
      << ",\"created_ts_ns\":" << cyber::core::now_ns()
      << ",\"active_project_id\":\"" << cyber::detail::json_escape(c.active_project_id) << "\""
      << ",\"active_dag_id\":\"" << cyber::detail::json_escape(c.active_dag_id) << "\""
      << ",\"parked_node_ids\":[";
    for (std::size_t i = 0; i < c.parked_node_ids.size(); ++i) {
        if (i != 0) o << ",";
        o << "\"" << cyber::detail::json_escape(c.parked_node_ids[i]) << "\"";
    }
    o << "]"
      << ",\"lkg_backup_dir\":\"" << cyber::detail::json_escape(c.lkg_backup_dir) << "\""
      << ",\"candidate_sha256\":\"" << cyber::detail::json_escape(c.candidate_sha256) << "\""
      << ",\"sla_deadline_ns\":" << c.sla_deadline_ns
      << ",\"cycles_used\":" << c.cycles_used
      << ",\"pending_canary\":" << (c.pending_canary ? "true" : "false")
      << extra
      << "}";
    return o.str();
}

} // namespace

/* Explicit-input form: db paths and ring are supplied by the caller. */
std::expected<HandoffCheckpoint, std::string> drain_and_checkpoint(
    const std::filesystem::path& upgrade_dir, const DrainInputs& in, uint64_t drain_timeout_ms) {
    const auto t0 = std::chrono::steady_clock::now();
    const auto deadline = t0 + std::chrono::milliseconds(drain_timeout_ms);

    /* 1. Pause admissions and park in-flight work, bounded by the timeout. */
    if (in.quiesce) {
        bool parked = false;
        for (;;) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) break;
            const uint64_t remaining = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            if (in.quiesce(remaining)) {
                parked = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        if (!parked) return std::unexpected("NODATA:drain-timeout");
    }

    /* 2. PRAGMA wal_checkpoint(TRUNCATE) on every open DB. A busy/incomplete
     *    checkpoint is a refusal, never a silent partial drain. */
    std::vector<WalCheckpoint> checkpoints;
    for (const std::string& db : in.db_paths) {
        if (db.empty()) continue;
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return std::unexpected("NODATA:drain-timeout:wal-checkpoint");
        const uint64_t remaining = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        auto cp = checkpoint_db(db, remaining);
        if (!cp) return std::unexpected(cp.error());
        checkpoints.push_back(*cp);
    }

    /* 3. Flush the SPSC ring: a seq_cst fence publishes every frame pushed
     *    before this point; head/tail are recorded so the resumed daemon can
     *    prove where it resumed. */
    std::string spsc_json;
    if (in.spsc_ring != nullptr) {
#if defined(__SANITIZE_THREAD__)
        /* GCC's TSan instrumentation does not support atomic_thread_fence
         * (-Werror=tsan). The ring's head/tail operations are still instrumented
         * atomics and the loads below are acquire, so TSan keeps the exact
         * happens-before edges; keep a compiler barrier for ordering. */
        std::atomic_signal_fence(std::memory_order_seq_cst);
#else
        std::atomic_thread_fence(std::memory_order_seq_cst);
#endif
        const uint64_t head = in.spsc_ring->head.load(std::memory_order_acquire);
        const uint64_t tail = in.spsc_ring->tail.load(std::memory_order_acquire);
        std::ostringstream o;
        o << ",\"spsc\":{\"flushed\":true,\"head\":" << head << ",\"tail\":" << tail << "}";
        spsc_json = o.str();
    } else {
        spsc_json = ",\"spsc\":{\"flushed\":false,\"reason\":\"NODATA:ring-not-attached\"}";
    }

    std::string wal_json;
    {
        std::ostringstream o;
        o << ",\"wal_checkpoints\":[";
        for (std::size_t i = 0; i < checkpoints.size(); ++i) {
            if (i != 0) o << ",";
            o << "{\"db\":\"" << cyber::detail::json_escape(checkpoints[i].db)
              << "\",\"busy\":" << checkpoints[i].busy
              << ",\"log_frames\":" << checkpoints[i].log_frames
              << ",\"checkpointed\":" << checkpoints[i].checkpointed
              << ",\"wal_bytes_after\":" << checkpoints[i].wal_bytes_after << "}";
        }
        o << "]";
        wal_json = o.str();
    }

    /* 4. Atomic .cyber/upgrade/handoff.json. If anything above failed we never
     *    reach this write, so the previous handoff stays byte-identical. */
    HandoffCheckpoint cp = in.checkpoint;
    const std::vector<cyber::dev::ParkedNode> nodes = merged_parked_nodes(cp);
    cp.parked_node_ids.clear();
    for (const auto& n : nodes) cp.parked_node_ids.push_back(n.node_id);
    const std::string body =
        handoff_body(cp, spsc_json + wal_json + handoff_nodes_json(nodes));
    cp.handoff_sha256 = cyber::core::sha256_hex(body);
    const std::string text =
        "{\"handoff_sha256\":\"" + cp.handoff_sha256 + "\"," + body.substr(1);
    std::string err;
    if (!cyber::detail::atomic_write_file((upgrade_dir / "handoff.json").string(), text, &err)) {
        return std::unexpected("EIO:handoff-write:" + err);
    }
    /* The handoff now owns the parked set; a later drain must not resurrect
     * stale nodes from this process. A refused drain above never clears it. */
    cyber::dev::clear_parked_nodes();
    return cp;
}

/* Convenience form from Plan 30 §6.9: reads .cyber/upgrade/state.json for the
 * DB list, SPSC ring path and parked-node bookkeeping. */
std::expected<HandoffCheckpoint, std::string> drain_and_checkpoint(
    const std::filesystem::path& upgrade_dir, uint64_t drain_timeout_ms) {
    DrainInputs in;
    std::string text;
    const std::string state_path = (upgrade_dir / "state.json").string();
    if (read_text_file(state_path, &text)) {
        const cyber::json::ParseResult parsed = cyber::json::parse(text);
        if (!parsed.ok) return std::unexpected("NODATA:state-json-invalid");
        const cyber::json::Value& root = parsed.value;
        std::string control_db;
        if (!cyber::json::read_strings(root, "db_paths", &in.db_paths)) {
            if (cyber::json::read_string(root, "control_db", &control_db)) {
                in.db_paths.push_back(control_db);
            }
        }
        (void)cyber::json::read_string(root, "active_project_id", &in.checkpoint.active_project_id);
        (void)cyber::json::read_string(root, "active_dag_id", &in.checkpoint.active_dag_id);
        (void)cyber::json::read_strings(root, "parked_node_ids", &in.checkpoint.parked_node_ids);
        (void)cyber::json::read_string(root, "lkg_backup_dir", &in.checkpoint.lkg_backup_dir);
        (void)cyber::json::read_string(root, "candidate_sha256", &in.checkpoint.candidate_sha256);
        bool pending = in.checkpoint.pending_canary;
        if (cyber::json::read_bool(root, "pending_canary", &pending)) {
            in.checkpoint.pending_canary = pending;
        }
        (void)cyber::detail::json_raw_u64(text, "sla_deadline_ns", &in.checkpoint.sla_deadline_ns);
        (void)cyber::detail::json_raw_u64(text, "cycles_used", &in.checkpoint.cycles_used);

        std::string ring_path;
        if (cyber::json::read_string(root, "spsc_ring_path", &ring_path) && !ring_path.empty()) {
            void* ring_ptr = nullptr;
            uint64_t ring_bytes = 0;
            if (cyber_shm_attach(ring_path.c_str(), &ring_ptr, &ring_bytes) != 0 ||
                ring_ptr == nullptr) {
                return std::unexpected("NODATA:spsc-attach-failed:" + ring_path);
            }
            in.spsc_ring = static_cast<CyberSpscRing*>(ring_ptr);
            auto res = drain_and_checkpoint(upgrade_dir, in, drain_timeout_ms);
            (void)cyber_shm_detach(ring_ptr, ring_bytes);
            return res;
        }
    }
    return drain_and_checkpoint(upgrade_dir, in, drain_timeout_ms);
}

} // namespace cyber::upgrade

/* ==========================================================================
 * U09 per-node handoff: the in-flight registry and the lossless resume.
 *
 * The resume validates the whole hash-bound handoff before adopting anything:
 * a missing/truncated field is a typed refusal, never a best-effort guess. It
 * deliberately does NOT fall back to the project-wide sla_deadline_ns - a
 * legacy handoff without the per-node array is `NODATA:handoff-nodes-absent`.
 * ========================================================================== */
namespace cyber::dev {

namespace {

std::mutex& node_registry_mu() {
    static std::mutex mu;
    return mu;
}

std::vector<ParkedNode>& node_registry() {
    static std::vector<ParkedNode> nodes;
    return nodes;
}

uint64_t wall_now_ns() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

/* Exact decimal u64 at `pos`: no sign, fraction, exponent or overflow. A
 * token the generic double parser would round is rejected here instead. */
bool raw_u64_at(std::string_view text, std::size_t pos, uint64_t* out) {
    if (pos >= text.size() || text[pos] < '0' || text[pos] > '9') return false;
    uint64_t v = 0;
    std::size_t digits = 0;
    while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
        const uint64_t d = static_cast<uint64_t>(text[pos] - '0');
        if (v > (UINT64_MAX - d) / 10) return false;
        v = v * 10 + d;
        ++pos;
        ++digits;
    }
    if (digits == 0) return false;
    /* A number must end at a JSON delimiter: `123abc` is malformed, not 123. */
    if (pos < text.size() && text[pos] != ',' && text[pos] != '}' && text[pos] != ']' &&
        text[pos] != ' ' && text[pos] != '\t' && text[pos] != '\r' && text[pos] != '\n') {
        return false;
    }
    *out = v;
    return true;
}

bool raw_u64_field(std::string_view obj, std::string_view key, uint64_t* out) {
    std::size_t pos = 0;
    if (!cyber::detail::scan_key(obj, key, &pos)) return false;
    return raw_u64_at(obj, pos, out);
}

/* Minimal JSON string reader for our own writer's output (escapes decoded). */
bool raw_string_field(std::string_view obj, std::string_view key, std::string* out) {
    std::size_t pos = 0;
    if (!cyber::detail::scan_key(obj, key, &pos)) return false;
    if (pos >= obj.size() || obj[pos] != '"') return false;
    ++pos;
    std::string v;
    while (pos < obj.size()) {
        const char c = obj[pos++];
        if (c == '"') {
            *out = std::move(v);
            return true;
        }
        if (c != '\\') {
            v.push_back(c);
            continue;
        }
        if (pos >= obj.size()) return false;
        switch (obj[pos++]) {
            case '"': v.push_back('"'); break;
            case '\\': v.push_back('\\'); break;
            case '/': v.push_back('/'); break;
            case 'n': v.push_back('\n'); break;
            case 'r': v.push_back('\r'); break;
            case 't': v.push_back('\t'); break;
            default: return false;
        }
    }
    return false;
}

/* The `[...]` value of `key`, string-aware so a bracket in an id is inert. */
bool bracket_array_text(const std::string& text, std::string_view key, std::string* out) {
    std::size_t pos = 0;
    if (!cyber::detail::scan_key(text, key, &pos)) return false;
    if (pos >= text.size() || text[pos] != '[') return false;
    const std::size_t start = pos;
    int depth = 0;
    bool in_str = false;
    bool esc = false;
    for (std::size_t i = pos; i < text.size(); ++i) {
        const char c = text[i];
        if (in_str) {
            if (esc) {
                esc = false;
            } else if (c == '\\') {
                esc = true;
            } else if (c == '"') {
                in_str = false;
            }
            continue;
        }
        if (c == '"') {
            in_str = true;
        } else if (c == '[' || c == '{') {
            ++depth;
        } else if (c == ']' || c == '}') {
            --depth;
            if (depth == 0) {
                *out = text.substr(start, i - start + 1);
                return true;
            }
        }
    }
    return false;
}

/* Top-level objects of a `[ {...}, {...} ]` array. */
std::vector<std::string> split_objects(const std::string& arr) {
    std::vector<std::string> out;
    int depth = 0;
    bool in_str = false;
    bool esc = false;
    std::size_t start = std::string::npos;
    for (std::size_t i = 0; i < arr.size(); ++i) {
        const char c = arr[i];
        if (in_str) {
            if (esc) {
                esc = false;
            } else if (c == '\\') {
                esc = true;
            } else if (c == '"') {
                in_str = false;
            }
            continue;
        }
        if (c == '"') {
            in_str = true;
        } else if (c == '[') {
            ++depth;
        } else if (c == '{') {
            if (depth == 1) start = i;
            ++depth;
        } else if (c == '}') {
            --depth;
            if (depth == 1 && start != std::string::npos) {
                out.push_back(arr.substr(start, i - start + 1));
                start = std::string::npos;
            }
        } else if (c == ']') {
            --depth;
        }
    }
    return out;
}

/* ---- crash-consistent resume journal ------------------------------------ */

std::string read_whole_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

std::vector<std::string> journal_lines(const std::string& path) {
    const std::string text = read_whole_file(path);
    std::vector<std::string> lines;
    std::size_t at = 0;
    while (at < text.size()) {
        std::size_t nl = text.find('\n', at);
        if (nl == std::string::npos) nl = text.size();
        if (nl > at) lines.push_back(text.substr(at, nl - at));
        at = nl + 1;
    }
    return lines;
}

/* Append one durable row. atomic_write_file fsyncs the file and its directory,
 * so a SIGKILL after this returns can never lose the row. */
bool journal_append(const std::string& path, const std::string& row, std::string* err) {
    std::string text = read_whole_file(path);
    if (!text.empty() && text.back() != '\n') text.push_back('\n');
    text += row;
    if (text.empty() || text.back() != '\n') text.push_back('\n');
    return cyber::detail::atomic_write_file(path, text, err);
}

std::mutex& crash_hook_mu() {
    static std::mutex mu;
    return mu;
}

ResumeCrashHook& crash_hook_slot() {
    static ResumeCrashHook hook;
    return hook;
}

void fire_crash_hook(ResumeCrashStage stage, std::size_t ordinal,
                     const std::string& node_id) {
    ResumeCrashHook hook;
    {
        std::lock_guard<std::mutex> lock(crash_hook_mu());
        hook = crash_hook_slot();
    }
    if (hook) hook(stage, ordinal, node_id);
}

} // namespace

void set_resume_crash_hook(ResumeCrashHook hook) {
    std::lock_guard<std::mutex> lock(crash_hook_mu());
    crash_hook_slot() = std::move(hook);
}

void clear_resume_crash_hook() {
    std::lock_guard<std::mutex> lock(crash_hook_mu());
    crash_hook_slot() = nullptr;
}

const char* resume_crash_stage_name(ResumeCrashStage stage) noexcept {
    switch (stage) {
        case ResumeCrashStage::IntentPersisted: return "intent-persisted";
        case ResumeCrashStage::NodeAdopted: return "node-adopted";
        case ResumeCrashStage::ReceiptPersisted: return "receipt-persisted";
        case ResumeCrashStage::ProgressPersisted: return "progress-persisted";
    }
    return "unknown";
}

void park_node(ParkedNode node) {
    std::lock_guard<std::mutex> lock(node_registry_mu());
    node_registry().push_back(std::move(node));
}

void clear_parked_nodes() {
    std::lock_guard<std::mutex> lock(node_registry_mu());
    node_registry().clear();
}

std::vector<ParkedNode> parked_nodes() {
    std::lock_guard<std::mutex> lock(node_registry_mu());
    return node_registry();
}

ResumeNodesResult resume_handoff_nodes(
    const std::string& upgrade_dir,
    const std::function<bool(const ParkedNode&)>& adopt,
    const ResumePolicy& policy) {
    ResumeNodesResult res;
    const std::string path =
        (std::filesystem::path(upgrade_dir) / "handoff.json").string();
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        res.reason = "NODATA:no-handoff";
        return res;
    }
    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());

    /* 1. The hash binds the whole body: a torn/edited handoff is refused
     *    before any field is trusted. */
    constexpr const char* kKey = "\"handoff_sha256\":\"";
    const std::size_t key_at = text.find(kKey);
    if (key_at == std::string::npos) {
        res.reason = "NODATA:handoff-corrupt:hash-absent";
        return res;
    }
    const std::size_t begin = key_at + std::char_traits<char>::length(kKey);
    if (text.size() < begin + 65 || text[begin + 64] != '"') {
        res.reason = "NODATA:handoff-corrupt:hash-malformed";
        return res;
    }
    res.handoff_sha256 = text.substr(begin, 64);
    const std::size_t comma = text.find(',', begin + 65);
    if (comma == std::string::npos) {
        res.reason = "NODATA:handoff-corrupt:body-absent";
        return res;
    }
    if (cyber::core::sha256_hex("{" + text.substr(comma + 1)) != res.handoff_sha256) {
        res.reason = "NODATA:handoff-corrupt:hash-mismatch";
        return res;
    }

    /* 2. The per-node array must be present; a legacy handoff is never
     *    silently upgraded from the project-wide fields. */
    std::string arr;
    if (!bracket_array_text(text, "nodes", &arr)) {
        res.reason = "NODATA:handoff-nodes-absent";
        return res;
    }
    const std::vector<std::string> entries = split_objects(arr);
    std::string compact = arr;
    compact.erase(std::remove_if(compact.begin(), compact.end(),
                                 [](unsigned char c) { return std::isspace(c) != 0; }),
                  compact.end());
    if (entries.empty() && compact != "[]") {
        res.reason = "NODATA:handoff-corrupt:nodes-malformed";
        return res;
    }

    /* 3. Validate every entry losslessly before adopting anything. */
    std::vector<ParkedNode> nodes;
    for (const std::string& e : entries) {
        ParkedNode n;
        if (!raw_string_field(e, "node_id", &n.node_id) || n.node_id.empty()) {
            res.reason = "NODATA:handoff-node-lossy:node-id-absent";
            return res;
        }
        if (!raw_string_field(e, "project_id", &n.project_id)) {
            res.reason = "NODATA:handoff-node-lossy:" + n.node_id + ":project-id-absent";
            return res;
        }
        if (!raw_u64_field(e, "cycles_used", &n.cycles_used)) {
            res.reason = "NODATA:handoff-node-lossy:" + n.node_id + ":cycles-used-absent";
            return res;
        }
        std::size_t sla_at = 0;
        if (cyber::detail::scan_key(e, "sla_deadline_ns", &sla_at)) {
            uint64_t deadline = 0;
            if (!raw_u64_at(e, sla_at, &deadline)) {
                res.reason =
                    "NODATA:handoff-node-lossy:" + n.node_id + ":sla-deadline-malformed";
                return res;
            }
            std::string witness;
            if (!raw_string_field(e, "sla_deadline_ns_text", &witness)) {
                res.reason =
                    "NODATA:handoff-node-lossy:" + n.node_id + ":sla-deadline-witness-absent";
                return res;
            }
            if (witness != std::to_string(deadline)) {
                /* The number and its canonical text disagree: the value was
                 * rounded or truncated somewhere in the handoff. */
                res.reason =
                    "NODATA:handoff-node-lossy:" + n.node_id + ":sla-deadline-truncated";
                return res;
            }
            n.sla_known = true;
            n.sla_deadline_ns = deadline;
        } else {
            std::string reason;
            if (!raw_string_field(e, "sla", &reason) || reason.rfind("NODATA:", 0) != 0) {
                res.reason = "NODATA:handoff-node-lossy:" + n.node_id + ":sla-absent";
                return res;
            }
            n.sla_known = false;
            n.sla_reason = reason;
        }
        for (const ParkedNode& prev : nodes) {
            if (prev.node_id == n.node_id) {
                res.reason = "NODATA:handoff-node-duplicate:" + n.node_id;
                return res;
            }
        }
        nodes.push_back(std::move(n));
    }

    if (!adopt) {
        res.reason = "NODATA:resume-executor-not-configured";
        return res;
    }

    /* 4. Classify each node from the durable journals before any side effect:
     *    receipt => done; intent without receipt => uncertain; neither =>
     *    not-started. A corrupt journal line is ignored by field (it can only
     *    make a node look not-started, which the intent-before-adopt rule then
     *    re-journals); a node is never classified done without a receipt. */
    const std::filesystem::path intents_path =
        std::filesystem::path(upgrade_dir) / "resume_node_intents.jsonl";
    const std::filesystem::path receipts_path =
        std::filesystem::path(upgrade_dir) / "resume_node_receipts.jsonl";
    res.intent_path = intents_path.string();
    std::set<std::string> intended;
    std::set<std::string> receipted;
    for (const std::string& line : journal_lines(intents_path.string())) {
        std::string sha, id;
        if (raw_string_field(line, "handoff_sha256", &sha) && sha == res.handoff_sha256 &&
            raw_string_field(line, "node_id", &id) && !id.empty()) {
            intended.insert(id);
        }
    }
    for (const std::string& line : journal_lines(receipts_path.string())) {
        std::string sha, id;
        if (raw_string_field(line, "handoff_sha256", &sha) && sha == res.handoff_sha256 &&
            raw_string_field(line, "node_id", &id) && !id.empty()) {
            receipted.insert(id);
        }
    }
    if (std::filesystem::exists(receipts_path)) res.receipt_path = receipts_path.string();

    /* 5. Adopt in handoff order. A node without a deadline is adopted as a
     *    typed NODATA and never blocks a node that has one. */
    std::size_t ordinal = 0;
    for (const ParkedNode& n : nodes) {
        ++ordinal;
        if (receipted.count(n.node_id) != 0) {
            res.already_adopted.push_back(n.node_id);
            if (policy.on_committed && !policy.on_committed(n)) {
                res.reason = "EIO:resume-progress-mirror:" + n.node_id;
                return res;
            }
            continue;
        }
        if (intended.count(n.node_id) != 0) {
            if (!policy.adopt_is_idempotent) {
                res.uncertain_node_ids.push_back(n.node_id);
                res.reason = "NODATA:resume-node-uncertain:" + n.node_id;
                return res;
            }
            /* Explicit idempotent re-adopt: fall through to a fresh intent. */
        }

        std::ostringstream intent;
        intent << "{\"schema\":\"cyber.upgrade.resume_intent.v1\""
               << ",\"handoff_sha256\":\"" << res.handoff_sha256 << "\""
               << ",\"node_id\":\"" << cyber::detail::json_escape(n.node_id) << "\""
               << ",\"intent\":\"adopt\""
               << ",\"adopted_at_ns\":" << wall_now_ns() << "}";
        std::string err;
        if (!journal_append(intents_path.string(), intent.str(), &err)) {
            res.reason = "EIO:resume-intent-write:" + err;
            return res;
        }
        intended.insert(n.node_id);
        fire_crash_hook(ResumeCrashStage::IntentPersisted, ordinal, n.node_id);

        if (!adopt(n)) {
            /* The intent row stays: the next run must treat this node as
             * uncertain, not re-run it blindly. */
            res.reason = "RED:resume-node-failed:" + n.node_id;
            return res;
        }
        fire_crash_hook(ResumeCrashStage::NodeAdopted, ordinal, n.node_id);

        ResumedNode rn;
        rn.node_id = n.node_id;
        rn.project_id = n.project_id;
        rn.cycles_used = n.cycles_used;
        rn.sla_known = n.sla_known && n.sla_deadline_ns != 0;
        rn.sla_deadline_ns = n.sla_deadline_ns;
        rn.sla_reason = n.sla_reason;
        rn.resumed_at_ns = wall_now_ns();
        std::ostringstream body;
        body << "{\"schema\":\"cyber.upgrade.resume_node.v1\""
             << ",\"handoff_sha256\":\"" << res.handoff_sha256 << "\""
             << ",\"node_id\":\"" << cyber::detail::json_escape(rn.node_id) << "\""
             << ",\"project_id\":\"" << cyber::detail::json_escape(rn.project_id) << "\""
             << ",\"cycles_used\":" << rn.cycles_used;
        if (rn.sla_known) {
            body << ",\"sla_deadline_ns\":" << rn.sla_deadline_ns;
        } else {
            body << ",\"sla_deadline_ns\":\""
                 << cyber::detail::json_escape(
                        rn.sla_reason.empty() ? std::string("NODATA:sla-unset")
                                              : rn.sla_reason)
                 << "\"";
        }
        body << ",\"resumed_at_ns\":" << rn.resumed_at_ns << "}";
        const std::string b = body.str();
        rn.sha256 = cyber::core::sha256_hex(b);
        const std::string row = b.substr(0, b.size() - 1) + ",\"sha256\":\"" + rn.sha256 + "\"}\n";
        if (!journal_append(receipts_path.string(), row, &err)) {
            res.reason = "EIO:resume-receipt-write:" + err;
            return res;
        }
        receipted.insert(n.node_id);
        res.receipt_path = receipts_path.string();
        res.resumed.push_back(std::move(rn));
        fire_crash_hook(ResumeCrashStage::ReceiptPersisted, ordinal, n.node_id);

        if (policy.on_committed && !policy.on_committed(n)) {
            res.reason = "EIO:resume-progress-mirror:" + n.node_id;
            return res;
        }
        fire_crash_hook(ResumeCrashStage::ProgressPersisted, ordinal, n.node_id);
    }
    res.ok = true;
    res.reason = "OK:resumed";
    return res;
}

} // namespace cyber::dev
