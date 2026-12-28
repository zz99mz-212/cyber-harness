#include "cyber/code_reply_verifier.hpp"

#include "cyber/child_env.hpp"
#include "cyber/core.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <filesystem>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

extern char** environ;

namespace cyber::control {
namespace {

constexpr std::size_t kMaxCompilerOutput = 16u * 1024u;

bool is_ascii_space(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

char ascii_lower(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return static_cast<char>(c - 'A' + 'a');
    return c;
}

std::string_view trim_view(std::string_view s) noexcept {
    while (!s.empty() && is_ascii_space(s.front())) s.remove_prefix(1);
    while (!s.empty() && is_ascii_space(s.back())) s.remove_suffix(1);
    return s;
}

std::string lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) out.push_back(ascii_lower(c));
    return out;
}

bool is_cpp_info_token(std::string_view info) noexcept {
    info = trim_view(info);
    if (info.empty()) return false;
    std::size_t end = 0;
    while (end < info.size() && !is_ascii_space(info[end])) ++end;
    const std::string token = lower_ascii(info.substr(0, end));
    return token == "cpp" || token == "c++" || token == "cxx" || token == "cc";
}

/* Deterministic scanner for Markdown fenced code blocks.  Returns only the
 * C++ bodies in reply order.  Unclosed fences are discarded.
 *
 * Integration note: the conversation layer renders an ungrounded model reply
 * as "<CLASS>: <body>" where CLASS is one of FACT/INFERENCE/HYPOTHESIS/NODATA.
 * A fence may therefore begin on the same line right after that label (e.g.
 * "HYPOTHESIS: ```cpp"). The label is skipped only for an opening fence; the
 * receipt still binds the unmodified reply bytes. */
std::size_t render_label_prefix_len(std::string_view s) noexcept {
    static constexpr const char* kLabels[] = {"fact:", "inference:", "hypothesis:", "nodata:"};
    const std::string lower = lower_ascii(s.substr(0, std::min<std::size_t>(s.size(), 16)));
    for (const char* label : kLabels) {
        const std::size_t n = std::strlen(label);
        if (lower.size() >= n && lower.compare(0, n, label) == 0) {
            std::size_t p = n;
            while (p < s.size() && (s[p] == ' ' || s[p] == '\t')) ++p;
            return p;
        }
    }
    return 0;
}

std::vector<std::string> extract_cpp_blocks(std::string_view reply) {
    std::vector<std::string> blocks;
    bool        in_fence = false;
    char        fence_char = 0;
    std::size_t fence_len = 0;
    bool        want_block = false;
    std::string body;

    std::size_t pos = 0;
    while (pos <= reply.size()) {
        const std::size_t nl = reply.find('\n', pos);
        const std::size_t end = (nl == std::string_view::npos) ? reply.size() : nl;
        std::string_view line = reply.substr(pos, end - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        if (nl == std::string_view::npos) {
            pos = reply.size() + 1;
        } else {
            pos = nl + 1;
        }

        /* Count up to 3 leading spaces (a 4th space disqualifies a fence). */
        std::size_t lead = 0;
        while (lead < line.size() && lead < 4 && line[lead] == ' ') ++lead;
        const bool fence_indent_ok = lead <= 3 && lead < line.size();

        if (!in_fence) {
            if (!fence_indent_ok) continue;
            std::size_t fence_pos = lead;
            if (line[fence_pos] != '`' && line[fence_pos] != '~') {
                const std::size_t label_len = render_label_prefix_len(line.substr(fence_pos));
                if (label_len == 0) continue;
                fence_pos += label_len;
                if (fence_pos >= line.size()) continue;
            }
            const char c = line[fence_pos];
            if (c != '`' && c != '~') continue;
            std::size_t run = 0;
            while (fence_pos + run < line.size() && line[fence_pos + run] == c) ++run;
            if (run < 3) continue;
            const std::string_view rest = line.substr(fence_pos + run);
            if (c == '`' && rest.find('`') != std::string_view::npos) continue;
            in_fence = true;
            fence_char = c;
            fence_len = run;
            want_block = is_cpp_info_token(rest);
            body.clear();
            continue;
        }

        /* Inside a fence: check for closing fence. */
        bool closing = false;
        if (fence_indent_ok && line[lead] == fence_char) {
            std::size_t run = 0;
            while (lead + run < line.size() && line[lead + run] == fence_char) ++run;
            if (run >= fence_len) {
                bool only_ws = true;
                for (std::size_t k = lead + run; k < line.size(); ++k) {
                    if (!is_ascii_space(line[k])) {
                        only_ws = false;
                        break;
                    }
                }
                if (only_ws) closing = true;
            }
        }
        if (closing) {
            if (want_block) blocks.push_back(body);
            in_fence = false;
            want_block = false;
            body.clear();
            continue;
        }
        if (want_block) {
            body.append(line.data(), line.size());
            body.push_back('\n');
        }
    }
    /* Unclosed fence: deliberately discarded, never compiled. */
    return blocks;
}

bool write_all_file(const std::string& path, std::string_view data) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    std::size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            return false;
        }
        if (n == 0) {
            ::close(fd);
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    return ::close(fd) == 0;
}

struct TempDir {
    std::string path;
    ~TempDir() {
        if (!path.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    }
    TempDir() = default;
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
};

void replace_all(std::string& s, std::string_view from, std::string_view to) {
    if (from.empty()) return;
    std::size_t at = 0;
    while ((at = s.find(from, at)) != std::string::npos) {
        s.replace(at, from.size(), to.data(), to.size());
        at += to.size();
    }
}

/* Remove the random per-call temp directory from diagnostics so stored output
 * and receipts are deterministic across repeated identical inputs. */
std::string normalize_output(std::string raw, const std::string& dir_path) {
    if (!dir_path.empty()) {
        replace_all(raw, dir_path + "/", "");
        replace_all(raw, dir_path, "<scratch>");
    }
    return raw;
}

void append_bounded(std::string& dst, std::string_view text) {
    if (dst.size() >= kMaxCompilerOutput) return;
    const std::size_t room = kMaxCompilerOutput - dst.size();
    const std::size_t n = std::min(room, text.size());
    dst.append(text.data(), n);
}

struct SpawnOutcome {
    bool        spawned = false;
    bool        timed_out = false;
    bool        signaled = false;
    int         spawn_errno = 0;
    int         exit_code = 0;
    std::string output;
};

/* Run `<compiler> -std=c++23 -fsyntax-only -x c++ <file_path>` without a shell.
 * Captures stdout+stderr bounded to kMaxCompilerOutput, enforces timeout_ms in
 * a private process group, closes the pipe and reaps the child. */
void run_compiler(const std::string& compiler,
                  const std::string& file_path,
                  int timeout_ms,
                  SpawnOutcome& out) {
    if (compiler.empty()) {
        out.spawn_errno = ENOENT;
        return;
    }
    const int effective_timeout = std::max(1, timeout_ms);

    int fds[2] = {-1, -1};
    if (::pipe(fds) != 0) {
        out.spawn_errno = errno;
        return;
    }
    (void)::fcntl(fds[0], F_SETFD, FD_CLOEXEC);
    (void)::fcntl(fds[1], F_SETFD, FD_CLOEXEC);

    posix_spawn_file_actions_t actions;
    int arc = ::posix_spawn_file_actions_init(&actions);
    if (arc != 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        out.spawn_errno = arc;
        return;
    }
    (void)::posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    (void)::posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
    (void)::posix_spawn_file_actions_adddup2(&actions, fds[1], STDERR_FILENO);
    (void)::posix_spawn_file_actions_addclose(&actions, fds[0]);
    (void)::posix_spawn_file_actions_addclose(&actions, fds[1]);

    posix_spawnattr_t attr;
    bool have_attr = false;
    arc = ::posix_spawnattr_init(&attr);
    if (arc == 0) {
        have_attr = true;
        short flags = 0;
        if (::posix_spawnattr_setpgroup(&attr, 0) == 0) {
            flags = static_cast<short>(POSIX_SPAWN_SETPGROUP);
        }
        (void)::posix_spawnattr_setflags(&attr, flags);
    }

    const std::string arg_std = "-std=c++23";
    const std::string arg_syntax = "-fsyntax-only";
    const std::string arg_lang_opt = "-x";
    const std::string arg_lang = "c++";
    std::vector<std::string> argv_strings = {
        compiler, arg_std, arg_syntax, arg_lang_opt, arg_lang, file_path};
    std::vector<char*> argv_ptrs;
    argv_ptrs.reserve(argv_strings.size() + 1);
    for (std::string& a : argv_strings) argv_ptrs.push_back(a.data());
    argv_ptrs.push_back(nullptr);

    const cyber::childenv::ChildEnv child_env(environ);
    pid_t pid = -1;
    const int spawn_rc = ::posix_spawnp(&pid, argv_strings[0].c_str(), &actions,
                                        have_attr ? &attr : nullptr, argv_ptrs.data(),
                                        child_env.data());
    if (have_attr) (void)::posix_spawnattr_destroy(&attr);
    (void)::posix_spawn_file_actions_destroy(&actions);

    if (spawn_rc != 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        out.spawn_errno = spawn_rc;
        return;
    }
    out.spawned = true;
    ::close(fds[1]);

    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(effective_timeout);
    const int flags = ::fcntl(fds[0], F_GETFL, 0);
    if (flags >= 0) (void)::fcntl(fds[0], F_SETFL, flags | O_NONBLOCK);

    std::string captured;
    captured.reserve(1024);
    bool eof = false;
    bool timed_out = false;
    while (!eof) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            timed_out = true;
            break;
        }
        const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        const int poll_ms = static_cast<int>(std::max<long long>(1, rem));
        struct pollfd pfd {};
        pfd.fd = fds[0];
        pfd.events = POLLIN;
        const int pr = ::poll(&pfd, 1, poll_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            timed_out = true;
            break;
        }
        char buf[4096];
        const ssize_t n = ::read(fds[0], buf, sizeof(buf));
        if (n > 0) {
            if (captured.size() < kMaxCompilerOutput) {
                const std::size_t room = kMaxCompilerOutput - captured.size();
                captured.append(buf, std::min(room, static_cast<std::size_t>(n)));
            }
        } else if (n == 0) {
            eof = true;
        } else if (errno == EINTR) {
            continue;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            continue;
        } else {
            break;
        }
    }
    ::close(fds[0]);

    int wstatus = 0;
    bool reaped = false;
    if (!timed_out) {
        for (;;) {
            const pid_t wr = ::waitpid(pid, &wstatus, WNOHANG);
            if (wr == pid) {
                reaped = true;
                break;
            }
            if (wr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (std::chrono::steady_clock::now() >= deadline) {
                timed_out = true;
                break;
            }
            struct timespec ts {};
            ts.tv_sec = 0;
            ts.tv_nsec = 2'000'000L; /* 2 ms poll */
            ::nanosleep(&ts, nullptr);
        }
    }

    if (timed_out) {
        (void)::kill(-pid, SIGKILL);
        (void)::kill(pid, SIGKILL);
        for (;;) {
            const pid_t wr = ::waitpid(pid, &wstatus, 0);
            if (wr < 0 && errno == EINTR) continue;
            break;
        }
        out.timed_out = true;
        out.signaled = true;
        out.exit_code = -1;
        captured += "\n[code_reply_verifier] compile timed out\n";
    } else if (reaped) {
        if (WIFEXITED(wstatus)) {
            out.exit_code = WEXITSTATUS(wstatus);
        } else if (WIFSIGNALED(wstatus)) {
            out.signaled = true;
            out.exit_code = 128 + WTERMSIG(wstatus);
        }
    } else {
        /* Reap failure/unexpected state: treat as failed execution. */
        out.signaled = true;
        out.exit_code = -1;
    }

    if (captured.size() > kMaxCompilerOutput) captured.resize(kMaxCompilerOutput);
    out.output = std::move(captured);
}

std::string compute_receipt(std::string_view reply,
                            const CodeReplyVerification& result,
                            const std::vector<std::string>& block_results) {
    const std::string counts = std::to_string(result.blocks_total) + "," +
                               std::to_string(result.blocks_passed) + "," +
                               std::to_string(result.blocks_failed);
    std::string per_block;
    for (std::size_t i = 0; i < block_results.size(); ++i) {
        if (i != 0) per_block.push_back(',');
        per_block += std::to_string(i);
        per_block.push_back(':');
        per_block += block_results[i];
    }
    const std::string_view domain = "code-reply-verifier-v1";
    const std::string_view status_view(result.status);
    const std::string_view counts_view(counts);
    const std::string_view per_view(per_block);
    const std::string_view output_view(result.compiler_output);
    const cyber::core::Sha256Digest digest = cyber::core::sha256_length_prefixed(
        {domain, reply, status_view, counts_view, per_view, output_view});
    return cyber::core::sha256_hex(digest);
}

} // namespace

CodeReplyVerification verify_fenced_cpp_reply(std::string_view reply,
                                              const std::string& scratch_root,
                                              const std::string& compiler,
                                              int timeout_ms) {
    CodeReplyVerification result;
    std::vector<std::string> block_results;

    try {
        const std::vector<std::string> blocks = extract_cpp_blocks(reply);
        result.blocks_total = blocks.size();
        if (blocks.empty()) {
            result.status = "NODATA:no-cpp-code-block";
        } else {
            const std::string base =
                scratch_root.empty() ? std::string("/tmp/opencode") : scratch_root;
            std::error_code ec;
            std::filesystem::create_directories(base, ec);
            if (ec) {
                result.status = "NODATA:scratch-unwritable";
            } else {
                static std::atomic<unsigned long long> counter{0};
                const unsigned long long seq =
                    counter.fetch_add(1, std::memory_order_relaxed);
                const std::filesystem::path base_path(base);
                const std::string dir_template =
                    (base_path / ("crv_" + std::to_string(static_cast<long long>(::getpid())) +
                                  "_" + std::to_string(seq) + "_XXXXXX"))
                        .string();
                std::vector<char> tmpl_buf(dir_template.begin(), dir_template.end());
                tmpl_buf.push_back('\0');
                char* made = ::mkdtemp(tmpl_buf.data());
                if (made == nullptr) {
                    result.status = "NODATA:scratch-unwritable";
                } else {
                    TempDir temp_dir_guard;
                    temp_dir_guard.path = made;

                    bool terminal = false;
                    for (std::size_t i = 0; i < blocks.size(); ++i) {
                        if (terminal) {
                            block_results.push_back("NOTRUN");
                            continue;
                        }
                        const std::string file_path =
                            (std::filesystem::path(temp_dir_guard.path) /
                             ("block_" + std::to_string(i) + ".cpp"))
                                .string();
                        if (!write_all_file(file_path, blocks[i])) {
                            result.status = "NODATA:scratch-write-failed";
                            block_results.push_back("NOTRUN");
                            terminal = true;
                            continue;
                        }
                        SpawnOutcome outcome;
                        run_compiler(compiler, file_path, timeout_ms, outcome);
                        if (!outcome.spawned) {
                            block_results.push_back("EXECFAIL");
                            result.status =
                                (outcome.spawn_errno == ENOENT || outcome.spawn_errno == ENOTDIR)
                                    ? "NODATA:compiler-unavailable"
                                    : "NODATA:compile-exec-failed";
                            terminal = true;
                            continue;
                        }
                        result.ran = true;
                        std::string normalized =
                            normalize_output(std::move(outcome.output), temp_dir_guard.path);
                        std::string outcome_label;
                        if (outcome.timed_out) {
                            outcome_label = "TIMEOUT";
                            ++result.blocks_failed;
                        } else if (!outcome.signaled && outcome.exit_code == 0) {
                            outcome_label = "PASS";
                            ++result.blocks_passed;
                        } else {
                            outcome_label = "FAIL";
                            ++result.blocks_failed;
                        }
                        block_results.push_back(outcome_label);
                        if (!normalized.empty()) {
                            /* Ensure the trailing newline before the next block
                             * header is preserved deterministically. */
                            if (normalized.back() != '\n') normalized.push_back('\n');
                            const std::string header = "block " + std::to_string(i) +
                                                       " (" + outcome_label + "):\n";
                            append_bounded(result.compiler_output, header);
                            append_bounded(result.compiler_output, normalized);
                        }
                    }

                    if (result.status.empty()) {
                        if (result.blocks_failed == 0 &&
                            result.blocks_passed == blocks.size()) {
                            result.passed = true;
                            result.status = "VERIFY:cpp-syntax-ok:" +
                                            std::to_string(result.blocks_passed) + "/" +
                                            std::to_string(result.blocks_total);
                        } else {
                            result.passed = false;
                            result.status = "NODATA:cpp-compile-failed:" +
                                            std::to_string(result.blocks_failed) + "/" +
                                            std::to_string(result.blocks_total);
                        }
                    }
                }
            }
        }
    } catch (...) {
        result.ran = false;
        result.passed = false;
        result.status = "NODATA:internal-error";
        result.compiler_output.clear();
        block_results.clear();
    }

    /* Normalise block_results length for receipt stability if an exception
     * fired mid-loop. */
    if (block_results.size() != result.blocks_total) {
        if (result.status == "NODATA:internal-error") {
            block_results.clear();
        } else {
            block_results.resize(result.blocks_total, "NOTRUN");
        }
    }

    try {
        result.receipt_sha256 = compute_receipt(reply, result, block_results);
    } catch (...) {
        result.receipt_sha256.clear();
    }
    return result;
}

} // namespace cyber::control
