#pragma once

/* ============================================================================
 * Zero-trust shell spawns (REQ-31-13).
 *
 * std::system() and popen() run a command through /bin/sh with the parent's
 * environment, so a parent's SKIP_* escape hatches are inherited by the child.
 * run_shell() posix_spawns /bin/sh with cyber::childenv::ChildEnv(environ):
 * exactly the SKIP_* entries are dropped, everything else (PATH, HOME, locale,
 * SUBQ_API_KEY, duplicates) is preserved byte-for-byte and in order.
 *
 * The return value keeps the semantics callers already relied on:
 *   - status     is the raw wait status, exactly what system()/pclose() return;
 *   - exit_code  is the decoded code (WEXITSTATUS, else 128+signal, else -1);
 *   - output     is stdout, captured through a pipe when requested;
 *   - spawn_error is the posix_spawn error code (0 = spawned).
 *
 * stderr is inherited unless merge_stderr is requested, matching `popen(cmd,
 * "r")`; a command that wants its own redirection still writes `2>&1` or
 * `2>file` in the command string.
 * ========================================================================== */

#include "cyber/child_env.hpp"

#include <cerrno>
#include <string>
#include <string_view>

#include <spawn.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* Declared here as well as (on some libcs) in <unistd.h>: identical type, so
 * the redeclaration is harmless and the header works on every libc. */
extern char** environ;

namespace cyber::childenv {

struct ShellOutcome {
    int         status = -1;    // raw wait status (system()/pclose() shape)
    int         exit_code = -1; // WEXITSTATUS, else 128+signal, else -1
    int         spawn_error = 0;
    std::string output;
};

/* Run `cmd` under /bin/sh -c with the SKIP_* entries removed from the child
 * environment. When capture_stdout is set, stdout is read through a pipe into
 * outcome.output; merge_stderr also points the child's stderr at that pipe. */
inline ShellOutcome run_shell(std::string_view cmd, bool capture_stdout,
                              bool merge_stderr = false) {
    ShellOutcome out;
    const std::string command(cmd); // argv strings must be NUL-terminated

    int fds[2] = {-1, -1};
    if (capture_stdout && ::pipe(fds) != 0) {
        out.spawn_error = errno;
        return out;
    }

    posix_spawn_file_actions_t actions;
    const int init_rc = ::posix_spawn_file_actions_init(&actions);
    if (init_rc != 0) {
        if (capture_stdout) {
            ::close(fds[0]);
            ::close(fds[1]);
        }
        out.spawn_error = init_rc;
        return out;
    }
    if (capture_stdout) {
        (void)::posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
        if (merge_stderr) {
            (void)::posix_spawn_file_actions_adddup2(&actions, fds[1], STDERR_FILENO);
        }
        (void)::posix_spawn_file_actions_addclose(&actions, fds[0]);
        (void)::posix_spawn_file_actions_addclose(&actions, fds[1]);
    }

    char* cargv[] = {const_cast<char*>("/bin/sh"), const_cast<char*>("-c"),
                     const_cast<char*>(command.c_str()), nullptr};
    const ChildEnv child_env(::environ);
    pid_t pid = -1;
    const int spawn_rc =
        ::posix_spawn(&pid, "/bin/sh", &actions, nullptr, cargv, child_env.data());
    ::posix_spawn_file_actions_destroy(&actions);
    if (capture_stdout) ::close(fds[1]);
    if (spawn_rc != 0) {
        if (capture_stdout) ::close(fds[0]);
        out.spawn_error = spawn_rc;
        return out;
    }

    if (capture_stdout) {
        char buf[4096];
        while (true) {
            const ssize_t got = ::read(fds[0], buf, sizeof buf);
            if (got > 0) {
                out.output.append(buf, static_cast<std::size_t>(got));
            } else if (got < 0 && errno == EINTR) {
                continue;
            } else {
                break;
            }
        }
        ::close(fds[0]);
    }

    int status = 0;
    pid_t waited = -1;
    do {
        waited = ::waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited < 0) return out;

    out.status = status;
    if (WIFEXITED(status)) {
        out.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        out.exit_code = 128 + WTERMSIG(status);
    }
    return out;
}

} // namespace cyber::childenv
