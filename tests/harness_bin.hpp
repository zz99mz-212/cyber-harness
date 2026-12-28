#pragma once

/* Shared sibling-binary resolution for tests that spawn another shipped
 * harness executable (cyber, cyberd, cyber-mcp, a helper test binary).
 *
 * The rule, in order:
 *   1. an explicit per-tool override (the test passes its env name, e.g.
 *      CYBER_MCP_BIN), or $CYBER_BIN_DIR/<name> - an operator's explicit
 *      choice, used verbatim;
 *   2. the directory holding THIS test executable (/proc/self/exe), i.e. the
 *      private build directory the test was linked in;
 *   3. refuse with a typed NODATA reason that names the binary.
 *
 * There is deliberately no fallback to a relative "./build/<name>" or
 * "build/<name>": a stale binary from a shared build tree must never make a
 * suite green while it measures an older server/CLI. An unresolved binary is
 * typed absence, never rc=127 and never a silent reuse.
 */

#include <cstdlib>
#include <filesystem>
#include <string>

#include <unistd.h>

namespace test_support {

inline std::filesystem::path self_exe_dir() {
    std::error_code ec;
    const std::filesystem::path self = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (ec || self.empty()) return {};
    return self.parent_path();
}

struct HarnessBin {
    std::string path;   /* empty when unresolved */
    std::string nodata; /* typed reason when unresolved */

    bool ok() const { return !path.empty(); }
    explicit operator bool() const { return ok(); }
};

inline bool is_executable(const std::string& path) {
    return !path.empty() && ::access(path.c_str(), X_OK) == 0;
}

inline HarnessBin find_harness_bin(const std::string& name, const char* tool_env = nullptr) {
    HarnessBin out;

    if (tool_env != nullptr && tool_env[0] != '\0') {
        if (const char* env = std::getenv(tool_env); env != nullptr && env[0] != '\0') {
            if (is_executable(env)) {
                out.path = env;
            } else {
                out.nodata = std::string("NODATA:binary-not-executable:") + name +
                             ":override=" + tool_env + "=" + env;
            }
            return out;
        }
    }

    if (const char* bin_dir = std::getenv("CYBER_BIN_DIR"); bin_dir != nullptr && bin_dir[0] != '\0') {
        const std::filesystem::path candidate =
            std::filesystem::path(bin_dir) / name;
        if (is_executable(candidate.string())) {
            out.path = candidate.string();
        } else {
            out.nodata = std::string("NODATA:binary-missing:") + name +
                         ":CYBER_BIN_DIR=" + bin_dir;
        }
        return out;
    }

    const std::filesystem::path dir = self_exe_dir();
    if (!dir.empty()) {
        const std::filesystem::path sibling = dir / name;
        if (is_executable(sibling.string())) {
            out.path = sibling.string();
            return out;
        }
        out.nodata = std::string("NODATA:binary-missing:") + name +
                     ":not-in=" + dir.string() + " (set " +
                     (tool_env != nullptr && tool_env[0] != '\0' ? tool_env : "CYBER_BIN_DIR") +
                     ")";
        return out;
    }

    out.nodata = std::string("NODATA:binary-missing:") + name +
                 ":self-exe-unresolved (/proc/self/exe)";
    return out;
}

} // namespace test_support
