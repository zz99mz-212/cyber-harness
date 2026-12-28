#pragma once

#include <cstdlib>
#include <filesystem>
#include <string>

namespace test_support {

// Resolve the harness repository root without hardcoding an absolute path.
// 1. $CYBER_HARNESS_ROOT when set and non-empty.
// 2. Walk up from the current working directory until a directory that
//    contains both CMakeLists.txt and include/cyber is found.
// 3. Fall back to ".".
inline std::string harness_root() {
    if (const char* env = std::getenv("CYBER_HARNESS_ROOT"); env != nullptr && env[0] != '\0') {
        return std::string(env);
    }
    std::error_code ec;
    std::filesystem::path dir = std::filesystem::current_path(ec);
    if (!ec) {
        for (;;) {
            if (std::filesystem::exists(dir / "CMakeLists.txt", ec) &&
                std::filesystem::is_directory(dir / "include" / "cyber", ec)) {
                return dir.string();
            }
            const std::filesystem::path parent = dir.parent_path();
            if (parent.empty() || parent == dir) break;
            dir = parent;
        }
    }
    return ".";
}

} // namespace test_support
