#pragma once

/*
 * Per-process scratch root for tests.
 *
 * A fixed path under /tmp/opencode collides when two instances of the same
 * test binary run concurrently.  ScratchRoot creates a unique directory with
 * mkdtemp (under $TMPDIR when set, else /tmp/opencode) and removes it in its
 * destructor, so every exit path is cleaned up.
 */

#include <cstdlib>
#include <filesystem>
#include <string>
#include <system_error>
#include <unistd.h>
#include <vector>

namespace test_support {

class ScratchRoot {
public:
    ScratchRoot() {
        std::error_code ec;
        const char* tmpdir = std::getenv("TMPDIR");
        const std::filesystem::path base =
            (tmpdir != nullptr && tmpdir[0] != '\0') ? std::filesystem::path(tmpdir)
                                                    : std::filesystem::path("/tmp/opencode");
        std::filesystem::create_directories(base, ec);
        ec.clear();

        std::string tmpl = (base / "cyber_test_XXXXXX").string();
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        if (char* made = ::mkdtemp(buf.data()); made != nullptr) {
            path_ = made;
            return;
        }

        /* mkdtemp failed (unwritable base): still be unique per process. */
        path_ = base / ("cyber_test_fallback_" + std::to_string(::getpid()));
        std::filesystem::remove_all(path_, ec);
        std::filesystem::create_directories(path_, ec);
    }

    ~ScratchRoot() {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }

    ScratchRoot(const ScratchRoot&) = delete;
    ScratchRoot& operator=(const ScratchRoot&) = delete;
    ScratchRoot(ScratchRoot&&) = delete;
    ScratchRoot& operator=(ScratchRoot&&) = delete;

    const std::filesystem::path& path() const { return path_; }
    std::filesystem::path operator/(const std::filesystem::path& child) const {
        return path_ / child;
    }

private:
    std::filesystem::path path_;
};

} // namespace test_support
