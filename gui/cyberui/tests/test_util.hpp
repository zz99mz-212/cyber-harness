// Tiny dependency-free test harness shared by cyberui test binaries.
#pragma once

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace test {

inline int g_failures = 0;

inline void fail(const char* file, int line, const char* what) {
    std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", file, line, what);
    ++g_failures;
}

// --- repo-anchored fixture resolution -------------------------------------
// Read-only fixtures live at fixed places in the source tree (gui/avalonia/...).
// Resolving them against the process CWD makes a test pass or fail depending on
// where the producer invokes it, so the build bakes in the repo root
// (CYBERUI_REPO_ROOT) and __FILE__ is the fallback anchor. A candidate is
// accepted only when it actually exists; the caller reports a typed NODATA -
// never a default - when none does.

inline std::string dir_of(const char* path) {
    std::string s(path);
    const std::size_t slash = s.find_last_of('/');
    return slash == std::string::npos ? std::string(".") : s.substr(0, slash);
}

inline bool file_exists(const std::string& path) {
    std::FILE* f = std::fopen(path.c_str(), "rb");
    if (f == nullptr) return false;
    std::fclose(f);
    return true;
}

inline std::vector<std::string> repo_root_candidates(const char* source_file) {
    std::vector<std::string> roots;
#if defined(CYBERUI_REPO_ROOT)
    roots.emplace_back(CYBERUI_REPO_ROOT);
#endif
    const std::string src(source_file);
    const std::string dir = dir_of(source_file);
    // An absolute __FILE__ is always trustworthy. A relative one is only
    // trustworthy when its directory really exists from the CWD (the make
    // invocation); otherwise it is relative to some build dir, not to us.
    if ((!src.empty() && src[0] == '/') || file_exists(dir + "/test_util.hpp")) {
        roots.push_back(dir + "/../../..");
    }
    // Last resort for ad-hoc compiles: CWD is the repo root, gui/cyberui or
    // gui/cyberui/tests.
    roots.emplace_back(".");
    roots.emplace_back("..");
    roots.emplace_back("../..");
    return roots;
}

inline std::string resolve_repo_file(const char* source_file, const char* relative,
                                     const char* env_name,
                                     std::vector<std::string>* tried) {
    if (env_name != nullptr) {
        const char* env = std::getenv(env_name);
        if (env != nullptr && env[0] != '\0') {
            // An explicit override is exclusive, not a hint: a missing target
            // is NODATA instead of a silent fallback to some other copy.
            if (tried != nullptr) tried->push_back(env);
            return file_exists(env) ? std::string(env) : std::string();
        }
    }
    for (const std::string& root : repo_root_candidates(source_file)) {
        const std::string candidate = root + "/" + relative;
        if (tried != nullptr) tried->push_back(candidate);
        if (file_exists(candidate)) return candidate;
    }
    return {};
}

inline std::string resolve_repo_dir(const char* source_file, const char* relative,
                                    const char* env_name, const char* probe,
                                    std::vector<std::string>* tried) {
    if (env_name != nullptr) {
        const char* env = std::getenv(env_name);
        if (env != nullptr && env[0] != '\0') {
            if (tried != nullptr) tried->push_back(env);
            return file_exists(std::string(env) + "/" + probe) ? std::string(env)
                                                              : std::string();
        }
    }
    for (const std::string& root : repo_root_candidates(source_file)) {
        const std::string candidate = root + "/" + relative;
        if (tried != nullptr) tried->push_back(candidate);
        if (file_exists(candidate + "/" + probe)) return candidate;
    }
    return {};
}

inline std::string join_paths(const std::vector<std::string>& paths) {
    std::string out;
    for (std::size_t i = 0; i < paths.size(); ++i) {
        if (i != 0) out += ",";
        out += paths[i];
    }
    return out;
}

}  // namespace test

#define CHECK(expr)                                              \
    do {                                                         \
        if (!(expr)) test::fail(__FILE__, __LINE__, #expr);       \
    } while (0)

#define CHECK_NEAR(a, b, eps)                                                              \
    do {                                                                                  \
        const double _a = static_cast<double>(a);                                          \
        const double _b = static_cast<double>(b);                                          \
        const double _e = static_cast<double>(eps);                                        \
        if (!(std::fabs(_a - _b) <= _e)) {                                                 \
            std::fprintf(stderr, "%s:%d: CHECK_NEAR failed: %s=%g vs %s=%g (eps %g)\n",     \
                         __FILE__, __LINE__, #a, _a, #b, _b, _e);                           \
            ++test::g_failures;                                                           \
        }                                                                                 \
    } while (0)

#define TEST_MAIN()                                                     \
    int main() {                                                       \
        run();                                                         \
        if (test::g_failures != 0) {                                    \
            std::fprintf(stderr, "%d failure(s)\n", test::g_failures);   \
            return 1;                                                  \
        }                                                              \
        std::printf("PASS\n");                                          \
        return 0;                                                      \
    }
