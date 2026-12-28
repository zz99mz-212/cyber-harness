#pragma once

/* ============================================================================
 * Zero-trust child environment (REQ-31-13).
 *
 * A parent process may carry "skip this check" escape hatches in its own
 * environment. A child spawned by the harness must not inherit them: the
 * zero-trust rule is that the parent re-runs every check unless it hands the
 * child an explicit, auditable reason not to.
 *
 * Predicate (exact, case-sensitive, ASCII): an entry is stripped iff the
 * variable NAME - the bytes before the first '=' - begins with the five-byte
 * prefix `SKIP_`.  Examples:
 *
 *   SKIP_FOO=1          stripped
 *   SKIP_               stripped
 *   SKIP                kept  (no trailing underscore)
 *   MY_SKIP_BAR=1       kept  (prefix is not at the start)
 *   skip_foo=1          kept  (case-sensitive)
 *
 * Everything else is preserved byte-for-byte and in order, including PATH,
 * HOME, SUBQ_API_KEY, locale (LC_*, LANG), TMPDIR and duplicate entries.
 *
 * Reverse direction: a parent that deliberately needs a skip to reach a
 * child must say so with an explicit argument - Options::allow_exact - never
 * by exporting an environment variable.  The child cannot widen that set.
 * ========================================================================== */

#include <string>
#include <string_view>
#include <vector>

namespace cyber::childenv {

/* The exact prefix the predicate matches. */
inline constexpr std::string_view kStripPrefix = "SKIP_";

/* The variable name of one `NAME=value` entry (everything before the first
 * '='; the whole entry when there is no '='). */
inline std::string_view entry_name(std::string_view entry) noexcept {
    const std::size_t eq = entry.find('=');
    return eq == std::string_view::npos ? entry : entry.substr(0, eq);
}

/* True iff `entry` names a variable that must not be inherited. */
inline bool is_stripped(std::string_view entry) noexcept {
    const std::string_view name = entry_name(entry);
    return name.size() >= kStripPrefix.size() &&
           name.compare(0, kStripPrefix.size(), kStripPrefix) == 0;
}

/* Explicit opt-in for a parent that intentionally passes a skip to one child.
 * This is an argument at the call site - it is never read from the
 * environment, so a child cannot opt itself in.  Names are exact matches. */
struct Options {
    std::vector<std::string> allow_exact;
};

namespace detail {

inline bool allowed(std::string_view name, const Options& options) noexcept {
    for (const std::string& a : options.allow_exact) {
        if (name == a) return true;
    }
    return false;
}

} // namespace detail

/* Owned copy of the parent environment with every stripped entry removed.
 * Returns strings, not pointers, so the caller controls lifetime. */
inline std::vector<std::string> build(char* const* parent_env,
                                     const Options&  options = {}) {
    std::vector<std::string> out;
    for (char* const* e = parent_env; e != nullptr && *e != nullptr; ++e) {
        const std::string_view entry(*e);
        if (is_stripped(entry) && !detail::allowed(entry_name(entry), options)) {
            continue;
        }
        out.emplace_back(entry); /* byte-for-byte, order preserved */
    }
    return out;
}

/* A sanitized environment that owns both the strings and the NULL-terminated
 * pointer vector posix_spawn* wants.  Construct it in the same scope as the
 * spawn call; data() stays valid until the destructor runs. */
class ChildEnv {
public:
    explicit ChildEnv(char* const* parent_env, const Options& options = {})
        : storage_(build(parent_env, options)) {
        ptrs_.reserve(storage_.size() + 1);
        for (std::string& s : storage_) ptrs_.push_back(s.data());
        ptrs_.push_back(nullptr);
    }

    ChildEnv(const ChildEnv&)            = delete;
    ChildEnv& operator=(const ChildEnv&) = delete;

    char* const* data() const noexcept { return ptrs_.data(); }
    std::size_t  size() const noexcept { return storage_.size(); }

private:
    std::vector<std::string> storage_;
    std::vector<char*>      ptrs_;
};

} // namespace cyber::childenv
