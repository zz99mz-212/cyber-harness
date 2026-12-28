#pragma once

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::safefs {

/* =========================================================================
 * Command policy (deny by default)
 *
 * The harness never receives a shell. Commands are argv vectors only. A
 * token that carries a shell metacharacter is refused outright because it
 * implies the caller wants a shell. Known destructive programs are named
 * explicitly; everything else is Unknown and therefore refused by
 * command_allowed().
 * ========================================================================= */

enum class CommandClass { Safe, Destructive, Unknown };

/* Classifies an argv vector. `reason` (when non-null) always receives a
 * human-readable explanation. Pure with respect to argv except for mount
 * point detection (mv onto a mount root), which reads /proc/self/mounts. */
CommandClass classify_command(const std::vector<std::string>& argv, std::string* reason);

/* True only for CommandClass::Safe. Destructive and Unknown are refused. */
bool command_allowed(const std::vector<std::string>& argv, std::string* reason);

/* =========================================================================
 * XDG trash
 *
 * $XDG_DATA_HOME/Trash, else $HOME/.local/share/Trash. Empty when neither
 * variable is set (safe_remove then refuses with a typed reason).
 * ========================================================================= */
std::filesystem::path default_trash();

struct TrashResult {
    bool        ok = false;
    std::string action;       /* "trashed" | "refused" */
    std::string reason;
    std::string trashed_path; /* files/<unique> when ok */
    std::string info_path;    /* info/<unique>.trashinfo when ok */
};

/* Moves `path` into the XDG trash. Same filesystem: rename. Cross device:
 * copy the whole tree, verify every copied file with SHA-256, and only then
 * remove the source (documented in the .cpp). If the trash is unavailable,
 * the copy fails, or verification fails, the call REFUSES and the source is
 * left untouched. There is no raw-delete fallback. */
TrashResult safe_remove(const std::filesystem::path& path,
                        const std::filesystem::path& trash_root = default_trash());

/* Trash-only deletion confined to `allowed_root` (a U01 shadow worktree).
 * Refuses when `path` is outside the root - including a `..` escape, an
 * absolute path outside the root, or a symlink whose target leaves the root
 * (the symlink is never followed) - when the root itself is requested, or
 * when the trash would live inside the root. There is no unlink fallback:
 * the entry either lands in the trash or the call refuses. */
TrashResult safe_remove_within(const std::filesystem::path& allowed_root,
                               const std::filesystem::path& path,
                               const std::filesystem::path& trash_root = default_trash());

/* Moves the trashed entry recorded by `info_path` back to its recorded
 * absolute Path. Refuses when the destination already exists. */
bool restore_from_trash(const std::string& info_path, std::string* why);

/* Original absolute paths recorded by the .trashinfo files, sorted. */
std::vector<std::string> list_trash(const std::filesystem::path& trash_root);

/* Removes trashed entries whose DeletionDate is at least `age_days` old.
 * age_days == 0 does nothing (an explicit age is required). Returns the
 * number of entries removed. */
std::size_t empty_trash(std::size_t age_days,
                       const std::filesystem::path& trash_root = default_trash());

/* =========================================================================
 * Containment and hashing primitives shared with cyber::patch
 * ========================================================================= */

/* True when `path` is `root` itself or lies underneath it. Both paths are
 * made absolute and resolved through the deepest existing prefix
 * (weakly_canonical), so symlinks in existing components are followed and a
 * symlink cannot be used to escape the root. When nothing exists the
 * comparison falls back to a purely lexical normalization. An empty `root`
 * means "no restriction" and returns true; callers handling untrusted paths
 * MUST pass a real root. */
bool path_within(const std::filesystem::path& root, const std::filesystem::path& path);

/* Lowercase hex SHA-256 of `bytes` (FIPS 180-4). */
std::string sha256_hex(std::string_view bytes);

} // namespace cyber::safefs
