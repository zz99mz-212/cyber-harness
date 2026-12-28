#pragma once

#include "cyber/safe_fs.hpp"

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::patch {

/* =========================================================================
 * atomic_write
 *
 * A write is staged in a sibling temp file on the same filesystem, fsynced,
 * renamed over the target, and the directory is fsynced. The original file
 * mode is preserved. Line endings are preserved: a uniform-CRLF file stays
 * CRLF (pure-LF replacement content is converted), a uniform-LF file stays
 * LF, and a mixed-ending file is written byte-for-byte. If replacement
 * content already carries a CR the caller is assumed to have chosen the
 * endings explicitly and nothing is converted.
 *
 * The target is never truncated in place, so a failure at any point leaves
 * the original byte-identical. A backup (when requested) is a copy of the
 * previous content; the original is never removed.
 * ========================================================================= */

enum class FailMode {
    None,
    BeforeRename, /* after the temp file is fully written and fsynced */
    AfterWrite,   /* immediately after the temp file is written */
};

struct WriteOptions {
    /* When non-empty, the previous content is copied here before the write. */
    std::string backup_dir;
    FailMode fail_mode = FailMode::None;
    /* When non-empty, `path` must be inside this root (see safefs::path_within).
     * Empty means no restriction; callers handling untrusted paths MUST set it. */
    std::filesystem::path allowed_root;
};

struct WriteResult {
    bool ok = false;
    std::string err;          /* typed prefix, e.g. "OUTSIDE_ROOT: ..." */
    std::string backup_path;  /* empty when no backup was requested/possible */
    std::string sha256_before; /* empty when the target did not exist */
    std::string sha256_after;
};

WriteResult atomic_write(const std::string& path, std::string_view bytes,
                         const WriteOptions& options = {});

/* =========================================================================
 * Unified diff
 *
 * Hunk::lines holds the raw body lines including their prefix character
 * (' ' context, '-' removed, '+' added, '\' "no newline at end of file").
 * ========================================================================= */

struct Hunk {
    int old_start = 0;
    int old_count = 0;
    int new_start = 0;
    int new_count = 0;
    std::vector<std::string> lines;
};

struct FilePatch {
    std::string old_path;
    std::string new_path;
    std::vector<Hunk> hunks;
};

bool parse_unified_diff(std::string_view diff, std::vector<FilePatch>* out, std::string* err);

enum class PatchStatus {
    Applied,
    DryRun,
    Conflict,   /* ambiguous context at the same fuzz level */
    Stale,      /* context not found within the fuzz bound */
    NotFound,
    Ambiguous,
    InvalidDiff,
    IoError,
    OutsideRoot,
};

const char* patch_status_name(PatchStatus status);

struct PatchOptions {
    bool dry_run = false;
    unsigned fuzz_lines = 3; /* bounded offset search, both directions */
    std::string backup_dir;
    std::filesystem::path allowed_root;
    /* Trash used for deletions and rollback. Empty = safefs::default_trash().
     * Tests set it to keep the real user trash untouched. */
    std::filesystem::path trash_root;
};

struct PatchResult {
    bool ok = false;
    PatchStatus status = PatchStatus::IoError;
    std::string err;
    std::string backup_path;
    std::string sha256_before;
    std::string sha256_after;
    /* Populated for dry runs (and on success): the exact bytes that would be
     * written. Empty on failure. */
    std::string applied_text;
};

/* All-or-nothing per file: if any hunk fails, nothing is written. */
PatchResult apply_unified_diff(const std::string& path, std::string_view diff,
                               const PatchOptions& options = {});

/* =========================================================================
 * Multi-file atomic patch set (U01 shadow worktree)
 *
 * Every file in `diff` is validated and applied in memory first. Only when
 * all of them succeed does the commit phase touch the filesystem. A failure
 * in any file - including the second of three - means NOTHING is written.
 * The root is the containment boundary: relative diff paths resolve against
 * it and every target must resolve inside it.
 *
 * Deletions (+++ /dev/null) go through safefs::safe_remove_within: the file
 * is moved to the trash, never unlinked. `receipt`, when non-null, records
 * everything rollback_patch_set needs (SHA-256 before/after, original bytes,
 * trash info for deletions).
 * ========================================================================= */

struct PatchSetFileReceipt {
    std::string path;          /* absolute target path */
    std::string sha256_before; /* empty when the file did not exist before */
    std::string sha256_after;  /* empty for a deletion */
    std::string original;      /* exact pre-apply bytes; empty for a deletion */
    std::string trash_info;    /* .trashinfo path recorded for a deletion */
    bool existed = false;
    bool deleted = false;
};

struct PatchSetReceipt {
    std::vector<PatchSetFileReceipt> files;
    std::filesystem::path trash_root; /* effective trash used by the apply */
};

bool apply_unified_diff_set(const std::filesystem::path& root, std::string_view diff,
                            const PatchOptions& options, std::string* err,
                            std::vector<std::pair<std::string, PatchStatus>>* file_results,
                            PatchSetReceipt* receipt = nullptr);

bool apply_unified_diff_set(const std::filesystem::path& root, std::string_view diff,
                            std::string* err);

/* Restores every file recorded by a successful apply_unified_diff_set.
 * The current on-disk SHA-256 of every file is checked against the receipt
 * first; on any mismatch NOTHING is restored and the call returns false with
 * a STALE_RECEIPT error. Writes go through atomic_write; a file that did not
 * exist before is moved to the trash (never unlinked); a deletion is restored
 * from the trash. Afterwards every restored file's SHA-256 is re-checked
 * against the receipt. */
bool rollback_patch_set(const PatchSetReceipt& receipt, const std::filesystem::path& root,
                        std::string* err);

/* =========================================================================
 * Exact replacement
 *
 * old_text must occur exactly once unless replace_all. Typed outcomes:
 *   NOT_FOUND  - zero matches
 *   AMBIGUOUS  - more than one match with replace_all == false
 *   NO_OP      - old_text == new_text (ok, count 0)
 * The write goes through atomic_write.
 * ========================================================================= */

struct ReplaceResult {
    bool ok = false;
    std::string err;
    std::size_t count = 0;
};

ReplaceResult replace_exact(const std::string& path, std::string_view old_text,
                            std::string_view new_text, bool replace_all);

ReplaceResult replace_exact(const std::string& path, std::string_view old_text,
                            std::string_view new_text, bool replace_all,
                            const WriteOptions& options);

} // namespace cyber::patch
