#include "cyber/patch_engine.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cctype>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace cyber::patch {
namespace {

/* =========================================================================
 * Small helpers
 * ========================================================================= */
bool starts_with(std::string_view s, std::string_view prefix) {
    return s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix;
}

bool ends_with(std::string_view s, std::string_view suffix) {
    return s.size() >= suffix.size() && s.substr(s.size() - suffix.size()) == suffix;
}

std::string errno_text(int e) {
    return std::string(std::strerror(e));
}

bool read_file_bytes(const std::filesystem::path& path, std::string* out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return false;
    }
    out->assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return !in.bad();
}

bool write_all(int fd, std::string_view bytes) {
    std::size_t off = 0;
    while (off < bytes.size()) {
        const ssize_t n = ::write(fd, bytes.data() + off, bytes.size() - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    return true;
}

void fsync_directory(const std::filesystem::path& dir) {
    const int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd >= 0) {
        ::fsync(fd); /* best effort: durability, not correctness of the rename */
        ::close(fd);
    }
}

std::atomic<unsigned long> g_temp_counter{0};

std::filesystem::path temp_sibling(const std::filesystem::path& target) {
    const auto dir = target.parent_path().empty() ? std::filesystem::path(".")
                                                 : target.parent_path();
    const std::string name = "." + target.filename().string() + ".cyber-tmp." +
                             std::to_string(static_cast<long>(::getpid())) + "." +
                             std::to_string(g_temp_counter.fetch_add(1));
    return dir / name;
}

/* Preserve the original line-ending style unless the caller supplied one. */
std::string adapt_line_endings(const std::string& original, std::string_view bytes,
                               bool original_exists) {
    if (!original_exists) {
        return std::string(bytes);
    }
    std::size_t crlf = 0;
    std::size_t lf = 0;
    for (std::size_t i = 0; i < original.size(); ++i) {
        if (original[i] != '\n') {
            continue;
        }
        if (i > 0 && original[i - 1] == '\r') {
            ++crlf;
        } else {
            ++lf;
        }
    }
    const bool mixed = crlf > 0 && lf > 0;
    const bool uniform_crlf = crlf > 0 && lf == 0;
    if (mixed) {
        return std::string(bytes); /* mixed stays mixed, byte-for-byte */
    }
    if (uniform_crlf && bytes.find('\r') == std::string_view::npos) {
        std::string out;
        out.reserve(bytes.size() + bytes.size() / 8);
        for (const char c : bytes) {
            if (c == '\n') {
                out += "\r\n";
            } else {
                out.push_back(c);
            }
        }
        return out;
    }
    return std::string(bytes);
}

std::filesystem::path unique_backup_path(const std::filesystem::path& dir,
                                        const std::string& filename,
                                        const std::string& hash) {
    const std::string base = filename + "." + hash.substr(0, 16) + ".bak";
    std::filesystem::path candidate = dir / base;
    std::error_code ec;
    for (unsigned counter = 1; std::filesystem::exists(candidate, ec); ++counter) {
        candidate = dir / (base + "." + std::to_string(counter));
    }
    return candidate;
}

/* =========================================================================
 * Line model: text without its terminator plus the terminator itself, so a
 * rewrite is byte-exact for context lines.
 * ========================================================================= */
struct TextLine {
    std::string text;
    std::string eol; /* "\n", "\r\n" or "" for a final unterminated line */
};

std::vector<TextLine> split_lines(std::string_view s) {
    std::vector<TextLine> out;
    std::size_t i = 0;
    while (i < s.size()) {
        std::size_t j = i;
        while (j < s.size() && s[j] != '\n') {
            ++j;
        }
        if (j < s.size()) {
            std::size_t text_end = j;
            std::string eol = "\n";
            if (text_end > i && s[text_end - 1] == '\r') {
                --text_end;
                eol = "\r\n";
            }
            out.push_back(TextLine{std::string(s.substr(i, text_end - i)), eol});
            i = j + 1;
        } else {
            out.push_back(TextLine{std::string(s.substr(i)), ""});
            i = j;
        }
    }
    return out;
}

std::string join_lines(const std::vector<TextLine>& lines) {
    std::string out;
    std::size_t total = 0;
    for (const auto& line : lines) {
        total += line.text.size() + line.eol.size();
    }
    out.reserve(total);
    for (const auto& line : lines) {
        out += line.text;
        out += line.eol;
    }
    return out;
}

std::string dominant_eol(const std::vector<TextLine>& lines) {
    std::size_t crlf = 0;
    std::size_t lf = 0;
    for (const auto& line : lines) {
        if (line.eol == "\r\n") {
            ++crlf;
        } else if (line.eol == "\n") {
            ++lf;
        }
    }
    if (crlf > 0 && lf == 0) {
        return "\r\n";
    }
    return "\n";
}

/* =========================================================================
 * Hunk application
 * ========================================================================= */
struct Item {
    char kind; /* ' ', '-', '+', '\\' */
    std::string_view text;
};

struct HunkOutcome {
    bool ok = false;
    PatchStatus status = PatchStatus::InvalidDiff;
    std::string err;
};

bool hunk_matches(const std::vector<TextLine>& lines, int pos, const std::vector<Item>& items) {
    int idx = pos;
    for (const auto& item : items) {
        if (item.kind == ' ' || item.kind == '-') {
            if (idx >= static_cast<int>(lines.size())) {
                return false;
            }
            if (std::string_view(lines[static_cast<std::size_t>(idx)].text) != item.text) {
                return false;
            }
            ++idx;
        }
    }
    return true;
}

HunkOutcome apply_hunk(std::vector<TextLine>& lines, const Hunk& hunk, unsigned fuzz,
                       int& delta) {
    std::vector<Item> items;
    int old_len = 0;
    int new_len = 0;
    for (const auto& raw : hunk.lines) {
        if (raw.empty()) {
            continue;
        }
        const std::string_view body(raw);
        switch (raw[0]) {
        case ' ':
            items.push_back(Item{' ', body.substr(1)});
            ++old_len;
            ++new_len;
            break;
        case '-':
            items.push_back(Item{'-', body.substr(1)});
            ++old_len;
            break;
        case '+':
            items.push_back(Item{'+', body.substr(1)});
            ++new_len;
            break;
        case '\\':
            items.push_back(Item{'\\', {}});
            break;
        default:
            return HunkOutcome{false, PatchStatus::InvalidDiff,
                               "INVALID_DIFF: bad hunk line prefix"};
        }
    }

    const int n = static_cast<int>(lines.size());
    if (old_len > n) {
        return HunkOutcome{false, PatchStatus::Stale, "STALE: hunk larger than file"};
    }
    int expected = hunk.old_start - 1 + delta;
    if (expected < 0) {
        expected = 0;
    }

    int best_pos = -1;
    for (unsigned f = 0; f <= fuzz && best_pos < 0; ++f) {
        std::vector<int> candidates;
        if (f == 0) {
            candidates.push_back(expected);
        } else {
            candidates.push_back(expected + static_cast<int>(f));
            candidates.push_back(expected - static_cast<int>(f));
        }
        std::vector<int> matches;
        for (const int pos : candidates) {
            if (pos < 0 || pos + old_len > n) {
                continue;
            }
            if (std::find(matches.begin(), matches.end(), pos) != matches.end()) {
                continue;
            }
            if (hunk_matches(lines, pos, items)) {
                matches.push_back(pos);
            }
        }
        if (matches.size() > 1) {
            return HunkOutcome{false, PatchStatus::Conflict,
                               "CONFLICT: ambiguous context at fuzz level " + std::to_string(f)};
        }
        if (matches.size() == 1) {
            best_pos = matches[0];
        }
    }
    if (best_pos < 0) {
        return HunkOutcome{false, PatchStatus::Stale,
                           "STALE: context not found within fuzz " + std::to_string(fuzz)};
    }

    std::string inserted_eol;
    if (old_len > 0 && best_pos < n && !lines[static_cast<std::size_t>(best_pos)].eol.empty()) {
        inserted_eol = lines[static_cast<std::size_t>(best_pos)].eol;
    } else {
        inserted_eol = dominant_eol(lines);
    }

    std::vector<TextLine> next;
    next.reserve(lines.size() + static_cast<std::size_t>(new_len));
    for (int i = 0; i < best_pos; ++i) {
        next.push_back(lines[static_cast<std::size_t>(i)]);
    }
    int idx = best_pos;
    bool no_newline_at_end = false;
    for (std::size_t k = 0; k < items.size(); ++k) {
        const Item& item = items[k];
        if (item.kind == ' ') {
            next.push_back(lines[static_cast<std::size_t>(idx)]);
            ++idx;
        } else if (item.kind == '-') {
            ++idx;
        } else if (item.kind == '+') {
            next.push_back(TextLine{std::string(item.text), inserted_eol});
        } else if (item.kind == '\\' && k + 1 == items.size()) {
            no_newline_at_end = true;
        }
    }
    for (int i = best_pos + old_len; i < n; ++i) {
        next.push_back(lines[static_cast<std::size_t>(i)]);
    }
    if (no_newline_at_end && !next.empty()) {
        next.back().eol.clear();
    }
    lines = std::move(next);
    delta += new_len - old_len;
    return HunkOutcome{true, PatchStatus::Applied, {}};
}

/* =========================================================================
 * Unified diff parsing
 * ========================================================================= */
std::string clean_patch_path(std::string_view raw) {
    const auto tab = raw.find('\t');
    if (tab != std::string_view::npos) {
        raw = raw.substr(0, tab);
    }
    while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\r')) {
        raw.remove_suffix(1);
    }
    if (starts_with(raw, "a/") || starts_with(raw, "b/")) {
        raw.remove_prefix(2);
    }
    return std::string(raw);
}

bool parse_hunk_header(std::string_view line, Hunk* hunk) {
    if (!starts_with(line, "@@ -")) {
        return false;
    }
    std::size_t p = 4;
    auto read_int = [&](int& value) -> bool {
        const std::size_t start = p;
        while (p < line.size() && std::isdigit(static_cast<unsigned char>(line[p])) != 0) {
            ++p;
        }
        if (p == start) {
            return false;
        }
        value = std::stoi(std::string(line.substr(start, p - start)));
        return true;
    };
    if (!read_int(hunk->old_start)) {
        return false;
    }
    hunk->old_count = 1;
    if (p < line.size() && line[p] == ',') {
        ++p;
        if (!read_int(hunk->old_count)) {
            return false;
        }
    }
    if (p >= line.size() || line[p] != ' ') {
        return false;
    }
    ++p;
    if (p >= line.size() || line[p] != '+') {
        return false;
    }
    ++p;
    if (!read_int(hunk->new_start)) {
        return false;
    }
    hunk->new_count = 1;
    if (p < line.size() && line[p] == ',') {
        ++p;
        if (!read_int(hunk->new_count)) {
            return false;
        }
    }
    return true;
}

struct HunkCounts {
    int old_lines = 0;
    int new_lines = 0;
};

HunkCounts hunk_counts(const Hunk& hunk) {
    HunkCounts counts;
    for (const auto& line : hunk.lines) {
        if (line.empty()) {
            continue;
        }
        if (line[0] == ' ') {
            ++counts.old_lines;
            ++counts.new_lines;
        } else if (line[0] == '-') {
            ++counts.old_lines;
        } else if (line[0] == '+') {
            ++counts.new_lines;
        }
    }
    return counts;
}

bool hunk_has_remaining(const Hunk& hunk) {
    const HunkCounts counts = hunk_counts(hunk);
    return counts.old_lines < hunk.old_count || counts.new_lines < hunk.new_count;
}

bool same_file_hint(const std::string& path, const std::string& candidate) {
    if (candidate.empty()) {
        return false;
    }
    if (path == candidate || ends_with(path, "/" + candidate)) {
        return true;
    }
    auto basename = [](const std::string& value) {
        const auto slash = value.find_last_of('/');
        return slash == std::string::npos ? value : value.substr(slash + 1);
    };
    return basename(path) == basename(candidate);
}

} // namespace

const char* patch_status_name(PatchStatus status) {
    switch (status) {
    case PatchStatus::Applied:
        return "APPLIED";
    case PatchStatus::DryRun:
        return "DRY_RUN";
    case PatchStatus::Conflict:
        return "CONFLICT";
    case PatchStatus::Stale:
        return "STALE";
    case PatchStatus::NotFound:
        return "NOT_FOUND";
    case PatchStatus::Ambiguous:
        return "AMBIGUOUS";
    case PatchStatus::InvalidDiff:
        return "INVALID_DIFF";
    case PatchStatus::IoError:
        return "IO_ERROR";
    case PatchStatus::OutsideRoot:
        return "OUTSIDE_ROOT";
    }
    return "UNKNOWN";
}

/* =========================================================================
 * atomic_write
 * ========================================================================= */
WriteResult atomic_write(const std::string& path, std::string_view bytes,
                         const WriteOptions& options) {
    WriteResult result;
    if (path.empty()) {
        result.err = "EMPTY_PATH: no target";
        return result;
    }
    const std::filesystem::path target(path);
    if (!options.allowed_root.empty() &&
        !cyber::safefs::path_within(options.allowed_root, target)) {
        result.err = "OUTSIDE_ROOT: '" + path + "' is not within '" +
                     options.allowed_root.string() + "'";
        return result;
    }

    struct stat st {};
    bool exists = false;
    mode_t mode = 0644;
    if (::lstat(path.c_str(), &st) == 0) {
        if (S_ISLNK(st.st_mode)) {
            result.err = "SYMLINK_TARGET: refusing to replace symlink '" + path + "'";
            return result;
        }
        if (!S_ISREG(st.st_mode)) {
            result.err = "NOT_REGULAR_FILE: '" + path + "' is not a regular file";
            return result;
        }
        exists = true;
        mode = st.st_mode & 07777;
    } else if (errno != ENOENT) {
        result.err = "STAT_FAILED: " + path + ": " + errno_text(errno);
        return result;
    }

    const std::filesystem::path parent =
        target.parent_path().empty() ? std::filesystem::path(".") : target.parent_path();
    std::error_code ec;
    if (!std::filesystem::is_directory(parent, ec)) {
        result.err = "NO_PARENT_DIR: '" + parent.string() + "' is not a directory";
        return result;
    }

    std::string original;
    if (exists) {
        if (!read_file_bytes(target, &original)) {
            result.err = "READ_FAILED: cannot read '" + path + "'";
            return result;
        }
        result.sha256_before = cyber::safefs::sha256_hex(original);
    }
    const std::string content = adapt_line_endings(original, bytes, exists);

    /* Backup first: a copy, never a move. */
    if (!options.backup_dir.empty() && exists) {
        const std::filesystem::path backup_dir(options.backup_dir);
        std::filesystem::create_directories(backup_dir, ec);
        if (ec) {
            result.err = "BACKUP_FAILED: cannot create '" + backup_dir.string() + "'";
            return result;
        }
        const auto backup = unique_backup_path(
            backup_dir, target.filename().string(), result.sha256_before);
        std::ofstream out(backup, std::ios::binary);
        if (!out) {
            result.err = "BACKUP_FAILED: cannot write '" + backup.string() + "'";
            return result;
        }
        out.write(original.data(), static_cast<std::streamsize>(original.size()));
        out.flush();
        if (!out) {
            result.err = "BACKUP_FAILED: write failed for '" + backup.string() + "'";
            return result;
        }
        result.backup_path = backup.string();
    }

    const auto temp = temp_sibling(target);
    const int fd = ::open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) {
        result.err = "TEMP_FAILED: " + temp.string() + ": " + errno_text(errno);
        return result;
    }
    auto cleanup_temp = [&]() {
        /* The only path this module ever unlinks is its own staging file.
         * User data is never deleted here; removal of user files stays in
         * cyber::safefs::safe_remove (XDG trash). */
        ::close(fd);
        ::unlink(temp.c_str());
    };

    bool ok = write_all(fd, content);
    if (ok && ::fchmod(fd, mode) != 0) {
        ok = false;
    }
    if (ok && ::fsync(fd) != 0) {
        ok = false;
    }
    const int write_errno = errno;
    if (!ok) {
        cleanup_temp();
        result.err = "WRITE_FAILED: " + temp.string() + ": " + errno_text(write_errno);
        return result;
    }
    if (::close(fd) != 0) {
        ::unlink(temp.c_str());
        result.err = "WRITE_FAILED: close failed for '" + temp.string() + "'";
        return result;
    }

    if (options.fail_mode == FailMode::AfterWrite ||
        options.fail_mode == FailMode::BeforeRename) {
        ::unlink(temp.c_str());
        result.err = options.fail_mode == FailMode::AfterWrite
                         ? "INJECTED_FAILURE: after write, before rename"
                         : "INJECTED_FAILURE: before rename";
        return result;
    }

    if (::rename(temp.c_str(), target.c_str()) != 0) {
        const int rename_errno = errno;
        ::unlink(temp.c_str());
        result.err = "RENAME_FAILED: " + path + ": " + errno_text(rename_errno);
        return result;
    }
    fsync_directory(parent);

    result.sha256_after = cyber::safefs::sha256_hex(content);
    result.ok = true;
    return result;
}

/* =========================================================================
 * Unified diff
 * ========================================================================= */
bool parse_unified_diff(std::string_view diff, std::vector<FilePatch>* out, std::string* err) {
    if (out == nullptr) {
        if (err != nullptr) {
            *err = "INVALID_DIFF: null output";
        }
        return false;
    }
    out->clear();
    FilePatch current;
    bool have_file = false;
    Hunk* hunk = nullptr;
    auto flush = [&]() -> bool {
        /* Exact line-count validation: a truncated hunk (fewer body lines than
         * the header declares) is a typed parse error, never a silent partial
         * apply. Excess lines are rejected where they are read below. */
        for (const auto& h : current.hunks) {
            const HunkCounts counts = hunk_counts(h);
            if (counts.old_lines != h.old_count || counts.new_lines != h.new_count) {
                if (err != nullptr) {
                    *err = "INVALID_DIFF: truncated hunk in '" + current.new_path +
                           "': declared -" + std::to_string(h.old_count) + "/+" +
                           std::to_string(h.new_count) + ", consumed -" +
                           std::to_string(counts.old_lines) + "/+" +
                           std::to_string(counts.new_lines);
                }
                return false;
            }
        }
        if (have_file && !current.hunks.empty()) {
            out->push_back(current);
        }
        current = FilePatch{};
        have_file = false;
        hunk = nullptr;
        return true;
    };

    std::size_t pos = 0;
    while (pos <= diff.size()) {
        const std::size_t nl = diff.find('\n', pos);
        std::string_view line =
            nl == std::string_view::npos ? diff.substr(pos) : diff.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        const bool body_line =
            !line.empty() && (line[0] == ' ' || line[0] == '-' || line[0] == '+');

        if (starts_with(line, "@@")) {
            Hunk parsed;
            if (!have_file || !parse_hunk_header(line, &parsed)) {
                if (err != nullptr) {
                    *err = "INVALID_DIFF: malformed hunk header '" + std::string(line) + "'";
                }
                return false;
            }
            current.hunks.push_back(parsed);
            hunk = &current.hunks.back();
        } else if (hunk != nullptr && !line.empty() && line[0] == '\\') {
            hunk->lines.push_back(std::string(line));
        } else if (hunk != nullptr && body_line && hunk_has_remaining(*hunk)) {
            hunk->lines.push_back(std::string(line));
        } else if (starts_with(line, "--- ")) {
            if (!flush()) {
                return false;
            }
            current = FilePatch{};
            current.old_path = clean_patch_path(line.substr(4));
            have_file = true;
        } else if (starts_with(line, "+++ ")) {
            if (!have_file) {
                if (err != nullptr) {
                    *err = "INVALID_DIFF: '+++' before '---'";
                }
                return false;
            }
            current.new_path = clean_patch_path(line.substr(4));
        } else if (hunk != nullptr && body_line) {
            /* A body line after the declared counts are satisfied means the
             * header lied about the hunk size. Refuse instead of ignoring it. */
            if (err != nullptr) {
                *err = "INVALID_DIFF: hunk body exceeds declared line counts in '" +
                       current.new_path + "': '" + std::string(line) + "'";
            }
            return false;
        }

        if (nl == std::string_view::npos) {
            break;
        }
        pos = nl + 1;
    }
    if (!flush()) {
        return false;
    }

    if (out->empty()) {
        if (err != nullptr) {
            *err = "INVALID_DIFF: no file patches";
        }
        return false;
    }
    return true;
}

PatchResult apply_unified_diff(const std::string& path, std::string_view diff,
                               const PatchOptions& options) {
    PatchResult result;
    std::vector<FilePatch> patches;
    std::string parse_err;
    if (!parse_unified_diff(diff, &patches, &parse_err)) {
        result.status = PatchStatus::InvalidDiff;
        result.err = parse_err;
        return result;
    }

    const FilePatch* selected = nullptr;
    if (patches.size() == 1) {
        selected = &patches.front();
    } else {
        for (const auto& patch : patches) {
            if (same_file_hint(path, patch.old_path) || same_file_hint(path, patch.new_path)) {
                if (selected != nullptr) {
                    result.status = PatchStatus::InvalidDiff;
                    result.err = "INVALID_DIFF: more than one patch matches '" + path + "'";
                    return result;
                }
                selected = &patch;
            }
        }
        if (selected == nullptr) {
            result.status = PatchStatus::InvalidDiff;
            result.err = "INVALID_DIFF: no patch matches '" + path + "'";
            return result;
        }
    }
    if (selected->hunks.empty()) {
        result.status = PatchStatus::InvalidDiff;
        result.err = "INVALID_DIFF: patch has no hunks";
        return result;
    }

    if (!options.allowed_root.empty() &&
        !cyber::safefs::path_within(options.allowed_root, path)) {
        result.status = PatchStatus::OutsideRoot;
        result.err = "OUTSIDE_ROOT: '" + path + "' is not within '" +
                     options.allowed_root.string() + "'";
        return result;
    }

    std::string original;
    if (!read_file_bytes(path, &original)) {
        result.status = PatchStatus::NotFound;
        result.err = "NOT_FOUND: cannot read '" + path + "'";
        return result;
    }
    result.sha256_before = cyber::safefs::sha256_hex(original);

    std::vector<TextLine> lines = split_lines(original);
    int delta = 0;
    for (const auto& hunk : selected->hunks) {
        const HunkOutcome outcome = apply_hunk(lines, hunk, options.fuzz_lines, delta);
        if (!outcome.ok) {
            result.status = outcome.status;
            result.err = outcome.err;
            return result; /* all-or-nothing: the file is untouched */
        }
    }

    const std::string applied = join_lines(lines);
    result.applied_text = applied;
    result.sha256_after = cyber::safefs::sha256_hex(applied);

    if (options.dry_run) {
        result.ok = true;
        result.status = PatchStatus::DryRun;
        return result;
    }

    WriteOptions write_options;
    write_options.backup_dir = options.backup_dir;
    write_options.allowed_root = options.allowed_root;
    const WriteResult written = atomic_write(path, applied, write_options);
    if (!written.ok) {
        result.status = PatchStatus::IoError;
        result.err = written.err;
        return result;
    }
    result.backup_path = written.backup_path;
    result.ok = true;
    result.status = PatchStatus::Applied;
    return result;
}

/* =========================================================================
 * Exact replacement
 * ========================================================================= */
ReplaceResult replace_exact(const std::string& path, std::string_view old_text,
                            std::string_view new_text, bool replace_all) {
    return replace_exact(path, old_text, new_text, replace_all, WriteOptions{});
}

ReplaceResult replace_exact(const std::string& path, std::string_view old_text,
                            std::string_view new_text, bool replace_all,
                            const WriteOptions& options) {
    ReplaceResult result;
    if (old_text == new_text) {
        result.ok = true;
        result.count = 0;
        result.err = "NO_OP: old_text equals new_text";
        return result;
    }
    if (old_text.empty()) {
        result.err = "EMPTY_PATTERN: old_text must not be empty";
        return result;
    }

    std::string content;
    if (!read_file_bytes(path, &content)) {
        result.err = "NOT_FOUND: cannot read '" + path + "'";
        return result;
    }

    std::vector<std::size_t> positions;
    std::size_t pos = 0;
    while ((pos = content.find(old_text, pos)) != std::string::npos) {
        positions.push_back(pos);
        pos += old_text.size();
    }
    result.count = positions.size();
    if (positions.empty()) {
        result.err = "NOT_FOUND: '" + std::string(old_text) + "' does not occur in '" + path + "'";
        return result;
    }
    if (positions.size() > 1 && !replace_all) {
        result.err = "AMBIGUOUS: '" + std::string(old_text) + "' occurs " +
                     std::to_string(positions.size()) + " times in '" + path + "'";
        return result;
    }

    std::string replaced;
    replaced.reserve(content.size() + positions.size() * new_text.size());
    std::size_t last = 0;
    for (const std::size_t at : positions) {
        replaced.append(content, last, at - last);
        replaced.append(new_text);
        last = at + old_text.size();
    }
    replaced.append(content, last, std::string::npos);

    const WriteResult written = atomic_write(path, replaced, options);
    if (!written.ok) {
        result.err = "WRITE_FAILED: " + written.err;
        return result;
    }
    result.ok = true;
    return result;
}

/* =========================================================================
 * Multi-file atomic patch set (U01 shadow worktree root)
 *
 * Every file in `diff` is validated and applied in memory first. Only when
 * all of them succeed does the commit phase touch the filesystem. The commit
 * phase is journaled: if a write or trash move fails midway, already-applied
 * files are restored (writes from their original bytes, deletions from the
 * trash) so the root is left as it was.
 *
 * Deletions go through cyber::safefs::safe_remove_within: a deleted file is
 * moved to the XDG trash, never unlinked. The root is the containment
 * boundary; every target path must resolve inside it.
 * ========================================================================= */
bool apply_unified_diff_set(const std::filesystem::path& root, std::string_view diff,
                            const PatchOptions& options, std::string* err,
                            std::vector<std::pair<std::string, PatchStatus>>* file_results,
                            PatchSetReceipt* receipt) {
    auto set_err = [err](std::string message) {
        if (err != nullptr) {
            *err = std::move(message);
        }
    };
    if (file_results != nullptr) {
        file_results->clear();
    }
    if (receipt != nullptr) {
        receipt->files.clear();
        receipt->trash_root.clear();
    }
    if (root.empty()) {
        set_err("OUTSIDE_ROOT: empty shadow root");
        return false;
    }

    std::vector<FilePatch> patches;
    std::string parse_err;
    if (!parse_unified_diff(diff, &patches, &parse_err)) {
        set_err(parse_err);
        return false;
    }

    struct PlannedOp {
        std::filesystem::path target;
        std::string original;
        std::string content;
        std::string sha_before;
        bool deletion = false;
        bool existed = false;
    };

    std::vector<PlannedOp> ops;
    ops.reserve(patches.size());
    for (const auto& fp : patches) {
        const bool deletion = fp.new_path == "/dev/null" && fp.old_path != "/dev/null";
        const bool creation = fp.old_path == "/dev/null" && fp.new_path != "/dev/null";
        std::string raw = fp.new_path;
        if (raw.empty() || raw == "/dev/null") {
            raw = fp.old_path;
        }
        if (raw.empty() || raw == "/dev/null") {
            set_err("INVALID_DIFF: file patch without a usable path");
            return false;
        }
        std::filesystem::path target(raw);
        if (!target.is_absolute()) {
            target = root / target;
        }
        if (!cyber::safefs::path_within(root, target)) {
            set_err("OUTSIDE_ROOT: '" + target.string() + "' is not within '" + root.string() +
                    "'");
            return false;
        }
        if (!options.allowed_root.empty() &&
            !cyber::safefs::path_within(options.allowed_root, target)) {
            set_err("OUTSIDE_ROOT: '" + target.string() + "' is not within '" +
                    options.allowed_root.string() + "'");
            return false;
        }
        for (const auto& prior : ops) {
            if (prior.target == target) {
                set_err("INVALID_DIFF: '" + target.string() + "' appears more than once");
                return false;
            }
        }
        if (fp.hunks.empty()) {
            set_err("INVALID_DIFF: '" + target.string() + "' has no hunks");
            return false;
        }

        std::error_code ec;
        const bool existed = std::filesystem::exists(target, ec);
        std::string original;
        if (existed && !read_file_bytes(target, &original)) {
            set_err("NOT_FOUND: cannot read '" + target.string() + "'");
            return false;
        }
        if (!existed && !creation) {
            set_err("NOT_FOUND: cannot read '" + target.string() + "'");
            return false;
        }

        std::vector<TextLine> lines = split_lines(original);
        int delta = 0;
        for (const auto& hunk : fp.hunks) {
            const HunkOutcome outcome = apply_hunk(lines, hunk, options.fuzz_lines, delta);
            if (!outcome.ok) {
                set_err(outcome.err + " (" + target.string() + ")");
                return false; /* all-or-nothing: nothing has been written yet */
            }
        }

        PlannedOp op;
        op.target = target;
        op.original = existed ? original : std::string();
        op.content = join_lines(lines);
        op.sha_before = existed ? cyber::safefs::sha256_hex(original) : std::string();
        op.deletion = deletion;
        op.existed = existed;
        ops.push_back(std::move(op));
    }

    if (options.dry_run) {
        if (file_results != nullptr) {
            for (const auto& op : ops) {
                file_results->emplace_back(op.target.string(), PatchStatus::DryRun);
            }
        }
        return true;
    }

    struct AppliedOp {
        std::filesystem::path target;
        std::string original;
        std::string sha_before;
        std::string sha_after;
        std::string trash_info;
        bool deletion = false;
        bool existed = false;
    };
    std::vector<AppliedOp> done;
    std::vector<std::filesystem::path> created_dirs;
    bool failed = false;
    std::string fail_err;
    const std::filesystem::path trash_root =
        options.trash_root.empty() ? cyber::safefs::default_trash() : options.trash_root;

    for (const auto& op : ops) {
        if (op.deletion) {
            const cyber::safefs::TrashResult trashed =
                cyber::safefs::safe_remove_within(root, op.target, trash_root);
            if (!trashed.ok) {
                failed = true;
                fail_err = "TRASH_REFUSED: " + trashed.reason;
                break;
            }
            AppliedOp applied;
            applied.target = op.target;
            applied.deletion = true;
            applied.existed = true;
            applied.sha_before = op.sha_before;
            applied.trash_info = trashed.info_path;
            done.push_back(std::move(applied));
            continue;
        }

        const std::filesystem::path parent = op.target.parent_path();
        std::vector<std::filesystem::path> missing;
        for (auto p = parent; !p.empty() && !std::filesystem::exists(p); p = p.parent_path()) {
            missing.push_back(p);
        }
        for (auto it = missing.rbegin(); it != missing.rend(); ++it) {
            if (!cyber::safefs::path_within(root, *it)) {
                failed = true;
                fail_err = "OUTSIDE_ROOT: cannot create '" + it->string() + "'";
                break;
            }
            std::error_code ec;
            if (std::filesystem::create_directory(*it, ec)) {
                created_dirs.push_back(*it);
            } else if (ec) {
                failed = true;
                fail_err = "MKDIR_FAILED: " + it->string() + ": " + ec.message();
                break;
            }
        }
        if (failed) {
            break;
        }

        WriteOptions write_options;
        write_options.backup_dir = options.backup_dir;
        write_options.allowed_root = root;
        const WriteResult written = atomic_write(op.target.string(), op.content, write_options);
        if (!written.ok) {
            failed = true;
            fail_err = written.err;
            break;
        }
        AppliedOp applied;
        applied.target = op.target;
        applied.original = op.original;
        applied.existed = op.existed;
        applied.sha_before = op.sha_before;
        applied.sha_after = written.sha256_after;
        done.push_back(std::move(applied));
    }

    if (failed) {
        /* Journal rollback in reverse order. */
        for (auto it = done.rbegin(); it != done.rend(); ++it) {
            if (it->deletion) {
                if (!it->trash_info.empty()) {
                    std::string why;
                    (void)cyber::safefs::restore_from_trash(it->trash_info, &why);
                }
            } else if (it->existed) {
                WriteOptions restore_options;
                restore_options.allowed_root = root;
                (void)atomic_write(it->target.string(), it->original, restore_options);
            } else {
                (void)cyber::safefs::safe_remove_within(root, it->target, trash_root);
            }
        }
        for (auto it = created_dirs.rbegin(); it != created_dirs.rend(); ++it) {
            std::error_code ec;
            std::filesystem::remove(*it, ec);
        }
        set_err(fail_err);
        return false;
    }

    if (file_results != nullptr) {
        for (const auto& op : ops) {
            file_results->emplace_back(op.target.string(), PatchStatus::Applied);
        }
    }
    if (receipt != nullptr) {
        receipt->trash_root = trash_root;
        for (const auto& applied : done) {
            PatchSetFileReceipt record;
            record.path = applied.target.string();
            record.sha256_before = applied.sha_before;
            record.sha256_after = applied.sha_after;
            record.original = applied.original;
            record.trash_info = applied.trash_info;
            record.existed = applied.existed;
            record.deleted = applied.deletion;
            receipt->files.push_back(std::move(record));
        }
    }
    return true;
}

bool apply_unified_diff_set(const std::filesystem::path& root, std::string_view diff,
                            std::string* err) {
    return apply_unified_diff_set(root, diff, PatchOptions{}, err, nullptr, nullptr);
}

/* =========================================================================
 * SHA-exact rollback (U01)
 *
 * A receipt is only valid for the exact post-apply state it was recorded
 * from. Every file is verified before anything is touched: a single
 * mismatch means NOTHING is restored. Restoration is journaled in reverse
 * order; writes are atomic, created files go to the trash, deletions come
 * back from the trash. The final state is re-hashed against the receipt.
 * ========================================================================= */
bool rollback_patch_set(const PatchSetReceipt& receipt, const std::filesystem::path& root,
                        std::string* err) {
    if (receipt.files.empty()) {
        if (err != nullptr) {
            *err = "NODATA: empty rollback receipt";
        }
        return false;
    }

    /* Phase 1: verify the current state matches the receipt exactly. */
    for (const auto& entry : receipt.files) {
        const std::filesystem::path target(entry.path);
        if (!root.empty() && !cyber::safefs::path_within(root, target)) {
            if (err != nullptr) {
                *err = "OUTSIDE_ROOT: '" + entry.path + "' is not within '" + root.string() + "'";
            }
            return false;
        }
        std::error_code ec;
        const bool exists = std::filesystem::exists(target, ec);
        if (entry.deleted) {
            if (exists) {
                if (err != nullptr) {
                    *err = "STALE_RECEIPT: deleted path reappeared at '" + entry.path + "'";
                }
                return false;
            }
            if (entry.trash_info.empty() || !std::filesystem::exists(entry.trash_info, ec)) {
                if (err != nullptr) {
                    *err = "NODATA: trash record missing for '" + entry.path + "'";
                }
                return false;
            }
            continue;
        }
        if (!exists) {
            if (err != nullptr) {
                *err = "STALE_RECEIPT: '" + entry.path + "' is missing";
            }
            return false;
        }
        std::string current;
        if (!read_file_bytes(target, &current)) {
            if (err != nullptr) {
                *err = "NODATA: cannot read '" + entry.path + "'";
            }
            return false;
        }
        if (cyber::safefs::sha256_hex(current) != entry.sha256_after) {
            if (err != nullptr) {
                *err = "STALE_RECEIPT: '" + entry.path + "' changed since the patch was applied";
            }
            return false;
        }
    }

    /* Phase 2: restore in reverse order. */
    for (auto it = receipt.files.rbegin(); it != receipt.files.rend(); ++it) {
        const auto& entry = *it;
        if (entry.deleted) {
            std::string why;
            if (!cyber::safefs::restore_from_trash(entry.trash_info, &why)) {
                if (err != nullptr) {
                    *err = "ROLLBACK_FAILED: cannot restore '" + entry.path + "': " + why;
                }
                return false;
            }
        } else if (entry.existed) {
            WriteOptions options;
            options.allowed_root = root;
            const WriteResult written = atomic_write(entry.path, entry.original, options);
            if (!written.ok) {
                if (err != nullptr) {
                    *err = "ROLLBACK_FAILED: '" + entry.path + "': " + written.err;
                }
                return false;
            }
        } else {
            const std::filesystem::path trash_root = receipt.trash_root.empty()
                                                         ? cyber::safefs::default_trash()
                                                         : receipt.trash_root;
            const cyber::safefs::TrashResult trashed =
                cyber::safefs::safe_remove_within(root, entry.path, trash_root);
            if (!trashed.ok) {
                if (err != nullptr) {
                    *err = "ROLLBACK_FAILED: cannot trash created file '" + entry.path + "': " +
                           trashed.reason;
                }
                return false;
            }
        }
    }

    /* Phase 3: verify the restored state against the recorded before-hashes. */
    for (const auto& entry : receipt.files) {
        const std::filesystem::path target(entry.path);
        std::error_code ec;
        const bool exists = std::filesystem::exists(target, ec);
        if (entry.sha256_before.empty()) {
            if (exists) {
                if (err != nullptr) {
                    *err = "ROLLBACK_MISMATCH: '" + entry.path + "' should not exist";
                }
                return false;
            }
            continue;
        }
        std::string restored;
        if (!exists || !read_file_bytes(target, &restored) ||
            cyber::safefs::sha256_hex(restored) != entry.sha256_before) {
            if (err != nullptr) {
                *err = "ROLLBACK_MISMATCH: '" + entry.path + "' does not match its before-hash";
            }
            return false;
        }
    }
    return true;
}

} // namespace cyber::patch
