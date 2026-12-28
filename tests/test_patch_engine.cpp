#include "cyber/patch_engine.hpp"
#include "cyber/safe_fs.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::patch;

namespace {

int g_failures = 0;

void check(bool cond, const std::string& what) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what.c_str());
        ++g_failures;
    }
}

struct TempDir {
    fs::path path;
    explicit TempDir(const std::string& tag) {
        static test_support::ScratchRoot root;
        static int counter = 0;
        path = root.path() / ("patch_" + tag + "_" + std::to_string(counter++));
        std::error_code ec;
        fs::remove_all(path, ec);
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
};

void write_file(const fs::path& p, std::string_view content) {
    fs::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
}

std::string read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

std::string sha_of(const fs::path& p) {
    return cyber::safefs::sha256_hex(read_file(p));
}

bool has_temp_leftovers(const fs::path& dir) {
    std::error_code ec;
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
        if (it->path().filename().string().find("cyber-tmp") != std::string::npos) {
            return true;
        }
    }
    return false;
}

unsigned mode_of(const fs::path& p) {
    struct stat st {};
    if (::stat(p.c_str(), &st) != 0) {
        return 0;
    }
    return static_cast<unsigned>(st.st_mode & 07777);
}

/* ------------------------------------------------------------------ */

void test_atomic_write_success() {
    TempDir tmp("atomic_ok");
    const fs::path file = tmp.path / "file.txt";
    write_file(file, "hello\n");
    ::chmod(file.c_str(), 0640);

    WriteOptions options;
    options.allowed_root = tmp.path;
    const WriteResult r = atomic_write(file.string(), "hello world\n", options);
    check(r.ok, "atomic_write succeeds (" + r.err + ")");
    check(read_file(file) == "hello world\n", "atomic_write replaced content");
    check(mode_of(file) == 0640, "atomic_write preserved the file mode");
    check(r.sha256_before == cyber::safefs::sha256_hex("hello\n"),
          "atomic_write reports sha256_before");
    check(r.sha256_after == cyber::safefs::sha256_hex("hello world\n"),
          "atomic_write reports sha256_after");
    check(!has_temp_leftovers(tmp.path), "atomic_write leaves no temp file");

    const fs::path fresh = tmp.path / "new.txt";
    const WriteResult n = atomic_write(fresh.string(), "brand new\n", options);
    check(n.ok, "atomic_write creates a new file (" + n.err + ")");
    check(n.sha256_before.empty(), "new file has no sha256_before");
    check(read_file(fresh) == "brand new\n", "new file content");
}

void test_atomic_write_injected_failure() {
    TempDir tmp("atomic_fail");
    const fs::path file = tmp.path / "keep.txt";
    const std::string original = "original bytes\n";
    write_file(file, original);

    WriteOptions options;
    options.allowed_root = tmp.path;
    for (const FailMode mode : {FailMode::BeforeRename, FailMode::AfterWrite}) {
        options.fail_mode = mode;
        const WriteResult r = atomic_write(file.string(), "changed bytes\n", options);
        check(!r.ok, "injected failure is reported");
        check(r.err.find("INJECTED_FAILURE") != std::string::npos,
              "injected failure is typed (" + r.err + ")");
        check(read_file(file) == original, "injected failure leaves the original byte-identical");
        check(!has_temp_leftovers(tmp.path), "injected failure cleans up its temp file");
    }
}

void test_line_endings() {
    TempDir tmp("eol");
    const fs::path file = tmp.path / "eol.txt";
    WriteOptions options;
    options.allowed_root = tmp.path;

    write_file(file, "a\r\nb\r\n");
    check(atomic_write(file.string(), "a\nB\n", options).ok, "CRLF write ok");
    check(read_file(file) == "a\r\nB\r\n", "CRLF stays CRLF after a pure-LF replacement");

    check(atomic_write(file.string(), "x\r\ny\r\n", options).ok, "explicit CRLF write ok");
    check(read_file(file) == "x\r\ny\r\n", "explicit CRLF is preserved");

    write_file(file, "a\nb\n");
    check(atomic_write(file.string(), "a\nB\n", options).ok, "LF write ok");
    check(read_file(file) == "a\nB\n", "LF stays LF");

    write_file(file, "a\r\nb\nc\n");
    check(atomic_write(file.string(), "A\r\nB\nC\n", options).ok, "mixed write ok");
    check(read_file(file) == "A\r\nB\nC\n", "mixed endings stay byte-for-byte");
}

void test_backup_and_root() {
    TempDir tmp("backup");
    const fs::path file = tmp.path / "doc.txt";
    write_file(file, "old content\n");

    WriteOptions options;
    options.allowed_root = tmp.path;
    options.backup_dir = (tmp.path / "backups").string();
    const WriteResult r = atomic_write(file.string(), "new content\n", options);
    check(r.ok, "atomic_write with backup succeeds (" + r.err + ")");
    check(!r.backup_path.empty(), "backup path is reported");
    check(read_file(r.backup_path) == "old content\n", "backup holds the previous content");
    check(read_file(file) == "new content\n", "target has the new content");

    const fs::path outside = tmp.path / "outside" / "secret.txt";
    write_file(outside, "keep me\n");
    WriteOptions restricted;
    restricted.allowed_root = tmp.path / "allowed";
    fs::create_directories(restricted.allowed_root);
    const WriteResult refused = atomic_write(outside.string(), "nope\n", restricted);
    check(!refused.ok, "write outside the allowed root is refused");
    check(refused.err.find("OUTSIDE_ROOT") != std::string::npos,
          "outside-root refusal is typed (" + refused.err + ")");
    check(read_file(outside) == "keep me\n", "outside-root refusal leaves the file untouched");
}

/* ------------------------------------------------------------------ */

const char* kSimpleDiff =
    "--- a/file.txt\n"
    "+++ b/file.txt\n"
    "@@ -1,3 +1,3 @@\n"
    " one\n"
    "-two\n"
    "+TWO\n"
    " three\n";

void test_parse() {
    std::vector<FilePatch> patches;
    std::string err;
    check(parse_unified_diff(kSimpleDiff, &patches, &err), "parse simple diff (" + err + ")");
    check(patches.size() == 1, "parse yields one file patch");
    check(patches.size() == 1 && patches[0].hunks.size() == 1, "parse yields one hunk");
    if (patches.size() == 1 && patches[0].hunks.size() == 1) {
        const Hunk& h = patches[0].hunks[0];
        check(h.old_start == 1 && h.old_count == 3, "hunk old range parsed");
        check(h.new_start == 1 && h.new_count == 3, "hunk new range parsed");
        check(h.lines.size() == 4, "hunk body lines parsed");
    }
    check(!parse_unified_diff("not a diff", &patches, &err), "parse rejects garbage");
}

void test_diff_apply() {
    TempDir tmp("diff");
    const fs::path file = tmp.path / "file.txt";
    write_file(file, "one\ntwo\nthree\n");
    PatchOptions options;
    options.allowed_root = tmp.path;

    const PatchResult r = apply_unified_diff(file.string(), kSimpleDiff, options);
    check(r.ok, "unified diff applies (" + r.err + ")");
    check(r.status == PatchStatus::Applied, "unified diff status APPLIED");
    check(read_file(file) == "one\nTWO\nthree\n", "unified diff result");
}

void test_diff_crlf() {
    TempDir tmp("diff_crlf");
    const fs::path file = tmp.path / "file.txt";
    write_file(file, "one\r\ntwo\r\nthree\r\n");
    PatchOptions options;
    options.allowed_root = tmp.path;
    const PatchResult r = apply_unified_diff(file.string(), kSimpleDiff, options);
    check(r.ok, "unified diff applies to CRLF file (" + r.err + ")");
    check(read_file(file) == "one\r\nTWO\r\nthree\r\n", "unified diff preserves CRLF");
}

void test_diff_dry_run() {
    TempDir tmp("diff_dry");
    const fs::path file = tmp.path / "file.txt";
    const std::string original = "one\ntwo\nthree\n";
    write_file(file, original);
    PatchOptions options;
    options.allowed_root = tmp.path;
    options.dry_run = true;
    const PatchResult r = apply_unified_diff(file.string(), kSimpleDiff, options);
    check(r.ok, "dry run reports success (" + r.err + ")");
    check(r.status == PatchStatus::DryRun, "dry run status");
    check(r.applied_text == "one\nTWO\nthree\n", "dry run reports the applied text");
    check(read_file(file) == original, "dry run does not write");
}

void test_diff_conflict() {
    TempDir tmp("diff_conflict");
    const fs::path file = tmp.path / "file.txt";
    const std::string original = "alpha\ndup\nbeta\ndup\ngamma\n";
    write_file(file, original);
    const char* diff =
        "--- a/file.txt\n"
        "+++ b/file.txt\n"
        "@@ -3,1 +3,1 @@\n"
        "-dup\n"
        "+DUP\n";
    PatchOptions options;
    options.allowed_root = tmp.path;
    const PatchResult r = apply_unified_diff(file.string(), diff, options);
    check(!r.ok, "ambiguous context is refused");
    check(r.status == PatchStatus::Conflict, "ambiguous context is typed CONFLICT");
    check(read_file(file) == original, "conflict leaves the file untouched");
}

void test_diff_stale() {
    TempDir tmp("diff_stale");
    const fs::path file = tmp.path / "file.txt";
    const std::string original = "one\ntwo\nthree\n";
    write_file(file, original);
    const char* diff =
        "--- a/file.txt\n"
        "+++ b/file.txt\n"
        "@@ -1,1 +1,1 @@\n"
        "-nope\n"
        "+NOPE\n";
    PatchOptions options;
    options.allowed_root = tmp.path;
    const PatchResult r = apply_unified_diff(file.string(), diff, options);
    check(!r.ok, "stale context is refused");
    check(r.status == PatchStatus::Stale, "stale context is typed STALE");
    check(read_file(file) == original, "stale context leaves the file untouched");
}

void test_diff_partial_failure() {
    TempDir tmp("diff_partial");
    const fs::path file = tmp.path / "file.txt";
    const std::string original = "a\nb\nc\nd\ne\n";
    write_file(file, original);
    const char* diff =
        "--- a/file.txt\n"
        "+++ b/file.txt\n"
        "@@ -1,1 +1,1 @@\n"
        "-a\n"
        "+A\n"
        "@@ -99,1 +99,1 @@\n"
        "-nope\n"
        "+NOPE\n";
    PatchOptions options;
    options.allowed_root = tmp.path;
    const PatchResult r = apply_unified_diff(file.string(), diff, options);
    check(!r.ok, "partial hunk failure is refused");
    check(read_file(file) == original, "partial hunk failure leaves the file untouched");
}

void test_diff_fuzz() {
    TempDir tmp("diff_fuzz");
    const fs::path file = tmp.path / "file.txt";
    write_file(file, "x\none\ntwo\nthree\n");
    const char* diff =
        "--- a/file.txt\n"
        "+++ b/file.txt\n"
        "@@ -1,2 +1,2 @@\n"
        " one\n"
        "-two\n"
        "+TWO\n";
    PatchOptions options;
    options.allowed_root = tmp.path;
    options.fuzz_lines = 3;
    const PatchResult r = apply_unified_diff(file.string(), diff, options);
    check(r.ok, "bounded fuzz finds the shifted context (" + r.err + ")");
    check(read_file(file) == "x\none\nTWO\nthree\n", "fuzz result");
}

/* ------------------------------------------------------------------ */
/* Multi-file atomic patch set inside a shadow worktree (U01)          */

const char* kThreeFileDiff =
    "--- a/one.txt\n"
    "+++ b/one.txt\n"
    "@@ -1,2 +1,2 @@\n"
    " alpha\n"
    "-beta\n"
    "+BETA\n"
    "--- a/two.txt\n"
    "+++ b/two.txt\n"
    "@@ -1,2 +1,2 @@\n"
    " gamma\n"
    "-delta\n"
    "+DELTA\n"
    "--- a/three.txt\n"
    "+++ b/three.txt\n"
    "@@ -1,1 +1,1 @@\n"
    "-epsilon\n"
    "+EPSILON\n";

void test_multifile_apply_atomic() {
    TempDir tmp("multifile_apply");
    const fs::path root = tmp.path / "worktree";
    write_file(root / "one.txt", "alpha\nbeta\n");
    write_file(root / "two.txt", "gamma\ndelta\n");
    write_file(root / "three.txt", "epsilon\n");

    PatchOptions options;
    options.allowed_root = root;
    std::string err;
    std::vector<std::pair<std::string, PatchStatus>> results;
    check(apply_unified_diff_set(root, kThreeFileDiff, options, &err, &results),
          "3-file patch applies atomically (" + err + ")");
    check(results.size() == 3, "3-file patch reports 3 file results");
    check(read_file(root / "one.txt") == "alpha\nBETA\n", "file one matches byte-for-byte");
    check(read_file(root / "two.txt") == "gamma\nDELTA\n", "file two matches byte-for-byte");
    check(read_file(root / "three.txt") == "EPSILON\n", "file three matches byte-for-byte");
}

void test_multifile_failure_atomic() {
    TempDir tmp("multifile_fail");
    const fs::path root = tmp.path / "worktree";
    write_file(root / "first.txt", "keep\nthis\n");
    write_file(root / "second.txt", "original\n");
    const std::string first_before = sha_of(root / "first.txt");
    const std::string second_before = sha_of(root / "second.txt");

    const char* diff =
        "--- a/first.txt\n"
        "+++ b/first.txt\n"
        "@@ -1,2 +1,2 @@\n"
        " keep\n"
        "-this\n"
        "+THIS\n"
        "--- a/second.txt\n"
        "+++ b/second.txt\n"
        "@@ -1,1 +1,1 @@\n"
        "-nope\n"
        "+NOPE\n";

    PatchOptions options;
    options.allowed_root = root;
    std::string err;
    check(!apply_unified_diff_set(root, diff, options, &err, nullptr),
          "context mismatch in the 2nd file refuses the whole set");
    check(err.find("STALE") != std::string::npos,
          "2nd-file mismatch is typed STALE (" + err + ")");
    check(sha_of(root / "first.txt") == first_before,
          "1st file SHA-256 is identical after the refusal");
    check(read_file(root / "first.txt") == "keep\nthis\n",
          "1st file bytes are identical after the refusal");
    check(sha_of(root / "second.txt") == second_before, "2nd file is untouched");
}

void test_malformed_diff_no_writes() {
    TempDir tmp("malformed");
    const fs::path root = tmp.path / "worktree";
    write_file(root / "x.txt", "one\ntwo\nthree\n");
    const std::string before = sha_of(root / "x.txt");

    struct Case {
        const char* name;
        const char* diff;
    };
    const Case cases[] = {
        {"bad hunk header", "--- a/x.txt\n+++ b/x.txt\n@@ nonsense @@\n"},
        {"+++ before ---", "+++ b/x.txt\n@@ -1,1 +1,1 @@\n-one\n+ONE\n"},
        {"truncated hunk",
         "--- a/x.txt\n+++ b/x.txt\n@@ -1,3 +1,3 @@\n-one\n+ONE\n two\n"},
        {"excess hunk lines",
         "--- a/x.txt\n+++ b/x.txt\n@@ -1,1 +1,1 @@\n-one\n+ONE\n two\n"},
    };
    for (const auto& c : cases) {
        PatchOptions options;
        options.allowed_root = root;
        std::string err;
        const bool applied = apply_unified_diff_set(root, c.diff, options, &err, nullptr);
        check(!applied, std::string("malformed diff is refused: ") + c.name);
        check(err.find("INVALID_DIFF") != std::string::npos,
              std::string("malformed diff is a typed parse error: ") + c.name + " (" + err +
                  ")");
        check(sha_of(root / "x.txt") == before,
              std::string("malformed diff wrote nothing: ") + c.name);
    }
}

void test_rollback_sha_exact() {
    TempDir tmp("rollback");
    const fs::path root = tmp.path / "worktree";
    const fs::path trash = tmp.path / "Trash";
    write_file(root / "one.txt", "alpha\nbeta\n");
    write_file(root / "two.txt", "gamma\ndelta\n");
    write_file(root / "gone.txt", "delete me\n");
    const std::string one_before = sha_of(root / "one.txt");
    const std::string two_before = sha_of(root / "two.txt");
    const std::string gone_before = sha_of(root / "gone.txt");

    const char* diff =
        "--- a/one.txt\n"
        "+++ b/one.txt\n"
        "@@ -1,2 +1,2 @@\n"
        " alpha\n"
        "-beta\n"
        "+BETA\n"
        "--- a/two.txt\n"
        "+++ b/two.txt\n"
        "@@ -1,2 +1,2 @@\n"
        " gamma\n"
        "-delta\n"
        "+DELTA\n"
        "--- a/gone.txt\n"
        "+++ /dev/null\n"
        "@@ -1,1 +0,0 @@\n"
        "-delete me\n"
        "--- /dev/null\n"
        "+++ b/new.txt\n"
        "@@ -0,0 +1,2 @@\n"
        "+brand\n"
        "+new\n";

    PatchOptions options;
    options.allowed_root = root;
    options.trash_root = trash;
    std::string err;
    PatchSetReceipt receipt;
    check(apply_unified_diff_set(root, diff, options, &err, nullptr, &receipt),
          "multi-file apply with a deletion and a creation succeeds (" + err + ")");
    check(receipt.files.size() == 4, "receipt records all 4 files");
    check(read_file(root / "one.txt") == "alpha\nBETA\n", "applied one");
    check(!fs::exists(root / "gone.txt"), "deletion removed the original");
    check(read_file(root / "new.txt") == "brand\nnew\n", "creation content");

    check(rollback_patch_set(receipt, root, &err), "rollback succeeds (" + err + ")");
    check(sha_of(root / "one.txt") == one_before, "rollback restores one SHA-exact");
    check(sha_of(root / "two.txt") == two_before, "rollback restores two SHA-exact");
    check(sha_of(root / "gone.txt") == gone_before,
          "rollback restores the deleted file SHA-exact");
    check(!fs::exists(root / "new.txt"), "rollback trashes the created file");

    /* A stale receipt must restore nothing at all. */
    check(apply_unified_diff_set(root, diff, options, &err, nullptr, &receipt),
          "re-apply for the staleness test (" + err + ")");
    const std::string one_applied = sha_of(root / "one.txt");
    write_file(root / "two.txt", "tampered\n");
    const std::string tampered_sha = sha_of(root / "two.txt");
    err.clear();
    check(!rollback_patch_set(receipt, root, &err), "stale receipt refuses rollback");
    check(err.find("STALE_RECEIPT") != std::string::npos,
          "stale receipt is typed STALE_RECEIPT (" + err + ")");
    check(sha_of(root / "one.txt") == one_applied, "stale receipt restored nothing");
    check(sha_of(root / "two.txt") == tampered_sha,
          "stale receipt left the tampered file alone");
}

/* ------------------------------------------------------------------ */

void test_replace() {
    TempDir tmp("replace");
    const fs::path file = tmp.path / "text.txt";
    write_file(file, "hello world\n");

    ReplaceResult r = replace_exact(file.string(), "world", "there", false);
    check(r.ok && r.count == 1, "replace unique succeeds");
    check(read_file(file) == "hello there\n", "replace unique content");

    r = replace_exact(file.string(), "zzz", "y", false);
    check(!r.ok, "replace missing text fails");
    check(r.err.find("NOT_FOUND") != std::string::npos, "replace missing is typed NOT_FOUND");
    check(read_file(file) == "hello there\n", "replace missing leaves file untouched");

    write_file(file, "aa aa\n");
    r = replace_exact(file.string(), "aa", "bb", false);
    check(!r.ok, "replace ambiguous fails");
    check(r.err.find("AMBIGUOUS") != std::string::npos, "replace multiple is typed AMBIGUOUS");
    check(r.count == 2, "replace reports the match count");
    check(read_file(file) == "aa aa\n", "replace ambiguous leaves file untouched");

    r = replace_exact(file.string(), "aa", "bb", true);
    check(r.ok && r.count == 2, "replace_all succeeds");
    check(read_file(file) == "bb bb\n", "replace_all content");

    r = replace_exact(file.string(), "bb", "bb", false);
    check(r.ok && r.count == 0, "replace identical is a no-op");
    check(r.err.find("NO_OP") != std::string::npos, "replace identical is typed NO_OP");
}

void test_replace_root() {
    TempDir tmp("replace_root");
    const fs::path file = tmp.path / "text.txt";
    write_file(file, "keep\n");
    WriteOptions options;
    options.allowed_root = tmp.path / "elsewhere";
    fs::create_directories(options.allowed_root);
    const ReplaceResult r = replace_exact(file.string(), "keep", "change", false, options);
    check(!r.ok, "replace outside the allowed root fails");
    check(r.err.find("OUTSIDE_ROOT") != std::string::npos,
          "replace outside root is typed (" + r.err + ")");
    check(read_file(file) == "keep\n", "replace outside root leaves file untouched");
}

void test_trash_still_works() {
    TempDir tmp("trash");
    const fs::path file = tmp.path / "delete_me.txt";
    write_file(file, "trash me");
    const auto trashed = cyber::safefs::safe_remove(file, tmp.path / "Trash");
    check(trashed.ok, "trash-only deletion still works (" + trashed.reason + ")");
    check(!fs::exists(file), "trashed file is gone from its original path");
    check(read_file(trashed.trashed_path) == "trash me", "trashed payload intact");
}

} // namespace

int main() {
    test_atomic_write_success();
    test_atomic_write_injected_failure();
    test_line_endings();
    test_backup_and_root();

    test_parse();
    test_diff_apply();
    test_diff_crlf();
    test_diff_dry_run();
    test_diff_conflict();
    test_diff_stale();
    test_diff_partial_failure();
    test_diff_fuzz();

    test_multifile_apply_atomic();
    test_multifile_failure_atomic();
    test_malformed_diff_no_writes();
    test_rollback_sha_exact();

    test_replace();
    test_replace_root();
    test_trash_still_works();

    if (g_failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("all patch_engine tests passed\n");
    return 0;
}
