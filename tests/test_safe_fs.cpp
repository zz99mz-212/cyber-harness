#include "cyber/safe_fs.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;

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
        static int counter = 0;
        path = fs::path("/tmp/opencode") /
               ("safefs_" + tag + "_" + std::to_string(::getpid()) + "_" +
                std::to_string(counter++));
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

std::string percent_decode(std::string_view in) {
    auto hex = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::string out;
    for (std::size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '%' && i + 2 < in.size()) {
            const int hi = hex(in[i + 1]);
            const int lo = hex(in[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(in[i]);
    }
    return out;
}

struct ParsedInfo {
    std::string path;
    std::string date;
};

ParsedInfo parse_info(const fs::path& info) {
    ParsedInfo parsed;
    std::ifstream in(info);
    std::string line;
    bool section = false;
    while (std::getline(in, line)) {
        if (line == "[Trash Info]") {
            section = true;
            continue;
        }
        if (!section) {
            continue;
        }
        const auto eq = line.find('=');
        if (eq == std::string::npos) {
            continue;
        }
        const std::string key = line.substr(0, eq);
        const std::string value = line.substr(eq + 1);
        if (key == "Path") {
            parsed.path = percent_decode(value);
        } else if (key == "DeletionDate") {
            parsed.date = value;
        }
    }
    return parsed;
}

using cyber::safefs::CommandClass;
using cyber::safefs::classify_command;
using cyber::safefs::command_allowed;

CommandClass classify(std::initializer_list<const char*> args, std::string* reason) {
    std::vector<std::string> argv;
    for (const char* a : args) {
        argv.emplace_back(a);
    }
    return classify_command(argv, reason);
}

void expect_class(std::initializer_list<const char*> args, CommandClass want,
                  std::string_view reason_contains) {
    std::string reason;
    const CommandClass got = classify(args, &reason);
    std::string label;
    for (const char* a : args) {
        if (!label.empty()) label += " ";
        label += a;
    }
    check(got == want, "classify [" + label + "] expected " +
                           (want == CommandClass::Safe        ? "Safe"
                            : want == CommandClass::Destructive ? "Destructive"
                                                               : "Unknown") +
                           " got " +
                           (got == CommandClass::Safe        ? "Safe"
                            : got == CommandClass::Destructive ? "Destructive"
                                                              : "Unknown") +
                           " (" + reason + ")");
    check(reason.find(reason_contains) != std::string::npos,
          "reason for [" + label + "] contains '" + std::string(reason_contains) +
              "' (got: " + reason + ")");
    if (want == CommandClass::Safe) {
        std::string allowed_reason;
        check(command_allowed(std::vector<std::string>(args.begin(), args.end()),
                              &allowed_reason),
              "command_allowed true for [" + label + "]");
    } else {
        std::string refused_reason;
        check(!command_allowed(std::vector<std::string>(args.begin(), args.end()),
                               &refused_reason),
              "command_allowed false for [" + label + "]");
    }
}

void test_classification() {
    expect_class({"rm", "-rf", "/tmp/x"}, CommandClass::Destructive, "recursive");
    expect_class({"rm", "/tmp/x"}, CommandClass::Destructive, "removal");
    expect_class({"dd", "if=/dev/zero", "of=/dev/sda"}, CommandClass::Destructive, "dd");
    expect_class({"mkfs.ext4", "/dev/sda1"}, CommandClass::Destructive, "mkfs");
    expect_class({"git", "reset", "--hard"}, CommandClass::Destructive, "--hard");
    expect_class({"git", "clean", "-fdx"}, CommandClass::Destructive, "untracked");
    expect_class({"find", ".", "-delete"}, CommandClass::Destructive, "-delete");
    expect_class({"echo", "hi", "|", "sh"}, CommandClass::Destructive, "metacharacter");
    expect_class({"echo", "hi", "&&", "sh"}, CommandClass::Destructive, "metacharacter");
    expect_class({":(){ :|:& };:"}, CommandClass::Destructive, "fork bomb");
    expect_class({">", "/dev/sda"}, CommandClass::Destructive, "device");
    expect_class({"chmod", "-R", "755", "/tmp"}, CommandClass::Destructive, "recursive");
    expect_class({"rsync", "--delete", "a/", "b/"}, CommandClass::Destructive, "--delete");
    expect_class({"mv", "/tmp/x", "/"}, CommandClass::Destructive, "mount root");
    expect_class({"truncate", "-s", "0", "f"}, CommandClass::Destructive, "truncate");

    expect_class({"ls", "-la"}, CommandClass::Safe, "allowlist");
    expect_class({"git", "status"}, CommandClass::Safe, "read-only");
    expect_class({"grep", "-n", "x", "f"}, CommandClass::Safe, "allowlist");
    expect_class({"find", ".", "-name", "*.cpp"}, CommandClass::Safe, "read-only");

    expect_class({"frobnicate", "--force"}, CommandClass::Unknown, "deny by default");
    expect_class({"mv", "a", "b"}, CommandClass::Unknown, "overwrite");
    expect_class({"sed", "-i", "s/a/b/", "f"}, CommandClass::Unknown, "in place");
    expect_class({"git", "push"}, CommandClass::Unknown, "allowlist");

    /* Determinism: same argv, same class and reason. */
    for (int i = 0; i < 3; ++i) {
        std::string r1, r2;
        const auto c1 = classify({"rm", "-rf", "/tmp/x"}, &r1);
        const auto c2 = classify({"rm", "-rf", "/tmp/x"}, &r2);
        check(c1 == c2 && r1 == r2, "classification is deterministic");
    }
}

void test_round_trip() {
    TempDir tmp("roundtrip");
    const fs::path trash = tmp.path / "Trash";
    const fs::path original = tmp.path / "work" / "hello world.txt";
    write_file(original, "hello trash");

    const auto result = cyber::safefs::safe_remove(original, trash);
    check(result.ok, "round-trip trash ok (" + result.reason + ")");
    check(result.action == "trashed", "round-trip action trashed");
    check(!fs::exists(original), "round-trip original gone");
    check(fs::exists(result.trashed_path), "round-trip trashed payload exists");
    check(fs::exists(result.info_path), "round-trip trashinfo exists");
    check(read_file(result.trashed_path) == "hello trash", "round-trip payload intact");

    const ParsedInfo info = parse_info(result.info_path);
    check(info.path == fs::absolute(original).lexically_normal().string(),
          "trashinfo Path is the absolute original (" + info.path + ")");
    check(info.date.size() >= 19 && info.date[4] == '-' && info.date[10] == 'T',
          "trashinfo DeletionDate is ISO 8601 (" + info.date + ")");

    std::string why;
    check(cyber::safefs::restore_from_trash(result.info_path, &why),
          "restore succeeds (" + why + ")");
    check(fs::exists(original), "restore recreated original");
    check(read_file(original) == "hello trash", "restore content intact");
    check(!fs::exists(result.info_path), "restore consumed trashinfo");

    /* Occupied destination must refuse. */
    const auto second = cyber::safefs::safe_remove(original, trash);
    check(second.ok, "second trash ok");
    write_file(original, "occupied");
    why.clear();
    check(!cyber::safefs::restore_from_trash(second.info_path, &why),
          "restore refuses when destination is occupied");
    check(why.find("exists") != std::string::npos, "occupied reason mentions exists");
    fs::remove(original);
    why.clear();
    check(cyber::safefs::restore_from_trash(second.info_path, &why),
          "restore succeeds after clearing destination");
    check(read_file(original) == "hello trash", "restored content after occupancy");
}

void test_collision() {
    TempDir tmp("collision");
    const fs::path trash = tmp.path / "Trash";
    const fs::path a = tmp.path / "a" / "same.txt";
    const fs::path b = tmp.path / "b" / "same.txt";
    write_file(a, "first");
    write_file(b, "second");

    const auto first = cyber::safefs::safe_remove(a, trash);
    const auto second = cyber::safefs::safe_remove(b, trash);
    check(first.ok && second.ok, "collision both trashed");
    check(first.trashed_path != second.trashed_path, "collision produced unique names");
    check(second.trashed_path.find("same.txt.1") != std::string::npos,
          "collision suffix counter (" + second.trashed_path + ")");
    check(read_file(first.trashed_path) == "first", "collision first payload");
    check(read_file(second.trashed_path) == "second", "collision second payload");
}

void test_trash_unavailable() {
    TempDir tmp("unavailable");
    const fs::path blocker = tmp.path / "not_a_dir";
    write_file(blocker, "x");
    const fs::path original = tmp.path / "keep.txt";
    write_file(original, "keep me");

    const auto result =
        cyber::safefs::safe_remove(original, blocker / "Trash");
    check(!result.ok, "unavailable trash refused");
    check(result.action == "refused", "unavailable trash action refused");
    check(result.reason.find("unavailable") != std::string::npos,
          "unavailable trash reason (" + result.reason + ")");
    check(fs::exists(original), "unavailable trash leaves the file UNTOUCHED");
    check(read_file(original) == "keep me", "unavailable trash leaves content intact");
}

void test_directory() {
    TempDir tmp("directory");
    const fs::path trash = tmp.path / "Trash";
    const fs::path tree = tmp.path / "tree";
    write_file(tree / "a" / "b.txt", "nested");
    write_file(tree / "c.txt", "top");

    const auto result = cyber::safefs::safe_remove(tree, trash);
    check(result.ok, "directory trashed whole (" + result.reason + ")");
    check(!fs::exists(tree), "directory original gone");
    check(fs::is_directory(result.trashed_path), "directory payload is a directory");
    check(read_file(fs::path(result.trashed_path) / "a" / "b.txt") == "nested",
          "directory nested payload intact");

    std::string why;
    check(cyber::safefs::restore_from_trash(result.info_path, &why),
          "directory restore succeeds (" + why + ")");
    check(read_file(tree / "a" / "b.txt") == "nested", "directory restored nested");
    check(read_file(tree / "c.txt") == "top", "directory restored top");
}

bool cross_device_available(const fs::path& a, const fs::path& b) {
    struct stat sa {};
    struct stat sb {};
    if (::stat(a.c_str(), &sa) != 0 || ::stat(b.c_str(), &sb) != 0) {
        return false;
    }
    return sa.st_dev != sb.st_dev;
}

void test_cross_device() {
    const fs::path shm("/dev/shm");
    if (!fs::exists(shm) || !fs::is_directory(shm) ||
        ::access(shm.c_str(), W_OK) != 0 || !cross_device_available(shm, "/tmp/opencode")) {
        std::printf("NODATA: cross-device test skipped (/dev/shm not a distinct writable fs)\n");
        return;
    }
    TempDir tmp("crossdev");
    const fs::path trash = tmp.path / "Trash";
    const fs::path source =
        shm / ("safefs_cross_" + std::to_string(::getpid()) + ".bin");
    std::string payload;
    payload.reserve(256 * 1024);
    for (int i = 0; i < 256 * 1024; ++i) {
        payload.push_back(static_cast<char>('A' + (i % 26)));
    }
    write_file(source, payload);

    const auto result = cyber::safefs::safe_remove(source, trash);
    check(result.ok, "cross-device trash ok (" + result.reason + ")");
    check(result.reason.find("verified") != std::string::npos,
          "cross-device path reports SHA-256 verification (" + result.reason + ")");
    check(!fs::exists(source), "cross-device source removed only after verification");
    check(read_file(result.trashed_path) == payload, "cross-device payload intact");

    if (::geteuid() != 0) {
        const fs::path unreadable =
            shm / ("safefs_unreadable_" + std::to_string(::getpid()) + ".bin");
        write_file(unreadable, "cannot read me");
        ::chmod(unreadable.c_str(), 0);
        const auto refused = cyber::safefs::safe_remove(unreadable, trash);
        check(!refused.ok, "cross-device unreadable source refused");
        check(fs::exists(unreadable), "cross-device unreadable source untouched");
        ::chmod(unreadable.c_str(), 0600);
        fs::remove(unreadable);
    }
}

void test_list_and_empty() {
    TempDir tmp("list");
    const fs::path trash = tmp.path / "Trash";
    const fs::path f1 = tmp.path / "one.txt";
    const fs::path f2 = tmp.path / "two.txt";
    write_file(f1, "1");
    write_file(f2, "2");
    check(cyber::safefs::safe_remove(f1, trash).ok, "list trash one");
    check(cyber::safefs::safe_remove(f2, trash).ok, "list trash two");

    const auto listed = cyber::safefs::list_trash(trash);
    check(listed.size() == 2, "list_trash returns 2 entries");
    check(std::is_sorted(listed.begin(), listed.end()), "list_trash is sorted");
    check(cyber::safefs::empty_trash(0, trash) == 0, "empty_trash(0) does nothing");
    check(cyber::safefs::empty_trash(36500, trash) == 0, "empty_trash keeps fresh entries");

    /* Inject an old entry and require an explicit age to remove it. */
    write_file(trash / "files" / "old.txt", "old");
    write_file(trash / "info" / "old.txt.trashinfo",
               "[Trash Info]\nPath=/tmp/old\nDeletionDate=2000-01-01T00:00:00\n");
    check(cyber::safefs::empty_trash(30, trash) == 1, "empty_trash removes the old entry");
    check(!fs::exists(trash / "info" / "old.txt.trashinfo"), "empty_trash removed old info");
    check(!fs::exists(trash / "files" / "old.txt"), "empty_trash removed old payload");
}

void test_containment_and_hash() {
    TempDir tmp("contain");
    const fs::path root = tmp.path / "root";
    fs::create_directories(root / "a");
    fs::create_directories(tmp.path / "outside");

    check(cyber::safefs::path_within(root, root / "a" / "b.txt"),
          "path_within accepts a nested (not yet existing) path");
    check(cyber::safefs::path_within(root, root), "path_within accepts the root itself");
    check(!cyber::safefs::path_within(root, tmp.path / "outside.txt"),
          "path_within rejects a sibling");
    check(!cyber::safefs::path_within(root, "/etc/passwd"),
          "path_within rejects an absolute outside path");
    check(cyber::safefs::path_within(fs::path("/"), "/etc/passwd"),
          "path_within with root / accepts everything");
    check(cyber::safefs::path_within(fs::path(), "/anything"),
          "path_within with an empty root means no restriction (documented)");

    std::error_code ec;
    fs::create_directory_symlink(tmp.path / "outside", root / "escape", ec);
    if (!ec) {
        check(!cyber::safefs::path_within(root, root / "escape" / "file"),
              "path_within refuses a symlink escape");
    }

    check(cyber::safefs::sha256_hex("abc") ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "sha256_hex matches the known 'abc' vector");
    check(cyber::safefs::sha256_hex("") ==
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "sha256_hex matches the known empty vector");
}

/* ------------------------------------------------------------------ */
/* U01 worktree confinement                                           */

void test_recursive_delete_refused() {
    std::string reason;
    check(!cyber::safefs::command_allowed({"rm", "-rf", "/tmp/opencode/x"}, &reason),
          "rm -rf is refused by command policy");
    check(reason.find("recursive") != std::string::npos,
          "rm -rf refusal names the recursive flag (" + reason + ")");
    check(!cyber::safefs::command_allowed({"rm", "-r", "/tmp/opencode/x"}, &reason),
          "rm -r is refused by command policy");

    TempDir tmp("recursive");
    const fs::path root = tmp.path / "worktree";
    fs::create_directories(root / "sub");
    write_file(root / "sub" / "keep.txt", "keep");
    const auto refused = cyber::safefs::safe_remove_within(root, root, tmp.path / "Trash");
    check(!refused.ok && refused.action == "refused",
          "trashing the containment root (a recursive removal) is refused");
    check(fs::exists(root / "sub" / "keep.txt"),
          "refused recursive removal left the tree intact");
}

void test_trash_only_delete() {
    TempDir tmp("trash_only");
    const fs::path root = tmp.path / "worktree";
    const fs::path trash = tmp.path / "Trash";
    const fs::path file = root / "sub" / "file.txt";
    write_file(file, "payload");
    const std::string before = cyber::safefs::sha256_hex(read_file(file));

    const auto result = cyber::safefs::safe_remove_within(root, file, trash);
    check(result.ok, "deletion inside the worktree is trashed (" + result.reason + ")");
    check(!fs::exists(file), "deletion: original is gone");
    check(fs::exists(result.trashed_path), "deletion: trash copy exists");
    check(cyber::safefs::sha256_hex(read_file(result.trashed_path)) == before,
          "deletion: trash copy has an identical SHA-256");
}

void test_containment_escape() {
    TempDir tmp("escape");
    const fs::path root = tmp.path / "worktree";
    const fs::path trash = tmp.path / "Trash";
    const fs::path outside_dir = tmp.path / "outside";
    const fs::path outside = outside_dir / "secret.txt";
    fs::create_directories(root);
    write_file(outside, "do not touch");
    const std::string before = cyber::safefs::sha256_hex(read_file(outside));

    auto refused = cyber::safefs::safe_remove_within(
        root, root / ".." / "outside" / "secret.txt", trash);
    check(!refused.ok, "a ../ escape is refused");
    check(refused.reason.find("OUTSIDE_ROOT") != std::string::npos,
          "../ escape is typed OUTSIDE_ROOT (" + refused.reason + ")");

    refused = cyber::safefs::safe_remove_within(root, outside, trash);
    check(!refused.ok, "an absolute path outside the root is refused");
    check(refused.reason.find("OUTSIDE_ROOT") != std::string::npos,
          "absolute outside path is typed OUTSIDE_ROOT (" + refused.reason + ")");

    std::error_code ec;
    fs::create_directory_symlink(outside_dir, root / "escape", ec);
    if (!ec) {
        refused = cyber::safefs::safe_remove_within(root, root / "escape" / "secret.txt", trash);
        check(!refused.ok, "a symlink pointing outside the root is refused (no follow)");
    } else {
        std::printf("NODATA: symlink escape test skipped (%s)\n", ec.message().c_str());
    }

    check(fs::exists(outside), "outside file still exists");
    check(cyber::safefs::sha256_hex(read_file(outside)) == before,
          "outside file is byte-identical");
}

void test_nonexistent_is_nodata() {
    TempDir tmp("nodata");
    const fs::path root = tmp.path / "worktree";
    fs::create_directories(root);
    const auto result =
        cyber::safefs::safe_remove_within(root, root / "missing.txt", tmp.path / "Trash");
    check(!result.ok, "deleting a nonexistent path is not a success");
    check(result.action == "refused", "nonexistent deletion action is refused");
    check(result.reason.find("NODATA") != std::string::npos,
          "nonexistent deletion is typed NODATA (" + result.reason + ")");
}

} // namespace

int main() {
    test_classification();
    test_round_trip();
    test_collision();
    test_trash_unavailable();
    test_directory();
    test_cross_device();
    test_list_and_empty();
    test_containment_and_hash();
    test_recursive_delete_refused();
    test_trash_only_delete();
    test_containment_escape();
    test_nonexistent_is_nodata();

    if (g_failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("all safe_fs tests passed\n");
    return 0;
}
