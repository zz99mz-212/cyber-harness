/*
 * LANE-VERIFY - bounded deterministic code-reply verifier tests.
 *
 * Cases:
 *   valid_simple_cpp_passes - a valid fenced cpp block compiles syntax-only.
 *   invalid_cpp_fails_typed_nodata - bad syntax fails with compiler output.
 *   no_cpp_block_typed_nodata - no C++ fence -> ran=false + typed NODATA.
 *   non_cpp_fences_ignored - shell/python/json/empty fences ignored; case and
 *     language aliases (C++, cxx, cc) and tilde fences accepted.
 *   multiple_blocks_counts - one bad among several blocks reports counts.
 *   deterministic_receipt - identical replies hash identically across random
 *     scratch directories; per-block compiler output stays path-stable.
 *   shell_metacharacters_inert - reply/temp path/compiler metacharacters never
 *     reach a shell and generated code is never executed.
 *   missing_compiler_typed - absent compiler -> NODATA:compiler-unavailable.
 *   compile_timeout_bounded - a hanging compiler is killed and reported.
 *
 * Canonical probe: ./build/test_code_reply_verifier
 */

#include "cyber/code_reply_verifier.hpp"
#include "scratch_root.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {

using cyber::control::CodeReplyVerification;
using cyber::control::verify_fenced_cpp_reply;

int g_fail = 0;
int g_pass = 0;

void check(bool cond, const char* expr, int line) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::cerr << "FAIL line " << line << ": " << expr << "\n";
    }
}
#define CHECK(x) check(static_cast<bool>(x), #x, __LINE__)

bool is_sha256_hex(const std::string& s) {
    if (s.size() != 64) return false;
    for (char c : s) {
        const bool digit = c >= '0' && c <= '9';
        const bool lower = c >= 'a' && c <= 'f';
        if (!digit && !lower) return false;
    }
    return true;
}

void test_valid_simple_cpp_passes(const test_support::ScratchRoot& scratch) {
    const std::string reply =
        "Example:\n"
        "```cpp\n"
        "#include <cstddef>\n"
        "struct Vec { int x = 0; };\n"
        "int add(int a, int b) { return a + b; }\n"
        "```\n"
        "Done.\n";
    const auto r = verify_fenced_cpp_reply(reply, (scratch / "valid").string());
    CHECK(r.ran);
    CHECK(r.passed);
    CHECK(r.blocks_total == 1);
    CHECK(r.blocks_passed == 1);
    CHECK(r.blocks_failed == 0);
    CHECK(r.status == "VERIFY:cpp-syntax-ok:1/1");
    CHECK(r.compiler_output.empty());
    CHECK(is_sha256_hex(r.receipt_sha256));

    /* Conversation render-class prefix on the same line as the fence. */
    const std::string rendered =
        "HYPOTHESIS: ```cpp\n"
        "int add(int a, int b) { return a + b; }\n"
        "```\n";
    const auto rr = verify_fenced_cpp_reply(rendered, (scratch / "rendered").string());
    CHECK(rr.ran);
    CHECK(rr.passed);
    CHECK(rr.blocks_total == 1);
    CHECK(rr.status == "VERIFY:cpp-syntax-ok:1/1");
    CHECK(is_sha256_hex(rr.receipt_sha256));
}

void test_invalid_cpp_fails_typed_nodata(const test_support::ScratchRoot& scratch) {
    const std::string reply =
        "```cpp\n"
        "int broken( {\n"
        "  return ;\n"
        "}\n"
        "```\n";
    const auto r = verify_fenced_cpp_reply(reply, (scratch / "invalid").string());
    CHECK(r.ran);
    CHECK(!r.passed);
    CHECK(r.blocks_total == 1);
    CHECK(r.blocks_passed == 0);
    CHECK(r.blocks_failed == 1);
    CHECK(r.status == "NODATA:cpp-compile-failed:1/1");
    CHECK(r.compiler_output.find("error") != std::string::npos);
    CHECK(r.compiler_output.find("block_0.cpp") != std::string::npos);
    CHECK(is_sha256_hex(r.receipt_sha256));
}

void test_no_cpp_block_typed_nodata(const test_support::ScratchRoot& scratch) {
    const std::string reply =
        "Just prose, no fenced code here.\n"
        "```sh\n"
        "echo hello\n"
        "```\n";
    const auto r = verify_fenced_cpp_reply(reply, (scratch / "nocpp").string());
    CHECK(!r.ran);
    CHECK(!r.passed);
    CHECK(r.blocks_total == 0);
    CHECK(r.blocks_passed == 0);
    CHECK(r.blocks_failed == 0);
    CHECK(r.status == "NODATA:no-cpp-code-block");
    CHECK(r.compiler_output.empty());
    CHECK(is_sha256_hex(r.receipt_sha256));
}

void test_non_cpp_fences_ignored(const test_support::ScratchRoot& scratch) {
    const std::string reply =
        "```sh\n"
        "int not_cpp = ;\n"
        "```\n"
        "```python\n"
        "def f(: pass\n"
        "```\n"
        "```json\n"
        "{\"broken\": }\n"
        "```\n"
        "```\n"
        "int ignored_empty_info = ;\n"
        "```\n"
        "~~~C++\n"
        "int ok_from_tilde() { return 7; }\n"
        "~~~\n"
        "````CPP\n"
        "int ok_from_four() { return 8; }\n"
        "````\n"
        "```cxx\n"
        "struct A { int v; };\n"
        "```\n"
        "```cc\n"
        "struct B { int v; };\n"
        "```\n";
    const auto r = verify_fenced_cpp_reply(reply, (scratch / "ignored").string());
    CHECK(r.ran);
    CHECK(r.passed);
    CHECK(r.blocks_total == 4);
    CHECK(r.blocks_passed == 4);
    CHECK(r.blocks_failed == 0);
    CHECK(r.status == "VERIFY:cpp-syntax-ok:4/4");
}

void test_multiple_blocks_counts(const test_support::ScratchRoot& scratch) {
    const std::string reply =
        "```cpp\n"
        "int good_a() { return 1; }\n"
        "```\n"
        "```cpp\n"
        "int bad_b() { return ; }\n"
        "```\n"
        "```cpp\n"
        "int good_c() { return 3; }\n"
        "```\n";
    const auto r = verify_fenced_cpp_reply(reply, (scratch / "multi").string());
    CHECK(r.ran);
    CHECK(!r.passed);
    CHECK(r.blocks_total == 3);
    CHECK(r.blocks_passed == 2);
    CHECK(r.blocks_failed == 1);
    CHECK(r.status == "NODATA:cpp-compile-failed:1/3");
    CHECK(r.compiler_output.find("block 1 (FAIL)") != std::string::npos);
    CHECK(r.compiler_output.find("block_0") == std::string::npos);
    CHECK(r.compiler_output.find("block_2") == std::string::npos);
}

void test_deterministic_receipt(const test_support::ScratchRoot& scratch) {
    const std::string good =
        "```cpp\n"
        "int square(int x) { return x * x; }\n"
        "```\n";
    const auto g1 = verify_fenced_cpp_reply(good, (scratch / "det_a").string());
    const auto g2 = verify_fenced_cpp_reply(good, (scratch / "det_b").string());
    CHECK(g1.passed && g2.passed);
    CHECK(g1.receipt_sha256 == g2.receipt_sha256);
    CHECK(g1.status == g2.status);

    const std::string bad =
        "```cpp\n"
        "int oops() { return ; }\n"
        "```\n";
    const auto b1 = verify_fenced_cpp_reply(bad, (scratch / "det_a").string());
    const auto b2 = verify_fenced_cpp_reply(bad, (scratch / "det_b").string());
    CHECK(!b1.passed && !b2.passed);
    CHECK(b1.receipt_sha256 == b2.receipt_sha256);
    CHECK(b1.compiler_output == b2.compiler_output);
    CHECK(b1.status == b2.status);
    CHECK(b1.receipt_sha256 != g1.receipt_sha256);

    /* No-block result is deterministic too. */
    const auto n1 = verify_fenced_cpp_reply("plain text", (scratch / "det_a").string());
    const auto n2 = verify_fenced_cpp_reply("plain text", (scratch / "det_b").string());
    CHECK(n1.receipt_sha256 == n2.receipt_sha256);
    CHECK(is_sha256_hex(n1.receipt_sha256));
}

void test_shell_metacharacters_inert(const test_support::ScratchRoot& scratch) {
    /* Controlled cwd so any hypothetical injected relative marker is easy to
     * observe without writing into the repository. */
    std::error_code ec;
    const std::filesystem::path cwd = scratch / "cwd";
    std::filesystem::create_directories(cwd, ec);
    CHECK(!ec);

    std::vector<char> old_buf(4096, '\0');
    const char* old_cwd_raw = ::getcwd(old_buf.data(), old_buf.size());
    CHECK(old_cwd_raw != nullptr);
    const std::string old_cwd = old_cwd_raw ? old_cwd_raw : "";
    CHECK(::chdir(cwd.c_str()) == 0);

    const std::string weird_name =
        "evil ; touch PWNED_A # $(touch PWNED_B) `touch PWNED_C` $HOME";
    const std::filesystem::path weird_dir = scratch / weird_name;
    std::filesystem::create_directories(weird_dir, ec);
    CHECK(!ec);

    const std::string reply =
        "```cpp\n"
        "#include <cstdlib>\n"
        "int harmless() {\n"
        "  std::system(\"touch PWNED_D\");\n"
        "  return 0;\n"
        "}\n"
        "```\n";
    const auto r = verify_fenced_cpp_reply(reply, weird_dir.string());
    CHECK(r.ran);
    CHECK(r.passed);
    CHECK(r.status == "VERIFY:cpp-syntax-ok:1/1");

    /* Compiler argument itself carries shell metacharacters: posix_spawnp must
     * fail ENOENT instead of handing the string to a shell. */
    const std::string marker = "PWNED_E";
    const auto bad_compiler =
        verify_fenced_cpp_reply(reply, weird_dir.string(),
                                "g++ ; touch " + marker, 5000);
    CHECK(!bad_compiler.ran);
    CHECK(!bad_compiler.passed);
    CHECK(bad_compiler.status == "NODATA:compiler-unavailable");
    CHECK(!std::filesystem::exists(cwd / marker));

    const char* markers[] = {"PWNED_A", "PWNED_B", "PWNED_C", "PWNED_D"};
    for (const char* m : markers) {
        CHECK(!std::filesystem::exists(cwd / m));
    }

    if (!old_cwd.empty()) {
        CHECK(::chdir(old_cwd.c_str()) == 0);
    }
}

void test_missing_compiler_typed(const test_support::ScratchRoot& scratch) {
    const std::string reply =
        "```cpp\n"
        "int main() { return 0; }\n"
        "```\n";
    const auto r = verify_fenced_cpp_reply(
        reply, (scratch / "missing").string(), "/nonexistent/cyber_no_such_compiler");
    CHECK(!r.ran);
    CHECK(!r.passed);
    CHECK(r.blocks_total == 1);
    CHECK(r.status == "NODATA:compiler-unavailable");
    CHECK(is_sha256_hex(r.receipt_sha256));
}

void test_compile_timeout_bounded(const test_support::ScratchRoot& scratch) {
    const std::filesystem::path dir = scratch / "timeout";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    const std::filesystem::path fake = dir / "slow_cc.sh";
    {
        std::ofstream out(fake, std::ios::binary | std::ios::trunc);
        out << "#!/bin/sh\nexec sleep 5\n";
    }
    CHECK(::chmod(fake.c_str(), 0700) == 0);

    const std::string reply =
        "```cpp\n"
        "int main() { return 0; }\n"
        "```\n";
    const auto start = std::chrono::steady_clock::now();
    const auto r = verify_fenced_cpp_reply(reply, (scratch / "timeout_work").string(),
                                           fake.string(), 150);
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - start)
                                .count();
    CHECK(r.ran);
    CHECK(!r.passed);
    CHECK(r.blocks_total == 1);
    CHECK(r.blocks_passed == 0);
    CHECK(r.blocks_failed == 1);
    CHECK(r.status == "NODATA:cpp-compile-failed:1/1");
    CHECK(r.compiler_output.find("timed out") != std::string::npos);
    CHECK(elapsed_ms < 3000);
    CHECK(is_sha256_hex(r.receipt_sha256));
}

} // namespace

int main(int argc, char** argv) {
    const std::string which = argc > 1 ? argv[1] : "";
    test_support::ScratchRoot scratch;
    auto run = [&](const char* name, void (*fn)(const test_support::ScratchRoot&)) {
        if (which.empty() || which == name) {
            std::cout << "case " << name << "\n";
            fn(scratch);
        }
    };
    run("valid_simple_cpp_passes", test_valid_simple_cpp_passes);
    run("invalid_cpp_fails_typed_nodata", test_invalid_cpp_fails_typed_nodata);
    run("no_cpp_block_typed_nodata", test_no_cpp_block_typed_nodata);
    run("non_cpp_fences_ignored", test_non_cpp_fences_ignored);
    run("multiple_blocks_counts", test_multiple_blocks_counts);
    run("deterministic_receipt", test_deterministic_receipt);
    run("shell_metacharacters_inert", test_shell_metacharacters_inert);
    run("missing_compiler_typed", test_missing_compiler_typed);
    run("compile_timeout_bounded", test_compile_timeout_bounded);

    std::cout << "code_reply_verifier: " << g_pass << " passed, " << g_fail << " failed\n";
    return g_fail == 0 ? 0 : 1;
}
