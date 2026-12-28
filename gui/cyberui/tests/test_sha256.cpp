// SHA-256 known-answer test (FIPS 180-4).
//
// Every golden hash in this subtree - test_golden, the cockpit digest, the
// glass-panel digest - is only as trustworthy as the hash function producing
// it. A wrong-but-deterministic sha256() would happily agree with itself and
// with a golden that was generated from it, so pin the implementation against
// published vectors, including the padding boundaries (55/56/63/64 bytes) and
// a multi-block input.
#include <cstdio>
#include <cstring>
#include <string>

#include "cyberui/util/sha256.hpp"
#include "test_util.hpp"

using namespace cyberui;

namespace {

void expect(const void* data, std::size_t size, const char* golden, int line) {
    const std::string got = sha256(data, size).hex();
    if (got != golden) {
        std::fprintf(stderr, "sha256(%zu bytes): got %s expected %s\n", size, got.c_str(),
                     golden);
        test::fail(__FILE__, line, "sha256 known-answer mismatch");
    }
}

}  // namespace

#define EXPECT_SHA(data, size, golden) expect((data), (size), (golden), __LINE__)

void run() {
    // FIPS 180-4 / NIST examples.
    EXPECT_SHA("", 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    EXPECT_SHA("abc", 3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    EXPECT_SHA("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56,
               "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    EXPECT_SHA(
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        112, "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1");

    // Padding boundaries: 55 fits in one block, 56 needs the extra block,
    // 63/64 cross into a full block + padding.
    const char* ones = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    EXPECT_SHA(ones, 55, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318");
    EXPECT_SHA(ones, 56, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a");
    EXPECT_SHA(ones, 63, "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34");
    EXPECT_SHA(ones, 64, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb");

    // Multi-block: one million 'a' (12500 blocks).
    {
        std::string million(1000000, 'a');
        EXPECT_SHA(million.data(), million.size(),
                   "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }

    // Sensitivity: one flipped input bit changes the digest (pins that the
    // vectors above are not being satisfied by a constant).
    const char a[] = "abc";
    const char b[] = "abd";
    CHECK(!(sha256(a, 3) == sha256(b, 3)));
}
TEST_MAIN()
