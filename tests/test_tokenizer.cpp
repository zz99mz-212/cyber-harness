#include "cyber/tokenizer.hpp"

#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::control;

namespace {

int g_tests_passed = 0;
int g_tests_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)    \
                      << "\n";                                                        \
            ++g_tests_failed;                                                         \
            return false;                                                             \
        }                                                                             \
    } while (0)

fs::path scratch_dir() {
    static int counter = 0;
    std::error_code ec;
    fs::path base = "/tmp/opencode";
    if (!fs::is_directory(base, ec)) base = fs::temp_directory_path();
    const fs::path dir = base / ("cyber_tok_test_" + std::to_string(::getpid()) + "_" +
                                std::to_string(++counter));
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

bool valid_utf8(std::string_view s) {
    std::size_t i = 0;
    while (i < s.size()) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        std::size_t n = 1;
        if (c < 0x80) n = 1;
        else if ((c & 0xE0) == 0xC0) n = 2;
        else if ((c & 0xF0) == 0xE0) n = 3;
        else if ((c & 0xF8) == 0xF0) n = 4;
        else return false;
        if (i + n > s.size()) return false;
        for (std::size_t k = 1; k < n; ++k) {
            if ((static_cast<unsigned char>(s[i + k]) & 0xC0) != 0x80) return false;
        }
        i += n;
    }
    return true;
}

std::string join(const std::vector<std::string>& parts) {
    std::string out;
    for (const auto& p : parts) out += p;
    return out;
}

std::string escape(std::string_view s) {
    std::string out;
    for (const char c : s) {
        switch (c) {
            case '\n': out += "\\n"; break;
            case '\t': out += "\\t"; break;
            case '\r': out += "\\r"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

bool write_file(const fs::path& path, std::string_view content) {
    std::ofstream out(path, std::ios::binary);
    out << content;
    return static_cast<bool>(out);
}

/* ------------------------------------------------------------------------- */

bool test_fallback_classes() {
    Tokenizer t;
    CHECK(!t.has_vocab(), "no vocab by default");
    CHECK(t.count_label() == Tokenizer::kFallbackLabel, "fallback label is MODEL");
    CHECK(t.count_label().substr(0, 5) == "MODEL", "label carries the MODEL prefix");

    const auto toks = t.split("hello, world!\n");
    const std::vector<std::string> expected = {"hello", ",", " ", "world", "!", "\n"};
    CHECK(toks == expected, "word/punct/space runs split by class");

    const auto ws = t.split("a  \t b");
    const std::vector<std::string> ws_expected = {"a", "  \t ", "b"};
    CHECK(ws == ws_expected, "consecutive whitespace is one run");

    CHECK(t.split("").empty(), "empty input yields no tokens");
    return true;
}

bool test_fallback_deterministic_monotone() {
    Tokenizer t;
    const std::string corpus =
        "The quick brown fox jumps over 13 lazy dogs.\n"
        "Second line: h\xC3\xA9llo \xE4\xB8\x96\xE7\x95\x8C!\n"
        "Third: 0123456789_under-score.";
    std::size_t prev = 0;
    for (std::size_t len = 0; len <= corpus.size(); ++len) {
        const std::string_view prefix(corpus.data(), len);
        if (!valid_utf8(prefix)) continue; /* only whole code points */
        const auto first  = t.split(prefix);
        const auto second = t.split(prefix);
        CHECK(first == second, "split is deterministic");
        const std::size_t n = t.count(prefix).tokens;
        CHECK(n >= prev, "token count is monotone in length");
        prev = n;
    }
    return true;
}

bool test_utf8_grouped() {
    Tokenizer t;
    const std::string text = "h\xC3\xA9llo \xE4\xB8\x96\xE7\x95\x8C";
    const auto toks = t.split(text);
    CHECK(join(toks) == text, "split is lossless");
    for (const auto& tok : toks) CHECK(valid_utf8(tok), "no token splits a UTF-8 sequence");
    CHECK(toks.size() == 6, "ascii word, 2-byte, ascii run, space, 3-byte, 3-byte");
    const TokenStats st = t.count(text);
    CHECK(st.tokens == toks.size(), "count agrees with split");
    CHECK(st.bytes == text.size(), "bytes is the input size");
    CHECK(st.lines == 1, "one line");
    return true;
}

/* Exact round-trip and boundary behaviour on ASCII, multi-byte UTF-8 and the
 * empty input: split() is lossless, a multi-byte sequence is never split, and
 * truncation always lands on a code-point boundary. */
bool test_roundtrip_boundaries() {
    Tokenizer t;

    /* Empty input. */
    CHECK(t.split("").empty(), "empty input yields no tokens");
    const TokenStats empty = t.count("");
    CHECK(empty.tokens == 0 && empty.bytes == 0 && empty.lines == 0,
          "empty input has zero tokens, bytes and lines");
    CHECK(t.truncate_to_tokens("", 0, true).empty(), "empty input truncates to empty");

    /* ASCII: every byte value round-trips exactly. */
    std::string ascii;
    for (int b = 0; b < 128; ++b) ascii.push_back(static_cast<char>(b));
    CHECK(join(t.split(ascii)) == ascii, "ascii: all 128 byte values round-trip");
    CHECK(t.count(ascii).tokens == t.split(ascii).size(), "ascii: count agrees with split");

    /* UTF-8 multi-byte: one code point is one token, and every boundary keeps
     * it whole. 2-byte (é), 3-byte (世) and 4-byte (😀) sequences. */
    const std::vector<std::string> codepoints = {"\xC3\xA9", "\xE4\xB8\x96",
                                                "\xF0\x9F\x98\x80"};
    for (const std::string& cp : codepoints) {
        const auto toks = t.split(cp);
        CHECK(toks.size() == 1 && toks[0] == cp, "one whole UTF-8 sequence is one token");
        CHECK(join(t.split("a" + cp + "b")) == "a" + cp + "b",
              "round-trip around a multi-byte sequence");
        CHECK(valid_utf8(join(t.split(cp))), "split output is valid UTF-8");

        std::string repeated;
        for (int i = 0; i < 8; ++i) repeated += cp;
        for (const std::size_t max : {std::size_t{0}, std::size_t{1}, std::size_t{3},
                                      std::size_t{7}}) {
            const std::string cut = t.truncate_to_tokens(repeated, max, true);
            CHECK(valid_utf8(cut), "truncation never splits a UTF-8 sequence");
        }
    }
    /* Combining mark: a base byte plus a 2-byte mark round-trips exactly. */
    CHECK(join(t.split("e\xCC\x81")) == "e\xCC\x81", "combining mark round-trips");
    return true;
}

bool test_lines() {
    Tokenizer t;
    CHECK(t.count("").lines == 0, "empty has no lines");
    CHECK(t.count("a").lines == 1, "unterminated line counts");
    CHECK(t.count("a\n").lines == 1, "terminated line counts once");
    CHECK(t.count("a\nb").lines == 2, "two lines");
    CHECK(t.count("\n\n").lines == 2, "two empty lines");
    return true;
}

bool test_truncate() {
    Tokenizer t;
    const std::string in = "one two three four five six seven";
    const auto toks = t.split(in);
    CHECK(toks.size() > 4, "sample is long enough");

    const std::string got = t.truncate_to_tokens(in, 4, true);
    const std::string want = toks[0] + toks[1] + std::string(Tokenizer::kTruncationMarker) +
                             toks[toks.size() - 2] + toks[toks.size() - 1];
    CHECK(got == want, "head+tail keeps the budget split");
    CHECK(got.find(Tokenizer::kTruncationMarker) != std::string::npos, "marker is explicit");

    const std::string head_only = t.truncate_to_tokens(in, 3, false);
    CHECK(head_only == toks[0] + toks[1] + toks[2] + std::string(Tokenizer::kTruncationMarker),
          "head-only keeps the first tokens");

    CHECK(t.truncate_to_tokens(in, 0, true) == Tokenizer::kTruncationMarker,
          "zero budget is the marker");
    CHECK(t.truncate_to_tokens("hi", 10, true) == "hi", "short input is unchanged");

    /* Never split a multi-byte sequence. */
    std::string unicode;
    for (int i = 0; i < 20; ++i) unicode += "\xC3\xA9";
    const std::string cut = t.truncate_to_tokens(unicode, 3, true);
    CHECK(valid_utf8(cut), "truncated output is valid UTF-8");
    const std::size_t pos = cut.find(Tokenizer::kTruncationMarker);
    CHECK(pos != std::string::npos, "marker present");
    CHECK(valid_utf8(std::string_view(cut).substr(0, pos)), "head ends on a boundary");
    CHECK(valid_utf8(std::string_view(cut).substr(pos + Tokenizer::kTruncationMarker.size())),
          "tail starts on a boundary");
    return true;
}

bool test_bpe_vocab() {
    const fs::path dir = scratch_dir();
    const fs::path vocab = dir / "tiny.vocab";
    CHECK(write_file(vocab,
                     "# tiny bpe vocab\n"
                     "a\nb\nc\nab\nbc\nabc\n"
                     "\\s\n"
                     "h\ne\nl\no\nhe\nll\nlo\nhello\n"
                     "merge a b\n"
                     "merge b c\n"
                     "merge ab c\n"),
          "vocab file written");

    Tokenizer t;
    std::string err;
    CHECK(t.load_vocab(vocab.string(), err), "vocab loads");
    CHECK(t.has_vocab(), "vocab present");
    CHECK(t.count_label() == Tokenizer::kBpeLabel, "bpe label is MODEL");
    CHECK(err.empty(), "no error on success");

    CHECK(t.split("abcabc") == (std::vector<std::string>{"abc", "abc"}),
          "merge closure yields the longest token");
    CHECK(t.split("hello") == (std::vector<std::string>{"hello"}), "longest match wins");
    CHECK(t.split("abc") == (std::vector<std::string>{"abc"}),
          "abc merge beats ab + c");
    CHECK(t.split("a b") == (std::vector<std::string>{"a", " ", "b"}), "space token matches");
    CHECK(t.split("abcd") == (std::vector<std::string>{"abc", "d"}),
          "unknown byte falls back to a code point");

    for (const auto& s : {std::string("abcabc"), std::string("hello world"),
                          std::string("a b c"), std::string("h\xC3\xA9llo"),
                          std::string("!?abc")}) {
        CHECK(join(t.split(s)) == s, "bpe split round-trips");
    }
    return true;
}

bool test_bpe_merges_file_and_utf8() {
    const fs::path dir = scratch_dir();
    const fs::path vocab = dir / "with_merges.vocab";
    CHECK(write_file(vocab,
                     "a\nb\nc\nab\n\xE4\xB8\x96\n"),
          "vocab written");
    CHECK(write_file(dir / "with_merges.vocab.merges", "a b\nb c\n"), "merges written");

    Tokenizer t;
    std::string err;
    CHECK(t.load_vocab(vocab.string(), err), "vocab + merges load");
    CHECK(t.split("abc") == (std::vector<std::string>{"ab", "c"}),
          "sibling .merges file is applied");
    const auto world = t.split("\xE4\xB8\x96\xE7\x95\x8C");
    CHECK(world.size() == 2, "known UTF-8 token plus fallback code point");
    CHECK(world[0] == "\xE4\xB8\x96", "multi-byte vocab token matched whole");
    CHECK(join(world) == "\xE4\xB8\x96\xE7\x95\x8C", "round-trip across the boundary");
    return true;
}

bool test_load_failures() {
    const fs::path dir = scratch_dir();
    Tokenizer t;
    std::string err;
    CHECK(!t.load_vocab((dir / "missing.vocab").string(), err), "missing file fails");
    CHECK(!err.empty(), "error is reported");
    CHECK(!t.has_vocab(), "failed load leaves fallback mode");

    const fs::path empty = dir / "empty.vocab";
    CHECK(write_file(empty, "# only a comment\n"), "empty vocab written");
    err.clear();
    CHECK(!t.load_vocab(empty.string(), err), "empty vocab fails");
    CHECK(err.find("vocab-empty") != std::string::npos, "typed empty error");

    const fs::path bad = dir / "bad.vocab";
    CHECK(write_file(bad, "merge onlyonefield\n"), "bad vocab written");
    err.clear();
    CHECK(!t.load_vocab(bad.string(), err), "malformed merge fails");
    CHECK(err.find("bad-merge") != std::string::npos, "typed merge error");
    return true;
}

void print_token_table() {
    Tokenizer t;
    const std::vector<std::string> samples = {
        "",
        "hello world",
        "The quick brown fox.",
        "h\xC3\xA9llo \xE4\xB8\x96\xE7\x95\x8C",
        "line one\nline two\n",
    };
    std::cout << "\nTOKEN TABLE (" << t.count_label() << ")\n";
    std::cout << "| input | tokens | bytes | lines |\n";
    std::cout << "|---|---|---|---|\n";
    for (const auto& s : samples) {
        const TokenStats st = t.count(s);
        std::cout << "| \"" << escape(s) << "\" | " << st.tokens << " | " << st.bytes << " | "
                  << st.lines << " |\n";
    }
}

} // namespace

int main() {
    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"fallback_classes", test_fallback_classes},
        {"fallback_deterministic_monotone", test_fallback_deterministic_monotone},
        {"utf8_grouped", test_utf8_grouped},
        {"roundtrip_boundaries", test_roundtrip_boundaries},
        {"lines", test_lines},
        {"truncate", test_truncate},
        {"bpe_vocab", test_bpe_vocab},
        {"bpe_merges_file_and_utf8", test_bpe_merges_file_and_utf8},
        {"load_failures", test_load_failures},
    };

    for (const auto& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) ++g_tests_passed;
    }
    print_token_table();
    std::cout << "tests_passed=" << g_tests_passed << " tests_failed=" << g_tests_failed << "\n";
    return g_tests_failed == 0 ? 0 : 1;
}
