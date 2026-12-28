// tests/test_r19_elf_gate.cpp
//
// U16 - R19 ELF crypto-symbol gate + bit-for-bit reproducibility leg.
//
// R19: the harness keeps SHA-256 (and HMAC-SHA256 built on top of it) and
// nothing else from the NIST/NSA primitive catalogue. This gate inspects the
// four shipped ELF artifacts (libcyber_harness.so, cyberd, cyber, cyber-mcp)
// with two independent oracles - `nm -u` (undefined/imported symbols) and
// `readelf -sW` (the full symbol table) - and fails RED if any disallowed
// primitive symbol is linked in.
//
// Reproducibility leg: by DEFAULT this gate never builds. It looks for an
// existing pair of repro trees (explicit CYBER_REPRO_A/B first, then
// $CYBER_REPRO_ROOT, $BUILD_DIR, ./build and /tmp/opencode, each holding
// repro_a + repro_b), hashes the four artifacts with coreutils `sha256sum` - an
// oracle independent of this tree - and compares them bit-for-bit. No pair
// found is the typed NODATA:repro-trees-absent, never a silent pass and never
// an implicit build. The heavy path - two from-scratch builds of the SAME
// source tree into the two dirs using the U16 hermetic flags
// (-ffile-prefix-map, -frandom-seed, -Werror=date-time, --build-id=none and
// SOURCE_DATE_EPOCH=0, all owned by the Makefile) - is opt-in with
// --rebuild-repro or CYBER_REPRO_REBUILD=1. A tree is rebuilt when its
// artifacts are absent, older than the source, or CYBER_REPRO_REBUILD=1.
// CYBER_REPRO_SKIP_BUILD=1 forbids make even in the opt-in path.
// The source fingerprint is taken before and after the builds: if the tree
// changed underneath us (a concurrent edit) the leg reports
// NODATA:repro-source-mutated-during-build instead of a false mismatch.
// Because the live tree is edited by other agents while a build runs, the
// default is to freeze a copy of every input of `make all` - Makefile, src,
// include and tests/rt_audit_preload.c (built into librt_audit_preload.so) -
// into /tmp/opencode/repro_src and build that snapshot twice - the Makefile's
// -ffile-prefix-map=$(CURDIR)=. makes the output independent of where the
// tree lives, so the proof transfers to the live tree. The freeze is retried
// until the copied fingerprint equals the live one. CYBER_REPRO_LIVE=1 builds
// the live tree directly instead. A successful build records the source
// fingerprint in <dir>.source-fingerprint so an unchanged snapshot is not
// rebuilt (delete the marker to force it, or set CYBER_REPRO_REBUILD=1).
// A mismatch is RED and names the artifact, both hashes and the first
// differing byte with its ELF section (or program header).
//
// Non-vacuity: the comparator is differentially checked on synthetic trees and
// on a deliberately byte-flipped copy of a real artifact (must differ).
//
// Exit codes: 0 = no RED finding (NODATA legs are printed as NODATA, never as
// a pass), 1 = RED (disallowed symbol, non-reproducible artifact, empty scan).
//
// The matcher self-check below is a real differential: emptying the deny list
// fails the banned cases, and widening it to a bare "DES"/"AES" token fails the
// allowed cases (e.g. _Destroy, ScalarWave1DES).

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "scratch_root.hpp"

#include <sys/wait.h>

namespace fs = std::filesystem;

namespace {

test_support::ScratchRoot g_scratch;

int g_failures = 0;

void red(const std::string& what) {
    std::fprintf(stderr, "RED:%s\n", what.c_str());
    ++g_failures;
}

void nodata(const std::string& reason) {
    std::printf("NODATA:%s\n", reason.c_str());
}

std::string run_capture(const std::string& cmd) {
    std::string out;
    FILE* fp = ::popen(cmd.c_str(), "r");
    if (fp == nullptr) return out;
    char buf[8192];
    std::size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof buf, fp)) > 0) out.append(buf, n);
    ::pclose(fp);
    return out;
}

struct CmdResult {
    int rc = -1;
    std::string out;
};

/* Like run_capture but keeps the wait status: a build step must be able to
 * fail the leg instead of being silently treated as "some output". */
CmdResult run_status(const std::string& cmd) {
    CmdResult result;
    FILE* fp = ::popen(cmd.c_str(), "r");
    if (fp == nullptr) return result;
    char buf[8192];
    std::size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof buf, fp)) > 0) result.out.append(buf, n);
    const int status = ::pclose(fp);
    if (status == -1) {
        result.rc = -1;
    } else if (WIFEXITED(status)) {
        result.rc = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        result.rc = 128 + WTERMSIG(status);
    }
    return result;
}

std::vector<std::string> split_lines(const std::string& s) {
    std::vector<std::string> lines;
    std::size_t start = 0;
    while (start < s.size()) {
        std::size_t nl = s.find('\n', start);
        if (nl == std::string::npos) nl = s.size();
        if (nl > start) lines.push_back(s.substr(start, nl - start));
        start = nl + 1;
    }
    return lines;
}

std::vector<std::string> split_ws(const std::string& s) {
    std::vector<std::string> out;
    std::size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
        const std::size_t start = i;
        while (i < s.size() && s[i] != ' ' && s[i] != '\t') ++i;
        if (i > start) out.push_back(s.substr(start, i - start));
    }
    return out;
}

std::string shq(const std::string& s) {
    std::string out = "'";
    for (const char c : s) {
        if (c == '\'') out += "'\\''";
        else out += c;
    }
    out += "'";
    return out;
}

std::string to_hex(std::uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
    return std::string(buf);
}

std::string read_text_file(const fs::path& p) {
    std::string out;
    FILE* fp = std::fopen(p.c_str(), "rb");
    if (fp == nullptr) return out;
    char buf[8192];
    std::size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof buf, fp)) > 0) out.append(buf, n);
    std::fclose(fp);
    return out;
}

std::vector<std::string> tail_lines(const fs::path& p, std::size_t max_lines) {
    const std::vector<std::string> all = split_lines(read_text_file(p));
    if (all.size() <= max_lines) return all;
    return std::vector<std::string>(all.end() - static_cast<std::ptrdiff_t>(max_lines),
                                   all.end());
}

bool have_program(const std::string& name) {
    return run_status("command -v " + shq(name) + " >/dev/null 2>&1").rc == 0;
}

/* Env flag convention shared by the repro knobs: set, non-empty and not "0". */
bool env_flag(const char* name) {
    const char* v = std::getenv(name);
    return v != nullptr && *v != '\0' && std::string_view(v) != "0";
}

/* A regular file that is not an ELF must never be silently scanned: nm would
 * just print "file format not recognized" and the empty symbol set could be
 * mistaken for a clean result. */
bool is_elf(const fs::path& p) {
    std::FILE* fp = std::fopen(p.c_str(), "rb");
    if (fp == nullptr) return false;
    unsigned char magic[4] = {0, 0, 0, 0};
    const std::size_t n = std::fread(magic, 1, sizeof magic, fp);
    std::fclose(fp);
    return n == sizeof magic && magic[0] == 0x7f && magic[1] == 'E' &&
           magic[2] == 'L' && magic[3] == 'F';
}

struct ElfOracleResult {
    std::set<std::string> symbols;
    bool nm_nonempty = false;
    bool readelf_nonempty = false;
};

/* Run the two oracles separately so an oracle that silently produced nothing
 * is a RED finding instead of being masked by the other oracle. */
ElfOracleResult elf_symbols_checked(const fs::path& elf) {
    ElfOracleResult out;
    const std::string quoted = "'" + elf.string() + "'";
    const std::array<std::string, 2> cmds = {
        "nm -u " + quoted + " 2>/dev/null | awk '{print $NF}' | sed 's/@.*//' | c++filt",
        "readelf -sW " + quoted + " 2>/dev/null | awk 'NF>=8 {print $8}' | sed 's/@.*//' | c++filt",
    };
    for (std::size_t i = 0; i < cmds.size(); ++i) {
        std::size_t count = 0;
        for (std::string name : split_lines(run_capture(cmds[i]))) {
            if (name.empty()) continue;
            ++count;
            out.symbols.insert(std::move(name));
        }
        if (i == 0) out.nm_nonempty = count > 0;
        else out.readelf_nonempty = count > 0;
    }
    return out;
}

// R19 deny list: NIST/NSA-derived primitives other than SHA-256. Entries are
// deliberately narrow (e.g. "DES_" rather than "DES") so template arguments
// and mangled names such as ScalarWave1DES or _Destroy are not false
// positives. HMAC itself is absent: HMAC-SHA256 is built on the approved
// SHA-256.
constexpr std::array<std::string_view, 46> kBanned = {
    "NIST_P256",  "NIST_P384",  "NIST_P521",  "prime256v1", "secp256k1",
    "secp384r1",  "secp521r1",  "EC_GROUP_",  "EC_KEY_",    "EC_POINT_",
    "ECDSA_",     "EVP_ecdsa",  "AES_",       "EVP_aes_",   "aes_128",
    "aes_192",    "aes_256",    "DES_",       "EVP_des_",   "DES3_",
    "RC2_",       "RC4",        "EVP_rc2",    "EVP_rc4",    "BF_",
    "CAST5",      "SHA1",       "sha1",       "SHA224",     "SHA384",
    "SHA512",     "SHA3_",      "SHAKE",      "MD4",        "MD5",
    "md5",        "RSA_",       "DSA_",       "DH_",        "HMAC_MD5",
    "HMAC_SHA1",  "sha224",     "sha384",     "sha512",     "sha3",
    "ecdsa",
};

bool is_banned(std::string_view sym) {
    for (std::string_view ban : kBanned) {
        if (sym.find(ban) != std::string_view::npos) return true;
    }
    return false;
}

struct MatcherCase {
    std::string_view sym;
    bool banned;
};

void verify_matcher() {
    // Allowed: SHA-256 / HMAC-SHA256 in C, C++ and mangled spellings, plus
    // names that merely contain the letters of a banned token.
    // Banned: the plan's named NIST/NSA primitives.
    static constexpr std::array<MatcherCase, 15> kCases = {{
        {"EVP_sha256", false},
        {"SHA256_Init", false},
        {"HMAC_SHA256", false},
        {"cyber::core::hmac_sha256_hex(std::string_view, std::string_view)", false},
        {"cyber::core::sha256_hex(std::string_view)", false},
        {"std::_Destroy<cyber::mcp_client::McpTool*>(cyber::mcp_client::McpTool*, cyber::mcp_client::McpTool*)", false},
        {"cyber::hpc::wedge_avx2(cyber::hpc::State12D const&, cyber::hpc::State12D const&)", false},
        {"SHA512_Init", true},
        {"SHA384_Init", true},
        {"EC_GROUP_new_by_curve_name", true},
        {"EVP_aes_256_gcm", true},
        {"AES_ctr128_encrypt", true},
        {"NIST_P256", true},
        {"MD5_Init", true},
        {"cyber::core::sha512_scalar(void const*, unsigned long)", true},
    }};
    for (const MatcherCase& c : kCases) {
        if (is_banned(c.sym) == c.banned) continue;
        red("R19-matcher-self-check:" + std::string(c.sym) +
            ":" + (c.banned ? "expected-banned" : "expected-allowed"));
    }

    // Deny-list completeness: every declared ban must actually be enforced.
    // A future edit that weakens an entry (or duplicates one) is caught here
    // instead of silently passing the ELF scan.
    std::set<std::string_view> seen;
    for (std::string_view ban : kBanned) {
        if (ban.empty()) {
            red("R19-matcher-self-check:empty-deny-entry");
            continue;
        }
        if (!seen.insert(ban).second) {
            red("R19-matcher-self-check:duplicate-deny-entry:" + std::string(ban));
        }
        const std::string synthetic = "sym_" + std::string(ban) + "_tail";
        if (!is_banned(synthetic)) {
            red("R19-matcher-self-check:deny-entry-not-enforced:" + std::string(ban));
        }
    }
}

constexpr std::array<std::string_view, 4> kArtifacts = {
    "libcyber_harness.so", "cyberd", "cyber", "cyber-mcp"};

// Returns how many of the four artifacts were actually inspected.
int scan_elfs(const fs::path& build_dir) {
    int scanned = 0;
    for (std::string_view name : kArtifacts) {
        const fs::path elf = build_dir / std::string(name);
        if (!fs::is_regular_file(elf)) {
            nodata("elf-binary-absent:" + elf.string());
            continue;
        }
        if (!is_elf(elf)) {
            red("elf-magic-invalid:" + elf.string());
            continue;
        }
        const ElfOracleResult oracle = elf_symbols_checked(elf);
        if (!oracle.nm_nonempty) red("nm-oracle-empty:" + elf.string());
        if (!oracle.readelf_nonempty) red("readelf-oracle-empty:" + elf.string());
        if (oracle.symbols.empty()) {
            red("elf-symbol-scan-empty:" + elf.string());
            continue;
        }
        ++scanned;
        std::set<std::string> reported;
        for (const std::string& sym : oracle.symbols) {
            for (std::string_view ban : kBanned) {
                if (sym.find(ban) == std::string::npos) continue;
                if (!reported.insert(std::string(ban) + ":" + sym).second) continue;
                red("R19-disallowed-crypto-symbol:" + std::string(ban) + ":" +
                    elf.filename().string() + ":" + sym);
            }
        }
    }
    return scanned;
}

std::string sha256_file(const fs::path& p) {
    const std::string out = run_capture("sha256sum '" + p.string() + "' 2>/dev/null");
    const std::size_t sp = out.find_first_of(" \t");
    if (sp == std::string::npos) return {};
    const std::string hash = out.substr(0, sp);
    if (hash.size() != 64) return {};
    return hash;
}

/* First differing byte between two files, plus the file length guard. The
 * section name is resolved from the offset later with readelf. */
struct ByteDiff {
    bool differ = false;
    std::uint64_t offset = 0;
};

ByteDiff first_byte_diff(const fs::path& a, const fs::path& b) {
    ByteDiff diff;
    FILE* fa = std::fopen(a.c_str(), "rb");
    FILE* fb = std::fopen(b.c_str(), "rb");
    if (fa == nullptr || fb == nullptr) {
        if (fa != nullptr) std::fclose(fa);
        if (fb != nullptr) std::fclose(fb);
        return diff;
    }
    std::array<unsigned char, 65536> ba{}, bb{};
    std::uint64_t base = 0;
    for (;;) {
        const std::size_t na = std::fread(ba.data(), 1, ba.size(), fa);
        const std::size_t nb = std::fread(bb.data(), 1, bb.size(), fb);
        const std::size_t common = na < nb ? na : nb;
        for (std::size_t i = 0; i < common; ++i) {
            if (ba[i] == bb[i]) continue;
            diff.differ = true;
            diff.offset = base + i;
            std::fclose(fa);
            std::fclose(fb);
            return diff;
        }
        if (na != nb) {
            diff.differ = true;
            diff.offset = base + common;
            break;
        }
        if (na == 0) break;
        base += na;
    }
    std::fclose(fa);
    std::fclose(fb);
    return diff;
}

/* Map a file offset back to an ELF section using `readelf -SW` (independent of
 * this codebase). Returns "<unknown>" when the table cannot be parsed. */
std::string section_at(const fs::path& elf, std::uint64_t offset) {
    const std::string table =
        run_capture("readelf -SW " + shq(elf.string()) + " 2>/dev/null");
    for (const std::string& line : split_lines(table)) {
        const std::vector<std::string> tok = split_ws(line);
        if (tok.empty()) continue;
        std::size_t i = 0;
        if (tok[0] == "[") i = 2;                       // "  [ 1] .name ..."
        else if (tok[0].back() == ']') i = 1;           // "  [10] .name ..."
        else continue;
        if (i + 4 >= tok.size()) continue;
        const std::uint64_t off = std::strtoull(tok[i + 3].c_str(), nullptr, 16);
        const std::uint64_t size = std::strtoull(tok[i + 4].c_str(), nullptr, 16);
        if (offset >= off && offset < off + size) return tok[i];
    }
    // Not inside a section: the ELF header and program headers are not
    // sections, yet a changed p_filesz/p_memsz shows up there first.
    const std::string phdrs = run_capture("readelf -lW " + shq(elf.string()) + " 2>/dev/null");
    for (const std::string& line : split_lines(phdrs)) {
        const std::vector<std::string> tok = split_ws(line);
        if (tok.size() < 5) continue;
        const std::uint64_t off = std::strtoull(tok[1].c_str(), nullptr, 16);
        const std::uint64_t filesz = std::strtoull(tok[4].c_str(), nullptr, 16);
        if (offset >= off && offset < off + filesz) return "<PHDR:" + tok[0] + ">";
    }
    return "<unknown>";
}

struct ReproComparison {
    int compared = 0;
    int matched = 0;
    int mismatched = 0;
    int missing = 0;
    int hashed_unavailable = 0;
};

/* Compare the four artifacts across two trees. `report` is false only for the
 * self-differential below, where an intentional mismatch must not count as a
 * real RED finding. `fail_on_mismatch` is false when the source tree changed
 * during the build: the difference is then information, not a RED claim. */
ReproComparison compare_repro_trees(const fs::path& a, const fs::path& b, bool report,
                                    bool fail_on_mismatch = true) {
    ReproComparison result;
    for (std::string_view name : kArtifacts) {
        const fs::path fa = a / std::string(name);
        const fs::path fb = b / std::string(name);
        if (!fs::is_regular_file(fa) || !fs::is_regular_file(fb)) {
            ++result.missing;
            if (report) nodata("repro-binary-absent:" + std::string(name));
            continue;
        }
        const std::string ha = sha256_file(fa);
        const std::string hb = sha256_file(fb);
        if (ha.empty() || hb.empty()) {
            ++result.hashed_unavailable;
            if (report) nodata("sha256sum-unavailable");
            continue;
        }
        ++result.compared;
        if (ha != hb) {
            ++result.mismatched;
            if (report) {
                const ByteDiff diff = first_byte_diff(fa, fb);
                std::string detail = std::string(name) + ":" + ha + "!=" + hb;
                if (diff.differ) {
                    detail += ":first_diff=" + to_hex(diff.offset) +
                              ":section=" + section_at(fa, diff.offset);
                }
                if (fail_on_mismatch) red("R19:nonreproducible:" + detail);
                else std::printf("REPRO_DIFF_INFO:%s\n", detail.c_str());
            }
        } else {
            ++result.matched;
            if (report) {
                std::printf("REPRO_MATCH:%s:%s\n", std::string(name).c_str(), ha.c_str());
            }
        }
    }
    return result;
}

bool has_all_artifacts(const fs::path& dir) {
    for (std::string_view name : kArtifacts) {
        if (!fs::is_regular_file(dir / std::string(name))) return false;
    }
    return true;
}

/* Locate the source tree. Explicit override first, then the current
 * directory, then walk up from the build dir (which may be outside it). */
fs::path find_repo_root(const fs::path& build_dir) {
    if (const char* env = std::getenv("CYBER_REPO_ROOT"); env != nullptr && *env != '\0') {
        return fs::path(env);
    }
    auto looks_like_root = [](const fs::path& p) {
        std::error_code e;
        return fs::is_regular_file(p / "Makefile", e) &&
               fs::is_regular_file(p / "tests" / "test_r19_elf_gate.cpp", e);
    };
    std::error_code ec;
    const fs::path cwd = fs::current_path(ec);
    if (!ec && looks_like_root(cwd)) return cwd;
    fs::path p = fs::absolute(build_dir, ec);
    if (ec) return {};
    for (;;) {
        if (looks_like_root(p)) return p;
        const fs::path parent = p.parent_path();
        if (parent.empty() || parent == p) break;
        p = parent;
    }
    return {};
}

/* The CW_30_34 violating fixture: a TU that calls NIST P-256 primitives. The
 * gate must refuse it with RED:R19-disallowed-crypto-symbol, while the matching
 * SHA-256-only control TU passes. Both are compiled in scratch and scanned with
 * the SAME nm/readelf oracles as the shipped artifacts, so the deny list is
 * exercised on a real object and not only on synthetic strings.
 *
 * The reproducibility leg is checked on the fixture object too: two compiles of
 * the identical TU are bit-for-bit equal (coreutils sha256sum), and a one-byte
 * change in one copy must make them differ. */
void verify_fixture_tu(const fs::path& repo_root) {
    if (repo_root.empty()) {
        nodata("r19-fixture-no-repo-root");
        return;
    }
    const char* env_fixture = std::getenv("CYBER_R19_FIXTURE");
    const fs::path fixture = (env_fixture != nullptr && *env_fixture != '\0')
                                 ? fs::path(env_fixture)
                                 : repo_root / "tests" / "fixtures" / "dummy_nist_p256_tu.cpp";
    if (!fs::is_regular_file(fixture)) {
        nodata("r19-fixture-absent:" + fixture.string());
        return;
    }
    if (!have_program("g++")) {
        nodata("r19-fixture-compiler-unavailable");
        return;
    }

    const fs::path root(g_scratch / "p30b16_r19_fixture");
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "a", ec);
    fs::create_directories(root / "b", ec);
    if (ec) {
        nodata("r19-fixture-scratch-unwritable:" + ec.message());
        return;
    }

    const std::string compile_a = "g++ -std=c++23 -O2 -c " + shq(fixture.string()) +
                                  " -o " + shq((root / "a" / "dummy.o").string()) + " 2>&1";
    const std::string compile_b = "g++ -std=c++23 -O2 -c " + shq(fixture.string()) +
                                  " -o " + shq((root / "b" / "dummy.o").string()) + " 2>&1";
    const CmdResult ca = run_status(compile_a);
    const CmdResult cb = run_status(compile_b);
    if (ca.rc != 0 || cb.rc != 0) {
        red("R19-fixture-compile-failed:rc_a=" + std::to_string(ca.rc) +
            ":rc_b=" + std::to_string(cb.rc));
        return;
    }

    /* The banned fixture is refused by the same deny loop the gate uses. */
    const ElfOracleResult oracle = elf_symbols_checked(root / "a" / "dummy.o");
    if (!oracle.nm_nonempty) red("R19-fixture-nm-oracle-empty");
    if (!oracle.readelf_nonempty) red("R19-fixture-readelf-oracle-empty");
    int refused = 0;
    for (const std::string& sym : oracle.symbols) {
        for (std::string_view ban : kBanned) {
            if (sym.find(ban) == std::string::npos) continue;
            ++refused;
            std::printf("R19_FIXTURE_REFUSED:%s:%s\n", std::string(ban).c_str(), sym.c_str());
        }
    }
    if (refused == 0) red("R19-fixture-not-refused:no-disallowed-crypto-symbol");

    /* SHA-256/HMAC-SHA256 only: the same scan must stay clean. */
    const fs::path allowed_src = root / "sha256_only.cpp";
    {
        FILE* fp = std::fopen(allowed_src.c_str(), "wb");
        if (fp == nullptr) {
            red("R19-sha256-control-unwritable");
            return;
        }
        static constexpr std::string_view kShaOnly =
            "extern \"C\" int SHA256_Init(void*);\n"
            "extern \"C\" int SHA256_Update(void*, const void*, unsigned long);\n"
            "extern \"C\" int SHA256_Final(unsigned char*, void*);\n"
            "extern \"C\" int HMAC_SHA256(void*, const void*, unsigned long, "
            "const void*, unsigned long);\n"
            "int dummy_sha256_call(const void* in, unsigned long n, unsigned char* out) {\n"
            "    unsigned char ctx[128];\n"
            "    if (SHA256_Init(ctx) != 1) return -1;\n"
            "    if (SHA256_Update(ctx, in, n) != 1) return -1;\n"
            "    return SHA256_Final(out, ctx);\n"
            "}\n";
        std::fwrite(kShaOnly.data(), 1, kShaOnly.size(), fp);
        std::fclose(fp);
    }
    const CmdResult allowed_build =
        run_status("g++ -std=c++23 -O2 -c " + shq(allowed_src.string()) +
                   " -o " + shq((root / "a" / "sha256_only.o").string()) + " 2>&1");
    if (allowed_build.rc != 0) {
        red("R19-sha256-control-compile-failed:rc=" + std::to_string(allowed_build.rc));
    } else {
        const ElfOracleResult allowed = elf_symbols_checked(root / "a" / "sha256_only.o");
        int false_positive = 0;
        for (const std::string& sym : allowed.symbols) {
            for (std::string_view ban : kBanned) {
                if (sym.find(ban) == std::string::npos) continue;
                ++false_positive;
                red("R19-sha256-control-refused:" + std::string(ban) + ":" + sym);
            }
        }
        if (!false_positive && !allowed.nm_nonempty) red("R19-sha256-control-oracle-empty");
        if (!false_positive) std::printf("R19_SHA256_CONTROL_ALLOWED\n");
    }

    /* Reproducibility: identical TU -> identical object; one flipped byte ->
     * different object. */
    const std::string ha = sha256_file(root / "a" / "dummy.o");
    const std::string hb = sha256_file(root / "b" / "dummy.o");
    if (ha.empty() || hb.empty()) {
        nodata("r19-fixture-sha256sum-unavailable");
    } else if (ha != hb) {
        red("R19-fixture-nonreproducible:" + ha + "!=" + hb);
    } else {
        std::printf("REPRO_MATCH:dummy_nist_p256_tu.o:%s\n", ha.c_str());
        const fs::path flipped = root / "b" / "dummy_flipped.o";
        fs::copy_file(root / "b" / "dummy.o", flipped, fs::copy_options::overwrite_existing, ec);
        FILE* fp = std::fopen(flipped.c_str(), "r+b");
        if (fp == nullptr) {
            red("R19-fixture-flip-open-failed");
        } else {
            std::fseek(fp, 0, SEEK_END);
            const long size = std::ftell(fp);
            const long at = size > 1 ? size / 2 : 0;
            std::fseek(fp, at, SEEK_SET);
            int ch = std::fgetc(fp);
            if (ch == EOF) ch = 0;
            std::fseek(fp, at, SEEK_SET);
            std::fputc((ch ^ 0x5a) & 0xff, fp);
            std::fclose(fp);
            const std::string hf = sha256_file(flipped);
            if (hf.empty()) {
                nodata("r19-fixture-sha256sum-unavailable");
            } else if (hf == ha) {
                red("R19-fixture-comparator-vacuous:one-byte-flip-did-not-change-hash");
            } else {
                std::printf("REPRO_1BYTE_MISMATCH:dummy_nist_p256_tu.o:%s!=%s\n", ha.c_str(),
                            hf.c_str());
            }
        }
    }
    fs::remove_all(root, ec);
}

/* FNV-1a over (path, size, mtime) of every source input. It is a change
 * detector, not a cryptographic digest: if it differs before/after the two
 * builds the tree was edited underneath us and a mismatch is not evidence of
 * non-reproducibility. */
std::uint64_t source_fingerprint(const fs::path& repo) {
    auto mix = [](std::uint64_t h, std::string_view s) {
        for (const char ch : s) {
            h ^= static_cast<unsigned char>(ch);
            h *= 1099511628211ull;
        }
        return h;
    };
    std::vector<fs::path> files;
    std::error_code ec;
    for (const char* sub : {"src", "include"}) {
        fs::recursive_directory_iterator it(repo / sub, ec), end;
        for (; !ec && it != end; it.increment(ec)) {
            if (!it->is_regular_file(ec)) continue;
            files.push_back(it->path());
        }
    }
    files.push_back(repo / "Makefile");
    /* `make all` also builds librt_audit_preload.so from this C file. */
    files.push_back(repo / "tests" / "rt_audit_preload.c");
    std::sort(files.begin(), files.end());
    std::uint64_t h = 1469598103934665603ull;
    for (const fs::path& p : files) {
        const auto size = fs::file_size(p, ec);
        const auto mtime = fs::last_write_time(p, ec);
        h = mix(h, p.lexically_relative(repo).generic_string());
        h = mix(h, std::to_string(size));
        h = mix(h, std::to_string(mtime.time_since_epoch().count()));
    }
    return h;
}

/* True when any source input is newer than the oldest artifact (make itself
 * only tracks timestamps, so a stale tree must not be compared). */
bool artifacts_stale(const fs::path& repo, const fs::path& dir) {
    std::error_code ec;
    fs::file_time_type newest = fs::file_time_type::min();
    for (const char* sub : {"src", "include"}) {
        fs::recursive_directory_iterator it(repo / sub, ec), end;
        for (; !ec && it != end; it.increment(ec)) {
            if (!it->is_regular_file(ec)) continue;
            const auto t = fs::last_write_time(it->path(), ec);
            if (!ec && t > newest) newest = t;
        }
    }
    const auto make_t = fs::last_write_time(repo / "Makefile", ec);
    if (!ec && make_t > newest) newest = make_t;
    ec.clear();
    const auto preload_t = fs::last_write_time(repo / "tests" / "rt_audit_preload.c", ec);
    if (!ec && preload_t > newest) newest = preload_t;
    fs::file_time_type oldest = fs::file_time_type::max();
    for (std::string_view name : kArtifacts) {
        const fs::path p = dir / std::string(name);
        if (!fs::is_regular_file(p)) return true;
        const auto t = fs::last_write_time(p, ec);
        if (ec) return true;
        if (t < oldest) oldest = t;
    }
    return newest > oldest;
}

constexpr int kBuildTimeoutSeconds = 1800;
constexpr const char* kFrozenRoot = "/tmp/opencode/repro_src";

/* Every non-generated input of the default `make all` target: the Makefile,
 * the C++ tree, and the C preload helper built into librt_audit_preload.so.
 * A missing input would make the frozen build fail with "No rule to make
 * target", so it is a hard error here. */
constexpr std::array<const char*, 4> kBuildInputs = {
    "Makefile", "src", "include", "tests/rt_audit_preload.c"};

/* Copy the build inputs of `repo` into `dst`, preserving their relative
 * paths (tests/rt_audit_preload.c must stay under tests/), and restore their
 * mtimes so the frozen fingerprint identifies the same source state as the
 * live tree. */
bool freeze_tree(const fs::path& repo, const fs::path& dst) {
    std::error_code ec;
    fs::remove_all(dst, ec);
    fs::create_directories(dst, ec);
    if (ec) return false;
    for (const char* input : kBuildInputs) {
        const fs::path in = repo / input;
        if (!fs::exists(in, ec)) return false;
        const fs::path target = dst / input;
        fs::create_directories(target.parent_path(), ec);
        if (ec) return false;
        fs::copy(in, target,
                 fs::copy_options::recursive | fs::copy_options::overwrite_existing, ec);
        if (ec) return false;
    }
    fs::recursive_directory_iterator it(dst, ec), end;
    for (; !ec && it != end; it.increment(ec)) {
        if (!it->is_regular_file(ec)) continue;
        const fs::path orig = repo / it->path().lexically_relative(dst);
        const auto t = fs::last_write_time(orig, ec);
        if (ec) {
            ec.clear();
            continue;
        }
        fs::last_write_time(it->path(), t, ec);
        ec.clear();
    }
    return true;
}

/* Freeze the source inputs and require the copy to match the live tree. The
 * live tree is edited concurrently, so retry a few times; a torn snapshot is
 * never used. Returns the frozen root or empty with `why` set. */
fs::path freeze_source_tree(const fs::path& repo, std::string& why) {
    for (int attempt = 0; attempt < 5; ++attempt) {
        const std::uint64_t live_before = source_fingerprint(repo);
        if (!freeze_tree(repo, kFrozenRoot)) {
            why = "copy-failed";
            return {};
        }
        const std::uint64_t frozen = source_fingerprint(kFrozenRoot);
        const std::uint64_t live_after = source_fingerprint(repo);
        if (frozen == live_before && frozen == live_after) {
            std::printf("REPRO_FROZEN_SRC:%s:fingerprint=%s\n", kFrozenRoot,
                        to_hex(frozen).c_str());
            return fs::path(kFrozenRoot);
        }
        std::printf("REPRO_FREEZE_RETRY:live_before=%s:frozen=%s:live_after=%s\n",
                    to_hex(live_before).c_str(), to_hex(frozen).c_str(),
                    to_hex(live_after).c_str());
    }
    why = "source-changed-during-freeze";
    return {};
}

std::string read_first_line(const fs::path& p) {
    const std::string text = read_text_file(p);
    const std::size_t nl = text.find('\n');
    return text.substr(0, nl == std::string::npos ? text.size() : nl);
}

/* A marker next to a build dir records which source fingerprint its artifacts
 * were built from, so an unchanged frozen snapshot is not rebuilt. */
void write_marker(const fs::path& dir, const std::uint64_t fingerprint) {
    FILE* fp = std::fopen((dir.string() + ".source-fingerprint").c_str(), "w");
    if (fp == nullptr) return;
    std::fprintf(fp, "%s\n", to_hex(fingerprint).c_str());
    std::fclose(fp);
}

enum class BuildStatus { Ok, Failed, TimedOut };

struct BuildResult {
    BuildStatus status = BuildStatus::Failed;
    int rc = -1;
    std::string log;
};

/* One from-scratch build of the whole tree into `dir`. The Makefile owns the
 * U16 flags; this only chooses the private BUILD_DIR and the parallelism. */
BuildResult build_repro_tree(const fs::path& repo, const fs::path& dir,
                             const std::string& tag) {
    BuildResult result;
    result.log = dir.string() + ".log";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    std::string cmd = "env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL ";
    if (have_program("timeout")) {
        cmd += "timeout " + std::to_string(kBuildTimeoutSeconds) + " ";
    }
    cmd += "make -C " + shq(repo.string()) + " BUILD_DIR=" + shq(dir.string()) +
           " -j8 all > " + shq(result.log) + " 2>&1";
    std::printf("REPRO_BUILD:%s:cmd=%s\n", tag.c_str(), cmd.c_str());
    const CmdResult run = run_status(cmd);
    result.rc = run.rc;
    if (run.rc == 0) result.status = BuildStatus::Ok;
    else if (run.rc == 124) result.status = BuildStatus::TimedOut;
    else result.status = BuildStatus::Failed;
    return result;
}

void report_build_outcome(const std::string& tag, const BuildResult& br) {
    if (br.status == BuildStatus::TimedOut) {
        nodata("repro-build-timeout:" + tag + ":rc=" + std::to_string(br.rc) +
               ":log=" + br.log);
        return;
    }
    red("repro-build-failed:" + tag + ":rc=" + std::to_string(br.rc) + ":log=" + br.log);
    for (const std::string& line : tail_lines(fs::path(br.log), 20)) {
        std::fprintf(stderr, "LOG:%s\n", line.c_str());
    }
}

void verify_repro_comparator() {
    const fs::path root = fs::path(g_scratch / "p30b16_repro_comparator");
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "a", ec);
    fs::create_directories(root / "b", ec);
    for (std::string_view name : kArtifacts) {
        const std::string payload = "artifact-" + std::string(name) + "-payload";
        for (const char* side : {"a", "b"}) {
            std::FILE* fp = std::fopen((root / side / std::string(name)).c_str(), "wb");
            if (fp == nullptr) continue;
            std::fwrite(payload.data(), 1, payload.size(), fp);
            std::fclose(fp);
        }
    }
    const ReproComparison same = compare_repro_trees(root / "a", root / "b", false);
    if (same.compared != static_cast<int>(kArtifacts.size()) || same.mismatched != 0 ||
        same.missing != 0) {
        red("R19-repro-comparator:identical-trees-must-match:compared=" +
            std::to_string(same.compared) + ":mismatched=" + std::to_string(same.mismatched));
    }

    {
        std::FILE* fp = std::fopen((root / "b" / "cyberd").c_str(), "ab");
        if (fp != nullptr) {
            std::fputc('X', fp);
            std::fclose(fp);
        }
    }
    const ReproComparison diff = compare_repro_trees(root / "a", root / "b", false);
    if (diff.mismatched != 1) {
        red("R19-repro-comparator:one-byte-change-must-mismatch:got=" +
            std::to_string(diff.mismatched));
    }

    fs::remove(root / "b" / "cyber-mcp", ec);
    const ReproComparison missing = compare_repro_trees(root / "a", root / "b", false);
    if (missing.missing != 1) {
        red("R19-repro-comparator:absent-artifact-must-be-missing:got=" +
            std::to_string(missing.missing));
    }
    fs::remove_all(root, ec);
}

/* Non-vacuity on the real artifacts: a copy with one byte flipped in the middle
 * must compare unequal. Without this, an always-equal comparator would pass the
 * reproducibility leg silently. */
void verify_repro_nonvacuous_real(const fs::path& source_tree) {
    const fs::path root = fs::path(g_scratch / "p30b16_repro_nonvacuous");
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    int copied = 0;
    for (std::string_view name : kArtifacts) {
        const fs::path src = source_tree / std::string(name);
        if (!fs::is_regular_file(src)) continue;
        const fs::path dst = root / std::string(name);
        fs::copy_file(src, dst, fs::copy_options::overwrite_existing, ec);
        if (ec) {
            red("R19-repro-nonvacuous:copy-failed:" + std::string(name));
            continue;
        }
        FILE* fp = std::fopen(dst.c_str(), "r+b");
        if (fp == nullptr) {
            red("R19-repro-nonvacuous:open-failed:" + std::string(name));
            continue;
        }
        std::fseek(fp, 0, SEEK_END);
        const long size = std::ftell(fp);
        const long at = size > 1 ? size / 2 : 0;
        std::fseek(fp, at, SEEK_SET);
        int ch = std::fgetc(fp);
        if (ch == EOF) ch = 0;
        std::fseek(fp, at, SEEK_SET);
        std::fputc((ch ^ 0x5a) & 0xff, fp);
        std::fclose(fp);
        ++copied;
    }
    if (copied == 0) {
        nodata("repro-nonvacuous-no-artifact");
        fs::remove_all(root, ec);
        return;
    }
    const ReproComparison diff = compare_repro_trees(source_tree, root, false, false);
    if (diff.mismatched != copied) {
        red("R19-repro-nonvacuous:perturbed-artifacts-must-differ:expected=" +
            std::to_string(copied) + ":got=" + std::to_string(diff.mismatched));
    } else {
        std::printf("REPRO_NONVACUOUS_OK:%d\n", copied);
    }
    fs::remove_all(root, ec);
}

/* One verdict for a finished comparison, shared by the default (compare-only)
 * and the opt-in (build-then-compare) legs so both report identically. */
void report_repro_comparison(const ReproComparison& result) {
    if (result.mismatched > 0) {
        std::printf("REPRO_VERDICT:FAILED:%d-of-%zu\n", result.mismatched, kArtifacts.size());
        return;
    }
    if (result.matched == static_cast<int>(kArtifacts.size())) {
        std::printf("REPRO_BITFORBIT_OK:%d\n", result.matched);
        std::printf("REPRO_VERDICT:BITFORBIT_PROVEN:%d/%zu\n", result.matched,
                    kArtifacts.size());
        return;
    }
    nodata("repro-incomplete:compared=" + std::to_string(result.compared) +
           ":missing=" + std::to_string(result.missing) +
           ":unhashed=" + std::to_string(result.hashed_unavailable) +
           ":expected=" + std::to_string(kArtifacts.size()));
    std::printf("REPRO_VERDICT:NODATA:incomplete\n");
}

void repro_leg(const fs::path& build_dir, bool rebuild_repro) {
    const char* env_a = std::getenv("CYBER_REPRO_A");
    const char* env_b = std::getenv("CYBER_REPRO_B");
    const bool skip_build = env_flag("CYBER_REPRO_SKIP_BUILD");
    const bool force_build = env_flag("CYBER_REPRO_REBUILD");
    const bool live_tree = env_flag("CYBER_REPRO_LIVE");
    /* The heavy path (freeze + two full builds) is opt-in: the default only
     * compares trees that already exist on disk. */
    const bool allow_build = rebuild_repro || force_build;

    fs::path root = build_dir;
    if (root.filename() != "build") {
        const fs::path parent = root.parent_path();
        if (!parent.empty()) root = parent;
    }
    fs::path a = (env_a != nullptr && *env_a != '\0') ? fs::path(env_a) : root / "repro_a";
    fs::path b = (env_b != nullptr && *env_b != '\0') ? fs::path(env_b) : root / "repro_b";

    /* Default mode stays standalone: locate an existing pair instead of
     * building one. Explicit CYBER_REPRO_A/B always win. */
    if (!has_all_artifacts(a) || !has_all_artifacts(b)) {
        if ((env_a == nullptr || *env_a == '\0') && (env_b == nullptr || *env_b == '\0')) {
            std::vector<fs::path> candidates;
            if (const char* env_root = std::getenv("CYBER_REPRO_ROOT");
                env_root != nullptr && *env_root != '\0') {
                candidates.push_back(fs::path(env_root));
            }
            candidates.push_back(build_dir);
            candidates.push_back(fs::path("build"));
            candidates.push_back(fs::path("/tmp/opencode"));
            for (const fs::path& candidate : candidates) {
                const fs::path ca = candidate / "repro_a";
                const fs::path cb = candidate / "repro_b";
                if (!has_all_artifacts(ca) || !has_all_artifacts(cb)) continue;
                a = ca;
                b = cb;
                std::printf("REPRO_TREES_FOUND:%s|%s\n", a.string().c_str(),
                            b.string().c_str());
                break;
            }
        }
    }

    const fs::path repo = find_repo_root(build_dir);

    if (!allow_build) {
        std::printf("REPRO_MODE:compare-existing\n");
        if (!has_all_artifacts(a) || !has_all_artifacts(b)) {
            nodata("repro-trees-absent:" + a.string() + "|" + b.string());
            std::printf("REPRO_VERDICT:NODATA:trees-absent\n");
            return;
        }
        if (fs::is_directory(a)) verify_repro_nonvacuous_real(a);
        report_repro_comparison(compare_repro_trees(a, b, true, true));
        return;
    }

    /* The live tree is edited by other agents while a 15-minute build runs, so
     * by default both builds compile one frozen snapshot. */
    fs::path build_root = repo;
    bool frozen = false;
    if (!repo.empty() && !live_tree && repo != fs::path(kFrozenRoot)) {
        std::string why;
        const fs::path snapshot = freeze_source_tree(repo, why);
        if (snapshot.empty()) {
            nodata("repro-freeze-failed:" + why);
            std::printf("REPRO_VERDICT:NODATA:freeze-failed\n");
            return;
        }
        build_root = snapshot;
        frozen = true;
    }
    const std::uint64_t frozen_fp = frozen ? source_fingerprint(build_root) : 0;

    bool reuse = false;
    if (frozen && !force_build && has_all_artifacts(a) && has_all_artifacts(b)) {
        const std::string marker = to_hex(frozen_fp);
        reuse = read_first_line(a.string() + ".source-fingerprint") == marker &&
                read_first_line(b.string() + ".source-fingerprint") == marker;
    }

    bool need_build = false;
    if (reuse) {
        std::printf("REPRO_BUILD_REUSE:fingerprint=%s\n", to_hex(frozen_fp).c_str());
    } else {
        need_build = force_build || frozen || !has_all_artifacts(a) || !has_all_artifacts(b);
        if (!need_build && !build_root.empty()) {
            need_build = artifacts_stale(build_root, a) || artifacts_stale(build_root, b);
        }
    }

    bool source_stable = true;
    if (need_build && !skip_build) {
        if (build_root.empty()) {
            nodata("repro-no-repo-root:" + a.string() + "|" + b.string());
            std::printf("REPRO_VERDICT:NODATA:no-repo-root\n");
            return;
        }
        if (!have_program("make")) {
            nodata("make-unavailable");
            std::printf("REPRO_VERDICT:NODATA:make-unavailable\n");
            return;
        }
        const std::uint64_t before = source_fingerprint(build_root);
        std::printf("REPRO_SOURCE_FINGERPRINT:%s\n", to_hex(before).c_str());
        const std::array<std::pair<fs::path, std::string>, 2> sides = {{
            {a, "a"},
            {b, "b"},
        }};
        for (const auto& side : sides) {
            const fs::path& dir = side.first;
            const std::string& tag = side.second;
            if (!force_build && !frozen && has_all_artifacts(dir) &&
                !artifacts_stale(build_root, dir)) {
                std::printf("REPRO_BUILD_SKIP:%s:fresh\n", tag.c_str());
                continue;
            }
            const BuildResult br = build_repro_tree(build_root, dir, tag);
            if (br.status != BuildStatus::Ok) {
                report_build_outcome(tag, br);
                std::printf("REPRO_VERDICT:%s:build-%s:rc=%d\n",
                            br.status == BuildStatus::TimedOut ? "NODATA" : "FAILED",
                            tag.c_str(), br.rc);
                return;
            }
            std::printf("REPRO_BUILD_OK:%s\n", tag.c_str());
        }
        const std::uint64_t after = source_fingerprint(build_root);
        source_stable = before == after;
        std::printf("REPRO_SOURCE_FINGERPRINT_AFTER:%s\n", to_hex(after).c_str());
        if (source_stable) {
            write_marker(a, after);
            write_marker(b, after);
        }
    } else if (need_build) {
        if (!has_all_artifacts(a) || !has_all_artifacts(b)) {
            nodata("repro-trees-absent:" + a.string() + "|" + b.string());
            std::printf("REPRO_VERDICT:NODATA:trees-absent\n");
            return;
        }
    }

    if (fs::is_directory(a)) verify_repro_nonvacuous_real(a);

    const ReproComparison result = compare_repro_trees(a, b, true, source_stable);
    if (!source_stable) {
        nodata("repro-source-mutated-during-build");
        std::printf("REPRO_VERDICT:NODATA:source-mutated\n");
        return;
    }
    report_repro_comparison(result);
}

fs::path resolve_build_dir(const char* argv0) {
    if (const char* env = std::getenv("CYBER_BUILD_DIR"); env != nullptr && *env != '\0') {
        return fs::path(env);
    }
    std::error_code ec;
    const fs::path self = fs::absolute(fs::path(argv0), ec);
    if (ec || self.empty()) return fs::path(".");
    return self.parent_path();
}

} // namespace

int main(int argc, char** argv) {
    bool rebuild_repro = false;
    for (int i = 1; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--rebuild-repro") rebuild_repro = true;
    }
    const fs::path build_dir = resolve_build_dir(argv[0]);

    verify_matcher();
    verify_repro_comparator();
    verify_fixture_tu(find_repo_root(build_dir));
    const int scanned = scan_elfs(build_dir);
    repro_leg(build_dir, rebuild_repro);

    if (g_failures != 0) {
        std::fprintf(stderr, "TEST_R19_ELF_GATE_FAIL:%d\n", g_failures);
        return 1;
    }
    if (scanned == 0) {
        // Nothing was inspected: refuse to call that a pass.
        red("R19-gate-no-elf-binaries:" + build_dir.string());
        std::fprintf(stderr, "TEST_R19_ELF_GATE_FAIL:%d\n", g_failures);
        return 1;
    }
    std::printf("TEST_R19_ELF_GATE_PASS:%d-elfs\n", scanned);
    std::printf("PASS:r19_elf_gate\n");
    return 0;
}
