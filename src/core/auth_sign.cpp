// File: src/core/auth_sign.cpp
// U22 - R19-compliant HMAC-SHA256 envelope signing over the approved
// src/core/core.cpp SHA-256. No NIST/NSA primitive is added here.
#include "cyber/auth_sign.hpp"

#include "cyber/core.hpp"

#include <cctype>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#endif

namespace cyber::auth {
namespace {

constexpr std::size_t kMinKeyBytes = 32;
constexpr std::size_t kMaxKeyBytes = 4096;

bool is_hex64(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (const char c : s) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    }
    return true;
}

/* Case-insensitive, length-checked, data-independent comparison. */
bool constant_time_hex_eq(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    uint8_t diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        const auto ca = static_cast<uint8_t>(std::tolower(static_cast<unsigned char>(a[i])));
        const auto cb = static_cast<uint8_t>(std::tolower(static_cast<unsigned char>(b[i])));
        diff |= static_cast<uint8_t>(ca ^ cb);
    }
    return diff == 0;
}

bool decode_hex_key(std::string_view text, std::vector<uint8_t>& out) {
    if (text.size() != 64) return false;
    out.clear();
    out.reserve(32);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < 64; i += 2) {
        const int hi = nib(text[i]);
        const int lo = nib(text[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

std::string read_bounded(int fd) {
    std::string out;
    char buf[512];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        if (out.size() + static_cast<std::size_t>(n) > kMaxKeyBytes) {
            out.append(buf, static_cast<std::size_t>(n));
            break;
        }
        out.append(buf, static_cast<std::size_t>(n));
    }
    return out;
}

/* Loads the operator key. Failure strings are typed and never contain the
 * path or any key material. */
std::expected<std::string, std::string> load_operator_key() {
    std::string path;
    if (const char* env = std::getenv("CYBER_OPERATOR_KEY_FILE"); env != nullptr && *env != '\0') {
        path = env;
    } else if (const char* home = std::getenv("HOME"); home != nullptr && *home != '\0') {
        path = std::string(home) + "/.config/cyber-harness/operator.key";
    } else {
        return std::unexpected(std::string("EREJECT:key-unavailable:no-home"));
    }

    // O_NOFOLLOW: never follow a symlink planted in place of the key.
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return std::unexpected(std::string("EREJECT:key-unavailable"));

    struct stat st {};
    if (::fstat(fd, &st) != 0) {
        ::close(fd);
        return std::unexpected(std::string("EREJECT:key-unavailable"));
    }
    if (!S_ISREG(st.st_mode)) {
        ::close(fd);
        return std::unexpected(std::string("EREJECT:key-unavailable:not-regular"));
    }
    if ((st.st_mode & 077) != 0) {
        ::close(fd);
        return std::unexpected(std::string("EREJECT:key-permissions-too-open"));
    }

    std::string raw = read_bounded(fd);
    ::close(fd);

    // A 64-hex text key (optionally newline-terminated) decodes to 32 bytes;
    // otherwise the file is used verbatim as raw key material.
    std::string text = raw;
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();

    std::vector<uint8_t> bytes;
    if (decode_hex_key(text, bytes)) {
        return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    }
    if (raw.size() < kMinKeyBytes) {
        return std::unexpected(std::string("EREJECT:key-too-short"));
    }
    return raw;
}

void append_u64(std::string& out, uint64_t v) {
    char buf[32];
    int n = 0;
    if (v == 0) {
        out.push_back('0');
        return;
    }
    while (v != 0 && n < static_cast<int>(sizeof(buf))) {
        buf[n++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    }
    while (n > 0) out.push_back(buf[--n]);
}

} // namespace

const char* to_string(VerifyOutcome outcome) noexcept {
    switch (outcome) {
    case VerifyOutcome::Verified:          return "VERIFIED";
    case VerifyOutcome::Tampered:          return "TAMPERED";
    case VerifyOutcome::KeyUnavailable:    return "KEY_UNAVAILABLE";
    case VerifyOutcome::MalformedEnvelope: return "MALFORMED_ENVELOPE";
    }
    return "UNKNOWN";
}

std::string signing_input(const SignedEnvelope& env) {
    std::string out;
    out.reserve(env.key_id.size() + env.hw_fingerprint.size() +
                env.canonical_payload.size() + 32);
    out += env.key_id;
    out.push_back('|');
    out += env.hw_fingerprint;
    out.push_back('|');
    append_u64(out, env.lamport_seq);
    out.push_back('|');
    out += env.canonical_payload;
    return out;
}

std::string canonical_control_payload(std::string_view command, std::string_view signer) {
    std::string out = "cyber.control.v1\n";
    out += "command=";
    out += std::to_string(command.size());
    out.push_back(':');
    out.append(command.data(), command.size());
    out += "\nsigner=";
    out += std::to_string(signer.size());
    out.push_back(':');
    out.append(signer.data(), signer.size());
    out.push_back('\n');
    return out;
}

std::string hardware_fingerprint() {
    std::string material = "cyber.hw.attest.v1";

#if defined(__x86_64__) || defined(__i386__)
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid(0, &eax, &ebx, &ecx, &edx) != 0) {
        char vendor[13]{};
        std::memcpy(vendor, &ebx, 4);
        std::memcpy(vendor + 4, &edx, 4);
        std::memcpy(vendor + 8, &ecx, 4);
        material += "|vendor=";
        material += vendor;
    }
    if (__get_cpuid(1, &eax, &ebx, &ecx, &edx) != 0) {
        const unsigned int family = (eax >> 8) & 0xFu;
        const unsigned int model = (eax >> 4) & 0xFu;
        const unsigned int stepping = eax & 0xFu;
        material += "|family=";
        material += std::to_string(family);
        material += "|model=";
        material += std::to_string(model);
        material += "|stepping=";
        material += std::to_string(stepping);
    }
#endif

    // Host identity (bounded read). Absent is fine: CPUID still contributes.
    if (std::ifstream mid("/etc/machine-id", std::ios::binary); mid) {
        char buf[128]{};
        mid.read(buf, sizeof(buf) - 1);
        const std::streamsize n = mid.gcount();
        if (n > 0) {
            material += "|machine=";
            material.append(buf, static_cast<std::size_t>(n));
        }
    }
    return cyber::core::sha256_hex(material);
}

std::expected<SignedEnvelope, std::string> sign_envelope(std::string_view canonical_payload,
                                                         uint64_t lamport_seq) {
    auto key = load_operator_key();
    if (!key) return std::unexpected(key.error());

    SignedEnvelope env;
    env.key_id            = std::string(kDefaultKeyId);
    env.hw_fingerprint    = hardware_fingerprint();
    env.lamport_seq       = lamport_seq;
    env.canonical_payload = std::string(canonical_payload);
    env.hmac_sha256_hex   = cyber::core::hmac_sha256_hex(*key, signing_input(env));
    return env;
}

VerifyOutcome verify_envelope(const SignedEnvelope& env, std::string* detail) {
    if (!is_hex64(env.hmac_sha256_hex) || env.key_id.empty() ||
        env.key_id.find('|') != std::string::npos ||
        env.hw_fingerprint.find('|') != std::string::npos) {
        if (detail) *detail = "malformed-envelope";
        return VerifyOutcome::MalformedEnvelope;
    }

    auto key = load_operator_key();
    if (!key) {
        if (detail) *detail = "NODATA:operator-key-absent";
        return VerifyOutcome::KeyUnavailable;
    }

    const std::string expected = cyber::core::hmac_sha256_hex(*key, signing_input(env));
    if (!constant_time_hex_eq(expected, env.hmac_sha256_hex)) {
        if (detail) *detail = "RED:hmac-mismatch-tampered";
        return VerifyOutcome::Tampered;
    }
    if (detail) *detail = "VERIFIED:hmac-sha256";
    return VerifyOutcome::Verified;
}

} // namespace cyber::auth
