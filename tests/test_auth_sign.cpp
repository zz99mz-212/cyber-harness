/*
 * CW_30_24 / U22 - HMAC-SHA256 envelope signing and fail-closed key custody.
 *
 * Drives the real cyber::auth API against throwaway operator keys written
 * outside the repository:
 *   - key custody matrix: mode 0600 / 0400 accepted, 0644 refused, absent
 *     refused (never a fabricated signature), 16-byte and 31-byte keys are
 *     typed short-key refusals, 32 bytes is the accepted boundary;
 *   - a 1-bit flip of the payload, the Lamport sequence, the hardware
 *     fingerprint, the key id or the MAC itself yields Tampered (5/5);
 *   - a MAC that matches a 63-character prefix, or every character but the
 *     first, is still rejected: the compare never accepts a prefix match;
 *   - the real receipt chain consumer refuses a lower Lamport sequence while
 *     an exact replay is idempotent;
 *   - prev_receipt_sha256 links two receipts and a mutated first receipt
 *     breaks the second;
 *   - the HMAC ledger path of independent_verify authenticates a chained pair
 *     and reports a corrupted MAC as Tampered (never Valid).
 *
 * Negative control per group: the untouched envelope is verified Verified
 * before every tamper assertion, so a verify() that always returned Tampered
 * could not pass this test.
 *
 * Usage: ./test_auth_sign [--emit-json <dir>]
 *   --emit-json <dir>  also write the G08 raw artifact (hmac.json) from this
 *                      run's measurements into <dir>; nothing is written when
 *                      an assertion failed.
 *
 * `hmac_signatures_valid` is the G08 key (certify_receipts.cpp probe_g08): it
 * is true only when genuine envelopes verified, every one-bit tamper was
 * rejected, the ledger authenticated its chained pair and rejected a corrupted
 * MAC, absent keys failed closed, and the prefix/malformed/uppercase compare
 * controls held. `producer_plane_ne_judge_plane` is measured from the emitted
 * receipts' own plane fields.
 */
#include "cyber/auth_sign.hpp"
#include "cyber/core.hpp"
#include "cyber/harness_abi.h"
#include "cyber/independent_verify.hpp"
#include "cyber/pipeline.hpp"

#include "scratch_root.hpp"

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
using cyber::auth::SignedEnvelope;
using cyber::auth::VerifyOutcome;

namespace {

int failures = 0;

/* Facts recorded by the run, consumed by write_g08_hmac_artifact(). */
struct HmacFacts {
    int  verified_envelopes = 0;      /* verify_envelope() == Verified where expected */
    int  tamper_checks = 0;           /* one-bit tamper cases exercised */
    int  tamper_accepted = 0;         /* wrongly accepted (must stay 0) */
    int  ledger_hmac_verified = 0;    /* ledger lines Valid with HMAC_VERIFIED */
    bool ledger_corrupted_mac_rejected = false;
    bool no_key_fail_closed = false;
    bool prefix_mismatch_rejected = false;
    bool malformed_63_rejected = false;
    bool uppercase_mac_verified = false;
    std::string producer_plane;
    std::string judge_plane;
};
HmacFacts g_facts;

#define CHECK(cond)                                                                  \
    do {                                                                             \
        if (!(cond)) {                                                               \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++failures;                                                              \
        }                                                                            \
    } while (0)

#define CHECK_EQ(a, b)                                                               \
    do {                                                                             \
        if ((a) != (b)) {                                                             \
            std::fprintf(stderr, "FAIL %s:%d: %s != %s\n", __FILE__, __LINE__, #a,    \
                         #b);                                                        \
            ++failures;                                                              \
        }                                                                            \
    } while (0)

bool starts_with(const std::string& s, std::string_view prefix) {
    return s.rfind(prefix, 0) == 0;
}

bool is_hex64(const std::string& s) {
    if (s.size() != 64) return false;
    for (const char c : s) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                         (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

fs::perms mode_0600() {
    return fs::perms::owner_read | fs::perms::owner_write;
}
fs::perms mode_0400() { return fs::perms::owner_read; }
fs::perms mode_0644() {
    return fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read |
           fs::perms::others_read;
}

/* Throwaway key file under the OS temp dir (outside the repo). */
class KeyFile {
public:
    explicit KeyFile(const fs::path& path) : path_(path) {}

    void write(const std::string& bytes, fs::perms perms = mode_0600()) const {
        {
            std::ofstream out(path_, std::ios::binary | std::ios::trunc);
            out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        }
        std::error_code ec;
        fs::permissions(path_, perms, fs::perm_options::replace, ec);
    }

    unsigned mode_bits() const {
        struct stat st {};
        if (::stat(path_.c_str(), &st) != 0) return 0;
        return static_cast<unsigned>(st.st_mode & 0777u);
    }

    const fs::path& path() const { return path_; }

private:
    fs::path path_;
};

/* Sets CYBER_OPERATOR_KEY_FILE for the duration of a scope and restores it. */
class KeyEnv {
public:
    explicit KeyEnv(const fs::path& path) {
        if (const char* prev = std::getenv("CYBER_OPERATOR_KEY_FILE")) {
            had_prev_ = true;
            prev_ = prev;
        }
        ::setenv("CYBER_OPERATOR_KEY_FILE", path.c_str(), 1);
    }
    ~KeyEnv() {
        if (had_prev_) {
            ::setenv("CYBER_OPERATOR_KEY_FILE", prev_.c_str(), 1);
        } else {
            ::unsetenv("CYBER_OPERATOR_KEY_FILE");
        }
    }
    KeyEnv(const KeyEnv&) = delete;
    KeyEnv& operator=(const KeyEnv&) = delete;

private:
    std::string prev_;
    bool had_prev_ = false;
};

/* Flips one hex digit at `index` to a different, still-valid hex digit. */
std::string flip_hex_digit(std::string hex, std::size_t index) {
    if (index >= hex.size()) return hex;
    hex[index] = (hex[index] == '0') ? '1' : '0';
    return hex;
}

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Flips exactly one bit of the nibble at `index` (a true 1-bit tamper). */
std::string flip_one_bit_hex(std::string hex, std::size_t index) {
    if (index >= hex.size()) return hex;
    const int v = hex_nibble(hex[index]);
    if (v < 0) return hex;
    const int flipped = v ^ 0x1;
    hex[index] = "0123456789abcdef"[flipped];
    return hex;
}

/* Number of differing bits between two equal-length hex strings; -1 when the
 * lengths differ or a character is not hex. */
int hex_bit_difference(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return -1;
    int bits = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        const int na = hex_nibble(a[i]);
        const int nb = hex_nibble(b[i]);
        if (na < 0 || nb < 0) return -1;
        int x = na ^ nb;
        while (x != 0) {
            bits += x & 1;
            x >>= 1;
        }
    }
    return bits;
}

/* Minimal flat-JSON readers for the signed-receipt fixture. */
std::optional<std::string> json_string_field(const std::string& text, const std::string& key) {
    const std::string needle = "\"" + key + "\":";
    std::size_t pos = text.find(needle);
    if (pos == std::string::npos) return std::nullopt;
    pos += needle.size();
    while (pos < text.size() &&
           (text[pos] == ' ' || text[pos] == '\t' || text[pos] == '\n' || text[pos] == '\r')) {
        ++pos;
    }
    if (pos >= text.size() || text[pos] != '"') return std::nullopt;
    ++pos;
    std::string out;
    while (pos < text.size() && text[pos] != '"') {
        const char c = text[pos++];
        if (c == '\\' && pos < text.size()) {
            const char e = text[pos++];
            switch (e) {
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case '"': out.push_back('"'); break;
            case '\\': out.push_back('\\'); break;
            default: out.push_back(e); break;
            }
        } else {
            out.push_back(c);
        }
    }
    if (pos >= text.size()) return std::nullopt;
    return out;
}

std::optional<uint64_t> json_u64_field(const std::string& text, const std::string& key) {
    const std::string needle = "\"" + key + "\":";
    std::size_t pos = text.find(needle);
    if (pos == std::string::npos) return std::nullopt;
    pos += needle.size();
    while (pos < text.size() && (text[pos] == ' ' || text[pos] == '\t')) ++pos;
    uint64_t value = 0;
    bool any = false;
    while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
        value = value * 10 + static_cast<uint64_t>(text[pos] - '0');
        ++pos;
        any = true;
    }
    if (!any) return std::nullopt;
    return value;
}

/* The CW_30_24 fixture: a real signed envelope with exactly one MAC bit
 * flipped. Look beside the source tree first, then one level up (build dir). */
fs::path fixture_path() {
    const fs::path rel = "tests/fixtures/signed_receipt_1bit_flip.json";
    if (fs::exists(rel)) return rel;
    const fs::path up = fs::path("..") / rel;
    if (fs::exists(up)) return up;
    return rel;
}

/* A well-formed envelope with an arbitrary MAC, for key-absence checks. */
SignedEnvelope shape_only_envelope(const std::string& payload, uint64_t seq) {
    SignedEnvelope env;
    env.key_id = std::string(cyber::auth::kDefaultKeyId);
    env.hw_fingerprint = cyber::auth::hardware_fingerprint();
    env.lamport_seq = seq;
    env.canonical_payload = payload;
    env.hmac_sha256_hex = std::string(64, 'a');
    return env;
}

struct TempRoot {
    test_support::ScratchRoot scratch;
    fs::path path = scratch.path();
};

/* ------------------------------------------------------------------------- */
/* 1. Key custody matrix                                                     */
/* ------------------------------------------------------------------------- */

void test_key_custody_matrix(const fs::path& dir) {
    const KeyFile key(dir / "operator.key");
    const std::string payload = cyber::auth::canonical_control_payload("PAUSE", "operator");
    const std::string raw32(32, 'K'); /* 32 raw bytes, not a 64-hex text key */

    /* 0600 raw 32-byte key: the accepted custody mode. */
    key.write(raw32, mode_0600());
    CHECK_EQ(key.mode_bits(), 0600u);
    std::printf("key-custody: mode=0%o bytes=%zu -> ", key.mode_bits(), raw32.size());
    {
        const KeyEnv env(key.path());
        const auto signed_env = cyber::auth::sign_envelope(payload, 1);
        CHECK(signed_env.has_value());
        if (signed_env) {
            CHECK(cyber::auth::verify_envelope(*signed_env) == VerifyOutcome::Verified);
            CHECK(is_hex64(signed_env->hmac_sha256_hex));
        }
        std::printf("%s\n", signed_env ? "SIGNED+VERIFIED" : "REFUSED");
    }

    /* 0400 (owner read only) has no group/other bits: still custody-safe. */
    key.write(raw32, mode_0400());
    CHECK_EQ(key.mode_bits(), 0400u);
    std::printf("key-custody: mode=0%o bytes=%zu -> ", key.mode_bits(), raw32.size());
    {
        const KeyEnv env(key.path());
        const auto signed_env = cyber::auth::sign_envelope(payload, 1);
        CHECK(signed_env.has_value());
        std::printf("%s\n", signed_env ? "SIGNED" : "REFUSED");
    }

    /* 0644: group/other readable -> refused before the key is used. */
    key.write(raw32, mode_0644());
    CHECK_EQ(key.mode_bits(), 0644u);
    std::printf("key-custody: mode=0%o bytes=%zu -> ", key.mode_bits(), raw32.size());
    {
        const KeyEnv env(key.path());
        const auto signed_env = cyber::auth::sign_envelope(payload, 1);
        CHECK(!signed_env.has_value());
        if (!signed_env) {
            CHECK_EQ(signed_env.error(),
                     std::string("EREJECT:key-permissions-too-open"));
        }
        std::string detail;
        CHECK(cyber::auth::verify_envelope(shape_only_envelope(payload, 1), &detail) ==
              VerifyOutcome::KeyUnavailable);
        CHECK(detail != std::string("VERIFIED:hmac-sha256"));
        std::printf("%s\n", signed_env ? "SIGNED" : "REFUSED");
    }

    /* 16-byte key: typed short-key refusal, never padded or guessed. */
    const std::string raw16(16, 'k');
    key.write(raw16, mode_0600());
    std::printf("key-custody: mode=0%o bytes=%zu -> ", key.mode_bits(), raw16.size());
    {
        const KeyEnv env(key.path());
        const auto signed_env = cyber::auth::sign_envelope(payload, 1);
        CHECK(!signed_env.has_value());
        if (!signed_env) CHECK_EQ(signed_env.error(), std::string("EREJECT:key-too-short"));
        std::printf("%s\n", signed_env ? "SIGNED" : "REFUSED");
    }

    /* 31 bytes is short; 32 is the exact boundary and is accepted. */
    key.write(std::string(31, 'k'), mode_0600());
    {
        const KeyEnv env(key.path());
        const auto signed_env = cyber::auth::sign_envelope(payload, 1);
        CHECK(!signed_env.has_value());
        if (!signed_env) CHECK_EQ(signed_env.error(), std::string("EREJECT:key-too-short"));
    }
    key.write(raw32, mode_0600());
    {
        const KeyEnv env(key.path());
        CHECK(cyber::auth::sign_envelope(payload, 1).has_value());
    }

    /* Absent key: fail closed on both sign and verify. */
    const fs::path missing = dir / "absent.key";
    std::error_code ec;
    fs::remove(missing, ec);
    {
        const KeyEnv env(missing);
        const auto signed_env = cyber::auth::sign_envelope(payload, 1);
        CHECK(!signed_env.has_value());
        if (!signed_env) {
            CHECK(starts_with(signed_env.error(), "EREJECT:key-unavailable"));
            CHECK(signed_env.error().find(missing.string()) == std::string::npos);
        }

        std::string detail;
        const VerifyOutcome outcome =
            cyber::auth::verify_envelope(shape_only_envelope(payload, 1), &detail);
        CHECK(outcome == VerifyOutcome::KeyUnavailable);
        CHECK(outcome != VerifyOutcome::Verified);
        CHECK_EQ(detail, std::string("NODATA:operator-key-absent"));
        CHECK(detail.find(missing.string()) == std::string::npos);
        g_facts.no_key_fail_closed = outcome == VerifyOutcome::KeyUnavailable &&
                                     detail == std::string("NODATA:operator-key-absent");
        std::printf("key-custody: absent -> %s (%s)\n",
                    cyber::auth::to_string(outcome), detail.c_str());
    }
}

/* ------------------------------------------------------------------------- */
/* 2. Round-trip and determinism                                              */
/* ------------------------------------------------------------------------- */

void test_roundtrip_and_determinism(const fs::path& dir) {
    const KeyFile key(dir / "operator.key");
    key.write(std::string(32, 'S'));
    const KeyEnv env(key.path());

    const std::string payload = cyber::auth::canonical_control_payload("PAUSE", "operator");

    /* Negative control: a fresh envelope verifies. */
    const auto signed_once = cyber::auth::sign_envelope(payload, 7);
    CHECK(signed_once.has_value());
    if (!signed_once) {
        std::fprintf(stderr, "sign failed: %s\n", signed_once.error().c_str());
        return;
    }
    std::string detail;
    const VerifyOutcome roundtrip = cyber::auth::verify_envelope(*signed_once, &detail);
    CHECK(roundtrip == VerifyOutcome::Verified);
    CHECK_EQ(detail, std::string("VERIFIED:hmac-sha256"));
    if (roundtrip == VerifyOutcome::Verified) ++g_facts.verified_envelopes;

    /* Deterministic: same payload, sequence and key -> same MAC. */
    const auto signed_again = cyber::auth::sign_envelope(payload, 7);
    CHECK(signed_again.has_value());
    if (signed_again) {
        CHECK_EQ(signed_again->hmac_sha256_hex, signed_once->hmac_sha256_hex);
        CHECK_EQ(signed_again->hw_fingerprint, signed_once->hw_fingerprint);
    }

    /* The envelope binds key id, hardware fingerprint, sequence and payload. */
    CHECK_EQ(signed_once->key_id, std::string(cyber::auth::kDefaultKeyId));
    CHECK(is_hex64(signed_once->hw_fingerprint));
    CHECK_EQ(signed_once->lamport_seq, uint64_t{7});
    CHECK_EQ(signed_once->canonical_payload, payload);
    CHECK(is_hex64(signed_once->hmac_sha256_hex));
    CHECK(cyber::auth::hardware_fingerprint() == cyber::auth::hardware_fingerprint());

    /* A different Lamport sequence is a different signing input. */
    const auto signed_seq8 = cyber::auth::sign_envelope(payload, 8);
    CHECK(signed_seq8.has_value());
    if (signed_seq8) {
        CHECK(signed_seq8->hmac_sha256_hex != signed_once->hmac_sha256_hex);
    }
}

/* ------------------------------------------------------------------------- */
/* 3. One-bit tamper matrix (payload / lamport / hw / key_id / MAC)          */
/* ------------------------------------------------------------------------- */

void test_one_bit_tamper_matrix(const fs::path& dir) {
    const KeyFile key(dir / "operator.key");
    key.write(std::string(32, 'T'));
    const KeyEnv env(key.path());

    const std::string payload = cyber::auth::canonical_control_payload("RESUME", "operator");
    const auto base = cyber::auth::sign_envelope(payload, 3);
    CHECK(base.has_value());
    if (!base) return;

    CHECK(cyber::auth::verify_envelope(*base) == VerifyOutcome::Verified);

    int tampered = 0;
    const auto expect_tampered = [&](const SignedEnvelope& candidate) {
        std::string why;
        const VerifyOutcome outcome = cyber::auth::verify_envelope(candidate, &why);
        CHECK(outcome == VerifyOutcome::Tampered);
        CHECK_EQ(why, std::string("RED:hmac-mismatch-tampered"));
        /* Negative control: the untouched envelope is still Verified. */
        CHECK(cyber::auth::verify_envelope(*base) == VerifyOutcome::Verified);
        if (outcome == VerifyOutcome::Tampered) ++tampered;
        ++g_facts.tamper_checks;
        if (outcome != VerifyOutcome::Tampered) ++g_facts.tamper_accepted;
    };

    { /* canonical payload: one bit */
        SignedEnvelope e = *base;
        e.canonical_payload[0] = static_cast<char>(e.canonical_payload[0] ^ 0x01);
        expect_tampered(e);
    }
    { /* lamport_seq: one bit */
        SignedEnvelope e = *base;
        e.lamport_seq ^= 1u;
        CHECK(e.lamport_seq != base->lamport_seq);
        expect_tampered(e);
    }
    { /* hw_fingerprint: one hex digit */
        SignedEnvelope e = *base;
        e.hw_fingerprint = flip_hex_digit(e.hw_fingerprint, 0);
        CHECK(e.hw_fingerprint != base->hw_fingerprint);
        CHECK(is_hex64(e.hw_fingerprint));
        expect_tampered(e);
    }
    { /* key_id: one character, still a legal identifier */
        SignedEnvelope e = *base;
        e.key_id += "x";
        CHECK(e.key_id != base->key_id);
        CHECK(e.key_id.find('|') == std::string::npos);
        expect_tampered(e);
    }
    { /* the MAC itself: one hex digit */
        SignedEnvelope e = *base;
        e.hmac_sha256_hex = flip_hex_digit(e.hmac_sha256_hex, 0);
        CHECK(e.hmac_sha256_hex != base->hmac_sha256_hex);
        CHECK(is_hex64(e.hmac_sha256_hex));
        expect_tampered(e);
    }
    CHECK_EQ(tampered, 5);
}

/* ------------------------------------------------------------------------- */
/* 4. Constant-time compare: no acceptance on a prefix match                  */
/* ------------------------------------------------------------------------- */

void test_constant_time_compare(const fs::path& dir) {
    const KeyFile key(dir / "operator.key");
    key.write(std::string(32, 'C'));
    const KeyEnv env(key.path());

    const auto base =
        cyber::auth::sign_envelope(cyber::auth::canonical_control_payload("PING", "op"), 2);
    CHECK(base.has_value());
    if (!base) return;
    CHECK(cyber::auth::verify_envelope(*base) == VerifyOutcome::Verified);

    { /* 63 matching characters, only the last differs */
        SignedEnvelope e = *base;
        e.hmac_sha256_hex =
            flip_hex_digit(e.hmac_sha256_hex, e.hmac_sha256_hex.size() - 1);
        CHECK(cyber::auth::verify_envelope(e) == VerifyOutcome::Tampered);
        g_facts.prefix_mismatch_rejected =
            cyber::auth::verify_envelope(e) == VerifyOutcome::Tampered;
    }
    { /* only the first character differs: every later position still checked */
        SignedEnvelope e = *base;
        e.hmac_sha256_hex = flip_hex_digit(e.hmac_sha256_hex, 0);
        CHECK(cyber::auth::verify_envelope(e) == VerifyOutcome::Tampered);
    }
    { /* hex comparison folds case: an uppercase copy of the MAC verifies */
        SignedEnvelope e = *base;
        for (char& c : e.hmac_sha256_hex) {
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        }
        CHECK(cyber::auth::verify_envelope(e) == VerifyOutcome::Verified);
        g_facts.uppercase_mac_verified =
            cyber::auth::verify_envelope(e) == VerifyOutcome::Verified;
    }
    { /* a 63-character MAC is malformed, never a partial match */
        SignedEnvelope e = *base;
        e.hmac_sha256_hex.pop_back();
        CHECK(cyber::auth::verify_envelope(e) == VerifyOutcome::MalformedEnvelope);
        g_facts.malformed_63_rejected =
            cyber::auth::verify_envelope(e) == VerifyOutcome::MalformedEnvelope;
    }
}

/* ------------------------------------------------------------------------- */
/* 5. Lamport replay at the real receipt-chain consumer                       */
/* ------------------------------------------------------------------------- */

void test_lamport_replay_consumer() {
    using cyber::pipeline::ReceiptChainEmitter;
    using cyber::pipeline::ReceiptV2;
    using cyber::pipeline::replay_receipt_chain;

    const auto draft = [](uint64_t seq, const char* phase) {
        ReceiptV2 r;
        r.lamport_seq = seq;
        r.phase = phase;
        r.project_id = "proj";
        r.hns_id = "hns_test";
        r.producer_plane = "harness";
        r.judge_plane = "metrology";
        r.verdict = "NODATA:unit-test";
        r.producer_sha256 = std::string(64, 'a');
        return r;
    };

    ReceiptChainEmitter emitter;
    const auto r1 = emitter.emit(draft(10, "P0"));
    CHECK(r1.has_value());
    const auto r2 = emitter.emit(draft(11, "P1"));
    CHECK(r2.has_value());
    if (!r1 || !r2) return;
    CHECK_EQ(r2->prev_receipt_sha256, r1->receipt_sha256);
    /* The emitted receipts carry the two planes the G08 receipt records. */
    g_facts.producer_plane = r1->producer_plane;
    g_facts.judge_plane = r1->judge_plane;

    /* A lower (or equal) Lamport sequence is refused at admission... */
    std::string err;
    const auto lower = emitter.emit(draft(10, "P0-replay"), &err);
    CHECK(!lower.has_value());
    CHECK_EQ(err, std::string("NON_MONOTONIC_LAMPORT_SEQ"));
    CHECK_EQ(emitter.size(), std::size_t{2});
    CHECK_EQ(emitter.head_sha256(), r2->receipt_sha256);

    /* ...and by the chain replayer. */
    const auto first = replay_receipt_chain(emitter.receipts());
    CHECK(first.measured);
    CHECK(first.ok);
    const auto second = replay_receipt_chain(emitter.receipts());
    CHECK(second.ok);
    CHECK_EQ(second.detail, first.detail); /* exact replay is idempotent */

    auto regressed = emitter.receipts();
    regressed[1].lamport_seq = 9;
    const auto refused = replay_receipt_chain(regressed);
    CHECK(!refused.ok);
    CHECK(starts_with(refused.detail, "RED:replay-non-monotonic-lamport"));
}

/* ------------------------------------------------------------------------- */
/* 6. prev_receipt_sha256 chain link                                          */
/* ------------------------------------------------------------------------- */

void test_receipt_chain_prev_link() {
    using cyber::pipeline::ReceiptChainEmitter;
    using cyber::pipeline::ReceiptV2;
    using cyber::pipeline::replay_receipt_chain;

    const auto draft = [](uint64_t seq, const char* phase) {
        ReceiptV2 r;
        r.lamport_seq = seq;
        r.phase = phase;
        r.project_id = "proj";
        r.hns_id = "hns_chain";
        r.producer_plane = "harness";
        r.judge_plane = "metrology";
        r.verdict = "NODATA:unit-test";
        r.producer_sha256 = std::string(64, 'b');
        return r;
    };

    ReceiptChainEmitter emitter;
    const auto r1 = emitter.emit(draft(1, "P0"));
    const auto r2 = emitter.emit(draft(2, "P1"));
    CHECK(r1.has_value());
    CHECK(r2.has_value());
    if (!r1 || !r2) return;
    CHECK_EQ(r2->prev_receipt_sha256, r1->receipt_sha256);

    std::string err;
    CHECK(emitter.verify_receipt_chain(&err));
    CHECK(err.empty());
    CHECK(replay_receipt_chain(emitter.receipts()).ok);

    /* Breaking the link is RED at both verifiers. */
    auto& mutable_receipts = emitter.mutable_receipts_for_test();
    mutable_receipts[1].prev_receipt_sha256 = std::string(64, '0');
    CHECK(!emitter.verify_receipt_chain(&err));
    CHECK(err.find("PREV_HASH_MISMATCH") != std::string::npos);
    const auto replay = replay_receipt_chain(mutable_receipts);
    CHECK(!replay.ok);
    CHECK(starts_with(replay.detail, "RED:replay-prev-sha-mismatch"));
}

/* ------------------------------------------------------------------------- */
/* 7. HMAC ledger: genuine chained pair, then a corrupted MAC                 */
/* ------------------------------------------------------------------------- */

std::string json_escape_simple(const std::string& s) {
    std::string out;
    for (const char c : s) {
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n";  break;
        case '\r': out += "\\r";  break;
        case '\t': out += "\\t";  break;
        default:   out.push_back(c); break;
        }
    }
    return out;
}

std::string signed_receipt_line(const cyber::metrology::ReceiptEnvelope& r,
                               const SignedEnvelope& sig) {
    return "{\"id\":\"" + json_escape_simple(r.id) +
           "\",\"producer\":\"" + json_escape_simple(r.producer) +
           "\",\"payload\":\"" + json_escape_simple(r.payload) +
           "\",\"sha256\":\"" + r.sha256 +
           "\",\"chain_parent\":\"" + r.chain_parent +
           "\",\"key_id\":\"" + sig.key_id +
           "\",\"hw_fingerprint\":\"" + sig.hw_fingerprint +
           "\",\"hmac_sha256_hex\":\"" + sig.hmac_sha256_hex +
           "\",\"lamport_seq\":\"" + std::to_string(sig.lamport_seq) + "\"}";
}

void write_lines(const fs::path& path, const std::vector<std::string>& lines) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    for (const auto& line : lines) out << line << "\n";
}

cyber::metrology::VerifyOptions judge_opts() {
    cyber::metrology::VerifyOptions o;
    o.judge_identity = "judge-z";
    return o;
}

std::vector<cyber::metrology::VerifyReport> verify_ledger(const fs::path& path) {
    std::vector<cyber::metrology::VerifyReport> reports;
    std::string err;
    CHECK(cyber::metrology::verify_ledger_file(path.string(), &reports, &err, judge_opts()));
    CHECK(err.empty());
    return reports;
}

void test_hmac_ledger_chain(const fs::path& dir) {
    using cyber::metrology::ReceiptEnvelope;

    const KeyFile key(dir / "operator.key");
    key.write(std::string(32, 'L'));
    const KeyEnv env(key.path());

    ReceiptEnvelope r1;
    r1.id = "r1";
    r1.producer = "producer-a";
    r1.payload = "payload-one";
    r1.sha256 = cyber::metrology::receipt_sha256(r1);

    ReceiptEnvelope r2;
    r2.id = "r2";
    r2.producer = "producer-b";
    r2.payload = "payload-two";
    r2.chain_parent = r1.sha256;
    r2.sha256 = cyber::metrology::receipt_sha256(r2);

    const auto sig1 = cyber::auth::sign_envelope(
        cyber::metrology::canonical_receipt_bytes(r1), 100);
    const auto sig2 = cyber::auth::sign_envelope(
        cyber::metrology::canonical_receipt_bytes(r2), 101);
    CHECK(sig1.has_value());
    CHECK(sig2.has_value());
    if (!sig1 || !sig2) return;

    const fs::path ledger = dir / "chain.jsonl";
    write_lines(ledger, {signed_receipt_line(r1, *sig1), signed_receipt_line(r2, *sig2)});

    /* Genuine pair: both lines authenticate and the parent link holds. */
    const auto good = verify_ledger(ledger);
    CHECK_EQ(good.size(), std::size_t{2});
    if (good.size() == 2) {
        CHECK(good[0].outcome == cyber::metrology::VerifyOutcome::Valid);
        CHECK(good[1].outcome == cyber::metrology::VerifyOutcome::Valid);
        CHECK(good[0].detail.find("HMAC_VERIFIED") != std::string::npos);
        CHECK(good[1].detail.find("HMAC_VERIFIED") != std::string::npos);
        for (const auto& rep : good) {
            if (rep.outcome == cyber::metrology::VerifyOutcome::Valid &&
                rep.detail.find("HMAC_VERIFIED") != std::string::npos) {
                ++g_facts.ledger_hmac_verified;
            }
        }
    }
    const auto chain = cyber::metrology::replay_chain({r1, r2}, judge_opts());
    CHECK_EQ(chain.size(), std::size_t{2});
    if (chain.size() == 2) {
        CHECK(chain[0].outcome == cyber::metrology::VerifyOutcome::Valid);
        CHECK(chain[1].outcome == cyber::metrology::VerifyOutcome::Valid);
    }

    /* A self-consistent mutation of the first receipt changes its digest and
     * therefore breaks the second receipt's parent link. */
    ReceiptEnvelope r1_mutated = r1;
    r1_mutated.payload = "payload-one-mutated";
    r1_mutated.sha256 = cyber::metrology::receipt_sha256(r1_mutated);
    const auto broken = cyber::metrology::replay_chain({r1_mutated, r2}, judge_opts());
    CHECK_EQ(broken.size(), std::size_t{2});
    if (broken.size() == 2) {
        CHECK(broken[0].outcome == cyber::metrology::VerifyOutcome::Valid);
        CHECK(broken[1].outcome == cyber::metrology::VerifyOutcome::ChainBroken);
    }

    /* Corrupt the first receipt's MAC: the ledger is no longer fully valid.
     * The second line keeps its own valid HMAC because the MAC is not folded
     * into receipt_sha256 - that stronger per-line invalidation is NODATA. */
    SignedEnvelope corrupted = *sig1;
    corrupted.hmac_sha256_hex = flip_hex_digit(corrupted.hmac_sha256_hex, 0);
    write_lines(ledger,
                {signed_receipt_line(r1, corrupted), signed_receipt_line(r2, *sig2)});
    const auto bad_mac = verify_ledger(ledger);
    CHECK_EQ(bad_mac.size(), std::size_t{2});
    if (bad_mac.size() == 2) {
        CHECK(bad_mac[0].outcome == cyber::metrology::VerifyOutcome::Tampered);
        bool any_tampered = false;
        for (const auto& rep : bad_mac) {
            if (rep.outcome == cyber::metrology::VerifyOutcome::Tampered) any_tampered = true;
        }
        CHECK(any_tampered);
        std::printf("hmac-ledger: corrupted first MAC -> line1=%s line2=%s\n",
                    cyber::metrology::to_string(bad_mac[0].outcome),
                    cyber::metrology::to_string(bad_mac[1].outcome));
    }
    g_facts.ledger_corrupted_mac_rejected =
        bad_mac.size() == 2 &&
        bad_mac[0].outcome == cyber::metrology::VerifyOutcome::Tampered;
}

/* ------------------------------------------------------------------------- */
/* 8. independent_verify does not enforce cross-line Lamport monotonicity     */
/* ------------------------------------------------------------------------- */

void test_independent_verify_lamport_gap(const fs::path& dir) {
    using cyber::metrology::ReceiptEnvelope;
    using cyber::metrology::VerifyOutcome;
    using cyber::metrology::receipt_sha256;
    using cyber::metrology::canonical_receipt_bytes;

    const KeyFile key(dir / "operator.key");
    key.write(std::string(32, 'G'));
    const KeyEnv env(key.path());

    ReceiptEnvelope r1;
    r1.id = "seq-high";
    r1.producer = "producer-a";
    r1.payload = "first";
    r1.sha256 = receipt_sha256(r1);

    ReceiptEnvelope r2;
    r2.id = "seq-low";
    r2.producer = "producer-b";
    r2.payload = "second";
    r2.chain_parent = r1.sha256;
    r2.sha256 = receipt_sha256(r2);

    const auto sig1 = cyber::auth::sign_envelope(canonical_receipt_bytes(r1), 100);
    const auto sig2 = cyber::auth::sign_envelope(canonical_receipt_bytes(r2), 99);
    CHECK(sig1.has_value());
    CHECK(sig2.has_value());
    if (!sig1 || !sig2) return;

    const fs::path ledger = dir / "lamport.jsonl";
    write_lines(ledger, {signed_receipt_line(r1, *sig1), signed_receipt_line(r2, *sig2)});
    const auto reports = verify_ledger(ledger);
    CHECK_EQ(reports.size(), std::size_t{2});

    /* Both HMACs are genuine, but the lower sequence is refused: independent_verify
     * now enforces the cross-line monotonic Lamport guard (RED:replay-non-monotonic-lamport). */
    if (reports.size() == 2) {
        CHECK(reports[0].outcome == VerifyOutcome::Valid);
        CHECK(reports[1].outcome == VerifyOutcome::Tampered);
        std::printf("lamport-replay-enforced-by-independent_verify "
                    "(line2 seq=99 < line1 seq=100 refused)\n");
    }
}

/* ------------------------------------------------------------------------- */
/* 9. The signed control-command ABI path                                    */
/* ------------------------------------------------------------------------- */

void test_control_submit_abi(const fs::path& dir) {
    const KeyFile key(dir / "operator.key");
    key.write(std::string(32, 'A'));
    const KeyEnv env(key.path());

    const std::string command = "PAUSE";
    const std::string signer = "operator";
    const uint64_t seq = 7;

    const auto sig = cyber::auth::sign_envelope(
        cyber::auth::canonical_control_payload(command, signer), seq);
    CHECK(sig.has_value());
    if (!sig) return;

    const auto command_json = [&](const std::string& mac) {
        return std::string("{\"command\":\"") + command + "\",\"signer\":\"" + signer +
               "\",\"key_id\":\"" + sig->key_id + "\",\"hw_fingerprint\":\"" +
               sig->hw_fingerprint + "\",\"lamport_seq\":\"" + std::to_string(seq) +
               "\",\"signature\":\"" + mac + "\"}";
    };

    char receipt[2048] = {};
    {
        const std::string json = command_json(sig->hmac_sha256_hex);
        const int32_t rc =
            cyber_control_submit(json.data(), static_cast<uint32_t>(json.size()),
                                 receipt, static_cast<uint32_t>(sizeof receipt));
        CHECK(rc > 0);
        const std::string text(receipt);
        CHECK(text.find("\"verdict\":\"ACCEPTED\"") != std::string::npos);
        CHECK(text.find("VERIFIED:hmac-sha256") != std::string::npos);
    }
    { /* one hex digit flipped: refused, never accepted */
        const std::string json = command_json(flip_hex_digit(sig->hmac_sha256_hex, 0));
        receipt[0] = '\0';
        const int32_t rc =
            cyber_control_submit(json.data(), static_cast<uint32_t>(json.size()),
                                 receipt, static_cast<uint32_t>(sizeof receipt));
        CHECK_EQ(rc, static_cast<int32_t>(CYBER_ABI_EREJECT));
        const std::string text(receipt);
        CHECK(text.find("RED:hmac-mismatch-tampered") != std::string::npos);
        CHECK(text.find("\"verdict\":\"ACCEPTED\"") == std::string::npos);
    }
    { /* no operator key: mutation is refused with EREJECT:key-unavailable */
        const fs::path missing = dir / "absent.key";
        std::error_code ec;
        fs::remove(missing, ec);
        const KeyEnv no_key(missing);
        const std::string json = command_json(sig->hmac_sha256_hex);
        receipt[0] = '\0';
        const int32_t rc =
            cyber_control_submit(json.data(), static_cast<uint32_t>(json.size()),
                                 receipt, static_cast<uint32_t>(sizeof receipt));
        CHECK_EQ(rc, static_cast<int32_t>(CYBER_ABI_EREJECT));
        const std::string text(receipt);
        CHECK(text.find("EREJECT:key-unavailable") != std::string::npos);
        CHECK(text.find("\"verdict\":\"ACCEPTED\"") == std::string::npos);
    }
}

/* ------------------------------------------------------------------------- */
/* 10. Canonical framing                                                     */
/* ------------------------------------------------------------------------- */

void test_canonical_framing() {
    /* Length framing: a shifted field boundary must not collide. */
    CHECK(cyber::auth::canonical_control_payload("ab", "c") !=
          cyber::auth::canonical_control_payload("a", "bc"));
    CHECK(cyber::auth::canonical_control_payload("PAUSE", "operator") ==
          cyber::auth::canonical_control_payload("PAUSE", "operator"));

    /* signing_input is injective over the (seq, payload) split. */
    SignedEnvelope a;
    a.key_id = "k";
    a.hw_fingerprint = "f";
    a.lamport_seq = 1;
    a.canonical_payload = "2";
    SignedEnvelope b = a;
    b.lamport_seq = 12;
    b.canonical_payload = "";
    CHECK(cyber::auth::signing_input(a) != cyber::auth::signing_input(b));
}

/* ------------------------------------------------------------------------- */
/* 10b. RFC-2104 HMAC-SHA256 vectors (independent reference values)           */
/* ------------------------------------------------------------------------- */

/* Expected digests were computed OUTSIDE this codebase with Python's
 * hmac/hashlib (OpenSSL-backed), not with cyber::core:
 *   hmac.new(key, msg, hashlib.sha256).hexdigest()
 * RFC 4231 cases 1, 2, 6 and 7 pin the canonical construction; the two
 * 32-byte-key cases pin the exact key length this custody lane requires. */
void test_rfc2104_hmac_vectors(const fs::path& dir) {
    struct Vector {
        const char* name;
        std::string key;
        std::string msg;
        const char* expected;
    };
    const std::string raw32 = "0123456789abcdef0123456789abcdef"; /* exactly 32 bytes */
    const std::string big_key(131, '\xaa');
    const std::vector<Vector> vectors = {
        {"32-byte-key/msg", raw32, "cyber-harness RFC-2104 HMAC-SHA256 vector",
         "8b9a4f57f95fc4d05bac2444a551ac5378a9fcdadbbc65640c48b7e0717c43c9"},
        {"32-byte-key/empty", raw32, "",
         "796cd3078af14636753d26b3b5555422ff55a3e261cf847b48e95371b9bd0aa2"},
        {"rfc4231-tc1", std::string(20, '\x0b'), "Hi There",
         "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"},
        {"rfc4231-tc2", "Jefe", "what do ya want for nothing?",
         "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"},
        {"rfc4231-tc6", big_key, "Test Using Larger Than Block-Size Key - Hash Key First",
         "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"},
        {"rfc4231-tc7", big_key,
         "This is a test using a larger than block-size key and a larger than "
         "block-size data. The key needs to be hashed before being used by the "
         "HMAC algorithm.",
         "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"},
    };
    for (const Vector& v : vectors) {
        const std::string got = cyber::core::hmac_sha256_hex(v.key, v.msg);
        std::printf("hmac-vector: %-18s key=%zu bytes -> %s\n", v.name, v.key.size(),
                    got == v.expected ? "MATCH" : "MISMATCH");
        CHECK_EQ(got, std::string(v.expected));
    }

    /* The real signer must be the RFC-2104 construction over signing_input(),
     * not a bespoke MAC: with the same raw 32-byte key on disk, the envelope
     * MAC equals an HMAC-SHA256 recomputed over its own canonical input. */
    const KeyFile key(dir / "operator.key");
    key.write(raw32, mode_0600());
    const KeyEnv env(key.path());
    const auto signed_env =
        cyber::auth::sign_envelope(cyber::auth::canonical_control_payload("PING", "op"), 5);
    CHECK(signed_env.has_value());
    if (signed_env) {
        CHECK_EQ(signed_env->hmac_sha256_hex,
                 cyber::core::hmac_sha256_hex(raw32,
                                             cyber::auth::signing_input(*signed_env)));
        CHECK(cyber::auth::verify_envelope(*signed_env) == VerifyOutcome::Verified);
    }
}

/* ------------------------------------------------------------------------- */
/* 11. CW_30_24 canonical probe:                                    */
/*     hmac_1bit_tamper_and_fail_closed_no_key                              */
/* ------------------------------------------------------------------------- */

/* Signs an envelope, flips exactly one MAC bit (Tampered), then removes the
 * operator key and proves both sign and verify fail closed with
 * EREJECT:key-unavailable / KeyUnavailable - never ACCEPTED. Also validates
 * the signed_receipt_1bit_flip.json fixture is a real envelope whose MAC
 * differs from its signed original in exactly one bit. */
int run_case_hmac_1bit_tamper_and_fail_closed_no_key() {
    const int before = failures;
    TempRoot root;
    const KeyFile key(root.path / "operator.key");
    key.write(std::string(32, 'V'));
    const KeyEnv env(key.path());

    const std::string payload = cyber::auth::canonical_control_payload("PAUSE", "operator");
    const auto base = cyber::auth::sign_envelope(payload, 42);
    CHECK(base.has_value());
    if (!base) {
        std::printf("case hmac_1bit_tamper_and_fail_closed_no_key: FAIL\n");
        return 1;
    }

    /* Negative control: the untouched envelope verifies before the tamper. */
    CHECK(cyber::auth::verify_envelope(*base) == VerifyOutcome::Verified);

    /* Exactly one bit of the MAC flipped. */
    SignedEnvelope tampered = *base;
    tampered.hmac_sha256_hex = flip_one_bit_hex(tampered.hmac_sha256_hex, 0);
    CHECK(tampered.hmac_sha256_hex != base->hmac_sha256_hex);
    CHECK_EQ(hex_bit_difference(base->hmac_sha256_hex, tampered.hmac_sha256_hex), 1);
    std::string why;
    const VerifyOutcome tampered_outcome = cyber::auth::verify_envelope(tampered, &why);
    CHECK(tampered_outcome == VerifyOutcome::Tampered);
    CHECK(tampered_outcome != VerifyOutcome::Verified);
    CHECK_EQ(why, std::string("RED:hmac-mismatch-tampered"));
    std::printf("case: 1-bit MAC flip -> %s (%s)\n",
                cyber::auth::to_string(tampered_outcome), why.c_str());

    /* The fixture is a real signed envelope JSON with a 1-bit flip. */
    {
        const fs::path path = fixture_path();
        std::ifstream in(path, std::ios::binary);
        CHECK(static_cast<bool>(in));
        if (in) {
            const std::string text((std::istreambuf_iterator<char>(in)),
                                   std::istreambuf_iterator<char>());
            const auto key_id = json_string_field(text, "key_id");
            const auto hw = json_string_field(text, "hw_fingerprint");
            const auto mac = json_string_field(text, "hmac_sha256_hex");
            const auto original = json_string_field(text, "original_hmac_sha256_hex");
            const auto seq = json_u64_field(text, "lamport_seq");
            CHECK(key_id.has_value() && *key_id == std::string(cyber::auth::kDefaultKeyId));
            CHECK(hw.has_value() && is_hex64(*hw));
            CHECK(mac.has_value() && is_hex64(*mac));
            CHECK(original.has_value() && is_hex64(*original));
            CHECK(seq.has_value());
            if (mac && original) {
                CHECK(*mac != *original);
                CHECK_EQ(hex_bit_difference(*original, *mac), 1);
            }
            std::printf("case: fixture %s validated (1-bit MAC flip)\n",
                        path.string().c_str());
        }
    }

    /* Remove the key: every path must fail closed, never ACCEPTED. */
    const fs::path missing = root.path / "absent.key";
    std::error_code ec;
    fs::remove(missing, ec);
    {
        const KeyEnv no_key(missing);
        const auto refused = cyber::auth::sign_envelope(payload, 43);
        CHECK(!refused.has_value());
        if (!refused) CHECK(starts_with(refused.error(), "EREJECT:key-unavailable"));

        std::string detail;
        const VerifyOutcome no_key_outcome =
            cyber::auth::verify_envelope(tampered, &detail);
        CHECK(no_key_outcome == VerifyOutcome::KeyUnavailable);
        CHECK(no_key_outcome != VerifyOutcome::Verified);
        CHECK_EQ(detail, std::string("NODATA:operator-key-absent"));
        std::printf("case: no key -> %s (%s)\n",
                    cyber::auth::to_string(no_key_outcome), detail.c_str());

        /* The signed control-command ABI must refuse, never accept. */
        const std::string json =
            std::string("{\"command\":\"PAUSE\",\"signer\":\"operator\",\"key_id\":\"") +
            base->key_id + "\",\"hw_fingerprint\":\"" + base->hw_fingerprint +
            "\",\"lamport_seq\":\"" + std::to_string(base->lamport_seq) +
            "\",\"signature\":\"" + base->hmac_sha256_hex + "\"}";
        char receipt[2048] = {};
        const int32_t rc =
            cyber_control_submit(json.data(), static_cast<uint32_t>(json.size()),
                                 receipt, static_cast<uint32_t>(sizeof receipt));
        CHECK_EQ(rc, static_cast<int32_t>(CYBER_ABI_EREJECT));
        const std::string text(receipt);
        CHECK(text.find("EREJECT:key-unavailable") != std::string::npos);
        CHECK(text.find("\"verdict\":\"ACCEPTED\"") == std::string::npos);
    }

    const bool pass = failures == before;
    std::printf("case hmac_1bit_tamper_and_fail_closed_no_key: %s\n",
                pass ? "PASS" : "FAIL");
    return pass ? 0 : 1;
}

/* ---------------------------------------------------------- artifact emit --
 * `--emit-json <dir>` writes the exact raw artifact certify-v1's G08 probe
 * consumes (hmac.json) into <dir>. Every value is measured by this run; nothing
 * is written when an assertion failed (the process still exits non-zero), so a
 * failed run can never be classified PASS. */
bool write_g08_hmac_artifact(const fs::path& dir) {
    const auto jb = [](bool value) { return std::string(value ? "true" : "false"); };
    const bool signatures_valid =
        failures == 0 && g_facts.verified_envelopes > 0 && g_facts.tamper_checks > 0 &&
        g_facts.tamper_accepted == 0 && g_facts.ledger_hmac_verified == 2 &&
        g_facts.ledger_corrupted_mac_rejected && g_facts.no_key_fail_closed &&
        g_facts.prefix_mismatch_rejected && g_facts.malformed_63_rejected &&
        g_facts.uppercase_mac_verified;
    const bool planes_distinct = !g_facts.producer_plane.empty() &&
                                 !g_facts.judge_plane.empty() &&
                                 g_facts.producer_plane != g_facts.judge_plane;

    std::string body = "{";
    body += "\"hmac_signatures_valid\":" + jb(signatures_valid);
    body += ",\"producer_plane_ne_judge_plane\":" + jb(planes_distinct);
    body += ",\"producer_plane\":\"" + g_facts.producer_plane + "\"";
    body += ",\"judge_plane\":\"" + g_facts.judge_plane + "\"";
    body += ",\"verified_envelopes\":" + std::to_string(g_facts.verified_envelopes);
    body += ",\"tamper_checks\":" + std::to_string(g_facts.tamper_checks);
    body += ",\"tamper_accepted\":" + std::to_string(g_facts.tamper_accepted);
    body += ",\"ledger_hmac_verified\":" + std::to_string(g_facts.ledger_hmac_verified);
    body += ",\"ledger_corrupted_mac_rejected\":" + jb(g_facts.ledger_corrupted_mac_rejected);
    body += ",\"no_key_fail_closed\":" + jb(g_facts.no_key_fail_closed);
    body += ",\"prefix_mismatch_rejected\":" + jb(g_facts.prefix_mismatch_rejected);
    body += ",\"malformed_63_rejected\":" + jb(g_facts.malformed_63_rejected);
    body += ",\"uppercase_mac_verified\":" + jb(g_facts.uppercase_mac_verified);
    body += ",\"auth_failures\":" + std::to_string(failures);
    body += "}";

    std::error_code ec;
    fs::create_directories(dir, ec);
    const fs::path path = dir / "hmac.json";
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        std::fprintf(stderr, "test_auth_sign: cannot write %s\n", path.string().c_str());
        return false;
    }
    out << body << "\n";
    std::printf("G08 artifacts: %s\n", path.string().c_str());
    return static_cast<bool>(out);
}

} // namespace

int main(int argc, char** argv) {
    std::string emit_dir;
    std::string case_name;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--emit-json" && i + 1 < argc) {
            emit_dir = argv[++i];
        } else if (arg == "--case" && i + 1 < argc) {
            case_name = argv[++i];
        } else {
            std::fprintf(stderr, "usage: %s [--case <name>] [--emit-json <dir>]\n", argv[0]);
            return 2;
        }
    }
    if (!case_name.empty()) {
        if (case_name == "hmac_1bit_tamper_and_fail_closed_no_key") {
            return run_case_hmac_1bit_tamper_and_fail_closed_no_key();
        }
        std::fprintf(stderr, "[FAIL] unknown --case %s\n", case_name.c_str());
        return 2;
    }
    TempRoot root;
    test_key_custody_matrix(root.path);
    test_roundtrip_and_determinism(root.path);
    test_one_bit_tamper_matrix(root.path);
    test_constant_time_compare(root.path);
    test_lamport_replay_consumer();
    test_receipt_chain_prev_link();
    test_hmac_ledger_chain(root.path);
    test_independent_verify_lamport_gap(root.path);
    test_control_submit_abi(root.path);
    test_rfc2104_hmac_vectors(root.path);
    test_canonical_framing();

    if (!emit_dir.empty()) {
        if (failures == 0) {
            if (!write_g08_hmac_artifact(emit_dir)) return 1;
        } else {
            std::fprintf(stderr, "test_auth_sign: not writing G08 artifacts: %d failure(s)\n",
                         failures);
        }
    }

    if (failures == 0) {
        std::printf("test_auth_sign: PASS\n");
        return 0;
    }
    std::printf("test_auth_sign: %d FAILURE(S)\n", failures);
    return 1;
}
