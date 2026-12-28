/*
 * test_secret_scan.cpp - Plan 30 F10 / §1.10 #29.
 *
 * Exercises include/cyber/secret_scan.hpp:
 *
 *   (a) shape detection: every documented shape is flagged; 100 benign
 *       technical strings that contain the words secret/token/key/password
 *       but no key shape produce exactly zero false positives;
 *   (b) redaction: the flagged span is replaced and the original secret
 *       bytes appear nowhere in the output (checked per pattern);
 *   (c) linearity: 1 MB vs 10 MB CPU-time ratio stays near 10x, and a
 *       deterministic work count proves the pre-rewrite O(K*N) lowercasing
 *       loop would do hundreds of times more byte work than one pass;
 *   (d) idempotence: redacting already-redacted text is byte-identical;
 *   (e) boundaries: too-short prefixes, a token split across a line break
 *       (per the documented line-local rule) and byte-exact UTF-8 context.
 *
 * No check ever prints a secret value: failures name the pattern only.
 */

#include "cyber/secret_scan.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <ctime>
#include <string>
#include <string_view>
#include <vector>

namespace {

int g_fail = 0;
std::size_t g_sink = 0; /* keeps redaction results observable */

#define CHECK(cond)                                                                    \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            std::fprintf(stderr, "FAIL %d: %s\n", __LINE__, #cond);                     \
            ++g_fail;                                                                  \
        }                                                                              \
    } while (0)

using cyber::fortress::redact_secrets;
using cyber::fortress::redaction_marker;
using cyber::fortress::scan_secrets;
using cyber::fortress::SecretKind;

struct ShapeCase {
    const char* name;
    std::string_view input;
    SecretKind kind;
    std::string_view secret; /* must not survive redaction */
};

/* One positive case per documented shape family. */
const std::array<ShapeCase, 18> kShapeCases{{
    {"sk-", "id: sk-abcdefghijklmnop", SecretKind::ApiKey, "sk-abcdefghijklmnop"},
    {"subq_", "key=subq_abcdefghij", SecretKind::SubqKey, "subq_abcdefghij"},
    {"bearer", "Authorization: Bearer abcdefghijklmnop", SecretKind::BearerToken,
     "abcdefghijklmnop"},
    {"ghp_", "ghp_abcdefghijklmnop", SecretKind::GithubToken, "ghp_abcdefghijklmnop"},
    {"gho_", "gho_abcdefghijklmnop", SecretKind::GithubToken, "gho_abcdefghijklmnop"},
    {"github_pat_", "github_pat_11ABCDEFG0123456789", SecretKind::GithubToken,
     "github_pat_11ABCDEFG0123456789"},
    {"AIza", "AIzaSyA1234567890abcdefgh", SecretKind::GoogleKey, "AIzaSyA1234567890abcdefgh"},
    {"AKIA", "AKIAIOSFODNN7EXAMPLE", SecretKind::AwsKey, "AKIAIOSFODNN7EXAMPLE"},
    {"xoxb-", "xoxb-1234567890-abcdefgh", SecretKind::SlackToken, "xoxb-1234567890-abcdefgh"},
    {"xoxp-", "xoxp-1234567890-abcdefgh", SecretKind::SlackToken, "xoxp-1234567890-abcdefgh"},
    {"xoxa-", "xoxa-1234567890-abcdefgh", SecretKind::SlackToken, "xoxa-1234567890-abcdefgh"},
    {"xoxr-", "xoxr-1234567890-abcdefgh", SecretKind::SlackToken, "xoxr-1234567890-abcdefgh"},
    {"xoxs-", "xoxs-1234567890-abcdefgh", SecretKind::SlackToken, "xoxs-1234567890-abcdefgh"},
    {"pem",
     "-----BEGIN RSA PRIVATE KEY-----\n"
     "MIIEowIBAAKCAQEA7Zx9fakefakefakefake\n"
     "-----END RSA PRIVATE KEY-----\n",
     SecretKind::PemPrivateKey, "MIIEowIBAAKCAQEA7Zx9fakefakefakefake"},
    {"sudo is", "run: sudo is hunter2", SecretKind::InlineCredential, "hunter2"},
    {"sudo password is", "sudo password is hunter2", SecretKind::InlineCredential, "hunter2"},
    {"sudo:", "sudo: hunter2", SecretKind::InlineCredential, "hunter2"},
    {"bearer-punct", "x Bearer\tabcdefghijklmnop y", SecretKind::BearerToken, "abcdefghijklmnop"},
}};

void expect_shape(const ShapeCase& c) {
    const auto rep = scan_secrets(c.input);
    if (rep.hits == 0) {
        std::fprintf(stderr, "FAIL shape %s: not detected\n", c.name);
        ++g_fail;
        return;
    }
    if (!rep.has(c.kind)) {
        std::fprintf(stderr, "FAIL shape %s: wrong kind\n", c.name);
        ++g_fail;
    }
    for (const auto& span : rep.spans) {
        if (span.end() > c.input.size()) {
            std::fprintf(stderr, "FAIL shape %s: span out of range\n", c.name);
            ++g_fail;
        }
    }

    const std::string out = redact_secrets(c.input);
    if (out.find(c.secret) != std::string::npos) {
        std::fprintf(stderr, "FAIL shape %s: secret survived redaction\n", c.name);
        ++g_fail;
    }
    if (out.find(redaction_marker(c.kind)) == std::string::npos) {
        std::fprintf(stderr, "FAIL shape %s: marker missing\n", c.name);
        ++g_fail;
    }
    if (redact_secrets(out) != out) {
        std::fprintf(stderr, "FAIL shape %s: not idempotent\n", c.name);
        ++g_fail;
    }
}

/* 10 subjects x 10 verbs = 100 distinct benign technical strings.  Each one
 * contains secret, token, key and password as words but no key shape. */
void expect_zero_false_positives() {
    static constexpr std::array<std::string_view, 10> kSubjects{{
        "the secret store", "the token cache", "the key ring", "the password vault",
        "the credential broker", "the session secret", "the api key", "the oauth token",
        "the signing key", "the master password",
    }};
    static constexpr std::array<std::string_view, 10> kVerbs{{
        "reloads", "rotates", "validates", "expires", "audits",
        "hashes", "wraps", "evicts", "logs", "rejects",
    }};
    static constexpr std::string_view kSuffix =
        " metadata for secret token key password handling";

    int flagged = 0;
    int total = 0;
    for (std::string_view s : kSubjects) {
        for (std::string_view v : kVerbs) {
            std::string text;
            text.reserve(s.size() + v.size() + kSuffix.size() + 2);
            text.append(s).append(" ").append(v).append(kSuffix);
            ++total;
            const auto rep = scan_secrets(text);
            if (rep.hits != 0) {
                ++flagged;
                std::fprintf(stderr, "FAIL benign #%d flagged (%zu hit(s))\n", total,
                             rep.hits);
            }
            if (redact_secrets(text) != text) {
                std::fprintf(stderr, "FAIL benign #%d changed by redaction\n", total);
                ++g_fail;
            }
        }
    }
    CHECK(total == 100);
    CHECK(flagged == 0);
    std::printf("benign strings: %d, false positives: %d\n", total, flagged);
}

void expect_boundaries() {
    /* Too-short look-alikes are not shapes.  sk- needs an 8-byte tail. */
    const std::array<std::string_view, 3> short_forms{{"sk-abc", "sk-abcdefg", "subq_abc"}};
    for (std::string_view s : short_forms) {
        const auto rep = scan_secrets(s);
        CHECK(rep.hits == 0);
        CHECK(redact_secrets(s) == s);
    }
    /* ... and exactly the minimum tail is a shape. */
    CHECK(scan_secrets("sk-abcdefgh").hits == 1);

    /* Documented line-break rule: tokens are line-local and never joined, so
     * a prefix split across a newline is not a shape. */
    const std::array<std::string_view, 3> split{{
        "sk-\nabcdefghijklmnop",
        "sk-abc\ndefghijkl",
        "Bearer\nabcdefghijkl",
    }};
    for (std::string_view s : split) {
        CHECK(scan_secrets(s).hits == 0);
        CHECK(redact_secrets(s) == s);
    }
    /* A newline terminates an otherwise valid token: the first line is
     * redacted, the following line is preserved. */
    {
        const std::string in = "sk-abcdefgh\nijkl";
        const std::string out = redact_secrets(in);
        CHECK(out.find("sk-abcdefgh") == std::string::npos);
        CHECK(out.find("\nijkl") != std::string::npos);
    }

    /* "sk-" inside prose compounds is not a key: the prefix must start at an
     * identifier boundary. */
    const std::array<std::string_view, 4> prose{{
        "risk-assessment of the secret store",
        "disk-space for the token cache",
        "task-sk-rotation is a key chore",
        "the mask-based password check",
    }};
    for (std::string_view s : prose) {
        CHECK(scan_secrets(s).hits == 0);
        CHECK(redact_secrets(s) == s);
    }
    /* ... while an assignment boundary still matches. */
    CHECK(scan_secrets("KEY=sk-abcdefghijkl").hits == 1);
    CHECK(scan_secrets("\"sk-abcdefghijkl\"").hits == 1);
}

/* One positive and one benign look-alike per family in the shared table
 * (include/cyber/secret_families.hpp).  The benign suffix is short enough that
 * neither the family's own floor nor an overlapping generic prefix (sk-) is
 * satisfied, so a clean result proves the floor, not luck. */
void expect_family_matrix() {
    struct FamilyCase {
        const char* name;
        const char* prefix;
        SecretKind kind;
        const char* benign;
    };
    static constexpr FamilyCase kFamilies[] = {
        {"OpenAiProj", "sk-proj-", SecretKind::ApiKey, "x"},
        {"OpenAi", "sk-", SecretKind::ApiKey, "learn"},
        {"Anthropic", "sk-ant-", SecretKind::ApiKey, "x"},
        {"StripeLive", "sk_live_", SecretKind::ApiKey, "x"},
        {"StripeTest", "sk_test_", SecretKind::ApiKey, "x"},
        {"Aws", "AKIA", SecretKind::AwsKey, "notes"},
        {"GithubPat", "ghp_", SecretKind::GithubToken, "lookup"},
        {"GithubOauth", "gho_", SecretKind::GithubToken, "lookup"},
        {"GithubFine", "github_pat_", SecretKind::GithubToken, "docs"},
        {"SlackBot", "xoxb-", SecretKind::SlackToken, "docs"},
        {"SlackUser", "xoxp-", SecretKind::SlackToken, "docs"},
        {"SlackApp", "xoxa-", SecretKind::SlackToken, "docs"},
        {"SlackRefresh", "xoxr-", SecretKind::SlackToken, "docs"},
        {"SlackSecret", "xoxs-", SecretKind::SlackToken, "docs"},
        {"Gitlab", "glpat-", SecretKind::GitlabToken, "notes"},
        {"Google", "AIza", SecretKind::GoogleKey, "notes"},
        {"Subq", "subq_", SecretKind::SubqKey, "docs"},
    };
    static constexpr std::string_view kBody =
        "Ab3xK9mQ2pL7vN4rT8wY1zC6bF0hJ5dS2gE9uK3nR7t";

    int positives = 0;
    int benign_clean = 0;
    for (const FamilyCase& f : kFamilies) {
        const std::string in = std::string(f.prefix) + std::string(kBody);
        const auto rep = scan_secrets(in);
        if (rep.hits == 0 || !rep.has(f.kind)) {
            std::fprintf(stderr, "FAIL family %s: not detected as its kind\n", f.name);
            ++g_fail;
        } else {
            ++positives;
        }
        const std::string out = redact_secrets(in);
        if (out.find(kBody) != std::string::npos) {
            std::fprintf(stderr, "FAIL family %s: secret survived redaction\n", f.name);
            ++g_fail;
        }
        if (out.find(redaction_marker(f.kind)) == std::string::npos) {
            std::fprintf(stderr, "FAIL family %s: marker missing\n", f.name);
            ++g_fail;
        }
        if (redact_secrets(out) != out) {
            std::fprintf(stderr, "FAIL family %s: not idempotent\n", f.name);
            ++g_fail;
        }

        const std::string benign = std::string(f.prefix) + f.benign;
        if (scan_secrets(benign).hits != 0 || redact_secrets(benign) != benign) {
            std::fprintf(stderr, "FAIL family %s: benign look-alike flagged\n", f.name);
            ++g_fail;
        } else {
            ++benign_clean;
        }
    }
    CHECK(positives == 17);
    CHECK(benign_clean == 17);
    std::printf("family matrix: %d positives, %d benign controls\n", positives, benign_clean);
}

void expect_utf8_preserved() {
    /* "héllo 🔑 " + secret + " wörld ✓", all non-ASCII written as explicit
     * UTF-8 bytes so the test does not depend on source encoding. */
    const std::string secret = "sk-abcdefghijklmnop";
    const std::string in = std::string("h\xc3\xa9llo \xf0\x9f\x94\x91 ") + secret +
                           " w\xc3\xb6rld \xe2\x9c\x93";
    const std::string expected = std::string("h\xc3\xa9llo \xf0\x9f\x94\x91 ") +
                                 std::string(redaction_marker(SecretKind::ApiKey)) +
                                 " w\xc3\xb6rld \xe2\x9c\x93";
    const std::string out = redact_secrets(in);
    CHECK(out == expected);
    CHECK(out.find(secret) == std::string::npos);
    CHECK(redact_secrets(out) == out);
}

void expect_idempotence_corpus() {
    std::string corpus;
    for (const ShapeCase& c : kShapeCases) {
        corpus.append(c.input).append("\n");
    }
    corpus.append("plain text with secret token key password words\n");
    corpus.append("h\xc3\xa9llo \xf0\x9f\x94\x91 sk-abcdefghijklmnop w\xc3\xb6rld\n");
    const std::string once = redact_secrets(corpus);
    const std::string twice = redact_secrets(once);
    CHECK(once == twice);
    CHECK(scan_secrets(once).hits == 0);
}

std::string make_blob(std::size_t target) {
    static constexpr std::string_view kChunk =
        "local note: the api key rotates; password and token metadata\n"
        "Authorization: Bearer abcdefghijklmnop\n"
        "sk-abcdefghijklmnop and subq_abcdefghij\n"
        "ordinary line with no shapes at all\n";
    std::string blob;
    blob.reserve(target + kChunk.size());
    while (blob.size() < target) blob.append(kChunk);
    return blob;
}

/* CPU time of this thread, not wall time.  A preempted sample consumes no CPU
 * while descheduled, so the 10 MB floor and the 1 MB floor are depressed by
 * the same factor under load and the ratio stays a property of the algorithm.
 * Wall clock is not usable here: best-of-N can find a preemption-free ~50 ms
 * slice for 1 MB but rarely a preemption-free ~250 ms slice for 10 MB, so the
 * ratio inflates on a busy machine even when the scanner is unchanged. */
double thread_cpu_seconds() {
    timespec ts{};
    (void)clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_nsec) * 1e-9;
}

double best_redact_cpu_seconds(std::string_view in, int iters) {
    double best = 1e30;
    for (int k = 0; k < iters; ++k) {
        const double t0 = thread_cpu_seconds();
        std::string out = redact_secrets(in);
        const double t1 = thread_cpu_seconds();
        g_sink += out.size();
        const double dt = t1 - t0;
        if (dt < best) best = dt;
    }
    return best;
}

void expect_linear_scaling() {
    const std::string one_mb = make_blob(1u << 20);
    const std::string ten_mb = make_blob(10u * (1u << 20));

    /* warm-up: both sizes, so the first touch of each working set is not
     * part of the measured floor. */
    g_sink += redact_secrets(one_mb).size();
    g_sink += redact_secrets(ten_mb).size();

    const double t1 = best_redact_cpu_seconds(one_mb, 5);
    const double t10 = best_redact_cpu_seconds(ten_mb, 5);
    const double ratio = (t1 > 0.0) ? t10 / t1 : 0.0;
    std::printf("linearity: 1MB=%.3f ms cpu, 10MB=%.3f ms cpu, ratio=%.2fx\n", t1 * 1e3,
                t10 * 1e3, ratio);
    CHECK(ratio > 0.0);
    CHECK(ratio <= 15.0);
}

/* The pre-rewrite approach re-lowercased the whole remaining buffer on every
 * bearer hit: sum_k (N - pos_k) = O(K*N).  This reproduces that loop and
 * returns the number of bytes it lowercases. */
std::size_t naive_lower_work(std::string_view in) {
    std::size_t work = 0;
    std::size_t i = 0;
    while (i < in.size()) {
        if (in.compare(i, 7, "Bearer ") == 0) {
            std::string lowered(in.substr(i));
            for (char& c : lowered) {
                c = (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
            }
            work += lowered.size();
            i += 7;
        } else {
            ++i;
        }
    }
    return work;
}

void expect_naive_is_superlinear() {
    std::string blob;
    while (blob.size() < (64u << 10)) blob.append("Bearer abcdefghijklmnop ");
    const std::size_t n = blob.size();

    const auto t0 = std::chrono::steady_clock::now();
    const std::size_t work = naive_lower_work(blob);
    const auto t1 = std::chrono::steady_clock::now();
    const double naive_ms = std::chrono::duration<double>(t1 - t0).count() * 1e3;

    const auto t2 = std::chrono::steady_clock::now();
    std::string out = redact_secrets(blob);
    const auto t3 = std::chrono::steady_clock::now();
    g_sink += out.size();
    const double linear_ms = std::chrono::duration<double>(t3 - t2).count() * 1e3;

    std::printf("naive O(K*N): %zu bytes lowercased in %.3f ms; linear pass: %.3f ms "
                "(work/N=%.1fx)\n",
                work, naive_ms, linear_ms, static_cast<double>(work) / static_cast<double>(n));
    CHECK(n > 0);
    CHECK(work >= 100 * n); /* deterministic work-count proof */
}

} // namespace

int main() {
    for (const ShapeCase& c : kShapeCases) expect_shape(c);
    expect_family_matrix();
    expect_zero_false_positives();
    expect_boundaries();
    expect_utf8_preserved();
    expect_idempotence_corpus();
    expect_linear_scaling();
    expect_naive_is_superlinear();

    if (g_fail != 0) {
        std::fprintf(stderr, "test_secret_scan: %d failure(s) (sink=%zu)\n", g_fail, g_sink);
        return 1;
    }
    std::printf("test_secret_scan: PASS\n");
    return 0;
}
