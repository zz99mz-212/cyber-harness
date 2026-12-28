#pragma once

/*
 * secret_scan.hpp - Plan 30 F10 / §1.10 #29.
 *
 * Single-pass O(N) secret shape detector and redactor for the fortress
 * (L5 security) plane.  A hit requires a *real shape match*, never a
 * keyword: the words "secret", "token", "key" or "password" on their own
 * are not flagged.
 *
 * Shapes flagged
 *   - sk-<tail>                       OpenAI-style API key
 *   - subq_<tail>                     SubQ key
 *   - Bearer <token>                  HTTP authorization scheme (ASCII
 *                                     case-insensitive, >= 1 whitespace)
 *   - ghp_ / gho_ / github_pat_<tail>  GitHub tokens
 *   - glpat-<tail>                    GitLab personal access token
 *   - AIza<tail>                      Google API key
 *   - AKIA<tail>                      AWS access key id
 *   - xox[baprs]-<tail>               Slack tokens
 *   - sk-proj- / sk-ant- / sk_live_ / sk_test_<tail>
 *                                     provider-specific forms of the sk- family
 *   - -----BEGIN ... PRIVATE KEY----- ... -----END ... -----
 *                                     PEM private-key block (header through
 *                                     the END line, body included)
 *   - sudo is <tok> / sudo password is <tok> / sudo: <tok>
 *                                     inline conversational credentials
 *
 * Token alphabet (the run consumed after a prefix):
 *   [A-Za-z0-9] _ - . + / = ~
 * A token therefore stops at whitespace, a newline, a comma, a bracket, a
 * quote, a colon, and at any non-ASCII (UTF-8 continuation/lead) byte.
 * A known prefix must also start at an identifier boundary: the preceding
 * byte may not be alphanumeric, '_' or '-', so "risk-based" and
 * "task-sk-rotation" are prose, while "key=sk-..." and `"sk-..."` still match.
 *
 * Prefix identity, family and audit body floor come from the shared table in
 * include/cyber/secret_families.hpp - the same table the SUP-09 export scanner
 * and the V58 auditor read - so a provider added there is recognised here too.
 * This detector keeps its own tail-floor compatibility shim, boundary rule and
 * entropy-free shape heuristic (documented in src/fortress/secret_scan.cpp).
 *
 * Minimum tails (a short look-alike is not flagged):
 *   sk- 8, subq_ 6, ghp_/gho_/github_pat_ 8, AIza 8, AKIA 12,
 *   xox[baprs]- 8, Bearer 8, inline sudo credential 3.  Newer families
 *   (glpat-, sk_live_, sk_test_, sk-proj-, sk-ant-) use their shared audit
 *   floor.
 * So `sk-abc` (3 tail bytes) is left untouched.
 *
 * Line-break rule: a token is line-local.  `\n` and `\r` terminate it, so a
 * prefix at the end of one line and its tail on the next are evaluated as two
 * independent fragments and are NOT reassembled into a token.  This is a
 * documented limitation: we flag only a shape that is contiguous on one
 * line; we never fabricate a token by joining lines.  (PEM blocks are the
 * exception: they are explicitly multi-line.)
 *
 * Case: every prefix is byte-exact and case-sensitive except the `Bearer`
 * scheme word and the `sudo ...` phrases, which are ASCII case-insensitive.
 * Non-ASCII bytes are never case-folded and never treated as token bytes, so
 * UTF-8 text surrounding a secret is copied byte-exactly.
 *
 * Redaction: each flagged span is replaced by a fixed marker that contains no
 * shape prefix:
 *   [REDACTED:api_key]      [REDACTED:subq]        [REDACTED:bearer]
 *   [REDACTED:github_token] [REDACTED:google_key]  [REDACTED:aws_key]
 *   [REDACTED:slack_token]  [REDACTED:gitlab_token]
 *   [REDACTED:private_key]  [REDACTED:credential]
 * The original secret bytes are never copied into the output or into the
 * report (SecretSpan holds offsets and lengths only).  Redaction is
 * idempotent: re-scanning already-redacted text changes nothing.
 *
 * Complexity: exactly one forward pass.  `i` only moves forward and every
 * match advances it past the consumed span, so no byte is ever re-read.  The
 * pre-rewrite approach re-lowercased the whole remaining buffer on each
 * bearer hit, costing sum_k (N - pos_k) = O(K*N) for K tokens; here the cost
 * is O(N) regardless of K.
 */

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::fortress {

enum class SecretKind : std::uint8_t {
    ApiKey = 0,       /* sk- */
    SubqKey,          /* subq_ */
    BearerToken,      /* Bearer <tok> */
    GithubToken,      /* ghp_ / gho_ / github_pat_ */
    GoogleKey,        /* AIza */
    AwsKey,           /* AKIA */
    SlackToken,       /* xox[baprs]- */
    GitlabToken,      /* glpat- */
    PemPrivateKey,    /* -----BEGIN ... PRIVATE KEY----- */
    InlineCredential, /* sudo is / sudo password is / sudo: */
};

/* Shape-only hit: byte offsets and a kind, never the matched bytes. */
struct SecretSpan {
    std::size_t offset = 0; /* first redacted byte */
    std::size_t length = 0; /* bytes redacted */
    SecretKind kind = SecretKind::ApiKey;

    [[nodiscard]] std::size_t end() const noexcept { return offset + length; }
};

struct SecretScanReport {
    std::size_t hits = 0;
    std::vector<SecretSpan> spans;

    [[nodiscard]] bool clean() const noexcept { return hits == 0; }
    [[nodiscard]] bool has(SecretKind kind) const noexcept;
};

/* Detect shapes.  Never copies matched bytes into the result. */
SecretScanReport scan_secrets(std::string_view text);

/* Replace every flagged span with its fixed marker.  Idempotent. */
std::string redact_secrets(std::string_view text);

/* True iff scan_secrets(text).hits != 0 (no span vector retained). */
bool contains_secret(std::string_view text);

/* The fixed marker written for a kind (static storage, never input bytes). */
std::string_view redaction_marker(SecretKind kind) noexcept;

} // namespace cyber::fortress
