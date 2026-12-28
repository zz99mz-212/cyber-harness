#include "cyber/independent_verify.hpp"

#include "cyber/auth_sign.hpp"
#include "cyber/core.hpp"

#include <charconv>
#include <cstdint>
#include <fstream>
#include <string>
#include <string_view>
#include <utility>

namespace cyber::metrology {
namespace {

/* ---------------------------------------------------------------------------
 * DIGEST BINDING (one meaning, no aliases).
 * `ReceiptEnvelope::sha256` is the STORED digest and it means exactly
 * receipt_sha256(): SHA-256 over canonical_receipt_bytes() - the length-framed
 * tuple (id, producer, payload, chain_parent).  It binds the payload as one
 * field of the envelope; it is NOT sha256(payload).  A producer that wants a
 * payload-only digest must carry it inside the payload (opaque content) or use
 * a differently named field.  Never reinterpret one stored field as two
 * different digests.
 *
 * CHAIN SEMANTICS (one meaning, no aliases).
 * `chain_parent` is the PREVIOUS ACCEPTED LINE'S STORED `sha256` - never a
 * digest embedded in the payload string.  The genesis parent is "".  A payload
 * that embeds its own `prev` is opaque payload content: it does not and must
 * not act as a second chain input.  Emitters must keep such an embedded value
 * equal to chain_parent (or omit it); a record carrying two different chain
 * values is malformed at the producer, not a second accepted chain.
 * ------------------------------------------------------------------------- */

constexpr std::string_view kCanonicalTag = "cyber.receipt.v1\n";

void append_field(std::string& out, std::string_view name, std::string_view value) {
    out.append(name);
    out.push_back('=');
    out.append(std::to_string(value.size()));
    out.push_back(':');
    out.append(value.data(), value.size());
    out.push_back('\n');
}

std::string quote_or_absent(const std::string& value) {
    return value.empty() ? std::string("<empty>") : value;
}

/* A stored digest or chain parent is either absent (empty) or exactly 64 hex.
 * Anything else is malformed input, reported as typed NoData - never treated
 * as a mismatch that could be mistaken for a tamper verdict. */
bool is_hex64(std::string_view text) {
    if (text.size() != 64) return false;
    for (const char c : text) {
        const bool digit = c >= '0' && c <= '9';
        const bool lower = c >= 'a' && c <= 'f';
        const bool upper = c >= 'A' && c <= 'F';
        if (!digit && !lower && !upper) return false;
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* Strict, bounded JSONL object parser (string values only)           */
/* ------------------------------------------------------------------ */

void append_utf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7Fu) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

/* Optional U22 signature members carried beside the hashed receipt fields.
 * They are parsed out of the same line but deliberately NOT part of
 * ReceiptEnvelope / canonical_receipt_bytes: the HMAC authenticates those
 * canonical bytes, so the signature can never hash itself. */
struct SignedFields {
    bool        present = false;
    bool        lamport_present = false;
    bool        lamport_valid = true;
    uint64_t    lamport_seq = 0;
    std::string key_id;
    std::string hw_fingerprint;
    std::string hmac_sha256_hex;
};

struct JsonCursor {
    std::string_view text;
    std::size_t      pos = 0;

    bool eof() const noexcept { return pos >= text.size(); }
    char peek() const noexcept { return eof() ? '\0' : text[pos]; }

    void skip_ws() noexcept {
        while (!eof()) {
            const char c = text[pos];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                ++pos;
            } else {
                break;
            }
        }
    }

    bool expect(char want) {
        skip_ws();
        if (eof() || text[pos] != want) return false;
        ++pos;
        return true;
    }

    bool parse_hex4(uint32_t& out, std::string& why) {
        if (pos + 4 > text.size()) {
            why = "truncated-unicode-escape";
            return false;
        }
        out = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = text[pos++];
            out <<= 4;
            if (c >= '0' && c <= '9') {
                out |= static_cast<uint32_t>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                out |= static_cast<uint32_t>(c - 'a' + 10);
            } else if (c >= 'A' && c <= 'F') {
                out |= static_cast<uint32_t>(c - 'A' + 10);
            } else {
                why = "invalid-unicode-hex";
                return false;
            }
        }
        return true;
    }

    bool parse_string(std::string& out, std::string& why) {
        skip_ws();
        if (eof() || text[pos] != '"') {
            why = "expected-string";
            return false;
        }
        ++pos;
        out.clear();
        while (!eof()) {
            const char c = text[pos++];
            if (c == '"') return true;
            if (static_cast<unsigned char>(c) < 0x20u) {
                why = "unescaped-control-character";
                return false;
            }
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (eof()) {
                why = "truncated-escape";
                return false;
            }
            const char esc = text[pos++];
            switch (esc) {
            case '"':  out.push_back('"');  break;
            case '\\': out.push_back('\\'); break;
            case '/':  out.push_back('/');  break;
            case 'b':  out.push_back('\b'); break;
            case 'f':  out.push_back('\f'); break;
            case 'n':  out.push_back('\n'); break;
            case 'r':  out.push_back('\r'); break;
            case 't':  out.push_back('\t'); break;
            case 'u': {
                uint32_t cp = 0;
                if (!parse_hex4(cp, why)) return false;
                if (cp >= 0xD800u && cp <= 0xDBFFu) {
                    if (pos + 1 < text.size() && text[pos] == '\\' && text[pos + 1] == 'u') {
                        pos += 2;
                        uint32_t lo = 0;
                        if (!parse_hex4(lo, why)) return false;
                        if (lo < 0xDC00u || lo > 0xDFFFu) {
                            why = "invalid-surrogate-pair";
                            return false;
                        }
                        cp = 0x10000u + ((cp - 0xD800u) << 10) + (lo - 0xDC00u);
                    } else {
                        why = "lone-high-surrogate";
                        return false;
                    }
                } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                    why = "lone-low-surrogate";
                    return false;
                }
                append_utf8(out, cp);
                break;
            }
            default:
                why = "invalid-escape";
                return false;
            }
        }
        why = "unterminated-string";
        return false;
    }
};

bool parse_receipt_line(std::string_view line, ReceiptEnvelope& out, SignedFields& sig,
                        std::string& why) {
    JsonCursor cur{line, 0};
    if (!cur.expect('{')) {
        why = "expected-object";
        return false;
    }
    bool first_member = true;
    for (;;) {
        cur.skip_ws();
        if (cur.eof()) {
            why = "truncated-object";
            return false;
        }
        if (cur.peek() == '}') {
            ++cur.pos;
            break;
        }
        if (!first_member && !cur.expect(',')) {
            why = "expected-comma";
            return false;
        }
        first_member = false;

        std::string key;
        if (!cur.parse_string(key, why)) return false;
        if (!cur.expect(':')) {
            why = "expected-colon";
            return false;
        }
        cur.skip_ws();
        if (cur.eof() || cur.peek() != '"') {
            why = "non-string-value:" + key;
            return false;
        }
        std::string value;
        if (!cur.parse_string(value, why)) return false;

        if (key == "id") {
            out.id = value;
        } else if (key == "producer") {
            out.producer = value;
        } else if (key == "payload") {
            out.payload = value;
        } else if (key == "sha256") {
            out.sha256 = value;
        } else if (key == "chain_parent") {
            out.chain_parent = value;
        } else if (key == "key_id") {
            sig.key_id = value;
        } else if (key == "hw_fingerprint") {
            sig.hw_fingerprint = value;
        } else if (key == "hmac_sha256_hex") {
            sig.hmac_sha256_hex = value;
            sig.present = true;
        } else if (key == "lamport_seq") {
            sig.lamport_present = true;
            const char* first = value.data();
            const char* last = first + value.size();
            auto [ptr, ec] = std::from_chars(first, last, sig.lamport_seq);
            sig.lamport_valid = (ec == std::errc{} && ptr == last);
        }
        /* Unknown keys are ignored: the verifier only hashes the canonical set. */
    }
    cur.skip_ws();
    if (!cur.eof()) {
        why = "trailing-garbage";
        return false;
    }
    return true;
}

VerifyReport typed_nodata(std::string detail) {
    VerifyReport rep;
    rep.outcome = VerifyOutcome::NoData;
    rep.detail = std::move(detail);
    return rep;
}

/* U22: when a ledger line carries an HMAC envelope, a Valid SHA replay is not
 * enough - the envelope must authenticate canonical_receipt_bytes() with the
 * operator key. Key absence is typed NoData (never Valid). */
void verify_line_signature(const ReceiptEnvelope& receipt, const SignedFields& sig,
                           std::size_t lineno, VerifyReport& rep) {
    if (rep.outcome != VerifyOutcome::Valid) return;
    const std::string prefix = "line=" + std::to_string(lineno) + ":";
    if (!sig.present) {
        /* Partial signature members without a MAC are typed absence, never an
         * unsigned pass: an envelope that claims to be signed must carry its
         * MAC, its Lamport sequence, its key id and its hardware binding. */
        if (sig.lamport_present || !sig.key_id.empty() || !sig.hw_fingerprint.empty()) {
            rep.outcome = VerifyOutcome::NoData;
            rep.detail = prefix + "NODATA:incomplete-hmac-envelope";
        }
        return;
    }
    if (!sig.lamport_present || !sig.lamport_valid) {
        rep.outcome = VerifyOutcome::NoData;
        rep.detail = prefix + "NODATA:malformed-hmac-envelope:lamport_seq";
        return;
    }
    if (sig.key_id.empty() || sig.hw_fingerprint.empty()) {
        /* Never substitute the local machine fingerprint: a missing binding
         * field is typed absence, not a tamper claim. */
        rep.outcome = VerifyOutcome::NoData;
        rep.detail = prefix + "NODATA:incomplete-hmac-envelope";
        return;
    }

    cyber::auth::SignedEnvelope env;
    env.key_id = sig.key_id;
    env.hw_fingerprint = sig.hw_fingerprint;
    env.lamport_seq = sig.lamport_seq;
    env.canonical_payload = canonical_receipt_bytes(receipt);
    env.hmac_sha256_hex = sig.hmac_sha256_hex;

    std::string detail;
    switch (cyber::auth::verify_envelope(env, &detail)) {
    case cyber::auth::VerifyOutcome::Verified:
        rep.detail = prefix + "VALID:HMAC_VERIFIED";
        break;
    case cyber::auth::VerifyOutcome::KeyUnavailable:
        rep.outcome = VerifyOutcome::NoData;
        rep.detail = prefix + "NODATA:operator-key-absent";
        break;
    case cyber::auth::VerifyOutcome::MalformedEnvelope:
        rep.outcome = VerifyOutcome::NoData;
        rep.detail = prefix + "NODATA:malformed-hmac-envelope";
        break;
    case cyber::auth::VerifyOutcome::Tampered:
    default:
        rep.outcome = VerifyOutcome::Tampered;
        rep.detail = prefix + "RED:HMAC_TAMPERED";
        break;
    }
}

/* Cross-line state of the JSONL ledger walk.  Only an accepted (Valid) line
 * advances it; a tamper claim poisons every following line; typed NoData does
 * not, so a malformed line cannot manufacture a chain break. */
struct LedgerChainState {
    bool        have_prior_lamport = false;
    uint64_t    prior_lamport = 0;
    std::string prior_sha;         /* genesis parent is the empty string */
    std::size_t invalid_at = 0;     /* 1-based line that broke the chain, 0 = none */
    std::size_t accepted = 0;       /* 0-based index of the next accepted receipt */
};

void apply_ledger_chain_guards(const ReceiptEnvelope& receipt, const SignedFields& sig,
                              std::size_t lineno, const VerifyOptions& options,
                              LedgerChainState& state, VerifyReport& rep) {
    const std::string prefix = "line=" + std::to_string(lineno) + ":";

    if (rep.outcome != VerifyOutcome::Valid) {
        if ((rep.outcome == VerifyOutcome::Tampered ||
             rep.outcome == VerifyOutcome::ChainBroken) &&
            state.invalid_at == 0) {
            state.invalid_at = lineno;
        }
        return;
    }

    if (state.invalid_at != 0) {
        rep.outcome = VerifyOutcome::ChainBroken;
        rep.detail = prefix + "RED:chain-broken:" + std::to_string(state.accepted) +
                     ":RED:replay-prior-line-invalid:line=" +
                     std::to_string(state.invalid_at);
        return;
    }

    /* Lamport replay guard, before the parent link: a replayed line is named as
     * replay, not as a parent mismatch.  Equal or lower is refused; an exact
     * repeat of (seq, sha) is a duplicate, not idempotence. */
    if (sig.present && options.require_lamport_monotonic && state.have_prior_lamport &&
        sig.lamport_seq <= state.prior_lamport) {
        rep.outcome = VerifyOutcome::Tampered;
        if (sig.lamport_seq == state.prior_lamport && receipt.sha256 == state.prior_sha) {
            rep.detail = prefix + "RED:replay-duplicate-lamport:seq=" +
                         std::to_string(sig.lamport_seq) + ":sha=" + receipt.sha256;
        } else {
            rep.detail = prefix + "RED:replay-non-monotonic-lamport:prev=" +
                         std::to_string(state.prior_lamport) + ":current=" +
                         std::to_string(sig.lamport_seq);
        }
        state.invalid_at = lineno;
        return;
    }

    if (options.require_chain && !receipt.chain_parent.empty() &&
        !is_hex64(receipt.chain_parent)) {
        rep.outcome = VerifyOutcome::NoData;
        rep.detail = prefix + "NODATA:malformed-digest:chain_parent";
        return;
    }

    if (options.require_chain && receipt.chain_parent != state.prior_sha) {
        rep.outcome = VerifyOutcome::ChainBroken;
        rep.expected_sha = state.prior_sha;
        rep.actual_sha = receipt.chain_parent;
        rep.detail = prefix + "RED:chain-broken:" + std::to_string(state.accepted) +
                     ":RED:replay-prev-sha-mismatch:expected=" +
                     quote_or_absent(state.prior_sha) + ":actual=" +
                     quote_or_absent(receipt.chain_parent);
        state.invalid_at = lineno;
        return;
    }

    state.prior_sha = receipt.sha256;
    ++state.accepted;
    if (sig.present) {
        state.have_prior_lamport = true;
        state.prior_lamport = sig.lamport_seq;
    }
}

void process_ledger_line(std::string_view line, std::size_t lineno,
                         const VerifyOptions& options,
                         LedgerChainState& state,
                         std::vector<VerifyReport>& out) {
    ReceiptEnvelope receipt;
    SignedFields sig;
    std::string why;
    if (!parse_receipt_line(line, receipt, sig, why)) {
        out.push_back(typed_nodata("NODATA:malformed-jsonl:line=" +
                                   std::to_string(lineno) + ":" + why));
        return;
    }
    if (receipt.id.empty()) {
        out.push_back(typed_nodata("NODATA:missing-field:id:line=" +
                                   std::to_string(lineno)));
        return;
    }
    if (receipt.producer.empty()) {
        out.push_back(typed_nodata("NODATA:missing-field:producer:line=" +
                                   std::to_string(lineno)));
        return;
    }
    VerifyReport rep = replay_receipt(receipt, receipt.sha256, options);
    rep.detail = "line=" + std::to_string(lineno) + ":" + rep.detail;
    verify_line_signature(receipt, sig, lineno, rep);
    apply_ledger_chain_guards(receipt, sig, lineno, options, state, rep);
    out.push_back(std::move(rep));
}

} // namespace

const char* to_string(VerifyOutcome outcome) noexcept {
    switch (outcome) {
    case VerifyOutcome::Valid:       return "VALID";
    case VerifyOutcome::Tampered:    return "TAMPERED";
    case VerifyOutcome::Missing:     return "MISSING";
    case VerifyOutcome::ChainBroken: return "CHAIN_BROKEN";
    case VerifyOutcome::NoData:      return "NODATA";
    case VerifyOutcome::Count:       break;
    }
    return "UNKNOWN";
}

std::string canonical_receipt_bytes(const ReceiptEnvelope& receipt) {
    std::string out;
    out.reserve(kCanonicalTag.size() + receipt.id.size() + receipt.producer.size() +
                receipt.payload.size() + receipt.chain_parent.size() + 64);
    out += kCanonicalTag;
    append_field(out, "id", receipt.id);
    append_field(out, "producer", receipt.producer);
    append_field(out, "payload", receipt.payload);
    append_field(out, "chain_parent", receipt.chain_parent);
    return out;
}

std::string receipt_sha256(const ReceiptEnvelope& receipt) {
    return cyber::core::sha256_hex(canonical_receipt_bytes(receipt));
}

VerifyReport replay_receipt(const ReceiptEnvelope& receipt,
                            const std::string& expected_sha,
                            const VerifyOptions& options) {
    VerifyReport rep;
    rep.sha256 = receipt.sha256;
    rep.actual_sha = receipt_sha256(receipt);
    rep.expected_sha = expected_sha.empty() ? receipt.sha256 : expected_sha;

    /* Independence is a precondition, not an optional extra: without a judge
     * identity there is no verdict to give, so refuse instead of skipping the
     * check and reporting Valid.  This must stay ahead of every pass path. */
    if (options.judge_identity.empty()) {
        rep.outcome = VerifyOutcome::NoData;
        rep.detail = "NODATA:judge-identity-missing";
        return rep;
    }
    if (receipt.producer == options.judge_identity) {
        rep.outcome = VerifyOutcome::Tampered;
        rep.detail = "RED:PRODUCER_IS_JUDGE:producer=" + receipt.producer;
        return rep;
    }
    /* The stored digest is either absent or 64 hex; a malformed declaration is
     * typed absence, not a silent mismatch. */
    if (!receipt.sha256.empty() && !is_hex64(receipt.sha256)) {
        rep.outcome = VerifyOutcome::NoData;
        rep.detail = "NODATA:malformed-digest:sha256";
        return rep;
    }
    if (rep.expected_sha.empty()) {
        rep.outcome = VerifyOutcome::Missing;
        rep.detail = "MISSING:no-sha256";
        return rep;
    }
    if (rep.actual_sha != rep.expected_sha) {
        rep.outcome = VerifyOutcome::Tampered;
        rep.detail = "RED:PAYLOAD_MUTATED";
        return rep;
    }
    if (!receipt.sha256.empty() && receipt.sha256 != rep.expected_sha) {
        rep.outcome = VerifyOutcome::Tampered;
        rep.detail = "RED:DECLARED_SHA_MISMATCH";
        return rep;
    }
    rep.outcome = VerifyOutcome::Valid;
    rep.detail = "VALID";
    return rep;
}

std::vector<VerifyReport> replay_chain(const std::vector<ReceiptEnvelope>& receipts,
                                       const VerifyOptions& options) {
    std::vector<VerifyReport> out;
    out.reserve(receipts.size());
    if (receipts.empty()) {
        out.push_back(typed_nodata("NODATA:empty-chain"));
        return out;
    }

    std::string prior_sha;    /* genesis parent is the empty string */
    std::string prior_parent;
    uint64_t    prior_lamport = 0;
    bool        have_prior_lamport = false;
    for (std::size_t i = 0; i < receipts.size(); ++i) {
        const ReceiptEnvelope& receipt = receipts[i];
        VerifyReport rep = replay_receipt(receipt, receipt.sha256, options);
        rep.detail = "index=" + std::to_string(i) + ":" + rep.detail;
        if (rep.outcome != VerifyOutcome::Valid) {
            out.push_back(std::move(rep));
            return out;
        }
        /* An exact repeat of the prior accepted receipt is a replay, not
         * idempotence.  Checked before the parent link, which a duplicate
         * would otherwise trip with a less specific mismatch. */
        if (i > 0 && receipt.sha256 == prior_sha &&
            receipt.chain_parent == prior_parent) {
            VerifyReport dup;
            dup.outcome = VerifyOutcome::Tampered;
            dup.sha256  = receipt.sha256;
            dup.detail =
                "index=" + std::to_string(i) +
                (receipt.has_lamport_seq
                     ? ":RED:replay-duplicate-lamport:seq=" +
                           std::to_string(receipt.lamport_seq)
                     : ":RED:replay-duplicate-receipt") +
                ":sha=" + receipt.sha256;
            out.push_back(std::move(dup));
            return out;
        }
        /* Lamport replay guard: equal or lower is refused; only a strictly
         * increasing sequence is a forward chain.  A receipt that carries no
         * Lamport metadata is typed absence, never sequence 0: once the chain
         * has carried a sequence, a gap makes forward order unverifiable, so
         * it is NODATA rather than a monotonicity failure or a silent pass.
         * A chain that never carries a sequence keeps its prior behaviour. */
        if (options.require_lamport_monotonic && have_prior_lamport) {
            if (!receipt.has_lamport_seq) {
                VerifyReport absent;
                absent.outcome = VerifyOutcome::NoData;
                absent.sha256  = receipt.sha256;
                absent.detail  = "index=" + std::to_string(i) +
                                 ":NODATA:lamport-absent:prev=" +
                                 std::to_string(prior_lamport);
                out.push_back(std::move(absent));
                return out;
            }
            if (receipt.lamport_seq <= prior_lamport) {
                VerifyReport replay;
                replay.outcome = VerifyOutcome::Tampered;
                replay.sha256  = receipt.sha256;
                replay.detail  = "index=" + std::to_string(i) +
                                ":RED:replay-non-monotonic-lamport:prev=" +
                                std::to_string(prior_lamport) + ":current=" +
                                std::to_string(receipt.lamport_seq);
                out.push_back(std::move(replay));
                return out;
            }
        }
        if (options.require_chain && !receipt.chain_parent.empty() &&
            !is_hex64(receipt.chain_parent)) {
            VerifyReport malformed;
            malformed.outcome = VerifyOutcome::NoData;
            malformed.sha256 = receipt.sha256;
            malformed.detail = "index=" + std::to_string(i) +
                               ":NODATA:malformed-digest:chain_parent";
            out.push_back(std::move(malformed));
            return out;
        }
        if (options.require_chain && receipt.chain_parent != prior_sha) {
            VerifyReport broken;
            broken.outcome = VerifyOutcome::ChainBroken;
            broken.sha256 = receipt.sha256;
            broken.expected_sha = prior_sha;
            broken.actual_sha = receipt.chain_parent;
            broken.detail = "RED:chain-broken:" + std::to_string(i) +
                            ":RED:replay-prev-sha-mismatch:index=" + std::to_string(i) +
                            ":expected=" + quote_or_absent(prior_sha) +
                            ":actual=" + quote_or_absent(receipt.chain_parent);
            out.push_back(std::move(broken));
            return out;
        }
        prior_sha = receipt.sha256;
        prior_parent = receipt.chain_parent;
        if (receipt.has_lamport_seq) {
            have_prior_lamport = true;
            prior_lamport      = receipt.lamport_seq;
        }
        out.push_back(std::move(rep));
    }
    return out;
}

bool verify_ledger_file(const std::string& path,
                        std::vector<VerifyReport>* out,
                        std::string* err,
                        const VerifyOptions& options) {
    if (out != nullptr) out->clear();
    if (err != nullptr) err->clear();

    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (err != nullptr) *err = "NODATA:open-failed:" + path;
        return false;
    }

    std::string line;
    std::size_t lineno = 0;
    bool overlong = false;
    LedgerChainState state;

    auto flush_line = [&]() {
        ++lineno;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (overlong) {
            if (out != nullptr) {
                out->push_back(typed_nodata(
                    "NODATA:line-too-long:line=" + std::to_string(lineno) +
                    ":max=" + std::to_string(kMaxLedgerLineBytes)));
            }
        } else if (!line.empty() && out != nullptr) {
            process_ledger_line(line, lineno, options, state, *out);
        }
        line.clear();
        overlong = false;
    };

    char c = '\0';
    while (in.get(c)) {
        if (c == '\n') {
            flush_line();
            continue;
        }
        if (line.size() < kMaxLedgerLineBytes) {
            line.push_back(c);
        } else {
            overlong = true; /* keep consuming to the newline, never truncate-parse */
        }
    }
    if (!in.eof()) {
        if (err != nullptr) *err = "NODATA:read-error:" + path;
        return false;
    }
    if (!line.empty() || overlong) flush_line();
    return true;
}

} // namespace cyber::metrology
