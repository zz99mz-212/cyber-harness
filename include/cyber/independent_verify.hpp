#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::metrology {

/* Independent receipt verifier (Wave 6, producer != judge).
 *
 * A receipt is a claim.  This module never trusts the digest a producer
 * wrote into an envelope: it re-frames the canonical payload, recomputes
 * SHA-256 itself and compares.  A chain is only as good as its parent links,
 * so the chain replayer also refuses a receipt whose chain_parent is not the
 * SHA-256 of the receipt before it.  Every failure is a typed outcome, never
 * a silent pass and never a crash.
 */

struct ReceiptEnvelope {
    std::string id;
    std::string producer;
    std::string payload;
    std::string sha256;
    std::string chain_parent;
    /* Optional Lamport sequence.  `has_lamport_seq` distinguishes an absent
     * sequence from a legitimate 0: a caller that did not carry one gets no
     * monotonicity verdict rather than a guessed one. */
    uint64_t    lamport_seq = 0;
    bool        has_lamport_seq = false;
};

enum class VerifyOutcome {
    Valid = 0,
    Tampered,
    Missing,
    ChainBroken,
    NoData,
    Count
};

const char* to_string(VerifyOutcome outcome) noexcept;

struct VerifyReport {
    VerifyOutcome outcome = VerifyOutcome::NoData;
    std::string   detail;
    std::string   expected_sha;
    std::string   actual_sha;
    /* Digest this report is anchored to (the receipt's declared sha256, or
     * the recomputed one when the declaration is absent). */
    std::string   sha256;
};

struct VerifyOptions {
    /* Identity of the judge.  Mandatory for any independence verdict: when it
     * is empty the verdict is NODATA:judge-identity-missing, never a pass.  A
     * receipt whose producer equals this identity is refused with
     * RED:PRODUCER_IS_JUDGE: a plane may not grade itself. */
    std::string judge_identity;
    /* When true the chain replayer enforces chain_parent == prior sha256. */
    bool require_chain = true;
    /* When true (default) the JSONL ledger consumer also enforces the
     * cross-line Lamport replay guard: a signed line whose lamport_seq is not
     * strictly greater than the previous accepted signed line's is refused
     * (an exact duplicate is refused as replay, never silently idempotent).
     * Setting it false is the documented negative control; it disables only
     * the Lamport check, never the per-line HMAC or the parent link. */
    bool require_lamport_monotonic = true;
};

/* Canonical, unambiguous field framing hashed by this verifier.  Each field
 * is written as name=<byte length>:<raw bytes>\n after a version tag, so a
 * shifted field boundary can never collide with a different receipt. */
std::string canonical_receipt_bytes(const ReceiptEnvelope& receipt);

/* Independent SHA-256 over canonical_receipt_bytes(receipt). */
std::string receipt_sha256(const ReceiptEnvelope& receipt);

/* Recompute the digest and compare it with expected_sha (falling back to the
 * receipt's own declaration when expected_sha is empty).  An empty
 * options.judge_identity is a typed refusal (NODATA:judge-identity-missing),
 * never a pass.  Refuses producer == options.judge_identity.  Missing when no
 * digest exists at all.
 */
VerifyReport replay_receipt(const ReceiptEnvelope& receipt,
                            const std::string& expected_sha,
                            const VerifyOptions& options = {});

/* Replay a chain in order.  Every receipt is independently re-hashed and its
 * chain_parent must equal the prior receipt's sha256 (the empty string is the
 * genesis parent).  Any failure stops the walk; a chain break is reported as
 * ChainBroken with a `RED:chain-broken:<index>` detail naming the 0-based index
 * (the legacy `RED:replay-prev-sha-mismatch:index=<index>` token is retained
 * after it for existing consumers).  A receipt with no digest is MISSING at its
 * index - a gap stops the walk, it is never silently skipped.  An empty chain
 * is NoData.
 *
 * When a receipt carries a Lamport sequence (ReceiptEnvelope::has_lamport_seq)
 * and options.require_lamport_monotonic is true, the sequence must strictly
 * increase along the chain: an equal or lower sequence is Tampered with
 * RED:replay-non-monotonic-lamport.  A receipt without a sequence is never
 * treated as sequence 0: once the chain has carried one, a later absent
 * sequence is typed NoData (NODATA:lamport-absent) because forward order can
 * no longer be proven.  An exact repeat of the previous receipt
 * (same sha256 and same chain_parent) is Tampered as a replay
 * (RED:replay-duplicate-lamport when a sequence is carried, otherwise
 * RED:replay-duplicate-receipt), never accepted as idempotence.  A chain that
 * never carries a Lamport sequence is replayed exactly as before.
 */
std::vector<VerifyReport> replay_chain(const std::vector<ReceiptEnvelope>& receipts,
                                       const VerifyOptions& options = {});

/* Verify a JSONL ledger, one receipt per line, with a bounded line size.
 * Each line is parsed strictly and independently replayed under `options`.
 * An empty judge identity refuses every well-formed receipt with
 * NODATA:judge-identity-missing, never a pass.  A malformed, oversized or
 * incomplete line becomes a typed NoData report rather than a crash.  Returns
 * false only when the file cannot be opened or read; `err` then carries a
 * typed NODATA:<reason>.  `out` is cleared first.
 *
 * Lines are walked in file order and the accepted chain state is carried
 * across lines: a signed line must carry a strictly increasing lamport_seq
 * (RED:replay-non-monotonic-lamport names both sequences; an exact repeat is
 * RED:replay-duplicate-lamport), its chain_parent must equal the previous
 * accepted line's sha256 (RED:replay-prev-sha-mismatch names both hashes), and
 * a line after a tampered one is ChainBroken.  Every ChainBroken detail names
 * `RED:chain-broken:<accepted-index>` where the accepted index counts only
 * lines that passed (so a removed receipt is a visible gap, never a silent
 * skip).  A typed NoData line (absent key, malformed JSONL) does not advance
 * the chain and does not poison it.
 */
bool verify_ledger_file(const std::string& path,
                        std::vector<VerifyReport>* out,
                        std::string* err,
                        const VerifyOptions& options = {});

/* Bounded JSONL line size (1 MiB).  Longer lines are consumed and reported as
 * NODATA:line-too-long, never truncated into a partial parse. */
inline constexpr std::size_t kMaxLedgerLineBytes = 1024u * 1024u;

} // namespace cyber::metrology
