#pragma once
/*
 * Plan 02 §9-§11 - admission frontier, capability singleton algebra and
 * exactly-once effect claims.
 *
 * Requirements implemented here:
 *   REQ-A02-07 - admission frontier is total and durable (bounded seen set,
 *                max_seq retained, journal transaction per phase boundary).
 *   REQ-A02-09 - capability grants are intersection-only with singleton
 *                authorities (one holder, declared vacancies).
 *   REQ-A02-10 - exactly-once effects survive restart (durable claim row).
 *   REQ-A02-11 - every admission decision has a deterministic replayable
 *                receipt (canonical encoding + SHA-256 + verify).
 * REQ-A02-08 (two-distinct-issuer dual lease with epoch fencing) lives in
 * include/cyber/leases_commit.hpp and is re-tested with matched controls by
 * tests/test_plan02_admission_frontier.cpp.
 *
 * This is the control-plane module the CPN 7-phase FSM consults before a
 * command may fire a transition. It is deliberately a plain library: pure
 * algebra where possible, one durable SQLite journal when a path is attached,
 * and typed verdicts everywhere. Nothing here is allowed to guess:
 *
 *   - Every rejection is a wire-stable u16 discriminant plus a human detail.
 *     A rejected command mutates NOTHING (no seen insert, no max_seq bump, no
 *     current_tick move), so a rejection is idempotent and the command may be
 *     requeued after repair.
 *   - The frontier is bounded: `seen` is compacted by a receipt-chain tick
 *     watermark, while `max_seq` is retained per issuer so an old sequence is
 *     always refused as Stale even after its seen entry is gone.
 *   - Capability delegation is intersection-only: child = parent & requested.
 *     A manifest that asks for a bit its parent lacks is Amplification, never
 *     silently clamped to a grant.
 *   - Singleton authorities have exactly one holder. Zero holders is an error
 *     unless the vacancy is DECLARED, so "nobody owns this" is distinguishable
 *     from "two own it".
 *   - An effect claim is won exactly once by a durable primary-key insert. The
 *     in-memory set is only an at-most-once fast path; restart durability comes
 *     from the journal row, never from process memory.
 *
 * Honest limits:
 *   - `AdmissionJournal` is a single-writer SQLite WAL store owned by one
 *     control thread. It is not a distributed consensus log.
 *   - The admission conjunction is a structural guard (PROOF-OBL in the plan),
 *     not a measurement of queueing behaviour.
 *   - Capability masks are 64 bits; authorities beyond 64 named bits need a
 *     second word and are NODATA, not silently truncated.
 */

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::admission {

/* ===========================================================================
 * Bounds. Every field that can grow is bounded here; an out-of-bound request
 * is Malformed (refused), never truncated to fit.
 * ========================================================================= */
constexpr size_t kMaxPayloadBytes    = 64 * 1024; /* plan §9: bounded payload */
constexpr size_t kMaxIssuerIdBytes   = 128;
constexpr size_t kMaxSessionIdBytes  = 256;
constexpr size_t kMaxRulesetIdBytes  = 128;
constexpr size_t kMaxContentIdBytes  = 128;
constexpr size_t kMaxAuthorizedIssuers = 4096;
constexpr size_t kDefaultSeenLimit   = 65536;

/* Defined in section 4; forward-declared because the durable journal API in
 * section 2 persists and verifies them. */
struct AdmissionReceipt;
struct AdmissionReceiptRecord;
struct ReceiptChainStatus;

/* ===========================================================================
 * 1. Canonical admission order and frontier (plan §9)
 * ========================================================================= */

enum class CommandKind : uint8_t {
    PhaseTransition = 0,
    ActuatorWrite   = 1,
    LeaseMint       = 2,
    StopAuthority   = 3,
    Seal            = 4,
    Replay          = 5,
    Count           = 6,
};

const char* command_kind_name(CommandKind kind) noexcept;

/* The canonical total order of plan §9:
 *   OrderKey = (target_tick, issuer_id, issuer_seq, kind)
 * Lexicographic on the tuple; issuer_id compares byte-wise. The order is a
 * strict weak order and never depends on container iteration order. */
struct OrderKey {
    uint64_t    target_tick = 0;
    std::string issuer_id;
    uint64_t    issuer_seq = 0;
    uint8_t     kind       = 0;
};

int         compare_order_key(const OrderKey& a, const OrderKey& b) noexcept;
bool        operator<(const OrderKey& a, const OrderKey& b) noexcept;
bool        operator==(const OrderKey& a, const OrderKey& b) noexcept;
std::string order_key_canonical(const OrderKey& key);

/* Wire-stable reject discriminants. The plan's conjunction is
 *   Duplicate -> Stale(seq) -> Stale(tick) -> Unauthorized ->
 *   TopologyInvalid -> CooldownInvalid
 * and the parenthetical "(Duplicate=1 ... CooldownInvalid=5)" pins five
 * codes: stale-seq and stale-tick share `Stale=2` and are distinguished by
 * `AdmitResult::detail` ("stale-seq" / "stale-tick"). Malformed=6 is an
 * extension for an out-of-contract request (oversized payload, empty issuer,
 * unknown kind); it is refused before the conjunction and is never admitted.
 * Values are append-only: a code is never renumbered or reused. */
enum class AdmissionReject : uint16_t {
    None            = 0,
    Duplicate       = 1,
    Stale           = 2,
    Unauthorized    = 3,
    TopologyInvalid = 4,
    CooldownInvalid = 5,
    Malformed       = 6,
    FrontierFull    = 7,
};

const char* admission_reject_name(AdmissionReject reject) noexcept;

/* A rejection that leaves the frontier untouched may be repaired and retried
 * with a new sequence. A Duplicate must not be retried: the command already
 * fired. Malformed is retryable only after the request is fixed. */
bool reject_is_requeueable(AdmissionReject reject) noexcept;

struct AdmissionRequest {
    std::string session_id;
    uint64_t    target_tick      = 0;
    std::string issuer_id;
    uint64_t    issuer_seq       = 0;
    uint8_t     kind             = 0;
    std::string payload;                 /* <= kMaxPayloadBytes */
    std::string ruleset_id;
    std::string content_id;
    uint64_t    topology_epoch   = 1;
    uint64_t    cooldown_deadline_ns = 0; /* 0 = no cooldown */
};

struct AdmittedTicket {
    OrderKey    order;
    std::string issuer_id;
    uint64_t    issuer_seq = 0;
    std::string ticket_sha256;
};

struct AdmitResult {
    bool            admitted = false;
    AdmissionReject reject   = AdmissionReject::None;
    std::string     detail; /* "stale-seq" | "stale-tick" | ... */
    /* Always populated (even on reject) so a batch result maps back to its
     * request without depending on vector position. */
    OrderKey        order;
    AdmittedTicket  ticket;
};

/* One admitted (issuer, seq) pair. The tick is carried only so the frontier
 * can be compacted by a watermark; the set order is (issuer_id, issuer_seq),
 * exactly the plan's set<(issuer_id, issuer_seq)> projection. */
struct SeenEntry {
    std::string issuer_id;
    uint64_t    issuer_seq  = 0;
    uint64_t    target_tick = 0;
};

bool operator<(const SeenEntry& a, const SeenEntry& b) noexcept;

struct AdmissionHeads {
    uint64_t current_tick   = 0;
    uint64_t topology_epoch = 1;
    uint64_t now_ns         = 0;
    /* Deterministic containers only: iteration order is part of the digest. */
    std::set<std::string>          authorized_issuers;
    /* Fail-closed dispositions, checked before a command may be admitted:
     *   - an issuer absent from authorized_issuers is Unknown -> refused
     *     (there is no implicit trust-on-first-use);
     *   - an issuer present here is Quarantined -> refused even when the
     *     allowlist still contains it, so a revocation does not depend on
     *     removing the allowlist entry first.
     * Both map to the wire-stable Unauthorized discriminant with a distinct
     * detail ("issuer-not-authorized" / "issuer-quarantined"). */
    std::set<std::string>          quarantined_issuers;
    std::set<SeenEntry>           seen;
    std::map<std::string, uint64_t> max_seq;
    size_t                        seen_limit = kDefaultSeenLimit;
    /* Monotone sequence used by the CPN integration when a caller does not
     * supply an explicit issuer sequence. Stored here (not in the FSM) so
     * copies of the FSM share one frontier and can never reuse a sequence. */
    uint64_t next_auto_seq = 0;
};

/* Canonical digest of the frontier state: seen sorted by (issuer, seq),
 * max_seq sorted by issuer, current_tick/topology_epoch. Two frontiers with
 * the same digest are byte-identical for replay purposes. */
std::string admission_frontier_digest(const AdmissionHeads& heads);

/* Canonical digest of the authority a decision was made under: the sorted
 * authorized and quarantined issuer sets, the topology epoch and the ruleset
 * id. Persisted inside every durable admission receipt record so a decision
 * is attributable to the exact policy that admitted or refused it. It is
 * deliberately independent of the frontier (tick/seen/max_seq) so an
 * unchanged policy keeps one digest across restarts. */
std::string admission_authority_digest(const AdmissionHeads& heads,
                                       std::string_view ruleset_id);

/* The one admission boundary (plan §9).
 *
 * Preconditions: the request is well formed (bounded strings/payload, known
 * kind, non-empty issuer). Evaluation is the fixed conjunction, first failure
 * wins, and on ANY reject `heads` is left exactly as it was. On a full pass it
 * inserts (issuer, seq), updates max_seq[issuer] and advances current_tick to
 * at least target_tick, then returns the ticket.
 *
 * Fail-closed dispositions (extension of the plan's Unauthorized branch, same
 * wire code): an issuer not in authorized_issuers is Unknown, and an issuer
 * in quarantined_issuers is refused even when allowlisted. Neither mutates
 * the frontier. */
AdmitResult admit(AdmissionHeads& heads, const AdmissionRequest& request);

/* Deterministic batch admission: requests are first sorted by OrderKey, then
 * admitted one by one. Shuffling the input vector cannot change the resulting
 * frontier digest or which request is the duplicate. */
void                     sort_admission_requests(std::vector<AdmissionRequest>& requests);
std::vector<AdmitResult> admit_batch(AdmissionHeads& heads,
                                    const std::vector<AdmissionRequest>& requests);

/* Drop `seen` entries whose target tick is <= watermark. max_seq is retained,
 * so a replay of a compacted command is Stale (fail-closed), never admitted.
 * Returns the number of dropped entries. */
size_t compact_frontier(AdmissionHeads& heads, uint64_t watermark);

/* Auto-compaction before a seen-limit overflow. Keeps the newest
 * `seen_limit` entries if the watermark alone cannot free enough space. */
size_t enforce_seen_bound(AdmissionHeads& heads);

/* ===========================================================================
 * 2. Durable journal (plan §9 frontier is WAL-backed at phase boundaries,
 *    plan §11 exactly-once effect claims survive restart)
 * ========================================================================= */

struct EffectClaimKey {
    std::string session_id;
    std::string tool_use_id;
    uint64_t    slot = 0;
    std::string canonical() const;
    bool        operator<(const EffectClaimKey& other) const noexcept;
};

enum class EffectClaimVerdict : uint8_t { Won = 0, AlreadyClaimed, NoData };
const char* effect_claim_verdict_name(EffectClaimVerdict verdict) noexcept;

struct EffectClaimResult {
    EffectClaimVerdict verdict = EffectClaimVerdict::NoData;
    std::string        detail;
    std::string        claim_sha256; /* bound to the winning row */
};

/* SQLite (WAL) journal for the admission frontier, the durable admission
 * receipt chain and effect claims.
 *
 * Tables:
 *   admission_seen(issuer_id, issuer_seq, target_tick, PRIMARY KEY(...))
 *   admission_max_seq(issuer_id PRIMARY KEY, max_seq)
 *   admission_meta(key PRIMARY KEY, value)
 *   admission_effects(session_id, tool_use_id, slot, claim_sha256,
 *                     claimed_ns, PRIMARY KEY(session_id, tool_use_id, slot))
 *   admission_receipts(seq PRIMARY KEY, record_sha256 UNIQUE, ...)
 *
 * save/load are one transaction: a crash between phase boundaries leaves the
 * previous complete frontier, never a half-written one. A checkpoint writes
 * the post-admission frontier and its receipt record in the SAME transaction,
 * so a persisted frontier always has the receipt that explains it. */
class AdmissionJournal {
public:
    explicit AdmissionJournal(std::string db_path);
    ~AdmissionJournal();
    AdmissionJournal(const AdmissionJournal&)            = delete;
    AdmissionJournal& operator=(const AdmissionJournal&) = delete;

    bool open(std::string* err = nullptr);
    bool initialized() const noexcept;

    bool save_frontier(const AdmissionHeads& heads, std::string* err = nullptr);
    bool load_frontier(AdmissionHeads& heads, std::string* err = nullptr) const;

    /* Atomically persists the post-admission frontier AND the receipt record
     * that binds it (one SQLite transaction). On any failure nothing is
     * written and the caller must not commit the in-memory frontier. */
    bool save_checkpoint(const AdmissionHeads& heads,
                         const AdmissionReceipt& receipt,
                         std::string_view authority_sha256,
                         bool             sign_record,
                         std::string*     err = nullptr);

    /* Persists a receipt for a decision that did not move the frontier
     * (reject / duplicate / denied). One row, one transaction. */
    bool append_receipt(const AdmissionReceipt& receipt,
                        std::string_view authority_sha256,
                        bool             sign_record,
                        std::string*     err = nullptr);

    /* Rebuilds every receipt record from its columns, re-verifies the inner
     * receipt hash, the record hash and the prior-hash chain, and verifies
     * the operator HMAC when one is present (a missing key is reported as
     * NODATA, a bad MAC as RED). Never returns verified=true for a broken
     * chain. */
    ReceiptChainStatus verify_receipt_chain() const;

    uint64_t receipt_count() const;
    std::optional<AdmissionReceiptRecord> latest_receipt(std::string* err = nullptr) const;

    /* Durable exactly-once claim: INSERT .. ON CONFLICT DO NOTHING. Returns
     * Won only when this call inserted the row (changes() == 1). */
    EffectClaimResult claim_effect(const EffectClaimKey& key, std::string* err = nullptr);

    /* Number of durable executions for a key: 0 or 1. */
    uint64_t effect_executions(const EffectClaimKey& key, std::string* err = nullptr) const;

    const std::string& path() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/* Process-local effect table: the in-memory set is at-most-once per process;
 * when a journal is attached the durable claim is the authority and the
 * in-memory set is only a fast path. */
class EffectClaimTable {
public:
    EffectClaimTable() = default;
    explicit EffectClaimTable(std::shared_ptr<AdmissionJournal> journal);

    EffectClaimResult claim(const EffectClaimKey& key, std::string* err = nullptr);
    uint64_t          executions(const EffectClaimKey& key, std::string* err = nullptr) const;

private:
    std::shared_ptr<AdmissionJournal> journal_;
    std::set<EffectClaimKey>          claimed_;
};

/* ===========================================================================
 * 3. Capability mask + singleton authorities (plan §11, REQ-A02-09)
 * ========================================================================= */

enum class CapabilityBit : uint64_t {
    None           = 0,
    Read           = 1ull << 0,
    Write          = 1ull << 1,
    Execute        = 1ull << 2,
    LeaseMint      = 1ull << 3,
    ActuatorWrite  = 1ull << 4,
    EvidenceSeal   = 1ull << 5,
    StopAuthority  = 1ull << 6,
    AdmissionVeto  = 1ull << 7,
    Delegate       = 1ull << 8,
    Replay         = 1ull << 9,
    NetworkEgress  = 1ull << 10,
};

const char* capability_bit_name(CapabilityBit bit) noexcept;

struct CapabilityMask {
    uint64_t bits = 0;

    static CapabilityMask of(std::initializer_list<CapabilityBit> bits) noexcept;
    bool                  holds(CapabilityBit bit) const noexcept;
    bool                  holds_all(CapabilityMask required) const noexcept;
    CapabilityMask        intersect(CapabilityMask other) const noexcept;
    bool                  empty() const noexcept { return bits == 0; }
};

/* The one load-bearing rule: a child can never amplify.
 *   child(requested) = parent.bits & requested.bits */
CapabilityMask child_mask(CapabilityMask parent, CapabilityMask requested) noexcept;

enum class GrantVerdictCode : uint8_t {
    Granted = 0,
    Amplification,          /* requested holds a bit the parent lacks */
    GrantedOutsideRequested,/* granted holds a bit the child never requested */
};
const char* grant_verdict_code_name(GrantVerdictCode code) noexcept;

struct GrantVerdict {
    GrantVerdictCode code = GrantVerdictCode::Granted;
    std::string      detail;
    bool             granted() const noexcept { return code == GrantVerdictCode::Granted; }
};

/* Validates parent -> requested -> granted without mutating anything. */
GrantVerdict validate_grant(CapabilityMask parent,
                            CapabilityMask requested,
                            CapabilityMask granted) noexcept;

enum class SingletonAuthority : uint8_t {
    StopAuthority = 0,
    ActuatorBus,
    EvidenceSealer,
    AdmissionVeto,
    Count,
};
const char* singleton_authority_name(SingletonAuthority authority) noexcept;

enum class SingletonStatus : uint8_t {
    Held = 0,
    VacantDeclared,   /* explicitly declared vacant: a receipted choice */
    VacantUndeclared, /* nobody owns this and nobody said so: an error */
};

struct SingletonSlot {
    SingletonAuthority kind = SingletonAuthority::StopAuthority;
    SingletonStatus    status = SingletonStatus::VacantUndeclared;
    std::string        holder_id;
    std::string        vacancy_reason;
};

struct CapabilityManifest {
    std::string                       holder_id;
    std::string                       parent_id; /* empty = root */
    CapabilityMask                    requested;
    CapabilityMask                    granted;
    std::vector<SingletonAuthority>    singletons;
};

enum class RegistryCode : uint8_t {
    Ok = 0,
    DuplicateHolder,
    UnknownParent,
    Amplification,
    GrantedOutsideRequested,
    SingletonDualOwner,
    SingletonUndeclaredVacancy,
    SingletonUnknownHolder,
    InvalidManifest,
};
const char* registry_code_name(RegistryCode code) noexcept;

struct RegistryResult {
    RegistryCode code = RegistryCode::Ok;
    std::string  detail;
    bool         ok() const noexcept { return code == RegistryCode::Ok; }
};

/* One manifest registry per control plane. All grants are intersection-only
 * and every singleton has at most one holder. */
class CapabilityRegistry {
public:
    CapabilityRegistry();

    RegistryResult grant(const CapabilityManifest& manifest);
    RegistryResult claim_singleton(SingletonAuthority authority, std::string_view holder_id);
    RegistryResult release_singleton(SingletonAuthority authority, std::string_view holder_id);
    RegistryResult declare_vacancy(SingletonAuthority authority, std::string reason);

    SingletonSlot                   singleton(SingletonAuthority authority) const;
    std::optional<CapabilityMask>    mask_of(std::string_view holder_id) const;
    std::optional<std::string>       parent_of(std::string_view holder_id) const;
    size_t                          holder_count() const noexcept;
    std::string                     digest() const;
    /* Every singleton with no holder and no DECLARED vacancy. An empty result
     * means each authority is either held or receipted as vacant; a non-empty
     * one is an error (nobody owns it and nobody said so). */
    std::vector<RegistryResult>     audit() const;

    /* Static collision scan over a set of manifests: reports every singleton
     * claimed by two distinct holders and every amplification. */
    static std::vector<RegistryResult> detect_collisions(
        const std::vector<CapabilityManifest>& manifests);

private:
    struct Holder {
        std::string    holder_id;
        std::string    parent_id;
        CapabilityMask granted;
    };
    std::map<std::string, Holder>          holders_; /* sorted for determinism */
    std::map<SingletonAuthority, SingletonSlot> singletons_;
};

/* ===========================================================================
 * 4. Admission receipt (plan §13 INV-A02-3 subset: the admission decision is
 *    itself an event and replayable from the receipt)
 * ========================================================================= */

struct AdmissionReceipt {
    std::string schema = "cyber.admission.receipt.v1";
    std::string session_id;
    std::string issuer_id;
    std::string detail;
    uint64_t    issuer_seq           = 0;
    uint64_t    target_tick          = 0;
    uint8_t     kind                 = 0;
    uint16_t    reject               = 0; /* AdmissionReject discriminant */
    std::string payload_sha256;
    std::string frontier_sha256_before;
    std::string frontier_sha256_after;
    std::string ticket_sha256;
    std::string receipt_sha256;

    /* Canonical length-prefixed encoding; independent of field insertion
     * order and locale. */
    std::string canonical() const;
    /* SHA-256 over canonical(); equals receipt_sha256 when sealed. */
    std::string compute_sha256() const;
    bool        verify() const noexcept;
};

AdmissionReceipt make_admission_receipt(const AdmissionRequest& request,
                                        const AdmitResult& result,
                                        std::string_view frontier_sha256_before,
                                        std::string_view frontier_sha256_after);
bool             verify_admission_receipt(const AdmissionReceipt& receipt) noexcept;

/* ===========================================================================
 * 5. Durable admission receipt record (plan §9 frontier WAL-backed + §11
 *    signed authority path; plan §13 INV-A02-3 replay receipt subset)
 * ========================================================================= */

/* Signature disposition of one record. Empty HMAC is UNSIGNED (typed NODATA
 * at the chain level), never a silent pass: an operator key may legitimately
 * be absent on a worker host, but a present-and-wrong MAC is RED. */
enum class RecordSignature : uint8_t {
    Unsigned = 0,   /* no operator key was available when the record was made */
    Verified,       /* HMAC-SHA256 verified against the operator key */
    Tampered,       /* MAC present but does not verify: RED */
    KeyUnavailable, /* MAC present, key absent here: NODATA, not a pass */
    Malformed,
};
const char* record_signature_name(RecordSignature sig) noexcept;

/* One journaled admission decision.
 *
 * The inner AdmissionReceipt binds the decision (request identity, verdict,
 * frontier before/after, ticket). The record adds:
 *   - seq / prior_record_sha256: an append-only hash chain, so deleting or
 *     reordering a row breaks every later link;
 *   - authority_sha256: the admission_authority_digest() under which the
 *     decision was made;
 *   - an optional operator-key HMAC (auth_sign::SignedEnvelope fields) over
 *     payload(), giving authenticity on top of tamper-evidence.
 *
 * record_sha256 = SHA-256(canonical()) covers every field including the
 * signature; the signature itself is over payload() (which excludes the
 * signature fields and record_sha256), so there is no circular hash. */
struct AdmissionReceiptRecord {
    std::string      schema = "cyber.admission.receipt_record.v1";
    uint64_t         seq = 0;
    std::string      prior_record_sha256; /* empty only for seq 1 */
    std::string      authority_sha256;
    AdmissionReceipt receipt;
    /* Optional operator signature (auth_sign). hmac empty = unsigned. */
    std::string      key_id;
    std::string      hw_fingerprint;
    uint64_t         lamport_seq = 0;
    std::string      hmac_sha256_hex;
    std::string      record_sha256;

    /* Everything the signature covers, excluding signature fields and
     * record_sha256. */
    std::string payload() const;
    /* payload() + signature fields. */
    std::string canonical() const;
    std::string compute_sha256() const;
    /* record_sha256 matches AND the inner receipt verifies. */
    bool        verify() const noexcept;
};

RecordSignature verify_record_signature(const AdmissionReceiptRecord& record,
                                        std::string* detail = nullptr);

struct ReceiptChainStatus {
    bool        verified = false;
    uint64_t    records = 0;
    uint64_t    signed_records = 0;
    uint64_t    rejected_records = 0;
    std::string latest_record_sha256;
    std::string latest_receipt_sha256;
    std::string latest_authority_sha256;
    /* frontier_after of the newest ADMITTED record; empty when none. */
    std::string latest_frontier_sha256;
    /* "OK:..." | "RED:..." | "NODATA:..." - a typed verdict, never a bool
     * in prose. */
    std::string detail;
};

} // namespace cyber::admission
