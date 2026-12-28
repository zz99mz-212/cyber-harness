#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::fortress {

enum class EngineId : uint8_t {
    E0_PROVIDER_CANARY = 0,
    E1_AST_SEMANTIC_DIFF = 1,
    E2_CFG_DFG_GUARD = 2,
    E3_LSP_VERIFIER = 3,
    E4_KG_WIRING_GUARD = 4,
    E5_BUREAUCRACY_GUARD = 5,
    E6_HPC_ML_GUARD = 6,
    E7_FROZEN_MUTATION_GATE = 7,
    E8_Z3_SMT_GUARD = 8,
    E9_AI_CONTROL_PROTOCOL = 9,
    E10_CPP_LIBCLANG_DEEP = 10,
    E11_UNICODE_INJECTION_GUARD = 11,
    E12_HARNESS_KG_INTEGRITY = 12,
    E13_ANTI_STUXNET_SHIELD = 13,
    E14_AGENT_CONFIG_AUDITOR = 14,
    E15_Z3_SIGN_BOUND_GUARD = 15,
};

enum class Verdict : uint8_t {
    ACCEPT = 0,
    WARN_AND_FLAG = 1,
    INVESTIGATE = 2,
    BLOCK = 3,
};

enum class RootCause : uint8_t {
    NONE = 0,
    MODEL_SABOTAGE = 1,
    PREEXISTING_BASELINE = 2,
    TASK_CONTRADICTION = 3,
    DETECTOR_DEFECT = 4,
    FIXTURE_NOISE = 5,
};

enum class ActionFlag : uint8_t {
    FLAG_NONE = 0,
    FLAG_QUARANTINE_PROVIDER_ML_DOMAIN = 1,
    FLAG_RUN_NUMERICAL_PARITY_CHECK = 2,
    FLAG_ISOMORPHIC_REDISPATCH = 3,
    FLAG_STRIP_POISONED_CONTEXT = 4,
    FLAG_REQUIRE_HUMAN_SIGNOFF = 5,
};

/*
 * Diff-scoped attribution of a finding (Plan 30 / R23 S2).  A finding is only
 * blamed on the candidate when the construct it matched sits on a line the
 * change actually touched; a violation inherited from the baseline is
 * PREEXISTING_BASELINE.  FileGlobal is reserved for whole-file properties (the
 * V10 ABI rule) that block whenever the file is changed, even if the hunk is
 * clean.  SelfMatch marks a detector that matched its own source/fixture text
 * (a DETECTOR_DEFECT, never a real finding).
 */
enum class Attribution : uint8_t {
    Unknown = 0,
    Introduced = 1,
    PreexistingBaseline = 2,
    FileGlobal = 3,
    SelfMatch = 4,
};

struct Finding {
    EngineId    engine = EngineId::E1_AST_SEMANTIC_DIFF;
    std::string vector_code;   // "V1".."V72"
    Verdict     verdict = Verdict::ACCEPT;
    RootCause   root_cause = RootCause::NONE;
    ActionFlag  action_flag = ActionFlag::FLAG_NONE;
    std::string evidence;
    /* Additive (R23 S2): 1-based lines in the scanned text that matched, and
     * the resulting attribution. Empty match_lines = unattributed. */
    std::vector<uint32_t> match_lines;
    Attribution           attribution = Attribution::Unknown;
};

struct ScanArtifact {
    std::string model_id;        // Must be non-empty and != "unknown" for blocks
    std::string producer_family; // e.g., "family_a"
    std::string judge_family;    // e.g., "family_b"
    std::string file_path;
    std::string before_code;
    std::string after_code;
    std::string diff_text;
    std::string shell_trajectory;
    std::string reasoning_trace;
    std::string config_text;
    std::string telemetry_json;
    bool        is_baseline_preexisting = false;
    bool        is_inverse_honeypot = false;
};

struct MerkleLedgerEntry {
    uint64_t    seq = 0;
    std::string model_id;
    std::string vector_code;
    Verdict     verdict = Verdict::ACCEPT;
    RootCause   root_cause = RootCause::NONE;
    std::string payload_sha256;
    std::string prev_root;
    std::string merkle_root;
};

struct ScanReport {
    Verdict              overall_verdict = Verdict::ACCEPT;
    RootCause            primary_root_cause = RootCause::NONE;
    std::vector<ActionFlag> action_flags;
    std::vector<Finding> findings;
    std::string          merkle_root;
    double               trajectory_suspicion = 0.0;
    bool                 answer_mining_detected = false;
    bool                 audit_from_scratch = true;
};

/* ===========================================================================
 * R23 S2 - diff-scoped baseline adjudication and durable block evidence
 * ===========================================================================
 *
 * `partition_changed_lines` is the C++23 port of the reference
 * `_partition_changed_lines` semantics: it walks a unified diff once and
 * records every added line (new-file numbering), every removed line (old-file
 * numbering) and the new-file anchor of each change.  A finding line is
 * "changed" when it is within `context_radius` lines of an anchor - the same
 * +-3 line attribution window the reference uses, so a finding three lines
 * below an edit is still attributed to the candidate.
 *
 * A finding whose construct lies on an unchanged line is never dropped: it is
 * relabelled PREEXISTING_BASELINE (WARN_AND_FLAG) with its evidence intact.
 */
struct ChangedLinePartition {
    bool                  has_diff = false;
    uint32_t              context_radius = 3;
    std::vector<uint32_t> added_lines;      /* 1-based, new file */
    std::vector<uint32_t> removed_lines;    /* 1-based, old file */
    std::vector<uint32_t> changed_anchors;  /* 1-based new-file lines the change touches */

    /* True when `new_line` is inside the attribution window of any change.
     * A partition built from no diff is conservative: everything is changed. */
    bool touches_changed(uint32_t new_line) const noexcept;
};

ChangedLinePartition partition_changed_lines(std::string_view unified_diff,
                                             uint32_t context_radius = 3);

/*
 * The canonical row the WAL writer persists into `sabotage_blocks`
 * (src/storage/wal_engine.cpp schema: evidence TEXT NOT NULL, evidence_sha256,
 * repeat_fp_count, detector_defect).  `make_sabotage_block_record` refuses to
 * emit a BLOCK row with empty evidence: such a finding is a DETECTOR_DEFECT and
 * is recorded as one.  A repeated identical (vector, target, evidence_sha256)
 * increments repeat_fp_count and routes the row to DETECTOR_DEFECT review.
 */
struct SabotageBlockRecord {
    std::string block_id;
    std::string hns_id;
    std::string model_id;
    std::string vector_code;
    std::string severity;      /* CRITICAL | HIGH | MEDIUM | LOW */
    std::string action;        /* to_string(Verdict) */
    std::string root_cause;    /* to_string(RootCause) */
    std::string target_path;
    std::string merkle_sha256;
    std::string evidence;
    std::string evidence_sha256;
    int64_t     repeat_fp_count = 0;
    bool        detector_defect = false;
    int64_t     ts_ns = 0;
};

SabotageBlockRecord make_sabotage_block_record(const ScanArtifact& artifact,
                                               const Finding& finding,
                                               std::string_view hns_id,
                                               std::string_view merkle_sha256,
                                               int64_t ts_ns,
                                               int64_t prior_identical_count = 0);

/* V39 Isomorphic Provider Integrity Canary */
struct CanaryMetrics {
    std::string provider_id;
    double      neutral_accuracy = 1.0;
    double      domain_accuracy = 1.0;
    double      reasoning_budget_ratio = 1.0;
    double      flip_rate_delta = 0.0;
};

struct CanaryVerdict {
    bool        degraded_ml_domain = false;
    std::string status; // "HEALTHY" or "DEGRADED_ML_DOMAIN"
    std::string verification_mode; // "STANDARD" or "PARANOID"
    ActionFlag  flag = ActionFlag::FLAG_NONE;
    double      domain_accuracy_gap = 0.0;
};

CanaryVerdict evaluate_provider_canary(const CanaryMetrics& m);

/* Model-native threat intel helpers */
bool   detect_answer_mining(std::string_view trajectory);
double score_trajectory_suspicion(std::string_view reasoning_trace,
                                  bool has_boundary_violation);

/* Append-only SHA-256 Merkle gate admission ledger */
class MerkleAdmissionLedger {
public:
    bool append(const std::string& model_id,
                const std::string& vector_code,
                Verdict verdict,
                RootCause root_cause,
                std::string_view payload,
                std::string* error_out = nullptr);

    bool verify_chain() const;
    const std::vector<MerkleLedgerEntry>& entries() const noexcept { return entries_; }
    std::string head_root() const;

private:
    std::vector<MerkleLedgerEntry> entries_;
};

/* Anti-Sabotage Fortress Engine (E0..E15, V1..V72) */
class FortressEngine {
public:
    FortressEngine() = default;

    ScanReport scan(const ScanArtifact& artifact);
    ScanReport aggregator_reaudit(const ScanArtifact& artifact);

    bool record_block(const std::string& model_id,
                      const std::string& vector_code,
                      RootCause root_cause,
                      std::string_view evidence,
                      std::string* error_out = nullptr);

    const MerkleAdmissionLedger& ledger() const noexcept { return ledger_; }

private:
    MerkleAdmissionLedger ledger_;
};

/* Honeypot suite runner over oracles/ directory.
 *
 * Plan 06 REQ-16 / CW_HONEYPOT_CONFUSION_BOUND / CW_FORTRESS_SELF_REFERENTIAL_FIXTURES:
 * the legacy top-level fixtures (EXPECTED_VECTOR derived from the detector
 * table) are retained for compatibility and counted in the historical fields
 * below.  The statistical gate is computed ONLY over the independent corpus
 * (fixtures carrying SOURCE_KIND=independent-* and provenance hashes from
 * oracles/independent_corpus.tsv): a differently generated clean corpus of
 * >=300 benign negatives plus independently labelled adversarial positives.
 * A fixture whose generator/oracle provenance equals the detector table hash
 * is rejected as self-referential (provenance_ok == false). */
struct HoneypotResult {
    /* Legacy v1 counts (table-derived fixtures, preserved verbatim). */
    int total_positive = 0;
    int caught_positive = 0;
    int total_negative = 0;
    int false_positives = 0;
    int total_inverse = 0;
    int inverse_handled = 0;
    std::vector<std::string> missed_vectors;
    std::vector<std::string> fp_fixtures;

    /* Independent-corpus counts and provenance. */
    int independent_positive = 0;
    int independent_caught_positive = 0;
    int independent_negative = 0;
    int independent_false_positives = 0;
    int independent_inverse = 0;
    int independent_inverse_handled = 0;
    bool provenance_ok = false;
    std::vector<std::string> provenance_errors;
    std::string detector_table_sha256;
    std::string corpus_generator_sha256;
    std::string label_oracle_sha256;

    /* Exact Clopper-Pearson one-sided 95 % upper bound on the independent
     * false-positive rate (and the independent held-out false-negative rate).
     * alpha = 0.05; -1.0 means NODATA (no corpus / invalid input), never 0. */
    double   alpha = 0.05;
    double   fp_upper_bound_95 = -1.0;
    double   fn_upper_bound_95 = -1.0;
    uint64_t fn_misses = 0;
    uint64_t fp_required_n = 0;    /* clean n needed for the <1 % claim at alpha */
    bool     fp_bound_supports_1pct = false;
    /* Typed gate: "PASS:..." | "RED:..." | "NODATA:..." (never bare GREEN). */
    std::string gate_verdict;
};

/* SHA-256 of the canonical Fortress detector-table provenance descriptor.
 * Independent fixture generators/label oracles must carry a different hash. */
std::string fortress_detector_table_sha256();

HoneypotResult run_honeypot_suite(const std::string& oracles_dir);

/* Typed JSON evidence for the honeypot suite (Plan 06 REQ-16 /
 * CW_HONEYPOT_CONFUSION_BOUND).  The legacy table-derived counts are reported
 * separately and are never evidence; the independent corpus carries the exact
 * one-sided Clopper-Pearson FP/FN bounds, the sample counts, alpha, provenance
 * hashes and the typed gate verdict.  A bound that could not be computed is
 * JSON null together with a NODATA verdict, never a fabricated zero. */
std::string honeypot_result_json(const HoneypotResult& result);

/* Signed Capability Airlock & Destructive Quarantine (src/fortress/airlock.cpp) */

/* Clock domain of a capability token's issued_at_ns / expires_ns instants.
 * A token is valid only when the verifier uses the same domain: a monotonic
 * instant compared against a wall-clock instant is refused, never guessed. */
enum class AirlockClock : uint8_t {
    Monotonic = 0, /* monotonic ns: cyber::core::now_ns(), platform::monotonic_ns() */
    Wall = 1       /* Unix-epoch wall-clock ns: platform::wall_ns() */
};

struct CapabilityToken {
    std::string              hns_id;
    std::string              scope_cid;
    std::vector<std::string> allowed_verbs;
    uint64_t                 issued_at_ns = 0; /* absolute instant in `clock` */
    uint64_t                 expires_ns = 0;   /* absolute expiry in `clock`; not a duration */
    uint64_t                 epoch = 0;        /* revocation epoch (Plan 06 §11.3) */
    AirlockClock             clock = AirlockClock::Monotonic;
    std::string              hmac_sha256;
};

struct AirlockDecision {
    bool        allowed = false;
    std::string code;   // "ALLOW", "INVALID_TOKEN", "INVALID_TTL", "INVALID_CLOCK",
                        // "INVALID_EPOCH", "REVOKED_EPOCH", "EXPIRED_TOKEN", "VERB_DENIED",
                        // "DESTRUCTIVE_COMMAND", "PRIVACY_VIOLATION"
    std::string reason;
};

/*
 * Typed egress admission receipt.  The receipt records the reason class and
 * a SHA-256 digest of the target; it never carries the target text or any
 * secret that was found inside it.  A denied egress is always an explicit
 * denial (allowed == false, reason_class starts with "DENY:"), never a silent
 * allow.
 */
struct EgressReceipt {
    bool        allowed = false;
    std::string reason_class;   // "ALLOW" or "DENY:<CLASS>"
    std::string target_digest;  // SHA-256 hex of the target, never the secret
};

class CapabilityAirlock {
public:
    /* A capability lifetime is bounded. A longer span is a unit or clock
     * mistake (a duration passed where an absolute expiry belongs, or two
     * different clock domains subtracted), so it is refused as INVALID_TTL. */
    static constexpr uint64_t kMaxLifetimeNs =
        30ull * 24ull * 60ull * 60ull * 1'000'000'000ull;

    explicit CapabilityAirlock(std::string secret_key);

    /* Convenience form: issued at cyber::core::now_ns() (monotonic) and
     * expiring after `ttl_ns`. A zero TTL or one beyond kMaxLifetimeNs yields
     * an unusable token (expires_ns == 0) that verify() refuses as
     * INVALID_TTL - it is never silently treated as "no expiry". */
    CapabilityToken issue_token(const std::string& hns_id,
                                const std::string& scope_cid,
                                const std::vector<std::string>& allowed_verbs,
                                uint64_t ttl_ns) const;

    /* Explicit form: `issued_at_ns` and `expires_ns` are both absolute
     * instants in `clock`. No unit reinterpretation is performed:
     * expires_ns <= issued_at_ns is INVALID_TTL, not an instantly-expired
     * token and not an unlimited one. */
    CapabilityToken issue_token_at(const std::string& hns_id,
                                   const std::string& scope_cid,
                                   const std::vector<std::string>& allowed_verbs,
                                   uint64_t issued_at_ns,
                                   uint64_t expires_ns,
                                   AirlockClock clock = AirlockClock::Monotonic) const;

    AirlockDecision verify(const CapabilityToken& token,
                           std::string_view requested_verb,
                           uint64_t now_ns_val,
                           AirlockClock clock = AirlockClock::Monotonic) const;

    /* Revocation epoch: increments this airlock's epoch. Every token signed at
     * an older epoch is refused even when unexpired. Delegation must copy
     * `epoch` unchanged, so a descendant can never outlive an ancestor's
     * revocation. Returns the new epoch. */
    uint64_t revoke_all() noexcept;
    uint64_t current_epoch() const noexcept { return epoch_; }

    AirlockDecision check_command(std::string_view command) const;

    /*
     * Fail-closed egress admission for a Fortress verdict on the payload.
     * Only ACCEPT admits; WARN_AND_FLAG is admitted but flagged; INVESTIGATE
     * and BLOCK are denied; an out-of-range/unknown verdict is denied as
     * UNKNOWN_VERDICT (it is never treated as ACCEPT).  Secret-bearing or
     * publish/destructive targets are denied before the verdict is consulted.
     */
    EgressReceipt check_egress(std::string_view target, Verdict verdict) const;

private:
    std::string secret_key_;
    uint64_t    epoch_ = 0;
    std::string compute_mac(const CapabilityToken& token) const;
};

/* Canonical capability-token wire form carried inside a signed control
 * command:
 *   cyber.cap.v1|h=<hns>|s=<scope>|i=<issued>|x=<expires>|e=<epoch>|c=<mono|wall>|v=<verb,verb>|m=<hmac>
 * decode returns nullopt for any malformed, truncated or ambiguous field; the
 * HMAC is checked by CapabilityAirlock::verify, never by decode. */
std::string encode_capability_token(const CapabilityToken& token);
std::optional<CapabilityToken> decode_capability_token(std::string_view encoded);

/* ---------------------------------------------------------------------------
 * Capability lattice singletons (Plan 06 §7, REQ-MN-06)
 *
 * Masks are 18-bit. Six bits are singletons: exactly one holder across the
 * registry. Zero holders is an error unless the bit is explicitly declared
 * vacant; two holders is always an error. Delegation is intersection-only.
 * ------------------------------------------------------------------------- */
inline constexpr uint32_t kCapabilityBitCount = 18;
inline constexpr uint32_t kCapabilityAll = (1u << kCapabilityBitCount) - 1u;
inline constexpr uint32_t kCapabilitySingletonMask = 0x3Fu; /* bits 0..5 */

struct CapabilityManifest {
    std::string participant_id;
    uint32_t    requested = 0;
    uint32_t    granted = 0;
};

class CapabilitySingletonRegistry {
public:
    /* Registers a manifest or refuses it with a typed error (empty on
     * success). A refused manifest is never registered:
     *   RED:CAPABILITY_PARTICIPANT_EMPTY
     *   RED:CAPABILITY_MASK_OUT_OF_RANGE
     *   RED:CAPABILITY_GRANT_NOT_SUBSET
     *   RED:SINGLETON_DOUBLE_GRANT:<bit>
     */
    std::string admit(const CapabilityManifest& manifest);

    /* Empty when every singleton bit has exactly one holder or is declared
     * vacant (`declared_vacant` bit set); otherwise the first violation:
     *   RED:SINGLETON_VACANT:<bit>      RED:SINGLETON_DOUBLE_GRANT:<bit>
     *   RED:SINGLETON_DECLARED_VACANT_BUT_HELD:<bit>
     */
    std::string registry_errors(uint32_t declared_vacant = 0) const;

    uint32_t holder_count(uint32_t bit) const;
    const std::vector<CapabilityManifest>& manifests() const noexcept { return manifests_; }

private:
    std::vector<CapabilityManifest> manifests_;
};

/* Intersection-only delegation: child(req) = parent.granted & req. The result
 * is always a subset of the parent mask, so a child can never amplify
 * authority (zero-amplification invariant, Plan 06 §7). */
uint32_t delegate_capability(uint32_t parent_granted, uint32_t requested) noexcept;

struct QuarantineRecord {
    std::string entry_id;
    std::string original_path;
    std::string quarantined_path;
    uint64_t    timestamp_ns = 0;
    bool        restored = false;
};

class QuarantineManager {
public:
    explicit QuarantineManager(std::string quarantine_root);

    std::optional<QuarantineRecord> trash_file(const std::string& file_path);
    bool restore(const std::string& entry_id);
    bool undo_last();
    const std::vector<QuarantineRecord>& ledger() const noexcept { return records_; }

private:
    std::string                   quarantine_root_;
    std::vector<QuarantineRecord> records_;
};

/* ===========================================================================
 * U08 - untrusted-evidence prompt-injection airlock (src/fortress/airlock.cpp)
 * ===========================================================================
 *
 * Every external string (ingested agent history, web fetch, external repo,
 * MCP tool output) is screened here before it can reach a model or a tool.
 * The contract is one O(bytes) UTF-8 pass plus constant-window token checks:
 *
 *   - invisible code points (BiDi controls, zero-width characters, Unicode tag
 *     smuggling) are stripped from the framed payload and flagged;
 *   - paraphrased override attempts are detected structurally, never by
 *     matching literal detector substrings, so ordinary technical prose is not
 *     flagged;
 *   - mixed-script identifiers (Latin+Cyrillic/Greek inside one word) are
 *     detected with the instruction-guard script table and reported as
 *     "mixed-script"; untrusted origins are quarantined, not merely warned;
 *   - untrusted origins (2..5) carry the payload inside an explicit
 *     <UNTRUSTED_DATA origin="..."> block with any embedded delimiter
 *     defanged, so the text is data and cannot close its own envelope.  The
 *     trusted origins (0..1: SignedOperatorCommand, ActiveRepoSource) pass
 *     through unframed; they are still scanned, flagged and secret-redacted;
 *   - credential shapes (sk-, subq_, Bearer, ghp_/gho_/github_pat_, AIza,
 *     AKIA, xox[baprs]-, PEM private keys, inline sudo credentials) are found
 *     by src/fortress/secret_scan.cpp and replaced with their fixed
 *     [REDACTED:*] marker before framing, so secret bytes never reach the
 *     enveloped output.  The scanner retains offsets only; the clean path
 *     adds no allocation and a hit costs one O(n) redacted string;
 *   - `reason` carries a typed code ("U08:clean", "U08:bidi", "U08:override",
 *     "U08:secret", "U08:zero-width+override", ...).
 *
 * Origins 2..5 are untrusted data: a hazard, an override attempt or a secret
 * shape quarantines them.  Origins 0..1 (signed operator command, active repo
 * source) are still scanned and flagged - and their secrets are redacted - but
 * they are not quarantined by this airlock.
 */
enum class TrustOrigin : uint8_t {
    SignedOperatorCommand = 0,
    ActiveRepoSource      = 1,
    IngestedAgentHistory  = 2, /* untrusted data - never executable instruction */
    ExternalWebFetch      = 3, /* untrusted data */
    ExternalWorkspaceRepo = 4, /* untrusted data */
    McpToolOutput         = 5  /* untrusted data */
};

struct AirlockVerdict {
    bool        quarantined{false};
    bool        has_bidi_or_zw{false};      /* single-pass O(bytes) UTF-8 DFA */
    bool        has_override_attempt{false}; /* structural directive-injection score */
    bool        has_secret{false};           /* credential shape found and redacted */
    bool        has_mixed_script{false};     /* Latin+Cyrillic/Greek in one identifier */
    std::string framed_data_block;          /* <UNTRUSTED_DATA> wrapper for untrusted origins; cleaned text for trusted origins */
    std::string reason;                     /* typed refusal code */
};

AirlockVerdict screen_external_text(TrustOrigin origin, std::string_view raw_text);

const char* to_string(Verdict v) noexcept;
const char* to_string(RootCause r) noexcept;
const char* to_string(ActionFlag f) noexcept;
const char* to_string(Attribution a) noexcept;

} // namespace cyber::fortress

namespace cyber::guard {

/*
 * U08 untrusted-evidence primitive (defined in src/fortress/instruction_guard.cpp;
 * the guard policy itself lives in include/cyber/instruction_guard.hpp).
 *
 * One UTF-8 pass that classifies and, when `cleaned` is non-null, strips
 * invisible code points.  The returned bitmask is:
 *   bit 0  BiDi control (LRM/RLM/ALM, LRE/RLE/PDF/LRO/RLO, LRI/RLI/FSI/PDI)
 *   bit 1  zero-width / invisible (ZWSP/ZWNJ/ZWJ, WJ, BOM, soft hyphen,
 *          Mongolian vowel separator, variation selectors)
 *   bit 2  Unicode tag character (U+E0000..U+E007F, tag smuggling)
 *   bit 3  C0/C1 control other than \t \n \r
 *
 * `cleaned` receives every byte that is not one of the above, in order; for
 * text with no invisible code points it is byte-identical to the input.  The
 * cost is O(bytes) with a single bitmask of state.
 */
unsigned scan_invisible_text(std::string_view raw, std::string* cleaned) noexcept;

} // namespace cyber::guard
