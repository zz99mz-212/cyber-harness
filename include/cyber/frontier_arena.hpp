#pragma once

/*
 * FrontierArena - Zero-Quarantine experimental arena (Plan 31 §0.2, §6,
 * §14.2, Appendix O.1; REQ-31-31).
 *
 * Replaces static intellectual quarantine with a receipt-backed empirical
 * lifecycle:
 *
 *   EXP_CANDIDATE --promote--> PROD_FRONTIER   beat matched control by SESOI
 *   EXP_CANDIDATE --mutate---> MUTATE_NEXT     tie/trail/failed gate (never banned)
 *
 * Every engine is a deterministic classical CPU-native algorithm.  A trial
 * receipt always tags
 *   "execution_class": "classical_cpu_deterministic"
 *   "no_quantum_speedup_claimed": true
 * A non-classical tag is retained in the registry (nothing is censored) but the
 * decision is always MUTATE_NEXT with RED:invalid-execution-class-tag.
 *
 * Registration is hook-based on purpose: sibling engine lanes own their own
 * frontier_<engine>.hpp files and register an ArenaEngineHooks table here
 * without this header including their headers.
 *
 * Honesty rules:
 *   - a gate is a real AND of the engine's claim and the arena-supplied
 *     independent hook; an engine can never self-certify;
 *   - a negative receipt is preserved with its exact reason;
 *   - a missing hook or an unknown engine is typed NODATA, never a pass;
 *   - receipts are content-addressed: the same trial + decision always hashes
 *     to the same SHA-256;
 *   - a mutation is lineaged to its actual source ansatz: an unknown or
 *     absent parent is typed NODATA:mutate-parent-absent and is never
 *     silently re-rooted (only an explicit new-root request creates a root);
 *   - a lineage is a real root->leaf chain, cycle-refusing and depth-bounded.
 */

#include "cyber/experiment_receipt.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::frontier {

/* The only execution class that may ever promote (Plan 31 §0.2 rule 2). */
inline constexpr char kClassicalCpuDeterministic[] = "classical_cpu_deterministic";

/* Literal honesty tag carried by every frontier registration and trial: the
 * execution is classical CPU code and no quantum speedup is claimed (Plan 14
 * honesty contract; CW_A14_08 requires the literal negation in every
 * mechanism receipt). */
inline constexpr char kNoQuantumSpeedupClaimed[] = "no_quantum_speedup_claimed";
inline constexpr char kClassicalOnlyTag[] =
    "classical_cpu_deterministic:no_quantum_speedup_claimed";

enum class ArenaStatus : uint8_t {
    ExpCandidate = 0, /* reopened, active in matched-control evaluation */
    ProdFrontier = 1, /* beat matched control >= SESOI, all gates green */
    MutateNext   = 2, /* trailing/tied/failed; archived for W6/W22 mutation */
};

const char* arena_status_name(ArenaStatus status) noexcept;

/* Matched-budget configuration handed to an engine's hooks.  The SESOI is
 * pre-registered here, not chosen by the engine after seeing the data. */
struct ArenaTrialConfig {
    std::string matched_control_id;
    uint64_t    seed = 0;
    uint64_t    matched_flops = 0;
    uint64_t    matched_bytes = 0;
    double      sesoi = 0.05;
};

/* One engine trial.  The four gate booleans are claims: for registered
 * engines the arena ANDs the oracle/null claims with the independent hooks. */
struct ArenaTrialResult {
    std::string engine_id;           /* "E01".."E12" (or a lane-local id) */
    std::string matched_control_id;
    bool        scalar_oracle_ok{false};
    bool        null_ablation_ok{false};
    bool        sanitizer_clean{false};
    double      effect_vs_control{0.0};
    double      sesoi_threshold{0.05};
    double      tost_p_value{1.0};
    std::string execution_class{kClassicalCpuDeterministic};
    /* Descriptive honesty tag.  It is deliberately NOT part of the receipt
     * payload (execution_class is), so the content address of an existing
     * trial is unchanged.  classical_only() is true only when the execution
     * class and this tag agree. */
    std::string classical_only_tag{kClassicalOnlyTag};
    /* Typed absence of a runnable trial ("NODATA:<reason>").  When non-empty
     * run_registered() refuses to record a receipt and returns this reason:
     * a missing implementation/control is never a bare pass. */
    std::string nodata;
    /* For subordinate heuristics (NB-OF / PSL advisory): the exact-H1 gate
     * verdict(s) observed in this trial, e.g. "REFUSE:sheaf-h1" and/or
     * "OK:exact-h1-zero" joined by "+".  Empty when not applicable. */
    std::string subordination;
    /* Pre-registered kill line for this trial, or empty (the shared receipt
     * derives its SESOI kill line when this is empty). */
    std::string kill_line;

    bool classical_only() const noexcept {
        return execution_class == kClassicalCpuDeterministic &&
               classical_only_tag == kClassicalOnlyTag;
    }
};

struct ArenaDecision {
    ArenaStatus next_status{ArenaStatus::ExpCandidate};
    std::string reason;
};

/*
 * The promotion/mutation rule (Appendix O.1), in this exact order:
 *   1. execution_class != "classical_cpu_deterministic"
 *        -> MUTATE_NEXT, "MUTATE_NEXT:RED:invalid-execution-class-tag"
 *   2. any of oracle/null/sanitizer failed
 *        -> MUTATE_NEXT, "MUTATE_NEXT:failed-oracle-or-null-or-sanitizer"
 *   3. effect/sesoi/p not finite, sesoi <= 0, or p outside [0,1]
 *        -> MUTATE_NEXT, "MUTATE_NEXT:invalid-trial-nodata"
 *   4. effect >= sesoi && p <= 0.05
 *        -> PROD_FRONTIER, "PROMOTED:beat-matched-control-by-sesoi"
 *   5. otherwise
 *        -> MUTATE_NEXT, "MUTATE_NEXT:did-not-clear-sesoi-evolve-ansatz"
 */
ArenaDecision evaluate_frontier_promotion(const ArenaTrialResult& trial);

/* ------------------------------------------------------------------ */
/* FrontierIdeation-style matched-control TOST helper                  */
/* ------------------------------------------------------------------ */

/*
 * Paired matched-control outcome for candidate - control.
 *
 *   effect          mean paired difference
 *   p_superiority   one-sided p for H0: effect <= +SESOI (the promotion test)
 *   p_equivalence   TOST p = max(p_lower, p_upper) for equivalence within
 *                   +/-SESOI at alpha
 *   clears_sesoi    effect >= SESOI && p_superiority <= alpha
 *   equivalent      TOST says the effect is inside the SESOI margin
 *
 * valid == false is NODATA (n < 2, non-finite input, SESOI <= 0, bad alpha).
 */
struct MatchedControlTost {
    bool   valid = false;
    bool   clears_sesoi = false;
    bool   equivalent = false;
    double sesoi = 0.0;
    double effect = 0.0;
    double p_superiority = 1.0;
    double p_equivalence = 1.0;
    double ci_lo = 0.0;
    double ci_hi = 0.0;
};

MatchedControlTost matched_control_tost(const double* candidate,
                                        const double* control,
                                        std::size_t n,
                                        double sesoi,
                                        double alpha = 0.05);

MatchedControlTost matched_control_tost(const std::vector<double>& candidate,
                                        const std::vector<double>& control,
                                        double sesoi,
                                        double alpha = 0.05);

/* Build a trial from a matched-control TOST outcome.  The TOST superiority
 * p-value is the trial's tost_p_value; the promotion rule then re-checks it. */
ArenaTrialResult make_trial_from_tost(std::string engine_id,
                                      std::string matched_control_id,
                                      const MatchedControlTost& tost,
                                      bool scalar_oracle_ok,
                                      bool null_ablation_ok,
                                      bool sanitizer_clean,
                                      std::string execution_class =
                                          std::string(kClassicalCpuDeterministic));

/* ------------------------------------------------------------------ */
/* Hook-based engine registration                                      */
/* ------------------------------------------------------------------ */

/*
 * A sibling engine lane fills this table in its own translation unit.  Any
 * null function pointer is a typed absence ("no such hook"), never a pass.
 * `execution_class` is the registration's declaration; a non-classical
 * declaration can never promote even if a trial claims otherwise.
 */
struct ArenaEngineHooks {
    std::string engine_id;
    std::string engine_name;
    std::string mathematical_family;
    std::string matched_control_id;
    std::string execution_class{kClassicalCpuDeterministic};

    void* (*create)(const ArenaTrialConfig& config) = nullptr;
    void  (*destroy)(void* state) = nullptr;
    ArenaTrialResult (*run_trial)(void* state, const ArenaTrialConfig& config) = nullptr;
    /* Independent scalar oracle: true only on parity with the engine's
     * separate scalar/reference formulation. */
    bool (*scalar_oracle)(void* state) = nullptr;
    /* Null-ablation cut-wire: true only when destroying the mechanism erases
     * the claimed effect (the null behaves as expected). */
    bool (*null_ablation)(void* state) = nullptr;

    /* Catalog provenance (Plan 14 engine register).  Empty is typed absence,
     * never "unknown but fine". */
    std::string module_header; /* include path, e.g. cyber/frontier_hopf.hpp */
    std::string test_binary;   /* e.g. test_frontier_hopf */
    /* Pre-registered SESOI for this engine's matched control.  Empty means
     * none is pre-registered; a runtime ArenaTrialConfig value still applies
     * but is not a pre-registration. */
    std::optional<double> sesoi;
};

/* ------------------------------------------------------------------ */
/* Plan 14 engine catalog                                              */
/* ------------------------------------------------------------------ */

class FrontierArena;

/* One catalog row for a frontier engine module.  Every field is either the
 * real value or a typed "NODATA:<reason>" string (or an empty optional with a
 * typed reason): no control, effect size or hook is ever invented. */
struct FrontierEngineRegistration {
    std::string engine_id;
    std::string engine_name;
    std::string mathematical_family;
    std::string module_header; /* include path */
    std::string test_binary;   /* registered test binary, or NODATA:<reason> */
    std::string execution_class{kClassicalCpuDeterministic};
    bool        no_quantum_speedup_claimed{true};

    std::string matched_control_id; /* real control, or NODATA:<reason> */
    std::optional<double> sesoi;
    std::string sesoi_source; /* "arena-config-default" or NODATA:<reason> */
    std::string module_self_check; /* function name, or NODATA:<reason> */

    bool        runnable{false};
    bool        scalar_oracle_available{false};
    std::string scalar_oracle_nodata;
    bool        null_ablation_available{false};
    std::string null_ablation_nodata;
    std::string hooks_nodata; /* NODATA:<reason> when !runnable */

    /* Filled only by FrontierArena::list_registered_engines(). */
    std::size_t recorded_trials{0};
    std::string status; /* "UNEVALUATED" or an ArenaStatus name */

    std::string to_json() const;
};

/* One typed gap in a registration audit.  detail starts with "NODATA:"
 * (absence) or "RED:" (contradiction). */
struct FrontierRegistrationGap {
    std::string engine_id;
    std::string field;
    std::string detail;

    std::string to_json() const;
};

/* Audit result.  ok() is STRICT: every engine must be fully runnable with a
 * matched control, a SESOI and independent oracle/null hooks.  A catalog of
 * metadata-only engines is therefore not ok - it is honestly incomplete. */
struct FrontierRegistrationReport {
    std::size_t engines = 0;
    std::size_t complete = 0;
    std::size_t metadata_only = 0;
    std::vector<FrontierRegistrationGap> gaps;

    bool ok() const noexcept { return engines > 0 && gaps.empty(); }
    std::string to_json() const;
};

/* The complete Plan 14 frontier engine catalog in a fixed deterministic
 * order: runnable engines in their built-in registration order, then every
 * remaining module by include path. */
const std::vector<FrontierEngineRegistration>& frontier_engine_catalog();

/* nullptr for an unknown id (never a fabricated row). */
const FrontierEngineRegistration* find_frontier_engine(std::string_view engine_id);

/* Registers every catalog engine.  Engines with real hooks become runnable;
 * the rest are metadata-only registrations whose run_registered() is
 * NODATA:no-run-trial-hook, never a pass.  Returns the number newly registered
 * (0 when the arena already has every id). */
std::size_t register_frontier_engine_catalog(FrontierArena& arena);

/* Deterministic null-result record for an engine with no runnable trial.
 * A runnable engine is the typed refusal "NODATA:engine-is-runnable" and an
 * unknown id is "NODATA:engine-not-in-catalog" - neither ever fabricates a
 * trial.  The returned trial has every gate claim false and non-finite
 * effect/SESOI/p, so its derived decision can only be MUTATE_NEXT. */
struct FrontierEngineNullRecord {
    std::string engine_id;
    std::string nodata; /* always NODATA:<reason> */
    ArenaTrialResult trial;
    ArenaDecision decision;

    std::string to_json() const;
};
std::expected<FrontierEngineNullRecord, std::string> frontier_engine_null_record(
    std::string_view engine_id);

/* Metadata audit of the static catalog (independent of any arena). */
FrontierRegistrationReport verify_frontier_engine_catalog();

/* ------------------------------------------------------------------ */
/* Ansatz lineage                                                      */
/* ------------------------------------------------------------------ */

/* Fixed capacities: lineage memory is bounded and deterministic.  Adding an
 * ansatz past the cap is a typed NODATA, never an eviction (an evicted
 * ancestor would fabricate a root). */
inline constexpr std::size_t kMaxAnsatzNodes = 4096;
inline constexpr uint32_t kMaxLineageDepth = 64;

/* Lineage carried by one receipt.  `recorded == false` is a pre-lineage
 * receipt (schema v1): its parent is typed absent by every query, never
 * synthesised as a root. */
struct ArenaReceiptLineage {
    bool        recorded = false;
    bool        is_root = false;
    uint32_t    generation = 0;
    std::string ansatz_id;
    std::string parent_ansatz_id; /* empty only for an explicit root */
};

/* ------------------------------------------------------------------ */
/* Optional receipt authenticity (operator-key HMAC)                    */
/* ------------------------------------------------------------------ */

/* Domain separation: the HMAC message is this tag, a newline, then the exact
 * canonical payload the content SHA covers.  A receipt MAC can therefore
 * never be confused with another U22 envelope over the same bytes. */
inline constexpr char kReceiptSignatureDomain[] =
    "cyber.frontier_arena.receipt.hmac.v1";

/* Signed members carried beside the hashed payload (schema v1 or v2 keeps its
 * tag; the signature never hashes itself).  `present == false` is an unsigned
 * receipt, which is unverified - never authenticated. */
struct ArenaReceiptSignature {
    bool        present = false;
    std::string key_id;
    std::string hw_fingerprint;
    uint64_t    lamport_seq = 0;
    /* Optional key rotation epoch.  Empty means ABSENT (a pre-epoch
     * signature); it is never normalised to "0".  When present it is covered
     * by the MAC, so it can be neither stripped nor altered without breaking
     * the signature. */
    std::string key_epoch;
    std::string hmac_sha256_hex;
};

/* Hardware-binding comparison result for one receipt, reported separately
 * from authentication so a portable default never silently claims binding:
 *   "true"          signed, MAC verified, declared fingerprint == local host
 *   "false"         signed, MAC verified, declared fingerprint != local host
 *   "NODATA:no-key" not authenticated (unsigned or operator key unavailable),
 *                   so no binding can be claimed
 */
inline constexpr char kHardwareBoundTrue[] = "true";
inline constexpr char kHardwareBoundFalse[] = "false";
inline constexpr char kHardwareBoundNoKey[] = "NODATA:no-key";

/* Per-receipt authenticity state.  Only Authenticated means the operator key
 * MAC over this receipt's canonical payload verified; a consistent content
 * address alone is never Authenticated. */
enum class ArenaReceiptVerification : uint8_t {
    Authenticated = 0,
    UnverifiedUnsigned = 1, /* NODATA:receipt-unverified:unsigned */
    UnverifiedNoKey = 2,    /* NODATA:receipt-unverified:no-key */
    RefusedTampered = 3,    /* RED:receipt-hmac-tampered */
    RefusedMalformed = 4,   /* NODATA:receipt-signature-malformed */
};

const char* arena_receipt_verification_name(
    ArenaReceiptVerification verification) noexcept;

/* Domain-separated HMAC message over a canonical receipt payload.  An empty
 * key_epoch reproduces the pre-epoch message byte for byte (old signatures
 * stay valid); a present epoch is length-framed into the message, so absent
 * and "0" are different inputs. */
std::string receipt_signing_message(std::string_view canonical_payload,
                                    std::string_view key_epoch = {});

/* Signs a canonical payload at a Lamport sequence with the operator key
 * (auth_sign custody: CYBER_OPERATOR_KEY_FILE or
 * ~/.config/cyber-harness/operator.key).  `key_epoch` is optional; when given
 * it is recorded and MAC-bound.  On failure the typed reason is an
 * EREJECT:<reason> string; no key material is ever returned or logged. */
std::expected<ArenaReceiptSignature, std::string> sign_receipt_payload(
    std::string_view canonical_payload, uint64_t lamport_seq,
    std::string_view key_epoch = {});

/* One node of the ansatz registry.  `parent_ansatz_id` is the actual source
 * ansatz; `generation` is its depth (0 only for an explicit root). */
struct AnsatzNode {
    std::string ansatz_id;
    std::string parent_ansatz_id;
    uint32_t    generation = 0;
    bool        is_root = false;
    std::size_t receipt_index = 0; /* first receipt that recorded the node */
};

/* Root->leaf chain, or a typed absence. */
struct AnsatzLineage {
    std::vector<std::string> chain;  /* root first, leaf last, when ok() */
    std::string nodata;             /* "NODATA:<reason>" when !ok() */
    bool ok() const noexcept { return nodata.empty(); }
};

/* Pure, cycle-refusing, depth-bounded resolver.  Works on any node list
 * (including one loaded from persisted receipts), so a cycle is refused even
 * though the arena itself cannot create one.
 * NODATA:ansatz-id-absent / ansatz-unknown / mutate-parent-absent /
 * lineage-cycle / lineage-depth-exceeded. */
AnsatzLineage resolve_ansatz_lineage(const std::vector<AnsatzNode>& nodes,
                                    std::string_view ansatz_id);

/* A mutation request: the variant and the ansatz it actually came from. */
struct ArenaMutation {
    std::string ansatz_id;
    std::string parent_ansatz_id;
    /* Explicit new-root path: the only way to create a generation-0 root. */
    bool        new_root = false;
};

struct MutationOutcome {
    bool          recorded = false;
    std::string   nodata; /* "NODATA:<reason>" when !recorded */
    ArenaDecision decision;
    uint32_t      generation = 0;
    /* Turnover state of the ansatz lineage after this round. */
    bool          retired = false;
    std::string   retire_reason;
};

/* One SHA-bound arena receipt.  Registry order is implicit; the hash covers
 * the trial + decision (+ lineage when recorded), so equal inputs are equal
 * receipts.
 *
 * `signature` is optional and sits BESIDE the hashed payload: it is never part
 * of canonical_payload(), so the content address of a signed receipt equals
 * that of the unsigned one.  `verification` is a derived, in-memory state set
 * by the loader (or by sign_receipt); it is never persisted and never
 * promoted from a symbol table. */
struct ArenaReceipt {
    ArenaTrialResult     trial;
    ArenaDecision        decision;
    ArenaReceiptLineage  lineage;
    std::string          receipt_sha256;
    ArenaReceiptSignature signature;
    ArenaReceiptVerification verification{
        ArenaReceiptVerification::UnverifiedUnsigned};
    std::string          verification_detail;
    /* Derived, in-memory comparison of the DECLARED hw_fingerprint with this
     * host: "true", "false" or "NODATA:no-key".  Never persisted and never
     * promoted to a claim: only an authenticated MAC can yield true/false. */
    std::string          hardware_bound{kHardwareBoundNoKey};

    std::string canonical_payload() const;
    std::string to_json() const;
};

/* Unified experiment receipt derived from one arena receipt (pure; it works on
 * a receipt loaded from disk too).  It is carried beside the arena receipt and
 * never changes its content address.  The arena has no seed registry on the
 * receipt, so that field is typed NODATA; retire_condition carries the
 * documented turnover policy (RetireCondition::defaults()). */
cyber::experiment::ExperimentReceipt experiment_receipt(
    const ArenaReceipt& receipt);

/* Signs one receipt in place (its canonical payload, not its JSON) and
 * re-verifies it, so the recorded state is measured, never assumed. */
std::expected<void, std::string> sign_receipt(ArenaReceipt& receipt,
                                             uint64_t lamport_seq,
                                             std::string_view key_epoch = {});

/* Verifies the receipt's HMAC when present.  `detail` (when non-null)
 * receives a typed reason, never key material. */
ArenaReceiptVerification verify_receipt_signature(const ArenaReceipt& receipt,
                                                  std::string* detail = nullptr);

/* Canonical, locale-independent JSON payload and its SHA-256.
 * The v1 payload is unchanged (pre-lineage receipts keep their hash); a
 * lineaged receipt uses schema v2 with the lineage fields covered by the
 * hash. */
std::string canonical_receipt_payload(const ArenaTrialResult& trial,
                                      const ArenaDecision& decision);
std::string canonical_lineage_receipt_payload(
    const ArenaTrialResult& trial, const ArenaDecision& decision,
    const ArenaReceiptLineage& lineage);
std::string compute_receipt_sha256(const ArenaTrialResult& trial,
                                  const ArenaDecision& decision);
std::string compute_lineage_receipt_sha256(
    const ArenaTrialResult& trial, const ArenaDecision& decision,
    const ArenaReceiptLineage& lineage);
std::string arena_receipt_json(const ArenaReceipt& receipt);

/* ------------------------------------------------------------------ */
/* Cross-engine portfolio (receipt-derived)                            */
/* ------------------------------------------------------------------ */

/*
 * One row per engine that has receipts, in first-record order.  Numeric
 * fields are either a formatted number or "NODATA:<reason>":
 *   best_effect     max finite effect_vs_control, NODATA:no-finite-effect
 *   champion_ansatz the best-effect receipt's ansatz id,
 *                   NODATA:no-ansatz-lineage when that receipt is v1
 *   champion_effect the champion's effect, NODATA:no-finite-effect
 *   matched_control the champion's control id, NODATA:matched-control-absent
 * Ties go to the earliest receipt (deterministic).
 */
struct EnginePortfolio {
    std::string engine_id;
    std::size_t trials = 0;
    std::size_t kept = 0;       /* PROD_FRONTIER receipts */
    std::size_t rejected = 0;   /* MUTATE_NEXT receipts */
    std::size_t lineaged = 0;   /* receipts carrying ansatz lineage */
    std::string best_effect;
    std::string champion_ansatz;
    std::string champion_effect;
    std::string matched_control;
};

/* Pure receipt-derived portfolio: the same rows the arena reports, computed
 * from any receipt list (including a loaded one).  Deterministic: engines in
 * first-record order, ties to the earliest receipt. */
std::vector<EnginePortfolio> receipt_portfolio(
    const std::vector<ArenaReceipt>& receipts);

/* ------------------------------------------------------------------ */
/* Strict receipt loader                                               */
/* ------------------------------------------------------------------ */

/*
 * Rehydrates a persisted receipt stream.  Input is a JSON array of receipt
 * objects or JSONL (one receipt object per non-blank line), exactly the shape
 * arena_receipt_json emits.
 *
 * Every receipt is validated, never trusted:
 *   - the schema tag is v1 or v2 and the field set matches it exactly
 *     (unknown, duplicate or missing fields are refused; the optional
 *     signature members below are allowed on either schema);
 *   - every field has the emitted type (a non-finite numeric is the emitted
 *     "NODATA:non-finite" string, never 0);
 *   - the receipt SHA-256 is recomputed from the canonical payload (v1 or v2)
 *     and must equal receipt_sha256;
 *   - the decision must be exactly what evaluate_frontier_promotion derives
 *     from the trial (a recomputed-but-forged SHA is still refused);
 *   - the ansatz registry is rebuilt from the v2 lineage: duplicate ids,
 *     registry overflow, root/parent contradictions, cycles, dangling parents,
 *     depth over the cap and generation mismatches are typed refusals.
 *
 * Optional authenticity: a receipt may carry key_id, hw_fingerprint,
 * lamport_seq and hmac_sha256_hex (all four or none), plus an optional
 * key_epoch, beside its hashed payload.  The HMAC covers the domain-separated
 * canonical payload (and the epoch when present) and is verified with the
 * operator key:
 *   - valid        -> Authenticated;
 *   - invalid      -> RED refusal (never a load success);
 *   - key absent   -> loaded, NODATA:receipt-unverified:no-key;
 *   - unsigned     -> loaded, NODATA:receipt-unverified:unsigned;
 *   - malformed    -> typed refusal.
 * A consistent content address is never reported as authenticated.
 *
 * Across a loaded chain, signed receipts must have strictly increasing
 * Lamport sequences (an equal or lower one is a RED refusal); an unsigned
 * receipt has an ABSENT sequence and neither advances nor resets the chain.
 *
 * A refusal names the 0-based receipt index: "NODATA:<reason>@<index>" (or
 * "RED:<reason>@<index>" for an authenticity refusal).
 * On success `receipts` and `ansatz_nodes` reproduce the pre-export state, so
 * lineage_of() and portfolio() equal the arena's.
 */
/* ------------------------------------------------------------------ */
/* Persisted key-epoch registry (rotation / retirement / revocation)    */
/* ------------------------------------------------------------------ */

/* Lifecycle of one key at one epoch.  The CURRENT entry for a key is the
 * LAST entry for that key in file order; every earlier entry stays as
 * append-only history and is never rewritten.
 *
 *   active  usable while it is the current epoch (a superseded active
 *           epoch is a mismatch, not a fallback)
 *   retired usable only inside [not_before, not_after] (empty = unbounded),
 *           so an explicit grace window can allow a previous epoch
 *   revoked terminal: a revoked key_id is ALWAYS refused, whatever epoch
 *           the receipt claims and whatever window is configured
 */
enum class KeyEpochState : uint8_t { Active = 0, Retired = 1, Revoked = 2 };

inline constexpr char kKeyEpochStateActive[] = "active";
inline constexpr char kKeyEpochStateRetired[] = "retired";
inline constexpr char kKeyEpochStateRevoked[] = "revoked";

/* Domain separation for the registry MAC: the message is this tag, a newline,
 * then the exact canonical registry bytes (header + entry lines + digest
 * trailer).  A registry MAC can therefore never be replayed as a receipt MAC
 * or any other U22 envelope over the same bytes. */
inline constexpr char kKeyEpochRegistryDomain[] =
    "cyber.frontier_arena.key_epochs.hmac.v1";

/* Registry authenticity.  Only Authenticated means an operator-key MAC over
 * the canonical registry (including its digest trailer) verified.  A registry
 * whose digest is internally consistent but unsigned/unverified is NEVER
 * authentic: it stays Unauthenticated with a NODATA detail. */
enum class KeyEpochRegistryAuth : uint8_t {
    Unauthenticated = 0, /* NODATA:key-registry-unauthenticated:* */
    Authenticated = 1,   /* AUTHENTICATED:hmac-sha256 */
    RefusedTampered = 2,  /* RED:key-registry-hmac-tampered */
    RefusedMalformed = 3, /* NODATA:key-registry-signature-malformed */
};

const char* key_epoch_registry_auth_name(
    KeyEpochRegistryAuth auth) noexcept;

/* Signed members carried beside the digest trailer.  `present == false` is
 * an unsigned registry, which is unverified - never authentic. */
struct KeyEpochRegistrySignature {
    bool        present = false;
    std::string key_id;
    std::string hw_fingerprint;
    uint64_t    lamport_seq = 0;
    std::string hmac_sha256_hex;
};

/* External replay anchor for the key-epoch registry.
 *
 * The registry MAC proves a file is authentic, not that it is FRESH: a
 * validly signed OLD registry can be replayed byte for byte.  The Lamport
 * check only guards append/rollback inside one persisted file.  The anchor is
 * a small reference kept OUTSIDE the registry: the highest verified Lamport
 * sequence and the registry digest it was observed at.  A registry whose
 * signed Lamport is below the anchor is a replay and is refused.
 *
 * The anchor is optional.  No anchor configured keeps the pre-anchor
 * behaviour and the load result says so (KeyEpochRegistryAnchorState::
 * Unanchored).  When an anchor file is configured, it advances ONLY after a
 * successful MAC verification of a registry at an equal-or-higher Lamport. */
struct KeyEpochRegistryAnchor {
    uint64_t    lamport_seq = 0;
    std::string registry_digest; /* sha256 trailer of the registry observed */
};

enum class KeyEpochRegistryAnchorState : uint8_t {
    Unanchored = 0,    /* no anchor configured: freshness is not claimed */
    Accepted = 1,      /* lamport >= anchor (or first use) */
    RefusedReplay = 2, /* lamport < anchor: RED:key-registry-replay */
    Unverified = 3,    /* anchor configured, but the registry is not MAC-
                          authenticated, so its Lamport cannot be trusted */
};

const char* key_epoch_registry_anchor_state_name(
    KeyEpochRegistryAnchorState state) noexcept;

/* Options for load_key_epoch_registry.
 *   strict                 refuse an unauthenticated registry (as before)
 *   anchor_path            persisted anchor file (created on first success)
 *   expected_min_lamport   operator-provided floor, never persisted; the
 *                          effective reference is max(anchor file, this) */
struct KeyEpochRegistryLoadOptions {
    bool                       strict = false;
    std::optional<std::string> anchor_path;
    std::optional<uint64_t>    expected_min_lamport;
};

struct KeyEpochEntry {
    std::string              key_id;
    std::string              epoch;
    KeyEpochState            state = KeyEpochState::Active;
    std::optional<int64_t>   not_before; /* Unix seconds, empty = unbounded */
    std::optional<int64_t>   not_after;
    std::string              note;
};

/* In-memory form of a persisted registry.  `digest` is the recorded
 * sha256-chain trailer; it covers every entry line in file order, so a
 * modified, inserted or removed entry no longer matches. */
struct KeyEpochRegistry {
    std::vector<KeyEpochEntry> entries;
    std::string               digest;
    /* Optional MAC trailer.  It covers the canonical bytes above (header,
     * every entry line and the digest trailer), so rewriting entries AND the
     * digest still breaks the MAC. */
    KeyEpochRegistrySignature signature;
    KeyEpochRegistryAuth      auth = KeyEpochRegistryAuth::Unauthenticated;
    std::string               auth_detail; /* typed, never key material */
    /* Freshness, filled by the loader.  Never persisted inside the registry:
     * an anchor stored in the file being checked would be self-referential. */
    KeyEpochRegistryAnchorState anchor_state =
        KeyEpochRegistryAnchorState::Unanchored;
    uint64_t                  anchor_lamport = 0; /* effective freshness
                                                     floor applied */
    std::string               anchor_detail; /* typed, never key material */

    bool authenticated() const {
        return auth == KeyEpochRegistryAuth::Authenticated;
    }

    /* Last entry for the key, or nullptr when the key is unknown. */
    const KeyEpochEntry* current(std::string_view key_id) const;
    /* Current epoch, or "NODATA:key-unknown". */
    std::string current_epoch(std::string_view key_id) const;
    const KeyEpochEntry* find_epoch(std::string_view key_id,
                                   std::string_view epoch) const;

    /* Append-only.  Refuses a duplicate (key_id, epoch), any entry after a
     * revoked one, and an invalid window.  Recomputes the digest on success. */
    std::expected<void, std::string> append(KeyEpochEntry entry);

    /* Canonical TSV: one entry per line, then "# digest=<sha256>" and, when
     * signed, "# hmac=<hex> key_id=<id> hw=<fp> lamport=<n>". */
    std::string serialize() const;
};

/* sha256 over the canonical serialization of the entries (no trailer). */
std::string key_epoch_registry_digest(
    const std::vector<KeyEpochEntry>& entries);

/* Canonical unsigned registry bytes: header, entry lines, digest trailer.
 * This is exactly the byte string the registry MAC covers. */
std::string key_epoch_registry_canonical(
    const std::vector<KeyEpochEntry>& entries);

/* Domain-separated MAC message over the canonical registry bytes. */
std::string key_epoch_registry_signing_message(
    std::string_view canonical_registry);

/* Signs the registry's canonical bytes with the operator key (auth_sign
 * custody).  Failure is EREJECT:<reason>; no key material is returned. */
std::expected<KeyEpochRegistrySignature, std::string>
sign_key_epoch_registry(const KeyEpochRegistry& registry,
                        uint64_t lamport_seq);

/* Verifies the registry MAC.  Authenticated only on a verified MAC; a missing
 * key is Unauthenticated with NODATA:key-registry-unauthenticated:no-key; an
 * unsigned registry is Unauthenticated with ...:unsigned; a bad MAC is
 * RefusedTampered.  `detail` is always typed and never contains key material. */
KeyEpochRegistryAuth verify_key_epoch_registry(
    const KeyEpochRegistry& registry, std::string* detail = nullptr);

/* Strict TSV loader.  Refusals are typed:
 *   NODATA:key-registry-field-count:<line>
 *   NODATA:key-registry-field-empty:<field>:<line>
 *   NODATA:key-registry-state-unknown:<state>:<line>
 *   NODATA:key-registry-window-invalid:<line>
 *   NODATA:key-registry-duplicate-entry:<key_id>:<epoch>
 *   NODATA:key-registry-entry-after-revocation:<key_id>
 *   NODATA:key-registry-digest-absent
 *   NODATA:key-registry-digest-duplicate
 *   NODATA:key-registry-entry-after-digest:<line>
 *   NODATA:key-registry-signature-duplicate
 *   NODATA:key-registry-signature-malformed:<reason>
 *   RED:key-registry-digest-mismatch:recorded=<a>:computed=<b>
 */
std::expected<KeyEpochRegistry, std::string> parse_key_epoch_registry(
    std::string_view text);

/* Reads, parses and VERIFIES a registry file.  A missing/unreadable file is
 * NODATA:key-registry-unreadable:<path>, never an empty registry.
 *
 * A `# hmac=...` trailer in the file, or a detached `<path>.sig`, carries the
 * signature.  Outcomes:
 *   valid MAC              -> loaded, auth == Authenticated
 *   bad MAC                -> RED:key-registry-hmac-tampered
 *   malformed signature    -> NODATA:key-registry-signature-malformed
 *   no operator key        -> loaded unverified (auth_detail ...:no-key), or a
 *                             refusal when strict
 *   unsigned               -> loaded unverified (auth_detail ...:unsigned), or
 *                             a refusal when strict
 * The registry is never promoted to authentic without a verified MAC.
 *
 * Freshness: when an anchor is configured (anchor_path / expected_min_lamport)
 * a MAC-verified registry whose Lamport is BELOW the reference is refused
 *   RED:key-registry-replay:lamport=<l>:anchor=<a>
 * An equal or higher Lamport is accepted and the anchor file is advanced (with
 * fsync) only after that successful verification.  Without an anchor the
 * result keeps anchor_state == Unanchored. */
std::expected<KeyEpochRegistry, std::string> load_key_epoch_registry(
    const std::string& path, bool strict = false);
std::expected<KeyEpochRegistry, std::string> load_key_epoch_registry(
    const std::string& path, const KeyEpochRegistryLoadOptions& options);

/* Anchor file persistence (canonical text, atomic + fsynced).  A missing
 * file loads as the zero anchor (first use); a malformed/unreadable one is a
 * typed refusal - it is NEVER silently reset to zero, which would re-enable
 * replay. */
std::expected<KeyEpochRegistryAnchor, std::string>
load_key_epoch_registry_anchor(const std::string& path);
std::expected<void, std::string> save_key_epoch_registry_anchor(
    const std::string& path, const KeyEpochRegistryAnchor& anchor);

/* Signs and persists atomically, refusing a Lamport rollback.  The in-memory
 * registry is updated with the new signature.
 *
 * Durability guarantee: the registry bytes are written to a temp file, that
 * file is fsynced, then renamed over the target, then the parent directory is
 * fsynced (a detached `<path>.sig`, when present, is fsynced too).  After a
 * crash the path therefore names either the old complete registry or the new
 * complete registry - never a truncated one.  When `anchor_path` is given the
 * anchor is advanced to the just-written Lamport+digest after the write.
 *
 * Test seam: setting CYBER_KEY_EPOCH_DURABILITY_LOG=<file> appends one line
 * per durability step (fsync-tmp, rename, fsync-dir, fsync-sig).  Setting
 * CYBER_FAULT_AT=<after-temp|after-fsync-temp|after-rename|after-dir-fsync>
 * makes the process _exit(97) at that step with no cleanup, so a crash test
 * can prove the on-disk state is always a complete old or new file.  Both are
 * unset in production; they exist so ordering and crash atomicity can be
 * asserted without strace or pulling power. */
std::expected<void, std::string> save_key_epoch_registry(
    const std::string& path, KeyEpochRegistry& registry, uint64_t lamport_seq);
std::expected<void, std::string> save_key_epoch_registry(
    const std::string& path, KeyEpochRegistry& registry, uint64_t lamport_seq,
    const std::optional<std::string>& anchor_path);

/* Append-only update of a persisted registry: load (verifying), append one
 * entry, then re-sign the new digest and rename atomically. */
std::expected<void, std::string> append_key_epoch_entry(
    const std::string& path, KeyEpochEntry entry, uint64_t lamport_seq,
    bool strict = false);
std::expected<void, std::string> append_key_epoch_entry(
    const std::string& path, KeyEpochEntry entry, uint64_t lamport_seq,
    const KeyEpochRegistryLoadOptions& options);

/* One signed receipt's registry verdict.  `now_unix_seconds` makes the
 * retired window deterministic and injectable. */
enum class KeyEpochVerdict : uint8_t {
    Accepted = 0,
    RefusedRed = 1,    /* detail starts with RED: */
    UnknownNoData = 2, /* detail starts with NODATA: (non-strict unknown key) */
};

/* Policy (fail closed):
 *   - key_id unknown            -> NODATA:key-unknown:<id> (strict: RED)
 *   - current entry revoked     -> RED:key-revoked:<id>
 *   - epoch absent              -> RED:key-epoch-absent:key=<id>:current=<e>
 *   - epoch has no history      -> RED:key-epoch-mismatch:key=<id>:current=<e>:receipt=<r>
 *   - matching entry revoked    -> RED:key-revoked:<id>:<epoch>
 *   - matching entry active but superseded -> same mismatch refusal
 *   - matching entry retired outside [not_before, not_after]
 *                               -> RED:key-retired-window:key=<id>:epoch=<e>
 *   - otherwise                 -> Accepted
 */
KeyEpochVerdict evaluate_key_epoch(const KeyEpochRegistry& registry,
                                   const ArenaReceiptSignature& signature,
                                   bool strict, std::string* detail,
                                   int64_t now_unix_seconds);

/*
 * Strict-by-option authenticity policy for load_arena_receipts.
 *
 * Default (all fields unset) is the portable behaviour: a valid MAC is
 * Authenticated and the hardware comparison is only REPORTED in
 * ArenaReceipt::hardware_bound ("true"/"false"/"NODATA:no-key").
 *
 * require_hardware_binding: when true, a SIGNED receipt whose declared
 *   hw_fingerprint differs from this host is refused with
 *   RED:receipt-hardware-mismatch:<declared>!=<local> (fail closed even when
 *   the key is absent).  A receipt that is not authenticated cannot be bound
 *   and is never silently promoted: it keeps
 *   hardware_bound == NODATA:no-key.
 * expected_key_epoch: when set, a signed receipt must carry exactly that
 *   key_epoch (policy is fail-closed; only a verified MAC makes it trusted).
 *   An ABSENT epoch is absent, not "0":
 *   RED:receipt-key-epoch-absent:expected=<e>.
 *   A different one is RED:receipt-key-epoch-mismatch:expected=<e>:actual=<a>.
 * key_epoch_registry_path: when set, the registry is loaded once and every
 *   signed receipt is checked against it (see evaluate_key_epoch).  An
 *   unreadable/invalid registry refuses the whole load.  Absent = no registry
 *   policy, exactly the previous behaviour.
 * strict_key_epochs: unknown key_id becomes RED instead of NODATA.  It never
 *   turns a refusal into a pass.
 * require_authenticated_key_registry: when a registry path is set, an
 *   unsigned registry or one that cannot be MAC-verified (no operator key) is
 *   a typed refusal of the whole load instead of a usable-but-unverified one.
 *   A registry is never treated as authentic without a verified MAC.
 */
struct ArenaLoadOptions {
    bool                         require_hardware_binding = false;
    std::optional<std::string>   expected_key_epoch;
    std::optional<std::string>   key_epoch_registry_path;
    /* Optional registry freshness anchor (see KeyEpochRegistryLoadOptions). */
    std::optional<std::string>   key_epoch_anchor_path;
    std::optional<uint64_t>      expected_min_key_registry_lamport;
    bool                         strict_key_epochs = false;
    bool                         require_authenticated_key_registry = false;
};

struct ArenaLoadResult {
    bool        ok = false;
    bool        red = false; /* the refusal is a RED authenticity claim */
    std::string nodata;  /* "NODATA:<reason>@<index>" when !ok */
    std::size_t index = 0;
    std::vector<ArenaReceipt> receipts;
    std::vector<AnsatzNode>  ansatz_nodes;

    AnsatzLineage lineage_of(std::string_view ansatz_id) const {
        return resolve_ansatz_lineage(ansatz_nodes, ansatz_id);
    }
    std::vector<EnginePortfolio> portfolio() const {
        return receipt_portfolio(receipts);
    }
    /* Per-receipt authenticity, in receipt order. */
    std::vector<ArenaReceiptVerification> verification_states() const;
    /* True only when there is at least one receipt and every one of them
     * authenticated; an empty load is not vacuously authenticated. */
    bool all_authenticated() const;
};

ArenaLoadResult load_arena_receipts(std::string_view json);
ArenaLoadResult load_arena_receipts(std::string_view json,
                                   const ArenaLoadOptions& options);

class FrontierArena {
public:
    /* Registers one engine.  Refuses an empty id or a duplicate id (one
     * writer per engine id).  A non-classical execution class is accepted -
     * zero quarantine - but its trials can only MUTATE_NEXT. */
    bool register_engine(ArenaEngineHooks hooks);

    /* Pointer valid until the next register_engine call. */
    const ArenaEngineHooks* find(std::string_view engine_id) const;
    std::vector<std::string> engine_ids() const;

    /* ---- Plan 14 registration metadata -------------------------------
     * One row per registered engine, in registration order.  Every absent
     * capability is a typed NODATA string, and recorded_trials/status are
     * derived from the receipts (never asserted). */
    std::vector<FrontierEngineRegistration> list_registered_engines() const;
    /* Strict audit of this arena's registrations: ok() is true only when
     * every registered engine has real hooks, a matched control, a SESOI and
     * independent oracle/null hooks.  Every missing item is one typed gap. */
    FrontierRegistrationReport verify_engine_registration() const;

    /* Evaluates and appends a receipt.  Every outcome, including every
     * negative, is retained.  No ansatz lineage is recorded (v1 receipt);
     * use record_mutation when the trial is a variant of a known ansatz. */
    ArenaDecision record_trial(const ArenaTrialResult& trial);

    /*
     * Evaluates, records the ansatz lineage, and appends a receipt.
     *
     * Refused (nothing recorded) with a typed reason:
     *   NODATA:ansatz-id-absent          the variant has no id
     *   NODATA:ansatz-already-registered the variant id was already recorded
     *   NODATA:ansatz-registry-full      the bounded registry is at capacity
     *   NODATA:mutate-parent-absent      no parent given, or the parent is
     *                                   not a known ansatz (never re-rooted)
     *   NODATA:new-root-with-parent     new_root is contradictory
     *   NODATA:lineage-depth-exceeded   the registry depth cap is reached
     *
     * An explicit `new_root` request is the only way to create a root.
     */
    MutationOutcome record_mutation(const ArenaTrialResult& trial,
                                    const ArenaMutation& mutation);

    /* Root->leaf chain for one ansatz (cycle-refusing, depth-bounded). */
    AnsatzLineage lineage_of(std::string_view ansatz_id) const;
    const AnsatzNode* find_ansatz(std::string_view ansatz_id) const;
    std::size_t ansatz_count() const noexcept { return ansatz_nodes_.size(); }
    const std::vector<AnsatzNode>& ansatz_nodes() const noexcept {
        return ansatz_nodes_;
    }

    /* Cross-engine view derived from receipts only, in first-record order. */
    std::vector<EnginePortfolio> portfolio() const;
    std::string portfolio_json() const;

    struct RunOutcome {
        bool          ran = false;
        std::string   nodata; /* "NODATA:<reason>" when !ran */
        ArenaDecision decision;
    };

    /*
     * Runs a registered engine's hooks at a matched budget and records the
     * receipt.  NODATA (nothing recorded) when the engine is unknown, has no
     * run_trial hook, create fails, or the trial misattributes its engine id.
     * The arena ANDs the trial's oracle/null claims with the independent
     * hooks, and the pre-registered config.sesoi overrides a post-hoc trial
     * SESOI.
     */
    RunOutcome run_registered(std::string_view engine_id,
                              const ArenaTrialConfig& config,
                              bool include_retired = false);

    /* ---- turnover (Plan 29 retire/turnover) -------------------------------
     * A tracked entity is observed once per round: engines on every trial,
     * ansatz lineages on every mutation.  A satisfied RetireCondition marks it
     * RETIRED with a typed reason.  Retirement never deletes anything: the
     * receipts and ansatz nodes stay registered and queryable, they only leave
     * the default active set.  The default policy is
     * RetireCondition::defaults(); RetireCondition::disabled() is the cut-wire.
     */
    void set_retire_condition(cyber::experiment::RetireCondition condition);
    const cyber::experiment::RetireCondition& retire_condition() const {
        return retire_;
    }
    bool is_engine_retired(std::string_view engine_id) const;
    std::string engine_retire_reason(std::string_view engine_id) const;
    std::vector<std::string> retired_engine_ids() const;
    std::vector<std::string> active_engine_ids() const;
    /* An ansatz shares the turnover state of its lineage root. */
    bool is_ansatz_retired(std::string_view ansatz_id) const;
    std::string ansatz_retire_reason(std::string_view ansatz_id) const;
    std::vector<std::string> retired_ansatz_ids() const;
    std::vector<std::string> active_ansatz_ids() const;

    /* Latest recorded status; nullopt when the engine is not registered. */
    std::optional<ArenaStatus> status_of(std::string_view engine_id) const;
    std::size_t trial_count(std::string_view engine_id) const;

    const std::vector<ArenaReceipt>& receipts() const noexcept { return receipts_; }
    std::vector<ArenaReceipt> receipts_for(std::string_view engine_id) const;
    /* Every MUTATE_NEXT receipt, in record order, with its reason intact. */
    std::vector<ArenaReceipt> negative_receipts() const;

    /* Deterministic registry projection: engines in registration order,
     * receipts in record order. */
    std::string registry_json() const;

private:
    std::vector<ArenaEngineHooks> engines_;
    std::vector<ArenaReceipt> receipts_;
    /* Bounded (kMaxAnsatzNodes) ansatz registry in registration order. */
    std::vector<AnsatzNode> ansatz_nodes_;
    /* Turnover policy and per-entity state (engines; ansatz lineage roots). */
    cyber::experiment::RetireCondition retire_;
    std::map<std::string, cyber::experiment::RetireState, std::less<>>
        engine_retire_;
    std::map<std::string, cyber::experiment::RetireState, std::less<>>
        lineage_retire_;
};

/* Built-in classical engine hook factories and registration helper.
 * Each registration wires a real kernel, an independent scalar oracle, and a
 * non-vacuous null-ablation cut-wire (no hardcoded self-certification). */
ArenaEngineHooks make_tempering_arena_hooks();
ArenaEngineHooks make_planner_arena_hooks();
std::size_t register_builtin_frontier_engines(FrontierArena& arena);

/* ------------------------------------------------------------------ */
/* Plan 34 / Plan 37 (Work12) arena hooks                              */
/* ------------------------------------------------------------------ */
/* Newly implemented classical CPU kernels registered separately from the
 * legacy builtin/catalog counts so existing arena tests stay unchanged.
 * Every hook wires a real deterministic small-case trial, a matched control,
 * a pre-registered SESOI/kill line, an independent scalar oracle and a
 * non-vacuous null-ablation cut-wire.  A missing/unsupported implementation
 * or control yields a typed NODATA:<reason>, never a pass. */
ArenaEngineHooks make_tske_arena_hooks();
ArenaEngineHooks make_nb_of_arena_hooks();
ArenaEngineHooks make_tt_mps_einsort_arena_hooks();
ArenaEngineHooks make_psl_advisory_arena_hooks();
ArenaEngineHooks make_kron_schur_arena_hooks();
ArenaEngineHooks make_bsvgd_arena_hooks();

/* The six Work12 hook tables in deterministic registration order:
 * P34-TSKE, P34-NBOF, P34-TTMPS, P34-PSL, P34-KRON-SCHUR, P37-BSVGD. */
const std::vector<ArenaEngineHooks>& work12_frontier_arena_hooks();

/* Idempotent registration helpers.  Return the number newly registered
 * (0 on duplicate ids). */
std::size_t register_work12_frontier_engines(FrontierArena& arena);
std::size_t register_plan34_frontier_engines(FrontierArena& arena);
bool register_plan37_svgd_arena_engine(FrontierArena& arena);

/* ------------------------------------------------------------------ */
/* Plan 14 catalog matched-control trial hooks                        */
/* ------------------------------------------------------------------ */
/* One hook table per catalog engine.  Each wires a real deterministic
 * classical CPU kernel, a matched control, a pre-registered SESOI kill line,
 * an independent scalar oracle and a non-vacuous null-ablation cut-wire.  A
 * missing fixture or unsupported control is typed NODATA:<reason>, never a
 * pass. */
ArenaEngineHooks make_clifford_hdc_arena_hooks();
ArenaEngineHooks make_hopf_arena_hooks();
ArenaEngineHooks make_tropical_tda_arena_hooks();
ArenaEngineHooks make_superposition_arena_hooks();
ArenaEngineHooks make_wilson_arena_hooks();
ArenaEngineHooks make_spectral_codec_arena_hooks();
ArenaEngineHooks make_dm_vne_arena_hooks();
ArenaEngineHooks make_fisher_cbf_arena_hooks();
ArenaEngineHooks make_floquet_arena_hooks();
ArenaEngineHooks make_mi_coupling_arena_hooks();
ArenaEngineHooks make_pimc_arena_hooks();
ArenaEngineHooks make_ctqw_arena_hooks();
ArenaEngineHooks make_lorentz_arena_hooks();
ArenaEngineHooks make_plasma_arena_hooks();
ArenaEngineHooks make_qile_eqprop_arena_hooks();
ArenaEngineHooks make_sinkhorn_arena_hooks();

} // namespace cyber::frontier
