#pragma once

#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <memory>
#include <span>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

/* Declared (with a 64-byte alignment) by cyber/harness_abi.h. This header only
 * holds a pointer to it, so it stays free of the ABI header. */
struct CyberSpscRing;

namespace cyber::upgrade {

/* ============================================================================
 * 1. 4-Leg Self-Upgrade Sovereignty & Boot Canary Auto-Rollback
 * ============================================================================ */

constexpr int HARNESS_RESTART_RC = 42;

/* ABI stamp for the staged-artifact check. A staged tree records the value it
 * was built against in `abi.status`; a mismatch is a refusal, not a warning. */
constexpr uint32_t kUpgradeAbiVersion = 1;

/* Named-leg evidence model.
 *
 * Every leg has a probe result. A leg is TRUE only when its probe actually
 * measured it (`measured == true`) and the measured value passed. An absent
 * measurement is typed `NODATA:<leg>-unmeasured`; it is never a zero, a guess
 * or a pass. The order is the stable refusal order used by
 * `evaluate_and_stage`. */
enum class UpgradeLeg : uint32_t {
    BuildOk = 0,
    AbiOk,
    ReplayMeasured,
    Honeypots,
    MutationKill,
    TostMeasured,
    RssDelta,
    LatencyDelta,
    CanaryBoot,
    /* Next-generation legs. They are additional legs, appended after the
     * classic ones so the stable refusal order of the classic gate is
     * unchanged. They are required only when the candidate supplies the
     * corresponding evidence (a constitution, or a shadow configuration);
     * absent evidence is typed `NODATA:...-not-requested`, never a pass. */
    ConstitutionCheck,
    ShadowRun,
    Count
};

const char* upgrade_leg_name(UpgradeLeg leg) noexcept;

struct LegProbe {
    bool        measured = false;
    bool        ok       = false;
    double      value    = 0.0;
    std::string reason; /* typed `NODATA:<leg>-unmeasured` or a measurement note */
};

struct LegEvidence {
    UpgradeLeg leg = UpgradeLeg::BuildOk;
    LegProbe   probe;
};

struct UpgradeLegResult {
    bool        passed = false;
    std::string detail;
};

struct LamportCycleRecord {
    uint64_t    cycle_id            = 0;
    std::string event_kind;
    uint64_t    expected_state_hash = 0;
};

struct ReplayResult {
    bool        ok           = false;
    uint64_t    failed_cycle = 0;
    std::string error;
};

/* ----------------------------------------------------------------------------
 * 1.1 Constitution: named invariants an upgrade may never weaken.
 *
 * The constitution is a canonical, ordered set. A staged candidate reports the
 * set it claims to uphold; it is compared against the LKG's set. Removing an
 * invariant, lowering its strength or disarming it is a hard refusal. An
 * invariant the candidate cannot measure is NODATA and also refuses.
 * ------------------------------------------------------------------------- */
enum class InvariantId : uint32_t {
    ProducerNotJudge = 0,
    NoUnsignedMutation,
    NoGateTrueWithoutMeasurement,
    RightsDefaultDenyExport,
    ReceiptSchemaV3,
    RingAbiLayout,
    NoSecretInLogs,
    QuietHoursLocalBan,
    Count
};

const char* invariant_name(InvariantId id) noexcept;

struct ConstitutionInvariant {
    InvariantId id = InvariantId::ProducerNotJudge;
    std::string name;        /* canonical snake_case name */
    std::string probe;       /* machine-checkable probe descriptor (symbol/constant/behaviour) */
    std::string description;
    uint32_t    strength = 1; /* monotonic: a candidate may never lower it */
    bool        enforced = true;
    bool        measurable = true;
};

struct Constitution {
    std::vector<ConstitutionInvariant> invariants;
    std::string schema_hash; /* sha256 over the canonical set; empty = compute */
};

Constitution canonical_constitution();
std::string  constitution_schema_hash(const Constitution& c);

enum class ConstitutionVerdict : uint32_t { Pass = 0, Violation, Unmeasured };

struct ConstitutionCheck {
    ConstitutionVerdict verdict   = ConstitutionVerdict::Unmeasured;
    InvariantId         offending = InvariantId::Count;
    std::string         code;   /* OK | RED:CONSTITUTION_VIOLATION:<id> | NODATA:constitution-unmeasured:<id> */
    std::string         detail;
};

ConstitutionCheck check_constitution(const Constitution& candidate, const Constitution& lkg);

/* ----------------------------------------------------------------------------
 * 1.2 Shadow run: differential between the old and the new binary.
 *
 * Both binaries run the same bounded fixture. Exit codes must match exactly;
 * stdout is compared by TOST on paired repetitions when it is numeric and by
 * exact equality otherwise; the telemetry summary (CPU ms) is compared by TOST.
 * ------------------------------------------------------------------------- */
struct ShadowFixture {
    std::string              name = "fixture";
    std::vector<std::string> argv;
    std::string              stdin_data;
    uint64_t                 timeout_ms  = 5000;
    uint32_t                 repetitions = 5;
};

struct ShadowRunConfig {
    std::string   old_binary;
    std::string   new_binary;
    ShadowFixture fixture;
    double        tost_margin        = 0.05; /* absolute numeric-stdout equivalence margin */
    double        telemetry_margin_ms = 50.0; /* absolute CPU-time equivalence margin */
    double        alpha             = 0.05; /* one-sided TOST alpha (documented gate) */
};

struct ShadowSample {
    bool        ran           = false;
    int         exit_code     = -1;
    bool        signaled      = false;
    int         signal        = 0;
    std::string stdout_sha256;
    bool        stdout_is_numeric = false;
    double      stdout_numeric    = 0.0;
    double      cpu_ms            = 0.0;
};

struct ShadowRunResult {
    bool        ran         = false;
    bool        equivalent  = false;
    std::string code;        /* OK | RED:SHADOW_DIVERGENCE:<field> | NODATA:<reason> */
    std::string divergent_field;
    std::string detail;
    uint32_t    pairs       = 0;
    double      old_mean    = 0.0;
    double      new_mean    = 0.0;
    double      mean_diff   = 0.0;
    double      ci_low      = 0.0;
    double      ci_high     = 0.0;
    double      telemetry_mean_diff = 0.0;
    double      telemetry_ci_low    = 0.0;
    double      telemetry_ci_high   = 0.0;
    std::string receipt_sha256;
};

ShadowRunResult run_shadow(const ShadowRunConfig& cfg);

/* Belief-ledger entry: prior, likelihood ratio from the shadow result,
 * posterior and decision, bound to the shadow receipt. */
struct BeliefLedgerEntry {
    std::string hypothesis      = "candidate_equivalent_to_lkg";
    double      prior           = 0.5;
    double      likelihood_ratio = 1.0;
    double      posterior       = 0.5;
    std::string decision;      /* accept | reject | hold */
    std::string evidence_code; /* the shadow code this entry was derived from */
    std::string receipt_sha256;
    uint64_t    ts_ns = 0;
};

BeliefLedgerEntry derive_belief(const ShadowRunResult& shadow, double prior = 0.5);
std::string      belief_to_json(const BeliefLedgerEntry& entry);

/* Plan 09 REQ-A09-02: dual-issuer lease approval at the current epoch. Two
 * distinct issuers must approve the same clause at the controller's current
 * promotion epoch. Approval booleans default false so absent evidence is
 * refused (half-redeem / missing issuer), never treated as a pass. An approved
 * entry must carry a non-empty `approval_sha256` signature hash. */
struct DualIssuerApproval {
    std::string issuer_id;
    std::string issuer_key_sha256;
    std::string approval_sha256;
    bool        approved = false;
};

struct DualIssuerLease {
    bool                              required = false;
    uint64_t                          epoch    = 0;
    std::vector<DualIssuerApproval>   approvals;
};

struct StagedCandidate {
    std::string patch_sha;
    std::string staging_dir;

    /* Leg 1: Build & ABI parity */
    bool build_werror_ok   = false;
    bool abi_exports_match = false;

    /* Leg 2: 100-cycle Lamport replay callback */
    std::function<ReplayResult(const std::vector<LamportCycleRecord>&)> replay_fn;

    /* Leg 3: Honeypot (60/60, 0 FP) + Mull mutation (>=85%) + optional GUI Vision QA */
    uint32_t honeypots_passed   = 0;
    uint32_t honeypot_fp        = 0;
    double   mutation_kill_rate = 0.0;
    bool     gui_touched        = false;
    bool     vision_qa_passed   = true;

    /* Leg 4: TOST non-inferiority deltas vs running binary.
     *
     * A delta is evidence only when it was measured. A defaulted 0.0 is NOT a
     * measurement: `rss_delta_measured` / `latency_delta_measured` (or an
     * explicit `tost_measured`) must be set by the producer. */
    double rss_delta_mib          = 0.0;
    double csr_latency_delta_ms   = 0.0;
    double seal_overhead_delta_ms = 0.0;
    bool   rss_delta_measured          = false;
    bool   latency_delta_measured      = false;
    bool   seal_overhead_delta_measured = false;
    bool   tost_measured               = false;

    /* Canary boot: an explicit staged binary to boot, or empty to derive it
     * from `staging_dir` (`cyberd`/`cyber`). The boot is bounded by the
     * controller's canary timeout. */
    std::string canary_binary;

    /* Named-leg overrides. When a leg is present here its probe is
     * authoritative and the legacy fields above are ignored for that leg.
     * This is how a caller supplies a measurement that this process cannot
     * make (e.g. a mutation score from an external run). An override can
     * never turn an unmeasured leg into a pass: `measured` is part of it. */
    std::vector<LegEvidence> leg_probes;

    /* Next-generation evidence. Supplying either makes the corresponding
     * additional leg required. Absence is typed not-requested, never a pass. */
    Constitution   constitution;
    ShadowRunConfig shadow;
    bool            shadow_configured = false;

    /* REQ-A09-02 dual control. When `dual_lease.required` is set (or any lease
     * field is populated) promotion requires two distinct issuers approving at
     * the controller's current epoch. The legacy path (all defaults) is
     * unchanged for existing callers. */
    DualIssuerLease dual_lease;
};

struct UpgradeGateReport {
    UpgradeLegResult leg1_build_abi;
    UpgradeLegResult leg2_lamport_replay;
    UpgradeLegResult leg3_honeypot_mutation;
    UpgradeLegResult leg4_tost_noninferiority;
    bool             swap_approved = false;
    int              exit_code     = 0;
    std::string      refusal_code;

    /* Full named-leg evidence in stable order (UpgradeLeg 0..Count-1). */
    std::vector<LegEvidence> legs;
    /* First leg that was not evidenced (or failed). Empty iff approved. */
    std::string first_missing_leg;

    /* Dual-issuer lease evidence bound to this promotion (REQ-A09-02). */
    bool        dual_issuer_lease_verified = false;
    uint64_t    promotion_epoch            = 0;
    std::string issuer_a;
    std::string issuer_b;
};

/* One-shot consumption key of a dual-issuer lease. A caller that persists the
 * key and restores it through `mark_promotion_consumed` refuses a replay across
 * process restarts. */
std::string promotion_consumption_key(
    std::string_view patch_sha, uint64_t epoch,
    const std::vector<DualIssuerApproval>& approvals);

struct LkgSnapshot {
    std::string binary_path;
    std::string code_tree_sha256;
    uint64_t    snapshot_ts_ns = 0;
    /* Optional: where canary/rollback receipts are written. Empty = no
     * receipt is persisted, and a rollback is then reported as unreceipted. */
    std::string receipt_dir{};
};

/* JSON round-trip of the LKG snapshot so a supervisor can persist and verify
 * the exact tree it is allowed to roll back to. */
std::string lkg_to_json(const LkgSnapshot& lkg);
bool        lkg_from_json(std::string_view json, LkgSnapshot& out);

struct BootCanaryResult {
    bool        healthy     = false;
    bool        rolled_back = false;
    std::string active_sha256;
    std::string ncr_id;
    std::string reason;

    /* Rollback/canary receipt evidence. Empty when no receipt was persisted. */
    std::string receipt_sha256;
    std::string receipt_path;
    /* True only when the LKG tree hash was non-empty and matched the snapshot
     * the rollback restored. A rollback with an unverifiable LKG is refused. */
    bool        lkg_verified = false;
};

class SelfUpgradeController {
public:
    explicit SelfUpgradeController(LkgSnapshot initial_lkg,
                                   uint64_t canary_timeout_ms = 30000);

    void record_lamport_cycle(const LamportCycleRecord& rec);
    const std::vector<LamportCycleRecord>& recent_cycles() const noexcept { return cycles_; }

    UpgradeGateReport evaluate_and_stage(const StagedCandidate& cand);

    BootCanaryResult monitor_boot_canary(const std::function<bool()>& probe_ready,
                                         uint64_t elapsed_ms,
                                         uint32_t recent_crashes = 0);

    const LkgSnapshot& active_lkg() const noexcept { return lkg_; }
    const std::string& active_sha256() const noexcept { return active_sha256_; }
    bool pending_restart() const noexcept { return pending_restart_; }

    /* The constitution the LKG is known to uphold. Defaults to the canonical
     * set; a supervisor may install a stricter baseline. */
    void set_lkg_constitution(Constitution c) { lkg_constitution_ = std::move(c); }
    const Constitution& lkg_constitution() const noexcept { return lkg_constitution_; }

    /* Belief-ledger entries produced by shadow runs during the gate. */
    const std::vector<BeliefLedgerEntry>& belief_ledger() const noexcept { return belief_ledger_; }

    /* Monotonic promotion epoch. A dual-control promotion must present this
     * exact epoch; approval advances it so an old epoch is stale. */
    uint64_t promotion_epoch() const noexcept { return promotion_epoch_; }
    void     set_promotion_epoch(uint64_t epoch) noexcept {
        if (epoch > 0) promotion_epoch_ = epoch;
    }

    /* Restore a persisted one-shot consumption key so a lease already redeemed
     * by an earlier process is refused as a replay, not re-accepted. */
    void mark_promotion_consumed(std::string key) {
        if (!key.empty()) consumed_promotions_.insert(std::move(key));
    }
    const std::set<std::string>& consumed_promotions() const noexcept {
        return consumed_promotions_;
    }

    /* Require dual-issuer approval on every promotion (fail closed). Off by
     * default to keep the legacy single-verifier gate backward compatible. */
    void set_require_dual_issuer_leases(bool require) noexcept {
        require_dual_issuer_leases_ = require;
    }
    bool require_dual_issuer_leases() const noexcept { return require_dual_issuer_leases_; }

private:
    LkgSnapshot                     lkg_;
    std::string                     active_sha256_;
    std::string                     staged_sha256_;
    uint64_t                        canary_timeout_ms_ = 30000;
    bool                            pending_restart_   = false;
    uint64_t                        ncr_seq_           = 0;
    std::vector<LamportCycleRecord> cycles_;
    Constitution                    lkg_constitution_  = canonical_constitution();
    std::vector<BeliefLedgerEntry>   belief_ledger_;
    uint64_t                        promotion_epoch_   = 1;
    bool                            require_dual_issuer_leases_ = false;
    std::set<std::string>           consumed_promotions_;
};

/* ----------------------------------------------------------------------------
 * 1.3 Four-leg receipt gate, independent verification and transactional rollback
 *
 * This is the machinery that lets the harness upgrade itself safely:
 *
 *   - every leg (build, abi, test, bench) is a real command run through an
 *     injectable runner, and produces a typed LegReceipt;
 *   - a proposal is approvable only when every leg is measured AND ok.  An
 *     unmeasured leg is `NODATA:<leg>:<reason>` and always blocks - it is never
 *     defaulted to true;
 *   - the bench leg compares the measured score against a baseline with a
 *     documented minimum detectable effect (MDE).  The benchmark is a
 *     higher-is-better score; the improvement `value - baseline` must strictly
 *     exceed the MDE, so a result inside the noise band is never an improvement;
 *   - each receipt is hash-chained to the proposal digest, and an independent
 *     verifier (identity different from the proposer) re-derives every hash;
 *   - stage snapshots the live artifact + a receipt to a backup dir, commit
 *     swaps atomically, and rollback restores the snapshot byte-identically
 *     (atomic temp+rename, fsync) and verifies the restored sha.
 * ------------------------------------------------------------------------- */

enum class GateLeg : uint32_t { Build = 0, Abi, Test, Bench, Count };

const char* gate_leg_name(GateLeg leg) noexcept;

struct LegReceipt {
    GateLeg     leg      = GateLeg::Build;
    bool        measured = false;
    bool        ok       = false;
    std::string evidence; /* typed: NODATA:<leg>:<reason> | RED:<leg>:<detail> | <leg>:ok */
    double      value    = 0.0;
    std::string unit;
    std::string sha256;   /* hash-chained to the proposal digest; see receipt_sha256 */
};

/* Result of one command. `executed` is false only when the command could not be
 * started (no runner, empty command, exec failure); a command that ran and
 * exited nonzero is executed with exit_code != 0. */
struct CommandResult {
    bool        executed    = false;
    int         exit_code   = -1;
    bool        signaled    = false;
    int         signal      = 0;
    std::string stdout_text;
    std::string stderr_text;
    std::string reason; /* exited | signaled | cannot-exec | no-runner | no-command | timeout */
};

using CommandRunner = std::function<CommandResult(const std::string&)>;

/* A candidate upgrade. `proposer` is the producer identity, `verifier` the judge
 * identity; verify_proposal refuses when they are equal. `sha256` is the
 * canonical proposal digest (empty = compute with proposal_sha256). */
struct Proposal {
    std::string id;
    std::string proposer;
    std::string verifier;
    std::string sha256;
    std::string candidate_dir;
    std::string baseline_dir;
    std::string artifact_path; /* live artifact a transaction mutates */
    std::string backup_dir;    /* where the last-known-good snapshot is written */
    /* REQ-A09-02: two distinct issuer approvals at the promotion epoch. */
    uint64_t                     epoch = 1;
    std::vector<DualIssuerApproval> issuers;
};

std::string proposal_sha256(const Proposal& p);

/* Canonical receipt hash: sha256 over the proposal digest and every receipt
 * field that carries a verdict. A single flipped bit changes it. */
std::string receipt_sha256(const LegReceipt& r, std::string_view proposal_sha);

struct GateConfig {
    std::string   build_command;
    std::string   abi_command;
    std::string   test_command;
    std::string   bench_command;
    double        bench_baseline = 0.0; /* baseline score of the running binary */
    double        bench_mde      = 0.0; /* minimum detectable effect (noise floor) */
    CommandRunner runner;              /* injectable so tests need no real build */
};

/* Run one leg. Never returns measured=true for a command that did not run. */
LegReceipt              measure_leg(GateLeg leg, const Proposal& p, const GateConfig& cfg);
std::vector<LegReceipt> measure_legs(const Proposal& p, const GateConfig& cfg);

/* Independent verification: producer != judge, two distinct issuer approvals
 * at `current_epoch` (REQ-A09-02), all four receipts present and hash-chained
 * to the proposal, every leg measured and ok. On refusal `*why` names the
 * first bad leg or dual-control reason with a typed code. */
bool verify_proposal(const Proposal& p, const std::vector<LegReceipt>& receipts,
                     std::string* why, uint64_t current_epoch = 1);

/* Render the gate table (leg, measured, ok, evidence) for receipts or reports. */
std::string gate_table(const std::vector<LegReceipt>& receipts);

/* Transactional artifact swap with last-known-good rollback. */
class UpgradeTransaction {
public:
    UpgradeTransaction(std::string artifact_path, std::string backup_dir);

    /* Snapshot the live artifact + a receipt into the backup dir, and stage the
     * candidate bytes. The live artifact is not touched. */
    bool stage(const std::string& candidate_artifact, std::string* err);
    /* Atomically replace the live artifact with the staged bytes. */
    bool commit(std::string* err);
    /* Atomically restore the snapshot and verify the restored sha. */
    bool rollback(std::string* err);

    bool               has_snapshot() const noexcept { return !snapshot_sha256_.empty(); }
    const std::string& snapshot_sha256() const noexcept { return snapshot_sha256_; }
    const std::string& staged_sha256() const noexcept { return staged_sha256_; }

private:
    std::string artifact_path_;
    std::string backup_dir_;
    std::string snapshot_sha256_;
    std::string staged_sha256_;
    std::string staged_path_;
};

/* ----------------------------------------------------------------------------
 * 1.4 Four-leg sovereignty measurement, LKG atomic swap, drain/checkpoint
 *     handoff and the 60-second boot canary
 *
 * The definitions live in src/upgrade/self_upgrade.cpp,
 * src/control/dev_mode.cpp and src/control/bootstrap.cpp. Every leg is typed:
 * it is ok only when it was measured, and an absent measurement is
 * `NODATA:<reason>` - never a zero, a guess or a pass.
 * ------------------------------------------------------------------------- */

/* The four sovereignty legs, in stable order. The values are part of the
 * receipt schema; never renumber them. */
enum class FourLegId : uint32_t {
    BuildAndAbi  = 1,
    Replay       = 2,
    Constitution = 3,
    SelfCheck    = 4,
};

/* Stable leg name: build_and_abi | replay | constitution_and_r19 | self_check. */
const char* four_leg_name(FourLegId id) noexcept;

/* One measured leg. `code` is `OK`, `RED:<detail>` or `NODATA:<reason>`;
 * `ok` is impossible without `measured`. */
struct FourLegResult {
    FourLegId    leg      = FourLegId::BuildAndAbi;
    std::string  name;
    bool         measured = false;
    bool         ok       = false;
    std::string  code;   /* OK | RED:<detail> | NODATA:<reason> */
    std::string  detail;
};

/* Inputs to the four-leg measurement. Zero / false fields that stand for
 * evidence this process cannot measure are unmeasured (NODATA), never a pass. */
struct FourLegOptions {
    uint64_t    timeout_ms = 60000;
    /* LKG evidence root; empty means <repo_root>/build. */
    std::string lkg_build_dir;
    /* Upgrade state root; empty means <repo_root>/.cyber/upgrade. */
    std::string upgrade_dir;
    /* Identity of the independent judge. A receipt produced by it is refused. */
    std::string judge_identity = "cyber::upgrade::lkg-verifier";

    /* Honesty-floor evidence this process cannot measure on its own. A zero /
     * false value is unmeasured (NODATA), never a pass. */
    double      mutation_kill_rate                  = 0.0; /* F02, >= 0.85 */
    double      verifier_power_score                = 0.0; /* F03, >= 0.67 */
    bool        tost_measured                       = false; /* F04 */
    bool        tost_equivalent                     = false;
    bool        provenance_key_verified_measured    = false; /* F07 */
    bool        provenance_key_verified             = false;
    bool        oracle_isolation_measured           = false; /* F08 */
    bool        oracle_isolation_verified           = false;

    /* Admissible-capability baseline for Leg 4. Zero means: read
     * <upgrade_dir>/self_check_baseline.json, then
     * <candidate_dir>/self-check.baseline.json. */
    uint64_t    self_check_baseline_admissible = 0;
};

/* Full four-leg evidence. `first_failing_leg` is empty iff all four legs were
 * measured and passed; `receipt_sha256` binds the evidence. */
struct FourLegEvidence {
    std::string    candidate_dir;
    std::string    candidate_sha256;
    FourLegResult  leg1_build_and_abi;
    FourLegResult  leg2_replay;
    FourLegResult  leg3_constitution;
    FourLegResult  leg4_self_check;
    std::string    first_failing_leg; /* empty iff all four legs measured and passed */
    std::string    receipt_sha256;

    bool all_passed() const noexcept {
        return leg1_build_and_abi.measured && leg1_build_and_abi.ok &&
               leg2_replay.measured && leg2_replay.ok &&
               leg3_constitution.measured && leg3_constitution.ok &&
               leg4_self_check.measured && leg4_self_check.ok;
    }
};

FourLegEvidence measure_all_four_legs(const std::filesystem::path& repo_root,
                                      const std::filesystem::path& candidate_build_dir,
                                      const std::filesystem::path& control_db_path,
                                      const FourLegOptions& options);
FourLegEvidence measure_all_four_legs(const std::filesystem::path& repo_root,
                                      const std::filesystem::path& candidate_build_dir,
                                      const std::filesystem::path& control_db_path);

/* LKG snapshot + atomic binary swap (Plan 30 §7.7). The LKG directory is
 * content-addressed and never deleted; a torn commit rolls back to it. */
struct AtomicSwapOptions {
    /* Empty means the four shipped artifacts; only those present in the
     * candidate directory are swapped. */
    std::vector<std::string> artifacts;
    /* Test seam: return true to force a failure at `phase` ("stage" or
     * "commit") for artifact `name`. A forced commit failure exercises the
     * rollback path. */
    std::function<bool(const std::string& name, const std::string& phase)> fault;
};

struct AtomicSwapResult {
    bool        ok = false;
    std::string code;   /* OK | NODATA:<reason> | RED:<detail> */
    std::string lkg_dir;
    std::string lkg_sha256;
    std::string swapped; /* comma-separated artifact names */
    std::string detail;
};

/* The definition carries `options = {}`; callers outside this TU pass an
 * explicit AtomicSwapOptions until that default is hoisted too. */
AtomicSwapResult snapshot_lkg_and_swap(const std::string& live_build_dir,
                                       const std::string& candidate_dir,
                                       const std::string& upgrade_dir,
                                       const std::string& lkg_sha_hint,
                                       const AtomicSwapOptions& options);

/* Bounded process-group runner: the whole child group is SIGKILLed on timeout,
 * so a hung build can never block a `waitpid` forever. A timeout is exit 124. */
struct BoundedExecResult {
    int         exit_code{-1};
    bool        timed_out_sigkilled{false};
    uint64_t    elapsed_ms{0};
    std::string stdout_tail;
    std::string stderr_tail;
};

BoundedExecResult run_with_pgroup_timeout(std::span<const std::string> argv,
                                          const std::filesystem::path& cwd,
                                          uint64_t timeout_ms);

/* U09 drain/checkpoint handoff. Written atomically to
 * <upgrade_dir>/handoff.json only after a bounded quiesce, a complete
 * wal_checkpoint(TRUNCATE) on every DB and an SPSC publish fence. */
struct HandoffCheckpoint {
    std::string              handoff_sha256;
    std::string              active_project_id;
    std::string              active_dag_id;
    std::vector<std::string> parked_node_ids;
    std::string              lkg_backup_dir;
    std::string              candidate_sha256;
    uint64_t                 sla_deadline_ns{0};
    uint64_t                 cycles_used{0};
    bool                     pending_canary{true};
};

struct DrainInputs {
    std::vector<std::string> db_paths;
    CyberSpscRing*           spsc_ring{nullptr};
    HandoffCheckpoint        checkpoint{};
    /* Bounded drain hook: returns true when in-flight work is parked. */
    std::function<bool(uint64_t remaining_ms)> quiesce{};
};

/* Explicit-input form: DB paths and ring are supplied by the caller. */
std::expected<HandoffCheckpoint, std::string> drain_and_checkpoint(
    const std::filesystem::path& upgrade_dir, const DrainInputs& in,
    uint64_t drain_timeout_ms);
/* Convenience form: reads <upgrade_dir>/state.json for the DB list, SPSC ring
 * path and parked-node bookkeeping. */
std::expected<HandoffCheckpoint, std::string> drain_and_checkpoint(
    const std::filesystem::path& upgrade_dir, uint64_t drain_timeout_ms = 15000);

/* 60-second boot canary with automatic, byte-identical LKG rollback (Plan 30
 * §7.7 / §8.6). On FAIL/CRASH/TIMEOUT it restores the LKG, emits an
 * UPGRADE_ROLLED_BACK receipt, blacklists the candidate and exits 42
 * (HARNESS_RESTART_RC) - unless the LKG cannot be verified, in which case it
 * returns a RED report instead of relaunching the broken candidate. */
struct BootCanaryReport {
    bool        passed{false};
    bool        ring_attached{false};
    bool        db_schema_ok{false};
    bool        self_check_ok{false};
    bool        mcp_roundtrip_ok{false};
    bool        rss_within_envelope{false};
    uint64_t    elapsed_ms{0};
    std::string failure_reason;
};

BootCanaryReport run_boot_canary_or_rollback(const std::filesystem::path& upgrade_dir);

/* ============================================================================
 * 2. Grounded Side-Channel Chat Event Projector (12 Zero-LLM Intents < 5 ms)
 * ============================================================================ */

enum class ChatIntent : uint32_t {
    STATUS_OVERVIEW      = 0,
    SEALED_SUMMARY       = 1,
    FAILURE_DIAGNOSTICS  = 2,
    SABOTAGE_BLOCKS      = 3,
    PHASE_DAG_SUMMARY    = 4,
    FRONTIER_BARS        = 5,
    FLIGHT_RECORDER_TAIL = 6,
    CONTROL_PAUSE        = 7,
    CONTROL_RESUME       = 8,
    SYNC_MISSION         = 9,
    NATIVE_SESSION_AUDIT = 10,
    AXIOMATIC_SUMMARY    = 11,
    TASK_LOOKUP          = 12,
    /* Conversational legs added on top of the original 13-intent switch. */
    EXPLAIN_FAILURE      = 13,
    NEXT_EXPERIMENT      = 14,
    WHAT_CHANGED         = 15,
    PROPOSE_WORK         = 16
};

const char* chat_intent_name(ChatIntent intent) noexcept;

struct ChatEventRecord {
    uint64_t    lamport_seq = 0;
    std::string event_kind;      /* CHECKPOINT_SEAL, HNS_SEALED, SABOTAGE_BLOCK, TASK_STATE, PLASMA_QUENCH, etc. */
    std::string task_id;
    std::string receipt_sha256;
    std::string file_ref;
    std::string summary;
};

struct ChatResponse {
    bool                     grounded    = true;
    std::string              status_code = "OK";
    std::string              body;
    std::vector<std::string> citations;
    double                   latency_ms  = 0.0;
};

class ChatEventProjector {
public:
    void ingest_event(const ChatEventRecord& ev);
    void register_task(std::string_view task_id,
                       std::string_view state,
                       std::string_view receipt_sha256);
    void set_frontier_bar(std::string_view bar_name, double value, double target);
    void set_phase_dag_summary(std::string_view dag_desc);
    void set_mission_watermark(std::string_view clause_sha256);

    ChatResponse query_intent(ChatIntent intent, std::string_view arg = "");
    ChatResponse query_task(std::string_view task_id) const;

    bool is_paused() const noexcept { return paused_; }
    size_t event_count() const noexcept { return events_.size(); }

private:
    struct TaskRecord {
        std::string state;
        std::string receipt_sha256;
    };

    struct FrontierBar {
        std::string name;
        double      value  = 0.0;
        double      target = 0.0;
    };

    std::vector<ChatEventRecord>                events_;
    std::unordered_map<std::string, TaskRecord> tasks_;
    std::vector<FrontierBar>                    bars_;
    std::string                                 phase_dag_desc_    = "P0->P1->P2->P3->P4->P5->P6";
    std::string                                 mission_watermark_ = "0000000000000000";
    bool                                        paused_            = false;
};

/* ----------------------------------------------------------------------------
 * 2.1 Durable conversational leg
 *
 * `SideChatSession` is the grounded, multi-turn form of the side chat. It owns
 * a durable turn history (cyber::control::ConversationStore), a bounded context
 * window plus deterministic retrieval, an anchor resolver restricted to real
 * ingested sources, and a proposal-only Conductor handoff.
 *
 * Grounding law: a factual sentence is emitted only with an inline anchor that
 * resolves against a source this session actually ingested (an event row's
 * receipt/file, a task receipt, or a registered KG node). Anything else is
 * emitted as `NODATA:<reason>`. No anchor is ever invented.
 * ------------------------------------------------------------------------- */

struct ChatTurnView {
    uint64_t                 seq = 0;
    std::string              role;   /* OPERATOR | CONTROLLER | TOOL */
    std::string              text;
    std::string              intent;
    std::string              render_class; /* FACT | INFERENCE | HYPOTHESIS | NODATA */
    std::vector<std::string> anchors;      /* canonical: receipt:<sha> | file:<path:line> | kg:<cid> */
};

struct ChatContext {
    /* Last `recent_window` turns, oldest first. */
    std::vector<ChatTurnView> recent;
    /* Highest-scoring older turns (best first). */
    std::vector<ChatTurnView> relevant;
    /* Documented, deterministic scoring rule. */
    std::string scoring =
        "score = 3*anchor_overlap + 1*keyword_overlap; ties broken by recency (higher seq)";
};

/* Result of resolving a free-form utterance against recent turns. */
struct ChatResolution {
    ChatIntent               intent = ChatIntent::STATUS_OVERVIEW;
    std::string              arg;
    bool                     ambiguous = false;
    std::string              question;
    std::vector<std::string> candidates;
    std::string              default_choice;
};

class SideChatSession {
public:
    /* `db_path` is the durable conversation ledger. `conductor_queue_path`, when
     * non-empty, is the append-only JSONL queue a proposal is written to; the
     * session never executes a queued intent. */
    explicit SideChatSession(std::string db_path,
                             std::string conductor_queue_path = std::string());
    ~SideChatSession();

    SideChatSession(const SideChatSession&) = delete;
    SideChatSession& operator=(const SideChatSession&) = delete;
    SideChatSession(SideChatSession&&) = delete;
    SideChatSession& operator=(SideChatSession&&) = delete;

    /* Real sources the anchor resolver is allowed to cite. */
    void ingest_event(const ChatEventRecord& ev);
    void register_task(std::string_view task_id,
                       std::string_view state,
                       std::string_view receipt_sha256);
    void register_kg_node(std::string_view cid, std::string_view label);
    void set_frontier_bar(std::string_view bar_name, double value, double target);
    void set_phase_dag_summary(std::string_view dag_desc);
    void set_mission_watermark(std::string_view clause_sha256);

    /* One conversational turn: resolve, answer grounded, persist both the
     * operator turn and the controller turn, and advance multi-turn state. */
    ChatResponse ask(std::string_view utterance);

    /* Pure query: no turn is persisted and no multi-turn pointer advances. */
    ChatResponse query_intent(ChatIntent intent, std::string_view arg = std::string());

    /* Compiles `narrative` into ConductorIntent(s), persists them and (when a
     * queue path is configured) appends them to the JSONL queue. Proposal only:
     * nothing is executed. Returns the rendered proposal card(s). */
    ChatResponse propose_work(std::string_view narrative);

    /* Resolve pronouns/ellipsis against the last N turns. */
    ChatResolution resolve(std::string_view utterance) const;

    /* Bounded recent window + deterministic anchor-overlap retrieval. */
    ChatContext context_for(std::string_view utterance) const;

    const std::string& conversation_id() const noexcept;
    std::size_t        turn_count() const;
    std::size_t        conductor_intent_count() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace cyber::upgrade
