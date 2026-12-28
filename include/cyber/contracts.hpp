#pragma once

/*
 * VER-09 canonical cut-wire registry (Plan 30 §10.2 + Plan 31 §12.2) and the
 * Wave-4 verifier-hardening contracts (`U02` calibration, `W4` Red-Team Twin,
 * `AntiGoodhartSentinel`).
 *
 * This header is the single compiled authority for the 90 blocking cut-wires:
 * 40 Plan 30 entries (`kPlan30Cutwires`, full CutwireContract records) and 50
 * Plan 31 entries (`CW_31_01..50`, POD records registered in
 * src/metrology/contract_registry_p31.inc).  `verify_contract_registry()`
 * reconciles both tables, so a cut-wire that is not registered can never be
 * reported as verified, and a probe binary that is absent is reported as a
 * typed NODATA rather than a pass.
 *
 * Every new declaration lives here because this lane owns exactly one new
 * header; the implementations live in src/metrology/contract_registry.cpp
 * (registry), src/metrology/diff_mutator.cpp (U02) and
 * src/metrology/verifier.cpp (AntiGoodhartSentinel, Red-Team Twin).
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::metrology {

/* ------------------------------------------------------------------ */
/* VER-09 canonical cut-wire contract registry (Plan 30 §10.2)        */
/* ------------------------------------------------------------------ */

struct CutwireContract {
    std::string id;              // e.g. "CW_30_01"
    std::string owner_plane;     // L0..L10
    std::string owner_file;      // Exact .cpp/.cs path
    std::string red_token;       // Exact machine-readable RED/NODATA token emitted on breach
    std::string fixture_path;     // Deterministic negative-control fixture
    std::string canonical_probe; // Exact CLI/test command proving enforcement
    /* Reconciled state of the three paths above against the on-disk tree.
     * Absence is always typed (Law 3): a missing owner file, fixture or probe
     * binary is declared as a `NODATA:` marker, never silently kept as if it
     * were present.  A `PRESENT`/`RUNNABLE` claim that the tree does not back
     * is a structural violation (validate_cutwire_contract reports it). */
    std::string owner_status;    // "PRESENT" | "NODATA:owner-file-not-yet-created:<path>"
    std::string probe_status;    // "RUNNABLE" | "NODATA:probe-...:<name>"
    std::string fixture_status;  // "PRESENT" | "NODATA:fixture-not-yet-created:<path>"
};

inline constexpr size_t kPlan30CutwireCount = 40;
/* Plan 31 registers CW_31_01..50 as POD entries in
 * src/metrology/contract_registry_p31.inc. */
inline constexpr size_t kPlan31CutwireCount = 50;
inline constexpr size_t kTotalCutwireCount = kPlan30CutwireCount + kPlan31CutwireCount;

extern const std::array<CutwireContract, kPlan30CutwireCount> kPlan30Cutwires;

/* Read-only descriptor spanning both Plan 30 (CW_30_01..40) and Plan 31
 * (CW_31_01..50) cut-wire tables so L5 auditors can reconcile all 90 contracts
 * against any repository root without depending on contract_registry_p31.inc. */
struct CutwireDescriptor {
    std::string id;
    std::string plan;            // "30" or "31"
    std::string owner_plane;
    std::string owner_file;
    std::string fixture_path;    // empty for Plan 31 entries
    std::string red_token;
    std::string canonical_probe;
    std::string declared_status; // "RUNNABLE" | "NODATA:..."
};

std::vector<CutwireDescriptor> list_all_cutwires();

/* Lookup by exact cut-wire id across BOTH tables (CW_30_01..40 and
 * CW_31_01..50).  Returns std::nullopt when the id is not registered.  This is
 * the unified replacement for the earlier Plan-30-only lookup: a CW_31 wire
 * used to be invisible here, so a verifier that resolved wires by id could
 * never reach one. */
std::optional<CutwireDescriptor> find_cutwire(std::string_view id);

/* One observed probe outcome for a cut-wire.  The probe is the exact
 * canonical_probe command, its captured exit code/output, and whether the
 * artifact it judged was produced from the current tree. */
struct ContractProbeObservation {
    int         exit_code = 0;
    std::string output;
    bool        artifact_fresh = true;
};

/* Classifies one probe observation for `contract`:
 *   - contract.probe_status               when it is a typed NODATA marker (the
 *                                         probe is not runnable yet, so no
 *                                         observation may be promoted to PASS);
 *   - "PASS"                              exit 0, no red token, fresh artifact;
 *   - contract.red_token                  probe failed or printed the red token;
 *   - "RED:contracts:stale-artifact"       passing probe judged a stale artifact;
 *   - "NODATA:contract-incomplete"         fixture/probe/red token missing.
 * A missing observation is never promoted to PASS. */
std::string classify_contract_outcome(const CutwireContract& contract,
                                      const ContractProbeObservation& obs);

/* ------------------------------------------------------------------ */
/* Plan 31 combined cut-wire verification (CW_31_01..50)               */
/* ------------------------------------------------------------------ */

/* Minimal projection of one cut-wire that the combined verifier needs.  The
 * Plan 31 table is a POD include (contract_registry_p31.inc); this seam lets a
 * caller - and the validator test - classify an entry, including a mutated
 * one whose probe is `false`, without depending on the include. */
struct CutwireProbeSpec {
    std::string_view id;
    std::string_view canonical_probe;
    std::string_view declared_status; // "RUNNABLE" | "NODATA:<kind>:<artifact>[:detail]"
    std::string_view red_token;       // exact RED token emitted on breach
};

enum class CutwireState : uint8_t { Present, Runnable, Nodata, Red };

struct CutwireOutcome {
    std::string id;
    CutwireState state = CutwireState::Nodata;
    std::string detail;  // typed reason, red token, or missing artifact
    int probe_rc = -1;   // real exit code when probe_executed
    bool probe_executed = false;
    /* "PRESENT" | "RUNNABLE" | "NODATA(<detail>)" | "RED(<detail>)" */
    std::string render() const;
};

struct CutwireProbePolicy {
    /* Empty => the repository that owns contracts.hpp. */
    std::filesystem::path root;
    /* Run the probe (bounded) and record its real exit code.  Off by default:
     * `cyber contracts verify` reconciles the registry without side effects;
     * `--exec` or a test opts in. */
    bool execute_probes = false;
    std::uint64_t timeout_ms = 30000;
};

/* Reconciles one cut-wire against the tree:
 *   - every binary/script/dotnet assembly its probe names must exist, else
 *     NODATA(missing-binary:<name>) / NODATA(missing-script:<path>);
 *   - a declared NODATA marker must still name a really absent artifact (a
 *     stale marker is RED);
 *   - with execute_probes, the probe is run and its real rc recorded; a
 *     non-zero rc or the red token in the output is RED.
 * Two-sided by construction: a clean entry is PRESENT/RUNNABLE, a planted
 * failure (`false`) is RED. */
CutwireOutcome classify_cutwire_probe(const CutwireProbeSpec& spec,
                                      const CutwireProbePolicy& policy);

/* ------------------------------------------------------------------ */
/* Two-sided proof receipts (CW_30_01..40 and CW_31_01..50)            */
/* ------------------------------------------------------------------ */

/* One executed two-sided proof.  A cut-wire is two-sided only when BOTH legs
 * are observed on the same registration:
 *   intact : the registered probe passes (rc == 0, no red-token line);
 *   cut    : a deliberately cut variant of that same probe fails (rc != 0,
 *            not a timeout / shell "command not found").
 * A passing cut leg means the probe cannot tell an intact wire from a cut one,
 * so the wire is NOT two-sided no matter how green the intact leg is.  Every
 * non-verdict is typed - `NODATA:<reason>` when no cut surface could be built,
 * `NOT_TWO_SIDED:<reason>` when both legs ran but did not separate. */
struct CutwireTwoSidedReceipt {
    std::string id;
    std::string probe;         // intact command actually executed
    std::string cut_probe;     // cut command actually executed ("" when none)
    std::string intact_result; // "PASS(rc=0)" | "FAIL(rc=N)" | "NODATA:<reason>"
    std::string cut_result;    // "FAIL(rc=N)" | "PASS(rc=0)" | "NODATA:<reason>"
    /* "TWO_SIDED"          an explicitly registered semantic cut was detected
     * "TWO_SIDED:selector" the cut is the probe's own selector (dispatch-level:
     *                      the probe is not a constant pass, but the guarded
     *                      defect itself was not injected)
     * "NOT_TWO_SIDED:<why>" both legs ran and failed to separate
     * "NODATA:<why>"        no cut surface / harness / execution budget       */
    std::string verdict;
    std::string sha256;        // digest over the receipted fields
    bool two_sided() const noexcept {
        return verdict == "TWO_SIDED" || verdict == "TWO_SIDED:selector";
    }
};

/* Proves one cut-wire two-sided.  `registered_cut` is an optional explicit cut
 * command for the wire; when empty, the cut is derived from the probe's own
 * selector (the --case/--filter token is replaced by a sentinel that the runner
 * must reject, else an unknown flag is appended).  Both legs run in the
 * repository root under the policy timeout; nothing in the tree is mutated. */
CutwireTwoSidedReceipt prove_cutwire_two_sided(const CutwireProbeSpec& spec,
                                               const CutwireProbePolicy& policy,
                                               std::string_view registered_cut = {});

/* Runs prove_cutwire_two_sided() for every registered cut-wire (both tables, in
 * registry order).  At most `exec_limit` wires are executed; the rest get a
 * typed `NODATA:not-executed(bounded)` receipt so an absent proof is never
 * silent and never counted as two-sided. */
std::vector<CutwireTwoSidedReceipt> prove_all_cutwires_two_sided(
    const CutwireProbePolicy& policy, std::size_t exec_limit = static_cast<std::size_t>(-1));

/* Deterministic JSON rendering of the receipts (schema
 * cyber_cutwire_two_sided.v1) with per-verdict counts.  A verdict that is not
 * TWO_SIDED is emitted as its typed string, never as a boolean true. */
std::string cutwire_two_sided_report_json(const std::vector<CutwireTwoSidedReceipt>& receipts);

struct ContractRegistryReport {
    size_t total = 0; // kTotalCutwireCount (90) after a full reconciliation
    size_t plan30_total = 0;
    size_t plan31_total = 0;
    /* Entries that satisfy every structural invariant (field completeness,
     * id order, unique red token, and a status that agrees with the tree). */
    size_t passed = 0;
    /* Reconciled state of all 90 entries: artifacts present (probe not run),
     * probe executed green, typed NODATA, or RED. */
    size_t present = 0;
    size_t runnable = 0;
    size_t nodata = 0;
    size_t red = 0;
    /* NODATA entries whose typed reason is `missing-binary:<name>`. */
    size_t nodata_missing_binary = 0;
    /* Per-entry outcomes for both tables, in registry order (CW_30_01..40 then
     * CW_31_01..50).  A NODATA entry is not a PASS. */
    std::vector<CutwireOutcome> entries;
    /* Reconciled probeability breakdown (Plan 30 table). A NODATA probe is
     * not a PASS. */
    size_t probe_runnable = 0;
    size_t probe_nodata = 0;
    size_t fixture_present = 0;
    size_t fixture_nodata = 0;
    size_t owner_present = 0;
    size_t owner_nodata = 0;
    /* RED:* entries are hard violations. NODATA:* entries surface a typed
     * absence (the CLI prints them and exits 3); they do not invalidate the
     * registry structure. */
    std::vector<std::string> failures;
    /* Cut-wire ids whose canonical probe is not runnable yet. */
    std::vector<std::string> probe_less;
    /* True only when both tables are complete (90 entries), every entry has a
     * reconciled state, and no entry is RED or NODATA.  A NODATA entry can
     * never read as ok=true. */
    bool ok() const noexcept {
        if (total != kTotalCutwireCount || passed != total) return false;
        if (red != 0 || nodata != 0) return false;
        for (const auto& f : failures) {
            if (f.rfind("NODATA:", 0) != 0) return false;
        }
        return true;
    }
};

/* Validates one entry against the on-disk tree rooted at the enclosing
 * repository: owner file and fixture claims agree with disk, probe binaries
 * exist when the entry is declared RUNNABLE, and every typed NODATA marker
 * still names something that is actually absent (a stale marker is a RED).
 * Returns the violations; empty means the entry is internally consistent. */
std::vector<std::string> validate_cutwire_contract(const CutwireContract& contract);

/* Structural verification of the canonical registry: exactly 90 entries -
 * CW_30_01..40 from kPlan30Cutwires plus CW_31_01..50 from
 * kPlan31Cutwires - each id parsed exactly once, unique non-empty red tokens,
 * non-empty owner plane/file, fixture and probe, and every entry reconciled
 * against the on-disk tree.  The report carries a per-entry
 * PRESENT/RUNNABLE/NODATA/RED outcome; ok() is false while any entry is RED or
 * NODATA. */
ContractRegistryReport verify_contract_registry();

/* Deterministic JSON rendering of a report (schema
 * cyber_contracts_report.v1): total=90, per-entry state, passed counts and
 * ok=false while any entry is RED or NODATA. */
std::string contract_registry_report_json(const ContractRegistryReport& report);

/* ------------------------------------------------------------------ */
/* Plans 32-39 cut-wire table (CW_32_01..CW_39_16, 126 POD entries)   */
/* ------------------------------------------------------------------ */

/* Opaque forward declaration; the POD definition lives in
 * src/metrology/contract_registry_p32_39.inc (included once by
 * src/metrology/contract_registry.cpp).  Kept separate from
 * kTotalCutwireCount == 90 so existing Plan 30+31 invariants stay intact. */
struct CutwireEntryP32_39;

const CutwireEntryP32_39* find_cutwire_p32_39(std::string_view id) noexcept;
std::size_t count_cutwires_p32_39() noexcept;
std::vector<CutwireDescriptor> list_cutwires_p32_39();
ContractRegistryReport verify_cutwires_p32_39();

/* Plan 44 cut-wire table (additive; does not change Plan 30/31/32-39 counts). */
struct CutwireEntryP44;

const CutwireEntryP44* find_cutwire_p44(std::string_view id) noexcept;
std::size_t count_cutwires_p44() noexcept;
std::vector<CutwireDescriptor> list_cutwires_p44();
ContractRegistryReport verify_cutwires_p44();

/* Plans 00-11 cut-wire table (additive; does not change Plan 30/31/32-39/44
 * counts).  One row per distinct non-numeric `CW_*` id named by plans 00-11:
 * the plan-local families (`CW_A01_*`, `CW_A02_*`, `CW_A04_*`, ...), the
 * shared/shorthand wires and the master-register wires.  Numeric
 * `CW_<plan>_<nn>` ids stay owned by their existing tables and are not
 * repeated here.  Status is never faked: `RUNNABLE` only when the row names a
 * Makefile-registered test binary that exists, `DECLARED` otherwise (which
 * reconciles to typed NODATA, never a pass). */
struct CutwireEntryP00_11;

const CutwireEntryP00_11* find_cutwire_plan00_11(std::string_view id) noexcept;
std::size_t count_cutwires_plan00_11() noexcept;
std::vector<CutwireDescriptor> list_cutwires_plan00_11();
ContractRegistryReport verify_cutwires_plan00_11();

/* Wave 12 cut-wire table (additive; does not change any existing count).  One
 * row per Wave 12 cut-wire id that no earlier table registered: the CW_A20_*,
 * CW_A26_*, CW_A29_* families, CW_41_01..12, CW_42_01..12, CW_43_01..12,
 * CW_CC_01..20 and CW_47_01..10.  A row is `RUNNABLE` only when its probe is a
 * Makefile-registered test that exercises the wire with an explicit
 * positive/negative control; every other row is `DECLARED` with a typed
 * `NODATA:` reason and reconciles to NODATA, never to a pass. */
struct CutwireEntryWave12;

const CutwireEntryWave12* find_cutwire_wave12(std::string_view id) noexcept;
std::size_t count_cutwires_wave12() noexcept;
std::vector<CutwireDescriptor> list_cutwires_wave12();
ContractRegistryReport verify_cutwires_wave12();

/* ------------------------------------------------------------------ */
/* VER-09 probe-source freshness (CW_30_40, REQ-30-47/54, G14)         */
/* ------------------------------------------------------------------ */

/* One registered probe's freshness record.  The probe's source artifact set
 * is the files its named build artifact was compiled from (the build system's
 * own `.d` dependency graph) plus the cut-wire's owner file.  Its fingerprint
 * is a SHA-256 Merkle composite over (path, sha256(bytes)) of that set, and it
 * is checked against a pin compiled into
 * src/metrology/contract_registry_pins.inc - the exact source state this
 * registry was validated against.
 *
 *   FRESH                     fingerprint == pin
 *   STALE                     fingerprint != pin (or no pin: never fresh)
 *   NODATA:no-probe-artifact  the probe names no resolvable source artifact;
 *                             it is excluded from the fresh count, never
 *                             silently counted fresh
 *   NODATA:depfile-*          a named binary has no usable make depfile in the
 *                             build directory that was actually used (missing,
 *                             empty, or provably incremental - it omits a
 *                             header its own sources include).  The probe is
 *                             never re-guessed from a fallback source set,
 *                             because that yields a WRONG pin.
 *   NODATA:probe-artifact-invalid:*  the named artifact exists but is not a
 *                             usable executable (zero-byte, not regular, or
 *                             not executable); the size is reported.
 *   NODATA:<reason>           artifact missing / source unreadable
 *
 * `depfiles` records "<path>@mtime=<epoch-seconds>" for every depfile
 * consulted, so a caller can print exactly which build record was trusted.
 */
struct ProbeFreshness {
    std::string id;
    std::vector<std::string> artifacts;       // build artifacts the probe names
    std::vector<std::string> artifact_sha256; // sha256 per artifact ("ABSENT" if missing)
    std::vector<std::string> sources;         // source artifacts, sorted+unique
    std::string source_sha256;                // composite fingerprint ("" when none)
    std::string pinned_sha256;               // compiled pin ("" when unpinned)
    std::string build_dir;                   // build directory actually consulted
    std::vector<std::string> depfiles;        // "<path>@mtime=<epoch>" of consulted depfiles
    std::string state;
    bool fingerprinted() const noexcept { return !source_sha256.empty(); }
    bool fresh() const noexcept { return state == "FRESH"; }
    bool stale() const noexcept { return state == "STALE"; }
};

struct ProbeFreshnessReport {
    std::size_t probes_total = 0;
    std::size_t fingerprinted = 0;     // a source fingerprint was computed and checked
    std::size_t not_fingerprinted = 0; // NODATA:no-probe-artifact
    std::size_t fresh = 0;
    std::size_t stale = 0;
    std::size_t nodata = 0;
    std::vector<ProbeFreshness> entries;
    std::vector<std::string> failures; // "RED:contracts:stale-artifact:<id>..."
    bool ok() const noexcept { return stale == 0; }
};

/* Resolves and hashes one probe's source artifact set and classifies it
 * against `pinned_sha256` (empty pin => STALE, never fresh).  Deterministic:
 * no mtime is consulted for the fingerprint itself, so a rebuild with
 * unchanged sources stays fresh and a source edit is detected even when the
 * artifact is newer.
 *
 * `build_dir` is the BUILD_DIR the artifacts were actually produced in
 * (relative paths are resolved against `root`, like `make BUILD_DIR=...`).
 * Empty means `root/build`.  A named binary without a usable depfile there is
 * typed NODATA - never re-guessed from tests/<binary>.cpp or a surface source,
 * because that fallback silently produces a pin over the wrong source set. */
ProbeFreshness fingerprint_probe(std::string_view id,
                                 std::string_view canonical_probe,
                                 std::string_view owner_file,
                                 const std::filesystem::path& root,
                                 std::string_view pinned_sha256,
                                 const std::filesystem::path& build_dir = {});

/* Audits every registered cut-wire (CW_30_01..40 and CW_31_01..50).
 * `build_dir` has the same meaning as in fingerprint_probe. */
ProbeFreshnessReport audit_probe_freshness(const std::filesystem::path& root = {},
                                           const std::filesystem::path& build_dir = {});

/* The compiled pin for one cut-wire id, or nullptr when it has no pin. */
const char* probe_source_pin(std::string_view id) noexcept;

/* ------------------------------------------------------------------ */
/* U02 "Verifier of the Verifier" 3-perturbation calibration gate      */
/* ------------------------------------------------------------------ */

enum class CalibrationPerturbation : uint8_t {
    P1_BoundaryOrSignFlip = 0, // Flip <= to <, + to -, or constant +/- 1
    P2_EarlyReturnNoOp    = 1, // Hoist the first return / default return to the top
    P3_SingleFieldTamper  = 2  // Corrupt one numeric literal / field / invariant
};

inline constexpr double kVerifierPowerFloor = 0.67;

struct VerifierCalibrationResult {
    uint8_t    killed_mask = 0; // Bits 0..2 for P1..P3
    double     power_score = 0.0;
    bool       generic_argv_rejected = false;
    std::string verdict; // "CALIBRATED" | "RED:CW_TEST_NOT_PRIMARY" | "RED:weak-verifier" | "RED:baseline-fails"
    std::string target_file;
    std::string target_symbol;
    /* Human-readable mutation actually applied for P1..P3 ("" when none). */
    std::array<std::string, 3> perturbation_evidence{};
    std::string receipt_sha256;
};

/* Rejects vacuous test argv: compile-only (`-fsyntax-only`), interpreter
 * compile-only (`py_compile`), help/version listing (`--help`,
 * `--collect-only`), no-op commands (`/bin/true`, `true`, `:`, `echo`) and
 * doctor/self-check probes that never execute the `{BIN}` under test. */
bool is_generic_test_argv(std::string_view test_cmd);

/* Injects P1..P3 into a scratch copy of `target_file`, drives the supplied
 * oracle (`compile_cmd_tpl` with {SRC}/{BIN}, `test_cmd_tpl` with {BIN}) and
 * reports VerifierPowerScore = killed / 3.0.  The clean baseline must pass
 * before a perturbation can count.  Never mutates the main tree. */
VerifierCalibrationResult calibrate_verifier(const std::filesystem::path& scratch_root,
                                             std::string_view target_file,
                                             std::string_view target_symbol,
                                             std::string_view compile_cmd_tpl,
                                             std::string_view test_cmd_tpl);

/* Recomputes the calibration receipt digest and compares it with the recorded
 * one; a 1-bit edit of any receipted field is detected. */
bool verify_verifier_calibration(const VerifierCalibrationResult& result);

} // namespace cyber::metrology

namespace cyber::verify {

/* ------------------------------------------------------------------ */
/* AntiGoodhartSentinel: 13-gram decontamination + counterfactual      */
/* ------------------------------------------------------------------ */

inline constexpr size_t kAntiGoodhartNgram = 13;
inline constexpr double kAntiGoodhartRotationTolerance = 0.015;

/* Sentinel for a discrimination power that was never measured.  A measured
 * power is a fraction in [0, 1], so a negative sentinel can never be mistaken
 * for one: any `power_score >= cyber::metrology::kVerifierPowerFloor` test is
 * false, and a consumer that reports the value must print the sentinel as
 * NODATA:power-not-measured rather than as a score. */
inline constexpr double kAntiGoodhartPowerNotMeasured = -1.0;

/* Contiguous 13-character shingles over whitespace-normalised text. */
std::vector<std::string> ngram_shingles(std::string_view text,
                                       size_t n = kAntiGoodhartNgram);

/* Number of distinct n-grams shared by train and holdout (0 is clean). */
size_t count_shared_ngrams(std::string_view train_text,
                           std::string_view holdout_text,
                           size_t n = kAntiGoodhartNgram);

/* `0` shared 13-grams permitted between any train shard and holdout task. */
bool decontaminate_13gram(std::string_view train_text, std::string_view holdout_text);

/* Deterministic counterfactual rotation: numeric constant perturbation,
 * identifier alpha-renaming and branch/operator polarity flip.  Never appends
 * a literal " [negated]" marker. */
std::string counterfactual_rotate(std::string_view text);

struct AntiGoodhartResult {
    bool        decontaminated = false;
    size_t      shared_ngrams = 0;
    double      score_main = 0.0;
    double      score_rotated = 0.0;
    double      delta = 0.0;
    /* Scorer discrimination power in [0, 1] measured on the deterministic probe
     * corpus (measure_scorer_power in src/metrology/verifier.cpp).  It stays
     * kAntiGoodhartPowerNotMeasured when no power could be measured (no scorer,
     * or a non-finite main/rotated/probe score), so absence never reads as a
     * measured value.  NOTE: evaluate_anti_goodhart() does not populate it yet
     * and the receipt preimage does not hash it yet - both hooks live in
     * src/metrology/verifier.cpp (add `power=` to the preimage there). */
    double      power_score = kAntiGoodhartPowerNotMeasured;
    double      tolerance = kAntiGoodhartRotationTolerance;
    std::string verdict; // "PASS" | "HELD:GOODHART_OVERFIT" | "RED:13GRAM_CONTAMINATION"
    std::string receipt_sha256;
};

AntiGoodhartResult evaluate_anti_goodhart(
    std::string_view train_text,
    std::string_view holdout_text,
    const std::function<double(std::string_view)>& score_fn,
    double tolerance = kAntiGoodhartRotationTolerance);

/* ------------------------------------------------------------------ */
/* W4 Adversarial Red-Team Twin                                       */
/* ------------------------------------------------------------------ */

/* Mirror of the fleet dispatch fields that enforce cross-model independence.
 * ProviderPool::PoolDispatch does not carry them yet; the parent wires this
 * request into src/fleet/provider_pool.cpp (see the lane report hook). */
struct RedTeamDispatchRequest {
    std::string task_class = "critique";
    std::string prompt;
    std::string exclude_provider;
    std::string exclude_model;
};

struct RedTeamDispatchResult {
    bool        ok = false;
    std::string provider;
    std::string model;
    std::string content;
    std::string nodata_reason;
};

using RedTeamDispatcher = std::function<RedTeamDispatchResult(const RedTeamDispatchRequest&)>;

struct RedTeamTwinResult {
    bool        separated = false;
    std::string producer_provider;
    std::string producer_model;
    std::string judge_provider;
    std::string judge_model;
    std::string verdict; // "REDTEAM_SEPARATED" | "RED:redteam-independence-violated" | "NODATA:redteam-dispatch-failed"
    std::string receipt_sha256;
};

/* Dispatches the critique with exclude_provider/exclude_model set to the
 * producer identity and refuses a judge that comes back on the same
 * (provider, model) pair. */
RedTeamTwinResult run_red_team_twin(std::string_view producer_provider,
                                    std::string_view producer_model,
                                    std::string_view prompt,
                                    const RedTeamDispatcher& dispatch);

} // namespace cyber::verify
