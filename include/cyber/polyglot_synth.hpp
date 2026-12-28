#pragma once

/*
 * Clean-room polyglot transpilation (Plan 31 W20, stacks on U37).
 *
 * The pipeline is the plan's state machine, minus the ledger commit which lives
 * in `cyber/kg/transfer_ledger.hpp`:
 *
 *   RightsAndLicenseGate (default-deny)
 *     -> SpecIrExtraction (U37, behavior only)
 *     -> TargetLangSynthesis (this file: a typed kernel spec -> C++23)
 *     -> CleanRoom40CharFirewall
 *     -> DifferentialIoEquivalenceOracle (reference vs synthesized)
 *     -> TransferReceipt
 *
 * The example kernel is deliberately small, integer-only and fully specified
 * (wrapping uint64 arithmetic converted back to int64) so the oracle is exact:
 * every case is an equality of output buffers, never a tolerance.
 *
 * Two independent implementations are compared:
 *   - `reference_kernel` interprets the spec with the naive algorithms
 *     (explicit loops, O(n*w) window max, stable sort) - the "source sandbox",
 *   - `synthesize_cpp23_lowering` composes STL stage closures (monotonic deque
 *     window max, std::sort, inclusive_scan) - the "target binary".
 * They share only the spec. `render_cpp23_source` emits the C++23 artifact text
 * that the firewall compares against the source repo's text.
 *
 * A receipt is a claim, not a pass: only `TRANSPILED_CERTIFIED` with
 * `exact_io_matches == differential_cases` and a non-empty corpus is green.
 * `NODATA:*` verdicts mean the gate could not run; `RED:*` verdicts mean it ran
 * and refused. Both write zero bytes.
 */

#include "cyber/cleanroom_transfer.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::transfer {

/* -------------------------------------------------------------------------
 * Job description
 * ---------------------------------------------------------------------- */

struct TranspileJob {
    std::string source_repo_uid;
    std::string source_commit;
    std::string source_symbol_uid;
    std::string source_lang; // "python" | "rust" | "ts" | "csharp" | "go"
    std::string target_lang{"cpp23"};
    std::filesystem::path target_repo_root;
    bool clean_room_required{true};
    /* Rights policy of the destination. Closed by default: a target that has
     * not declared GPL compatibility can never receive CopyleftGpl source. */
    TargetRights target_rights{TargetRights::Closed};
};

/* -------------------------------------------------------------------------
 * Typed kernel Spec IR (behavior only: ops, parameters, invariants)
 * ---------------------------------------------------------------------- */

enum class KernelOp : std::uint8_t {
    ScaleOffset = 0, // x <- wrap(x * a + b)
    Clamp,           // x <- min(max(x, a), b)          (a <= b)
    PrefixSum,       // x[i] <- wrap(x[0] + ... + x[i])
    XorMix,          // x <- wrap(u(x) ^ (u(x) >> a))   (1 <= a <= 63)
    RotateLeft,      // x <- rotl64(u(x), a)            (0 <= a <= 63)
    WindowMax,       // y[i] <- max(x[max(0,i-w+1) .. i]) (w >= 1)
    SortAscending,   // signed ascending stable order
};

const char* kernel_op_name(KernelOp op) noexcept;
std::optional<KernelOp> kernel_op_from_name(std::string_view name) noexcept;

struct KernelStep {
    KernelOp op{KernelOp::ScaleOffset};
    std::int64_t a{1};
    std::int64_t b{0};
    std::uint32_t width{0};
};

struct KernelSpec {
    std::string symbol{"kernel"};
    std::vector<KernelStep> steps;
};

/* Canonical compact JSON: {"schema":...,"symbol":...,"steps":[...],"invariants":[...]}.
 * This is what a clean-room IR may carry - no code, no comments about code. */
std::string to_behavioral_spec_json(const KernelSpec& spec);

/* Strict parse of the behavioral JSON. Unknown fields are ignored; a malformed
 * or out-of-range value is a typed error, never a defaulted guess. */
std::expected<KernelSpec, std::string> kernel_spec_from_json(std::string_view spec_json);

/* Parse the IR's behavioral_spec_json. */
std::expected<KernelSpec, std::string> kernel_spec_from_ir(const CleanRoomSpecIr& ir);

/* Structural validity: non-empty identifier symbol, at least one step, clamp
 * bounds ordered, shifts in range, window width in [1, 4096]. */
std::expected<void, std::string> validate_kernel_spec(const KernelSpec& spec);

/* Invariants the spec promises (copied into CleanRoomSpecIr::property_invariants
 * by a catalog builder). */
std::vector<std::string> kernel_spec_invariants(const KernelSpec& spec);

/* -------------------------------------------------------------------------
 * Reference implementation (source sandbox oracle)
 * ---------------------------------------------------------------------- */

using InputBuffer = std::vector<std::int64_t>;
using OutputBuffer = std::vector<std::int64_t>;
using KernelFn = std::function<OutputBuffer(const InputBuffer&)>;

KernelFn reference_kernel(const KernelSpec& spec);

/* Target synthesis hook. This is the seam a real C++23 backend plugs into. */
using TargetSynthesisHook = std::function<KernelFn(const KernelSpec&)>;

/* Built-in deterministic C++23 lowering (STL stage pipeline). */
KernelFn synthesize_cpp23_lowering(const KernelSpec& spec);

/* The artifact text: an idiomatic C++23 TU for the kernel. Deterministic. */
std::string render_cpp23_source(const KernelSpec& spec);

/* -------------------------------------------------------------------------
 * Differential I/O equivalence oracle
 * ---------------------------------------------------------------------- */

struct DifferentialReport {
    std::uint32_t cases{0};
    std::uint32_t exact_matches{0};
    std::vector<std::string> mismatches; // bounded to 8, never one per case

    bool all_match() const noexcept { return cases > 0 && exact_matches == cases; }
};

/* Deterministic corpus: boundary inputs derived from the spec (empty, singletons,
 * extremes, window-length edges) followed by exactly `fuzz_cases` splitmix64
 * inputs. Same arguments -> same corpus. */
std::vector<InputBuffer> make_differential_corpus(const KernelSpec& spec,
                                                 std::uint32_t fuzz_cases,
                                                 std::uint64_t seed);

/* Exact buffer equality for every case. A candidate that throws counts as a
 * mismatch with its message; it never aborts the run. */
DifferentialReport run_differential_oracle(const KernelFn& reference,
                                           const KernelFn& candidate,
                                           const std::vector<InputBuffer>& corpus);

/* -------------------------------------------------------------------------
 * Plan 20 §6 port discipline: assumption ledger + independent-oracle binding
 *
 * A port is a semantic claim, not a syntax rewrite.  Every port therefore
 * carries, in the same receipt as the I/O parity:
 *
 *   - an assumption ledger: one row per source-language assumption (Rust
 *     borrow, Python arbitrary-precision ints/GIL, TS event loop, Go
 *     goroutines, C# checked arithmetic, C/C++ signed overflow/aliasing) with
 *     the risk in C++23 and the discharge.  A port with no ledger rows is
 *     `NODATA:port-spec-missing` (Plan 20 §6.1) and writes zero bytes.
 *   - an oracle binding: which oracle produced the parity evidence and
 *     whether it is independent.  A same-code scalar twin is consistency
 *     only: it can never certify, even when it agrees exactly
 *     (`CONSISTENT-BUT-UNSOUND`, CW_A20_ORACLE_SAME_CODE).
 *   - a dispatch attestation for an advertised AVX2/fixed-point port: an
 *     advertised AVX2 kernel must show avx2_calls > 0, scalar_calls == 0 and
 *     a host CPUID/XCR0 receipt (CW_A20_DISPATCH_UNATTESTED).  A scalar port
 *     is a typed `NODATA:not-an-avx2-port`, never a silent pass.
 * ---------------------------------------------------------------------- */

enum class PortOracleKind : std::uint8_t {
    Unbound = 0,          /* caller declared nothing -> NODATA:oracle-unbound */
    IndependentAlgorithm, /* different algorithm / order of operations */
    ExternalFixture,      /* hand-computed golden vectors supplied by the caller */
    SameCodeScalarTwin,   /* consistency only: never correctness */
};

const char* port_oracle_kind_name(PortOracleKind kind) noexcept;

struct PortAssumption {
    std::string id;               /* "python-arbitrary-precision-int" */
    std::string source_assumption; /* the source-language property */
    std::string risk;             /* what can go wrong in C++23 */
    std::string discharge;        /* how this port discharges it */
    bool        discharged{false};
};

struct PortDispatchAttestation {
    bool          advertised_avx2{false};
    bool          fixed_point{false};
    std::uint64_t scalar_calls{0};
    std::uint64_t avx2_calls{0};
    std::uint64_t fallback_calls{0};
    std::string   host_receipt;   /* CPUID/XCR0 receipt id; empty is NODATA */
    std::string   wide_reference; /* fixed-point wide accumulator; empty is NODATA */

    /* "ATTESTED:avx2-only" | "ATTESTED:fixed-point-wide-reference" |
     * "NODATA:not-an-avx2-port" | "NODATA:fixed-point-wide-reference-absent" |
     * "RED:dispatch-unattested:<reason>" */
    std::string state() const;
};

struct PortAssumptionLedger {
    std::string source_lang;
    std::string target_lang;
    std::string symbol_uid;
    std::vector<PortAssumption> rows;
    /* "OK:port-ledger" | "NODATA:port-spec-missing" |
     * "RED:port-assumption-undischarged:<id>" */
    std::string state{"NODATA:port-spec-missing"};
    std::string root_sha256;

    std::string to_canonical_json() const;
};

/* The required assumption rows for a source language (Plan 20 §6.1/§6.3).
 * An unknown or empty language returns no rows: the caller must not invent
 * a ledger for a language it does not model. */
std::vector<PortAssumption> port_assumption_rows(std::string_view source_lang);

/* Build the ledger for one port.  `additional` are caller-specific rows that
 * must be discharged too (an undischarged one is a RED, never dropped). */
PortAssumptionLedger build_port_assumption_ledger(
    const TranspileJob& job,
    const KernelSpec& spec,
    const std::vector<PortAssumption>& additional = {});

struct ExternalFixtureCase {
    InputBuffer  input;
    OutputBuffer expected; /* hand-computed, never produced by the code under test */
};

struct PortOracleBinding {
    PortOracleKind kind{PortOracleKind::Unbound};
    std::string    oracle_id;
    /* "PASS:independent-oracle" | "CONSISTENT-BUT-UNSOUND" |
     * "RED:io-divergence" | "RED:external-fixture-mismatch:<n>/<m>" |
     * "RED:dispatch-unattested:<reason>" | "NODATA:<reason>" */
    std::string state{"NODATA:oracle-unbound"};
    std::string evidence_sha256;
    PortDispatchAttestation dispatch;
    std::uint32_t external_fixture_cases{0};
    std::uint32_t external_fixture_matches{0};
    bool          consistent{false}; /* same-code twin agreed: consistency only */
};

/* Bind the parity evidence to an oracle identity.  `candidate` is run against
 * `external_fixture` only when `kind == ExternalFixture`; a fixture entry's
 * expected buffer is the independent (hand-computed) value, so a mismatch is
 * RED, not a tolerance. */
PortOracleBinding bind_port_oracle(const PortAssumptionLedger& ledger,
                                   PortOracleKind kind,
                                   const KernelSpec& spec,
                                   const DifferentialReport& report,
                                   const std::vector<InputBuffer>& corpus,
                                   const KernelFn& candidate,
                                   const std::vector<ExternalFixtureCase>& external_fixture = {},
                                   const PortDispatchAttestation& dispatch = {});

/* -------------------------------------------------------------------------
 * Receipt
 * ---------------------------------------------------------------------- */

/* Verdict vocabulary. The task-mandated three are first; the U37 firewall
 * verdict and the typed-absence verdicts are the states a gate can really be
 * in. */
inline constexpr std::string_view kTranspiledCertified = "TRANSPILED_CERTIFIED";
inline constexpr std::string_view kRedRightsDenied = "RED:rights-denied";
inline constexpr std::string_view kRedIoDivergence = "RED:io-divergence";
inline constexpr std::string_view kRedCleanroomViolation = "RED:cleanroom-40char-violation";
inline constexpr std::string_view kRedInvalidSpec = "RED:invalid-spec";
inline constexpr std::string_view kNodataFirewallSource = "NODATA:firewall-source-absent";
inline constexpr std::string_view kRedArtifactWrite = "RED:artifact-write-failed";

/*
 * `speedup_vs_source` from the plan's TranspileReceipt is intentionally absent:
 * this lane has no timing harness, so it would be NODATA:unmeasured. A bool
 * also cannot carry NODATA: `false` means "not established", never "measured
 * dirty".
 */
struct TransferReceipt {
    bool rights_cleared{false};
    bool plagiarism_40char_clean{false};
    std::uint32_t differential_cases{0};
    std::uint32_t exact_io_matches{0};
    std::string verdict;
    std::string receipt_sha256;

    /* Plan 20 §6 port provenance: the ledger root, the oracle identity and
     * both gate states, all covered by receipt_sha256. */
    std::string   port_ledger_sha256;
    std::string   oracle_kind;   /* port_oracle_kind_name(kind) */
    std::string   oracle_state; /* PortOracleBinding::state */
    std::string   dispatch_state;
    std::uint32_t external_fixture_cases{0};
    std::uint32_t external_fixture_matches{0};
};

/* Plan spelling kept as an alias so either name compiles. */
using TranspileReceipt = TransferReceipt;

std::string compute_receipt_sha256(const TransferReceipt& receipt);

/* -------------------------------------------------------------------------
 * Pipeline
 * ---------------------------------------------------------------------- */

struct TranspileOptions {
    std::uint32_t fuzz_cases{500};
    std::uint64_t seed{0x31C1EA4C0DEULL};
    /* Empty -> the built-in lowering. A wrong hook is how non-vacuity is tested. */
    TargetSynthesisHook hook{};
    /* Text of the source repo (never persisted into the IR). Empty means the
     * firewall cannot run -> NODATA:firewall-source-absent, zero bytes written. */
    std::string firewall_source_text;
    bool write_artifact{true};

    /* Plan 20 §6 port discipline.  `additional_port_assumptions` must be
     * discharged by the port's ledger.  `oracle_kind` describes the oracle
     * behind a caller hook: with a hook and Unbound the port is
     * NODATA:oracle-unbound; the built-in lowering is a known independent
     * algorithm and needs no declaration.  `external_fixture` is consumed only
     * by ExternalFixture. */
    std::vector<PortAssumption>      additional_port_assumptions;
    PortOracleKind                   oracle_kind{PortOracleKind::Unbound};
    std::vector<ExternalFixtureCase> external_fixture;
    PortDispatchAttestation          dispatch;
};

/*
 * Full gate chain. Writes the rendered C++23 artifact to
 * `job.target_repo_root/<symbol>.cpp` only when every gate passed; every other
 * verdict leaves the filesystem untouched.
 */
TransferReceipt transpile_cleanroom(const CleanRoomSpecIr& ir,
                                    const TranspileJob& job,
                                    const TranspileOptions& options = {});

/* Production probe for the `cyber` CLI: one bounded port through the full
 * gate chain (no artifact write) with the built-in independent oracle.  The
 * receipt carries the port-ledger root and the oracle/dispatch states. */
TransferReceipt run_port_oracle_probe();

} // namespace cyber::transfer
