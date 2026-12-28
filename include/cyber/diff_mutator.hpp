#pragma once

/* ============================================================================
 * Diff-scoped mutation engine identity (Plan 07 §3.1, REQ-17).
 *
 * The in-tree mutator in src/metrology/diff_mutator.cpp is a SOURCE-LEVEL
 * line mutator. It rewrites one source line and recompiles the translation
 * unit. It is never labelled Mull or LLVM-IR: Mull injects its LLVM-IR
 * mutation schema plugin and toggles mutants at runtime through forked
 * workers, which is a different measurement.
 *
 * `probe_mull_binary()` is the deterministic presence probe behind
 * `CW_MULL_BINARY_PRESENT`:
 *   - an explicit path (argument, else $CYBER_MULL_BINARY) is authoritative;
 *     when it is set and unusable, the probe does NOT fall back to PATH;
 *   - otherwise PATH is scanned left-to-right for `mull`, then `mull-runner`;
 *   - `llvm-lit` is resolved the same way ($CYBER_LLVM_LIT, then PATH) as an
 *     auxiliary driver - it is never evidence that Mull itself exists;
 *   - a found binary is reported with its resolved path, the first line of
 *     its `--version` output, and the SHA-256 of its bytes;
 *   - nothing found is the typed absence `NODATA:mull-not-installed`: never a
 *     pretend pass, and never a claim that the source-level mutator is Mull.
 * ========================================================================== */

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::metrology {

inline constexpr std::string_view kMullBinaryEnv = "CYBER_MULL_BINARY";
inline constexpr std::string_view kLlvmLitEnv    = "CYBER_LLVM_LIT";

/* The cut-wire this probe answers. */
inline constexpr std::string_view kMullBinaryPresentCutwire = "CW_MULL_BINARY_PRESENT";
/* Typed absence: no Mull/LLVM-IR mutation binary on this host. */
inline constexpr std::string_view kMullNotInstalled = "NODATA:mull-not-installed";
/* Engine label of the in-tree mutator. Never "mull" or "llvm-ir". */
inline constexpr std::string_view kSourceLevelMutator = "source-level";

struct MullProbeResult {
    bool        found = false;
    /* Resolved Mull binary (empty when absent). */
    std::string binary_path;
    /* Resolved llvm-lit driver. Auxiliary: it may be set while found == false. */
    std::string llvm_lit_path;
    /* First line of `<binary> --version`, trimmed and capped; "unknown" when
     * the binary prints none (or could not be executed). */
    std::string version;
    /* SHA-256 of the binary bytes, binding the version to the file. Empty
     * only when the binary could not be read (recorded in `detail`). */
    std::string binary_sha256;
    /* "OK:mull-binary-present" or "NODATA:mull-not-installed". */
    std::string status;
    /* Always "source-level": the engine of the mutator in this tree. */
    std::string in_tree_mutator = std::string(kSourceLevelMutator);
    /* This probe's cut-wire, always CW_MULL_BINARY_PRESENT. */
    std::string cutwire = std::string(kMullBinaryPresentCutwire);
    /* Typed detail (for example an explicit path that is not executable).
     * Never folded into `status`, and never turns absence into presence. */
    std::string detail;
};

/* Deterministic probe; see the file header. Explicit arguments (or their env
 * equivalents) are authoritative over PATH. */
MullProbeResult probe_mull_binary(std::string_view explicit_mull_path     = {},
                                  std::string_view explicit_llvm_lit_path = {});

/* ------------------------------------------------------------------ */
/* LLVM-IR semantic mutation engine (Plan 07 §3.1)                     */
/* ------------------------------------------------------------------ */
/*
 * The line-based source mutator above rewrites C++ text and recompiles. This
 * engine works one level down, on the LLVM IR a real compiler emits:
 *
 *   fixture.c --clang -S -emit-llvm--> fixture.ll
 *   fixture.ll --generate_ir_mutations--> N semantic mutants
 *   mutant.ll --opt -passes=verify--> (typed IR validity)
 *   mutant.ll --llc--> mutant.o --clang + oracle.o--> mutant.bin
 *   mutant.bin --oracle--> exited non-zero ? KILLED : SURVIVED
 *
 * Every mutation is a semantic operator on a parsed instruction, never a
 * textual guess: the `icmp`/`fcmp` predicate is swapped with its logical
 * inverse, a conditional branch's successors are exchanged, an integer
 * binary operator is replaced by a same-signature operator, and an integer
 * `ret` operand is replaced by zero.  Mutants are generated in file/line
 * order with stable ids, so the same IR always yields the same mutant list.
 *
 * Honesty:
 *   - no clang/opt/llc on the host is `NODATA:llvm-tools-not-installed`
 *     (never a fake pass and never a fallback that calls the source mutator
 *     "IR mutation");
 *   - a baseline oracle that fails is `RED:baseline-oracle-fails` (a broken
 *     oracle would "kill" every mutant);
 *   - a mutant whose IR does not verify or does not compile is tallied as
 *     IR_INVALID/NOT_COMPILED, never silently counted as killed;
 *   - a zero-viable-mutant run is NODATA, never GREEN.
 */

inline constexpr std::string_view kClangBinaryEnv = "CYBER_CLANG";
inline constexpr std::string_view kOptBinaryEnv   = "CYBER_OPT";
inline constexpr std::string_view kLlcBinaryEnv   = "CYBER_LLC";

/* Typed absence: the LLVM toolchain this engine needs is not on this host. */
inline constexpr std::string_view kLlvmToolsNotInstalled = "NODATA:llvm-tools-not-installed";

struct IrToolchain {
    bool        available = false;
    std::string clang_path;
    std::string opt_path;
    std::string llc_path;
    /* First line of `clang --version`; empty when unavailable. */
    std::string clang_version;
    /* "OK:llvm-toolchain" or "NODATA:llvm-tools-not-installed:missing=<names>". */
    std::string status;
    /* Typed detail (explicit path not executable, ...). Never folded into
     * status and never turns absence into presence. */
    std::string detail;
};

/* Resolve clang/opt/llc. An explicit argument (else its env variable) is
 * authoritative: a set-but-unusable explicit path never falls back to PATH.
 * Otherwise PATH is scanned left-to-right for the exact tool name. */
IrToolchain probe_ir_toolchain(std::string_view explicit_clang_path = {},
                               std::string_view explicit_opt_path   = {},
                               std::string_view explicit_llc_path   = {});

/* One semantic IR mutation. `before`/`after` are the complete original and
 * mutated IR lines (including indentation), so the receipt can show exactly
 * what changed without replaying the text transform. */
struct IrMutation {
    int         id = 0;
    int         line_number = 0; // 1-based line in the .ll text
    std::string kind;           // "icmp-predicate", "fcmp-predicate", "branch-swap",
                                // "binary-op" or "return-zero"
    std::string function;       // enclosing `define @name`
    std::string before;
    std::string after;
    std::string evidence;       // e.g. "icmp sgt -> sle"
};

/* Deterministic semantic mutations of one LLVM IR module text. Declarations,
 * globals, attributes and metadata outside a `define ... { }` body are never
 * mutated. An empty module yields an empty list (typed NODATA downstream). */
std::vector<IrMutation> generate_ir_mutations(std::string_view ir_text);

/* One judged IR mutant. */
struct IrMutantResult {
    int         mutant_id = 0;
    int         line_number = 0;
    std::string kind;
    std::string function;
    std::string before;
    std::string after;
    std::string evidence;
    bool        ir_valid = false;  // opt -passes=verify accepted it
    bool        compiled = false;  // llc + link produced a runnable binary
    bool        killed = false;    // the oracle exited non-zero on it
    /* "KILLED", "SURVIVED", "IR_INVALID" or "NOT_COMPILED". */
    std::string classification;
};

struct IrMutationGateConfig {
    std::string source_file; // C/C++ fixture compiled to LLVM IR
    /* Optional oracle translation unit with `main` (or any test driver). When
     * empty the fixture itself must be a complete program. */
    std::string oracle_file;
    std::string work_dir;    // Must be executable (NOT /tmp!)
    /* Extra flags for clang, e.g. "-O1 -g0 -Iinclude". The IR is always
     * produced with -S -emit-llvm. */
    std::string compile_flags = "-O0 -g0";
    std::string test_cmd_template; // Uses "{BIN}"
    std::string producer_plane;
    std::string judge_plane;
    double      min_kill_rate = 0.85;
    /* 0 = every generated mutant; >0 bounds the run (the report keeps the
     * generated count so a truncated run is never mistaken for the whole set). */
    int         max_mutants = 0;
    /* Wall-clock bound on one oracle run (a branch swap can create a loop).
     * <= 0 disables it; when `timeout` is not installed the bound is skipped
     * and the report still judges the real exit code. */
    int         test_timeout_seconds = 10;
    /* Explicit tool paths (else CYBER_* env, else PATH). */
    std::string clang_path;
    std::string opt_path;
    std::string llc_path;
};

struct IrMutationGateReport {
    bool        passed = false;
    /* "GREEN", "RED:MUTATION_BELOW_85PCT", "RED:SELF_GRADING",
     * "RED:NO_MUTANTS:no-mutable-ir", "RED:baseline-oracle-fails:rc=N" or a
     * typed "NODATA:...". */
    std::string verdict;
    std::string toolchain_status;
    /* SHA-256 of the fixture source and of the baseline .ll derived from it.
     * IR generation is path-hermetic (the fixture is compiled from its own
     * directory with its basename), so the IR hash depends on the source
     * content, not on where the scratch tree happened to live. */
    std::string source_sha256;
    std::string ir_sha256;
    int         generated_mutants = 0; // before any max_mutants truncation
    int         total_mutants = 0;     // judged (after truncation)
    int         valid_mutants = 0;
    int         compiled_mutants = 0;
    int         killed_mutants = 0;
    int         survived_mutants = 0;
    double      kill_rate = 0.0; // killed / (killed + survived)
    std::vector<IrMutantResult> mutants;
    /* SHA-256 over the canonical preimage of the counts, IR hash and every
     * judged mutant; a changed mutant changes the receipt. */
    std::string receipt_sha256;
};

IrMutationGateReport run_ir_mutation_gate(const IrMutationGateConfig& cfg);

/* ------------------------------------------------------------------ */
/* Mull adapter (Plan 07 §3.1)                                         */
/* ------------------------------------------------------------------ */

struct MullAdapterConfig {
    std::string test_binary;  // instrumented test executable mull-runner drives
    std::string report_dir;   // where Mull writes its report
    std::string mutators = "all";
    /* Explicit Mull path (else $CYBER_MULL_BINARY, else PATH). */
    std::string mull_path;
};

struct MullAdapterPlan {
    bool        available = false;
    /* "OK:mull-plan" or "NODATA:mull-not-installed". The plan is never an
     * execution receipt: availability is the probe's evidence, and the argv
     * is what WOULD be run. */
    std::string status;
    std::string binary_path;
    std::string version;
    std::string binary_sha256;
    std::vector<std::string> argv;
    std::string detail;
};

/* Build the mull-runner invocation from the real probe. Absent Mull fails
 * closed with NODATA:mull-not-installed and an empty argv; the in-tree
 * mutator is never relabelled as Mull. */
MullAdapterPlan plan_mull_mutation(const MullAdapterConfig& cfg);

} // namespace cyber::metrology
