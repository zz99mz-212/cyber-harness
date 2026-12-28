#pragma once

/*
 * Target oracle resolution (Plan 07 / 24 wiring).
 *
 * A mutation gate is meaningless without an oracle: mutating a function and
 * running `true` kills nothing. resolve_oracle() finds (or generates) a real
 * correctness oracle for one target symbol and returns the exact shell
 * commands that build the target with that oracle and run it.
 *
 * Resolution order, each with evidence:
 *   a. an existing test translation unit under tests/ that references the
 *      symbol; the TU is mapped to its conventional test binary name;
 *   b. a generated bounded differential test: a C++ driver that
 *      compares the target against the unmodified baseline revision (the
 *      independent oracle) through cyber::verify::differential with a seeded,
 *      deterministic corpus. The baseline is compiled as a separate TU with
 *      the target token renamed, so the candidate and the oracle never
 *      collide. The candidate TU is the driver compiled with
 *      `-include {SRC}`, so a mutation of {SRC} is what the candidate entry
 *      actually exercises while the reference entry keeps the baseline copy;
 *   c. otherwise NODATA:no-oracle:<symbol>.
 *
 * Supported targets:
 *   - free functions and member functions (out-of-line `Cls::method` or
 *     inline in a class body) with scalar/buffer parameters;
 *   - static member functions (called through the class, no fixture object);
 *   - simple constructors (the object is constructed and its object
 *     representation is compared byte-for-byte; padding bytes and a
 *     polymorphic vtable pointer are part of that representation, so a
 *     padded or polymorphic class can still be refused at differential time);
 *   - function templates instantiated at a concrete type inferred from a
 *     call site in the target TU (explicit `f<int>(...)` or a literal /
 *     declared-variable argument);
 *   - returns: scalars (bit-exact), enums (bit-exact), std::string (exact),
 *     and void (effect check). A non-static member target needs a
 *     default-constructible class; that is verified by a real compile probe,
 *     never assumed.
 *
 * void returns: the oracle compares the post-call effect (return encoding is
 * empty, every byte-buffer argument is re-encoded together with a 16-byte
 * trailing canary, so an out-of-bounds write is observable). A void target
 * with no observable effect is a typed NODATA rather than a fake pass.
 *
 * The returned commands are real shell commands using the pipeline's
 * {SRC}/{BIN} placeholders. bench_cmd is empty when no timing workload can be
 * established: the TOST gate then records a typed NODATA, never a pass.
 *
 * Determinism: Oracle::sha256 is the SHA-256 of the canonical resolution
 * record (kind, commands, covering tests, symbol, source digest). Resolving
 * the same target twice yields the same digest.
 */

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cyber::oracle {

struct OracleOptions {
    /* Repository root. source_file may be relative to it. */
    std::string repo_root = ".";
    /* Test sources are scanned recursively under this directory. */
    std::string tests_dir = "tests";
    /* Directory that holds libcyber_harness.so (for the verifier and for
     * existing test TUs that include the harness headers). */
    std::string build_dir = "build";
    /* Where generated drivers and the renamed baseline TU are written.
     * Empty => <repo_root>/.cyber/oracle. */
    std::string scratch_dir;
    std::string compiler = "g++";
    /* Flags for every compile. Should contain the harness include path when
     * the target or the verifier needs it. */
    std::string compile_flags = "-std=c++23 -O2 -Iinclude";
    /* Optional extra link flags appended after the harness library. */
    std::string extra_link_flags;
    uint64_t    seed = 0x5eed1234u;
    size_t      corpus_cases = 64;
    /* Ranking aid for large candidate sets: stop after the first
     * Resolvable candidate, and never resolve more than max_probes when it is
     * non-zero.  Both default off, so a full ranking is unchanged. */
    bool        stop_at_first_resolvable = false;
    size_t      max_probes = 0;
};

struct Oracle {
    bool        ok = false;
    std::string compile_cmd;   /* {SRC} target TU, {BIN} output binary */
    std::string test_cmd;      /* {BIN} (and {SRC} where the oracle needs it) */
    std::string bench_cmd;     /* empty => typed NODATA in the TOST gate */
    std::string reason;        /* typed NODATA:<reason> when !ok */
    /* Why bench_cmd is empty when no timing workload could be established,
     * e.g. NODATA:bench-underivable:test-main-requires-args. Empty when
     * bench_cmd is set. A derived bench wraps the test binary with a
     * monotonic (steady_clock) timer that prints metric_ns=<value>. */
    std::string bench_reason;
    std::vector<std::string> covering_tests;
    std::string sha256;        /* deterministic digest of the resolution */
};

/* Resolve an oracle for `symbol` defined in `source_file`. Never throws and
 * never fabricates a test command: an unresolvable target is ok=false with
 * reason NODATA:no-oracle:<symbol> and a detail in *err (when err != nullptr). */
Oracle resolve_oracle(const std::string& source_file, const std::string& symbol,
                      const OracleOptions& options, std::string* err);

/* Rank: a target that already has a covering test beats one the generator can
 * drive, which beats an unresolvable one. */
enum class OracleTier { Resolvable = 0, Generatable = 1, NoOracle = 2 };

struct OracleScore {
    std::string symbol;
    OracleTier  tier = OracleTier::NoOracle;
    bool        ok = false;
    std::string reason;      /* per-symbol: kind of oracle, or typed NODATA */
    std::string sha256;      /* Oracle::sha256 (empty digest when no oracle) */
};

/* Rank candidate symbols by oracle resolvability so a caller can prefer
 * winnable targets. Deterministic: sorted by (tier, symbol) and each symbol is
 * resolved through exactly the same path as resolve_oracle(). */
std::vector<OracleScore> suggest_target(const std::vector<std::string>& symbols,
                                        const std::string& source_file,
                                        const OracleOptions& options);

} // namespace cyber::oracle
