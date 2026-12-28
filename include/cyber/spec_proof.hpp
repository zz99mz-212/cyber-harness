#pragma once

/*
 * W14 - autonomous spec-to-formal-proof synthesis (Plan 31 §7.1, REQ-31-43,
 * CW_31_47).
 *
 * A FormalObligation is a conjecture phrased in SMT-LIB together with the
 * explicit premises it is allowed to rely on. SpecToProofEngine::discharge
 * walks the Plan 31 state machine:
 *
 *   FormalizedSmt2
 *     -> CounterexampleSearch      (z3 sat  => REFUTED:witness=<model>)
 *     -> EGraphSaturation          (EquationalEGraph)
 *        | StructuralInduction     (base P(0) && step P(k) => P(k+1))
 *     -> IndependentProofRecheck   (the same queries, a distinct solver seed)
 *     -> PROVED_RESTRICTED | NODATA:<reason>
 *
 * SMT-LIB convention used by the two string fields:
 *   - smt2_premises is a script *fragment*: declarations and assertions that
 *     state the domain and the hypotheses, e.g.
 *       (declare-const n Int) (assert (>= n 0))
 *   - smt2_conjecture is a single Boolean *term* (not an assert), e.g.
 *       (= (* 2 n) (+ n n))
 *     For StructuralInduction and LoopInvariant it is read as a predicate of
 *     the Int variable `n`: the engine builds
 *       (define-fun P ((n Int)) Bool <conjecture>)
 *     and discharges base P(0) and step P(k) => P(k+1) over k >= 0.
 *
 * Verdict vocabulary (ProofCertificate::verdict):
 *   "PROVED_RESTRICTED"       a restricted proof was rechecked independently
 *   "REFUTED:witness=<v>"     a counterexample exists; <v> is the model value
 *   "NODATA:unbounded-premise" empty premises on an unbounded claim
 *   "NODATA:z3-unavailable"   z3 was not compiled in (or the cut-wire fired)
 *   "NODATA:solver-timeout"   z3 returned unknown / hit the timeout
 *   "NODATA:<reason>"         any other typed refusal (never a pass)
 *
 * The kappa of the contract: no positive verdict is ever issued from "no
 * counterexample found" alone - EquationalEGraph needs the e-graph hook to
 * saturate and certify, induction needs base and step, and every positive
 * verdict is re-run with a distinct seed before it is returned.
 */

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::cognitive {
class EGraphArena;
} // namespace cyber::cognitive

namespace cyber::formal {

enum class ProofKind : std::uint8_t {
    EquationalEGraph = 0,
    BoundedModelCheck = 1,
    StructuralInduction = 2,
    LoopInvariant = 3,
    AbiLayout = 4,
};

inline constexpr std::size_t kProofKindCount = 5;

/* "EquationalEGraph" | "BoundedModelCheck" | "StructuralInduction" |
 * "LoopInvariant" | "AbiLayout". */
const char* to_string(ProofKind kind) noexcept;

/* Accepts the exact enum name, or the short aliases "equational", "bmc",
 * "induction", "loop-invariant", "abi-layout" (case-insensitive). Returns
 * EquationalEGraph for an unknown name. */
ProofKind proof_kind_from_string(std::string_view name) noexcept;

struct FormalObligation {
    std::string obligation_id;
    std::string req_id;
    std::string target_symbol_uid;
    ProofKind   kind = ProofKind::EquationalEGraph;
    /* Domain + assumptions. Never empty for an unbounded claim. */
    std::string smt2_premises;
    /* A Boolean SMT-LIB term (see the file comment). */
    std::string smt2_conjecture;
    /* Search bound for BoundedModelCheck (0 makes the claim unbounded). */
    std::uint32_t bmc_bound = 64;
    /* Per-query z3 timeout; 0 leaves z3's default in place. */
    std::uint32_t z3_timeout_ms = 5000;
};

struct ProofCertificate {
    std::string obligation_id;
    /* See the verdict vocabulary in the file comment. */
    std::string verdict;
    /* Compact model summary ("n=51") or the raw model when no named
     * constant could be recovered; empty unless the verdict is REFUTED. */
    std::string witness_model;
    /* SHA-256 of smt2_premises exactly as handed in. */
    std::string premise_digest_sha256;
    /* SHA-256 of every solver query and its answer, in order. */
    std::string solver_trace_sha256;
    /* SHA-256 of the canonical receipt serialization (obligation identity +
     * verdict + digest chain + recheck flag). */
    std::string receipt_sha256;
    /* True iff the deciding queries were re-run with a distinct seed and
     * agreed. Never true for a NODATA verdict or a refutation that failed
     * to reproduce. */
    bool rechecked_independently = false;
};

/* Deterministic solver knobs. The defaults are the production values; the
 * `force_solver_unavailable` flag is the cut-wire for the compile-time
 * NODATA:z3-unavailable branch (a test can exercise the refusal on a host
 * where z3 is present, instead of only asserting the branch exists). */
struct SpecToProofOptions {
    std::uint64_t primary_seed = 0;
    std::uint64_t recheck_seed = 0x5EED2;
    bool force_solver_unavailable = false;
};

class SpecToProofEngine {
public:
    /* Extracts obligations from proof annotations in a C++ header. Grammar
     * (one annotation per obligation, all keys optional except id):
     *
     *   // @proof-obligation id=<id> req=<req> uid=<uid> kind=<kind> \
     *   //                   [bmc=<n>] [timeout=<ms>]
     *   // premise: <one line of SMT-LIB>
     *   // premise: <one line of SMT-LIB>
     *   // conjecture: <one line SMT-LIB Boolean term>
     *
     * Consecutive `// premise:` lines are joined with '\n'. A non-comment,
     * non-blank line ends the annotation block. `req_id` is the caller's
     * request id; an annotation `req=` is only used when it is empty. An
     * unreadable header yields no obligations (never a fabricated one). */
    std::vector<FormalObligation> extract_from_header(const std::filesystem::path& hdr,
                                                     const std::string& req_id);

    ProofCertificate discharge(const FormalObligation& obl,
                               cognitive::EGraphArena& arena);
    ProofCertificate discharge(const FormalObligation& obl,
                               cognitive::EGraphArena& arena,
                               const SpecToProofOptions& options);

    /* True iff this translation unit was compiled with z3++.h available. */
    static bool z3_compiled_in() noexcept;
};

} // namespace cyber::formal
