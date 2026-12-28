#pragma once

/*
 * Independent verification engine (producer != judge).
 *
 * Any subsystem can state a Claim and have a *different* implementation judge
 * it: a scalar reference, a previous revision, or an independent model.  The
 * engine runs every case, records the first mismatch, shrinks it to a minimal
 * counterexample and mints a SHA-bound verdict receipt.
 *
 * Laws encoded here:
 *   - no claim without a receipt: every Verdict carries sha256 over the
 *     canonical receipt preimage (claim + behaviour identities + seed + case
 *     count + failures + tolerance + first_failure);
 *   - typed absence: an empty corpus is NoData, never Pass;
 *   - never Pass without running every case: the loop always visits the whole
 *     corpus, even after the first failure, so `failures` is a true count.
 *
 * Comparison:
 *   - tolerance == 0: byte-exact equality of the two outputs;
 *   - tolerance > 0 : both outputs must be a whole number of 8-byte words and
 *     of equal length; each word is decoded as a little-endian IEEE-754 double
 *     and compared as |a - b| <= tolerance * max(1, |b|), where b is the
 *     reference (oracle) value and a the candidate value.  NaN matches only
 *     NaN; infinities match only by exact bit value.
 *
 * Shrinking:
 *   ddmin over contiguous byte chunks, removing left-to-right and restarting
 *   after every successful removal.  The shrink metric is lexicographic on
 *   (input byte length, retained byte sequence): length is minimised first and,
 *   among equally short counterexamples, the deterministic removal order keeps
 *   the earliest reachable one.  The minimised input is reported in
 *   Verdict::first_failure as `minimal=<hex> (<n>B)`.
 */

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::verify {

enum class VerdictStatus { Pass, Fail, NoData };

/* A unit of work a producer asserts and an independent judge evaluates.
 * `producer` names the implementation under test; `statement` is the asserted
 * behaviour.  Both are hashed into the receipt's behaviour identities. */
struct Claim {
    std::string id;
    std::string producer;
    std::string statement;
    std::string unit;
};

struct Verdict {
    VerdictStatus status = VerdictStatus::NoData;
    std::string   claim_id;
    std::string   producer_sha;   /* SHA-256 of the reference behaviour identity */
    std::string   judge_sha;      /* SHA-256 of the candidate behaviour identity */
    uint64_t      cases = 0;      /* cases actually executed */
    uint64_t      failures = 0;   /* cases that mismatched / violated a property */
    std::string   first_failure;  /* first mismatch, with the shrunk counterexample */
    double        tolerance = 0;
    std::string   sha256;        /* receipt digest; see canonical preimage above */
    std::string   nodata;        /* "NODATA:<reason>" when status == NoData */

    /* Replay provenance.  These are deliberately excluded from the receipt
     * digest: replay() re-runs the stored corpus instead of trusting the
     * digest to carry inputs.  They are populated by differential() only. */
    uint64_t                         seed = 0;
    std::vector<std::vector<uint8_t>> corpus;
};

/* Deterministic corpus generator: given a seed and a case count it returns the
 * exact inputs to run.  It must be a pure function of (seed, count). */
using CaseGen = std::function<std::vector<std::vector<uint8_t>>(uint64_t seed, size_t count)>;

/* One implementation: input bytes -> output bytes.  Never mutates the input. */
using Executor = std::function<std::vector<uint8_t>(const std::vector<uint8_t>&)>;

/* Differential test: `reference` is the oracle, `candidate` the implementation
 * under test.  `producer_tag` / `judge_tag` identify the behaviour scripts;
 * when empty they default to Claim::producer / Claim::statement.
 *
 * Returns:
 *   - NoData "NODATA:empty-corpus"          when the corpus is empty;
 *   - NoData "NODATA:missing-executor"      when an executor is not set;
 *   - Fail   "case-count-mismatch:..."      when the corpus size != count;
 *   - Fail   with failures > 0              when any case mismatches;
 *   - Pass   only after every case matched. */
Verdict differential(const Claim& claim, Executor reference, Executor candidate,
                     CaseGen generate, uint64_t seed, size_t count,
                     double tolerance = 0, std::string producer_tag = {},
                     std::string judge_tag = {});

/* Property test: the predicate returns "" on success or the violated property
 * text on failure; that text becomes Verdict::first_failure verbatim.  Same
 * NoData / case-count rules as differential(). */
Verdict property(const Claim& claim, Executor candidate,
                 std::function<std::string(const std::vector<uint8_t>&)> predicate,
                 CaseGen generate, uint64_t seed, size_t count);

/* Re-run a recorded differential receipt against the same executors.
 * Returns Pass only when the receipt digest is self-consistent AND the re-run
 * reproduces exactly the recorded case count, failure count and first_failure.
 * A non-reproducible receipt is Fail with a "NODATA:..." reason in `nodata`.
 * Replaying an empty-corpus receipt returns NoData when it is self-consistent. */
Verdict replay(const Verdict& recorded, Executor reference, Executor candidate);

} // namespace cyber::verify
