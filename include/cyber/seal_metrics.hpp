#pragma once

/*
 * Seal productivity metrics (cyber::metrics)
 * ==========================================
 *
 * Phase 3 of .cyber/sealing_plan.md: "0 seals for 895 cycles" must never be a
 * silent state.  This module is a bounded, deterministic accumulator of the
 * per-cycle sealing outcomes produced by the conductor, plus the census and
 * stall decision the conductor escalates on.
 *
 * Semantics (all of them are computed, none are assumed)
 * ------------------------------------------------------
 *   - A cycle is one recorded CycleSample.
 *   - attempted is a sample with attempted==true OR sealed==true (a seal is
 *     by definition an attempt; an inconsistent input is normalized here).
 *   - sealed is a sample with sealed==true.
 *   - refused is attempted && !sealed.
 *   - seal_rate = sealed / attempted, and exactly 0 when attempted == 0.  It
 *     is never reported as anything else.
 *   - per_reason counts refusals only, keyed by reason ("" -> "none").
 *   - per_target counts every cycle, keyed by target ("" -> "none").
 *   - median_time_to_seal_ms is the median duration_ms over sealed samples
 *     only, and 0 when there is no seal to time.
 *   - sha256 is SHA-256 over the canonical census document (see
 *     canonical_census in the implementation); it excludes sha256 itself and
 *     is byte-stable for equal censuses.
 *
 * Bounded memory
 * --------------
 * The accumulator keeps a ring of the last N samples (default 100000) and a
 * typed `truncated` counter for the samples evicted from it.  The census is
 * computed over the retained window; the counter makes the truncation
 * explicit instead of silently losing history.
 *
 * Stall detection
 * ---------------
 * `stalled(min_cycles, min_rate)` is true when the retained window holds more
 * than `min_cycles` cycles and the seal rate is at or below `min_rate`
 * (default 0).  The conductor uses it to escalate instead of looping.
 */

#include <cstddef>
#include <cstdint>
#include <deque>
#include <limits>
#include <map>
#include <mutex>
#include <string>

namespace cyber::metrics {

/* One conductor cycle outcome. */
struct CycleSample {
    std::string goal_id;
    std::string target;
    std::string reason;
    bool        sealed    = false;
    bool        attempted = false;
    uint64_t    duration_ms = 0;
    uint64_t    ts_ns       = 0;
};

/* Deterministic aggregate over the retained sample window. */
struct SealCensus {
    uint64_t cycles      = 0;
    uint64_t attempted   = 0;
    uint64_t sealed      = 0;
    uint64_t refused     = 0;
    /* Samples evicted from the ring before this census. Typed, never hidden. */
    uint64_t truncated   = 0;
    std::map<std::string, uint64_t> per_reason;
    std::map<std::string, uint64_t> per_target;
    /* sealed / attempted; exactly 0 when attempted == 0. */
    double   seal_rate = 0;
    /* Median duration_ms over sealed samples; 0 when nothing sealed. */
    double   median_time_to_seal_ms = 0;
    /* SHA-256 over the canonical census (excludes this field). */
    std::string sha256;
};

class SealMetrics {
public:
    static constexpr std::size_t kDefaultCapacity = 100000;

    explicit SealMetrics(std::size_t capacity = kDefaultCapacity);

    SealMetrics(const SealMetrics&)            = delete;
    SealMetrics& operator=(const SealMetrics&) = delete;

    /* Append one cycle.  Evicts the oldest sample once the ring is full and
     * increments the truncation counter. */
    void record(const CycleSample& sample);

    /* Deterministic census over the retained window. */
    SealCensus census() const;

    /* Canonical JSON rendering of census(), maps sorted, sha256 included. */
    std::string to_json() const;

    /* Append one canonical ledger line for `sample` to `path`. */
    bool append_ledger(const std::string& path, const CycleSample& sample,
                       std::string* err = nullptr) const;

    /* Persist / restore the retained window and truncation counter. */
    bool save(const std::string& path, std::string* err = nullptr) const;
    bool load(const std::string& path, std::string* err = nullptr);

    /* Drop every sample, the truncation counter and the goal context. */
    void reset();

    /* True when cycles > min_cycles and seal_rate <= min_rate. */
    bool stalled(uint64_t min_cycles = 20, double min_rate = 0.0) const;

    /* Parse one conductor log line.  `pipeline_cycle sealed=<0|1> ... error=`
     * records a cycle; `meta_cycle ... work=<goal>` sets the goal context
     * attached to following cycles.  Returns false for unrecognized lines. */
    bool ingest_line(const std::string& line);

    std::size_t size() const;
    std::size_t capacity() const;
    uint64_t    truncated() const;

    /* Retained samples, oldest first. */
    std::deque<CycleSample> samples() const;

private:
    mutable std::mutex     mu_;
    std::size_t            capacity_;
    std::deque<CycleSample> ring_;
    uint64_t               truncated_ = 0;
    std::string            goal_context_;
};

/* ------------------------------------------------------------------------- */
/* Mutation kill-rate metrology (Plan 30 F02 / F04)                          */
/* ------------------------------------------------------------------------- */
/*
 * The seal bar is a statistic, not a point estimate:
 *
 *   raw      = killed / compiled
 *              (compiled = killed + survived_covered + unreachable)
 *   adjusted = killed / (killed + survived_covered)
 *              (unreachable mutants leave the denominator; covered survivors,
 *               including suspected equivalents, stay in it)
 *
 * The 0.85 bar is applied to the ADJUSTED rate.  A run that kills 2 of 4
 * compiled mutants but whose 2 survivors are unreachable has raw = 0.5 and
 * adjusted = 1.0: it is GREEN on adjusted and would be REFUSED on raw.  The
 * exact Clopper-Pearson lower bound is reported alongside; it is the
 * additional bar when TOST is waived, never a substitute for a measurement.
 *
 * Typed absence: a run with no reachable measurement is
 * NODATA:no-measurement, never a 0.0 rate that passes.  A NaN/inf scalar is
 * INVALID:not-finite.  `MeasuredRate::value` is NaN whenever ok == false.
 */

/* Immutable mutation floor (F02). */
inline constexpr double kMutationKillBar = 0.85;
/* Confidence of the exact one-sided Clopper-Pearson lower bound. */
inline constexpr double kCp95Confidence = 0.95;

/* Counts from one diff-mutation run. */
struct KillRateCounts {
    uint64_t killed = 0;
    uint64_t survived_covered = 0; /* covered survivors (incl. suspected equivalent) */
    uint64_t unreachable = 0;      /* excluded from the adjusted denominator only */
};

/* A measured proportion, or a typed absence.  `ok == false` is never a pass.
 * status: "OK" | "NODATA:no-measurement" | "INVALID:not-finite" |
 *         "INVALID:out-of-range" | "INVALID:count" | "INVALID:confidence" |
 *         "INVALID:interval" | "INVALID:bar".
 */
struct MeasuredRate {
    double      value = std::numeric_limits<double>::quiet_NaN();
    uint64_t    n = 0;
    bool        ok = false;
    std::string status;
};

/* Validate a scalar rate measured over n trials: n == 0 is
 * NODATA:no-measurement; a NaN/inf value is INVALID:not-finite; a value
 * outside [0, 1] is INVALID:out-of-range. */
MeasuredRate measure_rate(double value, uint64_t n);

/* Exact one-sided Clopper-Pearson lower bound for successes/n.  For
 * confidence c this is the lower limit of the two-sided interval at
 * 2c - 1 (both share alpha = 1 - c).  n == 0 -> NODATA:no-measurement. */
MeasuredRate cp_lower_bound(uint64_t successes, uint64_t n,
                            double confidence = kCp95Confidence);

/* The full F02 report.  `green` is the bar applied to the ADJUSTED point
 * estimate; cp95_lower is the TOST-waiver bar reported alongside. */
struct KillRateReport {
    KillRateCounts counts;
    uint64_t       compiled = 0;
    uint64_t       adjusted_denominator = 0;
    MeasuredRate   raw;
    MeasuredRate   adjusted;
    MeasuredRate   cp95_lower;
    double         bar = kMutationKillBar;
    bool           green = false;
    std::string    verdict; /* "GREEN" | "REFUSED" | a typed NODATA/INVALID */
    std::string    sha256;  /* digest over the canonical report */
};

KillRateReport evaluate_kill_rate(const KillRateCounts& counts,
                                  double bar = kMutationKillBar);

/* SHA-256 over the canonical report document (excludes sha256). */
std::string kill_rate_digest(const KillRateReport& report);

} // namespace cyber::metrics
