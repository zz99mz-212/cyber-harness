#pragma once

/* ============================================================================
 * Speculative decoding as a measurable engine (cyber::spec)
 *
 * A small draft model proposes `draft_k` tokens; the target verifies the whole
 * window in ONE forward pass and the longest matching prefix is accepted.  The
 * first mismatch is rejected and the target's own token at that position is
 * emitted instead.  If the whole window matches, the target's bonus token is
 * emitted.  This repeats until `max_new` tokens exist.
 *
 * Correctness invariant: the emitted stream is IDENTICAL to plain greedy
 * target decoding.  Verification compares draft[j] against the target's greedy
 * continuation tpred[j]; while every earlier draft was accepted the verified
 * prefix equals prefix + tpred[0..j-1], so tpred[j] is exactly the target's
 * prediction for that position.  A mismatch therefore yields the same token
 * plain greedy decoding would have produced.
 *
 * Honesty rules:
 *   - counters are actual calls / proposals, never estimates;
 *   - a target that returns nothing ends decoding: no token is fabricated;
 *   - the sha256 is the content identity of the emitted token stream
 *     (uint32 little-endian), so equal output implies equal receipt.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace cyber::spec {

/* Draft: propose up to n tokens continuing `prefix`. */
using DraftFn = std::function<std::vector<uint32_t>(const std::vector<uint32_t>& prefix, size_t n)>;

/* Target: the target model's own next tokens for `prefix` (greedy
 * continuation).  Verification needs at least draft_k + 1 tokens per round to
 * stay at one target call per round; a shorter return is handled correctly by
 * issuing another (counted) target call. */
using TargetFn = std::function<std::vector<uint32_t>(const std::vector<uint32_t>& prefix)>;

struct SpecResult {
    std::vector<uint32_t> tokens;   /* emitted tokens, excluding the prompt */
    size_t draft_proposed = 0;      /* draft tokens proposed */
    size_t draft_accepted = 0;      /* draft tokens accepted by the target */
    size_t draft_rejected = 0;      /* proposed but not accepted: mismatch + tail */
    size_t target_calls   = 0;      /* actual target invocations */
    double acceptance_rate = 0;    /* draft_accepted / draft_proposed, 0 if none */
    /* The collapse retire gate fired: the drafter was measured at or below the
     * speedup breakeven and is no longer called.  The emitted stream is still
     * exactly the target-only stream. */
    bool retired = false;
    std::string sha256;            /* SHA-256 of the emitted token stream */
};

/* Speculative decode.  Output is identical to greedy target decoding.
 *
 * collapse_retire enables the collapse retire gate (default on): once at
 * least 12 draft tokens have been proposed and the measured acceptance rate
 * models a speedup at or below 1.0 (draft cost 10% of a target call), the
 * drafter is retired for the rest of the decode and the target completes it.
 * Passing false keeps drafting for every round; it exists so a test can show
 * the gate is what stops the drafter, and never changes the output stream. */
SpecResult speculate(const std::vector<uint32_t>& prompt, size_t max_new, size_t draft_k,
                     DraftFn draft, TargetFn target, bool collapse_retire = true);

/* Plain baseline: one target call per token.  Optionally reports the calls. */
std::vector<uint32_t> greedy_decode(const std::vector<uint32_t>& prompt, size_t max_new,
                                   const TargetFn& target, size_t* target_calls = nullptr);

/* MODEL - expected speedup, steady state, unbounded draft window (k -> inf).
 *
 * Per target call: A = a/(1-a) accepted drafts in the steady state, so
 *   tokens = 1 + A,  time = 1 + r*A        (time = target_calls*1 + drafted*r)
 *   speedup = (1 + A) / (1 + r*A) = 1 / ((1 - a) + r*a)
 * with a = acceptance rate and r = draft cost relative to one target call.
 * a = 1 is a limit, not an evaluation point, so a is clamped to 0.999.
 * This is a MODEL: it ignores round boundaries, the stopping tail and any
 * correlation between draft positions.  Measured numbers come from measure().
 */
double expected_speedup(double acceptance_rate, double draft_cost_ratio);

/* MODEL - same accounting with a finite draft window k:
 *   tokens per round = 1 + a + a^2 + ... + a^k
 *   time per round   = 1 + k*r
 *   speedup = tokens / time
 * At a = 1 this is exactly the target-call reduction (k + 1).
 */
double expected_speedup(double acceptance_rate, double draft_cost_ratio, size_t draft_k);

struct DecodeMeasurement {
    size_t tokens              = 0; /* requested new tokens */
    size_t plain_target_calls  = 0; /* greedy baseline target calls */
    size_t spec_target_calls   = 0; /* speculative target calls */
    size_t draft_calls         = 0; /* speculative draft invocations */
    size_t draft_proposed      = 0;
    size_t draft_accepted      = 0;
    double acceptance_rate     = 0;
    double target_call_reduction = 0; /* plain_target_calls / spec_target_calls */
    double modeled_speedup     = 0; /* expected_speedup(rate, cost, draft_k) */
    bool   identical           = false; /* spec tokens == greedy tokens */
};

/* Measurement harness: runs both decoders and reports actual target calls. */
DecodeMeasurement measure(const std::vector<uint32_t>& prompt, size_t max_new, size_t draft_k,
                          const DraftFn& draft, const TargetFn& target,
                          double draft_cost_ratio = 0.1);

} // namespace cyber::spec
