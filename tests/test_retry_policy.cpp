/*
 * Retry controller tests: growing deterministic backoff, changed instruction
 * every attempt, no-progress stop on repeated diagnostics, runtime extension,
 * reconfiguration, fatal stop, typed budget exhaustion, seeded determinism and
 * canonical receipt determinism.
 */

#include "cyber/retry_policy.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

using namespace cyber::retry;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << message << '\n';
    }
}

Attempt make_attempt(uint32_t n, std::string instruction, std::string diagnostics,
                     AttemptOutcome outcome, uint64_t elapsed_ms = 10) {
    Attempt a;
    a.n = n;
    a.instruction = std::move(instruction);
    a.diagnostics = std::move(diagnostics);
    a.outcome = outcome;
    a.elapsed_ms = elapsed_ms;
    return a;
}

bool starts_with(const std::string& s, const std::string& prefix) {
    return s.rfind(prefix, 0) == 0;
}

/* 1. Growing, deterministic backoff. */
void test_backoff_grows() {
    RetryPolicy p;
    p.jitter = 0.0;
    RetryController c(p, RetryBudget{}, 7);

    check(c.backoff_ms(1) == 0, "attempt 1 has no backoff");
    uint64_t previous = 0;
    for (uint32_t n = 2; n <= 6; ++n) {
        const uint64_t b = c.backoff_ms(n);
        check(b > previous, "backoff grows monotonically (no jitter)");
        previous = b;
    }
    check(c.backoff_ms(2) == p.backoff_base_ms, "attempt 2 equals base");
    check(c.backoff_ms(3) == p.backoff_base_ms * 2, "attempt 3 doubles base");
    check(c.backoff_ms(20) == p.backoff_max_ms, "backoff is capped at max");

    RetryPolicy jittered;
    jittered.jitter = 0.2;
    RetryController j1(jittered, RetryBudget{}, 1234);
    RetryController j2(jittered, RetryBudget{}, 1234);
    for (uint32_t n = 2; n <= 6; ++n) {
        check(j1.backoff_ms(n) == j2.backoff_ms(n), "same seed => same jittered backoff");
        check(j1.backoff_ms(n) < j1.backoff_ms(n + 1), "jittered backoff still grows before cap");
    }
}

/* 2. The instruction changes on every attempt and carries the diagnostics. */
void test_instruction_changes() {
    RetryPolicy p;
    p.max_attempts = 8;
    p.no_progress_limit = 8;
    RetryController c(p, RetryBudget{}, 9);

    std::string previous;
    for (uint32_t n = 1; n <= 6; ++n) {
        const std::string diag = "failure-" + std::to_string(n);
        Attempt a = make_attempt(n, "run-step", diag, AttemptOutcome::Retryable);
        const std::string instruction = c.next_instruction(a);
        check(instruction != previous, "instruction differs from the previous attempt");
        check(instruction.find(diag) != std::string::npos, "instruction incorporates diagnostics");
        previous = instruction;
        check(c.record(a), "attempt recorded in order");
    }
}

/* 3. A repeated diagnostic advances the strategy ladder instead of stopping. */
void test_strategy_ladder() {
    RetryPolicy p;
    p.max_attempts = 3; // deliberately below the ladder length
    p.no_progress_limit = 2;
    RetryController c(p, RetryBudget{}, 5);
    const std::vector<std::string> ladder = default_option_ladder();
    check(ladder.size() == 7, "documented ladder has seven rungs");

    std::string previous;
    Attempt last;
    for (size_t i = 0; i < ladder.size(); ++i) {
        const uint32_t n = static_cast<uint32_t>(i + 1);
        Attempt a = make_attempt(n, "fix", "boom: segfault", AttemptOutcome::Retryable);
        const std::string instruction = c.next_instruction(a);
        check(instruction != previous, "instruction changes on every ladder rung");
        check(instruction.find("strategy=" + ladder[i]) != std::string::npos,
              "instruction names the current rung");
        if (i > 0) {
            check(instruction.find("repeated-diagnostics=") != std::string::npos,
                  "repeated diagnostics are reported in the instruction");
        }
        previous = instruction;
        check(c.record(a), "ladder attempt recorded");
        last = a;

        std::string why;
        if (i + 1 < ladder.size()) {
            check(c.should_retry(a, &why), "repeated diagnostics do not stop while rungs remain");
            check(!c.options_exhausted(), "options remain before the last rung");
        } else {
            check(c.options_exhausted(), "options exhausted after the last rung");
            why.clear();
            check(!c.should_retry(a, &why), "options exhaustion stops the retry");
            check(why == "NODATA:options-exhausted", "options stop reason is typed");
        }
    }

    // A new rung at runtime reopens the run.
    c.extend_options({"domain-oracle"});
    check(!c.options_exhausted(), "added rung is pending");
    std::string why;
    check(c.should_retry(last, &why), "new rung allows another attempt");
    Attempt a8 = make_attempt(8, "fix", "boom: segfault", AttemptOutcome::Retryable);
    const std::string instruction = c.next_instruction(a8);
    check(instruction.find("strategy=domain-oracle") != std::string::npos,
          "new rung is selected");
    check(c.record(a8), "new rung attempt recorded");

    const std::string receipt = c.receipt();
    check(receipt.find("\"outcome\":\"attempted:8\"") != std::string::npos,
          "receipt records the attempted rung");
    check(receipt.find("domain-oracle") != std::string::npos, "receipt lists the added rung");
}

/* 4. Ruled-out rungs are explicit, and exhaustion requires all rungs resolved. */
void test_rule_out() {
    RetryController c(RetryPolicy{}, RetryBudget{}, 6);
    check(c.rule_out_option("decompose", "target not decomposable"),
          "pending rung can be ruled out");
    check(!c.rule_out_option("decompose", "again"), "a ruled-out rung cannot be ruled out twice");
    check(!c.rule_out_option("does-not-exist", "nope"), "unknown rung is rejected");

    for (const auto& name : default_option_ladder()) {
        if (name == "decompose") continue;
        const std::string reason = name == "new-oracle" ? "no oracle hook" : "not applicable";
        check(c.rule_out_option(name, reason), "remaining rung ruled out");
    }
    check(c.options_exhausted(), "all rungs are attempted or ruled out");

    std::string why;
    Attempt a = make_attempt(1, "fix", "boom", AttemptOutcome::Retryable);
    check(!c.should_retry(a, &why), "ruled-out space stops the retry");
    check(why == "NODATA:options-exhausted", "ruled-out stop reason is typed");

    const std::string receipt = c.receipt();
    check(receipt.find("ruled-out:no oracle hook") != std::string::npos,
          "receipt records the oracle rejection");
    check(receipt.find("ruled-out:target not decomposable") != std::string::npos,
          "receipt records the decomposition rejection");
    check(receipt.find("\"outcome\":\"pending\"") == std::string::npos,
          "receipt has no pending rung once exhausted");
    check(receipt.find("\"options_exhausted\":true") != std::string::npos,
          "receipt marks the space exhausted");
}

/* 5. extend() raises the attempt ceiling and is recorded in the receipt. */
void test_extend() {
    RetryPolicy p;
    p.max_attempts = 9;
    RetryController c(p, RetryBudget{}, 3);

    const uint32_t before = c.allowed_attempts();
    c.extend(2, "conductor grants more");
    check(c.allowed_attempts() == before + 2, "extension raises allowed attempts");

    const std::string receipt = c.receipt();
    check(receipt.find("conductor grants more") != std::string::npos,
          "receipt records the extension reason");
    check(receipt.find("\"extra\":2") != std::string::npos, "receipt records the extension size");
}

/* 6. reconfigure() changes the policy for the next decision. */
void test_reconfigure() {
    RetryPolicy p;
    p.jitter = 0.0;
    p.backoff_base_ms = 100;
    RetryController c(p, RetryBudget{}, 1);
    check(c.backoff_ms(2) == 100, "initial backoff follows the initial policy");

    RetryPolicy wider = p;
    wider.backoff_base_ms = 400;
    wider.max_attempts = 12;
    c.reconfigure(wider);
    check(c.policy().backoff_base_ms == 400, "policy accessor reflects reconfigure");
    check(c.backoff_ms(2) == 400, "backoff follows the reconfigured policy");
    check(c.allowed_attempts() == 12, "attempt ceiling follows the reconfigured policy");
}

/* 6. Fatal is never retried, even with a huge extension. */
void test_fatal() {
    RetryController c(RetryPolicy{}, RetryBudget{}, 1);
    c.extend(1000, "unlimited");
    Attempt fatal = make_attempt(1, "step", "corrupt", AttemptOutcome::Fatal);
    std::string why;
    check(!c.should_retry(fatal, &why), "fatal is never retried");
    check(why == "fatal-outcome", "fatal reason is typed");
    check(c.record(fatal), "fatal recorded for the receipt");
    check(c.receipt().find("\"retry\":false") != std::string::npos,
          "receipt final decision is no-retry");
}

/* 7. Budget exhaustion is a typed NODATA. */
void test_budget() {
    RetryPolicy p;
    p.max_attempts = 100;
    p.no_progress_limit = 100;
    RetryBudget b;
    b.max_total_attempts = 3;
    RetryController c(p, b, 1);

    std::string why;
    for (uint32_t n = 1; n <= 3; ++n) {
        Attempt a = make_attempt(n, "step", "d" + std::to_string(n), AttemptOutcome::Retryable);
        check(c.record(a), "attempt recorded within budget");
        if (n < 3) check(c.should_retry(a, &why), "retry allowed before budget end");
    }
    const Attempt last = c.history().back();
    why.clear();
    check(!c.should_retry(last, &why), "budget exhaustion stops retry");
    check(starts_with(why, "NODATA:retry-budget-exhausted"), "budget reason is typed NODATA");
    check(c.receipt().find("NODATA:retry-budget-exhausted") != std::string::npos,
          "receipt carries the typed budget decision");

    RetryBudget timed;
    timed.max_total_ms = 100;
    RetryController ct(p, timed, 1);
    Attempt t1 = make_attempt(1, "step", "d1", AttemptOutcome::Retryable, 60);
    check(ct.record(t1), "timed attempt 1 recorded");
    check(ct.should_retry(t1, nullptr), "under time budget");
    Attempt t2 = make_attempt(2, "step", "d2", AttemptOutcome::Retryable, 60);
    check(ct.record(t2), "timed attempt 2 recorded");
    why.clear();
    check(!ct.should_retry(t2, &why), "time budget exhaustion stops retry");
    check(starts_with(why, "NODATA:retry-budget-exhausted"), "time budget reason is typed");
}

/* 8 and 9. Determinism with a fixed seed, and receipt determinism. */
void test_determinism() {
    RetryPolicy p;
    p.max_attempts = 6;
    p.no_progress_limit = 6;

    auto run = [&](uint64_t seed) {
        RetryController c(p, RetryBudget{}, seed);
        for (uint32_t n = 1; n <= 4; ++n) {
            Attempt a = make_attempt(n, "step", "diag-" + std::to_string(n),
                                     AttemptOutcome::Retryable);
            check(c.record(a), "determinism attempt recorded");
        }
        c.extend(1, "same extension");
        return c;
    };

    RetryController a = run(42);
    RetryController b = run(42);
    RetryController c = run(43);

    check(a.receipt() == b.receipt(), "same seed and history => identical receipt");

    bool any_backoff_differs = false;
    for (uint32_t n = 2; n <= 8; ++n) {
        if (a.backoff_ms(n) != c.backoff_ms(n)) any_backoff_differs = true;
    }
    check(any_backoff_differs, "different seed changes the jittered backoff sequence");

    RetryController d = run(42);
    d.extend(1, "different extension");
    check(d.receipt() != a.receipt(), "receipt changes when the extension reason changes");

    const std::string receipt = a.receipt();
    check(!receipt.empty() && receipt.front() == '{' && receipt.back() == '}',
          "receipt is a JSON object");
    check(receipt.find("\"attempts\":[") != std::string::npos, "receipt has an attempt table");
    check(receipt.find("\"sha256\":\"") != std::string::npos, "receipt carries per-attempt sha256");
    check(receipt.find("\"instruction_delta\":") != std::string::npos,
          "receipt carries instruction deltas");
    check(receipt.find("\"decision\":{") != std::string::npos, "receipt carries a final decision");
}

/* 10. Typed HTTP taxonomy: retryable vs non-retryable. */
void test_http_taxonomy() {
    for (const int status : {429, 502, 503, 504, 408}) {
        const RetryClass c = classify_http_status(status);
        check(c.retryable(), "status " + std::to_string(status) + " is retryable");
        check(c.extra_attempts == 1, "retryable status grants one extra attempt");
        check(c.reason == "http:" + std::to_string(status), "retryable reason names the status");
    }
    const RetryClass timeout = classify_transport(0, true);
    check(timeout.retryable(), "transport timeout with no status is retryable");
    check(timeout.reason == "timeout" && timeout.extra_attempts == 1,
          "timeout reason and extra attempt");
    check(!classify_transport(0, false).retryable(), "no status and no timeout is not retryable");

    for (const int status : {400, 401, 403, 404}) {
        const RetryClass c = classify_http_status(status);
        check(!c.retryable(), "status " + std::to_string(status) + " is non-retryable");
        check(c.extra_attempts == 0, "non-retryable status grants zero extra attempts");
    }
}

/* 11. Exact no-jitter delay sequence for attempts 1..6 (base=100ms, max=2s):
 *     0, 100, 200, 400, 800, 1600 ms, then capped at 2000 ms. */
void test_exact_backoff_sequence() {
    RetryPolicy p;
    p.jitter          = 0.0;
    p.backoff_base_ms = 100;
    p.backoff_max_ms  = 2000;
    RetryController c(p, RetryBudget{}, 0);

    const std::vector<uint64_t> expect{0, 100, 200, 400, 800, 1600};
    for (uint32_t n = 1; n <= expect.size(); ++n) {
        check(c.backoff_ms(n) == expect[n - 1],
              "exact backoff at attempt " + std::to_string(n));
    }
    check(c.backoff_ms(7) == 2000, "attempt 7 is capped at max");
    check(c.backoff_ms(100) == 2000, "a far attempt is capped at max");
}

/* 12. Documented jitter (+/-20%) is deterministic in the seed and bounded. */
void test_jitter_bounded() {
    RetryPolicy p;
    p.jitter          = 0.2;
    p.backoff_base_ms = 100;
    p.backoff_max_ms  = 2000;
    RetryController a(p, RetryBudget{}, 99);
    RetryController b(p, RetryBudget{}, 99);
    const std::vector<uint64_t> ideal{0, 100, 200, 400, 800, 1600};

    for (uint32_t n = 2; n <= 6; ++n) {
        const uint64_t d = a.backoff_ms(n);
        check(d == b.backoff_ms(n), "same seed => same jittered delay");
        const uint64_t lo = (ideal[n - 1] * 8) / 10;
        uint64_t       hi = (ideal[n - 1] * 12) / 10 + 1;
        hi                = std::min<uint64_t>(hi, 2000);
        check(d >= lo && d <= hi, "jittered delay stays within +/-20% and under max");
    }
}

/* 13. A non-retryable status is never retried: exactly one call, no delay. */
void test_non_retryable_zero_extra() {
    RetryPolicy p;
    p.max_attempts    = 6;
    p.jitter          = 0.0;
    p.backoff_base_ms = 100;
    p.backoff_max_ms  = 2000;

    for (const int status : {400, 401, 403, 404}) {
        uint32_t calls = 0;
        const RetryRunResult r = execute_with_retry(p, 0, [&](uint32_t) {
            ++calls;
            RetryStepResult s;
            s.outcome = classify_http_status(status).outcome;
            s.error   = classify_http_status(status).reason;
            return s;
        });
        check(calls == 1, "non-retryable status made exactly one call");
        check(r.attempts == 1, "non-retryable status has zero extra attempts");
        check(r.delays_ms.empty() && r.delay_sum_ms == 0,
              "non-retryable status records no delay");
        check(!r.success() &&
                  r.last_error == "http:" + std::to_string(status),
              "non-retryable status returns the typed last error");
    }
}

/* 14. Retries stop exactly at max_attempts and return the last typed error. */
void test_bounded_retries() {
    RetryPolicy p;
    p.max_attempts    = 4;
    p.jitter          = 0.0;
    p.backoff_base_ms = 100;
    p.backoff_max_ms  = 2000;

    uint32_t calls = 0;
    const RetryRunResult r = execute_with_retry(p, 0, [&](uint32_t) {
        ++calls;
        RetryStepResult s;
        s.outcome = AttemptOutcome::Retryable;
        s.error   = "http:503";
        return s;
    });
    check(calls == 4, "executor stops exactly at max_attempts");
    check(r.attempts == 4, "attempts == max_attempts");
    check(r.delays_ms == std::vector<uint64_t>({100, 200, 400}),
          "recorded delays are the exact exponential sequence");
    check(r.delay_sum_ms == 700, "recorded delay sum is 700 ms");
    check(r.last_error == "http:503", "last typed error is returned");
}

/* 15. Success after two failures: attempts=3 and the recorded delay sum. */
void test_success_after_two_failures() {
    RetryPolicy p;
    p.max_attempts    = 5;
    p.jitter          = 0.0;
    p.backoff_base_ms = 100;
    p.backoff_max_ms  = 2000;

    const RetryRunResult r = execute_with_retry(p, 0, [](uint32_t n) {
        RetryStepResult s;
        if (n < 3) {
            s.outcome = AttemptOutcome::Retryable;
            s.error   = "http:503";
        } else {
            s.outcome = AttemptOutcome::Success;
        }
        return s;
    });
    check(r.success(), "success after two failures is a success");
    check(r.attempts == 3, "success after two failures reports attempts == 3");
    check(r.delays_ms == std::vector<uint64_t>({100, 200}),
          "recorded delays are exactly 100 then 200 ms");
    check(r.delay_sum_ms == 300, "recorded delay sum is 300 ms");
    check(r.last_error.empty(), "success clears the last error");
}

} // namespace

int main() {
    test_backoff_grows();
    test_instruction_changes();
    test_strategy_ladder();
    test_rule_out();
    test_extend();
    test_reconfigure();
    test_fatal();
    test_budget();
    test_determinism();
    test_http_taxonomy();
    test_exact_backoff_sequence();
    test_jitter_bounded();
    test_non_retryable_zero_extra();
    test_bounded_retries();
    test_success_after_two_failures();

    std::cout << "retry_policy: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
