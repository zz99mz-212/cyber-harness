#include "cyber/clause_repair.hpp"
#include "cyber/core.hpp"

#include <chrono>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

using namespace cyber::clause_repair;

namespace {

int g_failures = 0;
int g_checks = 0;

void check(bool cond, const std::string& what) {
    ++g_checks;
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what.c_str());
        ++g_failures;
    }
}

/* 10-clause draft. Line 2 is the planted bad span in the 1-span fixture. */
std::string good_draft() {
    return "int add(int a, int b) {\n"
           "  int s = a + b;\n"
           "  int t = s * 2;\n"
           "  int u = t - a;\n"
           "  int v = u + b;\n"
           "  int w = v * 3;\n"
           "  int x = w - t;\n"
           "  int y = x + s;\n"
           "  return y;\n"
           "}\n";
}

std::string one_bad_draft() {
    return "int add(int a, int b) {\n"
           "  int s = a - b;\n"
           "  int t = s * 2;\n"
           "  int u = t - a;\n"
           "  int v = u + b;\n"
           "  int w = v * 3;\n"
           "  int x = w - t;\n"
           "  int y = x + s;\n"
           "  return y;\n"
           "}\n";
}

/* Verifier: the planted pattern is " = <expr> - <same-base>" on lines the
 * fixture marks bad. Each bad line gets a typed failure with low
 * confidence; the final return line and the signature are always clean. */
VerifierReport fixture_verifier(std::string_view draft) {
    VerifierReport rep;
    std::size_t line_no = 0;
    std::size_t pos = 0;
    while (pos < draft.size()) {
        ++line_no;
        const std::size_t nl = draft.find('\n', pos);
        const std::string_view line =
            nl == std::string_view::npos ? draft.substr(pos) : draft.substr(pos, nl - pos);
        const bool bad = line.find("BADOP") != std::string_view::npos;
        if (bad) {
            VerifierFailure f;
            f.clause_id = "CLAUSE:arithmetic-op";
            f.reason = "expected-a-plus-b";
            f.start_line = static_cast<std::uint32_t>(line_no);
            f.end_line = f.start_line;
            f.confidence = 0.15;
            f.severity = 2.0;
            rep.failures.push_back(f);
        }
        if (nl == std::string_view::npos) break;
        pos = nl + 1;
    }
    return rep;
}

std::string one_bad_marked() {
    std::string d = one_bad_draft();
    const std::string needle = "a - b";
    d.replace(d.find(needle), needle.size(), "BADOP");
    return d;
}

std::string many_bad_marked() {
    return "int add(int a, int b) {\n"
           "  int s = BADOP;\n"
           "  int t = BADOP;\n"
           "  int u = BADOP;\n"
           "  int v = BADOP;\n"
           "  int w = BADOP;\n"
           "  int x = BADOP;\n"
           "  int y = x + s;\n"
           "  return y;\n"
           "}\n";
}

void print_trace(const char* label, const ClauseRepairResult& r) {
    std::printf("[%s] outcome=%s accepted=%d model_calls=%llu resample_calls=%llu "
                "verifier_calls=%llu elapsed=%.6fs typed=%s\n",
                label, clause_repair_outcome_name(r.outcome), r.accepted ? 1 : 0,
                static_cast<unsigned long long>(r.model_calls),
                static_cast<unsigned long long>(r.resample_calls),
                static_cast<unsigned long long>(r.verifier_calls), r.elapsed_seconds,
                r.typed_reason.c_str());
    for (const auto& line : r.trace_lines) std::printf("  trace: %s\n", line.c_str());
    for (const auto& rec : r.receipts) {
        std::printf("  receipt: %s\n", mask_receipt_to_line(rec).c_str());
    }
}

} // namespace

int main() {
    const VerifierFn verifier = fixture_verifier;
    int infill_seen_masked = 0;

    /* Injected "frozen model" infill: sees only the masked draft (never
     * the bad span text) plus the typed counterexample, and fills the
     * clause the counterexamples describe. Deterministic. */
    std::vector<std::string> seen_placeholders;
    const InfillFn good_infill = [&](const InfillRequest& req) -> std::string {
        if (req.masked_text.find(req.placeholder) != std::string::npos) ++infill_seen_masked;
        seen_placeholders.push_back(req.placeholder);
        check(!req.counterexamples.empty(), "infill receives typed counterexamples");
        check(req.counterexamples.front().reason == "expected-a-plus-b",
              "counterexample reason reaches the filler");
        check(req.span.start_line == 2 && req.span.end_line == 2,
              "mask unit is the whole clause line, not a token");
        return "  int s = a + b;";
    };

    /* ---- 1. One planted bad span: repaired in fewer calls than resampling */
    {
        ClauseRepairConfig cfg;
        cfg.seed = 42;
        const ClauseRepairResult r = run_clause_repair(one_bad_marked(), verifier, good_infill, cfg);
        print_trace("one-bad-span repair", r);
        check(r.accepted, "one-bad-span draft is accepted after mask-repair");
        check(r.outcome == ClauseRepairOutcome::AcceptedClean, "outcome is verifier-clean accept");
        check(r.text == good_draft(), "repaired text equals the good draft byte-for-byte");
        check(r.model_calls == 1, "one bad span costs exactly one infill call");
        check(r.resample_calls == 0, "no resampling on the repair path");
        check(r.verifier_calls == 2, "draft verified before and after the fill");
        check(r.receipts.size() == 1, "exactly one mask/fill receipt");
        if (r.receipts.size() == 1) {
            const auto& rec = r.receipts[0];
            check(rec.span.start_line == 2 && rec.span.end_line == 2, "receipt span is line 2");
            check(rec.before_sha == cyber::core::sha256_hex("  int s = BADOP;\n"),
                  "receipt before_sha is the sha of the masked clause");
            check(rec.after_sha == cyber::core::sha256_hex("  int s = a + b;"),
                  "receipt after_sha is the sha of the fill");
            check(rec.before_sha != rec.after_sha, "fill changed the span");
            check(rec.verdict.find("verified-clean") != std::string::npos,
                  "receipt verdict records the clean re-verification");
            check(rec.reason.find("CLAUSE:arithmetic-op") != std::string::npos,
                  "receipt reason carries the typed clause id");
            check(!rec.placeholder.empty() && rec.placeholder.find("CLAUSE_MASK") != std::string::npos,
                  "receipt placeholder is explicit");
        }
        check(r.text.find("CLAUSE_MASK") == std::string::npos, "no placeholder survives the splice");
        check(infill_seen_masked == 1, "filler was conditioned on the masked surviving context");
    }

    /* Whole-answer resampling baseline on the same fixture: the frozen
     * model returns the bad draft three times, then the good one. */
    const ResampleFn resampler = [](std::uint64_t seed, std::uint32_t attempt) -> std::string {
        (void)seed;
        return attempt < 3 ? one_bad_marked() : good_draft();
    };
    {
        const ResamplingResult base = run_whole_resampling(verifier, resampler, 10, 42);
        std::printf("[resampling baseline] accepted=%d model_calls=%llu elapsed=%.6fs\n",
                    base.accepted ? 1 : 0, static_cast<unsigned long long>(base.model_calls),
                    base.elapsed_seconds);
        check(base.accepted, "resampling baseline also reaches the good draft (equal pass)");
        check(base.model_calls == 4, "whole-answer resampling took 4 calls on this fixture");
    }

    /* Measurement: 20 repetitions each, equal pass rate (20/20 accepted),
     * repair must use strictly fewer model calls in total. */
    {
        std::uint64_t repair_calls = 0;
        std::uint64_t resample_calls = 0;
        double repair_secs = 0.0;
        double resample_secs = 0.0;
        int repair_pass = 0;
        int resample_pass = 0;
        const auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < 20; ++i) {
            ClauseRepairConfig cfg;
            cfg.seed = 42;
            const ClauseRepairResult r =
                run_clause_repair(one_bad_marked(), verifier, good_infill, cfg);
            repair_calls += r.model_calls;
            repair_secs += r.elapsed_seconds;
            repair_pass += r.accepted ? 1 : 0;
        }
        const auto t1 = std::chrono::steady_clock::now();
        for (int i = 0; i < 20; ++i) {
            const ResamplingResult b = run_whole_resampling(verifier, resampler, 10, 42);
            resample_calls += b.model_calls;
            resample_secs += b.elapsed_seconds;
            resample_pass += b.accepted ? 1 : 0;
        }
        const auto t2 = std::chrono::steady_clock::now();
        const double repair_wall = std::chrono::duration<double>(t1 - t0).count();
        const double resample_wall = std::chrono::duration<double>(t2 - t1).count();
        std::printf("[measurement x20] repair: pass=%d/20 calls=%llu wall=%.6fs loop=%.6fs | "
                    "resampling: pass=%d/20 calls=%llu wall=%.6fs loop=%.6fs\n",
                    repair_pass, static_cast<unsigned long long>(repair_calls), repair_wall,
                    repair_secs, resample_pass,
                    static_cast<unsigned long long>(resample_calls), resample_wall, resample_secs);
        check(repair_pass == 20 && resample_pass == 20, "equal pass rate on the fixture");
        check(repair_calls == 20, "repair: exactly 1 call per draft x20");
        check(resample_calls == 80, "resampling: exactly 4 calls per draft x20");
        check(repair_calls < resample_calls, "mask-repair uses fewer model calls than resampling");
    }

    /* ---- 2. Damage in many spans degrades to resampling, honestly ---- */
    {
        ClauseRepairConfig cfg;
        cfg.seed = 7;
        const ResampleFn clean_resampler = [](std::uint64_t, std::uint32_t) -> std::string {
            return good_draft();
        };
        const ClauseRepairResult r =
            run_clause_repair(many_bad_marked(), verifier, good_infill, cfg, clean_resampler);
        print_trace("many-bad-spans degrade", r);
        check(r.degraded, "widespread damage is labelled degraded");
        check(r.outcome == ClauseRepairOutcome::AcceptedViaResampling,
              "fallback is labelled resampling, never mask-repair");
        check(r.accepted, "resampled draft is accepted only after re-verification");
        check(r.model_calls == 0, "no infill calls are spent once degradation is declared");
        check(r.resample_calls == 1, "one whole-answer resample call");
        check(r.text == good_draft(), "accepted text is the verified resample");
        bool labelled = false;
        for (const auto& rec : r.receipts) {
            if (rec.verdict.find("whole-resample") != std::string::npos) labelled = true;
        }
        check(labelled, "a whole-resample receipt records the fallback");

        /* Same damage with no resampler: typed refusal, un-repaired text. */
        const ClauseRepairResult refused =
            run_clause_repair(many_bad_marked(), verifier, good_infill, cfg);
        print_trace("many-bad-spans no-resampler", refused);
        check(!refused.accepted, "unverified degraded draft is never presented as repaired");
        check(refused.outcome == ClauseRepairOutcome::DegradedToResampling,
              "typed degradation without a resampler");
        check(refused.typed_reason.find("NODATA:clause-repair-degraded-to-resampling") !=
                  std::string::npos,
              "degradation carries a typed NODATA with the remaining failures");
        check(refused.text == many_bad_marked(), "draft is left untouched when repair declines");
    }

    /* ---- 3. Protected lines are never removed without a record ---- */
    {
        const std::string draft =
            "int add(int a, int b) {\n"
            "  int s = BADOP;\n"
            "  int t = s * 2;\n"
            "  int u = t + a;\n"
            "  int v = u + b;\n"
            "  int w = v + s;\n"
            "  int x = w + t;\n"
            "  int y = x + u;\n"
            "  return y;\n"
            "}\n"
            "error: src/control/clause_repair.cpp: BADOP detected\n";
        const VerifierFn prot_verifier = [](std::string_view d) {
            VerifierReport rep;
            std::size_t line_no = 0;
            std::size_t pos = 0;
            while (pos < d.size()) {
                ++line_no;
                const std::size_t nl = d.find('\n', pos);
                const std::string_view line =
                    nl == std::string_view::npos ? d.substr(pos) : d.substr(pos, nl - pos);
                if (line.find("BADOP") != std::string_view::npos) {
                    VerifierFailure f;
                    f.clause_id = "CLAUSE:bad-op";
                    f.reason = "expected-a-plus-b";
                    f.start_line = static_cast<std::uint32_t>(line_no);
                    f.end_line = f.start_line;
                    f.confidence = 0.1;
                    f.severity = 3.0; /* protected line is the worst span */
                    rep.failures.push_back(f);
                }
                if (nl == std::string_view::npos) break;
                pos = nl + 1;
            }
            return rep;
        };
        const InfillFn prot_infill = [](const InfillRequest& req) -> std::string {
            return req.span.start_line == 2 ? "  int s = a + b;" : "error: ok";
        };
        ClauseRepairConfig cfg;
        cfg.seed = 1;
        const ClauseRepairResult r = run_clause_repair(draft, prot_verifier, prot_infill, cfg);
        print_trace("protected default", r);
        check(!r.accepted, "draft with a protected bad line is not accepted");
        check(r.model_calls == 1, "only the unprotected clause was filled");
        check(r.text.find("error: src/control/clause_repair.cpp: BADOP detected") !=
                  std::string::npos,
              "protected error/path line was NOT removed by default");
        check(r.protected_removals_recorded == 0, "no protected removal recorded (none happened)");
        check(r.typed_reason.find("protected-span-not-masked") != std::string::npos,
              "stall on the protected span is typed, not silent");

        ClauseRepairConfig allow;
        allow.seed = 1;
        allow.mask_protected = true;
        const ClauseRepairResult r2 = run_clause_repair(draft, prot_verifier, prot_infill, allow);
        print_trace("protected allowed", r2);
        check(r2.accepted, "protected-inclusive repair reaches a clean draft");
        check(r2.protected_removals_recorded >= 1, "protected removal is counted");
        bool recorded = false;
        for (const auto& rec : r2.receipts) {
            if (rec.protected_line &&
                rec.removed_text.find("error: src/control/clause_repair.cpp") != std::string::npos) {
                recorded = true;
            }
        }
        check(recorded, "receipt records the exact protected line that was removed");
    }

    /* ---- 4. Deterministic given the seed ---- */
    {
        ClauseRepairConfig cfg;
        cfg.seed = 1234;
        const ClauseRepairResult a = run_clause_repair(one_bad_marked(), verifier, good_infill, cfg);
        const ClauseRepairResult b = run_clause_repair(one_bad_marked(), verifier, good_infill, cfg);
        check(a.text == b.text, "same seed -> same repaired text");
        check(a.trace_lines == b.trace_lines, "same seed -> identical trace");
        check(a.receipts.size() == b.receipts.size() && a.receipts.size() == 1,
              "same seed -> same receipts");
        if (a.receipts.size() == 1 && b.receipts.size() == 1) {
            check(a.receipts[0].before_sha == b.receipts[0].before_sha &&
                      a.receipts[0].after_sha == b.receipts[0].after_sha &&
                      a.receipts[0].verdict == b.receipts[0].verdict,
                  "same seed -> identical receipt shas and verdict");
        }
    }

    /* ---- 5. Negative control: repair disabled -> bad draft rejected ---- */
    {
        ClauseRepairConfig cfg;
        cfg.enabled = false;
        cfg.seed = 42;
        const ClauseRepairResult r = run_clause_repair(one_bad_marked(), verifier, good_infill, cfg);
        print_trace("disabled negative control", r);
        check(!r.accepted, "bad draft is rejected when repair is disabled");
        check(r.outcome == ClauseRepairOutcome::DisabledRejected, "disabled outcome is typed");
        check(r.model_calls == 0 && r.resample_calls == 0, "disabled repair spends no model calls");
        check(r.text == one_bad_marked(), "disabled repair leaves the draft untouched");
        check(!r.remaining_failures.empty(), "remaining failures are listed");
        check(r.typed_reason.find("NODATA:clause-repair-disabled") != std::string::npos &&
                  r.typed_reason.find("CLAUSE:arithmetic-op") != std::string::npos,
              "disabled rejection names the remaining typed failure");
    }

    /* ---- 6. Fixed point: filler reproduces the bad clause ---- */
    {
        const InfillFn stubborn = [](const InfillRequest& req) -> std::string {
            (void)req;
            return "  int s = BADOP;";
        };
        ClauseRepairConfig cfg;
        cfg.seed = 42;
        const ClauseRepairResult r = run_clause_repair(one_bad_marked(), verifier, stubborn, cfg);
        print_trace("fixed point", r);
        check(!r.accepted, "an unverified identical fill is never a repair");
        check(r.outcome == ClauseRepairOutcome::StallFixedPoint, "fixed-point stall is typed");
        check(r.typed_reason.find("NODATA:clause-repair-fixed-point") != std::string::npos,
              "fixed-point reason is typed NODATA");
        check(r.model_calls == 1, "stall is detected before burning a second identical call");
    }

    /* ---- 7. Budget exhausted: filler keeps producing still-bad text ---- */
    {
        const InfillFn still_bad = [](const InfillRequest& req) -> std::string {
            return "  int s = STILLBAD" + std::to_string(req.step) + ";";
        };
        const VerifierFn any_bad = [](std::string_view d) {
            VerifierReport rep;
            if (d.find("STILLBAD") != std::string_view::npos ||
                d.find("BADOP") != std::string_view::npos) {
                VerifierFailure f;
                f.clause_id = "CLAUSE:arithmetic-op";
                f.reason = "still-bad";
                f.start_line = 2;
                f.end_line = 2;
                f.confidence = 0.1;
                rep.failures.push_back(f);
            }
            return rep;
        };
        ClauseRepairConfig cfg;
        cfg.seed = 42;
        cfg.max_steps = 2;
        const ClauseRepairResult r = run_clause_repair(one_bad_marked(), any_bad, still_bad, cfg);
        print_trace("budget exhausted", r);
        check(!r.accepted, "still-bad fills are rejected");
        check(r.outcome == ClauseRepairOutcome::BudgetExhausted, "budget termination is typed");
        check(r.typed_reason.find("NODATA:clause-repair-budget-exhausted") != std::string::npos &&
                  r.typed_reason.find("CLAUSE:arithmetic-op") != std::string::npos,
              "budget NODATA lists the remaining failures");
        check(r.model_calls == 2, "exactly max_steps infill calls were spent");
    }

    /* ---- 8. Already clean: accepted with zero model calls ---- */
    {
        ClauseRepairConfig cfg;
        const ClauseRepairResult r = run_clause_repair(good_draft(), verifier, good_infill, cfg);
        check(r.accepted && r.model_calls == 0 && r.outcome == ClauseRepairOutcome::AlreadyClean,
              "clean draft accepted with no model calls");
    }

    /* ---- 9. Byte-addressed failure expands to the whole clause ---- */
    {
        const VerifierFn byte_verifier = [](std::string_view d) {
            VerifierReport rep;
            const std::size_t at = d.find("BADOP");
            if (at == std::string::npos) return rep;
            VerifierFailure f;
            f.clause_id = "CLAUSE:arithmetic-op";
            f.reason = "expected-a-plus-b";
            f.byte_start = at;
            f.byte_end = at + 5; /* token-sized span inside line 2 */
            f.confidence = 0.1;
            rep.failures.push_back(f);
            return rep;
        };
        ClauseRepairConfig cfg;
        cfg.seed = 42;
        const ClauseRepairResult r =
            run_clause_repair(one_bad_marked(), byte_verifier, good_infill, cfg);
        print_trace("byte-span expansion", r);
        check(r.accepted, "byte-addressed failure is repaired");
        check(r.receipts.size() == 1 && r.receipts[0].span.start_line == 2 &&
                  r.receipts[0].span.end_line == 2,
              "token span expanded to the whole clause line before masking");
        if (r.receipts.size() == 1) {
            check(r.receipts[0].before_sha ==
                      cyber::core::sha256_hex("  int s = BADOP;\n"),
                  "expanded span hashes the whole clause, not the token");
        }
    }

    std::printf("test_clause_repair: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
