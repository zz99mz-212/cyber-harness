/*
 * Seal-repair policy tests.
 *
 *   - the fixed policy table is total and exact, and an unknown reason is a
 *     typed STOP (never a blind retry);
 *   - a provider transport retry does not consume a seal attempt;
 *   - the directive has no threshold field at all (compile-time check), so no
 *     repair can lower the bar;
 *   - mutation-evidence serialization is bounded (bytes, entries, field
 *     length) and strips control characters;
 *   - survivor filtering drops PROVEN_EQUIVALENT / UNREACHABLE and keeps
 *     SUSPECTED_EQUIVALENT;
 *   - the attempt ledger enforces its cap and the sealed-only-after-non-STOP
 *     invariant (T1 fail-then-succeed, T2 exhaust).
 */

#include "cyber/seal_repair.hpp"

#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

using namespace cyber::seal;

namespace {

using enum SealRepairAction;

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

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

std::size_t count_occurrences(const std::string& haystack, const std::string& needle) {
    std::size_t count = 0;
    std::size_t at = 0;
    while ((at = haystack.find(needle, at)) != std::string::npos) {
        ++count;
        at += needle.size();
    }
    return count;
}

/* A rendered block may contain newlines as row separators; every other
 * control character is a defect. */
bool has_control_chars(const std::string& text) {
    for (const char c : text) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (c != '\n' && (u < 0x20 || u == 0x7f)) return true;
    }
    return false;
}

/* Compile-time proof that a repair directive cannot carry a threshold.  If a
 * field like this is ever added, the struct stops being a no-bar-change type
 * and this test fails to compile. */
template <typename T>
concept HasMinKillRate = requires(const T& t) { t.min_kill_rate; };
template <typename T>
concept HasMinMutationKillRate = requires(const T& t) { t.min_mutation_kill_rate; };
template <typename T>
concept HasThreshold = requires(const T& t) { t.threshold; };
static_assert(!HasMinKillRate<SealRepairDirective>);
static_assert(!HasMinMutationKillRate<SealRepairDirective>);
static_assert(!HasThreshold<SealRepairDirective>);

struct ReasonCase {
    const char*      reason;
    bool             real_definition;
    SealRepairAction action;
    bool             consumes_attempt;
};

/* 1. Every reason in the design table maps exactly as specified, and the
 *    action set is closed and round-trips through its names. */
void test_policy_totality() {
    const ReasonCase cases[] = {
        {"T4_CLAIM_SYNTH_REJECTED: INVALID_AST_HOLE_SPLICE", true, RepairSplice, true},
        {"T4_CLAIM_SYNTH_REJECTED: INVALID_AST_HOLE_SPLICE", false, RetargetSymbol, true},
        /* A phase rejection that wraps a NODATA keeps the nested class: a
         * provider failure is a transport retry, not a splice repair. */
        {"T4_CLAIM_SYNTH_REJECTED: INVALID_AST_HOLE_SPLICE [hole=0 ttc=0 parity=1 "
         "ast_hole=0 candidates=0] diag=NODATA:provider-unavailable:subq-EHttp:failover=offline",
         true, TransportRetry, false},
        {"T4_CLAIM_SYNTH_REJECTED: INVALID_AST_HOLE_SPLICE diag=NODATA:subq-NoApiKey",
         true, Stop, true},
        /* No candidate means there is no splice to repair. */
        {"T4_CLAIM_SYNTH_REJECTED: INVALID_AST_HOLE_SPLICE [hole=0 ttc=0 parity=1 "
         "ast_hole=0 candidates=0] diag=NODATA:offline-no-template:generate_ulid:"
         "no-fixable-structure",
         true, RetargetSymbol, true},
        {"T4_CLAIM_SYNTH_REJECTED: INVALID_AST_HOLE_SPLICE diag=NODATA:duplicate-candidate",
         true, RequestNewSynthesis, true},
        {"T4_CLAIM_SYNTH_REJECTED: INVALID_AST_HOLE_SPLICE diag=NODATA:repair-no-change",
         true, RequestNewSynthesis, true},
        {"NODATA:offline-no-template:foo:no-fixable-structure", true, RetargetSymbol, true},
        {"RED:NO_MUTANTS", true, NarrowDiff, true},
        {"RED:NO_MUTANTS", false, RetargetSymbol, true},
        {"NODATA:no-covered-mutants", true, RefreshOracle, true},
        {"NODATA:coverage-line-missing", true, RefreshOracle, true},
        {"NODATA:no-viable-mutants", true, RetargetSymbol, true},
        {"RED:MUTATION_BELOW_85PCT", true, RequestNewSynthesis, true},
        {"NODATA:tost-not-adopted", true, NewAxis, true},
        {"NODATA:tost-not-adopted:more-samples", true, MoreSamples, true},
        {"NODATA:tost-not-adopted:wrong-goal", true, ReclassifyGoal, true},
        {"NODATA:provider-unavailable:subq-Unavailable", true, TransportRetry, false},
        {"NODATA:subq-Timeout", true, TransportRetry, false},
        {"RED:SABOTAGE_BLOCK", true, Stop, true},
        {"RED:RIGHTS_VIOLATION", true, Stop, true},
        {"LANDLOCK_ORACLE_RO_FAILED", true, Stop, true},
        /* Refusal engine v2: expanded production vocabulary and case-
         * insensitive classification. */
        {"NODATA:no-oracle:missing_symbol", true, RetargetSymbol, true},
        {"NODATA:reference-parameter-unsupported", true, RetargetSymbol, true},
        {"NODATA:unsupported-return-type", true, RetargetSymbol, true},
        {"NODATA:line-not-covered", true, RefreshOracle, true},
        {"NODATA:no-diff patch produced no change", true, NarrowDiff, true},
        {"COMPILE_ERROR: undefined reference to foo", true, RequestNewSynthesis, true},
        {"RED:control-gate-held:admission-busy", true, TransportRetry, false},
        {"NODATA:admission-saturated", true, TransportRetry, false},
        {"red:rights_violation:case-folded", true, Stop, true},
        {"RED:receipt-mismatch", true, Stop, true},
    };
    for (const ReasonCase& c : cases) {
        const SealRepairDirective d = directive_for_reason(c.reason, c.real_definition);
        const std::string tag = std::string(c.reason) + (c.real_definition ? " [real]" : " [not-real]");
        check(d.action == c.action,
              tag + " -> " + seal_repair_action_name(c.action) + ", got " +
                  seal_repair_action_name(d.action));
        check(d.consumes_attempt == c.consumes_attempt,
              tag + " attempt-consumption matches the table");
        check(d.reason_to_record == c.reason, tag + " records the exact typed reason");
        check(!d.detail.empty(), tag + " carries a bounded explanation");
        check(!d.failure_class.empty(), tag + " carries a classified family");
        check(!d.refusal_signature.empty(), tag + " carries a canonical signature");
        check(!has_control_chars(d.reason_to_record), tag + " reason has no control chars");
        check(static_cast<std::uint8_t>(d.action) <
                  static_cast<std::uint8_t>(SealRepairAction::Count),
              tag + " stays inside the closed action set");
    }

    for (std::uint8_t i = 0; i < static_cast<std::uint8_t>(SealRepairAction::Count); ++i) {
        const auto action = static_cast<SealRepairAction>(i);
        const std::string name = seal_repair_action_name(action);
        check(!name.empty() && name != "INVALID",
              "action " + std::to_string(i) + " has a name");
        SealRepairAction parsed = SealRepairAction::Stop;
        check(seal_repair_action_from_string(name, &parsed) && parsed == action,
              "action name round-trips: " + name);
    }
}

/* 2. An unrecognized reason is a typed STOP with a NODATA record. */
void test_unknown_reason_stops() {
    SealRepairDirective d = directive_for_reason("RED:NEW_FAILURE_CLASS", true);
    check(d.action == Stop, "an unknown reason stops");
    check(d.consumes_attempt, "an unknown reason is not a free retry");
    check(d.reason_to_record.rfind("NODATA:repair-policy-unknown:", 0) == 0,
          "an unknown reason is recorded as typed NODATA: " + d.reason_to_record);
    check(contains(d.reason_to_record, "RED:NEW_FAILURE_CLASS"),
          "the unknown record preserves the reason");

    d = directive_for_reason("", true);
    check(d.action == Stop, "an empty reason stops");
    check(contains(d.reason_to_record, ":empty"), "an empty reason is typed: " + d.reason_to_record);

    d = directive_for_reason("RED:LINE1\nRED:LINE2", true);
    check(!has_control_chars(d.reason_to_record),
          "a multi-line reason is sanitized: " + d.reason_to_record);
    check(contains(d.reason_to_record, "RED:LINE1?RED:LINE2"),
          "the sanitized reason keeps its text");

    d = directive_for_reason(std::string(1000, 'x'), true);
    check(d.reason_to_record.size() <= 256, "an oversized reason is bounded");
    check(contains(d.reason_to_record, "truncated"), "the bound is a typed marker");

    /* A fatal transport class is not retryable: no key cannot be fixed by a
     * retry, so it stops instead of consuming an attempt. */
    d = directive_for_reason("NODATA:subq-NoApiKey", true);
    check(d.action == Stop, "a fatal transport class stops");
    check(d.consumes_attempt, "a fatal transport class is not a free retry");
}

/* 3. Transport retries are retries inside one attempt, in the policy and in
 *    the ledger. */
void test_transport_retry_does_not_consume_attempt() {
    const SealRepairDirective transport =
        directive_for_reason("NODATA:provider-unavailable:subq-Unavailable", true);
    check(transport.action == TransportRetry, "a transport failure selects a retry");
    check(!transport.consumes_attempt, "the transport directive does not consume an attempt");

    const SealRepairDirective mutation =
        directive_for_reason("RED:MUTATION_BELOW_85PCT", true);
    check(mutation.consumes_attempt, "a mutation failure consumes an attempt");

    SealAttemptLedger ledger;
    ledger.max_attempts = 2;
    check(ledger.record(TransportRetry, "NODATA:provider-unavailable", false),
          "a transport retry is recorded");
    check(ledger.attempt == 0, "a transport retry does not advance the seal attempt");
    check(ledger.records.size() == 1, "a transport retry still leaves a ledger row");
    check(!ledger.exhausted(), "a transport retry does not exhaust the ledger");

    check(ledger.record(RequestNewSynthesis, "RED:MUTATION_BELOW_85PCT", false),
          "the next real attempt is recorded");
    check(ledger.attempt == 1, "a real attempt advances the seal attempt");
}

/* 4. The directive is a value with no threshold field (the static_asserts
 *    above are the real check) and the policy is pure. */
void test_no_threshold_field() {
    for (int real = 0; real < 2; ++real) {
        const SealRepairDirective a =
            directive_for_reason("RED:MUTATION_BELOW_85PCT", real != 0);
        const SealRepairDirective b =
            directive_for_reason("RED:MUTATION_BELOW_85PCT", real != 0);
        check(a.action == b.action && a.consumes_attempt == b.consumes_attempt &&
                  a.reason_to_record == b.reason_to_record && a.detail == b.detail &&
                  a.failure_class == b.failure_class &&
                  a.refusal_signature == b.refusal_signature &&
                  a.transient == b.transient,
              "the policy is pure");
    }
}

/* 4b. Refusal engine v2: canonical signatures collapse volatile diagnostics,
 *     the family classifier is total, and repeats climb a finite ladder to a
 *     typed stuck STOP instead of burning attempts on the same action. */
void test_refusal_signature_and_escalation() {
    check(classify_refusal_reason("NODATA:no-oracle:foo") == "oracle",
          "no-oracle classifies as oracle");
    check(classify_refusal_reason("RED:MUTATION_BELOW_85PCT:rate=0.4") == "mutation",
          "mutation classifies as mutation");
    check(classify_refusal_reason("RED:rights-vs-sandbox_deny") == "rights",
          "rights classifies as rights");
    check(classify_refusal_reason("RED:NEW_FAILURE_CLASS") == "unknown",
          "unknown refuses to invent a family");
    check(classify_refusal_reason("") == "unknown", "empty reason is unknown");

    const std::string sig_a =
        canonical_refusal_signature("RED:MUTATION_BELOW_85PCT:rate=0.420000:n=12");
    const std::string sig_b =
        canonical_refusal_signature("RED:MUTATION_BELOW_85PCT:rate=0.550000:n=7");
    check(sig_a == sig_b, "varying rate/count diagnostic values share one signature");
    check(sig_a.find("rate=<v>") != std::string::npos,
          "numeric values are normalized to a typed placeholder: " + sig_a);
    const std::string tail_a =
        canonical_refusal_signature("T4_CLAIM_SYNTH_REJECTED: INVALID_AST_HOLE_SPLICE "
                                    "[hole=1 ttc=0 parity=1]");
    const std::string tail_b =
        canonical_refusal_signature("T4_CLAIM_SYNTH_REJECTED: INVALID_AST_HOLE_SPLICE "
                                    "[hole=9 ttc=4]");
    check(tail_a == tail_b, "bracketed diagnostic tail does not change the signature");
    const std::string hex_a =
        canonical_refusal_signature("NODATA:receipt-absent:deadbeef00ff11aa");
    const std::string hex_b =
        canonical_refusal_signature("NODATA:receipt-absent:0123456789abcdef");
    check(hex_a == hex_b && hex_a.find("<hex>") != std::string::npos,
          "hex digests normalize to one placeholder: " + hex_a);
    const std::string huge = canonical_refusal_signature(std::string(1000, 'x'));
    check(huge.size() <= 192 && contains(huge, "truncated"),
          "canonical signature is bounded with a typed truncation marker");
    check(canonical_refusal_signature("") == "empty", "empty signature is typed");

    const SealRepairDirective splice =
        directive_for_reason("T4_CLAIM_SYNTH_REJECTED: INVALID_AST_HOLE_SPLICE", true);
    check(splice.action == RepairSplice, "repeat baseline is RepairSplice");
    const SealRepairDirective once = escalate_repeated_refusal(splice, 1);
    check(once.action == RepairSplice, "a first occurrence is not escalated");
    const SealRepairDirective twice = escalate_repeated_refusal(splice, 2);
    check(twice.action == RequestNewSynthesis && twice.consumes_attempt,
          "second repeat escalates splice to new synthesis");
    const SealRepairDirective thrice = escalate_repeated_refusal(splice, 3);
    check(thrice.action == NarrowDiff, "third repeat narrows the diff");
    const SealRepairDirective four = escalate_repeated_refusal(splice, 4);
    check(four.action == RetargetSymbol, "fourth repeat retargets the symbol");
    const SealRepairDirective five = escalate_repeated_refusal(splice, 5);
    check(five.action == Stop && five.consumes_attempt && !five.transient,
          "fifth repeat stops honestly");
    check(five.reason_to_record.rfind("NODATA:refusal-stuck:", 0) == 0,
          "stuck STOP carries a typed reason: " + five.reason_to_record);
    check(contains(five.detail, "stuck:repeat=5"),
          "stuck detail records the repeat count");

    const SealRepairDirective rights = directive_for_reason("RED:RIGHTS_VIOLATION", true);
    check(escalate_repeated_refusal(rights, 9).action == Stop,
          "hard stops are never escalated into a retry");
    const SealRepairDirective transport =
        directive_for_reason("NODATA:provider-unavailable", true);
    const SealRepairDirective transport_twice =
        escalate_repeated_refusal(transport, 2);
    check(transport_twice.action == Stop,
          "repeated transient retries escalate to an honest stop");

    SealAttemptLedger ledger;
    ledger.max_attempts = 4;
    check(ledger.record(RequestNewSynthesis,
                        "RED:MUTATION_BELOW_85PCT:rate=0.420000", false),
          "first mutation attempt recorded");
    check(ledger.record(RequestNewSynthesis,
                        "RED:MUTATION_BELOW_85PCT:rate=0.550000", false),
          "second mutation attempt recorded");
    check(ledger.record(TransportRetry, "NODATA:provider-unavailable:busy", false),
          "transport row recorded");
    check(ledger.count_refusal_signature(
              "RED:MUTATION_BELOW_85PCT:rate=0.610000") == 2,
          "varying diagnostic values count as the same refusal");
    check(ledger.count_refusal_signature("NODATA:provider-unavailable:busy") == 1,
          "transient rows carry their own signature count");
    check(ledger.count_refusal_signature("NODATA:provider-unavailable:other") == 0,
          "a different target suffix is a distinct signature");
    check(ledger.count_refusal_signature("RED:never-seen") == 0,
          "unseen signature counts zero");

    SealAttemptLedger sealed_ledger;
    sealed_ledger.max_attempts = 2;
    check(sealed_ledger.record(RequestNewSynthesis, "RED:MUTATION_BELOW_85PCT", false),
          "pre-seal row recorded");
    check(sealed_ledger.record(RequestNewSynthesis, "RED:MUTATION_BELOW_85PCT", true),
          "sealed row recorded");
    check(sealed_ledger.count_refusal_signature("RED:MUTATION_BELOW_85PCT") == 1,
          "sealed rows do not count as refusal repeats");
}

/* 5. The prompt block is bounded by bytes and entries and is sanitized. */
void test_serialization_bounds() {
    MutationEvidence evidence;
    evidence.coverage_status = "OK";
    evidence.kill_rate = 0.42;
    evidence.excluded = 3;
    for (std::uint32_t i = 0; i < 10000; ++i) {
        evidence.survivors.push_back(
            {i + 1, "off-by-one", (i % 2 == 0) ? "SURVIVED_COVERED" : "SUSPECTED_EQUIVALENT"});
    }

    const MutationPromptCaps caps; /* 2048 bytes, 32 entries */
    const std::string block = serialize_mutation_evidence(evidence, caps);
    check(block.size() <= caps.max_bytes, "a 10k-row block respects the byte cap");
    check(contains(block, "[PRIOR_SEAL_REJECTION]"), "the block is labelled");
    check(contains(block, "survivors=10000"), "the block reports the true row count");
    check(contains(block, "kill_rate=0.420000"), "the block reports the kill rate");
    check(contains(block, "coverage=OK"), "the block reports the coverage status");
    check(contains(block, "excluded=3"), "the block preserves the excluded count");
    check(count_occurrences(block, "survivor line=") <= caps.max_entries,
          "the block respects the entry cap");
    check(contains(block, "[TRUNCATED dropped="), "truncation is a typed marker");
    check(contains(block, "max_entries=32"), "the marker names the entry cap");
    check(!has_control_chars(block), "the block has no control characters");
    check(block == serialize_mutation_evidence(evidence, caps), "the block is deterministic");

    MutationPromptCaps tight;
    tight.max_bytes = 256;
    tight.max_entries = 8;
    const std::string small = serialize_mutation_evidence(evidence, tight);
    check(small.size() <= tight.max_bytes, "a tight byte cap is respected");

    MutationPromptCaps entry_only;
    entry_only.max_bytes = 100000;
    entry_only.max_entries = 5;
    const std::string five = serialize_mutation_evidence(evidence, entry_only);
    check(count_occurrences(five, "survivor line=") == 5, "exactly max_entries rows are kept");
    check(contains(five, "dropped=9995"), "the entry-cap marker counts the dropped rows");

    MutationEvidence dirty;
    dirty.coverage_status = "OK\x01\n\t";
    dirty.survivors.push_back({7, "kind\x02\n", "SURVIVED\x7f" "COVERED"});
    const std::string dirty_block = serialize_mutation_evidence(dirty);
    check(!has_control_chars(dirty_block), "control characters are stripped");

    const MutationEvidence empty;
    const std::string empty_block = serialize_mutation_evidence(empty);
    check(contains(empty_block, "survivors=0"), "empty evidence renders zero survivors");
    check(!contains(empty_block, "TRUNCATED"), "empty evidence has no truncation marker");
    check(serialize_mutation_evidence(empty, MutationPromptCaps{0, 0, 0}).empty(),
          "a zero byte cap renders nothing");
}

/* 5b. Exact before/after mutant line text is rendered bounded and sanitized,
 *     and omitted when empty so the original row shape is unchanged. */
void test_before_after_evidence() {
    MutationEvidence evidence;
    evidence.coverage_status = "OK";
    evidence.kill_rate = 0.5;
    evidence.survivors.push_back(
        {42, "conditional", "SURVIVED_COVERED", "if (x > 0) y = 1;", "if (x >= 0) y = 1;"});
    const std::string block = serialize_mutation_evidence(evidence);
    check(contains(block, "before=\"if (x > 0) y = 1;\""),
          "the before text is rendered in the survivor row");
    check(contains(block, "after=\"if (x >= 0) y = 1;\""),
          "the after text is rendered in the survivor row");

    MutationEvidence empty_text;
    empty_text.survivors.push_back({42, "conditional", "SURVIVED_COVERED"});
    const std::string plain = serialize_mutation_evidence(empty_text);
    check(contains(plain, "survivor line=42 kind=conditional class=SURVIVED_COVERED\n"),
          "empty before/after keeps the existing row shape");
    check(!contains(plain, "before=") && !contains(plain, "after="),
          "empty before/after fields are omitted");

    MutationEvidence dirty;
    const std::string long_before(300, 'X');
    dirty.survivors.push_back(
        {7, "flip", "SURVIVED_COVERED", std::string("a\x01\n") + long_before,
         std::string("b\x7f\t") + long_before});
    MutationPromptCaps caps;
    caps.max_field_bytes = 24;
    const std::string bounded = serialize_mutation_evidence(dirty, caps);
    check(!has_control_chars(bounded), "before/after control characters are stripped");
    const std::string marker = "...<truncated>";
    const std::string expected_before =
        "before=\"a??" + std::string(24 - 3 - marker.size(), 'X') + marker;
    const std::string expected_after =
        "after=\"b??" + std::string(24 - 3 - marker.size(), 'X') + marker;
    check(contains(bounded, expected_before),
          "long before text is capped with a truncation marker [" + bounded + "]");
    check(contains(bounded, expected_after),
          "long after text is capped with a truncation marker");
    check(bounded.find(std::string(25, 'X')) == std::string::npos,
          "the before/after field cap is enforced");

    MutationEvidence huge;
    for (std::uint32_t i = 0; i < 100; ++i) {
        huge.survivors.push_back({i + 1, "arith", "SURVIVED_COVERED",
                                  std::string(200, 'a'), std::string(200, 'b')});
    }
    const std::string capped = serialize_mutation_evidence(huge);
    check(capped.size() <= MutationPromptCaps{}.max_bytes,
          "before/after evidence still respects the byte cap");
    check(contains(capped, "[TRUNCATED dropped="),
          "before/after evidence still emits the truncation marker");
    check(capped == serialize_mutation_evidence(huge),
          "before/after evidence is deterministic");
    check(serialize_mutation_evidence(huge, MutationPromptCaps{0, 0, 0}).empty(),
          "a zero byte cap renders nothing with before/after fields");
}

/* 6. PROVEN_EQUIVALENT and UNREACHABLE are dropped; a suspicion is kept. */
void test_survivor_filtering() {
    MutationEvidence evidence;
    evidence.survivors = {
        {11, "flip", "SURVIVED_COVERED"},
        {12, "flip", "SUSPECTED_EQUIVALENT"},
        {13, "flip", "PROVEN_EQUIVALENT"},
        {14, "flip", "UNREACHABLE"},
    };
    const std::size_t dropped = evidence.filter_excluded();
    check(dropped == 2, "two non-evidence survivors are dropped");
    check(evidence.survivors.size() == 2, "two survivors remain");
    check(evidence.survivors[0].classification == "SURVIVED_COVERED",
          "a covered survivor is kept");
    check(evidence.survivors[1].classification == "SUSPECTED_EQUIVALENT",
          "a suspicion is kept");
    check(evidence.filter_excluded() == 0, "filtering is idempotent");
    check(evidence.excluded == 0, "filtering does not fabricate the mutator's count");

    const std::string block = serialize_mutation_evidence(evidence);
    check(!contains(block, "PROVEN_EQUIVALENT"), "a proven-equivalent row never reaches the prompt");
    check(!contains(block, "UNREACHABLE"), "an unreachable row never reaches the prompt");
    check(contains(block, "SUSPECTED_EQUIVALENT"), "a suspected-equivalent row is prompted");
}

/* 7. T1 shape: fail once, then seal. */
void test_ledger_fail_then_succeed() {
    SealAttemptLedger ledger;
    ledger.max_attempts = 3;
    check(!ledger.exhausted(), "a fresh ledger is not exhausted");
    check(ledger.remaining() == 4, "M=3 admits the original plus three repairs");

    check(ledger.record(RequestNewSynthesis, "RED:MUTATION_BELOW_85PCT", false),
          "attempt 0 is recorded");
    check(ledger.attempt == 1 && !ledger.sealed && !ledger.exhausted(),
          "a failed attempt advances but does not seal");

    check(ledger.record(RequestNewSynthesis, "GREEN", true), "attempt 1 seals");
    check(ledger.sealed && ledger.exhausted(), "sealing ends the ledger");
    check(ledger.attempt == 2, "two attempts are consumed");
    check(ledger.records.size() == 2, "one row per attempt");
    check(ledger.last() != nullptr && ledger.last()->reason == "GREEN" && ledger.last()->sealed,
          "the sealed row is the last one");

    check(!ledger.record(NewAxis, "late", false), "a sealed ledger records nothing");
    check(ledger.records.size() == 2, "a refused record leaves the ledger untouched");
}

/* 8. T2 shape: exhaust M with no seal, and never seal a STOP attempt. */
void test_ledger_exhaust() {
    SealAttemptLedger ledger;
    ledger.max_attempts = 2;
    const char* reasons[] = {"RED:MUTATION_BELOW_85PCT", "NODATA:no-covered-mutants",
                             "RED:NO_MUTANTS"};
    for (const char* reason : reasons) {
        check(ledger.record(NarrowDiff, reason, false),
              std::string("attempt recorded: ") + reason);
    }
    check(ledger.attempt == 3, "M=2 admits exactly three rows");
    check(ledger.exhausted(), "the ledger is exhausted");
    check(!ledger.sealed, "exhaustion is not a seal");
    check(ledger.records.size() == 3, "every attempt left a row");
    check(ledger.records[2].reason == "RED:NO_MUTANTS", "the last reason is preserved verbatim");

    check(!ledger.record(NarrowDiff, "one-more", false), "an exhausted ledger records nothing");
    check(ledger.records.size() == 3, "a refused record leaves the ledger untouched");

    SealAttemptLedger stop;
    stop.max_attempts = 1;
    std::string err;
    check(!stop.record(Stop, "RED:SABOTAGE_BLOCK", true, &err),
          "a STOP attempt cannot be recorded as sealed");
    check(contains(err, "sealed-after-stop"), "the refusal is typed: " + err);
    check(stop.records.empty() && !stop.sealed,
          "the refused record leaves the ledger untouched");

    check(stop.record(Stop, "RED:SABOTAGE_BLOCK", false), "a STOP attempt is recorded");
    check(stop.records.size() == 1 && !stop.sealed, "a STOP attempt is never sealed");
}

struct NamedTest {
    const char* name;
    void (*run)();
};

const NamedTest kTests[] = {
    {"policy_totality", test_policy_totality},
    {"unknown_reason_stops", test_unknown_reason_stops},
    {"transport_retry_does_not_consume_attempt", test_transport_retry_does_not_consume_attempt},
    {"no_threshold_field", test_no_threshold_field},
    {"refusal_signature_and_escalation", test_refusal_signature_and_escalation},
    {"serialization_bounds", test_serialization_bounds},
    {"before_after_evidence", test_before_after_evidence},
    {"survivor_filtering", test_survivor_filtering},
    {"ledger_t1_fail_then_succeed", test_ledger_fail_then_succeed},
    {"ledger_t2_exhaust", test_ledger_exhaust},
};

} // namespace

int main(int argc, char** argv) {
    std::vector<std::string> requested;
    bool list = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case") {
            if (i + 1 >= argc) {
                std::cerr << "test_seal_repair: --case requires a name\n";
                return 2;
            }
            requested.emplace_back(argv[++i]);
        } else if (arg == "--list") {
            list = true;
        } else {
            std::cerr << "test_seal_repair: unknown argument '" << arg << "'\n";
            return 2;
        }
    }

    if (list) {
        for (const NamedTest& t : kTests) std::cout << t.name << '\n';
        return 0;
    }

    if (requested.empty()) {
        for (const NamedTest& t : kTests) t.run();
    } else {
        for (const std::string& name : requested) {
            const NamedTest* found = nullptr;
            for (const NamedTest& t : kTests) {
                if (name == t.name) {
                    found = &t;
                    break;
                }
            }
            if (found == nullptr) {
                std::cerr << "test_seal_repair: unknown case '" << name << "'\n";
                return 2;
            }
            const int before = g_failed;
            found->run();
            if (g_failed == before) {
                std::cout << "PASS:" << name << '\n';
            }
        }
    }

    std::cout << "seal_repair: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
