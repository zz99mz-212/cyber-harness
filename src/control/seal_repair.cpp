/*
 * Bounded seal-repair policy - pure table, bounded evidence rendering and
 * attempt accounting.  No I/O, no thresholds, no seal authority.
 */

#include "cyber/seal_repair.hpp"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace cyber::seal {
namespace {

/* A recorded reason is bounded: the seal chain's verdicts are short, and a
 * multi-line diagnostic must never become an unbounded ledger row. */
constexpr std::size_t kMaxReasonBytes = 192;
constexpr std::string_view kUnknownPrefix = "NODATA:repair-policy-unknown:";
constexpr std::string_view kTruncatedMark = "...<truncated>";

bool contains(std::string_view text, std::string_view needle) {
    return text.find(needle) != std::string_view::npos;
}

std::string to_lower(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (const char c : text) {
        if (c >= 'A' && c <= 'Z') {
            out.push_back(static_cast<char>(c - 'A' + 'a'));
        } else {
            out.push_back(c);
        }
    }
    return out;
}

bool contains_ci(std::string_view text, std::string_view needle) {
    return contains(to_lower(text), to_lower(needle));
}

bool starts_with_ci(std::string_view text, std::string_view prefix) {
    if (text.size() < prefix.size()) return false;
    return to_lower(text.substr(0, prefix.size())) == to_lower(prefix);
}

/* Caps to `max_bytes` and replaces every control character (C0 and DEL) with
 * '?'.  A truncated field ends in a typed marker instead of a silent cut. */
std::string sanitize_bounded(std::string_view text, std::size_t max_bytes) {
    if (max_bytes == 0) return {};
    std::string out;
    out.reserve(std::min(text.size(), max_bytes));
    for (const char c : text) {
        if (out.size() >= max_bytes) break;
        const unsigned char u = static_cast<unsigned char>(c);
        out.push_back((u < 0x20 || u == 0x7f) ? '?' : c);
    }
    if (text.size() > max_bytes) {
        if (max_bytes > kTruncatedMark.size()) {
            out.resize(max_bytes - kTruncatedMark.size());
            out += kTruncatedMark;
        } else {
            out.resize(max_bytes);
        }
    }
    return out;
}

std::string bounded_reason(std::string_view reason) {
    return sanitize_bounded(reason, kMaxReasonBytes);
}

/* A transport NODATA is not always the first token: a phase rejection wraps
 * it (`T4_CLAIM_SYNTH_REJECTED ... diag=NODATA:provider-unavailable:...`).
 * The family is matched case-insensitively anywhere in the reason, while a
 * hard-stop class (rights/sabotage/landlock/integrity) is still checked
 * before this. Transient gate holds are retryable without consuming an
 * attempt; permanent auth/bad-request failures still stop. */
bool is_transport_nodata(std::string_view reason) {
    return starts_with_ci(reason, "NODATA:provider") ||
           starts_with_ci(reason, "NODATA:subq") ||
           starts_with_ci(reason, "NODATA:transport") ||
           contains_ci(reason, "NODATA:provider") ||
           contains_ci(reason, "NODATA:subq") ||
           contains_ci(reason, "NODATA:transport");
}

bool is_transient_gate(std::string_view reason) {
    return contains_ci(reason, "CONTROL_GATE_HELD") ||
           contains_ci(reason, "CONTROL-GATE-HELD") ||
           contains_ci(reason, "control-gate-held") ||
           contains_ci(reason, "control_gate_held") ||
           contains_ci(reason, "admission-saturated") ||
           contains_ci(reason, "capacity-shed");
}

bool is_fatal_transport(std::string_view reason) {
    return contains_ci(reason, "NoApiKey") ||
           contains_ci(reason, "unauthorized") ||
           contains_ci(reason, "forbidden") ||
           contains_ci(reason, "bad-request") ||
           contains_ci(reason, "not-found") ||
           contains_ci(reason, "fatal");
}

std::string unknown_reason(std::string_view reason) {
    const std::string body =
        reason.empty() ? std::string("empty") : bounded_reason(reason);
    return std::string(kUnknownPrefix) + body;
}

bool is_ascii_alnum(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z');
}

bool is_ascii_hex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

SealRepairDirective make_directive(SealRepairAction action,
                                   std::string_view reason,
                                   bool consumes_attempt,
                                   std::string detail) {
    SealRepairDirective directive;
    directive.action = action;
    directive.reason_to_record = bounded_reason(reason);
    directive.consumes_attempt = consumes_attempt;
    directive.detail = std::move(detail);
    directive.failure_class = classify_refusal_reason(reason);
    directive.refusal_signature = canonical_refusal_signature(reason);
    directive.transient = !consumes_attempt;
    return directive;
}

/* Locale-independent fixed-point rendering of the kill rate. */
std::string format_rate(double rate) {
    char buffer[64];
    const auto result =
        std::to_chars(buffer, buffer + sizeof(buffer), rate, std::chars_format::fixed, 6);
    if (result.ec != std::errc()) return "NODATA:kill-rate-unrenderable";
    return std::string(buffer, result.ptr);
}

} // namespace

std::string classify_refusal_reason(std::string_view reason) {
    if (reason.empty()) return "unknown";
    if (contains_ci(reason, "SABOTAGE") || contains_ci(reason, "FORTRESS") ||
        contains_ci(reason, "SELF_GRADING") || contains_ci(reason, "SELF-GRADING") ||
        contains_ci(reason, "receipt-mismatch") ||
        contains_ci(reason, "sealed-without-receipt") ||
        contains_ci(reason, "vacuous-probe") || contains_ci(reason, "integrity") ||
        contains_ci(reason, "replay")) {
        return "integrity";
    }
    if (contains_ci(reason, "rights") || contains_ci(reason, "quarantine") ||
        contains_ci(reason, "license") || contains_ci(reason, "egress") ||
        contains_ci(reason, "sandbox_deny") || contains_ci(reason, "sandbox-deny") ||
        contains_ci(reason, "landlock") || contains_ci(reason, "oracle_ro")) {
        return "rights";
    }
    if (is_transport_nodata(reason) || is_transient_gate(reason)) return "transport";
    if (contains_ci(reason, "authority") || contains_ci(reason, "unsigned") ||
        contains_ci(reason, "signature") || contains_ci(reason, "forbidden") ||
        contains_ci(reason, "firewall") || contains_ci(reason, "not authorized")) {
        return "authority";
    }
    if (contains_ci(reason, "T4_CLAIM_SYNTH_REJECTED") ||
        contains_ci(reason, "INVALID_AST_HOLE_SPLICE") ||
        contains_ci(reason, "splice") || contains_ci(reason, "llguidance") ||
        contains_ci(reason, "ast-hole") || contains_ci(reason, "ast_hole") ||
        contains_ci(reason, "invalid_ast") ||
        contains_ci(reason, "duplicate-candidate") ||
        contains_ci(reason, "no-diff-candidate") ||
        contains_ci(reason, "repair-no-change")) {
        return "splice";
    }
    if (contains_ci(reason, "no-oracle") || contains_ci(reason, "offline-no-template") ||
        contains_ci(reason, "no-fixable-structure") ||
        contains_ci(reason, "reference-parameter-unsupported") ||
        contains_ci(reason, "unsupported-parameter-type") ||
        contains_ci(reason, "unsupported-return-type") ||
        contains_ci(reason, "constructor-or-declaration-unsupported") ||
        contains_ci(reason, "target-not-a-function") ||
        contains_ci(reason, "target-definition-not-found") ||
        contains_ci(reason, "rss-unmeasurable") || contains_ci(reason, "peak_rss") ||
        contains_ci(reason, "unmeasurable-axis")) {
        return "oracle";
    }
    if (contains_ci(reason, "mutation") || contains_ci(reason, "mutant") ||
        contains_ci(reason, "NO_MUTANTS") || contains_ci(reason, "no-covered-mutants") ||
        contains_ci(reason, "coverage-line-missing") ||
        contains_ci(reason, "line-not-covered") ||
        contains_ci(reason, "no-viable-mutants")) {
        return "mutation";
    }
    if (contains_ci(reason, "tost") || contains_ci(reason, "non-inferior") ||
        contains_ci(reason, "underpower") || contains_ci(reason, "mde")) {
        return "tost";
    }
    if (contains_ci(reason, "no-diff") || contains_ci(reason, "no diff") ||
        contains_ci(reason, "noop") || contains_ci(reason, "no-op") ||
        contains_ci(reason, "unchanged") || contains_ci(reason, "empty diff") ||
        contains_ci(reason, "zero diff")) {
        return "no-diff";
    }
    if (contains_ci(reason, "compile") || contains_ci(reason, "type error") ||
        contains_ci(reason, "undefined reference") ||
        contains_ci(reason, "link error") || contains_ci(reason, "syntax error") ||
        contains_ci(reason, "build failed") || contains_ci(reason, "abi")) {
        return "compile";
    }
    if (contains_ci(reason, "control-held") || contains_ci(reason, "control_held") ||
        contains_ci(reason, "viability") || contains_ci(reason, "lyapunov") ||
        contains_ci(reason, "quench") || contains_ci(reason, "latch")) {
        return "control";
    }
    if (contains_ci(reason, "budget") || contains_ci(reason, "exhausted") ||
        contains_ci(reason, "quota") || contains_ci(reason, "max-ticks")) {
        return "budget";
    }
    if (contains_ci(reason, "exception") || contains_ci(reason, "bad_alloc") ||
        contains_ci(reason, "watchdog") || contains_ci(reason, "timeout") ||
        contains_ci(reason, "crash") || contains_ci(reason, "segfault")) {
        return "exception";
    }
    return "unknown";
}

std::string canonical_refusal_signature(std::string_view reason) {
    if (reason.empty()) return "empty";
    /* 1. Lowercase, collapse whitespace, strip control characters, stop at the
     *    free-form `[...]` diagnostic tail. */
    std::string out;
    out.reserve(std::min<std::size_t>(reason.size(), 256));
    bool last_space = false;
    for (const char raw : reason) {
        if (raw == '[') break;
        const unsigned char u = static_cast<unsigned char>(raw);
        char c = (raw >= 'A' && raw <= 'Z') ? static_cast<char>(raw - 'A' + 'a') : raw;
        if (u < 0x20 || u == 0x7f) c = ' ';
        if (c == ' ') {
            if (!out.empty() && !last_space) out.push_back(' ');
            last_space = true;
            continue;
        }
        out.push_back(c);
        last_space = false;
    }
    const std::size_t dropped = out.find(":dropped=");
    if (dropped != std::string::npos) out.resize(dropped);
    while (!out.empty() && (out.back() == ' ' || out.back() == ':' || out.back() == ',')) {
        out.pop_back();
    }
    if (out.empty()) return "empty";

    /* 2. Normalize `key=value` numeric/rate/timestamp values to `<v>`. */
    std::string norm;
    norm.reserve(out.size());
    for (std::size_t i = 0; i < out.size();) {
        if (out[i] == '=') {
            norm.push_back('=');
            ++i;
            const std::size_t start = i;
            while (i < out.size() && out[i] != ':' && out[i] != ' ' && out[i] != ',') {
                ++i;
            }
            if (i > start) norm += "<v>";
            continue;
        }
        norm.push_back(out[i]);
        ++i;
    }

    /* 3. Normalize standalone hex digests (>=8 hex chars with a digit). */
    std::string final_out;
    final_out.reserve(norm.size());
    for (std::size_t i = 0; i < norm.size();) {
        const std::size_t start = i;
        bool all_hex = true;
        bool has_digit = false;
        while (i < norm.size() && is_ascii_alnum(norm[i])) {
            if (!is_ascii_hex(norm[i])) all_hex = false;
            if (norm[i] >= '0' && norm[i] <= '9') has_digit = true;
            ++i;
        }
        if (i > start) {
            const std::size_t len = i - start;
            const bool bounded_left = start == 0 || !is_ascii_alnum(norm[start - 1]);
            const bool bounded_right = i == norm.size() || !is_ascii_alnum(norm[i]);
            if (len >= 8 && all_hex && has_digit && bounded_left && bounded_right) {
                final_out += "<hex>";
            } else {
                final_out.append(norm, start, len);
            }
            continue;
        }
        final_out.push_back(norm[i]);
        ++i;
    }

    /* 4. Bound with a typed marker. */
    constexpr std::size_t kMaxSignatureBytes = 192;
    constexpr std::string_view kSignatureTruncated = "...<truncated>";
    if (final_out.size() > kMaxSignatureBytes) {
        final_out.resize(kMaxSignatureBytes - kSignatureTruncated.size());
        final_out += kSignatureTruncated;
    }
    return final_out;
}

const char* seal_repair_action_name(SealRepairAction action) noexcept {
    switch (action) {
        case SealRepairAction::Stop: return "STOP";
        case SealRepairAction::RepairSplice: return "REPAIR_SPLICE";
        case SealRepairAction::RetargetSymbol: return "RETARGET_SYMBOL";
        case SealRepairAction::NarrowDiff: return "NARROW_DIFF";
        case SealRepairAction::RequestNewSynthesis: return "REQUEST_NEW_SYNTHESIS";
        case SealRepairAction::RefreshOracle: return "REFRESH_ORACLE";
        case SealRepairAction::NewAxis: return "NEW_AXIS";
        case SealRepairAction::MoreSamples: return "MORE_SAMPLES";
        case SealRepairAction::ReclassifyGoal: return "RECLASSIFY";
        case SealRepairAction::TransportRetry: return "TRANSPORT_RETRY";
        case SealRepairAction::Count: break;
    }
    return "INVALID";
}

bool seal_repair_action_from_string(std::string_view name,
                                   SealRepairAction* out) noexcept {
    if (out == nullptr) return false;
    for (std::uint8_t i = 0; i < static_cast<std::uint8_t>(SealRepairAction::Count); ++i) {
        const auto action = static_cast<SealRepairAction>(i);
        if (name == seal_repair_action_name(action)) {
            *out = action;
            return true;
        }
    }
    return false;
}

SealRepairDirective directive_for_reason(std::string_view typed_reason,
                                         bool real_definition) {
    const std::string klass = classify_refusal_reason(typed_reason);
    const std::string lower = to_lower(typed_reason);

    /* Hard stops first: these are never retried, whatever else the reason
     * mentions. Integrity (sabotage/self-grading/receipt mismatch) and rights
     * (rights/quarantine/landlock) refuse a retry outright. */
    if (klass == "integrity" || klass == "rights") {
        return make_directive(SealRepairAction::Stop, typed_reason, true,
                              klass == "integrity"
                                  ? "hard-stop:integrity-or-sabotage"
                                  : "hard-stop:rights-or-sandbox");
    }
    if (klass == "authority") {
        return make_directive(SealRepairAction::Stop, typed_reason, true,
                              "hard-stop:authority-denied");
    }

    /* Transient provider transport and control gates retry inside the same
     * seal attempt. Fatal transport classes (auth, bad request, no key) are
     * still a STOP: a retry cannot fix them and spending an attempt would
     * hide the real cause. */
    if (klass == "transport") {
        if (is_fatal_transport(typed_reason)) {
            return make_directive(SealRepairAction::Stop, typed_reason, true,
                                  "transport-fatal:no-retry");
        }
        return make_directive(
            SealRepairAction::TransportRetry, typed_reason, false,
            is_transient_gate(typed_reason)
                ? "transient-gate:retry-does-not-consume-attempt"
                : "transport-retry:does-not-consume-attempt");
    }

    if (klass == "splice" || starts_with_ci(typed_reason, "T4_CLAIM_SYNTH_REJECTED")) {
        if (!real_definition) {
            return make_directive(SealRepairAction::RetargetSymbol, typed_reason, true,
                                  "t4-splice:target-is-not-a-real-definition");
        }
        if (contains_ci(typed_reason, "candidates=0") ||
            contains_ci(typed_reason, "offline-no-template") ||
            contains_ci(typed_reason, "no-fixable-structure")) {
            return make_directive(SealRepairAction::RetargetSymbol, typed_reason, true,
                                  "t4-splice:no-candidate;retarget-a-drivable-symbol");
        }
        if (contains_ci(typed_reason, "duplicate-candidate") ||
            contains_ci(typed_reason, "no-diff-candidate") ||
            contains_ci(typed_reason, "repair-no-change")) {
            return make_directive(SealRepairAction::RequestNewSynthesis, typed_reason, true,
                                  "t4-splice:candidate-not-new;request-new-synthesis");
        }
        if (!starts_with_ci(typed_reason, "T4_CLAIM_SYNTH_REJECTED") &&
            !contains_ci(typed_reason, "splice")) {
            return make_directive(SealRepairAction::RetargetSymbol, typed_reason, true,
                                  "splice-candidate:retarget-or-new-synthesis");
        }
        return make_directive(SealRepairAction::RepairSplice, typed_reason, true,
                              "t4-splice:re-splice-body-diff");
    }

    /* Oracle/target-shape refusals: the target the designer can actually
     * drive must change; re-running the same symbol cannot fix a signature the
     * oracle cannot measure or a symbol that has no real definition. */
    if (klass == "oracle") {
        const std::string detail =
            (contains_ci(typed_reason, "rss") ||
             contains_ci(typed_reason, "peak_rss") ||
             contains_ci(typed_reason, "unmeasurable"))
                ? "measurement-gap:refresh-oracle-to-make-axis-measurable"
                : "oracle-or-target-shape:retarget-to-drivable-symbol";
        return make_directive(SealRepairAction::RetargetSymbol, typed_reason, true,
                              detail);
    }

    if (klass == "mutation") {
        if (contains_ci(typed_reason, "NO_MUTANTS")) {
            if (!real_definition) {
                return make_directive(SealRepairAction::RetargetSymbol, typed_reason, true,
                                      "no-mutants:target-is-not-a-real-definition");
            }
            return make_directive(
                SealRepairAction::NarrowDiff, typed_reason, true,
                "no-mutants:narrow-diff;then-request-new-synthesis-if-no-generators");
        }
        if (contains_ci(typed_reason, "no-covered-mutants") ||
            contains_ci(typed_reason, "coverage-line-missing") ||
            contains_ci(typed_reason, "line-not-covered")) {
            return make_directive(SealRepairAction::RefreshOracle, typed_reason, true,
                                  "coverage-gap:refresh-oracle;then-narrow-diff");
        }
        if (contains_ci(typed_reason, "no-viable-mutants")) {
            return make_directive(SealRepairAction::RetargetSymbol, typed_reason, true,
                                  "no-viable-mutants:equivalence-proof-recorded");
        }
        if (contains_ci(typed_reason, "MUTATION_BELOW_85PCT")) {
            return make_directive(SealRepairAction::RequestNewSynthesis, typed_reason, true,
                                  "below-bar:prompt-survivor-lines");
        }
        return make_directive(SealRepairAction::RequestNewSynthesis, typed_reason, true,
                              "mutation-gap:request-new-synthesis-with-survivors");
    }

    if (klass == "tost") {
        /* The leg that failed names the sub-action. No leg named -> try a new
         * axis, which is the only choice that cannot quietly weaken the test. */
        if (contains(lower, "reclassify") || contains(lower, "goal-kind") ||
            contains(lower, "wrong-goal")) {
            return make_directive(SealRepairAction::ReclassifyGoal, typed_reason, true,
                                  "tost:reclassify-goal");
        }
        if (contains(lower, "more-samples") || contains(lower, "insufficient-samples") ||
            contains(lower, "underpowered") || contains(lower, "mde") ||
            contains(lower, "power")) {
            return make_directive(SealRepairAction::MoreSamples, typed_reason, true,
                                  "tost:more-samples");
        }
        return make_directive(SealRepairAction::NewAxis, typed_reason, true,
                              "tost:new-axis");
    }

    if (klass == "no-diff") {
        return make_directive(SealRepairAction::NarrowDiff, typed_reason, true,
                              "no-diff:narrow-diff-to-exercised-path");
    }

    if (klass == "compile") {
        return make_directive(SealRepairAction::RequestNewSynthesis, typed_reason, true,
                              "compile-refusal:request-new-synthesis");
    }

    if (klass == "exception") {
        return make_directive(SealRepairAction::RequestNewSynthesis, typed_reason, true,
                              "exception:request-new-synthesis");
    }

    if (klass == "control" || klass == "budget") {
        return make_directive(SealRepairAction::Stop, typed_reason, true,
                              klass == "control" ? "hard-stop:control-held"
                                                 : "hard-stop:budget-exhausted");
    }

    /* Unknown: typed STOP, never a blind retry. */
    return make_directive(SealRepairAction::Stop, unknown_reason(typed_reason), true,
                          "unknown-reason:no-blind-retry");
}

namespace {

SealRepairAction next_escalation(SealRepairAction action) {
    switch (action) {
        case SealRepairAction::RepairSplice:
            return SealRepairAction::RequestNewSynthesis;
        case SealRepairAction::RequestNewSynthesis:
            return SealRepairAction::NarrowDiff;
        case SealRepairAction::NarrowDiff:
        case SealRepairAction::RefreshOracle:
        case SealRepairAction::RetargetSymbol:
            return action == SealRepairAction::RetargetSymbol
                       ? SealRepairAction::Stop
                       : SealRepairAction::RetargetSymbol;
        case SealRepairAction::MoreSamples:
            return SealRepairAction::NewAxis;
        case SealRepairAction::NewAxis:
            return SealRepairAction::ReclassifyGoal;
        case SealRepairAction::ReclassifyGoal:
        case SealRepairAction::TransportRetry:
        case SealRepairAction::Stop:
        case SealRepairAction::Count:
            return SealRepairAction::Stop;
    }
    return SealRepairAction::Stop;
}

} // namespace

SealRepairDirective escalate_repeated_refusal(const SealRepairDirective& directive,
                                              std::uint32_t repeat_count) {
    if (repeat_count < 2 || directive.action == SealRepairAction::Stop) {
        return directive;
    }
    SealRepairAction action = directive.action;
    const SealRepairAction original = action;
    for (std::uint32_t i = 1; i < repeat_count; ++i) {
        const SealRepairAction next = next_escalation(action);
        if (next == action) break;
        action = next;
        if (action == SealRepairAction::Stop) break;
    }
    if (action == original) return directive;

    SealRepairDirective out = directive;
    out.action = action;
    if (action == SealRepairAction::Stop) {
        const std::string signature =
            directive.refusal_signature.empty()
                ? canonical_refusal_signature(directive.reason_to_record)
                : directive.refusal_signature;
        out.reason_to_record = bounded_reason(
            "NODATA:refusal-stuck:" + signature + ":action=" +
            seal_repair_action_name(original));
        out.consumes_attempt = true;
        out.transient = false;
    }
    const std::string detail =
        "stuck:repeat=" + std::to_string(repeat_count) + ":" +
        seal_repair_action_name(original) + "->" + seal_repair_action_name(action) +
        (directive.detail.empty() ? std::string() : ":" + directive.detail);
    out.detail = sanitize_bounded(detail, kMaxReasonBytes);
    return out;
}

std::size_t MutationEvidence::filter_excluded() {
    const auto is_excluded = [](const MutationSurvivor& survivor) {
        return survivor.classification == "PROVEN_EQUIVALENT" ||
               survivor.classification == "UNREACHABLE";
    };
    const std::size_t before = survivors.size();
    survivors.erase(std::remove_if(survivors.begin(), survivors.end(), is_excluded),
                    survivors.end());
    return before - survivors.size();
}

std::string serialize_mutation_evidence(const MutationEvidence& evidence,
                                        const MutationPromptCaps& caps) {
    if (caps.max_bytes == 0) return {};
    const std::size_t max_field = caps.max_field_bytes == 0 ? 1 : caps.max_field_bytes;

    std::string out;
    auto append = [&](const std::string& line, std::size_t reserve) {
        const std::size_t need = line.size() + 1 + reserve; /* line + '\n' */
        if (out.size() + need > caps.max_bytes) return false;
        out += line;
        out += '\n';
        return true;
    };

    const std::string header[] = {
        "[PRIOR_SEAL_REJECTION]",
        "kill_rate=" + format_rate(evidence.kill_rate),
        "coverage=" + sanitize_bounded(evidence.coverage_status, max_field),
        "excluded=" + std::to_string(evidence.excluded),
        "survivors=" + std::to_string(evidence.survivors.size()),
    };
    for (const std::string& line : header) {
        if (!append(line, 0)) break;
    }

    /* Room for the truncation marker is reserved while rows are appended, so
     * a full block still says that it was cut. */
    constexpr std::size_t kMarkerReserve = 56;
    std::size_t emitted = 0;
    for (const MutationSurvivor& survivor : evidence.survivors) {
        if (emitted >= caps.max_entries) break;
        std::string line =
            "survivor line=" + std::to_string(survivor.line) +
            " kind=" + sanitize_bounded(survivor.kind, max_field) +
            " class=" + sanitize_bounded(survivor.classification, max_field);
        /* Exact surviving-mutant line text lets the next synthesis avoid or
         * narrow behavior the oracle failed to kill.  Omitted when absent so
         * empty evidence keeps its original row shape and size. */
        if (!survivor.before.empty()) {
            line += " before=\"" +
                    sanitize_bounded(survivor.before, max_field) + "\"";
        }
        if (!survivor.after.empty()) {
            line += " after=\"" +
                    sanitize_bounded(survivor.after, max_field) + "\"";
        }
        if (!append(line, kMarkerReserve)) break;
        ++emitted;
    }

    const std::size_t dropped = evidence.survivors.size() - emitted;
    if (dropped > 0) {
        const std::string marker = "[TRUNCATED dropped=" + std::to_string(dropped) +
                                   " max_entries=" + std::to_string(caps.max_entries) +
                                   "]";
        (void)append(marker, 0);
    }

    /* Defensive: every append is bounded, so this can only fire on a bug. */
    if (out.size() > caps.max_bytes) out.resize(caps.max_bytes);
    return out;
}

bool SealAttemptLedger::record(SealRepairAction action, std::string reason,
                               bool sealed_outcome, std::string* err) {
    if (exhausted()) {
        if (err != nullptr) *err = "seal-repair:ledger-exhausted";
        return false;
    }
    if (sealed_outcome && action == SealRepairAction::Stop) {
        /* Invariant: a STOP attempt can never be the sealed one. */
        if (err != nullptr) *err = "seal-repair:sealed-after-stop";
        return false;
    }

    SealAttemptRecord row;
    row.attempt = attempt;
    row.action = action;
    row.reason = std::move(reason);
    row.sealed = sealed_outcome;
    records.push_back(std::move(row));

    /* A transport retry is a retry inside the same attempt, not a new one. */
    if (action != SealRepairAction::TransportRetry) ++attempt;
    if (sealed_outcome) sealed = true;
    return true;
}

bool SealAttemptLedger::exhausted() const noexcept {
    return sealed || attempt > max_attempts;
}

std::uint32_t SealAttemptLedger::remaining() const noexcept {
    if (exhausted()) return 0;
    return max_attempts - attempt + 1;
}

std::uint32_t SealAttemptLedger::count_refusal_signature(
    std::string_view signature) const noexcept {
    const std::string wanted = canonical_refusal_signature(signature);
    if (wanted.empty() || wanted == "empty") return 0;
    std::uint32_t count = 0;
    for (const SealAttemptRecord& row : records) {
        if (!row.sealed && canonical_refusal_signature(row.reason) == wanted) {
            ++count;
        }
    }
    return count;
}

const SealAttemptRecord* SealAttemptLedger::last() const noexcept {
    return records.empty() ? nullptr : &records.back();
}

std::string shrink_retry_goal_key(std::string_view project_id,
                                 std::string_view plan_id,
                                 std::string_view target_file,
                                 std::string_view target_symbol) {
    std::string key;
    key.reserve(project_id.size() + plan_id.size() + target_file.size() +
                target_symbol.size() + 3);
    key.append(project_id);
    key.push_back('|');
    key.append(plan_id);
    key.push_back('|');
    key.append(target_file);
    key.push_back('|');
    key.append(target_symbol);
    return key;
}

ShrinkRetryRecord merge_shrink_retry(bool has_request,
                                    const ShrinkRetryRecord& request,
                                    bool has_durable,
                                    const ShrinkRetryRecord& durable) {
    if (!has_request) return has_durable ? durable : ShrinkRetryRecord{};
    if (!has_durable) return request;

    ShrinkRetryRecord merged = request;
    if (durable.attempt > merged.attempt) {
        /* A later rung recorded by another process always wins: restarting at
         * the in-process rung would rewind the ladder. */
        merged = durable;
    } else if (durable.attempt == merged.attempt) {
        /* Same rung: keep the tighter cap (and the reason that named it). A
         * zero cap is "unknown", never "wider". */
        if (merged.hole_cap_tokens == 0 ||
            (durable.hole_cap_tokens != 0 &&
             durable.hole_cap_tokens < merged.hole_cap_tokens)) {
            merged.hole_cap_tokens = durable.hole_cap_tokens;
            if (!durable.typed_reason.empty()) {
                merged.typed_reason = durable.typed_reason;
            }
        }
    }
    return merged;
}

} // namespace cyber::seal
