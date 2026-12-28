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

bool starts_with(std::string_view text, std::string_view prefix) {
    return text.size() >= prefix.size() && text.substr(0, prefix.size()) == prefix;
}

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
 * The family is therefore matched anywhere in the reason, while a hard-stop
 * class (rights/sabotage/landlock) is still checked before this. */
bool is_transport_nodata(std::string_view reason) {
    return starts_with(reason, "NODATA:provider") ||
           starts_with(reason, "NODATA:subq") ||
           starts_with(reason, "NODATA:transport") ||
           contains(reason, "NODATA:provider") ||
           contains(reason, "NODATA:subq") || contains(reason, "NODATA:transport");
}

std::string unknown_reason(std::string_view reason) {
    const std::string body =
        reason.empty() ? std::string("empty") : bounded_reason(reason);
    return std::string(kUnknownPrefix) + body;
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
    /* Hard stops first: these are never retried, whatever else the reason
     * mentions. */
    if (contains(typed_reason, "SABOTAGE") || contains(typed_reason, "RIGHTS") ||
        contains(typed_reason, "LANDLOCK")) {
        return make_directive(SealRepairAction::Stop, typed_reason, true,
                              "hard-stop:rights-or-integrity");
    }

    /* Provider transport failures retry inside the same seal attempt.  Fatal
     * classes (auth, bad request, no key) are still a STOP: a retry cannot fix
     * them and spending an attempt would hide the real cause. */
    if (is_transport_nodata(typed_reason)) {
        const bool fatal = contains(typed_reason, "NoApiKey") ||
                           contains(typed_reason, "unauthorized") ||
                           contains(typed_reason, "forbidden") ||
                           contains(typed_reason, "bad-request") ||
                           contains(typed_reason, "not-found") ||
                           contains(typed_reason, "fatal");
        if (fatal) {
            return make_directive(SealRepairAction::Stop, typed_reason, true,
                                  "transport-fatal:no-retry");
        }
        return make_directive(SealRepairAction::TransportRetry, typed_reason, false,
                              "transport-retry:does-not-consume-attempt");
    }

    if (starts_with(typed_reason, "T4_CLAIM_SYNTH_REJECTED")) {
        if (!real_definition) {
            return make_directive(SealRepairAction::RetargetSymbol, typed_reason, true,
                                  "t4-splice:target-is-not-a-real-definition");
        }
        /* No candidate existed, so there is no body to splice: the diag names
         * the reason synthesis produced nothing.  Re-running the same splice
         * is not a repair - retarget a symbol the designer can actually drive
         * or ask for a genuinely new edit. */
        if (contains(typed_reason, "candidates=0") ||
            contains(typed_reason, "offline-no-template") ||
            contains(typed_reason, "no-fixable-structure")) {
            return make_directive(SealRepairAction::RetargetSymbol, typed_reason, true,
                                  "t4-splice:no-candidate;retarget-a-drivable-symbol");
        }
        if (contains(typed_reason, "duplicate-candidate") ||
            contains(typed_reason, "no-diff-candidate") ||
            contains(typed_reason, "repair-no-change")) {
            return make_directive(SealRepairAction::RequestNewSynthesis, typed_reason, true,
                                  "t4-splice:candidate-not-new;request-new-synthesis");
        }
        return make_directive(SealRepairAction::RepairSplice, typed_reason, true,
                              "t4-splice:re-splice-body-diff");
    }

    /* The offline designer located the target but found no fixable structure
     * (or had no template for it).  That is a target-selection limit, not a
     * splice defect, so it must not loop on the same symbol. */
    if (contains(typed_reason, "offline-no-template") ||
        contains(typed_reason, "no-fixable-structure")) {
        return make_directive(SealRepairAction::RetargetSymbol, typed_reason, true,
                              "offline-design:target-has-no-fixable-structure");
    }

    if (contains(typed_reason, "RED:NO_MUTANTS")) {
        if (!real_definition) {
            return make_directive(SealRepairAction::RetargetSymbol, typed_reason, true,
                                  "no-mutants:target-is-not-a-real-definition");
        }
        return make_directive(
            SealRepairAction::NarrowDiff, typed_reason, true,
            "no-mutants:narrow-diff;then-request-new-synthesis-if-no-generators");
    }

    if (contains(typed_reason, "no-covered-mutants") ||
        contains(typed_reason, "coverage-line-missing")) {
        return make_directive(SealRepairAction::RefreshOracle, typed_reason, true,
                              "coverage-gap:refresh-oracle;then-narrow-diff");
    }

    if (contains(typed_reason, "no-viable-mutants")) {
        return make_directive(SealRepairAction::RetargetSymbol, typed_reason, true,
                              "no-viable-mutants:equivalence-proof-recorded");
    }

    if (contains(typed_reason, "MUTATION_BELOW_85PCT")) {
        return make_directive(SealRepairAction::RequestNewSynthesis, typed_reason, true,
                              "below-bar:prompt-survivor-lines");
    }

    if (contains(typed_reason, "tost-not-adopted")) {
        /* The leg that failed names the sub-action.  No leg named -> try a new
         * axis, which is the only choice that cannot quietly weaken the test. */
        const std::string lower = to_lower(typed_reason);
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

    /* Unknown: typed STOP, never a blind retry. */
    return make_directive(SealRepairAction::Stop, unknown_reason(typed_reason), true,
                          "unknown-reason:no-blind-retry");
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
        const std::string line =
            "survivor line=" + std::to_string(survivor.line) +
            " kind=" + sanitize_bounded(survivor.kind, max_field) +
            " class=" + sanitize_bounded(survivor.classification, max_field);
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
