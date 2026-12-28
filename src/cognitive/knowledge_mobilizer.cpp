#include "cyber/knowledge_mobilizer.hpp"

#include "cyber/core.hpp"
#include "cyber/reason/discovery_engines.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::mobilize {

namespace {

int source_authority_rank(EvidenceSourceKind s) noexcept {
    switch (s) {
        case EvidenceSourceKind::WorkspaceKG:        return 3;
        case EvidenceSourceKind::BiTemporalEpisodic: return 2;
        case EvidenceSourceKind::Web:                return 1;
        case EvidenceSourceKind::Parametric:         return 0;
    }
    return 0;
}

bool has_temporal_bounds(const TriangulatedClaim& c) noexcept {
    return c.t_valid_from > 0 || c.t_valid_to > 0;
}

/* True if two validity intervals [from, to) (to == 0 => open-ended) do NOT
 * overlap. */
bool intervals_disjoint(const TriangulatedClaim& a, const TriangulatedClaim& b) noexcept {
    if (!has_temporal_bounds(a) || !has_temporal_bounds(b)) return false;
    const bool a_before_b = (a.t_valid_to > 0 && a.t_valid_to <= b.t_valid_from);
    const bool b_before_a = (b.t_valid_to > 0 && b.t_valid_to <= a.t_valid_from);
    return a_before_b || b_before_a;
}

bool claim_is_newer(const TriangulatedClaim& a, const TriangulatedClaim& b) noexcept {
    if (a.t_valid_from != b.t_valid_from) return a.t_valid_from > b.t_valid_from;
    const bool a_open = (a.t_valid_to == 0);
    const bool b_open = (b.t_valid_to == 0);
    if (a_open != b_open) return a_open;
    if (a.t_valid_to != b.t_valid_to) return a.t_valid_to > b.t_valid_to;
    return false;
}

bool claim_beats_factual(const TriangulatedClaim& a, const TriangulatedClaim& b) noexcept {
    if (a.verifiable_ground_truth != b.verifiable_ground_truth) {
        return a.verifiable_ground_truth;
    }
    const bool a_non_param = (a.source != EvidenceSourceKind::Parametric);
    const bool b_non_param = (b.source != EvidenceSourceKind::Parametric);
    if (a_non_param != b_non_param) return a_non_param;
    if (std::fabs(a.confidence - b.confidence) > 1e-12) {
        return a.confidence > b.confidence;
    }
    const int ra = source_authority_rank(a.source);
    const int rb = source_authority_rank(b.source);
    if (ra != rb) return ra > rb;
    return a.value < b.value;
}

constexpr double kDefaultTauConf      = 0.35;
constexpr double kDefaultTauMargin    = 0.0;
constexpr double kDefaultTauRetMargin = 0.0;

const AbstainParams kDefaultAbstainParams{
    kDefaultTauConf,
    kDefaultTauMargin,
    kDefaultTauRetMargin,
};

} // namespace

/* ============================================================================
 * 1. 8-class Knowledge Failure Taxonomy & Planner
 * ========================================================================== */

const char* failure_class_name(FailureClass fc) noexcept {
    switch (fc) {
        case FailureClass::RetrievalMiss:               return "retrieval-miss";
        case FailureClass::ModeCollapse:                return "mode-collapse";
        case FailureClass::ImplicitConstraintBlindness: return "implicit-constraint-blindness";
        case FailureClass::NegationTrap:                return "negation-trap";
        case FailureClass::RecencyStaleness:            return "recency-staleness";
        case FailureClass::CrossSourceConflict:         return "cross-source-conflict";
        case FailureClass::ParametricOverconfidence:    return "parametric-overconfidence";
        case FailureClass::ReasoningDrift:              return "reasoning-drift";
        case FailureClass::Count:                       break;
    }
    return "unknown";
}

MobilizationPlan plan_mobilization(FailureClass fc,
                                   std::string_view claim,
                                   bool is_local_backend,
                                   uint32_t k_slots) {
    MobilizationPlan plan;
    plan.failure_class    = fc;
    plan.is_local_backend = is_local_backend;
    const std::string c   = claim.empty() ? std::string("<unspecified-claim>") : std::string(claim);
    const uint32_t eff_k  = std::max<uint32_t>(1u, std::min<uint32_t>(k_slots, 8u));

    auto enable_vs = [&](double min_orth) {
        plan.verbalized_sampling.enabled           = true;
        plan.verbalized_sampling.k_slots           = eff_k;
        plan.verbalized_sampling.min_orthogonality = min_orth;
        static constexpr const char* kSlotAngles[] = {
            "direct causal mechanism and primary invariant",
            "boundary / failure mode and resource limit",
            "orthogonal alternative explanation or architecture",
            "empirical falsifier and minimal counterexample",
            "historical/temporal regression vector",
            "cross-module coupling and interface contract",
            "adversarial or distribution-shift edge case",
            "first-principles derivation from conservation laws",
        };
        plan.verbalized_sampling.slot_prompts.reserve(eff_k);
        for (uint32_t i = 0; i < eff_k; ++i) {
            plan.verbalized_sampling.slot_prompts.push_back(
                "slot[" + std::to_string(i) + "] (" + kSlotAngles[i % 8] + "): " +
                "estimate probability and provide an orthogonal hypothesis for: " + c);
        }
    };

    auto enable_probes = [&]() {
        plan.probes.enabled = true;
        plan.probes.condition_isolation_prompt =
            "Isolate each necessary condition for '" + c +
            "' and test holding all others fixed.";
        plan.probes.counterfactual_prompt =
            "Counterfactual: suppose the key premise of '" + c +
            "' is false; what observable signal must change?";
        plan.probes.negation_probe_prompt =
            "Negation probe: evaluate the exact negation 'NOT (" + c +
            ")' against the same evidence spans and report contradictions.";
    };

    auto enable_coda = [&](double alpha) {
        plan.coda.enabled               = true;
        plan.coda.alpha                 = std::clamp(alpha, 0.0, 1.0);
        plan.coda.local_logit_contrast  = is_local_backend;
        plan.coda.cloud_two_pass_parity = !is_local_backend;
    };

    switch (fc) {
        case FailureClass::RetrievalMiss:
            plan.triangulation.required = true;
            plan.triangulation.include_web = true;
            plan.triangulation.include_workspace_kg = true;
            plan.triangulation.include_bitemporal_episodic = true;
            plan.triangulation.include_parametric = false;
            plan.rationale = "expand retrieval via non-parametric triangulation before synthesis";
            break;

        case FailureClass::ModeCollapse:
            enable_vs(0.35);
            enable_coda(0.6);
            plan.rationale = "verbalized k-slot orthogonal sampling with CoDa contrast to break mode collapse";
            break;

        case FailureClass::ImplicitConstraintBlindness:
            enable_probes();
            enable_vs(0.25);
            plan.triangulation.required = true;
            plan.rationale = "condition isolation and counterfactual probes surface hidden constraints";
            break;

        case FailureClass::NegationTrap:
            enable_probes();
            enable_coda(0.75);
            plan.rationale = "explicit negation probe plus CoDa contrast prevents polarity inversion";
            break;

        case FailureClass::RecencyStaleness:
            plan.triangulation.required = true;
            plan.triangulation.include_web = true;
            plan.triangulation.include_workspace_kg = true;
            plan.triangulation.include_bitemporal_episodic = true;
            plan.triangulation.include_parametric = false;
            enable_probes();
            plan.rationale = "bi-temporal triangulation prioritizes current t_valid evidence over stale priors";
            break;

        case FailureClass::CrossSourceConflict:
            plan.triangulation.required = true;
            plan.triangulation.include_web = true;
            plan.triangulation.include_workspace_kg = true;
            plan.triangulation.include_bitemporal_episodic = true;
            plan.triangulation.include_parametric = true;
            enable_probes();
            plan.rationale = "4-way triangulation classifies conflict as FACTUAL/TEMPORAL/PERSPECTIVE";
            break;

        case FailureClass::ParametricOverconfidence:
            enable_coda(0.8);
            enable_vs(0.3);
            plan.triangulation.required = true;
            plan.triangulation.include_parametric = false;
            plan.rationale = "CoDa contrast dampens ungrounded priors and forces external verification";
            break;

        case FailureClass::ReasoningDrift:
            enable_probes();
            enable_vs(0.3);
            enable_coda(0.5);
            plan.triangulation.required = true;
            plan.rationale = "counterfactual probes + orthogonal hypotheses + triangulation re-anchor reasoning";
            break;

        case FailureClass::Count:
            plan.rationale = "NODATA:unknown-failure-class";
            break;
    }

    return plan;
}

/* ============================================================================
 * 2. 4-Way Triangulation & ContextConflict Classifier
 * ========================================================================== */

const char* evidence_source_name(EvidenceSourceKind s) noexcept {
    switch (s) {
        case EvidenceSourceKind::Web:                return "web";
        case EvidenceSourceKind::WorkspaceKG:        return "workspace-kg";
        case EvidenceSourceKind::BiTemporalEpisodic: return "bitemporal-episodic";
        case EvidenceSourceKind::Parametric:         return "parametric";
    }
    return "unknown";
}

const char* conflict_kind_name(ConflictKind c) noexcept {
    switch (c) {
        case ConflictKind::None:        return "NONE";
        case ConflictKind::Factual:     return "FACTUAL";
        case ConflictKind::Temporal:    return "TEMPORAL";
        case ConflictKind::Perspective: return "PERSPECTIVE";
    }
    return "UNKNOWN";
}

TriangulationReport triangulate_evidence(
    std::string_view claim_key,
    const std::vector<TriangulatedClaim>& claims) {
    TriangulationReport report;
    report.claim_key = std::string(claim_key);

    std::vector<const TriangulatedClaim*> matching;
    for (const auto& c : claims) {
        if (claim_key.empty() || c.claim_key == claim_key) {
            matching.push_back(&c);
        }
    }
    if (matching.empty()) {
        report.nodata = "NODATA:triangulation-no-evidence";
        return report;
    }

    std::set<EvidenceSourceKind> distinct_sources;
    for (const auto* c : matching) distinct_sources.insert(c->source);
    report.sources_present = static_cast<uint32_t>(distinct_sources.size());

    /* Pick overall winner: temporal recency among valid timestamped claims when
     * superseded, otherwise verifiable ground truth > non-parametric > confidence
     * > authority. */
    const TriangulatedClaim* winner = matching[0];
    for (size_t i = 1; i < matching.size(); ++i) {
        const TriangulatedClaim* cur = matching[i];
        if (cur->value == winner->value) {
            if (claim_beats_factual(*cur, *winner)) winner = cur;
            continue;
        }
        if (has_temporal_bounds(*cur) && has_temporal_bounds(*winner) &&
            intervals_disjoint(*cur, *winner)) {
            if (claim_is_newer(*cur, *winner)) winner = cur;
        } else if (claim_beats_factual(*cur, *winner)) {
            winner = cur;
        }
    }

    /* Classify every disagreeing pair deterministically. */
    for (size_t i = 0; i < matching.size(); ++i) {
        for (size_t j = i + 1; j < matching.size(); ++j) {
            const TriangulatedClaim& a = *matching[i];
            const TriangulatedClaim& b = *matching[j];
            if (a.value == b.value) continue;

            ContextConflict cf;
            cf.claim_key = report.claim_key;
            cf.source_a  = a.source;
            cf.source_b  = b.source;
            cf.value_a   = a.value;
            cf.value_b   = b.value;

            /* 1. t_valid timestamps first -> TEMPORAL */
            if (intervals_disjoint(a, b)) {
                cf.kind = ConflictKind::Temporal;
                const TriangulatedClaim& w = claim_is_newer(a, b) ? a : b;
                cf.winner_value  = w.value;
                cf.winner_source = w.source;
                cf.reason = "disjoint t_valid windows; newer valid claim wins";
                report.conflicts.push_back(std::move(cf));
                continue;
            }

            /* 2. Distinct explicit perspectives -> PERSPECTIVE */
            if (!a.perspective.empty() && !b.perspective.empty() &&
                a.perspective != b.perspective) {
                cf.kind = ConflictKind::Perspective;
                const TriangulatedClaim& w = claim_beats_factual(a, b) ? a : b;
                cf.winner_value  = w.value;
                cf.winner_source = w.source;
                cf.reason = "distinct perspectives (" + a.perspective + " vs " +
                            b.perspective + "); grounded/higher-authority wins";
                report.conflicts.push_back(std::move(cf));
                continue;
            }

            /* 3. Otherwise overlapping same-perspective contradiction -> FACTUAL */
            cf.kind = ConflictKind::Factual;
            const TriangulatedClaim& w = claim_beats_factual(a, b) ? a : b;
            cf.winner_value  = w.value;
            cf.winner_source = w.source;
            if (a.verifiable_ground_truth != b.verifiable_ground_truth) {
                cf.reason = "verifiable ground truth overrides unverified claim";
            } else if ((a.source != EvidenceSourceKind::Parametric) !=
                       (b.source != EvidenceSourceKind::Parametric)) {
                cf.reason = "non-parametric evidence overrides parametric prior";
            } else {
                cf.reason = "higher confidence / source authority resolves factual conflict";
            }
            report.conflicts.push_back(std::move(cf));
        }
    }

    std::set<EvidenceSourceKind> agreeing;
    for (const auto* c : matching) {
        if (c->value == winner->value) agreeing.insert(c->source);
    }
    report.sources_agreeing = static_cast<uint32_t>(agreeing.size());
    report.consensus        = report.conflicts.empty();
    report.resolved_value   = winner->value;
    report.resolved_source  = winner->source;
    return report;
}

/* ============================================================================
 * 3. Typed EvidencePacket / AnswerContract Closure Validator
 * ========================================================================== */

const char* contract_mode_name(ContractMode m) noexcept {
    switch (m) {
        case ContractMode::Off:        return "off";
        case ContractMode::Structured: return "structured";
    }
    return "unknown";
}

const char* rights_name(Rights r) noexcept {
    switch (r) {
        case Rights::Unknown:      return "unknown";
        case Rights::Permissive:   return "permissive";
        case Rights::ResearchOnly: return "research";
        case Rights::Denied:       return "denied";
    }
    return "unknown";
}

Rights rights_parse(std::string_view s) noexcept {
    if (s == "permissive") return Rights::Permissive;
    if (s == "research") return Rights::ResearchOnly;
    if (s == "denied") return Rights::Denied;
    return Rights::Unknown;
}

const char* freshness_name(Freshness f) noexcept {
    switch (f) {
        case Freshness::Unknown: return "unknown";
        case Freshness::Current: return "current";
        case Freshness::Stale:   return "stale";
    }
    return "unknown";
}

const char* constraint_name(Constraint c) noexcept {
    switch (c) {
        case Constraint::None:        return "none";
        case Constraint::Form:        return "FORM";
        case Constraint::Claim:       return "CLAIM";
        case Constraint::Computation: return "COMPUTATION";
    }
    return "none";
}

const char* vstate_name(VState s) noexcept {
    switch (s) {
        case VState::None:         return "none";
        case VState::Supported:    return "supported";
        case VState::Unsupported:  return "unsupported";
        case VState::Contradicted: return "contradicted";
        case VState::Stale:        return "stale";
        case VState::Unverifiable: return "unverifiable";
    }
    return "none";
}

const char* defect_name(Defect d) noexcept {
    switch (d) {
        case Defect::None:                        return "none";
        case Defect::PacketNoProvenance:          return "P1-packet-no-provenance";
        case Defect::PacketNoOffsets:             return "P2-packet-offsets-len";
        case Defect::PacketOverBudget:            return "P3-packet-over-budget";
        case Defect::PacketLostSpan:              return "P4-packet-lost-span";
        case Defect::PacketSpanSha:               return "P5-packet-sha-mismatch";
        case Defect::PacketOffWithSpans:          return "P6-off-with-spans";
        case Defect::CandEmpty:                   return "C1-candidate-empty";
        case Defect::CandNoConstraint:            return "C2-constraint-undeclared";
        case Defect::CandClaimNoEvidence:         return "C3-claim-no-evidence";
        case Defect::CandOverProfileBudget:       return "C4-over-profile-budget";
        case Defect::CandSpanIndex:               return "C5-span-index-out-of-range";
        case Defect::CandComputationUnnamed:      return "C6-computation-unnamed";
        case Defect::VerdictNoCheck:              return "V1-verdict-no-check";
        case Defect::VerdictNoWhere:              return "V2-verdict-no-path-line";
        case Defect::VerdictNoEvidence:           return "V3-verdict-no-evidence";
        case Defect::VerdictSupportedUnchecked:   return "V4-supported-unchecked";
        case Defect::VerdictEvidenceIndex:        return "V5-evidence-index-out-of-range";
        case Defect::VerdictUnverifiableNoReason: return "V6-unverifiable-no-reason";
        case Defect::AnswerNoVerdict:             return "A1-answer-no-verdict";
        case Defect::AnswerNoCandidate:           return "A2-answer-no-candidate";
        case Defect::AnswerVerdictMismatch:       return "A3-verdict-mismatch";
        case Defect::RefusalUnclassified:         return "A4-refusal-unclassified";
    }
    return "unknown";
}

bool defect_is_red(Defect d) noexcept {
    return d != Defect::None;
}

std::string render_record(int index, const EvidenceSpan& s) {
    std::string o;
    o.reserve(s.text.size() + 160);
    o += '@';
    o += std::to_string(index);
    o += "|src=" + s.source;
    o += "|off=";
    if (s.has_offsets) {
        o += std::to_string(s.lo) + ":" + std::to_string(s.len);
    } else {
        o += '-';
    }
    o += "|ent=" + (s.entity.empty() ? std::string("-") : s.entity);
    o += "|t=" + (s.time.empty() ? std::string("-") : s.time);
    o += "|u=" + (s.uncertainty_ppm < 0 ? std::string("-") : std::to_string(s.uncertainty_ppm));
    o += "|r=" + std::string(rights_name(s.rights));
    o += "|f=" + std::string(freshness_name(s.freshness));
    o += "|h=" + cyber::core::sha256_hex(s.text).substr(0, 16);
    o += '|' + s.text + '\n';
    return o;
}

std::string digest_of_packet(const EvidencePacket& p) {
    std::string body = std::string(contract_mode_name(p.mode)) + "|" +
                       std::to_string(p.budget_bytes) + "|" +
                       std::to_string(p.bytes_used) + "|" +
                       p.ask + "|" + p.ask_entity + "|";
    if (p.mode == ContractMode::Off) {
        body += p.flat;
    } else {
        for (size_t i = 0; i < p.spans.size(); ++i) {
            body += render_record(static_cast<int>(i), p.spans[i]);
        }
    }
    return cyber::core::sha256_hex(body);
}

std::string digest_of_answer(const Answer& a) {
    std::string t = a.family + "|" + a.token + "|" + a.candidate.text + "|" +
                    constraint_name(a.candidate.constraint);
    for (int idx : a.candidate.used_spans) {
        t += "|" + std::to_string(idx);
    }
    t += "|" + std::string(vstate_name(a.verdict.state)) + "|" +
         a.verdict.check + "|" + a.verdict.where;
    for (int idx : a.verdict.evidence) {
        t += "|" + std::to_string(idx);
    }
    return cyber::core::sha256_hex(t);
}

EvidencePacket pack_evidence(ContractMode mode,
                             int budget_bytes,
                             const std::vector<EvidenceSpan>& offered,
                             const std::string& ask,
                             const std::string& ask_entity,
                             const std::string& flat_bytes) {
    EvidencePacket p;
    p.mode         = mode;
    p.budget_bytes = budget_bytes;
    p.ask          = ask;
    p.ask_entity   = ask_entity;
    if (mode == ContractMode::Off) {
        p.flat               = flat_bytes;
        p.bytes_used         = static_cast<int>(flat_bytes.size());
        p.stats.budget_bytes = budget_bytes;
        p.stats.bytes_used   = p.bytes_used;
        p.digest             = digest_of_packet(p);
        return p;
    }
    p.stats.offered      = static_cast<int>(offered.size());
    p.stats.budget_bytes = budget_bytes;
    int used = 0;
    for (const EvidenceSpan& s : offered) {
        const std::string rec = render_record(static_cast<int>(p.spans.size()), s);
        if (used + static_cast<int>(rec.size()) <= budget_bytes) {
            p.spans.push_back(s);
            used += static_cast<int>(rec.size());
            p.stats.packed += 1;
        } else {
            p.stats.dropped += 1;
            p.stats.exhaust  = 1;
        }
    }
    p.bytes_used       = used;
    p.stats.bytes_used = used;
    p.flat             = flat_bytes;
    p.digest           = digest_of_packet(p);
    return p;
}

std::string render_evidence_packet(const EvidencePacket& p) {
    if (p.mode == ContractMode::Off) return p.flat;
    std::string o;
    o.reserve(static_cast<size_t>(std::max(0, p.bytes_used)));
    for (size_t i = 0; i < p.spans.size(); ++i) {
        o += render_record(static_cast<int>(i), p.spans[i]);
    }
    return o;
}

Defect check_packet(const EvidencePacket& p, std::string* why) {
    if (p.mode == ContractMode::Off) {
        if (!p.spans.empty()) {
            if (why) *why = "ContractMode::Off must carry no spans";
            return Defect::PacketOffWithSpans;
        }
        return Defect::None;
    }
    for (size_t i = 0; i < p.spans.size(); ++i) {
        const EvidenceSpan& s = p.spans[i];
        if (s.source.empty() || s.text.empty()) {
            if (why) *why = "span " + std::to_string(i) + " has no source or no text";
            return Defect::PacketNoProvenance;
        }
        if (s.has_offsets && s.len != s.text.size()) {
            if (why) *why = "span " + std::to_string(i) + " len != text.size()";
            return Defect::PacketNoOffsets;
        }
    }
    if (p.bytes_used > p.budget_bytes) {
        if (why) *why = "bytes_used > budget_bytes";
        return Defect::PacketOverBudget;
    }
    if (p.stats.packed + p.stats.dropped != p.stats.offered ||
        static_cast<int>(p.spans.size()) != p.stats.packed) {
        if (why) *why = "packed + dropped != offered";
        return Defect::PacketLostSpan;
    }
    if (!p.digest.empty() && p.digest != digest_of_packet(p)) {
        if (why) *why = "packet digest does not match its own bytes";
        return Defect::PacketSpanSha;
    }
    return Defect::None;
}

Defect check_candidate(const Candidate& c, const EvidencePacket& p, std::string* why) {
    if (c.text.empty()) {
        if (why) *why = "candidate has no bytes";
        return Defect::CandEmpty;
    }
    if (c.constraint == Constraint::None) {
        if (why) *why = "constraint undeclared";
        return Defect::CandNoConstraint;
    }
    const bool needs_span =
        (c.constraint == Constraint::Claim || c.constraint == Constraint::Computation);
    if (needs_span && c.used_spans.empty()) {
        if (why) *why = "a CLAIM/COMPUTATION used no span";
        return Defect::CandClaimNoEvidence;
    }
    if (c.constraint == Constraint::Computation && c.computation.empty()) {
        if (why) *why = "a COMPUTATION names no op";
        return Defect::CandComputationUnnamed;
    }
    if (c.profile_bytes_budget > 0 && c.profile_bytes_spent > c.profile_bytes_budget) {
        if (why) *why = "profile spent more than its budget";
        return Defect::CandOverProfileBudget;
    }
    for (int idx : c.used_spans) {
        if (idx < 0 || idx >= static_cast<int>(p.spans.size())) {
            if (why) *why = "used span index out of range";
            return Defect::CandSpanIndex;
        }
    }
    return Defect::None;
}

Defect check_verdict(const Verdict& v, const EvidencePacket& p, std::string* why) {
    if (v.state == VState::None) return Defect::None;
    if (v.check.empty()) {
        if (why) *why = "verdict names no check";
        return Defect::VerdictNoCheck;
    }
    if (v.where.empty()) {
        if (why) *why = "verdict names no path:line";
        return Defect::VerdictNoWhere;
    }
    if (v.state == VState::Unverifiable) {
        if (v.reason.empty()) {
            if (why) *why = "unverifiable with no typed reason";
            return Defect::VerdictUnverifiableNoReason;
        }
    } else if (v.evidence.empty()) {
        if (why) *why = "verdict read no evidence";
        return Defect::VerdictNoEvidence;
    }
    if (v.state == VState::Supported && v.legs_run == 0) {
        if (why) *why = "supported by a check that did not run";
        return Defect::VerdictSupportedUnchecked;
    }
    for (int idx : v.evidence) {
        if (idx < 0 || idx >= static_cast<int>(p.spans.size())) {
            if (why) *why = "evidence index out of range";
            return Defect::VerdictEvidenceIndex;
        }
    }
    return Defect::None;
}

Defect close_answer(const Answer& a, const EvidencePacket& p, std::string* why) {
    const Defect pkt_d = check_packet(p, why);
    if (pkt_d != Defect::None) return pkt_d;

    if (a.candidate.text.empty()) {
        if (a.family == "answer") {
            if (why) *why = "an emitted answer carries no candidate";
            return Defect::AnswerNoCandidate;
        }
    }
    const Defect d = check_candidate(a.candidate, p, why);
    if (d != Defect::None) return d;

    if (a.family == "answer") {
        if (a.verdict.state == VState::None) {
            if (why) *why = "an emitted answer carries no verdict";
            return Defect::AnswerNoVerdict;
        }
        return check_verdict(a.verdict, p, why);
    }
    if (a.token.empty()) {
        if (why) *why = "a non-answer carries no typed refusal token";
        return Defect::RefusalUnclassified;
    }
    if (a.verdict.state == VState::Supported) {
        if (why) *why = "a non-answer carries a supported verdict";
        return Defect::AnswerVerdictMismatch;
    }
    return Defect::None;
}

Verdict decide_verdict(const Candidate& c, const EvidencePacket& p, CheckFn fn, void* self) {
    Verdict v;
    v.where = "src/cognitive/knowledge_mobilizer.cpp:decide_verdict";
    if (c.used_spans.empty()) {
        v.state  = VState::Unverifiable;
        v.check  = "no-evidence";
        v.reason = "candidate-used-no-span";
        return v;
    }
    const int idx = c.used_spans[0];
    if (idx < 0 || idx >= static_cast<int>(p.spans.size())) {
        v.state  = VState::Unverifiable;
        v.check  = "evidence-index";
        v.reason = "used-span-out-of-range";
        return v;
    }
    const EvidenceSpan& s = p.spans[static_cast<size_t>(idx)];
    v.evidence.push_back(idx);

    if (s.rights != Rights::Unknown) {
        v.legs_run += 1;
        if (s.rights != Rights::Denied) v.legs_held += 1;
    } else {
        v.legs_unknown += 1;
    }
    if (s.freshness != Freshness::Unknown) {
        v.legs_run += 1;
        if (s.freshness != Freshness::Stale) v.legs_held += 1;
    } else {
        v.legs_unknown += 1;
    }
    if (s.uncertainty_ppm >= 0) {
        v.legs_run += 1;
        if (s.uncertainty_ppm <= kSupportFloorPpm) v.legs_held += 1;
    } else {
        v.legs_unknown += 1;
    }

    if (s.rights == Rights::Denied) {
        v.state  = VState::Unverifiable;
        v.check  = "rights:deny";
        v.reason = "rights:denied";
        return v;
    }
    if (s.freshness == Freshness::Stale) {
        v.state  = VState::Stale;
        v.check  = "time:stale";
        v.reason = "time:superseded";
        return v;
    }
    if (s.uncertainty_ppm > kSupportFloorPpm) {
        v.state  = VState::Unverifiable;
        v.check  = "uncertainty:floor";
        v.reason = "uncertainty:above-floor";
        return v;
    }
    if (fn == nullptr) {
        v.state  = VState::Unverifiable;
        v.check  = "no-check-bound";
        v.reason = "no-check-bound";
        return v;
    }
    std::string chk;
    std::string rsn;
    std::string whr;
    const VState st = fn(p.ask.c_str(), p.ask.size(),
                         s.text.c_str(), s.text.size(),
                         self, &chk, &rsn, &whr);
    v.legs_run += 1;
    if (st == VState::Supported) v.legs_held += 1;
    v.state  = st;
    v.check  = chk.empty() ? "unnamed" : chk;
    v.reason = rsn.empty() ? "-" : rsn;
    if (!whr.empty()) v.where = whr;
    return v;
}

/* ============================================================================
 * 4. Calibrated Multi-Signal Abstention Gate
 * ========================================================================== */

const AbstainParams& default_abstain_params() noexcept {
    return kDefaultAbstainParams;
}

int decide_abstain(const AbstainInput* in,
                   const AbstainParams* params,
                   AbstainOutput* out) noexcept {
    if (out != nullptr) {
        out->admit  = false;
        out->reason = AbstainReason::Null;
        out->score  = 0.0;
        out->name   = abstain_reason_name(AbstainReason::Null);
    }
    if (in == nullptr || out == nullptr) return 2;

    const AbstainParams& p = (params != nullptr) ? *params : kDefaultAbstainParams;
    out->admit  = true;
    out->reason = AbstainReason::Admit;
    double min_score = (in->conf_cal < in->p_margin) ? in->conf_cal : in->p_margin;
    if (p.tau_ret_margin > 0.0 && in->ret_margin < min_score) {
        min_score = in->ret_margin;
    }
    out->score = min_score;
    out->name  = abstain_reason_name(AbstainReason::Admit);

    if (!in->answered) return 0;

    if (in->profile_cites && !in->has_citation) {
        out->admit  = false;
        out->reason = AbstainReason::NoCitation;
        out->name   = abstain_reason_name(AbstainReason::NoCitation);
        return 0;
    }

    if (!in->exact && !(in->conf_cal >= p.tau_conf)) {
        out->admit  = false;
        out->reason = AbstainReason::LowConfidence;
        out->name   = abstain_reason_name(AbstainReason::LowConfidence);
        return 0;
    }

    if (!(in->p_margin >= p.tau_margin)) {
        out->admit  = false;
        out->reason = AbstainReason::LowMargin;
        out->name   = abstain_reason_name(AbstainReason::LowMargin);
        return 0;
    }

    if (p.tau_ret_margin > 0.0 && !(in->ret_margin >= p.tau_ret_margin)) {
        out->admit  = false;
        out->reason = AbstainReason::LowMargin;
        out->name   = abstain_reason_name(AbstainReason::LowMargin);
        return 0;
    }

    return 0;
}

const char* abstain_reason_name(AbstainReason reason) noexcept {
    switch (reason) {
        case AbstainReason::Admit:         return "admit";
        case AbstainReason::NoCitation:    return "no-citation";
        case AbstainReason::LowConfidence: return "low-confidence";
        case AbstainReason::LowMargin:     return "low-margin";
        case AbstainReason::Null:          return "null";
    }
    return "null";
}

const char* abstain_refusal_text(AbstainReason reason) noexcept {
    switch (reason) {
        case AbstainReason::Admit:
            return "answered";
        case AbstainReason::NoCitation:
            return "refuse[research-exhausted:no-citation] :: this profile cites or refuses; "
                   "the claim carries no citation span after retrieval and research";
        case AbstainReason::LowConfidence:
            return "refuse[research-exhausted:below-confidence] :: the calibrated confidence of "
                   "this claim is below the declared operating point";
        case AbstainReason::LowMargin:
            return "refuse[research-exhausted:below-margin] :: the route decision margin is "
                   "below the declared operating point";
        case AbstainReason::Null:
            return "refuse[policy:null-argument] :: the abstention gate was called with a null "
                   "argument";
    }
    return "refuse[policy:null-argument]";
}

const char* abstain_class(AbstainReason reason) noexcept {
    switch (reason) {
        case AbstainReason::Admit:
            return "admit";
        case AbstainReason::NoCitation:
        case AbstainReason::LowConfidence:
        case AbstainReason::LowMargin:
            return "research-exhausted";
        case AbstainReason::Null:
            return "policy";
    }
    return "policy";
}

const char* abstain_gap(AbstainReason reason) noexcept {
    switch (reason) {
        case AbstainReason::Admit:         return "-";
        case AbstainReason::NoCitation:    return "no-citation";
        case AbstainReason::LowConfidence: return "below-confidence";
        case AbstainReason::LowMargin:     return "below-margin";
        case AbstainReason::Null:          return "null-argument";
    }
    return "NODATA:unknown-reason";
}

std::string abstain_refusal_token(AbstainReason reason, std::string_view evidence_receipt) {
    if (reason == AbstainReason::Admit) return {};
    if (reason == AbstainReason::Null) {
        return std::string("refuse[policy:") + abstain_gap(reason) + "]";
    }
    if (evidence_receipt.empty()) {
        return "NODATA:research-receipt";
    }
    return std::string("refuse[research-exhausted:") + abstain_gap(reason) +
           "] receipt=" + std::string(evidence_receipt);
}

/* ============================================================================
 * 5. Governing Constraint Isolation & Compact Zone-C Rendering
 * ========================================================================== */

namespace {

std::string trim_ascii(std::string_view sv) {
    size_t b = 0;
    size_t e = sv.size();
    while (b < e && (sv[b] == ' ' || sv[b] == '\t' || sv[b] == '\r' || sv[b] == '\n')) ++b;
    while (e > b && (sv[e - 1] == ' ' || sv[e - 1] == '\t' || sv[e - 1] == '\r' || sv[e - 1] == '\n')) --e;
    return std::string(sv.substr(b, e - b));
}

std::string to_lower_ascii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (char c : sv) {
        if (c >= 'A' && c <= 'Z') {
            out.push_back(static_cast<char>(c - 'A' + 'a'));
        } else {
            out.push_back(c);
        }
    }
    return out;
}

bool is_word_char(char c) noexcept {
    const unsigned char uc = static_cast<unsigned char>(c);
    return (uc >= 'a' && uc <= 'z') || (uc >= 'A' && uc <= 'Z') ||
           (uc >= '0' && uc <= '9') || uc == '_';
}

bool is_space_ascii(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool contains_phrase_ci(std::string_view lower_text, std::string_view phrase) {
    if (phrase.empty() || phrase.size() > lower_text.size()) return false;
    size_t pos = 0;
    while ((pos = lower_text.find(phrase, pos)) != std::string_view::npos) {
        const bool left_ok = (pos == 0) || !is_word_char(lower_text[pos - 1]);
        const size_t end = pos + phrase.size();
        const bool right_ok = (end == lower_text.size()) || !is_word_char(lower_text[end]);
        if (left_ok && right_ok) return true;
        pos = end;
    }
    return false;
}

bool is_digit_ascii(char c) noexcept {
    return c >= '0' && c <= '9';
}

bool has_iso_bracket_date(std::string_view text) {
    /* Matches bracketed revision dates like [2026-01-15]. */
    for (size_t i = 0; i + 11 < text.size(); ++i) {
        if (text[i] != '[') continue;
        const bool digits_ok =
            is_digit_ascii(text[i + 1]) && is_digit_ascii(text[i + 2]) &&
            is_digit_ascii(text[i + 3]) && is_digit_ascii(text[i + 4]) &&
            text[i + 5] == '-' &&
            is_digit_ascii(text[i + 6]) && is_digit_ascii(text[i + 7]) &&
            text[i + 8] == '-' &&
            is_digit_ascii(text[i + 9]) && is_digit_ascii(text[i + 10]) &&
            (text[i + 11] == ']' || text[i + 11] == ' ' ||
             text[i + 11] == 'T' || text[i + 11] == 't');
        if (digits_ok) return true;
    }
    return false;
}

bool is_cpp_method_override(std::string_view lower) {
    return lower.find(") override") != std::string_view::npos ||
           lower.find("const override") != std::string_view::npos ||
           lower.find("noexcept override") != std::string_view::npos;
}

bool has_explicit_supersession_marker(std::string_view lower) {
    if (lower.find("[t_valid") != std::string_view::npos ||
        lower.find("t_valid=") != std::string_view::npos ||
        lower.find("t_valid:") != std::string_view::npos ||
        has_iso_bracket_date(lower)) {
        return true;
    }

    static constexpr std::string_view kExplicit[] = {
        "active override",
        "active-override",
        "active_override",
        "override",
        "overridden",
        "overriding",
        "supersede",
        "superseded",
        "supersedes",
        "superseding",
        "deprecated",
        "deprecation",
        "replaced by",
        "no longer",
        "amendment",
        "amended",
        "errata",
        "erratum",
        "revoked",
        "invalidated",
        "obsolete",
        "retired",
        "takes precedence",
        "precedence over",
        "priority over",
        "quarantine",
        "quarantined",
        "strictly disabled",
        "strictly forbidden",
        "strictly prohibited",
    };
    for (std::string_view p : kExplicit) {
        if (p == "override" && is_cpp_method_override(lower) &&
            lower.find("override:") == std::string_view::npos) {
            continue;
        }
        if (contains_phrase_ci(lower, p)) return true;
    }
    return false;
}

bool looks_like_source_code_text(std::string_view raw_text) {
    if (raw_text.empty()) return false;
    const std::string low = to_lower_ascii(raw_text);

    /* Unambiguous preprocessor / template / static assertion markers. */
    static constexpr std::string_view kStrong[] = {
        "#pragma once",
        "#include <",
        "#include \"",
        "#ifndef ",
        "#ifdef ",
        "#define ",
        "static_assert(",
        "template<",
        "template <",
    };
    for (std::string_view m : kStrong) {
        if (low.find(m) != std::string::npos) return true;
    }

    int score = 0;
    const bool has_semi = (raw_text.find(';') != std::string_view::npos);
    const bool has_braces = (raw_text.find('{') != std::string_view::npos &&
                             raw_text.find('}') != std::string_view::npos);
    if (has_semi && has_braces) ++score;

    if (contains_phrase_ci(low, "namespace") && (has_braces || has_semi)) ++score;
    if (contains_phrase_ci(low, "struct") && (has_braces || has_semi)) ++score;
    if (contains_phrase_ci(low, "class") && (has_braces || has_semi)) ++score;
    if (contains_phrase_ci(low, "constexpr")) ++score;
    if (contains_phrase_ci(low, "inline") &&
        (has_semi || has_braces || low.find('(') != std::string::npos)) {
        ++score;
    }
    if (contains_phrase_ci(low, "return") && has_semi) ++score;
    if (contains_phrase_ci(low, "typedef") && has_semi) ++score;
    if (contains_phrase_ci(low, "noexcept")) ++score;
    if (low.find("std::") != std::string::npos) ++score;

    static constexpr std::string_view kTypes[] = {
        "uint8_t", "uint16_t", "uint32_t", "uint64_t",
        "int8_t", "int16_t", "int32_t", "int64_t", "size_t",
    };
    for (std::string_view t : kTypes) {
        if (contains_phrase_ci(low, t)) {
            ++score;
            break;
        }
    }

    return score >= 2;
}

bool is_cpp_code_statement_line(std::string_view trimmed) {
    if (trimmed.empty()) return false;
    static constexpr std::string_view kPrefixes[] = {
        "#pragma",
        "#include",
        "#ifndef",
        "#ifdef",
        "#if ",
        "#elif",
        "#else",
        "#endif",
        "#define",
        "#undef",
        "static_assert",
        "template<",
        "template <",
        "namespace ",
        "struct ",
        "class ",
        "enum ",
        "union ",
        "constexpr ",
        "consteval ",
        "constinit ",
        "static constexpr",
        "inline ",
        "extern ",
        "typedef ",
        "using ",
        "virtual ",
        "explicit ",
        "friend ",
        "return ",
        "public:",
        "private:",
        "protected:",
    };
    for (std::string_view p : kPrefixes) {
        if (trimmed.size() >= p.size() && trimmed.substr(0, p.size()) == p) {
            return true;
        }
    }
    const char f = trimmed.front();
    const char b = trimmed.back();
    if (f == '{' || f == '}' || b == '{' || b == '}') {
        return true;
    }
    if (b == ';' &&
        (trimmed.find('(') != std::string_view::npos ||
         trimmed.find('=') != std::string_view::npos ||
         trimmed.find("::") != std::string_view::npos ||
         trimmed.find("->") != std::string_view::npos)) {
        return true;
    }
    return false;
}

bool update_block_comment_and_classify_line(std::string_view trimmed,
                                            bool& in_block_comment,
                                            bool is_source_ctx) {
    auto scan_block_delims = [](std::string_view s, size_t start_pos, bool& state) {
        size_t i = start_pos;
        while (i + 1 < s.size()) {
            if (!state) {
                if (s[i] == '/' && s[i + 1] == '/') {
                    break;
                }
                if (s[i] == '/' && s[i + 1] == '*') {
                    state = true;
                    i += 2;
                    continue;
                }
            } else {
                if (s[i] == '*' && s[i + 1] == '/') {
                    state = false;
                    i += 2;
                    continue;
                }
            }
            ++i;
        }
    };

    if (in_block_comment) {
        scan_block_delims(trimmed, 0, in_block_comment);
        return true;
    }

    if (trimmed.size() >= 2 && trimmed[0] == '/' && trimmed[1] == '/') {
        return true;
    }
    if (trimmed.size() >= 2 && trimmed[0] == '/' && trimmed[1] == '*') {
        in_block_comment = true;
        scan_block_delims(trimmed, 2, in_block_comment);
        return true;
    }
    if (trimmed.size() >= 2 && trimmed[0] == '*' && trimmed[1] == '/') {
        return true;
    }
    if (!trimmed.empty() && trimmed[0] == '*' &&
        (trimmed.size() == 1 || trimmed[1] == ' ' || trimmed[1] == '\t' || trimmed[1] == '*')) {
        if (is_source_ctx) {
            return true;
        }
    }

    if (is_source_ctx) {
        scan_block_delims(trimmed, 0, in_block_comment);
    }
    return false;
}

bool is_override_clause(std::string_view lower) {
    static constexpr std::string_view kPatterns[] = {
        "active override",
        "active-override",
        "active_override",
        "override",
        "overridden",
        "overriding",
        "exception",
        "except when",
        "except for",
        "unless",
        "supersede",
        "superseded",
        "supersedes",
        "redefined",
        "redefine",
        "quarantine",
        "quarantined",
        "strictly disabled",
        "strictly forbidden",
        "strictly prohibited",
        "strictly required",
        "strictly",
        "must not",
        "must never",
        "must",
        "shall not",
        "should not",
        "do not",
        "does not",
        "cannot",
        "never",
        "forbidden",
        "prohibited",
        "disallowed",
        "disallow",
        "disabled",
        "revoked",
        "invalidated",
        "blocked",
        "denied",
        "no longer",
        "instead of",
        "rather than",
        "in place of",
        "replaced by",
        "takes precedence",
        "precedence over",
        "priority over",
        "not allowed",
        "not permitted",
        "not valid",
        "not supported",
        "not enabled",
        "not active",
        "not applicable",
        "not used",
        "is not",
        "are not",
        "was not",
        "were not",
        "neither",
    };
    for (std::string_view p : kPatterns) {
        if (contains_phrase_ci(lower, p)) return true;
    }
    return false;
}

bool is_default_clause(std::string_view lower) {
    static constexpr std::string_view kPatterns[] = {
        "comparison only",
        "comparison-only",
        "for comparison",
        "default",
        "defaults",
        "standard",
        "common",
        "commonly",
        "typical",
        "typically",
        "routine",
        "routinely",
        "legacy",
        "historical",
        "historically",
        "previously",
        "usually",
        "normally",
        "ordinarily",
        "conventionally",
        "baseline",
        "generic",
        "general rule",
        "old behavior",
        "older version",
        "fallback",
    };
    for (std::string_view p : kPatterns) {
        if (contains_phrase_ci(lower, p)) return true;
    }
    return false;
}

bool is_state_clause(std::string_view lower) {
    static constexpr std::string_view kPatterns[] = {
        "current",
        "currently",
        "target",
        "active state",
        "active-state",
        "active",
        "state",
        "status",
        "query",
        "request",
        "mode",
        "context",
        "environment",
        "version",
        "configured",
        "observed",
        "measured",
        "selected",
        "effective",
        "running",
        "deployed",
        "present",
        "now",
        "today",
        "task",
        "session",
        "input",
        "set to",
        "equals",
        "value is",
    };
    for (std::string_view p : kPatterns) {
        if (contains_phrase_ci(lower, p)) return true;
    }
    return false;
}

std::vector<std::string> split_clauses(std::string_view raw_text) {
    std::vector<std::string> clauses;
    size_t start = 0;
    const size_t n = raw_text.size();

    auto emit = [&](size_t begin, size_t end) {
        std::string c = trim_ascii(raw_text.substr(begin, end - begin));
        /* Strip trailing delimiter period if clause ended at sentence boundary. */
        if (!c.empty() && (c.back() == ';' || c.back() == '.')) {
            /* Keep trailing dot only if preceded by nothing useful (already empty after pop). */
            c.pop_back();
            c = trim_ascii(c);
        }
        if (!c.empty()) clauses.push_back(std::move(c));
    };

    for (size_t i = 0; i < n; ++i) {
        const char ch = raw_text[i];
        if (ch == '\n' || ch == '\r') {
            emit(start, i);
            start = i + 1;
            continue;
        }
        if (ch == ';') {
            if (i + 1 == n || is_space_ascii(raw_text[i + 1])) {
                emit(start, i);
                start = i + 1;
            }
            continue;
        }
        if (ch == '.') {
            /* Only split on ". " / ".\t" / ".\n" / ".\r" so decimals like 4.0 and 3.5 stay intact. */
            if (i + 1 < n && is_space_ascii(raw_text[i + 1])) {
                emit(start, i);
                start = i + 1;
            }
        }
    }
    if (start < n) {
        emit(start, n);
    }
    return clauses;
}

} // namespace

IsolatedConstraints isolate_governing_constraints(std::string_view raw_text) {
    IsolatedConstraints ic;
    if (raw_text.empty()) return ic;

    const bool is_source_ctx = looks_like_source_code_text(raw_text);
    bool in_block_comment = false;

    size_t pos = 0;
    while (pos < raw_text.size()) {
        size_t end = raw_text.find_first_of("\r\n", pos);
        if (end == std::string_view::npos) end = raw_text.size();
        const std::string_view line = raw_text.substr(pos, end - pos);

        size_t next = end;
        if (next < raw_text.size()) {
            if (raw_text[next] == '\r' && next + 1 < raw_text.size() &&
                raw_text[next + 1] == '\n') {
                next += 2;
            } else {
                next += 1;
            }
        }
        pos = next;

        const std::string trimmed = trim_ascii(line);
        if (trimmed.empty()) continue;

        const bool is_comment_line =
            update_block_comment_and_classify_line(trimmed, in_block_comment, is_source_ctx);
        const bool is_code_line =
            is_source_ctx && !is_comment_line && is_cpp_code_statement_line(trimmed);
        const bool skip_weak_overrides = is_comment_line || is_code_line;

        const std::vector<std::string> clauses = split_clauses(line);
        for (const std::string& clause : clauses) {
            const std::string lower = to_lower_ascii(clause);
            const bool is_ov = skip_weak_overrides
                                   ? has_explicit_supersession_marker(lower)
                                   : is_override_clause(lower);
            if (is_ov) {
                ic.active_overrides.push_back(clause);
                ic.override_detected = true;
            } else if (is_default_clause(lower)) {
                ic.suppressed_defaults.push_back(clause);
            } else if (is_state_clause(lower)) {
                ic.state_facts.push_back(clause);
            } else {
                /* Preserve general unclassified facts in state_facts so nothing is dropped. */
                ic.state_facts.push_back(clause);
            }
        }
    }
    return ic;
}

std::string render_compact_constraints(const IsolatedConstraints& ic) {
    std::string out;
    if (ic.override_detected) {
        for (const std::string& ov : ic.active_overrides) {
            out += "OVERRIDE: " + ov + "\n";
        }
    }
    for (const std::string& st : ic.state_facts) {
        out += "STATE: " + st + "\n";
    }
    if (!ic.suppressed_defaults.empty()) {
        if (ic.override_detected) {
            out += "SUPERSEDED_DEFAULT: " +
                   std::to_string(ic.suppressed_defaults.size()) +
                   " default(s) suppressed\n";
        } else {
            for (const std::string& def : ic.suppressed_defaults) {
                out += "DEFAULT: " + def + "\n";
            }
        }
    }
    return out;
}

/* ============================================================================
 * 6. Disparate Cross-Domain Knowledge Mobilizer
 * ========================================================================== */

namespace {

bool km_is_stopword(std::string_view w) {
    static const std::set<std::string_view> kStops = {
        "the", "and", "for", "that", "this", "with", "from", "what", "which", "when",
        "where", "who", "how", "why", "are", "was", "were", "has", "have", "had",
        "into", "onto", "about", "then", "than", "also", "only", "they", "them",
        "their", "any", "all", "some", "such", "been", "being", "there", "here",
        "can", "will", "would", "could", "should", "may", "might", "not", "does",
        "did", "use", "used", "using", "file", "section", "domain", "part", "one",
        "two", "three", "more", "most", "other", "each", "both", "very", "just",
        "over", "under", "between", "after", "before", "while", "during", "through",
        "across", "above", "below", "same", "like", "make", "makes", "made",
    };
    return kStops.contains(w);
}

bool km_is_file_marker(std::string_view trimmed_lower, std::string& label_out) {
    static constexpr std::string_view kPrefixes[] = {
        "// file:",
        "/* file:",
        "# file:",
        "=== file:",
        "--- file:",
        "file:",
    };
    for (std::string_view p : kPrefixes) {
        if (trimmed_lower.size() >= p.size() &&
            trimmed_lower.substr(0, p.size()) == p) {
            std::string_view rest = trimmed_lower.substr(p.size());
            while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) {
                rest.remove_prefix(1);
            }
            while (!rest.empty() &&
                   (rest.back() == '=' || rest.back() == '-' || rest.back() == ' ' ||
                    rest.back() == '\t' || rest.back() == '/' || rest.back() == '*')) {
                rest.remove_suffix(1);
            }
            if (!rest.empty()) {
                label_out.assign(rest.data(), rest.size());
                return true;
            }
        }
    }
    return false;
}

bool km_is_header_line(std::string_view line, std::string& label_out) {
    const std::string t = trim_ascii(line);
    if (t.empty()) return false;
    const std::string low = to_lower_ascii(t);
    if (km_is_file_marker(low, label_out)) return true;
    /* Markdown heading or [Section] header. */
    if (t.size() >= 3 && t[0] == '#' && (t[1] == ' ' || t[1] == '#')) {
        size_t p = 0;
        while (p < t.size() && (t[p] == '#' || t[p] == ' ')) ++p;
        if (p < t.size()) {
            label_out = trim_ascii(t.substr(p));
            return !label_out.empty();
        }
    }
    if (t.size() >= 4 && t.front() == '[' && t.back() == ']' &&
        low.find("t_valid") == std::string::npos &&
        low.find("masked_") == std::string::npos) {
        label_out = trim_ascii(t.substr(1, t.size() - 2));
        return !label_out.empty();
    }
    /* Short label prefix like "Hydraulic Loop:" or "Consensus Protocol:". */
    const size_t colon = t.find(':');
    if (colon != std::string::npos && colon >= 3 && colon <= 40 &&
        low != "public:" && low != "private:" && low != "protected:" &&
        low.find("http:") == std::string::npos &&
        low.find("override:") == std::string::npos &&
        low.find("default:") == std::string::npos &&
        low.find("state:") == std::string::npos) {
        bool has_alpha = false;
        for (size_t i = 0; i < colon; ++i) {
            const unsigned char u = static_cast<unsigned char>(t[i]);
            if (std::isalpha(u)) has_alpha = true;
        }
        if (has_alpha) {
            /* Require either very short standalone header line or capital start. */
            if (colon + 1 == t.size() || (std::isupper(static_cast<unsigned char>(t[0])) != 0 &&
                                          t.find(' ') != std::string::npos && colon <= 32)) {
                label_out = trim_ascii(t.substr(0, colon));
                return true;
            }
        }
    }
    return false;
}

struct DomainSegment {
    std::string label;
    std::string text;
    std::set<std::string> vocab;
    std::set<std::string> structural_roles;
    bool has_arrow_flow = false;
    bool has_cycle = false;
    bool has_hub = false;
    bool has_chain = false;
    bool has_cut_edge = false;
};

std::string make_domain_label(std::string_view raw, size_t idx) {
    std::string t = trim_ascii(raw);
    if (!t.empty()) {
        if (t.size() > 36) t.resize(36);
        return t;
    }
    return "domain_" + std::to_string(idx);
}

std::string infer_label_from_body(std::string_view body, size_t idx) {
    size_t i = 0;
    int words = 0;
    std::string out;
    while (i < body.size() && words < 2) {
        while (i < body.size() && !is_word_char(body[i])) ++i;
        const size_t s = i;
        while (i < body.size() && is_word_char(body[i])) ++i;
        if (i > s) {
            const std::string_view tok = body.substr(s, i - s);
            const std::string low = to_lower_ascii(tok);
            if (tok.size() >= 3 && !km_is_stopword(low)) {
                if (!out.empty()) out.push_back('_');
                out += low;
                ++words;
            }
        }
    }
    return make_domain_label(out, idx);
}

std::vector<DomainSegment> segment_domains(std::string_view context) {
    std::vector<DomainSegment> segs;
    std::string cur_label;
    std::string cur_body;
    size_t next_idx = 0;
    bool saw_explicit_headers = false;

    auto flush = [&]() {
        const std::string b = trim_ascii(cur_body);
        if (b.size() >= 18) {
            DomainSegment ds;
            ds.label = cur_label.empty() ? infer_label_from_body(b, next_idx)
                                         : make_domain_label(cur_label, next_idx);
            ds.text = b;
            segs.push_back(std::move(ds));
            ++next_idx;
        }
        cur_label.clear();
        cur_body.clear();
    };

    /* Split lines and detect explicit file/section headers or blank-line paragraphs. */
    size_t pos = 0;
    std::vector<std::string> raw_lines;
    while (pos < context.size()) {
        size_t end = context.find('\n', pos);
        if (end == std::string_view::npos) end = context.size();
        std::string ln(context.substr(pos, end - pos));
        if (!ln.empty() && ln.back() == '\r') ln.pop_back();
        raw_lines.push_back(std::move(ln));
        pos = (end < context.size()) ? (end + 1) : context.size();
    }

    for (const std::string& ln : raw_lines) {
        std::string hdr;
        if (km_is_header_line(ln, hdr)) {
            saw_explicit_headers = true;
            flush();
            cur_label = std::move(hdr);
            const size_t colon = ln.find(':');
            if (colon != std::string::npos && colon + 1 < ln.size() &&
                trim_ascii(ln).front() != '[' && trim_ascii(ln).front() != '#' &&
                to_lower_ascii(trim_ascii(ln)).find("file:") == std::string::npos) {
                cur_body = trim_ascii(ln.substr(colon + 1));
            }
            continue;
        }
        if (trim_ascii(ln).empty()) {
            if (!saw_explicit_headers && cur_body.size() >= 32) {
                flush();
            } else if (!cur_body.empty()) {
                cur_body.push_back('\n');
            }
            continue;
        }
        if (!cur_body.empty()) cur_body.push_back('\n');
        cur_body += ln;
    }
    flush();

    /* If only 1 segment exists, split on sentence boundaries when long enough. */
    if (segs.size() < 2 && context.size() >= 60) {
        segs.clear();
        next_idx = 0;
        const std::vector<std::string> clauses = split_clauses(context);
        if (clauses.size() >= 2) {
            const size_t half = clauses.size() / 2;
            std::string part_a, part_b;
            for (size_t i = 0; i < clauses.size(); ++i) {
                std::string& dst = (i < half) ? part_a : part_b;
                if (!dst.empty()) dst += ". ";
                dst += clauses[i];
            }
            if (part_a.size() >= 18 && part_b.size() >= 18) {
                DomainSegment a;
                a.label = infer_label_from_body(part_a, 0);
                a.text = std::move(part_a);
                DomainSegment b;
                b.label = infer_label_from_body(part_b, 1);
                b.text = std::move(part_b);
                segs.push_back(std::move(a));
                segs.push_back(std::move(b));
            }
        }
    }

    return segs;
}

void analyze_segment_structure(DomainSegment& ds) {
    struct RoleSpec {
        const char* role_name;
        std::vector<std::string_view> cues;
    };
    static const RoleSpec kRoles[] = {
        {"flow_source", {"produce", "produces", "emit", "emits", "send", "sends",
                         "publish", "write", "writes", "source", "origin", "ingress",
                         "feed", "feeds", "push", "inject", "supply", "supplies", "generator"}},
        {"flow_sink",   {"consume", "consumes", "receive", "receives", "drain", "drains",
                         "read", "reads", "sink", "egress", "archive", "store", "persist",
                         "target", "consumer", "collector", "destination"}},
        {"regulator",   {"limit", "limits", "clamp", "clamps", "bound", "bounds",
                         "throttle", "throttles", "damp", "damps", "stabilize", "govern",
                         "governs", "enforce", "cap", "caps", "regulate", "control",
                         "threshold", "quota", "backoff", "feedback", "equilibrium", "valve", "buffer"}},
        {"conservation",{"conserve", "conserved", "conservation", "invariant", "balance",
                         "sum", "total", "constant", "budget", "parity", "checksum",
                         "capacity", "exact", "lossless", "symmetry", "zero_sum", "energy", "mass", "charge"}},
        {"failure_mode",{"overflow", "leak", "stall", "deadlock", "drift", "timeout",
                         "drop", "drops", "starve", "conflict", "mismatch", "corrupt",
                         "diverge", "violate", "violated", "exhaust", "race", "stale", "orphan", "oscillat", "saturat", "backpressure"}},
        {"override_exc",{"override", "supersede", "exception", "fallback", "quarantine",
                         "disable", "disabled", "revoke", "replace", "bypass", "preempt"}},
        {"hierarchy",   {"inherit", "extend", "subclass", "parent", "child", "delegate",
                         "wrap", "proxy", "layer", "compose", "interface", "contract",
                         "schema", "struct", "abi", "typedef", "protocol"}},
        {"cyclic_loop", {"cycle", "loop", "feedback", "mutual", "bidirectional", "reciprocal",
                         "ring", "retry", "reconcile", "echo", "roundtrip", "oscillate", "reentrant"}},
        {"causal_cut",  {"bottleneck", "choke", "gate", "bridge", "dependency", "depend",
                         "depends", "block", "blocks", "prevent", "inhibit", "cause",
                         "causes", "trigger", "triggers", "require", "requires", "single_point", "cut"}},
        {"temporal_win",{"valid", "expire", "expired", "ttl", "window", "epoch", "lease",
                         "version", "timestamp", "horizon", "lag", "delay", "schedule", "queue"}},
    };

    const std::string low = to_lower_ascii(ds.text);
    std::set<std::string> role_trigger_words;

    /* Extract tokens and map to structural roles + raw lexical vocab. */
    std::vector<std::string> toks;
    size_t i = 0;
    while (i < low.size()) {
        while (i < low.size() && !is_word_char(low[i])) ++i;
        const size_t s = i;
        while (i < low.size() && is_word_char(low[i])) ++i;
        if (i > s) {
            std::string tok = low.substr(s, i - s);
            if (tok.size() >= 3 && !km_is_stopword(tok)) {
                toks.push_back(tok);
            }
        }
    }

    for (const auto& rs : kRoles) {
        for (std::string_view cue : rs.cues) {
            bool matched = false;
            for (const std::string& tok : toks) {
                if (tok == cue || (cue.size() >= 5 && tok.size() >= cue.size() &&
                                   tok.compare(0, cue.size(), cue) == 0)) {
                    matched = true;
                    role_trigger_words.insert(tok);
                    break;
                }
            }
            if (matched) {
                ds.structural_roles.emplace(rs.role_name);
                break;
            }
        }
    }

    for (const std::string& tok : toks) {
        if (!role_trigger_words.contains(tok)) {
            ds.vocab.insert(tok);
        }
    }

    /* Detect basic directed flow topology inside the segment. */
    if (low.find("->") != std::string::npos || low.find("routes to") != std::string::npos ||
        low.find("depends on") != std::string::npos || low.find("calls ") != std::string::npos) {
        ds.has_arrow_flow = true;
        std::map<std::string, int> out_deg;
        std::map<std::string, int> in_deg;
        size_t pos = 0;
        while ((pos = low.find("->", pos)) != std::string::npos) {
            size_t ls = pos;
            while (ls > 0 && low[ls - 1] == ' ') --ls;
            size_t lb = ls;
            while (lb > 0 && is_word_char(low[lb - 1])) --lb;
            size_t rb = pos + 2;
            while (rb < low.size() && low[rb] == ' ') ++rb;
            size_t re = rb;
            while (re < low.size() && is_word_char(low[re])) ++re;
            if (ls > lb && re > rb) {
                const std::string u = low.substr(lb, ls - lb);
                const std::string v = low.substr(rb, re - rb);
                ++out_deg[u];
                ++in_deg[v];
                if (out_deg[u] >= 2 || in_deg[v] >= 2) ds.has_hub = true;
                if (in_deg[u] >= 1 || out_deg[v] >= 1) ds.has_chain = true;
                if (out_deg.contains(v) && in_deg.contains(u)) ds.has_cycle = true;
            }
            pos += 2;
        }
    }
    if (ds.structural_roles.contains("cyclic_loop")) ds.has_cycle = true;
    if (ds.structural_roles.contains("causal_cut")) ds.has_cut_edge = true;
    if (ds.structural_roles.contains("flow_source") && ds.structural_roles.contains("flow_sink")) {
        ds.has_chain = true;
    }
}

double jaccard_set(const std::set<std::string>& a, const std::set<std::string>& b) {
    if (a.empty() && b.empty()) return 0.0;
    size_t inter = 0;
    for (const auto& x : a) {
        if (b.contains(x)) ++inter;
    }
    const size_t uni = a.size() + b.size() - inter;
    return uni == 0 ? 0.0 : static_cast<double>(inter) / static_cast<double>(uni);
}

std::string join_strings_csv(const std::vector<std::string>& items) {
    std::string out;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i != 0) out += ",";
        out += items[i];
    }
    return out;
}

bool has_source_filename_ext(std::string_view label_lower) {
    static constexpr std::string_view kExts[] = {
        ".hpp", ".hh", ".hxx", ".h", ".cpp", ".cc", ".cxx", ".c",
        ".ipp", ".tpp", ".inl", ".rs", ".go", ".java", ".cs",
        ".ts", ".tsx", ".js", ".jsx", ".py",
    };
    for (std::string_view ext : kExts) {
        if (label_lower.size() > ext.size() &&
            label_lower.substr(label_lower.size() - ext.size()) == ext) {
            return true;
        }
    }
    return false;
}

bool is_code_header_or_source_segment(const DomainSegment& ds) {
    if (looks_like_source_code_text(ds.text)) return true;
    const std::string lbl_low = to_lower_ascii(ds.label);
    if (has_source_filename_ext(lbl_low)) {
        const bool has_code_punct =
            (ds.text.find(';') != std::string::npos) ||
            (ds.text.find('{') != std::string::npos) ||
            (ds.text.find("//") != std::string::npos) ||
            (ds.text.find("/*") != std::string::npos);
        if (has_code_punct) return true;
    }
    return false;
}

/* ============================================================================
 * 6b. Bidirectional Multi-Hop Reversal, Structural Isomorphism & Prior Contrast
 * ========================================================================== */

struct DirectedRelEdge {
    std::string src_key;
    std::string src_label;
    std::string dst_key;
    std::string dst_label;
    std::string relation;
    bool        is_decoy = false;
};

bool is_rel_stopword_edge(std::string_view low) {
    static const std::set<std::string_view> kStop = {
        "the", "a", "an", "and", "or", "but", "if", "then", "than", "when", "while",
        "where", "which", "that", "this", "these", "those", "who", "whom", "whose",
        "it", "its", "they", "them", "their", "he", "she", "we", "you", "is", "are",
        "was", "were", "be", "been", "being", "has", "have", "had", "do", "does", "did",
        "not", "no", "never", "in", "on", "at", "by", "for", "from", "of", "to", "into",
        "onto", "with", "without", "as", "after", "before", "once", "because", "since",
        "unless", "until", "during", "through", "across", "over", "under", "between",
        "also", "only", "very", "just", "still", "always", "usually", "normally",
        "typically", "commonly", "sometimes", "often", "here", "there", "each", "both",
        "some", "any", "all", "such", "more", "most", "other", "same", "per", "via",
    };
    return kStop.contains(low);
}

bool is_trailing_connector(std::string_view low) {
    static const std::set<std::string_view> kConn = {
        "during", "when", "while", "because", "under", "with", "without", "for",
        "from", "at", "on", "in", "into", "onto", "which", "that", "who", "and",
        "but", "or", "as", "after", "before", "unless", "until", "per", "via",
        "over", "above", "below", "between", "through", "across", "since", "so",
        "then", "if", "whenever", "where", "whereas", "although",
        "though", "within", "toward", "towards", "against", "except", "instead",
    };
    return kConn.contains(low);
}

bool has_ident_marker(std::string_view tok) noexcept {
    bool has_digit = false;
    bool has_hyphen = false;
    bool has_upper = false;
    for (char c : tok) {
        if (c >= '0' && c <= '9') has_digit = true;
        else if (c == '-' || c == '_') has_hyphen = true;
        else if (c >= 'A' && c <= 'Z') has_upper = true;
    }
    return has_digit || (has_hyphen && tok.size() >= 3) || (has_upper && tok.size() >= 1 && tok.size() <= 2);
}

std::string strip_edge_punct(std::string_view sv) {
    size_t b = 0;
    size_t e = sv.size();
    auto is_trim = [](char c) noexcept {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
               c == '.' || c == ',' || c == ';' || c == ':' ||
               c == '!' || c == '?' || c == '"' || c == '\'' ||
               c == '(' || c == ')' || c == '[' || c == ']' ||
               c == '{' || c == '}' || c == '<' || c == '>' || c == '`';
    };
    while (b < e && is_trim(sv[b])) ++b;
    while (e > b && is_trim(sv[e - 1])) --e;
    return std::string(sv.substr(b, e - b));
}

std::vector<std::string> split_ws_tokens(std::string_view sv) {
    std::vector<std::string> out;
    size_t i = 0;
    while (i < sv.size()) {
        while (i < sv.size() && is_space_ascii(sv[i])) ++i;
        const size_t s = i;
        while (i < sv.size() && !is_space_ascii(sv[i])) ++i;
        if (i > s) {
            std::string t = strip_edge_punct(sv.substr(s, i - s));
            if (!t.empty()) out.push_back(std::move(t));
        }
    }
    return out;
}

bool is_valid_entity_token(const std::vector<std::string>& toks) {
    if (toks.empty()) return false;
    bool has_alpha = false;
    bool all_stop = true;
    for (const auto& t : toks) {
        const std::string low = to_lower_ascii(t);
        if (!is_rel_stopword_edge(low)) all_stop = false;
        for (char c : t) {
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
                has_alpha = true;
                break;
            }
        }
    }
    return has_alpha && !all_stop;
}

std::string clean_entity_side(std::string_view raw, bool is_lhs) {
    std::string s = strip_edge_punct(raw);
    if (s.empty()) return {};

    /* For LHS, if a non-decoy heading prefix with ':' exists (e.g. "Note: Pump-1"),
     * take the part after the last ": ". */
    if (is_lhs) {
        const size_t colon = s.rfind(':');
        if (colon != std::string::npos && colon + 1 < s.size()) {
            s = strip_edge_punct(s.substr(colon + 1));
        }
    }

    std::vector<std::string> toks = split_ws_tokens(s);
    if (toks.empty()) return {};

    if (!is_lhs) {
        /* Trim RHS at trailing connectors or punctuation-ended clauses. */
        size_t keep = 0;
        for (size_t i = 0; i < toks.size(); ++i) {
            const std::string low = to_lower_ascii(toks[i]);
            if (i == 0 && is_rel_stopword_edge(low)) {
                toks.erase(toks.begin());
                return clean_entity_side(
                    [&]() {
                        std::string j;
                        for (size_t k = 0; k < toks.size(); ++k) {
                            if (k != 0) j += ' ';
                            j += toks[k];
                        }
                        return j;
                    }(),
                    false);
            }
            if (i > 0 && is_trailing_connector(low)) break;
            ++keep;
            if (keep >= 4) break;
        }
        toks.resize(keep);
        while (!toks.empty() && is_rel_stopword_edge(to_lower_ascii(toks.back()))) {
            toks.pop_back();
        }
    } else {
        /* Trim LHS leading stopwords and take trailing up to 4 tokens. */
        while (toks.size() > 4) {
            toks.erase(toks.begin());
        }
        while (!toks.empty() && is_rel_stopword_edge(to_lower_ascii(toks.front()))) {
            toks.erase(toks.begin());
        }
        /* Drop leading filler adjectives when an explicit identifier is at the end
         * (e.g. "primary pump Alpha-7" -> "pump Alpha-7"). */
        if (toks.size() >= 3 && has_ident_marker(toks.back())) {
            toks.erase(toks.begin(), toks.end() - 2);
        }
    }

    /* On RHS as well, if we captured "pump Alpha-7 extra", keep "pump Alpha-7". */
    if (!is_lhs && toks.size() >= 2) {
        for (size_t i = 0; i < toks.size(); ++i) {
            if (has_ident_marker(toks[i])) {
                const size_t start = (i >= 1 && toks[i - 1].size() >= 2 &&
                                      !is_rel_stopword_edge(to_lower_ascii(toks[i - 1])))
                                         ? (i - 1)
                                         : i;
                toks = std::vector<std::string>(toks.begin() + static_cast<ptrdiff_t>(start),
                                                toks.begin() + static_cast<ptrdiff_t>(i + 1));
                break;
            }
        }
    }

    if (!is_valid_entity_token(toks)) return {};
    std::string out;
    for (size_t i = 0; i < toks.size(); ++i) {
        if (i != 0) out.push_back(' ');
        out += toks[i];
    }
    return out;
}

std::string canonical_entity_key(std::string_view label) {
    return to_lower_ascii(trim_ascii(label));
}

bool is_decoy_relation_text(std::string_view lower_text) {
    static constexpr std::string_view kDecoySubstrs[] = {
        "old bulletin",
        "historical",
        "historically",
        "archived",
        "archive:",
        "prior bulletin",
        "prior report",
        "prior note",
        "prior record",
        "prior spec",
        "prior version",
        "prior draft",
        "prior:",
        "previous bulletin",
        "superseded",
        "deprecated",
        "obsolete",
        "outdated",
        "comparison only",
        "comparison-only",
        "no longer",
        "invalidated",
        "revoked",
        "retracted",
    };
    for (std::string_view p : kDecoySubstrs) {
        if (lower_text.find(p) != std::string_view::npos) return true;
    }
    if (contains_phrase_ci(lower_text, "prior") ||
        contains_phrase_ci(lower_text, "legacy") ||
        contains_phrase_ci(lower_text, "decoy") ||
        contains_phrase_ci(lower_text, "rumor")) {
        return true;
    }
    return false;
}

bool is_negated_before_verb(std::string_view lower_clause, size_t verb_pos) {
    const std::string_view prefix = lower_clause.substr(0, verb_pos);
    static constexpr std::string_view kNeg[] = {
        "does not ", "do not ", "did not ", "doesn't ", "don't ", "didn't ",
        "never ", "cannot ", "can't ", "will not ", "won't ", "no longer ",
        "is not ", "are not ", "not ",
    };
    for (std::string_view n : kNeg) {
        if (prefix.size() >= n.size() &&
            prefix.substr(prefix.size() - n.size()) == n) {
            return true;
        }
    }
    return false;
}

bool is_word_boundary_at(std::string_view s, size_t pos, size_t len) noexcept {
    const bool left_ok = (pos == 0) || (!is_word_char(s[pos - 1]) && s[pos - 1] != '-');
    const size_t end = pos + len;
    const bool right_ok = (end >= s.size()) || (!is_word_char(s[end]) && s[end] != '-');
    return left_ok && right_ok;
}

void add_relation_edge(std::vector<DirectedRelEdge>& edges,
                       std::string_view raw_lhs,
                       std::string_view raw_rhs,
                       std::string_view rel,
                       bool is_decoy) {
    const std::string src = clean_entity_side(raw_lhs, true);
    const std::string dst = clean_entity_side(raw_rhs, false);
    if (src.empty() || dst.empty()) return;
    const std::string sk = canonical_entity_key(src);
    const std::string dk = canonical_entity_key(dst);
    if (sk == dk) return;
    edges.push_back(DirectedRelEdge{sk, src, dk, dst, std::string(rel), is_decoy});
}

void extract_edges_from_clause(std::string_view clause,
                               bool line_is_decoy,
                               std::vector<DirectedRelEdge>& out) {
    const std::string trimmed = trim_ascii(clause);
    if (trimmed.size() < 4) return;
    const std::string low = to_lower_ascii(trimmed);
    const bool is_decoy = line_is_decoy || is_decoy_relation_text(low);

    /* 1. Arrow chain pattern: A -> B -> C */
    if (trimmed.find("->") != std::string::npos) {
        std::vector<std::string_view> parts;
        size_t pos = 0;
        while (pos <= trimmed.size()) {
            const size_t arrow = trimmed.find("->", pos);
            if (arrow == std::string::npos) {
                parts.push_back(std::string_view(trimmed).substr(pos));
                break;
            }
            parts.push_back(std::string_view(trimmed).substr(pos, arrow - pos));
            pos = arrow + 2;
        }
        for (size_t i = 0; i + 1 < parts.size(); ++i) {
            add_relation_edge(out, parts[i], parts[i + 1], "->", is_decoy);
        }
        return;
    }

    /* 2. Variable-object verbs: "pushes ... to", "sends ... to", "forwards ... to" */
    struct SplitVerbSpec {
        std::string_view verb;
        std::string_view prep;
        std::string_view label;
    };
    static constexpr SplitVerbSpec kSplitVerbs[] = {
        {"pushes",   " to ", "pushes_to"},
        {"push",     " to ", "pushes_to"},
        {"sends",    " to ", "sends_to"},
        {"send",     " to ", "sends_to"},
        {"forwards", " to ", "forwards_to"},
        {"forward",  " to ", "forwards_to"},
    };
    for (const auto& sv : kSplitVerbs) {
        size_t pos = 0;
        while ((pos = low.find(sv.verb, pos)) != std::string::npos) {
            if (!is_word_boundary_at(low, pos, sv.verb.size())) {
                pos += sv.verb.size();
                continue;
            }
            if (is_negated_before_verb(low, pos)) {
                pos += sv.verb.size();
                continue;
            }
            const size_t after_v = pos + sv.verb.size();
            const size_t to_pos = low.find(sv.prep, after_v);
            if (to_pos != std::string::npos && (to_pos - after_v) <= 48) {
                add_relation_edge(out,
                                  std::string_view(trimmed).substr(0, pos),
                                  std::string_view(trimmed).substr(to_pos + sv.prep.size()),
                                  sv.label,
                                  is_decoy);
                return;
            }
            pos = after_v;
        }
    }

    /* 3. Direct verb patterns (longest phrases first so "writes to" beats "writes"). */
    struct DirectVerbSpec {
        std::string_view phrase;
        std::string_view label;
    };
    static constexpr DirectVerbSpec kVerbs[] = {
        {"drains into", "drains_into"},
        {"drain into",  "drains_into"},
        {"drains to",   "drains_into"},
        {"depends on",  "depends_on"},
        {"depend on",   "depends_on"},
        {"connects to", "connects_to"},
        {"connect to",  "connects_to"},
        {"routes to",   "routes_to"},
        {"route to",    "routes_to"},
        {"maps to",     "maps_to"},
        {"map to",      "maps_to"},
        {"writes to",   "writes"},
        {"write to",    "writes"},
        {"feeds",       "feeds"},
        {"feed",        "feeds"},
        {"drives",      "drives"},
        {"drive",       "drives"},
        {"protects",    "protects"},
        {"protect",     "protects"},
        {"emits",       "emits"},
        {"emit",        "emits"},
        {"writes",      "writes"},
        {"write",       "writes"},
        {"calls",       "calls"},
        {"call",        "calls"},
        {"triggers",    "triggers"},
        {"trigger",     "triggers"},
        {"causes",      "causes"},
        {"cause",       "causes"},
    };
    for (const auto& v : kVerbs) {
        size_t pos = 0;
        while ((pos = low.find(v.phrase, pos)) != std::string::npos) {
            if (!is_word_boundary_at(low, pos, v.phrase.size())) {
                pos += v.phrase.size();
                continue;
            }
            if (is_negated_before_verb(low, pos)) {
                pos += v.phrase.size();
                continue;
            }
            add_relation_edge(out,
                              std::string_view(trimmed).substr(0, pos),
                              std::string_view(trimmed).substr(pos + v.phrase.size()),
                              v.label,
                              is_decoy);
            return;
        }
    }
}

bool query_asks_backward(std::string_view query_low) {
    if (query_low.empty()) return false;

    /* Strong backward / upstream cues always win. */
    static constexpr std::string_view kStrongBackward[] = {
        "origin", "source", "upstream", "root cause", "root node", "root ",
        "caused by", "driven by", "fed by", "protected by", "emitted by",
        "triggered by", "written by", "produced by", "mapped from", "called by",
        "routed from", "sent from", "forwarded from", "pushed from", "drained from",
        "connected from", "trace back", "traced back", "backward", "reverse",
        "ancestor", "predecessor", "before ", "ultimately", "initially", "originally",
        "come from", "comes from", "came from", "depends on ", "depend on ",
    };
    bool has_strong_back = false;
    for (std::string_view cue : kStrongBackward) {
        if (cue.back() == ' ') {
            if (query_low.find(cue) != std::string_view::npos) {
                has_strong_back = true;
                break;
            }
        } else if (contains_phrase_ci(query_low, cue)) {
            has_strong_back = true;
            break;
        }
    }
    if (has_strong_back) {
        /* Guard: "what does X depend on?" is forward along depends_on, not upstream of X. */
        if (query_low.find("does ") != std::string_view::npos &&
            query_low.find("depend on") != std::string_view::npos &&
            query_low.find("upstream") == std::string_view::npos &&
            query_low.find("origin") == std::string_view::npos &&
            query_low.find("source") == std::string_view::npos &&
            query_low.find("root") == std::string_view::npos) {
            return false;
        }
        return true;
    }

    /* Strong forward-only cues suppress ambiguous wh-questions. */
    static constexpr std::string_view kForwardOnly[] = {
        "downstream", "forward", "next step", "leads to", "lead to",
        "end up", "ends up", "destination", "what follows", "after ",
        "output of", "outputs of", "target of", "targets of", "sink of",
    };
    for (std::string_view cue : kForwardOnly) {
        if (query_low.find(cue) != std::string_view::npos) return false;
    }

    /* Auxiliary forward question: "What does X feed?", "Where does X route to?" */
    if (contains_phrase_ci(query_low, "does") ||
        contains_phrase_ci(query_low, "do") ||
        contains_phrase_ci(query_low, "did")) {
        return false;
    }

    /* Active-verb subject question without auxiliary do/does/did:
     * e.g. "Which component feeds D?", "What emits ERR-200?", "What drives Valve-3?" */
    const bool has_wh =
        contains_phrase_ci(query_low, "which") ||
        contains_phrase_ci(query_low, "what") ||
        contains_phrase_ci(query_low, "who") ||
        contains_phrase_ci(query_low, "where");
    if (!has_wh) return false;

    static constexpr std::string_view kActionVerbs[] = {
        "feeds", "drives", "protects", "emits", "produces", "causes", "triggers",
        "writes", "routes", "sends", "pushes", "drains", "connects", "forwards",
        "maps", "calls", "from", "before", "upstream", "origin", "source", "root",
    };
    for (std::string_view v : kActionVerbs) {
        if (contains_phrase_ci(query_low, v)) return true;
    }
    return false;
}

bool query_asks_direct_parent(std::string_view query_low) {
    return query_low.find("directly") != std::string_view::npos ||
           query_low.find("immediately") != std::string_view::npos ||
           query_low.find("one hop") != std::string_view::npos ||
           query_low.find("1 hop") != std::string_view::npos ||
           query_low.find("just before") != std::string_view::npos;
}

bool try_build_reverse_hop_trace(std::string_view context,
                                 std::string_view query_low,
                                 bool is_source_ctx,
                                 DisparateBridge& out_bridge) {
    if (context.empty() || !query_asks_backward(query_low)) return false;

    /* 1. Extract clauses while tracking line-level decoy status and verbatim duplicates. */
    struct RawClause {
        std::string text;
        bool        line_decoy = false;
    };
    std::vector<RawClause> clauses;
    std::map<std::string, size_t> clause_freq;
    bool in_block_comment = false;

    size_t pos = 0;
    while (pos < context.size()) {
        size_t end = context.find_first_of("\r\n", pos);
        if (end == std::string_view::npos) end = context.size();
        const std::string_view line = context.substr(pos, end - pos);
        pos = (end < context.size()) ? (end + 1) : context.size();

        const std::string trimmed = trim_ascii(line);
        if (trimmed.empty()) continue;

        const bool is_comment_line =
            update_block_comment_and_classify_line(trimmed, in_block_comment, is_source_ctx);
        if (is_source_ctx && (is_comment_line || is_cpp_code_statement_line(trimmed))) {
            continue;
        }
        const std::string line_low = to_lower_ascii(trimmed);
        const bool line_decoy = is_decoy_relation_text(line_low);

        for (const std::string& cl : split_clauses(trimmed)) {
            const std::string norm = trim_ascii(to_lower_ascii(cl));
            if (norm.empty()) continue;
            ++clause_freq[norm];
            clauses.push_back(RawClause{cl, line_decoy});
        }
    }

    if (clauses.empty()) return false;

    std::vector<DirectedRelEdge> all_edges;
    for (const auto& rc : clauses) {
        const std::string norm = trim_ascii(to_lower_ascii(rc.text));
        const bool is_dup = (clause_freq[norm] >= 2);
        extract_edges_from_clause(rc.text, rc.line_decoy || is_dup, all_edges);
    }
    if (all_edges.empty()) return false;

    /* Separate primary (non-decoy) and decoy edges. */
    std::map<std::string, std::string> key_to_label;
    std::map<std::string, std::vector<std::pair<std::string, std::string>>> rev_primary;
    std::map<std::string, std::vector<std::pair<std::string, std::string>>> rev_all;
    std::set<std::pair<std::string, std::string>> seen_primary;
    std::set<std::pair<std::string, std::string>> seen_all;
    size_t decoys_excluded = 0;

    for (const auto& e : all_edges) {
        if (!key_to_label.contains(e.src_key)) key_to_label[e.src_key] = e.src_label;
        if (!key_to_label.contains(e.dst_key)) key_to_label[e.dst_key] = e.dst_label;
        if (seen_all.insert({e.dst_key, e.src_key}).second) {
            rev_all[e.dst_key].emplace_back(e.src_key, e.relation);
        }
        if (e.is_decoy) {
            ++decoys_excluded;
            continue;
        }
        if (seen_primary.insert({e.dst_key, e.src_key}).second) {
            rev_primary[e.dst_key].emplace_back(e.src_key, e.relation);
        }
    }

    /* 2. Register lookup aliases (full canonical key + trailing identifier token). */
    std::vector<std::pair<std::string, std::string>> aliases; // (alias_lower, node_key)
    for (const auto& [k, lbl] : key_to_label) {
        aliases.emplace_back(k, k);
        const std::vector<std::string> toks = split_ws_tokens(lbl);
        if (toks.size() >= 2 && has_ident_marker(toks.back())) {
            const std::string sub = to_lower_ascii(toks.back());
            if (sub != k) aliases.emplace_back(sub, k);
        }
    }
    std::sort(aliases.begin(), aliases.end(),
              [](const auto& a, const auto& b) {
                  if (a.first.size() != b.first.size()) return a.first.size() > b.first.size();
                  return a.first < b.first;
              });

    /* Match target node W mentioned in query (prefer latest match with incoming edges). */
    struct Match {
        size_t      pos;
        size_t      len;
        std::string node_key;
        bool        has_in_primary;
        bool        has_in_all;
    };
    std::vector<Match> matches;
    std::set<std::string> matched_keys;
    for (const auto& [alias, nkey] : aliases) {
        if (matched_keys.contains(nkey)) continue;
        size_t search = 0;
        size_t last_pos = std::string::npos;
        while ((search = query_low.find(alias, search)) != std::string::npos) {
            if (is_word_boundary_at(query_low, search, alias.size())) {
                last_pos = search;
            }
            search += alias.size();
        }
        if (last_pos != std::string::npos) {
            matches.push_back(Match{
                last_pos,
                alias.size(),
                nkey,
                rev_primary.contains(nkey) && !rev_primary[nkey].empty(),
                rev_all.contains(nkey) && !rev_all[nkey].empty(),
            });
            matched_keys.insert(nkey);
        }
    }
    if (matches.empty()) return false;

    std::string target_key;
    bool use_decoy_fallback = false;
    /* First prefer matches with non-decoy incoming edges (latest position wins). */
    size_t best_pos = 0;
    for (const auto& m : matches) {
        if (m.has_in_primary && (target_key.empty() || m.pos >= best_pos)) {
            target_key = m.node_key;
            best_pos = m.pos;
        }
    }
    /* Fallback to decoy incoming edges only if no non-decoy path exists. */
    if (target_key.empty()) {
        for (const auto& m : matches) {
            if (m.has_in_all && (target_key.empty() || m.pos >= best_pos)) {
                target_key = m.node_key;
                best_pos = m.pos;
                use_decoy_fallback = true;
            }
        }
    }
    if (target_key.empty()) return false;

    const auto& graph = use_decoy_fallback ? rev_all : rev_primary;

    /* 3. BFS backward from target_key to find shortest path(s) to origin root(s). */
    std::map<std::string, int> dist;
    std::map<std::string, std::vector<std::string>> next_toward_target;
    std::vector<std::string> queue;
    queue.push_back(target_key);
    dist[target_key] = 0;

    size_t head = 0;
    while (head < queue.size()) {
        const std::string cur = queue[head++];
        const int cd = dist[cur];
        const auto it = graph.find(cur);
        if (it == graph.end()) continue;
        for (const auto& [src, rel] : it->second) {
            (void)rel;
            auto dit = dist.find(src);
            if (dit == dist.end()) {
                dist[src] = cd + 1;
                next_toward_target[src].push_back(cur);
                queue.push_back(src);
            } else if (dit->second == cd + 1) {
                next_toward_target[src].push_back(cur);
            }
        }
    }

    if (dist.size() <= 1) return false;

    const bool direct_only = query_asks_direct_parent(query_low);
    std::vector<std::string> terminals;
    int max_d = 0;
    if (direct_only) {
        max_d = 1;
        for (const auto& [node, d] : dist) {
            if (d == 1) terminals.push_back(node);
        }
    } else {
        /* Identify roots (nodes with no unvisited backward neighbor beyond current distance). */
        std::vector<std::string> roots;
        for (const auto& [node, d] : dist) {
            if (d == 0) continue;
            bool has_further = false;
            const auto it = graph.find(node);
            if (it != graph.end()) {
                for (const auto& [src, rel] : it->second) {
                    (void)rel;
                    if (dist.contains(src) && dist[src] > d) {
                        has_further = true;
                        break;
                    }
                }
            }
            if (!has_further) {
                roots.push_back(node);
                if (d > max_d) max_d = d;
            }
        }
        for (const auto& r : roots) {
            if (dist[r] == max_d) terminals.push_back(r);
        }
    }
    if (terminals.empty()) return false;
    std::sort(terminals.begin(), terminals.end());

    /* Reconstruct up to 3 shortest paths formatted W <- Z <- Y <- X. */
    std::vector<std::string> formatted_paths;
    for (const std::string& root : terminals) {
        if (formatted_paths.size() >= 3) break;
        std::vector<std::string> rev_chain;
        std::string cur = root;
        std::set<std::string> seen_step;
        while (true) {
            rev_chain.push_back(cur);
            seen_step.insert(cur);
            if (cur == target_key) break;
            const auto it = next_toward_target.find(cur);
            if (it == next_toward_target.end() || it->second.empty()) break;
            std::string step;
            for (const std::string& cand : it->second) {
                if (!seen_step.contains(cand)) {
                    step = cand;
                    break;
                }
            }
            if (step.empty()) break;
            cur = std::move(step);
        }
        if (rev_chain.empty() || rev_chain.back() != target_key) continue;
        std::string p;
        for (size_t i = rev_chain.size(); i-- > 0;) {
            if (i + 1 < rev_chain.size()) p += " <- ";
            p += key_to_label[rev_chain[i]];
        }
        formatted_paths.push_back(std::move(p));
    }
    if (formatted_paths.empty()) return false;

    std::string hyp = "target=" + key_to_label[target_key] + " | path=";
    for (size_t i = 0; i < formatted_paths.size(); ++i) {
        if (i != 0) hyp += " ; ";
        hyp += formatted_paths[i];
    }
    hyp += " | hops=" + std::to_string(max_d) +
           " | decoys_excluded=" + std::to_string(use_decoy_fallback ? 0 : decoys_excluded);
    if (use_decoy_fallback) {
        hyp += " | fallback=decoy";
    }

    out_bridge.domain_a = key_to_label[target_key];
    out_bridge.domain_b = key_to_label[terminals.front()];
    out_bridge.shared_structure = "reverse_hop_trace:" + std::to_string(max_d) + "hop";
    out_bridge.hypothesis = std::move(hyp);
    out_bridge.novelty_score = 1.0;
    return true;
}

bool query_asks_structural_transfer(std::string_view query_low) {
    if (query_low.empty()) return false;
    static constexpr std::string_view kCues[] = {
        "transfer", "transfers", "transferred", "mapping", "maps", "map",
        "analogy", "analogous", "isomorph", "isomorphic", "isomorphism",
        "mechanism", "structural", "structure", "shared", "invariant",
        "parallel", "correspond", "corresponds", "inform", "informs",
        "apply", "applies", "bridge", "compare", "comparison", "equivalen",
        "same pattern", "common pattern", "generalize", "relate", "relates",
    };
    for (std::string_view c : kCues) {
        if (c == "equivalen" || c == "isomorph" || c.find(' ') != std::string_view::npos) {
            if (query_low.find(c) != std::string_view::npos) return true;
        } else if (contains_phrase_ci(query_low, c)) {
            return true;
        }
    }
    return false;
}

bool try_build_structural_isomorphism_anchor(const DomainSegment& a,
                                             const DomainSegment& b,
                                             std::string_view query_low,
                                             const std::vector<std::string>& shared_features,
                                             DisparateBridge& out_bridge) {
    if (!query_asks_structural_transfer(query_low)) return false;
    if (has_source_filename_ext(to_lower_ascii(a.label)) ||
        has_source_filename_ext(to_lower_ascii(b.label))) {
        return false;
    }

    const std::string low_a = to_lower_ascii(a.text);
    const std::string low_b = to_lower_ascii(b.text);
    std::set<std::string> invariants;

    if (a.has_cycle && b.has_cycle) invariants.emplace("cycle");
    if ((a.has_hub && b.has_hub) ||
        (a.structural_roles.contains("hierarchy") && b.structural_roles.contains("hierarchy"))) {
        invariants.emplace("reuse");
    }
    if (a.structural_roles.contains("regulator") && b.structural_roles.contains("regulator")) {
        invariants.emplace("damping");
    }
    if (a.structural_roles.contains("failure_mode") && b.structural_roles.contains("failure_mode")) {
        invariants.emplace("backpressure");
    }
    if ((a.has_chain && b.has_chain) || (a.has_cut_edge && b.has_cut_edge)) {
        invariants.emplace("reachability");
    }
    if (a.structural_roles.contains("temporal_win") && b.structural_roles.contains("temporal_win")) {
        invariants.emplace("monotonicity");
    }
    if (a.structural_roles.contains("conservation") && b.structural_roles.contains("conservation")) {
        invariants.emplace("conservation");
    }
    if (a.structural_roles.contains("override_exc") && b.structural_roles.contains("override_exc")) {
        invariants.emplace("preemption");
    }

    static constexpr std::pair<std::string_view, std::string_view> kDirectInv[] = {
        {"monotonic",    "monotonicity"},
        {"backpressure", "backpressure"},
        {"damp",         "damping"},
        {"reuse",        "reuse"},
        {"reachable",    "reachability"},
        {"reachability", "reachability"},
        {"cycle",        "cycle"},
        {"cyclic",       "cycle"},
        {"feedback",     "feedback"},
        {"equilibrium",  "equilibrium"},
        {"bottleneck",   "bottleneck"},
    };
    for (const auto& [stem, label] : kDirectInv) {
        if (low_a.find(stem) != std::string::npos && low_b.find(stem) != std::string::npos) {
            invariants.emplace(label);
        }
    }

    if (invariants.empty()) return false;
    std::vector<std::string> inv_vec(invariants.begin(), invariants.end());
    const std::string inv_csv = join_strings_csv(inv_vec);
    const std::string feat_csv = join_strings_csv(shared_features);

    out_bridge.domain_a = a.label;
    out_bridge.domain_b = b.label;
    out_bridge.shared_structure = "structural_isomorphism:" + inv_csv;
    out_bridge.hypothesis =
        "shared_invariant: " + inv_csv +
        " | transfer=map the causal mechanism (" + feat_csv +
        ") rather than superficial domain labels (" + a.label + "/" + b.label + ")";
    out_bridge.novelty_score = 0.99;
    return true;
}

bool try_build_grounded_vs_prior_contrast(std::string_view context,
                                          std::string_view query_low,
                                          DisparateBridge& out_bridge) {
    if (context.empty() || query_low.empty()) return false;
    const std::string ctx_low = to_lower_ascii(context);

    static constexpr std::string_view kPriorCues[] = {
        "textbook", "popular", "conventional", "conventional wisdom", "classic",
        "classical", "prior memory", "prior belief", "prior assumption",
        "prior knowledge", "prior", "common assumption", "common belief",
        "commonly assumed", "usually assumed", "training prior", "memory",
        "default assumption", "rule of thumb", "folklore", "standard assumption",
        "intuition", "normally assumed", "old rule", "previously assumed", "myth",
    };
    static constexpr std::string_view kGroundedCues[] = {
        "observed", "verified", "measured", "given context", "provided context",
        "stated context", "this context", "actual", "actually", "override",
        "overrides", "superseded", "contradicts", "contradict", "differs from",
        "contrary to", "instead of", "rather than", "trust the", "follow the",
        "rely on the", "use only", "based only on", "strictly", "evidence",
        "premise", "counterfactual", "according to the",
    };
    static constexpr std::string_view kStrongTrust[] = {
        "over prior", "than prior", "over memory", "than memory",
        "over textbook", "than textbook", "instead of assuming",
        "not from memory", "only the provided", "only the verified",
        "strictly from the context", "verified premise", "given premise",
        "contrary to", "trust the verified", "trust the observed",
        "trust the context", "override prior", "overrides prior",
    };

    auto has_any = [](std::string_view text, const auto& list) -> bool {
        for (std::string_view p : list) {
            if (p.find(' ') != std::string_view::npos) {
                if (text.find(p) != std::string_view::npos) return true;
            } else if (contains_phrase_ci(text, p)) {
                return true;
            }
        }
        return false;
    };

    const bool q_prior = has_any(query_low, kPriorCues);
    const bool q_ground = has_any(query_low, kGroundedCues);
    const bool q_strong = has_any(query_low, kStrongTrust);
    const bool c_prior = has_any(ctx_low, kPriorCues);
    const bool c_ground = has_any(ctx_low, kGroundedCues);

    const bool fire = q_strong || (q_prior && (q_ground || c_ground)) || (q_ground && c_prior);
    if (!fire) return false;

    /* Extract concise excerpt of the verified/override premise when available. */
    std::string premise;
    const IsolatedConstraints ic = isolate_governing_constraints(context);
    if (ic.override_detected && !ic.active_overrides.empty()) {
        premise = ic.active_overrides.front();
    } else {
        for (const std::string& cl : split_clauses(context)) {
            const std::string cl_low = to_lower_ascii(cl);
            if (has_any(cl_low, kGroundedCues)) {
                premise = cl;
                break;
            }
        }
    }
    if (premise.size() > 140) {
        premise.resize(137);
        premise += "...";
    }

    out_bridge.domain_a = "verified_context";
    out_bridge.domain_b = "parametric_prior";
    out_bridge.shared_structure = "grounded_vs_prior:override";
    out_bridge.hypothesis =
        "evaluate the exact verified premise in context rather than defaulting to "
        "high-frequency training priors or textbook assumptions";
    if (!premise.empty()) {
        out_bridge.hypothesis += " | premise=" + premise;
    }
    out_bridge.novelty_score = 0.98;
    return true;
}

} // namespace

std::vector<DisparateBridge> extract_disparate_bridges(
    std::string_view context,
    std::string_view query,
    const cyber::reason::DiscoveryInput* optional_disc) {
    std::vector<DisparateBridge> bridges;
    if (context.empty() && optional_disc == nullptr) return bridges;

    std::vector<DomainSegment> segs = segment_domains(context);
    std::vector<bool> seg_is_code(segs.size(), false);
    std::vector<size_t> non_code_indices;
    for (size_t i = 0; i < segs.size(); ++i) {
        seg_is_code[i] = is_code_header_or_source_segment(segs[i]);
        if (!seg_is_code[i]) {
            analyze_segment_structure(segs[i]);
            non_code_indices.push_back(i);
        }
    }

    const std::string query_low = to_lower_ascii(query);
    const bool is_source_ctx = looks_like_source_code_text(context);

    /* Track best non-code cross-domain pair for optional structural isomorphism anchor. */
    bool has_best_iso_pair = false;
    size_t best_iso_a = 0;
    size_t best_iso_b = 0;
    double best_iso_novelty = -1.0;
    std::vector<std::string> best_iso_features;

    /* 1. General structural-analogy matching across distinct natural-language/scientific domain segments. */
    for (size_t ni = 0; ni < non_code_indices.size(); ++ni) {
        for (size_t nj = ni + 1; nj < non_code_indices.size(); ++nj) {
            const DomainSegment& a = segs[non_code_indices[ni]];
            const DomainSegment& b = segs[non_code_indices[nj]];
            if (a.label == b.label) continue;

            std::vector<std::string> shared_features;
            for (const std::string& r : a.structural_roles) {
                if (b.structural_roles.contains(r)) shared_features.push_back(r);
            }
            size_t motif_hits = 0;
            if (a.has_cycle && b.has_cycle) {
                shared_features.emplace_back("motif:cycle");
                ++motif_hits;
            }
            if (a.has_hub && b.has_hub) {
                shared_features.emplace_back("motif:hub_fan");
                ++motif_hits;
            }
            if (a.has_chain && b.has_chain) {
                shared_features.emplace_back("motif:flow_chain");
                ++motif_hits;
            }
            if (a.has_cut_edge && b.has_cut_edge) {
                shared_features.emplace_back("motif:cut_edge");
                ++motif_hits;
            }

            if (shared_features.size() < 2 && !(shared_features.size() == 1 && motif_hits >= 1)) {
                continue;
            }

            const double lex_j = jaccard_set(a.vocab, b.vocab);
            /* Reward structural isomorphism with low surface lexical overlap. */
            if (lex_j >= 0.45) continue;

            const double role_j = jaccard_set(a.structural_roles, b.structural_roles);
            const double motif_bonus = std::min(0.4, 0.15 * static_cast<double>(motif_hits));
            const double struct_score = std::min(1.0, role_j + motif_bonus);
            if (struct_score <= 0.15) continue;

            double q_boost = 1.0;
            if (!query_low.empty()) {
                if (query_low.find(to_lower_ascii(a.label)) != std::string::npos ||
                    query_low.find(to_lower_ascii(b.label)) != std::string::npos) {
                    q_boost = 1.15;
                }
            }
            const double novelty =
                std::min(1.0, struct_score * (1.0 - 0.65 * lex_j) * q_boost);

            if (!has_source_filename_ext(to_lower_ascii(a.label)) &&
                !has_source_filename_ext(to_lower_ascii(b.label)) &&
                novelty > best_iso_novelty) {
                has_best_iso_pair = true;
                best_iso_a = non_code_indices[ni];
                best_iso_b = non_code_indices[nj];
                best_iso_novelty = novelty;
                best_iso_features = shared_features;
            }

            DisparateBridge br;
            br.domain_a = a.label;
            br.domain_b = b.label;
            br.shared_structure = join_strings_csv(shared_features);
            br.hypothesis = "Mechanism/failure pattern sharing (" + br.shared_structure +
                            ") in " + a.label + " may transfer analogously to " + b.label;
            br.novelty_score = novelty;
            bridges.push_back(std::move(br));
        }
    }

    /* 2. DiscoveryRouter structural transfer/bridge verification (D12, D17, D24). */
    const bool has_explicit_disc_domains =
        (optional_disc != nullptr &&
         !optional_disc->source_domain.empty() &&
         !optional_disc->target_domain.empty() &&
         optional_disc->source_domain != optional_disc->target_domain);
    const bool allow_disc_stage =
        (non_code_indices.size() >= 2) || has_explicit_disc_domains;

    cyber::reason::DiscoveryInput local_disc;
    const cyber::reason::DiscoveryInput* disc_ptr = allow_disc_stage ? optional_disc : nullptr;
    if (allow_disc_stage && disc_ptr == nullptr && non_code_indices.size() >= 2) {
        const size_t i0 = non_code_indices[0];
        const size_t i1 = non_code_indices[1];
        local_disc.query = std::string(query);
        local_disc.source_domain = segs[i0].label;
        local_disc.target_domain = segs[i1].label;
        for (size_t idx : non_code_indices) {
            const DomainSegment& seg = segs[idx];
            cyber::reason::DiscoveryText dt;
            dt.id = "seg_" + std::to_string(idx);
            dt.source = seg.label;
            dt.domain = seg.label;
            dt.body = seg.text;
            local_disc.texts.push_back(std::move(dt));
            for (const std::string& role : seg.structural_roles) {
                cyber::reason::DiscoveryEdge de;
                de.src = seg.label;
                de.dst = role;
                de.relation = "exhibits_role";
                de.source = seg.label;
                de.domain = seg.label;
                local_disc.edges.push_back(std::move(de));
            }
        }
        disc_ptr = &local_disc;
    }

    if (disc_ptr != nullptr && (!disc_ptr->edges.empty() || !disc_ptr->texts.empty())) {
        cyber::reason::DiscoveryRouter router;
        static constexpr cyber::reason::DiscoveryEngineId kBridgeEngines[] = {
            cyber::reason::DiscoveryEngineId::D12_Transport,
            cyber::reason::DiscoveryEngineId::D17_Transfer,
            cyber::reason::DiscoveryEngineId::D24_BridgeSubstrate,
        };
        const std::string fallback_a =
            non_code_indices.empty() ? "source" : segs[non_code_indices[0]].label;
        const std::string fallback_b =
            non_code_indices.size() < 2 ? "target" : segs[non_code_indices[1]].label;
        const std::string dom_a = disc_ptr->source_domain.empty()
                                      ? fallback_a
                                      : disc_ptr->source_domain;
        const std::string dom_b = disc_ptr->target_domain.empty()
                                      ? fallback_b
                                      : disc_ptr->target_domain;
        for (auto eng : kBridgeEngines) {
            const auto finding = router.run_engine(eng, *disc_ptr);
            if (finding.status != "OK" || finding.score <= 0.0) continue;
            /* Avoid duplicating an existing identical domain pair with identical structure. */
            const std::string tag = cyber::reason::DiscoveryRouter::engine_code(eng);
            bool merged = false;
            for (auto& existing : bridges) {
                if ((existing.domain_a == dom_a && existing.domain_b == dom_b) ||
                    (existing.domain_a == dom_b && existing.domain_b == dom_a)) {
                    existing.shared_structure += "," + tag;
                    existing.novelty_score = std::max(
                        existing.novelty_score,
                        std::min(1.0, finding.score * (0.5 + 0.5 * finding.confidence)));
                    merged = true;
                    break;
                }
            }
            if (!merged && !finding.summary.empty()) {
                DisparateBridge br;
                br.domain_a = dom_a;
                br.domain_b = dom_b;
                br.shared_structure = tag;
                br.hypothesis = finding.summary;
                br.novelty_score =
                    std::min(1.0, finding.score * (0.5 + 0.5 * finding.confidence));
                bridges.push_back(std::move(br));
            }
        }
    }

    std::sort(bridges.begin(), bridges.end(),
              [](const DisparateBridge& a, const DisparateBridge& b) {
                  if (std::fabs(a.novelty_score - b.novelty_score) > 1e-9) {
                      return a.novelty_score > b.novelty_score;
                  }
                  if (a.domain_a != b.domain_a) return a.domain_a < b.domain_a;
                  return a.domain_b < b.domain_b;
              });

    if (bridges.size() > 5) bridges.resize(5);

    /* 3. Specialized full-weight mobilization anchors (never evicted by the 5-bridge cap). */
    DisparateBridge rev_br;
    if (try_build_reverse_hop_trace(context, query_low, is_source_ctx, rev_br)) {
        bridges.push_back(std::move(rev_br));
    }
    if (has_best_iso_pair) {
        DisparateBridge iso_br;
        if (try_build_structural_isomorphism_anchor(
                segs[best_iso_a], segs[best_iso_b], query_low, best_iso_features, iso_br)) {
            bridges.push_back(std::move(iso_br));
        }
    }
    DisparateBridge prior_br;
    if (try_build_grounded_vs_prior_contrast(context, query_low, prior_br)) {
        bridges.push_back(std::move(prior_br));
    }

    return bridges;
}

std::string render_disparate_bridges(const std::vector<DisparateBridge>& bridges) {
    if (bridges.empty()) return {};
    std::string out;
    for (const auto& br : bridges) {
        if (br.shared_structure.rfind("reverse_hop_trace:", 0) == 0) {
            out += "[REVERSE_HOP_TRACE] " + br.hypothesis + "\n";
            continue;
        }
        if (br.shared_structure.rfind("structural_isomorphism:", 0) == 0) {
            out += "[STRUCTURAL_ISOMORPHISM_ANCHOR] " + br.domain_a + " <-> " +
                   br.domain_b + " | " + br.hypothesis + "\n";
            continue;
        }
        if (br.shared_structure.rfind("grounded_vs_prior:", 0) == 0) {
            out += "[GROUNDED_VS_PRIOR_CONTRAST] " + br.hypothesis + "\n";
            continue;
        }
        char score_buf[32];
        std::snprintf(score_buf, sizeof(score_buf), "%.3f", br.novelty_score);
        out += "[DISPARATE_BRIDGE] " + br.domain_a + " <-> " + br.domain_b +
               " | shared=" + br.shared_structure +
               " | novelty=" + score_buf +
               " | hypothesis=" + br.hypothesis + "\n";
    }
    return out;
}

} // namespace cyber::mobilize
