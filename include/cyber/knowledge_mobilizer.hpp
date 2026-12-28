#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::reason {
struct DiscoveryInput;
}

namespace cyber::mobilize {

/* ============================================================================
 * 1. 8-class Knowledge Failure Taxonomy & Deterministic Counter-Mechanism Planner
 * ========================================================================== */

enum class FailureClass : uint8_t {
    RetrievalMiss               = 0,
    ModeCollapse                = 1,
    ImplicitConstraintBlindness = 2,
    NegationTrap                = 3,
    RecencyStaleness            = 4,
    CrossSourceConflict         = 5,
    ParametricOverconfidence    = 6,
    ReasoningDrift              = 7,
    Count                       = 8,
};

const char* failure_class_name(FailureClass fc) noexcept;

struct VerbalizedSamplingSpec {
    bool                     enabled           = false;
    uint32_t                 k_slots           = 0;
    double                   min_orthogonality = 0.0;
    std::vector<std::string> slot_prompts;
};

struct ProbePromptSpec {
    bool        enabled = false;
    std::string condition_isolation_prompt;
    std::string counterfactual_prompt;
    std::string negation_probe_prompt;
};

struct CodaConfig {
    bool   enabled               = false;
    bool   local_logit_contrast  = false;
    bool   cloud_two_pass_parity = false;
    double alpha                 = 0.5;
};

struct TriangulationRequest {
    bool required                   = false;
    bool include_web                = true;
    bool include_workspace_kg       = true;
    bool include_bitemporal_episodic = true;
    bool include_parametric         = true;
};

struct MobilizationPlan {
    FailureClass           failure_class    = FailureClass::RetrievalMiss;
    VerbalizedSamplingSpec verbalized_sampling;
    ProbePromptSpec        probes;
    CodaConfig             coda;
    TriangulationRequest   triangulation;
    bool                   is_local_backend = false;
    std::string            rationale;
};

MobilizationPlan plan_mobilization(FailureClass fc,
                                   std::string_view claim,
                                   bool is_local_backend = false,
                                   uint32_t k_slots = 4);

/* ============================================================================
 * 2. 4-Way Triangulation & ContextConflict Classifier
 * ========================================================================== */

enum class EvidenceSourceKind : uint8_t {
    Web                = 0,
    WorkspaceKG        = 1,
    BiTemporalEpisodic = 2,
    Parametric         = 3,
};

const char* evidence_source_name(EvidenceSourceKind s) noexcept;

enum class ConflictKind : uint8_t {
    None        = 0,
    Factual     = 1,
    Temporal    = 2,
    Perspective = 3,
};

const char* conflict_kind_name(ConflictKind c) noexcept;

struct TriangulatedClaim {
    EvidenceSourceKind source                  = EvidenceSourceKind::Parametric;
    std::string        claim_key;
    std::string        value;
    std::string        perspective;
    uint64_t           t_valid_from            = 0;
    uint64_t           t_valid_to              = 0; // 0 = open-ended
    bool               verifiable_ground_truth = false;
    double             confidence              = 0.5;
};

struct ContextConflict {
    std::string        claim_key;
    ConflictKind       kind          = ConflictKind::None;
    EvidenceSourceKind source_a      = EvidenceSourceKind::Web;
    EvidenceSourceKind source_b      = EvidenceSourceKind::Parametric;
    std::string        value_a;
    std::string        value_b;
    std::string        winner_value;
    EvidenceSourceKind winner_source = EvidenceSourceKind::WorkspaceKG;
    std::string        reason;
};

struct TriangulationReport {
    std::string                  claim_key;
    uint32_t                     sources_present  = 0;
    uint32_t                     sources_agreeing = 0;
    std::vector<ContextConflict> conflicts;
    bool                         consensus        = false;
    std::string                  resolved_value;
    EvidenceSourceKind           resolved_source  = EvidenceSourceKind::Parametric;
    std::string                  nodata;
};

/* Resolves conflicts using t_valid timestamps first, verifiable ground truth
 * second, non-parametric evidence third, and confidence/authority last. */
TriangulationReport triangulate_evidence(
    std::string_view claim_key,
    const std::vector<TriangulatedClaim>& claims);

/* ============================================================================
 * 3. Typed EvidencePacket / AnswerContract red-defect closure validator
 *    (ported from syntergic answer_contract.h)
 * ========================================================================== */

inline constexpr uint32_t kAnswerContractAbiMajor = 1u;
inline constexpr uint32_t kAnswerContractAbiMinor = 0u;
inline constexpr int32_t  kSupportFloorPpm        = 500000;

enum class ContractMode : uint8_t {
    Off        = 0,
    Structured = 1,
};
const char* contract_mode_name(ContractMode m) noexcept;

enum class Rights : uint8_t {
    Unknown      = 0,
    Permissive   = 1,
    ResearchOnly = 2,
    Denied       = 3,
};
const char* rights_name(Rights r) noexcept;
Rights rights_parse(std::string_view s) noexcept;

enum class Freshness : uint8_t {
    Unknown = 0,
    Current = 1,
    Stale   = 2,
};
const char* freshness_name(Freshness f) noexcept;

struct EvidenceSpan {
    std::string source;
    std::string text;
    bool        has_offsets     = false;
    uint64_t    lo              = 0;
    uint64_t    len             = 0;
    std::string entity;
    std::string time;
    int32_t     uncertainty_ppm = -1;
    Rights      rights          = Rights::Unknown;
    Freshness   freshness       = Freshness::Unknown;
};

struct PackStats {
    int offered      = 0;
    int packed       = 0;
    int dropped      = 0;
    int bytes_used   = 0;
    int budget_bytes = 0;
    int exhaust      = 0;
};

struct EvidencePacket {
    ContractMode              mode         = ContractMode::Off;
    int                       budget_bytes = 0;
    int                       bytes_used   = 0;
    int                       store_bytes  = 0;
    std::string               ask;
    std::string               ask_entity;
    std::vector<EvidenceSpan> spans;
    PackStats                 stats;
    std::string               flat;
    std::string               digest;
};

enum class Constraint : uint8_t {
    None        = 0,
    Form        = 1,
    Claim       = 2,
    Computation = 3,
};
const char* constraint_name(Constraint c) noexcept;

struct Candidate {
    std::string      text;
    Constraint       constraint           = Constraint::None;
    std::vector<int> used_spans;
    std::string      computation;
    int              profile_bytes_spent  = 0;
    int              profile_bytes_budget = 0;
    std::string      profile              = "balanced";
    int              work_ops             = 0;
    std::string      digest;
};

enum class VState : uint8_t {
    None          = 0,
    Supported     = 1,
    Unsupported   = 2,
    Contradicted  = 3,
    Stale         = 4,
    Unverifiable  = 5,
};
const char* vstate_name(VState s) noexcept;

struct Verdict {
    VState           state        = VState::None;
    std::string      check;
    std::string      where;
    std::vector<int> evidence;
    int              legs_run     = 0;
    int              legs_held    = 0;
    int              legs_unknown = 0;
    std::string      reason;
    std::string      digest;
};

using CheckFn = VState (*)(const char* ask, size_t ask_n,
                           const char* span, size_t span_n,
                           void* self,
                           std::string* check,
                           std::string* reason,
                           std::string* where);

struct Answer {
    Candidate   candidate;
    Verdict     verdict;
    std::string family = "refuse";
    std::string token;
    std::string digest;
};

enum class Defect : uint16_t {
    None                       = 0,

    PacketNoProvenance         = 1,
    PacketNoOffsets            = 2,
    PacketOverBudget           = 3,
    PacketLostSpan             = 4,
    PacketSpanSha              = 5,
    PacketOffWithSpans         = 6,

    CandEmpty                  = 10,
    CandNoConstraint           = 11,
    CandClaimNoEvidence        = 12,
    CandOverProfileBudget      = 13,
    CandSpanIndex              = 14,
    CandComputationUnnamed     = 15,

    VerdictNoCheck             = 20,
    VerdictNoWhere             = 21,
    VerdictNoEvidence          = 22,
    VerdictSupportedUnchecked  = 23,
    VerdictEvidenceIndex       = 24,
    VerdictUnverifiableNoReason = 25,

    AnswerNoVerdict            = 30,
    AnswerNoCandidate          = 31,
    AnswerVerdictMismatch      = 32,
    RefusalUnclassified        = 33,
};

const char* defect_name(Defect d) noexcept;
bool defect_is_red(Defect d) noexcept;

std::string render_record(int index, const EvidenceSpan& s);
std::string digest_of_packet(const EvidencePacket& p);
std::string digest_of_answer(const Answer& a);

EvidencePacket pack_evidence(ContractMode mode,
                             int budget_bytes,
                             const std::vector<EvidenceSpan>& offered,
                             const std::string& ask,
                             const std::string& ask_entity,
                             const std::string& flat_bytes = {});
std::string render_evidence_packet(const EvidencePacket& p);

Defect check_packet(const EvidencePacket& p, std::string* why = nullptr);
Defect check_candidate(const Candidate& c, const EvidencePacket& p, std::string* why = nullptr);
Defect check_verdict(const Verdict& v, const EvidencePacket& p, std::string* why = nullptr);
Defect close_answer(const Answer& a, const EvidencePacket& p, std::string* why = nullptr);

Verdict decide_verdict(const Candidate& c, const EvidencePacket& p, CheckFn fn, void* self = nullptr);

/* ============================================================================
 * 4. Calibrated Multi-Signal Abstention Gate
 *    (ported from syntergic abstain.h)
 * ========================================================================== */

inline constexpr uint32_t kAbstainAbiVersion = 2u;

enum class AbstainReason : uint8_t {
    Admit         = 0,
    NoCitation    = 1,
    LowConfidence = 2,
    LowMargin     = 3,
    Null          = 4,
};

struct AbstainInput {
    bool   answered      = false;
    bool   has_citation  = false;
    bool   profile_cites = false;
    bool   exact         = false;
    double conf_cal      = 0.0;
    double p_margin      = 0.0;
    double ret_margin    = 0.0;
};

struct AbstainParams {
    double tau_conf       = 0.35;
    double tau_margin     = 0.0;
    double tau_ret_margin = 0.0;
};

struct AbstainOutput {
    bool          admit  = false;
    AbstainReason reason = AbstainReason::Null;
    double        score  = 0.0;
    const char*   name   = "null";
};

const AbstainParams& default_abstain_params() noexcept;

/* Returns 0 on success, 2 on null in/out (fail-closed). */
int decide_abstain(const AbstainInput* in,
                   const AbstainParams* params,
                   AbstainOutput* out) noexcept;

const char* abstain_reason_name(AbstainReason reason) noexcept;
const char* abstain_refusal_text(AbstainReason reason) noexcept;
const char* abstain_class(AbstainReason reason) noexcept;
const char* abstain_gap(AbstainReason reason) noexcept;
std::string abstain_refusal_token(AbstainReason reason,
                                  std::string_view evidence_receipt = {});

/* ============================================================================
 * 5. Governing Constraint Isolation & Compact Zone-C Rendering
 * ========================================================================== */

struct IsolatedConstraints {
    std::vector<std::string> active_overrides;
    std::vector<std::string> state_facts;
    std::vector<std::string> suppressed_defaults;
    bool override_detected = false;
};

IsolatedConstraints isolate_governing_constraints(std::string_view raw_text);
std::string render_compact_constraints(const IsolatedConstraints& ic);

/* ============================================================================
 * 6. Disparate Cross-Domain Knowledge Mobilizer
 * ========================================================================== */

struct DisparateBridge {
    std::string domain_a;
    std::string domain_b;
    std::string shared_structure;
    std::string hypothesis;
    double      novelty_score = 0.0;
};

/* Extracts non-obvious structural/relational analogies connecting distinct
 * domains, sections, or files with low surface lexical overlap. Optionally
 * incorporates DiscoveryRouter (D12_Transport, D17_Transfer,
 * D24_BridgeSubstrate) when `optional_disc` is provided or constructible. */
std::vector<DisparateBridge> extract_disparate_bridges(
    std::string_view context,
    std::string_view query,
    const cyber::reason::DiscoveryInput* optional_disc = nullptr);

/* Renders concise [DISPARATE_BRIDGE] bullets suitable for Zone-C injection. */
std::string render_disparate_bridges(const std::vector<DisparateBridge>& bridges);

} // namespace cyber::mobilize
