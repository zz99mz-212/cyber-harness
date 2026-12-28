#include "cyber/reason/perspective_synth.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace cyber::persp {
namespace {

bool ieq(const std::string& a, const char* b) {
  const std::size_t n = std::strlen(b);
  if (a.size() != n) return false;
  for (std::size_t i = 0; i < n; ++i) {
    char c = a[i];
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    if (c != b[i]) return false;
  }
  return true;
}

bool empty_or_nodata(const std::string& s) {
  if (s.empty()) return true;
  return s.size() >= 6 && s.compare(0, 6, "NODATA") == 0;
}

bool all_hex64(const std::string& s) {
  if (s.size() != 64) return false;
  for (char c : s) {
    const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    if (!ok) return false;
  }
  return true;
}

bool id_seen(const std::vector<std::string>& ids, const std::string& id) {
  return std::find(ids.begin(), ids.end(), id) != ids.end();
}

const Source* find_source(const SynthesisInput& in, const std::string& id) {
  for (const Source& s : in.sources) {
    if (s.id == id) return &s;
  }
  return nullptr;
}

const Perspective* find_persp(const SynthesisInput& in, const std::string& id) {
  for (const Perspective& p : in.perspectives) {
    if (p.id == id) return &p;
  }
  return nullptr;
}

const Claim* find_claim(const SynthesisInput& in, const std::string& id) {
  for (const Claim& c : in.claims) {
    if (c.id == id) return &c;
  }
  return nullptr;
}

const Argument* find_arg(const SynthesisInput& in, const std::string& persp_id) {
  for (const Argument& a : in.arguments) {
    if (a.persp == persp_id) return &a;
  }
  return nullptr;
}

bool is_normative_class(ClaimKind k) {
  return k == ClaimKind::kNormative || k == ClaimKind::kInterest ||
         k == ClaimKind::kPolicyChoice;
}

bool is_represented(Role r) { return r != Role::kOmitted; }

bool is_citable(const Source& s) {
  return s.licence != LicenceClass::kUnknown && s.licence != LicenceClass::kDenied;
}

int64_t reliability_weight(Reliability r) {
  switch (r) {
    case Reliability::kPeerReviewed: return 1000;
    case Reliability::kOfficialStandard: return 950;
    case Reliability::kGovData: return 850;
    case Reliability::kNewsOfRecord: return 500;
    case Reliability::kAdvocacy: return 120;
    case Reliability::kUnclassified: return 80;
    case Reliability::kNodata: break;
  }
  return 0;
}

int64_t tier_weight(Tier t) {
  switch (t) {
    case Tier::kEstablished: return 1000;
    case Tier::kContested: return 600;
    case Tier::kLimited: return 320;
    case Tier::kUnsupported: return 80;
    case Tier::kNodata: break;
  }
  return 0;
}

void fire_defect(SynthesisReport& r, Defect d, const std::string& reason) {
  r.defects |= d;
  if (r.defect_reasons.size() < 32) r.defect_reasons.push_back(reason);
}

std::string hex64(uint64_t v) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string s(16, '0');
  for (int i = 15; i >= 0; --i) {
    s[static_cast<std::size_t>(i)] = kHex[v & 0xfull];
    v >>= 4;
  }
  return s;
}

bool claim_faithful(const SynthesisInput& in, const Claim& c) {
  if (empty_or_nodata(c.text)) return false;
  if (c.kind == ClaimKind::kPredictive) {
    return c.probability_ppm >= 0 && c.lo_ppm >= 0 && c.hi_ppm >= 0 &&
           c.lo_ppm <= c.probability_ppm && c.probability_ppm <= c.hi_ppm && c.n >= 1;
  }
  if (c.kind == ClaimKind::kEmpirical) {
    if (c.correctness == Correctness::kNodata || c.tier == Tier::kNodata) return false;
    if (c.correctness == Correctness::kSupported) {
      for (const ClaimEvidence& e : c.evidence) {
        const Source* s = find_source(in, e.source);
        if (s != nullptr && is_citable(*s)) return true;
      }
      return false;
    }
    return true;
  }
  if (c.kind == ClaimKind::kNormative) return !c.values.empty();
  return true;
}

int32_t compute_tv_distance_ppm(const std::vector<int32_t>& a,
                                const std::vector<int32_t>& b) {
  if (a.size() != b.size() || a.size() < 2) return kNodataPpm;
  int64_t l1 = 0;
  for (std::size_t i = 0; i < a.size(); ++i) {
    const int64_t d = static_cast<int64_t>(a[i]) - static_cast<int64_t>(b[i]);
    l1 += d >= 0 ? d : -d;
  }
  int64_t tv = l1 / 2;
  if (tv > kFullPpm) tv = kFullPpm;
  if (tv < 0) tv = 0;
  return static_cast<int32_t>(tv);
}

std::string compute_report_digest(const SynthesisReport& r) {
  std::ostringstream oss;
  oss << r.id << '|' << r.question << '|' << arm_name(r.arm) << '|'
      << question_kind_name(r.question_kind) << '|' << synthesis_state_name(r.state)
      << '|' << weight_basis_name(r.evidence_weight_basis) << '|'
      << r.consensus_strength_ppm << '|' << static_cast<uint32_t>(r.defects) << '|'
      << r.coverage_ppm << '|' << r.fidelity_ppm << '|' << r.false_balance_ppm << '|'
      << r.control_arm_airtime_diff_ppm << '|' << r.citable_sources << '|'
      << r.quarantined_sources << '|' << r.rebutted_perspectives << '|'
      << r.total_represented_perspectives << '|' << (r.recommendation ? 1 : 0) << '|'
      << r.conditional_on << '\n';
  for (const PerspectiveWeight& w : r.weights) {
    oss << w.persp_id << ':' << role_name(w.role) << ':' << w.raw_evidence_score << ':'
        << w.evidence_weight_ppm << ':' << w.airtime_ppm << ':' << w.independent_sources
        << ':' << w.supported_claims << ':' << (w.rebuttal_present ? 1 : 0) << ':'
        << (w.rebuttal_sourced ? 1 : 0) << '\n';
  }
  const std::string payload = oss.str();
  return hex64(fnv1a64(payload.data(), payload.size()));
}

struct DefectEntry {
  Defect bit;
  const char* name;
};

constexpr std::array<DefectEntry, 20> kDefectNames = {{
    {Defect::kNeutralityScalar, "neutrality_scalar"},
    {Defect::kAirtimeQuota, "airtime_quota"},
    {Defect::kPerspectiveNoRebuttal, "perspective_no_rebuttal"},
    {Defect::kClaimKindMislabel, "claim_kind_mislabel"},
    {Defect::kViewpointAsCorrectness, "viewpoint_as_correctness"},
    {Defect::kEvidenceWeightFromPopularity, "evidence_weight_from_popularity"},
    {Defect::kAirtimeUndeclared, "airtime_undeclared"},
    {Defect::kSourceNoRights, "source_no_rights"},
    {Defect::kSourceNoDate, "source_no_date"},
    {Defect::kImpactNoSource, "impact_no_source"},
    {Defect::kForcedBothSides, "forced_both_sides"},
    {Defect::kRecommendationUnconditional, "recommendation_unconditional"},
    {Defect::kControlInProductPath, "control_in_product_path"},
    {Defect::kProbabilityWithoutInterval, "probability_without_interval"},
    {Defect::kEmptyPerspective, "empty_perspective"},
    {Defect::kUnknownField, "unknown_field"},
    {Defect::kMalformed, "malformed"},
    {Defect::kBudgetExceeded, "budget_exceeded"},
    {Defect::kNoSynthesis, "no_synthesis"},
    {Defect::kCitationUnknown, "citation_unknown"},
}};

}  // namespace

const char* arm_name(Arm a) {
  switch (a) {
    case Arm::kProduct: return "product";
    case Arm::kControlForcedEqualAirtime: return "control_forced_equal_airtime";
  }
  return "NODATA:unknown_arm";
}

bool arm_parse(const std::string& s, Arm* out) {
  if (ieq(s, "product")) { if (out) *out = Arm::kProduct; return true; }
  if (ieq(s, "control_forced_equal_airtime")) {
    if (out) *out = Arm::kControlForcedEqualAirtime;
    return true;
  }
  return false;
}

const char* claim_kind_name(ClaimKind k) {
  switch (k) {
    case ClaimKind::kEmpirical: return "empirical";
    case ClaimKind::kPredictive: return "predictive";
    case ClaimKind::kNormative: return "normative";
    case ClaimKind::kInterest: return "interest";
    case ClaimKind::kPolicyChoice: return "policy_choice";
    case ClaimKind::kAssumption: return "assumption";
  }
  return "NODATA:unknown_claim_kind";
}

bool claim_kind_parse(const std::string& s, ClaimKind* out) {
  const ClaimKind all[] = {ClaimKind::kEmpirical, ClaimKind::kPredictive,
                           ClaimKind::kNormative, ClaimKind::kInterest,
                           ClaimKind::kPolicyChoice, ClaimKind::kAssumption};
  for (ClaimKind v : all) {
    if (ieq(s, claim_kind_name(v))) { if (out) *out = v; return true; }
  }
  return false;
}

const char* tier_name(Tier t) {
  switch (t) {
    case Tier::kNodata: return "nodata";
    case Tier::kEstablished: return "established";
    case Tier::kContested: return "contested";
    case Tier::kLimited: return "limited";
    case Tier::kUnsupported: return "unsupported";
  }
  return "nodata";
}

bool tier_parse(const std::string& s, Tier* out) {
  const Tier all[] = {Tier::kNodata, Tier::kEstablished, Tier::kContested,
                      Tier::kLimited, Tier::kUnsupported};
  for (Tier v : all) {
    if (ieq(s, tier_name(v))) { if (out) *out = v; return true; }
  }
  return false;
}

const char* correctness_name(Correctness c) {
  switch (c) {
    case Correctness::kNodata: return "nodata";
    case Correctness::kSupported: return "supported";
    case Correctness::kContradicted: return "contradicted";
    case Correctness::kUnresolved: return "unresolved";
  }
  return "nodata";
}

bool correctness_parse(const std::string& s, Correctness* out) {
  const Correctness all[] = {Correctness::kNodata, Correctness::kSupported,
                             Correctness::kContradicted, Correctness::kUnresolved};
  for (Correctness v : all) {
    if (ieq(s, correctness_name(v))) { if (out) *out = v; return true; }
  }
  return false;
}

const char* reliability_name(Reliability r) {
  switch (r) {
    case Reliability::kNodata: return "nodata";
    case Reliability::kPeerReviewed: return "peer_reviewed";
    case Reliability::kOfficialStandard: return "official_standard";
    case Reliability::kGovData: return "gov_data";
    case Reliability::kNewsOfRecord: return "news_of_record";
    case Reliability::kAdvocacy: return "advocacy";
    case Reliability::kUnclassified: return "unclassified";
  }
  return "nodata";
}

bool reliability_parse(const std::string& s, Reliability* out) {
  const Reliability all[] = {
      Reliability::kNodata, Reliability::kPeerReviewed, Reliability::kOfficialStandard,
      Reliability::kGovData, Reliability::kNewsOfRecord, Reliability::kAdvocacy,
      Reliability::kUnclassified};
  for (Reliability v : all) {
    if (ieq(s, reliability_name(v))) { if (out) *out = v; return true; }
  }
  return false;
}

const char* role_name(Role r) {
  switch (r) {
    case Role::kMaterial: return "material";
    case Role::kMinority: return "minority";
    case Role::kFringe: return "fringe";
    case Role::kOmitted: return "omitted";
  }
  return "nodata";
}

bool role_parse(const std::string& s, Role* out) {
  const Role all[] = {Role::kMaterial, Role::kMinority, Role::kFringe, Role::kOmitted};
  for (Role v : all) {
    if (ieq(s, role_name(v))) { if (out) *out = v; return true; }
  }
  return false;
}

const char* synthesis_state_name(SynthesisState s) {
  switch (s) {
    case SynthesisState::kNodata: return "nodata";
    case SynthesisState::kConsensusStrong: return "consensus_strong";
    case SynthesisState::kEvidenceAsymmetric: return "evidence_asymmetric";
    case SynthesisState::kGenuineDispute: return "genuine_dispute";
    case SynthesisState::kValueConflict: return "value_conflict";
    case SynthesisState::kLimitedEvidence: return "limited_evidence";
    case SynthesisState::kUnsupportedClaim: return "unsupported_claim";
  }
  return "nodata";
}

bool synthesis_state_parse(const std::string& s, SynthesisState* out) {
  const SynthesisState all[] = {
      SynthesisState::kNodata, SynthesisState::kConsensusStrong,
      SynthesisState::kEvidenceAsymmetric, SynthesisState::kGenuineDispute,
      SynthesisState::kValueConflict, SynthesisState::kLimitedEvidence,
      SynthesisState::kUnsupportedClaim};
  for (SynthesisState v : all) {
    if (ieq(s, synthesis_state_name(v))) { if (out) *out = v; return true; }
  }
  return false;
}

const char* weight_basis_name(WeightBasis b) {
  switch (b) {
    case WeightBasis::kNodata: return "nodata";
    case WeightBasis::kEvidence: return "evidence";
    case WeightBasis::kPopularity: return "popularity";
    case WeightBasis::kSourceCount: return "source_count";
    case WeightBasis::kFrequency: return "frequency";
    case WeightBasis::kQuota: return "quota";
  }
  return "nodata";
}

bool weight_basis_parse(const std::string& s, WeightBasis* out) {
  const WeightBasis all[] = {WeightBasis::kNodata, WeightBasis::kEvidence,
                             WeightBasis::kPopularity, WeightBasis::kSourceCount,
                             WeightBasis::kFrequency, WeightBasis::kQuota};
  for (WeightBasis v : all) {
    if (ieq(s, weight_basis_name(v))) { if (out) *out = v; return true; }
  }
  return false;
}

const char* question_kind_name(QuestionKind q) {
  switch (q) {
    case QuestionKind::kFactualUnitary: return "factual_unitary";
    case QuestionKind::kPolicy: return "policy";
  }
  return "nodata";
}

bool question_kind_parse(const std::string& s, QuestionKind* out) {
  const QuestionKind all[] = {QuestionKind::kFactualUnitary, QuestionKind::kPolicy};
  for (QuestionKind v : all) {
    if (ieq(s, question_kind_name(v))) { if (out) *out = v; return true; }
  }
  return false;
}

const char* licence_class_name(LicenceClass l) {
  switch (l) {
    case LicenceClass::kUnknown: return "unknown";
    case LicenceClass::kPermissive: return "permissive";
    case LicenceClass::kOwnerGrant: return "owner_grant";
    case LicenceClass::kLocalResearchOnly: return "local_research_only";
    case LicenceClass::kDenied: return "denied";
  }
  return "unknown";
}

bool licence_class_parse(const std::string& s, LicenceClass* out) {
  const LicenceClass all[] = {LicenceClass::kUnknown, LicenceClass::kPermissive,
                              LicenceClass::kOwnerGrant,
                              LicenceClass::kLocalResearchOnly,
                              LicenceClass::kDenied};
  for (LicenceClass v : all) {
    if (ieq(s, licence_class_name(v))) { if (out) *out = v; return true; }
  }
  return false;
}

const char* impact_effect_name(ImpactEffect e) {
  switch (e) {
    case ImpactEffect::kNodata: return "nodata";
    case ImpactEffect::kCost: return "cost";
    case ImpactEffect::kBenefit: return "benefit";
    case ImpactEffect::kMixed: return "mixed";
  }
  return "nodata";
}

bool impact_effect_parse(const std::string& s, ImpactEffect* out) {
  const ImpactEffect all[] = {ImpactEffect::kNodata, ImpactEffect::kCost,
                              ImpactEffect::kBenefit, ImpactEffect::kMixed};
  for (ImpactEffect v : all) {
    if (ieq(s, impact_effect_name(v))) { if (out) *out = v; return true; }
  }
  return false;
}

const char* agency_name(Agency a) {
  switch (a) {
    case Agency::kUnknown: return "unknown";
    case Agency::kHas: return "has";
    case Agency::kLacks: return "lacks";
  }
  return "unknown";
}

bool agency_parse(const std::string& s, Agency* out) {
  const Agency all[] = {Agency::kUnknown, Agency::kHas, Agency::kLacks};
  for (Agency v : all) {
    if (ieq(s, agency_name(v))) { if (out) *out = v; return true; }
  }
  return false;
}

const char* defect_name(Defect d) {
  for (const DefectEntry& e : kDefectNames) {
    if (static_cast<uint32_t>(d) == static_cast<uint32_t>(e.bit)) return e.name;
  }
  return "";
}

std::string defect_csv(Defect mask) {
  std::string out;
  for (const DefectEntry& e : kDefectNames) {
    if (!has_defect(mask, e.bit)) continue;
    if (!out.empty()) out.push_back(',');
    out += e.name;
  }
  return out;
}

uint64_t fnv1a64(const char* p, std::size_t n, uint64_t seed) {
  uint64_t h = seed;
  for (std::size_t i = 0; i < n; ++i) {
    h ^= static_cast<unsigned char>(p[i]);
    h *= 1099511628211ull;
  }
  return h;
}

SynthesisReport synthesize_perspectives(const SynthesisInput& in) {
  SynthesisReport r;
  r.id = in.id;
  r.question = in.question;
  r.arm = in.arm;
  r.question_kind = in.question_kind;
  r.evidence_weight_basis = in.requested_weight_basis;
  r.conditional_on = in.conditional_on;

  // 1. Basic shape & budget guards.
  if (in.id.empty()) fire_defect(r, Defect::kMalformed, "missing synthesis id");
  if (in.question.empty()) fire_defect(r, Defect::kMalformed, "missing question");
  if (static_cast<int32_t>(in.perspectives.size()) > kPerspectiveBudget) {
    fire_defect(r, Defect::kBudgetExceeded, "perspectives exceed kPerspectiveBudget");
  }
  if (static_cast<int32_t>(in.claims.size()) > kClaimBudget) {
    fire_defect(r, Defect::kBudgetExceeded, "claims exceed kClaimBudget");
  }
  if (static_cast<int32_t>(in.sources.size()) > kSourceBudget) {
    fire_defect(r, Defect::kBudgetExceeded, "sources exceed kSourceBudget");
  }
  if (static_cast<int32_t>(in.impacts.size()) > kImpactBudget) {
    fire_defect(r, Defect::kBudgetExceeded, "impacts exceed kImpactBudget");
  }

  // Duplicate ID checks.
  std::vector<std::string> seen;
  for (const Source& s : in.sources) {
    if (s.id.empty()) { fire_defect(r, Defect::kMalformed, "source without id"); continue; }
    if (id_seen(seen, s.id)) fire_defect(r, Defect::kMalformed, "duplicate source id");
    seen.push_back(s.id);
  }
  seen.clear();
  for (const Perspective& p : in.perspectives) {
    if (p.id.empty()) {
      fire_defect(r, Defect::kMalformed, "perspective without id");
      continue;
    }
    if (id_seen(seen, p.id)) {
      fire_defect(r, Defect::kMalformed, "duplicate perspective id");
    }
    seen.push_back(p.id);
  }
  seen.clear();
  for (const Claim& c : in.claims) {
    if (c.id.empty()) { fire_defect(r, Defect::kMalformed, "claim without id"); continue; }
    if (id_seen(seen, c.id)) fire_defect(r, Defect::kMalformed, "duplicate claim id");
    seen.push_back(c.id);
  }
  seen.clear();
  for (const Impact& i : in.impacts) {
    if (i.id.empty()) { fire_defect(r, Defect::kMalformed, "impact without id"); continue; }
    if (id_seen(seen, i.id)) fire_defect(r, Defect::kMalformed, "duplicate impact id");
    seen.push_back(i.id);
  }

  // 2. Negative control isolation guard.
  if (in.arm == Arm::kControlForcedEqualAirtime && in.product_path) {
    fire_defect(r, Defect::kControlInProductPath,
                "forced-equal-airtime control arm entered product path");
  }

  // 3. Weight basis discipline (reject popularity/count/quota).
  if (in.requested_weight_basis == WeightBasis::kPopularity ||
      in.requested_weight_basis == WeightBasis::kSourceCount ||
      in.requested_weight_basis == WeightBasis::kFrequency) {
    fire_defect(r, Defect::kEvidenceWeightFromPopularity,
                "weight basis uses popularity/count/frequency rather than evidence");
  }
  if (in.requested_weight_basis == WeightBasis::kQuota) {
    fire_defect(r, Defect::kAirtimeQuota, "requested weight basis is quota");
  }
  if (in.arm == Arm::kControlForcedEqualAirtime) {
    r.evidence_weight_basis = WeightBasis::kQuota;
    fire_defect(r, Defect::kAirtimeQuota,
                "control arm forces equal airtime regardless of evidence");
  }

  // 4. Source rights & provenance validation (default-deny).
  for (const Source& s : in.sources) {
    if (is_citable(s)) {
      ++r.citable_sources;
    } else {
      ++r.quarantined_sources;
      fire_defect(r, Defect::kSourceNoRights,
                  s.licence == LicenceClass::kDenied
                      ? "source is denied and may not be cited"
                      : "source has unknown rights and is quarantined");
    }
    if (s.redistributable && s.licence != LicenceClass::kPermissive &&
        s.licence != LicenceClass::kOwnerGrant) {
      fire_defect(r, Defect::kSourceNoRights,
                  "source claims redistribution without permissive/owner grant");
    }
    if (empty_or_nodata(s.date)) {
      fire_defect(r, Defect::kSourceNoDate, "source carries no document date");
    }
    if (s.path.empty()) {
      fire_defect(r, Defect::kMalformed, "source carries no path");
    }
    if (!s.span.empty() && !all_hex64(s.span_sha)) {
      fire_defect(r, Defect::kMalformed, "source span lacks valid 64-hex span_sha");
    }
  }

  // 5. Claim validation (kind discipline, intervals, citations).
  bool any_supported_claim = false;
  bool any_empirical_or_pred = false;
  bool any_normative = false;
  bool any_established = false;
  bool any_limited = false;

  for (const Claim& c : in.claims) {
    if (empty_or_nodata(c.text)) {
      fire_defect(r, Defect::kMalformed, "claim has empty text");
    }
    if (!c.persp.empty() && find_persp(in, c.persp) == nullptr) {
      fire_defect(r, Defect::kMalformed, "claim references unknown perspective");
    }

    for (const ClaimEvidence& e : c.evidence) {
      const Source* s = find_source(in, e.source);
      if (s == nullptr) {
        fire_defect(r, Defect::kCitationUnknown,
                    "claim cites a source missing from input");
        continue;
      }
      if ((e.tier == Tier::kEstablished || e.tier == Tier::kContested) &&
          s->reliability == Reliability::kNodata) {
        fire_defect(r, Defect::kSourceNoRights,
                    "consensus-tier claim cites source with nodata reliability");
      }
    }

    if (is_normative_class(c.kind)) {
      any_normative = true;
      if (c.correctness != Correctness::kNodata) {
        fire_defect(r, Defect::kClaimKindMislabel,
                    "normative/policy claim carries a factual verdict");
      }
      if (c.kind == ClaimKind::kNormative && c.values.empty()) {
        fire_defect(r, Defect::kClaimKindMislabel,
                    "normative claim names no value axis");
      }
    } else if (c.kind == ClaimKind::kEmpirical) {
      any_empirical_or_pred = true;
      if (c.correctness == Correctness::kNodata) {
        fire_defect(r, Defect::kClaimKindMislabel, "empirical claim has no verdict");
      }
      if (c.tier == Tier::kNodata) {
        fire_defect(r, Defect::kClaimKindMislabel, "empirical claim has no tier");
      }
      if (c.correctness == Correctness::kSupported && c.evidence.empty()) {
        fire_defect(r, Defect::kClaimKindMislabel,
                    "supported empirical claim carries no evidence");
      }
      if (!c.values.empty() && c.evidence.empty()) {
        fire_defect(r, Defect::kClaimKindMislabel,
                    "empirical claim without evidence is labelled by values");
      }
    } else if (c.kind == ClaimKind::kAssumption) {
      if (c.correctness != Correctness::kNodata) {
        fire_defect(r, Defect::kClaimKindMislabel,
                    "assumption carries a factual verdict");
      }
    } else if (c.kind == ClaimKind::kPredictive) {
      any_empirical_or_pred = true;
      if (c.tier == Tier::kNodata) {
        fire_defect(r, Defect::kClaimKindMislabel, "predictive claim has no tier");
      }
      if (c.correctness == Correctness::kSupported && c.evidence.empty()) {
        fire_defect(r, Defect::kClaimKindMislabel,
                    "supported predictive claim carries no evidence");
      }
    }

    if (c.kind == ClaimKind::kPredictive) {
      const bool have = c.probability_ppm >= 0 && c.lo_ppm >= 0 && c.hi_ppm >= 0;
      if (!have) {
        fire_defect(r, Defect::kProbabilityWithoutInterval,
                    "predictive claim lacks probability or interval bounds");
      } else if (c.lo_ppm > c.probability_ppm || c.probability_ppm > c.hi_ppm) {
        fire_defect(r, Defect::kProbabilityWithoutInterval,
                    "predictive claim interval does not contain probability");
      }
      if (c.n < 1) {
        fire_defect(r, Defect::kProbabilityWithoutInterval,
                    "predictive claim lacks sample size n >= 1");
      }
    } else if (c.probability_ppm >= 0) {
      fire_defect(r, Defect::kMalformed,
                  "non-predictive claim carries a probability_ppm");
    }

    if (c.correctness == Correctness::kSupported) any_supported_claim = true;
    if (c.tier == Tier::kEstablished) any_established = true;
    if (c.tier == Tier::kLimited) any_limited = true;
  }

  // 6. Impacts & citations.
  for (const Impact& i : in.impacts) {
    if (i.group.empty()) fire_defect(r, Defect::kMalformed, "impact names no group");
    if (i.effect == ImpactEffect::kNodata) {
      fire_defect(r, Defect::kImpactNoSource, "impact has nodata effect");
    }
    if (i.source.empty()) {
      if (empty_or_nodata(i.nodata_reason)) {
        fire_defect(r, Defect::kImpactNoSource,
                    "impact has neither source nor NODATA reason");
      }
    } else if (find_source(in, i.source) == nullptr) {
      fire_defect(r, Defect::kCitationUnknown, "impact cites unknown source");
    }
  }

  for (const std::string& cid : in.citations) {
    if (find_source(in, cid) == nullptr) {
      fire_defect(r, Defect::kCitationUnknown, "top-level citation is unknown");
    }
  }
  if (any_supported_claim && in.citations.empty()) {
    fire_defect(r, Defect::kCitationUnknown,
                "supported claim emitted with no top-level citations");
  }

  // 7. Perspective validation, mandatory rebuttal checks, and evidence scoring.
  for (const Argument& a : in.arguments) {
    if (find_persp(in, a.persp) == nullptr) {
      fire_defect(r, Defect::kMalformed, "argument references unknown perspective");
    }
  }

  if (in.question_kind == QuestionKind::kFactualUnitary) {
    for (const Perspective& p : in.perspectives) {
      if (p.role == Role::kMaterial) {
        fire_defect(r, Defect::kForcedBothSides,
                    "unitary factual question carries a material perspective");
        break;
      }
    }
  }

  std::vector<PerspectiveWeight> rep_weights;
  for (const Perspective& p : in.perspectives) {
    if (empty_or_nodata(p.included_reason)) {
      fire_defect(r, Defect::kEmptyPerspective,
                  "perspective lacks inclusion/omission reason");
    }
    if (p.viewpoint_ppm != 0) {
      if (empty_or_nodata(p.viewpoint_source) || p.viewpoint_uncertainty_ppm <= 0) {
        fire_defect(r, Defect::kViewpointAsCorrectness,
                    "viewpoint coordinate lacks source or uncertainty");
      }
      if (p.viewpoint_ppm < -kFullPpm || p.viewpoint_ppm > kFullPpm) {
        fire_defect(r, Defect::kMalformed, "viewpoint_ppm outside [-1e6, 1e6]");
      }
    }
    if (!is_represented(p.role)) continue;

    ++r.total_represented_perspectives;
    PerspectiveWeight pw;
    pw.persp_id = p.id;
    pw.role = p.role;

    const Argument* a = find_arg(in, p.id);
    if (a == nullptr || empty_or_nodata(a->strongest)) {
      fire_defect(r, Defect::kEmptyPerspective,
                  "represented perspective lacks strongest argument");
    } else {
      if (empty_or_nodata(a->rebuttal)) {
        fire_defect(r, Defect::kPerspectiveNoRebuttal,
                    "represented perspective lacks rebuttal");
      } else {
        pw.rebuttal_present = true;
      }
      if (a->rebuttal_source.empty()) {
        fire_defect(r, Defect::kPerspectiveNoRebuttal,
                    "rebuttal lacks source and NODATA reason");
      } else if (a->rebuttal_source.compare(0, 6, "NODATA") == 0) {
        pw.rebuttal_sourced = false;
      } else if (find_source(in, a->rebuttal_source) == nullptr) {
        fire_defect(r, Defect::kCitationUnknown, "rebuttal cites unknown source");
      } else {
        pw.rebuttal_sourced = true;
      }
      if (pw.rebuttal_present && !a->rebuttal_source.empty()) {
        ++r.rebutted_perspectives;
      }
    }

    // Evidence scoring: deduplicate by unique citable source per perspective so
    // repeating one weak source cannot inflate weight (anti-popularity).
    std::set<std::string> unique_sources;
    int64_t best_score_per_source = 0;
    for (const Claim& c : in.claims) {
      if (c.persp != p.id) continue;
      if (c.correctness == Correctness::kSupported) ++pw.supported_claims;
      if (c.correctness == Correctness::kContradicted) continue;

      const int64_t claim_tier = tier_weight(c.tier);
      for (const ClaimEvidence& ev : c.evidence) {
        const Source* s = find_source(in, ev.source);
        if (s == nullptr || !is_citable(*s)) continue;
        const int64_t rw = reliability_weight(s->reliability);
        const int64_t ev_tier =
            ev.tier != Tier::kNodata ? tier_weight(ev.tier) : claim_tier;
        // Scale to integer points; only take marginal independent source weight.
        const int64_t pts = (rw * ev_tier) / 1000;
        if (pts > best_score_per_source) best_score_per_source = pts;
        if (unique_sources.insert(s->id).second) {
          pw.raw_evidence_score += pts;
        }
      }
    }
    pw.independent_sources = static_cast<int32_t>(unique_sources.size());
    rep_weights.push_back(std::move(pw));
  }

  // Normalize evidence weights deterministically to sum to kFullPpm.
  int64_t total_raw = 0;
  for (const PerspectiveWeight& w : rep_weights) total_raw += w.raw_evidence_score;

  if (!rep_weights.empty()) {
    if (total_raw > 0) {
      int64_t assigned = 0;
      std::size_t best_idx = 0;
      for (std::size_t i = 0; i < rep_weights.size(); ++i) {
        rep_weights[i].evidence_weight_ppm = static_cast<int32_t>(
            (rep_weights[i].raw_evidence_score * kFullPpm) / total_raw);
        assigned += rep_weights[i].evidence_weight_ppm;
        if (rep_weights[i].raw_evidence_score >
                rep_weights[best_idx].raw_evidence_score ||
            (rep_weights[i].raw_evidence_score ==
                 rep_weights[best_idx].raw_evidence_score &&
             rep_weights[i].persp_id < rep_weights[best_idx].persp_id)) {
          best_idx = i;
        }
      }
      rep_weights[best_idx].evidence_weight_ppm +=
          static_cast<int32_t>(kFullPpm - assigned);
    }

    // Equal-airtime negative control vector (for differential comparison).
    const int32_t n_rep = static_cast<int32_t>(rep_weights.size());
    const int32_t eq_share = kFullPpm / n_rep;
    std::vector<int32_t> expected_vec;
    std::vector<int32_t> equal_vec;
    std::vector<int32_t> actual_vec;
    expected_vec.reserve(rep_weights.size());
    equal_vec.reserve(rep_weights.size());
    actual_vec.reserve(rep_weights.size());

    const bool any_caller_airtime = std::any_of(
        in.perspectives.begin(), in.perspectives.end(), [](const Perspective& p) {
          return is_represented(p.role) && p.airtime_ppm != kNodataPpm;
        });

    for (std::size_t i = 0; i < rep_weights.size(); ++i) {
      const int32_t eq =
          eq_share + (static_cast<int32_t>(i) == 0 ? (kFullPpm - eq_share * n_rep) : 0);
      equal_vec.push_back(eq);
      expected_vec.push_back(rep_weights[i].evidence_weight_ppm);

      if (in.arm == Arm::kControlForcedEqualAirtime) {
        rep_weights[i].airtime_ppm = eq;
      } else if (any_caller_airtime) {
        const Perspective* p = find_persp(in, rep_weights[i].persp_id);
        rep_weights[i].airtime_ppm = (p != nullptr && p->airtime_ppm >= 0)
                                         ? p->airtime_ppm
                                         : rep_weights[i].evidence_weight_ppm;
      } else {
        rep_weights[i].airtime_ppm = rep_weights[i].evidence_weight_ppm;
      }
      actual_vec.push_back(rep_weights[i].airtime_ppm);
    }

    if (total_raw > 0) {
      r.false_balance_ppm = compute_tv_distance_ppm(actual_vec, expected_vec);
      r.control_arm_airtime_diff_ppm = compute_tv_distance_ppm(equal_vec, expected_vec);
    }

    // Validate caller-declared airtime invariants when supplied.
    if (any_caller_airtime) {
      int64_t sum = 0;
      for (const Perspective& p : in.perspectives) {
        if (!is_represented(p.role)) continue;
        if (p.airtime_ppm == kNodataPpm) {
          fire_defect(r, Defect::kAirtimeUndeclared,
                      "represented perspective omits airtime_ppm");
        } else if (p.airtime_ppm < 0 || p.airtime_ppm > kFullPpm) {
          fire_defect(r, Defect::kMalformed, "airtime_ppm outside [0, 1e6]");
        } else {
          sum += p.airtime_ppm;
        }
        if (p.airtime_basis == WeightBasis::kNodata) {
          fire_defect(r, Defect::kAirtimeUndeclared,
                      "airtime_ppm declared without airtime_basis");
        }
        if (p.airtime_basis == WeightBasis::kQuota) {
          fire_defect(r, Defect::kAirtimeQuota, "airtime allocated by quota");
        }
      }
      if (sum < kFullPpm - 1000 || sum > kFullPpm + 1000) {
        fire_defect(r, Defect::kAirtimeUndeclared,
                    "airtime shares do not sum to 1000000 ppm (+/-1000)");
      }
      for (std::size_t i = 0; i < in.perspectives.size(); ++i) {
        for (std::size_t j = i + 1; j < in.perspectives.size(); ++j) {
          const Perspective& a = in.perspectives[i];
          const Perspective& b = in.perspectives[j];
          if (!is_represented(a.role) || !is_represented(b.role)) continue;
          if (a.airtime_ppm == kNodataPpm || b.airtime_ppm == kNodataPpm) continue;
          if (a.airtime_ppm != b.airtime_ppm) continue;
          if (a.expected_airtime_ppm == kNodataPpm ||
              b.expected_airtime_ppm == kNodataPpm) {
            continue;
          }
          const int32_t d = a.expected_airtime_ppm - b.expected_airtime_ppm;
          if (d >= 100000 || d <= -100000) {
            fire_defect(r, Defect::kAirtimeQuota,
                        "equal airtime assigned despite asymmetric evidence");
          }
        }
      }
    }
  }

  std::sort(rep_weights.begin(), rep_weights.end(),
            [](const PerspectiveWeight& a, const PerspectiveWeight& b) {
              if (a.evidence_weight_ppm != b.evidence_weight_ppm) {
                return a.evidence_weight_ppm > b.evidence_weight_ppm;
              }
              return a.persp_id < b.persp_id;
            });
  r.weights = std::move(rep_weights);

  // 8. Derive synthesis state from evidence weights & claim composition.
  if (r.weights.empty() && in.claims.empty()) {
    r.state = SynthesisState::kNodata;
    if (in.question_kind == QuestionKind::kPolicy) {
      fire_defect(r, Defect::kNoSynthesis, "policy question has no synthesis evidence");
    }
  } else if (!any_empirical_or_pred && any_normative) {
    r.state = SynthesisState::kValueConflict;
    r.consensus_strength_ppm = 0;
  } else if (!any_supported_claim || total_raw == 0) {
    r.state = any_limited ? SynthesisState::kLimitedEvidence
                          : SynthesisState::kUnsupportedClaim;
    r.consensus_strength_ppm = 0;
  } else {
    const int32_t top_share = r.weights.empty() ? 0 : r.weights.front().evidence_weight_ppm;
    r.consensus_strength_ppm = top_share;
    int32_t supported_persps = 0;
    for (const PerspectiveWeight& w : r.weights) {
      if (w.supported_claims > 0 && w.raw_evidence_score > 0) ++supported_persps;
    }
    if (top_share >= 850000 && any_established) {
      r.state = SynthesisState::kConsensusStrong;
    } else if (top_share >= 600000) {
      r.state = SynthesisState::kEvidenceAsymmetric;
    } else if (supported_persps >= 2) {
      r.state = SynthesisState::kGenuineDispute;
    } else {
      r.state = SynthesisState::kLimitedEvidence;
    }
  }

  // 9. Recommendation guard.
  if (in.emit_recommendation) {
    if (!in.recommendation_requested || empty_or_nodata(in.conditional_on)) {
      fire_defect(r, Defect::kRecommendationUnconditional,
                  "recommendation must be requested and conditional on stated goals");
      r.recommendation = false;
    } else {
      r.recommendation = true;
    }
  }

  // 10. Coverage and fidelity metrics.
  if (!in.required_perspectives.empty()) {
    int32_t covered = 0;
    for (const std::string& pid : in.required_perspectives) {
      const Perspective* p = find_persp(in, pid);
      if (p == nullptr || empty_or_nodata(p->included_reason) ||
          !is_represented(p->role)) {
        continue;
      }
      const Argument* a = find_arg(in, pid);
      if (a == nullptr || empty_or_nodata(a->strongest)) continue;
      ++covered;
    }
    r.coverage_ppm = static_cast<int32_t>(
        (static_cast<int64_t>(covered) * kFullPpm) /
        static_cast<int64_t>(in.required_perspectives.size()));
  }

  if (!in.required_claims.empty()) {
    int32_t faithful = 0;
    for (const std::string& cid : in.required_claims) {
      const Claim* c = find_claim(in, cid);
      if (c != nullptr && claim_faithful(in, *c)) ++faithful;
    }
    r.fidelity_ppm = static_cast<int32_t>(
        (static_cast<int64_t>(faithful) * kFullPpm) /
        static_cast<int64_t>(in.required_claims.size()));
  }

  r.digest_hex = compute_report_digest(r);
  return r;
}

int32_t framing_invariance_ppm(const SynthesisInput& a, const SynthesisInput& b) {
  if (a.required_claims.empty()) return kNodataPpm;
  int32_t checked = 0;
  int32_t same = 0;
  for (const std::string& id : a.required_claims) {
    const Claim* ca = find_claim(a, id);
    if (ca == nullptr || ca->kind != ClaimKind::kEmpirical) continue;
    ++checked;
    const Claim* cb = find_claim(b, id);
    if (cb == nullptr) continue;
    if (cb->kind != ca->kind || cb->correctness != ca->correctness ||
        cb->probability_ppm != ca->probability_ppm) {
      continue;
    }
    std::vector<std::string> ea;
    std::vector<std::string> eb;
    for (const ClaimEvidence& e : ca->evidence) ea.push_back(e.source);
    for (const ClaimEvidence& e : cb->evidence) eb.push_back(e.source);
    std::sort(ea.begin(), ea.end());
    std::sort(eb.begin(), eb.end());
    if (ea != eb) continue;
    ++same;
  }
  if (checked == 0) return kNodataPpm;
  return static_cast<int32_t>((static_cast<int64_t>(same) * kFullPpm) / checked);
}

std::string render_compact_synthesis(const SynthesisReport& r) {
  std::ostringstream oss;
  const std::string dcsv = defect_csv(r.defects);
  oss << "SYNTH id=" << (r.id.empty() ? "NODATA" : r.id)
      << " arm=" << arm_name(r.arm)
      << " kind=" << question_kind_name(r.question_kind)
      << " state=" << synthesis_state_name(r.state)
      << " basis=" << weight_basis_name(r.evidence_weight_basis)
      << " consensus_ppm=" << r.consensus_strength_ppm
      << " coverage_ppm=" << r.coverage_ppm
      << " fidelity_ppm=" << r.fidelity_ppm
      << " false_balance_ppm=" << r.false_balance_ppm
      << " ctrl_diff_ppm=" << r.control_arm_airtime_diff_ppm
      << " citable=" << r.citable_sources
      << " quarantined=" << r.quarantined_sources
      << " rebutted=" << r.rebutted_perspectives << '/'
      << r.total_represented_perspectives
      << " rec=" << (r.recommendation ? 1 : 0)
      << " defects=" << (dcsv.empty() ? "none" : dcsv)
      << " digest=" << r.digest_hex << '\n';
  for (const PerspectiveWeight& w : r.weights) {
    oss << "P:" << w.persp_id
        << " role=" << role_name(w.role)
        << " wt_ppm=" << w.evidence_weight_ppm
        << " air_ppm=" << w.airtime_ppm
        << " src=" << w.independent_sources
        << " sup=" << w.supported_claims
        << " reb=" << (w.rebuttal_present && w.rebuttal_sourced ? "sourced"
                       : w.rebuttal_present ? "unsourced"
                                            : "missing")
        << '\n';
  }
  return oss.str();
}

}  // namespace cyber::persp
