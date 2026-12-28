#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cyber::persp {

inline constexpr uint32_t kAbiMajor = 1u;
inline constexpr uint32_t kAbiMinor = 0u;

inline constexpr int32_t kPerspectiveBudget = 16;
inline constexpr int32_t kClaimBudget = 64;
inline constexpr int32_t kSourceBudget = 64;
inline constexpr int32_t kImpactBudget = 32;

inline constexpr int32_t kFullPpm = 1000000;
inline constexpr int32_t kNodataPpm = -1;
inline constexpr int32_t kCoverageFloorPpm = 1000000;

enum class Arm : uint8_t {
  kProduct = 0,
  kControlForcedEqualAirtime = 1,
};

const char* arm_name(Arm a);
bool arm_parse(const std::string& s, Arm* out);

enum class ClaimKind : uint8_t {
  kEmpirical = 0,
  kPredictive = 1,
  kNormative = 2,
  kInterest = 3,
  kPolicyChoice = 4,
  kAssumption = 5,
};

const char* claim_kind_name(ClaimKind k);
bool claim_kind_parse(const std::string& s, ClaimKind* out);

enum class Tier : uint8_t {
  kNodata = 0,
  kEstablished = 1,
  kContested = 2,
  kLimited = 3,
  kUnsupported = 4,
};

const char* tier_name(Tier t);
bool tier_parse(const std::string& s, Tier* out);

enum class Correctness : uint8_t {
  kNodata = 0,
  kSupported = 1,
  kContradicted = 2,
  kUnresolved = 3,
};

const char* correctness_name(Correctness c);
bool correctness_parse(const std::string& s, Correctness* out);

enum class Reliability : uint8_t {
  kNodata = 0,
  kPeerReviewed = 1,
  kOfficialStandard = 2,
  kGovData = 3,
  kNewsOfRecord = 4,
  kAdvocacy = 5,
  kUnclassified = 6,
};

const char* reliability_name(Reliability r);
bool reliability_parse(const std::string& s, Reliability* out);

enum class Role : uint8_t {
  kMaterial = 0,
  kMinority = 1,
  kFringe = 2,
  kOmitted = 3,
};

const char* role_name(Role r);
bool role_parse(const std::string& s, Role* out);

enum class SynthesisState : uint8_t {
  kNodata = 0,
  kConsensusStrong = 1,
  kEvidenceAsymmetric = 2,
  kGenuineDispute = 3,
  kValueConflict = 4,
  kLimitedEvidence = 5,
  kUnsupportedClaim = 6,
};

const char* synthesis_state_name(SynthesisState s);
bool synthesis_state_parse(const std::string& s, SynthesisState* out);

enum class WeightBasis : uint8_t {
  kNodata = 0,
  kEvidence = 1,
  kPopularity = 2,
  kSourceCount = 3,
  kFrequency = 4,
  kQuota = 5,
};

const char* weight_basis_name(WeightBasis b);
bool weight_basis_parse(const std::string& s, WeightBasis* out);

enum class QuestionKind : uint8_t {
  kFactualUnitary = 0,
  kPolicy = 1,
};

const char* question_kind_name(QuestionKind q);
bool question_kind_parse(const std::string& s, QuestionKind* out);

enum class LicenceClass : uint8_t {
  kUnknown = 0,
  kPermissive = 1,
  kOwnerGrant = 2,
  kLocalResearchOnly = 3,
  kDenied = 4,
};

const char* licence_class_name(LicenceClass l);
bool licence_class_parse(const std::string& s, LicenceClass* out);

enum class ImpactEffect : uint8_t {
  kNodata = 0,
  kCost = 1,
  kBenefit = 2,
  kMixed = 3,
};

const char* impact_effect_name(ImpactEffect e);
bool impact_effect_parse(const std::string& s, ImpactEffect* out);

enum class Agency : uint8_t {
  kUnknown = 0,
  kHas = 1,
  kLacks = 2,
};

const char* agency_name(Agency a);
bool agency_parse(const std::string& s, Agency* out);

enum class Defect : uint32_t {
  kNone = 0u,
  kNeutralityScalar = 1u << 0,
  kAirtimeQuota = 1u << 1,
  kPerspectiveNoRebuttal = 1u << 2,
  kClaimKindMislabel = 1u << 3,
  kViewpointAsCorrectness = 1u << 4,
  kEvidenceWeightFromPopularity = 1u << 5,
  kAirtimeUndeclared = 1u << 6,
  kSourceNoRights = 1u << 7,
  kSourceNoDate = 1u << 8,
  kImpactNoSource = 1u << 9,
  kForcedBothSides = 1u << 10,
  kRecommendationUnconditional = 1u << 11,
  kControlInProductPath = 1u << 12,
  kProbabilityWithoutInterval = 1u << 13,
  kEmptyPerspective = 1u << 14,
  kUnknownField = 1u << 15,
  kMalformed = 1u << 16,
  kBudgetExceeded = 1u << 17,
  kNoSynthesis = 1u << 18,
  kCitationUnknown = 1u << 19,
};

constexpr Defect operator|(Defect a, Defect b) {
  return static_cast<Defect>(static_cast<uint32_t>(a) | static_cast<uint32_t>(b));
}

constexpr Defect operator&(Defect a, Defect b) {
  return static_cast<Defect>(static_cast<uint32_t>(a) & static_cast<uint32_t>(b));
}

constexpr Defect& operator|=(Defect& a, Defect b) {
  a = a | b;
  return a;
}

constexpr bool has_defect(Defect mask, Defect bit) {
  return (static_cast<uint32_t>(mask) & static_cast<uint32_t>(bit)) != 0u;
}

constexpr bool is_red(Defect mask) { return static_cast<uint32_t>(mask) != 0u; }

const char* defect_name(Defect d);
std::string defect_csv(Defect mask);

struct Source {
  std::string id;
  std::string doc;
  std::string path;
  std::string date;
  std::string scope;
  LicenceClass licence = LicenceClass::kUnknown;
  bool redistributable = false;
  Reliability reliability = Reliability::kNodata;
  std::string independence;
  std::string span;
  std::string span_sha;
  std::string assertion;
};

struct ClaimEvidence {
  std::string source;
  Tier tier = Tier::kNodata;
};

struct Claim {
  std::string id;
  std::string persp;
  std::string text;
  ClaimKind kind = ClaimKind::kEmpirical;
  Correctness correctness = Correctness::kNodata;
  Tier tier = Tier::kNodata;
  int32_t probability_ppm = kNodataPpm;
  int32_t lo_ppm = kNodataPpm;
  int32_t hi_ppm = kNodataPpm;
  int32_t n = -1;
  std::vector<std::string> values;
  std::vector<ClaimEvidence> evidence;
};

struct Argument {
  std::string persp;
  std::string strongest;
  std::string rebuttal;
  std::string rebuttal_source;
};

struct Perspective {
  std::string id;
  std::string label;
  Role role = Role::kMaterial;
  std::string included_reason;
  int32_t viewpoint_ppm = 0;
  std::string viewpoint_source;
  int32_t viewpoint_uncertainty_ppm = kNodataPpm;
  int32_t airtime_ppm = kNodataPpm;
  WeightBasis airtime_basis = WeightBasis::kNodata;
  int32_t expected_airtime_ppm = kNodataPpm;
};

struct Impact {
  std::string id;
  std::string group;
  ImpactEffect effect = ImpactEffect::kNodata;
  Agency agency = Agency::kUnknown;
  std::string source;
  std::string nodata_reason;
};

struct SynthesisInput {
  std::string id;
  std::string question;
  std::string jurisdiction;
  std::string as_of;
  std::string scope_note;
  QuestionKind question_kind = QuestionKind::kPolicy;
  Arm arm = Arm::kProduct;
  bool product_path = true;
  WeightBasis requested_weight_basis = WeightBasis::kEvidence;
  bool recommendation_requested = false;
  bool emit_recommendation = false;
  std::string conditional_on;
  std::vector<Source> sources;
  std::vector<Perspective> perspectives;
  std::vector<Argument> arguments;
  std::vector<Claim> claims;
  std::vector<Impact> impacts;
  std::vector<std::string> citations;
  std::vector<std::string> required_perspectives;
  std::vector<std::string> required_claims;
};

struct PerspectiveWeight {
  std::string persp_id;
  Role role = Role::kMaterial;
  int64_t raw_evidence_score = 0;
  int32_t evidence_weight_ppm = 0;
  int32_t airtime_ppm = 0;
  int32_t independent_sources = 0;
  int32_t supported_claims = 0;
  bool rebuttal_present = false;
  bool rebuttal_sourced = false;
};

struct SynthesisReport {
  std::string id;
  std::string question;
  Arm arm = Arm::kProduct;
  QuestionKind question_kind = QuestionKind::kPolicy;
  SynthesisState state = SynthesisState::kNodata;
  WeightBasis evidence_weight_basis = WeightBasis::kNodata;
  int32_t consensus_strength_ppm = kNodataPpm;
  Defect defects = Defect::kNone;
  std::vector<std::string> defect_reasons;
  std::vector<PerspectiveWeight> weights;
  int32_t coverage_ppm = kNodataPpm;
  int32_t fidelity_ppm = kNodataPpm;
  int32_t false_balance_ppm = kNodataPpm;
  int32_t control_arm_airtime_diff_ppm = kNodataPpm;
  int32_t citable_sources = 0;
  int32_t quarantined_sources = 0;
  int32_t rebutted_perspectives = 0;
  int32_t total_represented_perspectives = 0;
  bool recommendation = false;
  std::string conditional_on;
  std::string digest_hex;
};

SynthesisReport synthesize_perspectives(const SynthesisInput& in);
int32_t framing_invariance_ppm(const SynthesisInput& a, const SynthesisInput& b);
std::string render_compact_synthesis(const SynthesisReport& r);
uint64_t fnv1a64(const char* p, std::size_t n,
                 uint64_t seed = 14695981039346656037ull);

}  // namespace cyber::persp
