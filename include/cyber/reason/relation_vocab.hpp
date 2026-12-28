#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace cyber::reason {

inline constexpr uint8_t kCoreBaseId = 0;
inline constexpr uint8_t kCoreLastId = 91;
inline constexpr uint8_t kExtendedBaseId = 92;
inline constexpr uint8_t kExtendedCount = 37;
inline constexpr uint8_t kExtendedLastId =
    static_cast<uint8_t>(kExtendedBaseId + kExtendedCount - 1);
/* The 129 relation ids 0..128 of the cyber::reason vocabulary.  This is not
 * the 139-entry cyber::cognitive::RelationAlgebra139 (129 + 10 HPC-control). */
inline constexpr std::size_t kRelationCount = 129;
inline constexpr uint8_t kSerializedCeiling = 255;
inline constexpr uint8_t kArity = 2;
inline constexpr int32_t kFullConfidencePpm = 1000000;

static_assert(kExtendedCount == 37, "extended reasoning span must have 37 relations");
static_assert(kExtendedLastId == 128, "extended reasoning span must be 92..128");
static_assert(static_cast<std::size_t>(kExtendedLastId) + 1 == kRelationCount,
              "relation count must cover 0..128 inclusive");
static_assert(kExtendedLastId <= kSerializedCeiling,
              "relation ids must fit in serialized uint8_t");

/*
 * Semantic families of the 129-relation vocabulary.
 *
 * This enum names 40 semantic families plus the kNone sentinel; kFamilyCount
 * is 41 and terminates the enum.  It is the cyber::reason taxonomy and is
 * deliberately NOT the same as cyber::kg::RelationFamily
 * (15 lowercase families including hpc_control) used by the 139-entry
 * RelationAlgebra139.
 *
 * Plan 04 section 3 requires a "40-Family Non-CoT Typed Relation Algebra".
 * The first 24 families are the original broad taxonomy; the last 16 are
 * specialized families carved out of them (persistence, monotonic,
 * dimensional, conservation, diagnostic, structural, inheritance,
 * compositional, comparison, measurement, code-dependency, belief-update,
 * norm-compliance, speech-act, script, case-adaptation).  Every named family
 * owns at least one relation; the compile-time and runtime validators below
 * enforce that census.
 */
enum class Family : uint8_t {
  kNone = 0,
  kCausal,
  kTemporal,
  kMereological,
  kTaxonomic,
  kFunctional,
  kQuantitative,
  kConditional,
  kContrastive,
  kEvidential,
  kAnalogical,
  kIntentional,
  kSpatial,
  kIdentity,
  kDefeasible,
  kProvenance,
  kModal,
  kEpistemic,
  kDeontic,
  kProbabilistic,
  kInduction,
  kPlanning,
  kDiscourse,
  kAffordance,
  kNarrative,
  // Specialized 40-family closure (Plan 04 section 3).  Appended after the
  // original 24 so every pre-existing enumerator value stays stable.
  kPersistence,
  kMonotonic,
  kDimensional,
  kConservation,
  kDiagnostic,
  kStructural,
  kInheritance,
  kCompositional,
  kComparison,
  kMeasurement,
  kCodeDependency,
  kBeliefUpdate,
  kNormCompliance,
  kSpeechAct,
  kScript,
  kCaseAdaptation,
  kFamilyCount,
};

/* Named semantic families, excluding the kNone sentinel. */
inline constexpr std::size_t kNamedFamilyCount =
    static_cast<std::size_t>(Family::kFamilyCount) - 1;
static_assert(kNamedFamilyCount == 40,
              "the relation vocabulary must name 40 semantic families");

enum class Id : uint8_t {
  kNone = 0,

  // Causal (1..6)
  kCauses = 1,
  kPrevents = 2,
  kEnables = 3,
  kInhibits = 4,
  kMediates = 5,
  kConfounds = 6,

  // Temporal (7..14)
  kBefore = 7,
  kAfter = 8,
  kMeets = 9,
  kOverlaps = 10,
  kDuring = 11,
  kStarts = 12,
  kFinishes = 13,
  kTimeEquals = 14,

  // Mereological / part-whole (15..17)
  kPartOf = 15,
  kHasPart = 16,
  kComposedOf = 17,

  // Taxonomic / is-a (18..20)
  kIsA = 18,
  kInstanceOf = 19,
  kSubclassOf = 20,

  // Functional / code-dependency (21..26)
  kUsedFor = 21,
  kProduces = 22,
  kConsumes = 23,
  kRequires = 24,
  kMeasures = 25,
  kRegulates = 26,

  // Quantitative (27..32)
  kGt = 27,
  kLt = 28,
  kProportional = 29,
  kInverse = 30,
  kEqual = 31,
  kApprox = 32,

  // Conditional (33..37)
  kIfThen = 33,
  kUnless = 34,
  kOnlyIf = 35,
  kSufficient = 36,
  kNecessary = 37,

  // Contrastive (38..40)
  kContrast = 38,
  kUnlike = 39,
  kWhereas = 40,

  // Evidential (41..44)
  kSupports = 41,
  kContradicts = 42,
  kEvidenceFor = 43,
  kPredicts = 44,

  // Analogical (45..47)
  kSimilarTo = 45,
  kAnalogOf = 46,
  kDiffersFrom = 47,

  // Intentional (48..51)
  kIntends = 48,
  kWants = 49,
  kGoalOf = 50,
  kAgentReason = 51,

  // Spatial (52..56)
  kContains = 52,
  kAdjacent = 53,
  kAbove = 54,
  kInside = 55,
  kNear = 56,

  // Identity (57..59)
  kSameAs = 57,
  kAliasOf = 58,
  kDefines = 59,

  // Defeasible (60..62)
  kNormally = 60,
  kTypically = 61,
  kUnlessException = 62,

  // Provenance (63..67)
  kSourcedFrom = 63,
  kClaimsThat = 64,
  kDisputedBy = 65,
  kRetractedBy = 66,
  kTrustOf = 67,

  // Temporal persistence (68..71)
  kPersistsUnlessChanged = 68,
  kChangedAt = 69,
  kSupersedes = 70,
  kValidDuring = 71,

  // Quantitative monotonic (72..75)
  kIncreases = 72,
  kDecreases = 73,
  kMonotonic = 74,
  kSignOf = 75,

  // Dimensional (76..78)
  kUnitOf = 76,
  kDimensionallyCompatible = 77,
  kConvertsTo = 78,

  // Conservation (79..81)
  kSumsTo = 79,
  kConserves = 80,
  kBalances = 81,

  // Diagnostic / causal (82..84)
  kExplains = 82,
  kTestToDiscriminate = 83,
  kFaultIf = 84,

  // Structural analogy (85..86)
  kSameStructureAs = 85,
  kBreaksAt = 86,

  // Composed / inherited core (87..90)
  kContributes = 87,
  kCausalInPart = 88,
  kInheritedPart = 89,
  kEvidentialChain = 90,

  // Spatial completion (91)
  kBelow = 91,

  // Modal (92..95)
  kNecessarilyEntails = 92,
  kPossiblyEntails = 93,
  kPossibleUnder = 94,
  kIncompatibleWith = 95,

  // Epistemic (96..100)
  kKnowsThat = 96,
  kBelievesThat = 97,
  kDisbelievesThat = 98,
  kUncertainAbout = 99,
  kCommonKnowledgeOf = 100,

  // Deontic (101..105)
  kObligatedTo = 101,
  kPermittedTo = 102,
  kForbiddenTo = 103,
  kDischargesObligation = 104,
  kViolatesObligation = 105,

  // Probabilistic / belief update (106..109)
  kProbabilityOf = 106,
  kConditionallyIndependentOf = 107,
  kUpdatesBeliefToward = 108,
  kLikelihoodEvidenceFor = 109,

  // Induction / rule refinement (110..113)
  kInstanceSupportsRule = 110,
  kGeneralizesTo = 111,
  kSpecializesRule = 112,
  kExceptionToRule = 113,

  // Planning (114..119)
  kPreconditionForAction = 114,
  kAchievesGoal = 115,
  kBlocksGoal = 116,
  kSubgoalOf = 117,
  kAlternativePlanTo = 118,
  kResourceRequiredBy = 119,

  // Speech-act / discourse (120..124)
  kAsserts = 120,
  kPresupposes = 121,
  kImplicates = 122,
  kRespondsTo = 123,
  kCommitsSpeakerTo = 124,

  // Affordance (125)
  kAffordsAction = 125,

  // Narrative / case adaptation (126..128)
  kViolatesScriptExpectation = 126,
  kResolvesConflict = 127,
  kAdaptsCaseFor = 128,
};

static_assert(static_cast<uint8_t>(Id::kNone) == kCoreBaseId, "core base id pinned at 0");
static_assert(static_cast<uint8_t>(Id::kBelow) == kCoreLastId, "core last id pinned at 91");
static_assert(static_cast<uint8_t>(Id::kNecessarilyEntails) == kExtendedBaseId,
              "extended base id pinned at 92");
static_assert(static_cast<uint8_t>(Id::kAdaptsCaseFor) == kExtendedLastId,
              "extended last id pinned at 128");

enum class Endpoint : uint8_t {
  kAny = 0,
  kProposition,
  kEntity,
  kState,
  kAction,
  kEvent,
  kAgent,
  kGroup,
  kNorm,
  kGoal,
  kResource,
  kPlan,
  kUtterance,
  kRule,
  kPattern,
  kClass,
  kWorldModel,
  kConflict,
  kCase,
  kProblem,
  kEndpointCount,
};

enum Qualifier : uint32_t {
  kQWorld = 1u << 0,
  kQModel = 1u << 1,
  kQAgent = 1u << 2,
  kQGroup = 1u << 3,
  kQNorm = 1u << 4,
  kQJurisdiction = 1u << 5,
  kQInterval = 1u << 6,
  kQValue = 1u << 7,
  kQSampleFrame = 1u << 8,
  kQConditioningSet = 1u << 9,
  kQPriorPosterior = 1u << 10,
  kQGoal = 1u << 11,
  kQPlan = 1u << 12,
  kQUnits = 1u << 13,
  kQSpeaker = 1u << 14,
  kQTurn = 1u << 15,
  kQScript = 1u << 16,
  kQDisanalogy = 1u << 17,
  kQCounterInstance = 1u << 18,
  kQScope = 1u << 19,
  kQProof = 1u << 20,
  kQEffect = 1u << 21,
  kQExposure = 1u << 22,
  kQCapability = 1u << 23,
  kQAssumption = 1u << 24,
  kQAlternatives = 1u << 25,
  kQResponseKind = 1u << 26,
  kQSourceSpan = 1u << 27,
  kQTier = 1u << 28,
  kQDefeated = 1u << 29,
};

constexpr uint32_t kQualifierMask30 = (1u << 30) - 1u;

enum class Encoding : uint8_t {
  kEdge2Qual = 0,
  kEdge2Record = 1,
  kOperatorAnchor = 2,
};

enum class InverseKind : uint8_t {
  kSelf = 0,
  kNone = 1,
  kDelegated = 2,
  kNamed = 3,
};

inline constexpr int8_t kPos = 1;
inline constexpr int8_t kNeg = -1;
inline constexpr int8_t kNeu = 0;

struct RelationSpec {
  Id id;
  const char* name;
  Family family;
  const char* group;
  Endpoint subject;
  Endpoint object;
  uint32_t required_qualifiers;
  uint32_t optional_qualifiers;
  int8_t polarity;
  bool symmetric;
  bool defeasible;
  bool factive;
  Encoding encoding;
  InverseKind inverse_kind;
  Id inverse_target;
  const char* inverse_reason;
  const char* binding;
  const char* verdict;
  const char* refusal;
  const char* evidence_note;
};

std::size_t relation_count();
const RelationSpec* relation_spec(Id id);
const RelationSpec* relation_spec_at(std::size_t index);
const RelationSpec* find_relation(const char* name);
const char* relation_name(Id id);
bool parse_relation(std::string_view name, Id* out);

bool is_valid_relation_id(uint8_t v);
bool is_extended_relation_id(uint8_t v);

Id inverse_relation(Id id, InverseKind* out_kind = nullptr);
bool relations_conflict(Id a, Id b, const char** out_reason = nullptr);

const char* family_name(Family f);
const char* endpoint_name(Endpoint e);
const char* encoding_name(Encoding e);
const char* inverse_kind_name(InverseKind k);

// Composition algebra over first o second (A --first--> B --second--> C => A --out_rel--> C).
// Returns false for unknown, non-transitive, retracted, disputed, or incompatible chains.
bool compose_relations(Id first, Id second, Id* out_rel,
                       int32_t* out_confidence_ppm, bool* out_defeasible);

// Deterministic 64-bit FNV-1a digest over all 129 RelationSpec entries.
uint64_t vocab_digest_u64();

// Structural validation of a RelationSpec table (the shipped table and test
// mutants alike).  Checks: dense ids matching the Id enum, non-empty unique
// names, in-range endpoints/encodings/family ids, only the sentinel in kNone,
// every named family populated, qualifier masks, polarity, and inverse
// well-formedness.  Returns true on success; on failure returns false and
// (when out_reason is non-null) stores a stable reason token.
bool validate_relation_specs(const RelationSpec* specs, std::size_t count,
                             const char** out_reason);
bool relation_vocabulary_valid();

}  // namespace cyber::reason
