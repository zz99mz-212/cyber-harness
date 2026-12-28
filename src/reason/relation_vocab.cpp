#include "cyber/reason/relation_vocab.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

namespace cyber::reason {
namespace {

using E = Endpoint;
using Enc = Encoding;
using F = Family;
using Inv = InverseKind;

constexpr RelationSpec core_spec(Id id, const char* name, F family, const char* group,
                                 E subj, E obj, uint32_t req_q, uint32_t opt_q,
                                 int8_t pol, bool sym, bool def, bool factive,
                                 Inv inv_kind, Id inv_target, const char* inv_reason) {
  return RelationSpec{
      id,
      name,
      family,
      group,
      subj,
      obj,
      req_q,
      opt_q,
      pol,
      sym,
      def,
      factive,
      Enc::kEdge2Qual,
      inv_kind,
      inv_target,
      inv_reason,
      "",
      "CORE",
      "missing-endpoint",
      "core typed relation",
  };
}

constexpr RelationSpec ext_spec(Id id, const char* name, F family, const char* group,
                                E subj, E obj, uint32_t req_q, uint32_t opt_q,
                                int8_t pol, bool sym, bool def, bool factive,
                                Enc enc, Inv inv_kind, Id inv_target,
                                const char* inv_reason, const char* binding,
                                const char* verdict, const char* refusal,
                                const char* evidence_note) {
  return RelationSpec{
      id,
      name,
      family,
      group,
      subj,
      obj,
      req_q,
      opt_q,
      pol,
      sym,
      def,
      factive,
      enc,
      inv_kind,
      inv_target,
      inv_reason,
      binding,
      verdict,
      refusal,
      evidence_note,
  };
}

constexpr bool ct_streq(const char* a, const char* b) {
  if (a == nullptr || b == nullptr) return a == b;
  while (*a != '\0' && *b != '\0') {
    if (*a != *b) return false;
    ++a;
    ++b;
  }
  return *a == *b;
}

// Structural invariants of a RelationSpec table.  Used both as a compile-time
// assertion over the shipped table and as a runtime validator that tests can
// feed deliberately mutated tables to (cut-wire mutation testing).
constexpr const char* validate_specs(const RelationSpec* specs, std::size_t count) {
  if (specs == nullptr || count == 0) return "empty-table";
  if (count > static_cast<std::size_t>(kSerializedCeiling) + 1) {
    return "count-exceeds-serialized-ceiling";
  }
  std::array<bool, static_cast<std::size_t>(Family::kFamilyCount)> seen{};
  for (std::size_t i = 0; i < count; ++i) {
    const RelationSpec& s = specs[i];
    if (static_cast<std::size_t>(s.id) != i) return "non-dense-id";
    if (s.name == nullptr || s.name[0] == '\0') return "empty-relation-name";
    for (std::size_t j = 0; j < i; ++j) {
      if (ct_streq(s.name, specs[j].name)) return "duplicate-relation-name";
    }
    const std::size_t fam = static_cast<std::size_t>(s.family);
    if (fam >= static_cast<std::size_t>(Family::kFamilyCount)) {
      return "family-out-of-range";
    }
    if (i == 0) {
      if (s.family != Family::kNone) return "sentinel-family-not-none";
    } else {
      if (s.family == Family::kNone) return "non-sentinel-family-none";
      seen[fam] = true;
    }
    if (static_cast<uint8_t>(s.subject) >= static_cast<uint8_t>(Endpoint::kEndpointCount)) {
      return "subject-endpoint-out-of-range";
    }
    if (static_cast<uint8_t>(s.object) >= static_cast<uint8_t>(Endpoint::kEndpointCount)) {
      return "object-endpoint-out-of-range";
    }
    if (static_cast<uint8_t>(s.encoding) > static_cast<uint8_t>(Encoding::kOperatorAnchor)) {
      return "encoding-out-of-range";
    }
    if ((s.required_qualifiers & ~kQualifierMask30) != 0u) {
      return "required-qualifier-out-of-mask";
    }
    if ((s.optional_qualifiers & ~kQualifierMask30) != 0u) {
      return "optional-qualifier-out-of-mask";
    }
    if (s.polarity != kPos && s.polarity != kNeg && s.polarity != kNeu) {
      return "invalid-polarity";
    }
    const std::size_t inv = static_cast<std::size_t>(s.inverse_target);
    switch (s.inverse_kind) {
      case InverseKind::kSelf:
        if (s.inverse_target != s.id) return "self-inverse-not-reflexive";
        break;
      case InverseKind::kNone:
        if (s.inverse_target != Id::kNone) return "no-inverse-has-target";
        break;
      case InverseKind::kNamed:
        if (inv >= count || s.inverse_target == s.id) return "named-inverse-invalid";
        if (specs[inv].inverse_kind != InverseKind::kNamed ||
            specs[inv].inverse_target != s.id) {
          return "named-inverse-not-reciprocal";
        }
        break;
      case InverseKind::kDelegated:
        if (inv >= count) return "delegated-inverse-invalid";
        break;
    }
  }
  for (std::size_t f = 1; f < static_cast<std::size_t>(Family::kFamilyCount); ++f) {
    if (!seen[f]) return "family-without-relation";
  }
  return nullptr;
}

inline constexpr std::array<RelationSpec, kRelationCount> kSpecs = {{
    // 0: None
    core_spec(Id::kNone, "none", F::kNone, "sentinel", E::kAny, E::kAny, 0u, 0u,
              kNeu, false, false, false, Inv::kNone, Id::kNone,
              "sentinel relation has no inverse"),

    // 1..6: Causal
    core_spec(Id::kCauses, "causes", F::kCausal, "causal", E::kAny, E::kAny, 0u,
              kQProof | kQScope | kQSourceSpan | kQTier, kPos, false, false, false,
              Inv::kNone, Id::kNone, "causal direction is asymmetric"),
    core_spec(Id::kPrevents, "prevents", F::kCausal, "causal", E::kAny, E::kAny, 0u,
              kQProof | kQScope | kQSourceSpan | kQTier, kNeg, false, false, false,
              Inv::kNone, Id::kNone, "prevention is asymmetric"),
    core_spec(Id::kEnables, "enables", F::kCausal, "causal", E::kAny, E::kAny, 0u,
              kQAssumption | kQScope | kQSourceSpan, kPos, false, false, false,
              Inv::kNone, Id::kNone, "enablement is asymmetric"),
    core_spec(Id::kInhibits, "inhibits", F::kCausal, "causal", E::kAny, E::kAny, 0u,
              kQScope | kQSourceSpan, kNeg, false, true, false, Inv::kNone, Id::kNone,
              "inhibition is asymmetric"),
    core_spec(Id::kMediates, "mediates", F::kCausal, "causal", E::kAny, E::kAny, 0u,
              kQModel | kQSourceSpan, kPos, false, false, false, Inv::kNone, Id::kNone,
              "mediation is asymmetric"),
    core_spec(Id::kConfounds, "confounds", F::kCausal, "causal", E::kAny, E::kAny, 0u,
              kQModel | kQConditioningSet | kQSourceSpan, kNeu, false, false, false,
              Inv::kNone, Id::kNone, "confounding is directed from common cause"),

    // 7..14: Temporal
    core_spec(Id::kBefore, "before", F::kTemporal, "temporal", E::kEvent, E::kEvent, 0u,
              kQInterval | kQSourceSpan, kNeu, false, false, false, Inv::kNamed,
              Id::kAfter, ""),
    core_spec(Id::kAfter, "after", F::kTemporal, "temporal", E::kEvent, E::kEvent, 0u,
              kQInterval | kQSourceSpan, kNeu, false, false, false, Inv::kNamed,
              Id::kBefore, ""),
    core_spec(Id::kMeets, "meets", F::kTemporal, "temporal", E::kEvent, E::kEvent, 0u,
              kQInterval | kQSourceSpan, kNeu, false, false, false, Inv::kNone,
              Id::kNone, "interval boundary abutment is directional"),
    core_spec(Id::kOverlaps, "overlaps", F::kTemporal, "temporal", E::kEvent, E::kEvent,
              0u, kQInterval | kQSourceSpan, kNeu, true, false, false, Inv::kSelf,
              Id::kOverlaps, ""),
    core_spec(Id::kDuring, "during", F::kTemporal, "temporal", E::kEvent, E::kEvent, 0u,
              kQInterval | kQSourceSpan, kNeu, false, false, false, Inv::kNone,
              Id::kNone, "containment within an interval is directional"),
    core_spec(Id::kStarts, "starts", F::kTemporal, "temporal", E::kEvent, E::kEvent, 0u,
              kQInterval | kQSourceSpan, kNeu, false, false, false, Inv::kNone,
              Id::kNone, "interval start-alignment is directional"),
    core_spec(Id::kFinishes, "finishes", F::kTemporal, "temporal", E::kEvent, E::kEvent,
              0u, kQInterval | kQSourceSpan, kNeu, false, false, false, Inv::kNone,
              Id::kNone, "interval finish-alignment is directional"),
    core_spec(Id::kTimeEquals, "time_equals", F::kTemporal, "temporal", E::kEvent,
              E::kEvent, 0u, kQInterval | kQSourceSpan, kNeu, true, false, false,
              Inv::kSelf, Id::kTimeEquals, ""),

    // 15..17: Mereological (part-whole)
    core_spec(Id::kPartOf, "part_of", F::kMereological, "mereological", E::kEntity,
              E::kEntity, 0u, kQScope | kQSourceSpan, kNeu, false, false, false,
              Inv::kNamed, Id::kHasPart, ""),
    core_spec(Id::kHasPart, "has_part", F::kMereological, "mereological", E::kEntity,
              E::kEntity, 0u, kQScope | kQSourceSpan, kNeu, false, false, false,
              Inv::kNamed, Id::kPartOf, ""),
    core_spec(Id::kComposedOf, "composed_of", F::kMereological, "mereological", E::kEntity,
              E::kEntity, 0u, kQScope | kQSourceSpan, kNeu, false, false, false,
              Inv::kNone, Id::kNone, "composition is directed from whole to constituents"),

    // 18..20: Taxonomic (is-a)
    core_spec(Id::kIsA, "is_a", F::kTaxonomic, "taxonomic", E::kEntity, E::kClass, 0u,
              kQScope | kQSourceSpan, kNeu, false, false, false, Inv::kNone, Id::kNone,
              "class membership does not reverse"),
    core_spec(Id::kInstanceOf, "instance_of", F::kTaxonomic, "taxonomic", E::kEntity,
              E::kClass, 0u, kQScope | kQSourceSpan, kNeu, false, false, false,
              Inv::kNone, Id::kNone, "instantiation does not reverse"),
    core_spec(Id::kSubclassOf, "subclass_of", F::kTaxonomic, "taxonomic", E::kClass,
              E::kClass, 0u, kQScope | kQSourceSpan, kNeu, false, false, false,
              Inv::kNone, Id::kNone, "class inclusion is asymmetric"),

    // 21..26: Functional / code-dependency
    core_spec(Id::kUsedFor, "used_for", F::kCodeDependency, "functional", E::kEntity,
              E::kAction, 0u, kQGoal | kQSourceSpan, kNeu, false, false, false,
              Inv::kNone, Id::kNone, "tool-to-purpose edge is asymmetric"),
    core_spec(Id::kProduces, "produces", F::kCodeDependency, "functional", E::kAny, E::kAny,
              0u, kQEffect | kQSourceSpan, kNeu, false, false, false, Inv::kNone,
              Id::kNone, "producer-to-product edge is asymmetric"),
    core_spec(Id::kConsumes, "consumes", F::kCodeDependency, "functional", E::kAny,
              E::kResource, 0u, kQUnits | kQSourceSpan, kNeu, false, false, false,
              Inv::kNone, Id::kNone, "consumer-to-resource edge is asymmetric"),
    core_spec(Id::kRequires, "requires", F::kCodeDependency, "code_dependency", E::kAny,
              E::kAny, 0u, kQScope | kQSourceSpan, kNeu, false, false, false,
              Inv::kNone, Id::kNone, "dependency requirement is asymmetric"),
    core_spec(Id::kMeasures, "measures", F::kMeasurement, "functional", E::kEntity,
              E::kAny, 0u, kQUnits | kQSourceSpan, kNeu, false, false, false,
              Inv::kNone, Id::kNone, "measurement is asymmetric"),
    core_spec(Id::kRegulates, "regulates", F::kFunctional, "functional", E::kAny, E::kAny,
              0u, kQScope | kQSourceSpan, kNeu, false, false, false, Inv::kNone,
              Id::kNone, "regulation is asymmetric"),

    // 27..32: Quantitative
    core_spec(Id::kGt, "gt", F::kComparison, "quantitative", E::kAny, E::kAny, 0u,
              kQValue | kQUnits, kNeu, false, false, false, Inv::kNamed, Id::kLt, ""),
    core_spec(Id::kLt, "lt", F::kComparison, "quantitative", E::kAny, E::kAny, 0u,
              kQValue | kQUnits, kNeu, false, false, false, Inv::kNamed, Id::kGt, ""),
    core_spec(Id::kProportional, "proportional", F::kQuantitative, "quantitative",
              E::kAny, E::kAny, 0u, kQModel | kQUnits, kNeu, true, false, false,
              Inv::kSelf, Id::kProportional, ""),
    core_spec(Id::kInverse, "inverse", F::kQuantitative, "quantitative", E::kAny, E::kAny,
              0u, kQModel | kQUnits, kNeu, true, false, false, Inv::kSelf,
              Id::kInverse, ""),
    core_spec(Id::kEqual, "equal", F::kQuantitative, "quantitative", E::kAny, E::kAny,
              0u, kQValue | kQUnits, kNeu, true, false, false, Inv::kSelf, Id::kEqual,
              ""),
    core_spec(Id::kApprox, "approx", F::kComparison, "quantitative", E::kAny, E::kAny,
              0u, kQValue | kQUnits, kNeu, true, false, false, Inv::kSelf, Id::kApprox,
              ""),

    // 33..37: Conditional
    core_spec(Id::kIfThen, "if_then", F::kConditional, "conditional", E::kProposition,
              E::kProposition, 0u, kQScope | kQSourceSpan, kNeu, false, false, false,
              Inv::kNone, Id::kNone, "conditional implication is asymmetric"),
    core_spec(Id::kUnless, "unless", F::kConditional, "conditional", E::kProposition,
              E::kProposition, 0u, kQScope | kQSourceSpan, kNeg, false, false, false,
              Inv::kNone, Id::kNone, "exception clause is asymmetric"),
    core_spec(Id::kOnlyIf, "only_if", F::kConditional, "conditional", E::kProposition,
              E::kProposition, 0u, kQScope | kQSourceSpan, kNeu, false, false, false,
              Inv::kNone, Id::kNone, "necessary conditional is asymmetric"),
    core_spec(Id::kSufficient, "sufficient", F::kConditional, "conditional",
              E::kProposition, E::kProposition, 0u, kQProof | kQScope, kPos, false, false,
              false, Inv::kNone, Id::kNone, "sufficiency is asymmetric"),
    core_spec(Id::kNecessary, "necessary", F::kConditional, "conditional",
              E::kProposition, E::kProposition, 0u, kQProof | kQScope, kPos, false, false,
              false, Inv::kNone, Id::kNone, "necessity is asymmetric"),

    // 38..40: Contrastive
    core_spec(Id::kContrast, "contrast", F::kContrastive, "contrastive", E::kAny, E::kAny,
              0u, kQSourceSpan, kNeu, true, false, false, Inv::kSelf, Id::kContrast, ""),
    core_spec(Id::kUnlike, "unlike", F::kContrastive, "contrastive", E::kAny, E::kAny, 0u,
              kQSourceSpan, kNeg, true, false, false, Inv::kSelf, Id::kUnlike, ""),
    core_spec(Id::kWhereas, "whereas", F::kContrastive, "contrastive", E::kProposition,
              E::kProposition, 0u, kQSourceSpan, kNeu, false, false, false, Inv::kNone,
              Id::kNone, "discourse contrast clause is ordered"),

    // 41..44: Evidential
    core_spec(Id::kSupports, "supports", F::kEvidential, "evidential", E::kAny,
              E::kProposition, 0u, kQSourceSpan | kQTier, kPos, true, false, false,
              Inv::kSelf, Id::kSupports, ""),
    core_spec(Id::kContradicts, "contradicts", F::kEvidential, "evidential",
              E::kProposition, E::kProposition, 0u, kQSourceSpan | kQTier, kNeg, true,
              false, false, Inv::kSelf, Id::kContradicts, ""),
    core_spec(Id::kEvidenceFor, "evidence_for", F::kEvidential, "evidential", E::kAny,
              E::kProposition, 0u, kQSourceSpan | kQTier, kPos, false, false, false,
              Inv::kNone, Id::kNone, "evidence direction is asymmetric"),
    core_spec(Id::kPredicts, "predicts", F::kEvidential, "evidential", E::kAny,
              E::kProposition, 0u, kQModel | kQSampleFrame, kNeu, false, false, false,
              Inv::kNone, Id::kNone, "prediction is asymmetric"),

    // 45..47: Analogical
    core_spec(Id::kSimilarTo, "similar_to", F::kAnalogical, "analogical", E::kAny, E::kAny,
              0u, kQScope, kPos, true, false, false, Inv::kSelf, Id::kSimilarTo, ""),
    core_spec(Id::kAnalogOf, "analog_of", F::kAnalogical, "analogical", E::kAny, E::kAny,
              0u, kQDisanalogy | kQScope, kPos, true, false, false, Inv::kSelf,
              Id::kAnalogOf, ""),
    core_spec(Id::kDiffersFrom, "differs_from", F::kAnalogical, "analogical", E::kAny,
              E::kAny, 0u, kQScope, kNeg, true, false, false, Inv::kSelf,
              Id::kDiffersFrom, ""),

    // 48..51: Intentional
    core_spec(Id::kIntends, "intends", F::kIntentional, "intentional", E::kAgent,
              E::kAction, 0u, kQAgent | kQSourceSpan, kPos, false, false, false,
              Inv::kNone, Id::kNone, "intentional attitude is asymmetric"),
    core_spec(Id::kWants, "wants", F::kIntentional, "intentional", E::kAgent, E::kAny, 0u,
              kQAgent | kQSourceSpan, kPos, false, false, false, Inv::kNone, Id::kNone,
              "desire is asymmetric"),
    core_spec(Id::kGoalOf, "goal_of", F::kIntentional, "intentional", E::kGoal, E::kAgent,
              0u, kQAgent | kQGoal, kPos, false, false, false, Inv::kNone, Id::kNone,
              "goal ownership is asymmetric"),
    core_spec(Id::kAgentReason, "agent_reason", F::kIntentional, "intentional",
              E::kProposition, E::kAction, 0u, kQAgent | kQSourceSpan, kNeu, false, false,
              false, Inv::kNone, Id::kNone, "reason-to-action link is asymmetric"),

    // 52..56: Spatial
    core_spec(Id::kContains, "contains", F::kSpatial, "spatial", E::kEntity, E::kEntity,
              0u, kQScope, kNeu, false, false, false, Inv::kNamed, Id::kInside, ""),
    core_spec(Id::kAdjacent, "adjacent", F::kSpatial, "spatial", E::kEntity, E::kEntity,
              0u, kQScope, kNeu, true, false, false, Inv::kSelf, Id::kAdjacent, ""),
    core_spec(Id::kAbove, "above", F::kSpatial, "spatial", E::kEntity, E::kEntity, 0u,
              kQScope, kNeu, false, false, false, Inv::kNamed, Id::kBelow, ""),
    core_spec(Id::kInside, "inside", F::kSpatial, "spatial", E::kEntity, E::kEntity, 0u,
              kQScope, kNeu, false, false, false, Inv::kNamed, Id::kContains, ""),
    core_spec(Id::kNear, "near", F::kSpatial, "spatial", E::kEntity, E::kEntity, 0u,
              kQScope, kNeu, true, false, false, Inv::kSelf, Id::kNear, ""),

    // 57..59: Identity
    core_spec(Id::kSameAs, "same_as", F::kIdentity, "identity", E::kAny, E::kAny, 0u,
              kQScope, kPos, true, false, false, Inv::kSelf, Id::kSameAs, ""),
    core_spec(Id::kAliasOf, "alias_of", F::kIdentity, "identity", E::kAny, E::kAny, 0u,
              kQScope, kPos, true, false, false, Inv::kSelf, Id::kAliasOf, ""),
    core_spec(Id::kDefines, "defines", F::kCodeDependency, "code_dependency", E::kAny, E::kAny,
              0u, kQSourceSpan, kNeu, false, false, false, Inv::kNone, Id::kNone,
              "definition is asymmetric"),

    // 60..62: Defeasible core
    core_spec(Id::kNormally, "normally", F::kDefeasible, "defeasible", E::kClass,
              E::kProposition, 0u, kQScope | kQCounterInstance, kPos, false, true, false,
              Inv::kNone, Id::kNone, "default rule is asymmetric"),
    core_spec(Id::kTypically, "typically", F::kDefeasible, "defeasible", E::kClass,
              E::kProposition, 0u, kQScope | kQCounterInstance, kPos, false, true, false,
              Inv::kNone, Id::kNone, "typicality default is asymmetric"),
    core_spec(Id::kUnlessException, "unless_exception", F::kDefeasible, "defeasible",
              E::kRule, E::kEntity, 0u, kQDefeated | kQScope, kNeg, false, false, false,
              Inv::kNone, Id::kNone, "defeat condition is asymmetric"),

    // 63..67: Provenance
    core_spec(Id::kSourcedFrom, "sourced_from", F::kProvenance, "provenance", E::kAny,
              E::kEntity, 0u, kQSourceSpan | kQTier, kPos, false, false, false,
              Inv::kNone, Id::kNone, "attribution is asymmetric"),
    core_spec(Id::kClaimsThat, "claims_that", F::kProvenance, "provenance", E::kAgent,
              E::kProposition, 0u, kQAgent | kQSourceSpan, kPos, false, false, false,
              Inv::kNone, Id::kNone, "claim attribution is asymmetric"),
    core_spec(Id::kDisputedBy, "disputed_by", F::kProvenance, "provenance",
              E::kProposition, E::kAgent, 0u, kQSourceSpan, kNeg, true, false, false,
              Inv::kSelf, Id::kDisputedBy, ""),
    core_spec(Id::kRetractedBy, "retracted_by", F::kProvenance, "provenance",
              E::kProposition, E::kEvent, 0u, kQInterval | kQSourceSpan, kNeg, false,
              false, false, Inv::kNone, Id::kNone, "retraction is asymmetric"),
    core_spec(Id::kTrustOf, "trust_of", F::kProvenance, "provenance", E::kAgent,
              E::kAgent, 0u, kQValue | kQTier, kNeu, false, false, false, Inv::kNone,
              Id::kNone, "trust is asymmetric"),

    // 68..71: Temporal persistence
    core_spec(Id::kPersistsUnlessChanged, "persists_unless_changed", F::kPersistence,
              "temporal", E::kState, E::kEvent, 0u,
              kQInterval | kQSourceSpan, kPos, false, true, false, Inv::kNone, Id::kNone,
              "inertia is asymmetric"),
    core_spec(Id::kChangedAt, "changed_at", F::kPersistence, "temporal", E::kState, E::kEvent,
              0u, kQInterval | kQSourceSpan, kNeu, false, false, false, Inv::kNone,
              Id::kNone, "change point is asymmetric"),
    core_spec(Id::kSupersedes, "supersedes", F::kPersistence, "temporal", E::kAny, E::kAny,
              0u, kQInterval | kQSourceSpan, kNeu, true, false, false, Inv::kSelf,
              Id::kSupersedes, ""),
    core_spec(Id::kValidDuring, "valid_during", F::kPersistence, "temporal", E::kProposition,
              E::kEvent, 0u, kQInterval | kQSourceSpan, kPos, true, false, false,
              Inv::kSelf, Id::kValidDuring, ""),

    // 72..75: Quantitative monotonic
    core_spec(Id::kIncreases, "increases", F::kMonotonic, "quantitative", E::kAny,
              E::kAny, 0u, kQModel | kQUnits, kPos, false, false, false, Inv::kNone,
              Id::kNone, "monotonic increase is asymmetric"),
    core_spec(Id::kDecreases, "decreases", F::kMonotonic, "quantitative", E::kAny,
              E::kAny, 0u, kQModel | kQUnits, kNeg, false, false, false, Inv::kNone,
              Id::kNone, "monotonic decrease is asymmetric"),
    core_spec(Id::kMonotonic, "monotonic", F::kMonotonic, "quantitative", E::kAny,
              E::kAny, 0u, kQModel, kPos, false, false, false, Inv::kNone, Id::kNone,
              "monotonic functional dependence is asymmetric"),
    core_spec(Id::kSignOf, "sign_of", F::kMonotonic, "quantitative", E::kAny, E::kAny,
              0u, kQValue, kNeu, false, false, false, Inv::kNone, Id::kNone,
              "sign assignment is asymmetric"),

    // 76..78: Dimensional
    core_spec(Id::kUnitOf, "unit_of", F::kDimensional, "dimensional", E::kEntity,
              E::kAny, 0u, kQUnits, kNeu, false, false, false, Inv::kNone, Id::kNone,
              "unit assignment is asymmetric"),
    core_spec(Id::kDimensionallyCompatible, "dimensionally_compatible", F::kDimensional,
              "dimensional", E::kAny, E::kAny, 0u, kQUnits, kPos, true, false, false,
              Inv::kSelf, Id::kDimensionallyCompatible, ""),
    core_spec(Id::kConvertsTo, "converts_to", F::kDimensional, "dimensional", E::kAny,
              E::kAny, 0u, kQUnits | kQValue, kNeu, false, false, false, Inv::kNone,
              Id::kNone, "unit conversion carries a directional factor"),

    // 79..81: Conservation
    core_spec(Id::kSumsTo, "sums_to", F::kConservation, "conservation", E::kAny, E::kAny,
              0u, kQUnits | kQValue, kNeu, true, false, false, Inv::kSelf, Id::kSumsTo,
              ""),
    core_spec(Id::kConserves, "conserves", F::kConservation, "conservation", E::kAny,
              E::kAny, 0u, kQModel | kQUnits, kPos, true, false, false, Inv::kSelf,
              Id::kConserves, ""),
    core_spec(Id::kBalances, "balances", F::kConservation, "conservation", E::kAny,
              E::kAny, 0u, kQUnits | kQValue, kNeu, true, false, false, Inv::kSelf,
              Id::kBalances, ""),

    // 82..84: Causal diagnostic
    core_spec(Id::kExplains, "explains", F::kDiagnostic, "causal", E::kAny, E::kAny, 0u,
              kQProof | kQModel | kQSourceSpan, kPos, false, false, false, Inv::kNone,
              Id::kNone, "explanation is asymmetric"),
    core_spec(Id::kTestToDiscriminate, "test_to_discriminate", F::kDiagnostic,
              "evidential", E::kAction, E::kProposition, 0u, kQAlternatives | kQProof,
              kPos, false, false, false, Inv::kNone, Id::kNone,
              "discriminating test is asymmetric"),
    core_spec(Id::kFaultIf, "fault_if", F::kDiagnostic, "diagnostic", E::kState, E::kState,
              0u, kQProof | kQSourceSpan, kNeg, false, false, false, Inv::kNone,
              Id::kNone, "diagnostic fault condition is asymmetric"),

    // 85..86: Structural analogy
    core_spec(Id::kSameStructureAs, "same_structure_as", F::kStructural, "analogical",
              E::kPattern, E::kPattern, 0u, kQScope | kQDisanalogy, kPos, true, false,
              false, Inv::kSelf, Id::kSameStructureAs, ""),
    core_spec(Id::kBreaksAt, "breaks_at", F::kStructural, "analogical", E::kPattern,
              E::kState, 0u, kQDisanalogy | kQScope, kNeg, false, false, false,
              Inv::kNone, Id::kNone, "analogy breakdown point is asymmetric"),

    // 87..90: Composed / inherited core
    core_spec(Id::kContributes, "contributes", F::kCompositional, "causal", E::kAny, E::kAny, 0u,
              kQScope | kQSourceSpan, kPos, false, true, false, Inv::kNone, Id::kNone,
              "partial contribution is asymmetric"),
    core_spec(Id::kCausalInPart, "causal_in_part", F::kCompositional, "causal", E::kAny, E::kAny,
              0u, kQScope | kQSourceSpan, kPos, false, true, false, Inv::kNone, Id::kNone,
              "partial causal link is asymmetric"),
    core_spec(Id::kInheritedPart, "inherited_part", F::kInheritance, "property",
              E::kEntity, E::kEntity, 0u, kQScope, kNeu, false, true, false, Inv::kNone,
              Id::kNone, "inherited component relation is asymmetric"),
    core_spec(Id::kEvidentialChain, "evidential_chain", F::kEvidential, "evidential",
              E::kAny, E::kProposition, 0u, kQSourceSpan | kQTier, kPos, false, true,
              false, Inv::kNone, Id::kNone, "multi-hop evidence chain is asymmetric"),

    // 91: Spatial completion
    core_spec(Id::kBelow, "below", F::kSpatial, "spatial", E::kEntity, E::kEntity, 0u,
              kQScope, kNeu, false, false, false, Inv::kNamed, Id::kAbove, ""),

    // 92..95: Modal
    ext_spec(Id::kNecessarilyEntails, "necessarily_entails", F::kModal, "modal",
             E::kProposition, E::kProposition, kQWorld | kQProof, kQSourceSpan | kQTier,
             kPos, false, false, true, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "the converse is a distinct claim: consequent does not entail antecedent",
             "sufficient", "PARTIAL", "missing-world-model",
             "declared world model plus proof certificate; source span alone is not proof"),
    ext_spec(Id::kPossiblyEntails, "possibly_entails", F::kModal, "modal",
             E::kProposition, E::kProposition, kQWorld | kQCounterInstance,
             kQProof | kQSourceSpan, kPos, false, false, false, Enc::kEdge2Qual,
             Inv::kNone, Id::kNone,
             "possibility is not reversible across propositions",
             "", "NEW", "missing-witness-world",
             "admissibility witness world plus retained counterexample worlds"),
    ext_spec(Id::kPossibleUnder, "possible_under", F::kModal, "modal", E::kProposition,
             E::kWorldModel, kQWorld, kQAssumption | kQSourceSpan, kPos, false, false,
             false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "world model endpoint is not a claim-bearing proposition",
             "", "NEW", "unstated-model-identity",
             "explicit stored world/model identity; no language-only promotion"),
    ext_spec(Id::kIncompatibleWith, "incompatible_with", F::kModal, "modal",
             E::kProposition, E::kProposition, kQWorld, kQSourceSpan | kQTier, kNeg, true,
             false, false, Enc::kEdge2Qual, Inv::kSelf, Id::kIncompatibleWith, "",
             "", "NEW", "world-scope-mismatch",
             "both propositions evaluated within the same declared world model"),

    // 96..100: Epistemic
    ext_spec(Id::kKnowsThat, "knows_that", F::kEpistemic, "epistemic", E::kAgent,
             E::kProposition, kQAgent | kQProof, kQInterval | kQSourceSpan, kPos, false,
             false, true, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "agent and proposition have distinct endpoint types",
             "claims_that", "PARTIAL", "knowledge-criterion-unmet",
             "evidence meeting the configured knowledge criterion; trust alone is insufficient"),
    ext_spec(Id::kBelievesThat, "believes_that", F::kEpistemic, "epistemic", E::kAgent,
             E::kProposition, kQAgent, kQInterval | kQSourceSpan | kQTier, kPos, false,
             false, false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "agent and proposition have distinct endpoint types",
             "claims_that", "PARTIAL", "missing-agent",
             "holder agent plus attribution span; attributed, never world fact"),
    ext_spec(Id::kDisbelievesThat, "disbelieves_that", F::kEpistemic, "epistemic",
             E::kAgent, E::kProposition, kQAgent, kQInterval | kQSourceSpan, kNeg, false,
             false, false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "agent and proposition have distinct endpoint types",
             "disputed_by", "PARTIAL", "absence-of-evidence-is-not-disbelief",
             "explicit rejection by the agent; missing evidence never creates this edge"),
    ext_spec(Id::kUncertainAbout, "uncertain_about", F::kEpistemic, "epistemic", E::kAgent,
             E::kProposition, kQAgent | kQAlternatives, kQSourceSpan | kQTier, kNeu, false,
             false, false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "agent and proposition have distinct endpoint types",
             "", "NEW", "no-alternative-set",
             "unresolved alternative set and source; never coerced to a scalar"),
    ext_spec(Id::kCommonKnowledgeOf, "common_knowledge_of", F::kEpistemic, "epistemic",
             E::kGroup, E::kProposition, kQGroup | kQWorld, kQSourceSpan, kPos, false,
             false, true, Enc::kEdge2Record, Inv::kNone, Id::kNone,
             "recursive common-knowledge operator is not a reversible binary edge",
             "", "WRONG-ABSTRACTION", "recursive-expansion-refused",
             "stored as one group/world operator record without unbounded expansion"),

    // 101..105: Deontic
    ext_spec(Id::kObligatedTo, "obligated_to", F::kDeontic, "deontic", E::kAgent,
             E::kAction, kQNorm | kQAgent | kQInterval,
             kQJurisdiction | kQSourceSpan | kQTier, kPos, false, true, false,
             Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "norm, agent, and action are distinct endpoint kinds",
             "", "NEW", "missing-norm-or-interval",
             "norm source, version, jurisdiction, obligated agent, and validity interval"),
    ext_spec(Id::kPermittedTo, "permitted_to", F::kDeontic, "deontic", E::kAgent,
             E::kAction, kQNorm | kQAgent, kQJurisdiction | kQInterval | kQSourceSpan,
             kPos, false, true, false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "norm, agent, and action are distinct endpoint kinds",
             "", "NEW", "permission-is-not-recommendation",
             "permitting norm, agent, and jurisdiction; never rendered as recommendation"),
    ext_spec(Id::kForbiddenTo, "forbidden_to", F::kDeontic, "deontic", E::kAgent,
             E::kAction, kQNorm | kQAgent, kQJurisdiction | kQInterval | kQSourceSpan,
             kNeg, false, true, false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "norm, agent, and action are distinct endpoint kinds",
             "", "NEW", "missing-norm",
             "prohibiting norm, version, and jurisdiction; conflicts are escalated"),
    ext_spec(Id::kDischargesObligation, "discharges_obligation", F::kNormCompliance, "deontic",
             E::kEvent, E::kAction, kQNorm | kQExposure, kQProof | kQSourceSpan, kPos,
             false, false, false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "event discharges obligation; direction does not reverse",
             "", "NEW", "obligation-scope-mismatch",
             "obligation scope and deadline matched by event with proof"),
    ext_spec(Id::kViolatesObligation, "violates_obligation", F::kNormCompliance, "deontic",
             E::kEvent, E::kAction, kQNorm | kQProof, kQInterval | kQSourceSpan, kNeg,
             false, false, false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "violation is directed from event to obligated action",
             "", "NEW", "missing-norm-version",
             "applicable norm version plus evidence span"),

    // 106..109: Probabilistic / belief update
    ext_spec(Id::kProbabilityOf, "probability_of", F::kProbabilistic, "probabilistic",
             E::kWorldModel, E::kProposition, kQModel | kQValue | kQSampleFrame,
             kQWorld | kQSourceSpan | kQTier, kNeu, false, false, false,
             Enc::kEdge2Record, Inv::kNone, Id::kNone,
             "probability valuation has no reverse edge",
             "", "WRONG-ABSTRACTION", "uncalibrated-sample-frame",
             "calibrated ppm value with sample frame and calibration state"),
    ext_spec(Id::kConditionallyIndependentOf, "conditionally_independent_of",
             F::kProbabilistic, "probabilistic", E::kProposition, E::kProposition,
             kQModel | kQConditioningSet, kQSampleFrame | kQSourceSpan, kNeu, true, false,
             false, Enc::kEdge2Record, Inv::kSelf, Id::kConditionallyIndependentOf, "",
             "", "WRONG-ABSTRACTION", "missing-conditioning-set",
             "model and explicit conditioning set Z; non-observation is not independence"),
    ext_spec(Id::kUpdatesBeliefToward, "updates_belief_toward", F::kBeliefUpdate,
             "belief_update", E::kEvent, E::kProposition,
             kQAgent | kQPriorPosterior | kQModel, kQSourceSpan | kQTier, kNeu, false,
             false, false, Enc::kOperatorAnchor, Inv::kNone, Id::kNone,
             "belief update is a state-transforming operator without reverse edge",
             "", "WRONG-ABSTRACTION", "no-prior-or-posterior",
             "exact quantized prior, likelihood, and posterior under deciding model"),
    ext_spec(Id::kLikelihoodEvidenceFor, "likelihood_evidence_for", F::kBeliefUpdate,
             "probabilistic", E::kEvent, E::kProposition, kQModel | kQValue,
             kQSampleFrame | kQSourceSpan, kPos, false, false, false, Enc::kEdge2Qual,
             Inv::kNone, Id::kNone,
             "evidence event and hypothesis proposition have distinct endpoint types",
             "evidence_for", "PARTIAL", "missing-hypothesis-pair",
             "both competing hypotheses and comparative likelihood ratio with sample frame"),

    // 110..113: Induction / rule refinement
    ext_spec(Id::kInstanceSupportsRule, "instance_supports_rule", F::kInduction,
             "induction", E::kEntity, E::kRule, kQScope | kQCounterInstance,
             kQSampleFrame | kQSourceSpan | kQTier, kPos, false, true, false,
             Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "instance-to-rule support is not universal proof and does not reverse",
             "evidence_for", "PARTIAL", "no-sample-frame",
             "sample frame plus retained counterinstances"),
    ext_spec(Id::kGeneralizesTo, "generalizes_to", F::kInduction, "induction",
             E::kPattern, E::kClass, kQScope,
             kQSampleFrame | kQProof | kQSourceSpan | kQTier, kPos, false, true, false,
             Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "class does not inductively generalize back to pattern",
             "is_a", "PARTIAL", "no-held-out-support",
             "scope, coverage, and held-out support required before ratification"),
    ext_spec(Id::kSpecializesRule, "specializes_rule", F::kInduction, "induction",
             E::kRule, E::kRule, kQScope | kQProof, kQSourceSpan, kPos, false, false,
             false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "rule narrowing is directed from narrower to wider rule",
             "subclass_of", "PARTIAL", "scope-inclusion-unproved",
             "proof of scope inclusion between rules"),
    ext_spec(Id::kExceptionToRule, "exception_to_rule", F::kInduction, "induction",
             E::kEntity, E::kRule, kQDefeated | kQScope, kQSourceSpan | kQTier, kNeg,
             false, true, false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "defeated default rule does not defeat the exception instance",
             "unless_exception", "ALREADY-PRESENT", "defeated-default-not-named",
             "named defeated default rule plus context"),

    // 114..119: Planning
    ext_spec(Id::kPreconditionForAction, "precondition_for_action", F::kPlanning,
             "planning", E::kState, E::kAction, kQInterval, kQSourceSpan | kQScope, kPos,
             false, false, false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "precondition state precedes action",
             "requires", "ALREADY-PRESENT", "action-endpoint-type-required",
             "typed state and action with pre-state validity window"),
    ext_spec(Id::kAchievesGoal, "achieves_goal", F::kPlanning, "planning", E::kAction,
             E::kGoal, kQEffect | kQProof, kQSourceSpan | kQAssumption, kPos, false,
             false, false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "goal does not achieve the action",
             "produces", "PARTIAL", "no-postcondition-verifier",
             "predicted effects plus checkable postcondition verifier"),
    ext_spec(Id::kBlocksGoal, "blocks_goal", F::kPlanning, "planning", E::kAny, E::kGoal,
             kQProof, kQSourceSpan, kNeg, false, false, false, Enc::kEdge2Qual,
             Inv::kNone, Id::kNone,
             "goal does not block the impeding condition",
             "prevents", "ALREADY-PRESENT", "goal-endpoint-type-required",
             "causal evidence or model for blocking a goal-typed object"),
    ext_spec(Id::kSubgoalOf, "subgoal_of", F::kPlanning, "planning", E::kGoal, E::kGoal,
             kQPlan, kQSourceSpan, kPos, false, false, false, Enc::kEdge2Qual,
             Inv::kDelegated, Id::kHasPart,
             "inverse delegates to bound part_of/has_part pair",
             "part_of", "ALREADY-PRESENT", "goal-cycle",
             "owning plan id and acyclic goal graph"),
    ext_spec(Id::kAlternativePlanTo, "alternative_plan_to", F::kPlanning, "planning",
             E::kPlan, E::kPlan, kQGoal | kQValue, kQAssumption | kQSourceSpan, kNeu,
             true, false, false, Enc::kEdge2Qual, Inv::kSelf, Id::kAlternativePlanTo, "",
             "", "NEW", "no-shared-goal",
             "shared goal plus each plan's cost and assumptions"),
    ext_spec(Id::kResourceRequiredBy, "resource_required_by", F::kPlanning, "planning",
             E::kResource, E::kAction, kQUnits | kQInterval, kQSourceSpan, kNeu, false,
             false, false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "action does not supply the resource it consumes",
             "requires", "ALREADY-PRESENT", "missing-units",
             "units, quantity, availability interval, and source"),

    // 120..124: Speech-act / discourse
    ext_spec(Id::kAsserts, "asserts", F::kSpeechAct, "discourse", E::kUtterance,
             E::kProposition, kQSpeaker | kQTurn, kQInterval | kQSourceSpan, kPos, false,
             false, false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "utterance-to-proposition attribution does not reverse",
             "claims_that", "ALREADY-PRESENT", "missing-speaker-attribution",
             "speaker, turn, and timestamps; attributed, never verified fact"),
    ext_spec(Id::kPresupposes, "presupposes", F::kDiscourse, "discourse", E::kUtterance,
             E::kProposition, kQTurn, kQSourceSpan | kQTier, kNeu, false, false, false,
             Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "utterance presupposes background proposition, not reverse",
             "", "NEW", "presupposition-treated-as-fact",
             "trigger span and background proposition; may be false"),
    ext_spec(Id::kImplicates, "implicates", F::kDiscourse, "discourse", E::kUtterance,
             E::kProposition, kQTurn | kQSpeaker, kQSourceSpan | kQTier, kNeu, false, true,
             false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "pragmatic implicature does not reverse into utterance",
             "", "NEW", "implicature-rendered-as-quotation",
             "attribution plus cancellability marker; always defeasible"),
    ext_spec(Id::kRespondsTo, "responds_to", F::kSpeechAct, "discourse", E::kUtterance,
             E::kUtterance, kQTurn, kQResponseKind | kQSourceSpan, kNeu, false, false,
             false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "addressivity is directional and distinct from temporal order",
             "", "NEW", "missing-turn-provenance",
             "both turn ids and response kind"),
    ext_spec(Id::kCommitsSpeakerTo, "commits_speaker_to", F::kSpeechAct, "discourse",
             E::kUtterance, E::kAction, kQSpeaker | kQExposure,
             kQNorm | kQInterval | kQSourceSpan, kPos, false, true, false,
             Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "self-assumed commitment is directed from utterance to action",
             "", "NEW", "missing-expiry",
             "scope, expiry, and discharge/violation path"),

    // 125: Affordance
    ext_spec(Id::kAffordsAction, "affords_action", F::kAffordance, "affordance",
             E::kEntity, E::kAction, kQCapability | kQAssumption, kQScope | kQSourceSpan,
             kPos, false, true, false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "dispositional affordance is directed from entity to action",
             "enables", "ALREADY-PRESENT", "missing-capability-class",
             "agent capability class plus physical/social assumptions"),

    // 126..128: Narrative / case adaptation
    ext_spec(Id::kViolatesScriptExpectation, "violates_script_expectation", F::kScript,
             "narrative", E::kEvent, E::kPattern, kQScript, kQSourceSpan | kQTier, kNeg,
             false, true, false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "script expectation is the defeated side",
             "unless_exception", "PARTIAL", "surprise-is-not-contradiction",
             "learned sequence expectation id; not a logical contradiction"),
    ext_spec(Id::kResolvesConflict, "resolves_conflict", F::kNarrative, "narrative",
             E::kEvent, E::kConflict, kQProof | kQEffect, kQSourceSpan, kPos, false, false,
             false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "conflict does not resolve the event",
             "", "NEW", "no-prior-conflict",
             "prior recorded conflict plus holding postcondition"),
    ext_spec(Id::kAdaptsCaseFor, "adapts_case_for", F::kCaseAdaptation, "case_adaptation",
             E::kCase, E::kProblem, kQDisanalogy | kQScope, kQSourceSpan | kQTier, kPos,
             false, false, false, Enc::kEdge2Qual, Inv::kNone, Id::kNone,
             "case adaptation is directed toward the target problem",
             "analog_of", "PARTIAL", "blind-copy-without-disanalogy",
             "source/target differences plus explicit disanalogy list"),
}};

constexpr bool verify_table_indices() {
  for (std::size_t i = 0; i < kSpecs.size(); ++i) {
    if (static_cast<std::size_t>(kSpecs[i].id) != i) return false;
  }
  return true;
}

static_assert(verify_table_indices(),
              "kSpecs must be densely indexed 0..128 matching Id enum values");
static_assert(validate_specs(kSpecs.data(), kSpecs.size()) == nullptr,
              "kSpecs must satisfy every relation-vocabulary structural invariant");

void fnv_bytes(uint64_t& h, const void* data, std::size_t len) {
  const auto* p = static_cast<const unsigned char*>(data);
  for (std::size_t i = 0; i < len; ++i) {
    h ^= static_cast<uint64_t>(p[i]);
    h *= 1099511628211ull;
  }
}

void fnv_cstr(uint64_t& h, const char* s) {
  if (s == nullptr) {
    const unsigned char nul = 0xffu;
    fnv_bytes(h, &nul, 1);
    return;
  }
  const std::size_t n = std::strlen(s);
  fnv_bytes(h, s, n);
  const unsigned char sep = 0x00u;
  fnv_bytes(h, &sep, 1);
}

bool set_composed(Id* out_rel, int32_t* out_confidence_ppm, bool* out_defeasible,
                  Id rel, int32_t conf_ppm, bool defeasible) {
  if (out_rel != nullptr) *out_rel = rel;
  if (out_confidence_ppm != nullptr) *out_confidence_ppm = conf_ppm;
  if (out_defeasible != nullptr) *out_defeasible = defeasible;
  return true;
}

bool is_identity_rel(Id r) {
  return r == Id::kSameAs || r == Id::kAliasOf || r == Id::kEqual;
}

bool is_non_composable_guard(Id r) {
  return r == Id::kNone || r == Id::kRetractedBy || r == Id::kDisputedBy ||
         r == Id::kProbabilityOf;
}

}  // namespace

std::size_t relation_count() { return kRelationCount; }

bool validate_relation_specs(const RelationSpec* specs, std::size_t count,
                             const char** out_reason) {
  const char* why = validate_specs(specs, count);
  if (out_reason != nullptr) *out_reason = (why != nullptr) ? why : "ok";
  return why == nullptr;
}

bool relation_vocabulary_valid() {
  return validate_specs(kSpecs.data(), kSpecs.size()) == nullptr;
}

const RelationSpec* relation_spec(Id id) {
  const uint8_t v = static_cast<uint8_t>(id);
  if (v >= kRelationCount) return nullptr;
  return &kSpecs[v];
}

const RelationSpec* relation_spec_at(std::size_t index) {
  if (index >= kRelationCount) return nullptr;
  return &kSpecs[index];
}

const RelationSpec* find_relation(const char* name) {
  if (name == nullptr) return nullptr;
  Id id = Id::kNone;
  if (!parse_relation(std::string_view(name), &id)) return nullptr;
  return relation_spec(id);
}

const char* relation_name(Id id) {
  const RelationSpec* s = relation_spec(id);
  return s != nullptr ? s->name : "unknown";
}

bool parse_relation(std::string_view name, Id* out) {
  for (const RelationSpec& s : kSpecs) {
    if (name == s.name) {
      if (out != nullptr) *out = s.id;
      return true;
    }
  }
  return false;
}

bool is_valid_relation_id(uint8_t v) { return v < kRelationCount; }

bool is_extended_relation_id(uint8_t v) {
  return v >= kExtendedBaseId && v <= kExtendedLastId;
}

Id inverse_relation(Id id, InverseKind* out_kind) {
  const RelationSpec* s = relation_spec(id);
  if (s == nullptr) {
    if (out_kind != nullptr) *out_kind = InverseKind::kNone;
    return Id::kNone;
  }
  if (out_kind != nullptr) *out_kind = s->inverse_kind;
  return s->inverse_target;
}

bool relations_conflict(Id a, Id b, const char** out_reason) {
  auto pair = [&](Id x, Id y) { return (a == x && b == y) || (a == y && b == x); };
  const char* why = nullptr;
  if (pair(Id::kCauses, Id::kPrevents)) why = "cause-vs-prevent";
  else if (pair(Id::kEnables, Id::kInhibits)) why = "enable-vs-inhibit";
  else if (pair(Id::kSupports, Id::kContradicts)) why = "support-vs-contradict";
  else if (pair(Id::kEvidenceFor, Id::kContradicts)) why = "evidence-vs-contradict";
  else if (pair(Id::kSameAs, Id::kDiffersFrom)) why = "identity-vs-difference";
  else if (pair(Id::kGt, Id::kLt) || pair(Id::kEqual, Id::kGt) ||
           pair(Id::kEqual, Id::kLt))
    why = "quantitative-order";
  else if (pair(Id::kBefore, Id::kAfter)) why = "temporal-order";
  else if (pair(Id::kNormally, Id::kUnlessException) ||
           pair(Id::kTypically, Id::kUnlessException))
    why = "exception-defeats-default";
  else if (pair(Id::kIncreases, Id::kDecreases)) why = "sign-conflict";
  else if (pair(Id::kClaimsThat, Id::kRetractedBy)) why = "retracted-claim";
  else if (pair(Id::kAbove, Id::kBelow)) why = "spatial-order";
  else if (pair(Id::kPermittedTo, Id::kForbiddenTo)) why = "permission-vs-prohibition";
  else if (pair(Id::kObligatedTo, Id::kForbiddenTo)) why = "obligation-vs-prohibition";
  else if (pair(Id::kAchievesGoal, Id::kBlocksGoal)) why = "achieve-vs-block-goal";
  else if (pair(Id::kKnowsThat, Id::kDisbelievesThat)) why = "knowledge-vs-disbelief";
  else if (pair(Id::kBelievesThat, Id::kDisbelievesThat)) why = "belief-vs-disbelief";
  else if (pair(Id::kNecessarilyEntails, Id::kIncompatibleWith))
    why = "entailment-vs-incompatibility";

  if (out_reason != nullptr) *out_reason = why != nullptr ? why : "none";
  return why != nullptr;
}

const char* family_name(Family f) {
  switch (f) {
    case Family::kNone: return "none";
    case Family::kCausal: return "causal";
    case Family::kTemporal: return "temporal";
    case Family::kMereological: return "mereological";
    case Family::kTaxonomic: return "taxonomic";
    case Family::kFunctional: return "functional";
    case Family::kQuantitative: return "quantitative";
    case Family::kConditional: return "conditional";
    case Family::kContrastive: return "contrastive";
    case Family::kEvidential: return "evidential";
    case Family::kAnalogical: return "analogical";
    case Family::kIntentional: return "intentional";
    case Family::kSpatial: return "spatial";
    case Family::kIdentity: return "identity";
    case Family::kDefeasible: return "defeasible";
    case Family::kProvenance: return "provenance";
    case Family::kModal: return "modal";
    case Family::kEpistemic: return "epistemic";
    case Family::kDeontic: return "deontic";
    case Family::kProbabilistic: return "probabilistic";
    case Family::kInduction: return "induction";
    case Family::kPlanning: return "planning";
    case Family::kDiscourse: return "discourse";
    case Family::kAffordance: return "affordance";
    case Family::kNarrative: return "narrative";
    case Family::kPersistence: return "persistence";
    case Family::kMonotonic: return "monotonic";
    case Family::kDimensional: return "dimensional";
    case Family::kConservation: return "conservation";
    case Family::kDiagnostic: return "diagnostic";
    case Family::kStructural: return "structural";
    case Family::kInheritance: return "inheritance";
    case Family::kCompositional: return "compositional";
    case Family::kComparison: return "comparison";
    case Family::kMeasurement: return "measurement";
    case Family::kCodeDependency: return "code_dependency";
    case Family::kBeliefUpdate: return "belief_update";
    case Family::kNormCompliance: return "norm_compliance";
    case Family::kSpeechAct: return "speech_act";
    case Family::kScript: return "script";
    case Family::kCaseAdaptation: return "case_adaptation";
    case Family::kFamilyCount: break;
  }
  return "unknown";
}

const char* endpoint_name(Endpoint e) {
  switch (e) {
    case Endpoint::kAny: return "any";
    case Endpoint::kProposition: return "proposition";
    case Endpoint::kEntity: return "entity";
    case Endpoint::kState: return "state";
    case Endpoint::kAction: return "action";
    case Endpoint::kEvent: return "event";
    case Endpoint::kAgent: return "agent";
    case Endpoint::kGroup: return "group";
    case Endpoint::kNorm: return "norm";
    case Endpoint::kGoal: return "goal";
    case Endpoint::kResource: return "resource";
    case Endpoint::kPlan: return "plan";
    case Endpoint::kUtterance: return "utterance";
    case Endpoint::kRule: return "rule";
    case Endpoint::kPattern: return "pattern";
    case Endpoint::kClass: return "class";
    case Endpoint::kWorldModel: return "world_model";
    case Endpoint::kConflict: return "conflict";
    case Endpoint::kCase: return "case";
    case Endpoint::kProblem: return "problem";
    case Endpoint::kEndpointCount: break;
  }
  return "unknown-endpoint";
}

const char* encoding_name(Encoding e) {
  switch (e) {
    case Encoding::kEdge2Qual: return "edge2+qual";
    case Encoding::kEdge2Record: return "edge2+record";
    case Encoding::kOperatorAnchor: return "operator-anchor";
  }
  return "unknown-encoding";
}

const char* inverse_kind_name(InverseKind k) {
  switch (k) {
    case InverseKind::kSelf: return "self";
    case InverseKind::kNone: return "no-inverse";
    case InverseKind::kDelegated: return "delegated";
    case InverseKind::kNamed: return "named";
  }
  return "unknown-inverse";
}

bool compose_relations(Id first, Id second, Id* out_rel,
                       int32_t* out_confidence_ppm, bool* out_defeasible) {
  const RelationSpec* sa = relation_spec(first);
  const RelationSpec* sb = relation_spec(second);
  if (sa == nullptr || sb == nullptr) return false;
  if (is_non_composable_guard(first) || is_non_composable_guard(second)) return false;

  const bool base_def = sa->defeasible || sb->defeasible;

  // Identity laws (same_as exact; alias_of / equal minor attenuation on non-identity).
  if (is_identity_rel(first)) {
    const int32_t c = (first == Id::kSameAs) ? 1000000 : 980000;
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, second, c,
                        sb->defeasible);
  }
  if (is_identity_rel(second)) {
    const int32_t c = (second == Id::kSameAs) ? 1000000 : 980000;
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, first, c,
                        sa->defeasible);
  }

  // Causal chains (double prevention explicitly refused as ambiguous).
  if (first == Id::kCauses) {
    switch (second) {
      case Id::kCauses:
        return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kCauses,
                            920000, base_def);
      case Id::kPrevents:
        return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kPrevents,
                            900000, base_def);
      case Id::kEnables:
        return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kEnables,
                            880000, base_def);
      case Id::kInhibits:
        return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kInhibits,
                            850000, true);
      case Id::kMediates:
        return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kCauses,
                            870000, base_def);
      case Id::kIncreases:
        return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kIncreases,
                            900000, base_def);
      case Id::kDecreases:
        return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kDecreases,
                            900000, base_def);
      case Id::kBefore:
        return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kBefore,
                            950000, false);
      case Id::kCausalInPart:
        return set_composed(out_rel, out_confidence_ppm, out_defeasible,
                            Id::kCausalInPart, 820000, true);
      default:
        break;
    }
  }
  if (first == Id::kPrevents) {
    switch (second) {
      case Id::kCauses:
        return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kPrevents,
                            860000, true);
      case Id::kEnables:
        return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kPrevents,
                            820000, true);
      case Id::kPrevents:
        return false;  // double prevention is non-monotonic / ambiguous
      default:
        break;
    }
  }
  if (first == Id::kEnables) {
    switch (second) {
      case Id::kCauses:
        return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kEnables,
                            850000, base_def);
      case Id::kEnables:
        return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kEnables,
                            860000, base_def);
      case Id::kInhibits:
        return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kInhibits,
                            780000, true);
      default:
        break;
    }
  }
  if (first == Id::kInhibits && (second == Id::kCauses || second == Id::kEnables)) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kInhibits,
                        780000, true);
  }
  if (first == Id::kMediates && second == Id::kCauses) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kCauses, 870000,
                        base_def);
  }
  if (first == Id::kExplains && second == Id::kExplains) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kExplains,
                        840000, true);
  }
  if (first == Id::kContributes &&
      (second == Id::kCauses || second == Id::kContributes)) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kContributes,
                        800000, true);
  }
  if (first == Id::kCausalInPart && second == Id::kCauses) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kCausalInPart,
                        800000, true);
  }

  // Temporal chains (Allen interval core).
  if (first == Id::kBefore) {
    if (second == Id::kBefore || second == Id::kMeets || second == Id::kDuring ||
        second == Id::kStarts || second == Id::kFinishes || second == Id::kTimeEquals) {
      return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kBefore,
                          980000, false);
    }
  }
  if (first == Id::kAfter && (second == Id::kAfter || second == Id::kTimeEquals)) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kAfter, 980000,
                        false);
  }
  if (first == Id::kMeets && (second == Id::kBefore || second == Id::kMeets)) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kBefore, 970000,
                        false);
  }
  if (first == Id::kDuring) {
    if (second == Id::kDuring || second == Id::kStarts || second == Id::kFinishes) {
      return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kDuring,
                          960000, false);
    }
    if (second == Id::kBefore) {
      return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kBefore,
                          960000, false);
    }
    if (second == Id::kAfter) {
      return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kAfter, 960000,
                          false);
    }
  }
  if (first == Id::kStarts && second == Id::kStarts) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kStarts, 970000,
                        false);
  }
  if (first == Id::kFinishes && second == Id::kFinishes) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kFinishes,
                        970000, false);
  }
  if (first == Id::kTimeEquals) {
    if (sb->family == Family::kTemporal && second != Id::kPersistsUnlessChanged &&
        second != Id::kChangedAt) {
      return set_composed(out_rel, out_confidence_ppm, out_defeasible, second, 990000,
                          sb->defeasible);
    }
  }
  if (second == Id::kTimeEquals && sa->family == Family::kTemporal &&
      first != Id::kPersistsUnlessChanged && first != Id::kChangedAt) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, first, 990000,
                        sa->defeasible);
  }
  if (first == Id::kSupersedes && second == Id::kSupersedes) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kSupersedes,
                        950000, false);
  }
  if (first == Id::kValidDuring && second == Id::kDuring) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kValidDuring,
                        920000, true);
  }

  // Mereological & Spatial chains.
  if (first == Id::kPartOf && second == Id::kPartOf) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kPartOf, 960000,
                        false);
  }
  if (first == Id::kHasPart && second == Id::kHasPart) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kHasPart, 960000,
                        false);
  }
  if (first == Id::kComposedOf && second == Id::kComposedOf) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kComposedOf,
                        940000, false);
  }
  if (first == Id::kPartOf && second == Id::kInside) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kInside, 940000,
                        false);
  }
  if (first == Id::kInside && (second == Id::kInside || second == Id::kPartOf)) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kInside, 950000,
                        false);
  }
  if (first == Id::kContains && second == Id::kContains) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kContains,
                        950000, false);
  }
  if (first == Id::kAbove && second == Id::kAbove) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kAbove, 960000,
                        false);
  }
  if (first == Id::kBelow && second == Id::kBelow) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kBelow, 960000,
                        false);
  }

  // Taxonomic & property-inheritance chains.
  if (first == Id::kSubclassOf && second == Id::kSubclassOf) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kSubclassOf,
                        990000, false);
  }
  if (first == Id::kIsA && (second == Id::kSubclassOf || second == Id::kIsA)) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kIsA, 980000,
                        false);
  }
  if (first == Id::kInstanceOf && (second == Id::kSubclassOf || second == Id::kIsA)) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kInstanceOf,
                        980000, false);
  }
  if ((first == Id::kSubclassOf || first == Id::kIsA || first == Id::kInstanceOf) &&
      second == Id::kHasPart) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kInheritedPart,
                        910000, true);
  }
  if (first == Id::kGeneralizesTo && second == Id::kSubclassOf) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kGeneralizesTo,
                        840000, true);
  }
  if (first == Id::kSpecializesRule && second == Id::kSpecializesRule) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kSpecializesRule,
                        960000, false);
  }
  if (first == Id::kInstanceSupportsRule && second == Id::kSpecializesRule) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible,
                        Id::kInstanceSupportsRule, 800000, true);
  }
  if (first == Id::kSpecializesRule && second == Id::kExceptionToRule) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kExceptionToRule,
                        850000, true);
  }

  // Quantitative & dimensional chains.
  if (first == Id::kGt && second == Id::kGt) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kGt, 1000000,
                        false);
  }
  if (first == Id::kLt && second == Id::kLt) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kLt, 1000000,
                        false);
  }
  if (first == Id::kProportional && second == Id::kProportional) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kProportional,
                        970000, false);
  }
  if (first == Id::kInverse && second == Id::kInverse) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kProportional,
                        960000, false);
  }
  if ((first == Id::kProportional && second == Id::kInverse) ||
      (first == Id::kInverse && second == Id::kProportional)) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kInverse, 950000,
                        false);
  }
  if (first == Id::kIncreases && second == Id::kIncreases) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kIncreases,
                        920000, base_def);
  }
  if (first == Id::kDecreases && second == Id::kDecreases) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kIncreases,
                        900000, true);
  }
  if ((first == Id::kIncreases && second == Id::kDecreases) ||
      (first == Id::kDecreases && second == Id::kIncreases)) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kDecreases,
                        910000, base_def);
  }
  if (first == Id::kConvertsTo && second == Id::kConvertsTo) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kConvertsTo,
                        970000, false);
  }
  if (first == Id::kDimensionallyCompatible && second == Id::kDimensionallyCompatible) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible,
                        Id::kDimensionallyCompatible, 990000, false);
  }
  if (first == Id::kUnitOf && second == Id::kConvertsTo) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kUnitOf, 960000,
                        false);
  }

  // Code-dependency & functional chains.
  if (first == Id::kRequires && second == Id::kRequires) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kRequires,
                        960000, false);
  }
  if (first == Id::kRequires && second == Id::kPreconditionForAction) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible,
                        Id::kPreconditionForAction, 910000, false);
  }
  if (first == Id::kPreconditionForAction && second == Id::kRequires) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kRequires,
                        910000, false);
  }
  if (first == Id::kProduces && (second == Id::kConsumes || second == Id::kRequires)) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kEnables, 880000,
                        true);
  }
  if (first == Id::kDefines && second == Id::kUsedFor) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kUsedFor, 900000,
                        false);
  }
  if (first == Id::kRegulates &&
      (second == Id::kRegulates || second == Id::kCauses || second == Id::kIncreases ||
       second == Id::kDecreases)) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kRegulates,
                        820000, true);
  }
  if (first == Id::kMeasures && second == Id::kProportional) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kMeasures,
                        860000, true);
  }

  // Conditional chains.
  if (first == Id::kIfThen && second == Id::kIfThen) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kIfThen, 950000,
                        false);
  }
  if (first == Id::kSufficient && second == Id::kSufficient) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kSufficient,
                        960000, false);
  }
  if (first == Id::kNecessary && second == Id::kNecessary) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kNecessary,
                        960000, false);
  }

  // Modal chains (S4/K closure).
  if (first == Id::kNecessarilyEntails) {
    switch (second) {
      case Id::kNecessarilyEntails:
        return set_composed(out_rel, out_confidence_ppm, out_defeasible,
                            Id::kNecessarilyEntails, 990000, false);
      case Id::kPossiblyEntails:
        return set_composed(out_rel, out_confidence_ppm, out_defeasible,
                            Id::kPossiblyEntails, 920000, false);
      case Id::kIncompatibleWith:
        return set_composed(out_rel, out_confidence_ppm, out_defeasible,
                            Id::kIncompatibleWith, 950000, false);
      default:
        break;
    }
  }
  if (first == Id::kPossiblyEntails && second == Id::kNecessarilyEntails) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kPossiblyEntails,
                        920000, false);
  }
  if (first == Id::kIncompatibleWith && second == Id::kNecessarilyEntails) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible,
                        Id::kIncompatibleWith, 930000, false);
  }

  // Epistemic chains.
  if (first == Id::kKnowsThat) {
    if (second == Id::kNecessarilyEntails) {
      return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kKnowsThat,
                          910000, false);
    }
    if (second == Id::kIncompatibleWith) {
      return set_composed(out_rel, out_confidence_ppm, out_defeasible,
                          Id::kDisbelievesThat, 860000, true);
    }
  }
  if (first == Id::kBelievesThat && second == Id::kNecessarilyEntails) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kBelievesThat,
                        820000, true);
  }
  if (first == Id::kCommonKnowledgeOf && second == Id::kNecessarilyEntails) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible,
                        Id::kCommonKnowledgeOf, 890000, false);
  }

  // Deontic chains.
  if (first == Id::kObligatedTo) {
    if (second == Id::kRequires) {
      return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kRequires,
                          840000, true);
    }
    if (second == Id::kAchievesGoal) {
      return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kAchievesGoal,
                          800000, true);
    }
  }
  if (first == Id::kForbiddenTo && second == Id::kAchievesGoal) {
    return false;  // norm conflict / goal impact requires explicit escalation
  }
  if (first == Id::kPermittedTo && second == Id::kForbiddenTo) {
    return false;  // deontic conflict retained, never collapsed
  }
  if (first == Id::kDischargesObligation && second == Id::kValidDuring) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible,
                        Id::kDischargesObligation, 890000, true);
  }
  if (first == Id::kViolatesObligation && second == Id::kValidDuring) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible,
                        Id::kViolatesObligation, 890000, true);
  }

  // Planning chains.
  if (first == Id::kPreconditionForAction && second == Id::kAchievesGoal) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kEnables, 880000,
                        true);
  }
  if (first == Id::kAchievesGoal) {
    if (second == Id::kSubgoalOf) {
      return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kAchievesGoal,
                          910000, base_def);
    }
    if (second == Id::kBlocksGoal) {
      return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kBlocksGoal,
                          830000, true);
    }
  }
  if (first == Id::kSubgoalOf && second == Id::kSubgoalOf) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kSubgoalOf,
                        950000, false);
  }
  if (first == Id::kAffordsAction && second == Id::kAchievesGoal) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kEnables, 820000,
                        true);
  }
  if (first == Id::kResourceRequiredBy && second == Id::kAchievesGoal) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kRequires,
                        840000, true);
  }

  // Evidential & defeasible chains.
  if ((first == Id::kSupports || first == Id::kEvidenceFor ||
       first == Id::kEvidentialChain) &&
      (second == Id::kSupports || second == Id::kEvidenceFor)) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible,
                        Id::kEvidentialChain, 760000, true);
  }
  if ((first == Id::kSupports || first == Id::kEvidenceFor) &&
      second == Id::kNecessarilyEntails) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, first, 880000, true);
  }
  if ((first == Id::kNormally || first == Id::kTypically) &&
      (second == Id::kNecessarilyEntails || second == Id::kSubclassOf ||
       second == first)) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, first, 740000, true);
  }
  if (first == Id::kLikelihoodEvidenceFor && second == Id::kUpdatesBeliefToward) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible,
                        Id::kUpdatesBeliefToward, 860000, true);
  }

  // Discourse & case-adaptation chains.
  if (first == Id::kPresupposes && second == Id::kNecessarilyEntails) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kPresupposes,
                        800000, true);
  }
  if ((first == Id::kAsserts || first == Id::kImplicates) &&
      second == Id::kNecessarilyEntails) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kImplicates,
                        750000, true);
  }
  if (first == Id::kSameStructureAs && second == Id::kSameStructureAs) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible,
                        Id::kSameStructureAs, 810000, true);
  }
  if (first == Id::kAdaptsCaseFor && second == Id::kAchievesGoal) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kAdaptsCaseFor,
                        720000, true);
  }

  // Specialized-family chains (40-family closure): each rule below exercises a
  // family introduced by the Plan 04 40-family taxonomy.
  if (first == Id::kConserves && second == Id::kConserves) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kConserves,
                        980000, false);
  }
  if (first == Id::kSumsTo && second == Id::kSumsTo) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kSumsTo,
                        980000, false);
  }
  if (first == Id::kBalances && second == Id::kBalances) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kBalances,
                        970000, false);
  }
  if (first == Id::kInheritedPart && second == Id::kPartOf) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kInheritedPart,
                        900000, true);
  }
  if (first == Id::kPartOf && second == Id::kInheritedPart) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kInheritedPart,
                        880000, true);
  }
  if (first == Id::kSameStructureAs && second == Id::kBreaksAt) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kBreaksAt,
                        700000, true);
  }
  if (first == Id::kUsedFor && second == Id::kRequires) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kUsedFor,
                        850000, true);
  }
  if (first == Id::kDefines && second == Id::kRequires) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kRequires,
                        900000, false);
  }
  if (first == Id::kFaultIf && second == Id::kCauses) {
    return set_composed(out_rel, out_confidence_ppm, out_defeasible, Id::kFaultIf,
                        780000, true);
  }

  // Explicit refusals: similar_to, analog_of, responds_to, conditionally_independent_of
  // are NOT transitive and fall through here returning false.
  return false;
}

uint64_t vocab_digest_u64() {
  uint64_t h = 14695981039346656037ull;
  for (const RelationSpec& s : kSpecs) {
    const uint8_t id = static_cast<uint8_t>(s.id);
    const uint8_t fam = static_cast<uint8_t>(s.family);
    const uint8_t subj = static_cast<uint8_t>(s.subject);
    const uint8_t obj = static_cast<uint8_t>(s.object);
    const uint8_t enc = static_cast<uint8_t>(s.encoding);
    const uint8_t ik = static_cast<uint8_t>(s.inverse_kind);
    const uint8_t it = static_cast<uint8_t>(s.inverse_target);
    const uint8_t flags = static_cast<uint8_t>((s.symmetric ? 1u : 0u) |
                                               (s.defeasible ? 2u : 0u) |
                                               (s.factive ? 4u : 0u));
    fnv_bytes(h, &id, 1);
    fnv_cstr(h, s.name);
    fnv_bytes(h, &fam, 1);
    fnv_cstr(h, s.group);
    fnv_bytes(h, &subj, 1);
    fnv_bytes(h, &obj, 1);
    fnv_bytes(h, &s.required_qualifiers, sizeof(s.required_qualifiers));
    fnv_bytes(h, &s.optional_qualifiers, sizeof(s.optional_qualifiers));
    fnv_bytes(h, &s.polarity, sizeof(s.polarity));
    fnv_bytes(h, &flags, 1);
    fnv_bytes(h, &enc, 1);
    fnv_bytes(h, &ik, 1);
    fnv_bytes(h, &it, 1);
    fnv_cstr(h, s.inverse_reason);
    fnv_cstr(h, s.binding);
    fnv_cstr(h, s.verdict);
    fnv_cstr(h, s.refusal);
  }
  return h;
}

}  // namespace cyber::reason
