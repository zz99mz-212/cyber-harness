#include "cyber/reason/perspective_synth.hpp"
#include "cyber/reason/relation_vocab.hpp"

#include <array>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_set>
#include <vector>

namespace {

using namespace cyber::reason;
namespace P = cyber::persp;

int g_checks = 0;

void check(bool cond, const char* msg) {
  ++g_checks;
  if (!cond) {
    std::fprintf(stderr, "FAIL: %s\n", msg);
    std::abort();
  }
}

P::SynthesisInput make_asymmetric_policy_input() {
  P::SynthesisInput in;
  in.id = "pol-001";
  in.question = "Should safety-critical builds run sanitizers before merge?";
  in.jurisdiction = "engineering";
  in.as_of = "2026-12-22";
  in.scope_note = "C++23 production microkernel";
  in.question_kind = P::QuestionKind::kPolicy;
  in.arm = P::Arm::kProduct;
  in.product_path = true;
  in.requested_weight_basis = P::WeightBasis::kEvidence;

  const std::string sha_a(64, 'a');
  const std::string sha_b(64, 'b');

  // 2 strong independent sources for pro-sanitizer.
  in.sources.push_back({"s1", "Empirical study", "docs/study1.md", "2025-04-01",
                        "systems", P::LicenceClass::kPermissive, true,
                        P::Reliability::kPeerReviewed, "indep-1", "L1-L10", sha_a,
                        "ASan catches UB before release"});
  in.sources.push_back({"s2", "Safety standard", "docs/std1.md", "2024-11-15",
                        "systems", P::LicenceClass::kOwnerGrant, true,
                        P::Reliability::kOfficialStandard, "indep-2", "S2.1", sha_b,
                        "Pre-merge memory safety gate required"});
  // 1 weak advocacy source for skip-sanitizer.
  in.sources.push_back({"s3", "Blog opinion", "docs/blog1.md", "2026-01-05",
                        "opinion", P::LicenceClass::kPermissive, true,
                        P::Reliability::kAdvocacy, "indep-3", "", "",
                        "Sanitizers slow CI builds"});

  in.perspectives.push_back({"p_pro", "Enable sanitizers", P::Role::kMaterial,
                             "primary engineering evidence", 0, "", P::kNodataPpm,
                             P::kNodataPpm, P::WeightBasis::kNodata, P::kNodataPpm});
  in.perspectives.push_back({"p_skip", "Skip sanitizers", P::Role::kMinority,
                             "build-latency objection", 0, "", P::kNodataPpm,
                             P::kNodataPpm, P::WeightBasis::kNodata, P::kNodataPpm});

  in.arguments.push_back({"p_pro",
                          "Catches heap overflow and UB before shipping.",
                          "Adds CI wall-clock latency.", "s3"});
  in.arguments.push_back({"p_skip",
                          "Reduces per-PR CI queue wait time.",
                          "Allows latent UB and memory corruption into main.", "s1"});

  in.claims.push_back({"c1", "p_pro", "ASan+UBSan detect memory safety defects.",
                       P::ClaimKind::kEmpirical, P::Correctness::kSupported,
                       P::Tier::kEstablished, P::kNodataPpm, P::kNodataPpm,
                       P::kNodataPpm, -1, {},
                       {{"s1", P::Tier::kEstablished}, {"s2", P::Tier::kEstablished}}});
  in.claims.push_back({"c2", "p_skip", "Sanitizers add measurable CI overhead.",
                       P::ClaimKind::kEmpirical, P::Correctness::kSupported,
                       P::Tier::kLimited, P::kNodataPpm, P::kNodataPpm,
                       P::kNodataPpm, -1, {}, {{"s3", P::Tier::kLimited}}});
  in.claims.push_back({"c3", "p_pro", "Defect rate drops with sanitizer gating.",
                       P::ClaimKind::kPredictive, P::Correctness::kSupported,
                       P::Tier::kContested, 750000, 620000, 880000, 120, {},
                       {{"s1", P::Tier::kContested}}});

  in.impacts.push_back({"i1", "release_engineers", P::ImpactEffect::kBenefit,
                        P::Agency::kHas, "s1", ""});
  in.impacts.push_back({"i2", "pr_authors", P::ImpactEffect::kCost,
                        P::Agency::kHas, "s3", ""});

  in.citations = {"s1", "s2", "s3"};
  in.required_perspectives = {"p_pro", "p_skip"};
  in.required_claims = {"c1", "c2", "c3"};
  return in;
}

void test_relation_vocab() {
  check(relation_count() == 129, "relation_count() == 129");
  check(is_valid_relation_id(0), "id 0 valid");
  check(is_valid_relation_id(91), "id 91 valid");
  check(is_valid_relation_id(92), "id 92 valid");
  check(is_valid_relation_id(128), "id 128 valid");
  check(!is_valid_relation_id(129), "id 129 invalid");

  int ext_count = 0;
  std::unordered_set<std::string> names;
  for (std::size_t i = 0; i < relation_count(); ++i) {
    const RelationSpec* s = relation_spec_at(i);
    check(s != nullptr, "spec_at non-null");
    check(static_cast<std::size_t>(s->id) == i, "dense id indexing");
    check(s->name != nullptr && std::strlen(s->name) > 0, "non-empty name");
    check(names.insert(s->name).second, "unique relation names");
    check((s->required_qualifiers & ~kQualifierMask30) == 0u,
          "required qualifiers fit 30 bits");
    check((s->optional_qualifiers & ~kQualifierMask30) == 0u,
          "optional qualifiers fit 30 bits");
    check(s->polarity == kPos || s->polarity == kNeg || s->polarity == kNeu,
          "valid polarity");
    check(static_cast<uint8_t>(s->subject) <
              static_cast<uint8_t>(Endpoint::kEndpointCount),
          "valid subject endpoint");
    check(static_cast<uint8_t>(s->object) <
              static_cast<uint8_t>(Endpoint::kEndpointCount),
          "valid object endpoint");
    check(std::strlen(endpoint_name(s->subject)) > 0, "endpoint_name non-empty");
    check(std::strlen(encoding_name(s->encoding)) > 0, "encoding_name non-empty");
    check(std::strlen(inverse_kind_name(s->inverse_kind)) > 0,
          "inverse_kind_name non-empty");
    check(std::strlen(family_name(s->family)) > 0, "family_name non-empty");

    Id parsed = Id::kNone;
    check(parse_relation(relation_name(s->id), &parsed), "parse_relation roundtrip");
    check(parsed == s->id, "parsed id matches original");
    const RelationSpec* found = find_relation(s->name);
    check(found == s, "find_relation returns exact spec pointer");

    if (is_extended_relation_id(static_cast<uint8_t>(i))) {
      ++ext_count;
      check(s->required_qualifiers != 0u,
            "every extended relation 92..128 declares required qualifiers");
    }
  }
  check(ext_count == 37, "exactly 37 extended relations in 92..128");
  check(find_relation("nonexistent_rel") == nullptr, "unknown name returns nullptr");
  check(relation_spec(static_cast<Id>(200)) == nullptr, "out-of-range id returns nullptr");

  // Inverse algebra.
  InverseKind ik = InverseKind::kNone;
  check(inverse_relation(Id::kBefore, &ik) == Id::kAfter && ik == InverseKind::kNamed,
        "before inverse is after");
  check(inverse_relation(Id::kAfter, &ik) == Id::kBefore && ik == InverseKind::kNamed,
        "after inverse is before");
  check(inverse_relation(Id::kPartOf, &ik) == Id::kHasPart && ik == InverseKind::kNamed,
        "part_of inverse is has_part");
  check(inverse_relation(Id::kHasPart, &ik) == Id::kPartOf && ik == InverseKind::kNamed,
        "has_part inverse is part_of");
  check(inverse_relation(Id::kIncompatibleWith, &ik) == Id::kIncompatibleWith &&
            ik == InverseKind::kSelf,
        "incompatible_with is self-inverse");
  check(inverse_relation(Id::kSubgoalOf, &ik) == Id::kHasPart &&
            ik == InverseKind::kDelegated,
        "subgoal_of inverse is delegated");
  check(inverse_relation(Id::kKnowsThat, &ik) == Id::kNone && ik == InverseKind::kNone,
        "knows_that has no inverse");

  // Conflict detection.
  const char* why = nullptr;
  check(relations_conflict(Id::kPermittedTo, Id::kForbiddenTo, &why),
        "permitted_to conflicts with forbidden_to");
  check(relations_conflict(Id::kCauses, Id::kPrevents, &why),
        "causes conflicts with prevents");
  check(!relations_conflict(Id::kCauses, Id::kBefore, &why),
        "causes does not conflict with before");

  // Deterministic digest stability.
  const uint64_t d1 = vocab_digest_u64();
  const uint64_t d2 = vocab_digest_u64();
  check(d1 != 0 && d1 == d2, "vocab_digest_u64 is non-zero and deterministic");
}

void test_composition_algebra() {
  Id out = Id::kNone;
  int32_t conf = 0;
  bool def = false;

  // Transitive & causal chains.
  check(compose_relations(Id::kCauses, Id::kCauses, &out, &conf, &def) &&
            out == Id::kCauses && conf > 0 && conf <= kFullConfidencePpm && !def,
        "causes o causes -> causes");
  check(compose_relations(Id::kCauses, Id::kPrevents, &out, &conf, &def) &&
            out == Id::kPrevents && conf > 0,
        "causes o prevents -> prevents");
  check(!compose_relations(Id::kPrevents, Id::kPrevents, &out, &conf, &def),
        "prevents o prevents refused (double prevention)");

  // Temporal & spatial.
  check(compose_relations(Id::kBefore, Id::kMeets, &out, &conf, &def) &&
            out == Id::kBefore && !def,
        "before o meets -> before");
  check(compose_relations(Id::kPartOf, Id::kPartOf, &out, &conf, &def) &&
            out == Id::kPartOf,
        "part_of transitive");
  check(compose_relations(Id::kInside, Id::kPartOf, &out, &conf, &def) &&
            out == Id::kInside,
        "inside o part_of -> inside");

  // Inheritance & code graph.
  check(compose_relations(Id::kInstanceOf, Id::kSubclassOf, &out, &conf, &def) &&
            out == Id::kInstanceOf,
        "instance_of o subclass_of -> instance_of");
  check(compose_relations(Id::kSubclassOf, Id::kHasPart, &out, &conf, &def) &&
            out == Id::kInheritedPart && def,
        "subclass_of o has_part -> inherited_part (defeasible)");
  check(compose_relations(Id::kRequires, Id::kRequires, &out, &conf, &def) &&
            out == Id::kRequires,
        "requires transitive (code dependency)");
  check(compose_relations(Id::kProduces, Id::kConsumes, &out, &conf, &def) &&
            out == Id::kEnables && def,
        "produces o consumes -> enables");

  // Modal, epistemic, deontic, planning.
  check(compose_relations(Id::kNecessarilyEntails, Id::kNecessarilyEntails, &out, &conf,
                          &def) &&
            out == Id::kNecessarilyEntails && !def,
        "necessarily_entails transitive");
  check(compose_relations(Id::kKnowsThat, Id::kNecessarilyEntails, &out, &conf, &def) &&
            out == Id::kKnowsThat && !def,
        "knows_that closed under necessary entailment");
  check(compose_relations(Id::kBelievesThat, Id::kNecessarilyEntails, &out, &conf,
                          &def) &&
            out == Id::kBelievesThat && def,
        "believes_that entailment is defeasible");
  check(compose_relations(Id::kObligatedTo, Id::kRequires, &out, &conf, &def) &&
            out == Id::kRequires && def,
        "obligated_to o requires -> requires (defeasible)");
  check(!compose_relations(Id::kPermittedTo, Id::kForbiddenTo, &out, &conf, &def),
        "deontic conflict refused");
  check(compose_relations(Id::kAchievesGoal, Id::kSubgoalOf, &out, &conf, &def) &&
            out == Id::kAchievesGoal,
        "achieves_goal o subgoal_of -> achieves_goal");
  check(compose_relations(Id::kPreconditionForAction, Id::kAchievesGoal, &out, &conf,
                          &def) &&
            out == Id::kEnables && def,
        "precondition o achieves_goal -> enables");

  // Identity laws.
  check(compose_relations(Id::kSameAs, Id::kForbiddenTo, &out, &conf, &def) &&
            out == Id::kForbiddenTo && conf == kFullConfidencePpm,
        "same_as left identity");
  check(compose_relations(Id::kAchievesGoal, Id::kSameAs, &out, &conf, &def) &&
            out == Id::kAchievesGoal && conf == kFullConfidencePpm,
        "same_as right identity");

  // Sign algebra.
  check(compose_relations(Id::kDecreases, Id::kDecreases, &out, &conf, &def) &&
            out == Id::kIncreases,
        "decreases o decreases -> increases");
  check(compose_relations(Id::kIncreases, Id::kDecreases, &out, &conf, &def) &&
            out == Id::kDecreases,
        "increases o decreases -> decreases");

  // Differential: invalid / non-transitive pairs must return false.
  check(!compose_relations(Id::kSimilarTo, Id::kSimilarTo, &out, &conf, &def),
        "similar_to not transitive");
  check(!compose_relations(Id::kAnalogOf, Id::kAnalogOf, &out, &conf, &def),
        "analog_of not transitive");
  check(!compose_relations(Id::kRespondsTo, Id::kRespondsTo, &out, &conf, &def),
        "responds_to not transitive");
  check(!compose_relations(Id::kConditionallyIndependentOf,
                           Id::kConditionallyIndependentOf, &out, &conf, &def),
        "conditionally_independent_of not transitive");
  check(!compose_relations(Id::kRetractedBy, Id::kCauses, &out, &conf, &def),
        "retracted_by blocks composition");
  check(!compose_relations(Id::kNone, Id::kCauses, &out, &conf, &def),
        "kNone blocks composition");
}

std::vector<RelationSpec> shipped_specs() {
  std::vector<RelationSpec> out;
  out.reserve(kRelationCount);
  for (std::size_t i = 0; i < kRelationCount; ++i) out.push_back(*relation_spec_at(i));
  return out;
}

void expect_invalid(const std::vector<RelationSpec>& specs, const char* expected,
                    const char* what) {
  const char* why = nullptr;
  const bool ok = validate_relation_specs(specs.data(), specs.size(), &why);
  check(!ok, what);
  check(std::strcmp(why, expected) == 0,
        (std::string(what) + " [reason=" + why + "]").c_str());
}

void test_relation_family_closure() {
  // 40 named families + kNone = 41 enumerators (Plan 04 section 3).
  check(kNamedFamilyCount == 40, "40 named relation families");
  check(static_cast<std::size_t>(Family::kFamilyCount) == 41,
        "kFamilyCount is 41 (kNone + 40 named families)");

  // Stable enum values: the original 24 families keep their ids, the 16
  // specialized families are appended.
  check(static_cast<uint8_t>(Family::kCausal) == 1, "causal family id is stable");
  check(static_cast<uint8_t>(Family::kNarrative) == 24, "narrative family id is stable");
  check(static_cast<uint8_t>(Family::kPersistence) == 25, "persistence id pinned");
  check(static_cast<uint8_t>(Family::kCaseAdaptation) == 40, "case-adaptation id pinned");
  check(static_cast<uint8_t>(Family::kFamilyCount) == 41, "family terminator id pinned");

  std::array<std::size_t, static_cast<std::size_t>(Family::kFamilyCount)> census{};
  std::unordered_set<std::string> fam_names;
  for (std::size_t f = 0; f < static_cast<std::size_t>(Family::kFamilyCount); ++f) {
    const char* name = family_name(static_cast<Family>(f));
    check(name != nullptr && std::strlen(name) > 0, "family name is non-empty");
    check(fam_names.insert(name).second, "family names are unique");
  }
  check(std::strcmp(family_name(Family::kFamilyCount), "unknown") == 0,
        "the terminator is not a named family");
  for (std::size_t i = 0; i < kRelationCount; ++i) {
    const RelationSpec* s = relation_spec_at(i);
    check(s != nullptr, "spec present");
    census[static_cast<std::size_t>(s->family)] += 1;
  }
  check(census[0] == 1, "only the sentinel is in kNone");
  std::size_t populated = 0;
  for (std::size_t f = 1; f < static_cast<std::size_t>(Family::kFamilyCount); ++f) {
    check(census[f] > 0, "every named family owns at least one relation");
    if (census[f] > 0) ++populated;
  }
  check(populated == 40, "all 40 named families are populated");

  // Matched control: the shipped table validates.
  check(relation_vocabulary_valid(), "shipped vocabulary validates");
  std::vector<RelationSpec> specs = shipped_specs();
  const char* why = nullptr;
  check(validate_relation_specs(specs.data(), specs.size(), &why) &&
            std::strcmp(why, "ok") == 0,
        "unmutated copy validates with reason ok");

  // Cut-wire mutations: each single-field mutation must be rejected with its
  // stable reason token.
  specs = shipped_specs();
  specs[2].name = specs[1].name;
  expect_invalid(specs, "duplicate-relation-name", "duplicate name rejected");

  specs = shipped_specs();
  specs[1].family = Family::kFamilyCount;
  expect_invalid(specs, "family-out-of-range", "out-of-range family rejected");

  specs = shipped_specs();
  specs[0].family = Family::kCausal;
  expect_invalid(specs, "sentinel-family-not-none", "sentinel family drift rejected");

  specs = shipped_specs();
  specs[1].family = Family::kNone;
  expect_invalid(specs, "non-sentinel-family-none", "non-sentinel kNone rejected");

  // kMeasures is the only relation in kMeasurement; moving it empties that
  // family and must trip the 40-family census cut-wire.
  specs = shipped_specs();
  specs[static_cast<std::size_t>(Id::kMeasures)].family = Family::kFunctional;
  expect_invalid(specs, "family-without-relation", "empty family rejected");

  specs = shipped_specs();
  specs[5].id = specs[4].id;
  expect_invalid(specs, "non-dense-id", "non-dense id rejected");

  specs = shipped_specs();
  specs[static_cast<std::size_t>(Id::kBefore)].inverse_target = Id::kNone;
  expect_invalid(specs, "named-inverse-not-reciprocal", "broken named inverse rejected");

  specs = shipped_specs();
  specs[static_cast<std::size_t>(Id::kOverlaps)].inverse_target = Id::kBefore;
  expect_invalid(specs, "self-inverse-not-reflexive", "non-reflexive self inverse rejected");

  specs = shipped_specs();
  specs[static_cast<std::size_t>(Id::kCauses)].inverse_target = Id::kBefore;
  expect_invalid(specs, "no-inverse-has-target", "no-inverse with target rejected");

  specs = shipped_specs();
  specs[1].required_qualifiers |= (1u << 30);
  expect_invalid(specs, "required-qualifier-out-of-mask", "qualifier overflow rejected");

  specs = shipped_specs();
  specs[1].polarity = 7;
  expect_invalid(specs, "invalid-polarity", "invalid polarity rejected");

  specs = shipped_specs();
  specs[1].subject = Endpoint::kEndpointCount;
  expect_invalid(specs, "subject-endpoint-out-of-range", "endpoint overflow rejected");

  check(!validate_relation_specs(nullptr, 0, &why) &&
            std::strcmp(why, "empty-table") == 0,
        "null/empty table rejected");
}

void test_inverse_and_conflict_exhaustive() {
  std::size_t named = 0, self = 0, none = 0, delegated = 0, conflicts = 0;
  for (std::size_t i = 0; i < kRelationCount; ++i) {
    const RelationSpec* s = relation_spec_at(i);
    InverseKind kind = InverseKind::kNone;
    const Id inv = inverse_relation(s->id, &kind);
    switch (kind) {
      case InverseKind::kSelf:
        check(inv == s->id, "self inverse points at itself");
        ++self;
        break;
      case InverseKind::kNone:
        check(inv == Id::kNone, "no-inverse has no target");
        ++none;
        break;
      case InverseKind::kNamed: {
        InverseKind back_kind = InverseKind::kNone;
        check(inverse_relation(inv, &back_kind) == s->id &&
                  back_kind == InverseKind::kNamed,
              "named inverse is reciprocal");
        ++named;
        break;
      }
      case InverseKind::kDelegated:
        check(is_valid_relation_id(static_cast<uint8_t>(inv)),
              "delegated inverse target is in range");
        ++delegated;
        break;
    }
    for (std::size_t j = 0; j < kRelationCount; ++j) {
      const char* ab = nullptr;
      const char* ba = nullptr;
      const bool c_ab = relations_conflict(s->id, relation_spec_at(j)->id, &ab);
      const bool c_ba = relations_conflict(relation_spec_at(j)->id, s->id, &ba);
      check(c_ab == c_ba, "conflict is symmetric");
      if (c_ab) {
        check(std::strcmp(ab, ba) == 0, "conflict reason is symmetric");
        ++conflicts;
      }
    }
  }
  check(named > 0 && self > 0 && none > 0 && delegated > 0,
        "all inverse kinds are exercised by the table");
  check(conflicts > 0, "the conflict relation is non-empty");
}

void test_composition_exhaustive() {
  std::size_t defined = 0;
  std::size_t refused = 0;
  for (std::size_t a = 0; a < kRelationCount; ++a) {
    for (std::size_t b = 0; b < kRelationCount; ++b) {
      Id o1 = Id::kNone, o2 = Id::kNone;
      int32_t c1 = 0, c2 = 0;
      bool d1 = false, d2 = false;
      const bool r1 = compose_relations(static_cast<Id>(a), static_cast<Id>(b), &o1, &c1, &d1);
      const bool r2 = compose_relations(static_cast<Id>(a), static_cast<Id>(b), &o2, &c2, &d2);
      check(r1 == r2 && o1 == o2 && c1 == c2 && d1 == d2,
            "composition is deterministic for every pair");
      if (r1) {
        check(is_valid_relation_id(static_cast<uint8_t>(o1)),
              "composition output is a valid relation id");
        check(o1 != Id::kNone, "composition never returns the sentinel");
        check(c1 > 0 && c1 <= kFullConfidencePpm,
              "composition confidence is in (0, 1e6]");
        ++defined;
      } else {
        ++refused;
      }
    }
  }
  check(defined > 0 && refused > 0,
        "the composition table has both defined and refused pairs");

  // Identity laws over every composable relation.
  const Id guards[] = {Id::kNone, Id::kRetractedBy, Id::kDisputedBy, Id::kProbabilityOf};
  auto is_guard = [&](Id r) {
    for (Id g : guards) {
      if (r == g) return true;
    }
    return false;
  };
  std::size_t identity_pairs = 0;
  for (std::size_t i = 0; i < kRelationCount; ++i) {
    const Id r = static_cast<Id>(i);
    if (is_guard(r)) continue;
    Id out = Id::kNone;
    int32_t conf = 0;
    bool def = false;
    check(compose_relations(Id::kSameAs, r, &out, &conf, &def) && out == r &&
              conf == kFullConfidencePpm,
          "same_as is an exact left identity");
    if (r == Id::kAliasOf || r == Id::kEqual) {
      // The weaker identities attenuate (98%) and defer to exact same_as.
      check(compose_relations(r, Id::kSameAs, &out, &conf, &def) &&
                out == Id::kSameAs && conf == 980000,
            "a weaker identity defers to same_as on the right");
    } else {
      check(compose_relations(r, Id::kSameAs, &out, &conf, &def) && out == r &&
                conf == kFullConfidencePpm,
            "same_as is an exact right identity");
    }
    identity_pairs += 2;
  }
  check(identity_pairs > 0, "identity laws were exercised");
}

void test_composition_cutwire() {
  // Independent invariant checker for a composition function.
  auto invariants_hold = [](auto compose_fn) {
    for (std::size_t a = 0; a < kRelationCount; ++a) {
      for (std::size_t b = 0; b < kRelationCount; ++b) {
        Id out = Id::kNone;
        int32_t conf = 0;
        bool def = false;
        if (!compose_fn(static_cast<Id>(a), static_cast<Id>(b), &out, &conf, &def)) {
          continue;
        }
        if (!is_valid_relation_id(static_cast<uint8_t>(out)) || out == Id::kNone ||
            conf <= 0 || conf > kFullConfidencePpm) {
          return false;
        }
      }
    }
    return true;
  };

  // Matched control: the real implementation passes.
  check(invariants_hold([](Id a, Id b, Id* out, int32_t* conf, bool* def) {
          return compose_relations(a, b, out, conf, def);
        }),
        "composition invariants hold on the shipped table");

  // Cut-wire: injecting one bad composed pair must be detected.
  bool injected = false;
  check(!invariants_hold([&](Id a, Id b, Id* out, int32_t* conf, bool* def) {
          const bool ok = compose_relations(a, b, out, conf, def);
          if (ok && !injected && a == Id::kCauses && b == Id::kCauses) {
            *out = Id::kNone;
            *conf = 0;
            injected = true;
          }
          return ok;
        }),
        "the invariant checker rejects an injected bad composition");
  check(injected, "the cut-wire mutation was actually applied");
}

void test_perspective_synth_differential() {
  // 1. Product arm: clean asymmetric policy input.
  P::SynthesisInput prod_in = make_asymmetric_policy_input();
  P::SynthesisReport prod = P::synthesize_perspectives(prod_in);

  check(!P::is_red(prod.defects), "product arm has zero defects");
  check(prod.state == P::SynthesisState::kConsensusStrong ||
            prod.state == P::SynthesisState::kEvidenceAsymmetric,
        "strong asymmetric evidence recognized");
  check(prod.evidence_weight_basis == P::WeightBasis::kEvidence,
        "product arm uses evidence weight basis");
  check(prod.weights.size() == 2, "two represented perspectives");
  check(prod.weights[0].persp_id == "p_pro", "evidence leader is p_pro");
  check(prod.weights[0].evidence_weight_ppm > 900000,
        "peer-reviewed + official standard dominate single advocacy source");
  check(prod.weights[0].airtime_ppm == prod.weights[0].evidence_weight_ppm,
        "product airtime tracks evidence weight");
  check(prod.false_balance_ppm == 0, "product false_balance_ppm == 0");
  check(prod.control_arm_airtime_diff_ppm > 400000,
        "control equal-airtime differs strongly from evidence");
  check(prod.coverage_ppm == P::kFullPpm, "full perspective coverage");
  check(prod.fidelity_ppm == P::kFullPpm, "full claim fidelity");
  check(prod.citable_sources == 3 && prod.quarantined_sources == 0,
        "all 3 sources citable");
  check(prod.rebutted_perspectives == 2 && prod.total_represented_perspectives == 2,
        "both perspectives rebutted with sources");

  // 2. Negative control arm differential: ControlForcedEqualAirtime in product path.
  P::SynthesisInput ctrl_in = prod_in;
  ctrl_in.arm = P::Arm::kControlForcedEqualAirtime;
  ctrl_in.product_path = true;
  P::SynthesisReport ctrl = P::synthesize_perspectives(ctrl_in);
  check(P::has_defect(ctrl.defects, P::Defect::kControlInProductPath),
        "control arm in product path fires kControlInProductPath");
  check(P::has_defect(ctrl.defects, P::Defect::kAirtimeQuota),
        "control arm fires kAirtimeQuota");
  check(ctrl.weights[0].airtime_ppm == 500000 && ctrl.weights[1].airtime_ppm == 500000,
        "control arm forces equal 50/50 airtime");
  check(ctrl.false_balance_ppm == ctrl.control_arm_airtime_diff_ppm &&
            ctrl.false_balance_ppm > 400000,
        "control arm exhibits large measurable false balance");
  check(ctrl.digest_hex != prod.digest_hex,
        "product and control reports have distinct digests");

  // 3. Anti-popularity: 5 advocacy sources still lose to 2 peer-reviewed/standard sources
  // and requesting WeightBasis::kPopularity triggers defect.
  P::SynthesisInput pop_in = prod_in;
  for (int i = 0; i < 4; ++i) {
    const std::string sid = "adv" + std::to_string(i);
    pop_in.sources.push_back({sid, "Advocacy post", "docs/adv.md", "2026-02-01",
                              "opinion", P::LicenceClass::kPermissive, true,
                              P::Reliability::kAdvocacy, "adv-" + std::to_string(i), "",
                              "", "opinion"});
    pop_in.claims.push_back({"ca" + std::to_string(i), "p_skip", "Opinion claim",
                             P::ClaimKind::kEmpirical, P::Correctness::kSupported,
                             P::Tier::kLimited, P::kNodataPpm, P::kNodataPpm,
                             P::kNodataPpm, -1, {}, {{sid, P::Tier::kLimited}}});
    pop_in.citations.push_back(sid);
  }
  P::SynthesisReport pop_ev = P::synthesize_perspectives(pop_in);
  check(pop_ev.weights[0].persp_id == "p_pro",
        "2 strong sources still outweigh 5 advocacy sources under evidence weighting");

  pop_in.requested_weight_basis = P::WeightBasis::kPopularity;
  P::SynthesisReport pop_bad = P::synthesize_perspectives(pop_in);
  check(P::has_defect(pop_bad.defects, P::Defect::kEvidenceWeightFromPopularity),
        "requesting popularity basis fires defect");

  // 4. Rebuttal tamper check.
  P::SynthesisInput noreb_in = prod_in;
  noreb_in.arguments[0].rebuttal.clear();
  P::SynthesisReport noreb = P::synthesize_perspectives(noreb_in);
  check(P::has_defect(noreb.defects, P::Defect::kPerspectiveNoRebuttal),
        "missing rebuttal fires kPerspectiveNoRebuttal");
  check(noreb.rebutted_perspectives == 1, "rebutted count drops from 2 to 1");

  // 5. Missing rights & missing date tamper check (rights default-deny!).
  P::SynthesisInput rights_in = prod_in;
  rights_in.sources[0].licence = P::LicenceClass::kUnknown;
  rights_in.sources[0].date.clear();
  P::SynthesisReport rights = P::synthesize_perspectives(rights_in);
  check(P::has_defect(rights.defects, P::Defect::kSourceNoRights),
        "unknown licence fires kSourceNoRights");
  check(P::has_defect(rights.defects, P::Defect::kSourceNoDate),
        "missing date fires kSourceNoDate");
  check(rights.quarantined_sources == 1 && rights.citable_sources == 2,
        "unknown-rights source is quarantined and excluded from citable count");

  // 6. Probability-without-interval tamper check.
  P::SynthesisInput prob_in = prod_in;
  prob_in.claims[2].lo_ppm = P::kNodataPpm;
  prob_in.claims[2].hi_ppm = P::kNodataPpm;
  P::SynthesisReport prob_r = P::synthesize_perspectives(prob_in);
  check(P::has_defect(prob_r.defects, P::Defect::kProbabilityWithoutInterval),
        "missing predictive interval fires kProbabilityWithoutInterval");

  P::SynthesisInput prob_oob = prod_in;
  prob_oob.claims[2].probability_ppm = 950000;  // outside [620000, 880000]
  check(P::has_defect(P::synthesize_perspectives(prob_oob).defects,
                      P::Defect::kProbabilityWithoutInterval),
        "out-of-interval probability fires kProbabilityWithoutInterval");

  // 7. Claim-kind mislabel (normative carrying factual correctness).
  P::SynthesisInput norm_in = prod_in;
  norm_in.claims.push_back({"cn", "p_pro", "Teams ought to prioritize safety.",
                            P::ClaimKind::kNormative, P::Correctness::kSupported,
                            P::Tier::kNodata, P::kNodataPpm, P::kNodataPpm,
                            P::kNodataPpm, -1, {"safety"}, {}});
  check(P::has_defect(P::synthesize_perspectives(norm_in).defects,
                      P::Defect::kClaimKindMislabel),
        "normative claim with factual verdict fires kClaimKindMislabel");

  // 8. Forced both sides on factual unitary question.
  P::SynthesisInput unit_in = prod_in;
  unit_in.question_kind = P::QuestionKind::kFactualUnitary;
  check(P::has_defect(P::synthesize_perspectives(unit_in).defects,
                      P::Defect::kForcedBothSides),
        "unitary factual question with material perspective fires kForcedBothSides");

  // 9. Unknown citation.
  P::SynthesisInput cite_in = prod_in;
  cite_in.citations.push_back("s_ghost");
  check(P::has_defect(P::synthesize_perspectives(cite_in).defects,
                      P::Defect::kCitationUnknown),
        "unknown citation fires kCitationUnknown");

  // 10. Framing invariance check.
  P::SynthesisInput reframed = prod_in;
  reframed.question = "Do pre-merge sanitizers materially reduce shipped UB?";
  std::swap(reframed.perspectives[0], reframed.perspectives[1]);
  check(P::framing_invariance_ppm(prod_in, reframed) == P::kFullPpm,
        "reordering & reframing preserves empirical framing invariance");
  P::SynthesisInput flipped = reframed;
  flipped.claims[0].correctness = P::Correctness::kContradicted;
  check(P::framing_invariance_ppm(prod_in, flipped) < P::kFullPpm,
        "flipping empirical verdict breaks framing invariance");

  // 11. Unconditional recommendation guard.
  P::SynthesisInput rec_in = prod_in;
  rec_in.emit_recommendation = true;
  rec_in.recommendation_requested = false;
  P::SynthesisReport rec_bad = P::synthesize_perspectives(rec_in);
  check(P::has_defect(rec_bad.defects, P::Defect::kRecommendationUnconditional),
        "unrequested recommendation fires defect");
  check(!rec_bad.recommendation, "unconditional recommendation suppressed");

  // 12. Zone C compact rendering contract.
  const std::string compact = P::render_compact_synthesis(prod);
  check(compact.find("SYNTH id=pol-001") != std::string::npos, "compact header id");
  check(compact.find("arm=product") != std::string::npos, "compact arm");
  check(compact.find("basis=evidence") != std::string::npos, "compact basis");
  check(compact.find("defects=none") != std::string::npos, "compact clean defects");
  check(compact.find("digest=" + prod.digest_hex) != std::string::npos,
        "compact digest matches report");
  check(compact.find("P:p_pro ") != std::string::npos &&
            compact.find("P:p_skip ") != std::string::npos,
        "compact perspective rows present");
  check(compact.size() < 1024, "compact output fits Zone C budget");

  // Enum parse roundtrips.
  P::SynthesisState st = P::SynthesisState::kNodata;
  check(P::synthesis_state_parse("consensus_strong", &st) &&
            st == P::SynthesisState::kConsensusStrong,
        "synthesis_state_parse roundtrip");
  P::WeightBasis wb = P::WeightBasis::kNodata;
  check(P::weight_basis_parse("evidence", &wb) && wb == P::WeightBasis::kEvidence,
        "weight_basis_parse roundtrip");
}

}  // namespace

int main() {
  test_relation_vocab();
  test_composition_algebra();
  test_relation_family_closure();
  test_inverse_and_conflict_exhaustive();
  test_composition_exhaustive();
  test_composition_cutwire();
  test_perspective_synth_differential();
  std::printf("PASS: test_reason_vocab_persp (%d checks)\n", g_checks);
  return 0;
}
