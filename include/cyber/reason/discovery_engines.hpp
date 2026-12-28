#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::reason {

// 26 clean-room structural, causal, temporal, statistical, and epistemic
// discovery engines. Every engine operates deterministically on DiscoveryInput
// and emits a typed status ("OK", "NODATA:<reason>", or "DISABLED") alongside
// a FIPS 180-4 SHA-256 receipt bound to its inputs and outputs.
enum class DiscoveryEngineId : uint8_t {
  D0_Blindspot = 0,
  D1_RoleIndex = 1,
  D2_Latent = 2,
  D3_Concept = 3,
  D4_CausalSkeleton = 4,
  D5_Absence = 5,
  D6_TestDesign = 6,
  D7_Argument = 7,
  D8_Law = 8,
  D9_Novelty = 9,
  D10_Corroboration = 10,
  D11_Regime = 11,
  D12_Transport = 12,
  D13_Motif = 13,
  D14_Referent = 14,
  D15_Curiosity = 15,
  D16_Contradiction = 16,
  D17_Transfer = 17,
  D18_Scope = 18,
  D19_TransferVerify = 19,
  D20_Timeline = 20,
  D21_Numeric = 21,
  D22_Unknown = 22,
  D23_Dialectic = 23,
  D24_BridgeSubstrate = 24,
  D25_Lag = 25,
  kCount = 26
};

// 19 reasoning mode adapters mapping query intents to curated subsets of
// DiscoveryEngineId.
enum class ModeAdapterId : uint8_t {
  E01_Deduce = 0,
  E02_Abduct = 1,
  E03_Intervene = 2,
  E04_Counterfactual = 3,
  E05_Analogy = 4,
  E06_Inherit = 5,
  E07_Temporal = 6,
  E08_Contradiction = 7,
  E09_MultiFileTrace = 8,
  E10_AbiDrift = 9,
  E11_NumericInvariant = 10,
  E12_Blindspot = 11,
  E13_RootCause = 12,
  E14_ImpactRadius = 13,
  E15_Synthesis = 14,
  E16_Corroborate = 15,
  E17_RegimeShift = 16,
  E18_Transfer = 17,
  E19_LagAnalysis = 18,
  kCount = 19
};

struct DiscoveryObservation {
  std::string id;
  std::string subject;
  std::string predicate;
  std::string object;
  std::string source;
  std::string domain;
  int64_t timestamp_ms = 0;
  int64_t valid_from_ms = 0;
  int64_t valid_to_ms = 0;
  double weight = 1.0;
  double value = 0.0;
  bool has_value = false;
  bool negated = false;
};

struct DiscoveryEdge {
  std::string src;
  std::string dst;
  std::string relation;
  std::string source;
  std::string domain;
  double weight = 1.0;
  int64_t timestamp_ms = 0;
  bool negated = false;
  bool expected = false;
};

struct NumericSeries {
  std::string name;
  std::string domain;
  std::string unit;
  std::vector<double> values;
  std::vector<int64_t> timestamps_ms;
};

struct DiscoveryText {
  std::string id;
  std::string source;
  std::string domain;
  std::string body;
};

struct DiscoveryClaim {
  std::string id;
  std::string text;
  std::string source;
  std::string domain;
  std::string target;
  int8_t polarity = 1;  // +1 support/thesis, -1 oppose/antithesis, 0 neutral
  double confidence = 1.0;
  std::vector<std::string> supports;
  std::vector<std::string> attacks;
};

struct HypothesisPrediction {
  std::string probe;
  std::string expected;
};

struct DiscoveryHypothesis {
  std::string id;
  std::string statement;
  double prior = 1.0;
  std::vector<HypothesisPrediction> predictions;
};

struct ExpectedContract {
  std::string subject;    // empty or "*" matches any subject
  std::string predicate;  // required predicate or relation name
  std::string domain;     // empty matches any domain
  std::size_t min_count = 1;
};

struct DiscoveryInput {
  std::string query;
  std::string source_domain;
  std::string target_domain;
  std::vector<DiscoveryObservation> observations;
  std::vector<DiscoveryEdge> edges;
  std::vector<DiscoveryEdge> reference_edges;
  std::vector<NumericSeries> numeric_series;
  std::vector<DiscoveryText> texts;
  std::vector<DiscoveryClaim> claims;
  std::vector<DiscoveryHypothesis> hypotheses;
  std::vector<ExpectedContract> expected_contracts;
};

struct DiscoveryFinding {
  DiscoveryEngineId engine_id = DiscoveryEngineId::D0_Blindspot;
  std::string engine_name;
  std::string status;  // "OK", "NODATA:<reason>", or "DISABLED"
  double score = 0.0;
  double confidence = 0.0;
  std::vector<std::string> evidence_items;
  std::string summary;
  std::string receipt_sha256;
};

struct DiscoveryBundle {
  ModeAdapterId mode = ModeAdapterId::E01_Deduce;
  std::string mode_name;
  std::vector<DiscoveryFinding> findings;  // disabled engines are excluded
  std::size_t executed_count = 0;
  std::size_t ok_count = 0;
  std::size_t nodata_count = 0;
  std::size_t disabled_count = 0;
  double aggregate_score = 0.0;
  std::string combined_receipt_sha256;
};

class DiscoveryRouter {
 public:
  static constexpr std::size_t kEngineCount =
      static_cast<std::size_t>(DiscoveryEngineId::kCount);
  static constexpr std::size_t kModeCount =
      static_cast<std::size_t>(ModeAdapterId::kCount);

  DiscoveryRouter();

  void set_engine_enabled(DiscoveryEngineId id, bool enabled);
  bool is_engine_enabled(DiscoveryEngineId id) const;

  DiscoveryFinding run_engine(DiscoveryEngineId id,
                              const DiscoveryInput& in) const;

  DiscoveryBundle route_and_execute(ModeAdapterId mode,
                                    const DiscoveryInput& in) const;

  ModeAdapterId select_mode(std::string_view query) const;

  static std::vector<DiscoveryEngineId> engines_for_mode(ModeAdapterId mode);
  static const char* engine_name(DiscoveryEngineId id);
  static const char* engine_code(DiscoveryEngineId id);
  static const char* mode_name(ModeAdapterId mode);
  static const char* mode_code(ModeAdapterId mode);

  static std::array<DiscoveryEngineId, kEngineCount> all_engines();
  static std::array<ModeAdapterId, kModeCount> all_modes();

 private:
  std::array<bool, kEngineCount> enabled_{};
};

}  // namespace cyber::reason
