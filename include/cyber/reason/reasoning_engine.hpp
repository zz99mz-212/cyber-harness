#ifndef CYBER_REASON_REASONING_ENGINE_HPP
#define CYBER_REASON_REASONING_ENGINE_HPP

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::reason {

enum class ReasonStatus : int32_t {
  Ok = 0,
  Refused = 1,
  Unknown = 2,
  Conflict = 3,
  BelowFloor = 4,
  Invalid = 5,
  NoData = 6,
};

enum class ReasonMode : int32_t {
  Deduce = 0,
  Abduct = 1,
  ExplainPath = 2,
  Intervene = 3,
  Counterfactual = 4,
  Inherit = 5,
  Analogy = 6,
  BatchDeduce = 7,
};

enum class NodeKind : int32_t {
  Entity = 0,
  Variable = 1,
  Type = 2,
  Function = 3,
  Header = 4,
  Constant = 5,
  Concept = 6,
  Event = 7,
};

enum class DeltaOp : int32_t {
  AddOrUpdate = 0,
  Retract = 1,
};

struct ReasonConfig {
  int32_t hop_budget = 6;
  int32_t decay_ppm = 900000;
  int32_t min_confidence_ppm = 10000;
  bool enable_defeasible = true;
  bool enable_temporal_pruning = true;
};

struct ReasonNode {
  int32_t id = -1;
  std::string name;
  NodeKind kind = NodeKind::Entity;
  bool has_value = false;
  double value = 0.0;
  int64_t t_node = -1;
};

struct ReasonEdge {
  int32_t from = -1;
  int32_t to = -1;
  std::string relation;
  int32_t confidence_ppm = 1000000;
  int64_t t_valid_start = 0;
  int64_t t_valid_end = 0;
  bool t_open = true;
  bool defeasible = false;
  bool overridden = false;
  bool retracted = false;
  int8_t polarity = 1;
  double weight = 1.0;
  std::string source;
  int32_t line = 0;
  std::string detail;
};

struct StructuralEq {
  bool defined = false;
  double intercept = 0.0;
  std::vector<std::pair<int32_t, double>> terms;
};

struct ChainStep {
  int32_t from = -1;
  int32_t to = -1;
  std::string from_name;
  std::string to_name;
  std::string relation;
  int32_t confidence_ppm = 0;
  int64_t t_valid_start = 0;
  int64_t t_valid_end = 0;
  bool t_open = true;
  bool defeasible = false;
  bool overridden = false;
  int8_t polarity = 1;
  std::string source;
  int32_t line = 0;
};

struct ReasonClaim {
  ReasonStatus status = ReasonStatus::NoData;
  ReasonMode mode = ReasonMode::Deduce;
  std::string answer;
  std::string explanation;
  std::vector<ChainStep> chain;
  std::string citation;
  std::string conflict;
  int32_t hops = 0;
  int32_t confidence_ppm = 0;
  bool temporal_pruned = false;
  bool defeasible_applied = false;
  int64_t query_time = -1;
  double observational_value = 0.0;
  double interventional_value = 0.0;
  double counterfactual_value = 0.0;
  double differential = 0.0;
  std::string cert_sha256;
  std::vector<std::string> pruned_reasons;
  std::vector<std::string> notes;
};

struct ObservedFact {
  std::string node;
  double value = 0.0;
};

struct SourceFileEntry {
  std::string path;
  std::string content;
};

struct AbiConflict {
  std::string symbol;
  std::string relation;
  std::string value_a;
  std::string source_a;
  int32_t line_a = 0;
  std::string value_b;
  std::string source_b;
  int32_t line_b = 0;
  std::string detail;
};

struct DeltaResult {
  bool ok = false;
  uint64_t segment = 0;
  uint64_t digest = 0;
  size_t applied = 0;
  size_t retracted = 0;
  size_t noops = 0;
};

struct VerifyResult {
  bool valid = false;
  std::string code;
  int32_t failed_step = -1;
  std::string detail;
};

const char* reason_status_name(ReasonStatus status);
const char* reason_mode_name(ReasonMode mode);
const char* node_kind_name(NodeKind kind);

// Compact single-line derivation formatter for Zone C rendering.
std::string render_compact_derivation(const ReasonClaim& claim);

// Compute canonical 64-hex lowercase SHA-256 of a claim certificate.
std::string compute_claim_cert_sha256(const ReasonClaim& claim);

class ReasoningGraph {
 public:
  ReasoningGraph() = default;

  void set_config(const ReasonConfig& cfg);
  const ReasonConfig& config() const { return config_; }
  void set_hop_budget(int32_t hops);
  void set_decay_ppm(int32_t decay_ppm);
  void set_min_confidence_ppm(int32_t min_conf_ppm);

  // Node management.
  int32_t add_node(std::string_view name, NodeKind kind = NodeKind::Entity);
  int32_t find_node(std::string_view name) const;
  bool has_node(std::string_view name) const;
  const std::string& node_name(int32_t id) const;
  bool set_node_value(int32_t id, double value);
  bool set_node_value(std::string_view name, double value);
  double get_node_value(int32_t id, bool* has_value = nullptr) const;
  bool set_node_time(int32_t id, int64_t t);
  size_t node_count() const { return nodes_.size(); }
  const std::vector<ReasonNode>& nodes() const { return nodes_; }

  // Explicit linear structural equation: node = intercept + sum(coeff * parent) + u_node.
  bool set_structural_eq(std::string_view target, double intercept,
                         const std::vector<std::pair<std::string, double>>& terms);
  bool set_structural_eq(int32_t target, double intercept,
                         const std::vector<std::pair<int32_t, double>>& terms);

  // Edge management.
  bool add_edge(const ReasonEdge& edge);
  bool add_edge(int32_t from, int32_t to, std::string_view relation,
                int32_t confidence_ppm = 1000000,
                std::string_view source = "", int32_t line = 0,
                bool defeasible = false, bool overridden = false,
                int64_t t_valid_start = 0, int64_t t_valid_end = 0,
                bool t_open = true, double weight = 1.0,
                int8_t polarity = 1, std::string_view detail = "");
  bool add_named_edge(std::string_view from_name, std::string_view to_name,
                      std::string_view relation,
                      int32_t confidence_ppm = 1000000,
                      std::string_view source = "", int32_t line = 0,
                      bool defeasible = false, bool overridden = false,
                      int64_t t_valid_start = 0, int64_t t_valid_end = 0,
                      bool t_open = true, double weight = 1.0,
                      int8_t polarity = 1, std::string_view detail = "");
  size_t edge_count() const { return edges_.size(); }
  size_t live_edge_count() const;
  const std::vector<ReasonEdge>& edges() const { return edges_; }

  void add_conflict(const AbiConflict& conflict);
  const std::vector<AbiConflict>& conflicts() const { return conflicts_; }

  // Delta transaction API.
  bool delta_begin();
  bool delta_edge(DeltaOp op, const ReasonEdge& edge);
  bool delta_edge(DeltaOp op, int32_t from, int32_t to,
                  std::string_view relation, int32_t confidence_ppm = 1000000,
                  std::string_view source = "", int32_t line = 0);
  DeltaResult delta_commit();
  void delta_abort();
  bool delta_active() const { return delta_active_; }
  uint64_t segment() const { return segment_; }

  // Deterministic digests and serialization round-trip.
  uint64_t digest_u64() const;
  std::string snapshot_sha256() const;
  std::string serialize() const;
  static bool deserialize(std::string_view bytes, ReasoningGraph* out,
                          std::string* err = nullptr);
  std::vector<uint8_t> serialize_binary() const;
  static bool deserialize_binary(const std::vector<uint8_t>& bytes,
                                 ReasoningGraph* out,
                                 std::string* err = nullptr);

  // Core reasoning modes.
  ReasonClaim deduce(std::string_view from, std::string_view relation = "",
                     int64_t query_time = -1) const;
  ReasonClaim deduce(int32_t from, std::string_view relation = "",
                     int64_t query_time = -1) const;

  ReasonClaim abduct(std::string_view effect, int64_t query_time = -1) const;
  ReasonClaim abduct(int32_t effect, int64_t query_time = -1) const;

  ReasonClaim explain_path(std::string_view from, std::string_view to,
                           int64_t query_time = -1) const;

  ReasonClaim do_intervene(std::string_view target_x, double x_val,
                           std::string_view query_y,
                           int64_t query_time = -1) const;

  ReasonClaim counterfactual_eval(
      const std::vector<ObservedFact>& observed_facts,
      std::string_view intervention_x, double intervention_val,
      std::string_view query_y, int64_t query_time = -1) const;

  ReasonClaim inherit_defeasible(std::string_view entity,
                                 std::string_view property,
                                 int64_t query_time = -1) const;

  ReasonClaim analogy_transfer(std::string_view src_a, std::string_view src_b,
                               std::string_view dst_c,
                               int64_t query_time = -1) const;

  std::vector<ReasonClaim> batch_deduce(
      std::string_view relation, const std::vector<std::string>& from_nodes,
      int64_t query_time = -1) const;

  // Independent fail-closed certificate verifier.
  VerifyResult verify_certificate(const ReasonClaim& claim,
                                  int64_t query_time = -1) const;

  // Natural-language & multi-file source adapters.
  size_t ingest_nl_context(std::string_view text, int64_t query_time = -1,
                           std::string_view source = "nl_context");

  static ReasoningGraph build_from_multifile_sources(
      const std::vector<SourceFileEntry>& files);

 private:
  struct PendingDelta {
    DeltaOp op = DeltaOp::AddOrUpdate;
    ReasonEdge edge;
  };

  bool is_edge_valid(const ReasonEdge& e, int64_t query_time,
                     std::string* reason = nullptr) const;
  void rebuild_adjacency() const;
  void mark_dirty() const {
    adj_dirty_ = true;
    digest_dirty_ = true;
  }

  ReasonConfig config_;
  std::vector<ReasonNode> nodes_;
  std::vector<ReasonEdge> edges_;
  std::vector<StructuralEq> equations_;
  std::vector<AbiConflict> conflicts_;

  bool delta_active_ = false;
  std::vector<PendingDelta> pending_delta_;
  uint64_t segment_ = 0;

  mutable bool adj_dirty_ = true;
  mutable std::vector<std::vector<int32_t>> out_adj_;
  mutable std::vector<std::vector<int32_t>> in_adj_;

  mutable bool digest_dirty_ = true;
  mutable uint64_t cached_digest_ = 0;
};

}  // namespace cyber::reason

#endif  // CYBER_REASON_REASONING_ENGINE_HPP
