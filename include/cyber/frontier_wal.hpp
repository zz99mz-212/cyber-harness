#pragma once

/*
 * frontier_wal.hpp - Companion single-writer SQLite WAL ledger for Plans 32-39.
 *
 * Preserves control.db's pinned 28-table legacy schema invariant
 * (tests/test_storage_adapter.cpp:115) while giving every Plan 32-39 subsystem
 * durable, WAL-backed, SHA-256-chained persistence in one file (frontier.db):
 *
 *   Plan 32: cognitive_control_state, energy_receipts, clause_repair_runs, workflow_episodes
 *   Plan 33: forage_receipts, bridge_receipts, belief_entries, masked_observation_ptrs, synapse_edges
 *   Plan 34: sheaf_kernel_receipts
 *   Plan 35: homeostasis_ticks, preset_bandit_state, qd_archive_cells, experiment_receipts, retire_ledger
 *   Plan 36: provider_capabilities, routing_receipts
 *   Plan 37: math_lab_trials
 *   Plan 38: validation_runs, canary_results, replication_receipts
 *   Plan 39: bridge_calibrations, bridge_eval_receipts, bridge_kv_checkpoints, conversation_turns,
 *            git_harness_nodes
 */

#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct sqlite3;

namespace cyber::storage {

struct FrontierWalRow {
    std::string table;
    std::string id;
    std::string receipt_sha256;
    std::string payload_json;
    int64_t     ts_ns = 0;
};

struct FrontierKvRow {
    std::string key;
    std::string value_json;
    std::string sha256;
    int64_t     updated_ts_ns = 0;
};

struct BeliefEntryRow {
    std::string subject;
    std::string predicate;
    std::string object_val;
    std::string status;       /* UNKNOWN | HYPOTHESIS | VERIFIED | CONTRADICTED */
    std::string evidence_sha; /* 64-hex receipt digest */
    int64_t     t_valid_from = 0;
    int64_t     t_valid_to   = 0; /* 0 = open-ended */
    int64_t     t_ingested   = 0;
};

struct SynapseEdgeRow {
    std::string src;
    std::string dst;
    double      weight       = 0.0;
    int64_t     t_valid_from = 0;
    int64_t     t_valid_to   = 0; /* 0 = open-ended */
    int64_t     t_ingested   = 0;
};

struct MaskedObsRow {
    std::string chunk_id;
    std::string sha256;
    std::string raw_text;
    int64_t     byte_len = 0;
    int64_t     ts_ns    = 0;
};

struct BridgeCalibrationRow {
    std::string bridge_id;
    std::string tier;
    std::string geometry_kind;
    std::string source_space_id;
    std::string target_model_id;
    int64_t     d_src = 0;
    int64_t     d_dst = 0;
    int64_t     n_anchors = 0;
    double      target_radius_mean = 0.0;
    std::string calibration_sha256;
    std::string weights_json;
    int64_t     created_ts_ns = 0;
};

struct ConversationTurnRow {
    std::string turn_id;
    std::string conversation_id;
    std::string parent_turn_id;
    std::string branch_id;
    std::string role;
    std::string mode;
    std::string content;
    std::string receipt_sha256;
    int64_t     ts_ns = 0;
};

/* Typed Plan 39 bridge evaluation receipt. Rows are appended to the
 * SHA-256-chained bridge_eval_receipts receipt table (same chain as the
 * generic append_receipt path) with the plan's typed columns alongside.
 * `receipt_sha256` is the chain digest assigned by the writer; `receipt_json`
 * carries the producer's own sealed receipt. */
struct BridgeEvalReceiptRow {
    std::string bridge_cal_sha256;
    std::string task_sha256;
    std::string task_class;
    std::string control_id;      /* candidate | C0 | C1 | C2 | C3 */
    double      rmsnorm_ratio = 0.0;
    double      ood_score = 0.0;
    bool        ood_abstained = false;
    double      conservation_res = 0.0;
    int64_t     bus_bytes_q8 = 0;
    double      latency_ms = 0.0;
    std::string gates_json;
    std::string receipt_json;
    std::string receipt_sha256;  /* optional expected sha of receipt_json (validated) */
    std::string verdict;         /* PASS | FAIL | NODATA:<reason> | RED:<reason> */
    std::string producer_plane;
    std::string judge_plane;     /* must differ from producer_plane */
    std::string producer_agent;
    std::string judge_agent;
    std::string ts_utc;
    int64_t     ts_ns = 0;
};

/* Typed Plan 39 Tier-A KV checkpoint. Append-only chain keyed by
 * (host_model_sha256, bridge_cal_sha256, prefix_hash); a row's
 * `checkpoint_sha256` is a content digest over the fields below and
 * `parent_checkpoint_sha256` links it to the prior checkpoint.
 *
 * Column mapping in bridge_kv_checkpoints: checkpoint_sha256 <->
 * checkpoint_sha256, host_model_sha256 <-> model_id, prefix_hash <->
 * prefix_key, byte_size <-> seq_bytes, blob_path <-> disk_path,
 * created_ts_ns <-> last_used_ns. */
struct BridgeKvCheckpointRow {
    std::string checkpoint_sha256;        /* empty => derived by writer */
    std::string host_model_sha256;
    std::string bridge_cal_sha256;
    std::string parent_checkpoint_sha256; /* empty => root */
    std::string prefix_hash;
    bool        bos_pos_zero = false;    /* must be true for Tier-A */
    int64_t     segment_count = 0;
    std::string cvec_sha256;
    int64_t     byte_size = 0;
    std::string blob_path;
    int64_t     created_ts_ns = 0;
};

/* Typed Plan 11 §2 receipt.v3 persistence ledger row. The `receipts_v3`
 * table is the exact schema shipped by sql/migrations/control_v3.sql
 * (migration v3 / wal_engine `receipts_v3_persistence`). The writer derives
 * the Lamport chain (`prev_receipt_sha` column / `receipt_sha256`) and
 * enforces producer_plane != judge_plane, the verdict enum and required
 * fields with typed RED:/NODATA: refusals. */
struct ReceiptV3Row {
    std::string receipt_id;
    int64_t     lamport_seq = 0;          /* 0 => next chain sequence */
    std::string prev_receipt_sha256;      /* empty => continue chain; column prev_receipt_sha */
    std::string receipt_sha256;           /* empty => derived; validated if supplied */
    std::string hmac_sha256_hex;
    std::string task_id;
    std::string workflow_id;
    std::string producer_plane;
    std::string judge_plane;
    std::string verdict;                  /* SEALED|FAILED|NODATA|WAIVED|REJECTED */
    std::string reason_code;
    std::optional<double> adjusted_kill;
    std::optional<double> clopper_lower95;
    std::optional<double> verifier_power;
    std::optional<double> joules_used;
    int64_t     wall_ms = 0;
    std::string head_git_sha;
    std::string artifact_json;
    int64_t     created_at_ns = 0;
};

/* Immutable GitHarness Turn/Hypothesis DAG node (Plan 39 §2.2). */
struct GitHarnessNodeRow {
    std::string node_sha256;
    std::string parent_sha256;    /* comma-separated, canonical sorted */
    std::string mode;            /* talker | reasoner */
    std::string phase;           /* PH0..PH6 | chat */
    std::string kind;            /* root | turn | hypothesis | fork | merge | abort */
    std::string belief_diff_sha256;
    std::string receipt_sha256;
    std::string provenance_channel;
    std::string hypothesis_id;
    std::string payload_json;
    int64_t     ts_ns = 0;
};

class FrontierWalStore {
public:
    static constexpr int kCanonicalTableCount = 27;

    FrontierWalStore() = default;
    ~FrontierWalStore();

    FrontierWalStore(const FrontierWalStore&) = delete;
    FrontierWalStore& operator=(const FrontierWalStore&) = delete;

    /* Opens (or creates) `db_path`, enables WAL + FULL synchronous mode, and
     * runs idempotent CREATE TABLE IF NOT EXISTS for all 27 canonical tables
     * (the 26 Plan 32-39 tables plus the Plan 11 receipts_v3 ledger). */
    bool open(const std::string& db_path, bool read_only = false, std::string* err = nullptr);
    void close() noexcept;
    bool is_open() const noexcept { return db_ != nullptr; }
    const std::string& path() const noexcept { return path_; }

    /* Generic receipt-chained append for any canonical Plan 32-39 JSON ledger table. */
    bool append_receipt(std::string_view table_name,
                        std::string_view id,
                        std::string_view payload_json,
                        int64_t ts_ns,
                        std::string* out_sha256 = nullptr,
                        std::string* err = nullptr);

    std::vector<FrontierWalRow> read_receipts(std::string_view table_name,
                                              size_t limit = 64,
                                              std::string* err = nullptr) const;

    /* Key-value upsert/read for cognitive_control_state, preset_bandit_state,
     * provider_capabilities, qd_archive_cells, retire_ledger. */
    bool put_kv(std::string_view table_name,
                std::string_view key,
                std::string_view value_json,
                int64_t ts_ns,
                std::string* out_sha256 = nullptr,
                std::string* err = nullptr);

    std::optional<FrontierKvRow> get_kv(std::string_view table_name,
                                        std::string_view key,
                                        std::string* err = nullptr) const;

    /* Typed helpers for bi-temporal belief, SYNAPSE edges, masked observation
     * pointers, bridge calibrations, and unified conversation turns. */
    bool upsert_belief(const BeliefEntryRow& row, std::string* err = nullptr);
    std::vector<BeliefEntryRow> query_beliefs(std::string_view subject,
                                              int64_t at_time = 0,
                                              size_t limit = 64,
                                              std::string* err = nullptr) const;

    bool upsert_synapse_edge(const SynapseEdgeRow& row, std::string* err = nullptr);
    std::vector<SynapseEdgeRow> load_synapse_edges(int64_t at_time = 0,
                                                   size_t limit = 4096,
                                                   std::string* err = nullptr) const;

    bool put_masked_observation(const MaskedObsRow& row, std::string* err = nullptr);
    std::optional<MaskedObsRow> get_masked_observation(std::string_view chunk_id,
                                                       std::string* err = nullptr) const;

    bool upsert_bridge_calibration(const BridgeCalibrationRow& row, std::string* err = nullptr);
    std::optional<BridgeCalibrationRow> get_bridge_calibration(std::string_view bridge_id,
                                                               std::string* err = nullptr) const;
    std::vector<BridgeCalibrationRow> list_bridge_calibrations(std::string* err = nullptr) const;

    bool append_conversation_turn(const ConversationTurnRow& row, std::string* err = nullptr);
    std::vector<ConversationTurnRow> list_conversation_turns(std::string_view conversation_id,
                                                             std::string_view branch_id = "",
                                                             size_t limit = 128,
                                                             std::string* err = nullptr) const;

    /* Plan 39 bridge eval receipts: append-only into the chained
     * bridge_eval_receipts table. Rejects producer == judge
     * (RED:PRODUCER_IS_JUDGE), plane/agent collisions, missing plane identity
     * and malformed fields with typed RED:/NODATA: errors. */
    bool append_bridge_eval_receipt(const BridgeEvalReceiptRow& row,
                                    std::string* out_chain_sha256 = nullptr,
                                    std::string* err = nullptr);
    std::vector<BridgeEvalReceiptRow> list_bridge_eval_receipts(size_t limit = 64,
                                                               std::string* err = nullptr) const;
    /* Replays the chain and re-derives each typed row's provenance envelope,
     * so a tampered typed column is caught as well as a tampered payload. */
    bool verify_bridge_eval_receipts(std::string* err = nullptr) const;

    /* Plan 39 Tier-A KV checkpoints: append-only, parent-chained, keyed by
     * (host_model_sha256, bridge_cal_sha256, prefix_hash). bos_pos_zero is
     * mandatory (NODATA:bos-pos-zero-missing). */
    bool put_bridge_kv_checkpoint(const BridgeKvCheckpointRow& row,
                                  std::string* out_checkpoint_sha256 = nullptr,
                                  std::string* err = nullptr);
    std::optional<BridgeKvCheckpointRow> get_bridge_kv_checkpoint(std::string_view checkpoint_sha256,
                                                                  std::string* err = nullptr) const;
    std::vector<BridgeKvCheckpointRow> list_bridge_kv_checkpoints(size_t limit = 64,
                                                                  std::string* err = nullptr) const;
    bool verify_bridge_kv_chain(std::string* err = nullptr) const;

    /* Plan 11 §2 canonical receipts_v3 ledger (sql/migrations/control_v3.sql
     * schema). Append-only Lamport chain: prev_receipt_sha256 / receipt_sha256
     * are verified; producer_plane == judge_plane, invalid verdicts, replay,
     * field collisions and supplied-digest tamper are typed RED refusals.
     * lamport_seq == 0 assigns the next chain sequence. */
    bool append_receipt_v3(const ReceiptV3Row& row,
                           std::string* out_receipt_sha256 = nullptr,
                           std::string* err = nullptr);
    std::optional<ReceiptV3Row> get_receipt_v3(std::string_view receipt_id,
                                               std::string* err = nullptr) const;
    /* Chain order (lamport_seq ASC). */
    std::vector<ReceiptV3Row> list_receipts_v3(size_t limit = 64,
                                              std::string* err = nullptr) const;
    /* Replays the Lamport chain and re-derives every row digest and required
     * field/CHECK invariant; any tamper, gap or replay fails closed RED. */
    bool verify_receipts_v3(std::string* err = nullptr) const;
    bool verify_receipt_v3_chain(std::string* err = nullptr) const {
        return verify_receipts_v3(err);
    }

    /* GitHarness Turn/Hypothesis DAG persistence (Plan 39 §2.2). Append-only,
     * parent-referentially checked. */
    bool append_git_harness_node(const GitHarnessNodeRow& row, std::string* err = nullptr);
    std::optional<GitHarnessNodeRow> get_git_harness_node(std::string_view node_sha256,
                                                          std::string* err = nullptr) const;
    std::vector<GitHarnessNodeRow> list_git_harness_nodes(size_t limit = 4096,
                                                          std::string* err = nullptr) const;
    bool verify_git_harness_parents(std::string* err = nullptr) const;

    /* Exact count of user tables in sqlite_master (for conformance tests). */
    int64_t table_count(std::string* err = nullptr) const;
    int64_t row_count(std::string_view table_name, std::string* err = nullptr) const;

    /* Verifies the internal SHA-256 hash chain on a receipt table. */
    bool verify_chain(std::string_view table_name, std::string* err = nullptr) const;

private:
    static bool is_receipt_table(std::string_view name) noexcept;
    static bool is_kv_table(std::string_view name) noexcept;
    static bool is_known_table(std::string_view name) noexcept;

    bool exec_sql(const char* sql, std::string* err) const;
    std::string latest_chain_sha_locked(std::string_view table_name) const;
    bool append_receipt_locked(std::string_view table_name,
                               std::string_view id,
                               std::string_view payload_json,
                               int64_t ts_ns,
                               std::string* out_sha256,
                               std::string* err);

    mutable std::mutex mu_;
    sqlite3*           db_ = nullptr;
    std::string        path_;
    bool               read_only_ = false;
};

/* Returns the default companion frontier DB path beside a control DB path
 * (e.g. build/cyberd_control.db -> build/cyberd_frontier.db). */
std::string derive_frontier_db_path(std::string_view control_db_path);

} // namespace cyber::storage
