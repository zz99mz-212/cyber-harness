#include "cyber/frontier_wal.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstring>
#include <filesystem>
#include <sstream>
#include <unordered_set>

namespace cyber::storage {

namespace {

constexpr std::array<std::string_view, 14> kReceiptTables = {
    "energy_receipts",
    "clause_repair_runs",
    "workflow_episodes",
    "forage_receipts",
    "bridge_receipts",
    "sheaf_kernel_receipts",
    "homeostasis_ticks",
    "experiment_receipts",
    "routing_receipts",
    "math_lab_trials",
    "validation_runs",
    "canary_results",
    "replication_receipts",
    "bridge_eval_receipts",
};

constexpr std::array<std::string_view, 5> kKvTables = {
    "cognitive_control_state",
    "preset_bandit_state",
    "qd_archive_cells",
    "retire_ledger",
    "provider_capabilities",
};

constexpr std::array<std::string_view, 7> kTypedTables = {
    "belief_entries",
    "synapse_edges",
    "masked_observation_ptrs",
    "bridge_calibrations",
    "bridge_kv_checkpoints",
    "conversation_turns",
    "git_harness_nodes",
};

std::string col_str(sqlite3_stmt* st, int col) {
    const auto& api = cyber::sqlite::Api::get();
    const unsigned char* p = api.column_text(st, col);
    if (!p) return {};
    const int n = api.column_bytes(st, col);
    if (n <= 0) return {};
    return std::string(reinterpret_cast<const char*>(p), static_cast<size_t>(n));
}

bool set_err(std::string* err, std::string msg) {
    if (err) *err = std::move(msg);
    return false;
}

std::string chain_digest(std::string_view table_name,
                         std::string_view id,
                         std::string_view prev_sha,
                         int64_t ts_ns,
                         std::string_view payload_json) {
    std::ostringstream oss;
    oss << table_name << '|' << id << '|' << prev_sha << '|' << ts_ns << '|' << payload_json;
    return cyber::core::sha256_hex(oss.str());
}

bool is_hex_sha(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (unsigned char c : s) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

std::string fmt_double_exact(double v) {
    char buf[64]{};
    const auto res = std::to_chars(buf, buf + sizeof(buf), v, std::chars_format::general, 17);
    if (res.ec != std::errc{}) return "0";
    return std::string(buf, res.ptr);
}

bool is_receipt_v3_verdict(std::string_view v) noexcept {
    return v == "SEALED" || v == "FAILED" || v == "NODATA" || v == "WAIVED" ||
           v == "REJECTED";
}

std::string receipt_v3_optional_double(const std::optional<double>& v) {
    return v.has_value() ? fmt_double_exact(*v) : std::string();
}

/* Canonical Lamport-linked digest over every persisted receipts_v3 column
 * except receipt_sha256 itself. Any typed-column or artifact edit changes it. */
std::string receipt_v3_digest(const ReceiptV3Row& r, std::string_view prev) {
    std::ostringstream oss;
    oss << "receipts_v3.v1|" << r.receipt_id << '|' << r.lamport_seq << '|' << prev << '|'
        << r.hmac_sha256_hex << '|' << r.task_id << '|' << r.workflow_id << '|'
        << r.producer_plane << '|' << r.judge_plane << '|' << r.verdict << '|'
        << r.reason_code << '|' << receipt_v3_optional_double(r.adjusted_kill) << '|'
        << receipt_v3_optional_double(r.clopper_lower95) << '|'
        << receipt_v3_optional_double(r.verifier_power) << '|'
        << receipt_v3_optional_double(r.joules_used) << '|' << r.wall_ms << '|'
        << r.head_git_sha << '|' << r.artifact_json << '|' << r.created_at_ns;
    return cyber::core::sha256_hex(oss.str());
}

bool validate_receipt_v3_row(const ReceiptV3Row& row, std::string* err) {
    auto require = [&](const std::string& s, const char* name) -> bool {
        if (!s.empty()) return true;
        return set_err(err, std::string("NODATA:receipt-v3-missing-") + name);
    };
    if (!require(row.receipt_id, "receipt-id")) return false;
    if (!require(row.hmac_sha256_hex, "hmac-sha256")) return false;
    if (!require(row.task_id, "task-id")) return false;
    if (!require(row.workflow_id, "workflow-id")) return false;
    if (!require(row.producer_plane, "producer-plane")) return false;
    if (!require(row.judge_plane, "judge-plane")) return false;
    if (!require(row.verdict, "verdict")) return false;
    if (!require(row.reason_code, "reason-code")) return false;
    if (!require(row.head_git_sha, "head-git-sha")) return false;
    if (!require(row.artifact_json, "artifact-json")) return false;

    if (row.producer_plane == row.judge_plane)
        return set_err(err, "RED:PRODUCER_IS_JUDGE");
    if (!is_receipt_v3_verdict(row.verdict))
        return set_err(err, "RED:receipt-v3-invalid-verdict");
    if (row.lamport_seq < 0)
        return set_err(err, "RED:receipt-v3-invalid-lamport-seq");
    if (row.wall_ms < 0)
        return set_err(err, "RED:receipt-v3-invalid-wall-ms");
    if (row.created_at_ns < 0)
        return set_err(err, "RED:receipt-v3-invalid-created-at-ns");

    const std::optional<double>* doubles[] = {
        &row.adjusted_kill, &row.clopper_lower95, &row.verifier_power, &row.joules_used};
    for (const auto* d : doubles) {
        if (d->has_value() && !std::isfinite(**d))
            return set_err(err, "RED:receipt-v3-non-finite-metric");
    }

    const cyber::json::ParseResult parsed =
        cyber::json::parse(row.artifact_json, 128);
    if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) {
        return set_err(err, "RED:receipt-v3-malformed-artifact-json");
    }
    return true;
}

ReceiptV3Row read_receipt_v3_row(sqlite3_stmt* st) {
    const auto& api = cyber::sqlite::Api::get();
    auto opt_double = [&](int col) -> std::optional<double> {
        if (api.column_type(st, col) == SQLITE_NULL) return std::nullopt;
        return api.column_double(st, col);
    };
    ReceiptV3Row r;
    r.receipt_id = col_str(st, 0);
    r.lamport_seq = api.column_int64(st, 1);
    r.prev_receipt_sha256 = col_str(st, 2);
    r.receipt_sha256 = col_str(st, 3);
    r.hmac_sha256_hex = col_str(st, 4);
    r.task_id = col_str(st, 5);
    r.workflow_id = col_str(st, 6);
    r.producer_plane = col_str(st, 7);
    r.judge_plane = col_str(st, 8);
    r.verdict = col_str(st, 9);
    r.reason_code = col_str(st, 10);
    r.adjusted_kill = opt_double(11);
    r.clopper_lower95 = opt_double(12);
    r.verifier_power = opt_double(13);
    r.joules_used = opt_double(14);
    r.wall_ms = api.column_int64(st, 15);
    r.head_git_sha = col_str(st, 16);
    r.artifact_json = col_str(st, 17);
    r.created_at_ns = api.column_int64(st, 18);
    return r;
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0xF]);
                    out.push_back(kHex[c & 0xF]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

/* Canonical provenance envelope that is BOTH the payload_json stored in the
 * chained table AND the material covered by the chain digest. */
std::string bridge_eval_payload(const BridgeEvalReceiptRow& r) {
    std::string out;
    out.reserve(512 + r.receipt_json.size());
    out += "{\"bridge_cal_sha256\":" + json_escape(r.bridge_cal_sha256);
    out += ",\"control_id\":" + json_escape(r.control_id);
    out += ",\"conservation_res\":" + fmt_double_exact(r.conservation_res);
    out += ",\"gates_json\":" + (r.gates_json.empty() ? std::string("{}") : r.gates_json);
    out += ",\"judge_plane\":" + json_escape(r.judge_plane);
    out += ",\"latency_ms\":" + fmt_double_exact(r.latency_ms);
    out += ",\"ood_abstained\":" + std::string(r.ood_abstained ? "true" : "false");
    out += ",\"ood_score\":" + fmt_double_exact(r.ood_score);
    out += ",\"producer_plane\":" + json_escape(r.producer_plane);
    out += ",\"receipt_json\":" + (r.receipt_json.empty() ? std::string("{}") : r.receipt_json);
    out += ",\"rmsnorm_ratio\":" + fmt_double_exact(r.rmsnorm_ratio);
    out += ",\"task_class\":" + json_escape(r.task_class);
    out += ",\"task_sha256\":" + json_escape(r.task_sha256);
    out += ",\"ts_utc\":" + json_escape(r.ts_utc);
    out += ",\"verdict\":" + json_escape(r.verdict);
    out.push_back('}');
    return out;
}

std::string kv_checkpoint_digest(const BridgeKvCheckpointRow& r) {
    std::ostringstream oss;
    oss << "bridge_kv_checkpoint.v1|" << r.host_model_sha256 << '|' << r.bridge_cal_sha256
        << '|' << r.parent_checkpoint_sha256 << '|' << r.prefix_hash << '|'
        << (r.bos_pos_zero ? 1 : 0) << '|' << r.segment_count << '|' << r.cvec_sha256
        << '|' << r.byte_size << '|' << r.blob_path;
    return cyber::core::sha256_hex(oss.str());
}

std::vector<std::string> split_parents(std::string_view joined) {
    std::vector<std::string> out;
    size_t start = 0;
    while (start <= joined.size()) {
        const size_t comma = joined.find(',', start);
        const size_t end = (comma == std::string_view::npos) ? joined.size() : comma;
        if (end > start) out.emplace_back(joined.substr(start, end - start));
        if (comma == std::string_view::npos) break;
        start = comma + 1;
    }
    return out;
}

/* Idempotent ALTER TABLE ADD COLUMN for companion-DB schema upgrades. */
bool ensure_column(sqlite3* db, const char* table, const char* column,
                   const char* decl, std::string* err) {
    const auto& api = cyber::sqlite::Api::get();
    const std::string pragma = "PRAGMA table_info(" + std::string(table) + ");";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db, pragma.c_str(), -1, &st, nullptr) != SQLITE_OK || !st) {
        return set_err(err, std::string("prepare_failed:") + api.errmsg(db));
    }
    bool present = false;
    while (api.step(st) == SQLITE_ROW) {
        const unsigned char* name = api.column_text(st, 1);
        if (name && std::strcmp(reinterpret_cast<const char*>(name), column) == 0) {
            present = true;
            break;
        }
    }
    api.finalize(st);
    if (present) return true;
    const std::string alter = "ALTER TABLE " + std::string(table) + " ADD COLUMN " +
                              column + " " + decl + ";";
    char* errmsg = nullptr;
    const int rc = api.exec(db, alter.c_str(), nullptr, nullptr, &errmsg);
    if (rc != SQLITE_OK) {
        std::string msg = errmsg ? errmsg : api.errmsg(db);
        if (errmsg) api.free(errmsg);
        return set_err(err, "alter_table_failed:" + msg);
    }
    return true;
}

} // namespace

bool FrontierWalStore::is_receipt_table(std::string_view name) noexcept {
    for (auto t : kReceiptTables) {
        if (t == name) return true;
    }
    return false;
}

bool FrontierWalStore::is_kv_table(std::string_view name) noexcept {
    for (auto t : kKvTables) {
        if (t == name) return true;
    }
    return false;
}

bool FrontierWalStore::is_known_table(std::string_view name) noexcept {
    if (is_receipt_table(name) || is_kv_table(name)) return true;
    if (name == "receipts_v3") return true;
    for (auto t : kTypedTables) {
        if (t == name) return true;
    }
    return false;
}

FrontierWalStore::~FrontierWalStore() {
    close();
}

void FrontierWalStore::close() noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    if (db_) {
        try {
            cyber::sqlite::Api::get().close_v2(db_);
        } catch (...) {
        }
        db_ = nullptr;
    }
    path_.clear();
}

bool FrontierWalStore::exec_sql(const char* sql, std::string* err) const {
    const auto& api = cyber::sqlite::Api::get();
    char* errmsg = nullptr;
    const int rc = api.exec(db_, sql, nullptr, nullptr, &errmsg);
    if (rc != SQLITE_OK) {
        std::string msg = errmsg ? errmsg : api.errmsg(db_);
        if (errmsg) api.free(errmsg);
        return set_err(err, "sqlite_exec_failed:" + msg);
    }
    return true;
}

bool FrontierWalStore::open(const std::string& db_path, bool read_only, std::string* err) {
    close();
    std::lock_guard<std::mutex> lock(mu_);
    if (db_path.empty()) return set_err(err, "NODATA:empty-db-path");

    if (!read_only && db_path != ":memory:") {
        std::error_code ec;
        const std::filesystem::path p(db_path);
        if (p.has_parent_path()) {
            std::filesystem::create_directories(p.parent_path(), ec);
        }
    }

    const auto& api = cyber::sqlite::Api::get();
    const int flags = read_only
                          ? (SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX)
                          : (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX);
    sqlite3* raw = nullptr;
    const int rc = api.open_v2(db_path.c_str(), &raw, flags, nullptr);
    if (rc != SQLITE_OK || !raw) {
        std::string msg = raw ? api.errmsg(raw) : "open_v2 failed";
        if (raw) api.close_v2(raw);
        return set_err(err, "NODATA:sqlite-open-failed:" + msg);
    }
    db_ = raw;
    path_ = db_path;
    read_only_ = read_only;
    api.busy_timeout(db_, 5000);

    if (read_only) return true;

    if (!exec_sql("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;", err)) {
        const auto& a = api;
        a.close_v2(db_);
        db_ = nullptr;
        return false;
    }

    std::ostringstream ddl;
    for (auto t : kReceiptTables) {
        ddl << "CREATE TABLE IF NOT EXISTS " << t << " ("
            << "seq INTEGER PRIMARY KEY AUTOINCREMENT, "
            << "id TEXT NOT NULL, "
            << "prev_sha256 TEXT NOT NULL, "
            << "receipt_sha256 TEXT NOT NULL UNIQUE, "
            << "payload_json TEXT NOT NULL, "
            << "ts_ns INTEGER NOT NULL);\n";
    }
    for (auto t : kKvTables) {
        ddl << "CREATE TABLE IF NOT EXISTS " << t << " ("
            << "key TEXT PRIMARY KEY, "
            << "value_json TEXT NOT NULL, "
            << "sha256 TEXT NOT NULL, "
            << "updated_ts_ns INTEGER NOT NULL);\n";
    }
    ddl << "CREATE TABLE IF NOT EXISTS belief_entries ("
        << "subject TEXT NOT NULL, predicate TEXT NOT NULL, object_val TEXT NOT NULL, "
        << "status TEXT NOT NULL, evidence_sha TEXT NOT NULL, "
        << "t_valid_from INTEGER NOT NULL, t_valid_to INTEGER NOT NULL, "
        << "t_ingested INTEGER NOT NULL, "
        << "PRIMARY KEY(subject, predicate, object_val));\n";
    ddl << "CREATE TABLE IF NOT EXISTS synapse_edges ("
        << "src TEXT NOT NULL, dst TEXT NOT NULL, weight REAL NOT NULL, "
        << "t_valid_from INTEGER NOT NULL, t_valid_to INTEGER NOT NULL, "
        << "t_ingested INTEGER NOT NULL, "
        << "PRIMARY KEY(src, dst));\n";
    ddl << "CREATE TABLE IF NOT EXISTS masked_observation_ptrs ("
        << "chunk_id TEXT PRIMARY KEY, sha256 TEXT NOT NULL, "
        << "raw_text TEXT NOT NULL, byte_len INTEGER NOT NULL, ts_ns INTEGER NOT NULL);\n";
    ddl << "CREATE TABLE IF NOT EXISTS bridge_calibrations ("
        << "bridge_id TEXT PRIMARY KEY, tier TEXT NOT NULL, geometry_kind TEXT NOT NULL, "
        << "source_space_id TEXT NOT NULL, target_model_id TEXT NOT NULL, "
        << "d_src INTEGER NOT NULL, d_dst INTEGER NOT NULL, n_anchors INTEGER NOT NULL, "
        << "target_radius_mean REAL NOT NULL, calibration_sha256 TEXT NOT NULL, "
        << "weights_json TEXT NOT NULL, created_ts_ns INTEGER NOT NULL);\n";
    ddl << "CREATE TABLE IF NOT EXISTS bridge_kv_checkpoints ("
        << "checkpoint_sha256 TEXT PRIMARY KEY, model_id TEXT NOT NULL, "
        << "prefix_key TEXT NOT NULL, seq_bytes INTEGER NOT NULL, "
        << "disk_path TEXT NOT NULL, last_used_ns INTEGER NOT NULL);\n";
    ddl << "CREATE TABLE IF NOT EXISTS conversation_turns ("
        << "turn_id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL, "
        << "parent_turn_id TEXT NOT NULL, branch_id TEXT NOT NULL, "
        << "role TEXT NOT NULL, mode TEXT NOT NULL, content TEXT NOT NULL, "
        << "receipt_sha256 TEXT NOT NULL, ts_ns INTEGER NOT NULL);\n";
    ddl << "CREATE TABLE IF NOT EXISTS git_harness_nodes ("
        << "node_sha256 TEXT PRIMARY KEY, parent_sha256 TEXT NOT NULL, "
        << "mode TEXT NOT NULL, phase TEXT NOT NULL, kind TEXT NOT NULL, "
        << "belief_diff_sha256 TEXT NOT NULL, receipt_sha256 TEXT NOT NULL, "
        << "provenance_channel TEXT NOT NULL, hypothesis_id TEXT NOT NULL, "
        << "payload_json TEXT NOT NULL, ts_ns INTEGER NOT NULL);\n";
    /* Plan 11 §2 canonical receipt.v3 ledger (migration v3, exact schema of
     * sql/migrations/control_v3.sql / wal_engine receipts_v3_persistence). */
    ddl << "CREATE TABLE IF NOT EXISTS receipts_v3 ("
        << "receipt_id TEXT PRIMARY KEY, "
        << "lamport_seq INTEGER NOT NULL UNIQUE, "
        << "prev_receipt_sha TEXT NOT NULL, "
        << "receipt_sha256 TEXT NOT NULL UNIQUE, "
        << "hmac_sha256_hex TEXT NOT NULL, "
        << "task_id TEXT NOT NULL, "
        << "workflow_id TEXT NOT NULL, "
        << "producer_plane TEXT NOT NULL, "
        << "judge_plane TEXT NOT NULL, "
        << "verdict TEXT NOT NULL CHECK (verdict IN ('SEALED','FAILED','NODATA','WAIVED','REJECTED')), "
        << "reason_code TEXT NOT NULL, "
        << "adjusted_kill REAL, "
        << "clopper_lower95 REAL, "
        << "verifier_power REAL, "
        << "joules_used REAL, "
        << "wall_ms INTEGER NOT NULL, "
        << "head_git_sha TEXT NOT NULL, "
        << "artifact_json TEXT NOT NULL, "
        << "created_at_ns INTEGER NOT NULL, "
        << "CHECK (producer_plane <> judge_plane));\n";
    ddl << "CREATE INDEX IF NOT EXISTS idx_receipts_v3_task     ON receipts_v3(task_id);\n";
    ddl << "CREATE INDEX IF NOT EXISTS idx_receipts_v3_verdict  ON receipts_v3(verdict, created_at_ns DESC);\n";
    ddl << "CREATE INDEX IF NOT EXISTS idx_receipts_v3_lamport  ON receipts_v3(lamport_seq DESC);\n";

    const std::string sql = ddl.str();
    if (!exec_sql(sql.c_str(), err)) {
        api.close_v2(db_);
        db_ = nullptr;
        return false;
    }

    /* Additive Plan 39 typed columns for companion DBs created by older
     * builds (CREATE TABLE IF NOT EXISTS does not evolve a live schema). */
    static constexpr struct { const char* table; const char* column; const char* decl; }
        kAdditiveColumns[] = {
            {"bridge_eval_receipts", "bridge_cal_sha256", "TEXT NOT NULL DEFAULT ''"},
            {"bridge_eval_receipts", "task_sha256", "TEXT NOT NULL DEFAULT ''"},
            {"bridge_eval_receipts", "task_class", "TEXT NOT NULL DEFAULT ''"},
            {"bridge_eval_receipts", "control_id", "TEXT NOT NULL DEFAULT ''"},
            {"bridge_eval_receipts", "rmsnorm_ratio", "REAL"},
            {"bridge_eval_receipts", "ood_score", "REAL"},
            {"bridge_eval_receipts", "ood_abstained", "INTEGER NOT NULL DEFAULT 0"},
            {"bridge_eval_receipts", "conservation_res", "REAL"},
            {"bridge_eval_receipts", "bus_bytes_q8", "INTEGER"},
            {"bridge_eval_receipts", "latency_ms", "REAL"},
            {"bridge_eval_receipts", "gates_json", "TEXT NOT NULL DEFAULT ''"},
            {"bridge_eval_receipts", "receipt_json", "TEXT NOT NULL DEFAULT ''"},
            {"bridge_eval_receipts", "verdict", "TEXT NOT NULL DEFAULT ''"},
            {"bridge_eval_receipts", "producer_plane", "TEXT NOT NULL DEFAULT ''"},
            {"bridge_eval_receipts", "judge_plane", "TEXT NOT NULL DEFAULT ''"},
            {"bridge_eval_receipts", "producer_agent", "TEXT NOT NULL DEFAULT ''"},
            {"bridge_eval_receipts", "judge_agent", "TEXT NOT NULL DEFAULT ''"},
            {"bridge_eval_receipts", "ts_utc", "TEXT NOT NULL DEFAULT ''"},
            {"bridge_kv_checkpoints", "bridge_cal_sha256", "TEXT NOT NULL DEFAULT ''"},
            {"bridge_kv_checkpoints", "parent_checkpoint_sha256", "TEXT NOT NULL DEFAULT ''"},
            {"bridge_kv_checkpoints", "bos_pos_zero", "INTEGER NOT NULL DEFAULT 0"},
            {"bridge_kv_checkpoints", "segment_count", "INTEGER NOT NULL DEFAULT 0"},
            {"bridge_kv_checkpoints", "cvec_sha256", "TEXT NOT NULL DEFAULT ''"},
        };
    for (const auto& c : kAdditiveColumns) {
        if (!ensure_column(db_, c.table, c.column, c.decl, err)) {
            api.close_v2(db_);
            db_ = nullptr;
            return false;
        }
    }
    return true;
}

std::string FrontierWalStore::latest_chain_sha_locked(std::string_view table_name) const {
    const auto& api = cyber::sqlite::Api::get();
    const std::string sql = "SELECT receipt_sha256 FROM " + std::string(table_name) +
                            " ORDER BY seq DESC LIMIT 1;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql.c_str(), -1, &st, nullptr) != SQLITE_OK || !st) {
        return std::string(64, '0');
    }
    std::string out(64, '0');
    if (api.step(st) == SQLITE_ROW) {
        std::string got = col_str(st, 0);
        if (got.size() == 64) out = std::move(got);
    }
    api.finalize(st);
    return out;
}

bool FrontierWalStore::append_receipt(std::string_view table_name,
                                      std::string_view id,
                                      std::string_view payload_json,
                                      int64_t ts_ns,
                                      std::string* out_sha256,
                                      std::string* err) {
    std::lock_guard<std::mutex> lock(mu_);
    return append_receipt_locked(table_name, id, payload_json, ts_ns, out_sha256, err);
}

bool FrontierWalStore::append_receipt_locked(std::string_view table_name,
                                             std::string_view id,
                                             std::string_view payload_json,
                                             int64_t ts_ns,
                                             std::string* out_sha256,
                                             std::string* err) {
    if (!db_ || read_only_) return set_err(err, "NODATA:wal-not-writable");
    if (!is_receipt_table(table_name)) return set_err(err, "RED:unknown-receipt-table");
    if (id.empty()) return set_err(err, "RED:empty-receipt-id");

    const std::string prev = latest_chain_sha_locked(table_name);
    const std::string sha = chain_digest(table_name, id, prev, ts_ns, payload_json);
    const std::string sql = "INSERT INTO " + std::string(table_name) +
                            "(id, prev_sha256, receipt_sha256, payload_json, ts_ns) "
                            "VALUES(?, ?, ?, ?, ?);";

    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql.c_str(), -1, &st, nullptr) != SQLITE_OK || !st) {
        return set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
    }
    api.bind_text(st, 1, id.data(), static_cast<int>(id.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 2, prev.c_str(), static_cast<int>(prev.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 3, sha.c_str(), static_cast<int>(sha.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 4, payload_json.data(), static_cast<int>(payload_json.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_int64(st, 5, ts_ns);
    const int rc = api.step(st);
    api.finalize(st);
    if (rc != SQLITE_DONE) return set_err(err, std::string("insert_failed:") + api.errmsg(db_));
    if (out_sha256) *out_sha256 = sha;
    return true;
}

std::vector<FrontierWalRow> FrontierWalStore::read_receipts(std::string_view table_name,
                                                            size_t limit,
                                                            std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<FrontierWalRow> out;
    if (!db_) {
        set_err(err, "NODATA:wal-closed");
        return out;
    }
    if (!is_receipt_table(table_name)) {
        set_err(err, "RED:unknown-receipt-table");
        return out;
    }
    const auto& api = cyber::sqlite::Api::get();
    const std::string sql = "SELECT id, receipt_sha256, payload_json, ts_ns FROM " +
                            std::string(table_name) + " ORDER BY seq DESC LIMIT ?;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql.c_str(), -1, &st, nullptr) != SQLITE_OK || !st) {
        set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        return out;
    }
    api.bind_int64(st, 1, static_cast<int64_t>(limit));
    while (api.step(st) == SQLITE_ROW) {
        FrontierWalRow r;
        r.table = std::string(table_name);
        r.id = col_str(st, 0);
        r.receipt_sha256 = col_str(st, 1);
        r.payload_json = col_str(st, 2);
        r.ts_ns = api.column_int64(st, 3);
        out.push_back(std::move(r));
    }
    api.finalize(st);
    return out;
}

bool FrontierWalStore::put_kv(std::string_view table_name,
                              std::string_view key,
                              std::string_view value_json,
                              int64_t ts_ns,
                              std::string* out_sha256,
                              std::string* err) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_ || read_only_) return set_err(err, "NODATA:wal-not-writable");
    if (!is_kv_table(table_name)) return set_err(err, "RED:unknown-kv-table");
    if (key.empty()) return set_err(err, "RED:empty-kv-key");

    const std::string sha = cyber::core::sha256_hex(std::string(value_json));
    const std::string sql = "INSERT INTO " + std::string(table_name) +
                            "(key, value_json, sha256, updated_ts_ns) VALUES(?, ?, ?, ?) "
                            "ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, "
                            "sha256=excluded.sha256, updated_ts_ns=excluded.updated_ts_ns;";
    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql.c_str(), -1, &st, nullptr) != SQLITE_OK || !st) {
        return set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
    }
    api.bind_text(st, 1, key.data(), static_cast<int>(key.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 2, value_json.data(), static_cast<int>(value_json.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 3, sha.c_str(), static_cast<int>(sha.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_int64(st, 4, ts_ns);
    const int rc = api.step(st);
    api.finalize(st);
    if (rc != SQLITE_DONE) return set_err(err, std::string("upsert_failed:") + api.errmsg(db_));
    if (out_sha256) *out_sha256 = sha;
    return true;
}

std::optional<FrontierKvRow> FrontierWalStore::get_kv(std::string_view table_name,
                                                      std::string_view key,
                                                      std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) {
        set_err(err, "NODATA:wal-closed");
        return std::nullopt;
    }
    if (!is_kv_table(table_name)) {
        set_err(err, "RED:unknown-kv-table");
        return std::nullopt;
    }
    const auto& api = cyber::sqlite::Api::get();
    const std::string sql = "SELECT key, value_json, sha256, updated_ts_ns FROM " +
                            std::string(table_name) + " WHERE key = ? LIMIT 1;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql.c_str(), -1, &st, nullptr) != SQLITE_OK || !st) {
        set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        return std::nullopt;
    }
    api.bind_text(st, 1, key.data(), static_cast<int>(key.size()), CYBER_SQLITE_TRANSIENT);
    std::optional<FrontierKvRow> res;
    if (api.step(st) == SQLITE_ROW) {
        FrontierKvRow r;
        r.key = col_str(st, 0);
        r.value_json = col_str(st, 1);
        r.sha256 = col_str(st, 2);
        r.updated_ts_ns = api.column_int64(st, 3);
        res = std::move(r);
    }
    api.finalize(st);
    return res;
}

bool FrontierWalStore::upsert_belief(const BeliefEntryRow& row, std::string* err) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_ || read_only_) return set_err(err, "NODATA:wal-not-writable");
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "INSERT INTO belief_entries(subject,predicate,object_val,status,evidence_sha,"
        "t_valid_from,t_valid_to,t_ingested) VALUES(?,?,?,?,?,?,?,?) "
        "ON CONFLICT(subject,predicate,object_val) DO UPDATE SET status=excluded.status,"
        "evidence_sha=excluded.evidence_sha,t_valid_from=excluded.t_valid_from,"
        "t_valid_to=excluded.t_valid_to,t_ingested=excluded.t_ingested;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        return set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
    }
    api.bind_text(st, 1, row.subject.c_str(), static_cast<int>(row.subject.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 2, row.predicate.c_str(), static_cast<int>(row.predicate.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 3, row.object_val.c_str(), static_cast<int>(row.object_val.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 4, row.status.c_str(), static_cast<int>(row.status.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 5, row.evidence_sha.c_str(), static_cast<int>(row.evidence_sha.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_int64(st, 6, row.t_valid_from);
    api.bind_int64(st, 7, row.t_valid_to);
    api.bind_int64(st, 8, row.t_ingested);
    const int rc = api.step(st);
    api.finalize(st);
    return rc == SQLITE_DONE ? true : set_err(err, std::string("upsert_belief_failed:") + api.errmsg(db_));
}

std::vector<BeliefEntryRow> FrontierWalStore::query_beliefs(std::string_view subject,
                                                            int64_t at_time,
                                                            size_t limit,
                                                            std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<BeliefEntryRow> out;
    if (!db_) {
        set_err(err, "NODATA:wal-closed");
        return out;
    }
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        at_time > 0
            ? "SELECT subject,predicate,object_val,status,evidence_sha,t_valid_from,t_valid_to,t_ingested "
              "FROM belief_entries WHERE (?='' OR subject=?) AND t_valid_from<=? "
              "AND (t_valid_to=0 OR t_valid_to>?) ORDER BY t_ingested DESC LIMIT ?;"
            : "SELECT subject,predicate,object_val,status,evidence_sha,t_valid_from,t_valid_to,t_ingested "
              "FROM belief_entries WHERE (?='' OR subject=?) ORDER BY t_ingested DESC LIMIT ?;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        return out;
    }
    api.bind_text(st, 1, subject.data(), static_cast<int>(subject.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 2, subject.data(), static_cast<int>(subject.size()), CYBER_SQLITE_TRANSIENT);
    if (at_time > 0) {
        api.bind_int64(st, 3, at_time);
        api.bind_int64(st, 4, at_time);
        api.bind_int64(st, 5, static_cast<int64_t>(limit));
    } else {
        api.bind_int64(st, 3, static_cast<int64_t>(limit));
    }
    while (api.step(st) == SQLITE_ROW) {
        BeliefEntryRow r;
        r.subject = col_str(st, 0);
        r.predicate = col_str(st, 1);
        r.object_val = col_str(st, 2);
        r.status = col_str(st, 3);
        r.evidence_sha = col_str(st, 4);
        r.t_valid_from = api.column_int64(st, 5);
        r.t_valid_to = api.column_int64(st, 6);
        r.t_ingested = api.column_int64(st, 7);
        out.push_back(std::move(r));
    }
    api.finalize(st);
    return out;
}

bool FrontierWalStore::upsert_synapse_edge(const SynapseEdgeRow& row, std::string* err) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_ || read_only_) return set_err(err, "NODATA:wal-not-writable");
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "INSERT INTO synapse_edges(src,dst,weight,t_valid_from,t_valid_to,t_ingested) "
        "VALUES(?,?,?,?,?,?) ON CONFLICT(src,dst) DO UPDATE SET weight=excluded.weight,"
        "t_valid_from=excluded.t_valid_from,t_valid_to=excluded.t_valid_to,"
        "t_ingested=excluded.t_ingested;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        return set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
    }
    api.bind_text(st, 1, row.src.c_str(), static_cast<int>(row.src.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 2, row.dst.c_str(), static_cast<int>(row.dst.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_double(st, 3, row.weight);
    api.bind_int64(st, 4, row.t_valid_from);
    api.bind_int64(st, 5, row.t_valid_to);
    api.bind_int64(st, 6, row.t_ingested);
    const int rc = api.step(st);
    api.finalize(st);
    return rc == SQLITE_DONE ? true : set_err(err, std::string("upsert_edge_failed:") + api.errmsg(db_));
}

std::vector<SynapseEdgeRow> FrontierWalStore::load_synapse_edges(int64_t at_time,
                                                                 size_t limit,
                                                                 std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<SynapseEdgeRow> out;
    if (!db_) {
        set_err(err, "NODATA:wal-closed");
        return out;
    }
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        at_time > 0
            ? "SELECT src,dst,weight,t_valid_from,t_valid_to,t_ingested FROM synapse_edges "
              "WHERE t_valid_from<=? AND (t_valid_to=0 OR t_valid_to>?) LIMIT ?;"
            : "SELECT src,dst,weight,t_valid_from,t_valid_to,t_ingested FROM synapse_edges LIMIT ?;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        return out;
    }
    if (at_time > 0) {
        api.bind_int64(st, 1, at_time);
        api.bind_int64(st, 2, at_time);
        api.bind_int64(st, 3, static_cast<int64_t>(limit));
    } else {
        api.bind_int64(st, 1, static_cast<int64_t>(limit));
    }
    while (api.step(st) == SQLITE_ROW) {
        SynapseEdgeRow r;
        r.src = col_str(st, 0);
        r.dst = col_str(st, 1);
        r.weight = api.column_double(st, 2);
        r.t_valid_from = api.column_int64(st, 3);
        r.t_valid_to = api.column_int64(st, 4);
        r.t_ingested = api.column_int64(st, 5);
        out.push_back(std::move(r));
    }
    api.finalize(st);
    return out;
}

bool FrontierWalStore::put_masked_observation(const MaskedObsRow& row, std::string* err) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_ || read_only_) return set_err(err, "NODATA:wal-not-writable");
    const std::string sha = row.sha256.empty() ? cyber::core::sha256_hex(row.raw_text) : row.sha256;
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "INSERT INTO masked_observation_ptrs(chunk_id,sha256,raw_text,byte_len,ts_ns) "
        "VALUES(?,?,?,?,?) ON CONFLICT(chunk_id) DO UPDATE SET sha256=excluded.sha256,"
        "raw_text=excluded.raw_text,byte_len=excluded.byte_len,ts_ns=excluded.ts_ns;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        return set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
    }
    api.bind_text(st, 1, row.chunk_id.c_str(), static_cast<int>(row.chunk_id.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 2, sha.c_str(), static_cast<int>(sha.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 3, row.raw_text.c_str(), static_cast<int>(row.raw_text.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_int64(st, 4, static_cast<int64_t>(row.raw_text.size()));
    api.bind_int64(st, 5, row.ts_ns);
    const int rc = api.step(st);
    api.finalize(st);
    return rc == SQLITE_DONE ? true : set_err(err, std::string("put_obs_failed:") + api.errmsg(db_));
}

std::optional<MaskedObsRow> FrontierWalStore::get_masked_observation(std::string_view chunk_id,
                                                                     std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) {
        set_err(err, "NODATA:wal-closed");
        return std::nullopt;
    }
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "SELECT chunk_id,sha256,raw_text,byte_len,ts_ns FROM masked_observation_ptrs WHERE chunk_id=? LIMIT 1;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        return std::nullopt;
    }
    api.bind_text(st, 1, chunk_id.data(), static_cast<int>(chunk_id.size()), CYBER_SQLITE_TRANSIENT);
    std::optional<MaskedObsRow> res;
    if (api.step(st) == SQLITE_ROW) {
        MaskedObsRow r;
        r.chunk_id = col_str(st, 0);
        r.sha256 = col_str(st, 1);
        r.raw_text = col_str(st, 2);
        r.byte_len = api.column_int64(st, 3);
        r.ts_ns = api.column_int64(st, 4);
        res = std::move(r);
    }
    api.finalize(st);
    return res;
}

bool FrontierWalStore::upsert_bridge_calibration(const BridgeCalibrationRow& row, std::string* err) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_ || read_only_) return set_err(err, "NODATA:wal-not-writable");
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "INSERT INTO bridge_calibrations(bridge_id,tier,geometry_kind,source_space_id,"
        "target_model_id,d_src,d_dst,n_anchors,target_radius_mean,calibration_sha256,"
        "weights_json,created_ts_ns) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(bridge_id) DO UPDATE SET tier=excluded.tier,"
        "geometry_kind=excluded.geometry_kind,source_space_id=excluded.source_space_id,"
        "target_model_id=excluded.target_model_id,d_src=excluded.d_src,d_dst=excluded.d_dst,"
        "n_anchors=excluded.n_anchors,target_radius_mean=excluded.target_radius_mean,"
        "calibration_sha256=excluded.calibration_sha256,weights_json=excluded.weights_json,"
        "created_ts_ns=excluded.created_ts_ns;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        return set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
    }
    api.bind_text(st, 1, row.bridge_id.c_str(), static_cast<int>(row.bridge_id.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 2, row.tier.c_str(), static_cast<int>(row.tier.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 3, row.geometry_kind.c_str(), static_cast<int>(row.geometry_kind.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 4, row.source_space_id.c_str(), static_cast<int>(row.source_space_id.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 5, row.target_model_id.c_str(), static_cast<int>(row.target_model_id.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_int64(st, 6, row.d_src);
    api.bind_int64(st, 7, row.d_dst);
    api.bind_int64(st, 8, row.n_anchors);
    api.bind_double(st, 9, row.target_radius_mean);
    api.bind_text(st, 10, row.calibration_sha256.c_str(), static_cast<int>(row.calibration_sha256.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 11, row.weights_json.c_str(), static_cast<int>(row.weights_json.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_int64(st, 12, row.created_ts_ns);
    const int rc = api.step(st);
    api.finalize(st);
    return rc == SQLITE_DONE ? true : set_err(err, std::string("upsert_bridge_failed:") + api.errmsg(db_));
}

std::optional<BridgeCalibrationRow> FrontierWalStore::get_bridge_calibration(std::string_view bridge_id,
                                                                             std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) {
        set_err(err, "NODATA:wal-closed");
        return std::nullopt;
    }
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "SELECT bridge_id,tier,geometry_kind,source_space_id,target_model_id,d_src,d_dst,"
        "n_anchors,target_radius_mean,calibration_sha256,weights_json,created_ts_ns "
        "FROM bridge_calibrations WHERE bridge_id=? LIMIT 1;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        return std::nullopt;
    }
    api.bind_text(st, 1, bridge_id.data(), static_cast<int>(bridge_id.size()), CYBER_SQLITE_TRANSIENT);
    std::optional<BridgeCalibrationRow> res;
    if (api.step(st) == SQLITE_ROW) {
        BridgeCalibrationRow r;
        r.bridge_id = col_str(st, 0);
        r.tier = col_str(st, 1);
        r.geometry_kind = col_str(st, 2);
        r.source_space_id = col_str(st, 3);
        r.target_model_id = col_str(st, 4);
        r.d_src = api.column_int64(st, 5);
        r.d_dst = api.column_int64(st, 6);
        r.n_anchors = api.column_int64(st, 7);
        r.target_radius_mean = api.column_double(st, 8);
        r.calibration_sha256 = col_str(st, 9);
        r.weights_json = col_str(st, 10);
        r.created_ts_ns = api.column_int64(st, 11);
        res = std::move(r);
    }
    api.finalize(st);
    return res;
}

std::vector<BridgeCalibrationRow> FrontierWalStore::list_bridge_calibrations(std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<BridgeCalibrationRow> out;
    if (!db_) {
        set_err(err, "NODATA:wal-closed");
        return out;
    }
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "SELECT bridge_id,tier,geometry_kind,source_space_id,target_model_id,d_src,d_dst,"
        "n_anchors,target_radius_mean,calibration_sha256,weights_json,created_ts_ns "
        "FROM bridge_calibrations ORDER BY bridge_id ASC;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        return out;
    }
    while (api.step(st) == SQLITE_ROW) {
        BridgeCalibrationRow r;
        r.bridge_id = col_str(st, 0);
        r.tier = col_str(st, 1);
        r.geometry_kind = col_str(st, 2);
        r.source_space_id = col_str(st, 3);
        r.target_model_id = col_str(st, 4);
        r.d_src = api.column_int64(st, 5);
        r.d_dst = api.column_int64(st, 6);
        r.n_anchors = api.column_int64(st, 7);
        r.target_radius_mean = api.column_double(st, 8);
        r.calibration_sha256 = col_str(st, 9);
        r.weights_json = col_str(st, 10);
        r.created_ts_ns = api.column_int64(st, 11);
        out.push_back(std::move(r));
    }
    api.finalize(st);
    return out;
}

bool FrontierWalStore::append_conversation_turn(const ConversationTurnRow& row, std::string* err) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_ || read_only_) return set_err(err, "NODATA:wal-not-writable");
    const std::string sha = row.receipt_sha256.empty()
                                ? cyber::core::sha256_hex(row.turn_id + "|" + row.content)
                                : row.receipt_sha256;
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "INSERT INTO conversation_turns(turn_id,conversation_id,parent_turn_id,branch_id,"
        "role,mode,content,receipt_sha256,ts_ns) VALUES(?,?,?,?,?,?,?,?,?);";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        return set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
    }
    api.bind_text(st, 1, row.turn_id.c_str(), static_cast<int>(row.turn_id.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 2, row.conversation_id.c_str(), static_cast<int>(row.conversation_id.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 3, row.parent_turn_id.c_str(), static_cast<int>(row.parent_turn_id.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 4, row.branch_id.c_str(), static_cast<int>(row.branch_id.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 5, row.role.c_str(), static_cast<int>(row.role.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 6, row.mode.c_str(), static_cast<int>(row.mode.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 7, row.content.c_str(), static_cast<int>(row.content.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 8, sha.c_str(), static_cast<int>(sha.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_int64(st, 9, row.ts_ns);
    const int rc = api.step(st);
    api.finalize(st);
    return rc == SQLITE_DONE ? true : set_err(err, std::string("append_turn_failed:") + api.errmsg(db_));
}

std::vector<ConversationTurnRow> FrontierWalStore::list_conversation_turns(
    std::string_view conversation_id, std::string_view branch_id, size_t limit, std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<ConversationTurnRow> out;
    if (!db_) {
        set_err(err, "NODATA:wal-closed");
        return out;
    }
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "SELECT turn_id,conversation_id,parent_turn_id,branch_id,role,mode,content,receipt_sha256,ts_ns "
        "FROM conversation_turns WHERE conversation_id=? AND (?='' OR branch_id=?) "
        "ORDER BY ts_ns ASC LIMIT ?;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        return out;
    }
    api.bind_text(st, 1, conversation_id.data(), static_cast<int>(conversation_id.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 2, branch_id.data(), static_cast<int>(branch_id.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(st, 3, branch_id.data(), static_cast<int>(branch_id.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_int64(st, 4, static_cast<int64_t>(limit));
    while (api.step(st) == SQLITE_ROW) {
        ConversationTurnRow r;
        r.turn_id = col_str(st, 0);
        r.conversation_id = col_str(st, 1);
        r.parent_turn_id = col_str(st, 2);
        r.branch_id = col_str(st, 3);
        r.role = col_str(st, 4);
        r.mode = col_str(st, 5);
        r.content = col_str(st, 6);
        r.receipt_sha256 = col_str(st, 7);
        r.ts_ns = api.column_int64(st, 8);
        out.push_back(std::move(r));
    }
    api.finalize(st);
    return out;
}

bool FrontierWalStore::append_bridge_eval_receipt(const BridgeEvalReceiptRow& row,
                                                  std::string* out_chain_sha256,
                                                  std::string* err) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_ || read_only_) return set_err(err, "NODATA:wal-not-writable");

    /* Strict provenance: a receipt may never grade its own producer. */
    if (row.producer_plane.empty() || row.judge_plane.empty())
        return set_err(err, "NODATA:missing-plane-identity");
    if (row.producer_plane == row.judge_plane)
        return set_err(err, "RED:PRODUCER_IS_JUDGE");
    if (!row.producer_agent.empty() && row.producer_agent == row.judge_agent)
        return set_err(err, "RED:PRODUCER_AGENT_IS_JUDGE");
    if ((!row.producer_agent.empty() && row.producer_agent == row.judge_plane) ||
        (!row.judge_agent.empty() && row.judge_agent == row.producer_plane))
        return set_err(err, "RED:PLANE_AGENT_COLLISION");
    if (!is_hex_sha(row.bridge_cal_sha256))
        return set_err(err, "NODATA:missing-calibration-sha");
    if (!is_hex_sha(row.task_sha256))
        return set_err(err, "NODATA:missing-task-sha");
    if (row.verdict.empty()) return set_err(err, "NODATA:missing-verdict");
    if (!std::isfinite(row.rmsnorm_ratio) || !std::isfinite(row.ood_score) ||
        !std::isfinite(row.conservation_res) || !std::isfinite(row.latency_ms))
        return set_err(err, "RED:non-finite-metric");
    if (row.rmsnorm_ratio < 0.0 || row.conservation_res < 0.0 ||
        row.latency_ms < 0.0 || row.bus_bytes_q8 < 0)
        return set_err(err, "RED:negative-metric");
    if (row.receipt_json.empty()) return set_err(err, "NODATA:missing-receipt-json");
    if (row.receipt_json.front() != '{')
        return set_err(err, "NODATA:malformed-receipt-json");
    if (!row.gates_json.empty() && row.gates_json.front() != '{' && row.gates_json.front() != '[')
        return set_err(err, "NODATA:malformed-gates-json");
    if (!row.receipt_sha256.empty() &&
        row.receipt_sha256 != cyber::core::sha256_hex(row.receipt_json))
        return set_err(err, "RED:receipt-sha-mismatch");

    const std::string payload = bridge_eval_payload(row);
    const std::string id = (row.control_id.empty() ? std::string("candidate") : row.control_id) +
                           ":" + row.bridge_cal_sha256.substr(0, 12) + ":" +
                           row.task_sha256.substr(0, 12) + ":" + std::to_string(row.ts_ns);
    const std::string prev = latest_chain_sha_locked("bridge_eval_receipts");
    const std::string sha = chain_digest("bridge_eval_receipts", id, prev, row.ts_ns, payload);

    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "INSERT INTO bridge_eval_receipts(id,prev_sha256,receipt_sha256,payload_json,ts_ns,"
        "bridge_cal_sha256,task_sha256,task_class,control_id,rmsnorm_ratio,ood_score,"
        "ood_abstained,conservation_res,bus_bytes_q8,latency_ms,gates_json,receipt_json,"
        "verdict,producer_plane,judge_plane,producer_agent,judge_agent,ts_utc) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st)
        return set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
    auto bind_text = [&](int idx, const std::string& s) {
        api.bind_text(st, idx, s.c_str(), static_cast<int>(s.size()), CYBER_SQLITE_TRANSIENT);
    };
    bind_text(1, id);
    bind_text(2, prev);
    bind_text(3, sha);
    bind_text(4, payload);
    api.bind_int64(st, 5, row.ts_ns);
    bind_text(6, row.bridge_cal_sha256);
    bind_text(7, row.task_sha256);
    bind_text(8, row.task_class);
    bind_text(9, row.control_id);
    api.bind_double(st, 10, row.rmsnorm_ratio);
    api.bind_double(st, 11, row.ood_score);
    api.bind_int(st, 12, row.ood_abstained ? 1 : 0);
    api.bind_double(st, 13, row.conservation_res);
    api.bind_int64(st, 14, row.bus_bytes_q8);
    api.bind_double(st, 15, row.latency_ms);
    bind_text(16, row.gates_json);
    bind_text(17, row.receipt_json);
    bind_text(18, row.verdict);
    bind_text(19, row.producer_plane);
    bind_text(20, row.judge_plane);
    bind_text(21, row.producer_agent);
    bind_text(22, row.judge_agent);
    bind_text(23, row.ts_utc);
    const int rc = api.step(st);
    api.finalize(st);
    if (rc != SQLITE_DONE) return set_err(err, std::string("insert_failed:") + api.errmsg(db_));
    if (out_chain_sha256) *out_chain_sha256 = sha;
    return true;
}

std::vector<BridgeEvalReceiptRow> FrontierWalStore::list_bridge_eval_receipts(
    size_t limit, std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<BridgeEvalReceiptRow> out;
    if (!db_) {
        set_err(err, "NODATA:wal-closed");
        return out;
    }
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "SELECT bridge_cal_sha256,task_sha256,task_class,control_id,rmsnorm_ratio,ood_score,"
        "ood_abstained,conservation_res,bus_bytes_q8,latency_ms,gates_json,receipt_json,"
        "receipt_sha256,verdict,producer_plane,judge_plane,producer_agent,judge_agent,ts_utc,ts_ns "
        "FROM bridge_eval_receipts ORDER BY seq DESC LIMIT ?;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        return out;
    }
    api.bind_int64(st, 1, static_cast<int64_t>(limit));
    while (api.step(st) == SQLITE_ROW) {
        BridgeEvalReceiptRow r;
        r.bridge_cal_sha256 = col_str(st, 0);
        r.task_sha256 = col_str(st, 1);
        r.task_class = col_str(st, 2);
        r.control_id = col_str(st, 3);
        r.rmsnorm_ratio = api.column_double(st, 4);
        r.ood_score = api.column_double(st, 5);
        r.ood_abstained = api.column_int64(st, 6) != 0;
        r.conservation_res = api.column_double(st, 7);
        r.bus_bytes_q8 = api.column_int64(st, 8);
        r.latency_ms = api.column_double(st, 9);
        r.gates_json = col_str(st, 10);
        r.receipt_json = col_str(st, 11);
        r.receipt_sha256 = col_str(st, 12);
        r.verdict = col_str(st, 13);
        r.producer_plane = col_str(st, 14);
        r.judge_plane = col_str(st, 15);
        r.producer_agent = col_str(st, 16);
        r.judge_agent = col_str(st, 17);
        r.ts_utc = col_str(st, 18);
        r.ts_ns = api.column_int64(st, 19);
        out.push_back(std::move(r));
    }
    api.finalize(st);
    return out;
}

bool FrontierWalStore::verify_bridge_eval_receipts(std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return set_err(err, "NODATA:wal-closed");
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "SELECT id,prev_sha256,receipt_sha256,payload_json,ts_ns,bridge_cal_sha256,task_sha256,"
        "task_class,control_id,rmsnorm_ratio,ood_score,ood_abstained,conservation_res,"
        "bus_bytes_q8,latency_ms,gates_json,receipt_json,verdict,producer_plane,judge_plane,"
        "producer_agent,judge_agent,ts_utc FROM bridge_eval_receipts ORDER BY seq ASC;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st)
        return set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
    std::string expected_prev(64, '0');
    bool ok = true;
    while (api.step(st) == SQLITE_ROW) {
        const std::string id = col_str(st, 0);
        const std::string prev = col_str(st, 1);
        const std::string sha = col_str(st, 2);
        const std::string payload = col_str(st, 3);
        const int64_t ts_ns = api.column_int64(st, 4);
        if (prev != expected_prev) {
            set_err(err, "RED:chain-prev-mismatch");
            ok = false;
            break;
        }
        if (chain_digest("bridge_eval_receipts", id, prev, ts_ns, payload) != sha) {
            set_err(err, "RED:chain-digest-mismatch");
            ok = false;
            break;
        }
        BridgeEvalReceiptRow r;
        r.bridge_cal_sha256 = col_str(st, 5);
        r.task_sha256 = col_str(st, 6);
        r.task_class = col_str(st, 7);
        r.control_id = col_str(st, 8);
        r.rmsnorm_ratio = api.column_double(st, 9);
        r.ood_score = api.column_double(st, 10);
        r.ood_abstained = api.column_int64(st, 11) != 0;
        r.conservation_res = api.column_double(st, 12);
        r.bus_bytes_q8 = api.column_int64(st, 13);
        r.latency_ms = api.column_double(st, 14);
        r.gates_json = col_str(st, 15);
        r.receipt_json = col_str(st, 16);
        r.verdict = col_str(st, 17);
        r.producer_plane = col_str(st, 18);
        r.judge_plane = col_str(st, 19);
        r.producer_agent = col_str(st, 20);
        r.judge_agent = col_str(st, 21);
        r.ts_utc = col_str(st, 22);
        if (!r.producer_plane.empty() && bridge_eval_payload(r) != payload) {
            set_err(err, "RED:typed-payload-mismatch");
            ok = false;
            break;
        }
        expected_prev = sha;
    }
    api.finalize(st);
    return ok;
}

bool FrontierWalStore::put_bridge_kv_checkpoint(const BridgeKvCheckpointRow& row,
                                                std::string* out_checkpoint_sha256,
                                                std::string* err) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_ || read_only_) return set_err(err, "NODATA:wal-not-writable");

    if (!is_hex_sha(row.host_model_sha256))
        return set_err(err, "NODATA:missing-host-model-sha");
    if (!is_hex_sha(row.bridge_cal_sha256))
        return set_err(err, "NODATA:missing-calibration-sha");
    if (row.prefix_hash.empty()) return set_err(err, "NODATA:missing-prefix-hash");
    if (!row.parent_checkpoint_sha256.empty() && !is_hex_sha(row.parent_checkpoint_sha256))
        return set_err(err, "NODATA:malformed-parent-sha");
    if (!row.cvec_sha256.empty() && !is_hex_sha(row.cvec_sha256))
        return set_err(err, "NODATA:malformed-cvec-sha");
    if (row.bos_pos_zero == false) return set_err(err, "NODATA:bos-pos-zero-missing");
    if (row.segment_count < 0) return set_err(err, "NODATA:invalid-segment-count");
    if (row.byte_size <= 0) return set_err(err, "NODATA:invalid-byte-size");
    if (row.blob_path.empty()) return set_err(err, "NODATA:missing-blob-path");
    if (!row.parent_checkpoint_sha256.empty() &&
        row.parent_checkpoint_sha256 == row.checkpoint_sha256)
        return set_err(err, "RED:checkpoint-self-parent");

    const std::string digest = kv_checkpoint_digest(row);
    if (!row.checkpoint_sha256.empty() && row.checkpoint_sha256 != digest)
        return set_err(err, "RED:checkpoint-sha-mismatch");
    if (!row.parent_checkpoint_sha256.empty() && row.parent_checkpoint_sha256 == digest)
        return set_err(err, "RED:checkpoint-self-parent");

    const auto& api = cyber::sqlite::Api::get();

    auto query_exists = [&](const char* sql, auto&& bind, auto&& read) -> int {
        sqlite3_stmt* st = nullptr;
        if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) return -1;
        bind(st);
        const int found = (api.step(st) == SQLITE_ROW) ? read(st) : 0;
        api.finalize(st);
        return found;
    };

    if (!row.parent_checkpoint_sha256.empty()) {
        int64_t parent_ts = 0;
        const int found = query_exists(
            "SELECT last_used_ns FROM bridge_kv_checkpoints WHERE checkpoint_sha256=? LIMIT 1;",
            [&](sqlite3_stmt* st) {
                api.bind_text(st, 1, row.parent_checkpoint_sha256.c_str(),
                              static_cast<int>(row.parent_checkpoint_sha256.size()),
                              CYBER_SQLITE_TRANSIENT);
            },
            [&](sqlite3_stmt* st) {
                parent_ts = api.column_int64(st, 0);
                return 1;
            });
        if (found < 0) return set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        if (found == 0) return set_err(err, "NODATA:missing-parent-checkpoint");
        if (row.created_ts_ns < parent_ts)
            return set_err(err, "NODATA:non-monotonic-checkpoint-ts");
    }
    {
        const int found = query_exists(
            "SELECT 1 FROM bridge_kv_checkpoints WHERE checkpoint_sha256=? LIMIT 1;",
            [&](sqlite3_stmt* st) {
                api.bind_text(st, 1, digest.c_str(), static_cast<int>(digest.size()),
                              CYBER_SQLITE_TRANSIENT);
            },
            [&](sqlite3_stmt*) { return 1; });
        if (found < 0) return set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        if (found == 1) return set_err(err, "RED:checkpoint-exists");
    }
    {
        /* The plan keys a checkpoint by (model, calibration, prefix): a second
         * divergent checkpoint for the same key would be a silent overwrite. */
        const int found = query_exists(
            "SELECT 1 FROM bridge_kv_checkpoints WHERE model_id=? AND bridge_cal_sha256=? "
            "AND prefix_key=? LIMIT 1;",
            [&](sqlite3_stmt* st) {
                api.bind_text(st, 1, row.host_model_sha256.c_str(),
                              static_cast<int>(row.host_model_sha256.size()), CYBER_SQLITE_TRANSIENT);
                api.bind_text(st, 2, row.bridge_cal_sha256.c_str(),
                              static_cast<int>(row.bridge_cal_sha256.size()), CYBER_SQLITE_TRANSIENT);
                api.bind_text(st, 3, row.prefix_hash.c_str(),
                              static_cast<int>(row.prefix_hash.size()), CYBER_SQLITE_TRANSIENT);
            },
            [&](sqlite3_stmt*) { return 1; });
        if (found < 0) return set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        if (found == 1) return set_err(err, "RED:kv-key-collision");
    }

    const char* sql =
        "INSERT INTO bridge_kv_checkpoints(checkpoint_sha256,model_id,prefix_key,seq_bytes,"
        "disk_path,last_used_ns,bridge_cal_sha256,parent_checkpoint_sha256,bos_pos_zero,"
        "segment_count,cvec_sha256) VALUES(?,?,?,?,?,?,?,?,?,?,?);";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st)
        return set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
    auto bind_text = [&](int idx, const std::string& s) {
        api.bind_text(st, idx, s.c_str(), static_cast<int>(s.size()), CYBER_SQLITE_TRANSIENT);
    };
    bind_text(1, digest);
    bind_text(2, row.host_model_sha256);
    bind_text(3, row.prefix_hash);
    api.bind_int64(st, 4, row.byte_size);
    bind_text(5, row.blob_path);
    api.bind_int64(st, 6, row.created_ts_ns);
    bind_text(7, row.bridge_cal_sha256);
    bind_text(8, row.parent_checkpoint_sha256);
    api.bind_int(st, 9, row.bos_pos_zero ? 1 : 0);
    api.bind_int64(st, 10, row.segment_count);
    bind_text(11, row.cvec_sha256);
    const int rc = api.step(st);
    api.finalize(st);
    if (rc != SQLITE_DONE) return set_err(err, std::string("insert_failed:") + api.errmsg(db_));
    if (out_checkpoint_sha256) *out_checkpoint_sha256 = digest;
    return true;
}

std::optional<BridgeKvCheckpointRow> FrontierWalStore::get_bridge_kv_checkpoint(
    std::string_view checkpoint_sha256, std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) {
        set_err(err, "NODATA:wal-closed");
        return std::nullopt;
    }
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "SELECT checkpoint_sha256,model_id,bridge_cal_sha256,parent_checkpoint_sha256,"
        "prefix_key,bos_pos_zero,segment_count,cvec_sha256,seq_bytes,disk_path,last_used_ns "
        "FROM bridge_kv_checkpoints WHERE checkpoint_sha256=? LIMIT 1;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        return std::nullopt;
    }
    api.bind_text(st, 1, checkpoint_sha256.data(), static_cast<int>(checkpoint_sha256.size()),
                  CYBER_SQLITE_TRANSIENT);
    std::optional<BridgeKvCheckpointRow> res;
    if (api.step(st) == SQLITE_ROW) {
        BridgeKvCheckpointRow r;
        r.checkpoint_sha256 = col_str(st, 0);
        r.host_model_sha256 = col_str(st, 1);
        r.bridge_cal_sha256 = col_str(st, 2);
        r.parent_checkpoint_sha256 = col_str(st, 3);
        r.prefix_hash = col_str(st, 4);
        r.bos_pos_zero = api.column_int64(st, 5) != 0;
        r.segment_count = api.column_int64(st, 6);
        r.cvec_sha256 = col_str(st, 7);
        r.byte_size = api.column_int64(st, 8);
        r.blob_path = col_str(st, 9);
        r.created_ts_ns = api.column_int64(st, 10);
        res = std::move(r);
    }
    api.finalize(st);
    return res;
}

std::vector<BridgeKvCheckpointRow> FrontierWalStore::list_bridge_kv_checkpoints(
    size_t limit, std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<BridgeKvCheckpointRow> out;
    if (!db_) {
        set_err(err, "NODATA:wal-closed");
        return out;
    }
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "SELECT checkpoint_sha256,model_id,bridge_cal_sha256,parent_checkpoint_sha256,"
        "prefix_key,bos_pos_zero,segment_count,cvec_sha256,seq_bytes,disk_path,last_used_ns "
        "FROM bridge_kv_checkpoints ORDER BY last_used_ns ASC, rowid ASC LIMIT ?;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        return out;
    }
    api.bind_int64(st, 1, static_cast<int64_t>(limit));
    while (api.step(st) == SQLITE_ROW) {
        BridgeKvCheckpointRow r;
        r.checkpoint_sha256 = col_str(st, 0);
        r.host_model_sha256 = col_str(st, 1);
        r.bridge_cal_sha256 = col_str(st, 2);
        r.parent_checkpoint_sha256 = col_str(st, 3);
        r.prefix_hash = col_str(st, 4);
        r.bos_pos_zero = api.column_int64(st, 5) != 0;
        r.segment_count = api.column_int64(st, 6);
        r.cvec_sha256 = col_str(st, 7);
        r.byte_size = api.column_int64(st, 8);
        r.blob_path = col_str(st, 9);
        r.created_ts_ns = api.column_int64(st, 10);
        out.push_back(std::move(r));
    }
    api.finalize(st);
    return out;
}

bool FrontierWalStore::verify_bridge_kv_chain(std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return set_err(err, "NODATA:wal-closed");
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "SELECT checkpoint_sha256,model_id,bridge_cal_sha256,parent_checkpoint_sha256,"
        "prefix_key,bos_pos_zero,segment_count,cvec_sha256,seq_bytes,disk_path "
        "FROM bridge_kv_checkpoints ORDER BY last_used_ns ASC, rowid ASC;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st)
        return set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
    std::unordered_set<std::string> seen;
    bool ok = true;
    while (api.step(st) == SQLITE_ROW) {
        BridgeKvCheckpointRow r;
        r.checkpoint_sha256 = col_str(st, 0);
        r.host_model_sha256 = col_str(st, 1);
        r.bridge_cal_sha256 = col_str(st, 2);
        r.parent_checkpoint_sha256 = col_str(st, 3);
        r.prefix_hash = col_str(st, 4);
        r.bos_pos_zero = api.column_int64(st, 5) != 0;
        r.segment_count = api.column_int64(st, 6);
        r.cvec_sha256 = col_str(st, 7);
        r.byte_size = api.column_int64(st, 8);
        r.blob_path = col_str(st, 9);
        if (r.checkpoint_sha256 != kv_checkpoint_digest(r)) {
            set_err(err, "RED:checkpoint-sha-mismatch:" + r.checkpoint_sha256.substr(0, 12));
            ok = false;
            break;
        }
        if (!r.parent_checkpoint_sha256.empty() &&
            seen.find(r.parent_checkpoint_sha256) == seen.end()) {
            set_err(err, "NODATA:missing-parent-checkpoint:" +
                             r.parent_checkpoint_sha256.substr(0, 12));
            ok = false;
            break;
        }
        if (!seen.insert(r.checkpoint_sha256).second) {
            set_err(err, "RED:checkpoint-duplicate");
            ok = false;
            break;
        }
    }
    api.finalize(st);
    return ok;
}

bool FrontierWalStore::append_git_harness_node(const GitHarnessNodeRow& row, std::string* err) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_ || read_only_) return set_err(err, "NODATA:wal-not-writable");
    if (!is_hex_sha(row.node_sha256)) return set_err(err, "NODATA:missing-node-sha");
    if (row.mode.empty() || row.kind.empty()) return set_err(err, "NODATA:missing-node-kind");

    const auto& api = cyber::sqlite::Api::get();
    const auto parents = split_parents(row.parent_sha256);
    for (const auto& p : parents) {
        if (p == row.node_sha256) return set_err(err, "RED:node-self-parent");
        if (!is_hex_sha(p)) return set_err(err, "NODATA:malformed-parent-sha");
        sqlite3_stmt* st = nullptr;
        if (api.prepare_v2(db_, "SELECT 1 FROM git_harness_nodes WHERE node_sha256=? LIMIT 1;",
                           -1, &st, nullptr) != SQLITE_OK || !st)
            return set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        api.bind_text(st, 1, p.c_str(), static_cast<int>(p.size()), CYBER_SQLITE_TRANSIENT);
        const bool found = api.step(st) == SQLITE_ROW;
        api.finalize(st);
        if (!found) return set_err(err, "NODATA:missing-parent:" + p.substr(0, 12));
    }

    const char* sql =
        "INSERT INTO git_harness_nodes(node_sha256,parent_sha256,mode,phase,kind,"
        "belief_diff_sha256,receipt_sha256,provenance_channel,hypothesis_id,payload_json,ts_ns) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?);";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st)
        return set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
    auto bind_text = [&](int idx, const std::string& s) {
        api.bind_text(st, idx, s.c_str(), static_cast<int>(s.size()), CYBER_SQLITE_TRANSIENT);
    };
    bind_text(1, row.node_sha256);
    bind_text(2, row.parent_sha256);
    bind_text(3, row.mode);
    bind_text(4, row.phase);
    bind_text(5, row.kind);
    bind_text(6, row.belief_diff_sha256);
    bind_text(7, row.receipt_sha256);
    bind_text(8, row.provenance_channel);
    bind_text(9, row.hypothesis_id);
    bind_text(10, row.payload_json);
    api.bind_int64(st, 11, row.ts_ns);
    const int rc = api.step(st);
    const bool dup = (rc == SQLITE_CONSTRAINT);
    api.finalize(st);
    if (dup) return set_err(err, "RED:node-exists");
    if (rc != SQLITE_DONE) return set_err(err, std::string("insert_failed:") + api.errmsg(db_));
    return true;
}

std::optional<GitHarnessNodeRow> FrontierWalStore::get_git_harness_node(
    std::string_view node_sha256, std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) {
        set_err(err, "NODATA:wal-closed");
        return std::nullopt;
    }
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "SELECT node_sha256,parent_sha256,mode,phase,kind,belief_diff_sha256,receipt_sha256,"
        "provenance_channel,hypothesis_id,payload_json,ts_ns FROM git_harness_nodes "
        "WHERE node_sha256=? LIMIT 1;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        return std::nullopt;
    }
    api.bind_text(st, 1, node_sha256.data(), static_cast<int>(node_sha256.size()),
                  CYBER_SQLITE_TRANSIENT);
    std::optional<GitHarnessNodeRow> res;
    if (api.step(st) == SQLITE_ROW) {
        GitHarnessNodeRow r;
        r.node_sha256 = col_str(st, 0);
        r.parent_sha256 = col_str(st, 1);
        r.mode = col_str(st, 2);
        r.phase = col_str(st, 3);
        r.kind = col_str(st, 4);
        r.belief_diff_sha256 = col_str(st, 5);
        r.receipt_sha256 = col_str(st, 6);
        r.provenance_channel = col_str(st, 7);
        r.hypothesis_id = col_str(st, 8);
        r.payload_json = col_str(st, 9);
        r.ts_ns = api.column_int64(st, 10);
        res = std::move(r);
    }
    api.finalize(st);
    return res;
}

std::vector<GitHarnessNodeRow> FrontierWalStore::list_git_harness_nodes(
    size_t limit, std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<GitHarnessNodeRow> out;
    if (!db_) {
        set_err(err, "NODATA:wal-closed");
        return out;
    }
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "SELECT node_sha256,parent_sha256,mode,phase,kind,belief_diff_sha256,receipt_sha256,"
        "provenance_channel,hypothesis_id,payload_json,ts_ns FROM git_harness_nodes "
        "ORDER BY rowid ASC LIMIT ?;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        return out;
    }
    api.bind_int64(st, 1, static_cast<int64_t>(limit));
    while (api.step(st) == SQLITE_ROW) {
        GitHarnessNodeRow r;
        r.node_sha256 = col_str(st, 0);
        r.parent_sha256 = col_str(st, 1);
        r.mode = col_str(st, 2);
        r.phase = col_str(st, 3);
        r.kind = col_str(st, 4);
        r.belief_diff_sha256 = col_str(st, 5);
        r.receipt_sha256 = col_str(st, 6);
        r.provenance_channel = col_str(st, 7);
        r.hypothesis_id = col_str(st, 8);
        r.payload_json = col_str(st, 9);
        r.ts_ns = api.column_int64(st, 10);
        out.push_back(std::move(r));
    }
    api.finalize(st);
    return out;
}

bool FrontierWalStore::verify_git_harness_parents(std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return set_err(err, "NODATA:wal-closed");
    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, "SELECT node_sha256,parent_sha256 FROM git_harness_nodes ORDER BY rowid ASC;",
                       -1, &st, nullptr) != SQLITE_OK || !st)
        return set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
    std::unordered_set<std::string> seen;
    bool ok = true;
    while (api.step(st) == SQLITE_ROW) {
        const std::string sha = col_str(st, 0);
        const auto parents = split_parents(col_str(st, 1));
        for (const auto& p : parents) {
            if (p == sha) {
                set_err(err, "RED:node-self-parent"); ok = false; break;
            }
            if (seen.find(p) == seen.end()) {
                set_err(err, "NODATA:missing-parent:" + p.substr(0, 12)); ok = false; break;
            }
        }
        if (!ok) break;
        if (!seen.insert(sha).second) {
            set_err(err, "RED:node-duplicate"); ok = false; break;
        }
    }
    api.finalize(st);
    return ok;
}

bool FrontierWalStore::append_receipt_v3(const ReceiptV3Row& row,
                                         std::string* out_receipt_sha256,
                                         std::string* err) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_ || read_only_) return set_err(err, "NODATA:wal-not-writable");

    ReceiptV3Row r = row;
    if (!validate_receipt_v3_row(r, err)) return false;

    const auto& api = cyber::sqlite::Api::get();
    auto rollback = [&]() {
        std::string ignored;
        exec_sql("ROLLBACK;", &ignored);
    };
    if (!exec_sql("BEGIN IMMEDIATE;", err)) return false;

    int64_t last_seq = 0;
    std::string prev(64, '0');
    {
        const char* latest_sql =
            "SELECT lamport_seq, receipt_sha256 FROM receipts_v3 "
            "ORDER BY lamport_seq DESC LIMIT 1;";
        sqlite3_stmt* st = nullptr;
        const int prc = api.prepare_v2(db_, latest_sql, -1, &st, nullptr);
        if (prc != SQLITE_OK || !st) {
            const std::string msg = api.errmsg(db_);
            rollback();
            return set_err(err, std::string("prepare_failed:") + msg);
        }
        if (api.step(st) == SQLITE_ROW) {
            last_seq = api.column_int64(st, 0);
            const std::string got = col_str(st, 1);
            if (got.size() == 64) prev = got;
        }
        api.finalize(st);
    }

    if (r.lamport_seq == 0) {
        r.lamport_seq = last_seq + 1;
    } else if (r.lamport_seq <= last_seq) {
        rollback();
        return set_err(err, "RED:receipt-v3-replay:lamport-seq");
    }
    if (r.lamport_seq <= 0) {
        rollback();
        return set_err(err, "RED:receipt-v3-invalid-lamport-seq");
    }
    if (!r.prev_receipt_sha256.empty() && r.prev_receipt_sha256 != prev) {
        rollback();
        return set_err(err, "RED:receipt-v3-chain-prev-mismatch");
    }
    r.prev_receipt_sha256 = prev;

    const std::string digest = receipt_v3_digest(r, prev);
    if (!r.receipt_sha256.empty() && r.receipt_sha256 != digest) {
        rollback();
        return set_err(err, "RED:receipt-v3-sha-mismatch");
    }
    r.receipt_sha256 = digest;

    auto exists = [&](const char* sql, auto&& bind) -> int {
        sqlite3_stmt* st = nullptr;
        if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) return -1;
        bind(st);
        const int found = (api.step(st) == SQLITE_ROW) ? 1 : 0;
        api.finalize(st);
        return found;
    };
    {
        const int found = exists(
            "SELECT 1 FROM receipts_v3 WHERE receipt_id=? LIMIT 1;",
            [&](sqlite3_stmt* st) {
                api.bind_text(st, 1, r.receipt_id.c_str(),
                              static_cast<int>(r.receipt_id.size()), CYBER_SQLITE_TRANSIENT);
            });
        if (found < 0) {
            const std::string msg = api.errmsg(db_);
            rollback();
            return set_err(err, std::string("prepare_failed:") + msg);
        }
        if (found == 1) {
            rollback();
            return set_err(err, "RED:receipt-v3-collision:receipt-id");
        }
    }
    {
        const int found = exists(
            "SELECT 1 FROM receipts_v3 WHERE receipt_sha256=? LIMIT 1;",
            [&](sqlite3_stmt* st) {
                api.bind_text(st, 1, r.receipt_sha256.c_str(),
                              static_cast<int>(r.receipt_sha256.size()), CYBER_SQLITE_TRANSIENT);
            });
        if (found < 0) {
            const std::string msg = api.errmsg(db_);
            rollback();
            return set_err(err, std::string("prepare_failed:") + msg);
        }
        if (found == 1) {
            rollback();
            return set_err(err, "RED:receipt-v3-replay:receipt-sha");
        }
    }

    const char* sql =
        "INSERT INTO receipts_v3(receipt_id,lamport_seq,prev_receipt_sha,receipt_sha256,"
        "hmac_sha256_hex,task_id,workflow_id,producer_plane,judge_plane,verdict,"
        "reason_code,adjusted_kill,clopper_lower95,verifier_power,joules_used,wall_ms,"
        "head_git_sha,artifact_json,created_at_ns) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        const std::string msg = api.errmsg(db_);
        rollback();
        return set_err(err, std::string("prepare_failed:") + msg);
    }
    auto bind_text = [&](int idx, const std::string& s) {
        api.bind_text(st, idx, s.c_str(), static_cast<int>(s.size()), CYBER_SQLITE_TRANSIENT);
    };
    auto bind_opt_double = [&](int idx, const std::optional<double>& v) {
        if (v.has_value()) api.bind_double(st, idx, *v);
        else api.bind_null(st, idx);
    };
    bind_text(1, r.receipt_id);
    api.bind_int64(st, 2, r.lamport_seq);
    bind_text(3, r.prev_receipt_sha256);
    bind_text(4, r.receipt_sha256);
    bind_text(5, r.hmac_sha256_hex);
    bind_text(6, r.task_id);
    bind_text(7, r.workflow_id);
    bind_text(8, r.producer_plane);
    bind_text(9, r.judge_plane);
    bind_text(10, r.verdict);
    bind_text(11, r.reason_code);
    bind_opt_double(12, r.adjusted_kill);
    bind_opt_double(13, r.clopper_lower95);
    bind_opt_double(14, r.verifier_power);
    bind_opt_double(15, r.joules_used);
    api.bind_int64(st, 16, r.wall_ms);
    bind_text(17, r.head_git_sha);
    bind_text(18, r.artifact_json);
    api.bind_int64(st, 19, r.created_at_ns);
    const int rc = api.step(st);
    const std::string db_msg = rc == SQLITE_DONE ? std::string() : std::string(api.errmsg(db_));
    api.finalize(st);
    if (rc != SQLITE_DONE) {
        rollback();
        if (rc == SQLITE_CONSTRAINT) {
            return set_err(err, "RED:receipt-v3-constraint:" + db_msg);
        }
        return set_err(err, "insert_failed:" + db_msg);
    }
    if (!exec_sql("COMMIT;", err)) {
        rollback();
        return false;
    }
    if (out_receipt_sha256) *out_receipt_sha256 = r.receipt_sha256;
    return true;
}

std::optional<ReceiptV3Row> FrontierWalStore::get_receipt_v3(std::string_view receipt_id,
                                                             std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) {
        set_err(err, "NODATA:wal-closed");
        return std::nullopt;
    }
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "SELECT receipt_id,lamport_seq,prev_receipt_sha,receipt_sha256,hmac_sha256_hex,"
        "task_id,workflow_id,producer_plane,judge_plane,verdict,reason_code,adjusted_kill,"
        "clopper_lower95,verifier_power,joules_used,wall_ms,head_git_sha,artifact_json,"
        "created_at_ns FROM receipts_v3 WHERE receipt_id=? LIMIT 1;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        const std::string msg = api.errmsg(db_);
        if (msg.find("no such table") != std::string::npos)
            set_err(err, "NODATA:receipt-v3-table-missing");
        else
            set_err(err, std::string("prepare_failed:") + msg);
        return std::nullopt;
    }
    api.bind_text(st, 1, receipt_id.data(), static_cast<int>(receipt_id.size()),
                  CYBER_SQLITE_TRANSIENT);
    std::optional<ReceiptV3Row> res;
    if (api.step(st) == SQLITE_ROW) res = read_receipt_v3_row(st);
    api.finalize(st);
    return res;
}

std::vector<ReceiptV3Row> FrontierWalStore::list_receipts_v3(size_t limit,
                                                             std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<ReceiptV3Row> out;
    if (!db_) {
        set_err(err, "NODATA:wal-closed");
        return out;
    }
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "SELECT receipt_id,lamport_seq,prev_receipt_sha,receipt_sha256,hmac_sha256_hex,"
        "task_id,workflow_id,producer_plane,judge_plane,verdict,reason_code,adjusted_kill,"
        "clopper_lower95,verifier_power,joules_used,wall_ms,head_git_sha,artifact_json,"
        "created_at_ns FROM receipts_v3 ORDER BY lamport_seq ASC LIMIT ?;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        const std::string msg = api.errmsg(db_);
        if (msg.find("no such table") != std::string::npos)
            set_err(err, "NODATA:receipt-v3-table-missing");
        else
            set_err(err, std::string("prepare_failed:") + msg);
        return out;
    }
    api.bind_int64(st, 1, static_cast<int64_t>(limit));
    while (api.step(st) == SQLITE_ROW) out.push_back(read_receipt_v3_row(st));
    api.finalize(st);
    return out;
}

bool FrontierWalStore::verify_receipts_v3(std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return set_err(err, "NODATA:wal-closed");
    const auto& api = cyber::sqlite::Api::get();
    const char* sql =
        "SELECT receipt_id,lamport_seq,prev_receipt_sha,receipt_sha256,hmac_sha256_hex,"
        "task_id,workflow_id,producer_plane,judge_plane,verdict,reason_code,adjusted_kill,"
        "clopper_lower95,verifier_power,joules_used,wall_ms,head_git_sha,artifact_json,"
        "created_at_ns FROM receipts_v3 ORDER BY lamport_seq ASC;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        const std::string msg = api.errmsg(db_);
        if (msg.find("no such table") != std::string::npos)
            return set_err(err, "NODATA:receipt-v3-table-missing");
        return set_err(err, std::string("prepare_failed:") + msg);
    }
    int64_t expected_seq = 1;
    std::string expected_prev(64, '0');
    std::unordered_set<std::string> ids;
    std::unordered_set<std::string> shas;
    bool ok = true;
    while (api.step(st) == SQLITE_ROW) {
        ReceiptV3Row r = read_receipt_v3_row(st);
        std::string inner;
        if (!validate_receipt_v3_row(r, &inner)) {
            if (inner.rfind("RED:", 0) != 0) inner = "RED:receipt-v3-tamper:" + inner;
            set_err(err, inner);
            ok = false;
            break;
        }
        if (r.lamport_seq != expected_seq) {
            set_err(err, "RED:receipt-v3-lamport-gap");
            ok = false;
            break;
        }
        if (r.prev_receipt_sha256 != expected_prev) {
            set_err(err, "RED:receipt-v3-chain-prev-mismatch");
            ok = false;
            break;
        }
        if (!ids.insert(r.receipt_id).second) {
            set_err(err, "RED:receipt-v3-collision:receipt-id");
            ok = false;
            break;
        }
        if (!shas.insert(r.receipt_sha256).second) {
            set_err(err, "RED:receipt-v3-replay:receipt-sha");
            ok = false;
            break;
        }
        if (receipt_v3_digest(r, r.prev_receipt_sha256) != r.receipt_sha256) {
            set_err(err, "RED:receipt-v3-digest-mismatch");
            ok = false;
            break;
        }
        expected_prev = r.receipt_sha256;
        ++expected_seq;
    }
    api.finalize(st);
    return ok;
}

int64_t FrontierWalStore::table_count(std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) {
        set_err(err, "NODATA:wal-closed");
        return -1;
    }
    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';",
                       -1, &st, nullptr) != SQLITE_OK || !st) {
        set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        return -1;
    }
    int64_t cnt = -1;
    if (api.step(st) == SQLITE_ROW) cnt = api.column_int64(st, 0);
    api.finalize(st);
    return cnt;
}

int64_t FrontierWalStore::row_count(std::string_view table_name, std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) {
        set_err(err, "NODATA:wal-closed");
        return -1;
    }
    if (!is_known_table(table_name)) {
        set_err(err, "RED:unknown-table");
        return -1;
    }
    const auto& api = cyber::sqlite::Api::get();
    const std::string sql = "SELECT count(*) FROM " + std::string(table_name) + ";";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql.c_str(), -1, &st, nullptr) != SQLITE_OK || !st) {
        set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
        return -1;
    }
    int64_t cnt = -1;
    if (api.step(st) == SQLITE_ROW) cnt = api.column_int64(st, 0);
    api.finalize(st);
    return cnt;
}

bool FrontierWalStore::verify_chain(std::string_view table_name, std::string* err) const {
    std::lock_guard<std::mutex> lock(mu_);
    if (!db_) return set_err(err, "NODATA:wal-closed");
    if (!is_receipt_table(table_name)) return set_err(err, "RED:unknown-receipt-table");

    const auto& api = cyber::sqlite::Api::get();
    const std::string sql = "SELECT id, prev_sha256, receipt_sha256, payload_json, ts_ns FROM " +
                            std::string(table_name) + " ORDER BY seq ASC;";
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db_, sql.c_str(), -1, &st, nullptr) != SQLITE_OK || !st) {
        return set_err(err, std::string("prepare_failed:") + api.errmsg(db_));
    }
    std::string expected_prev(64, '0');
    bool ok = true;
    while (api.step(st) == SQLITE_ROW) {
        const std::string id = col_str(st, 0);
        const std::string prev = col_str(st, 1);
        const std::string sha = col_str(st, 2);
        const std::string payload = col_str(st, 3);
        const int64_t ts_ns = api.column_int64(st, 4);
        if (prev != expected_prev) {
            set_err(err, "RED:chain-prev-mismatch");
            ok = false;
            break;
        }
        const std::string recomputed = chain_digest(table_name, id, prev, ts_ns, payload);
        if (recomputed != sha) {
            set_err(err, "RED:chain-digest-mismatch");
            ok = false;
            break;
        }
        expected_prev = sha;
    }
    api.finalize(st);
    return ok;
}

std::string derive_frontier_db_path(std::string_view control_db_path) {
    std::filesystem::path p(control_db_path);
    const std::string stem = p.stem().string();
    const std::string suf = "_control";
    if (stem.size() > suf.size() && stem.compare(stem.size() - suf.size(), suf.size(), suf) == 0) {
        p.replace_filename(stem.substr(0, stem.size() - suf.size()) + "_frontier.db");
        return p.string();
    }
    p.replace_filename((stem.empty() ? "cyberd" : stem) + "_frontier.db");
    return p.string();
}

} // namespace cyber::storage
