#include "cyber/runtime.hpp"
#include "cyber/dual_supervisor.hpp"
#include "cyber/platform.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <thread>
#include <utility>
#include <vector>

/* Durable monotone crystal epoch (defined in src/storage/wal_engine.cpp).
 * Declared here so the handoff ledger can merge against the durable floor
 * without a second, parallel epoch table. */
namespace cyber::storage {
bool monotone_crystal_epoch_merge(sqlite3* db,
                                  uint64_t local_turn,
                                  uint64_t local_cycle_n,
                                  uint64_t now_ns,
                                  uint64_t& durable_turn,
                                  uint64_t& durable_cycle_n,
                                  uint64_t& rebase_count,
                                  bool&     rebased,
                                  std::string& reason,
                                  std::string& err);
} // namespace cyber::storage

namespace cyber::runtime {

namespace {

int upsert_handoff_task_sql(sqlite3* db,
                            const HandoffEnvelope& env,
                            uint64_t ts,
                            std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
    static constexpr const char* kInsertSql =
        "INSERT INTO tasks "
        "(task_id, dedup_key, phase, granularity, status, pillar, target_path, "
        " target_cid, priority_q16, attempts, max_attempts, created_ns, updated_ns) "
        "VALUES (?, ?, ?, 'SYMBOL', 'READY', 'core', 'runtime/handoff', 0, ?, 0, 5, ?, ?) "
        "ON CONFLICT(task_id) DO UPDATE SET priority_q16=excluded.priority_q16, "
        "updated_ns=excluded.updated_ns;";

    sqlite3_stmt* stmt = nullptr;
    int rc = api.prepare_v2(db, kInsertSql, -1, &stmt, nullptr);
    if (rc != SQLITE_OK) {
        err = api.errmsg(db);
        return rc;
    }

    const std::string dedup = cyber::core::sha256_hex("handoff_task|" + env.task_id);
    const std::string_view phase_code = EngineHandoffBus::phase_sql_code(env.to_phase);
    api.bind_text(stmt, 1, env.task_id.c_str(), static_cast<int>(env.task_id.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(stmt, 2, dedup.c_str(), static_cast<int>(dedup.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(stmt, 3, phase_code.data(), static_cast<int>(phase_code.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_int(stmt, 4, env.priority_q16);
    api.bind_int64(stmt, 5, static_cast<int64_t>(ts));
    api.bind_int64(stmt, 6, static_cast<int64_t>(ts));

    rc = api.step(stmt);
    api.finalize(stmt);
    if (rc != SQLITE_DONE) {
        err = api.errmsg(db);
        return rc;
    }
    return SQLITE_OK;
}

/* Reads one "<key>: <value> kB" field from /proc/self/status through the
 * platform seam. Returns false (NODATA) when the field is unavailable on this
 * host; never returns 0-as-known. */
bool read_proc_status_kib(const char* key, uint64_t& out) {
    if (key == nullptr) {
        return false;
    }
    std::string field(key);
    if (!field.empty() && field.back() == ':') {
        field.pop_back();
    }
    std::string err;
    return cyber::platform::self_status_kib(field, &out, &err);
}

/* Cheap bounded RSS sampler: one /proc/self/status read every N ticks, with a
 * decimating reservoir so the sample set never grows without bound. */
struct RssSampler {
    static constexpr uint64_t kSampleEveryTicks = 64;
    static constexpr size_t   kMaxSamples       = 4096;

    std::vector<uint64_t> samples;
    uint64_t              peak_kib = 0;
    uint64_t              min_kib  = 0;

    void sample() {
        uint64_t rss = 0;
        if (!read_proc_status_kib("VmRSS:", rss)) {
            return;
        }
        if (min_kib == 0 || rss < min_kib) {
            min_kib = rss;
        }
        if (rss > peak_kib) {
            peak_kib = rss;
        }
        if (samples.size() >= kMaxSamples) {
            size_t j = 0;
            for (size_t i = 0; i < samples.size(); i += 2) {
                samples[j++] = samples[i];
            }
            samples.resize(j);
        }
        samples.push_back(rss);
    }

    uint64_t median_kib() const {
        if (samples.empty()) {
            return 0;
        }
        std::vector<uint64_t> sorted = samples;
        const auto mid = sorted.begin() + static_cast<std::ptrdiff_t>(sorted.size() / 2);
        std::nth_element(sorted.begin(), mid, sorted.end());
        return *mid;
    }
};

bool persist_daemon_state(cyber::storage::AsyncWalWriter& wal,
                          const std::vector<std::pair<std::string, std::string>>& rows) {
    const uint64_t ts = cyber::core::now_ns();
    auto res = wal.run_sync([rows, ts](sqlite3* db, std::string& err) -> int {
        const auto& api = cyber::sqlite::Api::get();
        static constexpr const char* kSql =
            "INSERT INTO daemon_state (key, value, lamport_seq, updated_ns) VALUES (?, ?, 0, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_ns=excluded.updated_ns;";
        sqlite3_stmt* stmt = nullptr;
        int rc = api.prepare_v2(db, kSql, -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            err = api.errmsg(db);
            return rc;
        }
        for (const auto& [key, value] : rows) {
            api.reset(stmt);
            api.clear_bindings(stmt);
            api.bind_text(stmt, 1, key.c_str(), static_cast<int>(key.size()), CYBER_SQLITE_TRANSIENT);
            api.bind_text(stmt, 2, value.c_str(), static_cast<int>(value.size()), CYBER_SQLITE_TRANSIENT);
            api.bind_int64(stmt, 3, static_cast<int64_t>(ts));
            rc = api.step(stmt);
            if (rc != SQLITE_DONE) {
                err = api.errmsg(db);
                api.finalize(stmt);
                return rc;
            }
        }
        api.finalize(stmt);
        return SQLITE_OK;
    });
    return res.ok();
}

} // namespace

/* ============================================================================
 * Shutdown deadline primitive
 * ============================================================================ */

bool await_shutdown_completion(const std::atomic<bool>& done, uint64_t grace_ms) {
    using clock = std::chrono::steady_clock;
    const auto deadline = clock::now() + std::chrono::milliseconds(grace_ms);
    while (!done.load(std::memory_order_acquire)) {
        if (clock::now() >= deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return true;
}

/* ============================================================================
 * Quiet hours (local wall clock) and the provider preference chain
 * ============================================================================ */

QuietHoursResult quiet_hours_at(std::chrono::system_clock::time_point now,
                                uint32_t start_hour, uint32_t end_hour,
                                std::string_view tz) {
    QuietHoursResult out;
    if (start_hour == end_hour) {
        out.quiet    = false;
        out.resolved = true;
        return out;
    }
    try {
        const std::chrono::time_zone* zone = nullptr;
        if (tz.empty()) {
            zone = std::chrono::current_zone();
        } else {
            zone = std::chrono::locate_zone(std::string(tz));
        }
        if (zone == nullptr) {
            return out; /* fail closed: unresolved zone counts as quiet */
        }
        const auto local =
            std::chrono::zoned_time{zone, now}.get_local_time();
        const auto hours = std::chrono::duration_cast<std::chrono::hours>(
            local.time_since_epoch());
        const int64_t h64 = hours.count() % 24;
        const uint32_t h = static_cast<uint32_t>(h64 < 0 ? h64 + 24 : h64);
        out.local_hour = static_cast<int>(h);
        out.resolved   = true;
        out.quiet = (start_hour < end_hour)
                        ? (h >= start_hour && h < end_hour)
                        : (h >= start_hour || h < end_hour);
    } catch (...) {
        /* No tzdb entry: never let a local model run on NODATA. */
        out.quiet    = true;
        out.resolved = false;
    }
    return out;
}

const char* provider_kind_name(ProviderKind kind) noexcept {
    switch (kind) {
        case ProviderKind::SubqSavant:           return "subq-savant";
        case ProviderKind::FreeProvider:         return "free-provider";
        case ProviderKind::LmStudioLocal:        return "lmstudio-local";
        case ProviderKind::OfflineDeterministic: return "offline-deterministic";
    }
    return "offline-deterministic";
}

ProviderDecision resolve_provider(std::chrono::system_clock::time_point now,
                                  bool has_subq_key, bool has_free_provider,
                                  bool lmstudio_reachable, bool local_model_requested,
                                  uint32_t quiet_start_hour, uint32_t quiet_end_hour,
                                  std::string_view tz) {
    ProviderDecision decision;
    const QuietHoursResult q =
        quiet_hours_at(now, quiet_start_hour, quiet_end_hour, tz);
    decision.quiet_hours = q.quiet;
    if (local_model_requested && q.quiet) {
        decision.local_refusal_reason = "NODATA:local-model-forbidden-quiet-hours";
    }
    if (has_subq_key) {
        decision.provider = ProviderKind::SubqSavant;
    } else if (has_free_provider) {
        decision.provider = ProviderKind::FreeProvider;
    } else if (!q.quiet && lmstudio_reachable) {
        decision.provider           = ProviderKind::LmStudioLocal;
        decision.local_model_allowed = true;
    } else {
        decision.provider = ProviderKind::OfflineDeterministic;
    }
    return decision;
}

ProviderDecision DualEngineSupervisor::select_provider(bool local_model_requested) const {
    const auto now = cfg_.wall_clock ? cfg_.wall_clock()
                                    : std::chrono::system_clock::now();
    return resolve_provider(now, cfg_.subq_key_available, cfg_.free_provider_available,
                            cfg_.lmstudio_reachable, local_model_requested,
                            cfg_.quiet_hour_start_local, cfg_.quiet_hour_end_local,
                            cfg_.quiet_hours_tz);
}

/* ============================================================================
 * 1. EngineHandoffBus (Durable SQLite handoff_queue Producer/Consumer)
 * ============================================================================ */

std::string_view EngineHandoffBus::phase_sql_code(cyber::control::Phase p) noexcept {
    switch (p) {
        case cyber::control::Phase::P0_RECON:       return "P0";
        case cyber::control::Phase::P1_RESEARCH:    return "P1";
        case cyber::control::Phase::P2_ADV_SPEC:    return "P2";
        case cyber::control::Phase::P3_PLAN:        return "P3";
        case cyber::control::Phase::P4_SYNTH:       return "P4";
        case cyber::control::Phase::P5_VERIFY:      return "P5";
        case cyber::control::Phase::P6_SEAL_EVOLVE: return "P6";
    }
    return "P0";
}

cyber::control::Phase EngineHandoffBus::phase_from_sql_code(std::string_view code) noexcept {
    if (code == "P0") return cyber::control::Phase::P0_RECON;
    if (code == "P1") return cyber::control::Phase::P1_RESEARCH;
    if (code == "P2") return cyber::control::Phase::P2_ADV_SPEC;
    if (code == "P3") return cyber::control::Phase::P3_PLAN;
    if (code == "P4") return cyber::control::Phase::P4_SYNTH;
    if (code == "P5") return cyber::control::Phase::P5_VERIFY;
    if (code == "P6") return cyber::control::Phase::P6_SEAL_EVOLVE;
    return cyber::control::Phase::P0_RECON;
}

std::string EngineHandoffBus::publish(const HandoffEnvelope& env) {
    if (env.task_id.empty()) {
        return {};
    }
    HandoffEnvelope copy = env;
    if (copy.handoff_id.empty()) {
        copy.handoff_id = "hoff_" + cyber::core::generate_ulid();
    }
    if (copy.created_ns == 0) {
        copy.created_ns = cyber::core::now_ns();
    }
    if (copy.payload_json.empty()) {
        copy.payload_json = "{}";
    }

    auto res = wal_.run_sync([&copy](sqlite3* db, std::string& err) -> int {
        int rc = upsert_handoff_task_sql(db, copy, copy.created_ns, err);
        if (rc != SQLITE_OK) {
            return rc;
        }
        const auto& api = cyber::sqlite::Api::get();
        static constexpr const char* kSql =
            "INSERT INTO handoff_queue "
            "(handoff_id, from_phase, to_phase, task_id, payload_json, status, created_ns, updated_ns) "
            "VALUES (?, ?, ?, ?, ?, 'PENDING', ?, ?);";
        sqlite3_stmt* stmt = nullptr;
        rc = api.prepare_v2(db, kSql, -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            err = api.errmsg(db);
            return rc;
        }
        const std::string_view from_code = phase_sql_code(copy.from_phase);
        const std::string_view to_code   = phase_sql_code(copy.to_phase);
        api.bind_text(stmt, 1, copy.handoff_id.c_str(), static_cast<int>(copy.handoff_id.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_text(stmt, 2, from_code.data(), static_cast<int>(from_code.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_text(stmt, 3, to_code.data(), static_cast<int>(to_code.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_text(stmt, 4, copy.task_id.c_str(), static_cast<int>(copy.task_id.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_text(stmt, 5, copy.payload_json.c_str(), static_cast<int>(copy.payload_json.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_int64(stmt, 6, static_cast<int64_t>(copy.created_ns));
        api.bind_int64(stmt, 7, static_cast<int64_t>(copy.created_ns));

        rc = api.step(stmt);
        api.finalize(stmt);
        if (rc != SQLITE_DONE) {
            err = api.errmsg(db);
            return rc;
        }
        return SQLITE_OK;
    });

    return res.ok() ? copy.handoff_id : std::string();
}

std::vector<HandoffEnvelope> EngineHandoffBus::drain_batch(
    uint32_t max_items,
    std::optional<cyber::control::Phase> target_phase) {
    std::vector<HandoffEnvelope> claimed;
    if (max_items == 0) {
        return claimed;
    }

    const uint64_t ts = cyber::core::now_ns();
    wal_.run_sync([&claimed, max_items, target_phase, ts](sqlite3* db, std::string& err) -> int {
        const auto& api = cyber::sqlite::Api::get();
        const char* kSqlNoFilter =
            "SELECT h.handoff_id, h.from_phase, h.to_phase, h.task_id, h.payload_json, "
            "       t.priority_q16, h.created_ns "
            "FROM handoff_queue h "
            "JOIN tasks t ON h.task_id = t.task_id "
            "WHERE h.status = 'PENDING' "
            "ORDER BY t.priority_q16 DESC, h.created_ns ASC "
            "LIMIT ?;";
        const char* kSqlFilter =
            "SELECT h.handoff_id, h.from_phase, h.to_phase, h.task_id, h.payload_json, "
            "       t.priority_q16, h.created_ns "
            "FROM handoff_queue h "
            "JOIN tasks t ON h.task_id = t.task_id "
            "WHERE h.status = 'PENDING' AND h.to_phase = ? "
            "ORDER BY t.priority_q16 DESC, h.created_ns ASC "
            "LIMIT ?;";

        sqlite3_stmt* sel = nullptr;
        int rc = api.prepare_v2(db, target_phase.has_value() ? kSqlFilter : kSqlNoFilter, -1, &sel, nullptr);
        if (rc != SQLITE_OK) {
            err = api.errmsg(db);
            return rc;
        }

        if (target_phase.has_value()) {
            const std::string_view code = phase_sql_code(*target_phase);
            api.bind_text(sel, 1, code.data(), static_cast<int>(code.size()), CYBER_SQLITE_TRANSIENT);
            api.bind_int(sel, 2, static_cast<int>(max_items));
        } else {
            api.bind_int(sel, 1, static_cast<int>(max_items));
        }

        auto col_str = [&api](sqlite3_stmt* s, int idx) -> std::string {
            const unsigned char* txt = api.column_text(s, idx);
            int len = api.column_bytes(s, idx);
            return txt ? std::string(reinterpret_cast<const char*>(txt), static_cast<size_t>(len)) : std::string();
        };

        while ((rc = api.step(sel)) == SQLITE_ROW) {
            HandoffEnvelope env;
            env.handoff_id   = col_str(sel, 0);
            env.from_phase   = phase_from_sql_code(col_str(sel, 1));
            env.to_phase     = phase_from_sql_code(col_str(sel, 2));
            env.task_id      = col_str(sel, 3);
            env.payload_json = col_str(sel, 4);
            env.priority_q16 = api.column_int(sel, 5);
            env.created_ns   = static_cast<uint64_t>(api.column_int64(sel, 6));
            claimed.push_back(std::move(env));
        }
        api.finalize(sel);
        if (rc != SQLITE_DONE) {
            err = api.errmsg(db);
            claimed.clear();
            return rc;
        }

        if (claimed.empty()) {
            return SQLITE_OK;
        }

        static constexpr const char* kClaimSql =
            "UPDATE handoff_queue SET status = 'CLAIMED', updated_ns = ? WHERE handoff_id = ?;";
        sqlite3_stmt* upd = nullptr;
        rc = api.prepare_v2(db, kClaimSql, -1, &upd, nullptr);
        if (rc != SQLITE_OK) {
            err = api.errmsg(db);
            claimed.clear();
            return rc;
        }

        for (const auto& env : claimed) {
            api.reset(upd);
            api.clear_bindings(upd);
            api.bind_int64(upd, 1, static_cast<int64_t>(ts));
            api.bind_text(upd, 2, env.handoff_id.c_str(), static_cast<int>(env.handoff_id.size()), CYBER_SQLITE_TRANSIENT);
            rc = api.step(upd);
            if (rc != SQLITE_DONE) {
                err = api.errmsg(db);
                api.finalize(upd);
                claimed.clear();
                return rc;
            }
        }
        api.finalize(upd);
        return SQLITE_OK;
    });

    return claimed;
}

bool EngineHandoffBus::mark_done(std::string_view handoff_id) {
    std::string id(handoff_id);
    const uint64_t ts = cyber::core::now_ns();
    auto res = wal_.run_sync([id = std::move(id), ts](sqlite3* db, std::string& err) -> int {
        const auto& api = cyber::sqlite::Api::get();
        static constexpr const char* kSql =
            "UPDATE handoff_queue SET status = 'DONE', updated_ns = ? WHERE handoff_id = ?;";
        sqlite3_stmt* stmt = nullptr;
        int rc = api.prepare_v2(db, kSql, -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            err = api.errmsg(db);
            return rc;
        }
        api.bind_int64(stmt, 1, static_cast<int64_t>(ts));
        api.bind_text(stmt, 2, id.c_str(), static_cast<int>(id.size()), CYBER_SQLITE_TRANSIENT);
        rc = api.step(stmt);
        api.finalize(stmt);
        if (rc != SQLITE_DONE) {
            err = api.errmsg(db);
            return rc;
        }
        return SQLITE_OK;
    });
    return res.ok() && res.changes > 0;
}

bool EngineHandoffBus::mark_dead(std::string_view handoff_id) {
    std::string id(handoff_id);
    const uint64_t ts = cyber::core::now_ns();
    auto res = wal_.run_sync([id = std::move(id), ts](sqlite3* db, std::string& err) -> int {
        const auto& api = cyber::sqlite::Api::get();
        static constexpr const char* kSql =
            "UPDATE handoff_queue SET status = 'DEAD', updated_ns = ? WHERE handoff_id = ?;";
        sqlite3_stmt* stmt = nullptr;
        int rc = api.prepare_v2(db, kSql, -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            err = api.errmsg(db);
            return rc;
        }
        api.bind_int64(stmt, 1, static_cast<int64_t>(ts));
        api.bind_text(stmt, 2, id.c_str(), static_cast<int>(id.size()), CYBER_SQLITE_TRANSIENT);
        rc = api.step(stmt);
        api.finalize(stmt);
        if (rc != SQLITE_DONE) {
            err = api.errmsg(db);
            return rc;
        }
        return SQLITE_OK;
    });
    return res.ok() && res.changes > 0;
}

uint32_t EngineHandoffBus::pending_count() const {
    auto ro = wal_.open_reader();
    int64_t cnt = 0;
    if (ro.query_int64("SELECT COUNT(*) FROM handoff_queue WHERE status = 'PENDING';", cnt) == SQLITE_OK && cnt > 0) {
        return static_cast<uint32_t>(cnt);
    }
    return 0;
}

/* ============================================================================
 * 2. TaskTriageRouter (Backpressure Watermarks + Weighted Lane Routing)
 * ============================================================================ */

TaskTriageRouter::TaskTriageRouter(TriageConfig cfg) noexcept : cfg_(cfg) {
    if (cfg_.resume_watermark > cfg_.soft_watermark) {
        cfg_.resume_watermark = cfg_.soft_watermark / 2;
    }
    if (cfg_.hard_ceiling < cfg_.soft_watermark) {
        cfg_.hard_ceiling = cfg_.soft_watermark * 2;
    }
    cfg_.core_weight    = std::max<int32_t>(1, cfg_.core_weight);
    cfg_.harness_weight = std::max<int32_t>(1, cfg_.harness_weight);
    cfg_.maint_weight   = std::max<int32_t>(1, cfg_.maint_weight);
}

TriageDecision TaskTriageRouter::evaluate_admission(TriageLane lane, uint32_t current_queue_depth) {
    /* Hysteresis watermark transitions */
    if (current_queue_depth >= cfg_.hard_ceiling) {
        pressure_ = BackpressureState::SHEDDING;
    } else if (current_queue_depth >= cfg_.soft_watermark) {
        pressure_ = BackpressureState::THROTTLED;
    } else if (current_queue_depth <= cfg_.resume_watermark) {
        pressure_ = BackpressureState::NORMAL;
    } else if (pressure_ == BackpressureState::SHEDDING) {
        pressure_ = BackpressureState::THROTTLED;
    }

    TriageDecision d;
    d.pressure = pressure_;
    d.lane     = lane;

    if (pressure_ == BackpressureState::SHEDDING) {
        d.admitted = false;
        d.reason   = "HARD_CEILING_SHEDDING";
        return d;
    }

    if (pressure_ == BackpressureState::THROTTLED && lane == TriageLane::MAINT_LANE) {
        d.admitted = false;
        d.reason   = "SOFT_WATERMARK_MAINT_PAUSED";
        return d;
    }

    d.admitted = true;
    d.reason   = (pressure_ == BackpressureState::THROTTLED) ? "ADMITTED_PRIORITY_ONLY" : "ADMITTED_NORMAL";
    return d;
}

std::optional<TriageLane> TaskTriageRouter::select_next_lane(bool core_ready,
                                                             bool harness_ready,
                                                             bool maint_ready) {
    const bool ready[3] = {
        core_ready,
        harness_ready,
        maint_ready && (pressure_ == BackpressureState::NORMAL)
    };
    const int32_t weights[3] = {
        cfg_.core_weight,
        cfg_.harness_weight,
        cfg_.maint_weight
    };

    int32_t total_weight = 0;
    int     best_idx     = -1;
    for (int i = 0; i < 3; ++i) {
        if (!ready[i]) {
            continue;
        }
        cur_weights_[i] += weights[i];
        total_weight += weights[i];
        if (best_idx < 0 || cur_weights_[i] > cur_weights_[best_idx]) {
            best_idx = i;
        }
    }

    if (best_idx < 0) {
        return std::nullopt;
    }

    cur_weights_[best_idx] -= total_weight;
    return static_cast<TriageLane>(best_idx);
}

/* ============================================================================
 * 3. Persistent Multi-Threaded DualEngineSupervisor
 * ============================================================================ */

DualEngineSupervisor::DualEngineSupervisor(cyber::storage::AsyncWalWriter& wal,
                                           ASTScopeLeaseManager& lease_mgr,
                                           SupervisorConfig cfg,
                                           CyberSpscRing* telemetry_ring,
                                           cyber::core::LamportClock* clock)
    : wal_(wal),
      lease_mgr_(lease_mgr),
      reaper_(lease_mgr),
      bus_(wal),
      cfg_(cfg),
      ring_(telemetry_ring),
      clock_(clock) {
    if (cfg_.pulse_every_ticks == 0) {
        cfg_.pulse_every_ticks = 1;
    }
}

bool DualEngineSupervisor::set_pending_restart(cyber::storage::AsyncWalWriter& wal,
                                               bool pending,
                                               uint64_t lamport_seq) {
    const uint64_t ts = cyber::core::now_ns();
    const char* val   = pending ? "1" : "0";
    auto res = wal.run_sync([val, lamport_seq, ts](sqlite3* db, std::string& err) -> int {
        const auto& api = cyber::sqlite::Api::get();
        static constexpr const char* kSql =
            "INSERT INTO daemon_state (key, value, lamport_seq, updated_ns) "
            "VALUES ('pending_restart', ?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, "
            "lamport_seq=excluded.lamport_seq, updated_ns=excluded.updated_ns;";
        sqlite3_stmt* stmt = nullptr;
        int rc = api.prepare_v2(db, kSql, -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            err = api.errmsg(db);
            return rc;
        }
        api.bind_text(stmt, 1, val, 1, CYBER_SQLITE_TRANSIENT);
        api.bind_int64(stmt, 2, static_cast<int64_t>(lamport_seq));
        api.bind_int64(stmt, 3, static_cast<int64_t>(ts));
        rc = api.step(stmt);
        api.finalize(stmt);
        if (rc != SQLITE_DONE) {
            err = api.errmsg(db);
            return rc;
        }
        return SQLITE_OK;
    });
    return res.ok();
}

bool DualEngineSupervisor::is_pending_restart(const cyber::storage::AsyncWalWriter& wal) {
    auto ro = wal.open_reader();
    std::string val;
    if (ro.query_string("SELECT value FROM daemon_state WHERE key = 'pending_restart';", val) == SQLITE_OK) {
        return val == "1" || val == "true";
    }
    return false;
}

bool DualEngineSupervisor::push_heartbeat_frame(uint32_t event_kind,
                                                uint32_t flags,
                                                int64_t metric_q16) {
    if (!ring_) {
        return false;
    }
    const uint64_t head = ring_->head.load(std::memory_order_relaxed);
    const uint64_t tail = ring_->tail.load(std::memory_order_acquire);
    if ((head - tail) >= CYBER_SPSC_RING_SLOTS) {
        return false;
    }

    cyber::core::LamportClock& clk = clock_ ? *clock_ : fallback_clock_;
    CyberTelemetryFrame frame{};
    frame.lamport_seq    = clk.tick();
    frame.ts_ns          = cyber::core::now_ns();
    frame.event_kind     = event_kind;
    frame.source_cid     = 0;
    frame.target_cid     = 0;
    frame.flags          = flags;
    frame.metric_q16     = metric_q16;
    frame.payload_offset = 0;
    frame.payload_len    = 0;
    frame.crc32c         = cyber::core::crc32c_hw(&frame, offsetof(CyberTelemetryFrame, crc32c), 0);

    ring_->slots[head & (CYBER_SPSC_RING_SLOTS - 1u)] = frame;
    ring_->head.store(head + 1u, std::memory_order_release);
    return true;
}

bool DualEngineSupervisor::check_quiet_hours(uint64_t tick) const {
    if (quiet_pred_) {
        return quiet_pred_(tick);
    }
    const auto now = cfg_.wall_clock ? cfg_.wall_clock()
                                    : std::chrono::system_clock::now();
    return quiet_hours_at(now, cfg_.quiet_hour_start_local, cfg_.quiet_hour_end_local,
                          cfg_.quiet_hours_tz)
        .quiet;
}

MasterOrchestratorPulse DualEngineSupervisor::run_master_pulse(uint64_t pulse_seq,
                                                               bool quiet_active,
                                                               bool pending_restart) {
    MasterOrchestratorPulse pulse;
    pulse.pulse_seq          = pulse_seq;
    pulse.ts_ns              = cyber::core::now_ns();
    pulse.quiet_hours_active = quiet_active;
    pulse.pending_restart    = pending_restart;

    {
        auto ro = wal_.open_reader();
        int64_t obj_cnt = 0;
        if (ro.query_int64("SELECT COUNT(*) FROM objectives WHERE status = 'ACTIVE';", obj_cnt) == SQLITE_OK && obj_cnt > 0) {
            pulse.active_objectives = static_cast<uint32_t>(obj_cnt);
        }
    }

    pulse.pending_handoffs = bus_.pending_count();
    ReapReport reaped      = reaper_.reap_expired(pulse.ts_ns);
    pulse.reaped_leases    = reaped.reaped_count;

    if (pulse_cb_) {
        pulse_cb_(pulse);
    }
    return pulse;
}

SupervisorStats DualEngineSupervisor::stats() const {
    std::lock_guard<std::mutex> lk(stats_mu_);
    return stats_;
}

int DualEngineSupervisor::run_forever(std::atomic<bool>& stop_flag, uint64_t max_ticks) {
    std::mutex              sync_mu;
    std::condition_variable wake_cv;
    std::condition_variable done_cv;

    uint64_t active_tick = 0;
    bool     shutdown    = false;
    bool     a_done      = true;
    bool     b_done      = true;

    auto engine_a_loop = [&]() {
        uint64_t seen_tick = 0;
        for (;;) {
            uint64_t my_tick = 0;
            {
                std::unique_lock<std::mutex> lk(sync_mu);
                wake_cv.wait(lk, [&] { return shutdown || active_tick > seen_tick; });
                if (shutdown) {
                    break;
                }
                my_tick   = active_tick;
                seen_tick = my_tick;
            }

            if (engine_a_cb_) {
                engine_a_cb_(my_tick, bus_);
            }

            {
                std::lock_guard<std::mutex> lk(stats_mu_);
                ++stats_.engine_a_cycles;
            }
            {
                std::lock_guard<std::mutex> lk(sync_mu);
                a_done = true;
            }
            done_cv.notify_one();
        }
    };

    auto engine_b_loop = [&]() {
        uint64_t seen_tick = 0;
        for (;;) {
            uint64_t my_tick = 0;
            {
                std::unique_lock<std::mutex> lk(sync_mu);
                wake_cv.wait(lk, [&] { return shutdown || active_tick > seen_tick; });
                if (shutdown) {
                    break;
                }
                my_tick   = active_tick;
                seen_tick = my_tick;
            }

            if (engine_b_cb_) {
                engine_b_cb_(my_tick, bus_);
            } else {
                auto batch = bus_.drain_batch(cfg_.engine_b_batch_limit);
                for (const auto& item : batch) {
                    bus_.mark_done(item.handoff_id);
                }
            }

            {
                std::lock_guard<std::mutex> lk(stats_mu_);
                ++stats_.engine_b_cycles;
            }
            {
                std::lock_guard<std::mutex> lk(sync_mu);
                b_done = true;
            }
            done_cv.notify_one();
        }
    };

    std::thread engine_a_thread(engine_a_loop);
    std::thread engine_b_thread(engine_b_loop);

    int      exit_code = 0;
    uint64_t tick      = 0;
    uint64_t pulse_seq = 0;
    RssSampler rss;
    rss.sample();

    /* Quiet-entry edge tracking: unload the local model once per entry, and
     * persist the provider decision only when it changes. */
    bool                        was_quiet    = false;
    bool                        have_decision = false;
    ProviderKind                last_provider = ProviderKind::OfflineDeterministic;
    std::string                 last_refusal;
    bool                        last_quiet    = false;

    while (!stop_flag.load(std::memory_order_acquire)) {
        if (max_ticks > 0 && tick >= max_ticks) {
            break;
        }
        const auto tick_start = std::chrono::steady_clock::now();
        ++tick;

        /* Dispatch concurrent Engine A & Engine B reactor threads for this tick */
        {
            std::lock_guard<std::mutex> lk(sync_mu);
            active_tick = tick;
            a_done = false;
            b_done = false;
        }
        wake_cv.notify_all();

        {
            std::unique_lock<std::mutex> lk(sync_mu);
            done_cv.wait(lk, [&] { return a_done && b_done; });
        }

        const bool quiet_active = check_quiet_hours(tick);
        if (quiet_active && !was_quiet && quiet_unload_cb_) {
            quiet_unload_cb_(tick);
            std::lock_guard<std::mutex> lk(stats_mu_);
            ++stats_.quiet_unloads;
        }
        was_quiet = quiet_active;

        /* Provider preference chain at the (injectable) wall clock. The
         * decision is recorded so a local refusal is a typed ledger reason,
         * never a silent fallback. */
        const ProviderDecision decision = select_provider(cfg_.local_model_requested);
        if (!have_decision || decision.provider != last_provider ||
            decision.local_refusal_reason != last_refusal ||
            quiet_active != last_quiet) {
            (void)persist_daemon_state(
                wal_, {{"provider_decision", provider_kind_name(decision.provider)},
                       {"provider_local_refusal",
                        decision.local_refusal_reason.empty()
                            ? std::string("OK")
                            : decision.local_refusal_reason},
                       {"quiet_hours_active", quiet_active ? "1" : "0"}});
            have_decision = true;
            last_provider = decision.provider;
            last_refusal  = decision.local_refusal_reason;
            last_quiet    = quiet_active;
        }

        const bool pending_restart = is_pending_restart(wal_);

        if ((tick % cfg_.pulse_every_ticks) == 0) {
            ++pulse_seq;
            MasterOrchestratorPulse pulse = run_master_pulse(pulse_seq, quiet_active, pending_restart);
            std::lock_guard<std::mutex> lk(stats_mu_);
            ++stats_.pulses_emitted;
            stats_.leases_reaped += pulse.reaped_leases;
        }

        uint32_t frame_flags = quiet_active ? CYBER_FLAG_QUIET_HOURS : 0u;
        if (!decision.local_refusal_reason.empty()) {
            frame_flags |= CYBER_FLAG_NODATA;
        }
        const int64_t  metric_q16  = static_cast<int64_t>(tick) << 16;
        if (push_heartbeat_frame(CYBER_EVT_PHASE, frame_flags, metric_q16)) {
            std::lock_guard<std::mutex> lk(stats_mu_);
            ++stats_.heartbeats_pushed;
        }

        {
            std::lock_guard<std::mutex> lk(stats_mu_);
            stats_.ticks_executed = tick;
        }

        if ((tick % RssSampler::kSampleEveryTicks) == 0) {
            rss.sample();
        }

        if (pending_restart) {
            exit_code = cyber::upgrade::HARNESS_RESTART_RC;
            break;
        }

        if (max_ticks > 0 && tick >= max_ticks) {
            break;
        }

        if (cfg_.tick_interval_ms > 0) {
            const auto elapsed = std::chrono::steady_clock::now() - tick_start;
            const auto target  = std::chrono::milliseconds(cfg_.tick_interval_ms);
            if (elapsed < target) {
                std::this_thread::sleep_for(target - elapsed);
            }
        }
    }

    {
        std::lock_guard<std::mutex> lk(sync_mu);
        shutdown = true;
    }
    wake_cv.notify_all();
    if (engine_a_thread.joinable()) {
        engine_a_thread.join();
    }
    if (engine_b_thread.joinable()) {
        engine_b_thread.join();
    }

    rss.sample();
    const uint64_t rss_median = rss.median_kib();
    {
        std::lock_guard<std::mutex> lk(stats_mu_);
        stats_.rss_min_kib    = rss.min_kib;
        stats_.rss_steady_kib = rss_median;
        stats_.rss_peak_kib   = rss.peak_kib;
        stats_.rss_samples    = static_cast<uint64_t>(rss.samples.size());
        stats_.last_exit_code = exit_code;
    }
    if (rss.min_kib != 0 && !rss.samples.empty()) {
        (void)persist_daemon_state(
            wal_, {{"rss_min_kib", std::to_string(rss.min_kib)},
                   {"rss_steady_kib", std::to_string(rss_median)},
                   {"rss_peak_kib", std::to_string(rss.peak_kib)},
                   {"rss_samples", std::to_string(rss.samples.size())}});
    }
    return exit_code;
}

/* ============================================================================
 * 4. HandoffLedger - exactly-once engine handoff, crash requeue, epoch fence
 * ============================================================================ */

const char* handoff_exec_status_name(HandoffExecStatus status) noexcept {
    switch (status) {
        case HandoffExecStatus::Executed:            return "EXECUTED";
        case HandoffExecStatus::DuplicateSuppressed: return "DUPLICATE_SUPPRESSED";
        case HandoffExecStatus::RefusedNoData:       return "NODATA";
    }
    return "NODATA";
}

namespace {

constexpr const char* kHandoffAckSchemaSql =
    "CREATE TABLE IF NOT EXISTS handoff_ack("
    " task_key TEXT PRIMARY KEY,"
    " handoff_id TEXT NOT NULL,"
    " acked_ns INTEGER NOT NULL,"
    " executions INTEGER NOT NULL DEFAULT 1 CHECK(executions = 1));";

bool ack_exists(cyber::storage::AsyncWalWriter& wal, const std::string& task_key) {
    auto ro = wal.open_reader();
    sqlite3* db = ro.raw();
    if (db == nullptr) {
        return false;
    }
    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* stmt = nullptr;
    if (api.prepare_v2(db, "SELECT 1 FROM handoff_ack WHERE task_key = ?;", -1, &stmt,
                      nullptr) != SQLITE_OK) {
        return false;
    }
    api.bind_text(stmt, 1, task_key.c_str(), static_cast<int>(task_key.size()),
                  CYBER_SQLITE_TRANSIENT);
    const bool found = api.step(stmt) == SQLITE_ROW;
    api.finalize(stmt);
    return found;
}

} // namespace

HandoffLedger::HandoffLedger(cyber::storage::AsyncWalWriter& wal, EngineHandoffBus& bus)
    : wal_(wal), bus_(bus) {
    (void)wal_.run_sync([](sqlite3* db, std::string& err) -> int {
        const auto& api = cyber::sqlite::Api::get();
        char*       msg = nullptr;
        if (api.exec(db, kHandoffAckSchemaSql, nullptr, nullptr, &msg) != SQLITE_OK) {
            err = msg ? std::string(msg) : api.errmsg(db);
            if (msg) {
                api.free(msg);
            }
            return SQLITE_ERROR;
        }
        if (msg) {
            api.free(msg);
        }
        return SQLITE_OK;
    });
}

HandoffLedger::~HandoffLedger() = default;

std::string HandoffLedger::publish(std::string_view task_id,
                                  int32_t          priority_q16,
                                  cyber::control::Phase from_phase,
                                  cyber::control::Phase to_phase) {
    HandoffEnvelope env;
    env.task_id      = std::string(task_id);
    env.priority_q16 = priority_q16;
    env.from_phase   = from_phase;
    env.to_phase     = to_phase;
    const std::string id = bus_.publish(env);
    if (!id.empty()) {
        std::lock_guard<std::mutex> lk(mu_);
        ++stats_.published;
    }
    return id;
}

std::vector<HandoffEnvelope> HandoffLedger::claim(uint32_t max_items) {
    auto batch = bus_.drain_batch(max_items);
    std::lock_guard<std::mutex> lk(mu_);
    stats_.claimed += batch.size();
    return batch;
}

HandoffExecStatus HandoffLedger::execute_once(
    const HandoffEnvelope& env,
    const std::function<void(const HandoffEnvelope&)>& effect) {
    /* The idempotency key is the task identity, not the delivery id: a retry
     * may mint a fresh handoff_id but it is still the same unit of work. */
    const std::string key = env.task_id;
    if (key.empty()) {
        return HandoffExecStatus::RefusedNoData;
    }

    std::lock_guard<std::mutex> lk(mu_);
    if (ack_exists(wal_, key)) {
        ++stats_.duplicates_suppressed;
        return HandoffExecStatus::DuplicateSuppressed;
    }

    if (effect) {
        effect(env); /* the real side effect, invoked once under mu_ */
    }

    /* The ack is durable AFTER the effect. A process crash in the window
     * between the two can repeat the effect on redelivery; a caller that
     * needs that window closed must commit its effect with the ack (for
     * example inside the same SQLite transaction). An already-acked
     * redelivery is always a no-op. */

    const uint64_t ts  = cyber::core::now_ns();
    const std::string hid = env.handoff_id;
    bool inserted = false;
    auto res = wal_.run_sync([&](sqlite3* db, std::string& err) -> int {
        const auto& api = cyber::sqlite::Api::get();
        sqlite3_stmt* stmt = nullptr;
        int rc = api.prepare_v2(db,
                               "INSERT OR IGNORE INTO handoff_ack"
                               "(task_key, handoff_id, acked_ns, executions) "
                               "VALUES (?, ?, ?, 1);",
                               -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            err = api.errmsg(db);
            return rc;
        }
        api.bind_text(stmt, 1, key.c_str(), static_cast<int>(key.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_text(stmt, 2, hid.c_str(), static_cast<int>(hid.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_int64(stmt, 3, static_cast<int64_t>(ts));
        rc = api.step(stmt);
        api.finalize(stmt);
        if (rc != SQLITE_DONE) {
            err = api.errmsg(db);
            return rc;
        }
        inserted = api.changes(db) > 0;
        return SQLITE_OK;
    });
    if (!res.ok()) {
        return HandoffExecStatus::RefusedNoData;
    }

    (void)bus_.mark_done(env.handoff_id);
    if (inserted) {
        ++stats_.executed;
        ++stats_.acked;
        return HandoffExecStatus::Executed;
    }
    ++stats_.duplicates_suppressed;
    return HandoffExecStatus::DuplicateSuppressed;
}

uint32_t HandoffLedger::requeue_unacked() {
    std::lock_guard<std::mutex> lk(mu_);
    const uint64_t ts = cyber::core::now_ns();
    auto res = wal_.run_sync([ts](sqlite3* db, std::string& err) -> int {
        const auto& api = cyber::sqlite::Api::get();
        char*       msg = nullptr;
        /* An acked-but-not-yet-marked row is finished, not requeued. */
        const std::string sweep =
            "UPDATE handoff_queue SET status = 'DONE', updated_ns = " + std::to_string(ts) +
            " WHERE status = 'CLAIMED' AND task_id IN (SELECT task_key FROM handoff_ack);";
        if (api.exec(db, sweep.c_str(), nullptr, nullptr, &msg) != SQLITE_OK) {
            err = msg ? std::string(msg) : api.errmsg(db);
            if (msg) {
                api.free(msg);
            }
            return SQLITE_ERROR;
        }
        if (msg) {
            api.free(msg);
        }
        /* The un-acked claim goes back to PENDING for redelivery. */
        const std::string requeue =
            "UPDATE handoff_queue SET status = 'PENDING', updated_ns = " + std::to_string(ts) +
            " WHERE status = 'CLAIMED';";
        if (api.exec(db, requeue.c_str(), nullptr, nullptr, &msg) != SQLITE_OK) {
            err = msg ? std::string(msg) : api.errmsg(db);
            if (msg) {
                api.free(msg);
            }
            return SQLITE_ERROR;
        }
        if (msg) {
            api.free(msg);
        }
        return SQLITE_OK;
    });
    if (!res.ok()) {
        return 0;
    }
    stats_.requeued += static_cast<uint64_t>(res.changes);
    return static_cast<uint32_t>(res.changes);
}

bool HandoffLedger::is_acked(std::string_view task_id) const {
    return ack_exists(wal_, std::string(task_id));
}

uint64_t HandoffLedger::epoch() const {
    auto     ro = wal_.open_reader();
    int64_t  turn = 0;
    if (ro.query_int64("SELECT durable_turn FROM monotone_crystal_epoch "
                       "WHERE singleton_id = 1;",
                       turn) == SQLITE_OK &&
        turn > 0) {
        return static_cast<uint64_t>(turn);
    }
    return 0;
}

uint64_t HandoffLedger::advance_epoch(uint64_t candidate) {
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t    durable_turn  = 0;
    uint64_t    durable_cycle = 0;
    uint64_t    rebase_count  = 0;
    bool        rebased       = false;
    std::string reason;
    std::string err;
    const uint64_t now = cyber::core::now_ns();
    auto res = wal_.run_sync([&](sqlite3* db, std::string& e) -> int {
        if (!cyber::storage::monotone_crystal_epoch_merge(
                db, candidate, 0, now, durable_turn, durable_cycle, rebase_count,
                rebased, reason, e)) {
            return SQLITE_ERROR;
        }
        return SQLITE_OK;
    });
    if (!res.ok()) {
        return epoch();
    }
    return durable_turn;
}

HandoffLedgerStats HandoffLedger::stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    return stats_;
}

/* ============================================================================
 * 5. Explicit 6-state Daemon Supervisor FSM
 *    Ported from opencode-New-Horizons/crates/nh-daemon-supervisor/src/lib.rs.
 * ============================================================================ */

const char* supervisor_state_name(SupervisorState state) noexcept {
    switch (state) {
        case SupervisorState::Idle:      return "Idle";
        case SupervisorState::Attaching: return "Attaching";
        case SupervisorState::Active:    return "Active";
        case SupervisorState::Draining:  return "Draining";
        case SupervisorState::Halted:    return "Halted";
        case SupervisorState::Indexing:  return "Indexing";
    }
    return "Unknown";
}

const char* supervisor_transition_name(SupervisorTransition t) noexcept {
    switch (t) {
        case SupervisorTransition::IdleToAttaching:     return "IdleToAttaching";
        case SupervisorTransition::AttachingToActive:   return "AttachingToActive";
        case SupervisorTransition::AttachingToIndexing: return "AttachingToIndexing";
        case SupervisorTransition::IndexingToActive:    return "IndexingToActive";
        case SupervisorTransition::ActiveToDraining:    return "ActiveToDraining";
        case SupervisorTransition::DrainingToIdle:      return "DrainingToIdle";
        case SupervisorTransition::AnyToHalted:         return "AnyToHalted";
    }
    return "Unknown";
}

const std::array<std::pair<SupervisorState, SupervisorState>, 7>&
supervisor_allowed_edges() noexcept {
    static constexpr std::array<std::pair<SupervisorState, SupervisorState>, 7> kEdges{{
        {SupervisorState::Idle, SupervisorState::Attaching},
        {SupervisorState::Attaching, SupervisorState::Active},
        {SupervisorState::Attaching, SupervisorState::Indexing},
        {SupervisorState::Indexing, SupervisorState::Active},
        {SupervisorState::Active, SupervisorState::Draining},
        {SupervisorState::Draining, SupervisorState::Idle},
        {SupervisorState::Idle, SupervisorState::Halted},
    }};
    return kEdges;
}

std::optional<SupervisorTransition> classify_supervisor_transition(
    SupervisorState from, SupervisorState to) noexcept {
    if (to == SupervisorState::Halted) {
        return SupervisorTransition::AnyToHalted;
    }
    if (from == SupervisorState::Idle && to == SupervisorState::Attaching) {
        return SupervisorTransition::IdleToAttaching;
    }
    if (from == SupervisorState::Attaching && to == SupervisorState::Active) {
        return SupervisorTransition::AttachingToActive;
    }
    if (from == SupervisorState::Attaching && to == SupervisorState::Indexing) {
        return SupervisorTransition::AttachingToIndexing;
    }
    if (from == SupervisorState::Indexing && to == SupervisorState::Active) {
        return SupervisorTransition::IndexingToActive;
    }
    if (from == SupervisorState::Active && to == SupervisorState::Draining) {
        return SupervisorTransition::ActiveToDraining;
    }
    if (from == SupervisorState::Draining && to == SupervisorState::Idle) {
        return SupervisorTransition::DrainingToIdle;
    }
    return std::nullopt;
}

bool is_valid_supervisor_transition(SupervisorState from, SupervisorState to) noexcept {
    return classify_supervisor_transition(from, to).has_value();
}

SupervisorStateMachine::SupervisorStateMachine(SupervisorState initial) noexcept
    : state_(initial) {}

SupervisorState SupervisorStateMachine::state() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return state_;
}

SupervisorTransitionResult SupervisorStateMachine::transition_to(SupervisorState target) {
    std::lock_guard<std::mutex> lk(mu_);
    SupervisorTransitionResult res;
    const auto kind = classify_supervisor_transition(state_, target);
    if (!kind.has_value()) {
        res.ok = false;
        res.state = state_;
        res.error = SupervisorTransitionError{
            state_,
            target,
            std::string("RED:illegal-supervisor-transition:") +
                supervisor_state_name(state_) + "->" + supervisor_state_name(target),
        };
        return res;
    }
    state_ = target;
    ++transitions_;
    res.ok = true;
    res.state = state_;
    res.transition = *kind;
    return res;
}

SupervisorTransitionResult SupervisorStateMachine::halt() {
    return transition_to(SupervisorState::Halted);
}

uint64_t SupervisorStateMachine::transition_count() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return transitions_;
}

std::string SupervisorStateMachine::status_json() const {
    std::lock_guard<std::mutex> lk(mu_);
    return std::string("{\"state\":\"") + supervisor_state_name(state_) +
           "\",\"transitions\":" + std::to_string(transitions_) + "}";
}

/* ============================================================================
 * 6. MemoryCoResidencyGovernor
 * ============================================================================ */

const char* llm_residency_state_name(LlmResidencyState state) noexcept {
    switch (state) {
        case LlmResidencyState::Unloaded:  return "Unloaded";
        case LlmResidencyState::Loading:   return "Loading";
        case LlmResidencyState::Resident:  return "Resident";
        case LlmResidencyState::Unloading: return "Unloading";
    }
    return "Unknown";
}

MemoryCoResidencyGovernor::MemoryCoResidencyGovernor(CoResidencyConfig cfg) noexcept
    : cfg_(cfg) {
    current_cache_cap_bytes_ = std::min(cfg_.normal_cache_cap_bytes, max_daemon_cache_cap());
}

uint64_t MemoryCoResidencyGovernor::max_daemon_cache_cap() const noexcept {
    if (cfg_.daemon_budget_bytes <= cfg_.daemon_base_overhead_bytes) {
        return 0;
    }
    return cfg_.daemon_budget_bytes - cfg_.daemon_base_overhead_bytes;
}

CoResidencyDecision MemoryCoResidencyGovernor::update(LlmResidencyState llm_state,
                                                      uint64_t daemon_rss_bytes,
                                                      uint64_t llm_rss_bytes) noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    llm_state_ = llm_state;

    const uint64_t daemon_max_cache = max_daemon_cache_cap();
    const uint64_t normal_cap = std::min(cfg_.normal_cache_cap_bytes, daemon_max_cache);
    const uint64_t demoted_cap = std::min(cfg_.demoted_cache_cap_bytes, daemon_max_cache);

    const uint64_t combined = (llm_rss_bytes > UINT64_MAX - daemon_rss_bytes)
                                  ? UINT64_MAX
                                  : (daemon_rss_bytes + llm_rss_bytes);
    const uint64_t combined_with_margin =
        (cfg_.safety_margin_bytes > UINT64_MAX - combined)
            ? UINT64_MAX
            : (combined + cfg_.safety_margin_bytes);
    const bool daemon_over = daemon_rss_bytes > cfg_.daemon_budget_bytes;
    const bool total_pressure = combined_with_margin > cfg_.total_budget_bytes;
    const bool llm_active = (llm_state != LlmResidencyState::Unloaded);

    CoResidencyDecision d;
    d.llm_state = llm_state;
    d.daemon_rss_bytes = daemon_rss_bytes;
    d.llm_rss_bytes = llm_rss_bytes;

    if (daemon_over || (total_pressure && llm_active)) {
        const uint64_t tightened = (daemon_over) ? 0ULL : (demoted_cap / 2ULL);
        if (!demoted_) ++demote_count_;
        demoted_ = true;
        current_cache_cap_bytes_ = tightened;
        d.effective_cache_cap_bytes = current_cache_cap_bytes_;
        d.demoted = true;
        d.allow_llm_load = false;
        d.over_budget = true;
        d.reason = "REFUSE:co-residency-oom";
        return d;
    }

    if (llm_active) {
        if (!demoted_) ++demote_count_;
        demoted_ = true;
        current_cache_cap_bytes_ = demoted_cap;
        d.effective_cache_cap_bytes = current_cache_cap_bytes_;
        d.demoted = true;
        d.allow_llm_load = !total_pressure;
        d.over_budget = false;
        d.reason = "DEMOTE:llm-resident";
        return d;
    }

    if (total_pressure) {
        if (!demoted_) ++demote_count_;
        demoted_ = true;
        current_cache_cap_bytes_ = demoted_cap;
        d.effective_cache_cap_bytes = current_cache_cap_bytes_;
        d.demoted = true;
        d.allow_llm_load = false;
        d.over_budget = false;
        d.reason = "DEMOTE:budget-pressure";
        return d;
    }

    const bool was_demoted = demoted_;
    if (was_demoted) ++restore_count_;
    demoted_ = false;
    current_cache_cap_bytes_ = normal_cap;
    d.effective_cache_cap_bytes = current_cache_cap_bytes_;
    d.demoted = false;
    d.allow_llm_load = true;
    d.over_budget = false;
    d.reason = was_demoted ? "RESTORE:llm-unloaded" : "OK:normal-cap";
    return d;
}

CoResidencyDecision MemoryCoResidencyGovernor::can_load_llm(
    uint64_t estimated_llm_bytes, uint64_t current_daemon_rss_bytes) const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    const uint64_t daemon_max_cache = max_daemon_cache_cap();
    const uint64_t demoted_cap = std::min(cfg_.demoted_cache_cap_bytes, daemon_max_cache);
    const uint64_t projected_daemon =
        std::min(current_daemon_rss_bytes, cfg_.daemon_base_overhead_bytes + demoted_cap);

    const uint64_t sum1 = (estimated_llm_bytes > UINT64_MAX - projected_daemon)
                              ? UINT64_MAX
                              : (projected_daemon + estimated_llm_bytes);
    const uint64_t projected_total =
        (cfg_.safety_margin_bytes > UINT64_MAX - sum1)
            ? UINT64_MAX
            : (sum1 + cfg_.safety_margin_bytes);

    CoResidencyDecision d;
    d.llm_state = llm_state_;
    d.daemon_rss_bytes = current_daemon_rss_bytes;
    d.llm_rss_bytes = estimated_llm_bytes;
    d.effective_cache_cap_bytes = demoted_cap;
    d.demoted = true;

    if (projected_daemon > cfg_.daemon_budget_bytes ||
        projected_total > cfg_.total_budget_bytes) {
        d.allow_llm_load = false;
        d.over_budget = true;
        d.reason = "REFUSE:co-residency-oom";
        return d;
    }

    d.allow_llm_load = true;
    d.over_budget = false;
    d.reason = "DEMOTE:llm-resident";
    return d;
}

uint64_t MemoryCoResidencyGovernor::current_cache_cap_bytes() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return current_cache_cap_bytes_;
}

LlmResidencyState MemoryCoResidencyGovernor::llm_state() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return llm_state_;
}

bool MemoryCoResidencyGovernor::is_demoted() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return demoted_;
}

uint64_t MemoryCoResidencyGovernor::demote_count() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return demote_count_;
}

uint64_t MemoryCoResidencyGovernor::restore_count() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return restore_count_;
}

} // namespace cyber::runtime
