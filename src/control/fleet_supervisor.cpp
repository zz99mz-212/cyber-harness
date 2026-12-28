#include "cyber/fleet_supervisor.hpp"

#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::fleet {

namespace {

/* Clock-safe elapsed time: a non-monotonic `now` never wraps into a huge
 * unsigned value and reaps a lane that just started. */
uint64_t elapsed_ns(uint64_t now_ns, uint64_t then_ns) noexcept {
    return now_ns > then_ns ? now_ns - then_ns : 0;
}

bool lane_occupies_slot(LaneState state) noexcept {
    return state == LaneState::Reserved || state == LaneState::LiveTool ||
           state == LaneState::LiveModel || state == LaneState::Interrupted;
}

/* The launch-receipt law (FM02): a lane may only be LIVE with a non-empty
 * session_id. Reserved/Interrupted are not LIVE, but Interrupted is resumable,
 * so sweep must also refuse to resurrect a sessionless Interrupted lane. */
bool lane_state_requires_session(LaneState state) noexcept {
    return state == LaneState::LiveTool || state == LaneState::LiveModel;
}

std::optional<LaneState> parse_lane_state(std::string_view name) noexcept {
    for (uint8_t i = 0; i <= static_cast<uint8_t>(LaneState::Reaped); ++i) {
        const auto state = static_cast<LaneState>(i);
        if (name == lane_state_name(state)) return state;
    }
    return std::nullopt;
}

/* ---------------------------------------------------------------------------
 * owned_files_json: the migration stores the per-lane file claims as a JSON
 * array of strings. This is a deliberately tiny codec (no JSON dependency in
 * the control plane); it round-trips every path byte and the standard escapes.
 * ------------------------------------------------------------------------- */

std::string json_encode_files(const std::vector<std::string>& files) {
    std::string out = "[";
    for (size_t i = 0; i < files.size(); ++i) {
        if (i != 0) out += ',';
        out += '"';
        for (const char raw : files[i]) {
            const auto c = static_cast<unsigned char>(raw);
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
                        char buf[8];
                        std::snprintf(buf, sizeof buf, "\\u%04x", c);
                        out += buf;
                    } else {
                        out += raw;
                    }
                    break;
            }
        }
        out += '"';
    }
    out += ']';
    return out;
}

void append_utf8(std::string& out, uint32_t cp) {
    if (cp < 0x80) {
        out += static_cast<char>(cp);
    } else if (cp < 0x800) {
        out += static_cast<char>(0xC0 | (cp >> 6));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else {
        out += static_cast<char>(0xE0 | (cp >> 12));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    }
}

std::vector<std::string> json_decode_files(std::string_view text) {
    std::vector<std::string> out;
    size_t i = 0;
    const auto skip_ws = [&text, &i]() {
        while (i < text.size() && (text[i] == ' ' || text[i] == '\t' ||
                                  text[i] == '\n' || text[i] == '\r')) {
            ++i;
        }
    };
    skip_ws();
    if (i >= text.size() || text[i] != '[') return out;
    ++i;
    while (i < text.size()) {
        skip_ws();
        if (i < text.size() && text[i] == ']') break;
        if (i >= text.size() || text[i] != '"') return {};
        ++i;
        std::string file;
        bool closed = false;
        while (i < text.size()) {
            const char c = text[i++];
            if (c == '"') {
                closed = true;
                break;
            }
            if (c != '\\') {
                file += c;
                continue;
            }
            if (i >= text.size()) return {};
            const char esc = text[i++];
            switch (esc) {
                case '"':  file += '"'; break;
                case '\\': file += '\\'; break;
                case '/':  file += '/'; break;
                case 'b':  file += '\b'; break;
                case 'f':  file += '\f'; break;
                case 'n':  file += '\n'; break;
                case 'r':  file += '\r'; break;
                case 't':  file += '\t'; break;
                case 'u': {
                    if (i + 4 > text.size()) return {};
                    uint32_t cp = 0;
                    for (int k = 0; k < 4; ++k) {
                        const char h = text[i++];
                        cp <<= 4;
                        if (h >= '0' && h <= '9') {
                            cp |= static_cast<uint32_t>(h - '0');
                        } else if (h >= 'a' && h <= 'f') {
                            cp |= static_cast<uint32_t>(h - 'a' + 10);
                        } else if (h >= 'A' && h <= 'F') {
                            cp |= static_cast<uint32_t>(h - 'A' + 10);
                        } else {
                            return {};
                        }
                    }
                    append_utf8(file, cp);
                    break;
                }
                default: return {};
            }
        }
        if (!closed) return {};
        out.push_back(std::move(file));
        skip_ws();
        if (i < text.size() && text[i] == ',') {
            ++i;
            continue;
        }
        if (i < text.size() && text[i] == ']') break;
        return {};
    }
    return out;
}

} // namespace

const char* lane_state_name(LaneState state) noexcept {
    switch (state) {
        case LaneState::Reserved:    return "RESERVED";
        case LaneState::LiveTool:    return "LIVE_TOOL";
        case LaneState::LiveModel:   return "LIVE_MODEL";
        case LaneState::TextDone:    return "TEXT_DONE";
        case LaneState::Interrupted: return "INTERRUPTED";
        case LaneState::Merged:      return "MERGED";
        case LaneState::Reaped:      return "REAPED";
    }
    return "UNKNOWN";
}

/* Non-terminal: the lane still owns a slot and its files. */
bool lane_state_is_live(LaneState state) noexcept {
    return lane_occupies_slot(state);
}

/* ============================================================================
 * FleetStore - the single SQLite WAL writer behind FleetSupervisor
 *
 * One connection per supervisor instance, serialized by `mu_`, schema from
 * sql/migrations/fleet_supervisor_v1.sql (Plan 31 Appendix I.1). Every mutation
 * is committed here before the in-memory lane mirror is updated, so a failed
 * write never becomes a phantom in-memory fact.
 * ========================================================================== */

namespace {

using sqlite_api = cyber::sqlite::Api;

const sqlite_api& api() { return sqlite_api::get(); }

constexpr const char* kFleetMigrationSql = R"SQL(
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

BEGIN IMMEDIATE;

CREATE TABLE IF NOT EXISTS fleet_lanes (
  lane_id                TEXT    PRIMARY KEY,
  wave_id                TEXT    NOT NULL,
  session_id             TEXT    NOT NULL DEFAULT '', -- Mandatory non-empty for LIVE state!
  pid                    INTEGER NOT NULL DEFAULT -1,
  worktree_path          TEXT    NOT NULL DEFAULT '',
  build_dir              TEXT    NOT NULL DEFAULT '',
  owned_files_json       TEXT    NOT NULL,
  ast_crdt_enabled       INTEGER NOT NULL DEFAULT 0 CHECK (ast_crdt_enabled IN (0,1)),
  state                  TEXT    NOT NULL CHECK (state IN ('RESERVED','LIVE_TOOL','LIVE_MODEL','TEXT_DONE','INTERRUPTED','MERGED','REAPED')),
  started_at_ns          INTEGER NOT NULL,
  last_part_at_ns        INTEGER NOT NULL,
  resume_attempts        INTEGER NOT NULL DEFAULT 0,
  diff_files             INTEGER NOT NULL DEFAULT 0,
  diff_added             INTEGER NOT NULL DEFAULT 0,
  diff_deleted           INTEGER NOT NULL DEFAULT 0,
  peak_rss_bytes         INTEGER NOT NULL DEFAULT 0,
  last_error             TEXT    NOT NULL DEFAULT '',
  merged_commit_sha      TEXT    NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS fleet_heartbeat_log (
  hb_id                  INTEGER PRIMARY KEY AUTOINCREMENT,
  lane_id                TEXT    NOT NULL REFERENCES fleet_lanes(lane_id) ON DELETE CASCADE,
  prev_state             TEXT    NOT NULL,
  new_state              TEXT    NOT NULL,
  rss_bytes              INTEGER NOT NULL,
  note                   TEXT    NOT NULL DEFAULT '',
  recorded_at_ns         INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS fleet_odr_checks (
  check_id               INTEGER PRIMARY KEY AUTOINCREMENT,
  lane_id                TEXT    NOT NULL REFERENCES fleet_lanes(lane_id) ON DELETE CASCADE,
  header_path            TEXT    NOT NULL,
  reverse_tu_count       INTEGER NOT NULL,
  odr_collisions         INTEGER NOT NULL,
  verdict                TEXT    NOT NULL CHECK (verdict IN ('PASS','RED:odr-collision','NODATA:parse-error')),
  checked_at_ns          INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fleet_lanes_state   ON fleet_lanes(state, last_part_at_ns);
CREATE INDEX IF NOT EXISTS idx_fleet_hb_lane       ON fleet_heartbeat_log(lane_id, recorded_at_ns DESC);

-- Launch-receipt law (FM02): a LIVE row without a session_id is unrepresentable.
CREATE TRIGGER IF NOT EXISTS fleet_lanes_live_requires_session_insert
BEFORE INSERT ON fleet_lanes
WHEN NEW.state IN ('LIVE_TOOL','LIVE_MODEL') AND length(NEW.session_id) = 0
BEGIN
  SELECT RAISE(ABORT, 'NODATA:live-lane-without-session');
END;

CREATE TRIGGER IF NOT EXISTS fleet_lanes_live_requires_session_update
BEFORE UPDATE OF state, session_id ON fleet_lanes
WHEN NEW.state IN ('LIVE_TOOL','LIVE_MODEL') AND length(NEW.session_id) = 0
BEGIN
  SELECT RAISE(ABORT, 'NODATA:live-lane-without-session');
END;

PRAGMA user_version = 1;
COMMIT;
)SQL";

constexpr const char* kSelectLanes =
    "SELECT lane_id, session_id, pid, worktree_path, owned_files_json, state,"
    " started_at_ns, last_part_at_ns, resume_attempts, diff_files, diff_added,"
    " diff_deleted, peak_rss_bytes, last_error"
    " FROM fleet_lanes ORDER BY started_at_ns ASC, lane_id ASC;";

constexpr const char* kUpsertLane =
    "INSERT INTO fleet_lanes ("
    " lane_id, wave_id, session_id, pid, worktree_path, build_dir, owned_files_json,"
    " ast_crdt_enabled, state, started_at_ns, last_part_at_ns, resume_attempts,"
    " diff_files, diff_added, diff_deleted, peak_rss_bytes, last_error, merged_commit_sha)"
    " VALUES (?, 'L8.1', ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '')"
    " ON CONFLICT(lane_id) DO UPDATE SET"
    " session_id = excluded.session_id,"
    " pid = excluded.pid,"
    " worktree_path = excluded.worktree_path,"
    " owned_files_json = excluded.owned_files_json,"
    " ast_crdt_enabled = excluded.ast_crdt_enabled,"
    " state = excluded.state,"
    " started_at_ns = excluded.started_at_ns,"
    " last_part_at_ns = excluded.last_part_at_ns,"
    " resume_attempts = excluded.resume_attempts,"
    " diff_files = excluded.diff_files,"
    " diff_added = excluded.diff_added,"
    " diff_deleted = excluded.diff_deleted,"
    " peak_rss_bytes = excluded.peak_rss_bytes,"
    " last_error = excluded.last_error;";

constexpr const char* kUpdateLane =
    "UPDATE fleet_lanes SET session_id = ?, pid = ?, worktree_path = ?, state = ?,"
    " last_part_at_ns = ?, resume_attempts = ?, diff_files = ?, diff_added = ?,"
    " diff_deleted = ?, peak_rss_bytes = ?, last_error = ? WHERE lane_id = ?;";

constexpr const char* kInsertHeartbeat =
    "INSERT INTO fleet_heartbeat_log"
    " (lane_id, prev_state, new_state, rss_bytes, note, recorded_at_ns)"
    " VALUES (?, ?, ?, ?, ?, ?);";

constexpr const char* kInsertOdrCheck =
    "INSERT INTO fleet_odr_checks"
    " (lane_id, header_path, reverse_tu_count, odr_collisions, verdict, checked_at_ns)"
    " VALUES (?, ?, ?, ?, ?, ?);";

std::string column_text(sqlite3_stmt* st, int index) {
    const unsigned char* text = api().column_text(st, index);
    if (text == nullptr) return {};
    const int bytes = api().column_bytes(st, index);
    return std::string(reinterpret_cast<const char*>(text),
                       static_cast<size_t>(bytes));
}

void bind_text(sqlite3_stmt* st, int index, std::string_view value) {
    api().bind_text(st, index, value.data(), static_cast<int>(value.size()),
                    CYBER_SQLITE_TRANSIENT);
}

int64_t to_i64(uint64_t value) noexcept { return static_cast<int64_t>(value); }

struct StmtGuard {
    sqlite3_stmt* st{nullptr};
    explicit StmtGuard(sqlite3_stmt* statement) : st(statement) {}
    ~StmtGuard() {
        if (st != nullptr) api().finalize(st);
    }
    StmtGuard(const StmtGuard&) = delete;
    StmtGuard& operator=(const StmtGuard&) = delete;
};

} // namespace

class FleetStore {
public:
    struct Transition {
        LaneRecord  lane;
        LaneState   prev_state{LaneState::Reserved};
        uint64_t    rss_bytes{0};
        std::string note;
    };

    explicit FleetStore(std::string path);
    ~FleetStore();
    FleetStore(const FleetStore&) = delete;
    FleetStore& operator=(const FleetStore&) = delete;

    const std::string& last_error() const noexcept { return last_error_; }

    bool load_lanes(std::vector<LaneRecord>& out);
    bool upsert_lane(const LaneRecord& lane, bool ast_crdt_enabled);
    bool update_lane(const LaneRecord& lane);
    bool apply_heartbeat(const LaneRecord& lane, LaneState prev_state,
                         uint64_t rss_bytes, std::string_view note, uint64_t now_ns);
    bool apply_sweep(const std::vector<Transition>& transitions, uint64_t now_ns);
    bool record_odr_check(std::string_view lane_id, const OdrCheckResult& res,
                          size_t reverse_tu_count, uint64_t now_ns);

private:
    sqlite3*    db_{nullptr};
    std::string path_;
    std::string last_error_;
    std::mutex  mu_;

    bool exec_locked(const char* sql);
    bool prepare_locked(const char* sql, sqlite3_stmt** st);
    bool update_lane_locked(const LaneRecord& lane);
    bool log_heartbeat_locked(const LaneRecord& lane, LaneState prev_state,
                              uint64_t rss_bytes, std::string_view note,
                              uint64_t now_ns);
    bool rollback_locked();
};

FleetStore::FleetStore(std::string path) : path_(std::move(path)) {
    int rc = api().open_v2(path_.c_str(), &db_,
                           SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                               SQLITE_OPEN_FULLMUTEX,
                           nullptr);
    if (rc != SQLITE_OK) {
        const char* msg = db_ != nullptr ? api().errmsg(db_) : "cannot open database";
        last_error_ = std::string("NODATA:sqlite-open-failed:") + (msg != nullptr ? msg : "");
        if (db_ != nullptr) {
            api().close_v2(db_);
            db_ = nullptr;
        }
        throw std::runtime_error(last_error_);
    }
    api().busy_timeout(db_, 5000);

    int version = 0;
    {
        sqlite3_stmt* raw = nullptr;
        if (!prepare_locked("PRAGMA user_version;", &raw)) {
            api().close_v2(db_);
            db_ = nullptr;
            throw std::runtime_error(last_error_);
        }
        StmtGuard guard{raw};
        if (api().step(raw) == SQLITE_ROW) version = api().column_int(raw, 0);
    }
    if (version > 1) {
        last_error_ = "NODATA:unsupported-fleet-schema-user_version:" +
                      std::to_string(version);
        api().close_v2(db_);
        db_ = nullptr;
        throw std::runtime_error(last_error_);
    }
    if (!exec_locked(kFleetMigrationSql)) {
        api().close_v2(db_);
        db_ = nullptr;
        throw std::runtime_error(last_error_);
    }
}

FleetStore::~FleetStore() {
    if (db_ != nullptr) api().close_v2(db_);
}

bool FleetStore::prepare_locked(const char* sql, sqlite3_stmt** st) {
    const int rc = api().prepare_v2(db_, sql, -1, st, nullptr);
    if (rc != SQLITE_OK) {
        last_error_ = std::string("sqlite-prepare-failed:") + api().errmsg(db_);
        return false;
    }
    return true;
}

bool FleetStore::exec_locked(const char* sql) {
    char* message = nullptr;
    const int rc = api().exec(db_, sql, nullptr, nullptr, &message);
    if (rc != SQLITE_OK) {
        last_error_ = std::string("sqlite-exec-failed:") +
                      (message != nullptr ? message : api().errmsg(db_));
    }
    if (message != nullptr) api().free(message);
    return rc == SQLITE_OK;
}

bool FleetStore::rollback_locked() {
    char* message = nullptr;
    const int rc = api().exec(db_, "ROLLBACK;", nullptr, nullptr, &message);
    if (message != nullptr) api().free(message);
    return rc == SQLITE_OK;
}

bool FleetStore::load_lanes(std::vector<LaneRecord>& out) {
    std::lock_guard<std::mutex> lock(mu_);
    sqlite3_stmt* raw = nullptr;
    if (!prepare_locked(kSelectLanes, &raw)) return false;
    StmtGuard guard{raw};
    std::vector<LaneRecord> lanes;
    int rc = SQLITE_ROW;
    while ((rc = api().step(raw)) == SQLITE_ROW) {
        LaneRecord lane;
        lane.lane_id          = column_text(raw, 0);
        lane.session_id       = column_text(raw, 1);
        lane.pid              = api().column_int(raw, 2);
        lane.worktree_path    = column_text(raw, 3);
        lane.owned_files      = json_decode_files(column_text(raw, 4));
        const auto state      = parse_lane_state(column_text(raw, 5));
        if (!state) {
            last_error_ = "NODATA:invalid-fleet-state-row:" + lane.lane_id;
            return false;
        }
        lane.state            = *state;
        /* A legacy/corrupt row must never reattach as a LIVE lane without its
         * launch receipt; that is typed absence, not a usable lane. */
        if (lane_state_requires_session(lane.state) && lane.session_id.empty()) {
            last_error_ = "NODATA:live-lane-without-session:" + lane.lane_id;
            return false;
        }
        lane.started_at_ns    = static_cast<uint64_t>(api().column_int64(raw, 6));
        lane.last_part_at_ns  = static_cast<uint64_t>(api().column_int64(raw, 7));
        lane.resume_attempts  = static_cast<uint32_t>(api().column_int(raw, 8));
        lane.diff_files       = static_cast<uint32_t>(api().column_int(raw, 9));
        lane.diff_added       = static_cast<uint32_t>(api().column_int(raw, 10));
        lane.diff_deleted     = static_cast<uint32_t>(api().column_int(raw, 11));
        lane.peak_rss_bytes   = static_cast<uint64_t>(api().column_int64(raw, 12));
        lane.last_error       = column_text(raw, 13);
        lanes.push_back(std::move(lane));
    }
    if (rc != SQLITE_DONE) {
        last_error_ = std::string("sqlite-read-failed:") + api().errmsg(db_);
        return false;
    }
    out = std::move(lanes);
    return true;
}

bool FleetStore::upsert_lane(const LaneRecord& lane, bool ast_crdt_enabled) {
    std::lock_guard<std::mutex> lock(mu_);
    sqlite3_stmt* raw = nullptr;
    if (!prepare_locked(kUpsertLane, &raw)) return false;
    StmtGuard guard{raw};
    const std::string owned = json_encode_files(lane.owned_files);
    bind_text(raw, 1, lane.lane_id);
    bind_text(raw, 2, lane.session_id);
    api().bind_int(raw, 3, lane.pid);
    bind_text(raw, 4, lane.worktree_path);
    bind_text(raw, 5, owned);
    api().bind_int(raw, 6, ast_crdt_enabled ? 1 : 0);
    bind_text(raw, 7, lane_state_name(lane.state));
    api().bind_int64(raw, 8, to_i64(lane.started_at_ns));
    api().bind_int64(raw, 9, to_i64(lane.last_part_at_ns));
    api().bind_int(raw, 10, static_cast<int>(lane.resume_attempts));
    api().bind_int(raw, 11, static_cast<int>(lane.diff_files));
    api().bind_int(raw, 12, static_cast<int>(lane.diff_added));
    api().bind_int(raw, 13, static_cast<int>(lane.diff_deleted));
    api().bind_int64(raw, 14, to_i64(lane.peak_rss_bytes));
    bind_text(raw, 15, lane.last_error);
    if (api().step(raw) != SQLITE_DONE) {
        last_error_ = std::string("sqlite-write-failed:") + api().errmsg(db_);
        return false;
    }
    return true;
}

bool FleetStore::update_lane_locked(const LaneRecord& lane) {
    sqlite3_stmt* raw = nullptr;
    if (!prepare_locked(kUpdateLane, &raw)) return false;
    StmtGuard guard{raw};
    bind_text(raw, 1, lane.session_id);
    api().bind_int(raw, 2, lane.pid);
    bind_text(raw, 3, lane.worktree_path);
    bind_text(raw, 4, lane_state_name(lane.state));
    api().bind_int64(raw, 5, to_i64(lane.last_part_at_ns));
    api().bind_int(raw, 6, static_cast<int>(lane.resume_attempts));
    api().bind_int(raw, 7, static_cast<int>(lane.diff_files));
    api().bind_int(raw, 8, static_cast<int>(lane.diff_added));
    api().bind_int(raw, 9, static_cast<int>(lane.diff_deleted));
    api().bind_int64(raw, 10, to_i64(lane.peak_rss_bytes));
    bind_text(raw, 11, lane.last_error);
    bind_text(raw, 12, lane.lane_id);
    if (api().step(raw) != SQLITE_DONE) {
        last_error_ = std::string("sqlite-write-failed:") + api().errmsg(db_);
        return false;
    }
    return true;
}

bool FleetStore::log_heartbeat_locked(const LaneRecord& lane, LaneState prev_state,
                                     uint64_t rss_bytes, std::string_view note,
                                     uint64_t now_ns) {
    sqlite3_stmt* raw = nullptr;
    if (!prepare_locked(kInsertHeartbeat, &raw)) return false;
    StmtGuard guard{raw};
    bind_text(raw, 1, lane.lane_id);
    bind_text(raw, 2, lane_state_name(prev_state));
    bind_text(raw, 3, lane_state_name(lane.state));
    api().bind_int64(raw, 4, to_i64(rss_bytes));
    bind_text(raw, 5, note);
    api().bind_int64(raw, 6, to_i64(now_ns));
    if (api().step(raw) != SQLITE_DONE) {
        last_error_ = std::string("sqlite-write-failed:") + api().errmsg(db_);
        return false;
    }
    return true;
}

bool FleetStore::update_lane(const LaneRecord& lane) {
    std::lock_guard<std::mutex> lock(mu_);
    return update_lane_locked(lane);
}

bool FleetStore::apply_heartbeat(const LaneRecord& lane, LaneState prev_state,
                                 uint64_t rss_bytes, std::string_view note,
                                 uint64_t now_ns) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!exec_locked("BEGIN IMMEDIATE;")) return false;
    if (!update_lane_locked(lane) ||
        !log_heartbeat_locked(lane, prev_state, rss_bytes, note, now_ns)) {
        rollback_locked();
        return false;
    }
    if (!exec_locked("COMMIT;")) {
        rollback_locked();
        return false;
    }
    return true;
}

bool FleetStore::apply_sweep(const std::vector<Transition>& transitions,
                             uint64_t now_ns) {
    if (transitions.empty()) return true;
    std::lock_guard<std::mutex> lock(mu_);
    if (!exec_locked("BEGIN IMMEDIATE;")) return false;
    for (const auto& tr : transitions) {
        if (!update_lane_locked(tr.lane) ||
            !log_heartbeat_locked(tr.lane, tr.prev_state, tr.rss_bytes, tr.note,
                                  now_ns)) {
            rollback_locked();
            return false;
        }
    }
    if (!exec_locked("COMMIT;")) {
        rollback_locked();
        return false;
    }
    return true;
}

bool FleetStore::record_odr_check(std::string_view lane_id,
                                  const OdrCheckResult& res,
                                  size_t reverse_tu_count, uint64_t now_ns) {
    std::lock_guard<std::mutex> lock(mu_);
    sqlite3_stmt* raw = nullptr;
    if (!prepare_locked(kInsertOdrCheck, &raw)) return false;
    StmtGuard guard{raw};
    bind_text(raw, 1, lane_id);
    bind_text(raw, 2, res.header_path);
    api().bind_int(raw, 3, static_cast<int>(reverse_tu_count));
    api().bind_int(raw, 4, static_cast<int>(res.collisions.size()));
    bind_text(raw, 5, res.reason);
    api().bind_int64(raw, 6, to_i64(now_ns));
    if (api().step(raw) != SQLITE_DONE) {
        last_error_ = std::string("sqlite-write-failed:") + api().errmsg(db_);
        return false;
    }
    return true;
}

/* ============================================================================
 * FleetSupervisor
 * ========================================================================== */

FleetSupervisor::FleetSupervisor(uint32_t max_slots) noexcept : max_slots_(max_slots) {}

FleetSupervisor::FleetSupervisor(uint32_t max_slots, std::string db_path)
    : max_slots_(max_slots), store_(std::make_unique<FleetStore>(std::move(db_path))) {
    if (!store_->load_lanes(lanes_)) {
        throw std::runtime_error("fleet-store-reattach-failed:" + store_->last_error());
    }
}

FleetSupervisor::~FleetSupervisor() = default;
FleetSupervisor::FleetSupervisor(FleetSupervisor&&) noexcept = default;
FleetSupervisor& FleetSupervisor::operator=(FleetSupervisor&&) noexcept = default;

uint32_t FleetSupervisor::open_slot_count() const noexcept {
    uint32_t active = 0;
    for (const auto& lane : lanes_) {
        if (lane_occupies_slot(lane.state)) ++active;
    }
    return active < max_slots_ ? (max_slots_ - active) : 0u;
}

std::vector<LaneRecord> FleetSupervisor::fleet_list() const {
    if (!store_) return lanes_;
    std::vector<LaneRecord> lanes;
    if (!store_->load_lanes(lanes)) {
        throw std::runtime_error("fleet-store-read-failed:" + store_->last_error());
    }
    return lanes;
}

std::optional<std::string> FleetSupervisor::reserve_lane(
    std::string_view lane_id, const std::vector<std::string>& owned_files,
    uint64_t now_ns, bool ast_crdt_enabled, std::string* err_out) {
    const auto refuse = [err_out](std::string reason) -> std::optional<std::string> {
        if (err_out) *err_out = std::move(reason);
        return std::nullopt;
    };

    if (lane_id.empty()) return refuse("LANE_ID_EMPTY");

    for (const auto& lane : lanes_) {
        if (lane.lane_id == lane_id && lane_occupies_slot(lane.state)) {
            return refuse("LANE_ALREADY_ACTIVE:" + std::string(lane_id));
        }
    }

    if (open_slot_count() == 0) return refuse("FLEET_AT_CAPACITY");

    if (!ast_crdt_enabled) {
        for (const auto& lane : lanes_) {
            if (!lane_occupies_slot(lane.state)) continue;
            for (const auto& file : owned_files) {
                if (std::find(lane.owned_files.begin(), lane.owned_files.end(), file) !=
                    lane.owned_files.end()) {
                    return refuse("FILE_OWNERSHIP_CONFLICT:" + file);
                }
            }
        }
    }

    LaneRecord rec;
    rec.lane_id         = std::string(lane_id);
    rec.owned_files     = owned_files;
    rec.state           = LaneState::Reserved;
    rec.started_at_ns   = now_ns;
    rec.last_part_at_ns = now_ns;
    if (store_) {
        if (!store_->upsert_lane(rec, ast_crdt_enabled)) {
            return refuse("PERSIST_FAILED:" + store_->last_error());
        }
        /* fleet_lanes is keyed by lane_id: a terminal history record with the
         * same id cannot coexist with the new reservation across a restart. */
        std::erase_if(lanes_, [&lane_id](const LaneRecord& lane) {
            return lane.lane_id == lane_id && !lane_occupies_slot(lane.state);
        });
    }
    lanes_.push_back(std::move(rec));
    return std::string(lane_id);
}

bool FleetSupervisor::confirm_launch(std::string_view lane_id,
                                     std::string_view session_id, int32_t pid,
                                     std::string_view worktree_path, uint64_t now_ns) {
    /* Hard law: no session_id => no live launch (Ghost-Slot cure). */
    if (session_id.empty()) return false;
    for (auto& lane : lanes_) {
        if (lane.lane_id != lane_id || lane.state != LaneState::Reserved) continue;
        LaneRecord next = lane;
        next.session_id      = std::string(session_id);
        next.pid             = pid;
        next.worktree_path   = std::string(worktree_path);
        next.state           = LaneState::LiveModel;
        next.last_part_at_ns = now_ns;
        if (store_ && !store_->update_lane(next)) return false;
        lane = std::move(next);
        return true;
    }
    return false;
}

bool FleetSupervisor::record_part_heartbeat(std::string_view lane_id,
                                            LaneState new_state, uint64_t now_ns,
                                            uint64_t rss_bytes,
                                            std::string_view err_msg) {
    /* A heartbeat never regresses a lane to Reserved: only reserve_lane creates
     * that state, and only confirm_launch leaves it. */
    if (new_state == LaneState::Reserved) return false;
    for (auto& lane : lanes_) {
        if (lane.lane_id != lane_id) continue;
        if (lane.state == LaneState::Merged || lane.state == LaneState::Reaped) {
            return false;
        }
        /* No launch receipt => the lane can never be LIVE (Ghost-Slot cure). */
        if (lane_state_requires_session(new_state) && lane.session_id.empty()) {
            return false;
        }
        LaneRecord next = lane;
        next.state           = new_state;
        next.last_part_at_ns = now_ns;
        next.peak_rss_bytes  = std::max(next.peak_rss_bytes, rss_bytes);
        if (!err_msg.empty()) next.last_error = std::string(err_msg);
        if (store_ &&
            !store_->apply_heartbeat(next, lane.state, rss_bytes, err_msg, now_ns)) {
            return false;
        }
        lane = std::move(next);
        return true;
    }
    return false;
}

FleetSweepReport FleetSupervisor::sweep(uint64_t now_ns, uint64_t ghost_ttl_ns,
                                       uint64_t hang_ttl_ns, uint32_t max_resumes) {
    FleetSweepReport rep;
    const std::vector<LaneRecord> before = lanes_;
    std::vector<FleetStore::Transition> transitions;
    if (store_) transitions.reserve(4);

    for (auto& lane : lanes_) {
        const LaneState prev = lane.state;
        switch (lane.state) {
            case LaneState::Reserved:
                if (elapsed_ns(now_ns, lane.started_at_ns) > ghost_ttl_ns) {
                    lane.state      = LaneState::Reaped;
                    lane.last_error = "REAPED:ghost-slot-no-launch-receipt";
                    ++rep.ghost_slots_reaped;
                }
                break;
            case LaneState::TextDone:
                /* Completed text is terminal, never a hang. */
                lane.state = LaneState::Reaped;
                ++rep.completed_reaped;
                break;
            case LaneState::Interrupted:
                if (lane.session_id.empty()) {
                    /* Never resurrect a lane that has no launch receipt. */
                    lane.state      = LaneState::Reaped;
                    lane.last_error = "REAPED:ghost-slot-no-launch-receipt";
                    ++rep.ghost_slots_reaped;
                } else if (lane.resume_attempts < max_resumes) {
                    ++lane.resume_attempts;
                    lane.state           = LaneState::LiveModel;
                    lane.last_part_at_ns = now_ns;
                    ++rep.interrupted_relaunched;
                } else {
                    lane.state      = LaneState::Reaped;
                    lane.last_error = "REAPED:max-resumes-exceeded";
                    ++rep.hung_killed;
                }
                break;
            case LaneState::LiveTool:
            case LaneState::LiveModel:
                if (elapsed_ns(now_ns, lane.last_part_at_ns) > hang_ttl_ns) {
                    lane.state      = LaneState::Interrupted;
                    lane.last_error = "HUNG:no-part-heartbeat";
                    ++rep.hung_killed;
                }
                break;
            case LaneState::Merged:
            case LaneState::Reaped:
                break;
        }
        if (store_ && lane.state != prev) {
            transitions.push_back(FleetStore::Transition{
                lane, prev, lane.peak_rss_bytes, "SWEEP:" + lane.last_error});
        }
        if (lane.state == LaneState::LiveTool || lane.state == LaneState::LiveModel) {
            ++rep.live_count;
        }
    }

    if (store_ && !transitions.empty() &&
        !store_->apply_sweep(transitions, now_ns)) {
        /* Nothing committed: restore the committed truth instead of leaving a
         * phantom in-memory sweep result. */
        lanes_ = before;
        return FleetSweepReport{};
    }
    return rep;
}

bool FleetSupervisor::record_diff_accounting(std::string_view lane_id,
                                             uint32_t files, uint32_t added,
                                             uint32_t deleted) {
    for (auto& lane : lanes_) {
        if (lane.lane_id != lane_id) continue;
        LaneRecord next = lane;
        next.diff_files   = files;
        next.diff_added   = added;
        next.diff_deleted = deleted;
        if (store_ && !store_->update_lane(next)) return false;
        lane = std::move(next);
        return true;
    }
    return false;
}

OdrCheckResult FleetSupervisor::check_header_promotion(
    std::string_view header_path, const std::vector<OdrTuSymbols>& reverse_tus) {
    OdrCheckResult res;
    res.header_path = std::string(header_path);

    const auto nodata = [&res]() {
        res.verdict = OdrVerdict::NoData;
        res.reason  = "NODATA:parse-error";
        res.collisions.clear();
        return res;
    };

    /* An empty reverse closure proves nothing; a promotion gate must not pass
     * vacuously. Malformed records are typed absence, never a silent skip. */
    if (header_path.empty() || reverse_tus.empty()) return nodata();

    struct Sightings {
        std::vector<std::string> tus;
        uint32_t                 strong{0};
        uint32_t                 weak{0};
    };
    std::map<std::string, Sightings>      by_symbol;
    std::set<std::string>                 tu_paths;

    for (const auto& tu : reverse_tus) {
        if (tu.tu_path.empty()) return nodata();
        if (!tu_paths.insert(tu.tu_path).second) return nodata(); // ambiguous closure

        std::set<std::string> seen_in_tu;
        for (const auto& symbol : tu.defined_symbols) {
            if (symbol.empty()) return nodata();
            if (!seen_in_tu.insert(symbol).second) continue; // one TU counts once
            auto& sighting = by_symbol[symbol];
            if (sighting.tus.empty() || sighting.tus.back() != tu.tu_path) {
                sighting.tus.push_back(tu.tu_path);
            }
            ++sighting.strong;
        }
        for (const auto& symbol : tu.inline_symbols) {
            if (symbol.empty()) return nodata();
            if (!seen_in_tu.insert(symbol).second) continue; // strong wins in one TU
            auto& sighting = by_symbol[symbol];
            if (sighting.tus.empty() || sighting.tus.back() != tu.tu_path) {
                sighting.tus.push_back(tu.tu_path);
            }
            ++sighting.weak;
        }
    }

    for (const auto& [symbol, sighting] : by_symbol) {
        const bool duplicate_strong = sighting.strong > 1;
        const bool strong_weak_mix  = sighting.strong >= 1 && sighting.weak >= 1;
        if (duplicate_strong || strong_weak_mix) {
            OdrCollision collision;
            collision.symbol = symbol;
            collision.tus    = sighting.tus;
            res.collisions.push_back(std::move(collision));
        }
    }

    if (res.collisions.empty()) {
        res.verdict = OdrVerdict::Pass;
        res.reason  = "PASS";
    } else {
        res.verdict = OdrVerdict::Collision;
        res.reason  = "RED:odr-collision";
    }
    return res;
}

OdrCheckResult FleetSupervisor::check_header_promotion(
    std::string_view lane_id, std::string_view header_path,
    const std::vector<OdrTuSymbols>& reverse_tus, uint64_t now_ns) {
    OdrCheckResult res = check_header_promotion(header_path, reverse_tus);
    if (store_ &&
        !store_->record_odr_check(lane_id, res, reverse_tus.size(), now_ns)) {
        throw std::runtime_error("fleet-store-odr-record-failed:" +
                                 store_->last_error());
    }
    return res;
}

} // namespace cyber::fleet
