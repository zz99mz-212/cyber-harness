#include "cyber/setpoint_registry.hpp"

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/storage.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::control {

namespace {

constexpr std::array<std::string_view, kCvrCount> kCvrNames = {
    "wip_cap", "plasma_q", "seal_rate", "lead_time", "rss_mib",
    "vram_mib", "temp_c", "wal_mib", "explore_temp",
};

constexpr std::array<std::string_view, kBandCount> kBandNames = {
    "T0_TOKEN", "T1_TURN", "T2_SESSION", "T3_PROJECT", "T4_EVOLUTION",
};

constexpr std::array<std::string_view, 5> kLedgerStateNames = {
    "INIT", "CONVERGING", "CONVERGED", "DIVERGED", "ABORTED",
};

/* Shortest round-trip decimal; negative zero is normalized so a digest never
 * depends on the sign of a zero. */
std::string double_text(double value) {
    if (value == 0.0) {
        return "0";
    }
    char       buf[64];
    const auto result = std::to_chars(buf, buf + sizeof(buf), value);
    if (result.ec != std::errc{}) {
        return "nan";
    }
    return std::string(buf, result.ptr);
}

std::string sql_real(double value) {
    return std::isfinite(value) ? double_text(value) : std::string("NULL");
}

/* Single-quoted SQL text with embedded quotes doubled. A NUL byte cannot be
 * represented in SQLite text, so it is refused instead of truncated. */
std::optional<std::string> sql_text(std::string_view value) {
    if (value.find('\0') != std::string_view::npos) {
        return std::nullopt;
    }
    std::string out;
    out.reserve(value.size() + 2);
    out.push_back('\'');
    for (const char c : value) {
        if (c == '\'') {
            out.push_back('\'');
        }
        out.push_back(c);
    }
    out.push_back('\'');
    return out;
}

std::string with_cvr(std::string_view prefix, CvrId id) {
    std::string out(prefix);
    out += cvr_id_name(id);
    return out;
}

std::string join(const std::vector<std::string>& items) {
    std::string out;
    for (const auto& item : items) {
        if (!out.empty()) {
            out.push_back(',');
        }
        out += item;
    }
    return out;
}

std::string spec_digest(const SetpointSpec& spec) {
    std::ostringstream material;
    material << cvr_id_name(spec.id) << '|' << static_cast<unsigned>(spec.band) << '|'
             << spec.owner << '|' << double_text(spec.target) << '|'
             << double_text(spec.mde) << '|' << double_text(spec.deadband) << '|'
             << double_text(spec.hysteresis) << '|' << double_text(spec.min) << '|'
             << double_text(spec.max);
    return cyber::core::sha256_hex(material.str());
}

bool finite_in_band(double value, double lo, double hi) {
    return std::isfinite(value) && std::isfinite(lo) && std::isfinite(hi) &&
           lo < hi && value >= lo && value <= hi;
}

} // namespace

std::string_view band_name(Band band) noexcept {
    const size_t index = static_cast<size_t>(band);
    return index < kBandNames.size() ? kBandNames[index] : std::string_view("UNKNOWN_BAND");
}

bool band_from_ordinal(uint32_t ordinal, Band* out) noexcept {
    if (out == nullptr || ordinal >= static_cast<uint32_t>(Band::kCount)) {
        return false;
    }
    *out = static_cast<Band>(ordinal);
    return true;
}

std::string_view cvr_id_name(CvrId id) noexcept {
    if (!valid_cvr(id)) {
        return "invalid_cvr";
    }
    return kCvrNames[cvr_index(id)];
}

std::optional<CvrId> cvr_id_from_name(std::string_view name) noexcept {
    for (size_t i = 0; i < kCvrNames.size(); ++i) {
        if (kCvrNames[i] == name) {
            return static_cast<CvrId>(i + 1);
        }
    }
    return std::nullopt;
}

std::string_view setpoint_code_name(SetpointCode code) noexcept {
    switch (code) {
        case SetpointCode::kOk:              return "SETPOINT_OK";
        case SetpointCode::kDualOwner:       return "SETPOINT_DUAL_OWNER";
        case SetpointCode::kBandConflict:    return "SETPOINT_BAND_CONFLICT";
        case SetpointCode::kUnknownCvr:      return "SETPOINT_UNKNOWN_CVR";
        case SetpointCode::kInvalidSpec:     return "SETPOINT_INVALID_SPEC";
        case SetpointCode::kMutationUnsigned:return "SETPOINT_MUTATION_UNSIGNED";
        case SetpointCode::kNotDeclared:     return "SETPOINT_NOT_DECLARED";
        case SetpointCode::kNodata:          return "SETPOINT_NODATA";
    }
    return "SETPOINT_NODATA";
}

/* ============================================================================
 * SetpointRegistry
 * ============================================================================ */

SetpointDeclaration SetpointRegistry::declare(const SetpointSpec& spec) {
    SetpointDeclaration result;
    if (!valid_cvr(spec.id)) {
        result.code = SetpointCode::kUnknownCvr;
        result.reason = "SETPOINT_UNKNOWN_CVR:" +
                        std::to_string(static_cast<unsigned>(spec.id));
        return result;
    }
    if (static_cast<size_t>(spec.band) >= kBandCount) {
        result.code = SetpointCode::kInvalidSpec;
        result.reason = with_cvr("SETPOINT_INVALID_SPEC:band:", spec.id);
        return result;
    }
    if (spec.owner == 0) {
        result.code = SetpointCode::kInvalidSpec;
        result.reason = with_cvr("SETPOINT_INVALID_SPEC:owner-zero:", spec.id);
        return result;
    }
    if (!finite_in_band(spec.target, spec.min, spec.max) || !std::isfinite(spec.mde) ||
        spec.mde < 0.0 || !std::isfinite(spec.deadband) || spec.deadband < 0.0 ||
        !std::isfinite(spec.hysteresis) || spec.hysteresis < 0.0) {
        result.code = SetpointCode::kInvalidSpec;
        result.reason = with_cvr("SETPOINT_INVALID_SPEC:range-or-nonnegative:", spec.id);
        return result;
    }

    std::optional<Entry>& slot = entries_[cvr_index(spec.id)];
    if (slot.has_value()) {
        const SetpointSpec& existing = slot->spec;
        if (existing.owner != spec.owner) {
            result.code = SetpointCode::kDualOwner;
            result.reason = with_cvr("SETPOINT_DUAL_OWNER:", spec.id) +
                            ":existing_owner=" + std::to_string(existing.owner) +
                            ":new_owner=" + std::to_string(spec.owner);
            return result;
        }
        if (existing.band != spec.band) {
            result.code = SetpointCode::kBandConflict;
            result.reason = with_cvr("SETPOINT_BAND_CONFLICT:", spec.id) +
                            ":existing_band=" + std::string(band_name(existing.band)) +
                            ":new_band=" + std::string(band_name(spec.band));
            return result;
        }
    }

    Entry entry;
    if (slot.has_value()) {
        entry = std::move(*slot);
    }
    entry.spec = spec;
    entry.spec.spec_sha256 = spec_digest(spec);
    slot = std::move(entry);

    result.code = SetpointCode::kOk;
    result.accepted = true;
    result.reason = "SETPOINT_OK";
    return result;
}

const SetpointSpec* SetpointRegistry::get(CvrId id) const noexcept {
    if (!valid_cvr(id)) {
        return nullptr;
    }
    const auto& slot = entries_[cvr_index(id)];
    return slot.has_value() ? &slot->spec : nullptr;
}

const SetpointSpec* SetpointRegistry::get(std::string_view name) const noexcept {
    const std::optional<CvrId> id = cvr_id_from_name(name);
    return id.has_value() ? get(*id) : nullptr;
}

std::optional<double> SetpointRegistry::applied(CvrId id) const noexcept {
    if (!valid_cvr(id)) {
        return std::nullopt;
    }
    const auto& slot = entries_[cvr_index(id)];
    if (!slot.has_value() || !slot->have_applied) {
        return std::nullopt;
    }
    return slot->applied;
}

SetpointComputation SetpointRegistry::compute(CvrId id, double desired) {
    SetpointComputation out;
    out.desired = desired;
    if (!valid_cvr(id)) {
        out.code = SetpointCode::kUnknownCvr;
        out.reason = "SETPOINT_UNKNOWN_CVR";
        return out;
    }
    auto& slot = entries_[cvr_index(id)];
    if (!slot.has_value()) {
        out.code = SetpointCode::kNotDeclared;
        out.reason = with_cvr("NODATA:setpoint-not-declared:", id);
        return out;
    }
    Entry& entry = *slot;
    out.band = entry.spec.band;
    if (!std::isfinite(desired)) {
        out.code = SetpointCode::kNodata;
        out.reason = with_cvr("NODATA:setpoint-desired-nonfinite:", id);
        return out;
    }

    const double clamped = std::clamp(desired, entry.spec.min, entry.spec.max);
    out.clamped_desired = clamped;
    out.clamped = clamped != desired;

    if (!entry.have_applied) {
        entry.applied = clamped;
        entry.have_applied = true;
        out.ok = true;
        out.code = SetpointCode::kOk;
        out.applied = entry.applied;
        out.reason = "SETPOINT_OK:initial";
        return out;
    }

    const double delta = clamped - entry.applied;
    const double magnitude = std::abs(delta);
    const double move_threshold = entry.spec.deadband + entry.spec.hysteresis;
    if (magnitude <= entry.spec.deadband) {
        out.held = true;
    } else if (magnitude >= move_threshold) {
        entry.applied = clamped;
    } else {
        /* Between the deadband and the hysteresis release point: hold. */
        out.held = true;
    }

    out.ok = true;
    out.code = SetpointCode::kOk;
    out.applied = entry.applied;
    out.reason = out.held ? "SETPOINT_OK:held" : "SETPOINT_OK:moved";
    return out;
}

bool SetpointRegistry::update(CvrId id, double value, std::string_view mutation_receipt,
                              std::string* err) {
    const auto fail = [err](const std::string& reason) {
        if (err != nullptr) {
            *err = reason;
        }
        return false;
    };
    if (!valid_cvr(id)) {
        return fail("SETPOINT_UNKNOWN_CVR");
    }
    auto& slot = entries_[cvr_index(id)];
    if (!slot.has_value()) {
        return fail(with_cvr("SETPOINT_NOT_DECLARED:", id));
    }
    if (!std::isfinite(value)) {
        return fail(with_cvr("SETPOINT_INVALID_SPEC:target-nonfinite:", id));
    }
    const bool receipt_shaped =
        mutation_receipt.size() == 64 &&
        std::all_of(mutation_receipt.begin(), mutation_receipt.end(), [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        });
    if (!receipt_shaped) {
        return fail(with_cvr("SETPOINT_MUTATION_UNSIGNED:", id) +
                    ":receipt-not-64-lowercase-hex");
    }

    Entry& entry = *slot;
    entry.spec.target = std::clamp(value, entry.spec.min, entry.spec.max);
    entry.spec.spec_sha256 = spec_digest(entry.spec);
    entry.last_mutation_receipt = std::string(mutation_receipt);
    if (err != nullptr) {
        err->clear();
    }
    return true;
}

size_t SetpointRegistry::size() const noexcept {
    size_t count = 0;
    for (const auto& slot : entries_) {
        if (slot.has_value()) {
            ++count;
        }
    }
    return count;
}

std::vector<CvrId> SetpointRegistry::ids() const {
    std::vector<CvrId> out;
    out.reserve(size());
    for (size_t i = 0; i < entries_.size(); ++i) {
        if (entries_[i].has_value()) {
            out.push_back(static_cast<CvrId>(i + 1));
        }
    }
    return out;
}

std::string SetpointRegistry::digest() const {
    std::ostringstream material;
    for (const CvrId id : ids()) {
        const Entry& entry = *entries_[cvr_index(id)];
        material << cvr_id_name(id) << '|' << static_cast<unsigned>(entry.spec.band)
                 << '|' << entry.spec.owner << '|' << double_text(entry.spec.target)
                 << '|' << double_text(entry.spec.mde) << '|'
                 << double_text(entry.spec.deadband) << '|'
                 << double_text(entry.spec.hysteresis) << '|'
                 << double_text(entry.spec.min) << '|' << double_text(entry.spec.max)
                 << '|' << entry.spec.spec_sha256 << '|'
                 << (entry.have_applied ? double_text(entry.applied) : std::string("NODATA"))
                 << '|' << entry.last_mutation_receipt << '\n';
    }
    return cyber::core::sha256_hex(material.str());
}

/* ============================================================================
 * cvr_state persistence
 * ============================================================================ */

std::string_view cvr_ledger_state_name(CvrLedgerState state) noexcept {
    const size_t index = static_cast<size_t>(state);
    return index < kLedgerStateNames.size() ? kLedgerStateNames[index]
                                           : std::string_view("ABORTED");
}

std::vector<std::string> cvr_state_promoted_columns() {
    return {"band",       "owner",       "setpoint_f64", "mde_f64", "deadband_f64",
            "hysteresis_f64", "estimate_f64", "cov_f64",    "regime",  "spec_sha256"};
}

CvrStateSchema inspect_cvr_state_schema(sqlite3* db) {
    CvrStateSchema out;
    if (db == nullptr) {
        out.status = "NODATA:cvr-state-db-null";
        return out;
    }
    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* stmt = nullptr;
    const int rc = api.prepare_v2(db, "PRAGMA table_info(cvr_state);", -1, &stmt, nullptr);
    if (rc != SQLITE_OK || stmt == nullptr) {
        out.status = std::string("NODATA:cvr-state-table-info:") + api.errmsg(db);
        return out;
    }
    int step = api.step(stmt);
    while (step == SQLITE_ROW) {
        const unsigned char* name = api.column_text(stmt, 1);
        if (name != nullptr) {
            out.columns.emplace_back(reinterpret_cast<const char*>(name));
        }
        step = api.step(stmt);
    }
    api.finalize(stmt);
    if (out.columns.empty()) {
        out.status = "NODATA:cvr-state-table-absent";
        return out;
    }

    for (const std::string& promoted : cvr_state_promoted_columns()) {
        if (std::find(out.columns.begin(), out.columns.end(), promoted) ==
            out.columns.end()) {
            out.missing_promoted.push_back(promoted);
        }
    }
    out.version = out.missing_promoted.empty() ? 2 : 1;
    out.status = out.version == 2
                     ? "OK:cvr-state-promoted"
                     : "NODATA:cvr-state-columns-missing:" + join(out.missing_promoted);
    return out;
}

std::string cvr_state_migration_up_sql() {
    return "ALTER TABLE cvr_state ADD COLUMN band INTEGER;\n"
           "ALTER TABLE cvr_state ADD COLUMN owner INTEGER;\n"
           "ALTER TABLE cvr_state ADD COLUMN setpoint_f64 REAL;\n"
           "ALTER TABLE cvr_state ADD COLUMN mde_f64 REAL;\n"
           "ALTER TABLE cvr_state ADD COLUMN deadband_f64 REAL;\n"
           "ALTER TABLE cvr_state ADD COLUMN hysteresis_f64 REAL;\n"
           "ALTER TABLE cvr_state ADD COLUMN estimate_f64 REAL;\n"
           "ALTER TABLE cvr_state ADD COLUMN cov_f64 REAL;\n"
           "ALTER TABLE cvr_state ADD COLUMN regime INTEGER;\n"
           "ALTER TABLE cvr_state ADD COLUMN spec_sha256 TEXT;";
}

std::string cvr_state_migration_down_sql() {
    return "ALTER TABLE cvr_state DROP COLUMN spec_sha256;\n"
           "ALTER TABLE cvr_state DROP COLUMN regime;\n"
           "ALTER TABLE cvr_state DROP COLUMN cov_f64;\n"
           "ALTER TABLE cvr_state DROP COLUMN estimate_f64;\n"
           "ALTER TABLE cvr_state DROP COLUMN hysteresis_f64;\n"
           "ALTER TABLE cvr_state DROP COLUMN deadband_f64;\n"
           "ALTER TABLE cvr_state DROP COLUMN mde_f64;\n"
           "ALTER TABLE cvr_state DROP COLUMN setpoint_f64;\n"
           "ALTER TABLE cvr_state DROP COLUMN owner;\n"
           "ALTER TABLE cvr_state DROP COLUMN band;";
}

namespace {

bool validate_cvr_state_row(const CvrStateRow& row, std::string* err) {
    const auto fail = [err](const std::string& reason) {
        if (err != nullptr) {
            *err = reason;
        }
        return false;
    };
    if (!valid_cvr(row.id)) {
        return fail("SETPOINT_UNKNOWN_CVR");
    }
    if (row.task_id.empty()) {
        return fail("SETPOINT_INVALID_TASK_ID:empty");
    }
    if (row.task_id.find('\0') != std::string::npos ||
        row.spec_sha256.find('\0') != std::string::npos) {
        return fail("SETPOINT_INVALID_ROW:unrepresentable-text");
    }
    if (!std::isfinite(row.residual_f64) || !std::isfinite(row.setpoint_f64) ||
        !std::isfinite(row.mde_f64) || !std::isfinite(row.deadband_f64) ||
        !std::isfinite(row.hysteresis_f64) || !std::isfinite(row.estimate_f64) ||
        !std::isfinite(row.cov_f64)) {
        return fail("SETPOINT_INVALID_ROW:nonfinite");
    }
    if (static_cast<size_t>(row.band) >= kBandCount) {
        return fail("SETPOINT_INVALID_ROW:band");
    }
    if (err != nullptr) {
        err->clear();
    }
    return true;
}

} // namespace

std::optional<CvrStateSql> build_cvr_state_upsert_sql(const CvrStateSchema& schema,
                                                      const CvrStateRow& row,
                                                      std::string* err) {
    if (!validate_cvr_state_row(row, err)) {
        return std::nullopt;
    }
    if (schema.version == 0) {
        if (err != nullptr) {
            *err = schema.status;
        }
        return std::nullopt;
    }

    const std::optional<std::string> task = sql_text(row.task_id);
    const std::optional<std::string> cvr = sql_text(cvr_id_name(row.id));
    const std::optional<std::string> state = sql_text(cvr_ledger_state_name(row.state));
    const std::optional<std::string> spec = sql_text(row.spec_sha256);
    if (!task.has_value() || !cvr.has_value() || !state.has_value() ||
        !spec.has_value()) {
        if (err != nullptr) {
            *err = "SETPOINT_INVALID_ROW:unrepresentable-text";
        }
        return std::nullopt;
    }

    struct Column {
        const char* name;
        std::string value;
    };
    std::vector<Column> columns = {
        {"cvr_id", *cvr},
        {"task_id", *task},
        {"cycle_index", std::to_string(static_cast<unsigned>(row.band))},
        {"state", *state},
        {"residual_f64", sql_real(row.residual_f64)},
        {"updated_ns", std::to_string(row.updated_ns)},
    };
    const auto has_column = [&schema](const char* name) {
        return std::find(schema.columns.begin(), schema.columns.end(), name) !=
               schema.columns.end();
    };
    const auto push = [&columns, &has_column](const char* name, std::string value) {
        if (has_column(name)) {
            columns.push_back(Column{name, std::move(value)});
        }
    };
    push("band", std::to_string(static_cast<unsigned>(row.band)));
    push("owner", std::to_string(row.owner));
    push("setpoint_f64", sql_real(row.setpoint_f64));
    push("mde_f64", sql_real(row.mde_f64));
    push("deadband_f64", sql_real(row.deadband_f64));
    push("hysteresis_f64", sql_real(row.hysteresis_f64));
    push("estimate_f64", sql_real(row.estimate_f64));
    push("cov_f64", sql_real(row.cov_f64));
    push("regime", std::to_string(row.regime));
    push("spec_sha256", *spec);

    CvrStateSql out;
    std::string names;
    std::string values;
    std::string updates;
    for (const Column& column : columns) {
        if (!names.empty()) {
            names += ',';
            values += ',';
        }
        names += column.name;
        values += column.value;
        if (std::string_view(column.name) != "cvr_id") {
            if (!updates.empty()) {
                updates += ',';
            }
            updates += std::string(column.name) + "=excluded." + column.name;
        }
        out.columns.emplace_back(column.name);
    }
    out.sql = "INSERT INTO cvr_state (" + names + ") VALUES (" + values +
              ") ON CONFLICT(cvr_id) DO UPDATE SET " + updates + ";";
    return out;
}

CvrStatePersist persist_cvr_state(cyber::storage::AsyncWalWriter& writer,
                                  const CvrStateRow& row) {
    CvrStatePersist out;

    cyber::storage::ReadOnlyConnection reader = writer.open_reader();
    const CvrStateSchema schema = inspect_cvr_state_schema(reader.raw());
    const std::optional<CvrStateSql> built =
        build_cvr_state_upsert_sql(schema, row, &out.error);
    if (!built.has_value()) {
        return out;
    }

    const cyber::storage::WriteResult write = writer.exec_sync(built->sql);
    if (!write.ok()) {
        out.error = "RED:cvr-state-write:" + write.error;
        return out;
    }
    out.wrote_legacy_row = true;
    out.wrote_full_ledger = schema.missing_promoted.empty();
    if (!out.wrote_full_ledger) {
        out.nodata = schema.status;
    }
    out.columns_written = built->columns;
    return out;
}

CvrStateLoad load_cvr_state(cyber::storage::AsyncWalWriter& writer, CvrId id) {
    CvrStateLoad out;
    if (!valid_cvr(id)) {
        out.error = "SETPOINT_UNKNOWN_CVR";
        return out;
    }
    cyber::storage::ReadOnlyConnection reader = writer.open_reader();
    const CvrStateSchema schema = inspect_cvr_state_schema(reader.raw());
    if (schema.version == 0) {
        out.error = schema.status;
        return out;
    }

    const std::string columns = [&schema]() {
        std::string out;
        for (const std::string& name : schema.columns) {
            if (!out.empty()) {
                out += ',';
            }
            out += name;
        }
        return out;
    }();
    const std::optional<std::string> key = sql_text(cvr_id_name(id));
    if (!key.has_value()) {
        out.error = "SETPOINT_INVALID_ROW:unrepresentable-text";
        return out;
    }
    const std::string sql =
        "SELECT " + columns + " FROM cvr_state WHERE cvr_id=" + *key + " LIMIT 1;";
    std::vector<std::vector<std::string>> rows;
    std::string query_err;
    if (reader.query_rows(sql, rows, &query_err) != SQLITE_OK) {
        out.error = "RED:cvr-state-read:" + query_err;
        return out;
    }
    if (rows.empty()) {
        out.nodata = "NODATA:cvr-state-row-absent";
        return out;
    }
    if (rows.front().size() != schema.columns.size()) {
        out.error = "RED:cvr-state-row-shape";
        return out;
    }

    const auto find = [&schema](std::string_view name) -> size_t {
        const auto it = std::find(schema.columns.begin(), schema.columns.end(), name);
        return it == schema.columns.end() ? schema.columns.size()
                                          : static_cast<size_t>(it - schema.columns.begin());
    };
    const auto text_at = [&rows](size_t index) -> std::string {
        return index < rows.front().size() ? rows.front()[index] : std::string();
    };
    const auto real_at = [&text_at](size_t index) -> double {
        const std::string text = text_at(index);
        if (text.empty() || text == "NULL") {
            return 0.0;
        }
        return std::strtod(text.c_str(), nullptr);
    };
    const auto int_at = [&text_at](size_t index) -> int64_t {
        const std::string text = text_at(index);
        if (text.empty() || text == "NULL") {
            return 0;
        }
        return std::strtoll(text.c_str(), nullptr, 10);
    };

    CvrStateRow row;
    row.id = id;
    const std::optional<CvrId> stored_id = cvr_id_from_name(text_at(find("cvr_id")));
    if (stored_id.has_value()) {
        row.id = *stored_id;
    }
    row.task_id = text_at(find("task_id"));
    Band band = Band::T0_TOKEN;
    if (band_from_ordinal(static_cast<uint32_t>(int_at(find("cycle_index"))), &band)) {
        row.band = band;
    }
    const std::string state = text_at(find("state"));
    for (size_t i = 0; i < kLedgerStateNames.size(); ++i) {
        if (kLedgerStateNames[i] == state) {
            row.state = static_cast<CvrLedgerState>(i);
            break;
        }
    }
    row.residual_f64 = real_at(find("residual_f64"));
    row.updated_ns = static_cast<uint64_t>(int_at(find("updated_ns")));
    if (find("band") < schema.columns.size()) {
        row.band = static_cast<Band>(int_at(find("band")));
    }
    row.owner = static_cast<uint32_t>(int_at(find("owner")));
    row.setpoint_f64 = real_at(find("setpoint_f64"));
    row.mde_f64 = real_at(find("mde_f64"));
    row.deadband_f64 = real_at(find("deadband_f64"));
    row.hysteresis_f64 = real_at(find("hysteresis_f64"));
    row.estimate_f64 = real_at(find("estimate_f64"));
    row.cov_f64 = real_at(find("cov_f64"));
    row.regime = static_cast<uint32_t>(int_at(find("regime")));
    row.spec_sha256 = text_at(find("spec_sha256"));
    if (!schema.missing_promoted.empty()) {
        out.nodata = schema.status;
    }
    out.row = std::move(row);
    return out;
}

} // namespace cyber::control
