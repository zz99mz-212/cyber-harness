#pragma once

/*
 * setpoint_registry.hpp - Plan 12 CP2: typed setpoints, single ownership,
 * band/deadband/hysteresis and the cvr_state persistence seam.
 *
 * Ownership. A setpoint is identified by CvrId and owned by exactly one
 * (band, owner) pair. A second declaration for the same CvrId from a different
 * owner is refused with the typed code SETPOINT_DUAL_OWNER; the same owner
 * declaring the same CvrId from a different band is refused with
 * SETPOINT_BAND_CONFLICT. Re-declaring with the same owner and band refreshes
 * the specification (idempotent).
 *
 * Setpoint computation. compute() clamps the desired value into the declared
 * [min,max] band and then applies deadband + hysteresis against the last
 * applied value:
 *   - no previous value            -> applied = clamp(desired)
 *   - |desired - applied| <= deadband -> hold (deadband)
 *   - a move needs |desired - applied| >= deadband + hysteresis (hysteresis)
 * so a signal dithering inside the deadband never flaps the actuator.
 *
 * Persistence. The shipped canonical schema has cvr_state as a six-column
 * DDL-only table (cvr_id, task_id, cycle_index, state, residual_f64,
 * updated_ns); it has no insert API and no Plan-12 setpoint/belief columns.
 * persist_cvr_state() therefore writes through the existing generic
 * AsyncWalWriter::exec_sync() SQL path (no wal_engine edit) and maps:
 *   cvr_id       <- canonical CvrId name
 *   task_id      <- caller task (the table has a NOT NULL FK to tasks)
 *   cycle_index  <- Band ordinal (T0..T4)
 *   state        <- INIT|CONVERGING|CONVERGED|DIVERGED|ABORTED
 *   residual_f64 <- setpoint residual (desired - applied)
 *   updated_ns   <- caller timestamp
 * When the Plan-12 promoted columns (band, owner, setpoint_f64, mde_f64,
 * deadband_f64, hysteresis_f64, estimate_f64, cov_f64, regime, spec_sha256)
 * are absent, the legacy row is still written and the result carries
 * NODATA:cvr-state-columns-missing:<list> - never a silent drop.
 *
 * Migration. cvr_state_migration_up_sql()/down_sql() are the reversible
 * ALTER TABLE plan. wal_engine's canonical migration registry schedules them
 * as migration 2 (cvr_state_setpoint_ledger): the registry owns when, this
 * file owns the SQL. inspect_cvr_state_schema() reports the exact version.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct sqlite3;

namespace cyber::storage {
class AsyncWalWriter;
} // namespace cyber::storage

namespace cyber::control {

/* ============================================================================
 * 1. Bands, setpoint variables and declarations
 * ============================================================================ */

enum class Band : uint8_t {
    T0_TOKEN = 0,
    T1_TURN,
    T2_SESSION,
    T3_PROJECT,
    T4_EVOLUTION,
    kCount
};

inline constexpr size_t kBandCount = static_cast<size_t>(Band::kCount);

std::string_view band_name(Band band) noexcept;
bool             band_from_ordinal(uint32_t ordinal, Band* out) noexcept;

/* CP2 setpoint vocabulary (Plan 12 §4/§7). kMaxCvr is a sentinel, not a
 * setpoint; kCvrCount is the number of real ids. */
enum class CvrId : uint16_t {
    kWipCap = 1,
    kPlasmaQ,
    kSealRate,
    kLeadTime,
    kRssMib,
    kVramMib,
    kTempC,
    kWalMib,
    kExploreTemp,
    kMaxCvr
};

inline constexpr size_t kCvrCount = static_cast<size_t>(CvrId::kMaxCvr);

constexpr bool valid_cvr(CvrId id) noexcept {
    return static_cast<uint16_t>(id) >= 1 &&
           static_cast<uint16_t>(id) < static_cast<uint16_t>(CvrId::kMaxCvr);
}
constexpr size_t cvr_index(CvrId id) noexcept { return static_cast<size_t>(id) - 1; }

std::string_view     cvr_id_name(CvrId id) noexcept;
std::optional<CvrId> cvr_id_from_name(std::string_view name) noexcept;

enum class SetpointCode : uint8_t {
    kOk = 0,
    kDualOwner,
    kBandConflict,
    kUnknownCvr,
    kInvalidSpec,
    kMutationUnsigned,
    kNotDeclared,
    kNodata
};

std::string_view setpoint_code_name(SetpointCode code) noexcept;

struct SetpointSpec {
    CvrId    id{};
    Band     band{};
    uint32_t owner = 0; /* 0 is "unowned" and is refused */
    double   target = 0.0;
    double   mde = 0.0;
    double   deadband = 0.0;
    double   hysteresis = 0.0;
    double   min = 0.0;
    double   max = 0.0;
    /* Filled by SetpointRegistry::declare()/update() from the fields above. */
    std::string spec_sha256;
};

struct SetpointDeclaration {
    SetpointCode code = SetpointCode::kInvalidSpec;
    bool         accepted = false;
    std::string  reason; /* stable typed code, e.g. SETPOINT_DUAL_OWNER:... */
};

struct SetpointComputation {
    SetpointCode code = SetpointCode::kNotDeclared;
    bool         ok = false;
    bool         clamped = false;
    bool         held = false; /* deadband/hysteresis held the previous value */
    double       desired = 0.0;
    double       clamped_desired = 0.0;
    double       applied = 0.0;
    Band         band{};
    std::string  reason;
};

class SetpointRegistry {
public:
    SetpointRegistry() = default;

    /* Declare a setpoint. Same (band, owner) re-declares idempotently; a
     * different owner is kDualOwner and a different band is kBandConflict. */
    SetpointDeclaration declare(const SetpointSpec& spec);

    const SetpointSpec* get(CvrId id) const noexcept;
    const SetpointSpec* get(std::string_view name) const noexcept;
    std::optional<double> applied(CvrId id) const noexcept;

    /* Clamp + deadband + hysteresis. Mutates the held value of `id`. */
    SetpointComputation compute(CvrId id, double desired);

    /* Change the target. Requires a 64-hex mutation receipt; the receipt is
     * recorded in the registry digest (its signature is not checked here -
     * Plan 07/11 own signing). */
    bool update(CvrId id, double value, std::string_view mutation_receipt,
                std::string* err = nullptr);

    size_t             size() const noexcept;
    std::vector<CvrId> ids() const; /* ascending, deterministic */
    std::string        digest() const;

private:
    struct Entry {
        SetpointSpec spec;
        double       applied = 0.0;
        bool         have_applied = false;
        std::string  last_mutation_receipt;
    };

    std::array<std::optional<Entry>, kCvrCount> entries_{};
};

/* ============================================================================
 * 2. cvr_state persistence seam (legacy 6-column table -> promoted ledger)
 * ============================================================================ */

enum class CvrLedgerState : uint8_t {
    kInit = 0,
    kConverging,
    kConverged,
    kDiverged,
    kAborted
};

std::string_view cvr_ledger_state_name(CvrLedgerState state) noexcept;

struct CvrStateRow {
    CvrId           id{};
    std::string     task_id;
    Band            band{};
    CvrLedgerState  state = CvrLedgerState::kInit;
    uint32_t        owner = 0;
    double          residual_f64 = 0.0;
    double          setpoint_f64 = 0.0;
    double          mde_f64 = 0.0;
    double          deadband_f64 = 0.0;
    double          hysteresis_f64 = 0.0;
    double          estimate_f64 = 0.0;
    double          cov_f64 = 0.0;
    uint32_t        regime = 0;
    std::string     spec_sha256;
    uint64_t        updated_ns = 0;
};

struct CvrStateSchema {
    /* 0 = table absent, 1 = legacy six columns, 2 = promoted Plan-12 ledger. */
    int                      version = 0;
    std::vector<std::string> columns;
    std::vector<std::string> missing_promoted;
    std::string              status; /* OK:... or NODATA:... */
};

std::vector<std::string> cvr_state_promoted_columns();
CvrStateSchema          inspect_cvr_state_schema(sqlite3* db);

/* Reversible ALTER TABLE plan. Not registered in wal_engine's canonical list. */
std::string cvr_state_migration_up_sql();
std::string cvr_state_migration_down_sql();

struct CvrStatePersist {
    bool                     wrote_legacy_row = false;
    bool                     wrote_full_ledger = false;
    std::string              error;  /* typed on failure */
    std::string              nodata; /* NODATA:... when only the legacy row fit */
    std::vector<std::string> columns_written;
};

/* Pure SQL builder for the cvr_state upsert. Writes every column the schema
 * actually has; `columns` names them in order. Returns nullopt with a typed
 * error for an invalid row or an absent table. This is the seam a test can
 * exercise against a plain SQLite connection when the pinned SQLite runtime
 * needed by AsyncWalWriter is not available. */
struct CvrStateSql {
    std::string              sql;
    std::vector<std::string> columns;
};

std::optional<CvrStateSql> build_cvr_state_upsert_sql(const CvrStateSchema& schema,
                                                      const CvrStateRow& row,
                                                      std::string* err = nullptr);

CvrStatePersist persist_cvr_state(cyber::storage::AsyncWalWriter& writer,
                                  const CvrStateRow& row);

struct CvrStateLoad {
    std::optional<CvrStateRow> row;
    std::string                nodata; /* NODATA:... when promoted columns were absent */
    std::string                error;  /* typed RED/... on failure */
};

CvrStateLoad load_cvr_state(cyber::storage::AsyncWalWriter& writer, CvrId id);

} // namespace cyber::control
