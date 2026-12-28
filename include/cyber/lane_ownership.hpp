#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

/*
 * Lane ownership control plane (Wave 3, CTL-07 shape; Plan 30 §2.1.1/§8.4 L3.3).
 *
 * A lane is a named claim over a set of paths by one owner, carrying a 5-mode
 * AST lock. Claims are durable in SQLite:
 *
 *   lanes(id PK, owner, purpose, priority, claimed_ns, active, released_ns, lock_mode)
 *   lane_paths(lane_id, path, ordinal)
 *   lane_reservations(lane_id PK, owner, mode, priority, at_ns)   -- priority fences
 *   lane_reservation_paths(lane_id, path, ordinal)
 *   lane_waits(waiter PK, blocker, mode, priority, at_ns)          -- wait-for graph
 *   lane_ledger(seq PK AUTOINCREMENT, lane_id, action, owner, paths, at_ns, detail)
 *
 * Two active lanes may never overlap *incompatibly*: a path is shared only when
 * both lanes' AST lock modes are compatible (S-SIG + X-BODY run together, X is
 * mutually exclusive). Overlap is component-wise - `src/control` conflicts with
 * `src/control/x.cpp` but not with `src/controller`. A refused claim names the
 * conflicting paths, their owners and lanes, and is itself recorded in the
 * ledger with a typed reason.
 *
 * Priority reservation fences keep a stream of shared readers from starving an
 * exclusive macro-refactor: a reservation with priority >= a claimant's blocks
 * that claimant on overlapping incompatible paths; a strictly higher priority
 * claimant may barge. Wait-for edges are recorded explicitly and an O(V+E)
 * cycle search turns a would-be deadlock into a typed refusal, never a hang.
 *
 * The ledger is append-only, enforced by SQLite triggers: a released or
 * steered lane keeps its full history.
 *
 * Threading: one LaneControl owns one SQLite connection and is not internally
 * synchronized. Concurrent lanes use one LaneControl per thread over the same
 * database file (SQLite WAL serializes the writers).
 *
 * Only the database (and SQLite's own WAL sidecars) is ever written.
 */

namespace cyber::lanes {

/* 5-mode hierarchical AST/symbol lock (Plan 30 §2.1.1). */
enum class AstLockMode : uint8_t {
    IX = 0,     /* intent-exclusive on the enclosing file/namespace */
    S_READ = 1, /* shared body + signature read */
    S_SIG = 2,  /* shared signature/declaration read (compatible with X_BODY) */
    X_BODY = 3, /* exclusive implementation-body write (compatible with S_SIG) */
    X = 4       /* exclusive declaration + body + structural write */
};

inline constexpr std::size_t kAstLockModeCount = 5;

/* O(1) 5x5 compatibility bitmask: bit j of row i set => mode i is compatible
 * with mode j. Symmetric by construction (asserted in the tests). */
inline constexpr uint8_t kAstLockCompat[kAstLockModeCount] = {
    /* IX     */ (1u << 0) | (1u << 1) | (1u << 2) | (1u << 3),
    /* S_READ */ (1u << 0) | (1u << 1) | (1u << 2),
    /* S_SIG  */ (1u << 0) | (1u << 1) | (1u << 2) | (1u << 3), /* + X_BODY */
    /* X_BODY */ (1u << 0) | (1u << 2),                         /* IX & S_SIG */
    /* X      */ 0u                                            /* exclusive */
};

constexpr bool ast_locks_compatible(AstLockMode a, AstLockMode b) noexcept {
    return (kAstLockCompat[static_cast<uint8_t>(a)] & (1u << static_cast<uint8_t>(b))) != 0;
}

/* "IX" | "S-READ" | "S-SIG" | "X-BODY" | "X" (a '_' is accepted for '-'). */
const char* ast_lock_mode_name(AstLockMode mode) noexcept;
std::optional<AstLockMode> parse_ast_lock_mode(std::string_view name) noexcept;

struct Lane {
    std::string              id;
    std::string              owner;
    std::string              purpose;
    std::vector<std::string> paths;
    uint64_t                 claimed_ns = 0;
    int                      priority = 0;
    AstLockMode              lock_mode = AstLockMode::X; /* legacy default: full exclusive */
};

struct ClaimResult {
    bool                     granted = false;
    Lane                     lane;
    std::vector<std::string> conflicts;       /* owned paths that collide */
    std::vector<std::string> conflict_owners; /* owner of each conflicting path */
    std::vector<std::string> conflict_lanes;  /* lane id of each conflicting path */
    std::string              reason;          /* typed refusal token or "granted" */
    std::vector<std::string> wait_cycle;      /* non-empty when reason == "deadlock" */
};

struct LedgerEntry {
    uint64_t    seq = 0;
    std::string lane_id;
    std::string action; /* claim | claim-refused | reclaim | release | steer | reserve | reserve-cancel */
    std::string owner;
    std::string paths;  /* comma-joined normalized paths */
    uint64_t    at_ns = 0;
    std::string detail;
};

/* One AST lock request: a lane claiming paths in a mode at a priority. */
struct AstLockRequest {
    std::string              lane_id;
    std::string              owner;
    std::string              purpose;
    std::vector<std::string> paths;
    AstLockMode              mode = AstLockMode::X;
    int                      priority = 0;
};

struct WaitResult {
    bool                     deadlock = false;
    std::vector<std::string> cycle; /* node list, first == last, when deadlock */
    std::string              reason;
};

/* Lexical path normalization: collapse repeated separators, drop `.` and
 * empty components, resolve `..` where possible, strip a trailing slash. It
 * never touches the filesystem. */
std::string normalize_path(std::string_view path);

/* True when the two normalized paths are equal or one is a directory prefix
 * of the other at a component boundary. */
bool paths_overlap(std::string_view a, std::string_view b);

class LaneControl {
public:
    explicit LaneControl(const std::string& db_path);
    ~LaneControl();

    LaneControl(const LaneControl&) = delete;
    LaneControl& operator=(const LaneControl&) = delete;
    LaneControl(LaneControl&&) noexcept;
    LaneControl& operator=(LaneControl&&) noexcept;

    bool is_open() const;
    const std::string& path() const noexcept;

    /* Grants the claim when no active lane overlaps any path in an
     * incompatible mode (and no higher-or-equal priority reservation fences
     * it); otherwise refuses with a typed reason:
     *   "granted" | "overlap" | "reservation-fence" | "lane-exists" |
     *   "empty-lane-id" | "empty-owner" | "no-paths".
     * An existing id (active lane) is refused with "lane-exists". */
    ClaimResult claim(std::string_view lane_id,
                      std::string_view owner,
                      std::string_view purpose,
                      const std::vector<std::string>& paths,
                      int priority = 0,
                      AstLockMode mode = AstLockMode::X);

    /* Bounded blocking claim. timeout_ns == 0 makes exactly one attempt.
     * Otherwise retries every few milliseconds, recording a wait-for edge
     * against the blocking lane each round; a wait-for cycle returns
     * reason "deadlock" with the cycle, and expiry returns "timeout". */
    ClaimResult acquire_wait(const AstLockRequest& request,
                             uint64_t timeout_ns = 0);

    /* Registers (or replaces) a priority reservation fence for a future lane.
     * Recorded in the ledger as "reserve". */
    bool reserve(const AstLockRequest& request);
    bool cancel_reservation(std::string_view lane_id);
    std::optional<Lane> reservation(std::string_view lane_id) const;

    /* Records waiter -> blocker in the wait-for graph and runs the O(V+E)
     * cycle search. Edges stay until clear_wait(); a detected cycle is
     * reported, never waited on. */
    WaitResult register_wait(std::string_view waiter, std::string_view blocker);
    bool clear_wait(std::string_view waiter);

    /* First wait-for cycle as a node list (first == last), empty when acyclic. */
    std::vector<std::string> wait_cycle() const;

    /* Deactivates an active lane; the row and its ledger stay. */
    bool release(std::string_view lane_id);

    /* Reassigns owner and priority of an active lane; recorded in the ledger. */
    bool steer(std::string_view lane_id, std::string_view new_owner, int priority);

    /* Path -> owning active lane, if any. */
    std::optional<Lane> check(std::string_view path) const;

    std::optional<Lane> get(std::string_view lane_id) const; /* active only */

    /* Active lanes ordered by priority (desc), claimed_ns (asc), id (asc). */
    std::vector<Lane> active() const;

    /* Full history, oldest first. */
    std::vector<LedgerEntry> ledger() const;

    /* SHA-256 over the ledger rows in seq order as length-prefixed fields. */
    std::string ledger_receipt() const;

    static const char* schema_sql() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace cyber::lanes
