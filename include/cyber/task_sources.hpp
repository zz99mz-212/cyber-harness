#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

/*
 * Typed task-source registry (Wave 3).
 *
 * The conductor's work does not come from one place: goals live in a TSV file
 * or a goals database, findings travel on the session bus, solved problems sit
 * in Universal Memory, the operator leaves questions in the inbox, the MAG
 * records architecture gaps, an operator prompt waits in a file and the native
 * gap ledger accumulates JSONL rows.  This registry reads every one of those
 * through a bounded, typed reader and returns one provenance-bearing stream.
 *
 * Location is per kind:
 *
 *   GoalsTsv        path to .cyber/goals.tsv
 *   GoalsDb         path to .cyber/goals.db (SQLite, `goals` table)
 *   SessionBus      path to the session-bus SQLite ledger (`bus_findings`)
 *   UniversalMemory path to the umem SQLite store (`solved_units`)
 *   Inbox           path to the operator-inbox SQLite database (`questions`)
 *   Mag             path to a serialized MacroArchGraph JSON document
 *   OperatorPrompt  path to a prompt text file
 *   GapLedger       path to a native gap ledger JSONL file
 *
 * Honesty rules:
 *   - a missing, unreadable or schema-less source is a typed
 *     `NODATA:<source-name>:<reason>` appended to `nodata`; it is never a
 *     silent empty result;
 *   - a bounded read that hits its cap records `truncated` the same way;
 *   - malformed rows/lines are counted and reported (`malformed-lines:<n>`),
 *     never fabricated into tasks;
 *   - `since_ns` filters on each row's own timestamp where the store has one
 *     (created/asked/updated ns).  File-shaped sources (TSV, prompt, MAG, gap
 *     ledger) have no intrinsic row time, so they use the file mtime; a row at
 *     exactly `since_ns` is included (`observed_ns >= since_ns`);
 *   - tasks are deduped by content SHA (normalized text) and emitted in a
 *     deterministic order, so two sources carrying the same task yield one.
 *
 * Dispatch exactly-once: TaskClaimLedger is the durable claim in front of the
 * dispatcher. A task id is claimed at most once across pulls, processes and
 * restarts, so the same task can never be dispatched twice.
 */

struct sqlite3;

namespace cyber::tasks {

enum class SourceKind {
    GoalsTsv = 0,
    GoalsDb,
    SessionBus,
    UniversalMemory,
    Inbox,
    Mag,
    OperatorPrompt,
    GapLedger,
    Count
};

/* Stable lowercase name used in ids, NODATA reasons and reports. */
const char* to_string(SourceKind kind) noexcept;

/* One configured place work can come from. `name` is the operator-visible
 * provenance label and must be unique within a registry. */
struct TaskSource {
    std::string name;
    std::string location;
    SourceKind kind = SourceKind::GoalsTsv;
    bool enabled = true;
};

/* One unit of work with its provenance. `id` is `<kind>:<native-row-id>`,
 * `sha256` is the content identity used for dedupe and `origin` is the
 * TaskSource name that produced the row. */
struct SourcedTask {
    std::string id;
    std::string text;
    std::string project;
    std::string origin;
    SourceKind kind = SourceKind::GoalsTsv;
    std::string sha256;
};

class TaskSourceRegistry {
public:
    /* Adds a source. Rejects an empty name/location, SourceKind::Count and a
     * duplicate name with a message in `err`. */
    bool add(TaskSource source, std::string* err = nullptr);

    /* Configured sources in insertion order. */
    std::vector<TaskSource> sources() const;

    /* Reads every enabled source. Per-source failures are appended to
     * `nodata` as `NODATA:<name>:<reason>`; `err` is cleared on success and is
     * only set for a registry-level failure. The returned tasks are deduped by
     * content SHA and sorted by (kind, id). */
    std::vector<SourcedTask> pull(uint64_t since_ns = 0,
                                  std::vector<std::string>* nodata = nullptr,
                                  std::string* err = nullptr) const;

private:
    std::vector<TaskSource> sources_;
};

/* Durable exactly-once claim for task ids. A task must be claimed before it is
 * dispatched: the first claim wins and every later claim - another pull, a
 * second process, a restart - returns false. The claim is committed in SQLite
 * with INSERT OR IGNORE on the id primary key, so a crash between dispatch and
 * completion cannot replay the task. */
class TaskClaimLedger {
public:
    TaskClaimLedger() = default;
    ~TaskClaimLedger();

    TaskClaimLedger(const TaskClaimLedger&)            = delete;
    TaskClaimLedger& operator=(const TaskClaimLedger&) = delete;

    bool open(const std::string& path, std::string& err);
    void close() noexcept;
    bool is_open() const noexcept { return db_ != nullptr; }

    /* Claims one id. True when this call created the claim, false when it was
     * already claimed. `err` is set only for a storage failure (or empty id). */
    bool claim(std::string_view id, std::string& err);

    /* Claims each task in order. Returns only the newly claimed tasks; ids
     * that were already claimed are appended to `skipped` as "claimed:<id>".
     * Stops at the first storage failure, leaving earlier claims committed. */
    std::vector<SourcedTask> claim(const std::vector<SourcedTask>& tasks,
                                   std::vector<std::string>* skipped = nullptr,
                                   std::string* err = nullptr);

    bool        is_claimed(std::string_view id) const;
    std::size_t size() const;

private:
    sqlite3* db_ = nullptr;
};

} // namespace cyber::tasks
