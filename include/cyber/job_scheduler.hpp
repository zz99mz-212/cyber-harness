#pragma once

/*
 * Wave 3: job scheduler.
 *
 * A cron-like scheduler for harness jobs. Two pieces:
 *
 *   1. next_run_after(cron, from_ns) - a PURE function. Given a 5-field cron
 *      expression (or "@every <duration>") and a nanosecond timestamp, it
 *      returns the next fire time strictly after from_ns, or 0 when the
 *      expression can never fire. No clock, no sleeping, no state.
 *
 *   2. JobScheduler - persistent jobs in SQLite. It decides WHICH jobs are due
 *      at a given instant (due(now)), records runs (mark_run), and guards
 *      against overlapping runs of the same job in this process. It never
 *      sleeps and never executes a command: the caller runs the job.
 *
 * Cron grammar (5 fields: minute hour day-of-month month day-of-week):
 *
 *   field      := item ("," item)*
 *   item       := "*" [ "/" step ]
 *               | number [ "/" step ]
 *               | number "-" number [ "/" step ]
 *
 * Ranges are inclusive. A bare number with a step means "from number to the
 * field maximum". Ranges: minute 0-59, hour 0-23, day-of-month 1-31, month
 * 1-12, day-of-week 0-7 (both 0 and 7 are Sunday). Steps must be positive.
 *
 * Day matching follows the classic Vixie rule: when BOTH day-of-month and
 * day-of-week are restricted (neither field is exactly "*"), a day matches if
 * EITHER matches; otherwise the restricted field (or both wildcards) decides.
 *
 * Time zone: fields are evaluated in UTC. A nanosecond epoch timestamp carries
 * no zone, so interpreting it as UTC is the only honest, deterministic choice;
 * local-time scheduling would need the host's zone database and would make the
 * pure function non-deterministic across hosts.
 *
 * "@every <duration>" accepts a Go-style duration ("90s", "5m", "2h", "1d",
 * compound "1h30m", units ns/us/ms/s/m/h/d) and fires exactly duration after
 * from_ns. It is not aligned to a wall clock.
 */

#include <cstddef>
#include <cstdint>
#include <functional>
#include <set>
#include <string>
#include <vector>

struct sqlite3;

namespace cyber::control {

struct Job {
    std::string id;
    std::string name;
    std::string cron; /* "m h dom mon dow" or "@every <duration>" */
    std::string command;
    bool        enabled     = true;
    uint64_t    last_run_ns = 0;
    uint64_t    next_run_ns = 0;
    int         runs        = 0;
};

/* True when the expression parses. */
bool valid_cron(const std::string& cron);

/* Smallest fire time strictly after from_ns, or 0 when invalid / never. */
uint64_t next_run_after(const std::string& cron, uint64_t from_ns);

class JobScheduler {
public:
    JobScheduler() = default;
    ~JobScheduler();

    JobScheduler(const JobScheduler&)            = delete;
    JobScheduler& operator=(const JobScheduler&) = delete;

    bool open(const std::string& path, std::string& err);
    bool open_readonly(const std::string& path, std::string& err);

    bool is_open() const noexcept { return db_ != nullptr; }
    bool is_readonly() const noexcept { return readonly_; }
    void close() noexcept;

    /* Adds a job. An empty id is generated from (name, cron, command). When
     * next_run_ns is 0 it is computed from last_run_ns (or now_ns). Returns the
     * stored id, empty on error (invalid cron, duplicate id, ...). */
    std::string add(Job job, uint64_t now_ns, std::string& err);

    bool remove(const std::string& id, std::string& err);
    bool enable(const std::string& id, std::string& err);
    bool disable(const std::string& id, std::string& err);
    bool set_enabled(const std::string& id, bool enabled, std::string& err);

    /* Enabled jobs with a non-zero next_run_ns <= now_ns that are not running
     * in this process, ordered by (next_run_ns, id). */
    std::vector<Job> due(uint64_t now_ns) const;

    /* Starts a run. Refuses with "job-overlap:<id>" when the job is already
     * running in this process (the overlap guard). On success it increments
     * runs, sets last_run_ns = now_ns and advances next_run_ns. The guard is
     * released by end_run(). */
    bool mark_run(const std::string& id, uint64_t now_ns, std::string& err);
    bool end_run(const std::string& id);
    bool is_running(const std::string& id) const;

    bool get(const std::string& id, Job& out) const;
    std::vector<Job> all() const;
    std::size_t size() const;

private:
    sqlite3*             db_       = nullptr;
    bool                 readonly_ = false;
    std::set<std::string> running_; /* process-local overlap guard */
};

/* The caller's job body: true on success, false with a typed err. It runs
 * between mark_run() and end_run(). */
using JobExecutor = std::function<bool(const Job& job, std::string& err)>;

/* Optional detail from one tick. `overdue_jobs` names due jobs whose next run
 * was already in the past when the tick started ("overdue:<id>:<lateness_ns>");
 * they still run - being late is reported, never a reason to drop them. */
struct TickReport {
    std::size_t              ran     = 0;
    std::size_t              failed  = 0;
    std::size_t              overdue = 0;
    std::vector<std::string> overdue_jobs;
    std::vector<std::string> failures;
};

/* One scheduler tick, shared by every host loop (the engineering pool idle
 * loop, the daemon). due() is an indexed range scan, so a tick with nothing
 * due is cheap. For each due job the overlap guard is taken, the executor
 * runs, and the guard is always released - even when the executor fails. A
 * failure never stops the tick. Returns the number of jobs that ran cleanly;
 * `failures` (when non-null) receives "mark:<id>:<err>" / "run:<id>:<err>".
 * `report` (when non-null) receives the same failures plus the overdue record. */
std::size_t job_scheduler_tick(JobScheduler& scheduler, uint64_t now_ns,
                              const JobExecutor& execute,
                              std::vector<std::string>* failures = nullptr,
                              TickReport* report = nullptr);

} // namespace cyber::control
