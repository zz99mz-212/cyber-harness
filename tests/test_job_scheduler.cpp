#include "cyber/job_scheduler.hpp"

#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::control;

namespace {

int g_tests_passed = 0;
int g_tests_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)    \
                      << "\n";                                                        \
            ++g_tests_failed;                                                         \
            return false;                                                             \
        }                                                                             \
    } while (0)

fs::path scratch_dir() {
    static int counter = 0;
    std::error_code ec;
    fs::path base = "/tmp/opencode";
    if (!fs::is_directory(base, ec)) base = fs::temp_directory_path();
    const fs::path dir = base / ("cyber_jobs_test_" + std::to_string(::getpid()) + "_" +
                                std::to_string(++counter));
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

/* Proleptic Gregorian helpers (mirrors the documented UTC choice). */
int64_t days_from_civil(int y, unsigned m, unsigned d) {
    y -= (m <= 2) ? 1 : 0;
    const int64_t  era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

uint64_t utc_ns(int y, unsigned mo, unsigned d, unsigned h, unsigned mi, unsigned s = 0) {
    const uint64_t days = static_cast<uint64_t>(days_from_civil(y, mo, d));
    return ((days * 86400ULL + h * 3600ULL + mi * 60ULL + s) * 1000000000ULL);
}

void civil_from_days(int64_t z, int& year, unsigned& month, unsigned& day) {
    z += 719468;
    const int64_t  era = (z >= 0 ? z : z - 146096) / 146097;
    const unsigned doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const int      y   = static_cast<int>(yoe) + static_cast<int>(era) * 400;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp  = (5 * doy + 2) / 153;
    day                = doy - (153 * mp + 2) / 5 + 1;
    month              = mp < 10 ? mp + 3 : mp - 9;
    year               = y + (month <= 2 ? 1 : 0);
}

std::string fmt_utc(uint64_t ns) {
    if (ns == 0) return "never";
    const uint64_t secs = ns / 1000000000ULL;
    const int64_t  days = static_cast<int64_t>(secs / 86400ULL);
    const uint64_t sod  = secs % 86400ULL;
    int            y    = 0;
    unsigned       mo   = 0;
    unsigned       d    = 0;
    civil_from_days(days, y, mo, d);
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04d-%02u-%02uT%02llu:%02llu:%02lluZ", y, mo, d,
                  static_cast<unsigned long long>(sod / 3600ULL),
                  static_cast<unsigned long long>((sod / 60ULL) % 60ULL),
                  static_cast<unsigned long long>(sod % 60ULL));
    return buf;
}

const uint64_t kBase = utc_ns(2026, 12, 13, 10, 30, 0); /* Sunday */

/* ------------------------------------------------------------------------- */

bool test_cron_basic() {
    CHECK(valid_cron("* * * * *"), "wildcard parses");
    CHECK(valid_cron("*/15 0-6 1,15 1-12 0-7"), "rich expression parses");
    CHECK(valid_cron("@every 90s"), "every parses");
    CHECK(!valid_cron("60 * * * *"), "minute out of range rejected");
    CHECK(!valid_cron("* * *"), "wrong field count rejected");
    CHECK(!valid_cron("*/0 * * * *"), "zero step rejected");
    CHECK(!valid_cron("@every 0s"), "zero duration rejected");
    CHECK(!valid_cron("a b c d e"), "non-numeric rejected");

    CHECK(next_run_after("* * * * *", kBase) == kBase + 60ULL * 1000000000ULL,
          "wildcard fires at the next minute");
    CHECK(next_run_after("* * * * *", kBase + 30ULL * 1000000000ULL) ==
              kBase + 60ULL * 1000000000ULL,
          "mid-minute input still yields the same next minute");
    CHECK(next_run_after("*/15 * * * *", kBase) == utc_ns(2026, 12, 13, 10, 45),
          "step selects the next quarter hour");
    CHECK(next_run_after("5,35 * * * *", kBase) == utc_ns(2026, 12, 13, 10, 35),
          "list selects the next listed minute");
    CHECK(next_run_after("10-20 * * * *", kBase) == utc_ns(2026, 12, 13, 11, 10),
          "range wraps to the next hour");
    CHECK(next_run_after("0-30/10 * * * *", kBase) == utc_ns(2026, 12, 13, 11, 0),
          "range with step (10:30 is not strictly after itself)");
    CHECK(next_run_after("0 12 * * *", kBase) == utc_ns(2026, 12, 13, 12, 0),
          "hour field selects later today");
    CHECK(next_run_after("@every 90s", kBase) == kBase + 90ULL * 1000000000ULL,
          "every fires exactly after the duration");
    CHECK(next_run_after("@every 1h30m", kBase) == kBase + 5400ULL * 1000000000ULL,
          "compound duration sums");
    CHECK(next_run_after("60 * * * *", kBase) == 0, "invalid expression never fires");
    return true;
}

bool test_cron_wrap() {
    CHECK(next_run_after("0 0 * * *", kBase) == utc_ns(2026, 12, 14, 0, 0),
          "midnight wraps to the next day");
    CHECK(next_run_after("0 0 1 * *", kBase) == utc_ns(2027, 1, 1, 0, 0),
          "first-of-month wraps across the year");
    CHECK(next_run_after("0 0 * * 1", kBase) == utc_ns(2026, 12, 14, 0, 0),
          "weekday wraps to Monday");
    CHECK(next_run_after("0 0 13 * 1", kBase) == utc_ns(2026, 12, 14, 0, 0),
          "restricted dom and dow match either (OR)");
    CHECK(next_run_after("0 0 31 * *", kBase) == utc_ns(2026, 12, 31, 0, 0),
          "day 31 waits for the right month");
    CHECK(next_run_after("0 0 30 2 *", kBase) == 0, "February 30 never fires");
    CHECK(next_run_after("0 0 29 2 *", kBase) == utc_ns(2028, 2, 29, 0, 0),
          "leap day is found");
    return true;
}

bool test_scheduler_due_and_overlap() {
    const fs::path dir = scratch_dir();
    JobScheduler   sched;
    std::string    err;
    CHECK(sched.open((dir / "jobs.db").string(), err), "scheduler opens");
    CHECK(sched.is_open() && !sched.is_readonly(), "writable by default");

    Job a;
    a.name    = "every five";
    a.cron    = "*/5 * * * *";
    a.command = "true";
    const std::string id_a = sched.add(a, kBase, err);
    CHECK(!id_a.empty(), "job A added");
    Job stored;
    CHECK(sched.get(id_a, stored), "job A readable");
    CHECK(stored.next_run_ns == utc_ns(2026, 12, 13, 10, 35), "next run computed on add");
    CHECK(stored.enabled && stored.runs == 0, "defaults are enabled / zero runs");

    Job b;
    b.name    = "hourly disabled";
    b.cron    = "@every 1h";
    b.command = "true";
    b.enabled = false;
    const std::string id_b = sched.add(b, kBase, err);
    CHECK(!id_b.empty(), "job B added");
    CHECK(sched.get(id_b, stored) && stored.next_run_ns == kBase + 3600ULL * 1000000000ULL,
          "every next run computed on add");

    CHECK(sched.due(kBase).empty(), "nothing due at the base instant");
    auto due = sched.due(utc_ns(2026, 12, 13, 10, 35));
    CHECK(due.size() == 1 && due[0].id == id_a, "A is due at its next minute");
    CHECK(sched.due(utc_ns(2026, 12, 13, 12, 0)).size() == 1,
          "disabled B is never due even when overdue");
    CHECK(sched.enable(id_b, err), "B enabled");
    due = sched.due(utc_ns(2026, 12, 13, 12, 0));
    CHECK(due.size() == 2, "enabled B is due when overdue");
    CHECK(due[0].id == id_a && due[1].id == id_b, "due is ordered by next run");

    /* Overlap refusal: one in-process run per job. */
    const uint64_t t1 = utc_ns(2026, 12, 13, 10, 35);
    CHECK(sched.mark_run(id_a, t1, err), "A starts");
    CHECK(sched.is_running(id_a), "A is running");
    CHECK(sched.due(t1).empty(), "a running job is not handed out again");
    err.clear();
    CHECK(!sched.mark_run(id_a, t1, err), "a second start is refused");
    CHECK(err.find("job-overlap") != std::string::npos, "overlap refusal is typed");
    CHECK(sched.end_run(id_a), "A finishes");
    CHECK(!sched.is_running(id_a), "A is no longer running");
    CHECK(!sched.end_run(id_a), "ending twice is a no-op");
    CHECK(sched.mark_run(id_a, t1, err), "A can start again");
    CHECK(sched.get(id_a, stored), "A readable after runs");
    CHECK(stored.runs == 2, "each start increments runs");
    CHECK(stored.last_run_ns == t1, "last run is recorded");
    CHECK(stored.next_run_ns == utc_ns(2026, 12, 13, 10, 40), "next run advances");
    CHECK(sched.end_run(id_a), "release A");

    CHECK(sched.remove(id_a, err), "A removed");
    CHECK(!sched.get(id_a, stored), "removed job is gone");
    CHECK(sched.size() == 1, "one job left");
    CHECK(sched.disable(id_b, err), "B disabled");
    CHECK(sched.due(utc_ns(2027, 1, 1, 0, 0)).empty(), "disabled B is not due");
    return true;
}

bool test_scheduler_persistence() {
    const fs::path dir = scratch_dir();
    const fs::path db  = dir / "persist.db";
    std::string    id;

    {
        JobScheduler sched;
        std::string  err;
        CHECK(sched.open(db.string(), err), "seed opens");
        Job j;
        j.name    = "ten min";
        j.cron    = "@every 10m";
        j.command = "echo hi";
        id        = sched.add(j, kBase, err);
        CHECK(!id.empty(), "job added");
        CHECK(sched.mark_run(id, kBase + 600ULL * 1000000000ULL, err), "job runs");
        CHECK(sched.end_run(id), "run released");
        sched.close();
    }

    JobScheduler reopened;
    std::string  err;
    CHECK(reopened.open(db.string(), err), "reopens");
    Job j;
    CHECK(reopened.get(id, j), "job survives reopen");
    CHECK(j.runs == 1, "run count persists");
    CHECK(j.last_run_ns == kBase + 600ULL * 1000000000ULL, "last run persists");
    CHECK(j.next_run_ns == kBase + 1200ULL * 1000000000ULL, "next run persists");
    CHECK(reopened.mark_run(id, kBase + 1200ULL * 1000000000ULL, err),
          "run guard is process-local and freed on reopen");
    CHECK(reopened.end_run(id), "release");

    err.clear();
    Job bad;
    bad.name = "bad";
    bad.cron = "61 * * * *";
    CHECK(reopened.add(bad, kBase, err).empty(), "invalid cron is refused");
    CHECK(err.find("invalid-cron") != std::string::npos, "refusal is typed");
    reopened.close();

    JobScheduler ro;
    CHECK(ro.open_readonly(db.string(), err), "read-only open succeeds");
    CHECK(ro.size() == 1, "read-only sees rows");
    CHECK(ro.all().size() == 1, "read-only lists jobs");
    err.clear();
    Job extra;
    extra.name = "nope";
    extra.cron = "@every 1m";
    CHECK(ro.add(extra, kBase, err).empty(), "read-only add is refused");
    CHECK(err.find("read-only") != std::string::npos, "refusal is typed");
    ro.close();
    return true;
}

bool test_open_failures() {
    JobScheduler sched;
    std::string  err;
    CHECK(!sched.open("/nonexistent-cyber-dir/jobs.db", err), "unwritable path fails");
    CHECK(!err.empty(), "open failure is reported");
    CHECK(!sched.is_open(), "failed open leaves the scheduler closed");
    return true;
}

/* A periodic job ticks exactly on the injected clock: one run per period, no
 * run twice at the same instant, next_run advanced by the period. */
bool test_tick_deterministic() {
    const fs::path dir = scratch_dir();
    JobScheduler   sched;
    std::string    err;
    CHECK(sched.open((dir / "tick.db").string(), err), "scheduler opens");

    Job j;
    j.name    = "periodic";
    j.cron    = "@every 10m";
    j.command = "tick";
    const std::string id = sched.add(j, kBase, err);
    CHECK(!id.empty(), "job added");

    uint64_t              clock = kBase;
    std::vector<uint64_t> ran_at;
    const JobExecutor     exec = [&](const Job&, std::string&) {
        ran_at.push_back(clock);
        return true;
    };

    TickReport rep;
    CHECK(job_scheduler_tick(sched, clock, exec, nullptr, &rep) == 0,
          "nothing due at the base instant");
    CHECK(rep.ran == 0 && rep.overdue == 0 && rep.failures.empty(), "quiet tick is empty");

    clock = kBase + 600ULL * 1000000000ULL;
    CHECK(job_scheduler_tick(sched, clock, exec, nullptr, &rep) == 1, "first period runs");
    CHECK(rep.ran == 1 && rep.failed == 0 && rep.overdue == 0, "on time, not overdue");

    CHECK(job_scheduler_tick(sched, clock, exec, nullptr, &rep) == 0,
          "the same injected instant does not run it again");

    clock = kBase + 1200ULL * 1000000000ULL;
    CHECK(job_scheduler_tick(sched, clock, exec, nullptr, &rep) == 1, "second period runs");
    CHECK(ran_at.size() == 2 && ran_at[0] == kBase + 600ULL * 1000000000ULL &&
              ran_at[1] == kBase + 1200ULL * 1000000000ULL,
          "ticks land exactly on the injected times");

    Job stored;
    CHECK(sched.get(id, stored), "job readable");
    CHECK(stored.runs == 2, "two runs recorded");
    CHECK(stored.next_run_ns == kBase + 1800ULL * 1000000000ULL,
          "next run is the following period");
    return true;
}

/* An overdue job is late, not gone: it runs once and its lateness is reported,
 * then it advances from now instead of replaying every missed period. */
bool test_overdue_reported() {
    const fs::path dir = scratch_dir();
    JobScheduler   sched;
    std::string    err;
    CHECK(sched.open((dir / "overdue.db").string(), err), "scheduler opens");

    Job j;
    j.name    = "every minute";
    j.cron    = "@every 1m";
    j.command = "late";
    const std::string id = sched.add(j, kBase, err);
    CHECK(!id.empty(), "job added");

    const uint64_t clock = kBase + 3600ULL * 1000000000ULL;
    std::size_t    runs  = 0;
    const JobExecutor exec = [&](const Job&, std::string&) {
        ++runs;
        return true;
    };
    TickReport rep;
    CHECK(job_scheduler_tick(sched, clock, exec, nullptr, &rep) == 1, "overdue job runs");
    CHECK(runs == 1, "it runs exactly once");
    CHECK(rep.overdue == 1, "overdue is reported");
    CHECK(rep.overdue_jobs.size() == 1, "one overdue record");
    CHECK(rep.overdue_jobs[0] ==
              "overdue:" + id + ":" + std::to_string(3540ULL * 1000000000ULL),
          "lateness is exact (now - next_run)");

    Job stored;
    CHECK(sched.get(id, stored), "job readable");
    CHECK(stored.next_run_ns == clock + 60ULL * 1000000000ULL,
          "advances from now, no catch-up storm");
    CHECK(sched.due(clock).empty(), "not immediately due again");
    return true;
}

/* One failing executor is recorded and the loop keeps going: the other jobs
 * still run and every overlap guard is released. */
bool test_failing_job_isolated() {
    const fs::path dir = scratch_dir();
    JobScheduler   sched;
    std::string    err;
    CHECK(sched.open((dir / "isolate.db").string(), err), "scheduler opens");

    std::vector<std::string> ids;
    for (int i = 0; i < 3; ++i) {
        Job j;
        j.name    = "job-" + std::to_string(i);
        j.cron    = "@every 1m";
        j.command = "work";
        ids.push_back(sched.add(j, kBase, err));
        CHECK(!ids.back().empty(), "job added");
    }

    const uint64_t          clock = kBase + 60ULL * 1000000000ULL;
    std::vector<std::string> executed;
    const JobExecutor        exec = [&](const Job& job, std::string& run_err) {
        executed.push_back(job.id);
        if (job.id == ids[1]) {
            run_err = "boom";
            return false;
        }
        return true;
    };
    std::vector<std::string> failures;
    TickReport               rep;
    CHECK(job_scheduler_tick(sched, clock, exec, &failures, &rep) == 2,
          "the two healthy jobs ran");
    CHECK(executed.size() == 3, "the failing job did not stop the loop");
    CHECK(executed[2] == ids[2], "the job after the failure still ran");
    CHECK(failures.size() == 1, "one failure recorded");
    CHECK(failures[0].rfind("run:" + ids[1] + ":", 0) == 0, "failure names the job");
    CHECK(failures[0].find("boom") != std::string::npos, "failure keeps the reason");
    CHECK(rep.ran == 2 && rep.failed == 1 && rep.failures == failures, "report agrees");

    for (const std::string& id : ids) {
        CHECK(!sched.is_running(id), "overlap guard released, even after failure");
    }
    Job bad;
    CHECK(sched.get(ids[1], bad), "failed job readable");
    CHECK(bad.next_run_ns == kBase + 120ULL * 1000000000ULL,
          "failed job is rescheduled, not hot-looped");
    return true;
}

/* Cancelling a running job releases its guard; nothing is left due or running. */
bool test_cancelled_job_clean() {
    const fs::path dir = scratch_dir();
    JobScheduler   sched;
    std::string    err;
    CHECK(sched.open((dir / "cancel.db").string(), err), "scheduler opens");

    Job j;
    j.name    = "cancel me";
    j.cron    = "@every 1m";
    j.command = "work";
    const std::string id = sched.add(j, kBase, err);
    CHECK(!id.empty(), "job added");

    const uint64_t t = kBase + 60ULL * 1000000000ULL;
    CHECK(sched.mark_run(id, t, err), "job starts");
    CHECK(sched.is_running(id), "job is running");
    CHECK(sched.remove(id, err), "job is cancelled while running");
    CHECK(!sched.is_running(id), "guard is released, no leak");
    CHECK(!sched.end_run(id), "ending after cancellation is a no-op");
    CHECK(sched.due(t + 3600ULL * 1000000000ULL).empty(), "cancelled job is never due");

    int               executed = 0;
    const JobExecutor exec     = [&](const Job&, std::string&) {
        ++executed;
        return true;
    };
    TickReport rep;
    CHECK(job_scheduler_tick(sched, t + 3600ULL * 1000000000ULL, exec, nullptr, &rep) == 0,
          "tick runs nothing");
    CHECK(executed == 0 && rep.ran == 0, "executor never sees the cancelled job");
    CHECK(sched.size() == 0, "store is empty");
    return true;
}

void print_next_run_table() {
    struct Row {
        const char* cron;
    };
    const Row rows[] = {
        {"* * * * *"},       {"*/15 * * * *"},    {"5,35 * * * *"},
        {"10-20 * * * *"},   {"0-30/10 * * * *"}, {"0 12 * * *"},
        {"0 0 * * *"},       {"0 0 1 * *"},       {"0 0 13 * 1"},
        {"@every 90s"},      {"0 0 30 2 *"},
    };
    std::cout << "\nNEXT RUN AFTER " << fmt_utc(kBase) << "\n";
    std::cout << "| cron | next | delta_s |\n|---|---|---|\n";
    for (const auto& r : rows) {
        const uint64_t next = next_run_after(r.cron, kBase);
        const std::string delta =
            next >= kBase ? std::to_string((next - kBase) / 1000000000ULL) : "-";
        std::cout << "| `" << r.cron << "` | " << fmt_utc(next) << " | " << delta << " |\n";
    }
}

} // namespace

int main() {
    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"cron_basic", test_cron_basic},
        {"cron_wrap", test_cron_wrap},
        {"scheduler_due_and_overlap", test_scheduler_due_and_overlap},
        {"scheduler_persistence", test_scheduler_persistence},
        {"open_failures", test_open_failures},
        {"tick_deterministic", test_tick_deterministic},
        {"overdue_reported", test_overdue_reported},
        {"failing_job_isolated", test_failing_job_isolated},
        {"cancelled_job_clean", test_cancelled_job_clean},
    };

    for (const auto& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) ++g_tests_passed;
    }
    print_next_run_table();
    std::cout << "tests_passed=" << g_tests_passed << " tests_failed=" << g_tests_failed << "\n";
    return g_tests_failed == 0 ? 0 : 1;
}
