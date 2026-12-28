#include "cyber/job_scheduler.hpp"

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <functional>
#include <limits>
#include <string_view>

namespace cyber::control {

namespace {

using cyber::sqlite::Api;

/* ---------------------------------------------------------------------------
 * SQLite helpers (same shape as the other control-plane stores)
 * ------------------------------------------------------------------------- */

struct Stmt final {
    sqlite3_stmt* s = nullptr;

    Stmt() = default;
    explicit Stmt(sqlite3_stmt* stmt) : s(stmt) {}
    ~Stmt() { if (s) Api::get().finalize(s); }

    Stmt(const Stmt&)            = delete;
    Stmt& operator=(const Stmt&) = delete;
    Stmt(Stmt&& other) noexcept : s(other.s) { other.s = nullptr; }
    Stmt& operator=(Stmt&& other) noexcept {
        if (this != &other) {
            if (s) Api::get().finalize(s);
            s       = other.s;
            other.s = nullptr;
        }
        return *this;
    }

    sqlite3_stmt* get() const noexcept { return s; }
};

bool exec_sql(sqlite3* db, const char* sql, std::string& err) {
    const auto& api = Api::get();
    char*       msg = nullptr;
    if (api.exec(db, sql, nullptr, nullptr, &msg) != SQLITE_OK) {
        err = msg ? std::string(msg)
                  : (db ? std::string(api.errmsg(db)) : std::string("sqlite exec failed"));
        if (msg) api.free(msg);
        return false;
    }
    if (msg) api.free(msg);
    return true;
}

bool prepare(sqlite3* db, const char* sql, Stmt& out, std::string& err) {
    const auto&   api = Api::get();
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(db, sql, -1, &raw, nullptr) != SQLITE_OK || raw == nullptr) {
        err = db ? std::string(api.errmsg(db)) : std::string("sqlite prepare failed");
        if (raw) api.finalize(raw);
        return false;
    }
    out = Stmt(raw);
    return true;
}

void bind_text(sqlite3_stmt* stmt, int index, std::string_view value) {
    Api::get().bind_text(stmt, index, value.data(), static_cast<int>(value.size()),
                         CYBER_SQLITE_TRANSIENT);
}

std::string column_text(sqlite3_stmt* stmt, int column) {
    const auto&          api = Api::get();
    const unsigned char* txt = api.column_text(stmt, column);
    if (!txt) return {};
    const int n = api.column_bytes(stmt, column);
    return std::string(reinterpret_cast<const char*>(txt), static_cast<std::size_t>(n));
}

void rollback_quiet(sqlite3* db) {
    const auto& api = Api::get();
    char*       msg = nullptr;
    api.exec(db, "ROLLBACK;", nullptr, nullptr, &msg);
    if (msg) api.free(msg);
}

bool open_db(const std::string& path, int flags, sqlite3*& out, std::string& err) {
    const auto& api = Api::get();
    sqlite3*    db  = nullptr;
    const int   rc  = api.open_v2(path.c_str(), &db, flags, nullptr);
    if (rc != SQLITE_OK) {
        err = "open-failed:" + path + ":" +
              (db ? std::string(api.errmsg(db)) : std::string("sqlite"));
        if (db) api.close_v2(db);
        return false;
    }
    out = db;
    return true;
}

bool has_table(sqlite3* db, std::string& err) {
    Stmt st;
    if (!prepare(db,
                 "SELECT 1 FROM sqlite_master WHERE type='table' AND name='jobs' LIMIT 1;", st,
                 err)) {
        return false;
    }
    return Api::get().step(st.get()) == SQLITE_ROW;
}

/* ---------------------------------------------------------------------------
 * Cron parsing
 * ------------------------------------------------------------------------- */

constexpr uint64_t kNsPerSecond = 1000000000ULL;
constexpr uint64_t kNsPerMinute = 60ULL * kNsPerSecond;
constexpr uint64_t kMinutesPerDay = 1440;

bool is_space(char c) { return std::isspace(static_cast<unsigned char>(c)) != 0; }

std::string_view trim(std::string_view s) {
    while (!s.empty() && is_space(s.front())) s.remove_prefix(1);
    while (!s.empty() && is_space(s.back())) s.remove_suffix(1);
    return s;
}

bool parse_uint(std::string_view s, int& out) {
    if (s.empty()) return false;
    int v = 0;
    for (const char c : s) {
        if (c < '0' || c > '9') return false;
        const int d = c - '0';
        if (v > (1000000 - d) / 10) return false;
        v = v * 10 + d;
    }
    out = v;
    return true;
}

/* Parses one cron field into `bits` (indices lo..hi). `star` is true only for
 * a field that is exactly "*". */
template <std::size_t N>
bool parse_field(std::string_view field, int lo, int hi, std::array<bool, N>& bits,
                 bool& star) {
    star = field == std::string_view("*");
    if (field.empty()) return false;

    std::size_t pos = 0;
    while (pos <= field.size()) {
        std::size_t comma = field.find(',', pos);
        if (comma == std::string_view::npos) comma = field.size();
        const std::string_view item = field.substr(pos, comma - pos);
        if (item.empty()) return false;

        int               step  = 1;
        std::string_view  range = item;
        const std::size_t slash = item.find('/');
        if (slash != std::string_view::npos) {
            range = item.substr(0, slash);
            int st = 0;
            if (!parse_uint(item.substr(slash + 1), st) || st <= 0) return false;
            step = st;
        }

        int a = 0;
        int b = 0;
        if (range == std::string_view("*")) {
            a = lo;
            b = hi;
        } else {
            const std::size_t dash = range.find('-');
            if (dash == std::string_view::npos) {
                if (!parse_uint(range, a)) return false;
                b = (slash != std::string_view::npos) ? hi : a;
            } else {
                if (!parse_uint(range.substr(0, dash), a) ||
                    !parse_uint(range.substr(dash + 1), b)) {
                    return false;
                }
            }
        }
        if (a < lo || a > hi || b < lo || b > hi || a > b) return false;
        for (int v = a; v <= b; v += step) bits[static_cast<std::size_t>(v)] = true;

        if (comma == field.size()) break;
        pos = comma + 1;
    }
    return true;
}

bool parse_duration(std::string_view s, uint64_t& out_ns) {
    s = trim(s);
    if (s.empty()) return false;
    uint64_t    total = 0;
    std::size_t i     = 0;
    while (i < s.size()) {
        if (std::isdigit(static_cast<unsigned char>(s[i])) == 0) return false;
        uint64_t value = 0;
        while (i < s.size() && std::isdigit(static_cast<unsigned char>(s[i])) != 0) {
            const unsigned d = static_cast<unsigned>(s[i] - '0');
            if (value > (std::numeric_limits<uint64_t>::max() - d) / 10) return false;
            value = value * 10 + d;
            ++i;
        }
        const std::size_t ustart = i;
        while (i < s.size() && std::isalpha(static_cast<unsigned char>(s[i])) != 0) ++i;
        const std::string_view unit = s.substr(ustart, i - ustart);

        uint64_t mult = 0;
        if (unit == "ns") mult = 1;
        else if (unit == "us") mult = 1000ULL;
        else if (unit == "ms") mult = 1000000ULL;
        else if (unit == "s") mult = kNsPerSecond;
        else if (unit == "m") mult = kNsPerMinute;
        else if (unit == "h") mult = 3600ULL * kNsPerSecond;
        else if (unit == "d") mult = 86400ULL * kNsPerSecond;
        else return false;

        if (value != 0 && mult > (std::numeric_limits<uint64_t>::max() - total) / value) {
            return false;
        }
        total += value * mult;
    }
    if (total == 0) return false; /* a zero interval would fire forever */
    out_ns = total;
    return true;
}

struct CronSpec {
    std::array<bool, 60> min{};
    std::array<bool, 24> hour{};
    std::array<bool, 32> dom{};
    std::array<bool, 13> mon{};
    std::array<bool, 8>  dow{}; /* 0..7; 7 is normalized to 0 */
    bool                dom_star = false;
    bool                dow_star = false;
    bool                every    = false;
    uint64_t            every_ns = 0;
    std::vector<int>    minute_of_day; /* sorted h*60+m */
};

bool parse_cron(const std::string& cron, CronSpec& spec) {
    const std::string_view text = trim(cron);
    if (text.empty()) return false;

    if (text.rfind("@every", 0) == 0) {
        if (text.size() <= 6 || !is_space(text[6])) return false;
        if (!parse_duration(text.substr(6), spec.every_ns)) return false;
        spec.every = true;
        return true;
    }

    std::array<std::string_view, 5> fields{};
    std::size_t                    count = 0;
    std::size_t                    i     = 0;
    while (i < text.size()) {
        while (i < text.size() && is_space(text[i])) ++i;
        if (i >= text.size()) break;
        std::size_t j = i;
        while (j < text.size() && !is_space(text[j])) ++j;
        if (count >= fields.size()) return false;
        fields[count++] = text.substr(i, j - i);
        i               = j;
    }
    if (count != fields.size()) return false;

    bool ignored = false;
    if (!parse_field<60>(fields[0], 0, 59, spec.min, ignored)) return false;
    if (!parse_field<24>(fields[1], 0, 23, spec.hour, ignored)) return false;
    if (!parse_field<32>(fields[2], 1, 31, spec.dom, spec.dom_star)) return false;
    if (!parse_field<13>(fields[3], 1, 12, spec.mon, ignored)) return false;
    if (!parse_field<8>(fields[4], 0, 7, spec.dow, spec.dow_star)) return false;

    if (spec.dow[7]) spec.dow[0] = true;
    spec.dow[7] = false;

    for (int h = 0; h < 24; ++h) {
        if (!spec.hour[static_cast<std::size_t>(h)]) continue;
        for (int m = 0; m < 60; ++m) {
            if (spec.min[static_cast<std::size_t>(m)]) {
                spec.minute_of_day.push_back(h * 60 + m);
            }
        }
    }
    return !spec.minute_of_day.empty();
}

/* Proleptic Gregorian civil date from days since 1970-01-01. */
void civil_from_days(int64_t z, int& year, unsigned& month, unsigned& day) {
    z += 719468;
    const int64_t  era  = (z >= 0 ? z : z - 146096) / 146097;
    const unsigned doe  = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe  = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const int      y    = static_cast<int>(yoe) + static_cast<int>(era) * 400;
    const unsigned doy  = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp   = (5 * doy + 2) / 153;
    day                 = doy - (153 * mp + 2) / 5 + 1;
    month               = mp < 10 ? mp + 3 : mp - 9;
    year                = y + (month <= 2 ? 1 : 0);
}

/* ---------------------------------------------------------------------------
 * Job store
 * ------------------------------------------------------------------------- */

constexpr const char* kSchema =
    "CREATE TABLE IF NOT EXISTS jobs("
    " id TEXT PRIMARY KEY,"
    " name TEXT NOT NULL,"
    " cron TEXT NOT NULL,"
    " command TEXT NOT NULL,"
    " enabled INTEGER NOT NULL,"
    " last_run_ns INTEGER NOT NULL,"
    " next_run_ns INTEGER NOT NULL,"
    " runs INTEGER NOT NULL,"
    " seq INTEGER NOT NULL);"
    "CREATE INDEX IF NOT EXISTS jobs_next ON jobs(enabled, next_run_ns);";

constexpr const char* kPublicColumns =
    "id,name,cron,command,enabled,last_run_ns,next_run_ns,runs";

Job read_job(sqlite3_stmt* st) {
    Job j;
    j.id          = column_text(st, 0);
    j.name        = column_text(st, 1);
    j.cron        = column_text(st, 2);
    j.command     = column_text(st, 3);
    j.enabled     = Api::get().column_int(st, 4) != 0;
    j.last_run_ns = static_cast<uint64_t>(Api::get().column_int64(st, 5));
    j.next_run_ns = static_cast<uint64_t>(Api::get().column_int64(st, 6));
    j.runs        = Api::get().column_int(st, 7);
    return j;
}

} // namespace

/* ------------------------------------------------------------------------- */
/* Pure cron evaluation                                                      */
/* ------------------------------------------------------------------------- */

bool valid_cron(const std::string& cron) {
    CronSpec spec;
    return parse_cron(cron, spec);
}

uint64_t next_run_after(const std::string& cron, uint64_t from_ns) {
    CronSpec spec;
    if (!parse_cron(cron, spec)) return 0;

    if (spec.every) {
        if (from_ns > std::numeric_limits<uint64_t>::max() - spec.every_ns) return 0;
        return from_ns + spec.every_ns;
    }

    const uint64_t start_min = from_ns / kNsPerMinute + 1; /* strictly after */
    const uint64_t day0      = start_min / kMinutesPerDay;
    const int      first_mod = static_cast<int>(start_min % kMinutesPerDay);

    /* One full Gregorian cycle is 146097 days; scan it plus a leap margin so
     * even the rarest day-of-month / day-of-week combination is found. */
    constexpr int64_t kMaxDays = 146097 + 366;
    for (int64_t off = 0; off <= kMaxDays; ++off) {
        const int64_t d = static_cast<int64_t>(day0) + off;
        int           year = 0;
        unsigned      month = 0;
        unsigned      dom = 0;
        civil_from_days(d, year, month, dom);
        if (!spec.mon[month]) continue;

        const bool dom_ok = spec.dom[dom];
        const int  dow    = static_cast<int>(((d % 7) + 7 + 4) % 7); /* 0=Sunday */
        const bool dow_ok = spec.dow[static_cast<std::size_t>(dow)];

        bool day_match = false;
        if (spec.dom_star && spec.dow_star) day_match = true;
        else if (spec.dom_star) day_match = dow_ok;
        else if (spec.dow_star) day_match = dom_ok;
        else day_match = dom_ok || dow_ok;
        if (!day_match) continue;

        const int  lower = off == 0 ? first_mod : 0;
        const auto it =
            std::lower_bound(spec.minute_of_day.begin(), spec.minute_of_day.end(), lower);
        if (it == spec.minute_of_day.end()) continue;

        const unsigned __int128 total =
            (static_cast<unsigned __int128>(static_cast<uint64_t>(d)) * kMinutesPerDay +
             static_cast<uint64_t>(*it)) *
            kNsPerMinute;
        if (total > std::numeric_limits<uint64_t>::max()) return 0;
        return static_cast<uint64_t>(total);
    }
    return 0; /* never fires */
}

/* ------------------------------------------------------------------------- */
/* Lifecycle                                                                 */
/* ------------------------------------------------------------------------- */

JobScheduler::~JobScheduler() { close(); }

void JobScheduler::close() noexcept {
    if (db_ != nullptr) {
        Api::get().close_v2(db_);
        db_ = nullptr;
    }
    readonly_ = false;
    running_.clear();
}

bool JobScheduler::open(const std::string& path, std::string& err) {
    close();
    sqlite3* db = nullptr;
    if (!open_db(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, db,
                 err)) {
        return false;
    }
    Api::get().busy_timeout(db, 5000);
    if (!exec_sql(db, "PRAGMA journal_mode=WAL;", err) || !exec_sql(db, kSchema, err)) {
        Api::get().close_v2(db);
        return false;
    }
    db_       = db;
    readonly_ = false;
    err.clear();
    return true;
}

bool JobScheduler::open_readonly(const std::string& path, std::string& err) {
    close();
    sqlite3* db = nullptr;
    if (!open_db(path, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, db, err)) return false;
    if (!has_table(db, err)) {
        if (err.empty()) err = "schema-missing:" + path;
        Api::get().close_v2(db);
        return false;
    }
    db_       = db;
    readonly_ = true;
    err.clear();
    return true;
}

/* ------------------------------------------------------------------------- */
/* Mutations                                                                 */
/* ------------------------------------------------------------------------- */

std::string JobScheduler::add(Job job, uint64_t now_ns, std::string& err) {
    if (db_ == nullptr) {
        err = "scheduler-not-open";
        return {};
    }
    if (readonly_) {
        err = "scheduler-read-only";
        return {};
    }
    if (!valid_cron(job.cron)) {
        err = "invalid-cron:" + job.cron;
        return {};
    }
    if (job.id.empty()) {
        job.id = "job_" +
                 cyber::core::sha256_hex(job.name + "\n" + job.cron + "\n" + job.command)
                     .substr(0, std::min<std::size_t>(16, 64));
    }
    if (job.next_run_ns == 0) {
        const uint64_t base = job.last_run_ns != 0 ? job.last_run_ns : now_ns;
        job.next_run_ns    = next_run_after(job.cron, base);
        if (job.next_run_ns == 0) {
            err = "cron-never-fires:" + job.cron;
            return {};
        }
    }

    if (!exec_sql(db_, "BEGIN IMMEDIATE;", err)) return {};

    Stmt seqq;
    if (!prepare(db_, "SELECT COALESCE(MAX(seq),0)+1 FROM jobs;", seqq, err)) {
        rollback_quiet(db_);
        return {};
    }
    if (Api::get().step(seqq.get()) != SQLITE_ROW) {
        err = "seq-select-failed";
        rollback_quiet(db_);
        return {};
    }
    const int64_t seq = Api::get().column_int64(seqq.get(), 0);

    Stmt ins;
    if (!prepare(db_,
                 "INSERT INTO jobs(id,name,cron,command,enabled,last_run_ns,next_run_ns,"
                 "runs,seq) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9);",
                 ins, err)) {
        rollback_quiet(db_);
        return {};
    }
    const auto& api = Api::get();
    bind_text(ins.get(), 1, job.id);
    bind_text(ins.get(), 2, job.name);
    bind_text(ins.get(), 3, job.cron);
    bind_text(ins.get(), 4, job.command);
    api.bind_int(ins.get(), 5, job.enabled ? 1 : 0);
    api.bind_int64(ins.get(), 6, static_cast<int64_t>(job.last_run_ns));
    api.bind_int64(ins.get(), 7, static_cast<int64_t>(job.next_run_ns));
    api.bind_int(ins.get(), 8, job.runs);
    api.bind_int64(ins.get(), 9, seq);
    if (api.step(ins.get()) != SQLITE_DONE) {
        err = std::string("insert-failed:") + api.errmsg(db_);
        rollback_quiet(db_);
        return {};
    }
    if (!exec_sql(db_, "COMMIT;", err)) return {};
    err.clear();
    return job.id;
}

bool JobScheduler::remove(const std::string& id, std::string& err) {
    if (db_ == nullptr) {
        err = "scheduler-not-open";
        return false;
    }
    if (readonly_) {
        err = "scheduler-read-only";
        return false;
    }
    Stmt st;
    if (!prepare(db_, "DELETE FROM jobs WHERE id=?1;", st, err)) return false;
    bind_text(st.get(), 1, id);
    if (Api::get().step(st.get()) != SQLITE_DONE) {
        err = std::string("delete-failed:") + Api::get().errmsg(db_);
        return false;
    }
    const bool removed = Api::get().changes(db_) > 0;
    running_.erase(id);
    if (!removed) {
        err = "unknown-id:" + id;
        return false;
    }
    err.clear();
    return true;
}

bool JobScheduler::set_enabled(const std::string& id, bool enabled, std::string& err) {
    if (db_ == nullptr) {
        err = "scheduler-not-open";
        return false;
    }
    if (readonly_) {
        err = "scheduler-read-only";
        return false;
    }
    Stmt st;
    if (!prepare(db_, "UPDATE jobs SET enabled=?2 WHERE id=?1;", st, err)) return false;
    bind_text(st.get(), 1, id);
    Api::get().bind_int(st.get(), 2, enabled ? 1 : 0);
    if (Api::get().step(st.get()) != SQLITE_DONE) {
        err = std::string("update-failed:") + Api::get().errmsg(db_);
        return false;
    }
    if (Api::get().changes(db_) == 0) {
        err = "unknown-id:" + id;
        return false;
    }
    err.clear();
    return true;
}

bool JobScheduler::enable(const std::string& id, std::string& err) {
    return set_enabled(id, true, err);
}

bool JobScheduler::disable(const std::string& id, std::string& err) {
    return set_enabled(id, false, err);
}

/* ------------------------------------------------------------------------- */
/* Due selection and runs                                                    */
/* ------------------------------------------------------------------------- */

std::vector<Job> JobScheduler::due(uint64_t now_ns) const {
    std::vector<Job> out;
    if (db_ == nullptr) return out;
    std::string err;
    Stmt        st;
    const std::string sql = std::string("SELECT ") + kPublicColumns +
                            " FROM jobs WHERE enabled=1 AND next_run_ns>0 AND"
                            " next_run_ns<=?1 ORDER BY next_run_ns ASC, seq ASC;";
    if (!prepare(db_, sql.c_str(), st, err)) return out;
    Api::get().bind_int64(st.get(), 1, static_cast<int64_t>(now_ns));
    while (Api::get().step(st.get()) == SQLITE_ROW) {
        Job j = read_job(st.get());
        if (running_.count(j.id) == 0) out.push_back(std::move(j));
    }
    return out;
}

bool JobScheduler::mark_run(const std::string& id, uint64_t now_ns, std::string& err) {
    if (db_ == nullptr) {
        err = "scheduler-not-open";
        return false;
    }
    if (readonly_) {
        err = "scheduler-read-only";
        return false;
    }
    if (running_.count(id) != 0) {
        err = "job-overlap:" + id;
        return false;
    }
    Job job;
    if (!get(id, job)) {
        err = "unknown-id:" + id;
        return false;
    }
    const uint64_t next = next_run_after(job.cron, now_ns);

    Stmt st;
    if (!prepare(db_,
                 "UPDATE jobs SET runs=runs+1, last_run_ns=?2, next_run_ns=?3 WHERE id=?1;", st,
                 err)) {
        return false;
    }
    const auto& api = Api::get();
    bind_text(st.get(), 1, id);
    api.bind_int64(st.get(), 2, static_cast<int64_t>(now_ns));
    api.bind_int64(st.get(), 3, static_cast<int64_t>(next));
    if (api.step(st.get()) != SQLITE_DONE) {
        err = std::string("update-failed:") + api.errmsg(db_);
        return false;
    }
    running_.insert(id);
    err.clear();
    return true;
}

bool JobScheduler::end_run(const std::string& id) { return running_.erase(id) > 0; }

bool JobScheduler::is_running(const std::string& id) const {
    return running_.count(id) != 0;
}

/* ------------------------------------------------------------------------- */
/* Reads                                                                     */
/* ------------------------------------------------------------------------- */

bool JobScheduler::get(const std::string& id, Job& out) const {
    if (db_ == nullptr) return false;
    std::string err;
    Stmt        st;
    const std::string sql =
        std::string("SELECT ") + kPublicColumns + " FROM jobs WHERE id=?1 LIMIT 1;";
    if (!prepare(db_, sql.c_str(), st, err)) return false;
    bind_text(st.get(), 1, id);
    if (Api::get().step(st.get()) != SQLITE_ROW) return false;
    out = read_job(st.get());
    return true;
}

std::vector<Job> JobScheduler::all() const {
    std::vector<Job> out;
    if (db_ == nullptr) return out;
    std::string err;
    Stmt        st;
    const std::string sql =
        std::string("SELECT ") + kPublicColumns + " FROM jobs ORDER BY seq ASC;";
    if (!prepare(db_, sql.c_str(), st, err)) return out;
    while (Api::get().step(st.get()) == SQLITE_ROW) out.push_back(read_job(st.get()));
    return out;
}

std::size_t JobScheduler::size() const {
    if (db_ == nullptr) return 0;
    std::string err;
    Stmt        st;
    if (!prepare(db_, "SELECT COUNT(*) FROM jobs;", st, err)) return 0;
    if (Api::get().step(st.get()) != SQLITE_ROW) return 0;
    return static_cast<std::size_t>(Api::get().column_int64(st.get(), 0));
}

/* One scheduler tick, shared by host loops (the engineering pool idle loop,
 * the daemon). due() is an indexed range scan, so a tick with nothing due is
 * cheap. For each due job the overlap guard is taken, the executor runs, and
 * the guard is always released - even when the executor fails. A failure
 * never stops the tick. */
std::size_t job_scheduler_tick(JobScheduler& scheduler, uint64_t now_ns,
                              const JobExecutor& execute,
                              std::vector<std::string>* failures,
                              TickReport* report) {
    if (!execute) return 0;
    if (report != nullptr) *report = TickReport{};
    std::size_t ran = 0;
    for (const Job& job : scheduler.due(now_ns)) {
        if (report != nullptr && job.next_run_ns != 0 && job.next_run_ns < now_ns) {
            ++report->overdue;
            report->overdue_jobs.push_back("overdue:" + job.id + ":" +
                                           std::to_string(now_ns - job.next_run_ns));
        }
        std::string err;
        if (!scheduler.mark_run(job.id, now_ns, err)) {
            const std::string failure = "mark:" + job.id + ":" + err;
            if (failures != nullptr) failures->push_back(failure);
            if (report != nullptr) report->failures.push_back(failure);
            continue;
        }
        std::string run_err;
        const bool  ok = execute(job, run_err);
        scheduler.end_run(job.id);
        if (ok) {
            ++ran;
        } else {
            const std::string failure =
                "run:" + job.id + ":" + (run_err.empty() ? std::string("failed") : run_err);
            if (failures != nullptr) failures->push_back(failure);
            if (report != nullptr) report->failures.push_back(failure);
        }
    }
    if (report != nullptr) {
        report->ran    = ran;
        report->failed = report->failures.size();
    }
    return ran;
}

} // namespace cyber::control
