// tests/test_temporal_e2e.cpp - Plan 30 lane TEMPORAL-E2E (CW_30_06).
//
// End-to-end proofs for the temporal plane (src/core/temporal.cpp) and the
// surfaces that consume it:
//   1. normalize_epoch_ns() boundary matrix, exercised through its public
//      entry point parse_iso8601(): s/ms/us/ns thresholds, one below each,
//      zero, negative, INT64_MAX, saturation, and the Antigravity value
//      1767225600123000000 ns which must be 2026-01-01, not year 58,000.
//   2. The 21:00-09:00 sleep-zone oracle: injected hours (inclusive on 21,
//      exclusive on 9) and the real local hour when no hour is injected.
//   3. A SubQ lease with expiry T: live just before T, typed expired at/after
//      T (provider_expired, the registry receipt, and temporal's Window).
//   4. SLA countdown persistence: a deadline written to .cyber/portfolio.db is
//      reloaded byte-identically by a fresh ProjectRegistry (rc=42 restart), and
//      a deleted row proves the assertion is not vacuous.
//   5. Negative control: the pre-fix ms-only normalization reproduces the
//      year-58,000 class failure, proving the test catches a regression.
//
// Scratch data lives under /tmp/opencode/te/; nothing is written into the tree.

#include "cyber/lmstudio.hpp"
#include "cyber/project_context.hpp"
#include "cyber/provider_registry.hpp"
#include "cyber/runtime.hpp"
#include "cyber/temporal.hpp"

#include <sqlite3.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;
using cyber::time::CivilTime;
using cyber::time::Instant;

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const std::string& what) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << what << "\n";
    }
}

void check_i64(int64_t got, int64_t want, const std::string& what) {
    if (got == want) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << what << ": got " << got << ", want " << want << "\n";
    }
}

constexpr int64_t kSecondNs = 1'000'000'000LL;
constexpr int64_t kInt64Max = std::numeric_limits<int64_t>::max();

fs::path scratch_dir() { return fs::path("/tmp/opencode/te"); }

// ---------------------------------------------------------------- 1. normalize

// normalize_epoch_ns() is file-local; parse_iso8601() is its public path: a
// purely numeric string of >= 10 digits is read as an epoch and normalized by
// magnitude. Returns the normalized ns, or -1 when the parser rejected it.
struct NormCase {
    const char* digits;
    bool accepted;
    int64_t expected_ns;
};

int64_t normalize_via_public_api(const char* digits, bool* accepted) {
    Instant in;
    *accepted = cyber::time::parse_iso8601(digits, in);
    if (!*accepted) return -1;
    // A parsed epoch has no monotonic meaning; mono_ns mirrors wall_ns.
    check(in.mono_ns == in.wall_ns, std::string("parse_iso8601 mirrors mono_ns for ") + digits);
    return in.wall_ns;
}

void test_normalize_matrix() {
    const NormCase cases[] = {
        // value                                   accepted  normalized ns
        {"0000000000", true, 0},                                  // zero
        {"1000000000", true, 1'000'000'000'000'000'000LL},        // 1e9 s
        {"999999999999", true, kInt64Max},                        // 1 below ms: s, saturates
        {"1000000000000", true, 1'000'000'000'000'000'000LL},     // 1e12 ms
        {"99999999999999", true, kInt64Max},                      // 1 below us: ms, saturates
        {"100000000000000", true, 100'000'000'000'000'000LL},     // 1e14 us
        {"99999999999999999", true, kInt64Max},                   // 1 below ns: us, saturates
        {"100000000000000000", true, 100'000'000'000'000'000LL},  // 1e17 ns
        {"9223372036854775807", true, kInt64Max},                 // INT64_MAX ns
        // Typed refusals, never a silent unit guess:
        {"999999999", false, 0},           // < 10 digits is not an epoch
        {"-1000000000", false, 0},          // negative epoch: public path rejects
        {"9223372036854775808", false, 0},  // INT64_MAX + 1 overflows the accumulator
    };
    for (const NormCase& c : cases) {
        bool accepted = false;
        const int64_t got = normalize_via_public_api(c.digits, &accepted);
        check(accepted == c.accepted, std::string("acceptance of ") + c.digits);
        if (c.accepted) check_i64(got, c.expected_ns, std::string("normalize ") + c.digits);
    }

    // Monotonicity inside each unit band (non-strict: saturation clamps).
    bool ok = false;
    const auto non_decreasing = [&ok](const std::vector<const char*>& ascending,
                                      const std::string& band) {
        int64_t prev = std::numeric_limits<int64_t>::min();
        for (const char* digits : ascending) {
            const int64_t got = normalize_via_public_api(digits, &ok);
            check(ok && prev <= got, "normalize is non-decreasing within the " + band + " band");
            prev = got;
        }
    };
    non_decreasing({"1000000000", "1700000000", "9200000000"}, "s");
    non_decreasing({"1000000000000", "1700000000000", "9200000000000"}, "ms");
    non_decreasing({"100000000000000", "170000000000000", "9200000000000000"}, "us");
    non_decreasing({"100000000000000000", "1700000000000000000", "9223372036854775807"}, "ns");

    // Magnitude-based unit guessing is inherently ambiguous at a threshold:
    // the largest value of the smaller unit saturates to INT64_MAX while the
    // first value of the next unit is a far smaller instant. This is pinned
    // (not hidden) so a future change to the heuristic is visible.
    check(normalize_via_public_api("999999999999", &ok) >
              normalize_via_public_api("1000000000000", &ok),
          "pinned: s|ms boundary is discontinuous");
    check(normalize_via_public_api("99999999999999", &ok) >
              normalize_via_public_api("100000000000000", &ok),
          "pinned: ms|us boundary is discontinuous");
    check(normalize_via_public_api("99999999999999999", &ok) >
              normalize_via_public_api("100000000000000000", &ok),
          "pinned: us|ns boundary is discontinuous");

    // The same instant expressed in every unit normalizes to the same ns.
    const int64_t common = 1'767'225'600'000'000'000LL; // 2026-01-01T00:00:00Z
    const char* units[] = {"1767225600", "1767225600000", "1767225600000000",
                           "1767225600000000000"};
    for (const char* u : units) {
        check_i64(normalize_via_public_api(u, &ok), common,
                  std::string("unit equivalence for ") + u);
        check(ok, std::string("unit string accepted: ") + u);
    }
}

void test_antigravity_regression() {
    // The Antigravity stamp that produced year 58,000 when read as ms.
    const char* kAntigravity = "1767225600123000000";
    Instant at;
    check(cyber::time::parse_iso8601(kAntigravity, at), "Antigravity ns stamp parses");
    check_i64(at.wall_ns, 1'767'225'600'123'000'000LL, "Antigravity ns passed through unchanged");
    const CivilTime c = cyber::time::to_utc(at);
    check(c.year == 2026 && c.month == 1 && c.day == 1, "Antigravity stamp is 2026-01-01");
    check(c.hour == 0 && c.minute == 0 && c.second == 0, "Antigravity stamp is midnight");
    check_i64(c.nanos, 123'000'000, "Antigravity stamp keeps 123 ms");
    check(cyber::time::format_iso8601(at) == "2026-01-01T00:00:00.123000000Z",
          "Antigravity stamp formats exactly");
}

// -------------------------------------------------------------- 2. sleep zone

void test_sleep_zone() {
    struct HourCase {
        int hour;
        bool quiet;
    };
    const HourCase hours[] = {
        {20, false}, {21, true}, {23, true}, {0, true}, {8, true}, {9, false}, {14, false},
    };
    for (const HourCase& h : hours) {
        check(cyber::fleet::quiet_hours_at(h.hour) == h.quiet,
              "21:00-09:00 classification at hour " + std::to_string(h.hour));
    }
    // Boundaries: 21 inclusive, 9 exclusive.
    check(cyber::fleet::quiet_hours_at(21), "21:00 is inside the sleep zone");
    check(!cyber::fleet::quiet_hours_at(9), "09:00 is outside the sleep zone");
    // An explicit [22, 9) window behaves the same way.
    check(cyber::fleet::quiet_hours_at(22, 22, 9), "22:00 start is inclusive");
    check(!cyber::fleet::quiet_hours_at(9, 22, 9), "09:00 end is exclusive");
    check(!cyber::fleet::quiet_hours_at(14, 9, 9), "start == end disables the window");
    // An unreadable hour is NODATA, never "not quiet".
    check(!cyber::fleet::quiet_hours_at(-1), "hour -1 (NODATA) is never reported quiet");
    check(!cyber::fleet::quiet_hours_at(24), "hour 24 is rejected");

    // No injected hour: the oracle must read the real local hour, not a
    // hardcoded 14.
    const auto now_tp = std::chrono::system_clock::now();
    const cyber::runtime::QuietHoursResult local =
        cyber::runtime::quiet_hours_at(now_tp, 21, 9, "");
    check(local.resolved, "system local zone resolves");
    const std::time_t tt = std::chrono::system_clock::to_time_t(now_tp);
    std::tm tm{};
    localtime_r(&tt, &tm);
    check(local.local_hour == tm.tm_hour, "oracle reads the real local hour");
    check(local.quiet == (tm.tm_hour >= 21 || tm.tm_hour < 9),
          "oracle classifies the real local hour");

    // A fixed instant proves the hour is computed rather than constant 14:
    // 2026-01-01T00:00:00Z is hour 0 (quiet), +14h is hour 14 (awake).
    const std::chrono::system_clock::time_point epoch =
        std::chrono::system_clock::time_point{} + std::chrono::seconds{1'767'225'600};
    const auto utc0 = cyber::runtime::quiet_hours_at(epoch, 21, 9, "UTC");
    check(utc0.resolved, "UTC zone resolves");
    check(utc0.local_hour == 0, "midnight UTC is hour 0, not a constant 14");
    check(utc0.quiet, "midnight UTC is in the sleep zone");
    const auto utc14 = cyber::runtime::quiet_hours_at(
        epoch + std::chrono::hours{14}, 21, 9, "UTC");
    check(utc14.local_hour == 14, "14:00 UTC is hour 14");
    check(!utc14.quiet, "14:00 UTC is outside the sleep zone");
}

// ------------------------------------------------------- 3. SubQ expiry horizon

void test_subq_expiry_horizon() {
    const int64_t expiry_s = 1'767'225'600; // 2026-01-01T00:00:00Z

    cyber::fleet::ProviderSpec lease;
    lease.name = "subq-savant";
    lease.kind = "subq";
    lease.expires_iso8601 = "2026-01-01T00:00:00Z";

    bool invalid = true;
    check(!cyber::fleet::provider_expired(lease, expiry_s - 1, &invalid),
          "lease is live 1s before T");
    check(!invalid, "live lease has a valid expiry");
    check(cyber::fleet::provider_expired(lease, expiry_s, &invalid),
          "lease is expired exactly at T");
    check(cyber::fleet::provider_expired(lease, expiry_s + 1),
          "lease is expired 1s after T");

    cyber::fleet::ProviderSpec forever; // empty expiry: never expires
    check(!cyber::fleet::provider_expired(forever, kInt64Max), "empty expiry never expires");

    lease.expires_iso8601 = "garbage";
    invalid = false;
    check(cyber::fleet::provider_expired(lease, expiry_s, &invalid),
          "unparseable lease fails closed");
    check(invalid, "unparseable lease is typed invalid");

    // temporal's own availability horizon for the same lease instant.
    cyber::time::Window window{"subq-savant", "subq", 0, 0, true, "2026-01-01T00:00:00Z"};
    Instant before;
    Instant at;
    Instant after;
    check(cyber::time::parse_iso8601("2025-12-31T23:59:59Z", before), "parse T-1s");
    check(cyber::time::parse_iso8601("2026-01-01T00:00:00Z", at), "parse T");
    check(cyber::time::parse_iso8601("2026-01-01T00:00:01Z", after), "parse T+1s");
    check(!cyber::time::window_expired(window, before), "window horizon live before T");
    check(cyber::time::window_open(window, before), "window lookup succeeds before T");
    check(cyber::time::window_expired(window, at), "window horizon expired at T");
    check(!cyber::time::window_open(window, at), "window lookup is closed at T, never silent");
    check(!cyber::time::window_open(window, after), "window lookup is closed after T");

    // Production registry path: an expired requested lease is skipped with a
    // typed reason and a live lease is selected instead.
    const fs::path toml = scratch_dir() / ("providers_" + std::to_string(::getpid()) + ".toml");
    std::error_code ec;
    fs::create_directories(scratch_dir(), ec);
    {
        std::ofstream out(toml, std::ios::trunc);
        out << "[[provider]]\n"
               "name = \"alpha-lease\"\n"
               "kind = \"openai\"\n"
               "base_url = \"https://alpha.example/v1\"\n"
               "api_key_env = \"TEST_ALPHA_KEY\"\n"
               "model_ids = [\"alpha-1\"]\n"
               "priority = 10\n"
               "enabled = true\n"
               "expires_iso8601 = \"2000-01-01T00:00:00Z\"\n"
               "\n[[provider]]\n"
               "name = \"alpha-live\"\n"
               "kind = \"openai\"\n"
               "base_url = \"https://alpha.example/v1\"\n"
               "api_key_env = \"TEST_ALPHA_KEY\"\n"
               "model_ids = [\"alpha-2\"]\n"
               "priority = 5\n"
               "enabled = true\n"
               "expires_iso8601 = \"2999-12-31\"\n";
    }
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    check(reg.load(toml.string(), &err), "provider registry loads: " + err);
    const cyber::fleet::ProviderSpec* chosen = reg.select("alpha-lease");
    check(chosen != nullptr && chosen->name == "alpha-live",
          "expired lease is never selected; live lease wins");
    check(reg.receipt().find("requested-expired") != std::string::npos,
          "registry receipt records the typed expired skip");
    fs::remove(toml, ec);
}

// -------------------------------------------------- 4. SLA countdown persistence

struct Sqlite {
    sqlite3* db = nullptr;
    ~Sqlite() {
        if (db != nullptr) sqlite3_close(db);
    }
    bool open(const fs::path& path) {
        return sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK;
    }
    bool exec(const std::string& sql) {
        char* msg = nullptr;
        const int rc = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &msg);
        sqlite3_free(msg);
        return rc == SQLITE_OK;
    }
    bool i64(const std::string& sql, int64_t* out) {
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) return false;
        bool ok = false;
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            *out = sqlite3_column_int64(stmt, 0);
            ok = true;
        }
        sqlite3_finalize(stmt);
        return ok;
    }
};

struct SlaFixture {
    fs::path base;
    SlaFixture() : base(scratch_dir() / ("sla_" + std::to_string(::getpid()))) {
        std::error_code ec;
        fs::remove_all(base, ec);
        fs::create_directories(base / "ledger", ec);
        fs::create_directories(base / "root", ec);
    }
    ~SlaFixture() {
        std::error_code ec;
        fs::remove_all(base, ec);
    }
    cyber::project::ProjectContext make() const {
        cyber::project::ProjectContext ctx;
        ctx.id = "proj_sla";
        ctx.root = (base / "root").string();
        ctx.ledger_dir = (base / "ledger").string();
        ctx.rights = "owned";
        return ctx;
    }
    fs::path portfolio() const { return base / "portfolio.db"; }
};

void test_sla_countdown_persistence() {
    SlaFixture fx;
    const uint64_t started_ns = 1'767'225'600'000'000'000ull; // 2026-01-01T00:00:00Z
    const uint64_t duration_s = 3600;
    const uint64_t deadline_ns = started_ns + duration_s * 1'000'000'000ull;
    const uint64_t now_ns = started_ns + 600ull * 1'000'000'000ull; // 10 min in

    uint64_t deadline_before = 0;
    uint64_t remaining_before = 0;
    {
        cyber::project::ProjectRegistry reg;
        std::string err;
        check(reg.attach_portfolio(fx.portfolio().string(), &err), "attach portfolio: " + err);
        check(reg.open(fx.make(), &err), "open project: " + err);
        check(reg.set_sla("proj_sla", started_ns, duration_s, &err), "set SLA: " + err);
        check(reg.checkpoint(&err), "checkpoint portfolio: " + err);
        const auto* ctx = reg.get("proj_sla");
        check(ctx != nullptr, "project is open");
        if (ctx == nullptr) return;
        deadline_before = ctx->sla_deadline_ns;
        remaining_before = deadline_before > now_ns ? deadline_before - now_ns : 0;
        check_i64(static_cast<int64_t>(deadline_before), static_cast<int64_t>(deadline_ns),
                  "deadline derived once from start + duration");
    }

    // rc=42 restart: the in-memory registry is gone; a fresh instance reloads
    // the same durable row from .cyber/portfolio.db.
    {
        cyber::project::ProjectRegistry reg;
        std::string err;
        check(reg.attach_portfolio(fx.portfolio().string(), &err), "reattach portfolio: " + err);
        check(reg.open(fx.make(), &err), "reopen project: " + err);
        const auto* ctx = reg.get("proj_sla");
        check(ctx != nullptr, "project reloads");
        if (ctx == nullptr) return;
        check_i64(static_cast<int64_t>(ctx->sla_deadline_ns),
                  static_cast<int64_t>(deadline_before), "deadline identical after reload");
        check_i64(static_cast<int64_t>(ctx->sla_started_ns),
                  static_cast<int64_t>(started_ns), "start identical after reload");
        check(ctx->sla_duration_s == duration_s, "duration identical after reload");
        const uint64_t remaining_after =
            ctx->sla_deadline_ns > now_ns ? ctx->sla_deadline_ns - now_ns : 0;
        check_i64(static_cast<int64_t>(remaining_after),
                  static_cast<int64_t>(remaining_before),
                  "remaining time identical after reload (no reset)");
        check(ctx->sla_deadline_ns != now_ns + duration_s * 1'000'000'000ull,
              "deadline was not reset to now + duration");
    }

    // Direct witness of the durable row, after the registry released the file.
    {
        Sqlite db;
        check(db.open(fx.portfolio()), "open portfolio.db directly");
        int64_t persisted = -1;
        check(db.i64("SELECT sla_deadline_ns FROM portfolio_projects WHERE project_id='proj_sla'",
                     &persisted),
              "portfolio row exists");
        check_i64(persisted, static_cast<int64_t>(deadline_ns), "persisted deadline is exact");
    }

    // Negative control: deleting the row makes a fresh reload lose the
    // deadline, so the identity checks above are not vacuous.
    {
        Sqlite db;
        check(db.open(fx.portfolio()), "reopen portfolio.db for tamper");
        check(db.exec("DELETE FROM portfolio_projects WHERE project_id='proj_sla'"),
              "delete persisted SLA row");
    }
    {
        cyber::project::ProjectRegistry reg;
        std::string err;
        check(reg.attach_portfolio(fx.portfolio().string(), &err), "attach after tamper: " + err);
        check(reg.open(fx.make(), &err), "open after tamper: " + err);
        const auto* ctx = reg.get("proj_sla");
        check(ctx != nullptr && ctx->sla_deadline_ns == 0,
              "without the row the deadline is lost (control)");
    }
}

// ------------------------------------------------------- 5. negative control

// Test-only calendar conversion (Howard Hinnant's civil-from-days) so the
// negative control is independent of temporal.cpp's private helpers.
void civil_from_days(int64_t z, int64_t* year, unsigned* month, unsigned* day) {
    z += 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const unsigned doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const int64_t y = static_cast<int64_t>(yoe) + era * 400;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    *day = doy - (153 * mp + 2) / 5 + 1;
    *month = mp < 10 ? mp + 3 : mp - 9;
    *year = y + (*month <= 2 ? 1 : 0);
}

int64_t year_of_epoch_ms(int64_t epoch_ms) {
    const int64_t days = epoch_ms / 86'400'000; // positive inputs only
    int64_t y = 0;
    unsigned m = 0;
    unsigned d = 0;
    civil_from_days(days, &y, &m, &d);
    return y;
}

void test_ms_only_negative_control() {
    // Reconstruction of the documented pre-fix path (Plan 30 line 499): the
    // converter only knew how to turn microseconds into milliseconds, so a
    // nanosecond stamp took that branch and was then read as milliseconds.
    const auto ms_only_normalize = [](int64_t raw) {
        return raw >= 1'000'000'000'000LL ? raw / 1000 : raw;
    };
    const int64_t antigravity_ns = 1'767'225'600'123'000'000LL;
    const int64_t buggy_ms = ms_only_normalize(antigravity_ns);
    const int64_t buggy_year = year_of_epoch_ms(buggy_ms);
    std::cout << "ms-only path: " << antigravity_ns << " ns -> " << buggy_ms
              << " ms -> year " << buggy_year << "\n";
    check(buggy_year > 57'000 && buggy_year < 59'000,
          "ms-only path reproduces the year-58,000 class failure");
    check(buggy_year != 2026, "ms-only path is not 2026");

    // The same converter is correct once the value is really milliseconds, so
    // the control above isolates the unit bug rather than a broken calendar.
    check(year_of_epoch_ms(antigravity_ns / 1'000'000) == 2026,
          "same converter reads a true ms stamp as 2026");

    // Production path disagrees with the buggy path on the same input.
    Instant at;
    check(cyber::time::parse_iso8601(std::to_string(antigravity_ns), at),
          "production parses the Antigravity stamp");
    check(cyber::time::to_utc(at).year == 2026,
          "production maps the Antigravity stamp to 2026");
    check(cyber::time::to_utc(at).year != static_cast<int>(buggy_year),
          "production and ms-only path disagree (regression would show)");
}

} // namespace

int main() {
    test_normalize_matrix();
    test_antigravity_regression();
    test_sleep_zone();
    test_subq_expiry_horizon();
    test_sla_countdown_persistence();
    test_ms_only_negative_control();

    if (g_failed == 0) {
        std::cout << "ALL TEMPORAL E2E TESTS PASSED (" << g_passed << " checks)\n";
        return 0;
    }
    std::cerr << g_failed << " TEMPORAL E2E CHECK(S) FAILED (" << g_passed << " passed)\n";
    return 1;
}
