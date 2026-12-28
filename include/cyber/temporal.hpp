#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

/*
 * Temporal awareness for the harness (clean-room C++23).
 *
 * The harness has to know "when" as well as "what": the wall clock for
 * calendar and deadlines, the monotonic clock for durations, local civil time
 * for quiet hours, and per-provider availability windows whose access can
 * expire.
 *
 * Two clocks, one Instant:
 *   - wall_ns  : CLOCK_REALTIME, calendar/deadline math (can jump).
 *   - mono_ns  : CLOCK_MONOTONIC, elapsed-time math (never jumps).
 *
 * Everything that needs the current time takes an explicit Instant or a
 * Clock.  Tests inject a fixed ClockFn; production uses now()/real_clock().
 * No network time, no hidden global clock.
 */

namespace cyber::time {

struct Instant {
    int64_t wall_ns = 0; /* CLOCK_REALTIME nanoseconds since the Unix epoch */
    int64_t mono_ns = 0; /* CLOCK_MONOTONIC nanoseconds, for durations only   */
};

/* Returns the process clock (wall + monotonic sampled together). */
Instant now();

using ClockFn = std::function<Instant()>;

/* ClockFn bound to the real process clock. */
ClockFn real_clock();

/* Injectable clock: construct with a fixed/lambda ClockFn in tests. */
class Clock {
public:
    explicit Clock(ClockFn fn = real_clock());
    Instant now() const;

private:
    ClockFn fn_;
};

/* ---------------------------------------------------------------- calendar */

/* Civil time. weekday is 0=Sunday .. 6=Saturday (matches struct tm::tm_wday). */
struct CivilTime {
    int year = 1970;
    int month = 1;
    int day = 1;
    int hour = 0;
    int minute = 0;
    int second = 0;
    int64_t nanos = 0;
    int weekday = 4; /* 1970-01-01 was a Thursday */
};

CivilTime to_utc(Instant at);
CivilTime to_local(Instant at);

/* Local UTC offset in seconds at `at` (from localtime_r/timegm, no network). */
int local_utc_offset_seconds(Instant at);

/* ISO-8601: "YYYY-MM-DDTHH:MM:SS[.fffffffff]Z" (UTC) or "+HH:MM" (local). */
std::string format_iso8601(Instant at);
std::string format_iso8601_local(Instant at);

/* Parses "YYYY-MM-DDTHH:MM:SS[.frac](Z|+HH:MM|-HH:MM)" (missing zone = UTC).
 * A parsed Instant has wall_ns set; mono_ns mirrors it (no monotonic meaning). */
bool parse_iso8601(std::string_view text, Instant& out);

/* Same UTC civil date. */
bool same_day(Instant a, Instant b);

/* Same local civil date (quiet-hours aware). */
bool same_local_day(Instant a, Instant b);

/* ------------------------------------------------------- deadlines/staleness */

/* A deadline is a wall-clock instant; expired at `at` when at >= deadline. */
bool expired(Instant deadline, Instant at = now());

/* Human age: "now", "12s ago", "3m 4s ago", "in 2h 5m". Negative = future. */
std::string age_human(int64_t ns);

enum class Freshness { Fresh, Stale, Expired, Unknown };

std::string to_string(Freshness f);

struct FreshnessThresholds {
    int64_t fresh_ns = 0; /* age <= fresh_ns          -> Fresh   */
    int64_t stale_ns = 0; /* age <= stale_ns          -> Stale   */
                          /* age >  stale_ns          -> Expired */
};

/* Per-artifact-kind policy. Unknown kinds get the conservative default. */
FreshnessThresholds thresholds_for(std::string_view artifact_kind);

/* Negative ages (future timestamps / clock skew) are Unknown, never Fresh. */
Freshness classify_age(int64_t age_ns, const FreshnessThresholds& thresholds);
Freshness freshness(Instant produced_at, Instant at, std::string_view artifact_kind);

/* ------------------------------------------------------ availability windows */

/*
 * A Window is an *availability* window in local civil time.
 *   - start_hour == end_hour : available all day.
 *   - start_hour <  end_hour : [start, end).
 *   - start_hour >  end_hour : wraps midnight, [start, 24) U [0, end).
 * An empty expires_iso8601 means "no expiry"; a non-empty one that cannot be
 * parsed is treated as expired (rights/access default-deny).
 */
struct Window {
    std::string name;
    std::string provider;
    int start_hour = 0;
    int end_hour = 0;
    bool enabled = true;
    std::string expires_iso8601;
};

bool window_expired(const Window& w, Instant at);
bool window_open(const Window& w, Instant at);

/*
 * Default policy:
 *   - local GPU: quiet hours are 21:00-09:00 local, so it is AVAILABLE
 *     09:00-21:00 (the window below encodes availability, not the quiet span).
 *   - remote providers: available all day, but only until their expiry; the
 *     defaults carry no expiry and are therefore open until configured.
 */
std::vector<Window> default_windows();

/* ------------------------------------------------------------- snapshot */

struct ExpiringProvider {
    std::string name;
    std::string provider;
    std::string expires_iso8601;
    int64_t seconds_left = 0;
};

/* The conductor-readable view of "when": now, local calendar, active windows,
 * providers expiring within 24h, and a canonical SHA over all of it. */
struct TemporalSnapshot {
    Instant at;
    std::string utc_iso8601;
    std::string local_iso8601;
    std::string local_date; /* YYYY-MM-DD */
    std::string local_time; /* HH:MM:SS   */
    int local_utc_offset_seconds = 0;
    std::vector<Window> windows;
    std::vector<std::string> active_windows;
    std::vector<ExpiringProvider> expiring_soon;
    std::string sha256;
};

TemporalSnapshot snapshot(Instant at,
                          std::vector<Window> windows = default_windows());
TemporalSnapshot snapshot(const Clock& clock,
                          std::vector<Window> windows = default_windows());

/* Canonical JSON with a fixed field order (deterministic). */
std::string to_json(const TemporalSnapshot& snap);

} // namespace cyber::time
