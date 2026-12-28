#include "cyber/temporal.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <limits>
#include <utility>

namespace cyber::time {
namespace {

constexpr int64_t kNsPerSecond = 1'000'000'000;
constexpr int64_t kNsPerDay = 86'400 * kNsPerSecond;
constexpr int64_t kExpiringWindowNs = 24 * 3600 * kNsPerSecond;

int64_t floor_div(int64_t a, int64_t b) {
    int64_t q = a / b;
    int64_t r = a % b;
    if (r != 0 && ((r < 0) != (b < 0))) {
        --q;
    }
    return q;
}

void split_ns(int64_t ns, int64_t& sec, int64_t& nano) {
    sec = floor_div(ns, kNsPerSecond);
    nano = ns - sec * kNsPerSecond;
}

/* Howard Hinnant's civil calendar algorithms, days relative to 1970-01-01. */
int64_t days_from_civil(int y, unsigned m, unsigned d) {
    y -= (m <= 2) ? 1 : 0;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

void civil_from_days(int64_t days, int& y, unsigned& m, unsigned& d) {
    days += 719468;
    const int64_t era = (days >= 0 ? days : days - 146096) / 146097;
    const unsigned doe = static_cast<unsigned>(days - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const int64_t yv = static_cast<int64_t>(yoe) + era * 400;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    d = doy - (153 * mp + 2) / 5 + 1;
    m = mp + (mp < 10 ? 3 : -9);
    y = static_cast<int>(yv + (m <= 2 ? 1 : 0));
}

int weekday_from_days(int64_t days) {
    int wd = static_cast<int>((days + 4) % 7); /* 1970-01-01 = Thursday = 4 */
    if (wd < 0) {
        wd += 7;
    }
    return wd;
}

int days_in_month(int y, int m) {
    static constexpr int kDays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (m == 2) {
        const bool leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
        return leap ? 29 : 28;
    }
    return kDays[(m >= 1 && m <= 12) ? m - 1 : 0];
}

int parse_int(std::string_view s, std::size_t pos, std::size_t len) {
    if (pos + len > s.size()) {
        return -1;
    }
    int v = 0;
    for (std::size_t i = 0; i < len; ++i) {
        const char c = s[pos + i];
        if (c < '0' || c > '9') {
            return -1;
        }
        v = v * 10 + (c - '0');
    }
    return v;
}

std::string two(int v) {
    char b[8];
    std::snprintf(b, sizeof b, "%02d", v);
    return b;
}

std::string four(int v) {
    char b[12];
    std::snprintf(b, sizeof b, "%04d", v);
    return b;
}

std::string format_civil(const CivilTime& c, const char* zone) {
    std::string out = four(c.year) + "-" + two(c.month) + "-" + two(c.day) + "T" + two(c.hour) +
                      ":" + two(c.minute) + ":" + two(c.second);
    if (c.nanos != 0) {
        char frac[16];
        std::snprintf(frac, sizeof frac, ".%09" PRId64, c.nanos);
        out += frac;
    }
    out += zone;
    return out;
}

void canon_field(std::string& out, std::string_view v) {
    out += std::to_string(v.size());
    out += ':';
    out.append(v.data(), v.size());
    out += '|';
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    for (const char ch : s) {
        switch (ch) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default: out += ch; break;
        }
    }
    return out;
}

std::string json_str(std::string_view s) {
    return "\"" + json_escape(s) + "\"";
}

int normalize_hour(int h) { return ((h % 24) + 24) % 24; }

/* Epoch value -> nanoseconds.  Stamps arrive as ns (19 digits), us (16), ms
 * (13) or s (10); treating a nanosecond stamp as milliseconds is what produced
 * the year-58,000 display bug.  Saturating, never overflowing. */
int64_t normalize_epoch_ns(int64_t raw) {
    constexpr int64_t kMax = std::numeric_limits<int64_t>::max();
    if (raw <= 0) return 0;
    if (raw >= 100000000000000000LL) return raw; /* already nanoseconds */
    if (raw >= 100000000000000LL) {               /* microseconds */
        return raw > kMax / 1000 ? kMax : raw * 1000;
    }
    if (raw >= 1000000000000LL) {                 /* milliseconds */
        return raw > kMax / 1000000 ? kMax : raw * 1000000;
    }
    return raw > kMax / 1000000000LL ? kMax : raw * 1000000000; /* seconds */
}

bool all_digits(std::string_view s) {
    if (s.empty()) return false;
    for (const char c : s) {
        if (c < '0' || c > '9') return false;
    }
    return true;
}

} // namespace

/* ---------------------------------------------------------------- clock */

Instant now() {
    timespec wall{};
    timespec mono{};
    if (::clock_gettime(CLOCK_REALTIME, &wall) != 0) {
        wall = timespec{};
    }
    if (::clock_gettime(CLOCK_MONOTONIC, &mono) != 0) {
        mono = timespec{};
    }
    return Instant{static_cast<int64_t>(wall.tv_sec) * kNsPerSecond + wall.tv_nsec,
                   static_cast<int64_t>(mono.tv_sec) * kNsPerSecond + mono.tv_nsec};
}

ClockFn real_clock() { return []() { return now(); }; }

Clock::Clock(ClockFn fn) : fn_(std::move(fn)) {
    if (!fn_) {
        fn_ = real_clock();
    }
}

Instant Clock::now() const { return fn_(); }

/* ------------------------------------------------------------- calendar */

CivilTime to_utc(Instant at) {
    int64_t sec = 0;
    int64_t nano = 0;
    split_ns(at.wall_ns, sec, nano);
    const int64_t days = floor_div(sec, 86'400);
    const int64_t rem = sec - days * 86'400;
    CivilTime c;
    unsigned m = 1;
    unsigned d = 1;
    int y = 1970;
    civil_from_days(days, y, m, d);
    c.year = y;
    c.month = static_cast<int>(m);
    c.day = static_cast<int>(d);
    c.hour = static_cast<int>(rem / 3600);
    c.minute = static_cast<int>((rem % 3600) / 60);
    c.second = static_cast<int>(rem % 60);
    c.nanos = nano;
    c.weekday = weekday_from_days(days);
    return c;
}

CivilTime to_local(Instant at) {
    int64_t sec = 0;
    int64_t nano = 0;
    split_ns(at.wall_ns, sec, nano);
    const std::time_t t = static_cast<std::time_t>(sec);
    std::tm tm{};
    if (::localtime_r(&t, &tm) == nullptr) {
        return to_utc(at);
    }
    CivilTime c;
    c.year = tm.tm_year + 1900;
    c.month = tm.tm_mon + 1;
    c.day = tm.tm_mday;
    c.hour = tm.tm_hour;
    c.minute = tm.tm_min;
    c.second = tm.tm_sec;
    c.nanos = nano;
    c.weekday = tm.tm_wday;
    return c;
}

int local_utc_offset_seconds(Instant at) {
    int64_t sec = 0;
    int64_t nano = 0;
    split_ns(at.wall_ns, sec, nano);
    const std::time_t t = static_cast<std::time_t>(sec);
    std::tm tm{};
    if (::localtime_r(&t, &tm) == nullptr) {
        return 0;
    }
    std::tm as_utc = tm;
    const std::time_t local_as_utc = ::timegm(&as_utc);
    if (local_as_utc == static_cast<std::time_t>(-1)) {
        return 0;
    }
    return static_cast<int>(std::difftime(local_as_utc, t));
}

std::string format_iso8601(Instant at) { return format_civil(to_utc(at), "Z"); }

std::string format_iso8601_local(Instant at) {
    const CivilTime c = to_local(at);
    const int off = local_utc_offset_seconds(at);
    const char sign = off < 0 ? '-' : '+';
    const int abs_off = off < 0 ? -off : off;
    const std::string zone = std::string(1, sign) + two(abs_off / 3600) + ":" + two((abs_off % 3600) / 60);
    return format_civil(c, zone.c_str());
}

bool parse_iso8601(std::string_view s, Instant& out) {
    /* Numeric epoch (ns/us/ms/s) is normalized by magnitude; the previous
     * behavior treated nanosecond stamps as milliseconds (year 58,000). */
    if (s.size() >= 10 && all_digits(s)) {
        int64_t raw = 0;
        for (const char c : s) {
            const int digit = c - '0';
            if (raw > (std::numeric_limits<int64_t>::max() - digit) / 10) return false;
            raw = raw * 10 + digit;
        }
        const int64_t ns = normalize_epoch_ns(raw);
        out = Instant{ns, ns};
        return true;
    }
    if (s.size() < 19) {
        return false;
    }
    if (s[4] != '-' || s[7] != '-' || (s[10] != 'T' && s[10] != ' ') || s[13] != ':' ||
        s[16] != ':') {
        return false;
    }
    const int year = parse_int(s, 0, 4);
    const int month = parse_int(s, 5, 2);
    const int day = parse_int(s, 8, 2);
    const int hour = parse_int(s, 11, 2);
    const int minute = parse_int(s, 14, 2);
    const int second = parse_int(s, 17, 2);
    if (year < 0 || month < 1 || month > 12 || day < 1 || day > days_in_month(year, month) ||
        hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 60) {
        return false;
    }

    std::size_t pos = 19;
    int64_t frac_ns = 0;
    if (pos < s.size() && s[pos] == '.') {
        ++pos;
        int digits = 0;
        while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9' && digits < 9) {
            frac_ns = frac_ns * 10 + (s[pos] - '0');
            ++pos;
            ++digits;
        }
        if (digits == 0) {
            return false;
        }
        while (digits < 9) {
            frac_ns *= 10;
            ++digits;
        }
    }

    int offset_seconds = 0;
    if (pos < s.size()) {
        const char z = s[pos];
        if (z == 'Z' || z == 'z') {
            ++pos;
        } else if (z == '+' || z == '-') {
            ++pos;
            const int oh = parse_int(s, pos, 2);
            if (oh < 0) {
                return false;
            }
            pos += 2;
            int om = 0;
            if (pos < s.size() && s[pos] == ':') {
                ++pos;
            }
            if (pos < s.size()) {
                om = parse_int(s, pos, 2);
                if (om < 0) {
                    return false;
                }
                pos += 2;
            }
            if (oh > 23 || om > 59) {
                return false;
            }
            offset_seconds = oh * 3600 + om * 60;
            if (z == '-') {
                offset_seconds = -offset_seconds;
            }
        } else {
            return false;
        }
    }
    if (pos != s.size()) {
        return false;
    }

    const int64_t days = days_from_civil(year, static_cast<unsigned>(month), static_cast<unsigned>(day));
    const int64_t secs = days * 86'400 + hour * 3600 + minute * 60 + second - offset_seconds;
    const int64_t wall_ns = secs * kNsPerSecond + frac_ns;
    out = Instant{wall_ns, wall_ns};
    return true;
}

bool same_day(Instant a, Instant b) {
    const CivilTime ca = to_utc(a);
    const CivilTime cb = to_utc(b);
    return ca.year == cb.year && ca.month == cb.month && ca.day == cb.day;
}

bool same_local_day(Instant a, Instant b) {
    const CivilTime ca = to_local(a);
    const CivilTime cb = to_local(b);
    return ca.year == cb.year && ca.month == cb.month && ca.day == cb.day;
}

/* -------------------------------------------------- deadlines/staleness */

bool expired(Instant deadline, Instant at) { return at.wall_ns >= deadline.wall_ns; }

std::string age_human(int64_t ns) {
    if (ns == 0) {
        return "now";
    }
    const bool future = ns < 0;
    const uint64_t mag = future ? (~static_cast<uint64_t>(ns) + 1u)
                               : static_cast<uint64_t>(ns);

    struct Unit {
        const char* suffix;
        uint64_t ns;
    };
    static constexpr Unit kUnits[] = {
        {"d", 86'400ull * 1'000'000'000ull}, {"h", 3'600ull * 1'000'000'000ull},
        {"m", 60ull * 1'000'000'000ull},     {"s", 1'000'000'000ull},
        {"ms", 1'000'000ull},                {"us", 1'000ull},
        {"ns", 1ull},
    };

    std::string out;
    uint64_t left = mag;
    int parts = 0;
    for (const Unit& u : kUnits) {
        if (left < u.ns) {
            continue;
        }
        const uint64_t v = left / u.ns;
        left %= u.ns;
        if (parts != 0) {
            out += ' ';
        }
        out += std::to_string(v);
        out += u.suffix;
        if (++parts == 2) {
            break;
        }
    }
    if (parts == 0) {
        out = "0ns";
    }
    return future ? ("in " + out) : (out + " ago");
}

std::string to_string(Freshness f) {
    switch (f) {
        case Freshness::Fresh: return "fresh";
        case Freshness::Stale: return "stale";
        case Freshness::Expired: return "expired";
        case Freshness::Unknown: return "unknown";
    }
    return "unknown";
}

FreshnessThresholds thresholds_for(std::string_view artifact_kind) {
    constexpr int64_t s = kNsPerSecond;
    constexpr int64_t m = 60 * s;
    constexpr int64_t h = 3600 * s;
    constexpr int64_t d = 86'400 * s;
    if (artifact_kind == "telemetry") {
        return {5 * s, 60 * s};
    }
    if (artifact_kind == "receipt") {
        return {24 * h, 7 * d};
    }
    if (artifact_kind == "index") {
        return {h, 24 * h};
    }
    if (artifact_kind == "config") {
        return {12 * h, 7 * d};
    }
    if (artifact_kind == "provider-window") {
        return {m, 15 * m};
    }
    /* Conservative default: five minutes fresh, one hour stale. */
    return {5 * m, h};
}

Freshness classify_age(int64_t age_ns, const FreshnessThresholds& t) {
    if (age_ns < 0) {
        return Freshness::Unknown;
    }
    if (age_ns <= t.fresh_ns) {
        return Freshness::Fresh;
    }
    if (age_ns <= t.stale_ns) {
        return Freshness::Stale;
    }
    return Freshness::Expired;
}

Freshness freshness(Instant produced_at, Instant at, std::string_view artifact_kind) {
    return classify_age(at.wall_ns - produced_at.wall_ns, thresholds_for(artifact_kind));
}

/* --------------------------------------------------- availability windows */

bool window_expired(const Window& w, Instant at) {
    if (w.expires_iso8601.empty()) {
        return false;
    }
    Instant exp;
    if (!parse_iso8601(w.expires_iso8601, exp)) {
        return true; /* unparseable access expiry: default-deny */
    }
    return at.wall_ns >= exp.wall_ns;
}

bool window_open(const Window& w, Instant at) {
    if (!w.enabled || window_expired(w, at)) {
        return false;
    }
    const int hour = normalize_hour(to_local(at).hour);
    const int start = normalize_hour(w.start_hour);
    const int end = normalize_hour(w.end_hour);
    if (start == end) {
        return true;
    }
    if (start < end) {
        return hour >= start && hour < end;
    }
    return hour >= start || hour < end;
}

std::vector<Window> default_windows() {
    std::vector<Window> out;
    out.push_back(Window{"local-gpu", "local", 9, 21, true, ""});
    out.push_back(Window{"remote-primary", "remote", 0, 0, true, ""});
    out.push_back(Window{"remote-burst", "remote", 0, 0, true, ""});
    return out;
}

/* ------------------------------------------------------------- snapshot */

TemporalSnapshot snapshot(Instant at, std::vector<Window> windows) {
    TemporalSnapshot snap;
    snap.at = at;
    snap.utc_iso8601 = format_iso8601(at);
    snap.local_iso8601 = format_iso8601_local(at);
    const CivilTime local = to_local(at);
    char date[16];
    char clock[16];
    std::snprintf(date, sizeof date, "%04d-%02d-%02d", local.year, local.month, local.day);
    std::snprintf(clock, sizeof clock, "%02d:%02d:%02d", local.hour, local.minute, local.second);
    snap.local_date = date;
    snap.local_time = clock;
    snap.local_utc_offset_seconds = local_utc_offset_seconds(at);
    snap.windows = std::move(windows);

    for (const Window& w : snap.windows) {
        if (window_open(w, at)) {
            snap.active_windows.push_back(w.name);
        }
        if (w.expires_iso8601.empty()) {
            continue;
        }
        Instant exp;
        if (!parse_iso8601(w.expires_iso8601, exp)) {
            continue;
        }
        const int64_t delta = exp.wall_ns - at.wall_ns;
        if (delta >= 0 && delta <= kExpiringWindowNs) {
            snap.expiring_soon.push_back(
                ExpiringProvider{w.name, w.provider, w.expires_iso8601, delta / kNsPerSecond});
        }
    }
    std::sort(snap.expiring_soon.begin(), snap.expiring_soon.end(),
              [](const ExpiringProvider& a, const ExpiringProvider& b) {
                  if (a.seconds_left != b.seconds_left) {
                      return a.seconds_left < b.seconds_left;
                  }
                  if (a.name != b.name) {
                      return a.name < b.name;
                  }
                  return a.provider < b.provider;
              });

    /* Canonical digest: length-prefixed fields, fixed order. */
    std::string c;
    canon_field(c, "temporal/v1");
    canon_field(c, std::to_string(at.wall_ns));
    canon_field(c, snap.utc_iso8601);
    canon_field(c, snap.local_iso8601);
    canon_field(c, snap.local_date);
    canon_field(c, snap.local_time);
    canon_field(c, std::to_string(snap.local_utc_offset_seconds));
    for (const Window& w : snap.windows) {
        canon_field(c, "w");
        canon_field(c, w.name);
        canon_field(c, w.provider);
        canon_field(c, std::to_string(w.start_hour));
        canon_field(c, std::to_string(w.end_hour));
        canon_field(c, w.enabled ? "1" : "0");
        canon_field(c, w.expires_iso8601);
    }
    for (const std::string& a : snap.active_windows) {
        canon_field(c, "a");
        canon_field(c, a);
    }
    for (const ExpiringProvider& e : snap.expiring_soon) {
        canon_field(c, "e");
        canon_field(c, e.name);
        canon_field(c, e.provider);
        canon_field(c, e.expires_iso8601);
        canon_field(c, std::to_string(e.seconds_left));
    }
    snap.sha256 = core::sha256_hex(c);
    return snap;
}

TemporalSnapshot snapshot(const Clock& clock, std::vector<Window> windows) {
    return snapshot(clock.now(), std::move(windows));
}

std::string to_json(const TemporalSnapshot& snap) {
    std::string out;
    out += "{\"at_ns\":" + std::to_string(snap.at.wall_ns);
    out += ",\"utc\":" + json_str(snap.utc_iso8601);
    out += ",\"local\":" + json_str(snap.local_iso8601);
    out += ",\"local_date\":" + json_str(snap.local_date);
    out += ",\"local_time\":" + json_str(snap.local_time);
    out += ",\"local_offset_seconds\":" + std::to_string(snap.local_utc_offset_seconds);
    out += ",\"windows\":[";
    for (std::size_t i = 0; i < snap.windows.size(); ++i) {
        const Window& w = snap.windows[i];
        if (i) {
            out += ',';
        }
        out += "{\"name\":" + json_str(w.name);
        out += ",\"provider\":" + json_str(w.provider);
        out += ",\"start_hour\":" + std::to_string(w.start_hour);
        out += ",\"end_hour\":" + std::to_string(w.end_hour);
        out += ",\"enabled\":";
        out += w.enabled ? "true" : "false";
        out += ",\"expires\":";
        out += w.expires_iso8601.empty() ? std::string("null") : json_str(w.expires_iso8601);
        out += '}';
    }
    out += "],\"active_windows\":[";
    for (std::size_t i = 0; i < snap.active_windows.size(); ++i) {
        if (i) {
            out += ',';
        }
        out += json_str(snap.active_windows[i]);
    }
    out += "],\"expiring_soon\":[";
    for (std::size_t i = 0; i < snap.expiring_soon.size(); ++i) {
        const ExpiringProvider& e = snap.expiring_soon[i];
        if (i) {
            out += ',';
        }
        out += "{\"name\":" + json_str(e.name);
        out += ",\"provider\":" + json_str(e.provider);
        out += ",\"expires\":" + json_str(e.expires_iso8601);
        out += ",\"seconds_left\":" + std::to_string(e.seconds_left);
        out += '}';
    }
    out += "],\"sha256\":" + json_str(snap.sha256) + "}";
    return out;
}

} // namespace cyber::time
