#include "cyber/temporal.hpp"

#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

int g_fail = 0;

#define CHECK(cond)                                                  \
    do {                                                             \
        if (!(cond)) {                                               \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n"; \
            ++g_fail;                                                \
        }                                                            \
    } while (0)

using cyber::time::Instant;

constexpr int64_t kSecond = 1'000'000'000;
constexpr int64_t kMinute = 60 * kSecond;
constexpr int64_t kHour = 60 * kMinute;
constexpr int64_t kDay = 24 * kHour;

Instant at(const char* iso) {
    Instant i;
    if (!cyber::time::parse_iso8601(iso, i)) {
        std::cerr << "bad test instant: " << iso << "\n";
        std::exit(2);
    }
    return i;
}

void print_window_table(Instant when, const std::vector<cyber::time::Window>& windows) {
    std::cout << "\nwindow table @ " << cyber::time::format_iso8601(when) << " (local "
              << cyber::time::format_iso8601_local(when) << ")\n";
    std::printf("%-16s %-8s %-6s %-8s %-26s %s\n", "name", "provider", "hours", "enabled",
                "expires", "open");
    for (const auto& w : windows) {
        char hours[16];
        std::snprintf(hours, sizeof hours, "%02d-%02d", w.start_hour, w.end_hour);
        std::printf("%-16s %-8s %-6s %-8s %-26s %s\n", w.name.c_str(), w.provider.c_str(), hours,
                    w.enabled ? "yes" : "no",
                    w.expires_iso8601.empty() ? "-" : w.expires_iso8601.c_str(),
                    cyber::time::window_open(w, when) ? "open" : "closed");
    }
}

} // namespace

int main() {
    using namespace cyber::time;

    /* ---- ISO-8601 round trip and zone handling ---- */
    {
        const char* cases[] = {
            "2026-03-10T23:30:00Z",
            "2026-03-10T23:30:00.123456789Z",
            "1970-01-01T00:00:00Z",
            "2024-02-29T12:00:00Z",
        };
        for (const char* c : cases) {
            Instant i;
            CHECK(parse_iso8601(c, i));
            CHECK(format_iso8601(i) == c);
        }
        Instant zoned;
        CHECK(parse_iso8601("2026-03-10T23:30:00+02:00", zoned));
        CHECK(format_iso8601(zoned) == "2026-03-10T21:30:00Z");
        Instant bad;
        CHECK(!parse_iso8601("2026-13-10T00:00:00Z", bad));
        CHECK(!parse_iso8601("not-a-time", bad));
        CHECK(!parse_iso8601("2026-03-10T24:00:00Z", bad));
    }

    /* ---- same_day across midnight (UTC civil date) ---- */
    {
        CHECK(same_day(at("2026-03-10T00:00:00Z"), at("2026-03-10T23:59:59Z")));
        CHECK(!same_day(at("2026-03-10T23:59:59Z"), at("2026-03-11T00:00:01Z")));
        const CivilTime c = to_utc(at("2026-03-10T23:30:00Z"));
        CHECK(c.year == 2026 && c.month == 3 && c.day == 10);
        CHECK(c.hour == 23 && c.minute == 30);
    }

    /* ---- deadline expiry ---- */
    {
        const Instant deadline = at("2026-03-10T12:00:00Z");
        CHECK(!expired(deadline, at("2026-03-10T11:59:59Z")));
        CHECK(expired(deadline, at("2026-03-10T12:00:00Z")));
        CHECK(expired(deadline, at("2026-03-10T13:00:00Z")));
    }

    /* ---- freshness thresholds per artifact kind ---- */
    {
        const auto t = thresholds_for("telemetry");
        CHECK(t.fresh_ns == 5 * kSecond);
        CHECK(t.stale_ns == 60 * kSecond);
        CHECK(classify_age(0, t) == Freshness::Fresh);
        CHECK(classify_age(5 * kSecond, t) == Freshness::Fresh);
        CHECK(classify_age(6 * kSecond, t) == Freshness::Stale);
        CHECK(classify_age(61 * kSecond, t) == Freshness::Expired);
        CHECK(classify_age(-1, t) == Freshness::Unknown); /* future: never Fresh */
        const auto d = thresholds_for("some-unknown-kind");
        CHECK(d.fresh_ns == 5 * kMinute);
        CHECK(d.stale_ns == kHour);
        CHECK(freshness(at("2026-03-10T12:00:00Z"), at("2026-03-10T12:00:10Z"), "telemetry") ==
              Freshness::Stale);
        CHECK(to_string(Freshness::Unknown) == "unknown");
    }

    /* ---- windows: always-on, disabled, wrap, expiry ---- */
    {
        const Instant base = at("2026-03-10T12:00:00Z");
        const Window all_day{"all-day", "local", 0, 0, true, ""};
        CHECK(window_open(all_day, base));
        Window disabled = all_day;
        disabled.enabled = false;
        CHECK(!window_open(disabled, base));

        /* wrap-open: [h+2, h+1) wraps for every local hour except h==22, where
         * the modular arithmetic degenerates to start=0, end=23. That is a
         * property of the arithmetic, not the local-GPU quiet-hours boundary. */
        Instant probe = base;
        int hh = to_local(probe).hour;
        if (hh == 22) {
            probe.wall_ns += kHour;
            hh = to_local(probe).hour;
        }
        const Window wrap_open{"wrap-open", "local", (hh + 2) % 24, (hh + 1) % 24, true, ""};
        CHECK(wrap_open.start_hour > wrap_open.end_hour);
        CHECK(window_open(wrap_open, probe));

        /* wrap-closed: [h+1, h) excludes hour h */
        const Window wrap_closed{"wrap-closed", "local", (hh + 1) % 24, hh, true, ""};
        CHECK(!window_open(wrap_closed, probe));

        Window expiring{"expiring", "remote", 0, 0, true, "2026-03-11T00:00:00Z"};
        CHECK(window_open(expiring, at("2026-03-10T23:59:59Z")));
        CHECK(!window_open(expiring, at("2026-03-11T00:00:00Z")));
        CHECK(!window_open(expiring, at("2026-03-11T00:00:01Z")));
        expiring.expires_iso8601 = "garbage";
        CHECK(!window_open(expiring, base)); /* unparseable expiry: default-deny */
    }

    /* ---- default windows: local GPU available outside 21:00-09:00 ---- */
    {
        const Instant base = at("2026-03-10T12:00:00Z");
        const int h = to_local(base).hour;
        const auto wins = default_windows();
        CHECK(!wins.empty());
        const bool gpu_expected = (h >= 9 && h < 21);
        CHECK(window_open(wins[0], base) == gpu_expected);
        CHECK(window_open(wins[1], base)); /* remote, no expiry */
    }

    /* ---- snapshot determinism, expiring providers, JSON ---- */
    {
        const Instant base = at("2026-03-10T12:00:00Z");
        std::vector<Window> wins{
            Window{"gpu", "local", 0, 0, true, ""},
            Window{"remote-a", "remote", 0, 0, true, "2026-03-11T11:00:00Z"}, /* +23h */
            Window{"remote-b", "remote", 0, 0, true, "2026-03-11T13:00:00Z"}, /* +25h */
            Window{"remote-old", "remote", 0, 0, true, "2026-03-09T00:00:00Z"},
            Window{"off", "remote", 0, 0, false, ""},
        };
        const TemporalSnapshot s1 = snapshot(base, wins);
        const TemporalSnapshot s2 = snapshot(base, wins);
        CHECK(to_json(s1) == to_json(s2));
        CHECK(s1.sha256 == s2.sha256);
        CHECK(s1.sha256.size() == 64);
        CHECK(s1.active_windows.size() == 3); /* gpu + remote-a + remote-b */
        bool has_23 = false;
        bool has_25 = false;
        bool has_past = false;
        for (const auto& e : s1.expiring_soon) {
            has_23 = has_23 || e.name == "remote-a";
            has_25 = has_25 || e.name == "remote-b";
            has_past = has_past || e.name == "remote-old";
        }
        CHECK(has_23);
        CHECK(!has_25);
        CHECK(!has_past);
        const std::string json = to_json(s1);
        CHECK(json.find("\"expiring_soon\":[{\"name\":\"remote-a\"") != std::string::npos);
        CHECK(json.find("\"sha256\":\"" + s1.sha256 + "\"") != std::string::npos);

        const Clock fixed([base]() { return base; });
        CHECK(to_json(snapshot(fixed, wins)) == json);
    }

    /* ---- human ages ---- */
    {
        CHECK(age_human(0) == "now");
        CHECK(age_human(12 * kSecond) == "12s ago");
        CHECK(age_human(2 * kHour + 5 * kMinute) == "2h 5m ago");
        CHECK(age_human(3 * kDay + 4 * kHour) == "3d 4h ago");
        CHECK(age_human(-(2 * kHour + 5 * kMinute)) == "in 2h 5m");
    }

    /* ---- fixed-instant table and snapshot JSON ---- */
    {
        const Instant fixed = at("2026-03-10T23:30:00Z");
        print_window_table(fixed, default_windows());
        std::vector<Window> wins = default_windows();
        wins.push_back(Window{"remote-expiring", "remote", 0, 0, true, "2026-03-11T18:00:00Z"});
        const TemporalSnapshot snap = snapshot(fixed, wins);
        std::cout << "\nsnapshot @ " << format_iso8601(fixed) << "\n"
                  << to_json(snap) << "\n";
    }

    if (g_fail == 0) {
        std::cout << "\nALL TEMPORAL TESTS PASSED\n";
        return 0;
    }
    std::cerr << "\n" << g_fail << " TEMPORAL CHECK(S) FAILED\n";
    return 1;
}
