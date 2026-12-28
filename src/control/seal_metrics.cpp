#include "cyber/seal_metrics.hpp"

#include "cyber/core.hpp"
#include "cyber/statistics.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <sstream>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace cyber::metrics {
namespace {

constexpr std::size_t kMaxLedgerBytes = 1u << 28; /* 256 MiB ceiling on load */

std::string escape_field(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (const char c : s) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '\t': out += "\\t"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

std::string unescape_field(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] != '\\' || i + 1 >= s.size()) {
            out.push_back(s[i]);
            continue;
        }
        const char next = s[++i];
        switch (next) {
            case '\\': out.push_back('\\'); break;
            case 't': out.push_back('\t'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            default:
                out.push_back('\\');
                out.push_back(next);
                break;
        }
    }
    return out;
}

/* Shortest round-trip decimal, locale independent, always a JSON number. */
std::string num(double v) {
    if (!std::isfinite(v)) return "0";
    if (v == 0.0) return "0";
    char buf[64];
    const auto res = std::to_chars(buf, buf + sizeof(buf), v);
    if (res.ec != std::errc{}) return "0";
    return std::string(buf, res.ptr);
}

std::string json_string(std::string_view s) {
    std::string out = "\"";
    for (const char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x",
                                  static_cast<unsigned>(static_cast<unsigned char>(c)));
                    out += buf;
                } else {
                    out.push_back(c);
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

std::vector<std::string_view> split_view(std::string_view s, char sep) {
    std::vector<std::string_view> out;
    std::size_t start = 0;
    while (true) {
        const std::size_t pos = s.find(sep, start);
        if (pos == std::string_view::npos) {
            out.push_back(s.substr(start));
            break;
        }
        out.push_back(s.substr(start, pos - start));
        start = pos + 1;
    }
    return out;
}

bool parse_u64(std::string_view token, uint64_t* out) {
    if (token.empty()) return false;
    uint64_t v = 0;
    const auto res = std::from_chars(token.data(), token.data() + token.size(), v);
    if (res.ec != std::errc{} || res.ptr != token.data() + token.size()) return false;
    *out = v;
    return true;
}

/* Canonical census document.  Deliberately excludes SealCensus::sha256 so the
 * hash is a function of the measured content only. */
std::string canonical_census(const SealCensus& c) {
    std::string out;
    out += "seal-census\t1\n";
    out += "cycles\t" + std::to_string(c.cycles) + "\n";
    out += "attempted\t" + std::to_string(c.attempted) + "\n";
    out += "sealed\t" + std::to_string(c.sealed) + "\n";
    out += "refused\t" + std::to_string(c.refused) + "\n";
    out += "truncated\t" + std::to_string(c.truncated) + "\n";
    out += "seal_rate\t" + num(c.seal_rate) + "\n";
    out += "median_time_to_seal_ms\t" + num(c.median_time_to_seal_ms) + "\n";
    for (const auto& [key, count] : c.per_reason) {
        out += "reason\t" + escape_field(key) + "\t" + std::to_string(count) + "\n";
    }
    for (const auto& [key, count] : c.per_target) {
        out += "target\t" + escape_field(key) + "\t" + std::to_string(count) + "\n";
    }
    return out;
}

std::string sample_line(const CycleSample& s) {
    return "cycle\t" + std::to_string(s.ts_ns) + "\t" + escape_field(s.goal_id) + "\t" +
           escape_field(s.target) + "\t" + (s.sealed ? "1" : "0") + "\t" +
           (s.attempted ? "1" : "0") + "\t" + std::to_string(s.duration_ms) + "\t" +
           escape_field(s.reason);
}

bool parse_sample_line(std::string_view line, CycleSample* out) {
    const std::vector<std::string_view> parts = split_view(line, '\t');
    if (parts.size() != 8 || parts[0] != "cycle") return false;
    CycleSample s;
    if (!parse_u64(parts[1], &s.ts_ns)) return false;
    s.goal_id = unescape_field(parts[2]);
    s.target  = unescape_field(parts[3]);
    if (parts[4] != "0" && parts[4] != "1") return false;
    if (parts[5] != "0" && parts[5] != "1") return false;
    s.sealed    = parts[4] == "1";
    s.attempted = parts[5] == "1";
    if (!parse_u64(parts[6], &s.duration_ms)) return false;
    s.reason = unescape_field(parts[7]);
    *out = std::move(s);
    return true;
}

} // namespace

SealMetrics::SealMetrics(std::size_t capacity)
    : capacity_(capacity == 0 ? 1 : capacity) {}

void SealMetrics::record(const CycleSample& sample) {
    std::lock_guard<std::mutex> lock(mu_);
    ring_.push_back(sample);
    while (ring_.size() > capacity_) {
        ring_.pop_front();
        ++truncated_;
    }
}

SealCensus SealMetrics::census() const {
    std::lock_guard<std::mutex> lock(mu_);
    SealCensus c;
    std::vector<uint64_t> seal_durations;
    for (const CycleSample& s : ring_) {
        ++c.cycles;
        const bool attempted = s.attempted || s.sealed;
        if (attempted) ++c.attempted;
        if (s.sealed) {
            ++c.sealed;
            seal_durations.push_back(s.duration_ms);
        } else if (attempted) {
            ++c.refused;
        }
        if (!s.sealed) {
            ++c.per_reason[s.reason.empty() ? "none" : s.reason];
        }
        ++c.per_target[s.target.empty() ? "none" : s.target];
    }
    c.truncated = truncated_;
    c.seal_rate = c.attempted == 0
                      ? 0.0
                      : static_cast<double>(c.sealed) / static_cast<double>(c.attempted);
    if (!seal_durations.empty()) {
        std::sort(seal_durations.begin(), seal_durations.end());
        const std::size_t n = seal_durations.size();
        if (n % 2 != 0) {
            c.median_time_to_seal_ms = static_cast<double>(seal_durations[n / 2]);
        } else {
            c.median_time_to_seal_ms =
                (static_cast<double>(seal_durations[n / 2 - 1]) +
                 static_cast<double>(seal_durations[n / 2])) / 2.0;
        }
    }
    c.sha256 = cyber::core::sha256_hex(canonical_census(c));
    return c;
}

std::string SealMetrics::to_json() const {
    const SealCensus c = census();
    std::string out = "{\"version\":1";
    out += ",\"cycles\":" + std::to_string(c.cycles);
    out += ",\"attempted\":" + std::to_string(c.attempted);
    out += ",\"sealed\":" + std::to_string(c.sealed);
    out += ",\"refused\":" + std::to_string(c.refused);
    out += ",\"truncated\":" + std::to_string(c.truncated);
    out += ",\"seal_rate\":" + num(c.seal_rate);
    out += ",\"median_time_to_seal_ms\":" + num(c.median_time_to_seal_ms);
    out += ",\"per_reason\":{";
    bool first = true;
    for (const auto& [key, count] : c.per_reason) {
        if (!first) out.push_back(',');
        first = false;
        out += json_string(key) + ":" + std::to_string(count);
    }
    out += "},\"per_target\":{";
    first = true;
    for (const auto& [key, count] : c.per_target) {
        if (!first) out.push_back(',');
        first = false;
        out += json_string(key) + ":" + std::to_string(count);
    }
    out += "},\"sha256\":" + json_string(c.sha256) + "}";
    return out;
}

bool SealMetrics::append_ledger(const std::string& path, const CycleSample& sample,
                                std::string* err) const {
    if (path.empty()) {
        if (err) *err = "seal-metrics:ledger-path-empty";
        return false;
    }
    std::ofstream ledger(path, std::ios::binary | std::ios::app);
    if (!ledger) {
        if (err) *err = "seal-metrics:ledger-open:" + path;
        return false;
    }
    ledger << sample_line(sample) << '\n';
    if (!ledger) {
        if (err) *err = "seal-metrics:ledger-write:" + path;
        return false;
    }
    return true;
}

bool SealMetrics::save(const std::string& path, std::string* err) const {
    if (path.empty()) {
        if (err) *err = "seal-metrics:path-empty";
        return false;
    }
    std::string document;
    {
        std::lock_guard<std::mutex> lock(mu_);
        document = "seal-metrics\t1\ttruncated\t" + std::to_string(truncated_) + "\n";
        for (const CycleSample& s : ring_) document += sample_line(s) + "\n";
    }
    const std::filesystem::path target(path);
    const std::filesystem::path tmp = target.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            if (err) *err = "seal-metrics:io-open:" + tmp.string();
            return false;
        }
        out.write(document.data(), static_cast<std::streamsize>(document.size()));
        if (!out) {
            if (err) *err = "seal-metrics:io-write:" + tmp.string();
            return false;
        }
    }
    std::error_code ec;
    std::filesystem::rename(tmp, target, ec);
    if (ec) {
        std::error_code ignored;
        std::filesystem::remove(tmp, ignored);
        if (err) *err = "seal-metrics:io-rename:" + ec.message();
        return false;
    }
    return true;
}

bool SealMetrics::load(const std::string& path, std::string* err) {
    if (path.empty()) {
        if (err) *err = "seal-metrics:path-empty";
        return false;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (err) *err = "seal-metrics:io-open:" + path;
        return false;
    }
    std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (in.bad()) {
        if (err) *err = "seal-metrics:io-read:" + path;
        return false;
    }
    if (data.size() > kMaxLedgerBytes) {
        if (err) *err = "seal-metrics:too-large:" + std::to_string(data.size());
        return false;
    }

    std::deque<CycleSample> parsed;
    uint64_t truncated = 0;
    bool header_seen = false;
    std::size_t line_no = 0;
    std::size_t start = 0;
    while (start <= data.size()) {
        std::size_t pos = data.find('\n', start);
        if (pos == std::string::npos) pos = data.size();
        const std::string_view line(data.data() + start, pos - start);
        start = pos + 1;
        ++line_no;
        if (line.empty()) {
            if (pos == data.size()) break;
            continue;
        }
        if (!header_seen) {
            const std::vector<std::string_view> parts = split_view(line, '\t');
            if (parts.size() < 2 || parts[0] != "seal-metrics") {
                if (err) *err = "seal-metrics:bad-header:" + std::to_string(line_no);
                return false;
            }
            if (parts.size() >= 4 && parts[2] == "truncated" &&
                !parse_u64(parts[3], &truncated)) {
                if (err) *err = "seal-metrics:bad-truncated:" + std::to_string(line_no);
                return false;
            }
            header_seen = true;
            continue;
        }
        CycleSample s;
        if (!parse_sample_line(line, &s)) {
            if (err) *err = "seal-metrics:bad-line:" + std::to_string(line_no);
            return false;
        }
        parsed.push_back(std::move(s));
    }
    if (!header_seen) {
        if (err) *err = "seal-metrics:empty-file:" + path;
        return false;
    }

    std::lock_guard<std::mutex> lock(mu_);
    ring_.clear();
    truncated_ = truncated;
    goal_context_.clear();
    for (CycleSample& s : parsed) {
        ring_.push_back(std::move(s));
        while (ring_.size() > capacity_) {
            ring_.pop_front();
            ++truncated_;
        }
    }
    return true;
}

void SealMetrics::reset() {
    std::lock_guard<std::mutex> lock(mu_);
    ring_.clear();
    truncated_ = 0;
    goal_context_.clear();
}

bool SealMetrics::stalled(uint64_t min_cycles, double min_rate) const {
    const SealCensus c = census();
    return c.cycles > min_cycles && c.seal_rate <= min_rate;
}

bool SealMetrics::ingest_line(const std::string& line) {
    std::istringstream in(line);
    std::string head;
    if (!(in >> head)) return false;

    std::map<std::string, std::string> fields;
    std::string token;
    while (in >> token) {
        const std::size_t eq = token.find('=');
        if (eq == std::string::npos) continue;
        fields[token.substr(0, eq)] = token.substr(eq + 1);
    }

    if (head == "meta_cycle") {
        const auto goal = fields.find("work");
        std::lock_guard<std::mutex> lock(mu_);
        if (goal != fields.end() && goal->second != "none") goal_context_ = goal->second;
        return true;
    }
    if (head != "pipeline_cycle") return false;
    const auto sealed_it = fields.find("sealed");
    if (sealed_it == fields.end()) return false;

    CycleSample s;
    s.sealed = sealed_it->second == "1";
    {
        std::lock_guard<std::mutex> lock(mu_);
        s.goal_id = goal_context_;
    }
    const auto target = fields.find("target");
    if (target != fields.end()) s.target = target->second;
    const auto reason = fields.find("error");
    if (reason != fields.end() && reason->second != "none") s.reason = reason->second;
    const auto attempted = fields.find("attempted");
    s.attempted = attempted == fields.end() ? true : attempted->second == "1";
    uint64_t parsed = 0;
    const auto duration = fields.find("duration_ms");
    if (duration != fields.end() && parse_u64(duration->second, &parsed)) {
        s.duration_ms = parsed;
    }
    const auto ts = fields.find("ts_ns");
    s.ts_ns = (ts != fields.end() && parse_u64(ts->second, &parsed)) ? parsed
                                                                     : cyber::core::now_ns();
    record(s);
    return true;
}

std::size_t SealMetrics::size() const {
    std::lock_guard<std::mutex> lock(mu_);
    return ring_.size();
}

std::size_t SealMetrics::capacity() const {
    std::lock_guard<std::mutex> lock(mu_);
    return capacity_;
}

uint64_t SealMetrics::truncated() const {
    std::lock_guard<std::mutex> lock(mu_);
    return truncated_;
}

std::deque<CycleSample> SealMetrics::samples() const {
    std::lock_guard<std::mutex> lock(mu_);
    return ring_;
}

/* ------------------------------------------------------------------------- */
/* Mutation kill-rate metrology (Plan 30 F02 / F04)                          */
/* ------------------------------------------------------------------------- */
namespace {

MeasuredRate absent(std::string status, uint64_t n = 0) {
    MeasuredRate r;
    r.n = n;
    r.status = std::move(status);
    return r; /* value stays NaN: a typed absence, never a fabricated 0 */
}

MeasuredRate measured(double value, uint64_t n) {
    MeasuredRate r;
    r.value = value;
    r.n = n;
    r.ok = true;
    r.status = "OK";
    return r;
}

/* One field of the canonical report: the status always, the value only when
 * it is a real measurement (so an absence never renders as a number). */
std::string rate_field(std::string_view key, const MeasuredRate& r) {
    std::string out(key);
    out.push_back('\t');
    out += r.status;
    if (r.ok) {
        out.push_back('\t');
        out += num(r.value);
    }
    out.push_back('\n');
    return out;
}

std::string canonical_kill_report(const KillRateReport& report) {
    std::string out;
    out += "kill-rate\t1\n";
    out += "bar\t" + num(report.bar) + "\n";
    out += "compiled\t" + std::to_string(report.compiled) + "\n";
    out += "adjusted_denominator\t" + std::to_string(report.adjusted_denominator) + "\n";
    out += rate_field("raw", report.raw);
    out += rate_field("adjusted", report.adjusted);
    out += rate_field("cp95_lower", report.cp95_lower);
    out += "verdict\t" + report.verdict + "\n";
    return out;
}

} // namespace

MeasuredRate measure_rate(double value, uint64_t n) {
    if (n == 0) return absent("NODATA:no-measurement", 0);
    if (!std::isfinite(value)) return absent("INVALID:not-finite", n);
    if (value < 0.0 || value > 1.0) return absent("INVALID:out-of-range", n);
    return measured(value, n);
}

MeasuredRate cp_lower_bound(uint64_t successes, uint64_t n, double confidence) {
    if (n == 0) return absent("NODATA:no-measurement", 0);
    if (!std::isfinite(confidence) || !(confidence > 0.0 && confidence < 1.0)) {
        return absent("INVALID:confidence", n);
    }
    if (successes > n) return absent("INVALID:count", n);
    if (successes == 0) return measured(0.0, n);
    /* The one-sided lower bound at confidence c equals the lower limit of the
     * two-sided interval at 2c - 1: both invert alpha = 1 - c. */
    const double two_sided = 2.0 * confidence - 1.0;
    const cyber::stats::Interval ci =
        cyber::stats::clopper_pearson(successes, n, two_sided);
    if (!ci.valid) return absent("INVALID:interval", n);
    return measured(ci.lo, n);
}

KillRateReport evaluate_kill_rate(const KillRateCounts& counts, double bar) {
    KillRateReport report;
    report.counts = counts;
    report.bar = bar;
    report.compiled = counts.killed + counts.survived_covered + counts.unreachable;
    report.adjusted_denominator = counts.killed + counts.survived_covered;

    if (report.compiled == 0) {
        report.raw = measure_rate(std::numeric_limits<double>::quiet_NaN(), 0);
    } else {
        report.raw = measure_rate(
            static_cast<double>(counts.killed) / static_cast<double>(report.compiled),
            report.compiled);
    }
    if (report.adjusted_denominator == 0) {
        report.adjusted = measure_rate(std::numeric_limits<double>::quiet_NaN(), 0);
    } else {
        report.adjusted = measure_rate(
            static_cast<double>(counts.killed) /
                static_cast<double>(report.adjusted_denominator),
            report.adjusted_denominator);
    }
    report.cp95_lower = cp_lower_bound(counts.killed, report.adjusted_denominator);

    if (!std::isfinite(bar) || bar < 0.0 || bar > 1.0) {
        report.green = false;
        report.verdict = "INVALID:bar";
    } else if (!report.adjusted.ok) {
        report.green = false;
        report.verdict = report.adjusted.status; /* NODATA:no-measurement */
    } else if (report.adjusted.value + 1e-12 < bar) {
        report.green = false;
        report.verdict = "REFUSED";
    } else {
        report.green = true;
        report.verdict = "GREEN";
    }
    report.sha256 = cyber::core::sha256_hex(canonical_kill_report(report));
    return report;
}

std::string kill_rate_digest(const KillRateReport& report) {
    return cyber::core::sha256_hex(canonical_kill_report(report));
}

} // namespace cyber::metrics
