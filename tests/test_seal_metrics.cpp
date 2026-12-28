/*
 * test_seal_metrics - unit checks for cyber::metrics::SealMetrics plus the
 * honest seal census emitter used by G08 seals.json.
 *
 * Two modes:
 *   test_seal_metrics                       unit checks only; prints a typed
 *                                           `SEAL_CENSUS NODATA:no-live-ledger`
 *                                           (never a fabricated 0-as-pass).
 *   test_seal_metrics --ledger <path>        unit checks + a census computed
 *   test_seal_metrics --control-db <path>    from a REAL ledger.  <path> is a
 *                                           JSONL ledger (meta ledger,
 *                                           evolution ledger), a TSV cycle
 *                                           ledger, a conductor log, or a
 *                                           control SQLite DB (auto-detected
 *                                           by magic when passed to --ledger).
 *
 * Machine-readable output over a real ledger:
 *   SEAL_CENSUS {"cycles":N,"attempted":N,"sealed":N,"refused":N,
 *                "per_reason":{...},"sha256":"<sha256 of that JSON minus sha256>"}
 *   SEAL_DETAIL {"source":...,"seal_rate":...,"per_target":{...},...}
 * When the ledger carries no measurable seal record the census line is a
 * typed absence instead: `SEAL_CENSUS NODATA:<reason>` and rc=3.
 *
 * A ledger line is a seal record only when it says so explicitly:
 *   - a JSON object with "sealed": <bool>   (plan-seal receipts)
 *   - a JSON object with "closure": true    (a sealed meta-ledger outcome)
 *   - a JSON object with a "dial" object     (a refused meta-ledger outcome)
 * Planning lines with no seal verdict are NOT counted as attempts, and a
 * sealed outcome is never inferred from a bare receipt hash.
 */

#include "cyber/core.hpp"
#include "cyber/independent_verify.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/seal_metrics.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <limits>
#include <map>
#include <string>
#include <string_view>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

using namespace cyber::metrics;

namespace {

int g_failures = 0;

void check(bool cond, const char* what) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++g_failures;
    }
}

bool near(double a, double b) { return std::fabs(a - b) < 1e-12; }

CycleSample cycle(bool sealed, bool attempted, std::string reason = {},
                  std::string target = {}, uint64_t duration_ms = 0,
                  uint64_t ts_ns = 0) {
    CycleSample s;
    s.goal_id     = "goal";
    s.target      = std::move(target);
    s.reason      = std::move(reason);
    s.sealed      = sealed;
    s.attempted   = attempted;
    s.duration_ms = duration_ms;
    s.ts_ns       = ts_ns;
    return s;
}

std::string scratch(const char* name) {
    return (std::filesystem::temp_directory_path() /
            (std::string("seal_metrics_") + name + "_" + std::to_string(::getpid())))
        .string();
}

std::string write_scratch(const char* name, const std::string& content) {
    const std::string path = scratch(name);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    return path;
}

/* ------------------------------------------------------------------------- */
/* Ledger census emitter                                                      */
/* ------------------------------------------------------------------------- */

constexpr std::size_t kMaxLedgerBytes = 1u << 28; /* mirrors SealMetrics::load */
constexpr uint64_t    kMaxCyclesPerRecord = 1000000; /* one record can never spin */

std::string json_quote(std::string_view s) {
    std::string out = "\"";
    for (const char raw : s) {
        const unsigned char c = static_cast<unsigned char>(raw);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(raw);
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

/* Shortest round-trip decimal, locale independent, always a JSON number. */
std::string num_repr(double v) {
    if (!std::isfinite(v) || v == 0.0) return "0";
    char buf[64];
    const auto res = std::to_chars(buf, buf + sizeof(buf), v);
    if (res.ec != std::errc{}) return "0";
    return std::string(buf, res.ptr);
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

std::string first_string(const cyber::json::Value& object,
                         std::initializer_list<std::string_view> keys) {
    for (const std::string_view key : keys) {
        std::string value;
        if (cyber::json::read_string(object, key, &value) && !value.empty()) return value;
    }
    return {};
}

/* What a real ledger has measured so far.  Kept outside the non-movable
 * SealMetrics accumulator so it can stay a plain value type. */
struct LedgerStats {
    uint64_t    entries      = 0; /* non-blank lines / rows read */
    uint64_t    parsed       = 0; /* lines / rows that produced evidence */
    uint64_t    malformed    = 0; /* JSON lines that did not parse */
    uint64_t    unrecognized = 0; /* neither JSON, cycle TSV nor a known log line */
    uint64_t    seal_records = 0; /* explicit SEALED/refused records */
    uint64_t    db_rows      = 0; /* rows read from a control DB */
    bool        control_db   = false;
    std::string io_error;        /* typed reason when the source cannot be read */

    /* Receipt-ledger evidence (independent verifier).  A P6 line counts as a
     * seal only when the shipped judge replayed it Valid AND its HMAC was
     * verified AND producer != judge. */
    uint64_t    receipt_chains   = 0; /* blank-line separated chains judged */
    uint64_t    receipt_lines    = 0; /* receipt lines walked */
    uint64_t    receipt_verified = 0; /* lines the judge replayed Valid */
    uint64_t    receipt_rejected = 0; /* lines the judge did not accept */
    uint64_t    p6_lines         = 0; /* Valid P6 receipt lines seen */
    uint64_t    p6_hmac_verified = 0; /* ...whose HMAC the judge verified */
    std::string receipt_error;       /* typed reason a chain was refused */
};

/* One explicit seal verdict found in a JSON object. */
struct SealRecordHit {
    uint64_t    cycles = 1;
    uint64_t    sealed = 0;
    std::string reason; /* empty for a seal */
    std::string target;
};

bool seal_record_from_object(const cyber::json::Value& v, SealRecordHit* hit) {
    bool sealed_flag = false;
    bool closure     = false;
    const bool has_sealed  = cyber::json::read_bool(v, "sealed", &sealed_flag);
    const bool has_closure = cyber::json::read_bool(v, "closure", &closure) && closure;
    const cyber::json::Value* dial = v.find("dial");
    if (!has_sealed && !has_closure && dial == nullptr) return false;

    uint64_t cycles = 1;
    double cycles_num = 0;
    if (cyber::json::read_number(v, "cycles", &cycles_num) && cycles_num >= 1) {
        cycles = cycles_num > static_cast<double>(kMaxCyclesPerRecord)
                     ? kMaxCyclesPerRecord
                     : static_cast<uint64_t>(cycles_num);
    }
    const bool sealed = (has_sealed && sealed_flag) || has_closure;
    /* A plan-seal receipt can refuse the plan while some cycles sealed, so
     * sealed_cycles is read whether or not the plan-level verdict is sealed. */
    uint64_t sealed_cycles = sealed ? cycles : 0;
    double measured = 0;
    if (cyber::json::read_number(v, "sealed_cycles", &measured) && measured >= 0) {
        sealed_cycles = static_cast<uint64_t>(measured);
        if (sealed_cycles > cycles) sealed_cycles = cycles;
    }

    std::string reason;
    if (!sealed) {
        if (has_sealed || has_closure) {
            reason = first_string(v, {"reason", "error", "nodata", "verdict"});
        } else if (dial != nullptr) {
            reason = first_string(*dial, {"class", "action"});
        }
        if (reason.empty()) reason = "unsealed";
    }

    hit->cycles = cycles;
    hit->sealed = sealed_cycles;
    hit->reason = reason;
    hit->target = first_string(v, {"target", "target_path", "target_file", "slice",
                                   "work_id", "goal_id", "plan_id"});
    return true;
}

/* Walk one parsed JSON document and accumulate every explicit seal verdict.
 * A node that is itself a seal record is not descended into, so a verdict is
 * counted exactly once. */
void walk_json(const cyber::json::Value& v, SealMetrics& metrics, LedgerStats& stats) {
    if (v.kind == cyber::json::Value::Kind::Object) {
        SealRecordHit hit;
        if (seal_record_from_object(v, &hit)) {
            ++stats.seal_records;
            for (uint64_t i = 0; i < hit.cycles; ++i) {
                CycleSample s;
                s.goal_id   = hit.target;
                s.target    = hit.target;
                s.sealed    = i < hit.sealed;
                s.attempted = true;
                if (!s.sealed) s.reason = hit.reason;
                metrics.record(s);
            }
            return;
        }
        for (const auto& field : v.fields) walk_json(field.second, metrics, stats);
        return;
    }
    if (v.kind == cyber::json::Value::Kind::Array) {
        for (const auto& item : v.items) walk_json(item, metrics, stats);
    }
}

/* `cycle\t<ts>\t<goal>\t<target>\t<sealed>\t<attempted>\t<duration>\t<reason>`
 * - the canonical ledger line written by SealMetrics::append_ledger. */
bool parse_cycle_tsv(std::string_view line, CycleSample* out) {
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

void consume_line(std::string_view line, SealMetrics& metrics, LedgerStats& stats) {
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
    if (line.find_first_not_of(" \t") == std::string_view::npos) return; /* blank */
    ++stats.entries;

    if (line.front() == '{') {
        const cyber::json::ParseResult parsed = cyber::json::parse(line);
        if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) {
            ++stats.malformed;
            return;
        }
        ++stats.parsed;
        walk_json(parsed.value, metrics, stats);
        return;
    }
    CycleSample sample;
    if (parse_cycle_tsv(line, &sample)) {
        metrics.record(sample);
        ++stats.parsed;
        return;
    }
    if (metrics.ingest_line(std::string(line))) {
        ++stats.parsed;
        return;
    }
    ++stats.unrecognized;
}

/* A receipt-ledger line is the independent verifier's JSONL envelope: an id,
 * a producer plane, the canonical payload and the stored digest.  Anything
 * else stays on the generic ledger path. */
bool receipt_line_fields(std::string_view line, std::string* producer,
                         std::string* payload) {
    const cyber::json::ParseResult parsed = cyber::json::parse(line);
    if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) return false;
    std::string id, sha;
    if (!cyber::json::read_string(parsed.value, "id", &id) || id.empty()) return false;
    if (!cyber::json::read_string(parsed.value, "producer", producer) || producer->empty()) {
        return false;
    }
    if (!cyber::json::read_string(parsed.value, "payload", payload) || payload->empty()) {
        return false;
    }
    return cyber::json::read_string(parsed.value, "sha256", &sha) && !sha.empty();
}

std::vector<std::string_view> pipe_fields(std::string_view payload) {
    std::vector<std::string_view> out;
    std::size_t start = 0;
    while (true) {
        const std::size_t pos = payload.find('|', start);
        if (pos == std::string_view::npos) {
            out.push_back(payload.substr(start));
            break;
        }
        out.push_back(payload.substr(start, pos - start));
        start = pos + 1;
    }
    return out;
}

/* Judge one chain of receipt-envelope lines with the shipped independent
 * verifier.  Returns false when the segment is not a receipt ledger at all,
 * so the caller falls back to the generic parser.  A refused chain sets
 * stats.receipt_error (the census then stays a typed absence, never a pass). */
bool judge_receipt_segment(const std::vector<std::string>& lines, SealMetrics& metrics,
                           LedgerStats& stats) {
    if (lines.empty()) return false;
    std::vector<std::string> producers;
    std::vector<std::string> payloads;
    for (const std::string& line : lines) {
        std::string producer, payload;
        if (!receipt_line_fields(line, &producer, &payload)) return false;
        producers.push_back(std::move(producer));
        payloads.push_back(std::move(payload));
    }

    ++stats.receipt_chains;
    stats.entries += lines.size();
    stats.parsed += lines.size();
    stats.receipt_lines += lines.size();

    std::string text;
    for (const std::string& line : lines) {
        text += line;
        text.push_back('\n');
    }
    static uint64_t sequence = 0;
    const std::string path =
        (std::filesystem::temp_directory_path() /
         ("seal_metrics_receipt_" + std::to_string(::getpid()) + "_" +
          std::to_string(++sequence) + ".jsonl"))
            .string();
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
        if (!out) {
            stats.receipt_error = "receipt-ledger-write-failed";
            return true;
        }
    }

    cyber::metrology::VerifyOptions options;
    options.judge_identity = "independent_receipt_verifier";
    options.require_chain = true;
    options.require_lamport_monotonic = true;
    std::vector<cyber::metrology::VerifyReport> reports;
    std::string err;
    const bool read_ok =
        cyber::metrology::verify_ledger_file(path, &reports, &err, options);
    std::error_code ec;
    std::filesystem::remove(path, ec);
    if (!read_ok) {
        stats.receipt_error = "receipt-ledger-open-failed:" + err;
        return true;
    }
    if (reports.size() != lines.size()) {
        stats.receipt_error = "receipt-ledger-report-mismatch";
        return true;
    }

    for (std::size_t i = 0; i < reports.size(); ++i) {
        const cyber::metrology::VerifyReport& rep = reports[i];
        if (rep.outcome != cyber::metrology::VerifyOutcome::Valid) {
            ++stats.receipt_rejected;
            if (stats.receipt_error.empty()) {
                stats.receipt_error = "receipt-ledger-rejected:" + rep.detail;
            }
            continue;
        }
        ++stats.receipt_verified;
        const std::vector<std::string_view> fields = pipe_fields(payloads[i]);
        /* cyber.receipt.v2|id|seq|project|git|hns|phase|producer|judge|...|verdict|... */
        if (fields.size() < 11 || fields[6] != "P6") continue;
        ++stats.p6_lines;
        const std::string_view judge = fields[8];
        const std::string_view verdict = fields[10];
        const bool hmac_verified = rep.detail.find("HMAC_VERIFIED") != std::string::npos;
        const bool distinct_planes = producers[i] != judge;
        const bool sealed = hmac_verified && distinct_planes && verdict == "GREEN";
        if (hmac_verified) ++stats.p6_hmac_verified;

        CycleSample sample;
        sample.goal_id = std::string(fields[3]);
        sample.target = std::string(fields[3]);
        sample.attempted = true;
        sample.sealed = sealed;
        if (!sealed) {
            sample.reason = !hmac_verified ? "unverified-hmac"
                            : !distinct_planes ? "producer-is-judge"
                                               : std::string(verdict);
        }
        metrics.record(sample);
        ++stats.seal_records;
    }
    return true;
}

bool sqlite_magic(const std::string& head) {
    static constexpr char kMagic[] = "SQLite format 3";
    return head.size() >= sizeof(kMagic) - 1 &&
           std::memcmp(head.data(), kMagic, sizeof(kMagic) - 1) == 0;
}

const char* column_text(sqlite3_stmt* st, int column) {
    const unsigned char* text = sqlite3_column_text(st, column);
    return text == nullptr ? "" : reinterpret_cast<const char*>(text);
}

void read_control_db(const std::string& path, SealMetrics& metrics, LedgerStats& stats) {
    stats.control_db = true;
    sqlite3* db = nullptr;
    if (sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        stats.io_error = "control-db-open-failed";
        if (db != nullptr) sqlite3_close(db);
        return;
    }

    const auto run_rows = [&](const char* sql, bool session_rows) {
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) != SQLITE_OK) return;
        while (sqlite3_step(st) == SQLITE_ROW) {
            const std::string target = column_text(st, 0);
            const std::string status = column_text(st, 1);
            const std::string detail = session_rows ? column_text(st, 2) : std::string();
            ++stats.entries;
            ++stats.parsed;
            ++stats.db_rows;
            ++stats.seal_records; /* one row is one explicit cycle outcome */
            CycleSample s;
            s.target = target;
            s.sealed = status == "SEALED";
            if (session_rows) {
                s.attempted = s.sealed || status == "FAILED" || status == "VERIFYING";
                s.reason    = s.sealed ? std::string()
                                       : (detail.empty() ? status : detail);
            } else {
                s.attempted = s.sealed || status == "FAILED" || status == "CONFLICT" ||
                              status == "NCR_FILED";
                s.reason = s.sealed ? std::string()
                                    : (status.empty() ? std::string("unknown") : status);
            }
            if (!s.attempted) s.reason = "skipped:" + (status.empty() ? std::string("unknown")
                                                                     : status);
            metrics.record(s);
        }
        sqlite3_finalize(st);
    };

    run_rows(
        "SELECT t.target_path, h.status, COALESCE(h.failure_reason, '') "
        "FROM harness_native_session h LEFT JOIN tasks t ON t.task_id = h.task_id "
        "LIMIT 200000;",
        true);
    if (stats.db_rows == 0) {
        run_rows("SELECT target_path, status FROM tasks LIMIT 200000;", false);
    }
    sqlite3_close(db);
}

void read_ledger(const std::string& path, SealMetrics& metrics, LedgerStats& stats) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        stats.io_error = "ledger-open-failed";
        return;
    }
    std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (in.bad()) {
        stats.io_error = "ledger-read-failed";
        return;
    }
    if (data.size() > kMaxLedgerBytes) {
        stats.io_error = "ledger-too-large";
        return;
    }
    if (sqlite_magic(data.substr(0, 16))) {
        read_control_db(path, metrics, stats);
        return;
    }

    /* Blank lines separate independent chains: one daemon cycle rewrites its
     * receipt ledger, so a multi-cycle artifact is several verified chains,
     * each replayed from its own genesis parent (never spliced into one). */
    std::vector<std::string> segment;
    const auto flush_segment = [&] {
        if (segment.empty()) return;
        if (!judge_receipt_segment(segment, metrics, stats)) {
            for (const std::string& line : segment) consume_line(line, metrics, stats);
        }
        segment.clear();
    };
    std::size_t start = 0;
    while (start <= data.size()) {
        std::size_t pos = data.find('\n', start);
        if (pos == std::string::npos) pos = data.size();
        const std::string_view line(data.data() + start, pos - start);
        if (line.find_first_not_of(" \t\r") == std::string_view::npos) {
            flush_segment();
        } else {
            segment.emplace_back(line);
        }
        start = pos + 1;
        if (pos == data.size()) break;
    }
    flush_segment();
}

/* Typed absence first: a census is only emitted when the ledger actually
 * carries measurable seal records. */
std::string ledger_nodata(const LedgerStats& stats, const SealCensus& census) {
    if (!stats.io_error.empty()) return stats.io_error;
    if (!stats.receipt_error.empty()) return stats.receipt_error;
    if (stats.control_db && stats.db_rows == 0) return "empty-control-db";
    if (stats.entries == 0) return "empty-ledger";
    if (stats.parsed == 0) return "unparseable-ledger";
    if (census.cycles == 0) return "no-seal-records";
    return {};
}

/* Canonical census JSON: fixed key order, sorted reason map, no spaces.  The
 * sha256 binds exactly these bytes (the sha256 field is excluded from them). */
std::string canonical_census_json(const SealCensus& c) {
    std::string out = "{\"cycles\":" + std::to_string(c.cycles);
    out += ",\"attempted\":" + std::to_string(c.attempted);
    out += ",\"sealed\":" + std::to_string(c.sealed);
    out += ",\"refused\":" + std::to_string(c.refused);
    out += ",\"per_reason\":{";
    bool first = true;
    for (const auto& [reason, count] : c.per_reason) {
        if (!first) out.push_back(',');
        first = false;
        out += json_quote(reason) + ":" + std::to_string(count);
    }
    out += "}}";
    return out;
}

std::string map_json(const std::map<std::string, uint64_t>& m) {
    std::string out = "{";
    bool first = true;
    for (const auto& [key, count] : m) {
        if (!first) out.push_back(',');
        first = false;
        out += json_quote(key) + ":" + std::to_string(count);
    }
    out += "}";
    return out;
}

int emit_census(const std::string& source, SealMetrics& metrics, const LedgerStats& stats) {
    const SealCensus census = metrics.census();
    const std::string nodata = ledger_nodata(stats, census);
    const std::string source_json = json_quote(source);
    if (!nodata.empty()) {
        std::printf("SEAL_CENSUS NODATA:%s\n", nodata.c_str());
        std::printf("SEAL_LEDGER {\"source\":%s,\"entries\":%llu,\"parsed\":%llu,"
                    "\"malformed\":%llu,\"unrecognized\":%llu,\"seal_records\":%llu,"
                    "\"receipt_chains\":%llu,\"receipt_lines\":%llu,"
                    "\"receipt_verified\":%llu,\"receipt_rejected\":%llu,"
                    "\"p6_lines\":%llu,\"p6_hmac_verified\":%llu}\n",
                    source_json.c_str(), static_cast<unsigned long long>(stats.entries),
                    static_cast<unsigned long long>(stats.parsed),
                    static_cast<unsigned long long>(stats.malformed),
                    static_cast<unsigned long long>(stats.unrecognized),
                    static_cast<unsigned long long>(stats.seal_records),
                    static_cast<unsigned long long>(stats.receipt_chains),
                    static_cast<unsigned long long>(stats.receipt_lines),
                    static_cast<unsigned long long>(stats.receipt_verified),
                    static_cast<unsigned long long>(stats.receipt_rejected),
                    static_cast<unsigned long long>(stats.p6_lines),
                    static_cast<unsigned long long>(stats.p6_hmac_verified));
        return 3;
    }
    const std::string canonical = canonical_census_json(census);
    const std::string sha = cyber::core::sha256_hex(canonical);
    std::printf("SEAL_CENSUS %s\n",
                (canonical.substr(0, canonical.size() - 1) + ",\"sha256\":\"" + sha + "\"}")
                    .c_str());
    std::printf(
        "SEAL_DETAIL {\"source\":%s,\"seal_rate\":%s,\"median_time_to_seal_ms\":%s,"
        "\"per_target\":%s,\"truncated\":%llu,\"entries\":%llu,\"seal_records\":%llu}\n",
        source_json.c_str(), num_repr(census.seal_rate).c_str(),
        num_repr(census.median_time_to_seal_ms).c_str(), map_json(census.per_target).c_str(),
        static_cast<unsigned long long>(census.truncated),
        static_cast<unsigned long long>(stats.entries),
        static_cast<unsigned long long>(stats.seal_records));
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Existing unit checks                                                       */
/* ------------------------------------------------------------------------- */

void test_counts_and_rate() {
    SealMetrics m;
    m.record(cycle(true, true, {}, "a.cpp", 10));
    m.record(cycle(true, true, {}, "a.cpp", 30));
    m.record(cycle(true, true, {}, "b.cpp", 20));
    m.record(cycle(false, true, "no-oracle", "b.cpp"));
    m.record(cycle(false, true, "rss", "c.cpp"));
    m.record(cycle(false, false, "skipped", "c.cpp"));

    const SealCensus c = m.census();
    check(c.cycles == 6, "cycles counts every sample");
    check(c.attempted == 5, "attempted counts attempted (and sealed) samples");
    check(c.sealed == 3, "sealed counts seals");
    check(c.refused == 2, "refused counts attempted non-seals");
    check(near(c.seal_rate, 3.0 / 5.0), "seal_rate = sealed / attempted");
    check(near(c.median_time_to_seal_ms, 20.0), "median over sealed durations");
    check(c.per_target.at("a.cpp") == 2, "per_target counts cycles per target");
    check(c.per_target.at("c.cpp") == 2, "per_target includes skipped cycles");

    SealMetrics empty;
    const SealCensus e = empty.census();
    check(e.attempted == 0, "empty attempted");
    check(e.seal_rate == 0.0, "seal_rate is exactly 0 when nothing attempted");
    check(e.median_time_to_seal_ms == 0.0, "no seal -> no median");
}

void test_per_reason() {
    SealMetrics m;
    m.record(cycle(false, true, "no-oracle"));
    m.record(cycle(false, true, "no-oracle"));
    m.record(cycle(false, true, "rss"));
    m.record(cycle(false, true, ""));
    m.record(cycle(false, false, "skipped"));
    m.record(cycle(true, true, "sealed-but-not-a-reason"));

    const SealCensus c = m.census();
    check(c.per_reason.size() == 4, "per_reason buckets every refusal reason");
    check(c.per_reason.at("no-oracle") == 2, "no-oracle counted twice");
    check(c.per_reason.at("rss") == 1, "rss counted once");
    check(c.per_reason.at("none") == 1, "empty reason becomes none");
    check(c.per_reason.at("skipped") == 1, "non-attempt refusal keeps its reason");
    check(c.per_reason.count("sealed-but-not-a-reason") == 0,
          "sealed samples are not refusal reasons");
}

void test_stall() {
    SealMetrics m;
    for (int i = 0; i < 20; ++i) m.record(cycle(false, true, "no-oracle"));
    check(!m.stalled(20, 0.0), "20 cycles does not exceed the threshold of 20");
    m.record(cycle(false, true, "no-oracle"));
    check(m.stalled(20, 0.0), "0 seals over 21 cycles is a stall");
    m.record(cycle(true, true));
    check(!m.stalled(20, 0.0), "once a seal exists the stall clears");

    SealMetrics wide;
    for (int i = 0; i < 30; ++i) wide.record(cycle(false, true, "rss"));
    check(!wide.stalled(100, 0.0), "not stalled below the cycle threshold");
    check(wide.stalled(20, 0.5), "stalled when the rate is below the floor");
}

void test_ring_truncation() {
    SealMetrics m(3);
    for (int i = 0; i < 5; ++i) m.record(cycle(i % 2 == 0, true, "r"));
    check(m.capacity() == 3, "capacity is the configured ring size");
    check(m.size() == 3, "ring keeps only the last N samples");
    check(m.truncated() == 2, "two samples were evicted");
    const SealCensus c = m.census();
    check(c.cycles == 3, "census covers the retained window");
    check(c.truncated == 2, "census reports the typed truncation counter");
}

void test_census_determinism() {
    SealMetrics a;
    SealMetrics b;
    for (int i = 0; i < 9; ++i) {
        const CycleSample s =
            cycle(i % 3 == 0, true, i % 3 == 0 ? "" : "rss", "t" + std::to_string(i % 2),
                  static_cast<uint64_t>(i));
        a.record(s);
        CycleSample other = s;
        other.ts_ns      = 123456 + static_cast<uint64_t>(i); /* ts is not aggregated */
        b.record(other);
    }
    const SealCensus ca = a.census();
    const SealCensus cb = b.census();
    check(ca.sha256 == cb.sha256, "equal content -> equal census sha");
    check(ca.sha256 == a.census().sha256, "census is stable across calls");
    check(ca.sha256.size() == 64, "sha is a hex sha256");

    b.record(cycle(true, true));
    check(a.census().sha256 != b.census().sha256, "different content -> different sha");
}

void test_ingest_line() {
    SealMetrics m;
    check(m.ingest_line("meta_cycle action=dispatch work=goal-7 reason=none cycles=1"),
          "meta_cycle line is accepted");
    check(m.ingest_line(
              "pipeline_cycle sealed=0 hns=abc receipts=3 result_sha=none error=no-oracle"),
          "refused pipeline_cycle line is accepted");
    check(m.ingest_line("pipeline_cycle sealed=1 hns=def receipts=5 result_sha=4a8c "
                        "error=none duration_ms=42"),
          "sealed pipeline_cycle line is accepted");
    check(!m.ingest_line("some other log line"), "unrecognized line is rejected");
    check(!m.ingest_line("pipeline_cycle hns=abc"), "line without sealed= is rejected");

    const SealCensus c = m.census();
    check(c.cycles == 2, "two pipeline lines recorded");
    check(c.attempted == 2, "pipeline lines are attempts");
    check(c.sealed == 1, "the sealed line counted");
    check(c.refused == 1, "the refused line counted");
    check(c.per_reason.at("no-oracle") == 1, "error= becomes the refusal reason");
    check(c.median_time_to_seal_ms == 42.0, "duration_ms is parsed for seals");

    const auto samples = m.samples();
    check(samples.size() == 2, "two samples retained");
    check(samples[0].goal_id == "goal-7", "meta_cycle goal context attaches to cycles");
    check(samples[0].reason == "no-oracle", "refused reason parsed");
    check(samples[1].sealed, "sealed flag parsed");
}

void test_save_load() {
    const std::string path = scratch("state.tsv");
    SealMetrics m(8);
    for (int i = 0; i < 10; ++i) {
        m.record(cycle(i % 2 == 0, true, i % 2 == 0 ? "" : "rss",
                       "target\nwith\ttabs", static_cast<uint64_t>(i)));
    }
    const SealCensus before = m.census();
    check(before.truncated == 2, "ring truncated before save");

    std::string err;
    check(m.save(path, &err), "save succeeds");

    SealMetrics n(8);
    check(n.load(path, &err), "load succeeds");
    const SealCensus after = n.census();
    check(after.sha256 == before.sha256, "save/load round-trips the census sha");
    check(after.cycles == before.cycles, "round-trips cycles");
    check(after.truncated == before.truncated, "round-trips the truncation counter");
    check(n.samples()[0].target == "target\nwith\ttabs",
          "escaped fields round-trip exactly");

    SealMetrics missing;
    check(!missing.load(scratch("does_not_exist.tsv"), &err), "missing file fails");
    check(!err.empty(), "missing file sets a typed error");

    std::error_code ec;
    std::filesystem::remove(path, ec);
}

void test_append_ledger() {
    const std::string path = scratch("ledger.tsv");
    std::error_code ec;
    std::filesystem::remove(path, ec);

    SealMetrics m;
    std::string err;
    check(m.append_ledger(path, cycle(false, true, "no-oracle", "x.cpp", 3), &err),
          "append_ledger succeeds");
    check(m.append_ledger(path, cycle(true, true, {}, "x.cpp", 4), &err),
          "append_ledger appends a second line");

    std::ifstream in(path, std::ios::binary);
    std::string first;
    std::string second;
    std::getline(in, first);
    std::getline(in, second);
    check(first.rfind("cycle\t", 0) == 0, "ledger line is canonical");
    check(second.rfind("cycle\t", 0) == 0, "second ledger line is canonical");
    std::filesystem::remove(path, ec);
}

/* ------------------------------------------------------------------------- */
/* Ledger census unit checks (non-vacuity)                                    */
/* ------------------------------------------------------------------------- */

std::string meta_sealed_line(int i, const std::string& target) {
    return "{\"seq\":" + std::to_string(i) + ",\"goal_id\":\"goal-" + std::to_string(i) +
           "\",\"work_id\":\"" + target +
           "\",\"action\":\"dispatch\",\"reason\":\"\",\"receipt_sha\":\"" +
           std::string(64, 'a') + "\",\"closure\":true,\"owning_plan\":\"P30\"}\n";
}

std::string meta_refused_line(int i, const std::string& reason) {
    return "{\"seq\":" + std::to_string(i) + ",\"goal_id\":\"goal-" + std::to_string(i) +
           "\",\"work_id\":\"work-" + std::to_string(i) +
           "\",\"action\":\"dial\",\"reason\":\"" + reason +
           "\",\"receipt_sha\":\"\",\"dial\":{\"class\":\"" + reason +
           "\",\"action\":\"tighten\",\"round\":1}}\n";
}

void test_ledger_census() {
    std::error_code ec;
    const auto census_of = [&](const char* name, const std::string& content,
                               LedgerStats* stats_out) {
        const std::string path = write_scratch(name, content);
        SealMetrics metrics;
        LedgerStats stats;
        read_ledger(path, metrics, stats);
        if (stats_out != nullptr) *stats_out = stats;
        const SealCensus census = metrics.census();
        std::filesystem::remove(path, ec);
        return std::make_pair(census, stats);
    };

    /* Non-vacuity: two explicit SEALED meta-ledger outcomes -> sealed == 2. */
    {
        LedgerStats stats;
        const auto [c, s] =
            census_of("two_sealed.jsonl",
                      meta_sealed_line(1, "src/a.cpp") + meta_sealed_line(2, "src/b.cpp"),
                      &stats);
        check(c.sealed == 2, "two SEALED ledger entries yield sealed=2");
        check(c.attempted == 2, "two SEALED ledger entries yield attempted=2");
        check(c.refused == 0, "no refusals in an all-sealed ledger");
        check(near(c.seal_rate, 1.0), "all-sealed ledger has seal_rate 1");
        check(s.seal_records == 2, "two explicit seal records counted");
        check(s.parsed == 2, "two JSON lines parsed");
        check(c.per_target.at("src/a.cpp") == 1, "per_target follows the sealed target");
    }

    /* A refusal-only ledger is a real measurement of 0 seals, not an absence. */
    {
        LedgerStats stats;
        const auto [c, s] = census_of("all_refused.jsonl",
                                      meta_refused_line(1, "no-oracle") +
                                          meta_refused_line(2, "no-oracle") +
                                          meta_refused_line(3, "rss"),
                                      &stats);
        check(c.sealed == 0, "refusal-only ledger measures sealed=0");
        check(c.refused == 3, "refusal-only ledger counts every refusal");
        check(c.per_reason.at("no-oracle") == 2, "refusal reasons are counted");
        check(ledger_nodata(s, c).empty(), "a refusal-only ledger is still a census");
    }

    /* Plan-seal receipt shape: cycles / sealed_cycles aggregate. */
    {
        const std::string receipt =
            "{\"version\":1,\"decision\":\"held\",\"receipt\":{\"plan_id\":\"PLAN-001\","
            "\"sealed\":false,\"verdict\":\"REFUSED\",\"cycles\":4,\"sealed_cycles\":1,"
            "\"missing\":[\"cycle:x\"],\"violated\":[],\"sha256\":\"" +
            std::string(64, 'b') + "\"}}\n";
        LedgerStats stats;
        const auto [c, s] = census_of("plan_receipt.jsonl", receipt, &stats);
        check(c.cycles == 4, "a receipt with cycles=4 counts four cycles");
        check(c.sealed == 1, "sealed_cycles=1 is honoured");
        check(c.refused == 3, "the remaining cycles are refusals");
        check(c.per_reason.at("REFUSED") == 3, "the verdict is the refusal reason");
        check(s.seal_records == 1, "one nested receipt is one seal record");
    }

    /* Canonical TSV and conductor log lines are ledgers too. */
    {
        SealMetrics written;
        const std::string path = scratch("tsv_ledger.tsv");
        std::string err;
        written.append_ledger(path, cycle(true, true, {}, "t.cpp", 5), &err);
        written.append_ledger(path, cycle(false, true, "rss", "t.cpp", 6), &err);
        SealMetrics metrics;
        LedgerStats stats;
        read_ledger(path, metrics, stats);
        const SealCensus c = metrics.census();
        check(c.sealed == 1, "TSV ledger seal is read");
        check(c.refused == 1, "TSV ledger refusal is read");
        std::filesystem::remove(path, ec);
    }
    {
        LedgerStats stats;
        const auto [c, s] =
            census_of("log_lines.txt",
                      "pipeline_cycle sealed=1 hns=h1 receipts=4 result_sha=ab error=none\n"
                      "pipeline_cycle sealed=0 hns=h2 receipts=0 result_sha=none error=rss\n",
                      &stats);
        check(c.sealed == 1, "conductor log seal is read");
        check(c.refused == 1, "conductor log refusal is read");
        check(s.parsed == 2, "both log lines parsed");
    }

    /* Typed absence, never a fabricated zero. */
    {
        LedgerStats stats;
        const auto [c, s] = census_of("empty.jsonl", "", &stats);
        check(ledger_nodata(s, c) == "empty-ledger", "an empty ledger is NODATA:empty-ledger");
    }
    {
        LedgerStats stats;
        const auto [c, s] = census_of("garbage.jsonl",
                                      "this is not a ledger\n{\"broken\":\n@@@\n", &stats);
        check(ledger_nodata(s, c) == "unparseable-ledger",
              "a garbage ledger is NODATA:unparseable-ledger");
        check(s.malformed == 1, "the malformed JSON line is counted");
        check(s.unrecognized == 2, "the non-JSON lines are counted");
    }
    {
        LedgerStats stats;
        const auto [c, s] = census_of("planning_only.jsonl",
                                      "{\"seq\":1,\"target_ranking\":[\"a.cpp\"]}\n", &stats);
        check(ledger_nodata(s, c) == "no-seal-records",
              "a valid ledger with no seal record is NODATA:no-seal-records");
        check(c.sealed == 0, "no seal record means no seal was inferred");
    }
    {
        SealMetrics metrics;
        LedgerStats stats;
        read_ledger(scratch("missing_ledger.jsonl"), metrics, stats);
        check(ledger_nodata(stats, metrics.census()) == "ledger-open-failed",
              "a missing ledger is NODATA:ledger-open-failed");
    }

    /* A real receipt-ledger chain is judged, not merely counted: an unsigned
     * P6 line is an attempt, never a seal, and a broken parent link is a typed
     * refusal instead of a silently smaller number. */
    {
        const auto receipt_line = [](const cyber::metrology::ReceiptEnvelope& env) {
            return "{\"id\":\"" + env.id + "\",\"producer\":\"" + env.producer +
                   "\",\"payload\":\"" + env.payload + "\",\"sha256\":\"" + env.sha256 +
                   "\",\"chain_parent\":\"" + env.chain_parent + "\"}\n";
        };
        cyber::metrology::ReceiptEnvelope p5;
        p5.id = "RCP-1";
        p5.producer = "engine_b_synth";
        p5.payload = "cyber.receipt.v2|RCP-1|1|proj|" + std::string(40, 'a') +
                     "|hns_1|P5|engine_b_synth|fortress_mull_verifier|" +
                     std::string(64, 'b') + "|STAGE_OK|M[]|CW[]|";
        p5.chain_parent = "";
        p5.sha256 = cyber::metrology::receipt_sha256(p5);
        cyber::metrology::ReceiptEnvelope p6;
        p6.id = "RCP-2";
        p6.producer = "engine_a_sealer";
        p6.payload = "cyber.receipt.v2|RCP-2|2|proj|" + std::string(40, 'a') +
                     "|hns_1|P6|engine_a_sealer|wal_eye_stop_verifier|" +
                     std::string(64, 'b') + "|GREEN|M[]|CW[]|";
        p6.chain_parent = p5.sha256;
        p6.sha256 = cyber::metrology::receipt_sha256(p6);

        LedgerStats stats;
        const auto [c, s] =
            census_of("receipts.jsonl", receipt_line(p5) + receipt_line(p6), &stats);
        check(c.cycles == 1 && c.attempted == 1,
              "one P6 receipt line is one attempted cycle");
        check(c.sealed == 0, "an unsigned P6 line is never counted as a seal");
        check(c.per_reason.at("unverified-hmac") == 1,
              "the unsigned seal's refusal reason is typed");
        check(s.receipt_chains == 1 && s.p6_lines == 1 && s.p6_hmac_verified == 0,
              "the receipt chain is judged and its HMAC absence is recorded");

        p6.chain_parent = std::string(64, 'c');
        p6.sha256 = cyber::metrology::receipt_sha256(p6);
        LedgerStats broken_stats;
        const auto [bc, bs] =
            census_of("broken_receipts.jsonl", receipt_line(p5) + receipt_line(p6),
                      &broken_stats);
        check(bs.receipt_error.rfind("receipt-ledger-rejected:", 0) == 0,
              "a broken parent link is a typed receipt refusal");
        check(ledger_nodata(bs, bc).rfind("receipt-ledger-rejected:", 0) == 0,
              "a refused chain yields typed NODATA, never a census");
    }

    /* The census sha binds the canonical census JSON deterministically. */
    {
        const std::string content = meta_sealed_line(1, "src/a.cpp") +
                                    meta_refused_line(2, "rss");
        const auto [c1, s1] = census_of("det_a.jsonl", content, nullptr);
        const auto [c2, s2] = census_of("det_b.jsonl", content, nullptr);
        (void)s1;
        (void)s2;
        const std::string canon = canonical_census_json(c1);
        check(cyber::core::sha256_hex(canon) == cyber::core::sha256_hex(canonical_census_json(c2)),
              "equal ledgers yield equal canonical census sha");
        check(canon.find("\"sha256\"") == std::string::npos,
              "the canonical document excludes sha256 itself");
        check(c1.sealed == 1, "mixed ledger sealed count");
        check(c1.refused == 1, "mixed ledger refused count");
    }
}

/* ------------------------------------------------------------------------- */
/* Plan 30 F02/F04 kill-rate metrology                                        */
/* ------------------------------------------------------------------------- */

void test_adjusted_kill_rate_bar() {
    /* killed=2, survived_covered=0, unreachable=2. */
    const KillRateReport a = evaluate_kill_rate(KillRateCounts{2, 0, 2});
    check(a.compiled == 4, "compiled = killed + survived_covered + unreachable");
    check(a.adjusted_denominator == 2, "adjusted denominator drops only unreachable");
    check(a.raw.ok && near(a.raw.value, 0.5), "raw = 2/4 = 0.5");
    check(a.adjusted.ok && near(a.adjusted.value, 1.0), "adjusted = 2/(2+0) = 1.0");
    check(a.raw.value < a.bar, "raw is below the 0.85 bar");
    check(a.adjusted.value >= a.bar, "adjusted clears the 0.85 bar");
    check(a.green && a.verdict == "GREEN",
          "the bar is applied to adjusted (GREEN), not to raw");

    /* killed=1, survived_covered=1, unreachable=0. */
    const KillRateReport b = evaluate_kill_rate(KillRateCounts{1, 1, 0});
    check(b.compiled == 2 && near(b.raw.value, 0.5), "raw = 1/2 = 0.5");
    check(b.adjusted.ok && near(b.adjusted.value, 0.5), "adjusted = 1/(1+1) = 0.5");
    check(!b.green && b.verdict == "REFUSED", "adjusted below the bar is REFUSED");
}

/* Independent Clopper-Pearson lower reference: bisect p on the exact binomial
 * upper tail P(Bin(n,p) >= k) = alpha, computed from log-gamma PMFs.  This is
 * a different numerical path from the incomplete-beta implementation under
 * test, so agreement is a real cross-check. */
double cp_lower_reference(uint64_t k, uint64_t n, double alpha) {
    if (n == 0 || k > n) return std::numeric_limits<double>::quiet_NaN();
    if (k == 0) return 0.0;
    const auto tail = [k, n](double p) {
        if (p <= 0.0) return 0.0;
        if (p >= 1.0) return 1.0;
        const double lg = std::lgamma(static_cast<double>(n) + 1.0);
        const double lp = std::log(p);
        const double lq = std::log1p(-p);
        double sum = 0.0;
        for (uint64_t i = k; i <= n; ++i) {
            sum += std::exp(lg - std::lgamma(static_cast<double>(i) + 1.0) -
                            std::lgamma(static_cast<double>(n - i) + 1.0) +
                            static_cast<double>(i) * lp +
                            static_cast<double>(n - i) * lq);
        }
        return sum;
    };
    double lo = 0.0;
    double hi = 1.0;
    for (int i = 0; i < 200; ++i) {
        const double mid = 0.5 * (lo + hi);
        if (tail(mid) < alpha) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    return 0.5 * (lo + hi);
}

void test_clopper_pearson_lower() {
    struct Case {
        uint64_t k;
        uint64_t n;
    };
    const Case cases[] = {{6, 6}, {12, 12}, {19, 19}, {135, 150}, {108, 120}};
    for (const Case& c : cases) {
        const MeasuredRate got = cp_lower_bound(c.k, c.n);
        const double ref = cp_lower_reference(c.k, c.n, 0.05);
        std::printf("CP95_LOWER k=%s n=%s value=%.17g reference=%.17g\n",
                    std::to_string(c.k).c_str(), std::to_string(c.n).c_str(), got.value, ref);
        check(got.ok, "cp lower bound is a measurement");
        check(std::fabs(got.value - ref) <= 1e-9,
              "cp lower bound matches the independent reference to 1e-9");
    }
}

void test_clopper_pearson_boundary_n20() {
    int    smallest_clearing = -1;
    int    largest_below = -1;
    double clearing_value = 0.0;
    double below_value = 0.0;
    for (uint64_t k = 0; k <= 20; ++k) {
        const MeasuredRate r = cp_lower_bound(k, 20);
        if (!r.ok) continue;
        if (r.value >= 0.85) {
            if (smallest_clearing < 0) {
                smallest_clearing = static_cast<int>(k);
                clearing_value = r.value;
            }
        } else {
            largest_below = static_cast<int>(k);
            below_value = r.value;
        }
    }
    std::printf("CP95_BOUNDARY n=20 smallest_clearing=%d value=%.17g "
                "largest_below=%d value=%.17g\n",
                smallest_clearing, clearing_value, largest_below, below_value);
    check(smallest_clearing == 20, "at n=20 the smallest k clearing 0.85 is 20");
    check(largest_below == 19, "at n=20 the largest k not clearing 0.85 is 19");
    check(clearing_value >= 0.85 && below_value < 0.85, "the boundary is exact");
}

void test_typed_absence() {
    const KillRateReport none = evaluate_kill_rate(KillRateCounts{});
    check(!none.adjusted.ok, "no measurement is not ok");
    check(none.adjusted.status == "NODATA:no-measurement", "zero trials is NODATA");
    check(none.verdict == "NODATA:no-measurement", "the verdict is the typed absence");
    check(!none.green, "NODATA is never green");
    check(std::isnan(none.adjusted.value), "NODATA value is NaN, never 0.0");
    check(!(none.adjusted.value == 0.0), "NODATA is not a zero pass");

    const double nan = std::numeric_limits<double>::quiet_NaN();
    const double inf = std::numeric_limits<double>::infinity();
    check(measure_rate(nan, 5).status == "INVALID:not-finite", "NaN is rejected");
    check(measure_rate(inf, 5).status == "INVALID:not-finite", "+inf is rejected");
    check(measure_rate(-inf, 5).status == "INVALID:not-finite", "-inf is rejected");
    check(measure_rate(1.5, 5).status == "INVALID:out-of-range", "rate > 1 is rejected");
    check(cp_lower_bound(0, 0).status == "NODATA:no-measurement", "cp 0/0 is NODATA");
    check(cp_lower_bound(3, 2).status == "INVALID:count", "k > n is rejected");

    const KillRateReport bad_bar = evaluate_kill_rate(KillRateCounts{2, 0, 2}, nan);
    check(bad_bar.verdict == "INVALID:bar" && !bad_bar.green,
          "a NaN bar is rejected, never green");
}

void test_kill_rate_determinism() {
    const KillRateCounts counts{7, 3, 1};
    const KillRateReport a = evaluate_kill_rate(counts);
    const KillRateReport b = evaluate_kill_rate(counts);
    check(a.raw.value == b.raw.value && a.adjusted.value == b.adjusted.value &&
              a.cp95_lower.value == b.cp95_lower.value,
          "computing the same report twice yields identical values");
    check(a.verdict == b.verdict, "computing the same report twice yields the same verdict");
    check(a.sha256 == b.sha256, "computing the same report twice yields the same SHA-256");
    check(a.sha256 == kill_rate_digest(a), "the digest function equals the report sha");
    check(a.sha256.size() == 64, "the digest is a hex sha256");
    std::printf("KILL_RATE_SHA first=%s second=%s\n", a.sha256.c_str(), b.sha256.c_str());
    const KillRateReport c = evaluate_kill_rate(KillRateCounts{6, 4, 1});
    check(c.sha256 != a.sha256, "different counts -> different digest");
}

} // namespace

int main(int argc, char** argv) {
    test_counts_and_rate();
    test_per_reason();
    test_stall();
    test_ring_truncation();
    test_census_determinism();
    test_ingest_line();
    test_save_load();
    test_append_ledger();
    test_ledger_census();
    test_adjusted_kill_rate_bar();
    test_clopper_pearson_lower();
    test_clopper_pearson_boundary_n20();
    test_typed_absence();
    test_kill_rate_determinism();

    std::string ledger;
    std::string control_db;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--ledger" && i + 1 < argc) {
            ledger = argv[++i];
        } else if (arg == "--control-db" && i + 1 < argc) {
            control_db = argv[++i];
        } else if (arg == "--json") {
            /* accepted for symmetry: the census line is already JSON */
        } else if (arg == "--help" || arg == "-h") {
            std::printf("usage: test_seal_metrics [--ledger <path> | --control-db <db>]\n");
            return 0;
        } else {
            std::fprintf(stderr, "test_seal_metrics: unknown argument: %s\n", arg.c_str());
            return 2;
        }
    }
    if (!ledger.empty() && !control_db.empty()) {
        std::fprintf(stderr,
                     "test_seal_metrics: --ledger and --control-db are mutually exclusive\n");
        return 2;
    }

    if (g_failures != 0) {
        std::printf("SEAL_CENSUS NODATA:unit-checks-failed\n");
        std::fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }

    if (ledger.empty() && control_db.empty()) {
        /* No live ledger: keep the unit-test behaviour but never print a
         * fabricated census.  The typed absence is the honest output. */
        std::printf("SEAL_CENSUS NODATA:no-live-ledger\n");
        std::printf("test_seal_metrics: all checks passed\n");
        return 0;
    }

    SealMetrics metrics;
    LedgerStats stats;
    if (!control_db.empty()) {
        read_control_db(control_db, metrics, stats);
        std::printf("test_seal_metrics: unit checks passed\n");
        return emit_census(control_db, metrics, stats);
    }
    read_ledger(ledger, metrics, stats);
    std::printf("test_seal_metrics: unit checks passed\n");
    return emit_census(ledger, metrics, stats);
}
