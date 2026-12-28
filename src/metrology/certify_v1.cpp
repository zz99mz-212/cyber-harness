#include "cyber/certify_v1.hpp"

#include "cyber/certify_receipts.hpp"
#include "cyber/contracts.hpp"
#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/shell_spawn.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <sys/stat.h>

#include <unistd.h>

namespace cyber::certify {
namespace {

namespace fs = std::filesystem;
using json::Value;

/* --------------------------------------------------------------------------
 * Plan 30 §12.2 proof obligations, transcribed once.
 *
 * These are the release bar, not tuning knobs: every check prints the measured
 * value next to the required one and nothing is clamped into range. The
 * mutation bound is the exact one-sided 95% Clopper-Pearson lower bound from
 * Plan 30 §11.2 / seal_policy (0.85), computed from raw kill counts.
 * ------------------------------------------------------------------------ */
namespace policy {
inline constexpr std::uint64_t kMaxReceiptBytes = 1ull << 20;   /* 1 MiB */
inline constexpr std::uint64_t kMaxEvidenceBytes = 64ull << 20; /* 64 MiB */

inline constexpr std::uint64_t kIngestRssMaxBytes = 256ull * 1024 * 1024; /* G04: < 256 MiB */
inline constexpr std::uint64_t kIncrementalSyncMaxMs = 500;              /* G04: < 500 ms */
inline constexpr double kVerifierPowerMin = 0.67;                        /* G08 */
inline constexpr double kMutationLowerBound = 0.85;                      /* G08/G14 */
inline constexpr double kMutationConfidence = 0.95;                      /* one-sided */
inline constexpr std::uint64_t kLspChildRssMaxBytes = 1024ull * 1024 * 1024; /* G13: <= 1 GiB */
inline constexpr double kEffectiveDim2D = 2.0;                           /* G12 */
inline constexpr double kEffectiveDim3D = 3.0;                           /* G12 */
inline constexpr double kEffectiveDimTolerance = 0.25;                   /* G12 */
}  // namespace policy

/* ------------------------------------------------------------------ text -- */

std::string format_number(double value) {
    char buffer[64];
    const auto result = std::to_chars(buffer, buffer + sizeof(buffer), value);
    if (result.ec != std::errc{}) return "<unprintable>";
    return std::string(buffer, result.ptr);
}

bool starts_with(std::string_view text, std::string_view prefix) {
    return text.size() >= prefix.size() && text.substr(0, prefix.size()) == prefix;
}

bool is_hex64(std::string_view text) {
    if (text.size() != 64) return false;
    for (const char c : text) {
        const bool digit = c >= '0' && c <= '9';
        const bool lower = c >= 'a' && c <= 'f';
        const bool upper = c >= 'A' && c <= 'F';
        if (!digit && !lower && !upper) return false;
    }
    return true;
}

std::string lowercase(std::string text) {
    for (char& c : text) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return text;
}

/* JSON string escaping used by both the canonicalizer and the report writer. */
void append_escaped(std::string& out, std::string_view text) {
    out.push_back('"');
    for (const unsigned char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buffer[8];
                    std::snprintf(buffer, sizeof(buffer), "\\u%04x", static_cast<unsigned>(c));
                    out += buffer;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
}

/* ------------------------------------------------- canonical JSON digest -- */

void append_canonical(std::string& out, const Value& value) {
    switch (value.kind) {
        case Value::Kind::Null: out += "null"; return;
        case Value::Kind::Bool: out += value.boolean ? "true" : "false"; return;
        case Value::Kind::Number: out += format_number(value.number); return;
        case Value::Kind::String: append_escaped(out, value.text); return;
        case Value::Kind::Array:
            out.push_back('[');
            for (std::size_t i = 0; i < value.items.size(); ++i) {
                if (i != 0) out.push_back(',');
                append_canonical(out, value.items[i]);
            }
            out.push_back(']');
            return;
        case Value::Kind::Object: {
            std::vector<const std::pair<std::string, Value>*> fields;
            fields.reserve(value.fields.size());
            for (const auto& field : value.fields) fields.push_back(&field);
            std::stable_sort(fields.begin(), fields.end(),
                             [](const auto* a, const auto* b) { return a->first < b->first; });
            out.push_back('{');
            for (std::size_t i = 0; i < fields.size(); ++i) {
                if (i != 0) out.push_back(',');
                append_escaped(out, fields[i]->first);
                out.push_back(':');
                append_canonical(out, fields[i]->second);
            }
            out.push_back('}');
            return;
        }
    }
}

std::string canonical_json(const Value& value) {
    std::string out;
    append_canonical(out, value);
    return out;
}

/* Canonical JSON of an object with one member removed. */
std::string canonical_without(const Value& object, std::string_view key) {
    Value copy = object;
    auto& fields = copy.fields;
    fields.erase(std::remove_if(fields.begin(), fields.end(),
                                [key](const auto& field) { return field.first == key; }),
                 fields.end());
    return canonical_json(copy);
}

/* First duplicated object key, if any. Ambiguous documents are rejected. */
bool find_duplicate_key(const Value& object, std::string& key) {
    if (object.kind != Value::Kind::Object) return false;
    std::vector<std::string> keys;
    keys.reserve(object.fields.size());
    for (const auto& field : object.fields) keys.push_back(field.first);
    std::sort(keys.begin(), keys.end());
    const auto duplicate = std::adjacent_find(keys.begin(), keys.end());
    if (duplicate == keys.end()) return false;
    key = *duplicate;
    return true;
}

/* --------------------------------------------------------------- file IO -- */

enum class LoadOutcome { Ok, NoData, Fail };

LoadOutcome read_file(const fs::path& path, std::uint64_t cap, std::string& bytes,
                      std::string& reason) {
    std::error_code ec;
    const bool exists = fs::exists(path, ec);
    if (ec) {
        reason = "artifact-unreadable:" + path.string() + ":" + ec.message();
        return LoadOutcome::NoData;
    }
    if (!exists) {
        reason = "artifact-missing:" + path.string();
        return LoadOutcome::NoData;
    }
    if (!fs::is_regular_file(path, ec)) {
        reason = ec ? "artifact-unreadable:" + path.string() + ":" + ec.message()
                    : "artifact-not-regular:" + path.string();
        return LoadOutcome::NoData;
    }
    const auto size = fs::file_size(path, ec);
    if (ec) {
        reason = "artifact-unreadable:" + path.string() + ":" + ec.message();
        return LoadOutcome::NoData;
    }
    if (size > cap) {
        reason = "artifact-too-large:" + path.string() + ":" + std::to_string(size);
        return LoadOutcome::Fail;
    }
    if (size == 0) {
        reason = "artifact-empty:" + path.string();
        return LoadOutcome::NoData;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        reason = "artifact-unreadable:" + path.string();
        return LoadOutcome::NoData;
    }
    bytes.resize(static_cast<std::size_t>(size));
    in.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    if (!in || static_cast<std::uint64_t>(in.gcount()) != size) {
        reason = "artifact-truncated:" + path.string();
        return LoadOutcome::NoData;
    }
    return LoadOutcome::Ok;
}

bool write_file(const fs::path& path, std::string_view bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    return static_cast<bool>(out);
}

/* Epoch seconds of a file's mtime, or -1 when it cannot be measured. */
std::int64_t file_mtime_epoch(const fs::path& path) {
    struct stat info {};
    if (::stat(path.c_str(), &info) != 0) return -1;
    return static_cast<std::int64_t>(info.st_mtime);
}

/* Epoch seconds of the HEAD commit of the git repository containing `root`,
 * or -1 when there is no repository / git cannot answer. The commit time is
 * the authority for freshness: a receipt older than HEAD is stale. */
std::int64_t head_commit_epoch(const fs::path& root) {
    std::error_code ec;
    fs::path directory = fs::absolute(root, ec);
    if (ec) return -1;
    directory = directory.lexically_normal();
    while (!directory.empty()) {
        if (fs::exists(directory / ".git", ec) && !ec) break;
        ec.clear();
        const fs::path parent = directory.parent_path();
        if (parent == directory) return -1;
        directory = parent;
    }
    if (directory.empty()) return -1;

    /* The path goes through a shell, so a path carrying shell syntax is
     * refused (typed absence) rather than interpolated. */
    const std::string directory_text = directory.string();
    if (directory_text.find_first_of("\"'`$;&|<>()\\\n") != std::string::npos) return -1;

    const std::string command =
        "git -C \"" + directory_text + "\" log -1 --format=%ct 2>/dev/null";
    /* posix_spawn with ChildEnv, not popen: the child must not inherit a
     * parent's SKIP_* escape hatch (REQ-31-13). */
    const cyber::childenv::ShellOutcome run =
        cyber::childenv::run_shell(command, /*capture_stdout=*/true);
    if (run.status == -1 || run.exit_code != 0 || run.output.empty()) return -1;
    char buffer[64] = {};
    const std::string first_line = run.output.substr(0, run.output.find('\n'));
    const std::size_t copied = std::min(first_line.size(), sizeof(buffer) - 1);
    first_line.copy(buffer, copied);
    char* end = nullptr;
    const long long value = std::strtoll(buffer, &end, 10);
    if (end == buffer || value <= 0) return -1;
    return static_cast<std::int64_t>(value);
}

/* --------------------------------------------------------------- checker -- */

class Checker {
public:
    Checker(const Value& measured, GateReport& report) : measured_(measured), report_(report) {}

    bool                     aborted() const noexcept { return aborted_; }
    std::size_t              failed() const noexcept { return failed_; }
    const std::string&       first_failure() const noexcept { return first_failure_; }

    /* Raw measured field for checks that validate a structure (a list of ids)
     * instead of a scalar. Absence is nullptr; the caller decides whether that
     * is typed absence or a failure. */
    const Value* field(std::string_view key) const { return measured_.find(key); }

    void record(std::string name, std::string measured, std::string required, bool ok) {
        if (aborted_) return; /* typed absence is final: no further claims */
        if (!ok) {
            ++failed_;
            if (first_failure_.empty()) first_failure_ = name;
        }
        report_.checks.push_back(GateCheck{std::move(name), std::move(measured),
                                           std::move(required), ok});
    }

    /* Typed absence in a measured field aborts the gate as NODATA. */
    void nodata(const std::string& reason) {
        aborted_ = true;
        report_.reason = starts_with(reason, "NODATA:") ? reason : "NODATA:" + reason;
    }

    bool number(std::string_view key, double& out) {
        if (aborted_) return false;
        const Value* value = measured_.find(key);
        if (value == nullptr) {
            record(std::string(key), "<missing>", "number", false);
            return false;
        }
        if (value->kind == Value::Kind::String && starts_with(value->text, "NODATA:")) {
            nodata(value->text);
            return false;
        }
        if (value->kind != Value::Kind::Number) {
            record(std::string(key), "<not-a-number>", "number", false);
            return false;
        }
        out = value->number;
        return true;
    }

    bool boolean(std::string_view key, bool& out) {
        if (aborted_) return false;
        const Value* value = measured_.find(key);
        if (value == nullptr) {
            record(std::string(key), "<missing>", "boolean", false);
            return false;
        }
        if (value->kind == Value::Kind::String && starts_with(value->text, "NODATA:")) {
            nodata(value->text);
            return false;
        }
        if (value->kind != Value::Kind::Bool) {
            record(std::string(key), "<not-a-boolean>", "boolean", false);
            return false;
        }
        out = value->boolean;
        return true;
    }

    bool text(std::string_view key, std::string& out) {
        if (aborted_) return false;
        const Value* value = measured_.find(key);
        if (value == nullptr) {
            record(std::string(key), "<missing>", "string", false);
            return false;
        }
        if (value->kind != Value::Kind::String) {
            record(std::string(key), "<not-a-string>", "string", false);
            return false;
        }
        if (starts_with(value->text, "NODATA:")) {
            nodata(value->text);
            return false;
        }
        out = value->text;
        return true;
    }

    void eq_number(std::string_view key, double required) {
        double value = 0;
        if (!number(key, value)) return;
        record(std::string(key), format_number(value), "== " + format_number(required),
               value == required);
    }

    void ge_number(std::string_view key, double required) {
        double value = 0;
        if (!number(key, value)) return;
        record(std::string(key), format_number(value), ">= " + format_number(required),
               value >= required);
    }

    void le_number(std::string_view key, double required) {
        double value = 0;
        if (!number(key, value)) return;
        record(std::string(key), format_number(value), "<= " + format_number(required),
               value <= required);
    }

    void lt_number(std::string_view key, double required) {
        double value = 0;
        if (!number(key, value)) return;
        record(std::string(key), format_number(value), "< " + format_number(required),
               value < required);
    }

    void gt_number(std::string_view key, double required) {
        double value = 0;
        if (!number(key, value)) return;
        record(std::string(key), format_number(value), "> " + format_number(required),
               value > required);
    }

    void eq_bool(std::string_view key, bool required) {
        bool value = false;
        if (!boolean(key, value)) return;
        record(std::string(key), value ? "true" : "false", required ? "true" : "false",
               value == required);
    }

    void hex64(std::string_view key) {
        std::string value;
        if (!text(key, value)) return;
        record(std::string(key), value, "64 hex chars", is_hex64(value));
    }

    void equal_strings(std::string_view key_a, std::string_view key_b) {
        std::string a;
        std::string b;
        if (!text(key_a, a) || !text(key_b, b)) return;
        record(std::string(key_a) + "==" + std::string(key_b), a, b, a == b);
    }

    void equal_string(std::string_view key, std::string_view required) {
        std::string value;
        if (!text(key, value)) return;
        record(std::string(key), value, std::string(required), value == required);
    }

    /* Optional enum label (G04 uses it for measurement provenance).  Absent is
     * admissible, but a present value must be one of `allowed`: a fabricated
     * label is never accepted. */
    void optional_enum(std::string_view key, const std::vector<std::string_view>& allowed) {
        if (aborted_) return;
        const Value* value = measured_.find(key);
        if (value == nullptr) return;
        std::string allowed_list;
        for (const std::string_view candidate : allowed) {
            if (!allowed_list.empty()) allowed_list.push_back('|');
            allowed_list += std::string(candidate);
        }
        if (value->kind != Value::Kind::String) {
            record(std::string(key), "<not-a-string>", allowed_list, false);
            return;
        }
        bool ok = false;
        for (const std::string_view candidate : allowed) {
            if (value->text == candidate) ok = true;
        }
        record(std::string(key), value->text, allowed_list, ok);
    }

    void empty_array(std::string_view key) {
        const Value* value = measured_.find(key);
        if (value == nullptr) {
            record(std::string(key), "<missing>", "empty array", false);
            return;
        }
        if (value->kind != Value::Kind::Array) {
            record(std::string(key), "<not-an-array>", "empty array", false);
            return;
        }
        record(std::string(key), std::to_string(value->items.size()) + " item(s)",
               "0 item(s)", value->items.empty());
    }

    /* admissible/total >= num/den, compared exactly in integers. */
    void ratio_ge(std::string_view numerator_key, std::string_view denominator_key,
                  std::uint64_t num, std::uint64_t den) {
        double numerator = 0;
        double denominator = 0;
        if (!number(numerator_key, numerator) || !number(denominator_key, denominator)) return;
        if (!is_count(numerator) || !is_count(denominator) || denominator == 0) {
            record(std::string(numerator_key) + "/" + std::string(denominator_key),
                   format_number(numerator) + "/" + format_number(denominator),
                   "non-negative integer counts with denominator > 0", false);
            return;
        }
        const auto n = static_cast<std::uint64_t>(numerator);
        const auto d = static_cast<std::uint64_t>(denominator);
        /* Exact integer cross-multiplication; counts above 1e9 are rejected
         * rather than silently compared in rounded floating point. */
        if (n > 1000000000ull || d > 1000000000ull) {
            record(std::string(numerator_key) + "/" + std::string(denominator_key),
                   format_number(numerator) + "/" + format_number(denominator),
                   "counts <= 1e9 for exact integer comparison", false);
            return;
        }
        record(std::string(numerator_key) + "/" + std::string(denominator_key),
               format_number(numerator) + "/" + format_number(denominator) + " = " +
                   format_number(numerator / denominator),
               ">= " + std::to_string(num) + "/" + std::to_string(den),
               n * den >= num * d);
    }

    /* A capability in a real `cyber self-check --json` document must be
     * proven by a non-Symbol probe: both its effective state and its probe
     * evidence are one of Reachable/Exercised/Observed. */
    void capability_proven(std::string_view id) {
        const Value* caps = measured_.find("capabilities");
        if (caps == nullptr || caps->kind != Value::Kind::Array) {
            record("capability:" + std::string(id), "<no capabilities array>",
                   "proven (state & evidence != NoData/Declared)", false);
            return;
        }
        for (const auto& item : caps->items) {
            std::string candidate;
            if (!json::read_string(item, "id", &candidate) || candidate != id) continue;
            std::string state;
            std::string evidence;
            const bool fields = json::read_string(item, "state", &state) &&
                                json::read_string(item, "evidence", &evidence);
            const auto proven = [](const std::string& s) {
                return s == "Reachable" || s == "Exercised" || s == "Observed";
            };
            record("capability:" + std::string(id),
                   "state=" + state + " evidence=" + evidence,
                   "state & evidence in {Reachable,Exercised,Observed}",
                   fields && proven(state) && proven(evidence));
            return;
        }
        record("capability:" + std::string(id), "<absent>",
               "proven (state & evidence != NoData/Declared)", false);
    }

    /* Exact Clopper-Pearson lower bound from raw counts. The receipt's
     * self-reported rate is never the authority. */
    void clopper_pearson_ge(std::string_view successes_key, std::string_view trials_key,
                            double required, double confidence) {
        double successes = 0;
        double trials = 0;
        if (!number(successes_key, successes) || !number(trials_key, trials)) return;
        if (!is_count(successes) || !is_count(trials) || trials == 0 || successes > trials) {
            record("clopper_pearson(" + std::string(successes_key) + "/" +
                       std::string(trials_key) + ")",
                   format_number(successes) + "/" + format_number(trials),
                   "integer 0 <= successes <= trials, trials > 0", false);
            return;
        }
        const auto k = static_cast<std::uint64_t>(successes);
        const auto n = static_cast<std::uint64_t>(trials);
        const double lower = clopper_pearson_lower(k, n, confidence);
        record("clopper_pearson(" + std::string(successes_key) + "/" +
                   std::string(trials_key) + ")",
               "lower=" + format_number(lower) + " raw=" + format_number(successes / trials) +
                   " (" + std::to_string(k) + "/" + std::to_string(n) + ")",
               ">= " + format_number(required) + " at " + format_number(confidence),
               lower >= required);
    }

    /* The claimed rate must equal the raw ratio it summarises. */
    void consistent_ratio(std::string_view rate_key, std::string_view successes_key,
                          std::string_view trials_key) {
        double rate = 0;
        double successes = 0;
        double trials = 0;
        if (!number(rate_key, rate) || !number(successes_key, successes) ||
            !number(trials_key, trials)) {
            return;
        }
        if (!is_count(successes) || !is_count(trials) || trials == 0) {
            record("consistency:" + std::string(rate_key), format_number(rate),
                   "raw ratio from counts", false);
            return;
        }
        const double raw = successes / trials;
        record("consistency:" + std::string(rate_key),
               format_number(rate) + " vs " + format_number(raw),
               "|claimed - raw| <= 1e-9", std::fabs(rate - raw) <= 1e-9);
    }

    void lt_keys(std::string_view key_a, std::string_view key_b) {
        double a = 0;
        double b = 0;
        if (!number(key_a, a) || !number(key_b, b)) return;
        record(std::string(key_a) + "<" + std::string(key_b), format_number(a),
               "< " + format_number(b), a < b);
    }

    void between(std::string_view key, double expected, double tolerance) {
        double value = 0;
        if (!number(key, value)) return;
        record(std::string(key), format_number(value),
               format_number(expected) + " +/- " + format_number(tolerance),
               std::fabs(value - expected) <= tolerance);
    }

private:
    static bool is_count(double value) {
        return value >= 0 && std::floor(value) == value &&
               value <= static_cast<double>(std::numeric_limits<std::uint64_t>::max());
    }

    const Value& measured_;
    GateReport&  report_;
    bool         aborted_ = false;
    std::size_t  failed_ = 0;
    std::string  first_failure_;
};

/* ------------------------------------------------------------ gate checks -- */

void check_g01(Checker& c) {
    c.eq_number("make_exit", 0);
    c.eq_number("cmake_exit", 0);
    c.hex64("repro_a_sha256");
    c.hex64("repro_b_sha256");
    c.equal_strings("repro_a_sha256", "repro_b_sha256");
    c.eq_number("banned_nist_nsa_symbols", 0);
}

void check_g02(Checker& c) {
    c.eq_number("asan_exit", 0);
    c.eq_number("tsan_exit", 0);
    c.eq_number("leaks", 0);
    c.eq_number("ub_reports", 0);
    c.eq_number("data_races", 0);
    c.eq_bool("ab_ba_negative_control_caught", true);
}

void check_g03(Checker& c) {
    c.eq_bool("ok", true);
    c.empty_array("failures");
    c.ge_number("total", 30);
    c.ge_number("admissible", 28);
    c.ratio_ge("admissible", "total", 28, 30);
    c.capability_proven("surface.self_check");
    c.capability_proven("surface.mcp_server");
    /* Plan 30 §12.2/§10: the bar also covers the persisted-receipt canaries
     * (upgrade.self, kg.transfer_ledger, cognitive.generative_discovery,
     * ctl.autonomous_pipeline.run_cycle), named by the plan's own wiring note.
     * A canary that did not run is NoData, never admissible. */
    c.capability_proven("upgrade.self");
    c.capability_proven("kg.transfer_ledger");
    c.capability_proven("cognitive.generative_discovery");
    c.capability_proven("ctl.autonomous_pipeline.run_cycle");
}

void check_g04(Checker& c) {
    /* peak_rss_bytes must be a MEASURED value, not a sentinel: a fabricated 0
     * satisfies any "< 256 MiB" upper bound, so the check requires > 0 as
     * well.  A missing field is a FAIL and a NODATA string aborts as NODATA
     * (Checker::number); only a positive in-budget number passes. */
    double rss = 0;
    if (c.number("peak_rss_bytes", rss)) {
        c.record("peak_rss_bytes", format_number(rss),
                 "measured: > 0 and < " +
                     format_number(static_cast<double>(policy::kIngestRssMaxBytes)),
                 rss > 0 && rss < static_cast<double>(policy::kIngestRssMaxBytes));
    }
    /* If the receipt declares where the RSS sample came from, only a real
     * measurement source is admissible. */
    c.optional_enum("peak_rss_source", {"measured", "getrusage"});
    c.eq_number("raw_json_blob_rows", 0);
    c.eq_number("year_58000_timestamps", 0);
    c.eq_number("secret_reads", 0);
    c.lt_number("incremental_sync_ms", static_cast<double>(policy::kIncrementalSyncMaxMs));
    c.eq_bool("fts5_query_ok", true);
}

void check_g05(Checker& c) {
    c.eq_bool("ledger_db_present", true);
    c.ge_number("llm_first_proposals", 1);
    c.eq_number("pipe_collisions", 0);
    c.eq_bool("paraphrased_injection_blocked", true);
    c.ge_number("goals_dispatched", 1);
}

/* G06: "how many LLM call sites dispatch through ProviderPool" is a runtime
 * fact of the daemon's registry, persisted beside its control ledger - never a
 * source-level tally (a grep cannot tell a live producer from a comment or a
 * dead function), so there is no expected constant here. The persisted count
 * must be a non-negative integer, and when the producer also forwards the
 * daemon's registered site ids the count must agree with the distinct ids and
 * no exercised call site may bypass that registry. A sibling-retry claim with
 * zero registered sites is a self-contradiction. */
void check_g06(Checker& c) {
    double sites = 0;
    if (!c.number("llm_sites_via_provider_pool", sites)) return;
    c.record("llm_sites_via_provider_pool", format_number(sites), "non-negative integer",
             sites >= 0 && std::floor(sites) == sites);
    c.record("llm_sites_via_provider_pool>0", format_number(sites), "> 0", sites > 0);

    if (const Value* ids = c.field("registered_site_ids"); ids != nullptr) {
        if (ids->kind != Value::Kind::Array || ids->items.empty()) {
            c.record("registered_site_ids",
                     ids->kind == Value::Kind::Array ? std::string("0 item(s)")
                                                     : std::string("<not-an-array>"),
                     "non-empty array of distinct site ids", false);
        } else {
            std::vector<std::string> registered;
            bool                     ids_well_formed = true;
            for (const Value& item : ids->items) {
                if (item.kind != Value::Kind::String || item.text.empty()) {
                    ids_well_formed = false;
                    continue;
                }
                if (std::find(registered.begin(), registered.end(), item.text) !=
                    registered.end()) {
                    ids_well_formed = false; /* a repeat is not a second call site */
                    continue;
                }
                registered.push_back(item.text);
            }
            c.record("registered_site_ids",
                     std::to_string(registered.size()) + " distinct / " +
                         std::to_string(ids->items.size()) + " item(s)",
                     "non-empty distinct site ids", ids_well_formed);
            c.record("llm_sites_via_provider_pool==registered",
                     format_number(sites) + " vs " +
                         std::to_string(registered.size()),
                     "equal",
                     sites == static_cast<double>(registered.size()));

            /* Every exercised id must be registered: a call site that
             * dispatched without registering is exactly the bypass this gate
             * exists to catch. Registered-but-not-exercised is allowed. */
            if (const Value* exercised = c.field("exercised_site_ids");
                exercised != nullptr) {
                bool unregistered_call = false;
                bool list_ok = exercised->kind == Value::Kind::Array;
                if (list_ok) {
                    for (const Value& item : exercised->items) {
                        if (item.kind != Value::Kind::String) {
                            list_ok = false;
                            continue;
                        }
                        if (std::find(registered.begin(), registered.end(), item.text) ==
                            registered.end()) {
                            unregistered_call = true;
                        }
                    }
                }
                c.record("exercised_site_ids",
                         list_ok ? std::to_string(exercised->items.size()) + " item(s)"
                                 : std::string("<not-an-array>"),
                         "subset of registered_site_ids", list_ok && !unregistered_call);
            }
        }
    }

    bool sibling = false;
    if (c.boolean("sibling_retry_verified", sibling)) {
        c.record("sibling_retry_verified", sibling ? "true" : "false", "true", sibling);
        c.record("sites-vs-sibling", format_number(sites) + " site(s)",
                 "sibling retry implies > 0 sites", !sibling || sites > 0);
    }
    c.le_number("resident_lmstudio_models", 1);
    c.eq_bool("sleep_zone_lockout_verified", true);
    c.eq_bool("thermal_lockout_76c_verified", true);
    c.eq_bool("rung3_zero_llm_ops_verified", true);
}

void check_g07(Checker& c) {
    c.eq_bool("multi_file_act_verified", true);
    c.eq_bool("shadow_worktree_isolated", true);
    c.eq_bool("ast_lock_s_sig_x_body_concurrent", true);
    c.eq_number("merge_queue_commits", 8);
    c.eq_number("git_index_lock_errors", 0);
}

void check_g08(Checker& c) {
    c.ge_number("p6_sealed_receipts", 3);
    c.ge_number("verifier_power_score", policy::kVerifierPowerMin);
    c.clopper_pearson_ge("mutants_killed", "mutants_reachable",
                         policy::kMutationLowerBound, policy::kMutationConfidence);
    c.consistent_ratio("adjusted_kill_rate", "mutants_killed", "mutants_reachable");
    c.eq_bool("hmac_signatures_valid", true);
    c.eq_bool("producer_plane_ne_judge_plane", true);
}

void check_g09(Checker& c) {
    c.eq_number("sovereignty_legs_passed", 4);
    c.eq_bool("abi_torn_wal_fuzz_passed", true);
    c.eq_bool("handoff_checkpoint_present", true);
    c.eq_number("exit_code", 42);
    c.eq_bool("boot_canary_passed", true);
    c.eq_bool("lkg_restore_byte_identical", true);
}

void check_g10(Checker& c) {
    c.gt_number("spsc_frames_streamed", 0);
    c.eq_bool("avalonia_live_unfocused", true);
    c.eq_bool("headless_visionqa_live_passed", true);
    c.eq_bool("headless_visionqa_empty_negative_failed", true);
    c.eq_number("cyberui_parity_cases", 400);
    c.eq_number("cyberui_allocs_per_frame", 0);
}

void check_g11(Checker& c) {
    c.eq_number("model_turn_not_wired_count", 0);
    c.ge_number("grounded_chat_turns", 1);
    c.eq_bool("conductor_intents_consumed", true);
    c.eq_bool("mcp_live_spsc_ring", true);
    c.eq_bool("mcp_harness_chat_processed", true);
}

void check_g12(Checker& c) {
    c.lt_keys("model_lab_holdout_bpb", "model_lab_untrained_control_bpb");
    c.eq_bool("z3_valid_identity_proved", true);
    c.eq_bool("z3_n25_refuted", true);
    c.eq_bool("n18_dimensional_mismatch_rejected", true);
    c.between("effective_dim_2d", policy::kEffectiveDim2D, policy::kEffectiveDimTolerance);
    c.between("effective_dim_3d", policy::kEffectiveDim3D, policy::kEffectiveDimTolerance);
}

void check_g13(Checker& c) {
    c.eq_number("lsp_langs", 6);
    c.le_number("lsp_child_rss_bytes", static_cast<double>(policy::kLspChildRssMaxBytes));
    c.eq_number("name_only_main_promotions", 0);
    c.eq_bool("linear_work_gate_passed", true);
    c.eq_number("scalar_ymm_instructions", 0);
    c.eq_number("built_only_module_count", 0);
}

void check_g14(Checker& c) {
    c.eq_number("hostile_redteam_exit", 0);
    /* The cut-wire registry is the authority for how many contracts exist;
     * a receipt that covers only a prefix of it is not a full G14.  Both the
     * declared total and the passed count are checked against the compiled
     * registry, never against a transcribed constant. */
    double passed = 0;
    double total = 0;
    const bool have_passed = c.number("contracts_passed", passed);
    const bool have_total = c.number("contracts_total", total);
    const double registry = static_cast<double>(cyber::metrology::kTotalCutwireCount);
    if (have_total) {
        c.record("contracts_total", format_number(total),
                 "== kTotalCutwireCount (" + format_number(registry) + ")", total == registry);
    }
    if (have_passed && have_total) {
        c.record("contracts_passed", format_number(passed),
                 "== contracts_total (" + format_number(total) + ")", passed == total);
    }
    c.eq_bool("contracts_fresh_sha", true);
    /* The seeded-mutation corpus is measured, never transcribed: its size is a
     * property of the producer's run (12 modelled mutants plus the real
     * source-level mutants), so this gate reads the artifact's counts and
     * re-derives the exact one-sided 95% Clopper-Pearson lower bound from them
     * (Plan 30 F02 / seal_policy: >= 0.85).  `recall <= total` and
     * `total > 0` are structural; a corpus with no reachable mutant is typed
     * absence (NODATA), never a vacuous pass. */
    double mutation_recall = 0;
    double mutation_total = 0;
    const bool have_mutation_recall = c.number("seeded_mutation_recall", mutation_recall);
    const bool have_mutation_total = c.number("seeded_mutation_total", mutation_total);
    if (have_mutation_recall && have_mutation_total) {
        if (mutation_total == 0 && mutation_recall == 0) {
            c.nodata("seeded-mutation-total-zero");
            return;
        }
        c.record("seeded_mutation_recall<=total",
                 format_number(mutation_recall) + "/" + format_number(mutation_total),
                 "recall <= total", mutation_recall <= mutation_total);
        c.clopper_pearson_ge("seeded_mutation_recall", "seeded_mutation_total",
                             policy::kMutationLowerBound, policy::kMutationConfidence);
    }
    c.eq_number("mutation_false_positives", 0);
}

struct GateSpec {
    const char* id;
    const char* title;
    void (*check)(Checker&);
};

constexpr std::array<GateSpec, kGateCount> kGates = {{
    {"G01", "Clean Build & Reproducibility", check_g01},
    {"G02", "Sanitizer Clean (ASan+UBSan, TSan)", check_g02},
    {"G03", "Honest Capability Self-Check", check_g03},
    {"G04", "Streaming 3-DB Ingest & FTS5", check_g04},
    {"G05", "Closed Research -> Ledger -> Goal Loop", check_g05},
    {"G06", "Multi-Provider & LM Studio Governance", check_g06},
    {"G07", "Free Multi-File Act & Shadow Worktrees", check_g07},
    {"G08", "Real Calibrated Autonomous Seals", check_g08},
    {"G09", "Live Self-Upgrade (rc=42) & Rollback Canary", check_g09},
    {"G10", "Live Cosmic Cockpit & Real VisionQA", check_g10},
    {"G11", "Grounded Chat & Live cyber-mcp", check_g11},
    {"G12", "Frontier Science & Formal Proof", check_g12},
    {"G13", "6-Lang LSP, Complexity, %ymm & Entropy", check_g13},
    {"G14", "Hostile Red-Team & VER-09 Contracts", check_g14},
}};

/* ------------------------------------------------------ receipt evaluation -- */

void fail_gate(GateReport& gate, std::string reason) {
    gate.status = GateStatus::Fail;
    gate.reason = starts_with(reason, "FAIL:") ? std::move(reason) : "FAIL:" + reason;
}

void nodata_gate(GateReport& gate, std::string reason) {
    gate.status = GateStatus::NoData;
    gate.reason = starts_with(reason, "NODATA:") ? std::move(reason) : "NODATA:" + reason;
}

/* Verifies every evidence entry against the receipt's directory. Returns
 * false when the gate has already been decided (NODATA or FAIL). */
bool verify_evidence(const Value& root, const fs::path& base, GateReport& gate,
                     bool& decided) {
    decided = false;
    const Value* evidence = root.find("evidence");
    if (evidence == nullptr) return true;
    if (evidence->kind != Value::Kind::Array) {
        fail_gate(gate, "evidence-not-array");
        decided = true;
        return false;
    }
    for (const auto& item : evidence->items) {
        std::string path_text;
        std::string declared;
        if (!json::read_string(item, "path", &path_text) ||
            !json::read_string(item, "sha256", &declared) || !is_hex64(declared)) {
            fail_gate(gate, "evidence-invalid");
            decided = true;
            return false;
        }
        const fs::path relative(path_text);
        bool escapes = relative.is_absolute();
        for (const auto& part : relative) {
            if (part == "..") escapes = true;
        }
        if (escapes) {
            fail_gate(gate, "evidence-path-escape:" + path_text);
            decided = true;
            return false;
        }
        const fs::path target = base / relative;
        std::string bytes;
        std::string reason;
        const LoadOutcome outcome =
            read_file(target, policy::kMaxEvidenceBytes, bytes, reason);
        if (outcome == LoadOutcome::NoData) {
            nodata_gate(gate, "evidence-unreadable:" + path_text);
            decided = true;
            return false;
        }
        if (outcome == LoadOutcome::Fail) {
            fail_gate(gate, "evidence-" + reason);
            decided = true;
            return false;
        }
        const std::string actual = core::sha256_hex(bytes);
        if (lowercase(declared) != actual) {
            fail_gate(gate, "evidence-sha-mismatch:" + path_text + ":declared=" +
                                lowercase(declared) + ":computed=" + actual);
            decided = true;
            return false;
        }
    }
    return true;
}

void evaluate_gate(const GateSpec& spec, const fs::path& root, GateReport& gate) {
    gate.id = spec.id;
    gate.title = spec.title;
    gate.artifact_path = root / (std::string(spec.id) + ".json");

    std::string bytes;
    std::string reason;
    const LoadOutcome outcome =
        read_file(gate.artifact_path, policy::kMaxReceiptBytes, bytes, reason);
    if (outcome == LoadOutcome::NoData) {
        nodata_gate(gate, reason);
        return;
    }
    if (outcome == LoadOutcome::Fail) {
        fail_gate(gate, reason);
        return;
    }

    gate.artifact_present = true;
    gate.artifact_sha256 = core::sha256_hex(bytes);

    const auto parsed = json::parse(bytes);
    if (!parsed.ok) {
        fail_gate(gate, "parse-error:" + std::string(json::parse_error_name(parsed.error)) +
                            "@" + std::to_string(parsed.offset));
        return;
    }
    const Value& document = parsed.value;
    if (document.kind != Value::Kind::Object) {
        fail_gate(gate, "receipt-not-object");
        return;
    }
    std::string duplicate;
    if (find_duplicate_key(document, duplicate)) {
        fail_gate(gate, "duplicate-key:" + duplicate);
        return;
    }

    std::string schema;
    if (!json::read_string(document, "schema", &schema)) {
        fail_gate(gate, "schema-missing");
        return;
    }
    if (schema != kReceiptSchema) {
        fail_gate(gate, "schema-mismatch:" + schema);
        return;
    }

    std::string gate_id;
    if (!json::read_string(document, "gate", &gate_id)) {
        fail_gate(gate, "gate-id-missing");
        return;
    }
    if (gate_id != gate.id) {
        fail_gate(gate, "gate-id-mismatch:" + gate_id + " != " + gate.id);
        return;
    }

    const Value* declared_digest = document.find("payload_sha256");
    if (declared_digest == nullptr || declared_digest->kind != Value::Kind::String ||
        !is_hex64(declared_digest->text)) {
        fail_gate(gate, "payload-sha256-missing-or-invalid");
        return;
    }
    const std::string declared = lowercase(declared_digest->text);
    const std::string computed =
        core::sha256_hex(canonical_without(document, "payload_sha256"));
    gate.receipt_sha256 = computed;
    if (declared != computed) {
        fail_gate(gate, "sha-mismatch:declared=" + declared + ":computed=" + computed);
        return;
    }

    bool decided = false;
    if (!verify_evidence(document, gate.artifact_path.parent_path(), gate, decided)) {
        return;
    }

    std::string status;
    if (!json::read_string(document, "status", &status)) {
        fail_gate(gate, "status-missing");
        return;
    }
    if (starts_with(status, "NODATA:")) {
        nodata_gate(gate, status);
        return;
    }
    if (status == "FAIL" || starts_with(status, "FAIL:")) {
        fail_gate(gate, status == "FAIL" ? "producer-reported-failure" : status);
        return;
    }
    if (status != "PASS") {
        fail_gate(gate, "invalid-status:" + status);
        return;
    }

    /* Immutable Floor F01: a PASS claim from a plane that graded itself is
     * refused.  Plane identity is optional only for legacy receipts (a NODATA
     * or FAIL receipt keeps its own verdict); a half-declared pair is refused. */
    std::string producer_plane;
    std::string judge_plane;
    const bool has_producer = json::read_string(document, "producer_plane", &producer_plane);
    const bool has_judge = json::read_string(document, "judge_plane", &judge_plane);
    if (has_producer != has_judge) {
        fail_gate(gate, "incomplete-plane-identity");
        return;
    }
    if (has_producer && producer_plane == judge_plane) {
        fail_gate(gate, "producer-is-judge:" + producer_plane);
        return;
    }

    const Value* measured = document.find("measured");
    if (measured == nullptr || measured->kind != Value::Kind::Object) {
        fail_gate(gate, "measured-missing");
        return;
    }
    if (find_duplicate_key(*measured, duplicate)) {
        fail_gate(gate, "duplicate-key:measured." + duplicate);
        return;
    }

    Checker checker(*measured, gate);
    spec.check(checker);
    if (checker.aborted()) {
        gate.status = GateStatus::NoData; /* reason set by Checker::nodata */
        return;
    }
    if (checker.failed() != 0) {
        fail_gate(gate, checker.first_failure());
        return;
    }
    gate.status = GateStatus::Pass;
    gate.reason.clear();
}

/* --------------------------------------------------------------- reports -- */

void append_gate_summary_json(std::string& out, const GateReport& gate) {
    out += "{\"artifact\":";
    append_escaped(out, gate.artifact_path.string());
    out += ",\"artifact_sha256\":";
    append_escaped(out, gate.artifact_sha256);
    out += ",\"gate\":";
    append_escaped(out, gate.id);
    out += ",\"receipt_sha256\":";
    append_escaped(out, gate.receipt_sha256);
    out += ",\"status\":";
    append_escaped(out, gate_status_name(gate.status));
    out += ",\"reason\":";
    append_escaped(out, gate.reason);
    out += "}";
}

std::string gate_summary_table(const std::vector<GateReport>& gates) {
    std::string raw = "[";
    for (std::size_t i = 0; i < gates.size(); ++i) {
        if (i != 0) raw.push_back(',');
        append_gate_summary_json(raw, gates[i]);
    }
    raw.push_back(']');
    const auto parsed = json::parse(raw);
    return parsed.ok ? canonical_json(parsed.value) : raw;
}

/* Canonical payload bound by the composite signature. It covers the
 * aggregate verdict, the three counters and the gate-table digest, so a
 * changed gate status or reason invalidates the signature. */
std::string aggregate_payload(const CertifyReport& report) {
    std::string out;
    out += "{\"aggregate\":";
    append_escaped(out, report.certified_v1 ? "CERTIFIED" : "NOT-CERTIFIED");
    out += ",\"certified_v1\":";
    out += report.certified_v1 ? "true" : "false";
    out += ",\"failed\":";
    out += std::to_string(report.failed);
    out += ",\"gates_sha256\":";
    append_escaped(out, report.gates_sha256);
    out += ",\"nodata\":";
    out += std::to_string(report.nodata);
    out += ",\"passed\":";
    out += std::to_string(report.passed);
    out += ",\"schema\":";
    append_escaped(out, kReportSchema);
    out += "}";
    return out;
}

/* Signs ONLY a CERTIFIED aggregate. A partial aggregate stays explicitly
 * unsigned; a CERTIFIED aggregate whose operator key cannot be used keeps its
 * verdict but reports UNSIGNED:<reason> instead of fabricating a signature. */
void sign_aggregate(CertifyReport& report) {
    report.signature = AggregateSignature{};
    if (!report.certified_v1) {
        report.signature.status = "UNSIGNED:not-certified";
        return;
    }
    const std::string payload = aggregate_payload(report);
    report.signature.payload_sha256 = core::sha256_hex(payload);
    auto envelope = auth::sign_envelope(payload, /*lamport_seq=*/0);
    if (!envelope) {
        std::string reason = envelope.error();
        constexpr std::string_view kReject = "EREJECT:";
        if (starts_with(reason, kReject)) reason.erase(0, kReject.size());
        report.signature.status = "UNSIGNED:" + reason;
        return;
    }
    report.signature.present = true;
    report.signature.status = "SIGNED";
    report.signature.envelope = std::move(*envelope);
}

std::string render_json(const CertifyReport& report) {
    std::string out;
    out.reserve(4096);
    out += "{\"schema\":";
    append_escaped(out, kReportSchema);
    out += ",\"root\":";
    append_escaped(out, report.root.string());
    out += ",\"aggregate\":";
    append_escaped(out, report.certified ? "CERTIFIED" : "NOT-CERTIFIED");
    out += ",\"certified\":";
    out += report.certified ? "true" : "false";
    out += ",\"certified_v1\":";
    out += report.certified_v1 ? "true" : "false";
    out += ",\"passed\":";
    out += std::to_string(report.passed);
    out += ",\"failed\":";
    out += std::to_string(report.failed);
    out += ",\"nodata\":";
    out += std::to_string(report.nodata);
    out += ",\"gates_sha256\":";
    append_escaped(out, report.gates_sha256);
    out += ",\"blocking\":[";
    const auto blocking = report.blocking();
    for (std::size_t i = 0; i < blocking.size(); ++i) {
        if (i != 0) out.push_back(',');
        append_escaped(out, blocking[i]);
    }
    out += "],\"gates\":[";
    for (std::size_t i = 0; i < report.gates.size(); ++i) {
        const GateReport& gate = report.gates[i];
        if (i != 0) out.push_back(',');
        out += "{\"id\":";
        append_escaped(out, gate.id);
        out += ",\"title\":";
        append_escaped(out, gate.title);
        out += ",\"status\":";
        append_escaped(out, gate_status_name(gate.status));
        out += ",\"reason\":";
        append_escaped(out, gate.reason);
        out += ",\"artifact\":";
        append_escaped(out, gate.artifact_path.string());
        out += ",\"artifact_present\":";
        out += gate.artifact_present ? "true" : "false";
        out += ",\"artifact_sha256\":";
        append_escaped(out, gate.artifact_sha256);
        out += ",\"receipt_sha256\":";
        append_escaped(out, gate.receipt_sha256);
        out += ",\"checks\":[";
        for (std::size_t j = 0; j < gate.checks.size(); ++j) {
            const GateCheck& check = gate.checks[j];
            if (j != 0) out.push_back(',');
            out += "{\"name\":";
            append_escaped(out, check.name);
            out += ",\"measured\":";
            append_escaped(out, check.measured);
            out += ",\"required\":";
            append_escaped(out, check.required);
            out += ",\"ok\":";
            out += check.ok ? "true" : "false";
            out.push_back('}');
        }
        out += "]}";
    }
    out += "],\"signature\":{\"status\":";
    append_escaped(out, report.signature.status);
    out += ",\"present\":";
    out += report.signature.present ? "true" : "false";
    out += ",\"key_id\":";
    append_escaped(out, report.signature.envelope.key_id);
    out += ",\"hw_fingerprint\":";
    append_escaped(out, report.signature.envelope.hw_fingerprint);
    out += ",\"lamport_seq\":";
    out += std::to_string(report.signature.envelope.lamport_seq);
    out += ",\"hmac_sha256\":";
    append_escaped(out, report.signature.envelope.hmac_sha256_hex);
    out += ",\"payload_sha256\":";
    append_escaped(out, report.signature.payload_sha256);
    out += "}}";
    return out;
}

std::string render_text(const CertifyReport& report) {
    std::string out;
    out += "certify-v1 root=" + report.root.string() + "\n";
    out += std::string("result: ") + (report.certified ? "CERTIFIED" : "NOT-CERTIFIED") +
           " (passed=" + std::to_string(report.passed) +
           " failed=" + std::to_string(report.failed) +
           " nodata=" + std::to_string(report.nodata) +
           ") certified_v1=" + (report.certified_v1 ? "true" : "false") + "\n";
    out += "signature: " + report.signature.status;
    if (report.signature.present) {
        out += " key_id=" + report.signature.envelope.key_id +
               " hmac_sha256=" + report.signature.envelope.hmac_sha256_hex +
               " payload_sha256=" + report.signature.payload_sha256;
    }
    out += "\n";
    for (const GateReport& gate : report.gates) {
        const char* status = gate.status == GateStatus::Pass
                                 ? "PASS"
                                 : (gate.status == GateStatus::Fail ? "FAIL" : "NODATA");
        out += "[";
        out += status;
        out += "] ";
        out += gate.id;
        out += " ";
        out += gate.title;
        out += "\n        artifact=" + gate.artifact_path.string();
        if (!gate.artifact_sha256.empty()) out += " sha256=" + gate.artifact_sha256;
        if (!gate.reason.empty()) out += " reason=" + gate.reason;
        out += "\n";
        for (const GateCheck& check : gate.checks) {
            if (check.ok) continue;
            out += "        FAILED " + check.name + ": measured=" + check.measured +
                   " required=" + check.required + "\n";
        }
    }
    const auto blocking = report.blocking();
    if (!blocking.empty()) {
        out += "blocking:";
        for (const auto& entry : blocking) out += " " + entry;
        out += "\n";
    }
    out += "gates_sha256=" + report.gates_sha256 + "\n";
    return out;
}

}  // namespace

/* ------------------------------------------------------------- public API -- */

const char* gate_status_name(GateStatus status) noexcept {
    switch (status) {
        case GateStatus::Pass: return "PASS";
        case GateStatus::Fail: return "FAIL";
        case GateStatus::NoData: return "NODATA";
    }
    return "NODATA";
}

std::size_t GateReport::failed_checks() const noexcept {
    std::size_t failed = 0;
    for (const auto& check : checks) {
        if (!check.ok) ++failed;
    }
    return failed;
}

std::vector<std::string> CertifyReport::blocking() const {
    std::vector<std::string> entries;
    for (const auto& gate : gates) {
        if (gate.status == GateStatus::Pass) continue;
        entries.push_back(gate.id + ":" + (gate.reason.empty() ? gate_status_name(gate.status)
                                                               : gate.reason));
    }
    return entries;
}

CertifyReport run(const Options& options) {
    CertifyReport report;
    report.root = options.root;

    /* Freshness authority: the HEAD commit time. An explicit option wins so
     * fixtures and replays are deterministic; otherwise git is asked only
     * when the flag is actually set. A failure is typed absence, never a
     * silent "fresh". */
    std::int64_t head_epoch = options.head_commit_time;
    if (options.require_fresh_sha && head_epoch == 0) {
        head_epoch = head_commit_epoch(options.root);
    }

    report.gates.reserve(kGateCount);
    for (const GateSpec& spec : kGates) {
        GateReport gate;
        evaluate_gate(spec, options.root, gate);
        /* A PASS is only as fresh as the artifact that proves it. */
        if (options.require_fresh_sha && gate.status == GateStatus::Pass) {
            if (head_epoch <= 0) {
                nodata_gate(gate, "head-unknown");
            } else {
                const std::int64_t mtime = file_mtime_epoch(gate.artifact_path);
                if (mtime < 0) {
                    nodata_gate(gate, "artifact-mtime-unreadable");
                } else if (mtime < head_epoch) {
                    nodata_gate(gate, "stale-artifact");
                }
            }
        }
        switch (gate.status) {
            case GateStatus::Pass: ++report.passed; break;
            case GateStatus::Fail: ++report.failed; break;
            case GateStatus::NoData: ++report.nodata; break;
        }
        report.gates.push_back(std::move(gate));
    }
    report.certified_v1 =
        report.passed == kGateCount && report.failed == 0 && report.nodata == 0;
    report.certified = report.certified_v1;
    report.gates_sha256 = core::sha256_hex(gate_summary_table(report.gates));
    sign_aggregate(report);
    report.json = render_json(report);
    report.text = render_text(report);
    return report;
}

/* ------------------------------------------------- Clopper-Pearson exact -- */

namespace {

double regularized_incomplete_beta(double x, double a, double b) {
    if (x <= 0.0) return 0.0;
    if (x >= 1.0) return 1.0;
    /* Use the symmetry form up front so the continued fraction always runs in
     * its numerically stable region, with at most one recursive step. */
    if (x > (a + 1.0) / (a + b + 2.0)) {
        return 1.0 - regularized_incomplete_beta(1.0 - x, b, a);
    }
    const auto log_gamma = [](double v) { return std::lgamma(v); };
    const double log_front =
        log_gamma(a + b) - log_gamma(a) - log_gamma(b) + a * std::log(x) +
        b * std::log1p(-x);
    const double front = std::exp(log_front);

    /* Lentz continued fraction (Numerical Recipes betacf). */
    constexpr int kMaxIterations = 300;
    constexpr double kEpsilon = 3e-16;
    constexpr double kTiny = 1e-300;
    double c = 1.0;
    double d = 1.0 - (a + b) * x / (a + 1.0);
    if (std::fabs(d) < kTiny) d = kTiny;
    d = 1.0 / d;
    double h = d;
    for (int m = 1; m <= kMaxIterations; ++m) {
        const int m2 = 2 * m;
        double aa = m * (b - m) * x / ((a + m2 - 1.0) * (a + m2));
        d = 1.0 + aa * d;
        if (std::fabs(d) < kTiny) d = kTiny;
        c = 1.0 + aa / c;
        if (std::fabs(c) < kTiny) c = kTiny;
        d = 1.0 / d;
        h *= d * c;
        aa = -(a + m) * (a + b + m) * x / ((a + m2) * (a + m2 + 1.0));
        d = 1.0 + aa * d;
        if (std::fabs(d) < kTiny) d = kTiny;
        c = 1.0 + aa / c;
        if (std::fabs(c) < kTiny) c = kTiny;
        d = 1.0 / d;
        const double delta = d * c;
        h *= delta;
        if (std::fabs(delta - 1.0) < kEpsilon) break;
    }

    const double value = front * h / a;
    return value;
}

}  // namespace

double clopper_pearson_lower(std::uint64_t successes, std::uint64_t trials,
                             double confidence) {
    if (!(confidence > 0.0 && confidence < 1.0)) return 0.0;
    if (trials == 0 || successes > trials) return 0.0;
    if (successes == 0) return 0.0;
    const double alpha = 1.0 - confidence;
    if (successes == trials) {
        /* n/n: alpha^(1/n) */
        return std::pow(alpha, 1.0 / static_cast<double>(trials));
    }
    const double a = static_cast<double>(successes);
    const double b = static_cast<double>(trials - successes + 1);
    /* Solve I_x(a, b) = alpha by deterministic bisection; I_x increases in x. */
    double low = 0.0;
    double high = 1.0;
    for (int i = 0; i < 200; ++i) {
        const double mid = 0.5 * (low + high);
        if (regularized_incomplete_beta(mid, a, b) < alpha) {
            low = mid;
        } else {
            high = mid;
        }
    }
    return 0.5 * (low + high);
}

/* ------------------------------------------------------------- self-test -- */

namespace {

std::string quote(std::string_view text) {
    std::string out;
    append_escaped(out, text);
    return out;
}

std::string hex64_of(std::string_view text) { return core::sha256_hex(text); }

/* Seals a receipt body: canonicalize, digest, then append payload_sha256. */
std::string seal_receipt(std::string_view body) {
    const auto parsed = json::parse(body);
    if (!parsed.ok || parsed.value.kind != Value::Kind::Object) return {};
    std::string sealed = canonical_json(parsed.value);
    if (sealed.empty() || sealed.back() != '}') return {};
    sealed.pop_back();
    if (!sealed.empty() && sealed.back() != '{') sealed.push_back(',');
    sealed += "\"payload_sha256\":\"";
    sealed += core::sha256_hex(canonical_json(parsed.value));
    sealed += "\"}";
    return sealed;
}

std::string evidence_entry(const fs::path& dir, const std::string& gate_id) {
    const std::string name = gate_id + ".evidence.txt";
    const std::string bytes = "evidence for " + gate_id + "\n";
    if (!write_file(dir / name, bytes)) return {};
    return "{\"path\":" + quote(name) + ",\"sha256\":\"" + hex64_of(bytes) + "\"}";
}

bool write_gate_receipt(const fs::path& dir, std::size_t index, std::string_view status,
                       std::string_view measured,
                       std::string_view producer_plane = "L4_INFERENCE",
                       std::string_view judge_plane = "L5_VERIFY") {
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec) return false;
    const GateSpec& spec = kGates[index];
    const std::string evidence = evidence_entry(dir, spec.id);
    if (evidence.empty()) return false;
    std::string body = "{\"schema\":" + quote(kReceiptSchema) +
                       ",\"gate\":" + quote(spec.id) +
                       ",\"title\":" + quote(spec.title) +
                       ",\"producer_plane\":" + quote(producer_plane) +
                       ",\"judge_plane\":" + quote(judge_plane) +
                       ",\"status\":" + quote(status) +
                       ",\"measured\":" + std::string(measured) +
                       ",\"evidence\":[" + evidence + "]}";
    const std::string sealed = seal_receipt(body);
    if (sealed.empty()) return false;
    return write_file(dir / (std::string(spec.id) + ".json"), sealed);
}

std::string fixture_measured(std::size_t index) {
    switch (index) {
        case 0:
            return "{\"make_exit\":0,\"cmake_exit\":0,\"repro_a_sha256\":\"" +
                   hex64_of("repro-a") + "\",\"repro_b_sha256\":\"" + hex64_of("repro-a") +
                   "\",\"banned_nist_nsa_symbols\":0}";
        case 1:
            return "{\"asan_exit\":0,\"tsan_exit\":0,\"leaks\":0,\"ub_reports\":0,"
                   "\"data_races\":0,\"ab_ba_negative_control_caught\":true}";
        case 2:
            return "{\"admissible\":28,\"capabilities\":["
                   "{\"evidence\":\"Exercised\",\"id\":\"surface.self_check\","
                   "\"probe\":\"pass\",\"probe_kind\":\"Canary\",\"state\":\"Exercised\"},"
                   "{\"evidence\":\"Observed\",\"id\":\"surface.mcp_server\","
                   "\"probe\":\"pass\",\"probe_kind\":\"Behaviour\",\"state\":\"Observed\"},"
                   "{\"evidence\":\"Observed\",\"id\":\"upgrade.self\","
                   "\"probe\":\"pass\",\"probe_kind\":\"Canary\",\"state\":\"Observed\"},"
                   "{\"evidence\":\"Observed\",\"id\":\"kg.transfer_ledger\","
                   "\"probe\":\"pass\",\"probe_kind\":\"Canary\",\"state\":\"Observed\"},"
                   "{\"evidence\":\"Exercised\",\"id\":\"cognitive.generative_discovery\","
                   "\"probe\":\"pass\",\"probe_kind\":\"Canary\",\"state\":\"Exercised\"},"
                   "{\"evidence\":\"Observed\",\"id\":\"ctl.autonomous_pipeline.run_cycle\","
                   "\"probe\":\"pass\",\"probe_kind\":\"Canary\",\"state\":\"Observed\"}],"
                   "\"failures\":[],\"nodata\":2,\"ok\":true,\"total\":30}";
        case 3:
            return "{\"peak_rss_bytes\":" +
                   format_number(static_cast<double>(policy::kIngestRssMaxBytes - 1)) +
                   ",\"peak_rss_source\":\"measured\","
                   "\"raw_json_blob_rows\":0,\"year_58000_timestamps\":0,\"secret_reads\":0,"
                   "\"incremental_sync_ms\":" +
                   format_number(static_cast<double>(policy::kIncrementalSyncMaxMs - 1)) +
                   ",\"fts5_query_ok\":true}";
        case 4:
            return "{\"ledger_db_present\":true,\"llm_first_proposals\":3,"
                   "\"pipe_collisions\":0,\"paraphrased_injection_blocked\":true,"
                   "\"goals_dispatched\":2}";
        case 5:
            return "{\"llm_sites_via_provider_pool\":7,\"sibling_retry_verified\":true,"
                   "\"registered_site_ids\":[\"cyberd.dispatch_model_call\","
                   "\"cyberd.pool_proposer\",\"cyberd.sampler.0\",\"cyberd.sampler.1\","
                   "\"cyberd.sampler.2\",\"cyberd.sampler.3\","
                   "\"provider_transport.pool_proposer\"],"
                   "\"exercised_site_ids\":[\"cyberd.dispatch_model_call\","
                   "\"provider_transport.pool_proposer\"],"
                   "\"resident_lmstudio_models\":1,\"sleep_zone_lockout_verified\":true,"
                   "\"thermal_lockout_76c_verified\":true,\"rung3_zero_llm_ops_verified\":true}";
        case 6:
            return "{\"multi_file_act_verified\":true,\"shadow_worktree_isolated\":true,"
                   "\"ast_lock_s_sig_x_body_concurrent\":true,\"merge_queue_commits\":8,"
                   "\"git_index_lock_errors\":0}";
        case 7:
            return "{\"p6_sealed_receipts\":3,\"verifier_power_score\":0.67,"
                   "\"mutants_killed\":20,\"mutants_reachable\":20,"
                   "\"adjusted_kill_rate\":1.0,\"hmac_signatures_valid\":true,"
                   "\"producer_plane_ne_judge_plane\":true}";
        case 8:
            return "{\"sovereignty_legs_passed\":4,\"abi_torn_wal_fuzz_passed\":true,"
                   "\"handoff_checkpoint_present\":true,\"exit_code\":42,"
                   "\"boot_canary_passed\":true,\"lkg_restore_byte_identical\":true}";
        case 9:
            return "{\"spsc_frames_streamed\":1,\"avalonia_live_unfocused\":true,"
                   "\"headless_visionqa_live_passed\":true,"
                   "\"headless_visionqa_empty_negative_failed\":true,"
                   "\"cyberui_parity_cases\":400,\"cyberui_allocs_per_frame\":0}";
        case 10:
            return "{\"model_turn_not_wired_count\":0,\"grounded_chat_turns\":1,"
                   "\"conductor_intents_consumed\":true,\"mcp_live_spsc_ring\":true,"
                   "\"mcp_harness_chat_processed\":true}";
        case 11:
            return "{\"model_lab_holdout_bpb\":1.5,\"model_lab_untrained_control_bpb\":2.0,"
                   "\"z3_valid_identity_proved\":true,\"z3_n25_refuted\":true,"
                   "\"n18_dimensional_mismatch_rejected\":true,"
                   "\"effective_dim_2d\":2.0,\"effective_dim_3d\":3.0}";
        case 12:
            return "{\"lsp_langs\":6,\"lsp_child_rss_bytes\":" +
                   format_number(static_cast<double>(policy::kLspChildRssMaxBytes)) +
                   ",\"name_only_main_promotions\":0,\"linear_work_gate_passed\":true,"
                   "\"scalar_ymm_instructions\":0,\"built_only_module_count\":0}";
        case 13: {
            const std::string registry =
                std::to_string(cyber::metrology::kTotalCutwireCount);
            return "{\"hostile_redteam_exit\":0,\"contracts_passed\":" + registry +
                   ",\"contracts_total\":" + registry + ",\"contracts_fresh_sha\":true,"
                   "\"seeded_mutation_recall\":23,\"seeded_mutation_total\":23,"
                   "\"mutation_false_positives\":0}";
        }
        default: return {};
    }
}

bool write_fixture(const fs::path& dir) {
    for (std::size_t i = 0; i < kGateCount; ++i) {
        if (!write_gate_receipt(dir, i, "PASS", fixture_measured(i))) return false;
    }
    return true;
}

std::string report_summary(const CertifyReport& report) {
    std::string out = "passed=" + std::to_string(report.passed) +
                      " failed=" + std::to_string(report.failed) +
                      " nodata=" + std::to_string(report.nodata);
    const auto blocking = report.blocking();
    if (!blocking.empty()) {
        out += " blocking=";
        for (const auto& entry : blocking) out += entry + " ";
    }
    return out;
}

struct TestTally {
    int pass = 0;
    int fail = 0;

    void expect(bool ok, std::string_view name, std::string_view detail = {}) {
        if (ok) {
            ++pass;
            std::printf("[PASS] %.*s\n", static_cast<int>(name.size()), name.data());
        } else {
            ++fail;
            std::printf("[FAIL] %.*s", static_cast<int>(name.size()), name.data());
            if (!detail.empty()) {
                std::printf(" (%s)", std::string(detail).c_str());
            }
            std::printf("\n");
        }
    }
};

bool copy_fixture(const fs::path& from, const fs::path& to) {
    std::error_code ec;
    fs::copy(from, to, fs::copy_options::recursive, ec);
    return !ec;
}

std::string read_all(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

}  // namespace

int run_self_test(const fs::path& scratch) {
    TestTally tally;
    std::error_code ec;
    fs::create_directories(scratch, ec);
    const fs::path base =
        scratch / ("certify_v1_selftest_" + std::to_string(::getpid()) + "_" +
                   std::to_string(core::now_ns()));

    const fs::path fixture = base / "fixture";
    tally.expect(write_fixture(fixture), "fixture: 14 receipts written");

    const CertifyReport baseline = run(Options{fixture, false, {}});
    tally.expect(baseline.certified && baseline.passed == kGateCount &&
                     baseline.failed == 0 && baseline.nodata == 0,
                 "fixture: all 14 valid receipts certify", report_summary(baseline));
    tally.expect(baseline.gates_sha256.size() == 64, "fixture: gate table digest emitted");

    /* A PASS receipt whose producer and judge are the same plane is refused:
     * no plane may grade its own output (Immutable Floor F01). */
    {
        const fs::path dir = base / "self_graded";
        bool ok = copy_fixture(fixture, dir);
        ok = ok && write_gate_receipt(dir, 0, "PASS", fixture_measured(0), "L5_VERIFY",
                                     "L5_VERIFY");
        const CertifyReport report = run(Options{dir, false, {}});
        tally.expect(ok && report.gates[0].status == GateStatus::Fail &&
                         report.gates[0].reason.find("producer-is-judge") != std::string::npos &&
                         !report.certified,
                     "self-graded receipt is refused", report_summary(report));
    }

    /* Aggregate contract: certified_v1 only for 14/0/0, and freshness is
     * honored -- a PASS older than HEAD becomes NODATA:stale-artifact. */
    tally.expect(baseline.certified_v1 &&
                     (baseline.signature.present
                          ? baseline.signature.status == "SIGNED"
                          : !baseline.signature.status.empty()),
                 "fixture: certified_v1 true with a signature or explicit unsigned");
    {
        Options stale;
        stale.root = fixture;
        stale.require_fresh_sha = true;
        stale.head_commit_time = 4102444800; /* 2100-01-01: every fixture is older */
        const CertifyReport report = run(stale);
        bool all_stale = true;
        for (const auto& gate : report.gates) {
            if (gate.reason != "NODATA:stale-artifact") all_stale = false;
        }
        tally.expect(report.nodata == kGateCount && report.passed == 0 &&
                         !report.certified_v1 && !report.certified && all_stale,
                     "--require-fresh-sha downgrades stale PASS gates", report_summary(report));

        Options ignore = stale;
        ignore.require_fresh_sha = false;
        tally.expect(run(ignore).certified_v1,
                     "freshness check does not run without the flag");
    }

    /* A partial aggregate is explicitly unsigned. */
    {
        const fs::path dir = base / "partial_unsigned";
        bool ok = copy_fixture(fixture, dir);
        fs::remove(dir / "G01.json", ec);
        ok = ok && !ec;
        const CertifyReport report = run(Options{dir, false, {}});
        tally.expect(ok && !report.certified_v1 && !report.signature.present &&
                         report.signature.status == "UNSIGNED:not-certified" &&
                         report.signature.envelope.hmac_sha256_hex.empty(),
                     "partial aggregate is NOT-CERTIFIED and unsigned",
                     report_summary(report));
    }

    /* A CERTIFIED aggregate is HMAC-signed through auth::sign_envelope, and a
     * 1-bit tamper of the signed payload is detected. */
    {
        const fs::path key_path = base / "operator.key";
        const bool key_ok = write_file(key_path, std::string(64, 'a') + "\n") &&
                            ::chmod(key_path.c_str(), 0600) == 0;
        if (key_ok) ::setenv("CYBER_OPERATOR_KEY_FILE", key_path.c_str(), 1);
        const CertifyReport report = run(Options{fixture, false, {}});
        bool verified = false;
        bool tampered = false;
        if (report.signature.present) {
            verified = auth::verify_envelope(report.signature.envelope) ==
                       auth::VerifyOutcome::Verified;
            auth::SignedEnvelope flipped = report.signature.envelope;
            if (!flipped.canonical_payload.empty()) {
                flipped.canonical_payload[0] =
                    static_cast<char>(flipped.canonical_payload[0] ^ 0x01);
                tampered = auth::verify_envelope(flipped) == auth::VerifyOutcome::Tampered;
            }
        }
        tally.expect(key_ok && report.certified_v1 && report.signature.present &&
                         report.signature.status == "SIGNED" && verified && tampered,
                     "certified aggregate is signed; 1-bit tamper is detected",
                     report.signature.status);
        ::unsetenv("CYBER_OPERATOR_KEY_FILE");
    }

    const CertifyReport repeat = run(Options{fixture, false, {}});
    tally.expect(repeat.json == baseline.json, "fixture: report is deterministic");

    /* Deleting any one receipt yields NODATA for exactly that gate. */
    for (std::size_t i = 0; i < kGateCount; ++i) {
        const fs::path dir = base / ("delete_" + std::string(kGates[i].id));
        bool ok = copy_fixture(fixture, dir);
        fs::remove(dir / (std::string(kGates[i].id) + ".json"), ec);
        ok = ok && !ec;
        const CertifyReport report = run(Options{dir, false, {}});
        bool others_pass = true;
        for (std::size_t j = 0; j < kGateCount; ++j) {
            if (j == i) continue;
            if (report.gates[j].status != GateStatus::Pass) others_pass = false;
        }
        const bool exactly_one =
            report.gates[i].status == GateStatus::NoData &&
            starts_with(report.gates[i].reason, "NODATA:") && report.nodata == 1 &&
            report.passed == kGateCount - 1 && !report.certified && others_pass;
        tally.expect(ok && exactly_one,
                     "delete " + std::string(kGates[i].id) + ": exactly one NODATA",
                     report_summary(report));
    }

    /* A referenced-but-missing evidence file is typed absence. */
    {
        const fs::path dir = base / "evidence_missing";
        bool ok = copy_fixture(fixture, dir);
        fs::remove(dir / "G05.evidence.txt", ec);
        ok = ok && !ec;
        const CertifyReport report = run(Options{dir, false, {}});
        tally.expect(ok && report.gates[4].status == GateStatus::NoData &&
                         report.gates[4].reason.find("evidence-unreadable") !=
                             std::string::npos &&
                         report.nodata == 1 && !report.certified,
                     "missing evidence is NODATA, not PASS", report_summary(report));
    }

    /* Tampering with a measured field without re-sealing is a SHA mismatch. */
    {
        const fs::path dir = base / "tamper_sha";
        bool ok = copy_fixture(fixture, dir);
        const fs::path target = dir / "G03.json";
        std::string text = read_all(target);
        const std::string needle = "\"admissible\":28";
        const auto at = text.find(needle);
        if (at != std::string::npos) text.replace(at, needle.size(), "\"admissible\":29");
        ok = ok && at != std::string::npos && write_file(target, text);
        const CertifyReport report = run(Options{dir, false, {}});
        tally.expect(ok && report.gates[2].status == GateStatus::Fail &&
                         report.gates[2].reason.find("sha-mismatch") != std::string::npos &&
                         !report.certified,
                     "tampered receipt: SHA mismatch is FAIL", report_summary(report));
    }

    /* A correctly sealed PASS that does not meet the bar is FAIL, not PASS. */
    {
        const fs::path dir = base / "forged_pass";
        const std::string measured =
            "{\"admissible\":27,\"capabilities\":["
            "{\"evidence\":\"Exercised\",\"id\":\"surface.self_check\","
            "\"probe\":\"pass\",\"probe_kind\":\"Canary\",\"state\":\"Exercised\"},"
            "{\"evidence\":\"Observed\",\"id\":\"surface.mcp_server\","
            "\"probe\":\"pass\",\"probe_kind\":\"Behaviour\",\"state\":\"Observed\"}],"
            "\"failures\":[],\"nodata\":3,\"ok\":true,\"total\":30}";
        const bool ok = write_gate_receipt(dir, 2, "PASS", measured);
        const CertifyReport report = run(Options{dir, false, {}});
        tally.expect(ok && report.gates[2].status == GateStatus::Fail &&
                         report.gates[2].receipt_sha256.size() == 64 && !report.certified,
                     "forged PASS (admissible 27/30): FAIL, not PASS",
                     report_summary(report));
    }

    /* G14 derives the contract count from the compiled cut-wire registry: a
     * legacy 40/40 receipt is refused (total mismatch), the full registry is
     * accepted, and one missing cut-wire is refused. */
    {
        const std::string registry = std::to_string(cyber::metrology::kTotalCutwireCount);
        const auto g14_measured = [](const std::string& passed, const std::string& total) {
            return "{\"hostile_redteam_exit\":0,\"contracts_passed\":" + passed +
                   ",\"contracts_total\":" + total +
                   ",\"contracts_fresh_sha\":true,\"seeded_mutation_recall\":23,"
                   "\"seeded_mutation_total\":23,\"mutation_false_positives\":0}";
        };
        const fs::path legacy = base / "g14_legacy_total";
        const bool legacy_ok = write_gate_receipt(legacy, 13, "PASS", g14_measured("40", "40"));
        const CertifyReport legacy_report = run(Options{legacy, false, {}});
        tally.expect(legacy_ok && legacy_report.gates[13].status == GateStatus::Fail,
                     "G14 refuses 40/40 (registry total mismatch)",
                     report_summary(legacy_report));
        const fs::path full = base / "g14_registry_total";
        const bool full_ok = write_gate_receipt(full, 13, "PASS", g14_measured(registry, registry));
        const CertifyReport full_report = run(Options{full, false, {}});
        tally.expect(full_ok && full_report.gates[13].status == GateStatus::Pass,
                     "G14 accepts the full registry total", report_summary(full_report));
        const fs::path short_one = base / "g14_short_one";
        const bool short_ok = write_gate_receipt(
            short_one, 13, "PASS",
            g14_measured(std::to_string(cyber::metrology::kTotalCutwireCount - 1), registry));
        const CertifyReport short_report = run(Options{short_one, false, {}});
        tally.expect(short_ok && short_report.gates[13].status == GateStatus::Fail,
                     "G14 refuses one missing cut-wire", report_summary(short_report));
    }

    /* A NODATA status string is never admissible. */
    {
        const fs::path dir = base / "nodata_status";
        bool ok = copy_fixture(fixture, dir);
        ok = ok && write_gate_receipt(dir, 12, "NODATA:no-lsp-receipt", "{}");
        const CertifyReport report = run(Options{dir, false, {}});
        tally.expect(ok && report.gates[12].status == GateStatus::NoData &&
                         report.gates[12].reason == "NODATA:no-lsp-receipt" &&
                         !report.certified && report.nodata == 1,
                     "NODATA status is never admissible", report_summary(report));
    }

    /* A NODATA reason in a measured field aborts as NODATA, never PASS. */
    {
        const fs::path dir = base / "nodata_metric";
        const std::string measured =
            "{\"peak_rss_bytes\":\"NODATA:rss-unreadable\",\"raw_json_blob_rows\":0,"
            "\"year_58000_timestamps\":0,\"secret_reads\":0,\"incremental_sync_ms\":1,"
            "\"fts5_query_ok\":true}";
        const bool ok = write_gate_receipt(dir, 3, "PASS", measured);
        const CertifyReport report = run(Options{dir, false, {}});
        tally.expect(ok && report.gates[3].status == GateStatus::NoData &&
                         report.gates[3].reason == "NODATA:rss-unreadable",
                     "NODATA metric aborts as NODATA", report_summary(report));
    }

    /* Strict bound is strict: exactly 256 MiB is not "< 256 MiB". */
    {
        const fs::path dir = base / "rss_boundary";
        const std::string measured =
            "{\"peak_rss_bytes\":" +
            format_number(static_cast<double>(policy::kIngestRssMaxBytes)) +
            ",\"raw_json_blob_rows\":0,\"year_58000_timestamps\":0,\"secret_reads\":0,"
            "\"incremental_sync_ms\":1,\"fts5_query_ok\":true}";
        const bool ok = write_gate_receipt(dir, 3, "PASS", measured);
        const CertifyReport report = run(Options{dir, false, {}});
        tally.expect(ok && report.gates[3].status == GateStatus::Fail,
                     "exact 256 MiB RSS fails the strict bound", report_summary(report));
    }

    /* A fabricated zero RSS is a sentinel, not a measurement: it must never
     * satisfy the upper bound. */
    {
        const fs::path dir = base / "rss_zero";
        const std::string measured =
            "{\"peak_rss_bytes\":0,\"raw_json_blob_rows\":0,\"year_58000_timestamps\":0,"
            "\"secret_reads\":0,\"incremental_sync_ms\":1,\"fts5_query_ok\":true}";
        const bool ok = write_gate_receipt(dir, 3, "PASS", measured);
        const CertifyReport report = run(Options{dir, false, {}});
        tally.expect(ok && report.gates[3].status == GateStatus::Fail,
                     "zero RSS is refused as unmeasured", report_summary(report));
    }

    /* A declared provenance must name a real measurement source. */
    {
        const fs::path dir = base / "rss_bad_source";
        const std::string measured =
            "{\"peak_rss_bytes\":1048576,\"peak_rss_source\":\"guessed\","
            "\"raw_json_blob_rows\":0,\"year_58000_timestamps\":0,\"secret_reads\":0,"
            "\"incremental_sync_ms\":1,\"fts5_query_ok\":true}";
        const bool ok = write_gate_receipt(dir, 3, "PASS", measured);
        const CertifyReport report = run(Options{dir, false, {}});
        tally.expect(ok && report.gates[3].status == GateStatus::Fail,
                     "fabricated RSS provenance is refused", report_summary(report));
    }

    /* Exact Clopper-Pearson, not a rounded rate. */
    {
        const double twenty = clopper_pearson_lower(20, 20, 0.95);
        const double nineteen = clopper_pearson_lower(19, 20, 0.95);
        const double eight = clopper_pearson_lower(8, 10, 0.95);
        tally.expect(twenty >= policy::kMutationLowerBound && twenty < 1.0,
                     "CP 20/20 clears 0.85", format_number(twenty));
        tally.expect(nineteen < policy::kMutationLowerBound,
                     "CP 19/20 stays below 0.85", format_number(nineteen));
        tally.expect(clopper_pearson_lower(0, 10, 0.95) == 0.0,
                     "CP 0/10 is exactly 0");
        tally.expect(eight > 0.4930 && eight < 0.4932,
                     "CP 8/10 matches the exact reference", format_number(eight));
        tally.expect(clopper_pearson_lower(5, 10, 0.95) <= 0.5,
                     "CP lower bound never exceeds the raw rate");
    }

    if (tally.fail == 0) fs::remove_all(base, ec);
    std::printf("CERTIFY_V1_SELFTEST passed=%d failed=%d\n", tally.pass, tally.fail);
    return tally.fail == 0 ? 0 : 1;
}

/* ------------------------------------------------------------------- CLI -- */

namespace {

void print_usage(std::FILE* out) {
    std::fprintf(out,
                 "Usage: cyber certify-v1 [--root <dir>] [--json] [--receipt <path>]\n"
                 "               [--require-fresh-sha] [--head-time <epoch>]\n"
                 "       cyber certify-v1 --self-test [--scratch <dir>]\n"
                 "       cyber certify-v1 --produce [--root <dir>] [--artifacts <dir>]\n"
                 "              [--repo <dir>] [--run-commands] [--only G01,G02] [--json]\n"
                 "              [--no-overwrite]\n"
                 "\n"
                 "Aggregates the 14 Plan 30 §12.2 V1 gates from persisted receipts\n"
                 "<root>/G01.json .. G14.json. Exit: 0 CERTIFIED, 2 NOT-CERTIFIED\n"
                 "(FAIL present), 3 NOT-CERTIFIED (NODATA only), 1 usage/IO error.\n");
}

}  // namespace

int cli_main(int argc, char** argv) {
    /* --produce owns its whole argument list (--artifacts, --only, ...), so
     * dispatch before this parser rejects the producer's flags as unknown. */
    for (int i = 1; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--produce") {
            return receipts::producer_cli(argc, argv);
        }
    }

    Options options;
    bool self_test = false;
    fs::path scratch = "/tmp/opencode/certv1";

    for (int i = 1; i < argc; ++i) {
        const std::string argument = argv[i];
        if (argument == "--root" && i + 1 < argc) {
            options.root = argv[++i];
        } else if (argument == "--json") {
            options.json = true;
        } else if (argument == "--receipt" && i + 1 < argc) {
            options.receipt_out = argv[++i];
        } else if (argument == "--require-fresh-sha") {
            options.require_fresh_sha = true;
        } else if (argument == "--head-time" && i + 1 < argc) {
            char* end = nullptr;
            const long long epoch = std::strtoll(argv[++i], &end, 10);
            if (end == argv[i] || *end != '\0' || epoch <= 0) {
                std::fprintf(stderr, "certify-v1: --head-time needs a positive epoch\n");
                return 1;
            }
            options.head_commit_time = static_cast<std::int64_t>(epoch);
        } else if (argument == "--self-test") {
            self_test = true;
        } else if (argument == "--scratch" && i + 1 < argc) {
            scratch = argv[++i];
        } else if (argument == "--help" || argument == "-h") {
            print_usage(stdout);
            return 0;
        } else {
            std::fprintf(stderr, "certify-v1: unknown argument %s\n", argument.c_str());
            print_usage(stderr);
            return 1;
        }
    }

    if (self_test) return run_self_test(scratch);

    const CertifyReport report = run(options);
    std::fputs(options.json ? report.json.c_str() : report.text.c_str(), stdout);
    if (options.json) std::fputc('\n', stdout);

    if (!options.receipt_out.empty()) {
        if (!write_file(options.receipt_out, report.json + "\n")) {
            std::fprintf(stderr, "certify-v1: cannot write receipt %s\n",
                         options.receipt_out.string().c_str());
            return 1;
        }
    }

    if (report.certified) return 0;
    return report.failed != 0 ? 2 : 3;
}

}  // namespace cyber::certify
