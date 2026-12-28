#include "cyber/self_model.hpp"

#include "cyber/core.hpp"
#include "cyber/meta_orchestrator.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/tunables.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::self {

namespace {

namespace fs = std::filesystem;
using cyber::sqlite::Api;

std::string generation_ns(const Options& options);

struct Db {
    sqlite3* h = nullptr;
    Db() = default;
    ~Db() { if (h) Api::get().close_v2(h); }
    Db(const Db&) = delete;
    Db& operator=(const Db&) = delete;
};

bool open_ro(const std::string& path, Db& db) {
    if (path.empty() || !fs::exists(path)) return false;
    const auto& api = Api::get();
    if (api.open_v2(path.c_str(), &db.h, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        if (db.h) { api.close_v2(db.h); db.h = nullptr; }
        return false;
    }
    return db.h != nullptr;
}

struct Stmt {
    sqlite3_stmt* s = nullptr;
    Stmt() = default;
    ~Stmt() { if (s) Api::get().finalize(s); }
    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
};

bool prepare(sqlite3* db, const char* sql, Stmt& out) {
    const auto& api = Api::get();
    return api.prepare_v2(db, sql, -1, &out.s, nullptr) == SQLITE_OK && out.s != nullptr;
}

std::string col_text(sqlite3_stmt* s, int col) {
    const auto& api = Api::get();
    const unsigned char* t = api.column_text(s, col);
    if (!t) return {};
    const int n = api.column_bytes(s, col);
    return std::string(reinterpret_cast<const char*>(t), static_cast<std::size_t>(n));
}

int64_t col_int(sqlite3_stmt* s, int col) {
    return static_cast<int64_t>(Api::get().column_int64(s, col));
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
            default:
                if (static_cast<unsigned char>(ch) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x",
                                  static_cast<unsigned>(static_cast<unsigned char>(ch)));
                    out += buf;
                } else {
                    out.push_back(ch);
                }
        }
    }
    return out;
}

void field(std::string& out, const char* key, std::string_view value, bool& first) {
    if (!first) out.push_back(',');
    first = false;
    out += '"';
    out += key;
    out += "\":\"";
    out += json_escape(value);
    out.push_back('"');
}

void num_field(std::string& out, const char* key, double value, bool& first) {
    if (!first) out.push_back(',');
    first = false;
    out += '"';
    out += key;
    out += "\":";
    std::ostringstream ss;
    ss.precision(17);
    ss << value;
    out += ss.str();
}

void map_field(std::string& out, const char* key,
               const std::map<std::string, std::uint64_t>& m, bool& first) {
    if (!first) out.push_back(',');
    first = false;
    out += '"';
    out += key;
    out += "\":{";
    bool f = true;
    for (const auto& [k, v] : m) {
        if (!f) out.push_back(',');
        f = false;
        out += '"';
        out += json_escape(k);
        out += "\":";
        out += std::to_string(v);
    }
    out.push_back('}');
}

void entries_field(std::string& out, const char* key,
                   const std::vector<ProbeOutcome>& entries, bool& first) {
    if (!first) out.push_back(',');
    first = false;
    out += '"';
    out += key;
    out += "\":[";
    for (std::size_t i = 0; i < entries.size(); ++i) {
        if (i) out.push_back(',');
        out += "{\"id\":\"" + json_escape(entries[i].capability_id) + "\",\"verdict\":\"" +
               probe_verdict_name(entries[i].verdict) + "\",\"reason\":\"" +
               json_escape(entries[i].reason) + "\"}";
    }
    out.push_back(']');
}

/* Re-entrancy guard: assemble() can reach itself through run_self_check() ->
 * the self.model Behaviour probe.  A nested call must not run another
 * self-check (unbounded recursion); it returns a typed-NODATA placeholder.
 * thread_local, so two threads may assemble concurrently, each with its own
 * depth.  RAII, so an exception can never leave the guard stuck. */
thread_local bool t_assemble_active = false;

struct AssembleScope {
    bool entered = false;
    /* `guard` is true only when this call would itself run a self-check.  A
     * nested call that already carries its outcomes cannot recurse, so it may
     * proceed; only a nested call that would run another self-check is
     * refused.
     */
    explicit AssembleScope(bool guard) {
        if (guard && !t_assemble_active) {
            entered = true;
            t_assemble_active = true;
        }
    }
    ~AssembleScope() {
        if (entered) t_assemble_active = false;
    }
    AssembleScope(const AssembleScope&) = delete;
    AssembleScope& operator=(const AssembleScope&) = delete;
};

/* A re-entrant call measured nothing, so every state field is a typed NODATA -
 * never a zero that would read as a measurement.  The gap names the remedy. */
SelfModel reentrant_placeholder(const Options& options) {
    SelfModel model;
    model.harness_root = options.harness_root;
    model.git_rev = "NODATA:self-model:reentrant";
    model.generated_ns = generation_ns(options);
    model.index_status = "NODATA:self-model:reentrant";
    model.mutation_last_verdict = "NODATA:self-model:reentrant";
    model.gaps.push_back({"assemble:reentrant", "NODATA:self-model:reentrant",
                          "reuse the outer assembler's model, or supply a "
                          "capabilities_report instead of running a nested self-check"});
    model.sha256 = cyber::core::sha256_hex(canonical(model));
    return model;
}

std::string read_git_rev(const std::string& root) {
    const fs::path git = fs::path(root) / ".git";
    std::ifstream head(git / "HEAD");
    if (!head) return "NODATA:git-head-unreadable";
    std::string line;
    std::getline(head, line);
    if (line.rfind("ref: ", 0) == 0) {
        std::ifstream ref(git / line.substr(5));
        if (!ref) return "NODATA:git-ref-unreadable";
        std::getline(ref, line);
    }
    if (line.size() < 7) return "NODATA:git-rev-short";
    return line;
}

/* Deterministic generation stamp: the newest mtime among the durable inputs
 * (nanoseconds since the file-clock epoch, an opaque but stable count).  It
 * changes exactly when an input changes, so two writes over unchanged inputs
 * produce identical JSON and the same digest.  No input => "0". */
std::string generation_ns(const Options& options) {
    std::int64_t newest = 0;
    const fs::path root(options.harness_root);
    const fs::path inputs[] = {
        fs::path(options.control_db),
        fs::path(options.goals_db),
        fs::path(options.index_db),
        root / ".cyber" / "tunables.tsv",
    };
    for (const fs::path& p : inputs) {
        if (p.empty()) continue;
        std::error_code ec;
        const auto mtime = fs::last_write_time(p, ec);
        if (ec) continue;
        const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                            mtime.time_since_epoch())
                            .count();
        if (ns > newest) newest = ns;
    }
    return std::to_string(newest);
}

std::string json_string_value(std::string_view payload, std::string_view key) {
    const std::string needle = "\"" + std::string(key) + "\":\"";
    const std::size_t at = payload.find(needle);
    if (at == std::string_view::npos) return {};
    const std::size_t start = at + needle.size();
    const std::size_t end = payload.find('"', start);
    if (end == std::string_view::npos) return {};
    return std::string(payload.substr(start, end - start));
}

/* Extracts stat/n for one metric object inside a receipt payload. */
bool metric_of(std::string_view payload, std::string_view name, double& stat,
               std::uint64_t& n) {
    const std::string needle = "\"metric\":\"" + std::string(name) + "\"";
    const std::size_t at = payload.find(needle);
    if (at == std::string_view::npos) return false;
    const std::size_t end = payload.find('}', at);
    const std::string_view obj =
        payload.substr(at, end == std::string_view::npos ? payload.size() - at : end - at);
    const std::size_t sp = obj.find("\"stat\":");
    const std::size_t np = obj.find("\"n\":");
    if (sp == std::string_view::npos || np == std::string_view::npos) return false;
    const std::string stat_s = std::string(obj.substr(sp + 7, obj.find(',', sp) - (sp + 7)));
    const std::string n_s = std::string(obj.substr(np + 4, obj.find(',', np) - (np + 4)));
    stat = std::strtod(stat_s.c_str(), nullptr);
    n = static_cast<std::uint64_t>(std::strtoull(n_s.c_str(), nullptr, 10));
    return true;
}

void load_index(const Options& options, SelfModel& model) {
    Db db;
    if (!open_ro(options.index_db, db)) {
        model.index_status = options.index_db.empty()
                                 ? "NODATA:index-not-configured"
                                 : "NODATA:index-unreadable";
        return;
    }
    Stmt s;
    if (prepare(db.h, "SELECT (SELECT COUNT(*) FROM files), (SELECT COUNT(*) FROM symbols)", s) &&
        Api::get().step(s.s) == SQLITE_ROW) {
        model.index_files = static_cast<std::uint64_t>(col_int(s.s, 0));
        model.index_symbols = static_cast<std::uint64_t>(col_int(s.s, 1));
        model.index_status = "MEASURED";
    } else {
        model.index_status = "NODATA:index-schema-unexpected";
        return;
    }
    std::error_code ec;
    const auto mtime = fs::last_write_time(options.index_db, ec);
    if (!ec) {
        /* Staleness is measured against the newest input (the generation
         * stamp), not against the wall clock: the same inputs must render the
         * same model, and an index that is behind the code is exactly what
         * matters.  Clamped at zero when the index is the newest input. */
        const auto index_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                  mtime.time_since_epoch())
                                  .count();
        std::int64_t generation = 0;
        try {
            generation = std::stoll(model.generated_ns);
        } catch (const std::exception&) {
            generation = 0;
        }
        model.index_age_s =
            generation > index_ns
                ? static_cast<std::uint64_t>((generation - index_ns) / 1'000'000'000LL)
                : 0;
    }
}

void load_goals(const Options& options, SelfModel& model) {
    Db db;
    if (!open_ro(options.goals_db, db)) {
        model.goals_retired = 0;
        return;
    }
    Stmt s;
    if (!prepare(db.h, "SELECT state, parked, COUNT(*) FROM goals GROUP BY 1,2", s)) return;
    const auto& api = Api::get();
    while (api.step(s.s) == SQLITE_ROW) {
        const std::string state = col_text(s.s, 0);
        const bool parked = col_int(s.s, 1) != 0;
        const auto n = static_cast<std::uint64_t>(col_int(s.s, 2));
        if (state == "retired") model.goals_retired += n;
        else if (parked) model.goals_parked += n;
        else model.goals_active += n;
    }
}

void load_sessions(const Options& options, SelfModel& model) {
    Db db;
    if (!open_ro(options.control_db, db)) return;
    const auto& api = Api::get();
    {
        Stmt s;
        if (prepare(db.h, "SELECT status, COUNT(*) FROM harness_native_session GROUP BY 1", s)) {
            while (api.step(s.s) == SQLITE_ROW) {
                const std::string st = col_text(s.s, 0);
                const auto n = static_cast<std::uint64_t>(col_int(s.s, 1));
                model.sessions_total += n;
                if (st == "SEALED") model.sessions_sealed += n;
                else if (st == "FAILED") model.sessions_failed += n;
                else if (st == "EXECUTING") model.sessions_executing += n;
                else if (st == "VERIFYING") model.sessions_verifying += n;
            }
        }
    }
    {
        Stmt s;
        if (prepare(db.h, "SELECT payload_json FROM events WHERE event_kind='RECEIPT_P5'", s)) {
            while (api.step(s.s) == SQLITE_ROW) {
                const std::string payload = col_text(s.s, 0);
                const std::string verdict = json_string_value(payload, "verdict");
                if (!verdict.empty()) ++model.p5_verdicts[verdict];
                double stat = 0.0;
                std::uint64_t n = 0;
                if (metric_of(payload, "verify.mull_kill_rate", stat, n)) {
                    model.mutation_last_kill_rate = stat;
                    model.mutation_last_mutants = n;
                }
            }
        }
    }
    {
        Stmt s;
        if (prepare(db.h, "SELECT vector_code, COUNT(*) FROM sabotage_blocks GROUP BY 1", s)) {
            while (api.step(s.s) == SQLITE_ROW) {
                model.sabotage_vectors[col_text(s.s, 0)] =
                    static_cast<std::uint64_t>(col_int(s.s, 1));
            }
        }
    }
    {
        Stmt s;
        if (prepare(db.h,
                    "SELECT failure_reason, COUNT(*) FROM harness_native_session "
                    "WHERE status='FAILED' GROUP BY 1",
                    s)) {
            while (api.step(s.s) == SQLITE_ROW) {
                model.failure_reasons[col_text(s.s, 0)] =
                    static_cast<std::uint64_t>(col_int(s.s, 1));
            }
        }
    }
    if (model.mutation_last_kill_rate >= 0.0) {
        model.mutation_last_verdict =
            model.mutation_last_kill_rate < 0.85 ? "RED:MUTATION_BELOW_85PCT" : "GREEN";
    } else {
        model.mutation_last_verdict = "NODATA:mutation-rate-not-recorded";
    }
}

void load_tunables(const Options& options, SelfModel& model) {
    cyber::tune::TunableRegistry registry;
    cyber::tune::declare_harness_tunables(registry);
    const std::string path =
        (fs::path(options.harness_root) / ".cyber" / "tunables.tsv").string();
    std::string status = "MEASURED";
    if (fs::exists(path)) {
        std::string err;
        if (!registry.load(path, &err)) {
            /* A refused row (stale revision, out of bounds, undeclared name)
             * leaves the registry at its declared default.  That is a typed
             * absence, never a measurement that silently disagrees with the
             * document an operator wrote.
             */
            status = err.rfind("NODATA:", 0) == 0 ? err : "NODATA:tunables:" + err;
        }
    }
    for (const cyber::tune::Tunable& t : registry.all()) {
        model.tunables.emplace_back(t.name, t.value);
    }
    model.tunables_status = status;
}

bool is_hex64(const std::string& s) {
    if (s.size() != 64) return false;
    for (const char c : s) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    }
    return true;
}

/* Keeps the line-oriented state file unambiguous. */
std::string one_line(std::string s) {
    for (char& c : s) {
        if (c == '\t' || c == '\n' || c == '\r') c = ' ';
    }
    return s;
}

std::vector<std::string> split_tabs(const std::string& line) {
    std::vector<std::string> out;
    std::string cur;
    for (const char c : line) {
        if (c == '\t') {
            out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    out.push_back(cur);
    return out;
}

/* String member of one flat JSON object, with the escapes the self-check
 * writer emits decoded.  Returns false when the key is absent or is not a
 * string (never a silent empty value). */
bool json_member_string(std::string_view obj, std::string_view key, std::string* out) {
    const std::string needle = "\"" + std::string(key) + "\":";
    const std::size_t at = obj.find(needle);
    if (at == std::string_view::npos) return false;
    std::size_t pos = at + needle.size();
    if (pos >= obj.size() || obj[pos] != '"') return false;
    ++pos;
    std::string value;
    while (pos < obj.size()) {
        const char c = obj[pos++];
        if (c == '"') {
            *out = std::move(value);
            return true;
        }
        if (c != '\\') {
            value.push_back(c);
            continue;
        }
        if (pos >= obj.size()) return false;
        const char e = obj[pos++];
        switch (e) {
            case '"': value.push_back('"'); break;
            case '\\': value.push_back('\\'); break;
            case '/': value.push_back('/'); break;
            case 'n': value.push_back('\n'); break;
            case 'r': value.push_back('\r'); break;
            case 't': value.push_back('\t'); break;
            case 'u': {
                if (pos + 4 > obj.size()) return false;
                unsigned code = 0;
                for (int i = 0; i < 4; ++i) {
                    const char h = obj[pos++];
                    code <<= 4;
                    if (h >= '0' && h <= '9') code |= static_cast<unsigned>(h - '0');
                    else if (h >= 'a' && h <= 'f') code |= static_cast<unsigned>(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') code |= static_cast<unsigned>(h - 'A' + 10);
                    else return false;
                }
                if (code < 0x80) {
                    value.push_back(static_cast<char>(code));
                } else if (code < 0x800) {
                    value.push_back(static_cast<char>(0xC0 | (code >> 6)));
                    value.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                } else {
                    value.push_back(static_cast<char>(0xE0 | (code >> 12)));
                    value.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                    value.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                }
                break;
            }
            default:
                /* Unknown escape: keep it visible instead of dropping bytes. */
                value.push_back('\\');
                value.push_back(e);
                break;
        }
    }
    return false;
}

/* A NoData entry that only carries a generic receipt names the capability's
 * configured reason instead, so the persisted entry is actionable. */
void enrich_nodata_reasons(const cyber::capability::CapabilityRegistry& registry,
                           CapabilityCensus& census) {
    for (ProbeOutcome& entry : census.nodata_entries) {
        if (entry.reason.rfind("NODATA:no-probe-evidence", 0) != 0 &&
            entry.reason.rfind("NODATA:runtime-evidence", 0) != 0) {
            continue;
        }
        for (const cyber::capability::Capability& cap : registry.all()) {
            if (cap.id != entry.capability_id) continue;
            if (!cap.nodata_reason.empty()) {
                entry.reason = cap.nodata_reason.rfind("NODATA:", 0) == 0
                                   ? cap.nodata_reason
                                   : "NODATA:" + cap.nodata_reason;
            }
            break;
        }
    }
}

} // namespace

const char* probe_verdict_name(ProbeVerdict verdict) noexcept {
    switch (verdict) {
        case ProbeVerdict::Exercised: return "exercised";
        case ProbeVerdict::Observed: return "observed";
        case ProbeVerdict::NoData: return "nodata";
        case ProbeVerdict::Failed: return "failed";
    }
    return "nodata";
}

CapabilityCensus census_from_probe_outcomes(const std::vector<ProbeOutcome>& outcomes) {
    std::vector<ProbeOutcome> sorted = outcomes;
    std::sort(sorted.begin(), sorted.end(), [](const ProbeOutcome& a, const ProbeOutcome& b) {
        if (a.capability_id != b.capability_id) return a.capability_id < b.capability_id;
        return static_cast<int>(a.verdict) < static_cast<int>(b.verdict);
    });

    CapabilityCensus census;
    census.total = static_cast<std::uint64_t>(sorted.size());
    for (ProbeOutcome outcome : sorted) {
        switch (outcome.verdict) {
            case ProbeVerdict::Exercised:
            case ProbeVerdict::Observed:
                ++census.admissible;
                break;
            case ProbeVerdict::NoData:
                ++census.nodata;
                if (outcome.reason.empty()) outcome.reason = "NODATA:reason-missing";
                census.nodata_entries.push_back(std::move(outcome));
                break;
            case ProbeVerdict::Failed:
                ++census.failures;
                if (outcome.reason.empty()) outcome.reason = "RED:reason-missing";
                census.failure_entries.push_back(std::move(outcome));
                break;
        }
    }
    return census;
}

bool parse_self_check_outcomes(const std::string& json, std::vector<ProbeOutcome>* out,
                               std::string* err) {
    if (out == nullptr) {
        if (err != nullptr) *err = "NODATA:null-output";
        return false;
    }
    const std::string needle = "\"capabilities\":[";
    const std::size_t at = json.find(needle);
    if (at == std::string::npos) {
        if (err != nullptr) *err = "NODATA:self-check-json:capabilities-missing";
        return false;
    }
    std::vector<ProbeOutcome> parsed;
    std::size_t pos = at + needle.size();
    while (true) {
        while (pos < json.size() &&
               (json[pos] == ',' ||
                std::isspace(static_cast<unsigned char>(json[pos])) != 0)) {
            ++pos;
        }
        if (pos >= json.size()) {
            if (err != nullptr) *err = "NODATA:self-check-json:unterminated";
            return false;
        }
        if (json[pos] == ']') break;
        if (json[pos] != '{') {
            if (err != nullptr) *err = "NODATA:self-check-json:expected-object";
            return false;
        }
        std::size_t end = pos;
        int depth = 0;
        bool in_str = false;
        bool esc = false;
        for (; end < json.size(); ++end) {
            const char c = json[end];
            if (in_str) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') in_str = false;
            } else if (c == '"') {
                in_str = true;
            } else if (c == '{') {
                ++depth;
            } else if (c == '}') {
                --depth;
                if (depth == 0) {
                    ++end;
                    break;
                }
            }
        }
        if (depth != 0) {
            if (err != nullptr) *err = "NODATA:self-check-json:unterminated-object";
            return false;
        }
        const std::string_view obj(json.data() + pos, end - pos);
        std::string id;
        std::string state;
        std::string receipt;
        if (!json_member_string(obj, "id", &id) || id.empty() ||
            !json_member_string(obj, "state", &state) || state.empty()) {
            if (err != nullptr) *err = "NODATA:self-check-json:entry-missing-id-or-state";
            return false;
        }
        (void)json_member_string(obj, "receipt", &receipt);
        ProbeOutcome outcome;
        outcome.capability_id = std::move(id);
        if (state == "Exercised") {
            outcome.verdict = ProbeVerdict::Exercised;
        } else if (state == "Observed") {
            outcome.verdict = ProbeVerdict::Observed;
        } else if (state == "Failed") {
            outcome.verdict = ProbeVerdict::Failed;
            outcome.reason =
                receipt.rfind("RED:", 0) == 0 ? receipt : std::string("RED:self-check-failed");
        } else {
            /* NoData, Declared and Reachable are all non-admissible: the
             * capability is not proved, so it can never be counted as one. */
            outcome.verdict = ProbeVerdict::NoData;
            if (receipt.rfind("NODATA:", 0) == 0 || receipt.rfind("RED:", 0) == 0) {
                outcome.reason = receipt;
            } else {
                outcome.reason = "NODATA:not-admissible:" + state;
            }
        }
        parsed.push_back(std::move(outcome));
        pos = end;
    }
    *out = std::move(parsed);
    if (err != nullptr) err->clear();
    return true;
}

CapabilityCensus census_from_self_check_report(
    const cyber::capability::SelfCheckReport& report) {
    std::vector<ProbeOutcome> outcomes;
    std::string err;
    if (parse_self_check_outcomes(report.json, &outcomes, &err) &&
        (!outcomes.empty() || report.total == 0)) {
        return census_from_probe_outcomes(outcomes);
    }
    /* A hand-built report with no capability array: keep its scalar tally, but
     * never leave the absences looking like an empty, all-clear list. */
    CapabilityCensus census;
    census.total = static_cast<std::uint64_t>(report.total);
    census.admissible = static_cast<std::uint64_t>(report.admissible);
    census.nodata = static_cast<std::uint64_t>(report.nodata);
    census.failures = static_cast<std::uint64_t>(report.failures.size());
    for (std::uint64_t i = 0; i < census.nodata; ++i) {
        census.nodata_entries.push_back({"capability:unreported:" + std::to_string(i),
                                         ProbeVerdict::NoData,
                                         "NODATA:per-probe-outcomes-unavailable"});
    }
    for (std::uint64_t i = 0; i < census.failures; ++i) {
        census.failure_entries.push_back(
            {"capability:unreported:" + std::to_string(i), ProbeVerdict::Failed,
             report.failures[static_cast<std::size_t>(i)]});
    }
    return census;
}

std::string serialize_probe_outcomes(const std::vector<ProbeOutcome>& outcomes) {
    std::vector<ProbeOutcome> sorted = outcomes;
    std::sort(sorted.begin(), sorted.end(), [](const ProbeOutcome& a, const ProbeOutcome& b) {
        return a.capability_id < b.capability_id;
    });
    std::string out;
    for (const ProbeOutcome& outcome : sorted) {
        out += one_line(outcome.capability_id);
        out.push_back('\t');
        out += probe_verdict_name(outcome.verdict);
        out.push_back('\t');
        out += one_line(outcome.reason);
        out.push_back('\n');
    }
    return out;
}

bool parse_probe_outcomes(const std::string& text, std::vector<ProbeOutcome>* out,
                          std::string* err) {
    if (out == nullptr) {
        if (err != nullptr) *err = "NODATA:null-output";
        return false;
    }
    std::vector<ProbeOutcome> parsed;
    std::istringstream in(text);
    std::string line;
    std::size_t line_no = 0;
    while (std::getline(in, line)) {
        ++line_no;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        const std::vector<std::string> fields = split_tabs(line);
        if (fields.size() != 3 || fields[0].empty()) {
            if (err != nullptr) {
                *err = "NODATA:probe-state-malformed:" + std::to_string(line_no);
            }
            return false;
        }
        ProbeOutcome outcome;
        outcome.capability_id = fields[0];
        outcome.reason = fields[2];
        if (fields[1] == "exercised") {
            outcome.verdict = ProbeVerdict::Exercised;
        } else if (fields[1] == "observed") {
            outcome.verdict = ProbeVerdict::Observed;
        } else if (fields[1] == "nodata") {
            outcome.verdict = ProbeVerdict::NoData;
        } else if (fields[1] == "failed") {
            outcome.verdict = ProbeVerdict::Failed;
        } else {
            if (err != nullptr) {
                *err = "NODATA:probe-verdict-unknown:" + fields[1];
            }
            return false;
        }
        if ((outcome.verdict == ProbeVerdict::NoData ||
             outcome.verdict == ProbeVerdict::Failed) &&
            outcome.reason.empty()) {
            if (err != nullptr) {
                *err = "NODATA:probe-state-reason-missing:" + std::to_string(line_no);
            }
            return false;
        }
        parsed.push_back(std::move(outcome));
    }
    *out = std::move(parsed);
    if (err != nullptr) err->clear();
    return true;
}

bool save_probe_outcomes(const std::string& path,
                         const std::vector<ProbeOutcome>& outcomes, std::string* err) {
    std::error_code ec;
    const fs::path file(path);
    if (file.has_parent_path()) fs::create_directories(file.parent_path(), ec);
    if (ec) {
        if (err != nullptr) *err = "NODATA:probe-state-dir-unwritable:" + file.parent_path().string();
        return false;
    }
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        if (err != nullptr) *err = "NODATA:probe-state-unwritable:" + path;
        return false;
    }
    out << serialize_probe_outcomes(outcomes);
    if (!out) {
        if (err != nullptr) *err = "NODATA:probe-state-write-failed:" + path;
        return false;
    }
    if (err != nullptr) err->clear();
    return true;
}

bool load_probe_outcomes(const std::string& path, std::vector<ProbeOutcome>* out,
                         std::string* err) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (err != nullptr) *err = "NODATA:probe-state-unreadable:" + path;
        return false;
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    return parse_probe_outcomes(ss.str(), out, err);
}

ProbeReceiptCheck check_probe_receipt(const std::string& pre_state_digest,
                                     const std::string& post_state_digest,
                                     const std::string& receipt) {
    if (!is_hex64(pre_state_digest) || !is_hex64(post_state_digest)) {
        return {false, "NODATA:state-digest-missing"};
    }
    if (pre_state_digest == post_state_digest) {
        return {false, "RED:vacuous-probe"};
    }
    if (!is_hex64(receipt)) {
        return {false, "NODATA:no-evidence-receipt"};
    }
    if (receipt != post_state_digest) {
        return {false, "RED:receipt-mismatch"};
    }
    return {true, "ACCEPTED"};
}

ProbeReceiptCheck run_probe_with_receipt(const std::function<std::string()>& state_digest,
                                        const std::function<std::string()>& probe) {
    if (!state_digest || !probe) return {false, "NODATA:probe-not-wired"};
    const std::string pre = state_digest();
    const std::string receipt = probe();
    const std::string post = state_digest();
    return check_probe_receipt(pre, post, receipt);
}

std::vector<Gap> derive_gaps(const SelfModel& model) {
    std::vector<Gap> gaps;
    if (model.capabilities.failures > 0) {
        gaps.push_back({"capability:failed",
                        "RED:" + std::to_string(model.capabilities.failures) +
                            "-capabilities-failed",
                        "fix the failed probe before claiming the capability"});
    }
    if (model.capabilities.nodata > 0) {
        gaps.push_back({"capability:unproved",
                        "NODATA:" + std::to_string(model.capabilities.nodata) +
                            "-capabilities-unproved",
                        "exercise the call path, or record why it cannot be proved here"});
    }
    if (model.index_status != "MEASURED") {
        gaps.push_back({"index:unmeasured", model.index_status, "index the workspace"});
    } else if (model.index_age_s > 7ull * 24ull * 3600ull) {
        gaps.push_back({"index:stale",
                        "NODATA:index-age-s=" + std::to_string(model.index_age_s),
                        "re-index the workspace before trusting symbol resolution"});
    }
    if (model.goals_active == 0 && model.goals_parked == 0) {
        gaps.push_back({"goals:none", "NODATA:no-active-goals", "import or mint goals"});
    }
    if (model.tunables_status.rfind("MEASURED", 0) != 0) {
        gaps.push_back({"tunables:unmeasured", model.tunables_status,
                        "fix or drop the refused row in .cyber/tunables.tsv"});
    }
    for (const auto& [verdict, n] : model.p5_verdicts) {
        if (verdict.rfind("RED", 0) != 0 && verdict.rfind("NODATA", 0) != 0) continue;
        std::string next = cyber::meta::repair_directive_for_reason(verdict);
        if (next.empty()) next = "inspect the receipt for this refusal class";
        gaps.push_back({"p5:" + verdict,
                        verdict + ":x" + std::to_string(n), std::move(next)});
    }
    if (model.sessions_total > 0 && model.sessions_sealed == 0) {
        gaps.push_back({"seal:none",
                        "NODATA:no-sealed-session-in-" +
                            std::to_string(model.sessions_total) + "-sessions",
                        "fix the dominant P5 refusal before widening any gate"});
    }
    if (model.mutation_last_kill_rate >= 0.0 &&
        model.mutation_last_kill_rate < 0.85) {
        gaps.push_back({"mutation:below-floor",
                        "RED:MUTATION_BELOW_85PCT:rate=" +
                            std::to_string(model.mutation_last_kill_rate) +
                            ":n=" + std::to_string(model.mutation_last_mutants),
                        cyber::meta::repair_directive_for_reason(
                            "RED:MUTATION_BELOW_85PCT")});
    }
    return gaps;
}

std::string canonical(const SelfModel& model) {
    std::string out = "{";
    bool first = true;
    field(out, "schema", model.schema, first);
    field(out, "harness_root", model.harness_root, first);
    field(out, "git_rev", model.git_rev, first);
    field(out, "generated_ns", model.generated_ns, first);

    num_field(out, "capabilities_total", static_cast<double>(model.capabilities.total), first);
    num_field(out, "capabilities_admissible",
              static_cast<double>(model.capabilities.admissible), first);
    num_field(out, "capabilities_nodata", static_cast<double>(model.capabilities.nodata), first);
    num_field(out, "capabilities_failures",
              static_cast<double>(model.capabilities.failures), first);
    field(out, "capabilities_registry_sha", model.capabilities.registry_sha, first);
    entries_field(out, "capabilities_nodata_entries", model.capabilities.nodata_entries, first);
    entries_field(out, "capabilities_failure_entries", model.capabilities.failure_entries, first);

    field(out, "index_status", model.index_status, first);
    num_field(out, "index_files", static_cast<double>(model.index_files), first);
    num_field(out, "index_symbols", static_cast<double>(model.index_symbols), first);
    num_field(out, "index_age_s", static_cast<double>(model.index_age_s), first);

    num_field(out, "goals_active", static_cast<double>(model.goals_active), first);
    num_field(out, "goals_parked", static_cast<double>(model.goals_parked), first);
    num_field(out, "goals_retired", static_cast<double>(model.goals_retired), first);

    num_field(out, "sessions_total", static_cast<double>(model.sessions_total), first);
    num_field(out, "sessions_sealed", static_cast<double>(model.sessions_sealed), first);
    num_field(out, "sessions_failed", static_cast<double>(model.sessions_failed), first);
    num_field(out, "sessions_executing", static_cast<double>(model.sessions_executing), first);
    num_field(out, "sessions_verifying", static_cast<double>(model.sessions_verifying), first);

    map_field(out, "p5_verdicts", model.p5_verdicts, first);
    map_field(out, "sabotage_vectors", model.sabotage_vectors, first);
    map_field(out, "failure_reasons", model.failure_reasons, first);

    field(out, "mutation_last_verdict", model.mutation_last_verdict, first);
    num_field(out, "mutation_last_kill_rate", model.mutation_last_kill_rate, first);
    num_field(out, "mutation_last_mutants",
              static_cast<double>(model.mutation_last_mutants), first);

    if (!first) out.push_back(',');
    first = false;
    out += "\"tunables\":{";
    bool f = true;
    for (const auto& [name, value] : model.tunables) {
        if (!f) out.push_back(',');
        f = false;
        out += '"';
        out += json_escape(name);
        out += "\":";
        std::ostringstream ss;
        ss.precision(17);
        ss << value;
        out += ss.str();
    }
    out.push_back('}');

    field(out, "tunables_status", model.tunables_status, first);

    if (!first) out.push_back(',');
    first = false;
    out += "\"gaps\":[";
    for (std::size_t i = 0; i < model.gaps.size(); ++i) {
        if (i) out.push_back(',');
        out += "{\"id\":\"" + json_escape(model.gaps[i].id) + "\",\"state\":\"" +
               json_escape(model.gaps[i].state) + "\",\"next_action\":\"" +
               json_escape(model.gaps[i].next_action) + "\"}";
    }
    out.push_back(']');
    out.push_back('}');
    return out;
}

std::string to_json(const SelfModel& model) {
    std::string body = canonical(model);
    const std::string sha = cyber::core::sha256_hex(body);
    body.pop_back(); /* drop the closing brace */
    body += ",\"sha256\":\"" + sha + "\"}";
    return body;
}

std::string render(const SelfModel& model) {
    std::ostringstream out;
    out << "self_model schema=" << model.schema << " sha=" << model.sha256 << "\n"
        << "  root=" << model.harness_root << " git=" << model.git_rev << "\n"
        << "  capabilities total=" << model.capabilities.total
        << " admissible=" << model.capabilities.admissible
        << " nodata=" << model.capabilities.nodata
        << " failures=" << model.capabilities.failures << "\n"
        << "  index " << model.index_status << " files=" << model.index_files
        << " symbols=" << model.index_symbols << " age_s=" << model.index_age_s << "\n"
        << "  goals active=" << model.goals_active << " parked=" << model.goals_parked
        << " retired=" << model.goals_retired << "\n"
        << "  sessions total=" << model.sessions_total << " sealed=" << model.sessions_sealed
        << " failed=" << model.sessions_failed << " executing=" << model.sessions_executing
        << " verifying=" << model.sessions_verifying << "\n"
        << "  mutation " << model.mutation_last_verdict << " rate="
        << model.mutation_last_kill_rate << " mutants=" << model.mutation_last_mutants << "\n"
        << "  tunables " << model.tunables_status << " n=" << model.tunables.size() << "\n";
    out << "  p5:";
    for (const auto& [v, n] : model.p5_verdicts) out << " " << v << "=" << n;
    out << "\n  sabotage:";
    for (const auto& [v, n] : model.sabotage_vectors) out << " " << v << "=" << n;
    for (const ProbeOutcome& e : model.capabilities.nodata_entries) {
        out << "    nodata " << e.capability_id << " [" << e.reason << "]\n";
    }
    for (const ProbeOutcome& e : model.capabilities.failure_entries) {
        out << "    failure " << e.capability_id << " [" << e.reason << "]\n";
    }
    out << "\n  gaps=" << model.gaps.size() << "\n";
    for (const Gap& g : model.gaps) {
        out << "    - " << g.id << " [" << g.state << "] -> " << g.next_action << "\n";
    }
    return out.str();
}

SelfModel assemble(const Options& options) {
    const bool would_run_self_check =
        options.probe_outcomes == nullptr && options.capabilities_report == nullptr;
    const AssembleScope scope(would_run_self_check);
    if (would_run_self_check && !scope.entered) return reentrant_placeholder(options);

    SelfModel model;
    model.harness_root = options.harness_root;
    model.git_rev = read_git_rev(options.harness_root);
    model.generated_ns = generation_ns(options);

    const cyber::capability::CapabilityRegistry registry =
        cyber::capability::build_default_registry();
    /* One census, from per-probe outcomes only.  Precedence: explicit outcomes
     * > supplied report > a self-check run here with the caller's probes.  The
     * report's scalar tally is never copied over the outcomes, so the census
     * and the entry lists can never disagree with each other. */
    CapabilityCensus census;
    bool live_probes_missing = false;
    if (options.probe_outcomes != nullptr) {
        census = census_from_probe_outcomes(*options.probe_outcomes);
    } else if (options.capabilities_report != nullptr) {
        census = census_from_self_check_report(*options.capabilities_report);
        enrich_nodata_reasons(registry, census);
    } else {
        live_probes_missing = options.probes == nullptr;
        const cyber::capability::SelfCheckProbes no_probes;
        const cyber::capability::SelfCheckProbes& probes =
            options.probes != nullptr ? *options.probes : no_probes;
        census = census_from_self_check_report(
            cyber::capability::run_self_check(registry, probes));
        enrich_nodata_reasons(registry, census);
    }
    census.registry_sha = registry.sha256_hex();
    model.capabilities = std::move(census);

    load_index(options, model);
    load_goals(options, model);
    load_sessions(options, model);
    load_tunables(options, model);
    model.gaps = derive_gaps(model);
    if (live_probes_missing) {
        /* The census came from a self-check with no external probes: real, but
         * weaker than the shipped one.  Say so instead of letting a smaller
         * admissible count pass as the live answer. */
        model.gaps.push_back(
            {"capability:live-probes-missing",
             "NODATA:live-self-check-probes-not-supplied",
             "pass the shipped SelfCheckProbes (or the report they produced) so the "
             "census equals `cyber self-check`"});
    }
    model.sha256 = cyber::core::sha256_hex(canonical(model));
    return model;
}

} // namespace cyber::self
