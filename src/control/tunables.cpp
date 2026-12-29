#include "cyber/tunables.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <system_error>

namespace cyber::tune {
namespace {

constexpr std::string_view kFileHeader = "cyber-tunables\t1";

uint64_t double_bits(double v) noexcept {
    uint64_t u = 0;
    static_assert(sizeof(u) == sizeof(v), "double is 64-bit");
    std::memcpy(&u, &v, sizeof(u));
    return u;
}

std::string hex16(uint64_t u) {
    char buf[17];
    std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(u));
    return std::string(buf);
}

/* Shortest decimal that round-trips to the same double. */
std::string num_repr(double v) {
    char       buf[64];
    const auto res = std::to_chars(buf, buf + sizeof(buf), v);
    if (res.ec != std::errc{}) return "0";
    return std::string(buf, res.ptr);
}

bool parse_double(std::string_view text, double* out) {
    if (text.empty()) return false;
    const char* first = text.data();
    const char* last  = text.data() + text.size();
    double      v     = 0.0;
    const auto  res   = std::from_chars(first, last, v);
    if (res.ec != std::errc{} || res.ptr != last) return false;
    *out = v;
    return true;
}

bool valid_name(std::string_view name) {
    if (name.empty()) return false;
    for (const char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (const char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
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
        }
    }
    return out;
}

std::string bounds_text(double lo, double hi) {
    return "min=" + num_repr(lo) + ":max=" + num_repr(hi);
}

constexpr std::string_view kFloorBreach = "RED:honesty-floor-breach";

std::string floor_breach_text(std::string_view name, double value, double floor) {
    return std::string(kFloorBreach) + ":" + std::string(name) +
           ":value=" + num_repr(value) + ":floor=" + num_repr(floor);
}

/* The effective lower bound: the ordinary min AND the absolute floor. */
double lower_bound(const Tunable& t) {
    return t.floor_value ? std::max(t.min_value, *t.floor_value) : t.min_value;
}

} // namespace

const char* source_name(TuneSource source) noexcept {
    switch (source) {
        case TuneSource::CodeDefault: return "code-default";
        case TuneSource::ConfigFile:  return "config";
        case TuneSource::Measured:    return "measured";
        case TuneSource::Learned:     return "learned";
        case TuneSource::Operator:    return "operator";
        case TuneSource::Count:       break;
    }
    return "unknown";
}

bool source_from_string(std::string_view name, TuneSource* out) noexcept {
    if (!out) return false;
    if (name == "code-default") { *out = TuneSource::CodeDefault; return true; }
    if (name == "config")       { *out = TuneSource::ConfigFile;  return true; }
    if (name == "measured")     { *out = TuneSource::Measured;    return true; }
    if (name == "learned")      { *out = TuneSource::Learned;     return true; }
    if (name == "operator")     { *out = TuneSource::Operator;    return true; }
    return false;
}

std::string canonical(const Tunable& t) {
    std::string s;
    s.reserve(160);
    s += "name=" + t.name + "\n";
    s += "value=" + hex16(double_bits(t.value)) + "\n";
    s += "min=" + hex16(double_bits(t.min_value)) + "\n";
    s += "max=" + hex16(double_bits(t.max_value)) + "\n";
    s += "floor=" + (t.floor_value ? hex16(double_bits(*t.floor_value)) : "none") + "\n";
    s += "revision=" + std::to_string(t.revision) + "\n";
    return s;
}

std::string tunable_sha256(const Tunable& t) {
    return core::sha256_hex(canonical(t));
}

bool TunableRegistry::declare(const Tunable& t, std::string* err) {
    if (err) err->clear();
    if (!valid_name(t.name)) {
        if (err) *err = "tunables:declare:invalid-name:" + t.name;
        return false;
    }
    if (!std::isfinite(t.value) || !std::isfinite(t.default_value) ||
        !std::isfinite(t.min_value) || !std::isfinite(t.max_value)) {
        if (err) *err = "tunables:declare:non-finite:" + t.name;
        return false;
    }
    if (t.min_value > t.max_value) {
        if (err) {
            *err = "tunables:declare:bounds:" + t.name + ":" +
                   bounds_text(t.min_value, t.max_value);
        }
        return false;
    }
    if (t.floor_value &&
        (!std::isfinite(*t.floor_value) || *t.floor_value < t.min_value ||
         *t.floor_value > t.max_value || t.value < *t.floor_value ||
         t.default_value < *t.floor_value)) {
        if (err) {
            *err = "tunables:declare:floor:" + t.name + ":floor=" +
                   num_repr(*t.floor_value) + ":" + bounds_text(t.min_value, t.max_value);
        }
        return false;
    }
    if (t.default_value < t.min_value || t.default_value > t.max_value) {
        if (err) {
            *err = "tunables:declare:default-out-of-bounds:" + t.name +
                   ":default=" + num_repr(t.default_value) + ":" +
                   bounds_text(t.min_value, t.max_value);
        }
        return false;
    }
    if (t.value < t.min_value || t.value > t.max_value) {
        if (err) {
            *err = "tunables:declare:value-out-of-bounds:" + t.name +
                   ":value=" + num_repr(t.value) + ":" +
                   bounds_text(t.min_value, t.max_value);
        }
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    if (table_.find(t.name) != table_.end()) {
        if (err) *err = "tunables:declare:duplicate:" + t.name;
        return false;
    }
    Tunable stored = t;
    stored.sha256  = tunable_sha256(stored);
    table_.emplace(stored.name, std::move(stored));
    return true;
}

bool TunableRegistry::set(const std::string& name, double value, TuneSource source,
                          const std::string& reason, std::string* err) {
    if (err) err->clear();
    if (!std::isfinite(value)) {
        if (err) *err = "tunables:set:non-finite:" + name;
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = table_.find(name);
    if (it == table_.end()) {
        if (err) *err = "NODATA:tunable-undeclared:" + name;
        return false;
    }
    Tunable& t = it->second;
    if (t.floor_value && value < *t.floor_value) {
        if (err) *err = "tunables:set:below-floor:" + floor_breach_text(name, value, *t.floor_value);
        return false;
    }
    if (value < t.min_value || value > t.max_value) {
        if (err) {
            *err = "tunables:set:out-of-bounds:" + name +
                   ":value=" + num_repr(value) + ":" +
                   bounds_text(t.min_value, t.max_value);
        }
        return false;
    }
    const Tunable before = t;
    t.value    = value;
    t.source   = source;
    t.revision = before.revision + 1;
    t.sha256   = tunable_sha256(t);
    record_locked(before, t, reason);
    return true;
}

bool TunableRegistry::propose_from_measurement(const std::string& name,
                                               double measured_value,
                                               double confidence,
                                               const std::string& reason,
                                               std::string* err) {
    if (err) err->clear();
    if (!std::isfinite(confidence) || confidence < 0.0 || confidence > 1.0) {
        if (err) *err = "tunables:propose:bad-confidence:" + name +
                        ":confidence=" + num_repr(confidence);
        return false;
    }
    if (!std::isfinite(measured_value)) {
        if (err) *err = "tunables:propose:non-finite:" + name;
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = table_.find(name);
    if (it == table_.end()) {
        if (err) *err = "NODATA:tunable-undeclared:" + name;
        return false;
    }
    if (!(confidence > kProposalConfidenceThreshold)) {
        if (err) {
            *err = "tunables:propose:low-confidence:" + name +
                   ":confidence=" + num_repr(confidence) +
                   ":threshold=" + num_repr(kProposalConfidenceThreshold);
        }
        return false;
    }

    Tunable& t = it->second;
    /* A floor is absolute: a proposal below it is refused, never clamped up
     * and applied.  Ordinary bounds still clamp. */
    if (t.floor_value && measured_value < *t.floor_value) {
        if (err) {
            *err = "tunables:propose:below-floor:" +
                   floor_breach_text(name, measured_value, *t.floor_value);
        }
        return false;
    }
    /* Only ever move within bounds: clamp, never widen. */
    const double clamped = std::min(std::max(measured_value, lower_bound(t)), t.max_value);
    const Tunable before = t;
    t.value    = clamped;
    t.source   = TuneSource::Measured;
    t.revision = before.revision + 1;
    t.sha256   = tunable_sha256(t);

    std::ostringstream why;
    why << "MODEL:confidence=" << num_repr(confidence)
        << ":measured=" << num_repr(measured_value);
    if (reason.empty()) {
        why << ":proposal";
    } else {
        why << ":" << reason;
    }
    record_locked(before, t, why.str());
    return true;
}

std::optional<Tunable> TunableRegistry::get(const std::string& name) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = table_.find(name);
    if (it == table_.end()) return std::nullopt;
    return it->second;
}

std::vector<Tunable> TunableRegistry::all() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<Tunable> out;
    out.reserve(table_.size());
    for (const auto& [name, t] : table_) {
        (void)name;
        out.push_back(t);
    }
    return out;
}

size_t TunableRegistry::size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return table_.size();
}

std::string TunableRegistry::ledger() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return ledger_;
}

void TunableRegistry::record_locked(const Tunable& before, const Tunable& after,
                                    const std::string& reason) {
    std::string line;
    line.reserve(192);
    line += "{\"name\":\"";
    line += json_escape(after.name);
    line += "\",\"old\":";
    line += num_repr(before.value);
    line += ",\"new\":";
    line += num_repr(after.value);
    line += ",\"source\":\"";
    line += source_name(after.source);
    line += "\",\"reason\":\"";
    line += json_escape(reason);
    line += "\",\"revision\":";
    line += std::to_string(after.revision);
    line += ",\"sha\":\"";
    line += after.sha256;
    line += "\"}\n";
    ledger_ += line;
}

bool TunableRegistry::save(const std::string& path, std::string* err) const {
    if (err) err->clear();
    std::ostringstream out;
    out << kFileHeader << "\n";
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [name, t] : table_) {
            (void)name;
            out << t.name << '\t' << num_repr(t.value) << '\t'
                << source_name(t.source) << '\t' << t.revision << '\n';
        }
    }

    std::error_code ec;
    const std::filesystem::path target(path);
    if (target.has_parent_path()) {
        std::filesystem::create_directories(target.parent_path(), ec);
        if (ec) {
            if (err) *err = "tunables:save:mkdir:" + target.parent_path().string();
            return false;
        }
    }
    const std::filesystem::path tmp = target.string() + ".tmp";
    const std::string           text = out.str();
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f) {
            if (err) *err = "tunables:save:open:" + tmp.string();
            return false;
        }
        f.write(text.data(), static_cast<std::streamsize>(text.size()));
        f.flush();
        if (!f) {
            if (err) *err = "tunables:save:write:" + tmp.string();
            return false;
        }
    }
    std::filesystem::rename(tmp, target, ec);
    if (ec) {
        if (err) *err = "tunables:save:rename:" + target.string();
        return false;
    }
    /* What we just wrote is, by definition, already applied: seed the reload
     * cache so reload_if_changed() is a no-op until the file is edited. */
    {
        std::lock_guard<std::mutex> lock(mutex_);
        reload_sha_[path] = core::sha256_hex(text);
    }
    return true;
}

bool TunableRegistry::load_text_locked(const std::string& text,
                                       const std::string& path,
                                       std::string* err) {
    std::istringstream in(text);
    std::string        line;
    if (!std::getline(in, line) || line != kFileHeader) {
        if (err) *err = "tunables:load:header:" + path;
        return false;
    }

    /* Parse and validate the whole document before mutating anything. */
    struct Row {
        std::string name;
        double      value = 0.0;
        TuneSource  source = TuneSource::CodeDefault;
        uint64_t    revision = 0;
    };
    std::vector<Row> rows;
    uint64_t         lineno = 1;
    while (std::getline(in, line)) {
        ++lineno;
        if (line.empty()) continue;
        std::vector<std::string_view> fields;
        std::string_view rest(line);
        for (;;) {
            const size_t tab = rest.find('\t');
            if (tab == std::string_view::npos) {
                fields.push_back(rest);
                break;
            }
            fields.push_back(rest.substr(0, tab));
            rest.remove_prefix(tab + 1);
        }
        if (fields.size() != 4) {
            if (err) *err = "tunables:load:fields:" + path + ":" + std::to_string(lineno);
            return false;
        }
        Row row;
        row.name = std::string(fields[0]);
        if (!parse_double(fields[1], &row.value)) {
            if (err) *err = "tunables:load:value:" + path + ":" + std::to_string(lineno);
            return false;
        }
        if (!source_from_string(fields[2], &row.source)) {
            if (err) *err = "tunables:load:source:" + path + ":" + std::to_string(lineno);
            return false;
        }
        {
            const char* first = fields[3].data();
            const char* last  = first + fields[3].size();
            const auto  res   = std::from_chars(first, last, row.revision);
            if (fields[3].empty() || res.ec != std::errc{} || res.ptr != last) {
                if (err) *err = "tunables:load:revision:" + path + ":" + std::to_string(lineno);
                return false;
            }
        }
        const auto it = table_.find(row.name);
        if (it == table_.end()) {
            if (err) *err = "tunables:load:NODATA:tunable-undeclared:" + row.name;
            return false;
        }
        if (it->second.min_value > it->second.max_value) {
            if (err) {
                *err = "tunables:load:invalid-declaration:" + row.name + ":" +
                       bounds_text(it->second.min_value, it->second.max_value);
            }
            return false;
        }
        if (it->second.floor_value && row.value < *it->second.floor_value) {
            if (err) {
                *err = "tunables:load:below-floor:" +
                       floor_breach_text(row.name, row.value, *it->second.floor_value);
            }
            return false;
        }
        if (!std::isfinite(row.value) || row.value < it->second.min_value ||
            row.value > it->second.max_value) {
            if (err) {
                *err = "tunables:load:out-of-bounds:" + row.name +
                       ":value=" + num_repr(row.value) + ":" +
                       bounds_text(it->second.min_value, it->second.max_value);
            }
            return false;
        }
        if (row.revision < it->second.revision) {
            if (err) {
                *err = "tunables:load:stale-revision:" + row.name +
                       ":file=" + std::to_string(row.revision) +
                       ":current=" + std::to_string(it->second.revision);
            }
            return false;
        }
        rows.push_back(std::move(row));
    }

    for (const Row& row : rows) {
        Tunable& t = table_.at(row.name);
        t.value    = row.value;
        t.source   = row.source;
        t.revision = row.revision;
        t.sha256   = tunable_sha256(t);
    }
    return true;
}

bool TunableRegistry::load(const std::string& path, std::string* err) {
    if (err) err->clear();
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (err) *err = "tunables:load:open:" + path;
        return false;
    }
    std::ostringstream buf;
    buf << in.rdbuf();
    const std::string text = buf.str();

    std::lock_guard<std::mutex> lock(mutex_);
    return load_text_locked(text, path, err);
}

bool TunableRegistry::reload_if_changed(const std::string& path, std::string* err) {
    if (err) err->clear();
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (err) *err = "tunables:reload:open:" + path;
        return false;
    }
    std::ostringstream buf;
    buf << in.rdbuf();
    const std::string text = buf.str();
    const std::string sha  = core::sha256_hex(text);

    std::lock_guard<std::mutex> lock(mutex_);
    const auto cached = reload_sha_.find(path);
    if (cached != reload_sha_.end() && cached->second == sha) return false;
    if (!load_text_locked(text, path, err)) return false;
    reload_sha_[path] = sha;
    return true;
}

void declare_harness_tunables(TunableRegistry& reg) {
    struct Spec {
        const char* name;
        const char* group;
        const char* unit;
        const char* description;
        double      value;
        double      lo;
        double      hi;
        /* Absolute honesty floor, when finite.  Omitted rows have none. */
        double      floor = std::numeric_limits<double>::quiet_NaN();
    };
    /* Defaults are the values compiled into the code today:
     *   LimitsConfig{131072, 8192, 0.75}, RetryPolicy::max_attempts=3,
     *   TournamentConfig::max_parallel=2, HnswConfig::ef_search=82,
     *   ConductorDagLimits::max_parallel=2, DiffMutationConfig::min_kill_rate
     *   =0.85, seal::kFloorTauMdeFactor=1.0. */
    const Spec specs[] = {
        {"context.default_window_tokens", "context", "tokens",
         "Policy-default model window when neither configuration nor discovery supplied one.",
         131'072.0, 1'024.0, 16'777'216.0},
        {"context.default_reserve_tokens", "context", "tokens",
         "Tokens reserved out of the window for the response and tool output.",
         8'192.0, 0.0, 1'048'576.0},
        {"context.high_water_fraction", "context", "fraction",
         "Informational high-water mark as a fraction of the usable budget.",
         0.75, 0.0, 1.0},
        {"retry.max_attempts", "retry", "attempts",
         "Base attempt ceiling for the conductor's retry strategy ladder.",
         3.0, 1.0, 64.0},
        {"tournament.max_parallel", "tournament", "workers",
         "Prototypes a divergent-search tournament may run concurrently.",
         2.0, 1.0, 256.0},
        {"hnsw.ef_search", "ann", "candidates",
         "Default HNSW query beam; the smallest measured ef reaching recall 0.95.",
         82.0, 1.0, 4'096.0},
        {"conductor.max_parallel", "conductor", "nodes",
         "Conductor DAG nodes allowed to execute at once.",
         2.0, 1.0, 256.0},
        {"conductor.max_nodes", "conductor", "nodes",
         "Conductor DAG node ceiling per plan; the seal dial raises it on truncation.",
         64.0, 4.0, 256.0},
        {"oracle.search_width", "oracle", "candidates",
         "Target-oracle signature search beam; the seal dial widens it on recall misses.",
         64.0, 8.0, 256.0},
        {"seal.repair_rounds", "seal", "rounds",
         "Repair rounds after a rejected candidate before the cycle gives up.",
         12.0, 0.0, 32.0},
        {"seal.allow_unsealed", "seal", "bool",
         "When 1, a non-sealed cycle continues (recorded UNSEALED) instead of stopping.",
         0.0, 0.0, 1.0},
        {"mutation.min_kill_rate", "metrology", "fraction",
         "Minimum mutation kill rate a seal rule demands (hard floor 0.85).",
         0.85, 0.85, 1.0, 0.85},
        {"tost.mde_factor", "metrology", "factor",
         "Multiplier on the target axis MDE for an improve rule (floor 1.0).",
         1.0, 1.0, 10.0, 1.0},
        /* ModelTuner dial bounds consumed by ModelTuner::apply_tunable_bounds()
         * (model_tuning.cpp) as model_tuner.<knob>.{min,max,floor}.  The
         * defaults mirror the compiled constants in model_tuning.hpp. */
        {"model_tuner.concurrency.min", "model_tuner", "sessions",
         "Lowest concurrency the AIMD dial may hold.", 1.0, 0.0, 1'024.0},
        {"model_tuner.concurrency.max", "model_tuner", "sessions",
         "Highest concurrency the AIMD dial may reach.", 32.0, 0.0, 1'024.0},
        {"model_tuner.concurrency.floor", "model_tuner", "sessions",
         "Absolute concurrency floor; never proposed below.", 1.0, 0.0, 1'024.0},
        {"model_tuner.batch_size.min", "model_tuner", "requests",
         "Lowest batch size the AIMD dial may hold.", 1.0, 0.0, 1'024.0},
        {"model_tuner.batch_size.max", "model_tuner", "requests",
         "Highest batch size the AIMD dial may reach.", 64.0, 0.0, 1'024.0},
        {"model_tuner.batch_size.floor", "model_tuner", "requests",
         "Absolute batch-size floor; never proposed below.", 1.0, 0.0, 1'024.0},
        {"model_tuner.max_tokens.min", "model_tuner", "tokens",
         "Lowest completion-token ceiling the dial may hold.", 256.0, 0.0, 1'048'576.0},
        {"model_tuner.max_tokens.max", "model_tuner", "tokens",
         "Highest completion-token ceiling the dial may reach.", 65'536.0, 0.0, 1'048'576.0},
        {"model_tuner.max_tokens.floor", "model_tuner", "tokens",
         "Absolute completion-token floor; never proposed below.", 256.0, 0.0, 1'048'576.0},
        {"env.CYBER_ABI_MANIFEST", "cli", "string", "default=unset; accepted=any string; test-only=no; abi manifest (env override).", 0, 0, 0},
        {"env.CYBER_ADAPTIVE_TUNER", "control", "bool", "default=0; accepted=0|1|true|on|yes; test-only=no; enable bounded adaptive runtime load tuning with telemetry/history (static profile when off; env override).", 0, 0, 1},
        {"env.CYBER_ADMISSION_AGENT_PLANE", "control", "string", "default=unset; accepted=any string; test-only=no; admission agent plane (env override).", 0, 0, 0},
        {"env.CYBER_ADMISSION_AGENTS", "control", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; admission agents (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_ADMISSION_CPU_WORKERS", "control", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; admission cpu workers (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_ADMISSION_P_EMG_BYTES", "control", "bytes", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; admission p emg bytes (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_ADMISSION_PHYSICAL_CORES", "control", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; admission physical cores (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_ADMISSION_RSS_BYTES", "control", "bytes", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; admission rss bytes (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_ADMISSION_WORKERS", "control", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; admission workers (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_AGENT_DB_MAX_BYTES", "ingest", "bytes", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; agent db max bytes (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_AGENT_DB_MAX_DISCOVER_BYTES", "ingest", "bytes", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; agent db max discover bytes (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_AGENT_DB_MAX_ROWS", "ingest", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; agent db max rows (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_AIRLOCK_KEY", "fortress", "string", "default=unset; accepted=any string; test-only=no; operator airlock key (env override).", 0, 0, 0},
        {"env.CYBER_ALLOW_SMT", "core", "bool", "default=code-default; accepted=0|1; test-only=no; allow smt worker threads (env override).", 0, 0, 1},
        {"env.CYBER_APPROVAL_KEY", "approval", "path", "default=unset; accepted=path; test-only=no; approval key (env override).", 0, 0, 0},
        {"env.CYBER_APPROVE_DESTRUCTIVE", "daemon", "string", "default=unset; accepted=any string; test-only=no; approve destructive (env override).", 0, 0, 0},
        {"env.CYBER_AST_MAX_SOURCE_BYTES", "workspace", "bytes", "default=code-default; accepted=0..18446744073709551615 (consumer clamps: 0 is ignored); test-only=no; AST/onboarding source size cap in bytes, defaults to 8 MiB (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_CHAT_SESSIONS_DB", "control", "path", "default=unset; accepted=path; test-only=no; chat sessions db (env override).", 0, 0, 0},
        {"env.CYBER_CLANGD", "workspace", "string", "default=unset; accepted=any string; test-only=no; clangd (env override).", 0, 0, 0},
        {"env.CYBER_CLOUD_ESCALATION_ONLY", "control", "bool", "default=0; accepted=0|1 (also on/true/yes); test-only=no; campaign local-first guard: when a local model fits a normal dispatch, do not fail over to cloud on local rejection; explicit strict cloud escalation and no-local-fit contexts remain eligible (env override).", 0, 0, 1},
        {"env.CYBER_COMPDB_DIR", "workspace", "path", "default=unset; accepted=path; test-only=no; compdb dir (env override).", 0, 0, 0},
        {"env.CYBER_CONDUCTOR_INTENT_KEY", "control", "path", "default=unset; accepted=path; test-only=no; conductor intent key (env override).", 0, 0, 0},
        {"env.CYBER_CONTEXT_WINDOW_TOKENS", "control", "tokens", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; context window tokens (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_CONTROL_DB", "cli", "path", "default=unset; accepted=path; test-only=no; control db (env override).", 0, 0, 0},
        {"env.CYBER_CONVERSATION_DAG_WAL", "control", "path", "default=unset; accepted=path; test-only=no; conversation DAG mirror WAL path; unset leaves the mirror disabled (env override).", 0, 0, 0},
        {"env.CYBER_CORPUS_ROOT", "control", "path", "default=unset; accepted=path; test-only=no; corpus root (env override).", 0, 0, 0},
        {"env.CYBER_DEV_CMD_TIMEOUT_MS", "control", "ms", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; dev cmd timeout ms (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_DIAG_DISABLE_PMU", "control", "string", "default=unset; accepted=any string; test-only=no; diag disable pmu (env override).", 0, 0, 0},
        {"env.CYBER_DISPATCH_LEDGER_DB", "control", "path", "default=unset; accepted=path; test-only=no; dispatch ledger db (env override).", 0, 0, 0},
        {"env.CYBER_DISTILL_POST_SEAL", "control", "string", "default=unset; accepted=any string; test-only=no; distill post seal (env override).", 0, 0, 0},
        {"env.CYBER_ENGINEERING_POOL_DB", "control", "path", "default=unset; accepted=path; test-only=no; engineering pool db (env override).", 0, 0, 0},
        {"env.CYBER_ENGINEERING_POOL_MERGE", "control", "bool", "default=code-default; accepted=0|1; test-only=no; engineering pool merge (env override).", 0, 0, 1},
        {"env.CYBER_ENGINEERING_POOL_MERGE_VERDICT", "control", "string", "default=unset; accepted=any string; test-only=no; engineering pool merge verdict (env override).", 0, 0, 0},
        {"env.CYBER_ENGINEERING_POOL_REPO_ROOT", "control", "string", "default=unset; accepted=any string; test-only=no; engineering pool repo root (env override).", 0, 0, 0},
        {"env.CYBER_ENGINEERING_POOL_WORKTREE_BASE", "control", "string", "default=unset; accepted=any string; test-only=no; engineering pool worktree base (env override).", 0, 0, 0},
        {"env.CYBER_FAILURE_SEED_MAX", "daemon", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; failure seed max (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_FAULT_AT", "cognitive", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=yes; fault at (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_FORAGE_RECEIPT", "control", "string", "default=unset; accepted=any string; test-only=no; forage receipt (env override).", 0, 0, 0},
        {"env.CYBER_FUZZ_WORKER_FD", "metrology", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=yes; fuzz worker fd (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_GOALS_DB", "cli", "path", "default=unset; accepted=path; test-only=no; goals db (env override).", 0, 0, 0},
        {"env.CYBER_HARNESS_ROOT", "mcp", "path", "default=unset; accepted=path; test-only=no; harness root (env override).", 0, 0, 0},
        {"env.CYBER_HOMEOSTASIS_FROZEN", "control", "bool", "default=code-default; accepted=0|1; test-only=no; homeostasis frozen (env override).", 0, 0, 1},
        {"env.CYBER_HYBRID_ROUTER", "control", "bool", "default=0; accepted=0|1 (also on/true/enforce); test-only=no; hybrid L2 router enforcement in production model selection (advisory when off; env override).", 0, 0, 1},
        {"env.CYBER_IMMUNE_AUDIT", "cli", "string", "default=unset; accepted=any string; test-only=no; immune audit (env override).", 0, 0, 0},
        {"env.CYBER_INGEST_MAX_DB_BYTES", "ingest", "bytes", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ingest max db bytes (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_INTENT_QUEUE", "control", "path", "default=unset; accepted=path; test-only=no; intent queue (env override).", 0, 0, 0},
        {"env.CYBER_ISA_RUNG", "cognitive", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; isa rung (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_ISO_FRONTIER_DB", "mcp", "path", "default=unset; accepted=path; test-only=no; iso frontier db (env override).", 0, 0, 0},
        {"env.CYBER_ISO_MATRIX_PATH", "mcp", "path", "default=unset; accepted=path; test-only=no; iso matrix path (env override).", 0, 0, 0},
        {"env.CYBER_JOURNAL_INCREMENTAL_SHA", "lattice", "string", "default=unset; accepted=any string; test-only=no; journal incremental sha (env override).", 0, 0, 0},
        {"env.CYBER_KEY_EPOCH_DURABILITY_LOG", "cognitive", "path", "default=unset; accepted=path; test-only=no; key epoch durability log (env override).", 0, 0, 0},
        {"env.CYBER_LATTICE_INGEST_BATCH_FILES", "lattice", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lattice ingest batch files (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_LATTICE_JOURNAL_ARCHIVE", "lattice", "path", "default=unset; accepted=path; test-only=no; lattice journal archive (env override).", 0, 0, 0},
        {"env.CYBER_LATTICE_JOURNAL_COMPACT_BYTES", "lattice", "bytes", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lattice journal compact bytes (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_LATTICE_LAZY_START", "mcp", "string", "default=unset; accepted=any string; test-only=no; lattice lazy start (env override).", 0, 0, 0},
        {"env.CYBER_LATTICE_MAX_FILE_MIB", "lattice", "mib", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lattice max file mib (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_LATTICE_MAX_SCAN_FILES", "lattice", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lattice max scan files (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_LATTICE_MAX_SCAN_MIB", "lattice", "mib", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lattice max scan mib (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_LATTICE_MEMORY_BUDGET", "lattice", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lattice memory budget (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_LATTICE_REPLAY_MAX_MIB", "lattice", "mib", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lattice replay max mib (env override; default bounds growth above pre-replay baseline, explicit value is an absolute RSS ceiling).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_LATTICE_SYNC_MAX_MIB", "lattice", "mib", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lattice sync max mib (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_LATTICE_TRACE", "lattice", "bool", "default=code-default; accepted=0|1; test-only=no; lattice trace (env override).", 0, 0, 1},
        {"env.CYBER_LATTICE_WATCH_BATCH_DIRS", "lattice", "string", "default=unset; accepted=any string; test-only=no; lattice watch batch dirs (env override).", 0, 0, 0},
        {"env.CYBER_LEVI_ROUTER", "fleet", "bool", "default=0; accepted=0|1 (also on/true/enforce); test-only=no; Levi fleet router enforcement in production model selection (advisory when off; env override).", 0, 0, 1},
        {"env.CYBER_LLAMA_ALLOW_SLEEP_WINDOW", "control", "bool", "default=0; accepted=0|1 (also on/true/yes); test-only=no; legacy quiet-hours one-shot override admitting local model work during [21:00,09:00) (fail-closed when off; env override).", 0, 0, 1},
        {"env.CYBER_LLAMA_CANARY_GGUF", "control", "path", "default=unset; accepted=path; test-only=no; gguf path for tier-a libllama canary (env override).", 0, 0, 0},
        {"env.CYBER_LLAMA_DEV_MODE", "control", "bool", "default=code-default; accepted=0|1|on|true|yes; test-only=no; quiet-hours dev mode override (env override).", 0, 0, 1},
        {"env.CYBER_LLAMA_DEV_MODE_FILE", "control", "path", "default=code-default; accepted=path; test-only=no; dev mode state file (default $HOME/.config/cyber-llama/dev_mode; env override).", 0, 0, 0},
        {"env.CYBER_LLAMA_ENDPOINT", "control", "string", "default=code-default; accepted=url; test-only=no; cyber-llama endpoint override (env override).", 0, 0, 0},
        {"env.CYBER_LLAMA_LIB", "control", "path", "default=unset; accepted=path; test-only=no; explicit libllama.so path override (env override).", 0, 0, 0},
        {"env.CYBER_LMSTUDIO_HOUR", "lmstudio", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lmstudio hour (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_LSP_ARGS", "workspace", "path", "default=unset; accepted=path; test-only=no; lsp args (env override).", 0, 0, 0},
        {"env.CYBER_LSP_BINS", "control", "string", "default=unset; accepted=any string; test-only=no; lsp bins (env override).", 0, 0, 0},
        {"env.CYBER_LSP_CARGO_METADATA", "workspace", "u64", "default=1; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lsp cargo metadata (env override).", 1, 0, 1.8446744073709552e+19},
        {"env.CYBER_LSP_CHILD_RSS_CAP_MIB", "lattice", "mib", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lsp child rss cap mib (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_LSP_CMAKE", "workspace", "u64", "default=1; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lsp cmake (env override).", 1, 0, 1.8446744073709552e+19},
        {"env.CYBER_LSP_CMAKE_SECONDS", "workspace", "seconds", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lsp cmake seconds (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_LSP_DISABLE", "workspace", "bool", "default=code-default; accepted=0|1; test-only=no; lsp disable (env override).", 0, 0, 1},
        {"env.CYBER_LSP_ENABLE", "workspace", "bool", "default=code-default; accepted=0|1; test-only=no; lsp enable (env override).", 0, 0, 1},
        {"env.CYBER_LSP_FILE_CAP", "workspace", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lsp file cap (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_LSP_MAX_QUERIES", "workspace", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lsp max queries (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_LSP_MAX_REPOS", "workspace", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lsp max repos (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_LSP_MAX_SECONDS", "workspace", "seconds", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lsp max seconds (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_LSP_POOL_CAPACITY", "lattice", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lsp pool capacity (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_LSP_PROGRAM", "workspace", "path", "default=unset; accepted=path; test-only=no; lsp program (env override).", 0, 0, 0},
        {"env.CYBER_LSP_PROBE_CMD", "workspace", "string", "default=unset; accepted=any string; test-only=no; LSP probe command line overriding the language pack default (env override).", 0, 0, 0},
        {"env.CYBER_LSP_REPO_MAX_SECONDS", "workspace", "seconds", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lsp repo max seconds (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_LSP_RLIMIT_AS_MIB", "lattice", "mib", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lsp rlimit as mib (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_LSP_SANDBOX", "lattice", "u64", "default=1; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lsp sandbox (env override).", 1, 0, 1.8446744073709552e+19},
        {"env.CYBER_LSP_SECCOMP_NET", "lattice", "u64", "default=1; accepted=0..18446744073709551615 (consumer clamps); test-only=no; lsp seccomp net (env override).", 1, 0, 1.8446744073709552e+19},
        {"env.CYBER_MCP_CHAT_PROVIDER", "mcp", "string", "default=unset; accepted=any string; test-only=no; mcp chat provider (env override).", 0, 0, 0},
        {"env.CYBER_MCP_CLIENT_ROOT", "mcp", "path", "default=unset; accepted=path; test-only=no; mcp client root (env override).", 0, 0, 0},
        {"env.CYBER_MCP_DAEMON_DB", "mcp", "path", "default=unset; accepted=path; test-only=no; mcp daemon db (env override).", 0, 0, 0},
        {"env.CYBER_MCP_FLEET_DB", "mcp", "path", "default=unset; accepted=path; test-only=no; mcp fleet db (env override).", 0, 0, 0},
        {"env.CYBER_MCP_INBOX_PENDING_CAP", "mcp", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; mcp inbox pending cap (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_MCP_MAX_MESSAGE_BYTES", "mcp", "bytes", "default=4194304; accepted=0..18446744073709551615 (consumer clamps); test-only=no; mcp max message bytes (env override).", 4194304, 0, 1.8446744073709552e+19},
        {"env.CYBER_MCP_MEMORY_QUERY_CAP", "mcp", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; mcp memory query cap (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_MCP_REQUEST_TIMEOUT_MS", "mcp", "ms", "default=120000; accepted=0..18446744073709551615 (consumer clamps); test-only=no; mcp request timeout ms (env override).", 120000, 0, 1.8446744073709552e+19},
        {"env.CYBER_MCP_RING_PATH", "cockpit", "path", "default=unset; accepted=path; test-only=no; mcp ring path (env override).", 0, 0, 0},
        {"env.CYBER_MCP_TLS", "mcp", "bool", "default=code-default; accepted=0|1; test-only=no; mcp TLS requested toggle (0 disables; env override).", 0, 0, 1},
        {"env.CYBER_MCP_TOOL_TASK", "mcp", "string", "default=unset; accepted=any string; test-only=no; default BoR task scope for MCP tools/list when params.task/scope are absent (unset/empty keeps the full tool advertisement; env override).", 0, 0, 0},
        {"env.CYBER_MCTS_BSVGD", "cognitive", "bool", "default=code-default; accepted=0|1; test-only=no; enable branching svgd in mcts exploration (env override).", 0, 0, 1},
        {"env.CYBER_MCTS_INTERFERENCE", "cognitive", "bool", "default=code-default; accepted=0|1; test-only=no; mcts interference (env override).", 0, 0, 1},
        {"env.CYBER_MCTS_PUCT_ONLY", "cognitive", "bool", "default=code-default; accepted=0|1; test-only=no; mcts puct only (env override).", 0, 0, 1},
        {"env.CYBER_MEMORY_DB", "cli", "path", "default=unset; accepted=path; test-only=no; memory db (env override).", 0, 0, 0},
        {"env.CYBER_META_DEBUG", "daemon", "string", "default=unset; accepted=any string; test-only=no; meta debug (env override).", 0, 0, 0},
        {"env.CYBER_MUT_DEBUG", "metrology", "string", "default=unset; accepted=any string; test-only=yes; mut debug (env override).", 0, 0, 0},
        {"env.CYBER_OPERATOR_KEY_FILE", "metrology", "path", "default=unset; accepted=path; test-only=no; operator key file (env override).", 0, 0, 0},
        {"env.CYBER_P6_LEDGER", "control", "path", "default=unset; accepted=path; test-only=no; per-campaign independent P6 ledger path override (default .cyber/p6_independent_receipts.jsonl; env override).", 0, 0, 0},
        {"env.CYBER_PERMISSION_KEY", "permissions", "path", "default=unset; accepted=path; test-only=no; permission key (env override).", 0, 0, 0},
        {"env.CYBER_PREFIX_CACHE_DB", "control", "path", "default=unset; accepted=path; test-only=no; prefix cache db (env override).", 0, 0, 0},
        {"env.CYBER_PROBE_AGENT_HISTORY_MODE", "core", "string", "default=unset; accepted=any string; test-only=yes; probe agent history mode (env override).", 0, 0, 0},
        {"env.CYBER_PROBE_FORCE_PASS", "core", "string", "default=unset; accepted=any string; test-only=yes; probe force pass (env override).", 0, 0, 0},
        {"env.CYBER_PROBE_MCP_MODE", "core", "string", "default=unset; accepted=any string; test-only=yes; probe mcp mode (env override).", 0, 0, 0},
        {"env.CYBER_PROBE_MCP_SCRATCH", "core", "path", "default=unset; accepted=path; test-only=yes; probe mcp scratch (env override).", 0, 0, 0},
        {"env.CYBER_PROBE_RDF_MODE", "core", "string", "default=unset; accepted=any string; test-only=yes; probe rdf mode (env override).", 0, 0, 0},
        {"env.CYBER_PROFILE_PATH", "control", "path", "default=$HOME/.cyber/profile.toml; accepted=path; test-only=no; local profile settings toml path (fail-closed when invalid; env override).", 0, 0, 0},
        {"env.CYBER_PROVIDER_DISCOVERY", "control", "string", "default=unset; accepted=any string; test-only=no; provider discovery (env override).", 0, 0, 0},
        {"env.CYBER_RATCHET_DEBUG", "metrology", "string", "default=unset; accepted=any string; test-only=yes; ratchet debug (env override).", 0, 0, 0},
        {"env.CYBER_RATCHET_TEST_NOISE_NS_PER_N2", "metrology", "string", "default=unset; accepted=any string; test-only=yes; ratchet test noise ns per n2 (env override).", 0, 0, 0},
        {"env.CYBER_RECEIPT_V3_WAL", "metrology", "path", "default=unset; accepted=path; test-only=no; optional frontier WAL database path for control-ABI receipt.v3 persistence and the `cyber attest receipt-v3` default --db (unset disables persistence; env override).", 0, 0, 0},
        {"env.CYBER_REPRO_A", "cli", "string", "default=unset; accepted=any string; test-only=yes; repro a (env override).", 0, 0, 0},
        {"env.CYBER_REPRO_B", "cli", "string", "default=unset; accepted=any string; test-only=yes; repro b (env override).", 0, 0, 0},
        {"env.CYBER_REPRO_SKIP_BUILD", "metrology", "string", "default=unset; accepted=any string; test-only=yes; repro skip build (env override).", 0, 0, 0},
        {"env.CYBER_SHRINK_INITIAL_HOLE_CAP", "control", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; shrink initial hole cap (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_SHRINK_MAX_CHANGED_LINES", "control", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; shrink max changed lines (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_SHRINK_MAX_RETRIES", "control", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; shrink max retries (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_SHRINK_MIN_CHANGED_LINES", "control", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; shrink min changed lines (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_SHRINK_MIN_HOLE_CAP", "control", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; shrink min hole cap (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_SIDECHAT_DB", "cli", "path", "default=unset; accepted=path; test-only=no; grounded side-chat control db (env override).", 0, 0, 0},
        {"env.CYBER_SUBQ_READ_TIMEOUT_MS", "fleet", "ms", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; subq read timeout ms (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_SYSFS_ROOT", "core", "path", "default=unset; accepted=path; test-only=no; sysfs root (env override).", 0, 0, 0},
        {"env.CYBER_TELEMETRY_RING", "cockpit", "string", "default=unset; accepted=any string; test-only=no; telemetry ring (env override).", 0, 0, 0},
        {"env.CYBER_TEMPLATE_DB", "workflow", "path", "default=unset; accepted=path; test-only=no; pipeline template db (env override).", 0, 0, 0},
        {"env.CYBER_TESSERACT_LIVE_ENTITY_BUDGET", "lattice", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; tesseract live entity budget (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_TESSERACT_PROJECTION_MAX_BYTES", "lattice", "bytes", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; tesseract projection max bytes (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_TESSERACT_PROJECTION_MAX_ENTITIES", "lattice", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; tesseract projection max entities (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_THREADS", "core", "u64", "default=0; accepted=0..18446744073709551615 (consumer clamps); test-only=no; requested worker thread count (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_TOKENIZER_VOCAB", "control", "path", "default=unset; accepted=path; test-only=no; tokenizer vocab (env override).", 0, 0, 0},
        {"env.CYBER_TS_DISABLE", "workspace", "bool", "default=code-default; accepted=0|1; test-only=no; disable the Tree-sitter AST leg, keeping the native parser (env override).", 0, 0, 1},
        {"env.CYBER_TS_GRAMMAR_DIR", "workspace", "string", "default=unset; accepted=any string (colon-separated dirs); test-only=no; pin the grammar search path instead of the system defaults (env override).", 0, 0, 0},
        {"env.CYBER_TS_RUNTIME_SO", "workspace", "path", "default=unset; accepted=path; test-only=no; pin the Tree-sitter runtime shared object instead of the libtree-sitter defaults (env override).", 0, 0, 0},
        {"env.CYBER_U17_SIGNING_KEY", "daemon", "path", "default=unset; accepted=path; test-only=no; u17 signing key (env override).", 0, 0, 0},
        {"env.CYBER_UMEM_COLD_BUDGET", "control", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; umem cold budget (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_UMEM_COLD_EVICT", "control", "bool", "default=1; accepted=0|1; test-only=no; umem cold evict (env override).", 1, 0, 1},
        {"env.CYBER_UMEM_COLD_MMAP", "control", "bool", "default=code-default; accepted=0|1; test-only=no; umem cold mmap (env override).", 0, 0, 1},
        {"env.CYBER_UMEM_COLD_THRESHOLD", "control", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; umem cold threshold (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_UMEM_COLD_TIER", "control", "bool", "default=1; accepted=0|1; test-only=no; umem cold tier (env override).", 1, 0, 1},
        {"env.CYBER_UMEM_RECALL_MODE", "control", "string", "default=unset; accepted=any string; test-only=no; umem recall mode (env override).", 0, 0, 0},
        {"env.CYBER_UPGRADE_DIR", "upgrade", "path", "default=unset; accepted=path; test-only=no; upgrade dir (env override).", 0, 0, 0},
        {"env.CYBER_VACUITY_AUDIT", "cognitive", "string", "default=unset; accepted=any string; test-only=no; vacuity audit (env override).", 0, 0, 0},
        {"env.CYBER_WF_OPERATOR_KEY", "workflow", "path", "default=unset; accepted=path; test-only=no; wf operator key (env override).", 0, 0, 0},
        {"env.CYBER_WORKSPACE_DB", "cli", "path", "default=unset; accepted=path; test-only=no; workspace db (env override).", 0, 0, 0},
        {"env.CYBER_WORKSPACE_INDEX_DB", "control", "path", "default=unset; accepted=path; test-only=no; workspace index db (env override).", 0, 0, 0},
        {"env.CYBER_WORKSPACE_REGISTRY", "kg", "path", "default=unset; accepted=path; test-only=no; workspace registry (env override).", 0, 0, 0},
        {"env.CYBER_WORKSPACE_ROOT", "metrology", "path", "default=unset; accepted=path; test-only=no; workspace root (env override).", 0, 0, 0},
        {"env.CYBER_WS_BATCH_ROWS", "workspace", "u64", "default=0; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws batch rows (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_CACHE_MIB", "workspace", "mib", "default=64; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws cache mib (env override).", 64, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_CHUNK_CACHE_MIB", "workspace", "mib", "default=64; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws chunk cache mib (env override).", 64, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_CHUNK_GRACE_SECONDS", "workspace", "seconds", "default=0; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws chunk grace seconds (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_CHUNK_STORE_CAP_MIB", "workspace", "mib", "default=64; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws chunk store cap mib (env override).", 64, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_COARSE_DEADLINE", "workspace", "u64", "default=0; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws coarse deadline (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_DECISION_CAP_TOTAL", "workspace", "u64", "default=65536; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws decision cap total (env override).", 65536, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_DEFER_SYMBOL_INDEXES", "workspace", "u64", "default=1; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws defer symbol indexes (env override).", 1, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_INCREMENTAL", "workspace", "u64", "default=1; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws incremental (env override).", 1, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_LOOKUP_CAP_TOTAL", "workspace", "u64", "default=20000; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws lookup cap total (env override).", 20000, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_MAX_FILES_PER_REPO", "workspace", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws max files per repo (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_NAME_WORKERS", "workspace", "u64", "default=0; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws name workers (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_NO_PRUNE", "workspace", "u64", "default=0; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws no prune (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_PARSE_BYTES_MIB", "workspace", "mib", "default=4; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws parse bytes mib (env override).", 4, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_PARSE_WORKERS", "workspace", "u64", "default=0; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws parse workers (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_PAYLOAD_STORE", "workspace", "u64", "default=0; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws payload store (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_PRECOMPUTE_HASHES", "workspace", "u64", "default=1; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws precompute hashes (env override).", 1, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_PROFILE", "workspace", "u64", "default=0; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws profile (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_PROMOTION_BATCH_CAP", "workspace", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws promotion batch cap (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_PROMOTION_SCAN_CAP", "workspace", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws promotion scan cap (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_PROMOTION_WINDOW", "workspace", "u64", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws promotion window (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_REF_BATCH", "workspace", "u64", "default=512; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws ref batch (env override).", 512, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_REF_WORKERS", "workspace", "u64", "default=0; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws ref workers (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_REPO_BYTES_MIB", "workspace", "mib", "default=64; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws repo bytes mib (env override).", 64, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_REPO_CHUNK", "workspace", "u64", "default=32; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws repo chunk (env override).", 32, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_REPO_EQUAL_SLICE", "workspace", "u64", "default=0; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws repo equal slice (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_REPO_QUEUE_FILES", "workspace", "u64", "default=2048; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws repo queue files (env override).", 2048, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_REPO_WORKERS", "workspace", "u64", "default=0; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws repo workers (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_SECRET_SCAN", "workspace", "bool", "default=1; accepted=0|1; test-only=no; ws secret scan (env override).", 1, 0, 1},
        {"env.CYBER_WS_SHARD_CACHE_MIB", "workspace", "mib", "default=code-default; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws shard cache mib (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_SHARDED", "workspace", "u64", "default=0; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws sharded (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_SHARDS", "workspace", "u64", "default=2; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws shards (env override).", 2, 0, 1.8446744073709552e+19},
        {"env.CYBER_WS_STRUCTURED_SIGNATURES", "workspace", "bool", "default=1; accepted=0|1; test-only=no; ws structured signatures (env override).", 1, 0, 1},
        {"env.CYBER_WS_SYMBOL_STAGE", "workspace", "u64", "default=1; accepted=0..18446744073709551615 (consumer clamps); test-only=no; ws symbol stage (env override).", 1, 0, 1.8446744073709552e+19},
        {"env.CYBER_CLANG_BIN", "workspace", "path", "default=unset; accepted=path; test-only=no; explicit clang/clang++ binary override for project AST/CFG probes (unset uses PATH; env override).", 0, 0, 0},
        {"env.CYBER_HOMEOSTATIC_ROUTER", "control", "bool", "default=0; accepted=0|1|on|true|enforce; test-only=no; opt-in homeostatic runtime router seam in ModelRouter::choose (default off identity; env override).", 0, 0, 1},
        {"env.CYBER_HOMEOSTATIC_ROUTER_CONFIG", "control", "path", "default=unset; accepted=path; test-only=no; profile TSV path required when CYBER_HOMEOSTATIC_ROUTER is enabled (fail-closed if missing/unreadable; env override).", 0, 0, 0},
        {"env.CYBER_SPEC_LIVE_ENABLE", "control", "bool", "default=0; accepted=0|1|true; test-only=no; opt-in live speculative decoding seam default OFF (requires CYBER_SPEC_LIVE_KIND; env override).", 0, 0, 1},
        {"env.CYBER_SPEC_LIVE_KIND", "control", "string", "default=unset; accepted=draft kind name; test-only=no; speculative draft kind when live seam enabled (fail-closed if missing/unknown; env override).", 0, 0, 0},
        {"env.CYBER_SPEC_LIVE_DRAFT_MAX", "control", "u64", "default=4; accepted=0..18446744073709551615; test-only=no; maximum draft tokens per speculative round (env override).", 4, 0, 1.8446744073709552e+19},
        {"env.CYBER_SPEC_LIVE_DRAFT_MIN", "control", "u64", "default=0; accepted=0..18446744073709551615; test-only=no; minimum draft tokens per speculative round (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBER_SPEC_LIVE_NGRAM_N", "control", "u64", "default=3; accepted=0..18446744073709551615; test-only=no; n-gram draft key length (env override).", 3, 0, 1.8446744073709552e+19},
        {"env.CYBER_SPEC_LIVE_NGRAM_M", "control", "u64", "default=4; accepted=0..18446744073709551615; test-only=no; n-gram draft value length (env override).", 4, 0, 1.8446744073709552e+19},
        {"env.CYBER_SPEC_LIVE_MIN_HITS", "control", "u64", "default=1; accepted=0..18446744073709551615; test-only=no; minimum n-gram draft hits (env override).", 1, 0, 1.8446744073709552e+19},
        {"env.CYBER_SPEC_LIVE_ADAPTIVE", "control", "bool", "default=0; accepted=0|1; test-only=no; adaptive AIMD speculative draft length (env override).", 0, 0, 1},
        {"env.CYBER_SPEC_LIVE_ADAPTIVE_MIN", "control", "u64", "default=1; accepted=0..18446744073709551615; test-only=no; adaptive draft minimum (env override).", 1, 0, 1.8446744073709552e+19},
        {"env.CYBER_SPEC_LIVE_ADAPTIVE_MAX", "control", "u64", "default=8; accepted=0..18446744073709551615; test-only=no; adaptive draft maximum (env override).", 8, 0, 1.8446744073709552e+19},
        {"env.CYBER_SPEC_LIVE_ADAPTIVE_START", "control", "u64", "default=4; accepted=0..18446744073709551615; test-only=no; adaptive draft starting length (env override).", 4, 0, 1.8446744073709552e+19},
        {"env.CYBER_SPEC_LIVE_SEED", "control", "u64", "default=code-default; accepted=1..18446744073709551615; test-only=no; nonzero deterministic seed for live speculative rejection sampling (env override).", 0, 0, 1.8446744073709552e+19},
        {"env.CYBERD_FABRIC_WIRE", "daemon", "bool",
         "default=1; accepted=0|1; test-only=no; fabric-ring broadcast mirror cut-wire (0 disables).",
         1.0, 0.0, 1.0},
        {"env.CYBERD_FLEET_WIRE", "daemon", "bool",
         "default=1; accepted=0|1; test-only=no; fleet-supervisor wiring cut-wire (0 disables).",
         1.0, 0.0, 1.0},
        {"env.CYBERD_SHUTDOWN_GRACE_MS", "daemon", "ms",
         "default=10000; accepted=100..600000; test-only=no; supervisor shutdown grace before a controlled exit.",
         10000.0, 100.0, 600000.0},
    };

    for (const Spec& s : specs) {
        Tunable t;
        t.name          = s.name;
        t.group         = s.group;
        t.unit          = s.unit;
        t.description   = s.description;
        t.value         = s.value;
        t.default_value = s.value;
        t.min_value     = s.lo;
        t.max_value     = s.hi;
        if (std::isfinite(s.floor)) t.floor_value = s.floor;
        t.source        = TuneSource::CodeDefault;
        t.revision      = 0;
        std::string ignored;
        (void)reg.declare(t, &ignored);
    }
}

namespace {

/* Function-local static: thread-safe one-time construction, and the registry
 * outlives every owner that reads it through harness_tunables(). */
struct ProcessTunables {
    TunableRegistry registry;
    ProcessTunables() { declare_harness_tunables(registry); }
};

} // namespace

TunableRegistry& harness_tunables() {
    static ProcessTunables process_tunables;
    return process_tunables.registry;
}

} // namespace cyber::tune
