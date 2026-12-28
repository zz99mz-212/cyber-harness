#include "cyber/plan41_autonomous_rd.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <utility>

namespace cyber::plan41::rdloop {

namespace {

namespace fs = std::filesystem;

constexpr const char* kSpecSchema = "cyber.plan41.autonomous_rd_experiment_spec.v1";
constexpr const char* kCorpusSchema = "cyber.plan41.autonomous_rd_corpus_snapshot.v1";
constexpr const char* kStateSchema = "cyber.plan41.autonomous_rd_state.v1";

constexpr std::array<const char*, 5> kFamilies{
    "file_hash", "line_count", "byte_size", "pragma_once", "symbol_presence"};

std::string fmt_fixed6(double v) {
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.6f", v);
    return std::string(buf);
}

/* ---------------------------------------------------------------- JSON */

json::Value jstr(std::string s) {
    json::Value v;
    v.kind = json::Value::Kind::String;
    v.text = std::move(s);
    return v;
}

json::Value jbool(bool b) {
    json::Value v;
    v.kind = json::Value::Kind::Bool;
    v.boolean = b;
    return v;
}

json::Value jint(std::uint64_t n) {
    json::Value v;
    v.kind = json::Value::Kind::Number;
    v.literal = std::to_string(n);
    v.number = static_cast<double>(n);
    return v;
}

json::Value jobj() {
    json::Value v;
    v.kind = json::Value::Kind::Object;
    return v;
}

json::Value jarr() {
    json::Value v;
    v.kind = json::Value::Kind::Array;
    return v;
}

void put(json::Value& obj, std::string key, json::Value value) {
    obj.fields.emplace_back(std::move(key), std::move(value));
}

void push(json::Value& arr, json::Value value) {
    arr.items.push_back(std::move(value));
}

json::Value jstrs(const std::vector<std::string>& items) {
    json::Value arr = jarr();
    arr.items.reserve(items.size());
    for (const auto& s : items) arr.items.push_back(jstr(s));
    return arr;
}

void append_json_string(std::string& out, std::string_view s) {
    out.push_back('"');
    for (const unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20u) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else if (c < 0x80u) {
                    out.push_back(static_cast<char>(c));
                } else {
                    /* Every artifact string in this module is ASCII; escape
                     * stray high bytes deterministically as \u00XX. */
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                }
                break;
        }
    }
    out.push_back('"');
}

/* Canonical compact JSON with sorted object keys, matching Python
 * json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True). */
void canonical_json_impl(const json::Value& v, std::string& out) {
    switch (v.kind) {
        case json::Value::Kind::Null:
            out += "null";
            break;
        case json::Value::Kind::Bool:
            out += v.boolean ? "true" : "false";
            break;
        case json::Value::Kind::Number:
            if (!v.literal.empty()) out += v.literal;
            else {
                char buf[64];
                std::snprintf(buf, sizeof buf, "%.17g", v.number);
                out += buf;
            }
            break;
        case json::Value::Kind::String:
            append_json_string(out, v.text);
            break;
        case json::Value::Kind::Array: {
            out.push_back('[');
            for (std::size_t i = 0; i < v.items.size(); ++i) {
                if (i != 0) out.push_back(',');
                canonical_json_impl(v.items[i], out);
            }
            out.push_back(']');
            break;
        }
        case json::Value::Kind::Object: {
            std::vector<const std::pair<std::string, json::Value>*> fields;
            fields.reserve(v.fields.size());
            for (const auto& f : v.fields) fields.push_back(&f);
            std::sort(fields.begin(), fields.end(),
                      [](const auto* a, const auto* b) { return a->first < b->first; });
            out.push_back('{');
            for (std::size_t i = 0; i < fields.size(); ++i) {
                if (i != 0) out.push_back(',');
                append_json_string(out, fields[i]->first);
                out.push_back(':');
                canonical_json_impl(fields[i]->second, out);
            }
            out.push_back('}');
            break;
        }
    }
}

std::string canonical_json(const json::Value& v) {
    std::string out;
    canonical_json_impl(v, out);
    return out;
}

std::string canonical_sha256(const json::Value& v) {
    return core::sha256_hex(canonical_json(v));
}

json::Value without_field(const json::Value& obj, std::string_view key) {
    json::Value copy = obj;
    copy.fields.erase(
        std::remove_if(copy.fields.begin(), copy.fields.end(),
                       [key](const auto& f) { return f.first == key; }),
        copy.fields.end());
    return copy;
}

std::string seal_object(json::Value& obj, std::string_view field = "payload_sha256") {
    obj = without_field(obj, field);
    const std::string sha = canonical_sha256(obj);
    put(obj, std::string(field), jstr(sha));
    return sha;
}

bool verify_sealed_object(const json::Value& obj, std::string* reason) {
    const json::Value* claimed = obj.find("payload_sha256");
    if (claimed == nullptr || claimed->kind != json::Value::Kind::String) {
        if (reason != nullptr) *reason = "NODATA:payload-sha-absent";
        return false;
    }
    const std::string actual = canonical_sha256(without_field(obj, "payload_sha256"));
    if (actual != claimed->text) {
        if (reason != nullptr) *reason = "RED:payload-sha-mismatch";
        return false;
    }
    return true;
}

bool read_file_text(const fs::path& p, std::string* out) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return false;
    std::ostringstream oss;
    oss << in.rdbuf();
    if (!in.eof() && in.fail()) return false;
    *out = oss.str();
    return true;
}

bool write_file_atomic(const fs::path& p, std::string_view data, std::string* err) {
    std::error_code ec;
    if (!p.parent_path().empty()) fs::create_directories(p.parent_path(), ec);
    if (ec) {
        if (err != nullptr) *err = "NODATA:io-mkdir-failed:" + ec.message();
        return false;
    }
    const fs::path tmp = p.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            if (err != nullptr) *err = "NODATA:io-open-failed:" + p.string();
            return false;
        }
        out.write(data.data(), static_cast<std::streamsize>(data.size()));
        out.flush();
        if (!out.good()) {
            if (err != nullptr) *err = "NODATA:io-write-failed:" + p.string();
            return false;
        }
    }
    fs::rename(tmp, p, ec);
    if (ec) {
        fs::remove(tmp, ec);
        if (err != nullptr) *err = "NODATA:io-rename-failed:" + ec.message();
        return false;
    }
    return true;
}

bool write_sealed_json(const fs::path& p, json::Value obj, std::string* payload_sha,
                       std::string* err) {
    obj = without_field(obj, "payload_sha256");
    const std::string sha = seal_object(obj);
    if (payload_sha != nullptr) *payload_sha = sha;
    return write_file_atomic(p, canonical_json(obj) + "\n", err);
}

bool parse_json_file(const fs::path& p, json::Value* out, std::string* err) {
    std::string text;
    if (!read_file_text(p, &text)) {
        if (err != nullptr) *err = "NODATA:file-unreadable:" + p.string();
        return false;
    }
    const json::ParseResult pr = json::parse(text);
    if (!pr.ok) {
        if (err != nullptr) *err = std::string("NODATA:json-malformed:") +
                                   json::parse_error_name(pr.error);
        return false;
    }
    if (pr.value.kind != json::Value::Kind::Object) {
        if (err != nullptr) *err = "NODATA:json-not-object";
        return false;
    }
    *out = pr.value;
    return true;
}

bool get_string(const json::Value& obj, std::string_view key, std::string* out,
                std::string* err) {
    if (!json::read_string(obj, key, out)) {
        if (err != nullptr) *err = "NODATA:field-missing:" + std::string(key);
        return false;
    }
    return true;
}

bool get_u64(const json::Value& obj, std::string_view key, std::uint64_t* out,
             std::string* err) {
    if (!json::read_uint64(obj, key, out)) {
        if (err != nullptr) *err = "NODATA:field-missing:" + std::string(key);
        return false;
    }
    return true;
}

bool get_u32(const json::Value& obj, std::string_view key, std::uint32_t* out,
             std::string* err) {
    std::uint64_t v = 0;
    if (!get_u64(obj, key, &v, err) || v > 0xffffffffULL) return false;
    *out = static_cast<std::uint32_t>(v);
    return true;
}

bool get_bool(const json::Value& obj, std::string_view key, bool* out,
              std::string* err) {
    if (!json::read_bool(obj, key, out)) {
        if (err != nullptr) *err = "NODATA:field-missing:" + std::string(key);
        return false;
    }
    return true;
}

bool get_double_str(const json::Value& obj, std::string_view key, double* out,
                    std::string* err) {
    std::string s;
    if (!get_string(obj, key, &s, err)) return false;
    try {
        std::size_t used = 0;
        const double v = std::stod(s, &used);
        if (used != s.size()) {
            if (err != nullptr) *err = "NODATA:field-not-double:" + std::string(key);
            return false;
        }
        *out = v;
    } catch (...) {
        if (err != nullptr) *err = "NODATA:field-not-double:" + std::string(key);
        return false;
    }
    return true;
}

bool get_strings_checked(const json::Value& obj, std::string_view key,
                         std::vector<std::string>* out, std::string* err) {
    if (!json::read_strings(obj, key, out)) {
        if (err != nullptr) *err = "NODATA:field-missing:" + std::string(key);
        return false;
    }
    return true;
}

/* ----------------------------------------------------------- spec / corpus */

json::Value spec_to_value(const ExperimentSpec& s, bool include_sha) {
    json::Value obj = jobj();
    put(obj, "schema", jstr(kSpecSchema));
    put(obj, "campaign_id", jstr(s.campaign_id));
    put(obj, "hypothesis_id", jstr(s.hypothesis_id));
    put(obj, "knob_name", jstr(s.knob_name));
    put(obj, "matched_control_id", jstr(s.matched_control_id));
    put(obj, "min_lift_pp", jstr(fmt_fixed6(s.min_lift_pp)));
    put(obj, "kill_line_pp", jstr(fmt_fixed6(s.kill_line_pp)));
    put(obj, "alpha_e_threshold", jstr(fmt_fixed6(s.alpha_e_threshold)));
    put(obj, "pre_registered_alpha", jstr(fmt_fixed6(s.pre_registered_alpha)));
    put(obj, "min_trials", jint(s.min_trials));
    put(obj, "max_truncated", jint(s.max_truncated));
    put(obj, "max_horizon_rounds", jint(s.max_horizon_rounds));
    put(obj, "trials_per_cycle", jint(s.trials_per_cycle));
    put(obj, "context_window", jint(s.context_window));
    put(obj, "token_budget", jint(s.token_budget));
    put(obj, "base_seed", jint(s.base_seed));
    put(obj, "kill_line", jstr(s.kill_line));
    put(obj, "retire_condition", jstr(s.retire_condition));
    put(obj, "corpus_paths", jstrs(s.corpus_paths));
    put(obj, "symbols", jstrs(s.symbols));
    put(obj, "corpus_snapshot_sha256", jstr(s.corpus_snapshot_sha256));
    if (include_sha) put(obj, "spec_sha256", jstr(s.spec_sha256));
    return obj;
}

json::Value corpus_to_value(const CorpusSnapshot& snap, bool include_sha) {
    json::Value obj = jobj();
    put(obj, "schema", jstr(kCorpusSchema));
    put(obj, "symbols", jstrs(snap.symbols));
    json::Value files = jarr();
    for (const auto& f : snap.files) {
        json::Value fo = jobj();
        put(fo, "path", jstr(f.path));
        put(fo, "sha256", jstr(f.sha256));
        put(fo, "bytes", jint(f.bytes));
        put(fo, "lines", jint(f.lines));
        put(fo, "pragma_once", jbool(f.pragma_once));
        put(fo, "symbols_present", jstrs(f.symbols_present));
        push(files, std::move(fo));
    }
    put(obj, "files", std::move(files));
    if (include_sha) put(obj, "payload_sha256", jstr(snap.payload_sha256));
    return obj;
}

/* --------------------------------------------------------------- trials */

json::Value trial_to_value(const TrialRecord& r, bool include_receipt) {
    json::Value obj = jobj();
    put(obj, "task_id", jstr(r.task_id));
    put(obj, "family", jstr(r.family));
    put(obj, "key", jstr(r.key));
    put(obj, "expected_value", jstr(r.expected_value));
    put(obj, "introduced_at", jint(r.introduced_at));
    put(obj, "queried_at", jint(r.queried_at));
    put(obj, "delayed", jbool(r.delayed));
    put(obj, "seed", jint(r.seed));
    put(obj, "on_answer", jstr(r.on_answer));
    put(obj, "off_answer", jstr(r.off_answer));
    put(obj, "on_pass", jbool(r.on_pass));
    put(obj, "off_pass", jbool(r.off_pass));
    put(obj, "truncated", jbool(r.truncated));
    put(obj, "tokens", jint(r.tokens));
    if (include_receipt) put(obj, "receipt_sha256", jstr(r.receipt_sha256));
    return obj;
}

std::string compute_trial_sha(const TrialRecord& r) {
    return canonical_sha256(trial_to_value(r, false));
}

/* --------------------------------------------------------------- rng */

struct Rng {
    std::uint64_t state;
    explicit Rng(std::uint64_t seed) : state(seed) {}
    std::uint64_t next() {
        std::uint64_t z = (state += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }
};

const CorpusFile* find_file(const CorpusSnapshot& snap, const std::string& path) {
    for (const auto& f : snap.files) {
        if (f.path == path) return &f;
    }
    return nullptr;
}

bool has_symbol(const CorpusFile& f, const std::string& symbol) {
    return std::find(f.symbols_present.begin(), f.symbols_present.end(), symbol) !=
           f.symbols_present.end();
}

std::string expected_from_snapshot(const CorpusSnapshot& snap, const std::string& family,
                                   const std::string& key) {
    if (family == "file_hash") {
        const std::string prefix = "sha256:";
        if (key.rfind(prefix, 0) != 0) return {};
        const CorpusFile* f = find_file(snap, key.substr(prefix.size()));
        return f != nullptr ? f->sha256 : std::string();
    }
    if (family == "line_count") {
        const std::string prefix = "lines:";
        if (key.rfind(prefix, 0) != 0) return {};
        const CorpusFile* f = find_file(snap, key.substr(prefix.size()));
        return f != nullptr ? std::to_string(f->lines) : std::string();
    }
    if (family == "byte_size") {
        const std::string prefix = "bytes:";
        if (key.rfind(prefix, 0) != 0) return {};
        const CorpusFile* f = find_file(snap, key.substr(prefix.size()));
        return f != nullptr ? std::to_string(f->bytes) : std::string();
    }
    if (family == "pragma_once") {
        const std::string prefix = "pragma_once:";
        if (key.rfind(prefix, 0) != 0) return {};
        const CorpusFile* f = find_file(snap, key.substr(prefix.size()));
        return f != nullptr ? (f->pragma_once ? "yes" : "no") : std::string();
    }
    if (family == "symbol_presence") {
        const std::string prefix = "symbol:";
        if (key.rfind(prefix, 0) != 0) return {};
        /* path may contain ':'? our corpus paths do not; split on last ':'. */
        const std::size_t at = key.rfind(':');
        if (at == std::string::npos || at <= prefix.size()) return {};
        const std::string path = key.substr(prefix.size(), at - prefix.size());
        const std::string symbol = key.substr(at + 1);
        const CorpusFile* f = find_file(snap, path);
        if (f == nullptr) return {};
        return has_symbol(*f, symbol) ? "present" : "absent";
    }
    return {};
}

/* Internal campaign state (persisted as self-sealed JSON). */
struct CampaignState {
    std::string campaign_id;
    std::string spec_sha256;
    std::string status = "created";
    std::string last_verdict;
    std::string plan41_verdict;
    std::string last_reason;
    std::uint32_t cycles_completed = 0;
    std::uint64_t trials_count = 0;
    std::uint64_t tokens_spent = 0;
    std::uint64_t tokens_budget = 0;
    std::uint64_t ledger_epochs = 0;
    std::string ledger_tip_sha256 = "GENESIS";
    std::string trials_sha256;
    bool branch_pruned = false;
};

json::Value state_to_value(const CampaignState& s) {
    json::Value obj = jobj();
    put(obj, "schema", jstr(kStateSchema));
    put(obj, "campaign_id", jstr(s.campaign_id));
    put(obj, "spec_sha256", jstr(s.spec_sha256));
    put(obj, "status", jstr(s.status));
    put(obj, "last_verdict", jstr(s.last_verdict));
    put(obj, "plan41_verdict", jstr(s.plan41_verdict));
    put(obj, "last_reason", jstr(s.last_reason));
    put(obj, "cycles_completed", jint(s.cycles_completed));
    put(obj, "trials_count", jint(s.trials_count));
    put(obj, "tokens_spent", jint(s.tokens_spent));
    put(obj, "tokens_budget", jint(s.tokens_budget));
    put(obj, "ledger_epochs", jint(s.ledger_epochs));
    put(obj, "ledger_tip_sha256", jstr(s.ledger_tip_sha256));
    put(obj, "trials_sha256", jstr(s.trials_sha256));
    put(obj, "branch_pruned", jbool(s.branch_pruned));
    return obj;
}

bool state_from_value(const json::Value& obj, CampaignState* out, std::string* err) {
    std::string reason;
    if (!verify_sealed_object(obj, &reason)) {
        if (err != nullptr) *err = reason;
        return false;
    }
    std::string schema;
    if (!get_string(obj, "schema", &schema, err) || schema != kStateSchema) {
        if (err != nullptr) *err = "NODATA:state-schema-mismatch";
        return false;
    }
    CampaignState s;
    if (!get_string(obj, "campaign_id", &s.campaign_id, err) ||
        !get_string(obj, "spec_sha256", &s.spec_sha256, err) ||
        !get_string(obj, "status", &s.status, err) ||
        !get_string(obj, "last_verdict", &s.last_verdict, err) ||
        !get_string(obj, "plan41_verdict", &s.plan41_verdict, err) ||
        !get_string(obj, "last_reason", &s.last_reason, err) ||
        !get_u32(obj, "cycles_completed", &s.cycles_completed, err) ||
        !get_u64(obj, "trials_count", &s.trials_count, err) ||
        !get_u64(obj, "tokens_spent", &s.tokens_spent, err) ||
        !get_u64(obj, "tokens_budget", &s.tokens_budget, err) ||
        !get_u64(obj, "ledger_epochs", &s.ledger_epochs, err) ||
        !get_string(obj, "ledger_tip_sha256", &s.ledger_tip_sha256, err) ||
        !get_string(obj, "trials_sha256", &s.trials_sha256, err) ||
        !get_bool(obj, "branch_pruned", &s.branch_pruned, err)) {
        return false;
    }
    *out = std::move(s);
    return true;
}

bool is_terminal_status(const std::string& status) {
    return status == "promoted" || status == "retired" || status == "budget-exhausted" ||
           status == "max-rounds" || status.rfind("failed:", 0) == 0;
}

bool save_state(const fs::path& dir, const CampaignState& s, std::string* err) {
    json::Value obj = state_to_value(s);
    return write_sealed_json(dir / "state.json", std::move(obj), nullptr, err);
}

bool load_state(const fs::path& dir, CampaignState* out, std::string* err) {
    json::Value obj;
    if (!parse_json_file(dir / "state.json", &obj, err)) return false;
    return state_from_value(obj, out, err);
}

bool load_trials(const fs::path& path, std::vector<TrialRecord>* out,
                 std::string* sha256_out, std::string* err) {
    out->clear();
    std::string text;
    if (fs::exists(path)) {
        if (!read_file_text(path, &text)) {
            if (err != nullptr) *err = "NODATA:trials-unreadable";
            return false;
        }
    }
    if (sha256_out != nullptr) *sha256_out = core::sha256_hex(text);
    std::size_t pos = 0;
    while (pos < text.size()) {
        const std::size_t nl = text.find('\n', pos);
        const std::size_t end = (nl == std::string::npos) ? text.size() : nl;
        const std::string line = text.substr(pos, end - pos);
        pos = (nl == std::string::npos) ? text.size() : nl + 1;
        if (line.empty()) continue;
        TrialRecord rec;
        std::string perr;
        if (!parse_trial_json(line, rec, &perr)) {
            if (err != nullptr) *err = perr;
            return false;
        }
        out->push_back(std::move(rec));
    }
    return true;
}

bool write_trials(const fs::path& path, const std::vector<TrialRecord>& trials,
                  std::string* sha256_out, std::string* err) {
    std::string text;
    for (const auto& rec : trials) {
        text += serialize_trial_json(rec);
        text.push_back('\n');
    }
    if (sha256_out != nullptr) *sha256_out = core::sha256_hex(text);
    return write_file_atomic(path, text, err);
}

/* --------------------------------------------------------- campaign run */

struct CycleArtifacts {
    std::string planner_sha;
    std::string executor_sha;
    std::string verifier_sha;
    std::string memory_sha;
    std::string ledger_tip_sha256;
    std::uint64_t ledger_epochs = 0;
};

bool build_export_manifest_for_cycle(const fs::path& cycle_dir,
                                     const std::string& campaign_id,
                                     const std::string& spec_sha256,
                                     std::string* manifest_state,
                                     std::string* err) {
    const std::array<const char*, 4> names{
        "planner.json", "executor.json", "verifier.json", "memory.json"};
    std::vector<export_rights::ExportEvidence> ev;
    for (const char* name : names) {
        const fs::path p = cycle_dir / name;
        std::string bytes;
        if (!read_file_text(p, &bytes)) {
            if (err != nullptr) *err = std::string("NODATA:artifact-missing:") + name;
            return false;
        }
        export_rights::ExportEvidence e;
        e.repo_uid = "cyber-harness";
        e.material_id = campaign_id + ":" + cycle_dir.filename().string() + ":" + name;
        e.rights = export_rights::MaterialRights::OperatorOwned;
        e.licence = "OperatorOwned";
        e.operator_owned = true;
        e.owner_grant = true;
        e.attribution_present = true;
        e.content_sha256 = core::sha256_hex(bytes);
        e.provenance_sha256 = spec_sha256;
        e.secret_findings = 0;
        e.export_eligible_claim = true;
        ev.push_back(std::move(e));
    }
    const export_rights::ExportManifest manifest =
        export_rights::assemble_export_manifest(ev, export_rights::ExportPurpose::Export,
                                                export_rights::DestinationRights::Closed);
    if (!export_rights::verify_export_manifest(manifest.manifest_json)) {
        if (err != nullptr) *err = "RED:export-manifest-sha-mismatch";
        return false;
    }
    if (manifest.state != "PASS:export-manifest") {
        if (err != nullptr) *err = "RED:export-guard-refused:" + manifest.state;
        return false;
    }
    if (!write_file_atomic(cycle_dir / "export_manifest.json",
                           manifest.manifest_json + "\n", err)) {
        return false;
    }
    if (manifest_state != nullptr) *manifest_state = manifest.state;
    return true;
}

std::string cycle_dir_name(std::uint32_t cycle) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "cycle-%02u", cycle);
    return std::string(buf);
}

} // namespace

/* ============================================================ public API */

const char* loop_verdict_name(LoopVerdict v) noexcept {
    switch (v) {
        case LoopVerdict::Continue: return "CONTINUE";
        case LoopVerdict::Adopt: return "ADOPT";
        case LoopVerdict::RetireKill: return "RETIRE_KILL";
        case LoopVerdict::NoDataInsufficientData: return "NODATA:insufficient-data";
        case LoopVerdict::InvalidDesign: return "INVALID_DESIGN";
    }
    return "NODATA:insufficient-data";
}

LoopVerdict map_campaign_verdict(cyber::rd::CampaignVerdict v) noexcept {
    switch (v) {
        case cyber::rd::CampaignVerdict::PROMOTE: return LoopVerdict::Adopt;
        case cyber::rd::CampaignVerdict::KILL_AND_RETIRE: return LoopVerdict::RetireKill;
        case cyber::rd::CampaignVerdict::HOLD_NEED_DATA: return LoopVerdict::Continue;
        case cyber::rd::CampaignVerdict::NODATA_UNMEASURED:
            return LoopVerdict::NoDataInsufficientData;
        case cyber::rd::CampaignVerdict::INVALID_DESIGN: return LoopVerdict::InvalidDesign;
    }
    return LoopVerdict::NoDataInsufficientData;
}

ProducerJudgeCheck check_producer_judge(std::string_view producer_plane,
                                        std::string_view judge_plane) {
    ProducerJudgeCheck c;
    if (producer_plane.empty()) {
        c.reason = "FAIL:producer-plane-absent";
        return c;
    }
    if (judge_plane.empty()) {
        c.reason = "FAIL:judge-plane-absent";
        return c;
    }
    if (producer_plane == judge_plane) {
        c.reason = "FAIL:producer-is-judge";
        return c;
    }
    c.ok = true;
    c.reason = "PASS:producer!=judge";
    return c;
}

EValueState e_value_state_from_report(const ExperimentSpec& spec,
                                      const cyber::rd::CampaignReport& report) {
    EValueState st;
    st.e_value = report.sequential_e_value;
    st.threshold = spec.alpha_e_threshold;
    st.pre_registered_alpha = spec.pre_registered_alpha;
    st.passed = report.e_value_passed;
    st.n_trials = report.n_trials;
    st.discordant_wins = report.discordant_wins;
    st.discordant_losses = report.discordant_losses;
    st.verdict = cyber::rd::campaign_verdict_name(report.verdict);
    return st;
}

std::string compute_spec_sha256(const ExperimentSpec& spec) {
    return canonical_sha256(spec_to_value(spec, false));
}

bool seal_spec(ExperimentSpec& spec) {
    spec.spec_sha256 = compute_spec_sha256(spec);
    return !spec.spec_sha256.empty();
}

bool verify_spec(const ExperimentSpec& spec, std::string* reason) {
    if (spec.spec_sha256.empty()) {
        if (reason != nullptr) *reason = "NODATA:spec-sha-absent";
        return false;
    }
    if (spec.campaign_id.empty() || spec.hypothesis_id.empty() ||
        spec.matched_control_id.empty()) {
        if (reason != nullptr) *reason = "NODATA:spec-design-incomplete";
        return false;
    }
    if (spec.matched_control_id == spec.knob_name) {
        if (reason != nullptr) *reason = "NODATA:matched-control-equals-treatment";
        return false;
    }
    const std::string actual = compute_spec_sha256(spec);
    if (actual != spec.spec_sha256) {
        if (reason != nullptr) *reason = "RED:spec-hash-mismatch";
        return false;
    }
    return true;
}

std::string serialize_spec_json(const ExperimentSpec& spec) {
    return canonical_json(spec_to_value(spec, true)) + "\n";
}

bool parse_spec_json(const std::string& json_text, ExperimentSpec& out,
                     std::string* err) {
    const json::ParseResult pr = json::parse(json_text);
    if (!pr.ok) {
        if (err != nullptr) *err = std::string("NODATA:json-malformed:") +
                                   json::parse_error_name(pr.error);
        return false;
    }
    const json::Value& obj = pr.value;
    if (obj.kind != json::Value::Kind::Object) {
        if (err != nullptr) *err = "NODATA:json-not-object";
        return false;
    }
    ExperimentSpec s;
    std::string schema;
    if (!get_string(obj, "schema", &schema, err) || schema != kSpecSchema) {
        if (err != nullptr) *err = "NODATA:spec-schema-mismatch";
        return false;
    }
    if (!get_string(obj, "campaign_id", &s.campaign_id, err) ||
        !get_string(obj, "hypothesis_id", &s.hypothesis_id, err) ||
        !get_string(obj, "knob_name", &s.knob_name, err) ||
        !get_string(obj, "matched_control_id", &s.matched_control_id, err) ||
        !get_double_str(obj, "min_lift_pp", &s.min_lift_pp, err) ||
        !get_double_str(obj, "kill_line_pp", &s.kill_line_pp, err) ||
        !get_double_str(obj, "alpha_e_threshold", &s.alpha_e_threshold, err) ||
        !get_double_str(obj, "pre_registered_alpha", &s.pre_registered_alpha, err) ||
        !get_u32(obj, "min_trials", &s.min_trials, err) ||
        !get_u32(obj, "max_truncated", &s.max_truncated, err) ||
        !get_u32(obj, "max_horizon_rounds", &s.max_horizon_rounds, err) ||
        !get_u32(obj, "trials_per_cycle", &s.trials_per_cycle, err) ||
        !get_u32(obj, "context_window", &s.context_window, err) ||
        !get_u64(obj, "token_budget", &s.token_budget, err) ||
        !get_u64(obj, "base_seed", &s.base_seed, err) ||
        !get_string(obj, "kill_line", &s.kill_line, err) ||
        !get_string(obj, "retire_condition", &s.retire_condition, err) ||
        !get_strings_checked(obj, "corpus_paths", &s.corpus_paths, err) ||
        !get_strings_checked(obj, "symbols", &s.symbols, err) ||
        !get_string(obj, "corpus_snapshot_sha256", &s.corpus_snapshot_sha256, err) ||
        !get_string(obj, "spec_sha256", &s.spec_sha256, err)) {
        return false;
    }
    std::string reason;
    if (!verify_spec(s, &reason)) {
        if (err != nullptr) *err = reason;
        return false;
    }
    out = std::move(s);
    return true;
}

bool build_corpus_snapshot(const std::string& repo_root,
                           const std::vector<std::string>& paths,
                           const std::vector<std::string>& symbols,
                           CorpusSnapshot* out,
                           std::string* err) {
    if (paths.empty()) {
        if (err != nullptr) *err = "NODATA:corpus-empty";
        return false;
    }
    CorpusSnapshot snap;
    snap.symbols = symbols;
    const fs::path root(repo_root);
    for (const auto& rel : paths) {
        const fs::path p = root / rel;
        std::string data;
        if (!read_file_text(p, &data)) {
            if (err != nullptr) *err = "NODATA:corpus-file-unreadable:" + rel;
            return false;
        }
        CorpusFile f;
        f.path = rel;
        f.sha256 = core::sha256_hex(data);
        f.bytes = static_cast<std::uint64_t>(data.size());
        f.lines = static_cast<std::uint64_t>(
            std::count(data.begin(), data.end(), '\n'));
        f.pragma_once = data.find("#pragma once") != std::string::npos;
        for (const auto& sym : symbols) {
            if (data.find(sym) != std::string::npos) f.symbols_present.push_back(sym);
        }
        snap.files.push_back(std::move(f));
    }
    json::Value body = corpus_to_value(snap, false);
    snap.payload_sha256 = canonical_sha256(body);
    *out = std::move(snap);
    return true;
}

bool verify_corpus_against_disk(const std::string& repo_root,
                                const CorpusSnapshot& snap,
                                std::string* err) {
    CorpusSnapshot fresh;
    std::vector<std::string> paths;
    paths.reserve(snap.files.size());
    for (const auto& f : snap.files) paths.push_back(f.path);
    if (!build_corpus_snapshot(repo_root, paths, snap.symbols, &fresh, err)) return false;
    if (fresh.files.size() != snap.files.size()) {
        if (err != nullptr) *err = "RED:corpus-drift:file-count";
        return false;
    }
    for (std::size_t i = 0; i < snap.files.size(); ++i) {
        const auto& a = snap.files[i];
        const auto& b = fresh.files[i];
        if (a.path != b.path || a.sha256 != b.sha256 || a.bytes != b.bytes ||
            a.lines != b.lines || a.pragma_once != b.pragma_once ||
            a.symbols_present != b.symbols_present) {
            if (err != nullptr) *err = "RED:corpus-drift:" + a.path;
            return false;
        }
    }
    return true;
}

std::string serialize_corpus_snapshot_json(const CorpusSnapshot& snap) {
    return canonical_json(corpus_to_value(snap, true)) + "\n";
}

bool parse_corpus_snapshot_json(const std::string& json_text, CorpusSnapshot& out,
                                std::string* err) {
    const json::ParseResult pr = json::parse(json_text);
    if (!pr.ok) {
        if (err != nullptr) *err = std::string("NODATA:json-malformed:") +
                                   json::parse_error_name(pr.error);
        return false;
    }
    const json::Value& obj = pr.value;
    if (obj.kind != json::Value::Kind::Object) {
        if (err != nullptr) *err = "NODATA:json-not-object";
        return false;
    }
    std::string reason;
    if (!verify_sealed_object(obj, &reason)) {
        if (err != nullptr) *err = reason;
        return false;
    }
    CorpusSnapshot snap;
    std::string schema;
    if (!get_string(obj, "schema", &schema, err) || schema != kCorpusSchema) {
        if (err != nullptr) *err = "NODATA:corpus-schema-mismatch";
        return false;
    }
    if (!get_strings_checked(obj, "symbols", &snap.symbols, err)) return false;
    const json::Value* files = obj.find("files");
    if (files == nullptr || files->kind != json::Value::Kind::Array) {
        if (err != nullptr) *err = "NODATA:corpus-files-missing";
        return false;
    }
    for (const auto& fv : files->items) {
        if (fv.kind != json::Value::Kind::Object) {
            if (err != nullptr) *err = "NODATA:corpus-file-malformed";
            return false;
        }
        CorpusFile f;
        if (!get_string(fv, "path", &f.path, err) ||
            !get_string(fv, "sha256", &f.sha256, err) ||
            !get_u64(fv, "bytes", &f.bytes, err) ||
            !get_u64(fv, "lines", &f.lines, err) ||
            !get_bool(fv, "pragma_once", &f.pragma_once, err) ||
            !get_strings_checked(fv, "symbols_present", &f.symbols_present, err)) {
            return false;
        }
        snap.files.push_back(std::move(f));
    }
    if (!get_string(obj, "payload_sha256", &snap.payload_sha256, err)) return false;
    out = std::move(snap);
    return true;
}

bool generate_tasks(const ExperimentSpec& spec,
                    const CorpusSnapshot& snap,
                    std::vector<TrialTask>* out,
                    std::string* err) {
    if (snap.files.empty()) {
        if (err != nullptr) *err = "NODATA:corpus-empty";
        return false;
    }
    if (spec.trials_per_cycle == 0 || spec.max_horizon_rounds == 0) {
        if (err != nullptr) *err = "NODATA:task-plan-empty";
        return false;
    }
    const std::uint64_t total = static_cast<std::uint64_t>(spec.trials_per_cycle) *
                                static_cast<std::uint64_t>(spec.max_horizon_rounds);
    if (total == 0 || total > 100000) {
        if (err != nullptr) *err = "NODATA:task-plan-size-invalid";
        return false;
    }
    std::vector<TrialTask> tasks;
    tasks.reserve(static_cast<std::size_t>(total));
    for (std::uint64_t i = 0; i < total; ++i) {
        const std::uint64_t seed = spec.base_seed + i * 37ULL;
        Rng rng(seed);
        const std::string family = kFamilies[static_cast<std::size_t>(i % kFamilies.size())];
        const std::size_t file_idx =
            static_cast<std::size_t>(rng.next() % snap.files.size());
        const CorpusFile& file = snap.files[file_idx];
        TrialTask t;
        char idbuf[32];
        std::snprintf(idbuf, sizeof idbuf, "%s-t%04llu", spec.campaign_id.c_str(),
                      static_cast<unsigned long long>(i));
        t.task_id = idbuf;
        t.family = family;
        t.seed = seed;
        if (family == "file_hash") {
            t.key = "sha256:" + file.path;
            t.expected_value = file.sha256;
        } else if (family == "line_count") {
            t.key = "lines:" + file.path;
            t.expected_value = std::to_string(file.lines);
        } else if (family == "byte_size") {
            t.key = "bytes:" + file.path;
            t.expected_value = std::to_string(file.bytes);
        } else if (family == "pragma_once") {
            t.key = "pragma_once:" + file.path;
            t.expected_value = file.pragma_once ? "yes" : "no";
        } else {
            if (snap.symbols.empty()) {
                if (err != nullptr) *err = "NODATA:symbol-universe-empty";
                return false;
            }
            const std::string sym =
                snap.symbols[static_cast<std::size_t>(rng.next() % snap.symbols.size())];
            t.key = "symbol:" + file.path + ":" + sym;
            t.expected_value = has_symbol(file, sym) ? "present" : "absent";
        }
        t.introduced_at = 2U + static_cast<std::uint32_t>(rng.next() % 5U);
        const bool delayed = (i % 7ULL) != 0ULL;
        std::uint32_t delay = 0;
        if (delayed) {
            delay = spec.context_window + 2U +
                    static_cast<std::uint32_t>(rng.next() % 8U);
        } else {
            const std::uint32_t span =
                spec.context_window > 2U ? spec.context_window - 2U : 1U;
            delay = 1U + static_cast<std::uint32_t>(rng.next() % span);
        }
        t.queried_at = t.introduced_at + delay;
        t.delayed = (t.queried_at - t.introduced_at) > spec.context_window;
        if (t.delayed != delayed) {
            if (err != nullptr) *err = "NODATA:task-delay-inconsistent";
            return false;
        }
        tasks.push_back(std::move(t));
    }
    *out = std::move(tasks);
    return true;
}

bool execute_trial(const TrialTask& task,
                   std::uint32_t context_window,
                   bool null_control,
                   TrialRecord* out,
                   std::string* err) {
    if (task.expected_value.empty()) {
        if (err != nullptr) *err = "NODATA:trial-expected-empty:" + task.task_id;
        return false;
    }
    if (context_window == 0) {
        if (err != nullptr) *err = "NODATA:context-window-zero";
        return false;
    }
    horizon::LongHorizonLedger ledger;
    Rng filler_rng(task.seed ^ 0x5deece66dULL);
    std::deque<std::pair<std::string, std::string>> window;
    std::string lerr;
    for (std::uint32_t t = 0; t <= task.queried_at; ++t) {
        const bool target = (t == task.introduced_at);
        const std::string key =
            target ? task.key : ("stream:" + task.task_id + ":" + std::to_string(t));
        const std::string value =
            target ? task.expected_value
                   : ("f" + std::to_string(filler_rng.next() % 1000003ULL));
        horizon::EpochCheckpoint ep;
        ep.epoch_id = task.task_id + ":turn:" + std::to_string(t);
        ep.branch_id = "main";
        ep.kv_prefix_hash = task.task_id;
        ep.verified_invariants.push_back(key + "=" + value);
        ep.tokens_spent = 1;
        ep.tokens_budget = 1000000;
        if (!ledger.commit_epoch(std::move(ep), &lerr)) {
            if (err != nullptr) *err = "RED:trial-ledger-commit-failed:" + lerr;
            return false;
        }
        if (!null_control) {
            window.emplace_back(key, value);
            while (window.size() > context_window) window.pop_front();
        }
    }

    const auto ledger_lookup = [&ledger](const std::string& key) {
        const std::string prefix = key + "=";
        const auto& epochs = ledger.epochs();
        for (auto it = epochs.rbegin(); it != epochs.rend(); ++it) {
            for (auto iv = it->verified_invariants.rbegin();
                 iv != it->verified_invariants.rend(); ++iv) {
                if (iv->rfind(prefix, 0) == 0) return iv->substr(prefix.size());
            }
        }
        return std::string();
    };
    const auto window_lookup = [&window](const std::string& key) {
        for (auto it = window.rbegin(); it != window.rend(); ++it) {
            if (it->first == key) return it->second;
        }
        return std::string();
    };

    TrialRecord rec;
    rec.task_id = task.task_id;
    rec.family = task.family;
    rec.key = task.key;
    rec.expected_value = task.expected_value;
    rec.introduced_at = task.introduced_at;
    rec.queried_at = task.queried_at;
    rec.delayed = task.delayed;
    rec.seed = task.seed;
    rec.on_answer = ledger_lookup(task.key);
    rec.off_answer = null_control ? rec.on_answer : window_lookup(task.key);
    rec.on_pass = !task.expected_value.empty() && rec.on_answer == task.expected_value;
    rec.off_pass = !task.expected_value.empty() && rec.off_answer == task.expected_value;
    rec.truncated = false;
    rec.tokens = 8ULL + static_cast<std::uint64_t>(task.queried_at + 1U) * 4ULL +
                 static_cast<std::uint64_t>(task.expected_value.size());
    rec.receipt_sha256 = compute_trial_sha(rec);
    *out = std::move(rec);
    return true;
}

bool verify_trial_record(const TrialTask& task,
                         const TrialRecord& rec,
                         const CorpusSnapshot& snap,
                         std::uint32_t context_window,
                         bool null_control,
                         std::string* reason) {
    auto fail = [reason](std::string r) {
        if (reason != nullptr) *reason = std::move(r);
        return false;
    };
    if (rec.task_id != task.task_id || rec.family != task.family ||
        rec.key != task.key || rec.seed != task.seed ||
        rec.introduced_at != task.introduced_at || rec.queried_at != task.queried_at) {
        return fail("RED:trial-verifier-task-mismatch:" + task.task_id);
    }
    const std::string expected = expected_from_snapshot(snap, task.family, task.key);
    if (expected.empty() || expected != task.expected_value ||
        rec.expected_value != expected) {
        return fail("RED:trial-verifier-expected-mismatch:" + task.task_id);
    }
    const bool delayed = (task.queried_at - task.introduced_at) > context_window;
    if (delayed != task.delayed || rec.delayed != delayed) {
        return fail("RED:trial-verifier-delay-mismatch:" + task.task_id);
    }
    const bool recomputed_on_pass = (rec.on_answer == expected);
    const bool recomputed_off_pass = (rec.off_answer == expected);
    if (!recomputed_on_pass) {
        return fail("RED:trial-verifier-on-arm-failed:" + task.task_id);
    }
    if (null_control) {
        if (rec.off_answer != rec.on_answer || recomputed_off_pass != recomputed_on_pass) {
            return fail("RED:trial-verifier-null-control-diverged:" + task.task_id);
        }
    } else if (delayed) {
        if (!rec.off_answer.empty() || recomputed_off_pass) {
            return fail("RED:trial-verifier-off-arm-retained:" + task.task_id);
        }
    } else {
        if (!recomputed_off_pass) {
            return fail("RED:trial-verifier-off-arm-evicted-in-window:" + task.task_id);
        }
    }
    if (rec.on_pass != recomputed_on_pass || rec.off_pass != recomputed_off_pass) {
        return fail("RED:trial-verifier-claim-mismatch:" + task.task_id);
    }
    if (rec.truncated) {
        return fail("RED:trial-verifier-truncated:" + task.task_id);
    }
    if (rec.receipt_sha256 != compute_trial_sha(rec)) {
        return fail("RED:trial-verifier-receipt-sha-mismatch:" + task.task_id);
    }
    return true;
}

std::string serialize_trial_json(const TrialRecord& rec) {
    return canonical_json(trial_to_value(rec, true));
}

bool parse_trial_json(std::string_view line, TrialRecord& out, std::string* err) {
    const json::ParseResult pr = json::parse(line);
    if (!pr.ok) {
        if (err != nullptr) *err = std::string("NODATA:json-malformed:") +
                                   json::parse_error_name(pr.error);
        return false;
    }
    const json::Value& obj = pr.value;
    if (obj.kind != json::Value::Kind::Object) {
        if (err != nullptr) *err = "NODATA:trial-not-object";
        return false;
    }
    TrialRecord rec;
    if (!get_string(obj, "task_id", &rec.task_id, err) ||
        !get_string(obj, "family", &rec.family, err) ||
        !get_string(obj, "key", &rec.key, err) ||
        !get_string(obj, "expected_value", &rec.expected_value, err) ||
        !get_u32(obj, "introduced_at", &rec.introduced_at, err) ||
        !get_u32(obj, "queried_at", &rec.queried_at, err) ||
        !get_bool(obj, "delayed", &rec.delayed, err) ||
        !get_u64(obj, "seed", &rec.seed, err) ||
        !get_string(obj, "on_answer", &rec.on_answer, err) ||
        !get_string(obj, "off_answer", &rec.off_answer, err) ||
        !get_bool(obj, "on_pass", &rec.on_pass, err) ||
        !get_bool(obj, "off_pass", &rec.off_pass, err) ||
        !get_bool(obj, "truncated", &rec.truncated, err) ||
        !get_u64(obj, "tokens", &rec.tokens, err) ||
        !get_string(obj, "receipt_sha256", &rec.receipt_sha256, err)) {
        return false;
    }
    if (rec.receipt_sha256 != compute_trial_sha(rec)) {
        if (err != nullptr) *err = "RED:trial-receipt-sha-mismatch:" + rec.task_id;
        return false;
    }
    out = std::move(rec);
    return true;
}

RightsGateResult gate_export(const std::string& material_id,
                             const std::string& content_sha256,
                             const std::string& provenance_sha256,
                             cyber::export_rights::MaterialRights rights,
                             bool owner_grant,
                             bool attribution_present,
                             std::uint64_t secret_findings,
                             bool export_eligible_claim) {
    export_rights::ExportEvidence e;
    e.repo_uid = "cyber-harness";
    e.material_id = material_id;
    e.rights = rights;
    e.licence = "";
    e.operator_owned = rights == export_rights::MaterialRights::OperatorOwned;
    e.owner_grant = owner_grant;
    e.attribution_present = attribution_present;
    e.content_sha256 = content_sha256;
    e.provenance_sha256 = provenance_sha256;
    e.secret_findings = secret_findings;
    e.export_eligible_claim = export_eligible_claim;
    const export_rights::ExportVerdict v =
        export_rights::decide_export(e, export_rights::ExportPurpose::Export,
                                     export_rights::DestinationRights::Closed);
    return RightsGateResult{v.allowed, v.state};
}

CampaignResult run_autonomous_campaign(const CampaignOptions& options, std::string* err) {
    CampaignResult res;
    res.artifacts_dir = options.dir;
    res.campaign_id = options.spec.campaign_id;
    auto fail = [&](std::string reason) {
        res.ok = false;
        res.status = "failed";
        res.reason = std::move(reason);
        if (err != nullptr) *err = res.reason;
        return res;
    };
    if (options.dir.empty()) return fail("NODATA:campaign-dir-empty");
    if (options.spec.campaign_id.empty()) return fail("NODATA:campaign-id-empty");
    const fs::path dir(options.dir);
    std::error_code ec;
    const bool has_state = fs::exists(dir / "state.json", ec);
    if (!options.resume && has_state) {
        return fail("NODATA:campaign-exists-use-resume-or-fresh-dir");
    }
    if (options.resume && !has_state) {
        return fail("NODATA:campaign-not-found:" + options.dir);
    }
    const ProducerJudgeCheck pj =
        check_producer_judge(options.producer_plane, options.judge_plane);
    if (!pj.ok) return fail(pj.reason);

    ExperimentSpec spec = options.spec;
    CorpusSnapshot snap;
    CampaignState state;
    horizon::LongHorizonLedger ledger;
    std::vector<TrialRecord> trials;
    std::vector<TrialTask> all_tasks;
    const fs::path ledger_path = dir / "ledger.jsonl";
    const fs::path trials_path = dir / "trials.jsonl";

    if (!options.resume) {
        fs::create_directories(dir, ec);
        if (ec) return fail("NODATA:campaign-mkdir-failed:" + ec.message());
        /* Fresh run: freeze corpus snapshot first, then bind its digest into
         * the pre-registered spec before the first cycle runs. */
        snap.symbols = spec.symbols;
        if (!build_corpus_snapshot(options.repo_root, spec.corpus_paths, spec.symbols,
                                   &snap, &res.reason)) {
            return fail(res.reason);
        }
        spec.corpus_snapshot_sha256 = snap.payload_sha256;
        if (!seal_spec(spec)) return fail("NODATA:spec-seal-failed");
        std::string werr;
        if (!write_file_atomic(dir / "corpus_snapshot.json",
                               serialize_corpus_snapshot_json(snap), &werr)) {
            return fail(werr);
        }
        if (!write_file_atomic(dir / "spec.json", serialize_spec_json(spec), &werr)) {
            return fail(werr);
        }
        state.campaign_id = spec.campaign_id;
        state.spec_sha256 = spec.spec_sha256;
        state.status = "created";
        state.tokens_budget = spec.token_budget;
        state.ledger_tip_sha256 = "GENESIS";
        state.trials_sha256 = core::sha256_hex("");
        if (!save_state(dir, state, &res.reason)) return fail(res.reason);
    } else {
        /* Resume: verify every persisted identity/seal before running a node. */
        std::string text;
        if (!read_file_text(dir / "spec.json", &text)) {
            return fail("NODATA:spec-missing");
        }
        std::string perr;
        if (!parse_spec_json(text, spec, &perr)) {
            return fail(perr);
        }
        if (!read_file_text(dir / "corpus_snapshot.json", &text)) {
            return fail("NODATA:corpus-snapshot-missing");
        }
        if (!parse_corpus_snapshot_json(text, snap, &perr)) {
            return fail(perr);
        }
        if (snap.payload_sha256 != spec.corpus_snapshot_sha256) {
            return fail("RED:corpus-snapshot-spec-mismatch");
        }
        if (!verify_corpus_against_disk(options.repo_root, snap, &perr)) {
            return fail(perr);
        }
        if (!load_state(dir, &state, &perr)) return fail(perr);
        if (state.campaign_id != spec.campaign_id ||
            state.spec_sha256 != spec.spec_sha256) {
            return fail("RED:state-spec-identity-mismatch");
        }
        if (is_terminal_status(state.status)) {
            return fail("NODATA:campaign-terminal:" + state.status);
        }
        if (!fs::exists(ledger_path)) {
            return fail("NODATA:ledger-missing");
        }
        if (!ledger.load_jsonl_file(ledger_path.string(), &perr)) {
            return fail("RED:ledger-tamper-or-unreadable:" + perr);
        }
        if (ledger.epochs().size() != state.ledger_epochs) {
            return fail("RED:ledger-epoch-count-mismatch");
        }
        const std::string tip = ledger.epochs().empty()
                                    ? std::string("GENESIS")
                                    : ledger.epochs().back().receipt_sha256;
        if (tip != state.ledger_tip_sha256) {
            return fail("RED:ledger-tip-mismatch");
        }
        std::string trials_sha;
        if (!load_trials(trials_path, &trials, &trials_sha, &perr)) {
            return fail(perr);
        }
        if (trials_sha != state.trials_sha256 ||
            trials.size() != state.trials_count) {
            return fail("RED:trials-checkpoint-tamper");
        }
        if (!generate_tasks(spec, snap, &all_tasks, &perr)) return fail(perr);
        if (trials.size() > all_tasks.size()) {
            return fail("RED:trials-exceed-task-plan");
        }
        for (std::size_t i = 0; i < trials.size(); ++i) {
            if (trials[i].task_id != all_tasks[i].task_id ||
                trials[i].key != all_tasks[i].key ||
                trials[i].expected_value != all_tasks[i].expected_value) {
                return fail("RED:trials-task-plan-mismatch:" + std::to_string(i));
            }
        }
        if (state.tokens_budget != spec.token_budget) {
            return fail("RED:state-budget-mismatch");
        }
    }

    res.spec_sha256 = spec.spec_sha256;
    res.resumed = options.resume;
    if (!generate_tasks(spec, snap, &all_tasks, &res.reason)) {
        return fail(res.reason);
    }
    /* Load existing ledger on fresh run too (empty). */
    std::uint32_t cycles_done_this_process = 0;
    while (true) {
        if (state.cycles_completed >= spec.max_horizon_rounds) {
            state.status = "max-rounds";
            state.last_reason = "NODATA:max-horizon-rounds-reached";
            break;
        }
        if (state.trials_count >= all_tasks.size()) {
            state.status = "max-rounds";
            state.last_reason = "NODATA:task-plan-exhausted";
            break;
        }
        const std::size_t start = static_cast<std::size_t>(state.trials_count);
        const std::size_t batch_n =
            std::min<std::size_t>(spec.trials_per_cycle, all_tasks.size() - start);
        std::vector<TrialTask> batch_tasks(all_tasks.begin() + static_cast<std::ptrdiff_t>(start),
                                           all_tasks.begin() + static_cast<std::ptrdiff_t>(start + batch_n));
        std::uint64_t planned_tokens = 0;
        for (const auto& t : batch_tasks) {
            planned_tokens += 8ULL + static_cast<std::uint64_t>(t.queried_at + 1U) * 4ULL +
                              static_cast<std::uint64_t>(t.expected_value.size());
        }
        if (state.tokens_spent + planned_tokens > spec.token_budget) {
            state.status = "budget-exhausted";
            state.last_reason = "NODATA:budget-exhausted:planned=" +
                                std::to_string(planned_tokens) + ":remaining=" +
                                std::to_string(spec.token_budget > state.tokens_spent
                                                    ? spec.token_budget - state.tokens_spent
                                                    : 0ULL);
            break;
        }
        if (options.cycles_this_process > 0 &&
            cycles_done_this_process >= options.cycles_this_process) {
            state.status = "paused:cycle-limit";
            state.last_reason = "NODATA:cycle-limit-reached:resume-required";
            break;
        }
        const std::uint32_t cycle = state.cycles_completed + 1;
        const fs::path cycle_dir = dir / "cycles" / cycle_dir_name(cycle);
        fs::create_directories(cycle_dir, ec);
        if (ec) return fail("NODATA:cycle-dir-failed:" + ec.message());

        /* -------- Planner artifact -------- */
        const horizon::CarryoverPack carryover =
            ledger.compile_epoch_carryover("main", 8192);
        json::Value plan = jobj();
        put(plan, "schema", jstr("cyber.plan41.autonomous_rd.planner.v1"));
        put(plan, "campaign_id", jstr(spec.campaign_id));
        put(plan, "cycle", jint(cycle));
        put(plan, "spec_sha256", jstr(spec.spec_sha256));
        put(plan, "hypothesis_id", jstr(spec.hypothesis_id));
        put(plan, "knob_name", jstr(spec.knob_name));
        put(plan, "matched_control_id", jstr(spec.matched_control_id));
        put(plan, "null_control", jbool(options.null_control));
        put(plan, "ledger_pre_epochs", jint(state.ledger_epochs));
        put(plan, "ledger_pre_tip_sha256", jstr(state.ledger_tip_sha256));
        put(plan, "carryover_invariants_kept", jint(carryover.invariants_kept));
        put(plan, "carryover_invariants_total", jint(carryover.invariants_total));
        put(plan, "carryover_dead_ends_kept", jint(carryover.dead_ends_kept));
        put(plan, "tokens_spent_before", jint(state.tokens_spent));
        put(plan, "tokens_budget", jint(spec.token_budget));
        put(plan, "planned_tokens", jint(planned_tokens));
        json::Value ids = jarr();
        for (const auto& t : batch_tasks) push(ids, jstr(t.task_id));
        put(plan, "planned_task_ids", std::move(ids));
        std::string plan_sha;
        if (!write_sealed_json(cycle_dir / "planner.json", std::move(plan), &plan_sha,
                               &res.reason)) {
            return fail(res.reason);
        }

        /* -------- Executor artifact -------- */
        std::vector<TrialRecord> batch_records;
        batch_records.reserve(batch_tasks.size());
        std::uint64_t cycle_tokens = 0;
        for (const auto& task : batch_tasks) {
            TrialRecord rec;
            if (!execute_trial(task, spec.context_window, options.null_control, &rec,
                               &res.reason)) {
                return fail(res.reason);
            }
            cycle_tokens += rec.tokens;
            batch_records.push_back(std::move(rec));
        }
        json::Value exec = jobj();
        put(exec, "schema", jstr("cyber.plan41.autonomous_rd.executor.v1"));
        put(exec, "campaign_id", jstr(spec.campaign_id));
        put(exec, "cycle", jint(cycle));
        put(exec, "cycle_trials", jint(batch_records.size()));
        put(exec, "cycle_tokens", jint(cycle_tokens));
        json::Value recs = jarr();
        for (const auto& r : batch_records) push(recs, trial_to_value(r, true));
        put(exec, "trials", std::move(recs));
        std::string exec_sha;
        if (!write_sealed_json(cycle_dir / "executor.json", std::move(exec), &exec_sha,
                               &res.reason)) {
            return fail(res.reason);
        }

        std::vector<TrialRecord> all_trials = trials;
        all_trials.insert(all_trials.end(), batch_records.begin(), batch_records.end());

        /* -------- Verifier artifact (independent of executor) -------- */
        bool all_ok = true;
        std::string verifier_fail;
        for (std::size_t i = 0; i < batch_records.size(); ++i) {
            std::string vreason;
            if (!verify_trial_record(batch_tasks[i], batch_records[i], snap,
                                     spec.context_window, options.null_control,
                                     &vreason)) {
                all_ok = false;
                verifier_fail = vreason;
                break;
            }
        }
        if (!all_ok) return fail(verifier_fail);
        const std::string pre_tip = ledger.epochs().empty()
                                        ? std::string("GENESIS")
                                        : ledger.epochs().back().receipt_sha256;
        if (pre_tip != state.ledger_tip_sha256 ||
            ledger.epochs().size() != state.ledger_epochs) {
            return fail("RED:ledger-pre-tip-mismatch");
        }
        cyber::rd::PreRegisteredHypothesis hyp;
        hyp.id = spec.hypothesis_id;
        hyp.knob_name = spec.knob_name;
        hyp.matched_control = spec.matched_control_id;
        hyp.min_lift_pp = spec.min_lift_pp;
        hyp.kill_line_pp = spec.kill_line_pp;
        hyp.min_trials = spec.min_trials;
        hyp.alpha_e_threshold = spec.alpha_e_threshold;
        hyp.max_truncated = spec.max_truncated;
        std::vector<cyber::rd::TrialObservation> observations;
        observations.reserve(all_trials.size());
        for (const auto& r : all_trials) {
            cyber::rd::TrialObservation o;
            o.family = r.family;
            o.task_id = r.task_id;
            o.on_pass = r.on_pass;
            o.off_pass = r.off_pass;
            o.latency_on_ms = 0.0;
            o.latency_off_ms = 0.0;
            o.truncated = r.truncated;
            o.receipt_sha256 = r.receipt_sha256;
            observations.push_back(std::move(o));
        }
        const cyber::rd::CampaignReport report =
            cyber::rd::evaluate_campaign(hyp, observations);
        const LoopVerdict lv = map_campaign_verdict(report.verdict);
        const std::string verdict_name = cyber::rd::campaign_verdict_name(report.verdict);

        /* Strict experiment receipt self-judge probe: producer==judge must be
         * rejected by the shared validator before any adoption. */
        cyber::experiment::ExperimentReceipt probe;
        probe.experiment_id = spec.campaign_id + ":self-judge-probe";
        probe.hypothesis = spec.hypothesis_id;
        probe.metric = "delayed_recall_lift_pp";
        probe.direction = "maximize";
        probe.decision_rule = "PROMOTE iff lift/e-value/veto gates pass";
        probe.baseline_id = spec.matched_control_id;
        probe.seeds = {spec.base_seed, spec.base_seed + 1};
        probe.producer_plane = options.producer_plane;
        probe.judge_plane = options.producer_plane;
        probe.code_sha256 = core::sha256_hex("cyber-plan41-autonomous-rd");
        probe.config_sha256 = spec.spec_sha256;
        probe.model_sha256 = "NODATA:no-live-model";
        probe.harness_sha256 = core::sha256_hex("cyber-harness-plan41-autonomous-rd");
        probe.training_cutoff = "NODATA:no-live-model";
        probe.contamination_probe = "NODATA:no-live-model";
        probe.proof_level = "N0_SCHEMA_ONLY";
        probe.surface_a_accepted = true;
        probe.surface_b_bound = true;
        probe.surface_c_hidden_tests_passed = false;
        probe.correction_tag = "NONE";
        const auto probe_val =
            cyber::experiment::validate_experiment_receipt_strict(probe);
        const std::string self_judge_reason =
            probe_val.reason.find("producer-is-judge") != std::string::npos
                ? probe_val.reason
                : std::string("RED:probe-missing-self-judge-rejection");
        if (self_judge_reason.find("producer-is-judge") == std::string::npos) {
            return fail("RED:self-judge-probe-failed:" + probe_val.reason);
        }

        json::Value ver = jobj();
        put(ver, "schema", jstr("cyber.plan41.autonomous_rd.verifier.v1"));
        put(ver, "campaign_id", jstr(spec.campaign_id));
        put(ver, "cycle", jint(cycle));
        put(ver, "spec_sha256", jstr(spec.spec_sha256));
        put(ver, "producer_plane", jstr(options.producer_plane));
        put(ver, "judge_plane", jstr(options.judge_plane));
        put(ver, "producer_judge_ok", jbool(pj.ok));
        put(ver, "producer_judge_reason", jstr(pj.reason));
        put(ver, "self_judge_probe_reason", jstr(self_judge_reason));
        put(ver, "status", jstr("PASS"));
        put(ver, "n_cycle_trials", jint(batch_records.size()));
        put(ver, "n_total_trials", jint(report.n_trials));
        put(ver, "min_trials", jint(spec.min_trials));
        put(ver, "raw_verdict", jstr(verdict_name));
        put(ver, "plan41_verdict", jstr(loop_verdict_name(lv)));
        put(ver, "reason", jstr(report.reason));
        put(ver, "on_rate", jstr(fmt_fixed6(report.on_rate)));
        put(ver, "off_rate", jstr(fmt_fixed6(report.off_rate)));
        put(ver, "lift_pp", jstr(fmt_fixed6(report.lift_pp)));
        put(ver, "e_value", jstr(fmt_fixed6(report.sequential_e_value)));
        put(ver, "e_value_passed", jbool(report.e_value_passed));
        put(ver, "discordant_wins", jint(report.discordant_wins));
        put(ver, "discordant_losses", jint(report.discordant_losses));
        put(ver, "n_truncated", jint(report.n_truncated));
        put(ver, "n_invalid_sha", jint(report.n_invalid_sha));
        put(ver, "ledger_pre_epochs", jint(state.ledger_epochs));
        put(ver, "ledger_pre_tip_sha256", jstr(state.ledger_tip_sha256));
        json::Value fams = jarr();
        for (const auto& f : report.families) {
            json::Value fo = jobj();
            put(fo, "family", jstr(f.family));
            put(fo, "n", jint(f.n));
            put(fo, "on_pass", jint(f.on_pass));
            put(fo, "off_pass", jint(f.off_pass));
            put(fo, "delta_pp", jstr(fmt_fixed6(f.delta_pp)));
            put(fo, "regressed_below_kill_line", jbool(f.regressed_below_kill_line));
            push(fams, std::move(fo));
        }
        put(ver, "families", std::move(fams));
        json::Value checks = jarr();
        push(checks, jstr("PASS:trial-outcomes-recomputed-from-corpus-snapshot"));
        push(checks, jstr("PASS:producer!=judge"));
        push(checks, jstr("PASS:self-judge-probe-red"));
        push(checks, jstr("PASS:sequential-e-value-recomputed"));
        put(ver, "checks", std::move(checks));
        std::string ver_sha;
        if (!write_sealed_json(cycle_dir / "verifier.json", std::move(ver), &ver_sha,
                               &res.reason)) {
            return fail(res.reason);
        }

        /* -------- Memory artifact: commit one sealed ledger epoch -------- */
        const std::uint64_t new_tokens = state.tokens_spent + cycle_tokens;
        horizon::EpochCheckpoint ep;
        ep.epoch_id = spec.campaign_id + ":cycle-" + std::to_string(cycle);
        ep.branch_id = "main";
        ep.kv_prefix_hash = ver_sha;
        std::set<std::string> seen_inv;
        auto add_inv = [&ep, &seen_inv](const std::string& s) {
            if (seen_inv.insert(s).second) ep.verified_invariants.push_back(s);
        };
        add_inv("campaign:spec_sha=" + spec.spec_sha256);
        add_inv("campaign:context_window=" + std::to_string(spec.context_window));
        add_inv("campaign:producer!=judge");
        add_inv("cycle:" + std::to_string(cycle) + ":verifier=PASS");
        add_inv("cycle:" + std::to_string(cycle) + ":verdict=" + verdict_name);
        for (const auto& r : batch_records) {
            add_inv("fact:" + r.key + "=" + r.expected_value);
        }
        if (lv == LoopVerdict::Adopt) {
            add_inv("hypothesis:" + spec.hypothesis_id + ":adopted");
        } else if (lv == LoopVerdict::RetireKill) {
            ep.falsified_dead_ends.push_back("hypothesis:" + spec.hypothesis_id +
                                             ":no-lift:null-control-or-falsified");
        }
        if (lv == LoopVerdict::Continue) {
            ep.open_obligations.push_back("obligation:" + spec.campaign_id +
                                          ":gather-evidence-cycle-" +
                                          std::to_string(cycle + 1));
            ep.active_hypotheses.push_back("hypothesis:" + spec.hypothesis_id +
                                           ":awaiting-evidence");
        } else if (lv == LoopVerdict::Adopt) {
            ep.open_obligations.push_back(
                "obligation:live-model-and-multi-host-replication-not-measured");
        }
        ep.tokens_spent = new_tokens;
        ep.tokens_budget = spec.token_budget;
        std::string lerr;
        if (!ledger.commit_epoch(std::move(ep), &lerr)) {
            return fail("RED:ledger-commit-failed:" + lerr);
        }
        const std::string cycle_epoch_sha = ledger.epochs().back().receipt_sha256;
        bool pruned = state.branch_pruned;
        if (lv == LoopVerdict::RetireKill && !pruned) {
            if (!ledger.prune_falsified_branch(
                    "main", "hypothesis falsified: " + report.reason, &lerr)) {
                return fail("RED:ledger-prune-failed:" + lerr);
            }
            pruned = true;
        }
        if (!ledger.save_jsonl(ledger_path.string(), &lerr)) {
            return fail("RED:ledger-save-failed:" + lerr);
        }
        const std::string ledger_bytes_sha = [&]() {
            std::string bytes;
            if (!read_file_text(ledger_path, &bytes)) return std::string();
            return core::sha256_hex(bytes);
        }();
        const std::string tip_sha = ledger.epochs().back().receipt_sha256;
        const std::uint64_t ledger_epochs = ledger.epochs().size();

        json::Value mem = jobj();
        put(mem, "schema", jstr("cyber.plan41.autonomous_rd.memory.v1"));
        put(mem, "campaign_id", jstr(spec.campaign_id));
        put(mem, "cycle", jint(cycle));
        put(mem, "epoch_id", jstr(spec.campaign_id + ":cycle-" + std::to_string(cycle)));
        put(mem, "epoch_receipt_sha256", jstr(cycle_epoch_sha));
        put(mem, "ledger_tip_sha256", jstr(tip_sha));
        put(mem, "ledger_epochs", jint(ledger_epochs));
        put(mem, "ledger_file_sha256", jstr(ledger_bytes_sha));
        put(mem, "tokens_spent", jint(new_tokens));
        put(mem, "tokens_budget", jint(spec.token_budget));
        put(mem, "branch_pruned", jbool(pruned));
        put(mem, "prune_reason", jstr(pruned && lv == LoopVerdict::RetireKill
                                          ? "hypothesis falsified: " + report.reason
                                          : std::string()));
        std::string mem_sha;
        if (!write_sealed_json(cycle_dir / "memory.json", std::move(mem), &mem_sha,
                               &res.reason)) {
            return fail(res.reason);
        }
        std::string manifest_state;
        if (!build_export_manifest_for_cycle(cycle_dir, spec.campaign_id,
                                             spec.spec_sha256, &manifest_state,
                                             &res.reason)) {
            return fail(res.reason);
        }

        /* -------- checkpoint: append trials, update state -------- */
        std::string trials_sha;
        if (!write_trials(trials_path, all_trials, &trials_sha, &res.reason)) {
            return fail(res.reason);
        }
        trials = all_trials;
        state.cycles_completed = cycle;
        state.trials_count = trials.size();
        state.tokens_spent = new_tokens;
        state.tokens_budget = spec.token_budget;
        state.ledger_epochs = ledger_epochs;
        state.ledger_tip_sha256 = tip_sha;
        state.trials_sha256 = trials_sha;
        state.last_verdict = verdict_name;
        state.plan41_verdict = loop_verdict_name(lv);
        state.last_reason = report.reason;
        state.branch_pruned = pruned;

        ++cycles_done_this_process;
        CycleSummary cs;
        cs.cycle = cycle;
        cs.verdict = verdict_name;
        cs.plan41_verdict = loop_verdict_name(lv);
        cs.e_value = report.sequential_e_value;
        cs.lift_pp = report.lift_pp;
        cs.n_trials = report.n_trials;
        cs.cycle_trials = static_cast<std::uint32_t>(batch_records.size());
        cs.tokens_total = new_tokens;
        cs.epoch_id = spec.campaign_id + ":cycle-" + std::to_string(cycle);
        cs.epoch_receipt_sha256 = cycle_epoch_sha;
        cs.verifier_payload_sha256 = ver_sha;
        res.cycles.push_back(cs);

        if (lv == LoopVerdict::Adopt) {
            state.status = "promoted";
            state.last_reason = report.reason;
            if (!save_state(dir, state, &res.reason)) return fail(res.reason);
            break;
        }
        if (lv == LoopVerdict::RetireKill) {
            state.status = "retired";
            state.last_reason = "retired:" + report.reason;
            if (!save_state(dir, state, &res.reason)) return fail(res.reason);
            break;
        }
        if (lv == LoopVerdict::InvalidDesign) {
            state.status = "failed:invalid-design";
            save_state(dir, state, nullptr);
            return fail("RED:invalid-design:" + report.reason);
        }
        if (lv == LoopVerdict::NoDataInsufficientData) {
            state.status = "nodata:insufficient-data";
            state.last_reason = "NODATA:insufficient-data:" + report.reason;
            if (!save_state(dir, state, &res.reason)) return fail(res.reason);
            break;
        }
        /* Continue */
        if (new_tokens >= spec.token_budget) {
            state.status = "budget-exhausted";
            state.last_reason = "NODATA:budget-exhausted:after-cycle";
            if (!save_state(dir, state, &res.reason)) return fail(res.reason);
            break;
        }
        if (cycle >= spec.max_horizon_rounds) {
            state.status = "max-rounds";
            state.last_reason = "NODATA:max-horizon-rounds-reached";
            if (!save_state(dir, state, &res.reason)) return fail(res.reason);
            break;
        }
        if (options.cycles_this_process > 0 &&
            cycles_done_this_process >= options.cycles_this_process) {
            state.status = "paused:cycle-limit";
            state.last_reason = "NODATA:cycle-limit-reached:resume-required";
            if (!save_state(dir, state, &res.reason)) return fail(res.reason);
            break;
        }
        state.status = "running";
        if (!save_state(dir, state, &res.reason)) return fail(res.reason);
    }

    /* Ensure terminal status was persisted if loop exited via top check. */
    if (state.status == "created" || state.status == "running") {
        state.status = "max-rounds";
        state.last_reason = "NODATA:no-progress";
    }
    if (!save_state(dir, state, &res.reason)) return fail(res.reason);

    res.status = state.status;
    res.reason = state.last_reason;
    res.ledger_tip_sha256 = state.ledger_tip_sha256;
    res.ledger_epochs = state.ledger_epochs;
    res.trials_sha256 = state.trials_sha256;
    res.tokens_spent = state.tokens_spent;
    res.tokens_budget = state.tokens_budget;
    res.n_trials = static_cast<std::uint32_t>(state.trials_count);
    res.cycles_completed = state.cycles_completed;
    res.verdict = state.last_verdict;
    res.plan41_verdict = state.plan41_verdict;
    if (!res.cycles.empty()) {
        res.e_value = res.cycles.back().e_value;
        res.lift_pp = res.cycles.back().lift_pp;
    }
    res.ok = state.status == "promoted" || state.status == "retired" ||
             state.status == "budget-exhausted" || state.status == "max-rounds" ||
             state.status == "paused:cycle-limit";

    json::Value out = jobj();
    put(out, "schema", jstr("cyber.plan41.autonomous_rd.result.v1"));
    put(out, "campaign_id", jstr(res.campaign_id));
    put(out, "ok", jbool(res.ok));
    put(out, "status", jstr(res.status));
    put(out, "reason", jstr(res.reason));
    put(out, "spec_sha256", jstr(res.spec_sha256));
    put(out, "resumed", jbool(res.resumed));
    put(out, "verdict", jstr(res.verdict));
    put(out, "plan41_verdict", jstr(res.plan41_verdict));
    put(out, "e_value", jstr(fmt_fixed6(res.e_value)));
    put(out, "lift_pp", jstr(fmt_fixed6(res.lift_pp)));
    put(out, "n_trials", jint(res.n_trials));
    put(out, "cycles_completed", jint(res.cycles_completed));
    put(out, "tokens_spent", jint(res.tokens_spent));
    put(out, "tokens_budget", jint(res.tokens_budget));
    put(out, "ledger_tip_sha256", jstr(res.ledger_tip_sha256));
    put(out, "ledger_epochs", jint(res.ledger_epochs));
    put(out, "trials_sha256", jstr(res.trials_sha256));
    std::string dummy_err;
    if (!write_sealed_json(dir / "result.json", std::move(out), nullptr, &dummy_err)) {
        if (err != nullptr) *err = dummy_err;
    }
    return res;
}

std::string campaign_result_json(const CampaignResult& r) {
    json::Value out = jobj();
    put(out, "campaign_id", jstr(r.campaign_id));
    put(out, "ok", jbool(r.ok));
    put(out, "status", jstr(r.status));
    put(out, "reason", jstr(r.reason));
    put(out, "spec_sha256", jstr(r.spec_sha256));
    put(out, "resumed", jbool(r.resumed));
    put(out, "verdict", jstr(r.verdict));
    put(out, "plan41_verdict", jstr(r.plan41_verdict));
    put(out, "e_value", jstr(fmt_fixed6(r.e_value)));
    put(out, "lift_pp", jstr(fmt_fixed6(r.lift_pp)));
    put(out, "n_trials", jint(r.n_trials));
    put(out, "cycles_completed", jint(r.cycles_completed));
    put(out, "tokens_spent", jint(r.tokens_spent));
    put(out, "tokens_budget", jint(r.tokens_budget));
    put(out, "ledger_tip_sha256", jstr(r.ledger_tip_sha256));
    put(out, "ledger_epochs", jint(r.ledger_epochs));
    put(out, "trials_sha256", jstr(r.trials_sha256));
    put(out, "artifacts_dir", jstr(r.artifacts_dir));
    return canonical_json(out);
}

} // namespace cyber::plan41::rdloop
