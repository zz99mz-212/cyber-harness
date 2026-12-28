#include "cyber/certify_receipts.hpp"

#include "cyber/certify_v1.hpp"
#include "cyber/child_env.hpp"
#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <spawn.h>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

namespace cyber::certify::receipts {
namespace {

namespace fs = std::filesystem;
using json::Value;

/* Same bound the aggregator enforces on one evidence file. */
constexpr std::uint64_t kMaxEvidenceBytes = 64ull << 20;
constexpr std::uint64_t kMaxReceiptBytes = 1ull << 20;

/* ------------------------------------------------------------------ text -- */

bool starts_with(std::string_view text, std::string_view prefix) {
    return text.size() >= prefix.size() && text.substr(0, prefix.size()) == prefix;
}

std::string trim_copy(std::string_view text) {
    std::size_t begin = 0;
    std::size_t end = text.size();
    const auto space = [](char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
    };
    while (begin < end && space(text[begin])) ++begin;
    while (end > begin && space(text[end - 1])) --end;
    return std::string(text.substr(begin, end - begin));
}

std::string format_number(double value) {
    char buffer[64];
    const auto result = std::to_chars(buffer, buffer + sizeof(buffer), value);
    if (result.ec != std::errc{}) return "<unprintable>";
    return std::string(buffer, result.ptr);
}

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

/* ----------------------------------------------------------- JSON values -- */

Value object_value() {
    Value value;
    value.kind = Value::Kind::Object;
    return value;
}

Value array_value() {
    Value value;
    value.kind = Value::Kind::Array;
    return value;
}

Value string_value(std::string text) {
    Value value;
    value.kind = Value::Kind::String;
    value.text = std::move(text);
    return value;
}

Value number_value(double number) {
    Value value;
    value.kind = Value::Kind::Number;
    value.number = number;
    return value;
}

Value bool_value(bool boolean) {
    Value value;
    value.kind = Value::Kind::Bool;
    value.boolean = boolean;
    return value;
}

void set_field(Value& object, std::string key, Value value) {
    for (auto& field : object.fields) {
        if (field.first == key) {
            field.second = std::move(value);
            return;
        }
    }
    object.fields.emplace_back(std::move(key), std::move(value));
}

/* --------------------------------------------------------------- file IO -- */

enum class ReadOutcome { Ok, NoData, Fail };

ReadOutcome read_file(const fs::path& path, std::uint64_t cap, std::string& bytes,
                      std::string& reason) {
    std::error_code ec;
    const bool exists = fs::exists(path, ec);
    if (ec) {
        reason = "artifact-unreadable:" + path.string() + ":" + ec.message();
        return ReadOutcome::NoData;
    }
    if (!exists) {
        reason = "artifact-missing:" + path.string();
        return ReadOutcome::NoData;
    }
    if (!fs::is_regular_file(path, ec)) {
        reason = ec ? "artifact-unreadable:" + path.string() + ":" + ec.message()
                    : "artifact-not-regular:" + path.string();
        return ReadOutcome::NoData;
    }
    const auto size = fs::file_size(path, ec);
    if (ec) {
        reason = "artifact-unreadable:" + path.string() + ":" + ec.message();
        return ReadOutcome::NoData;
    }
    if (size > cap) {
        reason = "artifact-too-large:" + path.string() + ":" + std::to_string(size);
        return ReadOutcome::Fail;
    }
    if (size == 0) {
        reason = "artifact-empty:" + path.string();
        return ReadOutcome::NoData;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        reason = "artifact-unreadable:" + path.string();
        return ReadOutcome::NoData;
    }
    bytes.resize(static_cast<std::size_t>(size));
    in.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    if (!in || static_cast<std::uint64_t>(in.gcount()) != size) {
        reason = "artifact-truncated:" + path.string();
        return ReadOutcome::NoData;
    }
    return ReadOutcome::Ok;
}

bool write_file(const fs::path& path, std::string_view bytes) {
    std::error_code ec;
    if (!path.parent_path().empty()) fs::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    return static_cast<bool>(out);
}

/* ------------------------------------------------------- fixture refusal -- */

bool fixture_document(const Value& document, const fs::path& base, std::string& why) {
    if (document.kind != Value::Kind::Object) return false;
    std::string schema;
    std::string gate;
    if (!json::read_string(document, "schema", &schema) || schema != kReceiptSchema) return false;
    if (!json::read_string(document, "gate", &gate) || gate.size() != 3) return false;
    if (gate[0] != 'G') return false;
    const Value* evidence = document.find("evidence");
    if (evidence == nullptr || evidence->kind != Value::Kind::Array ||
        evidence->items.size() != 1) {
        return false;
    }
    std::string path_text;
    if (!json::read_string(evidence->items[0], "path", &path_text)) return false;
    if (path_text != gate + ".evidence.txt") return false;
    std::string bytes;
    std::string reason;
    if (read_file(base / path_text, 4096, bytes, reason) != ReadOutcome::Ok) return false;
    if (bytes != "evidence for " + gate + "\n") return false;
    why = "aggregator self-test fixture for " + gate;
    return true;
}

/* -------------------------------------------------------------- command -- */

struct CommandOutcome {
    bool        spawned = false;
    int         exit_code = -1;
    int         spawn_error = 0; /* errno-style code from posix_spawnp, 0 = none */
    std::string output;
};

CommandOutcome run_command(const std::vector<std::string>& argv, const fs::path& cwd) {
    CommandOutcome outcome;
    if (argv.empty() || argv[0].empty()) return outcome;
    int fds[2];
    if (::pipe(fds) != 0) return outcome;
    std::vector<char*> args;
    args.reserve(argv.size() + 1);
    for (const auto& item : argv) args.push_back(const_cast<char*>(item.c_str()));
    args.push_back(nullptr);

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return outcome;
    }
    (void)posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
    (void)posix_spawn_file_actions_adddup2(&actions, fds[1], STDERR_FILENO);
    (void)posix_spawn_file_actions_addclose(&actions, fds[0]);
    (void)posix_spawn_file_actions_addclose(&actions, fds[1]);
    if (!cwd.empty()) (void)posix_spawn_file_actions_addchdir_np(&actions, cwd.c_str());

    pid_t pid = -1;
    /* Zero-trust child environment: never inherit a parent's SKIP_* hatch. */
    const cyber::childenv::ChildEnv child_env(environ);
    const int spawn_rc =
        posix_spawnp(&pid, args[0], &actions, nullptr, args.data(), child_env.data());
    posix_spawn_file_actions_destroy(&actions);
    if (spawn_rc != 0) {
        outcome.spawn_error = spawn_rc; /* posix_spawn* returns the error code */
        ::close(fds[0]);
        ::close(fds[1]);
        return outcome;
    }
    ::close(fds[1]);
    char buffer[4096];
    ssize_t count = 0;
    while ((count = ::read(fds[0], buffer, sizeof(buffer))) > 0) {
        outcome.output.append(buffer, static_cast<std::size_t>(count));
    }
    ::close(fds[0]);
    int status = 0;
    ::waitpid(pid, &status, 0);
    outcome.spawned = true;
    if (WIFEXITED(status)) {
        outcome.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        outcome.exit_code = 128 + WTERMSIG(status);
    }
    return outcome;
}

/* ---------------------------------------------------------------- HEAD -- */

/* A git object id: 40 hex (SHA-1) or 64 hex (SHA-256 repositories). */
bool is_git_object_id(std::string_view text) {
    if (text.size() != 40 && text.size() != 64) return false;
    for (const char c : text) {
        const bool digit = c >= '0' && c <= '9';
        const bool lower = c >= 'a' && c <= 'f';
        const bool upper = c >= 'A' && c <= 'F';
        if (!digit && !lower && !upper) return false;
    }
    return true;
}

std::string first_line(const std::string& text) {
    const std::size_t end = text.find('\n');
    return trim_copy(text.substr(0, end == std::string::npos ? text.size() : end));
}

/* The exact HEAD of `repo_root`: the SHA `git rev-parse HEAD` prints and the
 * commit time. Both stay typed absence when git cannot answer; a partial
 * answer is never completed from a guess. */
struct HeadIdentity {
    std::string  sha;       /* "" when unresolved */
    std::int64_t epoch_s = -1;
};

HeadIdentity resolve_head(const fs::path& repo_root) {
    HeadIdentity head;
    const std::string repo = repo_root.empty() ? std::string(".") : repo_root.string();
    const CommandOutcome sha_run =
        run_command({"git", "-C", repo, "rev-parse", "HEAD"}, repo_root);
    if (sha_run.spawned && sha_run.exit_code == 0) {
        const std::string sha = first_line(sha_run.output);
        if (is_git_object_id(sha)) head.sha = sha;
    }
    const CommandOutcome epoch_run =
        run_command({"git", "-C", repo, "log", "-1", "--format=%ct"}, repo_root);
    if (epoch_run.spawned && epoch_run.exit_code == 0) {
        const std::string text = first_line(epoch_run.output);
        long long value = 0;
        const auto conversion = std::from_chars(text.data(), text.data() + text.size(), value);
        if (conversion.ec == std::errc{} && conversion.ptr == text.data() + text.size() &&
            value > 0) {
            head.epoch_s = static_cast<std::int64_t>(value);
        }
    }
    return head;
}

/* ------------------------------------------------------------- evidence -- */

struct EvidenceEntry {
    std::string relative;
    std::string sha256;
};

class Collector {
public:
    explicit Collector(fs::path root) : root_(std::move(root)) {}

    bool add_bytes(const std::string& gate, std::string name, std::string_view bytes,
                   std::string& relative_out) {
        if (bytes.size() > kMaxEvidenceBytes) return false;
        std::string safe;
        safe.reserve(name.size());
        for (const char c : name) {
            safe.push_back(c == '/' || c == '\\' ? '_' : c);
        }
        if (safe.empty()) safe = "evidence.bin";
        std::string key = gate + "/" + safe;
        std::string unique = safe;
        for (int suffix = 2; used_.count(key) != 0; ++suffix) {
            unique = safe + "." + std::to_string(suffix);
            key = gate + "/" + unique;
        }
        used_[key] = true;
        const fs::path relative = fs::path(gate) / unique;
        if (!write_file(root_ / relative, bytes)) return false;
        entries_.push_back(EvidenceEntry{relative.generic_string(), core::sha256_hex(bytes)});
        relative_out = relative.generic_string();
        return true;
    }

    std::vector<EvidenceEntry> entries(const std::string& gate) const {
        std::vector<EvidenceEntry> selected;
        const std::string prefix = gate + "/";
        for (const auto& entry : entries_) {
            if (starts_with(entry.relative, prefix)) selected.push_back(entry);
        }
        return selected;
    }

private:
    fs::path                  root_;
    std::map<std::string, bool> used_;
    std::vector<EvidenceEntry> entries_;
};

/* ---------------------------------------------------------------- probes -- */

struct GatePlan;

struct GateContext {
    GateContext(const GatePlan& plan_ref, Collector& collector_ref)
        : plan(plan_ref), collector(collector_ref) {}

    const GatePlan&                        plan;
    Collector&                             collector;
    std::map<std::string, Value>            docs;
    std::map<std::string, std::string>      texts;
    std::map<std::string, std::string>      binaries;
    std::map<std::string, int>              command_exits;
    std::string                            missing;
    std::string                            failure;
    /* Primary artifact of this gate: the first required input actually read.
     * Recorded in the receipt; a PASS without it is refused. */
    std::string                            artifact_path;
    std::string                            artifact_sha256;
    std::int64_t                           artifact_mtime_s = -1;
    bool                                   artifact_recorded = false;
};

struct ProbeResult {
    Outcome outcome = Outcome::Ok;
    std::string reason;
    Value measured = object_value();
};

enum class TakeKind { Number, Bool, String, Array };
enum class InputKind { Json, Text, Binary };

struct InputSpec {
    std::string logical;
    std::string file;
    bool        required = true;
    InputKind   kind = InputKind::Json;
};

using ProbeFn = ProbeResult (*)(GateContext&);

struct GatePlan {
    std::string            id;
    std::string            title;
    std::vector<InputSpec> inputs;
    ProbeFn                probe = nullptr;
};

const Value* require_doc(GateContext& ctx, const std::string& logical, ProbeResult& result) {
    const auto it = ctx.docs.find(logical);
    if (it == ctx.docs.end()) {
        result.outcome = Outcome::NoData;
        result.reason = ctx.missing.empty() ? "artifact-missing:" + logical : ctx.missing;
        return nullptr;
    }
    return &it->second;
}

const std::string* text_of(GateContext& ctx, const std::string& logical) {
    const auto it = ctx.texts.find(logical);
    return it == ctx.texts.end() ? nullptr : &it->second;
}

bool take_as(const Value& source, std::string_view source_key, std::string_view measured_key,
             TakeKind kind, ProbeResult& result) {
    const Value* value = source.find(source_key);
    if (value == nullptr) {
        result.outcome = Outcome::NoData;
        result.reason = "field-missing:" + std::string(source_key);
        set_field(result.measured, std::string(measured_key),
                  string_value("NODATA:field-missing:" + std::string(source_key)));
        return false;
    }
    if (value->kind == Value::Kind::String && starts_with(value->text, "NODATA:")) {
        result.outcome = Outcome::NoData;
        result.reason = value->text;
        set_field(result.measured, std::string(measured_key), *value);
        return false;
    }
    const bool matches =
        (kind == TakeKind::Number && value->kind == Value::Kind::Number) ||
        (kind == TakeKind::Bool && value->kind == Value::Kind::Bool) ||
        (kind == TakeKind::String && value->kind == Value::Kind::String) ||
        (kind == TakeKind::Array && value->kind == Value::Kind::Array);
    if (!matches) {
        result.outcome = Outcome::NoData;
        result.reason = "field-unreadable:" + std::string(source_key);
        set_field(result.measured, std::string(measured_key),
                  string_value("NODATA:field-unreadable:" + std::string(source_key)));
        return false;
    }
    set_field(result.measured, std::string(measured_key), *value);
    return true;
}

bool take(const Value& source, std::string_view key, TakeKind kind, ProbeResult& result) {
    return take_as(source, key, key, kind, result);
}

bool take_text_number(GateContext& ctx, const std::string& logical, const std::string& key,
                      ProbeResult& result) {
    const std::string* text = text_of(ctx, logical);
    if (text == nullptr) {
        result.outcome = Outcome::NoData;
        result.reason = ctx.missing.empty() ? "artifact-missing:" + logical : ctx.missing;
        return false;
    }
    const std::string trimmed = trim_copy(*text);
    long long parsed = 0;
    const auto conversion =
        std::from_chars(trimmed.data(), trimmed.data() + trimmed.size(), parsed);
    if (conversion.ec != std::errc{} || conversion.ptr != trimmed.data() + trimmed.size()) {
        result.outcome = Outcome::NoData;
        result.reason = "artifact-unreadable:" + logical + ":not-an-integer";
        return false;
    }
    set_field(result.measured, key, number_value(static_cast<double>(parsed)));
    return true;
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

bool take_text_hex(GateContext& ctx, const std::string& logical, const std::string& key,
                   ProbeResult& result) {
    const std::string* text = text_of(ctx, logical);
    if (text == nullptr) {
        result.outcome = Outcome::NoData;
        result.reason = ctx.missing.empty() ? "artifact-missing:" + logical : ctx.missing;
        return false;
    }
    const std::string trimmed = trim_copy(*text);
    if (!is_hex64(trimmed)) {
        result.outcome = Outcome::NoData;
        result.reason = "artifact-unreadable:" + logical + ":not-64-hex";
        return false;
    }
    set_field(result.measured, key, string_value(trimmed));
    return true;
}

ProbeResult probe_g01(GateContext& ctx) {
    ProbeResult result;
    if (!take_text_number(ctx, "make_rc", "make_exit", result)) return result;
    if (!take_text_number(ctx, "cmake_rc", "cmake_exit", result)) return result;
    if (!take_text_hex(ctx, "repro_a", "repro_a_sha256", result)) return result;
    if (!take_text_hex(ctx, "repro_b", "repro_b_sha256", result)) return result;
    const Value* elf = require_doc(ctx, "elf_gate", result);
    if (elf == nullptr) return result;
    take(*elf, "banned_nist_nsa_symbols", TakeKind::Number, result);
    return result;
}

ProbeResult probe_g02(GateContext& ctx) {
    ProbeResult result;
    const Value* asan = require_doc(ctx, "asan", result);
    if (asan == nullptr) return result;
    if (!take_as(*asan, "exit", "asan_exit", TakeKind::Number, result)) return result;
    if (!take(*asan, "leaks", TakeKind::Number, result)) return result;
    if (!take(*asan, "ub_reports", TakeKind::Number, result)) return result;
    const Value* tsan = require_doc(ctx, "tsan", result);
    if (tsan == nullptr) return result;
    if (!take_as(*tsan, "exit", "tsan_exit", TakeKind::Number, result)) return result;
    if (!take(*tsan, "data_races", TakeKind::Number, result)) return result;
    const Value* abba = require_doc(ctx, "ab_ba", result);
    if (abba == nullptr) return result;
    take_as(*abba, "caught", "ab_ba_negative_control_caught", TakeKind::Bool, result);
    return result;
}

ProbeResult probe_g03(GateContext& ctx) {
    ProbeResult result;
    const Value* self = require_doc(ctx, "self_check", result);
    if (self == nullptr) return result;
    if (!take(*self, "ok", TakeKind::Bool, result)) return result;
    if (!take(*self, "total", TakeKind::Number, result)) return result;
    if (!take(*self, "admissible", TakeKind::Number, result)) return result;
    if (!take(*self, "failures", TakeKind::Array, result)) return result;
    take(*self, "capabilities", TakeKind::Array, result);
    return result;
}

bool parse_time_v_rss(std::string_view log, double& bytes_out) {
    constexpr std::string_view kMarker = "Maximum resident set size (kbytes):";
    const std::size_t at = log.find(kMarker);
    if (at == std::string_view::npos) return false;
    std::string_view rest = log.substr(at + kMarker.size());
    while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) rest.remove_prefix(1);
    unsigned long long kilobytes = 0;
    const auto conversion = std::from_chars(rest.data(), rest.data() + rest.size(), kilobytes);
    if (conversion.ec != std::errc{}) return false;
    bytes_out = static_cast<double>(kilobytes) * 1024.0;
    return true;
}

ProbeResult probe_g04(GateContext& ctx) {
    ProbeResult result;
    const Value* ingest = require_doc(ctx, "ingest", result);
    if (ingest == nullptr) return result;
    if (!take(*ingest, "raw_json_blob_rows", TakeKind::Number, result)) return result;
    if (!take(*ingest, "year_58000_timestamps", TakeKind::Number, result)) return result;
    if (!take(*ingest, "secret_reads", TakeKind::Number, result)) return result;
    if (!take(*ingest, "incremental_sync_ms", TakeKind::Number, result)) return result;
    if (!take(*ingest, "fts5_query_ok", TakeKind::Bool, result)) return result;
    const std::string* rss = text_of(ctx, "rss");
    if (rss == nullptr) {
        result.outcome = Outcome::NoData;
        result.reason = ctx.missing.empty() ? "artifact-missing:rss" : ctx.missing;
        return result;
    }
    double bytes = 0;
    if (!parse_time_v_rss(*rss, bytes)) {
        result.outcome = Outcome::NoData;
        result.reason = "artifact-unreadable:rss:no-max-rss";
        set_field(result.measured, "peak_rss_bytes", string_value("NODATA:rss-unreadable"));
        return result;
    }
    set_field(result.measured, "peak_rss_bytes", number_value(bytes));
    return result;
}

ProbeResult probe_g05(GateContext& ctx) {
    ProbeResult result;
    if (ctx.binaries.count("ledger") == 0) {
        result.outcome = Outcome::NoData;
        result.reason = ctx.missing.empty() ? "artifact-missing:ledger" : ctx.missing;
        return result;
    }
    set_field(result.measured, "ledger_db_present", bool_value(true));
    const Value* research = require_doc(ctx, "research", result);
    if (research == nullptr) return result;
    if (!take(*research, "llm_first_proposals", TakeKind::Number, result)) return result;
    if (!take(*research, "pipe_collisions", TakeKind::Number, result)) return result;
    if (!take(*research, "goals_dispatched", TakeKind::Number, result)) return result;
    const Value* injection = require_doc(ctx, "injection", result);
    if (injection == nullptr) return result;
    take(*injection, "paraphrased_injection_blocked", TakeKind::Bool, result);
    return result;
}

ProbeResult probe_g06(GateContext& ctx) {
    ProbeResult result;
    const Value* provider = require_doc(ctx, "provider", result);
    if (provider == nullptr) return result;
    if (!take(*provider, "llm_sites_via_provider_pool", TakeKind::Number, result)) return result;
    if (!take(*provider, "sibling_retry_verified", TakeKind::Bool, result)) return result;
    const Value* lmstudio = require_doc(ctx, "lmstudio", result);
    if (lmstudio == nullptr) return result;
    if (!take(*lmstudio, "resident_lmstudio_models", TakeKind::Number, result)) return result;
    const Value* lockouts = require_doc(ctx, "lockouts", result);
    if (lockouts == nullptr) return result;
    if (!take(*lockouts, "sleep_zone_lockout_verified", TakeKind::Bool, result)) return result;
    if (!take(*lockouts, "thermal_lockout_76c_verified", TakeKind::Bool, result)) return result;
    take(*lockouts, "rung3_zero_llm_ops_verified", TakeKind::Bool, result);
    return result;
}

ProbeResult probe_g07(GateContext& ctx) {
    ProbeResult result;
    const Value* act = require_doc(ctx, "act", result);
    if (act == nullptr) return result;
    if (!take(*act, "multi_file_act_verified", TakeKind::Bool, result)) return result;
    if (!take(*act, "shadow_worktree_isolated", TakeKind::Bool, result)) return result;
    if (!take(*act, "ast_lock_s_sig_x_body_concurrent", TakeKind::Bool, result)) return result;
    const Value* queue = require_doc(ctx, "merge_queue", result);
    if (queue == nullptr) return result;
    if (!take(*queue, "merge_queue_commits", TakeKind::Number, result)) return result;
    take(*queue, "git_index_lock_errors", TakeKind::Number, result);
    return result;
}

ProbeResult probe_g08(GateContext& ctx) {
    ProbeResult result;
    const Value* seals = require_doc(ctx, "seals", result);
    if (seals == nullptr) return result;
    if (!take(*seals, "p6_sealed_receipts", TakeKind::Number, result)) return result;
    const Value* calibration = require_doc(ctx, "calibration", result);
    if (calibration == nullptr) return result;
    if (!take(*calibration, "verifier_power_score", TakeKind::Number, result)) return result;
    const Value* mutation = require_doc(ctx, "mutation", result);
    if (mutation == nullptr) return result;
    if (!take(*mutation, "mutants_killed", TakeKind::Number, result)) return result;
    if (!take(*mutation, "mutants_reachable", TakeKind::Number, result)) return result;
    double killed = 0;
    double reachable = 0;
    const Value* killed_value = mutation->find("mutants_killed");
    const Value* reachable_value = mutation->find("mutants_reachable");
    if (killed_value != nullptr) killed = killed_value->number;
    if (reachable_value != nullptr) reachable = reachable_value->number;
    if (reachable <= 0) {
        result.outcome = Outcome::NoData;
        result.reason = "mutants-reachable-zero";
        set_field(result.measured, "adjusted_kill_rate",
                  string_value("NODATA:mutants-reachable-zero"));
        return result;
    }
    set_field(result.measured, "adjusted_kill_rate", number_value(killed / reachable));
    const Value* hmac = require_doc(ctx, "hmac", result);
    if (hmac == nullptr) return result;
    if (!take(*hmac, "hmac_signatures_valid", TakeKind::Bool, result)) return result;
    take(*hmac, "producer_plane_ne_judge_plane", TakeKind::Bool, result);
    return result;
}

ProbeResult probe_g09(GateContext& ctx) {
    ProbeResult result;
    const Value* upgrade = require_doc(ctx, "upgrade", result);
    if (upgrade == nullptr) return result;
    if (!take(*upgrade, "sovereignty_legs_passed", TakeKind::Number, result)) return result;
    if (!take(*upgrade, "abi_torn_wal_fuzz_passed", TakeKind::Bool, result)) return result;
    if (!take(*upgrade, "handoff_checkpoint_present", TakeKind::Bool, result)) return result;
    if (!take(*upgrade, "exit_code", TakeKind::Number, result)) return result;
    if (!take(*upgrade, "boot_canary_passed", TakeKind::Bool, result)) return result;
    take(*upgrade, "lkg_restore_byte_identical", TakeKind::Bool, result);
    return result;
}

ProbeResult probe_g10(GateContext& ctx) {
    ProbeResult result;
    const Value* cockpit = require_doc(ctx, "cockpit", result);
    if (cockpit == nullptr) return result;
    if (!take(*cockpit, "spsc_frames_streamed", TakeKind::Number, result)) return result;
    if (!take(*cockpit, "avalonia_live_unfocused", TakeKind::Bool, result)) return result;
    const Value* vision = require_doc(ctx, "visionqa", result);
    if (vision == nullptr) return result;
    if (!take(*vision, "headless_visionqa_live_passed", TakeKind::Bool, result)) return result;
    if (!take(*vision, "headless_visionqa_empty_negative_failed", TakeKind::Bool, result)) {
        return result;
    }
    const Value* ui = require_doc(ctx, "cyberui", result);
    if (ui == nullptr) return result;
    if (!take(*ui, "cyberui_parity_cases", TakeKind::Number, result)) return result;
    take(*ui, "cyberui_allocs_per_frame", TakeKind::Number, result);
    return result;
}

ProbeResult probe_g11(GateContext& ctx) {
    ProbeResult result;
    const Value* chat = require_doc(ctx, "chat", result);
    if (chat == nullptr) return result;
    if (!take(*chat, "model_turn_not_wired_count", TakeKind::Number, result)) return result;
    if (!take(*chat, "grounded_chat_turns", TakeKind::Number, result)) return result;
    if (!take(*chat, "conductor_intents_consumed", TakeKind::Bool, result)) return result;
    const Value* mcp = require_doc(ctx, "mcp", result);
    if (mcp == nullptr) return result;
    if (!take(*mcp, "mcp_live_spsc_ring", TakeKind::Bool, result)) return result;
    take(*mcp, "mcp_harness_chat_processed", TakeKind::Bool, result);
    return result;
}

ProbeResult probe_g12(GateContext& ctx) {
    ProbeResult result;
    const Value* lab = require_doc(ctx, "model_lab", result);
    if (lab == nullptr) return result;
    if (!take(*lab, "model_lab_holdout_bpb", TakeKind::Number, result)) return result;
    if (!take(*lab, "model_lab_untrained_control_bpb", TakeKind::Number, result)) return result;
    const Value* proof = require_doc(ctx, "proof", result);
    if (proof == nullptr) return result;
    if (!take(*proof, "z3_valid_identity_proved", TakeKind::Bool, result)) return result;
    if (!take(*proof, "z3_n25_refuted", TakeKind::Bool, result)) return result;
    if (!take(*proof, "n18_dimensional_mismatch_rejected", TakeKind::Bool, result)) return result;
    const Value* dims = require_doc(ctx, "dims", result);
    if (dims == nullptr) return result;
    if (!take(*dims, "effective_dim_2d", TakeKind::Number, result)) return result;
    take(*dims, "effective_dim_3d", TakeKind::Number, result);
    return result;
}

ProbeResult probe_g13(GateContext& ctx) {
    ProbeResult result;
    const Value* lsp = require_doc(ctx, "lsp", result);
    if (lsp == nullptr) return result;
    if (!take(*lsp, "lsp_langs", TakeKind::Number, result)) return result;
    if (!take(*lsp, "lsp_child_rss_bytes", TakeKind::Number, result)) return result;
    const Value* promotion = require_doc(ctx, "promotion", result);
    if (promotion == nullptr) return result;
    if (!take(*promotion, "name_only_main_promotions", TakeKind::Number, result)) return result;
    const Value* linear = require_doc(ctx, "linear_gate", result);
    if (linear == nullptr) return result;
    if (!take(*linear, "linear_work_gate_passed", TakeKind::Bool, result)) return result;
    const Value* ymm = require_doc(ctx, "ymm", result);
    if (ymm == nullptr) return result;
    if (!take(*ymm, "scalar_ymm_instructions", TakeKind::Number, result)) return result;
    const Value* entropy = require_doc(ctx, "entropy", result);
    if (entropy == nullptr) return result;
    take(*entropy, "built_only_module_count", TakeKind::Number, result);
    return result;
}

ProbeResult probe_g14(GateContext& ctx) {
    ProbeResult result;
    const Value* hostile = require_doc(ctx, "hostile", result);
    if (hostile == nullptr) return result;
    if (!take(*hostile, "hostile_redteam_exit", TakeKind::Number, result)) return result;
    const Value* contracts = require_doc(ctx, "contracts", result);
    if (contracts == nullptr) return result;
    if (!take(*contracts, "contracts_passed", TakeKind::Number, result)) return result;
    if (!take(*contracts, "contracts_total", TakeKind::Number, result)) return result;
    if (!take(*contracts, "contracts_fresh_sha", TakeKind::Bool, result)) return result;
    const Value* mutation = require_doc(ctx, "seeded_mutation", result);
    if (mutation == nullptr) return result;
    if (!take(*mutation, "seeded_mutation_recall", TakeKind::Number, result)) return result;
    if (!take(*mutation, "seeded_mutation_total", TakeKind::Number, result)) return result;
    take(*mutation, "mutation_false_positives", TakeKind::Number, result);
    return result;
}

std::vector<GatePlan> gate_plans() {
    std::vector<GatePlan> plans;
    plans.push_back(GatePlan{
        "G01", "Clean Build & Reproducibility",
        {{"make_rc", "make.rc", true, InputKind::Text},
         {"cmake_rc", "cmake.rc", true, InputKind::Text},
         {"repro_a", "repro_a.sha256", true, InputKind::Text},
         {"repro_b", "repro_b.sha256", true, InputKind::Text},
         {"elf_gate", "elf_gate.json", true, InputKind::Json}},
        probe_g01});
    plans.push_back(GatePlan{
        "G02", "Sanitizer Clean (ASan+UBSan, TSan)",
        {{"asan", "asan.json", true, InputKind::Json},
         {"tsan", "tsan.json", true, InputKind::Json},
         {"ab_ba", "ab_ba.json", true, InputKind::Json}},
        probe_g02});
    plans.push_back(GatePlan{
        "G03", "Honest Capability Self-Check",
        {{"self_check", "self_check.json", true, InputKind::Json}},
        probe_g03});
    plans.push_back(GatePlan{
        "G04", "Streaming 3-DB Ingest & FTS5",
        {{"ingest", "ingest.json", true, InputKind::Json},
         {"rss", "rss.txt", true, InputKind::Text}},
        probe_g04});
    plans.push_back(GatePlan{
        "G05", "Closed Research -> Ledger -> Goal Loop",
        {{"ledger", "architecture_ledger.db", true, InputKind::Binary},
         {"research", "research.json", true, InputKind::Json},
         {"injection", "injection.json", true, InputKind::Json}},
        probe_g05});
    plans.push_back(GatePlan{
        "G06", "Multi-Provider & LM Studio Governance",
        {{"provider", "provider.json", true, InputKind::Json},
         {"lmstudio", "lmstudio.json", true, InputKind::Json},
         {"lockouts", "lockouts.json", true, InputKind::Json}},
        probe_g06});
    plans.push_back(GatePlan{
        "G07", "Free Multi-File Act & Shadow Worktrees",
        {{"act", "act.json", true, InputKind::Json},
         {"merge_queue", "merge_queue.json", true, InputKind::Json}},
        probe_g07});
    plans.push_back(GatePlan{
        "G08", "Real Calibrated Autonomous Seals",
        {{"seals", "seals.json", true, InputKind::Json},
         {"calibration", "calibration.json", true, InputKind::Json},
         {"mutation", "mutation.json", true, InputKind::Json},
         {"hmac", "hmac.json", true, InputKind::Json}},
        probe_g08});
    plans.push_back(GatePlan{
        "G09", "Live Self-Upgrade (rc=42) & Rollback Canary",
        {{"upgrade", "upgrade.json", true, InputKind::Json}},
        probe_g09});
    plans.push_back(GatePlan{
        "G10", "Live Cosmic Cockpit & Real VisionQA",
        {{"cockpit", "cockpit.json", true, InputKind::Json},
         {"visionqa", "visionqa.json", true, InputKind::Json},
         {"cyberui", "cyberui.json", true, InputKind::Json}},
        probe_g10});
    plans.push_back(GatePlan{
        "G11", "Grounded Chat & Live cyber-mcp",
        {{"chat", "chat.json", true, InputKind::Json},
         {"mcp", "mcp.json", true, InputKind::Json}},
        probe_g11});
    plans.push_back(GatePlan{
        "G12", "Frontier Science & Formal Proof",
        {{"model_lab", "model_lab.json", true, InputKind::Json},
         {"proof", "proof.json", true, InputKind::Json},
         {"dims", "dims.json", true, InputKind::Json}},
        probe_g12});
    plans.push_back(GatePlan{
        "G13", "6-Lang LSP, Complexity, %ymm & Entropy",
        {{"lsp", "lsp.json", true, InputKind::Json},
         {"promotion", "promotion.json", true, InputKind::Json},
         {"linear_gate", "linear_gate.json", true, InputKind::Json},
         {"ymm", "ymm.json", true, InputKind::Json},
         {"entropy", "entropy.json", true, InputKind::Json}},
        probe_g13});
    plans.push_back(GatePlan{
        "G14", "Hostile Red-Team & VER-09 Contracts",
        {{"hostile", "hostile.json", true, InputKind::Json},
         {"contracts", "contracts.json", true, InputKind::Json},
         {"seeded_mutation", "seeded_mutation.json", true, InputKind::Json}},
        probe_g14});
    return plans;
}

/* --------------------------------------------------------------- produce -- */

bool requested(const ProduceOptions& options, const std::string& id) {
    if (options.only.empty()) return true;
    for (const auto& candidate : options.only) {
        if (candidate == id) return true;
    }
    return false;
}

GateReport judge_gate(const fs::path& root, std::size_t index) {
    const CertifyReport report = certify::run(Options{root, false, {}});
    if (index < report.gates.size()) return report.gates[index];
    GateReport gate;
    gate.id = "?";
    gate.status = GateStatus::NoData;
    gate.reason = "NODATA:gate-index-out-of-range";
    return gate;
}

void gather_input(const GatePlan& plan, const InputSpec& input,
                  const ProduceOptions& options, GateContext& ctx, Collector& collector) {
    std::error_code ec;
    fs::path source;
    bool found = false;
    if (!options.artifacts.empty()) {
        const fs::path preferred = options.artifacts / plan.id / input.file;
        const fs::path flat = options.artifacts / input.file;
        if (fs::exists(preferred, ec)) {
            source = preferred;
            found = true;
        } else if (fs::exists(flat, ec)) {
            source = flat;
            found = true;
        }
    }
    if (!found) {
        if (input.required && ctx.missing.empty()) {
            ctx.missing = "artifact-missing:" +
                          (options.artifacts / plan.id / input.file).string();
        }
        return;
    }
    std::string bytes;
    std::string reason;
    if (read_file(source, kMaxEvidenceBytes, bytes, reason) != ReadOutcome::Ok) {
        if (input.required && ctx.missing.empty()) {
            ctx.missing = reason.empty() ? "artifact-unreadable:" + source.string() : reason;
        }
        return;
    }
    struct stat st {};
    const bool stat_ok = ::stat(source.c_str(), &st) == 0;
    /* Bind the receipt to the first required artifact before any freshness
     * decision, so a stale artifact is still reported with its real mtime
     * instead of a silent zero. */
    if (!ctx.artifact_recorded && input.required) {
        ctx.artifact_recorded = true;
        ctx.artifact_path = source.string();
        ctx.artifact_sha256 = core::sha256_hex(bytes);
        ctx.artifact_mtime_s = stat_ok ? static_cast<std::int64_t>(st.st_mtime) : -1;
    }
    if (options.require_fresh) {
        /* A fresh-SHA gate: an artifact that predates HEAD is stale evidence,
         * so it is typed absence, never a PASS.  No HEAD epoch is absence too. */
        if (!stat_ok) {
            if (input.required && ctx.missing.empty()) {
                ctx.missing = "artifact-unreadable:" + source.string() + ":stat-failed";
            }
            return;
        }
        if (options.head_epoch_s <= 0) {
            if (input.required && ctx.missing.empty()) {
                ctx.missing = "NODATA:head-epoch-unavailable";
            }
            return;
        }
        const std::int64_t mtime_s = static_cast<std::int64_t>(st.st_mtime);
        if (mtime_s < options.head_epoch_s) {
            if (input.required && ctx.missing.empty()) {
                ctx.missing = "stale-artifact:" + source.string() +
                              ":mtime=" + std::to_string(mtime_s) +
                              ":head=" + std::to_string(options.head_epoch_s);
            }
            return;
        }
    }
    std::string relative;
    if (!collector.add_bytes(plan.id, input.logical, bytes, relative)) {
        if (input.required && ctx.missing.empty()) {
            ctx.missing = "evidence-write-failed:" + plan.id + "/" + input.logical;
        }
        return;
    }
    if (input.kind == InputKind::Text) {
        ctx.texts[input.logical] = bytes;
        return;
    }
    if (input.kind == InputKind::Binary) {
        ctx.binaries[input.logical] = relative;
        return;
    }
    const auto parsed = json::parse(bytes);
    if (!parsed.ok) {
        if (input.required && ctx.missing.empty()) {
            ctx.missing = "artifact-unreadable:" + source.string() + ":parse-error@" +
                          std::to_string(parsed.offset);
        }
        return;
    }
    std::string why;
    if (fixture_document(parsed.value, source.parent_path(), why)) {
        if (ctx.missing.empty()) {
            ctx.missing = "refused-self-test-fixture:" + source.string();
        }
        return;
    }
    ctx.docs[input.logical] = parsed.value;
}

void execute_command(const CommandSpec& spec, const ProduceOptions& options,
                     GateContext& ctx, Collector& collector) {
    const CommandOutcome outcome = run_command(spec.argv, options.repo_root);
    if (!outcome.spawned) {
        if (spec.required && ctx.missing.empty()) {
            /* A binary that does not exist is named as missing, not as a
             * generic unavailability; both are typed absence, never PASS. */
            const char* reason =
                outcome.spawn_error == ENOENT ? "command-missing:" : "command-unavailable:";
            ctx.missing = std::string(reason) +
                          (spec.argv.empty() ? std::string("<empty>") : spec.argv[0]);
        }
        return;
    }
    const std::string name = spec.evidence_name.empty() ? "command.log" : spec.evidence_name;
    std::string log;
    log += "# argv:";
    for (const auto& item : spec.argv) log += " " + item;
    log += "\n# exit: " + std::to_string(outcome.exit_code) + "\n";
    log += outcome.output;
    if (log.back() != '\n') log.push_back('\n');
    std::string relative;
    if (!collector.add_bytes(ctx.plan.id, name, log, relative) && spec.required &&
        ctx.missing.empty()) {
        ctx.missing = "evidence-write-failed:" + ctx.plan.id + "/" + name;
    }
    if (!spec.stdout_path.empty()) {
        write_file(options.artifacts / spec.stdout_path, outcome.output);
    }
    if (!spec.measured_key.empty()) {
        ctx.command_exits[spec.measured_key] = outcome.exit_code;
    }
    if (outcome.exit_code == 127 && spec.required) {
        if (ctx.missing.empty()) {
            ctx.missing = "command-missing:" +
                          (spec.argv.empty() ? std::string("<empty>") : spec.argv[0]);
        }
        return;
    }
    if (outcome.exit_code != spec.accepted_exit && ctx.failure.empty()) {
        ctx.failure = "command-exit:" +
                      (spec.argv.empty() ? std::string("<empty>") : spec.argv[0]) + ":" +
                      std::to_string(outcome.exit_code);
    }
}

std::string typed_nodata(const std::string& reason) {
    if (starts_with(reason, "NODATA:")) return reason;
    return "NODATA:" + (reason.empty() ? std::string("unspecified") : reason);
}

std::string typed_fail(const std::string& reason) {
    if (starts_with(reason, "FAIL:")) return reason;
    return "FAIL:" + (reason.empty() ? std::string("unspecified") : reason);
}

/* The HEAD and primary-artifact binding recorded in every receipt. An empty
 * field is rendered as its typed absence, never as a zero or a blank. */
struct ReceiptIdentity {
    std::string  head_sha;
    std::int64_t head_epoch_s = -1;
    std::string  artifact_path;
    std::string  artifact_sha256;
    std::int64_t artifact_mtime_s = -1;
};

Value build_receipt(const GatePlan& plan, const std::string& status, const Value& measured,
                    const std::vector<EvidenceEntry>& evidence,
                    const std::string& producer_plane, const std::string& judge_plane,
                    const ReceiptIdentity& identity) {
    Value document = object_value();
    set_field(document, "schema", string_value(std::string(kReceiptSchema)));
    set_field(document, "gate", string_value(plan.id));
    set_field(document, "title", string_value(plan.title));
    set_field(document, "producer_plane", string_value(producer_plane));
    set_field(document, "judge_plane", string_value(judge_plane));
    set_field(document, "status", string_value(status));
    set_field(document, "head_sha",
              string_value(identity.head_sha.empty() ? "NODATA:head-unknown"
                                                     : identity.head_sha));
    if (identity.head_epoch_s > 0) {
        set_field(document, "head_epoch_s",
                  number_value(static_cast<double>(identity.head_epoch_s)));
    } else {
        set_field(document, "head_epoch_s", string_value("NODATA:head-epoch-unavailable"));
    }
    if (!identity.artifact_path.empty()) {
        set_field(document, "artifact_path", string_value(identity.artifact_path));
    } else {
        set_field(document, "artifact_path", string_value("NODATA:artifact-missing"));
    }
    if (!identity.artifact_sha256.empty()) {
        set_field(document, "artifact_sha256", string_value(identity.artifact_sha256));
    } else {
        set_field(document, "artifact_sha256", string_value("NODATA:artifact-missing"));
    }
    if (identity.artifact_mtime_s >= 0) {
        set_field(document, "artifact_mtime_s",
                  number_value(static_cast<double>(identity.artifact_mtime_s)));
    } else {
        set_field(document, "artifact_mtime_s", string_value("NODATA:artifact-missing"));
    }
    set_field(document, "measured", measured);
    Value entries = array_value();
    for (const auto& entry : evidence) {
        Value item = object_value();
        set_field(item, "path", string_value(entry.relative));
        set_field(item, "sha256", string_value(entry.sha256));
        entries.items.push_back(std::move(item));
    }
    set_field(document, "evidence", std::move(entries));
    return document;
}

void finalize_report(ProduceReport& report, const ProduceOptions& options) {
    /* Fail closed: the on-disk aggregate is necessary but not sufficient.
     * certify::run() can be green from receipts left by an earlier run while
     * this run skipped (`--only`, `--no-overwrite`), failed, or could not write
     * a gate. CERTIFIED is only claimed when all 14 gates were judged PASS in
     * this run with no FAIL and no NODATA. */
    const CertifyReport final = certify::run(Options{options.root, false, {}});
    report.certified = final.certified && report.passed == kGateCount &&
                       report.failed == 0 && report.nodata == 0;

    Value summary = object_value();
    set_field(summary, "schema", string_value("certify_v1_produce_report.v1"));
    set_field(summary, "root", string_value(options.root.string()));
    set_field(summary, "artifacts", string_value(options.artifacts.string()));
    set_field(summary, "certified", bool_value(report.certified));
    set_field(summary, "produced", number_value(static_cast<double>(report.produced)));
    set_field(summary, "passed", number_value(static_cast<double>(report.passed)));
    set_field(summary, "failed", number_value(static_cast<double>(report.failed)));
    set_field(summary, "nodata", number_value(static_cast<double>(report.nodata)));
    Value gates = array_value();
    for (const auto& gate : report.gates) {
        Value item = object_value();
        set_field(item, "id", string_value(gate.id));
        set_field(item, "status", string_value(gate.status));
        set_field(item, "reason", string_value(gate.reason));
        set_field(item, "receipt", string_value(gate.receipt.string()));
        set_field(item, "receipt_sha256", string_value(gate.receipt_sha256));
        Value evidence = array_value();
        for (const auto& path : gate.evidence) evidence.items.push_back(string_value(path));
        set_field(item, "evidence", std::move(evidence));
        gates.items.push_back(std::move(item));
    }
    set_field(summary, "gates", std::move(gates));
    report.json = canonical_json(summary);

    std::string text;
    text += "certify-v1 produce root=" + options.root.string() + " artifacts=" +
            options.artifacts.string() + "\n";
    text += std::string("result: ") + (report.certified ? "CERTIFIED" : "NOT-CERTIFIED") +
            " (produced=" + std::to_string(report.produced) +
            " passed=" + std::to_string(report.passed) +
            " failed=" + std::to_string(report.failed) +
            " nodata=" + std::to_string(report.nodata) + ")\n";
    for (const auto& gate : report.gates) {
        text += "[" + gate.status + "] " + gate.id;
        if (!gate.reason.empty()) text += " reason=" + gate.reason;
        text += "\n";
    }
    report.text = std::move(text);
}

}  // namespace

/* ------------------------------------------------------------- public API -- */

std::string canonical_json(const Value& value) {
    std::string out;
    append_canonical(out, value);
    return out;
}

std::string seal_gate_receipt(Value document) {
    document.fields.erase(
        std::remove_if(document.fields.begin(), document.fields.end(),
                       [](const auto& field) { return field.first == "payload_sha256"; }),
        document.fields.end());
    const std::string canonical_body = canonical_json(document);
    set_field(document, "payload_sha256", string_value(core::sha256_hex(canonical_body)));
    return canonical_json(document);
}

bool is_self_test_fixture_receipt(const fs::path& receipt, std::string* reason) {
    std::string bytes;
    std::string why;
    if (read_file(receipt, kMaxReceiptBytes, bytes, why) != ReadOutcome::Ok) return false;
    const auto parsed = json::parse(bytes);
    if (!parsed.ok) return false;
    std::string detail;
    if (!fixture_document(parsed.value, receipt.parent_path(), detail)) return false;
    if (reason != nullptr) *reason = detail;
    return true;
}

ProduceReport produce(const ProduceOptions& options) {
    ProduceReport report;
    const std::vector<GatePlan> plans = gate_plans();

    /* HEAD binding, resolved once per run. An explicit head_epoch_s wins (a
     * replay/fixture is deterministic); otherwise git is asked. Absence is
     * typed, never a silent zero. */
    HeadIdentity head = resolve_head(options.repo_root);
    if (options.head_epoch_s != 0) head.epoch_s = options.head_epoch_s;
    ProduceOptions effective = options;
    effective.head_epoch_s = head.epoch_s;

    std::error_code ec;
    fs::create_directories(options.root, ec);
    if (ec) {
        for (const auto& plan : plans) {
            if (!requested(options, plan.id)) continue;
            GateOutcome outcome;
            outcome.id = plan.id;
            outcome.status = "NODATA";
            outcome.reason = "root-unwritable:" + options.root.string() + ":" + ec.message();
            report.gates.push_back(std::move(outcome));
            ++report.nodata;
        }
        finalize_report(report, options);
        return report;
    }

    Collector collector(options.root);
    for (std::size_t index = 0; index < plans.size(); ++index) {
        const GatePlan& plan = plans[index];
        if (!requested(options, plan.id)) continue;

        GateOutcome outcome;
        outcome.id = plan.id;
        outcome.receipt = options.root / (plan.id + ".json");

        /* Immutable Floor F01: a plane may not seal its own output.  Refuse
         * before any probe so no PASS receipt can be emitted for a self-graded
         * gate; the identity is never substituted with a default. */
        if (options.producer_plane.empty() || options.judge_plane.empty()) {
            outcome.status = "NODATA";
            outcome.reason = "NODATA:plane-identity-missing";
            report.gates.push_back(std::move(outcome));
            ++report.nodata;
            continue;
        }
        if (options.producer_plane == options.judge_plane) {
            outcome.status = "NODATA";
            outcome.reason = "NODATA:producer-is-judge:" + options.producer_plane;
            report.gates.push_back(std::move(outcome));
            ++report.nodata;
            continue;
        }

        bool fixture_refused = false;
        if (fs::exists(outcome.receipt, ec)) {
            std::string why;
            if (is_self_test_fixture_receipt(outcome.receipt, &why)) {
                fixture_refused = true;
            } else if (!options.overwrite) {
                outcome.status = "NODATA";
                outcome.reason = "existing-receipt-not-overwritten:" + outcome.receipt.string();
                report.gates.push_back(std::move(outcome));
                ++report.nodata;
                continue;
            }
        }

        GateContext ctx{plan, collector};
        if (options.run_commands) {
            const auto commands = options.commands.find(plan.id);
            if (commands != options.commands.end()) {
                for (const CommandSpec& spec : commands->second) {
                    execute_command(spec, options, ctx, collector);
                }
            }
        }
        for (const InputSpec& input : plan.inputs) {
            gather_input(plan, input, effective, ctx, collector);
        }

        ProbeResult result;
        if (fixture_refused) {
            result.outcome = Outcome::NoData;
            result.reason = "refused-self-test-fixture:" + outcome.receipt.string();
        } else {
            result = plan.probe(ctx);
        }
        for (const auto& [key, exit_code] : ctx.command_exits) {
            set_field(result.measured, key, number_value(static_cast<double>(exit_code)));
        }
        if (!ctx.missing.empty() && result.outcome == Outcome::Ok) {
            result.outcome = Outcome::NoData;
            result.reason = ctx.missing;
        }
        if (!ctx.failure.empty() && result.outcome == Outcome::Ok) {
            result.outcome = Outcome::Fail;
            result.reason = ctx.failure;
        }

        std::string status;
        switch (result.outcome) {
            case Outcome::NoData: status = typed_nodata(result.reason); break;
            case Outcome::Fail: status = typed_fail(result.reason); break;
            case Outcome::Ok: status = "PASS"; break;
        }

        /* A PASS is a seal only when its artifact exists and is non-empty;
         * under require_fresh it must also belong to HEAD. Same order as the
         * certify-v2 fresh-HEAD guard that later consumes this receipt. */
        if (status == "PASS") {
            struct stat st {};
            const bool artifact_ok =
                !ctx.artifact_path.empty() &&
                ::stat(ctx.artifact_path.c_str(), &st) == 0 && st.st_size > 0;
            if (!artifact_ok) {
                status = "NODATA:artifact-missing";
            } else if (effective.require_fresh) {
                if (head.epoch_s <= 0) {
                    status = "NODATA:head-unknown";
                } else if (ctx.artifact_mtime_s < 0) {
                    status = "NODATA:artifact-mtime-unreadable";
                } else if (ctx.artifact_mtime_s < head.epoch_s) {
                    status = "NODATA:artifact-stale";
                }
                /* An unresolved head_sha is not a PASS-downgrade here: it is
                 * recorded as typed absence and the certify-v2 fresh-HEAD
                 * guard refuses the receipt at consumption time. */
            }
        }

        const ReceiptIdentity identity{head.sha, head.epoch_s, ctx.artifact_path,
                                       ctx.artifact_sha256, ctx.artifact_mtime_s};
        Value receipt = build_receipt(plan, status, result.measured, collector.entries(plan.id),
                                      options.producer_plane, options.judge_plane, identity);
        if (!write_file(outcome.receipt, seal_gate_receipt(receipt))) {
            outcome.status = "NODATA";
            outcome.reason = "receipt-write-failed:" + outcome.receipt.string();
            report.gates.push_back(std::move(outcome));
            ++report.nodata;
            continue;
        }

        GateReport judged = judge_gate(options.root, index);
        /* Re-seal with the aggregator's own verdict. A failed rewrite is never
         * papered over with the previous verdict: the gate becomes NODATA. */
        const auto rewrite = [&](const std::string& next_status) {
            receipt = build_receipt(plan, next_status, result.measured,
                                    collector.entries(plan.id), options.producer_plane,
                                    options.judge_plane, identity);
            if (!write_file(outcome.receipt, seal_gate_receipt(receipt))) {
                GateReport failed;
                failed.id = plan.id;
                failed.status = GateStatus::NoData;
                failed.reason = "NODATA:receipt-rewrite-failed:" + outcome.receipt.string();
                return failed;
            }
            return judge_gate(options.root, index);
        };
        if (judged.status != GateStatus::Pass && status == "PASS") {
            status = judged.reason.empty() ? "FAIL:aggregator-rejected" : judged.reason;
            judged = rewrite(status);
        } else if (judged.status == GateStatus::NoData && starts_with(status, "FAIL:")) {
            status = judged.reason.empty() ? "NODATA:aggregator-rejected" : judged.reason;
            judged = rewrite(status);
        }

        outcome.status = gate_status_name(judged.status);
        outcome.reason = judged.reason;
        for (const auto& entry : collector.entries(plan.id)) {
            outcome.evidence.push_back(entry.relative);
        }
        std::string receipt_bytes;
        std::string reason;
        if (read_file(outcome.receipt, kMaxReceiptBytes, receipt_bytes, reason) ==
            ReadOutcome::Ok) {
            outcome.receipt_sha256 = core::sha256_hex(receipt_bytes);
        }
        ++report.produced;
        switch (judged.status) {
            case GateStatus::Pass: ++report.passed; break;
            case GateStatus::Fail: ++report.failed; break;
            case GateStatus::NoData: ++report.nodata; break;
        }
        report.gates.push_back(std::move(outcome));
    }

    finalize_report(report, options);
    return report;
}

int producer_cli(int argc, char** argv) {
    ProduceOptions options;
    options.repo_root = fs::current_path();
    bool produce_requested = false;
    for (int i = 1; i < argc; ++i) {
        const std::string argument = argv[i];
        if (argument == "--produce") {
            produce_requested = true;
        } else if (argument == "--root" && i + 1 < argc) {
            options.root = argv[++i];
        } else if (argument == "--artifacts" && i + 1 < argc) {
            options.artifacts = argv[++i];
        } else if (argument == "--repo" && i + 1 < argc) {
            options.repo_root = argv[++i];
        } else if (argument == "--scratch" && i + 1 < argc) {
            options.scratch = argv[++i];
        } else if (argument == "--only" && i + 1 < argc) {
            std::string list = argv[++i];
            std::size_t begin = 0;
            while (begin <= list.size()) {
                const std::size_t comma = list.find(',', begin);
                const std::string item = list.substr(
                    begin, comma == std::string::npos ? std::string::npos : comma - begin);
                if (!item.empty()) options.only.push_back(item);
                if (comma == std::string::npos) break;
                begin = comma + 1;
            }
        } else if (argument == "--run-commands") {
            options.run_commands = true;
        } else if (argument == "--require-fresh") {
            options.require_fresh = true;
        } else if (argument == "--head-epoch" && i + 1 < argc) {
            char* end = nullptr;
            const std::string text = argv[++i];
            const long long epoch = std::strtoll(text.c_str(), &end, 10);
            if (end == text.c_str() || *end != '\0' || epoch <= 0) {
                std::fprintf(stderr, "certify-v1 --produce: --head-epoch needs a positive epoch\n");
                return 1;
            }
            options.head_epoch_s = static_cast<std::int64_t>(epoch);
        } else if (argument == "--no-overwrite") {
            options.overwrite = false;
        } else if (argument == "--json") {
            options.json = true;
        } else if (argument == "--help" || argument == "-h") {
            std::printf(
                "Usage: cyber certify-v1 --produce [--root <dir>] [--artifacts <dir>]\n"
                "       [--repo <dir>] [--only G01,G02] [--run-commands] [--json]\n"
                "       [--require-fresh] [--head-epoch <s>] [--no-overwrite]\n");
            return 0;
        } else {
            std::fprintf(stderr, "certify-v1 --produce: unknown argument %s\n",
                         argument.c_str());
            return 1;
        }
    }
    if (!produce_requested) {
        std::fprintf(stderr, "certify-v1 --produce: --produce is required\n");
        return 1;
    }
    if (options.artifacts.empty()) options.artifacts = options.root / "artifacts";
    const ProduceReport report = produce(options);
    std::fputs(options.json ? report.json.c_str() : report.text.c_str(), stdout);
    if (options.json) std::fputc('\n', stdout);
    if (report.certified) return 0;
    return report.failed != 0 ? 2 : 3;
}

}  // namespace cyber::certify::receipts
