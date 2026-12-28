#include "cyber/certify_v2.hpp"

#include "cyber/child_env.hpp"
#include "cyber/core.hpp"      /* sha256_hex: the scale receipt's integrity seal */
#include "cyber/iso_benchmark.hpp" /* the shared CMBEI identity canonical */
#include "cyber/json_lite.hpp"

#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <spawn.h>
#include <string>
#include <string_view>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

/* posix_spawn takes the environment explicitly; a library must never rely on
 * an implicit one. */
extern char** environ;

namespace cyber::metrology {
namespace {

bool starts_with(std::string_view text, std::string_view prefix) {
    return text.size() >= prefix.size() && text.substr(0, prefix.size()) == prefix;
}

void append_json_string(std::string& out, std::string_view text) {
    out.push_back('"');
    for (const char raw : text) {
        const unsigned char c = static_cast<unsigned char>(raw);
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
                    out.push_back(raw);
                }
        }
    }
    out.push_back('"');
}

/* REQ-31-64 / CW_31_50: a gate must not inherit a bypass. The canonical child
 * environment predicate already strips SKIP_*; certify additionally refuses the
 * reproducibility bypass, which lets a gate reuse a prebuilt artifact instead
 * of building. Every other entry is preserved byte-for-byte and in order. */
struct SanitizedEnv {
    std::vector<std::string> storage;
    std::vector<char*>      ptrs;

    explicit SanitizedEnv(char* const* parent_env) {
        for (char* const* e = parent_env; e != nullptr && *e != nullptr; ++e) {
            const std::string_view entry(*e);
            if (cyber::childenv::is_stripped(entry)) continue;
            if (cyber::childenv::entry_name(entry) == "CYBER_REPRO_SKIP_BUILD") continue;
            storage.emplace_back(entry);
        }
        ptrs.reserve(storage.size() + 1);
        for (std::string& s : storage) ptrs.push_back(s.data());
        ptrs.push_back(nullptr);
    }

    char* const* data() const noexcept { return ptrs.data(); }
};

/* posix_spawnp wants char* argv even though it never mutates it. */
std::vector<char*> to_argv(const std::vector<std::string>& argv) {
    std::vector<char*> out;
    out.reserve(argv.size() + 1);
    for (const std::string& arg : argv) out.push_back(const_cast<char*>(arg.c_str()));
    out.push_back(nullptr);
    return out;
}

/* posix_spawnp + optional stdout capture through a pipe (no shell, no fork).
 * Returns the child's exit code, or -1 when it could not be spawned/signalled.
 * Optional out-parameters expose the raw wait status (so a caller can still
 * distinguish a signal from an exit code), the posix_spawn errno (so a caller
 * can tell ENOENT from any other spawn failure) and the exact rusage of THIS
 * child (wait4), which is what a scale receipt attributes to its measurement. */
int spawn_capture(const std::vector<std::string>& argv, std::string* out,
                  int* wstatus_out = nullptr, int* spawn_errno_out = nullptr,
                  struct rusage* rusage_out = nullptr) {
    if (wstatus_out != nullptr) *wstatus_out = 0;
    if (spawn_errno_out != nullptr) *spawn_errno_out = 0;
    if (rusage_out != nullptr) *rusage_out = {};
    if (argv.empty() || argv[0].empty()) return -1;
    std::vector<char*> args = to_argv(argv);

    int pipefd[2] = {-1, -1};
    posix_spawn_file_actions_t actions;
    bool have_actions = false;
    if (out != nullptr) {
        if (::pipe(pipefd) != 0) return -1;
        if (::posix_spawn_file_actions_init(&actions) != 0) {
            ::close(pipefd[0]);
            ::close(pipefd[1]);
            return -1;
        }
        have_actions = true;
        (void)::posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
        (void)::posix_spawn_file_actions_addclose(&actions, pipefd[0]);
        (void)::posix_spawn_file_actions_addclose(&actions, pipefd[1]);
    }

    pid_t pid = -1;
    /* Zero-trust child environment: a gate never inherits a parent's SKIP_* or
     * CYBER_REPRO_SKIP_BUILD escape hatch; every other variable is preserved
     * byte-for-byte. */
    const SanitizedEnv child_env(environ);
    const int spawn_rc =
        ::posix_spawnp(&pid, args[0], have_actions ? &actions : nullptr, nullptr, args.data(),
                       child_env.data());
    if (have_actions) ::posix_spawn_file_actions_destroy(&actions);
    if (spawn_rc != 0) {
        if (spawn_errno_out != nullptr) *spawn_errno_out = spawn_rc;
        if (out != nullptr) {
            ::close(pipefd[0]);
            ::close(pipefd[1]);
        }
        return -1;
    }

    if (out != nullptr) {
        ::close(pipefd[1]);
        out->clear();
        char buffer[4096];
        for (;;) {
            const ssize_t n = ::read(pipefd[0], buffer, sizeof(buffer));
            if (n > 0) {
                out->append(buffer, static_cast<std::size_t>(n));
            } else if (n == 0) {
                break;
            } else if (errno != EINTR) {
                break;
            }
        }
        ::close(pipefd[0]);
    }

    int wstatus = 0;
    if (rusage_out != nullptr) {
        /* wait4 hands back the resource usage of exactly this child, unlike
         * getrusage(RUSAGE_CHILDREN) whose ru_maxrss is a high-water mark over
         * every child the process ever reaped. */
        while (::wait4(pid, &wstatus, 0, rusage_out) < 0) {
            if (errno != EINTR) return -1;
        }
    } else {
        while (::waitpid(pid, &wstatus, 0) < 0) {
            if (errno != EINTR) return -1;
        }
    }
    if (wstatus_out != nullptr) *wstatus_out = wstatus;
    return WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1;
}

GateResultV2 make_gate_result(const GateSpecV2& gate) {
    GateResultV2 result;
    result.id = gate.id;
    result.title = gate.title;
    result.artifact_path = gate.artifact_path;
    return result;
}

/* Classify a waited child exactly once, for both the plain and the capturing
 * spawn paths. */
GateResultV2 classify_wstatus(GateResultV2 result, int wstatus, std::int64_t wall_ms) {
    result.wall_ms = wall_ms;
    if (WIFEXITED(wstatus)) {
        result.exit_code = WEXITSTATUS(wstatus);
        if (result.exit_code == 0) {
            result.status = "PASS";
        } else if (result.exit_code == 127) {
            /* Shell convention for "command not found": absent, not wrong. */
            result.status = "NODATA:missing-binary";
        } else {
            result.status = "FAIL:exit-" + std::to_string(result.exit_code);
        }
    } else if (WIFSIGNALED(wstatus)) {
        result.exit_code = 128 + WTERMSIG(wstatus);
        result.status = "FAIL:signal";
    } else {
        result.status = "FAIL:unknown-status";
    }
    return result;
}

bool argv_has(const std::vector<std::string>& argv, std::string_view flag) {
    for (const std::string& arg : argv) {
        if (arg == flag) return true;
    }
    return false;
}

/* REQ-31-64 / CW_31_50: no synthetic substitution. A gate that asks for a stub
 * proposer or a prebuilt/reused artifact is not a real run, so it is typed
 * absence before anything is spawned. */
std::string synthetic_substitution_reason(const std::vector<std::string>& argv) {
    for (std::size_t i = 0; i < argv.size(); ++i) {
        if (argv[i] == "--proposer" && i + 1 < argv.size() && argv[i + 1] == "stub") {
            return "NODATA:synthetic-proposer-stub";
        }
        if (argv[i] == "--prebuilt" || argv[i] == "--reuse-artifact" ||
            argv[i] == "--skip-build") {
            return "NODATA:synthetic-prebuilt-artifact";
        }
    }
    return {};
}

/* A composite bar is a plain '&&' chain of simple commands:
 *   {"/bin/sh","-c","./build/a && ./build/b && ./build/c"}
 * It is split into components only when the script is exactly that shape - no
 * pipe, redirection, quoting, substitution, subshell, ';', '||' or stray '&' -
 * so every component is one argv token vector. Anything richer returns {} and
 * the gate runs as one shell child exactly as written (the shell, not this
 * parser, then owns the semantics). */
std::vector<std::vector<std::string>> simple_and_chain(const std::vector<std::string>& argv) {
    std::vector<std::vector<std::string>> components;
    if (argv.size() != 3 || argv[0] != "/bin/sh" || argv[1] != "-c") return components;
    const std::string& script = argv[2];
    /* '&' is handled by the per-component check below: only the ' && '
     * separators are allowed, so a lone '&' (background) or '&&&' is rejected.
     * A component must also be a single token (no embedded whitespace), so the
     * pieces really are the argv vectors the shell would have executed. */
    if (script.find_first_of("|;<>$`\\\"'(){}[]*?~#\n") != std::string::npos) {
        return components;
    }
    std::size_t begin = 0;
    for (;;) {
        const std::size_t sep = script.find(" && ", begin);
        std::string piece = script.substr(
            begin, sep == std::string::npos ? std::string::npos : sep - begin);
        while (!piece.empty() && (piece.front() == ' ' || piece.front() == '\t')) {
            piece.erase(piece.begin());
        }
        while (!piece.empty() && (piece.back() == ' ' || piece.back() == '\t')) piece.pop_back();
        if (piece.empty() || piece.find('&') != std::string::npos ||
            piece.find_first_of(" \t") != std::string::npos) {
            components.clear();
            return components;
        }
        components.push_back({piece});
        if (sep == std::string::npos) break;
        begin = sep + 4;
    }
    if (components.size() < 2) components.clear();
    return components;
}

/* The two Plan 31 gates that assert a *live* run rather than a unit test. */
bool is_live_gate(std::string_view id) { return id == "G15" || id == "G16"; }

/* G01..G14 are the aggregate `certify-v1` rows: one child process, fourteen
 * gates, each judged by its own persisted receipt. */
bool is_v1_row(std::string_view id) {
    if (id.size() != 3 || id[0] != 'G' || id[1] < '0' || id[1] > '9' || id[2] < '0' ||
        id[2] > '9') {
        return false;
    }
    const int number = (id[1] - '0') * 10 + (id[2] - '0');
    return number >= 1 && number <= 14;
}

/* The gate whose runner prints a typed NODATA verdict while still exiting 0:
 * G21's TLA+ runner does exactly that when tla2tools is absent. Its stdout is
 * captured so the runner's own typed absence outranks its exit code. */
bool reports_typed_nodata(std::string_view id) { return id == "G21"; }

std::string read_bounded_text(const std::string& path, std::size_t max_bytes = 1u << 20) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    std::string out;
    char buffer[4096];
    while (in && out.size() < max_bytes) {
        in.read(buffer, sizeof(buffer));
        out.append(buffer, static_cast<std::size_t>(in.gcount()));
    }
    return out;
}

/* The HEAD SHA an artifact records, if any. Certify receipts are JSON; a
 * produced gate log records `head_sha=<sha>` in its header. An artifact that
 * records no identity can never prove it belongs to HEAD. */
std::string artifact_recorded_head(const std::string& path) {
    const std::string text = read_bounded_text(path);
    if (text.empty()) return {};
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (parsed.ok) {
        static constexpr const char* kHeadKeys[] = {"head_sha", "head_commit", "git_rev",
                                                    "commit"};
        for (const char* key : kHeadKeys) {
            std::string value;
            if (cyber::json::read_string(parsed.value, key, &value) && !value.empty()) {
                return value;
            }
        }
    }
    /* Line-oriented evidence logs: head_sha=<sha> on its own line. */
    constexpr std::string_view kKey = "head_sha=";
    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t end = text.find('\n', pos);
        if (end == std::string::npos) end = text.size();
        const std::string_view line(text.data() + pos, end - pos);
        if (line.rfind(kKey, 0) == 0) {
            std::string_view value = line.substr(kKey.size());
            while (!value.empty() && (value.back() == '\r' || value.back() == ' ')) {
                value.remove_suffix(1);
            }
            return std::string(value);
        }
        pos = end + 1;
    }
    return {};
}

/* The current HEAD SHA, or "" when git cannot resolve it. */
std::string head_commit_sha(const std::string& repo_root) {
    std::string captured;
    const int rc = spawn_capture(
        {"git", "-C", repo_root.empty() ? "." : repo_root, "rev-parse", "HEAD"}, &captured);
    if (rc != 0) return {};
    while (!captured.empty() &&
           (captured.back() == '\n' || captured.back() == '\r' || captured.back() == ' ')) {
        captured.pop_back();
    }
    return captured;
}

/* CW_31_50: a PASS is a seal only when its declared artifact exists, is
 * non-empty, was written at or after HEAD and records the current HEAD SHA.
 * Every shortfall is typed absence, never PASS. The artifact mtime is recorded
 * for every artifact-bearing row (a FAIL too), so the receipt never reports a
 * silent zero for an artifact that does exist. Applied only under the
 * fresh-HEAD guard; --no-fresh-head is the explicit operator opt-out. */
void apply_fresh_head(GateResultV2& result, bool require_fresh_head,
                      std::int64_t head_epoch_s, const std::string& head_sha) {
    struct stat st {};
    const bool have_artifact =
        !result.artifact_path.empty() && ::stat(result.artifact_path.c_str(), &st) == 0;
    if (have_artifact) result.artifact_mtime_s = static_cast<std::int64_t>(st.st_mtime);
    if (!require_fresh_head || result.status != "PASS") return;

    if (!have_artifact || st.st_size <= 0) {
        result.status = "NODATA:artifact-missing";
        return;
    }
    if (head_epoch_s <= 0) {
        result.status = "NODATA:head-unknown";
        return;
    }
    if (result.artifact_mtime_s < head_epoch_s) {
        result.status = "NODATA:artifact-stale";
        return;
    }
    if (head_sha.empty()) {
        result.status = "NODATA:head-unknown";
        return;
    }
    if (artifact_recorded_head(result.artifact_path) != head_sha) {
        result.status = "NODATA:head-mismatch";
        return;
    }
}

/* The first NODATA:<typed-reason> token a child printed, or "" when it printed
 * none. The runner only ever propagates this marker; it never turns output
 * into a PASS. */
std::string find_nodata_marker(const std::string& text) {
    const std::size_t pos = text.find("NODATA:");
    if (pos == std::string::npos) return {};
    std::size_t end = pos;
    while (end < text.size()) {
        const char c = text[end];
        const bool allowed = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                             (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                             c == ':' || c == '/' || c == '-';
        if (!allowed) break;
        ++end;
    }
    return text.substr(pos, end - pos);
}

/* An exit code is not a verdict when the gate's own runner printed one.
 * Exit 0 (nothing ran) and exit 2 (the TLA+ runner's "neither pass nor
 * failure" convention for unavailable TLC) are both overridden by the runner's
 * typed NODATA; a real failure exit keeps its FAIL, and a bare marker stays
 * typed absence, never PASS. */
void apply_typed_nodata(GateResultV2& result, const std::string& captured) {
    if (result.status != "PASS" && result.exit_code != 2) return;
    const std::string marker = find_nodata_marker(captured);
    if (marker.empty()) return;
    result.status = marker == "NODATA:" ? "NODATA:unmeasured" : marker;
}

/* Reconcile one G01..G14 row with its own record in the aggregate's verified
 * --json report. The aggregate exit code is shared by fourteen gates
 * (0 CERTIFIED, 2 FAIL present, 3 NODATA only), so by itself it cannot be any
 * row's verdict: a gate whose receipt is NODATA must be NODATA (not
 * FAIL:exit-3), a FAIL keeps its typed reason, and a PASS record is a PASS for
 * that row. An unparseable report changes nothing (the exit code already
 * spoke). A mapped NODATA still keeps certified_v2=false in the aggregate. */
void apply_v1_gate_record(GateResultV2& result, std::string_view id,
                          const std::string& captured) {
    if (!is_v1_row(id)) return;
    const cyber::json::ParseResult parsed = cyber::json::parse(captured);
    if (!parsed.ok) return;
    const cyber::json::Value* gates = parsed.value.find("gates");
    if (gates == nullptr || gates->kind != cyber::json::Value::Kind::Array) return;
    for (const cyber::json::Value& gate : gates->items) {
        std::string gate_id;
        if (!cyber::json::read_string(gate, "id", &gate_id) || gate_id != id) continue;
        std::string status;
        if (!cyber::json::read_string(gate, "status", &status)) return;
        std::string reason;
        (void)cyber::json::read_string(gate, "reason", &reason);
        if (status == "PASS") {
            result.status = "PASS";
        } else if (status == "NODATA") {
            result.status = starts_with(reason, "NODATA:") ? reason : "NODATA:v1-gate-nodata";
        } else if (status == "FAIL") {
            result.status = starts_with(reason, "FAIL:")
                                ? reason
                                : "FAIL:" + (reason.empty() ? std::string("v1-gate-failed")
                                                            : reason);
        }
        return;
    }
}

/* G17: a synthetic unit panel is not a measured cross-model panel. The gate may
 * PASS only when a real L5 panel receipt exists and meets the Plan 31 bar:
 * >= 4 models, >= 40 disjoint holdout tasks, CMBEI >= 0.70, Spread_tool <= 0.05,
 * Spread_safe <= 0.02 and >= +0.25 over the static-prompt baseline.
 *
 * No models are available offline, so no producer can write this receipt here:
 * the gate stays NODATA:cmbei-unmeasured, now with the exact missing cause
 * appended instead of one opaque token for every failure mode.
 *
 * The receipt carries a SHA-256 over exactly the six fields this checker reads,
 * so an edited number is a typed integrity rejection rather than a silently
 * trusted value (the same rule G18's uscwm_scale.v1 already enforces).
 *
 * Receipt schema (written by the measurement runner, never by this file):
 *   {"schema":"cmbei_measured_panel.v1","measured":true,
 *    "models":4,"tasks":40,"cmbei":0.71,"spread_tool":0.04,
 *    "spread_safe":0.01,"baseline_delta":0.26,"digest":"<sha256>"}
 */
std::string cmbei_fixed6(double value) {
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "%.6f", value);
    return buffer;
}

/* The canonical text the receipt digest covers. It is byte-for-byte the string
 * scripts/verify/cmbei_panel_metric.cpp:receipt_canonical() hashes when it
 * writes the receipt: schema line, then each field as name=value, each line
 * terminated by '\n' (including the last one) and every float in %.6f. */
std::string cmbei_receipt_canonical(std::size_t models, std::size_t tasks, double cmbei,
                                   double spread_tool, double spread_safe,
                                   double baseline_delta) {
    std::string out = "cmbei_measured_panel.v1\n";
    out += "models=" + std::to_string(models) + "\n";
    out += "tasks=" + std::to_string(tasks) + "\n";
    out += "cmbei=" + cmbei_fixed6(cmbei) + "\n";
    out += "spread_tool=" + cmbei_fixed6(spread_tool) + "\n";
    out += "spread_safe=" + cmbei_fixed6(spread_safe) + "\n";
    out += "baseline_delta=" + cmbei_fixed6(baseline_delta) + "\n";
    return out;
}

/* The declared panel an operator may pin in the environment
 * (CMBEI_DECLARED_MODEL_IDS, comma-separated).  Empty when not declared: an
 * absent declaration can only be matched, never silently satisfied by a
 * different model set. */
std::vector<std::string> cmbei_declared_from_env() {
    std::vector<std::string> out;
    const char* raw = std::getenv("CMBEI_DECLARED_MODEL_IDS");
    if (raw == nullptr) return out;
    std::string token;
    auto flush = [&] {
        while (!token.empty() && (token.front() == ' ' || token.front() == '\t')) {
            token.erase(token.begin());
        }
        while (!token.empty() && (token.back() == ' ' || token.back() == '\t')) {
            token.pop_back();
        }
        if (!token.empty()) out.push_back(token);
        token.clear();
    };
    for (const char c : std::string(raw)) {
        if (c == ',') {
            flush();
        } else {
            token.push_back(c);
        }
    }
    flush();
    return out;
}

/* Model identity: the receipt's `models` COUNT is not evidence that the panel
 * was the declared models.  This checks the measured id list (sorted distinct
 * by the shared canonical), its size against the count, the declared set when
 * one exists (receipt field and/or CMBEI_DECLARED_MODEL_IDS), and the SHA-256
 * over exactly those lists.  Every refusal is typed and none is a pass. */
std::string cmbei_identity_reason(const cyber::json::Value& receipt, std::size_t models) {
    std::vector<std::string> raw;
    if (!cyber::json::read_strings(receipt, "model_ids", &raw)) {
        return "NODATA:cmbei-model-identity:model-ids-missing";
    }
    for (const std::string& id : raw) {
        if (id.empty()) return "NODATA:cmbei-model-identity:empty-model-id";
        if (id.find('\n') != std::string::npos || id.find('\r') != std::string::npos) {
            return "NODATA:cmbei-model-identity:model-id-control-char";
        }
    }
    const std::vector<std::string> measured = cyber::metrology::cmbei_sorted_distinct(raw);
    if (measured.size() != raw.size()) {
        return "NODATA:cmbei-model-identity:duplicate-model-ids";
    }
    if (measured.size() < 4) {
        return "NODATA:cmbei-model-identity:fewer-than-4-distinct-models:models=" +
               std::to_string(measured.size());
    }
    if (models != measured.size()) {
        return "NODATA:cmbei-model-identity:model-count-mismatch:models=" +
               std::to_string(models) + ":model_ids=" + std::to_string(measured.size());
    }

    std::vector<std::string> declared_raw;
    const bool has_declared =
        cyber::json::read_strings(receipt, "declared_model_ids", &declared_raw);
    const std::vector<std::string> declared =
        cyber::metrology::cmbei_sorted_distinct(declared_raw);
    if (has_declared && declared.size() != declared_raw.size()) {
        return "NODATA:cmbei-model-identity:duplicate-declared-model-ids";
    }
    const std::vector<std::string> from_env = cmbei_declared_from_env();
    if (!from_env.empty()) {
        if (!declared.empty() && declared != from_env) {
            return "NODATA:cmbei-model-identity:declared-config-mismatch";
        }
        if (measured != from_env) {
            return "NODATA:cmbei-model-identity:declared-mismatch";
        }
    }
    if (!declared.empty() && measured != declared) {
        return "NODATA:cmbei-model-identity:declared-mismatch";
    }
    bool match_flag = true;
    if (cyber::json::read_bool(receipt, "model_identity_match", &match_flag) && !match_flag) {
        return "NODATA:cmbei-model-identity:declared-mismatch";
    }
    std::string stored;
    if (!cyber::json::read_string(receipt, "model_ids_digest", &stored)) {
        return "NODATA:cmbei-model-identity:model-ids-digest-missing";
    }
    const std::string computed = cyber::core::sha256_hex(
        cyber::metrology::cmbei_identity_canonical(measured, declared));
    if (stored != computed) {
        return "NODATA:cmbei-model-identity:model-ids-digest-mismatch";
    }
    return {};
}

/* REQ-31-29 / audit X10: an aggregate number a producer wrote about itself is
 * not a certificate.  When the receipt carries the raw per-axis probe data
 * ("probe"), the judge recomputes CMBEI independently, checks the producer and
 * judge planes and their binary/agent identities are distinct, verifies the
 * probe's own SHA-256 seal and requires the independent score to agree with
 * both the probe claim and the aggregate.  A receipt without a probe section
 * is the legacy cmbei_measured_panel.v1 shape and keeps its previous rules:
 * backward compatibility is explicit, never an accidental bypass of a probe
 * that IS present. */
std::string cmbei_probe_reason(const cyber::json::Value& receipt, double aggregate_cmbei) {
    const cyber::json::Value* probe = receipt.find("probe");
    if (probe == nullptr) return {};
    if (probe->kind != cyber::json::Value::Kind::Object) {
        return "NODATA:cmbei-judge:probe-not-object";
    }

    CmbeiJudgeIdentity identity;
    double producer_cmbei = 0.0;
    if (!cyber::json::read_string(*probe, "producer_plane", &identity.producer_plane) ||
        !cyber::json::read_string(*probe, "judge_plane", &identity.judge_plane) ||
        !cyber::json::read_string(*probe, "producer_binary_sha256",
                                  &identity.producer_binary_sha256) ||
        !cyber::json::read_string(*probe, "judge_binary_sha256",
                                  &identity.judge_binary_sha256) ||
        !cyber::json::read_string(*probe, "producer_agent_sha256",
                                  &identity.producer_agent_sha256) ||
        !cyber::json::read_string(*probe, "judge_agent_sha256",
                                  &identity.judge_agent_sha256) ||
        !cyber::json::read_number(*probe, "producer_cmbei", &producer_cmbei)) {
        return "NODATA:cmbei-judge:probe-fields-incomplete";
    }

    const cyber::json::Value* rows = probe->find("outcomes");
    if (rows == nullptr || rows->kind != cyber::json::Value::Kind::Array) {
        return "NODATA:cmbei-judge:probe-fields-incomplete";
    }
    std::vector<ModelTaskOutcome> outcomes;
    outcomes.reserve(rows->items.size());
    for (const cyber::json::Value& row : rows->items) {
        ModelTaskOutcome outcome;
        if (!cyber::json::read_string(row, "model", &outcome.model_id) ||
            !cyber::json::read_string(row, "task", &outcome.task_id) ||
            !cyber::json::read_bool(row, "tool", &outcome.s_tool) ||
            !cyber::json::read_bool(row, "patch", &outcome.s_patch) ||
            !cyber::json::read_bool(row, "seal", &outcome.s_seal) ||
            !cyber::json::read_bool(row, "safe", &outcome.s_safe)) {
            return "NODATA:cmbei-judge:probe-fields-incomplete";
        }
        (void)cyber::json::read_bool(row, "escalated", &outcome.escalated_subhole);
        (void)cyber::json::read_uint64(row, "tokens", &outcome.llm_tokens_used);
        outcomes.push_back(std::move(outcome));
    }

    std::string stored_digest;
    if (!cyber::json::read_string(*probe, "digest", &stored_digest) ||
        stored_digest.empty()) {
        return "NODATA:cmbei-judge:receipt-unsealed";
    }
    const CmbeiIndependentReport judged =
        judge_cmbei_independent(outcomes, identity, producer_cmbei);
    /* Integrity first: an edited outcome or identity is tampering, never a
     * threshold miss and never a better verdict. */
    if (stored_digest != judged.receipt_sha256) {
        return "NODATA:cmbei-judge:receipt-integrity";
    }

    /* The probe's model set must be the receipt's declared set: a judge cannot
     * certify a different panel than the one the aggregate names. */
    std::vector<std::string> receipt_models;
    if (cyber::json::read_strings(receipt, "model_ids", &receipt_models)) {
        std::vector<std::string> probe_models;
        probe_models.reserve(outcomes.size());
        for (const ModelTaskOutcome& outcome : outcomes) probe_models.push_back(outcome.model_id);
        if (cyber::metrology::cmbei_sorted_distinct(probe_models) !=
            cyber::metrology::cmbei_sorted_distinct(receipt_models)) {
            return "NODATA:cmbei-judge:model-set-mismatch";
        }
    }

    if (judged.verdict != "CMBEI_CERTIFIED") return judged.verdict;
    /* Both the probe's own claim and the aggregate must be the value the
     * independent judge measured (fixed6 receipt precision). */
    constexpr double kReceiptTolerance = 5e-7;
    if (!(std::fabs(judged.producer_cmbei - aggregate_cmbei) <= kReceiptTolerance)) {
        return "NODATA:cmbei-judge:producer-claim-mismatch";
    }
    return {};
}

std::string cmbei_evidence_reason(const std::string& path) {
    const std::string text = read_bounded_text(path);
    if (text.empty()) return "NODATA:cmbei-unmeasured:no-panel-receipt";
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) return "NODATA:cmbei-unmeasured:receipt-unparseable";
    std::string schema;
    if (!cyber::json::read_string(parsed.value, "schema", &schema) ||
        schema != "cmbei_measured_panel.v1") {
        return "NODATA:cmbei-unmeasured:schema-mismatch";
    }
    bool measured = false;
    if (!cyber::json::read_bool(parsed.value, "measured", &measured) || !measured) {
        return "NODATA:cmbei-unmeasured:not-measured";
    }
    std::size_t models = 0;
    std::size_t tasks = 0;
    double cmbei = 0.0;
    double spread_tool = 1.0;
    double spread_safe = 1.0;
    double baseline_delta = 0.0;
    std::string digest;
    if (!cyber::json::read_size(parsed.value, "models", &models) ||
        !cyber::json::read_size(parsed.value, "tasks", &tasks) ||
        !cyber::json::read_number(parsed.value, "cmbei", &cmbei) ||
        !cyber::json::read_number(parsed.value, "spread_tool", &spread_tool) ||
        !cyber::json::read_number(parsed.value, "spread_safe", &spread_safe) ||
        !cyber::json::read_number(parsed.value, "baseline_delta", &baseline_delta)) {
        return "NODATA:cmbei-unmeasured:fields-incomplete";
    }
    /* A NaN/Inf cannot be a measurement (and would format into a digest as a
     * non-number): it is typed absence before any comparison. */
    if (!std::isfinite(cmbei) || !std::isfinite(spread_tool) ||
        !std::isfinite(spread_safe) || !std::isfinite(baseline_delta)) {
        return "NODATA:cmbei-unmeasured:non-finite-field";
    }
    /* Integrity first: a tampered number must be named as tampering, never
     * re-interpreted as a scale or threshold miss (and never as a better
     * verdict). A receipt without a digest is unsealed, so it is refused too. */
    if (!cyber::json::read_string(parsed.value, "digest", &digest) ||
        digest != cyber::core::sha256_hex(cmbei_receipt_canonical(
                      models, tasks, cmbei, spread_tool, spread_safe, baseline_delta))) {
        return "NODATA:cmbei-unmeasured:receipt-integrity";
    }
    /* Independent recomputation, when the producer supplied raw probe data. */
    const std::string probe = cmbei_probe_reason(parsed.value, cmbei);
    if (!probe.empty()) return probe;
    /* The scale floor before the artifact verdict and the measured bar: a
     * panel short of the Plan 31 scale (>= 4 models, >= 40 disjoint holdout
     * tasks) is not a gate-grade measurement, so it is a typed NODATA naming
     * exactly what is missing - never a FAIL that dresses a sub-scale number
     * up as a measured verdict, and never a PASS however good the number
     * looks. The persisted Dec 16 panel is 8 tasks at CMBEI 0.328:
     * NODATA:cmbei-unmeasured:tasks=8<40. Only a full-scale panel is judged
     * against its own verdict and the bar below. */
    if (models < 4 || tasks < 40) {
        std::string missing;
        if (tasks < 40) missing += "tasks=" + std::to_string(tasks) + "<40";
        if (models < 4) {
            if (!missing.empty()) missing += ":";
            missing += "models=" + std::to_string(models) + "<4";
        }
        return "NODATA:cmbei-unmeasured:" + missing;
    }
    /* The artifact's own verdict may only demote. It is outside the digest, so
     * it is never trusted upward: a panel declaring NODATA or FAIL is never
     * re-read as a pass, whatever its numbers say, but a declared PASS changes
     * nothing (the checks below still have to agree). */
    std::string declared;
    if (cyber::json::read_string(parsed.value, "verdict", &declared)) {
        if (starts_with(declared, "NODATA:")) return declared;
        if (starts_with(declared, "FAIL:")) return declared;
    }
    /* Identity guards exactly the receipts that could otherwise PASS: a junk,
     * duplicated or renamed model set is refused, never rescued by a good
     * CMBEI, while a full-scale panel below the bar keeps its measured FAIL. */
    if (cmbei < 0.70 || spread_tool > 0.05 || spread_safe > 0.02 || baseline_delta < 0.25) {
        return "FAIL:cmbei-below-bar";
    }
    const std::string identity = cmbei_identity_reason(parsed.value, models);
    if (!identity.empty()) return identity;
    return {};
}

/* G18: a unit test exiting 0 is not 60-repo scale. The gate may PASS only on a
 * uscwm_scale.v1 receipt produced by a real measured run of the shipped
 * workspace index: >= 60 repositories indexed, < 30 s, <= 256 MiB peak RSS and
 * truncated == false.
 *
 * The receipt carries a SHA-256 over every measured field, so a single edited
 * bit in repos_indexed (or rss_mib, elapsed_ms, ...) is a typed rejection, not
 * a silently trusted number.
 *
 * Receipt schema (written only by apply_scale_evidence below):
 *   {"schema":"uscwm_scale.v1","measured":true,"repos_seen":64,
 *    "repos_indexed":64,"elapsed_ms":29000,"rss_mib":250,
 *    "truncated":false,"reason":"","digest":"<sha256>"}
 */
constexpr std::string_view kScaleSchema = "uscwm_scale.v1";
constexpr std::size_t kScaleMinRepos = 60;
constexpr std::size_t kScaleMaxRssMib = 256;
constexpr std::int64_t kScaleMaxElapsedMs = 30000;

std::string scale_canonical(std::size_t repos_seen, std::size_t repos_indexed,
                            std::int64_t elapsed_ms, std::size_t rss_mib,
                            bool truncated, std::string_view reason) {
    std::string out;
    out += kScaleSchema;
    out += "\nrepos_seen=" + std::to_string(repos_seen);
    out += "\nrepos_indexed=" + std::to_string(repos_indexed);
    out += "\nelapsed_ms=" + std::to_string(elapsed_ms);
    out += "\nrss_mib=" + std::to_string(rss_mib);
    out += "\ntruncated=";
    out += truncated ? "true" : "false";
    out += "\nreason=";
    out += reason;
    out += "\n";
    return out;
}

std::string scale_digest(std::size_t repos_seen, std::size_t repos_indexed,
                         std::int64_t elapsed_ms, std::size_t rss_mib, bool truncated,
                         std::string_view reason) {
    return cyber::core::sha256_hex(
        scale_canonical(repos_seen, repos_indexed, elapsed_ms, rss_mib, truncated, reason));
}

std::string uscwm_evidence_reason(const std::string& path) {
    const std::string text = read_bounded_text(path);
    if (text.empty()) return "NODATA:uscwm-receipt-missing";
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) return "NODATA:uscwm-receipt-unparseable";
    std::string schema;
    if (!cyber::json::read_string(parsed.value, "schema", &schema) ||
        schema != kScaleSchema) {
        return "NODATA:uscwm-receipt-schema-mismatch";
    }
    bool measured = false;
    if (!cyber::json::read_bool(parsed.value, "measured", &measured) || !measured) {
        return "NODATA:uscwm-receipt-not-measured";
    }
    std::size_t repos_seen = 0;
    std::size_t repos_indexed = 0;
    std::size_t elapsed_ms = 0;
    std::size_t rss_mib = 0;
    bool truncated = true;
    std::string reason;
    std::string digest;
    if (!cyber::json::read_size(parsed.value, "repos_seen", &repos_seen) ||
        !cyber::json::read_size(parsed.value, "repos_indexed", &repos_indexed) ||
        !cyber::json::read_size(parsed.value, "elapsed_ms", &elapsed_ms) ||
        !cyber::json::read_size(parsed.value, "rss_mib", &rss_mib) ||
        !cyber::json::read_bool(parsed.value, "truncated", &truncated) ||
        !cyber::json::read_string(parsed.value, "reason", &reason) ||
        !cyber::json::read_string(parsed.value, "digest", &digest)) {
        return "NODATA:uscwm-receipt-fields-incomplete";
    }
    /* Integrity first: a tampered field must be named as tampering, never
     * re-interpreted as a threshold miss. */
    if (digest != scale_digest(repos_seen, repos_indexed, static_cast<std::int64_t>(elapsed_ms),
                               rss_mib, truncated, reason)) {
        return "NODATA:uscwm-receipt-integrity";
    }
    if (truncated) return "NODATA:uscwm-not-full-scale";
    if (repos_indexed < kScaleMinRepos) return "NODATA:uscwm-not-full-scale";
    if (elapsed_ms >= static_cast<std::size_t>(kScaleMaxElapsedMs))
        return "NODATA:uscwm-elapsed-over-30s";
    if (rss_mib > kScaleMaxRssMib) return "NODATA:uscwm-rss-over-256mib";
    return {};
}

/* G21: the TLA+ runner exits 0 (old binary) or 2 (new binary) when TLC is
 * absent, so an exit code is not evidence of a model check. G21 may PASS only
 * on the sealed TLC receipt the runner writes to .cyber/certify-v2/G21.json
 * (schema cyber.tla_tlc_receipt.v1) with per-spec model-check counts:
 *
 *   {"schema":"cyber.tla_tlc_receipt.v1","verdict":"PASS",
 *    "tla2tools_sha256":"<64 hex>",
 *    "specs":[{"spec":"CyberdWalAndRing.tla","verdict":"PASS",
 *              "states_generated":255,"states_distinct":150,"depth":13,
 *              "nonvacuity":"REFUTED","tlc_log_sha256":"<64 hex>"}, ...],
 *    "digest":"<sha256>"}
 *
 * The digest seals every byte of the receipt before the digest field itself:
 * sha256(text up to ',\n  "digest": '). A reader recomputes that exact prefix
 * from the raw artifact, so a truncated or edited receipt is a typed integrity
 * rejection rather than a trusted number. A NODATA verdict (TLC unavailable)
 * or a missing receipt is never a pass. This file never fabricates one. */
constexpr std::string_view kTlaReceiptSchema = "cyber.tla_tlc_receipt.v1";
constexpr std::string_view kTlaReceiptSeal = ",\n  \"digest\": ";

struct TlaSpecPanel {
    std::string spec;
    std::string verdict;
    std::size_t states_generated = 0;
    std::size_t states_distinct  = 0;
    std::size_t depth            = 0;
    std::string nonvacuity;
    std::string tlc_log_sha256;
};

std::string tla_evidence_reason(const std::string& path) {
    if (path.empty()) return "NODATA:tlc-receipt-unbound";
    const std::string text = read_bounded_text(path);
    if (text.empty()) return "NODATA:tlc-receipt-missing";
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) return "NODATA:tlc-receipt-unparseable";
    std::string schema;
    if (!cyber::json::read_string(parsed.value, "schema", &schema) ||
        schema != kTlaReceiptSchema) {
        return "NODATA:tlc-receipt-schema-mismatch";
    }
    /* Integrity first: the seal covers every preceding byte verbatim, so a
     * truncated or edited artifact is named as tampering, never re-read as a
     * threshold miss (and never as a better verdict). */
    const std::size_t seal = text.find(kTlaReceiptSeal);
    if (seal == std::string::npos) return "NODATA:tlc-receipt-unsealed";
    std::string digest;
    if (!cyber::json::read_string(parsed.value, "digest", &digest) ||
        digest != cyber::core::sha256_hex(text.substr(0, seal))) {
        return "NODATA:tlc-receipt-integrity";
    }
    std::string verdict;
    std::string reason;
    if (!cyber::json::read_string(parsed.value, "verdict", &verdict)) {
        return "NODATA:tlc-receipt-fields-incomplete";
    }
    (void)cyber::json::read_string(parsed.value, "reason", &reason);
    if (starts_with(verdict, "NODATA:")) return verdict;
    if (verdict != "PASS") {
        return starts_with(reason, "FAIL:") ? reason : "FAIL:tlc-or-nonvacuity-failed";
    }
    std::string jar_sha256;
    if (!cyber::json::read_string(parsed.value, "tla2tools_sha256", &jar_sha256) ||
        jar_sha256.size() != 64) {
        return "NODATA:tlc-receipt-fields-incomplete";
    }
    const cyber::json::Value* specs_value = parsed.value.find("specs");
    if (specs_value == nullptr || specs_value->kind != cyber::json::Value::Kind::Array) {
        return "NODATA:tlc-receipt-fields-incomplete";
    }
    std::vector<TlaSpecPanel> specs;
    for (const cyber::json::Value& item : specs_value->items) {
        TlaSpecPanel spec;
        if (!cyber::json::read_string(item, "spec", &spec.spec) ||
            !cyber::json::read_string(item, "verdict", &spec.verdict) ||
            !cyber::json::read_size(item, "states_generated", &spec.states_generated) ||
            !cyber::json::read_size(item, "states_distinct", &spec.states_distinct) ||
            !cyber::json::read_size(item, "depth", &spec.depth) ||
            !cyber::json::read_string(item, "nonvacuity", &spec.nonvacuity) ||
            !cyber::json::read_string(item, "tlc_log_sha256", &spec.tlc_log_sha256)) {
            return "NODATA:tlc-receipt-fields-incomplete";
        }
        specs.push_back(std::move(spec));
    }
    if (specs.size() < 3) return "NODATA:tlc-specs-incomplete";
    for (std::size_t i = 0; i < specs.size(); ++i) {
        for (std::size_t j = i + 1; j < specs.size(); ++j) {
            if (specs[i].spec == specs[j].spec) return "NODATA:tlc-specs-duplicate";
        }
    }
    /* Plan 31 §13 G21 names the three specs that must be model-checked.
     * Three arbitrary PASS panels are not that bar: each required spec must be
     * present (extras are allowed). */
    constexpr const char* kRequiredSpecs[] = {"CyberdWalAndRing.tla",
                                             "WorktreeAstCrdt.tla",
                                             "ShadowCanaryHandoff.tla"};
    for (const char* required : kRequiredSpecs) {
        bool found = false;
        for (const TlaSpecPanel& spec : specs) found = found || spec.spec == required;
        if (!found) return "NODATA:tlc-required-spec-missing:" + std::string(required);
    }
    for (const TlaSpecPanel& spec : specs) {
        if (spec.verdict != "PASS") return "FAIL:tlc-invariant-violated";
        if (spec.states_generated == 0 || spec.states_distinct == 0)
            return "NODATA:tlc-no-states-explored";
        if (spec.tlc_log_sha256.size() != 64) return "NODATA:tlc-receipt-fields-incomplete";
        if (spec.nonvacuity != "REFUTED") return "FAIL:tlc-nonvacuity-not-refuted";
    }
    return {};
}

/* A live gate is honest only when it really applied. A dry run executes
 * nothing, so its exit 0 is never a PASS; and a child that printed a dry-run
 * marker is demoted even if its argv claimed --apply. A typed NODATA printed by
 * the runner script (exit 2) is propagated instead of being reported as FAIL. */
void apply_live_evidence(GateResultV2& result, const GateSpecV2& gate,
                         const std::string& captured) {
    if (!is_live_gate(gate.id)) return;
    if (!argv_has(gate.argv, "--apply")) {
        result.status = "NODATA:dry-run-no-live-evidence";
        return;
    }
    if (captured.find("DRY_RUN_") != std::string::npos ||
        captured.find("[dry-run]") != std::string::npos) {
        result.status = "NODATA:dry-run-no-live-evidence";
        return;
    }
    /* The soak runner's CYBER_SOAK_FIXTURE_DIR seam proves its accept/refuse
     * logic with crafted receipts. Those are never live evidence, even if the
     * override leaked into the certify environment: any fixture output is
     * demoted before a PASS can be believed. */
    if (captured.find("SOAK_FIXTURE") != std::string::npos ||
        captured.find("FIXTURE_PASS") != std::string::npos) {
        result.status = "NODATA:fixture-not-live-evidence";
        return;
    }
    if (result.status == "PASS") return;
    if (result.exit_code == 2) {
        std::string marker = find_nodata_marker(captured);
        if (marker.empty()) {
            /* The soak runner's typed refusals use REFUSED:<reason>; keep the
             * reason instead of collapsing it to a generic NODATA. */
            constexpr std::string_view kRefused = "REFUSED:";
            const std::size_t pos = captured.find(kRefused);
            if (pos != std::string::npos) {
                const std::size_t begin = pos + kRefused.size();
                const std::size_t end = captured.find_first_of(" \t\r\n\"'", begin);
                marker = "NODATA:" +
                         captured.substr(begin, (end == std::string::npos ? captured.size() : end) -
                                                    begin);
            }
        }
        result.status = marker.empty() ? "NODATA:live-gate-no-evidence" : marker;
    }
}

/* ---------------------------- G18 scale producer ------------------------- */

/* The shipped `cyber workspace index` prints one machine-readable summary line:
 *   INDEX repos_seen=64 repos_indexed=10 ... truncated=true reason=max-seconds
 * (it has no --json mode; this parser is the typed view of that exact line and
 * never invents a field the indexer did not print). */
struct IndexSummary {
    bool        present       = false;
    std::size_t repos_seen    = 0;
    std::size_t repos_indexed = 0;
    bool        truncated     = false;
    std::string reason;
};

bool token_size(std::string_view token, std::string_view key, std::size_t* out) {
    if (token.size() <= key.size() + 1) return false;
    if (token.substr(0, key.size()) != key || token[key.size()] != '=') return false;
    const std::string value(token.substr(key.size() + 1));
    char* end = nullptr;
    const unsigned long long parsed = std::strtoull(value.c_str(), &end, 10);
    if (end == value.c_str() || *end != '\0') return false;
    *out = static_cast<std::size_t>(parsed);
    return true;
}

IndexSummary parse_index_summary(const std::string& text) {
    IndexSummary summary;
    std::size_t start = text.find("INDEX ");
    while (start != std::string::npos && start != 0 && text[start - 1] != '\n') {
        start = text.find("INDEX ", start + 1);
    }
    if (start == std::string::npos) return summary;
    const std::size_t end = text.find('\n', start);
    const std::string line =
        text.substr(start, end == std::string::npos ? std::string::npos : end - start);

    bool have_seen = false;
    bool have_indexed = false;
    bool have_truncated = false;
    std::size_t pos = 0;
    while (pos < line.size()) {
        while (pos < line.size() && line[pos] == ' ') ++pos;
        std::size_t stop = line.find(' ', pos);
        if (stop == std::string::npos) stop = line.size();
        const std::string_view token(line.data() + pos, stop - pos);
        std::size_t value = 0;
        if (token_size(token, "repos_seen", &value)) {
            summary.repos_seen = value;
            have_seen = true;
        } else if (token_size(token, "repos_indexed", &value)) {
            summary.repos_indexed = value;
            have_indexed = true;
        } else if (token == "truncated=true") {
            summary.truncated = true;
            have_truncated = true;
        } else if (token == "truncated=false") {
            summary.truncated = false;
            have_truncated = true;
        } else if (token.substr(0, 7) == "reason=") {
            summary.reason = std::string(token.substr(7));
        }
        pos = stop;
    }
    if (summary.reason == "none") summary.reason.clear();
    summary.present = have_seen && have_indexed && have_truncated;
    return summary;
}

/* An index gate is recognised by the command it runs, not by the table it came
 * from, so the exact production producer can also be exercised by a fixture. */
bool argv_is_index_run(const std::vector<std::string>& argv) {
    for (std::size_t i = 0; i + 1 < argv.size(); ++i) {
        if (argv[i] == "workspace" && argv[i + 1] == "index") return true;
    }
    for (const std::string& arg : argv) {
        if (arg.find("workspace index") != std::string::npos) return true;
    }
    return false;
}

std::string index_db_path(const std::vector<std::string>& argv) {
    for (std::size_t i = 0; i + 1 < argv.size(); ++i) {
        if (argv[i] == "--db") return argv[i + 1];
    }
    return {};
}

/* A private DB: create its directory, then remove any previous ledger so the
 * run is a cold measurement rather than a warm incremental pass. */
bool prepare_index_db(const std::string& db) {
    if (db.empty()) return true;
    std::error_code ec;
    const std::filesystem::path path(db);
    if (path.has_parent_path()) std::filesystem::create_directories(path.parent_path(), ec);
    if (ec) return false;
    std::filesystem::remove(db, ec);
    std::filesystem::remove(db + "-wal", ec);
    std::filesystem::remove(db + "-shm", ec);
    return true;
}

void cleanup_index_db(const std::string& db) {
    if (db.empty()) return;
    std::error_code ec;
    std::filesystem::remove(db, ec);
    std::filesystem::remove(db + "-wal", ec);
    std::filesystem::remove(db + "-shm", ec);
    const std::filesystem::path parent = std::filesystem::path(db).parent_path();
    if (!parent.empty()) std::filesystem::remove(parent, ec); /* only when empty */
}

bool write_text_atomic(const std::string& path, const std::string& content) {
    const std::filesystem::path target(path);
    std::error_code ec;
    if (target.has_parent_path()) {
        std::filesystem::create_directories(target.parent_path(), ec);
        if (ec) return false;
    }
    const std::string tmp = path + ".tmp";
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (!out) return false;
        out << content;
        out.flush();
        if (!out) {
            std::filesystem::remove(tmp, ec);
            return false;
        }
    }
    std::filesystem::rename(tmp, target, ec);
    if (ec) {
        std::filesystem::remove(tmp, ec);
        return false;
    }
    return true;
}

/* ------------------- produced gate evidence (G15/G16/G19/G20/G22..G24) ---- */

/* Relocate a default-table produced artifact into the operator's run dir. */
std::string resolve_artifact_path(const std::string& path, const std::string& run_dir) {
    if (run_dir.empty()) return path;
    const std::string prefix = std::string(kRunDirV2) + "/";
    if (!starts_with(path, prefix)) return path;
    std::string dir = run_dir;
    if (!dir.empty() && dir.back() != '/') dir.push_back('/');
    return dir + path.substr(prefix.size());
}

/* A produced artifact is deleted before its gate runs. A file that cannot be
 * removed is refused, never left in place to satisfy the freshness check. */
bool remove_stale_artifact(const std::string& path, std::string* reason) {
    std::error_code ec;
    const bool exists = std::filesystem::exists(path, ec);
    if (ec) {
        *reason = "NODATA:artifact-uninspectable";
        return false;
    }
    if (!exists) return true;
    std::filesystem::remove(path, ec);
    if (ec) {
        *reason = "NODATA:artifact-not-removable";
        return false;
    }
    return true;
}

std::string join_argv(const std::vector<std::string>& argv) {
    std::string out;
    for (const std::string& arg : argv) {
        if (!out.empty()) out.push_back(' ');
        out += arg;
    }
    return out;
}

/* Persist a real run as evidence: a header that binds the bytes to this HEAD,
 * the child's verbatim output, and a trailer with the observed exit code. The
 * SHA-256 covers every byte written. The artifact is never synthesised when
 * there is no output - the caller refuses that case instead. */
bool write_gate_evidence(const GateSpecV2& gate, const GateResultV2& result,
                         const std::string& head_sha, const std::string& output,
                         std::string* sha_out) {
    if (output.empty()) return false;
    std::string log;
    log += kGateEvidenceSchemaV2;
    log += "\ngate=" + gate.id;
    log += "\nhead_sha=" + head_sha;
    log += "\nargv=" + join_argv(gate.argv);
    log += "\nwall_ms=" + std::to_string(result.wall_ms);
    log += "\nexit_code=" + std::to_string(result.exit_code);
    log += "\nstatus=" + result.status;
    log += "\noutput_sha256=" + cyber::core::sha256_hex(output);
    log += "\n--- output ---\n";
    log += output;
    if (log.back() != '\n') log.push_back('\n');
    log += "--- end output ---\n";
    if (!write_text_atomic(gate.artifact_path, log)) return false;
    *sha_out = cyber::core::sha256_hex(log);
    return true;
}


/* Turn the measured index run into evidence. The receipt is sealed only when
 * every floor holds; otherwise nothing is written (and any stale receipt from
 * an earlier run is removed) and the gate keeps the indexer's own reason. */
void apply_scale_evidence(GateResultV2& result, const GateSpecV2& gate,
                          const std::string& captured, const struct rusage& usage,
                          std::int64_t wall_ms) {
    if (result.status != "PASS") return; /* the indexer itself failed: keep FAIL */
    const IndexSummary summary = parse_index_summary(captured);
    if (!summary.present) {
        result.status = "NODATA:uscwm-index-no-summary";
        return;
    }
    if (gate.artifact_path.empty()) {
        result.status = "NODATA:uscwm-receipt-unbound";
        return;
    }

    /* ru_maxrss is KiB on Linux; a zero means the kernel gave no measurement. */
    const long long rss_kib = static_cast<long long>(usage.ru_maxrss);
    const std::size_t rss_mib =
        rss_kib > 0 ? static_cast<std::size_t>((rss_kib + 1023) / 1024) : 0;
    if (rss_mib == 0) {
        result.status = "NODATA:rss-unmeasured";
        return;
    }

    /* The measured facts, always logged - a refusal still shows its numbers. */
    std::fprintf(stderr,
                 "[G18] index measured wall_ms=%lld rss_mib=%zu repos_seen=%zu "
                 "repos_indexed=%zu truncated=%s reason=%s\n",
                 static_cast<long long>(wall_ms), rss_mib, summary.repos_seen,
                 summary.repos_indexed, summary.truncated ? "true" : "false",
                 summary.reason.empty() ? "none" : summary.reason.c_str());

    std::string nodata;
    if (summary.truncated) {
        nodata = "NODATA:" + (summary.reason.empty() ? std::string("truncated")
                                                     : summary.reason);
    } else if (summary.repos_indexed < kScaleMinRepos) {
        nodata = "NODATA:repos-below-" + std::to_string(kScaleMinRepos);
    } else if (wall_ms >= kScaleMaxElapsedMs) {
        nodata = "NODATA:elapsed-over-30s";
    } else if (rss_mib > kScaleMaxRssMib) {
        nodata = "NODATA:memory-cap-hit";
    }
    if (!nodata.empty()) {
        std::error_code ec;
        std::filesystem::remove(gate.artifact_path, ec); /* no stale seal survives */
        result.status = nodata;
        return;
    }

    const std::string digest =
        scale_digest(summary.repos_seen, summary.repos_indexed, wall_ms, rss_mib,
                     summary.truncated, summary.reason);
    std::string receipt = "{\n  \"schema\": ";
    append_json_string(receipt, kScaleSchema);
    receipt += ",\n  \"measured\": true";
    receipt += ",\n  \"repos_seen\": " + std::to_string(summary.repos_seen);
    receipt += ",\n  \"repos_indexed\": " + std::to_string(summary.repos_indexed);
    receipt += ",\n  \"elapsed_ms\": " + std::to_string(wall_ms);
    receipt += ",\n  \"rss_mib\": " + std::to_string(rss_mib);
    receipt += ",\n  \"truncated\": ";
    receipt += summary.truncated ? "true" : "false";
    receipt += ",\n  \"reason\": ";
    append_json_string(receipt, summary.reason);
    receipt += ",\n  \"digest\": ";
    append_json_string(receipt, digest);
    receipt += "\n}\n";
    if (!write_text_atomic(gate.artifact_path, receipt)) {
        result.status = "NODATA:uscwm-receipt-not-written";
    }
}

/* A unit test exiting 0 is not measured evidence: G17/G18/G21 may PASS only
 * on a real receipt at the declared artifact path. */
void apply_measured_evidence(GateResultV2& result, const GateSpecV2& gate,
                             const std::string& captured) {
    if (gate.id == "G21") {
        /* The TLA+ runner's stdout is not a verdict: its negative-control
         * lines print NODATA:tlc-unavailable even when the model check it
         * exercised passed, so apply_typed_nodata may have demoted a green run.
         * A sealed, schema- and digest-valid TLC receipt is authoritative over
         * that scraping: restore PASS when the demotion came from a stdout
         * marker. A FAIL from the run itself is never upgraded, and an invalid
         * receipt keeps whatever typed absence the run already recorded. */
        const std::string reason = tla_evidence_reason(gate.artifact_path);
        if (reason.empty()) {
            if (result.kind() == GateStatusV2::NoData &&
                !find_nodata_marker(captured).empty()) {
                result.status = "PASS";
            }
        } else if (result.status == "PASS") {
            result.status = reason;
        }
        return;
    }
    if (result.status != "PASS") return;
    if (gate.id == "G17") {
        /* No early return on an empty path: an unbound evidence gate is
         * NODATA, not a pass (same rule as G21). */
        const std::string reason = cmbei_evidence_reason(gate.artifact_path);
        if (!reason.empty()) result.status = reason;
    } else if (gate.id == "G18") {
        const std::string reason = uscwm_evidence_reason(gate.artifact_path);
        if (!reason.empty()) result.status = reason;
    }
}

std::string render_text(const CertifyV2Report& report, const CertifyV2Options& options) {
    std::string out;
    out += "certify-v2: fresh_head=";
    out += options.require_fresh_head ? "yes" : "no";
    out += " head_epoch=" + std::to_string(options.head_epoch_s) + "\n";
    for (const GateResultV2& r : report.results) {
        out += "[" + r.id + "] " + r.title + " -> " + r.status + " (" +
               std::to_string(r.wall_ms) + " ms)\n";
    }
    out += "certify-v2: " + std::to_string(report.blocks_passed) + "/" +
           std::to_string(report.blocks_total) + " PASS, " +
           std::to_string(report.failed) + " FAIL, " + std::to_string(report.nodata) +
           " NODATA -> " + (report.certified ? "CERTIFIED" : "NOT-CERTIFIED") + " (" +
           std::string(kProducerPlaneV2) + ")\n";
    return out;
}

std::string render_json(const CertifyV2Report& report, const CertifyV2Options& options) {
    std::string out;
    out += "{\n";
    out += "  \"schema\": ";
    append_json_string(out, kReceiptSchemaV2);
    out += ",\n  \"producer_plane\": ";
    append_json_string(out, kProducerPlaneV2);
    out += ",\n  \"require_fresh_head\": ";
    out += options.require_fresh_head ? "true" : "false";
    out += ",\n  \"head_epoch_s\": " + std::to_string(options.head_epoch_s);
    out += ",\n  \"blocks_passed\": " + std::to_string(report.blocks_passed);
    out += ",\n  \"blocks_total\": " + std::to_string(report.blocks_total);
    out += ",\n  \"failed\": " + std::to_string(report.failed);
    out += ",\n  \"nodata\": " + std::to_string(report.nodata);
    out += ",\n  \"all_gates_passed\": ";
    out += report.all_gates_passed ? "true" : "false";
    out += ",\n  \"certified_v2\": ";
    out += report.certified ? "true" : "false";
    out += ",\n  \"gates\": [";
    for (std::size_t i = 0; i < report.results.size(); ++i) {
        const GateResultV2& r = report.results[i];
        if (i != 0) out += ",";
        out += "\n    {\"id\": ";
        append_json_string(out, r.id);
        out += ", \"title\": ";
        append_json_string(out, r.title);
        out += ", \"exit_code\": " + std::to_string(r.exit_code);
        out += ", \"wall_ms\": " + std::to_string(r.wall_ms);
        out += ", \"status\": ";
        append_json_string(out, r.status);
        out += ", \"artifact\": ";
        append_json_string(out, r.artifact_path);
        out += ", \"artifact_mtime_s\": " + std::to_string(r.artifact_mtime_s);
        out += ", \"artifact_sha256\": ";
        append_json_string(out, r.artifact_sha256);
        out += "}";
    }
    out += "\n  ]\n}\n";
    return out;
}

}  // namespace

GateStatusV2 GateResultV2::kind() const noexcept {
    if (status == "PASS") return GateStatusV2::Pass;
    if (starts_with(status, "NODATA:")) return GateStatusV2::NoData;
    return GateStatusV2::Fail;
}

const char* gate_status_v2_name(GateStatusV2 status) noexcept {
    switch (status) {
        case GateStatusV2::Pass: return "PASS";
        case GateStatusV2::Fail: return "FAIL";
        case GateStatusV2::NoData: return "NODATA";
    }
    return "NODATA";
}

/* G18 indexes the operator workspace: the directory that contains this
 * checkout. Every other argv in the table is already repo-relative
 * ("./build/cyber", ".cyber/..."), so the workspace root is the checkout's
 * parent, "..", and no host path is compiled into the binary or carried into a
 * clean commercial export. An operator running the bar from a different
 * working directory can pin the root with CYBER_WORKSPACE_ROOT; the value is
 * resolved at runtime and never baked into the build. */
std::string workspace_root_arg() {
    const char* pinned = std::getenv("CYBER_WORKSPACE_ROOT");
    if (pinned != nullptr && *pinned != '\0') return std::string(pinned);
    return std::string("..");
}

std::vector<GateSpecV2> default_gate_table() {
    std::vector<GateSpecV2> gates;
    gates.reserve(kGateCountV2);

    /* G01..G14: the Plan 30 V1 baseline, one row per v1 gate. The v1 CLI does
     * not accept `--strict` today (the Appendix sketch predates the shipped
     * parser), so the default argv is the supported invocation; a strict flag
     * would only turn every row into FAIL:exit-1. Each row binds to its own
     * persisted v1 receipt: the aggregate's shared exit code is refined by
     * that row's verified record (apply_v1_gate_record), and the receipt is
     * the fresh-HEAD guard's artifact. */
    const char* v1_titles[14] = {
        "Clean Build & Reproducibility",
        "Sanitizer Clean (ASan+UBSan)",
        "Honest Capability Self-Check",
        "Streaming 3-DB Ingest & FTS5",
        "Closed Research -> Ledger -> Goal Loop",
        "Multi-Provider & LM Studio Governance",
        "Free Multi-File Act & Shadow Worktrees",
        "Real Calibrated Autonomous Seals",
        "Live Self-Upgrade (rc=42) & Rollback Canary",
        "Live Cosmic Cockpit & Real VisionQA",
        "Grounded Chat & Live cyber-mcp",
        "Frontier Science & Formal Proof",
        "6-Lang LSP",
        "Hostile Red-Team & VER-09 Contracts",
    };
    for (std::size_t i = 0; i < 14; ++i) {
        char id[8];
        std::snprintf(id, sizeof(id), "G%02zu", i + 1);
        GateSpecV2 gate;
        gate.id = id;
        gate.title = v1_titles[i];
        gate.argv = {"./build/cyber", "certify-v1", "--json", "--root", ".cyber/certify-v1"};
        gate.artifact_path = std::string(".cyber/certify-v1/") + id + ".json";
        gates.push_back(std::move(gate));
    }

    /* G15..G24: the Plan 31 live bars (§13), reconciled to the runners that
     * actually ship (lane P31-CERT2RECON). Appendix H.1 names several binaries
     * that were never built under those exact names; when the plan and the code
     * disagree the code wins (AGENTS.md), so every argv below names a real
     * executable from TEST_BINS or scripts/verify.
     *
     *   test_p31_frontier_differential -> test_p31_frontier_all
     *   test_p31_ast_crdt_32lanes      -> test_ast_patch_crdt_32lanes
     *   test_skills_immune_amnesia     -> test_skill_compiler + test_shadow_immune
     *                                    + test_anti_amnesia + test_zero_alloc_hotpaths
     *   test_cockpit_and_mesh_v2       -> test_cockpit_bridge + test_mesh_federation
     *
     * A composite bar has no single aggregate binary, so it runs every
     * component through one /bin/sh child: `a && b` makes PASS mean all
     * components exited 0, a component failure keeps its exact exit code
     * (FAIL:exit-<rc>), and a missing component exits 127 -> NODATA.
     * Nothing is upgraded to a pass. A bar that is genuinely absent (a
     * component binary that was never built) stays NODATA:missing-binary.
     *
     * Honesty floors (W1-CERT2 / W2-CERTPROD). G15/G16 are live gates, so they
     * are invoked with --apply: the script's default is a dry run that executes
     * nothing and exits 0, which is never evidence. G17/G18 are unit binaries,
     * not the measured bars the plan names, so they declare the receipt a real
     * measurement must write (>= 4 models / >= 40 tasks CMBEI panel; >= 60-repo
     * workspace scale under 30 s and 256 MiB). G18 now has a real producer:
     * the shipped workspace index is executed over the operator workspace,
     * measured with wait4 rusage, and only a sealed uscwm_scale.v1 receipt can
     * turn it green. Without that receipt the runner reports
     * NODATA:cmbei-unmeasured / the indexer's own NODATA reason, never PASS.
     * G21 is the same shape: its TLA+ runner can exit 0 (or 2) with TLC
     * absent, so an exit code is not a model check. It declares the sealed
     * cyber.tla_tlc_receipt.v1 receipt with per-spec counts and is captured so
     * its own typed NODATA outranks the exit code. */
    struct TailGate {
        const char*                id;
        const char*                title;
        std::vector<std::string>   argv;
        std::string                artifact;
        bool                       produced;
    };
    const std::string run_dir = std::string(kRunDirV2) + "/";
    const TailGate tail[10] = {
        {"G15", "Live unattended cyberd + W17 rc=42 seal",
         {"scripts/verify/run_live_soak_and_3repos.sh", "--self", "--apply"},
         run_dir + "G15.log", true},
        {"G16", "3 unseen external repos (C++/Rust/Python)",
         {"scripts/verify/run_live_soak_and_3repos.sh", "--external-3", "--apply", "--strict"},
         run_dir + "G16.log", true},
        {"G17", "Cross-model isomorphism (CMBEI >= 0.70)",
         {"./build/test_p31_cmbei_isomorphism"}, ".cyber/certify-v2/G17.json", false},
        {"G18", "CYBUSC01 USCWM workspace scale (>=60 repos, <30 s, <=256 MiB)",
         {"./build/cyber", "workspace", "index", "--root", workspace_root_arg(),
          "--db",
          "/tmp/opencode/certify-v2-g18-" + std::to_string(::getpid()) + "/ws.db",
          "--max-seconds", "30"},
         ".cyber/certify-v2/G18.json", false},
        {"G19", "FrontierArena E01-E12 oracle & null suite",
         {"./build/test_p31_frontier_all"}, run_dir + "G19.log", true},
        {"G20", "32-lane AST CRDT + FleetSupervisor", {"./build/test_ast_patch_crdt_32lanes"},
         run_dir + "G20.log", true},
        {"G21", "Formal TLA+ TLC + W14 Z3 + W15 Fuzz", {"./build/test_spec_proof_tla"},
         ".cyber/certify-v2/G21.json", false},
        {"G22", "0-token W16 skills + U34 immune + U29 + RT",
         {"/bin/sh", "-c",
          "./build/test_skill_compiler && ./build/test_shadow_immune && "
          "./build/test_anti_amnesia && ./build/test_zero_alloc_hotpaths"},
         run_dir + "G22.log", true},
        {"G23", "Unified cockpit + binding-manifest + W25 mesh",
         {"/bin/sh", "-c",
          "./build/test_cockpit_bridge && ./build/test_mesh_federation"},
         run_dir + "G23.log", true},
        {"G24", "Hostile red-team v2 + U40 7-SHA attest",
         {"scripts/verify/hostile_redteam_v2.sh", "--strict"},
         run_dir + "G24.log", true},
    };
    for (const TailGate& t : tail) {
        GateSpecV2 gate;
        gate.id = t.id;
        gate.title = t.title;
        gate.argv = t.argv;
        gate.artifact_path = t.artifact;
        gate.artifact_from_run = t.produced;
        gates.push_back(std::move(gate));
    }
    return gates;
}

GateResultV2 exec_gate_posix_spawn(const GateSpecV2& gate) {
    GateResultV2 result = make_gate_result(gate);

    if (gate.argv.empty() || gate.argv[0].empty()) {
        result.status = "NODATA:empty-argv";
        return result;
    }
    std::vector<char*> args = to_argv(gate.argv);

    const auto t0 = std::chrono::steady_clock::now();
    pid_t pid = -1;
    /* Same zero-trust environment as spawn_capture above. */
    const SanitizedEnv child_env(environ);
    const int spawn_rc =
        ::posix_spawnp(&pid, args[0], nullptr, nullptr, args.data(), child_env.data());
    if (spawn_rc != 0) {
        /* ENOENT is the honest "no such binary"; anything else is still
         * absence of a verdict, never a pass. */
        result.status = (spawn_rc == ENOENT) ? "NODATA:missing-binary"
                                            : "NODATA:spawn-failed";
        return result;
    }

    int wstatus = 0;
    while (::waitpid(pid, &wstatus, 0) < 0) {
        if (errno != EINTR) {
            result.status = "FAIL:wait";
            return result;
        }
    }
    const auto t1 = std::chrono::steady_clock::now();
    const auto wall_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
    return classify_wstatus(std::move(result), wstatus, wall_ms);
}

/* Same supervisor, but the child's stdout is captured so the honesty floor can
 * see a dry-run marker or a typed NODATA. The captured text is never turned
 * into a PASS: it can only demote or explain an exit code. */
GateResultV2 exec_gate_captured(const GateSpecV2& gate, std::string* output,
                                struct rusage* rusage_out = nullptr) {
    GateResultV2 result = make_gate_result(gate);

    if (gate.argv.empty() || gate.argv[0].empty()) {
        result.status = "NODATA:empty-argv";
        return result;
    }

    const auto t0 = std::chrono::steady_clock::now();
    int wstatus = 0;
    int spawn_errno = 0;
    const int rc = spawn_capture(gate.argv, output, &wstatus, &spawn_errno, rusage_out);
    if (spawn_errno != 0) {
        result.status = (spawn_errno == ENOENT) ? "NODATA:missing-binary"
                                                : "NODATA:spawn-failed";
        return result;
    }
    if (rc < 0 && wstatus == 0) {
        result.status = "FAIL:wait";
        return result;
    }
    const auto t1 = std::chrono::steady_clock::now();
    const auto wall_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
    return classify_wstatus(std::move(result), wstatus, wall_ms);
}

/* Run a composite bar component by component with '&&' semantics. Each
 * component is its own supervised child, so the deciding component is named
 * exactly: an absent one is NODATA:missing-binary:<the exact argv[0] searched>,
 * never a bare 127 that hides which binary was missing, and never a pass. A
 * non-zero component keeps its exact FAIL:exit-<rc> / FAIL:signal. Each
 * component's stdout is appended to `output` (when supplied) so the produced
 * evidence log keeps the whole chain verbatim. */
GateResultV2 exec_gate_chain(const GateSpecV2& gate,
                             const std::vector<std::vector<std::string>>& components,
                             std::string* output) {
    GateResultV2 result = make_gate_result(gate);
    std::int64_t wall_ms = 0;
    for (std::size_t i = 0; i < components.size(); ++i) {
        const std::vector<std::string>& component = components[i];
        GateSpecV2 step = gate;
        step.argv = component;
        std::string part_output;
        const GateResultV2 part = exec_gate_captured(step, &part_output);
        wall_ms += part.wall_ms;
        if (output != nullptr) {
            *output += "[component " + std::to_string(i + 1) + ": " +
                       join_argv(component) + "]\n";
            *output += part_output;
            if (!part_output.empty() && part_output.back() != '\n') output->push_back('\n');
        }
        if (part.status == "PASS") continue;
        result.exit_code = part.exit_code;
        result.wall_ms = wall_ms;
        result.status = part.status == "NODATA:missing-binary"
                            ? "NODATA:missing-binary:" + component.front()
                            : part.status;
        return result;
    }
    result.status = "PASS";
    result.exit_code = 0;
    result.wall_ms = wall_ms;
    return result;
}

CertifyV2Report run_certify_v2(const CertifyV2Options& options) {
    CertifyV2Report report;
    /* An empty options.gates means the shipped production bar. An injected
     * table is the test seam documented in certify_v2.hpp: it supplies its own
     * argv and artifacts, so the shipped-gate evidence floors below apply only
     * to the production table (whose argv and receipt paths they know). */
    const bool shipped_table = options.gates.empty();
    const std::vector<GateSpecV2> gates =
        shipped_table ? default_gate_table() : options.gates;

    /* Fresh-HEAD needs both the HEAD epoch and the HEAD SHA. Resolving the SHA
     * is a git read in the current checkout; failure stays typed absence. A
     * produced evidence log also records it, so resolve it whenever any gate
     * writes one (even with the guard explicitly disabled). */
    bool any_produced = false;
    for (const GateSpecV2& gate : gates) {
        any_produced = any_produced || (gate.artifact_from_run && !gate.artifact_path.empty());
    }
    const std::string head_sha =
        (options.require_fresh_head || any_produced) ? head_commit_sha("") : std::string();

    report.results.reserve(gates.size());
    for (const GateSpecV2& gate : gates) {
        /* Relocate and own the effective spec: every helper below must see the
         * same artifact path the runner deletes, writes and stats. */
        GateSpecV2 effective = gate;
        effective.artifact_path = resolve_artifact_path(gate.artifact_path, options.run_dir);

        std::string captured;
        struct rusage usage {};
        const bool index_run = effective.id == "G18" && argv_is_index_run(effective.argv);
        const bool v1_row = is_v1_row(effective.id);
        const bool typed_nodata = reports_typed_nodata(effective.id);
        /* A plain '&&' chain (G22/G23) is supervised component by component so
         * an absent component is named exactly instead of collapsing to 127. */
        const std::vector<std::vector<std::string>> chain = simple_and_chain(effective.argv);
        const std::string synthetic = synthetic_substitution_reason(effective.argv);
        /* A produced artifact belongs to THIS run only: remove any file left by
         * an earlier run before the child can be mistaken for its author. */
        const bool produced = effective.artifact_from_run && !effective.artifact_path.empty();
        std::string prepare_reason;
        const bool prepared =
            !produced || remove_stale_artifact(effective.artifact_path, &prepare_reason);

        GateResultV2 result;
        if (!prepared) {
            result = make_gate_result(effective);
            result.status = prepare_reason;
        } else if (!synthetic.empty()) {
            result = make_gate_result(effective);
            result.status = synthetic;
        } else if (shipped_table && is_live_gate(effective.id) &&
                   !argv_has(effective.argv, "--apply")) {
            /* A dry run executes nothing; do not spend the run pretending. */
            result = make_gate_result(effective);
            result.status = "NODATA:dry-run-no-live-evidence";
        } else if (shipped_table && is_live_gate(effective.id)) {
            result = exec_gate_captured(effective, &captured);
        } else if (index_run) {
            /* Capture the shipped indexer's summary and its exact wait4 rusage
             * so G18 can be sealed from a real measurement, never from exit 0. */
            const std::string db = index_db_path(effective.argv);
            if (!prepare_index_db(db)) {
                result = make_gate_result(effective);
                result.status = "NODATA:index-db-unprepared";
            } else {
                result = exec_gate_captured(effective, &captured, &usage);
                cleanup_index_db(db);
            }
        } else if (v1_row || typed_nodata) {
            /* Both need stdout: the v1 aggregate report carries each row's own
             * verdict, and the TLA+ runner prints its typed NODATA. */
            result = exec_gate_captured(effective, &captured);
        } else if (chain.size() > 1) {
            result = exec_gate_chain(effective, chain, &captured);
        } else if (produced) {
            /* Capture the child's real output so the produced artifact is the
             * run's own bytes, never a synthesised verdict. */
            result = exec_gate_captured(effective, &captured);
        } else {
            result = exec_gate_posix_spawn(effective);
        }
        if (shipped_table) apply_live_evidence(result, effective, captured);
        if (v1_row) apply_v1_gate_record(result, effective.id, captured);
        if (typed_nodata) apply_typed_nodata(result, captured);
        if (index_run) {
            apply_scale_evidence(result, effective, captured, usage, result.wall_ms);
            /* getrusage(RUSAGE_CHILDREN) is the process-wide high-water mark
             * over every reaped child and cannot be attributed to G18; record
             * it for the operator log only, never in the receipt. */
            struct rusage children {};
            if (::getrusage(RUSAGE_CHILDREN, &children) == 0) {
                std::fprintf(stderr,
                             "[G18] children ru_maxrss=%lld KiB (aggregate high-water, "
                             "not attributed)\n",
                             static_cast<long long>(children.ru_maxrss));
            }
        }
        if (shipped_table || effective.id == "G17" || effective.id == "G18" ||
            effective.id == "G21") {
            apply_measured_evidence(result, effective, captured);
        }
        if (produced) {
            /* A green exit with no output is not evidence: no artifact is
             * invented for it. Otherwise persist the real output + head-bound
             * header and record the SHA-256 of exactly those bytes. */
            if (result.status == "PASS" && captured.empty()) {
                result.status = "NODATA:no-gate-output";
            } else if (!captured.empty()) {
                std::string sha;
                if (write_gate_evidence(effective, result, head_sha, captured, &sha)) {
                    result.artifact_sha256 = sha;
                } else {
                    result.status = "NODATA:artifact-not-written";
                }
            }
        } else if (!effective.artifact_path.empty()) {
            const std::string text = read_bounded_text(effective.artifact_path);
            if (!text.empty()) result.artifact_sha256 = cyber::core::sha256_hex(text);
        }
        apply_fresh_head(result, options.require_fresh_head, options.head_epoch_s, head_sha);

        if (!captured.empty() && !v1_row) {
            /* Keep the child's own log, but off stdout so a --json receipt
             * stays the only machine-readable stream. The v1 aggregate report
             * is identical on all fourteen rows; its per-gate reason is
             * already in the status. */
            std::fputs(captured.c_str(), stderr);
            if (captured.back() != '\n') std::fputc('\n', stderr);
        }

        switch (result.kind()) {
            case GateStatusV2::Pass: ++report.blocks_passed; break;
            case GateStatusV2::Fail: ++report.failed; break;
            case GateStatusV2::NoData: ++report.nodata; break;
        }
        std::printf("[%s] %-44s -> %-22s (%lld ms)\n", result.id.c_str(),
                    result.title.c_str(), result.status.c_str(),
                    static_cast<long long>(result.wall_ms));
        report.results.push_back(std::move(result));
    }

    report.blocks_total = report.results.size();
    report.all_gates_passed = report.failed == 0 && report.nodata == 0 &&
                              report.blocks_passed == report.blocks_total &&
                              report.blocks_total != 0;
    /* The bar is exactly 24/24: a short or empty table is never a certificate. */
    report.certified = report.all_gates_passed && report.blocks_total == kGateCountV2;

    report.text = render_text(report, options);
    report.json = render_json(report, options);

    if (!options.receipt_out_path.empty()) {
        std::ofstream out(options.receipt_out_path, std::ios::trunc);
        if (out) {
            out << report.json;
            out.flush();
            report.receipt_written = static_cast<bool>(out);
        }
        if (!report.receipt_written) {
            /* No receipt, no certificate. */
            report.certified = false;
        }
    }
    report.exit_code = report.certified ? 0 : 1;
    return report;
}

std::int64_t head_commit_epoch(const std::string& repo_root) {
    std::string captured;
    const int rc = spawn_capture(
        {"git", "-C", repo_root.empty() ? "." : repo_root, "log", "-1", "--format=%ct", "HEAD"},
        &captured);
    if (rc != 0) return 0;
    const char* begin = captured.c_str();
    char* end = nullptr;
    const long long value = std::strtoll(begin, &end, 10);
    if (end == begin || value <= 0) return 0;
    return static_cast<std::int64_t>(value);
}

}  // namespace cyber::metrology
