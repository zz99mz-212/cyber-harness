/*
 * W23 · Continuous Self-Healing Dependency, Compiler, LSP & Environment
 * Ecosystem (Plan 31 Wave 9, REQ-31-51). See include/cyber/env_healer.hpp.
 *
 * Honesty rules encoded here:
 *   - the repository is only replaced after the regenerated database parsed,
 *     validated and every entry compiled in the scratch tree;
 *   - a crashing/hanging LSP wrapper is killed at the probe budget and
 *     quarantined with a typed NODATA, never waited on forever;
 *   - the Landlock jail is canaried (a control write outside the scratch tree
 *     must succeed unsandboxed, then fail sandboxed) before it is claimed;
 *   - every unobserved surface is `NODATA:<reason>`.
 */

#include "cyber/env_healer.hpp"

#include "cyber/core.hpp"
#include "cyber/hermetic_env.hpp"
#include "cyber/json_lite.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

namespace cyber::env {

namespace {

namespace fs = std::filesystem;

/* ------------------------------------------------------------- utilities */

std::string trim(std::string_view text) {
    size_t first = 0;
    while (first < text.size() && (text[first] == ' ' || text[first] == '\t' ||
                                  text[first] == '\r' || text[first] == '\n')) {
        ++first;
    }
    size_t last = text.size();
    while (last > first && (text[last - 1] == ' ' || text[last - 1] == '\t' ||
                           text[last - 1] == '\r' || text[last - 1] == '\n')) {
        --last;
    }
    return std::string(text.substr(first, last - first));
}

std::string read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

bool write_file(const fs::path& path, std::string_view data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
    return static_cast<bool>(out);
}

std::string sha_of(std::string_view data) { return cyber::core::sha256_hex(data); }

std::string json_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (char c : text) {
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
        }
    }
    return out;
}

std::string to_lower(std::string text) {
    for (char& c : text) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return text;
}

bool is_within(const fs::path& child, const fs::path& parent) {
    std::error_code ec;
    std::string c = fs::absolute(child, ec).lexically_normal().string();
    if (ec) return false;
    std::string p = fs::absolute(parent, ec).lexically_normal().string();
    if (ec || p.empty()) return false;
    if (c == p) return true;
    if (p.back() != '/') p.push_back('/');
    return c.rfind(p, 0) == 0;
}

std::string extension_of(const fs::path& path) {
    return to_lower(path.extension().string());
}

bool is_header_or_source(const fs::path& path) {
    static const std::set<std::string> allowed{
        ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp", ".c", ".cc", ".cpp", ".cxx", ".c++"};
    return allowed.count(extension_of(path)) != 0;
}

bool is_compilable(const fs::path& path) {
    static const std::set<std::string> allowed{".c", ".cc", ".cpp", ".cxx", ".c++"};
    return allowed.count(extension_of(path)) != 0;
}

void add_kind(std::vector<EnvDriftKind>& kinds, EnvDriftKind kind) {
    if (std::find(kinds.begin(), kinds.end(), kind) == kinds.end()) kinds.push_back(kind);
}

std::string state_sha(std::string_view toolchain_sha, std::string_view compdb_state,
                      std::string_view lsp_state) {
    std::string text = "env-heal-v1\n";
    text += "toolchain=";
    text += toolchain_sha;
    text += "\ncompdb=";
    text += compdb_state;
    text += "\nlsp=";
    text += lsp_state;
    text += "\n";
    return sha_of(text);
}

std::string receipt_body(const EnvHealReceipt& r) {
    std::ostringstream out;
    out << "env-heal-receipt-v1\n";
    out << "kind=" << static_cast<unsigned>(r.kind) << "\n";
    out << "before=" << r.before_env_sha256 << "\n";
    out << "after=" << r.after_env_sha256 << "\n";
    out << "repos_healed=" << r.repos_healed << "\n";
    out << "reproducible_build_ok=" << (r.reproducible_build_ok ? 1 : 0) << "\n";
    out << "verdict=" << r.verdict << "\n";
    out << "decision=" << r.decision << "\n";
    out << "repair_plan=" << r.repair_plan << "\n";
    out << "toolchain_status=" << r.toolchain_status << "\n";
    out << "compdb_status=" << r.compdb_status << "\n";
    out << "lsp_status=" << r.lsp_status << "\n";
    out << "sandbox_status=" << r.sandbox_status << "\n";
    out << "lsp_probes=" << r.lsp_probes << "\n";
    out << "lsp_crashes=" << r.lsp_crashes << "\n";
    out << "kinds=";
    for (EnvDriftKind kind : r.detected_kinds) out << env_drift_kind_name(kind) << ",";
    out << "\n";
    return out.str();
}

fs::path unique_scratch(const fs::path& root) {
    static std::atomic<uint64_t> counter{0};
    for (uint32_t attempt = 0; attempt < 1024; ++attempt) {
        const uint64_t n = counter.fetch_add(1);
        const fs::path candidate =
            root / ("heal-" + std::to_string(::getpid()) + "-" + std::to_string(n));
        std::error_code ec;
        if (!fs::exists(candidate, ec)) return candidate;
    }
    return root / ("heal-" + std::to_string(::getpid()) + "-overflow");
}

/* ------------------------------------------------------- toolchain drift */

struct ToolchainObservation {
    std::string               status{"NODATA:toolchain-lock-not-configured"};
    std::vector<EnvDriftKind> kinds;
};

ToolchainObservation inspect_toolchain(const fs::path& lock_path) {
    ToolchainObservation observation;
    if (lock_path.empty()) return observation;

    const std::expected<bool, std::string> verified = verify_against_lock(lock_path);
    if (verified) {
        observation.status = "OK";
        return observation;
    }
    observation.status = verified.error();
    if (observation.status.rfind("RED:toolchain-drift", 0) != 0) return observation;

    const std::map<std::string, std::string> pinned =
        parse_toolchain_lock(read_file(lock_path));
    const std::map<std::string, std::string> live =
        toolchain_pins(capture_toolchain_manifest());
    std::vector<std::string> approved;
    if (const auto it = pinned.find("approved_drift"); it != pinned.end()) {
        std::stringstream stream(it->second);
        std::string item;
        while (std::getline(stream, item, ',')) {
            const std::string key = trim(item);
            if (!key.empty()) approved.push_back(key);
        }
    }

    bool any = false;
    for (const auto& [key, value] : pinned) {
        if (key == "approved_drift") continue;
        const auto it = live.find(key);
        if (it == live.end() || it->second == value) continue;
        if (std::find(approved.begin(), approved.end(), key) != approved.end()) continue;
        any = true;
        if (key == "cxx_path" || key == "cxx_version" || key == "cxx_bin_sha256") {
            add_kind(observation.kinds, EnvDriftKind::CompilerUpgrade);
        } else if (key == "landlock_abi") {
            add_kind(observation.kinds, EnvDriftKind::LandlockAbiChange);
        } else if (key != "composite_env_sha256") {
            add_kind(observation.kinds, EnvDriftKind::LibAbiShift);
        }
    }
    if (!any) add_kind(observation.kinds, EnvDriftKind::LibAbiShift);
    return observation;
}

/* ------------------------------------------------------- sandbox canary */

/* Proves the Landlock jail actually denies a write outside the scratch tree:
 * the control run (no sandbox) must create the file, the jailed run must not.
 * Returns false when the kernel cannot enforce, so the caller reports typed
 * NODATA instead of claiming a sandbox it does not have. */
bool landlock_enforced(const fs::path& scratch) {
    const uint32_t abi = landlock_abi_version();
    if (abi == 0) return false;
    const fs::path outside = scratch.parent_path() /
                             ("p31_probe_" + std::to_string(::getpid()) + ".tmp");
    std::error_code ec;
    fs::remove(outside, ec);
    const std::string command = "echo probe > '" + outside.string() + "'";

    const detail::BoundedExecResult control =
        detail::run_bounded({"/bin/sh", "-c", command}, scratch, 2000);
    const bool control_wrote = fs::exists(outside, ec);
    fs::remove(outside, ec);
    if (!control_wrote || control.exit_code != 0) return false;

    const detail::BoundedExecResult jailed =
        detail::run_bounded({"/bin/sh", "-c", command}, scratch, 2000, scratch);
    const bool jailed_wrote = fs::exists(outside, ec);
    fs::remove(outside, ec);
    return !jailed_wrote && jailed.exit_code != 0;
}

/* --------------------------------------------------------- worktree copy */

struct Worktree {
    fs::path                 root;
    std::vector<fs::path>     sources;   /* repo-relative paths of compilable files */
    uint32_t                 files{0};
    uint64_t                 bytes{0};
    bool                     budget_hit{false};
};

bool copy_worktree(const fs::path& repo, const fs::path& scratch, const HealOptions& options,
                   Worktree& out) {
    std::error_code ec;
    fs::create_directories(scratch, ec);
    if (ec) return false;
    fs::permissions(scratch, fs::perms::owner_all, fs::perm_options::replace, ec);
    ec.clear();
    out.root = scratch;

    fs::recursive_directory_iterator it(repo, fs::directory_options::skip_permission_denied, ec);
    const fs::recursive_directory_iterator end;
    while (it != end) {
        const fs::directory_entry entry = *it;
        std::error_code entry_ec;
        const fs::path rel = fs::relative(entry.path(), repo, entry_ec);
        if (entry_ec) {
            it.increment(ec);
            continue;
        }
        if (is_within(entry.path(), scratch)) {
            it.disable_recursion_pending();
            it.increment(ec);
            continue;
        }
        const std::string top = rel.empty() ? std::string() : rel.begin()->string();
        if (entry.is_directory(entry_ec) &&
            (top == ".git" || top == "build" || top == ".cyber" || top == "node_modules")) {
            it.disable_recursion_pending();
            it.increment(ec);
            continue;
        }
        if (!entry.is_regular_file(entry_ec) || !is_header_or_source(rel)) {
            it.increment(ec);
            continue;
        }
        const uint64_t size = entry.file_size(entry_ec);
        if (entry_ec) {
            it.increment(ec);
            continue;
        }
        if (out.files >= options.max_files || out.bytes + size > options.max_bytes) {
            out.budget_hit = true;
            break;
        }
        const fs::path target = scratch / rel;
        fs::create_directories(target.parent_path(), ec);
        if (ec) {
            it.increment(ec);
            continue;
        }
        fs::copy_file(entry.path(), target, fs::copy_options::overwrite_existing, ec);
        if (ec) {
            it.increment(ec);
            continue;
        }
        ++out.files;
        out.bytes += size;
        if (is_compilable(rel)) out.sources.push_back(rel);
        it.increment(ec);
    }
    std::sort(out.sources.begin(), out.sources.end());
    if (out.sources.size() > options.max_sources) {
        out.sources.resize(options.max_sources);
        out.budget_hit = true;
    }
    return true;
}

/* --------------------------------------------------------- compdb plumbing */

struct CompdbEntry {
    std::string              directory;
    std::string              file;
    std::vector<std::string> arguments;
};

std::string render_compdb(const std::vector<CompdbEntry>& entries) {
    std::string out = "[\n";
    for (size_t i = 0; i < entries.size(); ++i) {
        const CompdbEntry& entry = entries[i];
        out += "  {\n";
        out += "    \"directory\": \"" + json_escape(entry.directory) + "\",\n";
        out += "    \"file\": \"" + json_escape(entry.file) + "\",\n";
        out += "    \"arguments\": [";
        for (size_t a = 0; a < entry.arguments.size(); ++a) {
            if (a != 0) out += ", ";
            out += "\"" + json_escape(entry.arguments[a]) + "\"";
        }
        out += "]\n";
        out += "  }";
        if (i + 1 != entries.size()) out += ",";
        out += "\n";
    }
    out += "]\n";
    return out;
}

std::string compiler_path(const HealOptions& options) {
    std::string requested = options.compiler;
    if (requested.empty()) {
        const char* cxx = std::getenv("CXX");
        requested = cxx == nullptr ? "c++" : std::string(cxx);
    }
    return detail::resolve_executable(requested);
}

std::vector<CompdbEntry> generate_entries(const Worktree& worktree,
                                          const std::string& compiler,
                                          const fs::path& repo_root) {
    std::vector<CompdbEntry> entries;
    entries.reserve(worktree.sources.size());
    const std::string root = repo_root.lexically_normal().string();
    for (const fs::path& source : worktree.sources) {
        CompdbEntry entry;
        /* Repo-relative identity: a fresh scratch directory per run must not
         * leak into the database, or two runs could never agree on a digest. */
        entry.directory = root;
        entry.file = source.lexically_normal().string();
        const bool cxx = extension_of(source) != ".c";
        entry.arguments.push_back(compiler);
        entry.arguments.push_back(cxx ? "-std=c++23" : "-std=c17");
        entry.arguments.push_back("-I" + root);
        const fs::path include_dir = repo_root / "include";
        std::error_code ec;
        if (fs::is_directory(include_dir, ec)) entry.arguments.push_back("-I" + include_dir.string());
        entry.arguments.push_back("-fsyntax-only");
        entry.arguments.push_back(entry.file);
        entries.push_back(std::move(entry));
    }
    return entries;
}

/* Keep a repair-plan value single-line and separator-safe. */
std::string sanitize_plan_token(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (char c : text) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (std::isalnum(u) != 0 || c == '-' || c == '_' || c == '=' || c == '.') {
            out.push_back(c);
        } else {
            out.push_back('_');
        }
    }
    return out.empty() ? std::string("unknown") : out;
}

/* The first -Werror diagnostic token in compiler output ("-Werror=foo" or
 * "-Werror"), or "" when the failure is not a warnings-as-errors diagnostic.
 * Used to distinguish a compiler upgrade from an ordinary compile error. */
std::string extract_werror(std::string_view output) {
    const size_t pos = output.find("-Werror");
    if (pos == std::string_view::npos) return {};
    size_t end = pos;
    while (end < output.size()) {
        const char c = output[end];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ']' || c == ')' ||
            c == ',' || c == '\'' || c == '"') {
            break;
        }
        ++end;
    }
    return sanitize_plan_token(std::string(output.substr(pos, end - pos)));
}

/* ---------------------------------------------------------------- lsp probe */

struct LspObservation {
    std::string              status{"NODATA:lsp-not-configured"};
    std::vector<EnvDriftKind> kinds;
    uint32_t                 probes{0};
    uint32_t                 crashes{0};
    fs::path                 quarantine_path;
};

LspObservation probe_lsp(const HealOptions& options, const fs::path& scratch) {
    LspObservation observation;
    if (options.lsp_wrapper.empty()) return observation;
    std::error_code ec;
    if (!fs::exists(options.lsp_wrapper, ec)) {
        observation.status = "NODATA:lsp-wrapper-missing";
        return observation;
    }
    const uint32_t threshold = std::max<uint32_t>(1, options.lsp_crash_threshold);
    bool alive = false;
    for (uint32_t i = 0; i < threshold; ++i) {
        /* Bounded liveness probe. `--version` is the one flag every supported
         * LSP accepts; a wrapper that crashes or hangs on it is quarantined. */
        const detail::BoundedExecResult probe = detail::run_bounded(
            {options.lsp_wrapper.string(), "--version"}, scratch,
            options.lsp_probe_timeout_ms, scratch);
        ++observation.probes;
        if (probe.timed_out || probe.exit_code != 0) {
            ++observation.crashes;
        } else {
            alive = true;
            break;
        }
    }
    if (alive) {
        observation.status = "OK";
        return observation;
    }
    if (observation.crashes >= threshold) {
        /* Name the quarantined wrapper so a receipt is actionable; the token
         * stays single-line and separator-safe. */
        std::string name = options.lsp_wrapper.filename().string();
        if (name.empty()) name = options.lsp_wrapper.string();
        observation.status = "NODATA:lsp-quarantined:" + sanitize_plan_token(name);
        add_kind(observation.kinds, EnvDriftKind::LspCrashLoop);
        observation.quarantine_path = scratch / "lsp_quarantine.json";
        std::ostringstream marker;
        marker << "{\"lsp_wrapper\": \"" << json_escape(options.lsp_wrapper.string())
               << "\", \"probes\": " << observation.probes
               << ", \"crashes\": " << observation.crashes
               << ", \"timeout_ms\": " << options.lsp_probe_timeout_ms
               << ", \"reason\": \"crash-loop\", \"status\": \""
               << json_escape(observation.status) << "\"}\n";
        (void)write_file(observation.quarantine_path, marker.str());
    } else {
        observation.status = "NODATA:lsp-flaky:" + std::to_string(observation.crashes) + "/" +
                             std::to_string(observation.probes);
    }
    return observation;
}

} // namespace

/* ================================================================ public */

const char* env_drift_kind_name(EnvDriftKind kind) noexcept {
    switch (kind) {
        case EnvDriftKind::None: return "None";
        case EnvDriftKind::CompilerUpgrade: return "CompilerUpgrade";
        case EnvDriftKind::CompdbStale: return "CompdbStale";
        case EnvDriftKind::LspCrashLoop: return "LspCrashLoop";
        case EnvDriftKind::LibAbiShift: return "LibAbiShift";
        case EnvDriftKind::LandlockAbiChange: return "LandlockAbiChange";
    }
    return "Unknown";
}

std::expected<bool, std::string> validate_compile_commands(const fs::path& path) {
    const std::string text = read_file(path);
    if (text.empty()) {
        std::error_code ec;
        if (!fs::exists(path, ec)) return std::unexpected("NODATA:compile-commands-missing");
        return std::unexpected("NODATA:compile-commands-unreadable-or-empty");
    }
    const json::ParseResult parsed = json::parse(text, 64);
    if (!parsed.ok) {
        return std::unexpected(std::string("RED:compile-commands-invalid:") +
                               json::parse_error_name(parsed.error) + "@" +
                               std::to_string(parsed.offset));
    }
    if (parsed.value.kind != json::Value::Kind::Array) {
        return std::unexpected("RED:compile-commands-not-array");
    }
    if (parsed.value.items.empty()) {
        return std::unexpected("NODATA:compile-commands-empty");
    }
    for (const json::Value& item : parsed.value.items) {
        if (item.kind != json::Value::Kind::Object) {
            return std::unexpected("RED:compile-commands-entry-not-object");
        }
        std::string directory;
        std::string file;
        if (!json::read_string(item, "directory", &directory) || directory.empty()) {
            return std::unexpected("RED:compile-commands-entry-missing-directory");
        }
        if (!json::read_string(item, "file", &file) || file.empty()) {
            return std::unexpected("RED:compile-commands-entry-missing-file");
        }
        fs::path file_path(file);
        if (file_path.is_relative()) file_path = fs::path(directory) / file_path;
        std::error_code ec;
        if (!fs::exists(file_path, ec)) {
            return std::unexpected("RED:compile-commands-file-missing");
        }
        std::string command;
        std::vector<std::string> arguments;
        const bool has_command = json::read_string(item, "command", &command) && !command.empty();
        const bool has_arguments =
            json::read_strings(item, "arguments", &arguments) && !arguments.empty();
        if (!has_command && !has_arguments) {
            return std::unexpected("RED:compile-commands-entry-no-command");
        }
    }
    return true;
}

EnvHealReceipt heal_environment(const HealOptions& options) {
    const auto started = std::chrono::steady_clock::now();
    EnvHealReceipt receipt;

    const ToolchainManifest manifest_before = capture_toolchain_manifest();
    std::error_code ec;
    fs::path repo_root = fs::absolute(options.repo_root, ec);
    if (ec || repo_root.empty()) {
        ec.clear();
        repo_root = options.repo_root;
    }
    fs::path scratch_root;
    if (!options.scratch_root.empty()) {
        scratch_root = fs::absolute(options.scratch_root, ec);
        if (ec || scratch_root.empty()) {
            ec.clear();
            scratch_root = options.scratch_root;
        }
    }
    const fs::path compdb_path = repo_root / "compile_commands.json";
    const std::string pre_compdb_sha = file_sha256_cached(compdb_path);
    const std::string pre_compdb_state =
        pre_compdb_sha.empty() ? "NODATA:compile-commands-missing" : pre_compdb_sha;
    receipt.before_env_sha256 =
        state_sha(manifest_before.composite_env_sha256, pre_compdb_state, "unprobed");

    const auto seal = [&](EnvHealReceipt r) -> EnvHealReceipt {
        const ToolchainManifest manifest_after = capture_toolchain_manifest();
        r.after_env_sha256 = state_sha(manifest_after.composite_env_sha256, r.compdb_status,
                                       r.lsp_status);
        r.receipt_sha256 = sha_of(receipt_body(r));
        r.elapsed_ms = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - started)
                .count());
        return r;
    };

    if (!fs::is_directory(repo_root, ec)) {
        receipt.toolchain_status = "NODATA:repo-missing";
        receipt.compdb_status = "NODATA:repo-missing";
        receipt.lsp_status = "NODATA:not-probed";
        receipt.sandbox_status = "NODATA:sandbox-unavailable";
        receipt.verdict = "PINNED_LKG_ENV";
        return seal(receipt);
    }

    const ToolchainObservation toolchain = inspect_toolchain(options.lock_path);
    receipt.toolchain_status = toolchain.status;
    for (EnvDriftKind kind : toolchain.kinds) add_kind(receipt.detected_kinds, kind);

    const bool compdb_valid = validate_compile_commands(compdb_path).has_value();
    const bool compdb_stale = !compdb_valid;
    if (compdb_stale) add_kind(receipt.detected_kinds, EnvDriftKind::CompdbStale);

    if (scratch_root.empty()) {
        receipt.compdb_status = "NODATA:scratch-root-missing";
    } else if (is_within(scratch_root, repo_root)) {
        receipt.compdb_status = "NODATA:scratch-inside-repo";
    }

    const fs::path scratch = unique_scratch(scratch_root);
    bool scratch_ready = false;
    Worktree worktree;
    std::string compiler;
    bool compiler_upgrade = false;
    const bool need_scratch = compdb_stale || !options.lsp_wrapper.empty();
    if (need_scratch && !scratch_root.empty() && !is_within(scratch_root, repo_root)) {
        scratch_ready = copy_worktree(repo_root, scratch, options, worktree);
        if (!scratch_ready) receipt.compdb_status = "NODATA:scratch-create-failed";
    }

    /* Sandbox claim is canaried, never assumed. */
    const uint32_t abi = landlock_abi_version();
    if (scratch_ready && abi != 0 && landlock_enforced(scratch)) {
        receipt.sandbox_status = "landlock-abi:" + std::to_string(abi);
    } else {
        receipt.sandbox_status = "NODATA:sandbox-unavailable";
    }

    if (!compdb_stale) {
        receipt.compdb_status = pre_compdb_sha.empty() ? "OK" : "OK:" + pre_compdb_sha;
    } else if (scratch_ready) {
        compiler = compiler_path(options);
        if (compiler.empty()) {
            receipt.compdb_status = "NODATA:operator-pkg-needed:compiler";
        } else if (worktree.sources.empty()) {
            receipt.compdb_status = "NODATA:no-sources";
        } else if (worktree.budget_hit) {
            receipt.compdb_status = "NODATA:scratch-budget";
        } else {
            const std::vector<CompdbEntry> entries =
                generate_entries(worktree, compiler, repo_root);
            const std::string text = render_compdb(entries);
            const fs::path generated = scratch / "compile_commands.json";
            bool validated = write_file(generated, text);
            uint32_t failed = 0;
            std::string werror;
            if (validated) {
                validated = validate_compile_commands(generated).has_value();
            }
            if (validated) {
                for (const CompdbEntry& entry : entries) {
                    const detail::BoundedExecResult compiled = detail::run_bounded(
                        entry.arguments, entry.directory, options.compile_timeout_ms, scratch);
                    if (compiled.timed_out || compiled.exit_code != 0) {
                        ++failed;
                        if (werror.empty()) werror = extract_werror(compiled.output);
                    }
                }
            }
            if (!werror.empty()) {
                /* A new -Werror diagnostic is a compiler upgrade, not an
                 * ordinary code error: pin the LKG compiler and hand a
                 * deterministic plan to the repair stage instead of retrying. */
                compiler_upgrade = true;
                add_kind(receipt.detected_kinds, EnvDriftKind::CompilerUpgrade);
                std::string compiler_sha = file_sha256_cached(compiler);
                if (compiler_sha.empty()) compiler_sha = "NODATA:compiler-unobservable";
                receipt.repair_plan =
                    "repair-plan:v1:kind=CompilerUpgrade:decision=PIN_LKG:compiler_sha256=" +
                    compiler_sha + ":diagnostic=" + werror +
                    ":actions=pin-lkg-compiler,suppress-diagnostic,rebuild-shadow";
            }
            if (!validated) {
                receipt.compdb_status = "NODATA:regenerated-compdb-invalid";
            } else if (failed != 0) {
                receipt.compdb_status =
                    (compiler_upgrade ? "NODATA:compiler-upgrade-shadow-build-failed:"
                                      : "NODATA:shadow-build-failed:") +
                    std::to_string(failed) + "/" + std::to_string(entries.size());
            } else {
                const std::string digest = sha_of(text);
                receipt.regenerated_compdb_path = generated.string();
                receipt.reproducible_build_ok = true;
                if (options.write_back_compdb) {
                    const fs::path temp =
                        options.repo_root /
                        (".compile_commands.json.tmp." + std::to_string(::getpid()));
                    bool written = write_file(temp, text);
                    if (written) {
                        fs::rename(temp, compdb_path, ec);
                        written = !ec;
                        if (!written) fs::remove(temp, ec);
                    }
                    receipt.compdb_status =
                        written ? "REGENERATED:" + digest : "NODATA:compdb-write-back-failed";
                    if (written) receipt.repos_healed = 1;
                } else {
                    receipt.compdb_status = "REGENERATED-SCRATCH:" + digest;
                }
            }
        }
    } else if (receipt.compdb_status.empty()) {
        receipt.compdb_status = "NODATA:scratch-unavailable";
    }

    LspObservation lsp;
    if (options.lsp_wrapper.empty()) {
        lsp.status = "NODATA:lsp-not-configured";
    } else if (scratch_ready) {
        lsp = probe_lsp(options, scratch);
    } else {
        lsp.status = "NODATA:scratch-unavailable";
    }
    receipt.lsp_status = lsp.status;
    receipt.lsp_probes = lsp.probes;
    receipt.lsp_crashes = lsp.crashes;
    receipt.quarantine_path = lsp.quarantine_path.string();
    for (EnvDriftKind kind : lsp.kinds) add_kind(receipt.detected_kinds, kind);

    /* Primary kind: toolchain drift > LSP crash loop > compiler upgrade >
     * stale compdb. */
    if (!toolchain.kinds.empty()) {
        receipt.kind = toolchain.kinds.front();
    } else if (std::find(receipt.detected_kinds.begin(), receipt.detected_kinds.end(),
                        EnvDriftKind::LspCrashLoop) != receipt.detected_kinds.end()) {
        receipt.kind = EnvDriftKind::LspCrashLoop;
    } else if (compiler_upgrade) {
        receipt.kind = EnvDriftKind::CompilerUpgrade;
    } else if (compdb_stale) {
        receipt.kind = EnvDriftKind::CompdbStale;
    } else {
        receipt.kind = EnvDriftKind::None;
    }

    const bool pin_required = !toolchain.kinds.empty();
    const bool toolchain_unverified =
        !options.lock_path.empty() && receipt.toolchain_status.rfind("NODATA:", 0) == 0;
    const bool compdb_healed = receipt.compdb_status.rfind("REGENERATED", 0) == 0;
    const bool lsp_quarantined =
        receipt.lsp_status.rfind("NODATA:lsp-quarantined", 0) == 0;
    /* The roll-forward vs pin call is explicit and deterministic: a drift that
     * cannot be repaired in this pass (toolchain, crash-looping LSP, compiler
     * upgrade, unhealed compdb) pins the LKG environment; a proven repair rolls
     * forward. */
    if (compiler_upgrade || lsp_quarantined || pin_required || toolchain_unverified ||
        (compdb_stale && !compdb_healed)) {
        receipt.decision = "PIN_LKG";
    } else {
        receipt.decision = "ROLL_FORWARD";
    }
    if (compdb_stale && compiler.empty() && scratch_ready) {
        receipt.verdict = "NODATA:operator-pkg-needed";
    } else if (receipt.decision == "PIN_LKG") {
        receipt.verdict = "PINNED_LKG_ENV";
    } else {
        receipt.verdict = "HEALED";
    }
    return seal(receipt);
}

} // namespace cyber::env
