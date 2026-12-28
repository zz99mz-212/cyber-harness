#include "cyber/domain_pack_abi.hpp"
#include "cyber/domain_pack_loader.hpp"

#include "cyber/core.hpp" // sha256_hex
#include "cyber/sandbox.hpp"

#include <dlfcn.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#if defined(__linux__) || defined(__unix__) || defined(__APPLE__)
extern char** environ;
#endif

/*
 * Safe native domain-pack loader (Plan 30 Appendix F.3.2 + Plan 08 §4).
 *
 * Order of the gate is deliberate: the bytes are read and pinned by SHA-256,
 * the ELF is audited for R19 crypto symbols, then the object is opened,
 * its manifest/verify symbols resolved, and the manifest validated **inside a
 * Landlock ABI 6 + seccomp no-network jail** (fail-closed, PR_SET_NO_NEW_PRIVS).
 * A manifest that fails the ABI, honesty-floor, rights-policy, worktree
 * confinement or capability-mask checks is refused and the handle is closed
 * again inside the same jail.  Every successful load emits a pack-run receipt.
 */

namespace cyber::domain {

namespace {

constexpr std::uintmax_t kMaxPackBytes = 256ull << 20;

constexpr uint32_t kAllowedPackCaps =
    CYBER_PACK_CAP_FS_READ | CYBER_PACK_CAP_FS_WRITE_SCRATCH | CYBER_PACK_CAP_EXEC;
constexpr uint32_t kDefaultRequestedCaps =
    CYBER_PACK_CAP_FS_READ | CYBER_PACK_CAP_FS_WRITE_SCRATCH;

/* R19: symbols that pull NIST/NSA cryptography into the product.  The pure
 * core SHA-256 and the U22 HMAC are the only sanctioned primitives. */
constexpr const char* kBannedCryptoSymbols[] = {
    "EVP_",   "AES",    "SHA256", "SHA1",   "SHA512", "MD5",     "HMAC",
    "RSA",    "EC_POINT", "EC_KEY", "BN_",  "ChaCha20", "Poly1305", "OPENSSL_",
    "FIPS_",  "RAND_bytes",
};

bool is_ident_char(char c) noexcept {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
}

/* The first banned crypto symbol present in the ELF bytes, or nullptr.  This is
 * the post-link string-table audit the R19 ELF gate performs with nm/readelf,
 * done on the exact bytes that were SHA-pinned.  A token only counts at an
 * identifier boundary, so "CAESAR" never matches "AES". */
const char* banned_crypto_symbol(const std::string& elf) {
    for (const char* token : kBannedCryptoSymbols) {
        const std::string_view needle(token);
        size_t pos = 0;
        while ((pos = elf.find(needle, pos)) != std::string::npos) {
            const bool before_ok = pos == 0 || !is_ident_char(elf[pos - 1]);
            if (before_ok) return token;
            pos += needle.size();
        }
    }
    return nullptr;
}

bool read_pack_bytes(const std::filesystem::path& path, std::string* out, std::string* err) {
    std::error_code ec;
    const std::uintmax_t size = std::filesystem::file_size(path, ec);
    if (ec) {
        *err = "DOMAIN_PACK_READ_FAILED:" + ec.message();
        return false;
    }
    if (size > kMaxPackBytes) {
        *err = "DOMAIN_PACK_TOO_LARGE";
        return false;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        *err = "DOMAIN_PACK_READ_FAILED:open";
        return false;
    }
    out->assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    if (in.bad()) {
        *err = "DOMAIN_PACK_READ_FAILED:read";
        return false;
    }
    return true;
}

bool contains_forbidden_test_stub(const char* cmd) {
    if (cmd == nullptr || *cmd == '\0') return true;
    const std::string_view sv(cmd);
    return sv.find("-fsyntax-only") != std::string_view::npos ||
           sv.rfind("true", 0) == 0 ||
           sv.find("echo PASS") != std::string_view::npos;
}

bool path_under_root(const std::string& path, const std::string& root) {
    std::string p = std::filesystem::path(path).lexically_normal().string();
    std::string r = std::filesystem::path(root).lexically_normal().string();
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    while (r.size() > 1 && r.back() == '/') r.pop_back();
    if (r.empty()) return false;
    if (r == "/") return !p.empty() && p.front() == '/';
    if (p == r) return true;
    if (p.size() <= r.size()) return false;
    if (p.compare(0, r.size(), r) != 0) return false;
    return p[r.size()] == '/';
}

/* One whitespace-separated token of a manifest command, reduced to the path it
 * names: quotes stripped, a leading `--flag=` dropped.  Empty when the token
 * names no path. */
std::string path_of_token(std::string token) {
    if (token.size() >= 2 &&
        ((token.front() == '"' && token.back() == '"') ||
         (token.front() == '\'' && token.back() == '\''))) {
        token = token.substr(1, token.size() - 2);
    }
    const size_t eq = token.find('=');
    if (eq != std::string::npos && eq + 1 < token.size() && token[eq + 1] == '/') {
        token = token.substr(eq + 1);
    } else if (!token.empty() && token.front() == '-') {
        // -I/etc, -o/tmp/x, -Wl,-rpath,/x: the path is the tail from the first '/'.
        const size_t slash = token.find('/');
        if (slash != std::string::npos) token = token.substr(slash);
    }
    return token;
}

/* The first path named by `cmd` that escapes `root`, or empty.  Absolute paths
 * must live below the worktree; any `..` component is refused outright (it can
 * only be resolved against a process cwd the loader does not control). */
std::string outside_path_in(const char* cmd, const std::string& root) {
    if (cmd == nullptr || *cmd == '\0' || root.empty()) return {};
    std::string token;
    const std::string text(cmd);
    const auto inspect = [&](std::string raw) -> std::string {
        const std::string t = path_of_token(std::move(raw));
        if (t.empty()) return {};
        if (t.find("..") != std::string::npos) return t;
        if (t.front() == '/' && !path_under_root(t, root)) return t;
        return {};
    };
    for (const char c : text) {
        if (std::isspace(static_cast<unsigned char>(c)) != 0) {
            std::string bad = inspect(token);
            if (!bad.empty()) return bad;
            token.clear();
        } else {
            token += c;
        }
    }
    return inspect(token);
}

std::string safe_cstr(const char* s) {
    return s != nullptr ? std::string(s) : std::string();
}

std::string json_quote(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 2);
    out.push_back('"');
    for (const unsigned char c : text) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
    return out;
}

std::atomic<uint64_t> g_pack_scratch_counter{0};

std::string make_scratch_path() {
    std::error_code ec;
    const char* tmpdir = std::getenv("TMPDIR");
    std::filesystem::path base =
        (tmpdir != nullptr && tmpdir[0] != '\0') ? std::filesystem::path(tmpdir)
                                                 : std::filesystem::temp_directory_path(ec);
    if (ec || base.empty()) { ec.clear(); base = std::filesystem::temp_directory_path(ec).string(); }
    const uint64_t seq = g_pack_scratch_counter.fetch_add(1, std::memory_order_relaxed);
    return (base / ("cyber_pack_scratch_" + std::to_string(static_cast<long long>(::getpid())) +
                    "_" + std::to_string(seq)))
        .string();
}

/* Read-only paths a jailed dlopen/verify needs: the pinned .so's directory,
 * the worktree, and the dynamic loader's system locations.  Only existing
 * paths are added (a missing path would make Landlock add_rule fail). */
std::vector<std::string> pack_read_only_paths(const std::filesystem::path& so_path,
                                              const std::filesystem::path& worktree_root) {
    std::vector<std::string> paths;
    auto add_if_exists = [&](const std::filesystem::path& p) {
        std::error_code ec;
        if (p.empty() || !std::filesystem::exists(p, ec) || ec) return;
        const std::string s = p.lexically_normal().string();
        if (std::find(paths.begin(), paths.end(), s) == paths.end()) {
            paths.push_back(s);
        }
    };
    if (!worktree_root.empty()) add_if_exists(worktree_root);
    if (!so_path.empty()) add_if_exists(so_path.parent_path());
    for (const char* sys : {"/lib", "/lib64", "/usr/lib", "/usr/lib64",
                            "/usr/local/lib", "/etc/ld.so.cache",
                            "/etc/ld.so.conf", "/etc/ld.so.conf.d"}) {
        add_if_exists(std::filesystem::path(sys));
    }
    return paths;
}

/* Plan 08 child environment hygiene: a packed function executes in the loader
 * process image (dlopen handles cannot cross a process boundary), so the
 * scoped guard removes every binding that sandbox::child_env_var_allowed()
 * refuses (loader/interpreter injection, *_SECRET, *_API_KEY, ...) while the
 * untrusted pack code runs inside the jail.  Allowed variables (PATH, LANG,
 * TMPDIR, explicit manifest test seams) stay visible; the original denied
 * bindings are restored deterministically when the jail call returns. */
struct SavedEnvironmentBinding {
    std::string name;
    std::string value;
};

class ScopedSanitizedProcessEnvironment {
public:
    ScopedSanitizedProcessEnvironment() {
#if defined(__linux__) || defined(__unix__) || defined(__APPLE__)
        if (::environ == nullptr) return;
        std::vector<std::string> denied;
        for (char** e = ::environ; *e != nullptr; ++e) {
            const std::string entry(*e);
            const std::size_t eq = entry.find('=');
            if (eq == std::string::npos) continue;
            std::string name = entry.substr(0, eq);
            if (cyber::sandbox::child_env_var_allowed(name)) continue;
            saved_.push_back({name, entry.substr(eq + 1)});
            denied.push_back(std::move(name));
        }
        for (const std::string& name : denied) ::unsetenv(name.c_str());
#endif
    }
    ~ScopedSanitizedProcessEnvironment() {
        for (const SavedEnvironmentBinding& binding : saved_) {
            ::setenv(binding.name.c_str(), binding.value.c_str(), 1);
        }
    }
    ScopedSanitizedProcessEnvironment(const ScopedSanitizedProcessEnvironment&) = delete;
    ScopedSanitizedProcessEnvironment& operator=(const ScopedSanitizedProcessEnvironment&) =
        delete;

private:
    std::vector<SavedEnvironmentBinding> saved_;
};

std::mutex g_pack_environment_mutex;

/* Every pack run goes through this one wrapper: sanitize the visible
 * environment, then invoke the unified fail-closed sandbox jail. */
cyber::sandbox::SandboxExecResult run_pack_in_jail(
    const cyber::sandbox::SandboxPolicy& policy,
    const std::function<int()>&          child_fn) {
    std::lock_guard<std::mutex> lock(g_pack_environment_mutex);
    ScopedSanitizedProcessEnvironment env_guard;
    return cyber::sandbox::run_in_sandbox_jail(policy, child_fn);
}

void fill_sandbox_status(cyber::sandbox::SandboxPolicy& policy,
                         const cyber::sandbox::SandboxExecResult& exec,
                         DomainPackRunReceipt* receipt) {
    const cyber::sandbox::SandboxCapability cap =
        cyber::sandbox::sandbox_capability(policy);
    receipt->sandbox_enforced = exec.sandbox_enforced;
    receipt->landlock_enforced = cap.landlock_fs.enforced;
    receipt->seccomp_enforced = cap.seccomp.enforced;
    receipt->spawn_latency_ms = exec.spawn_latency_ms;
}

} // namespace

/* Single policy composition point for the loader.  The actual policy is owned
 * by cyber::sandbox::domain_pack_sandbox_preset(); no loader-private policy
 * fields are set here, so the two paths cannot drift. */
cyber::sandbox::SandboxPolicy domain_pack_loader_sandbox_policy(
    const std::vector<std::string>& read_only_paths,
    const std::vector<std::string>& write_only_paths,
    const std::string&              scratch_path) {
    cyber::sandbox::DomainPackSandboxConfig config;
    config.read_only_paths = read_only_paths;
    config.write_only_paths = write_only_paths;
    config.scratch_path = scratch_path;
    return cyber::sandbox::domain_pack_sandbox_preset(config);
}

std::string domain_pack_manifest_sha256(const CyberPackManifestV1& manifest) {
    std::string canonical;
    auto add = [&](std::string_view part) {
        canonical += std::to_string(part.size());
        canonical.push_back(':');
        canonical.append(part);
        canonical.push_back('|');
    };
    add(safe_cstr(manifest.pack_id));
    add(safe_cstr(manifest.language_set));
    add(safe_cstr(manifest.build_cmd));
    add(safe_cstr(manifest.test_cmd));
    add(safe_cstr(manifest.bench_cmd));
    add(safe_cstr(manifest.rights_policy));
    add(std::to_string(manifest.max_rss_bytes));
    add(std::to_string(manifest.max_worktrees));
    add(std::to_string(manifest.reserved_flags));
    return cyber::core::sha256_hex(canonical);
}

std::string DomainPackRunReceipt::to_json() const {
    std::string out = "{";
    out += "\"pack_id\":" + json_quote(pack_id);
    out += ",\"manifest_sha256\":" + json_quote(manifest_sha256);
    out += ",\"requested_mask\":" + std::to_string(requested_mask);
    out += ",\"granted_mask\":" + std::to_string(granted_mask);
    out += ",\"observed_syscalls\":" + json_quote(observed_syscalls);
    out += ",\"files_read\":" + std::to_string(files_read);
    out += ",\"files_written\":" + std::to_string(files_written);
    out += ",\"exit\":" + std::to_string(exit_code);
    out += ",\"verdict\":" + json_quote(verdict);
    out += ",\"sandbox_enforced\":";
    out += sandbox_enforced ? "true" : "false";
    out += ",\"landlock_enforced\":";
    out += landlock_enforced ? "true" : "false";
    out += ",\"seccomp_enforced\":";
    out += seccomp_enforced ? "true" : "false";
    out += ",\"spawn_latency_ms\":" + std::to_string(spawn_latency_ms);
    out += ",\"detail\":" + json_quote(detail);
    out += "}";
    return out;
}

std::string DomainPackVerifyResult::to_json() const {
    std::string out = "{";
    out += "\"ok\":";
    out += ok ? "true" : "false";
    out += ",\"return_code\":" + std::to_string(return_code);
    out += ",\"error\":" + json_quote(error);
    out += ",\"verdict_reason\":" + json_quote(safe_cstr(verdict.reason_code));
    out += ",\"verdict_metric\":" + json_quote(safe_cstr(verdict.metric_name));
    out += ",\"receipt\":" + receipt.to_json();
    out += "}";
    return out;
}

PackRightsPolicy domain_pack_rights_policy(const char* manifest_policy) noexcept {
    if (manifest_policy == nullptr) return PackRightsPolicy::Unknown;
    const std::string_view p(manifest_policy);
    if (p == "OPERATOR_OWNED") return PackRightsPolicy::OperatorOwned;
    if (p == "PERMISSIVE_OSS") return PackRightsPolicy::PermissiveOss;
    if (p == "QUARANTINE") return PackRightsPolicy::Quarantine;
    return PackRightsPolicy::Unknown;
}

bool domain_pack_may_export(PackRightsPolicy policy) noexcept {
    return policy == PackRightsPolicy::OperatorOwned ||
           policy == PackRightsPolicy::PermissiveOss;
}

bool validate_domain_pack_manifest(const CyberPackManifestV1& manifest,
                                   const std::filesystem::path& worktree_root,
                                   std::string* err) {
    const auto fail = [err](const std::string& reason) {
        if (err != nullptr) *err = reason;
        return false;
    };
    if (manifest.abi_version != CYBER_DOMAIN_PACK_ABI_V1 ||
        manifest.struct_size != static_cast<uint32_t>(sizeof(CyberPackManifestV1))) {
        return fail("ABI_VERSION_OR_SIZE_MISMATCH");
    }
    if (manifest.pack_id == nullptr || *manifest.pack_id == '\0') {
        return fail("DOMAIN_PACK_MISSING_PACK_ID");
    }
    if (manifest.build_cmd == nullptr || *manifest.build_cmd == '\0') {
        return fail("DOMAIN_PACK_MISSING_BUILD_CMD");
    }
    if (contains_forbidden_test_stub(manifest.test_cmd)) {
        return fail("HONESTY_FLOOR_REJECTED_SYNTAX_ONLY_TEST_CMD");
    }
    const PackRightsPolicy rights = domain_pack_rights_policy(manifest.rights_policy);
    if (rights == PackRightsPolicy::Unknown) {
        return fail(std::string("DOMAIN_PACK_UNKNOWN_RIGHTS_POLICY:") +
                    (manifest.rights_policy != nullptr ? manifest.rights_policy : ""));
    }
    /* UnknownQuarantine material may be held, but it may never enter a host
     * project (AGENTS.md law 6: rights default-deny).  A load with no worktree
     * root is a quarantine hold and stays allowed. */
    if (rights == PackRightsPolicy::Quarantine && !worktree_root.empty()) {
        return fail("DOMAIN_PACK_QUARANTINE_FOR_HOST_PROJECT");
    }
    if (!worktree_root.empty()) {
        const std::string root = worktree_root.string();
        for (const char* cmd : {manifest.build_cmd, manifest.test_cmd, manifest.bench_cmd}) {
            const std::string bad = outside_path_in(cmd, root);
            if (!bad.empty()) return fail("DOMAIN_PACK_PATH_OUTSIDE_WORKTREE:" + bad);
        }
    }
    if (err != nullptr) err->clear();
    return true;
}

LoadedDomainPack::~LoadedDomainPack() {
    if (dl_handle == nullptr) return;
    /* Run dlclose (and any pack destructors) inside the same no-net jail when
     * the load was sandboxed.  A setup failure falls back to direct close so
     * the mapping is never leaked. */
    if (!sandbox_scratch.empty()) {
        try {
            const std::string scratch =
                sandbox_scratch.empty() ? make_scratch_path() : sandbox_scratch;
            cyber::sandbox::SandboxPolicy policy =
                domain_pack_loader_sandbox_policy(sandbox_read_only_paths, {}, scratch);
            void* handle = dl_handle;
            const auto res = run_pack_in_jail(policy, [&]() -> int {
                ::dlclose(handle);
                return 0;
            });
            if (res.ok && res.exit_code == 0) {
                dl_handle = nullptr;
                std::error_code ec;
                std::filesystem::remove_all(scratch, ec);
                return;
            }
        } catch (...) {
            /* fall through to direct close */
        }
    }
    ::dlclose(dl_handle);
    dl_handle = nullptr;
    if (!sandbox_scratch.empty()) {
        std::error_code ec;
        std::filesystem::remove_all(sandbox_scratch, ec);
    }
}

LoadedDomainPack::LoadedDomainPack(LoadedDomainPack&& other) noexcept
    : dl_handle(other.dl_handle), manifest(other.manifest), verify_fn(other.verify_fn),
      pack_sha256(std::move(other.pack_sha256)), load_error(std::move(other.load_error)),
      receipt(std::move(other.receipt)), sandbox_scratch(std::move(other.sandbox_scratch)),
      sandbox_worktree_root(std::move(other.sandbox_worktree_root)),
      sandbox_read_only_paths(std::move(other.sandbox_read_only_paths)) {
    other.dl_handle = nullptr;
}

LoadedDomainPack& LoadedDomainPack::operator=(LoadedDomainPack&& other) noexcept {
    if (this != &other) {
        if (dl_handle != nullptr) ::dlclose(dl_handle);
        dl_handle   = other.dl_handle;
        manifest    = other.manifest;
        verify_fn   = other.verify_fn;
        pack_sha256 = std::move(other.pack_sha256);
        load_error  = std::move(other.load_error);
        receipt     = std::move(other.receipt);
        sandbox_scratch = std::move(other.sandbox_scratch);
        sandbox_worktree_root = std::move(other.sandbox_worktree_root);
        sandbox_read_only_paths = std::move(other.sandbox_read_only_paths);
        other.dl_handle = nullptr;
    }
    return *this;
}

LoadedDomainPack load_native_domain_pack(const std::filesystem::path& so_path,
                                         std::string_view expected_sha256,
                                         std::string_view computed_sha256,
                                         const std::filesystem::path& worktree_root) {
    LoadedDomainPack out;

    std::string bytes;
    std::string read_error;
    if (!read_pack_bytes(so_path, &bytes, &read_error)) {
        out.load_error = read_error;
        out.receipt.verdict = "NODATA:" + read_error;
        out.receipt.detail = read_error;
        return out;
    }

    const std::string actual_sha =
        computed_sha256.empty() ? cyber::core::sha256_hex(bytes) : std::string(computed_sha256);
    if (expected_sha256.empty() || actual_sha != expected_sha256) {
        out.load_error = "DOMAIN_PACK_SHA256_MISMATCH";
        out.receipt.verdict = "NODATA:DOMAIN_PACK_SHA256_MISMATCH";
        out.receipt.detail = "SHA-256 pin mismatch";
        return out;
    }

    if (const char* banned = banned_crypto_symbol(bytes); banned != nullptr) {
        out.load_error = std::string("DOMAIN_PACK_R19_CRYPTO_SYMBOL:") + banned;
        out.receipt.verdict = "NODATA:" + out.load_error;
        out.receipt.detail = "R19 crypto symbol audit refused the ELF";
        return out;
    }

    const std::string scratch = make_scratch_path();
    const std::vector<std::string> ro_paths = pack_read_only_paths(so_path, worktree_root);
    cyber::sandbox::SandboxPolicy policy =
        domain_pack_loader_sandbox_policy(ro_paths, {}, scratch);

    struct SharedLoad {
        void*                 handle = nullptr;
        CyberPackVerifyFn     verify = nullptr;
        CyberPackManifestV1   manifest{};
        bool                  have_manifest = false;
        uint32_t              requested_mask = 0;
        uint32_t              granted_mask = 0;
        std::string           error;
    } shared;

    const std::string worktree_str = worktree_root.empty()
                                         ? std::string()
                                         : worktree_root.lexically_normal().string();
    const auto exec = run_pack_in_jail(policy, [&]() -> int {
        void* h = ::dlopen(so_path.c_str(), RTLD_NOW | RTLD_LOCAL);
        if (h == nullptr) {
            const char* dl = ::dlerror();
            shared.error = std::string("DLOPEN_FAILED:") + (dl != nullptr ? dl : "unknown");
            return 10;
        }
        auto manifest_fn =
            reinterpret_cast<CyberPackManifestFn>(::dlsym(h, "cyber_domain_pack_manifest_v1"));
        if (manifest_fn == nullptr) {
            ::dlclose(h);
            shared.error = "MISSING_MANIFEST_SYMBOL";
            return 11;
        }
        const CyberPackManifestV1* manifest = manifest_fn();
        if (manifest == nullptr) {
            ::dlclose(h);
            shared.error = "NULL_MANIFEST";
            return 12;
        }
        std::string manifest_error;
        if (!validate_domain_pack_manifest(*manifest, worktree_root, &manifest_error)) {
            ::dlclose(h);
            shared.error = manifest_error;
            return 13;
        }
        const uint32_t requested = manifest->reserved_flags == 0u
                                       ? kDefaultRequestedCaps
                                       : manifest->reserved_flags;
        if ((requested & ~kAllowedPackCaps) != 0u) {
            ::dlclose(h);
            shared.error = "RED:PACK_CAPABILITY_DENIED:" + std::to_string(requested);
            return 14;
        }
        shared.requested_mask = requested;
        shared.granted_mask = requested & kAllowedPackCaps;
        shared.manifest = *manifest;
        shared.have_manifest = true;
        shared.verify =
            reinterpret_cast<CyberPackVerifyFn>(::dlsym(h, "cyber_domain_pack_verify_v1"));
        shared.handle = h;
        return 0;
    });

    out.receipt.observed_syscalls = "NODATA:no-syscall-tracer";
    out.receipt.requested_mask = shared.requested_mask;
    out.receipt.granted_mask = shared.granted_mask;
    out.receipt.spawn_latency_ms = exec.spawn_latency_ms;
    out.receipt.exit_code = exec.exit_code;
    fill_sandbox_status(policy, exec, &out.receipt);

    if (shared.have_manifest) {
        out.receipt.pack_id = safe_cstr(shared.manifest.pack_id);
        out.receipt.manifest_sha256 = domain_pack_manifest_sha256(shared.manifest);
    } else {
        out.receipt.pack_id = so_path.filename().string();
    }

    if (!exec.ok) {
        out.load_error = "NODATA:pack-sandbox-unavailable:" +
                         (exec.error.empty() ? std::string("sandbox-setup-failed") : exec.error);
        out.receipt.verdict = out.load_error;
        out.receipt.detail = "pack was not dlopen'd outside the jail";
        std::error_code ec;
        std::filesystem::remove_all(scratch, ec);
        return out;
    }

    if (exec.exit_code != 0) {
        out.load_error = shared.error.empty() ? "DLOPEN_FAILED:unknown" : shared.error;
        out.receipt.verdict = out.load_error.rfind("RED:", 0) == 0
                                  ? out.load_error
                                  : "NODATA:" + out.load_error;
        out.receipt.detail = "refused inside Landlock+seccomp no-net jail";
        std::error_code ec;
        std::filesystem::remove_all(scratch, ec);
        return out;
    }

    out.dl_handle = shared.handle;
    out.manifest = shared.manifest;
    out.verify_fn = shared.verify;
    out.pack_sha256 = actual_sha;
    out.sandbox_scratch = scratch;
    out.sandbox_worktree_root = worktree_str;
    out.sandbox_read_only_paths = ro_paths;

    out.receipt.pack_id = safe_cstr(out.manifest.pack_id);
    out.receipt.manifest_sha256 = domain_pack_manifest_sha256(out.manifest);
    out.receipt.requested_mask = shared.requested_mask;
    out.receipt.granted_mask = shared.granted_mask;
    out.receipt.exit_code = 0;
    out.receipt.verdict = "OK";
    out.receipt.detail = "loaded under Landlock ABI " +
                         std::to_string(out.receipt.landlock_enforced
                                            ? cyber::sandbox::query_landlock_abi_version()
                                            : -1) +
                         " + seccomp allowlist (no network)";
    return out;
}

DomainPackVerifyResult run_native_domain_pack_verify(const LoadedDomainPack& pack,
                                                     const std::filesystem::path& worktree_root,
                                                     std::string_view changed_files_json) {
    DomainPackVerifyResult result;
    result.receipt = pack.receipt;

    if (pack.receipt.verdict.empty()) {
        result.ok = false;
        result.receipt.verdict = "RED:PACK_NO_RECEIPT";
        result.receipt.detail = "pack has no load/run receipt";
        result.error = "RED:PACK_NO_RECEIPT";
        return result;
    }
    if (pack.receipt.verdict != "OK") {
        result.ok = false;
        result.error = pack.receipt.verdict.rfind("RED:", 0) == 0
                           ? pack.receipt.verdict
                           : "RED:PACK_NOT_SANDBOXED:" + pack.receipt.verdict;
        result.receipt.verdict = result.error;
        return result;
    }
    if (pack.dl_handle == nullptr || pack.verify_fn == nullptr) {
        result.ok = false;
        result.receipt.verdict = "NODATA:no-verify-symbol";
        result.receipt.detail = "pack has no cyber_domain_pack_verify_v1 symbol";
        result.error = result.receipt.verdict;
        return result;
    }

    std::vector<std::string> ro_paths = pack.sandbox_read_only_paths;
    if (!worktree_root.empty()) {
        std::error_code ec;
        if (std::filesystem::exists(worktree_root, ec) && !ec) {
            const std::string wt = worktree_root.lexically_normal().string();
            if (std::find(ro_paths.begin(), ro_paths.end(), wt) == ro_paths.end()) {
                ro_paths.push_back(wt);
            }
        }
    }
    const std::string scratch =
        pack.sandbox_scratch.empty() ? make_scratch_path() : pack.sandbox_scratch;
    cyber::sandbox::SandboxPolicy policy =
        domain_pack_loader_sandbox_policy(ro_paths, {}, scratch);

    CyberOracleVerdictV1 verdict{};
    const std::string root_str = worktree_root.string();
    const std::string changed(changed_files_json);
    const auto exec = run_pack_in_jail(policy, [&]() -> int {
        errno = 0;
        const int32_t rc =
            pack.verify_fn(root_str.c_str(), changed.c_str(), &verdict);
        result.return_code = rc;
        return rc;
    });

    result.verdict = verdict;
    result.receipt.exit_code = exec.exit_code;
    result.receipt.spawn_latency_ms = exec.spawn_latency_ms;
    fill_sandbox_status(policy, exec, &result.receipt);

    if (!exec.ok) {
        result.ok = false;
        result.receipt.verdict = "NODATA:pack-sandbox-unavailable:" +
                                 (exec.error.empty() ? std::string("sandbox-setup-failed")
                                                     : exec.error);
        result.receipt.detail = "verify_fn was never called outside the jail";
        result.error = result.receipt.verdict;
        return result;
    }

    if (exec.exit_code == 0) {
        result.ok = true;
        result.receipt.verdict = "OK";
        result.receipt.detail = "verify_fn completed inside Landlock+seccomp no-net jail";
        result.error.clear();
        return result;
    }

    if (exec.exit_code == -EPERM || exec.exit_code == -EACCES ||
        exec.child_errno == EPERM || exec.child_errno == EACCES) {
        result.ok = false;
        result.receipt.verdict = "RED:PACK_ESCAPE";
        result.receipt.detail = "pack attempted a denied network/filesystem syscall (errno=" +
                                std::to_string(exec.child_errno != 0 ? exec.child_errno
                                                                      : -exec.exit_code) +
                                ")";
        result.error = "RED:PACK_ESCAPE";
        return result;
    }

    result.ok = false;
    result.receipt.verdict = "RED:PACK_VERIFY_FAILED:" + std::to_string(exec.exit_code);
    result.receipt.detail = exec.error.empty() ? "verify_fn returned nonzero" : exec.error;
    result.error = result.receipt.verdict;
    return result;
}

} // namespace cyber::domain
