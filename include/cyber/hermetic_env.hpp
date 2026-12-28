#pragma once

/*
 * U31 · Hermetic Toolchain & Hermetic Sandbox Snapshotter (Plan 31 Wave 9,
 * REQ-31-51, cut-wire CW_31_09).
 *
 * The manifest is an identity of the host build environment, never a claim
 * that the environment is good. Every field that could not be observed is a
 * typed `NODATA:<reason>` marker in `nodata` (and in the lock pins), never an
 * empty string that could accidentally compare equal to another absence.
 *
 * `composite_env_sha256` is SHA-256 over the canonical pin text
 * (`toolchain_pins()` rendered as sorted `key=value` lines with a `v1`
 * header). It is deterministic for a fixed host state and is the value U21's
 * object-cache key mixes in. `object_cache_key_for_pins()` is that derivation:
 * a one-byte change to any pinned SHA yields a different key, so a cached
 * object keyed under the old identity can never be reused.
 *
 * Lock file format (`.cyber/toolchain.lock`): one `key=value` per line,
 * `#` comments ignored, first `=` splits. A pin whose value differs from the
 * live manifest is drift and fails closed as `RED:toolchain-drift` unless the
 * key is listed in `approved_drift=<comma,separated,keys>`.
 */

#include <cstdint>
#include <expected>
#include <filesystem>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::env {

struct ToolchainManifest {
    std::string cxx_path, cxx_version, cxx_bin_sha256;
    std::string ld_sha256, z3_sha256, git_sha256;
    std::string kernel_release;
    uint32_t    landlock_abi_version{0};
    std::map<std::string, std::string> lsp_bin_sha256s;
    std::string composite_env_sha256;

    /* field name -> "NODATA:<reason>" for every field that was not observed. */
    std::map<std::string, std::string> nodata;
};

/* SHA-256 of a regular file's bytes, cached on (inode, mtime, size). Returns
 * "" when the path is not a readable regular file; callers must turn that into
 * a typed NODATA marker, never into a pass. */
std::string file_sha256_cached(const std::filesystem::path& path);

/* Landlock ABI version: sysfs first, then the create_ruleset(VERSION) syscall.
 * 0 means unobservable (typed absence at the call site). */
uint32_t landlock_abi_version();

/* Canonical pin map for a manifest: every lockable field, including typed
 * NODATA markers for absences. Sorted by key (std::map). */
std::map<std::string, std::string> toolchain_pins(const ToolchainManifest& manifest);

/* U21 object-cache identity for a pin set: SHA-256 over a domain-separated
 * canonical pin text. Any pin change (a compiler SHA byte, a kernel release,
 * a Landlock ABI) changes the key, which is exactly what invalidates cached
 * objects after toolchain drift. Deterministic for a fixed pin map. */
std::string object_cache_key_for_pins(const std::map<std::string, std::string>& pins);

ToolchainManifest capture_toolchain_manifest();

/* Canonical lock text for a manifest (header + sorted pins). */
std::string render_toolchain_lock(const ToolchainManifest& manifest);

/* Strict line parser: comments/blank lines skipped, first '=' splits. A
 * malformed line is dropped; callers that need strictness use the duplicate
 * and unknown-key checks in verify_against_lock. */
std::map<std::string, std::string> parse_toolchain_lock(std::string_view text);

/* expected(true) when every pinned key matches the live host and at least one
 * pin was a real observation.
 *   missing/unreadable lock -> unexpected("NODATA:toolchain-lock-absent")
 *   empty lock             -> unexpected("NODATA:toolchain-lock-empty")
 *   duplicate key          -> unexpected("NODATA:toolchain-lock-duplicate-key")
 *   unknown key            -> unexpected("NODATA:toolchain-lock-unknown-key")
 *   no comparable pin      -> unexpected("NODATA:toolchain-unobservable")
 *   unapproved drift       -> unexpected("RED:toolchain-drift:<field>:pinned=<a>:actual=<b>")
 * Approved drift does not count as a comparison. The drift error always starts
 * with the `RED:toolchain-drift` token (the CW_31_09 cut-wire match), followed
 * by the first mismatching concrete field and the two values. */
std::expected<bool, std::string> verify_against_lock(const std::filesystem::path& lock_path);

namespace detail {

/* Bounded child process runner. argv is executed with the parent's resolved
 * executable path and environment (TMPDIR overridden to sandbox_root when
 * non-empty). The child is SIGKILLed at `timeout_ms`; it can never hang the
 * caller. When sandbox_root is non-empty the child additionally applies a
 * Landlock write jail allowing writes only beneath that directory (best
 * effort: `timed_out`/`exit_code` remain honest if the kernel lacks it).
 * Output (stdout+stderr) is capped at 64 KiB. */
struct BoundedExecResult {
    int         exit_code{-1};
    bool        timed_out{false};
    std::string output;
    uint64_t    elapsed_ms{0};
};

BoundedExecResult run_bounded(const std::vector<std::string>& argv,
                              const std::filesystem::path& cwd,
                              uint32_t timeout_ms,
                              const std::filesystem::path& sandbox_root = {});

/* Resolve an executable name on PATH (or return an absolute path as-is when it
 * exists and is executable). "" when not found. */
std::string resolve_executable(std::string_view name);

} // namespace detail

} // namespace cyber::env
