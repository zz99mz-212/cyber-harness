#pragma once

/*
 * W23 · Continuous Self-Healing Dependency, Compiler, LSP & Environment
 * Ecosystem (Plan 31 Wave 9, REQ-31-51, stacks on U31/CW_31_09).
 *
 * One `heal_environment()` pass observes, classifies, repairs inside a
 * sandboxed scratch worktree and returns a typed receipt. It never reports a
 * bare success:
 *   - `compdb_status` is `REGENERATED:<sha>` only after the regenerated
 *     database validated AND its entries compiled in the scratch tree;
 *   - `lsp_status` is `NODATA:lsp-quarantined:<name>` when the wrapper
 *     crash-looped (or hung and was killed at the probe budget);
 *   - `sandbox_status` names the Landlock ABI actually used, or a typed
 *     NODATA when the kernel cannot jail the scratch tree;
 *   - a shadow build that fails on a new `-Werror` diagnostic is classified
 *     `CompilerUpgrade` and routed to a deterministic `repair_plan`, never
 *     silently retried;
 *   - `decision` is the explicit `ROLL_FORWARD` vs `PIN_LKG` call, and every
 *     field that feeds it is part of `receipt_sha256`.
 *
 * The regenerated database is rendered from repo-relative paths (directory =
 * repo root), so its digest is identical across runs on one repository even
 * though each run uses a fresh scratch directory.
 *
 * The repository is read-only until a regenerated compile_commands.json has
 * passed validation; the replacement is atomic (temp file + rename) and only
 * happens when `write_back_compdb` is set.
 *
 * before/after SHA semantics: `before_env_sha256` is a digest of the U31
 * toolchain composite at entry plus the pre-heal compdb state and an
 * `unprobed` LSP marker. `after_env_sha256` is the digest of the same shape
 * after the pass (toolchain composite, compdb status, LSP status). They are
 * state digests, not a raw toolchain identity, so a repair or a probe result
 * is visible in the difference.
 */

#include <cstdint>
#include <expected>
#include <filesystem>
#include <string>
#include <vector>

namespace cyber::env {

enum class EnvDriftKind : uint8_t {
    None = 0,
    CompilerUpgrade,
    CompdbStale,
    LspCrashLoop,
    LibAbiShift,
    LandlockAbiChange,
};

const char* env_drift_kind_name(EnvDriftKind kind) noexcept;

struct EnvHealReceipt {
    EnvDriftKind kind{EnvDriftKind::None};
    std::string  before_env_sha256;
    std::string  after_env_sha256;
    uint32_t     repos_healed{0};
    bool         reproducible_build_ok{false};
    /* "HEALED" | "PINNED_LKG_ENV" | "NODATA:operator-pkg-needed" */
    std::string  verdict;
    std::string  receipt_sha256;
    /* "ROLL_FORWARD" (repair applied/proven) or "PIN_LKG" (hold the last known
     * good environment). Deterministic from the observed drift set. */
    std::string  decision;
    /* Deterministic repair plan for CompilerUpgrade: the offending -Werror
     * flag, the compiler binary digest, and the pin/suppress actions. Empty
     * when no compiler upgrade was observed. */
    std::string  repair_plan;

    /* Typed sub-results. A field is never silently omitted: every surface the
     * pass touched (or could not touch) appears here. */
    std::vector<EnvDriftKind> detected_kinds;
    std::string toolchain_status;   /* "OK" | "RED:toolchain-drift:<field>:..." | "NODATA:..." */
    std::string compdb_status;      /* "OK" | "REGENERATED:<sha>" | "NODATA:..." */
    std::string lsp_status;         /* "OK" | "NODATA:lsp-quarantined:<name>" | "NODATA:..." */
    std::string sandbox_status;     /* "landlock-abi:<n>" | "NODATA:sandbox-unavailable" */
    std::string regenerated_compdb_path;
    std::string quarantine_path;
    uint32_t    lsp_probes{0};
    uint32_t    lsp_crashes{0};
    uint64_t    elapsed_ms{0};
};

struct HealOptions {
    std::filesystem::path repo_root;
    std::filesystem::path scratch_root;  /* required; must be outside repo_root */
    std::filesystem::path lsp_wrapper;   /* optional; probed, never trusted */
    std::filesystem::path lock_path;     /* optional U31 lock */
    std::string           compiler;      /* "" -> $CXX -> c++ */
    uint32_t              lsp_probe_timeout_ms{1000};
    uint32_t              lsp_crash_threshold{2};
    uint32_t              compile_timeout_ms{10000};
    uint32_t              max_sources{256};
    uint32_t              max_files{4096};
    uint64_t              max_bytes{64ull * 1024 * 1024};
    bool                  write_back_compdb{true};
};

EnvHealReceipt heal_environment(const HealOptions& options);

/* Strict compile_commands.json validator: JSON array of objects, each with a
 * directory + file (both existing) and either a command or a non-empty
 * arguments array. Typed errors, never a guess. */
std::expected<bool, std::string> validate_compile_commands(const std::filesystem::path& path);

} // namespace cyber::env
