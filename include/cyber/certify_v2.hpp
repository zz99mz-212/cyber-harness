#pragma once

/* ============================================================================
 * certify_v2 - the 24-gate live autonomous certification runner (Plan 31 §13).
 *
 * `cyber certify-v1` aggregates fourteen persisted receipts. `certify-v2`
 * upgrades that into a *live* 24-gate bar (Appendix H.1):
 *
 *   G01..G14  the Plan 30 V1 baseline  -> `cyber certify-v1`
 *   G15..G24  the Plan 31 live bars     -> soak + 3 external repos, CMBEI,
 *             USCWM scale, FrontierArena, 32-lane AST CRDT + fleet, TLA+/Z3/fuzz,
 *             skills/immune/anti-amnesia/RT, cockpit+mesh, hostile v2 + U40.
 *
 * Every gate is a child process launched with posix_spawnp - never a raw
 * fork inside the library - so the runner is a plain supervisor: it spawns,
 * waits, times and records. It never parses a gate's stdout into a verdict and
 * never upgrades a child's failure into a pass.
 *
 * Honesty rules
 * -------------
 *   - A child that cannot be spawned is NODATA:missing-binary, never PASS.
 *   - A child that exits non-zero is FAIL:exit-<rc>; a signal is FAIL:signal.
 *   - A child that exits 127 (shell "command not found") is NODATA, not FAIL:
 *     the binary was absent, not wrong.
 *   - Fresh-HEAD guard (CW_31_50): when a gate declares an artifact and it is
 *     older than HEAD, a nominal PASS becomes NODATA:stale-artifact. A gate
 *     that silently reuses a pre-HEAD artifact can never certify. A declared
 *     artifact that does not exist after the run is NODATA:artifact-missing.
 *   - A gate whose artifact is *produced by the run* (`artifact_from_run`)
 *     has any pre-existing file deleted before it runs, so a receipt from an
 *     earlier run can never satisfy the freshness check. The supervisor then
 *     persists the child's real output plus a head-bound header into the
 *     artifact and records its SHA-256. A child that prints nothing produces
 *     no artifact and is NODATA:no-gate-output, never PASS.
 *   - Certification is exactly 24/24 PASS with 0 FAIL and 0 NODATA. An empty
 *     or short table never certifies, however green it looks.
 *
 * Gate argv is data (`GateSpecV2::argv`), so a test can drive the whole runner
 * with /bin/true and /bin/false without the real gate binaries.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::metrology {

/* The V2 bar is fixed at 24 gates; a table of any other size cannot certify. */
inline constexpr std::size_t kGateCountV2 = 24;
inline constexpr std::string_view kReceiptSchemaV2 = "certify_v2_receipt.v1";
/* V2 is judged by the L5 metrology plane, never by the plane under test. */
inline constexpr std::string_view kProducerPlaneV2 = "L5_JUDGE";
/* The per-run directory that holds produced gate evidence. A default-table
 * artifact under this prefix is relocated to CertifyV2Options::run_dir when
 * the operator pins one. */
inline constexpr std::string_view kRunDirV2 = ".cyber/certify-v2/run";
/* The header/trailer schema of a produced gate log. */
inline constexpr std::string_view kGateEvidenceSchemaV2 = "certify-v2-evidence.v1";

enum class GateStatusV2 { Pass, Fail, NoData };

/* One gate: identity, human title, the exact argv to spawn, and an optional
 * artifact whose mtime must not predate HEAD. */
struct GateSpecV2 {
    std::string              id;
    std::string              title;
    std::vector<std::string> argv;
    std::string              artifact_path; /* empty: no freshness check */
    /* True when this run writes the artifact (the supervisor removes any
     * pre-existing file first). False when the artifact is an input receipt
     * written out of band by a measurement runner (G17/G18/G21): deleting it
     * before reading it would destroy the evidence under test. */
    bool                     artifact_from_run{false};
};

/* One observed gate outcome. `status` is the wire form:
 *   "PASS" | "FAIL:exit-<rc>" | "FAIL:signal" | "NODATA:<reason>"
 */
struct GateResultV2 {
    std::string  id;
    std::string  title;
    int          exit_code{-1};
    std::int64_t wall_ms{0};
    std::string  status;
    std::string  artifact_path;
    std::int64_t artifact_mtime_s{0};
    /* SHA-256 of the artifact bytes, when the artifact exists (empty otherwise). */
    std::string  artifact_sha256;

    GateStatusV2 kind() const noexcept;
};

struct CertifyV2Options {
    /* Empty -> default_gate_table(). */
    std::vector<GateSpecV2> gates;
    /* Empty -> the receipt is rendered into the report but not written. */
    std::string receipt_out_path;
    /* Fresh-HEAD guard (CW_31_50). Disable only for tests without a HEAD. */
    bool         require_fresh_head = true;
    /* HEAD commit time in Unix seconds. <= 0 while require_fresh_head is set
     * makes every artifact-bearing gate NODATA:head-unknown. */
    std::int64_t head_epoch_s = 0;
    /* Optional relocation of default-table produced artifacts: a path under
     * kRunDirV2 is rewritten under this directory (per-run isolation). */
    std::string  run_dir;
};

struct CertifyV2Report {
    std::vector<GateResultV2> results;
    std::size_t               blocks_passed{0};
    std::size_t               blocks_total{0};
    std::size_t               failed{0};
    std::size_t               nodata{0};
    /* Every gate in the table passed (independent of table size). */
    bool                      all_gates_passed{false};
    /* all_gates_passed AND blocks_total == kGateCountV2. */
    bool                      certified{false};
    bool                      receipt_written{false};
    int                       exit_code{1}; /* 0 iff certified */
    std::string               text;
    std::string               json;
};

/* "PASS" | "FAIL" | "NODATA" - the coarse class of a status string. */
const char* gate_status_v2_name(GateStatusV2 status) noexcept;

/* The 24-gate Plan 31 §13 table. G01..G14 invoke `cyber certify-v1` and bind
 * to its per-gate receipts; G15..G24 invoke the Plan 31 bar executables. */
std::vector<GateSpecV2> default_gate_table();

/* Spawn one gate with posix_spawnp, wait for it, and classify the result.
 * Does not apply the fresh-HEAD guard (that needs HEAD and lives in the
 * runner); the returned artifact_path is carried through untouched. */
GateResultV2 exec_gate_posix_spawn(const GateSpecV2& gate);

/* Runs every gate in order, applies the fresh-HEAD guard, tallies, renders
 * text + JSON, and writes the receipt when requested. */
CertifyV2Report run_certify_v2(const CertifyV2Options& options);

/* HEAD commit time (Unix seconds) for `repo_root`, read with
 * `git -C <root> log -1 --format=%ct HEAD` through posix_spawnp. Returns 0 when
 * git is unavailable or the directory is not a repository. */
std::int64_t head_commit_epoch(const std::string& repo_root);

/* `cyber certify-v2 [--receipt <path>] [--repo <dir>] [--head-epoch <s>]
 *                   [--no-fresh-head] [--json]`
 * Exit: 0 CERTIFIED, 1 NOT-CERTIFIED or usage/IO error. The dispatch hook is
 * in cyber_cli.cpp; the implementation is src/cli/certify_v2_cmd.cpp. */
int cli_main(int argc, char** argv);

}  // namespace cyber::metrology
