#pragma once

/*
 * Executable kill-gate registry (Plan 15 / Plan 16).
 *
 * A kill-gate row is only `PASS` when BOTH:
 *   - an executable probe exists on disk and its SHA-256 matches the
 *     binding (probe_sha256), and
 *   - a receipt exists on disk and its SHA-256 matches the binding
 *     (receipt_sha256).
 * Every other row is a typed `NODATA:<reason>`; a bare `PASS` without
 * probe+receipt SHAs is invalid and rejected by the manifest verifier.
 *
 * The inventory is normally parsed from `verification/KILL-GATES.tsv`
 * (id, source_plan, owner, probe_binary_or_script, receipt_path, status).
 * Probe/receipt SHA bindings are supplied explicitly; no probe is invented
 * and no GPU/live model is required to verify a structural binding.
 *
 * Output is deterministic: rows are sorted by id, the canonical JSON payload
 * is compact and locale-independent, and `content_sha256` commits to the
 * payload so a tampered manifest fails verification with
 * `RED:kill-gate-manifest-tamper`.
 */

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::metrology {

inline constexpr char kKillGateExecSchema[] = "cyber.kill_gate_exec.v1";

enum class KillGateScope {
    All = 0,
    /* Plan 29-35 families (KG-A29-*, KG-29..KG-35-*) plus all EXP-* groups. */
    Plan29To35AndExp = 1,
};

bool kill_gate_id_in_scope(std::string_view id, KillGateScope scope) noexcept;

struct KillGateRow {
    std::string id;
    std::string source_plan;
    std::string owner;
    std::string probe_binary_or_script;
    std::string receipt_path;
    std::string declared_status;
};

/* Evidence class recorded for a gate even when the row cannot be PASS. It
 * describes the strongest real artifact on disk; it never promotes a row. */
enum class KillGateEvidenceClass {
    None = 0,
    TestOnly = 1,
    ModelReceiptOnly = 2,
    MeasurementReceiptOnly = 3,
};

const char* kill_gate_evidence_class_name(KillGateEvidenceClass cls) noexcept;

struct KillGateProbeBinding {
    std::string id;
    /* Path relative to repo_root or absolute. */
    std::string probe_path;
    /* Expected SHA-256 of the probe file bytes (64 lowercase hex). */
    std::string probe_sha256;
    std::string receipt_path;
    /* Expected SHA-256 of the receipt file bytes (64 lowercase hex). */
    std::string receipt_sha256;
    /* Descriptive evidence map. `probe_command` is how the probe is run once
     * it is built/shipped; `expected_pass_evidence` states what a real pass
     * must show. Neither field can promote a row: PASS still requires the
     * executable probe + receipt SHAs above. */
    std::string probe_command;
    std::string expected_pass_evidence;
    KillGateEvidenceClass evidence_class = KillGateEvidenceClass::None;
    /* Opt-in: execute the probe and require exit 0 before issuing PASS. */
    bool execute_probe = false;
    /* Wall-clock ceiling for an executed probe, in milliseconds. 0 uses the
     * registry default. A probe that outlives it is killed and reported as
     * NODATA:probe-timeout, never as PASS. */
    uint32_t probe_timeout_ms = 0;
};

struct KillGateExecRow {
    std::string id;
    std::string source_plan;
    std::string owner;
    std::string probe_path;
    std::string probe_sha256;
    std::string receipt_path;
    std::string receipt_sha256;
    /* Either "PASS" (with both SHAs) or "NODATA:<reason>". */
    std::string status;
    /* Evidence map copied from the binding; empty for unmapped rows. */
    std::string probe_command;
    std::string expected_pass_evidence;
    std::string evidence_class;
};

struct KillGateExecManifest {
    std::string schema{kKillGateExecSchema};
    std::string scope{"all"};
    std::string generator{"cyber::metrology::kill_gates"};
    std::vector<KillGateExecRow> rows;
    std::size_t total = 0;
    std::size_t pass = 0;
    std::size_t nodata = 0;
    std::string content_sha256;
};

/* Parse the TSV inventory. Header line `id<TAB>...` is required; comment
 * lines starting with '#' and blank lines are skipped. Returns false with a
 * typed reason on malformed input. */
bool parse_kill_gate_tsv(std::string_view text,
                         std::vector<KillGateRow>* out,
                         std::string* error);

bool load_kill_gate_tsv(const std::string& path,
                        std::vector<KillGateRow>* out,
                        std::string* error);

std::vector<KillGateRow> select_kill_gate_scope(
    const std::vector<KillGateRow>& rows, KillGateScope scope);

/* Deterministic evidence map for the Plan 29-35/EXP scope. It records the real
 * tests/receipts on disk and the command that would run each probe, but it
 * never invents a probe or receipt SHA: `default_kill_gate_bindings(root)`
 * binds a probe path only when that probe is a shipped executable, and leaves
 * every receipt empty because no gate-specific sealed receipt exists. Rows
 * without a shipped executable probe therefore stay typed NODATA. */
std::vector<KillGateProbeBinding> default_kill_gate_bindings(
    const std::string& repo_root);

/* Evaluate every selected row against the bindings. Missing/invalid
 * bindings produce typed NODATA reasons; `PASS` only appears with verified
 * executable probe + receipt SHA. The returned manifest is sealed. */
KillGateExecManifest build_kill_gate_exec_manifest(
    const std::vector<KillGateRow>& rows,
    const std::vector<KillGateProbeBinding>& bindings,
    const std::string& repo_root,
    KillGateScope scope);

/* Canonical JSON payload without content_sha256. */
std::string kill_gate_exec_canonical_payload(const KillGateExecManifest& manifest);

/* Seal: sort rows by id, recompute summary counts and content_sha256. */
void seal_kill_gate_exec_manifest(KillGateExecManifest* manifest);

/* Full JSON document including content_sha256. */
std::string serialize_kill_gate_exec_json(const KillGateExecManifest& manifest);

/* Parse + validate a manifest JSON document. Rejects malformed JSON,
 * duplicate ids, inconsistent summary counts, any status other than PASS or
 * NODATA:<reason>, a PASS row lacking probe/receipt SHAs, and any content
 * digest mismatch (`RED:kill-gate-manifest-tamper`). */
bool verify_kill_gate_exec_json(std::string_view json,
                                KillGateExecManifest* out,
                                std::string* error);

bool is_lower_hex64(std::string_view text) noexcept;

}  // namespace cyber::metrology
