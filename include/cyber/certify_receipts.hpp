#pragma once

/* ============================================================================
 * certify_receipts - the honest G01..G14 receipt producer for certify_v1.
 *
 * certify_v1 is the *aggregator* (the judge): it reads one persisted receipt per
 * gate and re-derives every claimed number. This module is the *producer*: it
 * runs or reads the real gate artifacts, hashes them, derives the `measured`
 * fields from those artifacts, and seals a canonical receipt that the
 * aggregator accepts.
 *
 * Honesty rules (never tunable):
 *   - A gate whose required artifact is missing or unreadable is written as
 *     `NODATA:<reason>`; it is never written as PASS.
 *   - A measurement that failed (non-zero command exit, sanitizer report, ...)
 *     is written as `FAIL:<reason>` (or as the measured value that makes the
 *     aggregator fail it); it is never written as PASS.
 *   - The producer never copies measured values out of an existing receipt. The
 *     aggregator's own self-test fixture receipts (hardcoded constants + a
 *     `<gate>.evidence.txt` placeholder) are detected and refused.
 *   - Status is not asserted by the producer: a candidate receipt is handed to
 *     certify::run() and the producer records the aggregator's verdict.
 *   - Every receipt is HEAD-bound and artifact-bound. A PASS is refused when
 *     its primary artifact is missing or empty, and (under `require_fresh`)
 *     when HEAD's commit time cannot be resolved or the artifact predates it.
 *
 * HEAD / artifact binding (top-level receipt members, always present):
 *   "head_sha"         exact `git rev-parse HEAD`, or "NODATA:head-unknown"
 *   "head_epoch_s"     HEAD commit time, or "NODATA:head-epoch-unavailable"
 *   "artifact_path"    the first required input artifact read for the gate
 *   "artifact_sha256"  SHA-256 of that artifact's bytes
 *   "artifact_mtime_s" that artifact's mtime (epoch seconds)
 *   "status"           "PASS" | "FAIL[:reason]" | "NODATA:<reason>"
 * A member whose value is unavailable carries the typed absence string, never
 * a zero or a guess. A receipt written before this binding existed simply has
 * no `head_sha`; the certify-v2 fresh-HEAD guard consumes it as
 * `NODATA:head-mismatch`, never as a crash and never as PASS.
 *
 * Artifact layout consumed by the producer (all relative to `artifacts`):
 *   <artifacts>/<GATE>/<name>   (preferred)   or   <artifacts>/<name>
 * The exact per-gate names are the raw outputs of the real gate harnesses
 * (test rc files, sanitizer JSON/logs, `cyber self-check --json`, ELF gate
 * output, mutation counts, ...). See src/metrology/certify_receipts.cpp.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "cyber/json_lite.hpp"

namespace cyber::certify::receipts {

/* Honest outcome of one gate probe. */
enum class Outcome { Ok, Fail, NoData };

/* One external command a gate may run before its artifacts are read. */
struct CommandSpec {
    std::vector<std::string> argv;
    std::string              evidence_name;  /* file name of the captured log */
    std::string              measured_key;   /* optional: measured[key] = exit code */
    std::string              stdout_path;    /* optional: artifacts/<path> <- stdout */
    int                      accepted_exit = 0;
    bool                     required = true;
};

struct ProduceOptions {
    std::filesystem::path repo_root;              /* command cwd */
    std::filesystem::path artifacts;              /* raw gate artifacts */
    std::filesystem::path root = ".cyber/certify-v1"; /* receipt output root */
    std::filesystem::path scratch;                /* reserved staging space */
    bool                  run_commands = false;  /* execute CommandSpecs */
    bool                  overwrite = true;      /* replace non-fixture receipts */
    bool                  json = false;
    std::vector<std::string> only;                /* gate ids; empty = all 14 */
    std::map<std::string, std::vector<CommandSpec>> commands; /* per gate */

    /* Immutable Floor F01 (producer != judge).  Every emitted receipt records
     * both identities; when they are equal (or one is empty) the gate is
     * refused as NODATA and no PASS receipt is ever written. */
    std::string producer_plane = "L4_INFERENCE";
    std::string judge_plane = "L5_VERIFY";

    /* Fresh-artifact guard.  When true, an input artifact whose mtime is older
     * than head_epoch_s is stale: the gate is NODATA:stale-artifact, never
     * PASS.  head_epoch_s <= 0 while require_fresh is true is typed absence
     * (NODATA:head-epoch-unavailable), never a pass.  Default false keeps the
     * historical behavior for callers that have no HEAD to compare against. */
    bool          require_fresh = false;
    std::int64_t  head_epoch_s = 0;
};

struct GateOutcome {
    std::string              id;
    std::string              status;  /* "PASS" | "FAIL" | "NODATA" */
    std::string              reason;  /* typed reason when not PASS */
    std::filesystem::path    receipt;
    std::string              receipt_sha256;
    std::vector<std::string> evidence; /* relative evidence paths */
};

struct ProduceReport {
    std::size_t              produced = 0;
    std::size_t              passed = 0;
    std::size_t              failed = 0;
    std::size_t              nodata = 0;
    bool                     certified = false;
    std::vector<GateOutcome> gates;
    std::string              json;
    std::string              text;
};

/* Produce every requested gate receipt under `options.root`. Never throws for
 * missing artifacts: absence is reported as NODATA in the receipt and report. */
ProduceReport produce(const ProduceOptions& options);

/* True when `receipt` is the aggregator's own self-test fixture (schema
 * certify_v1_gate.v1, one `<gate>.evidence.txt` placeholder). `reason` receives
 * a human-readable explanation. Refuses unreadable/unparseable files (false). */
bool is_self_test_fixture_receipt(const std::filesystem::path& receipt,
                                 std::string* reason = nullptr);

/* Canonical JSON exactly as certify_v1 defines it (sorted keys, no whitespace,
 * shortest round-trip numbers, RFC 8259 escapes). */
std::string canonical_json(const cyber::json::Value& value);

/* Canonicalize `document`, digest it, and append `payload_sha256`. Any existing
 * `payload_sha256` member is replaced, never trusted. */
std::string seal_gate_receipt(cyber::json::Value document);

/* `cyber certify-v1 --produce [--root DIR] [--artifacts DIR] [--repo DIR]
 *  [--run-commands] [--only G01,G02] [--require-fresh] [--head-epoch S]
 *  [--json] [--no-overwrite]`
 * Exit: 0 CERTIFIED, 2 NOT-CERTIFIED (FAIL present), 3 NOT-CERTIFIED (NODATA
 * only), 1 usage/IO error. The cyber_cli.cpp dispatch hook is owned elsewhere. */
int producer_cli(int argc, char** argv);

}  // namespace cyber::certify::receipts
