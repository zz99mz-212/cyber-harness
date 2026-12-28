#!/usr/bin/env python3
"""gui_gate_artifacts.py - deterministic static GUI gate / ABI negotiation artifacts.

Plan 10 residual gap closer (R299). This gate inspects the *sources* that carry
the ABI major-version negotiation and GUI SLO/WCAG contracts and writes honest
Observed / NODATA statuses:

  reports/gui_gate/abi_negotiation_static.json
  reports/gui_gate/gui_accessibility_static.json
  reports/gui_gate/gui_gate_status.json
  reports/gui_gate/MANIFEST.json          (per-artifact bytes + SHA-256 + seal)
  reports/receipts/cyber_harness_gui_gate.json  (sealed receipt over the above)

It also incorporates R305's `reports/gui_gate/abi_negotiation_wiring.json`
byte-for-byte into the manifest (never rewriting it), validates its schema,
check statuses and input SHA-256s against the current cockpit sources, and
promotes the static C# ABI-negotiation wiring check to Observed only when that
evidence is present and fresh.

It additionally incorporates R351's live C# ABI negotiation receipt
`reports/receipts/csharp_abi_negotiation_live.json` byte-for-byte into the
artifact dir/manifest and validates its schema, canonical payload seal,
MEASURED 17/17 pass result, and recorded source/library SHA-256 freshness
against the current tree and build/libcyber_harness.so. When all of that holds,
`csharp_abi_negotiation_runtime` is promoted to Observed with receipt evidence;
if the receipt is absent, tampered, malformed or stale it degrades to a typed
NODATA reason. This gate still never runs dotnet itself.

It never fabricates a measurement. It does NOT run dotnet, never renders
Avalonia, and never produces a screenshot or a golden image: every runtime
claim is NODATA with a reason, while static hooks (test legs, budgets, WCAG
audit entry points, automation/focus usage, ABI refusal branches, C# ABI
negotiation wiring) are recorded with the exact file evidence that contains them.

The manifest and receipt are sealed with SHA-256 over canonical JSON
(sort_keys=true, separators=(',', ':'), ensure_ascii=false). `--verify`
recomputes every artifact hash and both seals; a mutated byte is TAMPER.

Exit codes:
  0  artifacts written (or verify OK)
  1  a hard static invariant is RED (artifacts are still written)
  2  verify could not run (missing manifest)
  3  verify found a tampered/missing artifact or a broken seal

Usage:
  scripts/verify/gui_gate_artifacts.py [--repo DIR] [--out DIR]
      [--receipt PATH] [--abi-run-receipt PATH]
      [--abi-wiring-artifact PATH] [--csharp-live-receipt PATH]
  scripts/verify/gui_gate_artifacts.py --verify [--repo DIR] [--out DIR]
      [--receipt PATH]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_ABI = "cyber.abi_negotiation_static.v1"
SCHEMA_GUI = "cyber.gui_accessibility_static.v1"
SCHEMA_STATUS = "cyber.gui_gate.status.v1"
SCHEMA_MANIFEST = "cyber.gui_gate.manifest.v1"
SCHEMA_RECEIPT = "cyber.gui_gate.receipt.v1"

PRODUCER = "scripts.verify.gui_gate_artifacts"
JUDGE = "cyber.control.operator"
CANONICALIZATION = "json sort_keys=true separators=(',',':') ensure_ascii=false"

OBSERVED = "Observed"

# Files hashed into the receipt. Missing files are recorded as NODATA:absent.
INPUTS = (
    "include/cyber/harness_abi.h",
    "src/surfaces/harness_abi.cpp",
    "tests/test_abi_version_negotiation.cpp",
    "Makefile",
    "CMakeLists.txt",
    "gui/avalonia/Interop/NativeInterop.cs",
    "gui/avalonia/Interop/AbiNegotiation.cs",
    "gui/avalonia/ViewModels/MissionControlViewModel.cs",
    "gui/avalonia/Tests/GuiSloReceiptEmit.cs",
    "gui/avalonia/Tests/GuiAccessibilityAuditTests.cs",
    "gui/avalonia/Tests/GateArtifactEmit.cs",
    "gui/avalonia/Tests/HeadlessVisionQaTests.cs",
    "gui/avalonia/Tests/HeadlessVisionQaGoldenTests.cs",
    "gui/avalonia/Tests/AbiNegotiationTests.cs",
    "scripts/verify/gui_gate_receipts.sh",
    "scripts/verify/abi_negotiation_wiring_gate.py",
    "reports/gui_gate/abi_negotiation_wiring.json",
    "reports/receipts/abi_negotiation.json",
    "reports/receipts/gui_slo.json",
    "reports/receipts/csharp_abi_negotiation_live.json",
)

# Inputs recorded by R305's abi_negotiation_wiring.json; every one must match
# the current source file before the wiring is promoted to Observed.
WIRING_INPUTS = (
    "include/cyber/harness_abi.h",
    "src/surfaces/harness_abi.cpp",
    "gui/avalonia/Interop/NativeInterop.cs",
    "gui/avalonia/Interop/AbiNegotiation.cs",
    "gui/avalonia/ViewModels/MissionControlViewModel.cs",
    "gui/avalonia/Tests/AbiNegotiationTests.cs",
)
WIRING_SCHEMA = "cyber.abi_negotiation_wiring.v1"
LIVE_CSHARP_SCHEMA = "cyber.csharp_abi_negotiation_live.receipt.v1"
LIVE_CSHARP_EXPECTED_CHECKS = 17
WIRING_EXPECTED_CHECKS = (
    "header_abi_version_truth",
    "header_abi_status_enum",
    "csharp_constants_match_header",
    "csharp_negotiation_struct_layout",
    "csharp_negotiate_abi_libraryimport_declaration",
    "c_negotiate_symbol_present",
    "csharp_client_calls_cyber_negotiate_abi",
    "csharp_typed_failure_states",
    "csharp_no_server_string_ownership_assumption",
    "viewmodel_probe_uses_negotiation_not_banner_equality",
    "viewmodel_fail_closed_gates",
    "csharp_test_legs_present",
)

LIMITATIONS = (
    "Static source inspection only: this gate does not run dotnet, does not "
    "render Avalonia headless, and produces no screenshot or golden image.",
    "Runtime SLO numbers are not re-measured here. reports/receipts/gui_slo.json "
    "is quoted as an existing input with its own SHA-256, not re-verified and "
    "not regenerated; its exceeded targets stay exceeded.",
    "Static WCAG/automation/focus hooks prove the audit code exists, not that it "
    "passes. A PASS claim needs the audit test to run and emit measured pairs.",
    "C# ABI negotiation wiring is Observed statically from "
    "reports/gui_gate/abi_negotiation_wiring.json (R305), whose input SHA-256s "
    "are checked against current sources. `csharp_abi_negotiation_runtime` is "
    "Observed only from the existing R351 live receipt "
    "reports/receipts/csharp_abi_negotiation_live.json after its schema, "
    "canonical payload seal, MEASURED 17/17 result and recorded source/library "
    "hashes are re-validated; this gate itself never runs dotnet or loads "
    "libcyber_harness.so.",
    "ABI test evidence is the existing build/test_abi_version_negotiation binary "
    "plus an emitted receipt; this gate does not rebuild the C++ library.",
    "If the R305 wiring artifact is absent or any of its recorded input hashes "
    "no longer match the tree, the wiring check degrades to NODATA rather than "
    "Observed. If the R351 live C# receipt is absent, unreadable, schema-"
    "mismatched, has a broken canonical seal, is not a MEASURED 17/17 pass, or "
    "records a stale source or build/libcyber_harness.so hash, "
    "`csharp_abi_negotiation_runtime` degrades to a typed NODATA reason.",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def canonical(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def canonical_ascii(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def write_json(path: Path, obj: Any) -> tuple[str, int]:
    data = (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode(
        "utf-8"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return sha256_bytes(data), len(data)


def nodata(reason: str) -> str:
    return f"NODATA:{reason}"


def red(reason: str) -> str:
    return f"RED:{reason}"


def read_text(repo: Path, rel: str) -> str | None:
    path = repo / rel
    if not path.is_file():
        return None
    return path.read_text(encoding="utf-8", errors="replace")


def parse_uint(text: str, name: str) -> int | None:
    match = re.search(rf"#define\s+{name}\s+(0[xX][0-9A-Fa-f]+|\d+)[uU]?", text)
    if not match:
        return None
    return int(match.group(1), 0)


def parse_const(text: str, name: str) -> float | int | None:
    match = re.search(
        rf"const\s+(?:double|long|int|uint)\s+{name}\s*=\s*([0-9]+(?:\.[0-9]+)?)", text
    )
    if not match:
        return None
    value = match.group(1)
    return float(value) if "." in value else int(value)


def sha_entry(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"status": nodata("absent")}
    data = path.read_bytes()
    return {"sha256": sha256_bytes(data), "bytes": len(data)}


class Checks:
    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []

    def add(self, name: str, status: str, evidence: Any = None) -> str:
        item: dict[str, Any] = {"name": name, "status": status}
        if evidence is not None:
            item["evidence"] = evidence
        self.items.append(item)
        return status

    def counts(self) -> dict[str, int]:
        observed = sum(1 for item in self.items if item["status"] == OBSERVED)
        nodata_count = sum(
            1 for item in self.items if item["status"].startswith("NODATA:")
        )
        red_count = sum(1 for item in self.items if item["status"].startswith("RED:"))
        return {
            "checks_total": len(self.items),
            "observed": observed,
            "nodata": nodata_count,
            "red": red_count,
        }

    def as_map(self) -> dict[str, str]:
        return {item["name"]: item["status"] for item in self.items}


def verdict(checks: Checks, partial: str) -> str:
    counts = checks.counts()
    if counts["red"]:
        return red("static-invariants-failed")
    if counts["nodata"]:
        return partial
    return "OBSERVED:all-static-checks"


def gui_source_files(repo: Path, include_tests: bool) -> list[Path]:
    root = repo / "gui" / "avalonia"
    files: list[Path] = []
    for suffix in ("*.cs", "*.axaml", "*.csproj"):
        for path in sorted(root.rglob(suffix)):
            parts = path.relative_to(root).parts
            if "obj" in parts or "bin" in parts:
                continue
            if not include_tests and parts and parts[0] == "Tests":
                continue
            files.append(path)
    return files


def count_token(files: list[Path], token: str) -> int:
    total = 0
    for path in files:
        try:
            total += path.read_text(encoding="utf-8", errors="replace").count(token)
        except OSError:
            continue
    return total


def load_receipt(path: Path) -> dict[str, Any] | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


# --------------------------------------------------------------------------- ABI


def evaluate_wiring_artifact(
    repo: Path, wiring_path: Path
) -> tuple[dict[str, Any], bool, str | None]:
    label = "reports/gui_gate/abi_negotiation_wiring.json"
    try:
        label = wiring_path.relative_to(repo).as_posix()
    except ValueError:
        label = wiring_path.name
    if not wiring_path.is_file():
        return (
            {
                "path": label,
                "status": nodata("abi-negotiation-wiring-artifact-absent"),
            },
            False,
            "abi-negotiation-wiring-artifact-absent",
        )
    data = wiring_path.read_bytes()
    summary: dict[str, Any] = {
        "path": label,
        "sha256": sha256_bytes(data),
        "bytes": len(data),
    }
    try:
        artifact = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        summary["status"] = nodata("abi-negotiation-wiring-artifact-unreadable")
        return summary, False, "abi-negotiation-wiring-artifact-unreadable"
    if not isinstance(artifact, dict):
        summary["status"] = nodata("abi-negotiation-wiring-artifact-unreadable")
        return summary, False, "abi-negotiation-wiring-artifact-unreadable"

    raw_checks = artifact.get("checks")
    checks = raw_checks if isinstance(raw_checks, list) else []
    status_by_name = {
        str(item.get("name")): item.get("status")
        for item in checks
        if isinstance(item, dict)
    }
    counts = artifact.get("counts") if isinstance(artifact.get("counts"), dict) else {}
    inputs = artifact.get("inputs") if isinstance(artifact.get("inputs"), dict) else {}

    input_checks: dict[str, Any] = {}
    inputs_ok = True
    for rel_path in WIRING_INPUTS:
        actual_path = repo / rel_path
        record = inputs.get(rel_path)
        if not actual_path.is_file():
            input_checks[rel_path] = {"status": nodata("absent"), "match": False}
            inputs_ok = False
            continue
        actual_sha = sha256_file(actual_path)
        actual_bytes = actual_path.stat().st_size
        recorded_sha = record.get("sha256") if isinstance(record, dict) else None
        recorded_bytes = record.get("bytes") if isinstance(record, dict) else None
        match = recorded_sha == actual_sha and recorded_bytes == actual_bytes
        input_checks[rel_path] = {
            "recorded_sha256": recorded_sha,
            "actual_sha256": actual_sha,
            "bytes": actual_bytes,
            "match": match,
        }
        if not match:
            inputs_ok = False

    missing_observed = [
        name for name in WIRING_EXPECTED_CHECKS if status_by_name.get(name) != OBSERVED
    ]
    schema_ok = artifact.get("schema") == WIRING_SCHEMA
    verdict_ok = str(artifact.get("verdict", "")).startswith("OBSERVED:")
    counts_ok = bool(
        len(checks) > 0
        and counts.get("checks_total") == len(checks)
        and counts.get("observed") == len(checks)
        and counts.get("nodata") == 0
        and counts.get("red") == 0
    )
    summary.update(
        {
            "schema": artifact.get("schema"),
            "producer_plane": artifact.get("producer_plane"),
            "mode": artifact.get("mode"),
            "verdict": artifact.get("verdict"),
            "counts": counts,
            "checks": status_by_name,
            "inputs": input_checks,
            "inputs_match_current_sources": inputs_ok,
            "runtime_verification": artifact.get("runtime_verification"),
            "limitations": artifact.get("limitations"),
        }
    )
    if not schema_ok:
        reason: str | None = "abi-negotiation-wiring-schema-mismatch"
    elif not verdict_ok or not counts_ok:
        reason = "abi-negotiation-wiring-not-all-observed"
    elif missing_observed:
        reason = "abi-negotiation-wiring-expected-check-not-observed"
    elif not inputs_ok:
        reason = "abi-negotiation-wiring-stale-input-hash"
    else:
        reason = None
    summary["status"] = OBSERVED if reason is None else nodata(reason)
    if missing_observed:
        summary["missing_observed_checks"] = missing_observed
    return summary, reason is None, reason


def evaluate_live_csharp_receipt(
    repo: Path, receipt_file: Path
) -> tuple[dict[str, Any], bool, str | None]:
    """Validate R351's live C# ABI negotiation receipt and its freshness."""
    label = "reports/receipts/csharp_abi_negotiation_live.json"
    try:
        label = receipt_file.relative_to(repo).as_posix()
    except ValueError:
        label = receipt_file.name
    if not receipt_file.is_file():
        return (
            {
                "path": label,
                "status": nodata("csharp-live-receipt-absent"),
            },
            False,
            "csharp-live-receipt-absent",
        )
    data = receipt_file.read_bytes()
    summary: dict[str, Any] = {
        "path": label,
        "sha256": sha256_bytes(data),
        "bytes": len(data),
    }
    try:
        receipt = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        summary["status"] = nodata("csharp-live-receipt-unreadable")
        return summary, False, "csharp-live-receipt-unreadable"
    if not isinstance(receipt, dict):
        summary["status"] = nodata("csharp-live-receipt-unreadable")
        return summary, False, "csharp-live-receipt-unreadable"

    schema_ok = receipt.get("schema") == LIVE_CSHARP_SCHEMA
    payload = receipt.get("payload_sha256")
    body = {key: value for key, value in receipt.items() if key != "payload_sha256"}
    recomputed_payload = sha256_bytes(canonical_ascii(body))
    seal_ok = isinstance(payload, str) and payload == recomputed_payload
    seal_meta = (
        receipt.get("seal_verification")
        if isinstance(receipt.get("seal_verification"), dict)
        else {}
    )
    seal_attestation_ok = bool(
        seal_meta.get("payload_sha256_verified") is True
        and seal_meta.get("tamper_rejected") is True
    )

    outcome = (
        receipt.get("runtime_outcome")
        if isinstance(receipt.get("runtime_outcome"), dict)
        else {}
    )
    observations = (
        receipt.get("observations")
        if isinstance(receipt.get("observations"), dict)
        else {}
    )
    probe_result = (
        observations.get("probe_result")
        if isinstance(observations.get("probe_result"), dict)
        else {}
    )
    probe_checks = probe_result.get("checks")
    probe_checks = probe_checks if isinstance(probe_checks, list) else []
    checks_all_pass = bool(
        len(probe_checks) == LIVE_CSHARP_EXPECTED_CHECKS
        and all(
            isinstance(item, dict) and item.get("pass") is True
            for item in probe_checks
        )
    )
    counts_ok = bool(
        outcome.get("executed") is True
        and outcome.get("all_checks_passed") is True
        and outcome.get("checks_total") == LIVE_CSHARP_EXPECTED_CHECKS
        and outcome.get("checks_passed") == LIVE_CSHARP_EXPECTED_CHECKS
        and outcome.get("checks_failed") == 0
        and probe_result.get("all_checks_passed") is True
        and probe_result.get("checks_total") == LIVE_CSHARP_EXPECTED_CHECKS
        and probe_result.get("checks_passed") == LIVE_CSHARP_EXPECTED_CHECKS
        and probe_result.get("checks_failed") == 0
        and checks_all_pass
    )
    pass_ok = bool(
        str(receipt.get("status", "")).startswith("MEASURED:")
        and str(receipt.get("verdict", "")).startswith("MEASURED:")
        and counts_ok
    )
    binding_ok = bool(
        outcome.get("kind") == "live_csharp_dotnet_pinvoke"
        and outcome.get("library_binding_matches") is True
        and outcome.get("probe_exit_code") == 0
        and outcome.get("probe_timed_out") is False
    )

    library = receipt.get("library") if isinstance(receipt.get("library"), dict) else {}
    library_summary: dict[str, Any] = {}
    library_recorded = bool(library.get("sha256"))
    library_ok = True
    if library_recorded:
        lib_rel = library.get("path")
        lib_path = repo / str(lib_rel) if isinstance(lib_rel, str) and lib_rel else None
        if lib_path is None or not lib_path.is_file():
            library_summary = {
                "path": lib_rel,
                "recorded_sha256": library.get("sha256"),
                "recorded_bytes": library.get("bytes"),
                "exists": False,
                "match": False,
            }
            library_ok = False
        else:
            actual_sha = sha256_file(lib_path)
            actual_bytes = lib_path.stat().st_size
            match = (
                library.get("sha256") == actual_sha
                and library.get("bytes") == actual_bytes
            )
            library_summary = {
                "path": lib_rel,
                "recorded_sha256": library.get("sha256"),
                "actual_sha256": actual_sha,
                "recorded_bytes": library.get("bytes"),
                "actual_bytes": actual_bytes,
                "exists": True,
                "match": match,
            }
            if not match:
                library_ok = False

    sources = receipt.get("sources") if isinstance(receipt.get("sources"), dict) else {}
    source_checks: dict[str, Any] = {}
    sources_ok = True
    for rel_path in sorted(sources):
        record = sources.get(rel_path)
        source_path = repo / rel_path
        recorded_sha = record.get("sha256") if isinstance(record, dict) else None
        recorded_bytes = record.get("bytes") if isinstance(record, dict) else None
        if not source_path.is_file():
            source_checks[rel_path] = {
                "recorded_sha256": recorded_sha,
                "exists": False,
                "match": False,
            }
            sources_ok = False
            continue
        actual_sha = sha256_file(source_path)
        actual_bytes = source_path.stat().st_size
        match = recorded_sha == actual_sha and recorded_bytes == actual_bytes
        source_checks[rel_path] = {
            "recorded_sha256": recorded_sha,
            "actual_sha256": actual_sha,
            "bytes": actual_bytes,
            "match": match,
        }
        if not match:
            sources_ok = False

    summary.update(
        {
            "schema": receipt.get("schema"),
            "producer_plane": receipt.get("producer_plane"),
            "judge_plane": receipt.get("judge_plane"),
            "task": receipt.get("task"),
            "receipt_status": receipt.get("status"),
            "receipt_verdict": receipt.get("verdict"),
            "observed_utc": receipt.get("observed_utc"),
            "generated_utc": receipt.get("generated_utc"),
            "hash_alg": receipt.get("hash_alg"),
            "payload_sha256": payload,
            "payload_sha256_recomputed": recomputed_payload,
            "payload_canonicalization": receipt.get("payload_sha256_canonicalization"),
            "payload_seal_valid": seal_ok,
            "seal_verification_attested": seal_attestation_ok,
            "checks": {
                "total": probe_result.get("checks_total"),
                "passed": probe_result.get("checks_passed"),
                "failed": probe_result.get("checks_failed"),
                "all_checks_pass": checks_all_pass,
                "probe_checks_count": len(probe_checks),
            },
            "runtime_outcome": {
                "kind": outcome.get("kind"),
                "executed": outcome.get("executed"),
                "all_checks_passed": outcome.get("all_checks_passed"),
                "checks_total": outcome.get("checks_total"),
                "checks_passed": outcome.get("checks_passed"),
                "checks_failed": outcome.get("checks_failed"),
                "library_binding_matches": outcome.get("library_binding_matches"),
                "expected_library_path": outcome.get("expected_library_path"),
                "loaded_native_library_paths": outcome.get("loaded_native_library_paths"),
                "probe_exit_code": outcome.get("probe_exit_code"),
                "probe_timed_out": outcome.get("probe_timed_out"),
            },
            "seal_verification": receipt.get("seal_verification"),
            "library": library_summary,
            "library_recorded": library_recorded,
            "library_fresh": library_ok if library_recorded else None,
            "sources": source_checks,
            "sources_recorded": bool(sources),
            "sources_fresh": sources_ok if sources else None,
            "limits": receipt.get("limits"),
        }
    )
    if not schema_ok:
        reason: str | None = "csharp-live-receipt-schema-mismatch"
    elif not seal_ok:
        reason = "csharp-live-receipt-payload-seal-mismatch"
    elif not seal_attestation_ok:
        reason = "csharp-live-receipt-seal-verification-not-attested"
    elif not pass_ok:
        reason = "csharp-live-receipt-not-measured-17-of-17-pass"
    elif not binding_ok:
        reason = "csharp-live-receipt-library-binding-not-observed"
    elif not library_ok:
        reason = "csharp-live-receipt-stale-library-hash"
    elif not sources_ok:
        reason = "csharp-live-receipt-stale-source-hash"
    else:
        reason = None
    summary["status"] = OBSERVED if reason is None else nodata(reason)
    return summary, reason is None, reason


def collect_abi(
    repo: Path,
    checks: Checks,
    run_receipt: Path | None,
    wiring_artifact_path: Path,
    live_csharp_receipt_path: Path,
) -> dict[str, Any]:
    header = read_text(repo, "include/cyber/harness_abi.h")
    impl = read_text(repo, "src/surfaces/harness_abi.cpp")
    test_src = read_text(repo, "tests/test_abi_version_negotiation.cpp")
    makefile = read_text(repo, "Makefile")
    cmake = read_text(repo, "CMakeLists.txt")
    native = read_text(repo, "gui/avalonia/Interop/NativeInterop.cs")

    server: dict[str, Any] = {}
    if header:
        server = {
            "version": parse_uint(header, "CYBER_HARNESS_ABI_VERSION"),
            "major": parse_uint(header, "CYBER_HARNESS_ABI_MAJOR"),
            "minor": parse_uint(header, "CYBER_HARNESS_ABI_MINOR"),
            "min_supported_minor": parse_uint(
                header, "CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR"
            ),
            "max_supported_minor": parse_uint(
                header, "CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR"
            ),
        }
    if (
        server
        and None not in server.values()
        and server["version"] == (server["major"] << 16) | server["minor"]
    ):
        checks.add(
            "abi_header_version_macros",
            OBSERVED,
            {
                "path": "include/cyber/harness_abi.h",
                "server": server,
                "packed_version_hex": f"0x{server['version']:08x}",
            },
        )
    else:
        checks.add(
            "abi_header_version_macros",
            red("abi-header-macros-missing-or-inconsistent"),
            {"path": "include/cyber/harness_abi.h", "parsed": server},
        )

    if header and "CYBER_HARNESS_ABI_VERSION ==" in header and "(CYBER_HARNESS_ABI_MAJOR << 16) | CYBER_HARNESS_ABI_MINOR" in header:
        checks.add(
            "abi_packed_version_split_static_assert",
            OBSERVED,
            {"path": "include/cyber/harness_abi.h", "assert": "version == (major << 16) | minor"},
        )
    else:
        checks.add(
            "abi_packed_version_split_static_assert",
            red("packed-version-static-assert-missing"),
            {"path": "include/cyber/harness_abi.h"},
        )

    window_ok = bool(
        header
        and "CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR <= CYBER_HARNESS_ABI_MINOR" in header
        and "CYBER_HARNESS_ABI_MINOR <= CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR" in header
        and "CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR <= CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR" in header
    )
    checks.add(
        "abi_supported_minor_window_static_asserts",
        OBSERVED if window_ok else red("minor-window-static-assert-missing"),
        {"path": "include/cyber/harness_abi.h"},
    )

    symbols = {
        "cyber_negotiate_abi": bool(impl and "int32_t cyber_negotiate_abi(" in impl),
        "cyber_negotiate_abi_json": bool(
            impl and "int32_t cyber_negotiate_abi_json(" in impl
        ),
    }
    checks.add(
        "abi_negotiation_symbols",
        OBSERVED if all(symbols.values()) else red("negotiation-symbol-missing"),
        {"path": "src/surfaces/harness_abi.cpp", "symbols": symbols},
    )

    refusal = bool(
        impl
        and "!= CYBER_HARNESS_ABI_MAJOR" in impl
        and "return CYBER_ABI_EMAJOR;" in impl
    )
    checks.add(
        "abi_major_mismatch_refused_in_cpp",
        OBSERVED if refusal else red("major-mismatch-refusal-branch-missing"),
        {
            "path": "src/surfaces/harness_abi.cpp",
            "branch": "client_major != CYBER_HARNESS_ABI_MAJOR -> CYBER_ABI_EMAJOR",
        },
    )

    tokens = {
        "major_mismatch": "NODATA:abi-major-mismatch",
        "minor_unsupported": "NODATA:abi-minor-unsupported",
        "malformed": "NODATA:abi-version-malformed",
        "missing_field": "NODATA:abi-version-field-missing",
    }
    token_presence = {key: bool(impl and value in impl) for key, value in tokens.items()}
    checks.add(
        "abi_typed_nodata_tokens",
        OBSERVED if all(token_presence.values()) else red("typed-nodata-token-missing"),
        {"path": "src/surfaces/harness_abi.cpp", "tokens": token_presence},
    )

    registered_make = bool(makefile and "test_abi_version_negotiation" in makefile)
    registered_cmake = bool(cmake and "test_abi_version_negotiation" in cmake)
    checks.add(
        "abi_test_registered_makefile",
        OBSERVED if registered_make else red("abi-test-not-in-makefile"),
        {"path": "Makefile"},
    )
    checks.add(
        "abi_test_registered_cmake",
        OBSERVED if registered_cmake else red("abi-test-not-in-cmake"),
        {"path": "CMakeLists.txt"},
    )

    legs = {
        "same_major_minor_accepted": "same_major_minor_accepted",
        "older_major_refused": "older_major_refused",
        "newer_major_refused": "newer_major_refused",
        "older_major_typed_mismatch": "older_major_typed_nodata_mismatch",
        "newer_major_typed_mismatch": "newer_major_typed_nodata_mismatch",
        "refusal_reports_window": "older_major_refusal_reports_window",
        "json_older_major_typed_mismatch": "json_older_major_typed_nodata_mismatch",
        "json_newer_major_typed_mismatch": "json_newer_major_typed_nodata_mismatch",
        "json_malformed_typed_nodata": "json_malformed_version_typed_nodata",
        "json_missing_field_typed_nodata": "json_missing_minor_typed_nodata",
    }
    leg_presence = {key: bool(test_src and value in test_src) for key, value in legs.items()}
    checks.add(
        "abi_test_legs_present",
        OBSERVED if all(leg_presence.values()) else red("abi-test-leg-missing"),
        {"path": "tests/test_abi_version_negotiation.cpp", "legs": leg_presence},
    )

    binary = repo / "build" / "test_abi_version_negotiation"
    checks.add(
        "abi_test_binary",
        OBSERVED if binary.is_file() else nodata("abi-test-binary-not-built"),
        {"path": "build/test_abi_version_negotiation", **sha_entry(binary)},
    )

    existing = load_receipt(repo / "reports/receipts/abi_negotiation.json")
    if existing is None:
        checks.add(
            "abi_negotiation_receipt",
            nodata("abi-negotiation-receipt-absent"),
            {"path": "reports/receipts/abi_negotiation.json"},
        )
        existing_summary: dict[str, Any] = {"status": nodata("absent")}
    else:
        existing_summary = {
            "path": "reports/receipts/abi_negotiation.json",
            "sha256": sha256_file(repo / "reports/receipts/abi_negotiation.json"),
            "schema": existing.get("schema"),
            "verdict": existing.get("verdict"),
            "checks_total": existing.get("checks_total"),
            "checks_passed": existing.get("checks_passed"),
            "checks_failed": existing.get("checks_failed"),
            "major_mismatch_token": existing.get("major_mismatch_token"),
        }
        failed = existing.get("checks_failed")
        if failed == 0 and str(existing.get("verdict", "")).startswith("MEASURED:"):
            checks.add("abi_negotiation_receipt", OBSERVED, existing_summary)
        else:
            checks.add(
                "abi_negotiation_receipt",
                nodata("abi-negotiation-receipt-not-all-pass"),
                existing_summary,
            )

    run_summary: dict[str, Any] = {"status": nodata("no-run-receipt-supplied")}
    if run_receipt is not None:
        run = load_receipt(run_receipt)
        if run is None:
            run_summary = {
                "path": "reports/gui_gate/abi_negotiation_run.json",
                "status": nodata("run-receipt-unreadable"),
            }
            checks.add("abi_test_run", nodata("run-receipt-unreadable"), run_summary)
        else:
            run_summary = {
                "path": "reports/gui_gate/abi_negotiation_run.json",
                "origin": "build/test_abi_version_negotiation --emit-receipt",
                "sha256": sha256_file(run_receipt),
                "schema": run.get("schema"),
                "verdict": run.get("verdict"),
                "checks_total": run.get("checks_total"),
                "checks_passed": run.get("checks_passed"),
                "checks_failed": run.get("checks_failed"),
                "major_mismatch_token": run.get("major_mismatch_token"),
            }
            ok = (
                run.get("checks_failed") == 0
                and run.get("checks_total") == run.get("checks_passed")
                and str(run.get("verdict", "")).startswith("MEASURED:")
            )
            checks.add(
                "abi_test_run",
                OBSERVED if ok else nodata("abi-test-run-not-all-pass"),
                run_summary,
            )

    wiring_summary, wiring_ok, wiring_reason = evaluate_wiring_artifact(
        repo, wiring_artifact_path
    )
    checks.add(
        "abi_negotiation_wiring_artifact",
        OBSERVED if wiring_ok else nodata(wiring_reason or "wiring-unavailable"),
        wiring_summary,
    )

    csharp_call_pattern = re.compile(r"NativeInterop\.cyber_negotiate_abi\s*\(")
    direct_call_present = bool(
        any(
            csharp_call_pattern.search(
                path.read_text(encoding="utf-8", errors="replace")
            )
            for path in gui_source_files(repo, include_tests=False)
        )
    )
    csharp_call = direct_call_present and wiring_ok
    banner_value = None
    if native:
        match = re.search(r"ExpectedAbiVersion\s*=\s*(0x[0-9A-Fa-f]+|\d+)u?", native)
        if match:
            banner_value = int(match.group(1), 0)
    if csharp_call:
        csharp_status = OBSERVED
    elif direct_call_present:
        csharp_status = nodata(wiring_reason or "abi-negotiation-wiring-not-observed")
    else:
        csharp_status = nodata("csharp-loader-does-not-call-cyber_negotiate_abi")
    checks.add(
        "csharp_loader_calls_cyber_negotiate_abi",
        csharp_status,
        {
            "path": "gui/avalonia",
            "negotiation_call_present": direct_call_present,
            "expected_abi_version_banner": banner_value,
            "wiring_artifact": {
                "path": wiring_summary.get("path"),
                "sha256": wiring_summary.get("sha256"),
                "status": wiring_summary.get("status"),
                "verdict": wiring_summary.get("verdict"),
                "counts": wiring_summary.get("counts"),
            },
            "note": (
                "R305 static wiring recorded in abi_negotiation_wiring.json with "
                "source hashes; runtime C# execution status is reported by "
                "csharp_abi_negotiation_runtime from the R351 live receipt"
            ),
        },
    )
    header_version = server.get("version")
    checks.add(
        "csharp_expected_abi_version_matches_header",
        OBSERVED
        if banner_value is not None and banner_value == header_version
        else nodata("csharp-expected-abi-version-not-observed-or-mismatched"),
        {"csharp": banner_value, "header": header_version},
    )

    runtime_verification = wiring_summary.get("runtime_verification")
    if not isinstance(runtime_verification, dict):
        runtime_verification = {"status": nodata("not-run-by-static-gate")}
    live_summary, live_ok, live_reason = evaluate_live_csharp_receipt(
        repo, live_csharp_receipt_path
    )
    live_evidence = dict(live_summary)
    live_evidence["wiring_artifact_runtime_verification"] = runtime_verification
    checks.add(
        "csharp_abi_negotiation_runtime",
        OBSERVED if live_ok else nodata(live_reason or "csharp-live-receipt-invalid"),
        live_evidence,
    )

    return {
        "server": server,
        "packed_version_hex": (
            f"0x{server['version']:08x}" if server.get("version") is not None else None
        ),
        "existing_receipt": existing_summary,
        "run_receipt": run_summary,
        "wiring_artifact": wiring_summary,
        "csharp_live_receipt": live_summary,
        "csharp_negotiation_call_present": csharp_call,
    }


# --------------------------------------------------------------------------- GUI


def collect_gui(repo: Path, checks: Checks) -> dict[str, Any]:
    slo_path = repo / "gui/avalonia/Tests/GuiSloReceiptEmit.cs"
    a11y_path = repo / "gui/avalonia/Tests/GuiAccessibilityAuditTests.cs"
    gate_emit_path = repo / "gui/avalonia/Tests/GateArtifactEmit.cs"
    runner_path = repo / "scripts/verify/gui_gate_receipts.sh"
    slo = slo_path.read_text(encoding="utf-8") if slo_path.is_file() else None
    a11y = a11y_path.read_text(encoding="utf-8") if a11y_path.is_file() else None
    all_gui = gui_source_files(repo, include_tests=True)

    for name, path in (
        ("gui_slo_emitter_present", slo_path),
        ("gui_gate_receipt_runner_present", runner_path),
        ("gui_gate_artifact_emitter_present", gate_emit_path),
        ("gui_accessibility_audit_test_present", a11y_path),
    ):
        checks.add(
            name,
            OBSERVED if path.is_file() else nodata("missing-source"),
            {"path": str(path.relative_to(repo))},
        )

    budgets: dict[str, Any] = {}
    if slo:
        for key, const in (
            ("frame_gate_p95_budget_ms", "FrameGateP95BudgetMs"),
            ("plan_frame_p99_target_ms", "PlanFrameP99TargetMs"),
            ("rss_budget_mib", "RssBudgetMiB"),
            ("dyson_target_nodes", "DysonTargetNodes"),
            ("frame_samples", "FrameSamples"),
            ("dyson_samples", "DysonSamples"),
        ):
            budgets[key] = parse_const(slo, const)
    budgets_ok = all(value is not None for value in budgets.values())
    checks.add(
        "gui_slo_budget_constants",
        OBSERVED if budgets_ok else nodata("slo-budget-constants-not-all-found"),
        {"path": "gui/avalonia/Tests/GuiSloReceiptEmit.cs", "budgets": budgets},
    )

    wcag_hook = bool(a11y and "AuditThemeColors" in a11y and "Assert.Equal(98" in a11y)
    checks.add(
        "gui_wcag_theme_contrast_audit_hook",
        OBSERVED if wcag_hook else nodata("wcag-theme-audit-hook-not-found"),
        {
            "path": "gui/avalonia/Tests/GuiAccessibilityAuditTests.cs",
            "entry_point": "GuiAccessibilityAudit.AuditThemeColors",
            "declared_pair_assertion": 98 if wcag_hook else None,
            "note": "hook presence is not a measured WCAG PASS",
        },
    )

    automation_count = count_token(all_gui, "AutomationProperties")
    checks.add(
        "gui_automation_name_hooks",
        OBSERVED if automation_count > 0 else nodata("no-automation-properties-usage"),
        {"occurrences": automation_count, "scope": "gui/avalonia (excl. obj/bin)"},
    )

    focus_tokens = {
        token: count_token(all_gui, token)
        for token in ("KeyDown", "Focusable", "KeyboardNavigation", "TabIndex", "IsTabStop")
    }
    checks.add(
        "gui_keyboard_focus_hooks",
        OBSERVED if sum(focus_tokens.values()) > 0 else nodata("no-keyboard-focus-hooks"),
        focus_tokens,
    )

    forbidden = {
        token: count_token(all_gui, token)
        for token in ("System.Net.Http", "HttpClient", "WebView")
    }
    checks.add(
        "gui_egress_static_ban",
        OBSERVED if not any(forbidden.values()) else red("gui-egress-reference-present"),
        {"forbidden_token_counts": forbidden, "scope": "gui/avalonia (excl. obj/bin)"},
    )

    checks.add(
        "gui_runtime_headless_render",
        nodata("not-executed-by-static-gate"),
        {"required": "dotnet test gui/avalonia/Tests/TestProject.csproj"},
    )
    checks.add(
        "gui_runtime_slo_measurement",
        nodata("not-executed-by-static-gate"),
        {
            "runner": "scripts/verify/gui_gate_receipts.sh",
            "emitter": "GuiSloReceiptEmit",
        },
    )
    checks.add(
        "gui_screenshots_and_golden_images",
        nodata("no-screenshots-produced-by-this-gate"),
        {"note": "no image is asserted or fabricated"},
    )

    slo_receipt_path = repo / "reports/receipts/gui_slo.json"
    if not slo_receipt_path.is_file():
        slo_summary: dict[str, Any] = {"status": nodata("gui-slo-receipt-absent")}
        checks.add("gui_existing_slo_receipt", nodata("gui-slo-receipt-absent"), slo_summary)
    else:
        receipt = load_receipt(slo_receipt_path) or {}
        exceeded = []
        if receipt.get("frame_p95_within_budget") is False:
            exceeded.append("frame_p95")
        if receipt.get("frame_p99_within_plan_target") is False:
            exceeded.append("frame_p99")
        if receipt.get("rss_within_budget") is False:
            exceeded.append("rss")
        dyson_verdict = receipt.get("dyson_50k_window_verdict")
        if isinstance(dyson_verdict, str) and dyson_verdict.startswith("EXCEEDED"):
            exceeded.append("dyson_50k_window_p99")
        slo_summary = {
            "path": "reports/receipts/gui_slo.json",
            "sha256": sha256_file(slo_receipt_path),
            "schema": receipt.get("schema"),
            "verdict": receipt.get("verdict"),
            "frame_p95_within_budget": receipt.get("frame_p95_within_budget"),
            "frame_p99_within_plan_target": receipt.get("frame_p99_within_plan_target"),
            "rss_within_budget": receipt.get("rss_within_budget"),
            "dyson_50k_window_verdict": dyson_verdict,
            "wcag_aa_contrast": receipt.get("wcag_aa_contrast"),
            "dyson_tabular_equivalent": receipt.get("dyson_tabular_equivalent"),
            "exceeded_targets": exceeded,
            "regenerated": False,
            "note": "existing input quoted verbatim; this gate did not re-run it",
        }
        checks.add("gui_existing_slo_receipt", OBSERVED, slo_summary)

    return {
        "slo_budgets": budgets,
        "existing_slo_receipt": slo_summary,
        "automation_property_occurrences": automation_count,
        "focus_token_counts": focus_tokens,
        "egress_forbidden_counts": forbidden,
    }


# --------------------------------------------------------------------------- emit


def build(
    repo: Path,
    out_dir: Path,
    receipt_path: Path,
    run_receipt: Path | None,
    wiring_artifact_path: Path,
    live_csharp_receipt_path: Path,
) -> int:
    abi_checks = Checks()
    abi_summary = collect_abi(
        repo,
        abi_checks,
        run_receipt,
        wiring_artifact_path,
        live_csharp_receipt_path,
    )

    gui_checks = Checks()
    gui_summary = collect_gui(repo, gui_checks)

    abi_artifact = {
        "schema": SCHEMA_ABI,
        "producer_plane": PRODUCER,
        "judge_plane": JUDGE,
        "mode": "static-inspection",
        "server": abi_summary["server"],
        "packed_version_hex": abi_summary["packed_version_hex"],
        "existing_receipt": abi_summary["existing_receipt"],
        "run_receipt": abi_summary["run_receipt"],
        "wiring_artifact": abi_summary["wiring_artifact"],
        "csharp_live_receipt": abi_summary["csharp_live_receipt"],
        "csharp_negotiation_call_present": abi_summary[
            "csharp_negotiation_call_present"
        ],
        "counts": abi_checks.counts(),
        "checks": abi_checks.items,
        "verdict": verdict(
            abi_checks, "PARTIAL:cpp-major-refusal-observed-csharp-runtime-nodata"
        ),
    }

    gui_artifact = {
        "schema": SCHEMA_GUI,
        "producer_plane": PRODUCER,
        "judge_plane": JUDGE,
        "mode": "static-inspection",
        "slo_budgets": gui_summary["slo_budgets"],
        "existing_slo_receipt": gui_summary["existing_slo_receipt"],
        "automation_property_occurrences": gui_summary[
            "automation_property_occurrences"
        ],
        "focus_token_counts": gui_summary["focus_token_counts"],
        "egress_forbidden_counts": gui_summary["egress_forbidden_counts"],
        "counts": gui_checks.counts(),
        "checks": gui_checks.items,
        "verdict": verdict(gui_checks, "PARTIAL:static-hooks-observed-runtime-nodata"),
    }

    combined = Checks()
    combined.items = abi_checks.items + gui_checks.items
    overall = verdict(combined, "PARTIAL:static-observed-runtime-nodata")

    status_artifact = {
        "schema": SCHEMA_STATUS,
        "producer_plane": PRODUCER,
        "judge_plane": JUDGE,
        "mode": "static-inspection",
        "deterministic": True,
        "verdict": overall,
        "counts": combined.counts(),
        "artifacts": ["abi_negotiation_static.json", "gui_accessibility_static.json"]
        + (
            ["abi_negotiation_wiring.json"]
            if wiring_artifact_path.is_file()
            else []
        )
        + (["abi_negotiation_run.json"] if run_receipt is not None else [])
        + (
            ["csharp_abi_negotiation_live.json"]
            if live_csharp_receipt_path.is_file()
            else []
        ),
        "checks": combined.items,
        "limitations": list(LIMITATIONS),
    }

    artifacts: dict[str, Any] = {
        "abi_negotiation_static.json": abi_artifact,
        "gui_accessibility_static.json": gui_artifact,
        "gui_gate_status.json": status_artifact,
    }
    entries: list[dict[str, Any]] = []
    for name in sorted(artifacts):
        digest, size = write_json(out_dir / name, artifacts[name])
        entries.append({"path": name, "bytes": size, "sha256": digest})
    if wiring_artifact_path.is_file():
        wiring_name = "abi_negotiation_wiring.json"
        wiring_bytes = wiring_artifact_path.read_bytes()
        wiring_out = out_dir / wiring_name
        if wiring_out.resolve() != wiring_artifact_path.resolve():
            wiring_out.write_bytes(wiring_bytes)
        entries.append(
            {
                "path": wiring_name,
                "bytes": len(wiring_bytes),
                "sha256": sha256_bytes(wiring_bytes),
            }
        )
    if run_receipt is not None and run_receipt.is_file():
        run_name = "abi_negotiation_run.json"
        run_bytes = run_receipt.read_bytes()
        run_out = out_dir / run_name
        if run_out.resolve() != run_receipt.resolve():
            run_out.write_bytes(run_bytes)
        entries.append(
            {
                "path": run_name,
                "bytes": len(run_bytes),
                "sha256": sha256_bytes(run_bytes),
            }
        )
    if live_csharp_receipt_path.is_file():
        live_name = "csharp_abi_negotiation_live.json"
        live_bytes = live_csharp_receipt_path.read_bytes()
        live_out = out_dir / live_name
        if live_out.resolve() != live_csharp_receipt_path.resolve():
            live_out.write_bytes(live_bytes)
        entries.append(
            {
                "path": live_name,
                "bytes": len(live_bytes),
                "sha256": sha256_bytes(live_bytes),
            }
        )
    entries.sort(key=lambda entry: entry["path"])

    manifest_body = {
        "schema": SCHEMA_MANIFEST,
        "producer_plane": PRODUCER,
        "judge_plane": JUDGE,
        "canonicalization": CANONICALIZATION,
        "artifacts": entries,
    }
    manifest = dict(manifest_body)
    manifest["seal"] = {
        "algorithm": "sha256",
        "canonicalization": CANONICALIZATION,
        "payload_sha256": sha256_bytes(canonical(manifest_body)),
    }
    manifest_digest, manifest_size = write_json(out_dir / "MANIFEST.json", manifest)

    input_hashes = {rel: sha_entry(repo / rel) for rel in INPUTS}
    receipt_body = {
        "schema": SCHEMA_RECEIPT,
        "producer_plane": PRODUCER,
        "judge_plane": JUDGE,
        "mode": "static-inspection",
        "verdict": overall,
        "counts": combined.counts(),
        "artifacts": sorted(
            entries + [
                {
                    "path": "MANIFEST.json",
                    "bytes": manifest_size,
                    "sha256": manifest_digest,
                }
            ],
            key=lambda entry: entry["path"],
        ),
        "manifest_seal_sha256": manifest["seal"]["payload_sha256"],
        "abi_summary": {
            "server": abi_summary["server"],
            "packed_version_hex": abi_summary["packed_version_hex"],
            "existing_receipt": abi_summary["existing_receipt"],
            "run_receipt": abi_summary["run_receipt"],
            "wiring_artifact": abi_summary["wiring_artifact"],
            "csharp_live_receipt": abi_summary["csharp_live_receipt"],
            "csharp_negotiation_call_present": abi_summary[
                "csharp_negotiation_call_present"
            ],
        },
        "gui_summary": {
            "slo_budgets": gui_summary["slo_budgets"],
            "existing_slo_receipt": gui_summary["existing_slo_receipt"],
        },
        "input_hashes": input_hashes,
        "limitations": list(LIMITATIONS),
    }
    receipt = dict(receipt_body)
    receipt["seal"] = {
        "algorithm": "sha256",
        "canonicalization": CANONICALIZATION,
        "payload_sha256": sha256_bytes(canonical(receipt_body)),
    }
    receipt_digest, _ = write_json(receipt_path, receipt)

    print(f"verdict: {overall}")
    print(
        "counts: total={checks_total} observed={observed} nodata={nodata} red={red}".format(
            **combined.counts()
        )
    )
    for entry in entries + [
        {"path": "MANIFEST.json", "sha256": manifest_digest}
    ]:
        print(f"artifact: reports/gui_gate/{entry['path']} sha256={entry['sha256']}")
    print(f"receipt: {receipt_path} sha256={receipt_digest}")
    print(f"manifest seal: {manifest['seal']['payload_sha256']}")
    return 0 if combined.counts()["red"] == 0 else 1


# ------------------------------------------------------------------------- verify


def verify(repo: Path, out_dir: Path, receipt_path: Path) -> int:
    manifest_path = out_dir / "MANIFEST.json"
    if not manifest_path.is_file():
        print(f"{nodata('manifest-absent')}: {manifest_path}")
        return 2
    failures: list[str] = []
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"TAMPER:manifest-unreadable:{exc}")
        return 3

    body = {key: value for key, value in manifest.items() if key != "seal"}
    seal = manifest.get("seal", {})
    if seal.get("payload_sha256") != sha256_bytes(canonical(body)):
        failures.append("manifest-seal-mismatch")
    for artifact in manifest.get("artifacts", []):
        name = Path(str(artifact.get("path", ""))).name
        path = out_dir / name
        if not path.is_file():
            failures.append(f"missing:{name}")
            continue
        data = path.read_bytes()
        if len(data) != artifact.get("bytes"):
            failures.append(f"bytes-mismatch:{name}")
        if sha256_bytes(data) != artifact.get("sha256"):
            failures.append(f"sha256-mismatch:{name}")

    if receipt_path.is_file():
        try:
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            failures.append(f"receipt-unreadable:{exc}")
            receipt = None
        if receipt is not None:
            body = {key: value for key, value in receipt.items() if key != "seal"}
            seal = receipt.get("seal", {})
            if seal.get("payload_sha256") != sha256_bytes(canonical(body)):
                failures.append("receipt-seal-mismatch")
            for artifact in receipt.get("artifacts", []):
                name = Path(str(artifact.get("path", ""))).name
                path = out_dir / name
                if not path.is_file():
                    failures.append(f"receipt-missing:{name}")
                    continue
                data = path.read_bytes()
                if sha256_bytes(data) != artifact.get("sha256"):
                    failures.append(f"receipt-sha256-mismatch:{name}")
    else:
        print(f"{nodata('receipt-absent')}: {receipt_path}")

    if failures:
        for failure in failures:
            print(f"TAMPER:{failure}")
        return 3
    print("OK:manifest-and-receipt-seals-verified")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic static GUI gate / ABI negotiation artifacts."
    )
    parser.add_argument("--repo", default=".", help="repository root (default: .)")
    parser.add_argument(
        "--out", default=None, help="artifact dir (default: <repo>/reports/gui_gate)"
    )
    parser.add_argument(
        "--receipt",
        default=None,
        help="receipt path (default: <repo>/reports/receipts/cyber_harness_gui_gate.json)",
    )
    parser.add_argument(
        "--abi-run-receipt",
        default=None,
        help="optional emitted ABI test receipt to embed (SHA-256 + parsed verdict)",
    )
    parser.add_argument(
        "--abi-wiring-artifact",
        default=None,
        help=(
            "R305 wiring artifact to validate and incorporate "
            "(default: <repo>/reports/gui_gate/abi_negotiation_wiring.json)"
        ),
    )
    parser.add_argument(
        "--csharp-live-receipt",
        default=None,
        help=(
            "R351 live C# ABI negotiation receipt to validate and incorporate "
            "byte-for-byte (default: "
            "<repo>/reports/receipts/csharp_abi_negotiation_live.json)"
        ),
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="recompute artifact hashes and seals instead of writing",
    )
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        parser.error(f"not a directory: {repo}")
    out_dir = Path(args.out).resolve() if args.out else repo / "reports" / "gui_gate"
    receipt_path = (
        Path(args.receipt).resolve()
        if args.receipt
        else repo / "reports" / "receipts" / "cyber_harness_gui_gate.json"
    )
    if args.verify:
        return verify(repo, out_dir, receipt_path)
    run_receipt = Path(args.abi_run_receipt).resolve() if args.abi_run_receipt else None
    wiring_artifact = (
        Path(args.abi_wiring_artifact).resolve()
        if args.abi_wiring_artifact
        else repo / "reports" / "gui_gate" / "abi_negotiation_wiring.json"
    )
    live_csharp_receipt = (
        Path(args.csharp_live_receipt).resolve()
        if args.csharp_live_receipt
        else repo / "reports" / "receipts" / "csharp_abi_negotiation_live.json"
    )
    return build(
        repo,
        out_dir,
        receipt_path,
        run_receipt,
        wiring_artifact,
        live_csharp_receipt,
    )


if __name__ == "__main__":
    sys.exit(main())
