#!/usr/bin/env python3
"""abi_negotiation_wiring_gate.py - deterministic static gate for R305.

Verifies that the C# Avalonia cockpit actually negotiates the harness ABI
through cyber_negotiate_abi() instead of only comparing cyber_abi_version() for
a banner. This script inspects sources only: it never runs dotnet or loads the
native library, and it writes exactly one NEW artifact:

    reports/gui_gate/abi_negotiation_wiring.json

It deliberately does not write, rewrite or re-seal R299's MANIFEST.json or any
of the existing reports/gui_gate/* artifacts. Runtime proof (C# unit tests /
private dotnet build) is recorded by the separate verification run, never
fabricated here.

Exit codes:
  0  all static checks Observed (artifact written)
  1  a static invariant is RED (artifact still written)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA = "cyber.abi_negotiation_wiring.v1"
PRODUCER = "scripts.verify.abi_negotiation_wiring_gate"
JUDGE = "cyber.control.operator"
OBSERVED = "Observed"

FILES = {
    "header": "include/cyber/harness_abi.h",
    "impl": "src/surfaces/harness_abi.cpp",
    "native": "gui/avalonia/Interop/NativeInterop.cs",
    "client": "gui/avalonia/Interop/AbiNegotiation.cs",
    "vm": "gui/avalonia/ViewModels/MissionControlViewModel.cs",
    "tests": "gui/avalonia/Tests/AbiNegotiationTests.cs",
}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(repo: Path, rel: str) -> str | None:
    path = repo / rel
    if not path.is_file():
        return None
    return path.read_text(encoding="utf-8", errors="replace")


def strip_cs_comments(text: str) -> str:
    text = re.sub(r"/\*[\s\S]*?\*/", "", text)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def parse_define(text: str, name: str) -> int | None:
    match = re.search(rf"#define\s+{name}\s+(0[xX][0-9A-Fa-f]+|\d+)[uU]?", text)
    if not match:
        return None
    return int(match.group(1), 0)


def parse_csharp_const(text: str, name: str, signed: bool = False) -> int | None:
    pattern = r"const\s+uint\s+" if not signed else r"const\s+int\s+"
    match = re.search(rf"{pattern}{name}\s*=\s*(-?(?:0[xX][0-9A-Fa-f]+|\d+))u?", text)
    if not match:
        return None
    return int(match.group(1), 0)


def parse_csharp_enum_value(text: str, name: str) -> int | None:
    match = re.search(rf"\b{name}\s*=\s*(-?\d+)", text)
    return int(match.group(1)) if match else None


class Checks:
    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []

    def add(self, name: str, status: str, evidence: Any = None) -> None:
        item: dict[str, Any] = {"name": name, "status": status}
        if evidence is not None:
            item["evidence"] = evidence
        self.items.append(item)

    def counts(self) -> dict[str, int]:
        return {
            "checks_total": len(self.items),
            "observed": sum(1 for i in self.items if i["status"] == OBSERVED),
            "nodata": sum(1 for i in self.items if i["status"].startswith("NODATA:")),
            "red": sum(1 for i in self.items if i["status"].startswith("RED:")),
        }


def build(repo: Path) -> dict[str, Any]:
    header = read(repo, FILES["header"])
    impl = read(repo, FILES["impl"])
    native = read(repo, FILES["native"])
    client = read(repo, FILES["client"])
    vm = read(repo, FILES["vm"])
    tests = read(repo, FILES["tests"])
    checks = Checks()

    # 1. Header truth.
    hdr = {
        "version": parse_define(header or "", "CYBER_HARNESS_ABI_VERSION"),
        "major": parse_define(header or "", "CYBER_HARNESS_ABI_MAJOR"),
        "minor": parse_define(header or "", "CYBER_HARNESS_ABI_MINOR"),
        "min_supported_minor": parse_define(header or "", "CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR"),
        "max_supported_minor": parse_define(header or "", "CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR"),
    }
    hdr_ok = (
        all(v is not None for v in hdr.values())
        and hdr["version"] == ((hdr["major"] << 16) | hdr["minor"])
    )
    checks.add(
        "header_abi_version_truth",
        OBSERVED if hdr_ok else "RED:abi-header-macros-inconsistent",
        {"path": FILES["header"], "parsed": hdr},
    )

    status_header = {
        "OK": 0,
        "EINVAL": -1,
        "EBUFFER": -2,
        "EREJECT": -3,
        "EMALFORMED": -4,
        "EMAJOR": -5,
        "EMINOR": -6,
    }
    header_status_ok = bool(
        header
        and all(
            re.search(rf"\bCYBER_ABI_{key}\s*=\s*{value}\b", header)
            for key, value in status_header.items()
        )
    )
    checks.add(
        "header_abi_status_enum",
        OBSERVED if header_status_ok else "RED:abi-status-enum-missing-or-shifted",
        {"path": FILES["header"], "expected": status_header},
    )

    # 2. C# constants mirror the header.
    csharp = {
        "version": parse_csharp_const(native or "", "ExpectedAbiVersion"),
        "major": parse_csharp_const(native or "", "ExpectedAbiMajor"),
        "minor": parse_csharp_const(native or "", "ExpectedAbiMinor"),
    }
    csharp_status = {
        "CyberAbiOk": parse_csharp_const(native or "", "CyberAbiOk", signed=True),
        "CyberAbiEinval": parse_csharp_const(native or "", "CyberAbiEinval", signed=True),
        "CyberAbiEbuffer": parse_csharp_const(native or "", "CyberAbiEbuffer", signed=True),
        "CyberAbiEreject": parse_csharp_const(native or "", "CyberAbiEreject", signed=True),
        "CyberAbiEmalformed": parse_csharp_const(native or "", "CyberAbiEmalformed", signed=True),
        "CyberAbiEmajor": parse_csharp_const(native or "", "CyberAbiEmajor", signed=True),
        "CyberAbiEminor": parse_csharp_const(native or "", "CyberAbiEminor", signed=True),
    }
    constants_ok = bool(
        csharp["version"] == hdr["version"]
        and csharp["major"] == hdr["major"]
        and csharp["minor"] == hdr["minor"]
        and all(v is not None for v in csharp_status.values())
        and csharp_status["CyberAbiOk"] == status_header["OK"]
        and csharp_status["CyberAbiEinval"] == status_header["EINVAL"]
        and csharp_status["CyberAbiEbuffer"] == status_header["EBUFFER"]
        and csharp_status["CyberAbiEreject"] == status_header["EREJECT"]
        and csharp_status["CyberAbiEmalformed"] == status_header["EMALFORMED"]
        and csharp_status["CyberAbiEmajor"] == status_header["EMAJOR"]
        and csharp_status["CyberAbiEminor"] == status_header["EMINOR"]
    )
    checks.add(
        "csharp_constants_match_header",
        OBSERVED if constants_ok else "RED:csharp-abi-constants-drift",
        {"path": FILES["native"], "csharp": csharp, "status": csharp_status, "header": hdr},
    )

    # 3. Negotiation struct and P/Invoke declaration.
    struct_ok = bool(
        native
        and re.search(r"struct\s+CyberAbiNegotiation\b", native)
        and "Size = 16" in native
        and all(
            re.search(rf"\[FieldOffset\({offset}\)\]\s+public\s+uint\s+{field}\b", native)
            for offset, field in (
                (0, "ServerMajor"),
                (4, "ServerMinor"),
                (8, "MinSupportedMinor"),
                (12, "MaxSupportedMinor"),
            )
        )
    )
    checks.add(
        "csharp_negotiation_struct_layout",
        OBSERVED if struct_ok else "RED:csharp-negotiation-struct-layout-missing",
        {
            "path": FILES["native"],
            "expected": {
                "size": 16,
                "fields": {
                    "ServerMajor": 0,
                    "ServerMinor": 4,
                    "MinSupportedMinor": 8,
                    "MaxSupportedMinor": 12,
                },
            },
        },
    )

    declaration_ok = bool(
        native
        and re.search(
            r"\[LibraryImport\(\"cyber_harness\"\)\][\s\S]{0,220}?"
            r"public\s+static\s+partial\s+int\s+cyber_negotiate_abi\(\s*"
            r"int\s+client_major\s*,\s*int\s+client_minor\s*,\s*"
            r"out\s+CyberAbiNegotiation\s+out_negotiation\s*\)\s*;",
            native,
        )
    )
    checks.add(
        "csharp_negotiate_abi_libraryimport_declaration",
        OBSERVED if declaration_ok else "RED:cyber-negotiate-abi-libraryimport-missing-or-wrong-signature",
        {
            "path": FILES["native"],
            "expected": "int cyber_negotiate_abi(int client_major, int client_minor, out CyberAbiNegotiation out_negotiation)",
        },
    )

    checks.add(
        "c_negotiate_symbol_present",
        OBSERVED
        if impl
        and "int32_t cyber_negotiate_abi(" in impl
        and "return CYBER_ABI_EMAJOR;" in impl
        else "RED:c-negotiate-symbol-or-major-refusal-missing",
        {"path": FILES["impl"], "symbol": "cyber_negotiate_abi"},
    )

    # 4. Client actually calls it with expected major/minor and typed states.
    probe_call_ok = bool(
        client
        and re.search(
            r"NativeInterop\.cyber_negotiate_abi\(\s*"
            r"\(int\)NativeInterop\.ExpectedAbiMajor\s*,\s*"
            r"\(int\)NativeInterop\.ExpectedAbiMinor\s*,\s*"
            r"out\s+CyberAbiNegotiation\s+\w+\s*\)",
            client,
        )
    )
    checks.add(
        "csharp_client_calls_cyber_negotiate_abi",
        OBSERVED if probe_call_ok else "RED:csharp-client-does-not-call-cyber_negotiate_abi",
        {
            "path": FILES["client"],
            "expected_call": "NativeInterop.cyber_negotiate_abi((int)NativeInterop.ExpectedAbiMajor, (int)NativeInterop.ExpectedAbiMinor, out CyberAbiNegotiation ...)",
        },
    )

    states = {
        "refused_major_state": bool(
            client
            and "RefusedMajor" in client
            and "NativeInterop.CyberAbiEmajor" in client
            and "NODATA:abi-major-mismatch" in client
        ),
        "incompatible_minor_state": bool(
            client
            and "IncompatibleMinor" in client
            and "NativeInterop.CyberAbiEminor" in client
            and "NODATA:abi-minor-unsupported" in client
        ),
        "unknown_status_state": bool(
            client
            and "UnknownStatus" in client
            and "RED:abi-status-unknown" in client
        ),
        "accepted_validates_server_metadata": bool(
            client
            and "IsConsistentAcceptance" in client
            and "ServerMajor != NativeInterop.ExpectedAbiMajor" in client
            and "ExpectedAbiMinor >= negotiation.MinSupportedMinor" in client
            and "ExpectedAbiMinor <= negotiation.MaxSupportedMinor" in client
        ),
        "usable_only_when_accepted": bool(
            client
            and "IsUsable => State == AbiNegotiationState.Accepted" in client
        ),
    }
    checks.add(
        "csharp_typed_failure_states",
        OBSERVED if all(states.values()) else "RED:csharp-typed-failure-state-missing",
        {"path": FILES["client"], "states": states},
    )

    client_code = strip_cs_comments(client or "")
    ownership_ok = bool(
        client
        and "cyber_abi_status_token" not in client_code
        and "PtrToString" not in client_code
        and "free(" not in client_code
    )
    checks.add(
        "csharp_no_server_string_ownership_assumption",
        OBSERVED if ownership_ok else "RED:csharp-marshals-or-frees-server-owned-c-string",
        {
            "path": FILES["client"],
            "note": "client maps status codes itself; server-owned token string is not marshalled",
        },
    )

    # 5. View-model wiring and fail-closed gating.
    probe_block = ""
    if vm:
        match = re.search(r"public\s+void\s+ProbeNativeAbi\(\)[\s\S]*?\n    \}", vm)
        if match:
            probe_block = match.group(0)
    probe_wired = bool(
        probe_block
        and "AbiNegotiation.Probe()" in probe_block
        and "AbiState = result.State" in probe_block
        and "AbiStatusToken = result.Token" in probe_block
        and "IsNativeAbiUsable = result.IsUsable" in probe_block
        and "AbiBanner = result.Banner" in probe_block
        and "cyber_abi_version" not in probe_block
    )
    checks.add(
        "viewmodel_probe_uses_negotiation_not_banner_equality",
        OBSERVED if probe_wired else "RED:viewmodel-probe-not-wired-to-negotiation",
        {"path": FILES["vm"]},
    )

    submit_block = ""
    blast_block = ""
    if vm:
        m_submit = re.search(
            r"private\s+unsafe\s+string\s+SubmitSignedControlCommand[\s\S]*?\n    \}", vm
        )
        if m_submit:
            submit_block = m_submit.group(0)
        m_blast = re.search(
            r"private\s+unsafe\s+uint\[\]\s+QueryNativeBlastRadius[\s\S]*?\n    \}", vm
        )
        if m_blast:
            blast_block = m_blast.group(0)
    gates = {
        "initial_state_fail_closed": bool(
            vm
            and "private AbiNegotiationState _abiState = AbiNegotiationState.Unprobed;" in vm
            and "private bool _isNativeAbiUsable;" in vm
        ),
        "submit_checks_usable": bool(
            submit_block
            and "if (!IsNativeAbiUsable)" in submit_block
            and submit_block.index("if (!IsNativeAbiUsable)") < submit_block.index("NativeInterop.cyber_control_submit")
        ),
        "blast_checks_usable": bool(
            blast_block
            and "if (!IsNativeAbiUsable)" in blast_block
            and blast_block.index("if (!IsNativeAbiUsable)") < blast_block.index("NativeInterop.cyber_kg_blast_radius_avx2")
        ),
    }
    checks.add(
        "viewmodel_fail_closed_gates",
        OBSERVED if all(gates.values()) else "RED:viewmodel-native-call-not-gated-on-accepted-abi",
        {"path": FILES["vm"], "gates": gates},
    )

    # 6. Unit test legs are present.
    legs = {
        "accepted": "Classify_Accepted_SameMajorInsideWindow_IsUsable",
        "refused_major": "Classify_RefusedMajor_IsDistinctAndFailClosed",
        "incompatible_minor": "Classify_IncompatibleMinor_IsDistinctAndFailClosed",
        "unknown_status": "Classify_UnknownStatus_FailsClosed",
        "inconsistent_response": "Classify_OkWithInconsistentServerMetadata_FailsClosed",
        "interop_shape": "NativeInterop_NegotiationDeclaration_MatchesCAbiShape",
        "viewmodel_unprobed": "ViewModel_StartsFailClosed_UntilProbeAccepted",
    }
    leg_presence = {key: bool(tests and value in tests) for key, value in legs.items()}
    checks.add(
        "csharp_test_legs_present",
        OBSERVED if all(leg_presence.values()) else "RED:csharp-test-leg-missing",
        {"path": FILES["tests"], "legs": leg_presence},
    )

    inputs = {
        rel: ({"sha256": sha256_file(repo / rel), "bytes": (repo / rel).stat().st_size}
              if (repo / rel).is_file() else {"status": "NODATA:absent"})
        for rel in FILES.values()
    }
    counts = checks.counts()
    verdict = (
        "RED:static-invariants-failed"
        if counts["red"]
        else "OBSERVED:all-static-wiring-checks"
    )
    return {
        "schema": SCHEMA,
        "producer_plane": PRODUCER,
        "judge_plane": JUDGE,
        "mode": "static-inspection",
        "verdict": verdict,
        "counts": counts,
        "checks": checks.items,
        "inputs": inputs,
        "runtime_verification": {
            "status": "NODATA:not-run-by-static-gate",
            "command": "dotnet build/test gui/avalonia (private scratch config) reported separately",
            "note": "this deterministic artifact never claims a test run",
        },
        "limitations": [
            "Static source inspection only: this gate does not run dotnet, does not load libcyber_harness.so, and does not render Avalonia.",
            "Direct native calls in Rendering/DysonUniverseView.cs are outside this R305 wiring scope; the gated control-submit/blast paths live in MissionControlViewModel.",
            "After negotiation rejection the cockpit keeps rendering NODATA; campaign/telemetry panels still run from ring data and are not renegotiated here.",
            "R299 reports/gui_gate/MANIFEST.json and existing artifacts are intentionally not modified by this gate.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", default=str(Path(__file__).resolve().parents[2]))
    parser.add_argument(
        "--out",
        default=None,
        help="output artifact (default: reports/gui_gate/abi_negotiation_wiring.json)",
    )
    args = parser.parse_args()
    repo = Path(args.repo).resolve()
    out = Path(args.out) if args.out else repo / "reports/gui_gate/abi_negotiation_wiring.json"
    artifact = build(repo)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(artifact, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    counts = artifact["counts"]
    print(f"verdict: {artifact['verdict']}")
    print(
        "counts: total={checks_total} observed={observed} nodata={nodata} red={red}".format(
            **counts
        )
    )
    print(f"artifact: {out} sha256={sha256_file(out)}")
    return 1 if counts["red"] else 0


if __name__ == "__main__":
    sys.exit(main())
