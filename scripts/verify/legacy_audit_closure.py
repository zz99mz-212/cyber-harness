#!/usr/bin/env python3
"""legacy_audit_closure.py - seal the F11/F12/F14/L-6 legacy-audit closure.

Append-only: this script never rewrites an existing receipt or JSONL row.  It
re-verifies the historical seals it references and writes exactly one NEW
receipt:

    reports/receipts/legacy_audit_closure.json

Items (R381 final hostile audit / legacy R54 findings)
-----------------------------------------------------
F11  capability-audit receipt source hash stale.  The historical receipt keeps
     its inner-payload seal (recomputed) but binds an older
     include/cyber_llama_ext.h.  A NEW superseding capability-audit receipt is
     linked by file SHA-256; this closure records the old/new header hashes and
     the ABI status the new audit actually observed (never promoted to green).
F12  config/mcp_tools.v3.json declared "extends": config/mcp_tools.v2.json while
     no v2 catalog is shipped.  The dangling declaration is removed and the
     integrity test now FAILS on any unresolved "extends" target.
F14  absolute Homebrew SQLite RUNPATH persisted in test link lines.  Test
     binaries are linked with TEST_LDFLAGS (no absolute RUNPATH); the pinned
     directory is injected into the test process environment at run time.  The
     shared library/production binaries keep the pin.
L-6  five legacy flat SVGs outside reports/charts/chart_manifest.json.  They are
     archived (bytes unchanged) under
     reports/charts/archive/legacy_flat_20261221/.

Exit codes: 0 all checks observed, 3 a check failed (receipt still written with
the failure recorded), 4 invocation/input error.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import subprocess
import sys
from pathlib import Path

SCHEMA = "cyber.legacy_audit_closure.v1"
OLD_AUDIT = "reports/receipts/cyber_llama_capability_audit.json"
NEW_AUDIT = "reports/receipts/cyber_llama_capability_audit_superseding_20261222.json"
CLOSURE = "reports/receipts/legacy_audit_closure.json"
MCP_V3 = "config/mcp_tools.v3.json"
SVG_ARCHIVE = "reports/charts/archive/legacy_flat_20261221"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compact(obj: object) -> str:
    return json.dumps(obj, sort_keys=False, separators=(",", ":"), ensure_ascii=False)


def canonical(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def nested_seal_ok(receipt: dict) -> bool:
    payload = receipt.get("payload")
    if not isinstance(payload, dict):
        return False
    return hashlib.sha256(compact(payload).encode("utf-8")).hexdigest() == receipt.get(
        "payload_sha256"
    )


def header_binding(receipt: dict) -> tuple[str | None, int | None]:
    payload = receipt.get("payload") or {}
    provenance = payload.get("provenance") or {}
    for entry in provenance.get("source_hashes") or []:
        if entry.get("path") == "include/cyber_llama_ext.h":
            return entry.get("sha256"), entry.get("bytes")
    return None, None


def abi_status(receipt: dict) -> dict:
    abi = (receipt.get("payload") or {}).get("abi") or {}
    return {
        "status": abi.get("status"),
        "abi_version": abi.get("abi_version"),
        "declared_symbols": abi.get("declared_symbols"),
        "resolved_symbols": abi.get("resolved_symbols"),
        "expected_symbols": abi.get("expected_symbols"),
        "surface_ok": abi.get("surface_ok"),
    }


def runpath_of(binary: Path) -> str:
    out = subprocess.run(
        ["readelf", "-d", str(binary)], capture_output=True, text=True, check=True
    ).stdout
    for line in out.splitlines():
        if "(RUNPATH)" in line or "(RPATH)" in line:
            return line.split("Library runpath:", 1)[-1].strip()
    return ""


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=str(Path(__file__).resolve().parents[2]))
    parser.add_argument(
        "--sibling-cyber-llama",
        default=None,
        help="read-only sibling checkout (default: <repo>/../cyber-llama)",
    )
    parser.add_argument("--out", default=None, help=f"receipt path (default {CLOSURE})")
    parser.add_argument(
        "--test-binary",
        default=None,
        help="optional privately linked test binary whose RUNPATH is recorded",
    )
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    sibling = (
        Path(args.sibling_cyber_llama).resolve()
        if args.sibling_cyber_llama
        else repo.parent / "cyber-llama"
    )
    out_path = Path(args.out) if args.out else repo / CLOSURE
    if not out_path.is_absolute():
        out_path = repo / out_path

    checks: list[dict] = []

    def check(item: str, name: str, ok: bool, detail: str, **extra: object) -> bool:
        checks.append(
            {
                "item": item,
                "check": name,
                "status": "Observed" if ok else "FAIL",
                "detail": detail,
                **extra,
            }
        )
        return ok

    # ---------------------------------------------------------------- F11
    old_path = repo / OLD_AUDIT
    new_path = repo / NEW_AUDIT
    old = json.loads(old_path.read_text(encoding="utf-8"))
    check("F11", "historical-receipt-unmodified", nested_seal_ok(old),
          "historical nested payload seal recomputed from its own bytes")
    old_header, old_header_bytes = header_binding(old)

    new_present = new_path.is_file()
    new: dict = {}
    new_header = new_header_bytes = None
    if new_present:
        new = json.loads(new_path.read_text(encoding="utf-8"))
        check("F11", "superseding-receipt-seal", nested_seal_ok(new),
              "superseding capability-audit receipt seal recomputed")
        new_header, new_header_bytes = header_binding(new)
    else:
        check("F11", "superseding-receipt-present", False,
              f"NODATA:missing:{NEW_AUDIT}")

    current_header = sibling / "include" / "cyber_llama_ext.h"
    current_header_sha = sha256_file(current_header) if current_header.is_file() else None
    current_header_bytes = current_header.stat().st_size if current_header.is_file() else None

    check(
        "F11",
        "stale-source-hash-confirmed",
        old_header is not None and old_header != current_header_sha,
        f"historical header {old_header} ({old_header_bytes} B) vs current "
        f"{current_header_sha} ({current_header_bytes} B)",
        historical_header_sha256=old_header,
        current_header_sha256=current_header_sha,
    )
    # The sibling tree is a moving target: a mismatch here is a snapshot limit,
    # not a seal failure.  Only a matching hash is promoted to Observed.
    check(
        "F11",
        "superseding-receipt-snapshot",
        new_header is not None and new_header == current_header_sha,
        (
            f"superseding receipt binds {new_header}; current sibling header is "
            f"{current_header_sha}"
        ),
        snapshot_bound=True,
        superseding_header_sha256=new_header,
        current_header_sha256=current_header_sha,
    )
    new_abi = abi_status(new) if new else {}
    if new_abi:
        check(
            "F11",
            "abi-status-recorded",
            bool(new_abi.get("status")),
            f"superseding audit ABI status is {new_abi.get('status')!r}: "
            f"declared={new_abi.get('declared_symbols')} "
            f"resolved={new_abi.get('resolved_symbols')} "
            f"expected={new_abi.get('expected_symbols')} "
            "(recorded as a residual, not promoted)",
            abi=new_abi,
        )

    # ---------------------------------------------------------------- F12
    v3 = json.loads((repo / MCP_V3).read_text(encoding="utf-8"))
    extends = v3.get("extends")
    extends_target = (repo / extends).is_file() if isinstance(extends, str) else None
    check(
        "F12",
        "no-dangling-extends",
        extends is None or extends_target is True,
        f"extends={extends!r} target_present={extends_target}",
        tool_count=len(v3.get("tools") or []),
    )
    test_src = (repo / "tests" / "test_config_integrity.cpp").read_text(encoding="utf-8")
    check(
        "F12",
        "integrity-test-rejects-dangling-extends",
        "extends an existing catalog" in test_src,
        "test_config_integrity.cpp asserts that every declared extends target resolves",
    )

    # ---------------------------------------------------------------- F14
    makefile = (repo / "Makefile").read_text(encoding="utf-8")
    check(
        "F14",
        "makefile-test-link-flags",
        "TEST_LDFLAGS    := $(filter-out $(SQLITE_RPATH),$(LDFLAGS))" in makefile
        and "$(BUILD_DIR)/test_%: $(BUILD_DIR)/test_%.o $(BUILD_DIR)/libcyber_harness.so\n"
        "\t$(CXX) $(CXXFLAGS) -Wl,-rpath,'$$ORIGIN' $< -L$(BUILD_DIR) -lcyber_harness $(TEST_LDFLAGS) -o $@"
        in makefile,
        "test_% links with TEST_LDFLAGS (absolute Homebrew SQLite RUNPATH removed)",
    )
    check(
        "F14",
        "makefile-runtime-injection",
        "TEST_SQLITE_ENV" in makefile and "$(TEST_SQLITE_ENV) $$t" in makefile
        and "$(TEST_SQLITE_ENV) \"$$1\"" in makefile,
        "test and test-all inject the pinned directory into the process environment",
    )
    cmake = (repo / "CMakeLists.txt").read_text(encoding="utf-8")
    check(
        "F14",
        "cmake-parity",
        "list(APPEND CMAKE_BUILD_RPATH" not in cmake
        and "target_link_options(${_sqlite_target} PRIVATE" in cmake
        and "_cyber_test_env" in cmake
        and 'PROPERTIES ENVIRONMENT "${_cyber_test_env}"' in cmake,
        "CMake keeps the pin on production targets and passes it to ctest via ENVIRONMENT",
    )
    if args.test_binary:
        binary = Path(args.test_binary)
        runpath = runpath_of(binary)
        check(
            "F14",
            "observed-test-binary-runpath",
            "opt/sqlite" not in runpath and "linuxbrew" not in runpath,
            f"private test binary RUNPATH={runpath!r} (no Homebrew SQLite entry)",
            binary=str(binary),
            binary_sha256=sha256_file(binary),
            runpath=runpath,
            note="private scratch binary; not a shipped artifact",
        )

    # ---------------------------------------------------------------- L-6
    manifest = json.loads(
        (repo / "reports" / "charts" / "chart_manifest.json").read_text(encoding="utf-8")
    )
    manifest_paths = {a.get("path") for a in manifest.get("artifacts") or []}
    flat = sorted(p.name for p in (repo / "reports" / "charts").glob("*.svg"))
    check("L-6", "no-flat-svg-outside-manifest", flat == [],
          f"flat SVGs remaining: {flat}")
    archived = sorted((repo / SVG_ARCHIVE).glob("*.svg")) if (repo / SVG_ARCHIVE).is_dir() else []
    check(
        "L-6",
        "legacy-svgs-archived",
        len(archived) == 5,
        f"{len(archived)} legacy SVG(s) archived under {SVG_ARCHIVE}",
        archive=[
            {
                "path": p.relative_to(repo).as_posix(),
                "bytes": p.stat().st_size,
                "sha256": sha256_file(p),
            }
            for p in archived
        ],
    )
    manifest_claim = manifest.get("manifest_sha256")
    manifest_body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    manifest_variants = {
        "compact-insertion-order": compact(manifest_body),
        "sorted-compact": canonical(manifest_body),
    }
    manifest_matched = [
        name
        for name, text in manifest_variants.items()
        if hashlib.sha256(text.encode("utf-8")).hexdigest() == manifest_claim
    ]
    manifest_svgs = [
        a.get("path") for a in manifest.get("artifacts") or [] if a.get("kind") == "svg"
    ]
    check(
        "L-6",
        "manifest-seal-and-counts",
        bool(manifest_matched)
        and len(manifest_svgs) == manifest.get("svg_count")
        and not any(p and p.startswith(SVG_ARCHIVE) for p in manifest_paths),
        f"chart_manifest.json seal matched via {manifest_matched}; "
        f"{manifest.get('chart_count')} charts / {manifest.get('svg_count')} SVGs, "
        "none from the archive",
        manifest_sha256=manifest_claim,
        matched_variants=manifest_matched,
    )

    failed = [c for c in checks if c["status"] == "FAIL"]
    item_failed: dict[str, bool] = {}
    for c in failed:
        item_failed[c["item"]] = True
    body: dict = {
        "schema": SCHEMA,
        "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "role": "subagent: legacy/hostile-audit closure lane",
        "repo": repo.name,
        "append_only": {
            "policy": "new receipts only; no sealed receipt or JSONL row is rewritten",
            "historical_receipt": {
                "path": OLD_AUDIT,
                "file_sha256": sha256_file(old_path),
                "payload_sha256": old.get("payload_sha256"),
                "header_sha256": old_header,
            },
            "superseding_receipt": (
                {
                    "path": NEW_AUDIT,
                    "file_sha256": sha256_file(new_path),
                    "payload_sha256": new.get("payload_sha256"),
                    "header_sha256": new_header,
                }
                if new_present
                else None
            ),
        },
        "items": {
            "F11": {
                "status": "OPEN" if item_failed.get("F11") else "SUPERSEDED-WITH-RESIDUAL",
                "detail": (
                    "historical receipt seal valid but its source header hash is stale; "
                    "a new sealed audit receipt supersedes the snapshot"
                ),
                "abi_residual": new_abi or None,
            },
            "F12": {
                "status": "OPEN"
                if item_failed.get("F12") or (extends is not None and not extends_target)
                else "CLOSED",
                "detail": f"mcp_tools.v3.json tools={len(v3.get('tools') or [])} extends={extends!r}",
            },
            "F14": {
                "status": "OPEN" if item_failed.get("F14") else "CLOSED-REPO-SIDE",
                "detail": "no absolute Homebrew SQLite RUNPATH on test link lines; "
                "runtime pin injected via the test environment",
            },
            "L-6": {
                "status": "OPEN" if item_failed.get("L-6") else "CLOSED",
                "detail": f"0 flat SVGs remain; {len(archived)} archived byte-for-byte",
            },
        },
        "checks": checks,
        "verdict": "CLOSED-WITH-RECORDED-RESIDUAL" if not failed else "FAIL",
        "limits": [
            "Source hashes are snapshot-bound: the sibling cyber-llama tree moved during this lane "
            "(include/cyber_llama_ext.h changed at 21:59Z before the superseding audit ran).",
            "Seals are unkeyed SHA-256 digests for tamper detection, not signatures.",
            "F11's inner-payload seal scheme is a property of the sibling audit tool; this "
            "closure binds the receipt files by their full-file SHA-256 externally.",
            "The archived SVGs are preserved byte-for-byte; they are not regenerated or re-judged.",
            "RUNPATH observation uses a privately linked scratch test binary, not a shipped binary.",
        ],
    }
    body["payload_sha256"] = hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()
    # Flat payload seal: schema and every top-level field (unlike the sibling
    # audit tool's nested-payload seal) are covered; the seal field itself is
    # the only exclusion.  It is an unkeyed tamper-detection digest, not a
    # signature (recorded in limits).
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(body, indent=2, sort_keys=False, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(f"closure: wrote {out_path}")
    print(f"closure: verdict={body['verdict']} payload_sha256={body['payload_sha256']}")
    for c in checks:
        print(f"  [{c['status']}] {c['item']} {c['check']}: {c['detail']}")
    return 0 if not failed else 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
