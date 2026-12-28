#!/usr/bin/env python3
"""Seal independent_replication_closure.json from the v2 container-isolation
replication receipts and a safe cross-db/branch-merge limitation check.

Reads:
  reports/receipts/plan15_replication_execution_v2.json
  reports/receipts/plan38_replication_execution_v2.json
  reports/receipts/plan39_independent_judge_closure.json (read-only, limit quote)

Runs only a read-only `cyber bridge judge` check on two fresh SQLite databases
under /tmp/opencode/w13_replication/cross_db (never touches repo DBs or active
lane scratch r398/r404/r413), then seals the closure with payload_sha256 and
verifies seal/tamper.
"""
import argparse
import datetime
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

CANON = "json sort_keys=true separators=(',',':') ensure_ascii=true over object without payload_sha256"


def canon_bytes(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_file(path):
    return sha256_bytes(Path(path).read_bytes())


def verify_receipt(r, expected_schema):
    body = dict(r)
    claimed = body.pop("payload_sha256", "")
    recomputed = sha256_bytes(canon_bytes(body))
    assert claimed == recomputed, f"payload_sha256 mismatch {claimed} != {recomputed}"
    assert r.get("schema") == expected_schema, f"schema mismatch {r.get('schema')}"
    assert r.get("green_asserted") is False, "green_asserted must be false"
    tampered = json.loads(json.dumps(body))
    tampered["verdict"] = str(tampered.get("verdict", "")) + "!"
    tampered_sha = sha256_bytes(canon_bytes(tampered))
    assert tampered_sha != claimed, "tamper was not detected"
    return claimed


def safe_cross_db_check(root: Path, scratch: Path):
    scratch.mkdir(parents=True, exist_ok=True)
    db_a = scratch / "branch_a.db"
    db_b = scratch / "branch_b.db"
    for p, name in ((db_a, "branch_a.db"), (db_b, "branch_b.db")):
        if p.exists():
            p.unlink()
        con = sqlite3.connect(str(p))
        con.execute("CREATE TABLE marker(name TEXT)")
        con.execute("INSERT INTO marker VALUES (?)", (name,))
        con.commit()
        con.close()

    cyber = root / "build" / "cyber"
    assert cyber.exists(), f"missing cyber binary: {cyber}"

    def run_judge(dbs):
        cmd = [str(cyber), "bridge", "judge"]
        for db in dbs:
            cmd += ["--db", str(db)]
        cmd += ["--json"]
        r = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, timeout=60)
        raw = r.stdout
        parsed = json.loads(raw)
        return {
            "command": " ".join(cmd),
            "rc": r.returncode,
            "stdout_sha256": sha256_bytes(raw.encode()),
            "stderr": r.stderr.strip(),
            "verdict": parsed.get("verdict"),
            "db_sha256": parsed.get("db_sha256"),
            "limits": parsed.get("limits", []),
            "checks_summary": parsed.get("counts"),
        }, parsed

    one_a, _ = run_judge([db_a])
    one_b, _ = run_judge([db_b])
    both, parsed_both = run_judge([db_a, db_b])

    sha_a = sha256_file(db_a)
    sha_b = sha256_file(db_b)
    assert one_a["db_sha256"] == sha_a, "single-db judge did not bind branch_a.db"
    assert one_b["db_sha256"] == sha_b, "single-db judge did not bind branch_b.db"
    assert both["db_sha256"] == sha_b, "repeated --db did not bind only the last database"
    assert both["db_sha256"] != sha_a, "repeated --db bound the first database too"
    limits = parsed_both.get("limits", [])
    cross_db_limit = next((x for x in limits if "cross-database atomicity is not claimed" in x), "")
    merge_limit = next((x for x in limits if "merge plane identity is persisted only" in x), "")
    assert cross_db_limit and merge_limit, "expected judge limit lines absent"
    return {
        "checked": True,
        "safety": ("fresh SQLite databases under the private scratch directory; "
                   "read-only judge invocation; no repository/shared/active-lane DB touched"),
        "scratch_dir": str(scratch),
        "branch_a_db_sha256": sha_a,
        "branch_b_db_sha256": sha_b,
        "single_db_branch_a": one_a,
        "single_db_branch_b": one_b,
        "repeated_db_flag_check": both,
        "only_one_db_bound": True,
        "cross_db_atomicity_claimed": False,
        "limits_observed": [cross_db_limit, merge_limit],
        "branch_merge_limit_note": (
            "multi-database branch merges stay typed NODATA; within one database, "
            "merge nodes created before the v2 payload have merge plane identity typed NODATA"
        ),
        "status": "NODATA:no-cross-database-atomicity",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    ap.add_argument("--out", default="")
    ap.add_argument("--cross-db-dir", default="/tmp/opencode/w13_replication/cross_db")
    ap.add_argument("--skip-cross-db-check", action="store_true")
    args = ap.parse_args()

    root = Path(args.root).resolve()
    out = Path(args.out) if args.out else root / "reports/receipts/independent_replication_closure.json"
    p15_path = root / "reports/receipts/plan15_replication_execution_v2.json"
    p38_path = root / "reports/receipts/plan38_replication_execution_v2.json"
    p39_path = root / "reports/receipts/plan39_independent_judge_closure.json"

    p15 = json.loads(p15_path.read_text())
    p38 = json.loads(p38_path.read_text())
    p15_payload = verify_receipt(p15, "cyber.plan15.replication_execution.receipt.v2")
    p38_payload = verify_receipt(p38, "cyber.plan38.replication_execution.receipt.v2")

    # Container identity checks are derived from the receipts; no claim is
    # invented here.
    p15_cids = [r["producer_container_id"] for r in p15["replicas"]]
    p38_cids = [r["producer_container_id"] for r in p38["replicas"]]
    p15_vcids = [r["verifier_container_id"] for r in p15["replicas"]]
    p38_vcids = [r["verifier_container_id"] for r in p38["replicas"]]
    assert len(set(p15_cids)) == 2 and len(set(p38_cids)) == 2, "container ids not distinct"
    assert all(p15_cids) and all(p38_cids), "missing container ids"
    assert len(set(p15_vcids)) == 2 and len(set(p38_vcids)) == 2, "verifier ids not distinct"
    assert p15["same_physical_host"] is True and p15["distinct_physical_host"] is False
    assert p38["same_physical_host"] is True and p38["distinct_physical_host"] is False
    assert p15["protocol_evaluation"]["status"] == "REPLICATED"
    assert p38["protocol_evaluation"]["status"] == "REPLICATED"
    assert p15["external_independent_team_replication"] == "NODATA:live-independent-team-run"
    assert p38["external_independent_team_replication"] == "NODATA:external-replication-not-independent"
    assert p38["proof_level"] == "RERUN_SAME_BINARY"
    for rec in (p15, p38):
        controls = rec["matched_controls"]
        assert [c["kind"] for c in controls] == ["single-team", "shared-host", "duplicated-receipt"]
        assert all(c["evaluated"] and c["non_replicated"] for c in controls)

    if args.skip_cross_db_check:
        cross_db = {"checked": False, "status": "NODATA:not-checked-this-invocation"}
    else:
        cross_db = safe_cross_db_check(root, Path(args.cross_db_dir))

    p39_limit = ""
    if p39_path.exists():
        p39 = json.loads(p39_path.read_text())
        for lim in p39.get("limits", []):
            if "multi-database branch merges" in lim:
                p39_limit = lim
                break
        p39_meta = {
            "path": str(p39_path.relative_to(root)),
            "file_sha256": sha256_file(p39_path),
            "payload_sha256": p39.get("payload_sha256", ""),
            "existing_limit": p39_limit,
        }
    else:
        p39_meta = {"path": str(p39_path), "status": "NODATA:missing"}

    def receipt_summary(rec, path, payload, file_sha):
        return {
            "path": str(path.relative_to(root)),
            "file_sha256": file_sha,
            "payload_sha256": payload,
            "schema": rec["schema"],
            "preregistration_sha256": (rec.get("preregistration_sha256")
                                       or rec.get("preregistration", {}).get("sha256")),
            "analysis_script_sha256": rec.get("analysis_script_sha256"),
            "verdict": rec.get("verdict"),
            "protocol_status": rec.get("protocol_status", rec["protocol_evaluation"]["status"]),
            "protocol_evaluation": rec["protocol_evaluation"],
            "protocol_aggregate": rec["protocol_aggregate"],
            "matched_controls": rec["matched_controls"],
            "same_physical_host": rec["same_physical_host"],
            "distinct_physical_host": rec["distinct_physical_host"],
            "container_ids": [r["producer_container_id"] for r in rec["replicas"]],
            "container_hostnames": [r["container_hostname"] for r in rec["replicas"]],
            "verifier_container_ids": [r["verifier_container_id"] for r in rec["replicas"]],
            "artifact_emit_merge": rec["artifact_emit_merge"],
            "external_independent_team_replication": rec.get("external_independent_team_replication"),
            "proof_level": rec.get("proof_level"),
            "limitation": rec["limitation"],
            "payload_tamper_detected": True,
        }

    closure = {
        "schema": "cyber.independent_replication.closure.v1",
        "plan": "15+38",
        "date": datetime.date.today().isoformat(),
        "agent": "W13-replication",
        "payload_sha256_canonicalization": CANON,
        "feasibility": {
            "question": ("Can true independent team/host replication be achieved on this "
                         "machine via Docker containers or Linux namespaces, or must the "
                         "absence of a second physical host be documented honestly?"),
            "docker": {
                "available": True,
                "engine_version": p15["isolation"]["docker_server_version"],
                "image": p15["isolation"]["container_image"],
                "isolation_verified": [
                    "distinct container ids and distinct default hostnames (hostname == 12-hex container id prefix)",
                    "distinct UTS/mount/PID/IPC/network namespaces (docker run --network none, read-only rootfs, per-container workspace bind mount)",
                    "all capabilities dropped, no-new-privileges, uid 1000:1000",
                    "fresh producer and verifier container ids per replica",
                    "same kernel and same physical host: not a distinct physical host",
                ],
            },
            "linux_unprivileged_namespaces": {
                "available": False,
                "evidence": ("unshare --uts --mount --pid --fork --user --map-root-user "
                             "hostname failed: write failed /proc/self/uid_map: Operation not permitted"),
            },
            "physical_second_host": {
                "available": False,
                "physical_host_id": p15["isolation"]["physical_host_id"],
                "reason": ("only one physical host/operator is available; Docker containers "
                           "share that host's kernel and hardware"),
            },
            "conclusion": (
                "True distinct physical-host/independent-team replication is NOT possible on "
                "this machine. Docker containers provide genuinely separate namespace and "
                "container identities (distinct host_ids accepted by the protocol), so the "
                "exact protocol evaluation reaches REPLICATED for container identities; this "
                "does NOT establish a distinct physical host or independent external team. "
                "The physical-host/team proof obligations remain typed NODATA."
            ),
        },
        "replication_runs": {
            "plan15": receipt_summary(p15, p15_path, p15_payload, sha256_file(p15_path)),
            "plan38": receipt_summary(p38, p38_path, p38_payload, sha256_file(p38_path)),
        },
        "exact_protocol_outputs": {
            "plan15": {
                "protocol_evaluation": p15["protocol_evaluation"],
                "protocol_aggregate": p15["protocol_aggregate"],
                "matched_controls": p15["matched_controls"],
            },
            "plan38": {
                "protocol_evaluation": p38["protocol_evaluation"],
                "protocol_aggregate": p38["protocol_aggregate"],
                "matched_controls": p38["matched_controls"],
            },
        },
        "container_isolation_summary": {
            "plan15": {
                "replica_container_ids": p15_cids,
                "verifier_container_ids": p15_vcids,
                "host_ids": [r["host_id"] for r in p15["replicas"]],
                "distinct_container_ids": len(set(p15_cids)) == 2,
                "distinct_verifier_container_ids": len(set(p15_vcids)) == 2,
                "same_physical_host": True,
                "distinct_physical_host": False,
                "fresh_merge_verifier_container": p15["replicas"][1]["merge_verification"].get("state") == "VERIFIED",
            },
            "plan38": {
                "replica_container_ids": p38_cids,
                "verifier_container_ids": p38_vcids,
                "host_ids": [r["host_id"] for r in p38["replicas"]],
                "distinct_container_ids": len(set(p38_cids)) == 2,
                "distinct_verifier_container_ids": len(set(p38_vcids)) == 2,
                "same_physical_host": True,
                "distinct_physical_host": False,
                "fresh_merge_verifier_container": p38["replicas"][1]["merge_verification"].get("state") == "VERIFIED",
            },
        },
        "cross_db_and_branch_merge_limits": {
            "check": cross_db,
            "existing_plan39_receipt": p39_meta,
            "overall_status": "NODATA:no-cross-database-atomicity",
            "note": ("The replication receipts themselves are JSON handoff artifacts and do not "
                     "claim cross-database atomicity; merging SQLite state across databases/branches "
                     "remains typed NODATA and is not verified here."),
        },
        "limits": [
            ("NODATA:live-independent-team-run: Plan 15 external independent-team replication "
             "remains typed NODATA. Two Docker-isolated replicas on the same physical host "
             "(" + p15["isolation"]["physical_host_id"] + ") are not an independent external team."),
            ("NODATA:external-replication-not-independent: Plan 38 external independent host/team "
             "replication remains typed NODATA. Containers share the same physical host/kernel and "
             "operator; proof_level stays RERUN_SAME_BINARY, not RERUN_INDEPENDENT_HOST."),
            ("distinct_physical_host=false and same_physical_host=true for both plans; the distinct "
             "identities are container IDs/hostnames/namespaces only, not distinct physical hardware."),
            ("both container replicas were launched by the same agent/session on one machine; "
             "independent human/organisational teams and cross-host artifact custody are not tested."),
            ("the replication receipts are workspace-portable JSON, but SQLite cross-db/branch "
             "atomicity is not claimed; repeated --db binds only one database and branch merge "
             "plane identity is v2-payload-limited."),
            ("this closure seals v2 container-isolation evidence; the existing v1 same-process "
             "receipts and plan closures are left untouched."),
        ],
        "checks": {
            "plan15_payload_sha256_verified": True,
            "plan38_payload_sha256_verified": True,
            "plan15_tamper_detected": True,
            "plan38_tamper_detected": True,
            "plan15_container_identity_distinct": True,
            "plan38_container_identity_distinct": True,
            "matched_controls_non_replicated_both_plans": True,
            "cross_db_safe_check_passed": bool(cross_db.get("only_one_db_bound")) if cross_db.get("checked") else False,
            "physical_distinct_host_claimed": False,
        },
        "green_asserted": False,
    }
    payload = canon_bytes(closure)
    closure["payload_sha256"] = sha256_bytes(payload)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(closure, indent=2, sort_keys=True) + "\n")

    # Verify closure seal + tamper check from disk.
    again = json.loads(out.read_text())
    claimed = again.pop("payload_sha256")
    recomputed = sha256_bytes(canon_bytes(again))
    assert claimed == recomputed, "closure seal not reproducible"
    tampered = json.loads(json.dumps(again))
    tampered["limits"].append("tampered!")
    tampered_sha = sha256_bytes(canon_bytes(tampered))
    assert tampered_sha != claimed, "closure tamper not detected"

    print("closure written:", out)
    print("payload_sha256:", claimed)
    print("plan15 protocol:", p15["protocol_evaluation"]["status"],
          "plan38 protocol:", p38["protocol_evaluation"]["status"])
    print("controls plan15:", [(c["kind"], c["status"]) for c in p15["matched_controls"]])
    print("controls plan38:", [(c["kind"], c["status"]) for c in p38["matched_controls"]])
    print("external limits: NODATA:live-independent-team-run / NODATA:external-replication-not-independent")
    print("cross_db:", cross_db.get("status"), "only_one_db_bound:", cross_db.get("only_one_db_bound"))
    print("tamper-detected:", tampered_sha != claimed)


if __name__ == "__main__":
    main()
