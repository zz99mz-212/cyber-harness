#!/usr/bin/env python3
"""Auto-commit supervisor for sealed self-evolution cycles.

The harness P0-P6 pipeline writes a sealed candidate to the target working
tree and emits an independent P6 receipt before the cycle returns. It does not
commit that file itself. This supervisor watches the campaign control DB and
P6 receipt ledger, verifies that the on-disk target still matches the sealed
result digest, and commits only that target with the receipt bound in the
commit message. It never commits unsealed, mismatched, or unrelated changes.

Usage:
  sealed_commit_supervisor.py --repo <path> --control-db <db> \
      --p6-ledger <jsonl> --state <json> [--log <file>] [--poll 2] \
      [--watch-pid <pid>] [--once]
"""
from __future__ import annotations

import argparse
import datetime
import fcntl
import hashlib
import json
import os
import pathlib
import sqlite3
import subprocess
import sys
import time


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], cwd: str | None = None, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, cwd=cwd, text=True, capture_output=True, timeout=timeout
    )


def append_log(log_path: pathlib.Path | None, record: dict) -> None:
    line = json.dumps(record, separators=(",", ":"), sort_keys=True)
    print(line, flush=True)
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")


def read_p6_receipts(path: pathlib.Path) -> dict[str, dict]:
    receipts: dict[str, dict] = {}
    if not path.is_file():
        return receipts
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            payload = obj.get("payload", "")
            if not isinstance(payload, str):
                continue
            parts = payload.split("|")
            hns = next((p for p in parts if p.startswith("hns_")), "")
            if not hns:
                continue
            if "|P6|" not in payload or "MEASURED:seal-verified" not in payload:
                continue
            receipts[hns] = {
                "receipt_id": obj.get("id", ""),
                "receipt_sha256": obj.get("sha256", ""),
                "chain_parent": obj.get("chain_parent", ""),
                "lamport_seq": obj.get("lamport_seq", ""),
            }
    except OSError:
        pass
    return receipts


def sealed_task_targets(control_db: pathlib.Path) -> dict[str, dict]:
    """Map sealed hns_id -> target path + result sha from the control DB."""
    if not control_db.is_file():
        return {}
    out: dict[str, dict] = {}
    try:
        uri = f"file:{control_db}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                "SELECT h.hns_id AS hns_id, t.target_path AS target_path, "
                "t.result_sha256 AS result_sha256, MAX(t.updated_ns) AS updated_ns "
                "FROM harness_native_session h JOIN tasks t ON h.task_id = t.task_id "
                "WHERE h.status = 'SEALED' AND t.status = 'SEALED' "
                "AND t.target_path != '' AND t.result_sha256 != '' "
                "GROUP BY h.hns_id, t.target_path, t.result_sha256 "
                "ORDER BY updated_ns ASC"
            ).fetchall()
        finally:
            conn.close()
        for row in rows:
            out[row["hns_id"]] = {
                "target_path": row["target_path"],
                "result_sha256": row["result_sha256"],
                "updated_ns": row["updated_ns"],
            }
    except sqlite3.Error:
        return {}
    return out


def load_state(path: pathlib.Path) -> dict:
    if not path.is_file():
        return {"processed": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("processed"), dict):
            return data
    except Exception:
        pass
    return {"processed": {}}


def save_state(path: pathlib.Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def relative_target(repo: pathlib.Path, target: str) -> tuple[pathlib.Path, str]:
    p = pathlib.Path(target)
    if p.is_absolute():
        abs_p = p.resolve()
        try:
            rel = abs_p.relative_to(repo.resolve())
        except ValueError:
            rel = None
        return abs_p, (rel.as_posix() if rel is not None else "")
    return (repo / p).resolve(), pathlib.Path(target).as_posix()


def process_once(args: argparse.Namespace, state: dict, log_path: pathlib.Path | None) -> bool:
    """Process newly sealed cycles. Returns True if any new work was handled."""
    repo = pathlib.Path(args.repo).resolve()
    receipts = read_p6_receipts(pathlib.Path(args.p6_ledger))
    targets = sealed_task_targets(pathlib.Path(args.control_db))
    handled_new = False
    for hns, info in sorted(targets.items(), key=lambda kv: kv[1].get("updated_ns", 0)):
        if hns in state["processed"]:
            continue
        receipt = receipts.get(hns)
        if receipt is None:
            # The P6 ledger is the judge receipt: without it this supervisor
            # refuses to commit, and will check again on the next poll.
            continue
        handled_new = True
        abs_target, rel_target = relative_target(repo, info["target_path"])
        record = {
            "ts": utc_now(),
            "hns_id": hns,
            "repo": str(repo),
            "target_path": rel_target or info["target_path"],
            "result_sha256": info["result_sha256"],
            "p6_receipt_id": receipt["receipt_id"],
            "p6_receipt_sha256": receipt["receipt_sha256"],
        }
        if not abs_target.is_file():
            record["status"] = "NODATA:target-missing"
            append_log(log_path, record)
            state["processed"][hns] = record
            continue
        actual = sha256_file(abs_target)
        if actual != info["result_sha256"]:
            record["status"] = "NODATA:target-sha-mismatch"
            record["actual_sha256"] = actual
            append_log(log_path, record)
            # Do not mark processed when the file changed after sealing: it
            # must never be committed as this sealed receipt's artifact.
            continue
        if not rel_target:
            record["status"] = "NODATA:target-outside-repo"
            append_log(log_path, record)
            state["processed"][hns] = record
            continue
        status = run(["git", "-C", str(repo), "status", "--porcelain", "--", rel_target])
        if status.returncode != 0:
            record["status"] = "NODATA:git-status-failed"
            record["detail"] = status.stderr.strip()[:300]
            append_log(log_path, record)
            continue
        if not status.stdout.strip():
            record["status"] = "noop:target-already-clean"
            append_log(log_path, record)
            state["processed"][hns] = record
            continue
        message = (
            f"self-evolution: sealed {hns} ({rel_target})\n\n"
            f"Sealed-Cycle: {hns}\n"
            f"Sealed-Receipt: {receipt['receipt_id']}\n"
            f"Sealed-Receipt-Sha256: {receipt['receipt_sha256']}\n"
            f"Result-Sha256: {info['result_sha256']}\n"
            f"P6-Ledger: {args.p6_ledger}\n"
        )
        committed = run(
            ["git", "-C", str(repo), "commit", "--only", "-m", message, "--", rel_target]
        )
        if committed.returncode != 0:
            record["status"] = "NODATA:git-commit-failed"
            record["detail"] = (committed.stderr or committed.stdout).strip()[:500]
            append_log(log_path, record)
            continue
        head = run(["git", "-C", str(repo), "rev-parse", "HEAD"])
        commit_sha = head.stdout.strip() if head.returncode == 0 else ""
        record["status"] = "committed"
        record["commit_sha"] = commit_sha
        append_log(log_path, record)
        state["processed"][hns] = record
        save_state(pathlib.Path(args.state), state)
    return handled_new


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--control-db", required=True)
    ap.add_argument("--p6-ledger", required=True)
    ap.add_argument("--state", required=True)
    ap.add_argument("--log", default="")
    ap.add_argument("--poll", type=float, default=2.0)
    ap.add_argument("--watch-pid", type=int, default=0)
    ap.add_argument("--once", action="store_true")
    args = ap.parse_args()

    state_path = pathlib.Path(args.state)
    state_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = state_path.with_suffix(state_path.suffix + ".lock")
    lock_fd = lock_path.open("w")
    try:
        fcntl.flock(lock_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return 0

    log_path = pathlib.Path(args.log) if args.log else None
    state = load_state(state_path)
    while True:
        if args.watch_pid and not os.path.exists(f"/proc/{args.watch_pid}"):
            return 0
        try:
            process_once(args, state, log_path)
            save_state(state_path, state)
        except Exception as exc:  # never crash the supervisor loop
            append_log(log_path, {"ts": utc_now(), "status": "NODATA:supervisor-exception",
                                  "error": repr(exc)})
        if args.once:
            return 0
        time.sleep(max(0.2, args.poll))


if __name__ == "__main__":
    sys.exit(main())
