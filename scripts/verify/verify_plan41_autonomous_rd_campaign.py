#!/usr/bin/env python3
"""Independent verifier for Plan 41 long-horizon autonomous R&D campaigns.

Standard library only. It re-derives every load-bearing fact from the owned
repository corpus and the persisted artifacts instead of trusting the C++
producer's summary:

  * spec_sha256 / corpus snapshot seal / state seal / artifact payload seals
    (canonical JSON = sort_keys=True, separators=(',',':'), ensure_ascii=True);
  * corpus file hashes, byte sizes, line counts, #pragma once and symbol
    presence are recomputed from the repo files; drift fails closed;
  * every trial receipt and every claimed on/off outcome is recomputed from
    the snapshot facts; delayed OFF recall must fail, in-window OFF must pass,
    null-control arms must be identical;
  * the LongHorizonLedger SHA-256 hash chain is recomputed byte-for-byte from
    the documented length-prefixed epoch canonicalization (including parent
    links, budget bounds, prune tombstones);
  * Wilson rates, lift_pp, per-family summaries, discordant counts, sequential
    e-value (p1_alt=0.72, cap 1e12) and the verdict are recomputed with the
    pre-registered rule and compared with each verifier artifact;
  * every cycle artifact is sealed and its export manifest covers the four
    cycle artifacts with matching content digests and OperatorOwned rights.

Exit codes: 0 verified, 3 verification failure, 4 invocation/IO error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import sys
from pathlib import Path

CANON = dict(sort_keys=True, separators=(",", ":"), ensure_ascii=True)
DOMAIN = b"cyber.horizon.epoch.v1"
LEDGER_FIELDS = [
    "epoch_index", "epoch_id", "branch_id", "parent_sha256", "kv_prefix_hash",
    "verified_invariants", "falsified_dead_ends", "open_obligations",
    "active_hypotheses", "tokens_spent", "tokens_budget", "pruned",
    "prune_reason", "receipt_sha256",
]


def canonical(obj) -> str:
    return json.dumps(obj, **CANON)


def sha_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_obj(obj) -> str:
    return sha_text(canonical(obj))


def without(obj: dict, key: str) -> dict:
    return {k: v for k, v in obj.items() if k != key}


class Verifier:
    def __init__(self, campaign_dir: Path, repo_root: Path):
        self.dir = campaign_dir
        self.repo = repo_root
        self.checks = 0
        self.errors: list[str] = []
        self.summary: dict = {}

    def check(self, cond: bool, label: str) -> bool:
        self.checks += 1
        if not cond:
            self.errors.append(label)
            print(f"FAIL: {label}")
        return cond

    def load_json(self, rel: str) -> dict:
        p = self.dir / rel
        try:
            obj = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            self.check(False, f"read {rel}: {exc}")
            return {}
        self.check(isinstance(obj, dict), f"{rel} is an object")
        field = "spec_sha256" if rel.endswith("spec.json") else "payload_sha256"
        claimed = obj.get(field)
        actual = sha_obj(without(obj, field))
        self.check(claimed == actual, f"{rel} {field} matches ({claimed} != {actual})")
        return obj

    # ------------------------------------------------------------- ledger
    @staticmethod
    def _lp(out: bytearray, data: bytes) -> None:
        out += struct.pack(">Q", len(data))
        out += data

    @staticmethod
    def _u64(out: bytearray, n: int) -> None:
        out += struct.pack(">Q", n)

    def ledger_epoch_hash(self, ep: dict) -> str:
        out = bytearray()
        self._lp(out, DOMAIN)
        self._u64(out, int(ep["epoch_index"]))
        for key in ("epoch_id", "branch_id", "parent_sha256", "kv_prefix_hash"):
            self._lp(out, str(ep[key]).encode("utf-8"))
        for key in ("verified_invariants", "falsified_dead_ends",
                    "open_obligations", "active_hypotheses"):
            arr = ep[key]
            self._u64(out, len(arr))
            for item in arr:
                self._lp(out, str(item).encode("utf-8"))
        self._u64(out, int(ep["tokens_spent"]))
        self._u64(out, int(ep["tokens_budget"]))
        out.append(1 if ep["pruned"] else 0)
        self._lp(out, str(ep["prune_reason"]).encode("utf-8"))
        return hashlib.sha256(bytes(out)).hexdigest()

    def verify_ledger(self) -> tuple[list[dict], str | None]:
        p = self.dir / "ledger.jsonl"
        try:
            lines = [ln for ln in p.read_text(encoding="utf-8").splitlines() if ln]
        except OSError as exc:
            self.check(False, f"read ledger.jsonl: {exc}")
            return [], None
        epochs: list[dict] = []
        seen_ids: set[str] = set()
        seen_receipts: set[str] = set()
        last_by_branch: dict[str, str] = {}
        pruned: set[str] = set()
        ok = True
        for i, line in enumerate(lines):
            try:
                ep = json.loads(line)
            except json.JSONDecodeError as exc:
                ok = self.check(False, f"ledger line {i} malformed: {exc}")
                break
            if not self.check(isinstance(ep, dict) and list(ep.keys()) == LEDGER_FIELDS,
                              f"ledger line {i} exact field set/order"):
                ok = False
            if not self.check(ep.get("epoch_index") == i, f"ledger epoch_index {i}"):
                ok = False
            eid = ep.get("epoch_id", "")
            branch = ep.get("branch_id", "")
            if not self.check(bool(eid) and bool(branch), f"ledger ids non-empty {i}"):
                ok = False
            if not self.check(eid not in seen_ids, f"ledger unique epoch_id {i}"):
                ok = False
            seen_ids.add(eid)
            if not self.check(branch not in pruned, f"ledger no commit after prune {i}"):
                ok = False
            if ep.get("tokens_budget", 0) > 0:
                if not self.check(ep.get("tokens_spent", 0) <= ep["tokens_budget"],
                                  f"ledger budget bound {i}"):
                    ok = False
            if branch in last_by_branch:
                if not self.check(ep.get("parent_sha256") == last_by_branch[branch],
                                  f"ledger parent link {i}"):
                    ok = False
            else:
                parent = ep.get("parent_sha256")
                if not self.check(parent == "GENESIS" or parent in seen_receipts,
                                  f"ledger root/fork parent {i}"):
                    ok = False
            expected = self.ledger_epoch_hash(ep)
            if not self.check(ep.get("receipt_sha256") == expected,
                              f"ledger receipt_sha256 {i} mismatch"):
                ok = False
                print(f"  expected={expected} claimed={ep.get('receipt_sha256')}")
            seen_receipts.add(ep.get("receipt_sha256", ""))
            last_by_branch[branch] = ep.get("receipt_sha256", "")
            if ep.get("pruned"):
                pruned.add(branch)
            epochs.append(ep)
        self.summary["ledger_epochs"] = len(epochs)
        self.summary["ledger_tip"] = epochs[-1]["receipt_sha256"] if epochs else "GENESIS"
        return epochs if ok else [], (epochs[-1]["receipt_sha256"] if epochs else "GENESIS")

    @staticmethod
    def ledger_line(ep: dict) -> str:
        # C++ LongHorizonLedger::to_jsonl emits fields in LEDGER_FIELDS order,
        # compact separators and ASCII escapes (not sorted keys).
        ordered = {k: ep[k] for k in LEDGER_FIELDS}
        return json.dumps(ordered, separators=(",", ":"), ensure_ascii=True)

    # ------------------------------------------------------------- corpus
    def verify_corpus(self, spec: dict) -> tuple[dict, bool]:
        snap = self.load_json("corpus_snapshot.json")
        if not snap:
            return {}, False
        self.check(snap.get("schema") == "cyber.plan41.autonomous_rd_corpus_snapshot.v1",
                   "corpus schema")
        self.check(spec.get("corpus_snapshot_sha256") == snap.get("payload_sha256"),
                   "spec binds corpus snapshot sha")
        symbols = snap.get("symbols", [])
        self.check(symbols == spec.get("symbols"), "snapshot symbols match spec")
        files = snap.get("files", [])
        paths = [f.get("path") for f in files]
        self.check(paths == spec.get("corpus_paths"), "snapshot paths match spec order")
        ok = True
        index: dict[str, dict] = {}
        for f in files:
            rel = f.get("path", "")
            p = self.repo / rel
            try:
                data = p.read_bytes()
            except OSError as exc:
                ok = self.check(False, f"corpus file readable {rel}: {exc}") and ok
                continue
            actual_sha = sha_bytes(data)
            if not self.check(f.get("sha256") == actual_sha, f"corpus sha {rel}"):
                ok = False
            if not self.check(f.get("bytes") == len(data), f"corpus bytes {rel}"):
                ok = False
            if not self.check(f.get("lines") == data.count(b"\n"), f"corpus lines {rel}"):
                ok = False
            if not self.check(f.get("pragma_once") == (b"#pragma once" in data),
                              f"corpus pragma_once {rel}"):
                ok = False
            present = [s for s in symbols if s.encode("utf-8") in data]
            if not self.check(f.get("symbols_present") == present,
                              f"corpus symbols_present {rel}"):
                ok = False
            index[rel] = f
        self.summary["corpus_files"] = len(files)
        return {"files": index, "symbols": symbols}, ok

    @staticmethod
    def expected_fact(corpus: dict, family: str, key: str) -> str | None:
        files = corpus["files"]
        if family == "file_hash" and key.startswith("sha256:"):
            f = files.get(key[len("sha256:"):])
            return f["sha256"] if f else None
        if family == "line_count" and key.startswith("lines:"):
            f = files.get(key[len("lines:"):])
            return str(f["lines"]) if f else None
        if family == "byte_size" and key.startswith("bytes:"):
            f = files.get(key[len("bytes:"):])
            return str(f["bytes"]) if f else None
        if family == "pragma_once" and key.startswith("pragma_once:"):
            f = files.get(key[len("pragma_once:"):])
            return ("yes" if f["pragma_once"] else "no") if f else None
        if family == "symbol_presence" and key.startswith("symbol:"):
            body = key[len("symbol:"):]
            at = body.rfind(":")
            if at <= 0:
                return None
            path, sym = body[:at], body[at + 1:]
            f = files.get(path)
            if not f:
                return None
            return "present" if sym in f["symbols_present"] else "absent"
        return None

    # ------------------------------------------------------------- trials
    def verify_trials(self, corpus: dict, spec: dict, state: dict,
                      cycle_planners: dict[int, dict]) -> tuple[list[dict], bool]:
        p = self.dir / "trials.jsonl"
        try:
            raw = p.read_bytes()
        except OSError as exc:
            self.check(False, f"read trials.jsonl: {exc}")
            return [], False
        self.check(sha_bytes(raw) == state.get("trials_sha256"), "trials file sha matches state")
        trials = []
        ok = True
        for i, line in enumerate(raw.decode("utf-8").splitlines()):
            if not line:
                continue
            try:
                t = json.loads(line)
            except json.JSONDecodeError as exc:
                ok = self.check(False, f"trial {i} malformed: {exc}") and ok
                break
            expected_sha = sha_obj(without(t, "receipt_sha256"))
            if not self.check(t.get("receipt_sha256") == expected_sha,
                              f"trial {i} receipt_sha256"):
                ok = False
            exp = self.expected_fact(corpus, t.get("family", ""), t.get("key", ""))
            if not self.check(exp is not None and t.get("expected_value") == exp,
                              f"trial {i} expected fact recomputed"):
                ok = False
            delayed = (int(t["queried_at"]) - int(t["introduced_at"])) > int(spec["context_window"])
            if not self.check(bool(t.get("delayed")) == delayed, f"trial {i} delayed flag"):
                ok = False
            if not self.check(t.get("on_answer") == exp and t.get("on_pass") is True,
                              f"trial {i} on arm answer/pass"):
                ok = False
            cycle = i // int(spec["trials_per_cycle"]) + 1
            null_control = bool(cycle_planners.get(cycle, {}).get("null_control", False))
            if null_control:
                if not self.check(t.get("off_answer") == t.get("on_answer") and
                                  t.get("off_pass") == t.get("on_pass"),
                                  f"trial {i} null-control arms identical"):
                    ok = False
            elif delayed:
                if not self.check(t.get("off_answer") == "" and t.get("off_pass") is False,
                                  f"trial {i} delayed OFF evicted"):
                    ok = False
            else:
                if not self.check(t.get("off_answer") == exp and t.get("off_pass") is True,
                                  f"trial {i} in-window OFF retained"):
                    ok = False
            if not self.check(t.get("truncated") is False, f"trial {i} not truncated"):
                ok = False
            trials.append(t)
        self.check(len(trials) == state.get("trials_count"), "trials count matches state")
        self.summary["trials"] = len(trials)
        return trials if ok else [], ok

    # ----------------------------------------------------------- metrics
    @staticmethod
    def wilson_ci_95(k: int, n: int) -> tuple[float, float, float]:
        if n == 0:
            return 0.0, 0.0, 0.0
        z = 1.959963984540054
        p = k / n
        z2 = z * z
        denom = 1.0 + z2 / n
        center = (p + z2 / (2.0 * n)) / denom
        rad = (p * (1.0 - p) + z2 / (4.0 * n)) / n
        half = (z / denom) * math.sqrt(max(0.0, rad))
        return p, max(0.0, min(1.0, center - half)), max(0.0, min(1.0, center + half))

    @staticmethod
    def e_value(trials: list[dict]) -> float:
        p1 = 0.72
        log_win = math.log(p1 / 0.5)
        log_loss = math.log((1.0 - p1) / 0.5)
        max_log_e = math.log(1.0e12)
        log_e = 0.0
        for t in trials:
            if t["on_pass"] and not t["off_pass"]:
                log_e += log_win
            elif not t["on_pass"] and t["off_pass"]:
                log_e += log_loss
        if log_e >= max_log_e:
            return 1.0e12
        if log_e <= -700.0:
            return 0.0
        return math.exp(log_e)

    def recompute_report(self, spec: dict, trials: list[dict]) -> dict:
        n = len(trials)
        on = sum(1 for t in trials if t["on_pass"])
        off = sum(1 for t in trials if t["off_pass"])
        wins = sum(1 for t in trials if t["on_pass"] and not t["off_pass"])
        losses = sum(1 for t in trials if not t["on_pass"] and t["off_pass"])
        on_rate = on / n if n else 0.0
        off_rate = off / n if n else 0.0
        lift = (on_rate - off_rate) * 100.0
        fam: dict[str, list[int]] = {}
        for t in trials:
            fam.setdefault(t["family"], [0, 0, 0])
            f = fam[t["family"]]
            f[0] += 1
            f[1] += 1 if t["on_pass"] else 0
            f[2] += 1 if t["off_pass"] else 0
        min_lift = float(spec["min_lift_pp"])
        kill_pp = float(spec["kill_line_pp"])
        alpha_e = float(spec["alpha_e_threshold"])
        min_trials = int(spec["min_trials"])
        max_trunc = int(spec["max_truncated"])
        e = self.e_value(trials)
        e_passed = e >= alpha_e
        rows = []
        vetoed = []
        for name in sorted(fam):
            fn, fon, foff = fam[name]
            delta = (fon - foff) / fn * 100.0
            regressed = fn >= 4 and delta < kill_pp
            if regressed:
                vetoed.append(name)
            rows.append({"family": name, "n": fn, "on_pass": fon, "off_pass": foff,
                         "delta_pp": delta, "regressed_below_kill_line": regressed})
        n_trunc = sum(1 for t in trials if t["truncated"])
        if n == 0:
            verdict, reason = "NODATA_UNMEASURED", "NODATA:empty-trials"
        elif n_trunc > max_trunc:
            verdict, reason = "NODATA_UNMEASURED", "NODATA:truncation-budget-exceeded"
        elif not (math.isfinite(min_lift) and math.isfinite(kill_pp) and
                  math.isfinite(alpha_e) and alpha_e > 0):
            verdict, reason = "NODATA_UNMEASURED", "NODATA:invalid-hypothesis-thresholds"
        elif n >= min_trials and (lift <= 0.0 or (vetoed and lift < min_lift)):
            verdict = "KILL_AND_RETIRE"
            reason = ("non-positive lift after min_trials" if lift <= 0.0
                      else "per-family regression veto with lift below min_lift_pp")
        elif n >= min_trials and lift >= min_lift and not vetoed and e_passed:
            verdict = "PROMOTE"
            reason = "lift, zero family vetoes, and sequential e-value threshold satisfied"
        else:
            verdict = "HOLD_NEED_DATA"
            if n < min_trials:
                reason = "insufficient trials for decision"
            elif vetoed:
                reason = "promotion blocked by per-family regression veto: " + vetoed[0]
            elif lift < min_lift:
                reason = "observed lift below pre-registered min_lift_pp"
            elif not e_passed:
                reason = "sequential e-value below alpha_e_threshold"
            else:
                reason = "awaiting additional evidence"
        return {"n": n, "on_rate": on_rate, "off_rate": off_rate, "lift_pp": lift,
                "e_value": e, "e_passed": e_passed, "wins": wins, "losses": losses,
                "families": rows, "vetoed": vetoed, "verdict": verdict,
                "reason": reason, "n_truncated": n_trunc}

    @staticmethod
    def plan41_verdict(raw: str) -> str:
        return {"PROMOTE": "ADOPT", "KILL_AND_RETIRE": "RETIRE_KILL",
                "HOLD_NEED_DATA": "CONTINUE", "NODATA_UNMEASURED": "NODATA:insufficient-data",
                "INVALID_DESIGN": "INVALID_DESIGN"}.get(raw, "NODATA:insufficient-data")

    def verify_export_manifest(self, rel: str, cycle: int, campaign_id: str,
                               spec_sha: str) -> bool:
        p = self.dir / rel
        try:
            text = p.read_text(encoding="utf-8").strip()
            man = json.loads(text)
        except Exception as exc:  # noqa: BLE001
            return self.check(False, f"{rel} readable: {exc}")
        ok = True
        marker = ',"manifest_sha256":"'
        at = text.rfind(marker)
        if not self.check(at > 0 and text.endswith("}"), f"{rel} manifest marker"):
            ok = False
        else:
            claimed = text[at + len(marker):-2]
            payload = text[:at] + "}"
            if not self.check(sha_text(payload) == claimed, f"{rel} manifest sha"):
                ok = False
        ok = self.check(man.get("schema") == "cyber.export_rights_manifest.v1" and
                        man.get("counts", {}).get("admitted") == 4 and
                        man.get("counts", {}).get("refused_rights") == 0 and
                        man.get("counts", {}).get("refused_secret") == 0 and
                        man.get("counts", {}).get("refused_provenance") == 0,
                        f"{rel} manifest counts/state") and ok
        entries = man.get("entries", [])
        ok = self.check(len(entries) == 4, f"{rel} four entries") and ok
        by_name = {}
        for e in entries:
            mid = e.get("material_id", "")
            name = mid.rsplit(":", 1)[-1]
            by_name[name] = e
            art_rel = f"cycles/cycle-{cycle:02d}/{name}"
            try:
                actual = sha_bytes((self.dir / art_rel).read_bytes())
            except OSError:
                actual = ""
            ok = self.check(e.get("content_sha256") == actual,
                            f"{rel} content sha {name}") and ok
            ok = self.check(e.get("provenance_sha256") == spec_sha,
                            f"{rel} provenance sha {name}") and ok
            ok = self.check(e.get("rights") == "OperatorOwned",
                            f"{rel} rights {name}") and ok
            ok = self.check(e.get("state") == "ADMIT:OperatorOwned",
                            f"{rel} state {name}") and ok
        for name in ("planner.json", "executor.json", "verifier.json", "memory.json"):
            ok = self.check(name in by_name, f"{rel} covers {name}") and ok
        return ok

    # ------------------------------------------------------------- main
    def verify(self, expect_status: str | None, expect_null: bool | None,
               compare_dir: Path | None) -> bool:
        spec = self.load_json("spec.json")
        if not spec:
            return False
        self.check(spec.get("schema") == "cyber.plan41.autonomous_rd_experiment_spec.v1",
                   "spec schema")
        self.check(spec.get("spec_sha256") ==
                   sha_obj(without(spec, "spec_sha256")),
                   "spec_sha256 recomputed")
        self.check(spec.get("matched_control_id") != spec.get("knob_name"),
                   "matched control differs from treatment")
        self.check(bool(spec.get("matched_control_id")) and
                   bool(spec.get("hypothesis_id")) and bool(spec.get("campaign_id")),
                   "spec identity fields")

        corpus, corpus_ok = self.verify_corpus(spec)
        if not corpus_ok:
            return False

        state = self.load_json("state.json")
        if not state:
            return False
        self.check(state.get("schema") == "cyber.plan41.autonomous_rd_state.v1",
                   "state schema")
        self.check(state.get("campaign_id") == spec.get("campaign_id") and
                   state.get("spec_sha256") == spec.get("spec_sha256"),
                   "state binds spec identity")
        self.check(state.get("tokens_budget") == spec.get("token_budget"),
                   "state budget matches spec")
        self.check(state.get("tokens_spent", 0) <= state.get("tokens_budget", 0),
                   "state tokens within budget")

        epochs, _ = self.verify_ledger()
        if epochs:
            self.check(state.get("ledger_epochs") == len(epochs),
                       "state ledger_epochs matches chain")
            self.check(state.get("ledger_tip_sha256") == epochs[-1]["receipt_sha256"],
                       "state ledger tip matches chain")

        # Planner artifacts first, needed for null_control interpretation.
        max_rounds = int(spec["max_horizon_rounds"])
        cycle_planners: dict[int, dict] = {}
        cycle_dirs: dict[int, Path] = {}
        for c in range(1, max_rounds + 1):
            cdir = self.dir / "cycles" / f"cycle-{c:02d}"
            if not cdir.exists():
                continue
            planner = self.load_json(f"cycles/cycle-{c:02d}/planner.json")
            cycle_planners[c] = planner
            cycle_dirs[c] = cdir
            self.check(planner.get("cycle") == c, f"cycle {c} planner cycle")
            self.check(planner.get("spec_sha256") == spec.get("spec_sha256"),
                       f"cycle {c} planner spec sha")
            pre_tip = "GENESIS" if c == 1 else epochs[c - 2]["receipt_sha256"]
            self.check(planner.get("ledger_pre_epochs") == c - 1,
                       f"cycle {c} planner pre epochs")
            self.check(planner.get("ledger_pre_tip_sha256") == pre_tip,
                       f"cycle {c} planner pre tip")
        completed = int(state.get("cycles_completed", 0))
        self.check(completed >= 1, "at least one cycle completed")
        self.check(len(cycle_planners) == completed,
                   f"cycle dirs present for {completed} completed cycles")
        if expect_null is not None:
            for c, pl in cycle_planners.items():
                self.check(bool(pl.get("null_control")) == expect_null,
                           f"cycle {c} null_control matches expectation")
        null_control = bool(cycle_planners.get(1, {}).get("null_control", False))

        trials, trials_ok = self.verify_trials(corpus, spec, state, cycle_planners)
        if not trials_ok:
            return False

        per_cycle = int(spec["trials_per_cycle"])
        cumulative: list[dict] = []
        last_verifier: dict = {}
        for c in range(1, completed + 1):
            cdir = cycle_dirs[c]
            planner = cycle_planners[c]
            executor = self.load_json(f"cycles/cycle-{c:02d}/executor.json")
            verifier = self.load_json(f"cycles/cycle-{c:02d}/verifier.json")
            memory = self.load_json(f"cycles/cycle-{c:02d}/memory.json")
            last_verifier = verifier
            start = (c - 1) * per_cycle
            end = start + per_cycle
            batch = trials[start:end]
            self.check(len(batch) == per_cycle, f"cycle {c} batch size")
            self.check(planner.get("planned_task_ids") == [t["task_id"] for t in batch],
                       f"cycle {c} planned tasks match trials")
            self.check(executor.get("cycle") == c and executor.get("cycle_trials") == len(batch),
                       f"cycle {c} executor counts")
            self.check(executor.get("trials") == batch, f"cycle {c} executor trials match")
            self.check(executor.get("cycle_tokens") == sum(int(t["tokens"]) for t in batch),
                       f"cycle {c} executor tokens")
            cumulative.extend(batch)
            report = self.recompute_report(spec, cumulative)
            self.check(verifier.get("schema") == "cyber.plan41.autonomous_rd.verifier.v1",
                       f"cycle {c} verifier schema")
            self.check(verifier.get("cycle") == c and verifier.get("status") == "PASS",
                       f"cycle {c} verifier status")
            self.check(verifier.get("producer_plane") != verifier.get("judge_plane") and
                       verifier.get("producer_judge_ok") is True and
                       verifier.get("producer_judge_reason") == "PASS:producer!=judge",
                       f"cycle {c} producer!=judge")
            self.check(verifier.get("self_judge_probe_reason") == "RED:producer-is-judge",
                       f"cycle {c} self-judge probe rejected")
            self.check(verifier.get("raw_verdict") == report["verdict"],
                       f"cycle {c} verdict recomputed {verifier.get('raw_verdict')} vs {report['verdict']}")
            self.check(verifier.get("plan41_verdict") == self.plan41_verdict(report["verdict"]),
                       f"cycle {c} plan41 verdict mapping")
            self.check(verifier.get("reason") == report["reason"],
                       f"cycle {c} reason recomputed")
            self.check(verifier.get("n_cycle_trials") == len(batch) and
                       verifier.get("n_total_trials") == report["n"],
                       f"cycle {c} trial counts")
            self.check(verifier.get("min_trials") == int(spec["min_trials"]),
                       f"cycle {c} min_trials")
            self.check(abs(float(verifier["on_rate"]) - report["on_rate"]) < 1e-5,
                       f"cycle {c} on_rate recomputed")
            self.check(abs(float(verifier["off_rate"]) - report["off_rate"]) < 1e-5,
                       f"cycle {c} off_rate recomputed")
            self.check(abs(float(verifier["lift_pp"]) - report["lift_pp"]) < 1e-4,
                       f"cycle {c} lift_pp recomputed")
            ev_claimed = float(verifier["e_value"])
            ev_ref = report["e_value"]
            self.check(abs(ev_claimed - ev_ref) <= max(1e-3, 1e-6 * abs(ev_ref)),
                       f"cycle {c} e_value recomputed {ev_claimed} vs {ev_ref}")
            self.check(verifier.get("e_value_passed") == report["e_passed"],
                       f"cycle {c} e_value_passed")
            self.check(verifier.get("discordant_wins") == report["wins"] and
                       verifier.get("discordant_losses") == report["losses"],
                       f"cycle {c} discordant counts")
            self.check(verifier.get("n_truncated") == report["n_truncated"] and
                       verifier.get("n_invalid_sha") == 0,
                       f"cycle {c} truncation/invalid counts")
            self.check(verifier.get("ledger_pre_epochs") == c - 1,
                       f"cycle {c} verifier ledger_pre_epochs")
            pre_tip = "GENESIS" if c == 1 else epochs[c - 2]["receipt_sha256"]
            self.check(verifier.get("ledger_pre_tip_sha256") == pre_tip,
                       f"cycle {c} verifier ledger_pre_tip")
            fams = verifier.get("families", [])
            self.check(len(fams) == len(report["families"]),
                       f"cycle {c} family count")
            for fc, fr in zip(fams, report["families"]):
                self.check(fc.get("family") == fr["family"] and fc.get("n") == fr["n"] and
                           fc.get("on_pass") == fr["on_pass"] and
                           fc.get("off_pass") == fr["off_pass"] and
                           fc.get("regressed_below_kill_line") == fr["regressed_below_kill_line"] and
                           abs(float(fc["delta_pp"]) - fr["delta_pp"]) < 1e-4,
                           f"cycle {c} family {fr['family']} recomputed")
            checks = verifier.get("checks", [])
            self.check(len(checks) == 4 and all(str(x).startswith("PASS:") for x in checks),
                       f"cycle {c} verifier checks all PASS")

            # Memory artifact cross-checks.
            self.check(memory.get("schema") == "cyber.plan41.autonomous_rd.memory.v1",
                       f"cycle {c} memory schema")
            self.check(memory.get("cycle") == c, f"cycle {c} memory cycle")
            expected_epoch_id = f"{spec['campaign_id']}:cycle-{c}"
            self.check(memory.get("epoch_id") == expected_epoch_id,
                       f"cycle {c} memory epoch id")
            if c <= len(epochs):
                epoch = epochs[c - 1]
                self.check(epoch["epoch_id"] == expected_epoch_id,
                           f"cycle {c} ledger epoch id")
                self.check(memory.get("epoch_receipt_sha256") == epoch["receipt_sha256"],
                           f"cycle {c} memory epoch receipt")
                self.check(epoch["kv_prefix_hash"] == verifier.get("payload_sha256"),
                           f"cycle {c} ledger kv_prefix binds verifier")
                invs = epoch["verified_invariants"]
                self.check(f"cycle:{c}:verifier=PASS" in invs,
                           f"cycle {c} ledger verifier invariant")
                self.check(f"cycle:{c}:verdict={report['verdict']}" in invs,
                           f"cycle {c} ledger verdict invariant")
                self.check("campaign:producer!=judge" in invs,
                           f"cycle {c} ledger producer!=judge invariant")
                for t in batch:
                    self.check(f"fact:{t['key']}={t['expected_value']}" in invs,
                               f"cycle {c} ledger fact invariant {t['task_id']}")
                if report["verdict"] == "KILL_AND_RETIRE":
                    self.check(any("no-lift" in d for d in epoch["falsified_dead_ends"]),
                               f"cycle {c} ledger dead end")
                if report["verdict"] == "PROMOTE":
                    self.check(any("adopted" in i for i in invs),
                               f"cycle {c} ledger adopted invariant")
                if report["verdict"] == "HOLD_NEED_DATA":
                    self.check(any("gather-evidence" in o for o in epoch["open_obligations"]),
                               f"cycle {c} ledger open obligation")
                    self.check(any("awaiting-evidence" in h for h in epoch["active_hypotheses"]),
                               f"cycle {c} ledger active hypothesis")
                self.check(epoch["tokens_spent"] == memory.get("tokens_spent") and
                           epoch["tokens_budget"] == spec["token_budget"],
                           f"cycle {c} ledger tokens")
                ledger_epochs_at_c = int(memory.get("ledger_epochs", 0))
                self.check(ledger_epochs_at_c >= c and
                           memory.get("ledger_tip_sha256") == epochs[ledger_epochs_at_c - 1]["receipt_sha256"],
                           f"cycle {c} memory tip")
                prefix = "".join(self.ledger_line(e) + "\n" for e in epochs[:ledger_epochs_at_c])
                self.check(sha_text(prefix) == memory.get("ledger_file_sha256"),
                           f"cycle {c} memory ledger file sha")
            self.check(memory.get("tokens_budget") == spec["token_budget"],
                       f"cycle {c} memory budget")
            self.check(memory.get("cycle") == c and
                       memory.get("branch_pruned") == (report["verdict"] == "KILL_AND_RETIRE"),
                       f"cycle {c} memory branch_pruned")
            self.verify_export_manifest(
                f"cycles/cycle-{c:02d}/export_manifest.json", c,
                spec["campaign_id"], spec["spec_sha256"])

        # Result/state cross-check.
        result = self.load_json("result.json")
        self.check(result.get("schema") == "cyber.plan41.autonomous_rd.result.v1",
                   "result schema")
        self.check(result.get("campaign_id") == spec.get("campaign_id") and
                   result.get("spec_sha256") == spec.get("spec_sha256"),
                   "result binds campaign/spec")
        self.check(result.get("status") == state.get("status") and
                   result.get("cycles_completed") == state.get("cycles_completed") and
                   result.get("trials_sha256") == state.get("trials_sha256") and
                   result.get("ledger_tip_sha256") == state.get("ledger_tip_sha256"),
                   "result matches state checkpoint")
        if last_verifier:
            self.check(result.get("verdict") == last_verifier.get("raw_verdict") and
                       result.get("plan41_verdict") == last_verifier.get("plan41_verdict"),
                       "result verdict matches last verifier")
        if expect_status:
            self.check(state.get("status") == expect_status,
                       f"expected status {expect_status}, got {state.get('status')}")
        if expect_null:
            self.check(last_verifier.get("raw_verdict") == "KILL_AND_RETIRE" and
                       state.get("status") == "retired" and state.get("branch_pruned") is True,
                       "null control retired/pruned")
        else:
            self.check(last_verifier.get("raw_verdict") != "PROMOTE" or
                       state.get("status") == "promoted",
                       "promotion only with promoted status")
        if expect_status == "promoted":
            self.check(last_verifier.get("raw_verdict") == "PROMOTE" and
                       last_verifier.get("plan41_verdict") == "ADOPT" and
                       state.get("status") == "promoted",
                       "promoted run ends ADOPT")
        if expect_status == "budget-exhausted":
            self.check(int(state.get("cycles_completed", 0)) < int(spec["max_horizon_rounds"]),
                       "budget-exhausted before max rounds")
            self.check(state.get("last_reason", "").startswith("NODATA:budget-exhausted"),
                       "budget stop typed")

        if compare_dir is not None:
            self.compare_against(compare_dir)

        self.summary.update({
            "campaign_id": spec.get("campaign_id"),
            "status": state.get("status"),
            "cycles_completed": completed,
            "n_trials": len(trials),
            "tokens_spent": state.get("tokens_spent"),
            "tokens_budget": state.get("tokens_budget"),
            "verdict": last_verifier.get("raw_verdict"),
            "plan41_verdict": last_verifier.get("plan41_verdict"),
            "e_value": last_verifier.get("e_value"),
            "lift_pp": last_verifier.get("lift_pp"),
            "ledger_tip": state.get("ledger_tip_sha256"),
            "trials_sha256": state.get("trials_sha256"),
            "checks": self.checks,
            "errors": len(self.errors),
            "ok": len(self.errors) == 0,
        })
        return len(self.errors) == 0

    def compare_against(self, other: Path) -> None:
        rels = ["spec.json", "corpus_snapshot.json", "state.json",
                "ledger.jsonl", "trials.jsonl"]
        rels += sorted(
            str(p.relative_to(other)) for p in other.rglob("*")
            if p.is_file() and p.name != "result.json" and
            ("cycles" in p.parts or p.name in rels))
        seen = set()
        for rel in rels:
            if rel in seen or rel == "result.json":
                continue
            seen.add(rel)
            a = self.dir / rel
            b = other / rel
            if not a.exists() or not b.exists():
                self.check(False, f"compare missing {rel}")
                continue
            same = sha_bytes(a.read_bytes()) == sha_bytes(b.read_bytes())
            self.check(same, f"byte-identical with resumed baseline: {rel}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--campaign-dir", required=True, type=Path)
    ap.add_argument("--repo-root", required=True, type=Path)
    ap.add_argument("--expect-status", default=None)
    ap.add_argument("--expect-null-control", action="store_true")
    ap.add_argument("--compare-dir", type=Path, default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if not args.campaign_dir.is_dir():
        print(f"NODATA:campaign-dir-not-found:{args.campaign_dir}", file=sys.stderr)
        return 4
    v = Verifier(args.campaign_dir, args.repo_root)
    ok = v.verify(args.expect_status,
                  True if args.expect_null_control else None,
                  args.compare_dir)
    if args.json:
        print(json.dumps(v.summary, sort_keys=True))
    else:
        print(("OK:plan41-autonomous-rd-campaign-verified" if ok
               else "RED:plan41-autonomous-rd-campaign-verification-failed"))
        for k in sorted(v.summary):
            print(f"  {k}={v.summary[k]}")
        if v.errors:
            print(f"  errors={len(v.errors)}")
            for e in v.errors[:20]:
                print(f"    - {e}")
    return 0 if ok else 3


if __name__ == "__main__":
    sys.exit(main())
