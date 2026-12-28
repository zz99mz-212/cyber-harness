#!/usr/bin/env python3
"""Independent judge for the Plan 26 bounded training run closure.

Standalone, standard-library-only verifier (separate process; does NOT import
or link the producer's trainer or data-plane code):

  * re-parses the sealed dataset manifest and recomputes manifest_sha256;
  * checks split isolation, rights classes and provenance fields per entry;
  * re-parses the canonical SHA-bound distill and loop-aware checkpoints,
    recomputes the body SHA-256 and the weights SHA-256 from parameters;
  * re-runs forward inference from the exported eval features + checkpoints
    in an independent Python implementation and recomputes CE / accuracy /
    Brier / ECE / macro-F1 and loop fixed-point residual;
  * compares recomputed arm metrics against the producer's run_raw.json;
  * computes paired accuracy deltas, exact McNemar p-values, Holm adjustment
    over the two pre-registered primary controls and 95% paired bootstrap CIs;
  * applies the pre-registered decision rule honestly;
  * tampers copies of a checkpoint and the manifest to prove detection.

Usage:
  python3 scripts/verify/plan26_independent_judge.py --run-dir DIR [--out FILE]
  python3 scripts/verify/plan26_independent_judge.py --verify-receipt FILE

Exit codes: 0 judge PASS / receipt verified, 1 failure/tamper, 2 invocation.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import math
import operator
import random
import re
import sys
from pathlib import Path

try:
    import numpy as _np
except ImportError:  # pragma: no cover - stdlib-only fallback is slow but valid
    _np = None

SCHEMA = "cyber.plan26.independent-judge.v1"
CLASSES = ["cpp", "hpp", "sh", "md"]
C = 4
SESOI = 0.12
BINS = 10
BOOTSTRAP_RESAMPLES = 20000
BOOTSTRAP_SEED = 0x2615

_LIBC = None
_HEX_BUF = None


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def c_hex_double(value: float) -> str:
    """Match the producer's snprintf("%a") canonical hex float exactly."""
    global _LIBC, _HEX_BUF
    if _LIBC is None:
        _LIBC = ctypes.CDLL(None)
        _HEX_BUF = ctypes.create_string_buffer(64)
    _LIBC.snprintf(_HEX_BUF, 64, b"%a", ctypes.c_double(value))
    return _HEX_BUF.value.decode("ascii")


def c_hex_vector(values: list[float]) -> str:
    return " ".join(c_hex_double(v) for v in values)


def parse_hex_vector(text: str) -> list[float]:
    return [float.fromhex(tok) for tok in text.split()] if text.strip() else []


def canonical_receipt_body(obj: dict) -> bytes:
    body = {k: v for k, v in obj.items() if k != "payload_sha256"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def payload_sha256(obj: dict) -> str:
    return sha256_hex(canonical_receipt_body(obj))


def softmax(logits: list[float]) -> list[float]:
    m = max(logits)
    exps = [math.exp(v - m) for v in logits]
    total = sum(exps)
    return [v / total for v in exps]


def metrics_from(preds: list[int], probs: list[list[float]],
                 labels: list[int]) -> dict:
    n = len(labels)
    ce_sum = 0.0
    correct = 0
    brier_sum = 0.0
    bin_count = [0] * BINS
    bin_conf = [0.0] * BINS
    bin_correct = [0.0] * BINS
    for i, y in enumerate(labels):
        p = probs[i]
        ce = -math.log(max(p[y], 1.0e-300))
        ce_sum += ce
        is_correct = preds[i] == y
        if is_correct:
            correct += 1
        brier = 0.0
        for c in range(C):
            diff = p[c] - (1.0 if c == y else 0.0)
            brier += diff * diff
        brier_sum += brier
        conf = max(p)
        b = int(conf * BINS)
        if b >= BINS:
            b = BINS - 1
        bin_count[b] += 1
        bin_conf[b] += conf
        bin_correct[b] += 1.0 if is_correct else 0.0
    inv = 1.0 / n
    ece = 0.0
    for b in range(BINS):
        if bin_count[b] == 0:
            continue
        weight = bin_count[b] * inv
        acc_b = bin_correct[b] / bin_count[b]
        conf_b = bin_conf[b] / bin_count[b]
        ece += weight * abs(acc_b - conf_b)
    f1s = []
    for c in range(C):
        tp = sum(1 for i, y in enumerate(labels) if preds[i] == c and y == c)
        fp = sum(1 for i, y in enumerate(labels) if preds[i] == c and y != c)
        fn = sum(1 for i, y in enumerate(labels) if preds[i] != c and y == c)
        f1s.append(2.0 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0)
    return {
        "status": "OBSERVED",
        "count": n,
        "loss": ce_sum * inv,
        "accuracy": correct * inv,
        "brier": brier_sum * inv,
        "ece": ece,
        "macro_f1": sum(f1s) / C,
    }


# ------------------------------------------------------------------ manifest
def load_manifest(path: Path) -> dict:
    raw = path.read_text(encoding="utf-8")
    marker = ',"manifest_sha256":"'
    pos = raw.rfind(marker)
    if pos < 0 or not raw.endswith('"}'):
        return {"path": str(path), "sha256": sha256_hex(raw), "valid_json": False,
                "seal_ok": False, "reason": "RED:manifest-marker-missing"}
    claim = raw[pos + len(marker): pos + len(marker) + 64]
    body = raw[:pos] + "}"
    seal_ok = re.fullmatch(r"[0-9a-f]{64}", claim) is not None and \
        sha256_hex(body) == claim
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        return {"path": str(path), "sha256": sha256_hex(raw), "valid_json": False,
                "seal_ok": False, "reason": "RED:manifest-json-invalid"}
    entries = obj.get("entries", [])
    train = [e for e in entries if e.get("split") == "train"]
    holdout = [e for e in entries if e.get("split") == "holdout"]
    train_sha = {e["source_sha256"] for e in train}
    holdout_sha = {e["source_sha256"] for e in holdout}
    duplicate_ids = len({e["item_id"] for e in entries}) != len(entries)
    rights_ok = all(
        (e["split"] == "train" and e.get("source_repo_uid") == "cyber-harness"
         and e.get("rights_class") == "OperatorOwned")
        or (e["split"] == "holdout" and e.get("source_repo_uid") == "cyber-llama"
            and e.get("rights_class") == "Permissive" and e.get("licence") == "MIT")
        for e in entries)
    provenance_ok = all(
        re.fullmatch(r"[0-9a-f]{64}", e.get("source_sha256", "")) is not None
        and re.fullmatch(r"[0-9a-f]{40}", e.get("source_commit", "")) is not None
        and e.get("source_path") and e.get("item_id")
        and not e.get("source_path", "").startswith(".env")
        and e.get("contamination_tag") == "none"
        for e in entries)
    counts = obj.get("counts", {})
    counts_ok = (counts.get("admitted_train") == len(train)
                 and counts.get("admitted_holdout") == len(holdout)
                 and counts.get("rejected_rights") == 0
                 and counts.get("rejected_contamination") == 0
                 and counts.get("red_unearned_rights") == 0
                 and counts.get("red_sha_mismatch") == 0)
    tokens_ok = all(isinstance(e.get("tokens"), int) and e["tokens"] > 0
                    for e in entries)
    return {
        "path": str(path),
        "file_sha256": sha256_hex(raw),
        "bytes": len(raw.encode("utf-8")),
        "valid_json": True,
        "state": obj.get("state"),
        "dataset_id": obj.get("dataset_id"),
        "manifest_sha256_claim": claim,
        "manifest_sha256_recomputed": claim if seal_ok else sha256_hex(body),
        "seal_ok": seal_ok,
        "entries": len(entries),
        "train_entries": len(train),
        "holdout_entries": len(holdout),
        "split_disjoint_by_sha256": len(train_sha & holdout_sha) == 0,
        "split_repo_separation": all(
            e["source_repo_uid"] == ("cyber-harness" if e["split"] == "train"
                                     else "cyber-llama") for e in entries),
        "rights_ok": rights_ok,
        "provenance_ok": provenance_ok,
        "counts_ok": counts_ok,
        "tokens_ok": tokens_ok,
        "duplicate_item_ids": duplicate_ids,
        "source_commits": sorted({e["source_commit"] for e in entries}),
        "entry_set_sha256": sha256_hex("\n".join(
            f"{e['split']}|{e['item_id']}|{e['source_sha256']}"
            for e in entries)),
    }


# -------------------------------------------------------- checkpoint parsing
def parse_checkpoint(path: Path, kind: str) -> dict:
    raw = path.read_bytes()
    text = raw.decode("utf-8")
    ends_nl = text.endswith("\n")
    lines = text.rstrip("\n").split("\n")
    last = lines[-1] if lines else ""
    prefix = "checkpoint_sha256="
    claim = last[len(prefix):] if last.startswith(prefix) else ""
    body = "\n".join(lines[:-1]) + ("\n" if ends_nl else "")
    body_ok = bool(re.fullmatch(r"[0-9a-f]{64}", claim)) and \
        sha256_hex(body) == claim
    fields = {}
    dup = False
    for ln in lines[:-1]:
        if "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        if k in fields:
            dup = True
        fields[k] = v
    weights_claim = fields.get("weights_sha256", "")
    weights_ok = False
    if kind == "distill":
        try:
            dim = int(fields["parameters.feature_dim"])
            nc = int(fields["parameters.num_classes"])
            rank = int(fields["parameters.rank"])
            base = parse_hex_vector(fields["parameters.base"])
            a = parse_hex_vector(fields["parameters.adapter_a"])
            b = parse_hex_vector(fields["parameters.adapter_b"])
            canon = (
                "schema=cyber-distill-parameters\n"
                f"feature_dim={dim}\nnum_classes={nc}\nrank={rank}\n"
                f"base={c_hex_vector(base)}\n"
                f"adapter_a={c_hex_vector(a)}\n"
                f"adapter_b={c_hex_vector(b)}\n"
            )
            weights_ok = sha256_hex(canon) == weights_claim
        except (KeyError, ValueError):
            weights_ok = False
    else:
        try:
            dim = int(fields["model.feature_dim"])
            hid = int(fields["model.hidden_dim"])
            nc = int(fields["model.num_classes"])
            loops = int(fields["model.n_loops"])
            rank = int(fields["model.adapter_rank"])
            alpha_s = fields["model.alpha"]
            w = parse_hex_vector(fields["parameters.w_core"])
            u = parse_hex_vector(fields["parameters.u_in"])
            bc = parse_hex_vector(fields["parameters.b_core"])
            v = parse_hex_vector(fields["parameters.v_out"])
            bo = parse_hex_vector(fields["parameters.b_out"])
            a = parse_hex_vector(fields["parameters.adapter_a"])
            b = parse_hex_vector(fields["parameters.adapter_b"])
            canon = (
                "loop-aware-distill.parameters.v1\n"
                f"{dim} {hid} {nc} {loops} {rank} "
                f"{c_hex_double(float.fromhex(alpha_s))}\n"
                f"{c_hex_vector(w)}\n{c_hex_vector(u)}\n{c_hex_vector(bc)}\n"
                f"{c_hex_vector(v)}\n{c_hex_vector(bo)}\n"
                f"{c_hex_vector(a)}\n{c_hex_vector(b)}\n"
            )
            weights_ok = sha256_hex(canon) == weights_claim
        except (KeyError, ValueError):
            weights_ok = False
    return {
        "path": str(path),
        "file_sha256": sha256_hex(raw),
        "bytes": len(raw),
        "kind": kind,
        "schema_line": lines[0] if lines else "",
        "checkpoint_sha256_claim": claim,
        "body_sha256_ok": body_ok,
        "weights_sha256_claim": weights_claim,
        "weights_sha256_recomputes": weights_ok,
        "duplicate_fields": dup,
        "fields": fields,
    }


# --------------------------------------------------------------- forward pass
def distill_logits(fields: dict, x: list[float]) -> list[float]:
    dim = int(fields["parameters.feature_dim"])
    nc = int(fields["parameters.num_classes"])
    rank = int(fields["parameters.rank"])
    base = parse_hex_vector(fields["parameters.base"])
    a = parse_hex_vector(fields["parameters.adapter_a"])
    b = parse_hex_vector(fields["parameters.adapter_b"])
    logits = [0.0] * nc
    for d in range(dim):
        xv = x[d]
        if xv == 0.0:
            continue
        for c in range(nc):
            logits[c] += xv * base[d * nc + c]
    if rank:
        hidden = [0.0] * rank
        for d in range(dim):
            xv = x[d]
            if xv == 0.0:
                continue
            for r in range(rank):
                hidden[r] += xv * a[d * rank + r]
        for r in range(rank):
            h = hidden[r]
            if h == 0.0:
                continue
            for c in range(nc):
                logits[c] += h * b[r * nc + c]
    return logits


def loop_forward(fields: dict, x: list[float]):
    H = int(fields["model.hidden_dim"])
    d = int(fields["model.feature_dim"])
    nc = int(fields["model.num_classes"])
    K = int(fields["model.n_loops"])
    r = int(fields["model.adapter_rank"])
    alpha = float.fromhex(fields["model.alpha"])
    W = parse_hex_vector(fields["parameters.w_core"])
    U = parse_hex_vector(fields["parameters.u_in"])
    b_core = parse_hex_vector(fields["parameters.b_core"])
    V = parse_hex_vector(fields["parameters.v_out"])
    b_out = parse_hex_vector(fields["parameters.b_out"])
    A = parse_hex_vector(fields["parameters.adapter_a"])
    B = parse_hex_vector(fields["parameters.adapter_b"])
    Wrows = [W[j * H:(j + 1) * H] for j in range(H)]
    Ux = [sum(map(operator.mul, U[j * d:(j + 1) * d], x)) for j in range(H)]
    Vrows = [V[i * H:(i + 1) * H] for i in range(nc)]
    h = [0.0] * H
    final_residual = 0.0
    consistency = 0.0
    f = [0.0] * H
    for k in range(K):
        adapt = None
        if r > 0:
            Arows = [A[(k * r + i) * H:(k * r + i + 1) * H] for i in range(r)]
            z = [sum(map(operator.mul, Arows[i], h)) for i in range(r)]
            Brows = [B[(k * H + j) * r:(k * H + j + 1) * r] for j in range(H)]
            adapt = [sum(map(operator.mul, Brows[j], z)) for j in range(H)]
        q = []
        for j in range(H):
            acc = b_core[j] + Ux[j] + sum(map(operator.mul, Wrows[j], h))
            if adapt is not None:
                acc += adapt[j]
            q.append(acc)
        f = [math.tanh(v) for v in q]
        nxt = [(1.0 - alpha) * h[j] + alpha * f[j] for j in range(H)]
        nsq = sum((f[j] - h[j]) ** 2 for j in range(H))
        if k >= 1:
            consistency += nsq
        if k == K - 1:
            final_residual = math.sqrt(nsq)
        h = nxt
    logits = [b_out[i] + sum(map(operator.mul, Vrows[i], f)) for i in range(nc)]
    mean_residual_sq = consistency / (K - 1) if K > 1 else 0.0
    return logits, final_residual, mean_residual_sq


def _eval_arm_numpy(fields: dict, kind: str, examples: list[dict],
                    labels: list[int]) -> dict | None:
    if _np is None:
        return None
    try:
        X = _np.asarray([ex["features"] for ex in examples], dtype=_np.float64)
        if kind == "distill":
            dim = int(fields["parameters.feature_dim"])
            nc = int(fields["parameters.num_classes"])
            rank = int(fields["parameters.rank"])
            base = _np.asarray(parse_hex_vector(fields["parameters.base"]),
                               dtype=_np.float64).reshape(dim, nc)
            logits = X @ base
            if rank:
                a = _np.asarray(parse_hex_vector(fields["parameters.adapter_a"]),
                                dtype=_np.float64).reshape(dim, rank)
                b = _np.asarray(parse_hex_vector(fields["parameters.adapter_b"]),
                                dtype=_np.float64).reshape(rank, nc)
                logits = logits + (X @ a) @ b
            final_residual = None
            consistency = None
        else:
            H = int(fields["model.hidden_dim"])
            d = int(fields["model.feature_dim"])
            nc = int(fields["model.num_classes"])
            K = int(fields["model.n_loops"])
            r = int(fields["model.adapter_rank"])
            alpha = float.fromhex(fields["model.alpha"])
            W = _np.asarray(parse_hex_vector(fields["parameters.w_core"]),
                            dtype=_np.float64).reshape(H, H)
            U = _np.asarray(parse_hex_vector(fields["parameters.u_in"]),
                            dtype=_np.float64).reshape(H, d)
            b_core = _np.asarray(parse_hex_vector(fields["parameters.b_core"]),
                                 dtype=_np.float64)
            V = _np.asarray(parse_hex_vector(fields["parameters.v_out"]),
                            dtype=_np.float64).reshape(nc, H)
            b_out = _np.asarray(parse_hex_vector(fields["parameters.b_out"]),
                                dtype=_np.float64)
            A = _np.asarray(parse_hex_vector(fields["parameters.adapter_a"]) or [0.0],
                            dtype=_np.float64).reshape(K, r, H) if r else None
            B = _np.asarray(parse_hex_vector(fields["parameters.adapter_b"]) or [0.0],
                            dtype=_np.float64).reshape(K, H, r) if r else None
            h = _np.zeros((len(examples), H), dtype=_np.float64)
            ux = X @ U.T
            cons = _np.zeros(len(examples), dtype=_np.float64)
            final_nsq = _np.zeros(len(examples), dtype=_np.float64)
            f = _np.zeros_like(h)
            for k in range(K):
                q = ux + b_core[None, :] + h @ W.T
                if r:
                    z = h @ A[k].T
                    q = q + z @ B[k].T
                f = _np.tanh(q)
                nxt = (1.0 - alpha) * h + alpha * f
                nsq = _np.sum((f - h) ** 2, axis=1)
                if k >= 1:
                    cons += nsq
                if k == K - 1:
                    final_nsq = nsq
                h = nxt
            logits = b_out[None, :] + f @ V.T
            final_residual = float(_np.sum(_np.sqrt(final_nsq)) / len(examples))
            consistency = float(_np.sum(cons) / len(examples) / (K - 1)) if K > 1 else 0.0
        mshift = _np.max(logits, axis=1, keepdims=True)
        exps = _np.exp(logits - mshift)
        probs_np = exps / _np.sum(exps, axis=1, keepdims=True)
        probs = probs_np.tolist()
        preds = [int(i) for i in _np.argmax(logits, axis=1).tolist()]
    except (KeyError, ValueError):
        return None
    m = metrics_from(preds, probs, labels)
    m["final_residual"] = final_residual
    m["consistency_loss"] = consistency
    return {"metrics": m, "preds": preds, "probs": probs}


def eval_arm(fields: dict, kind: str, examples: list[dict], labels: list[int]) -> dict:
    fast = _eval_arm_numpy(fields, kind, examples, labels)
    if fast is not None:
        return fast
    preds = []
    probs = []
    residuals = []
    mean_res = []
    for ex in examples:
        if kind == "distill":
            logits = distill_logits(fields, ex["features"])
        else:
            logits, fr, mr = loop_forward(fields, ex["features"])
            residuals.append(fr)
            mean_res.append(mr)
        p = softmax(logits)
        probs.append(p)
        pred = 0
        for i in range(1, len(logits)):
            if logits[i] > logits[pred]:
                pred = i
        preds.append(pred)
    m = metrics_from(preds, probs, labels)
    if kind != "distill":
        m["final_residual"] = sum(residuals) / len(residuals)
        m["consistency_loss"] = sum(mean_res) / len(mean_res)
    else:
        m["final_residual"] = None
        m["consistency_loss"] = None
    return {"metrics": m, "preds": preds, "probs": probs}


# --------------------------------------------------------------- statistics
def exact_mcnemar_p(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    lo = min(b, c)
    tail = sum(math.comb(n, k) for k in range(lo + 1)) * (0.5 ** n)
    return min(1.0, 2.0 * tail)


def paired_bootstrap_ci(ca: list[int], cb: list[int], seed: int,
                        resamples: int = BOOTSTRAP_RESAMPLES) -> list[float]:
    n = len(ca)
    diffs = [float(a) - float(b) for a, b in zip(ca, cb)]
    if _np is not None:
        rng = _np.random.default_rng(seed)
        d = _np.asarray(diffs, dtype=_np.float64)
        idx = rng.integers(0, n, size=(resamples, n))
        samples = d[idx].mean(axis=1)
        samples.sort()
        lo = float(samples[int(0.025 * resamples)])
        hi = float(samples[int(0.975 * resamples) - 1])
        return [lo, hi]
    rng = random.Random(seed)
    samples = []
    for _ in range(resamples):
        total = 0.0
        for _ in range(n):
            total += diffs[rng.randrange(n)]
        samples.append(total / n)
    samples.sort()
    lo = samples[int(0.025 * resamples)]
    hi = samples[int(0.975 * resamples) - 1]
    return [lo, hi]


def compare(name: str, arm_a: str, arm_b: str, preds_map: dict,
            labels: list[int], seed: int) -> dict:
    pa = preds_map[arm_a]
    pb = preds_map[arm_b]
    ca = [1 if pa[i] == labels[i] else 0 for i in range(len(labels))]
    cb = [1 if pb[i] == labels[i] else 0 for i in range(len(labels))]
    n = len(labels)
    a_correct = sum(ca)
    b_correct = sum(cb)
    delta = (a_correct - b_correct) / n
    b = sum(1 for i in range(n) if ca[i] == 1 and cb[i] == 0)
    c = sum(1 for i in range(n) if ca[i] == 0 and cb[i] == 1)
    p = exact_mcnemar_p(b, c)
    ci = paired_bootstrap_ci(ca, cb, seed)
    return {
        "name": name,
        "arm_a": arm_a,
        "arm_b": arm_b,
        "n": n,
        "a_correct": a_correct,
        "b_correct": b_correct,
        "accuracy_a": a_correct / n,
        "accuracy_b": b_correct / n,
        "delta": delta,
        "discordant_a_only": b,
        "discordant_b_only": c,
        "mcnemar_exact_p_two_sided": p,
        "bootstrap_95ci": ci,
        "bootstrap_method": f"paired percentile bootstrap {BOOTSTRAP_RESAMPLES} resamples seed={seed}",
    }


def holm(pvals: dict[str, float]) -> dict[str, float]:
    items = sorted(pvals.items(), key=lambda kv: kv[1])
    m = len(items)
    out = {}
    running = 0.0
    for i, (k, p) in enumerate(items):
        adj = min(1.0, p * (m - i))
        running = max(running, adj)
        out[k] = min(1.0, running)
    return out


def verify_receipt(path: Path) -> int:
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL receipt unreadable: {exc}")
        return 1
    claim = obj.get("payload_sha256")
    computed = payload_sha256(obj)
    ok = claim == computed
    print(json.dumps({
        "schema": "cyber.plan26.receipt-verify.v1",
        "path": str(path),
        "payload_sha256_claim": claim,
        "payload_sha256_recomputed": computed,
        "seal_ok": ok,
    }, indent=2))
    return 0 if ok else 1


def run_judge(run_dir: Path, out_path: Path | None) -> int:
    manifest = load_manifest(run_dir / "dataset_manifest.json")
    features = json.loads((run_dir / "features_eval.json").read_text(encoding="utf-8"))
    examples = features.get("examples", [])
    labels = [int(e["label"]) for e in examples]
    eval_ids = [e["example_id"] for e in examples]
    feature_ids_unique = len(set(eval_ids)) == len(eval_ids)
    feature_dims_ok = all(len(e["features"]) == features.get("feature_dim") == 256
                          for e in examples)
    # Split isolation between the exported eval features and the manifest.
    manifest_holdout_ids = set()
    manifest_train_ids = set()
    raw_manifest = json.loads((run_dir / "dataset_manifest.json").read_text(encoding="utf-8"))
    for e in raw_manifest.get("entries", []):
        (manifest_train_ids if e["split"] == "train" else manifest_holdout_ids).add(e["item_id"])
    eval_ids_set = set(eval_ids)
    feature_split_ok = (eval_ids_set <= manifest_holdout_ids
                        and len(eval_ids_set & manifest_train_ids) == 0
                        and len(eval_ids_set) == len(manifest_holdout_ids))
    label_match_ok = all(
        e["label"] == CLASSES.index(Path(e["example_id"].split("|")[1]).suffix[1:])
        for e in examples)

    distill_names = ["distill_base", "distill_main", "distill_no_adapter",
                     "distill_adapter_only", "distill_shuffled_labels"]
    loop_names = ["loop_loop_aware", "loop_no_consistency", "loop_no_loop",
                  "loop_shuffled_labels"]
    checkpoints = {}
    distill = {}
    loop = {}
    all_ok = manifest["seal_ok"] and manifest["rights_ok"] and manifest["provenance_ok"] \
        and manifest["split_disjoint_by_sha256"] and manifest["counts_ok"] \
        and feature_split_ok and label_match_ok and feature_dims_ok and feature_ids_unique
    if not all_ok:
        # still report what failed
        pass
    preds_all = {}
    for name in distill_names:
        cp = parse_checkpoint(run_dir / "checkpoints" / f"{name}.txt", "distill")
        ok = cp["body_sha256_ok"] and cp["weights_sha256_recomputes"] and not cp["duplicate_fields"]
        checkpoints[name] = {k: v for k, v in cp.items() if k != "fields"}
        checkpoints[name]["verified"] = ok
        all_ok = all_ok and ok
        arm = eval_arm(cp["fields"], "distill", examples, labels)
        distill[name] = arm["metrics"]
        preds_all[name] = arm["preds"]
    for name in loop_names:
        cp = parse_checkpoint(run_dir / "checkpoints" / f"{name}.txt", "loop")
        ok = cp["body_sha256_ok"] and cp["weights_sha256_recomputes"] and not cp["duplicate_fields"]
        checkpoints[name] = {k: v for k, v in cp.items() if k != "fields"}
        checkpoints[name]["verified"] = ok
        all_ok = all_ok and ok
        arm = eval_arm(cp["fields"], "loop", examples, labels)
        loop[name] = arm["metrics"]
        preds_all[name] = arm["preds"]

    # Independent paired comparisons (primary = pre-registered controls).
    primary = {
        "main_vs_untrained_initial": compare("primary_main_vs_untrained_initial",
                                             "distill_main", "distill_base",
                                             preds_all, labels, 0x2615001),
        "main_vs_shuffled_labels": compare("primary_main_vs_shuffled_labels",
                                           "distill_main", "distill_shuffled_labels",
                                           preds_all, labels, 0x2615002),
    }
    pvals = {k: v["mcnemar_exact_p_two_sided"] for k, v in primary.items()}
    hadj = holm(pvals)
    primary_win = True
    for k, v in primary.items():
        v["holm_p"] = hadj[k]
        v["sesoi"] = SESOI
        v["passes_delta_ge_sesoi"] = v["delta"] >= SESOI
        v["passes_holm_p_lt_0_05"] = hadj[k] < 0.05
        v["passes_ci_lower_gt_0"] = v["bootstrap_95ci"][0] > 0.0
        primary_win = primary_win and v["passes_delta_ge_sesoi"] and \
            v["passes_holm_p_lt_0_05"] and v["passes_ci_lower_gt_0"]
    secondary = {
        "main_vs_no_adapter": compare("secondary_main_vs_no_adapter",
                                      "distill_main", "distill_no_adapter",
                                      preds_all, labels, 0x2615003),
        "main_vs_adapter_only": compare("secondary_main_vs_adapter_only",
                                        "distill_main", "distill_adapter_only",
                                        preds_all, labels, 0x2615004),
        "no_adapter_vs_untrained": compare("secondary_no_adapter_vs_untrained",
                                           "distill_no_adapter", "distill_base",
                                           preds_all, labels, 0x2615005),
        "loop_aware_vs_untrained_initial": compare("secondary_loop_aware_vs_untrained_initial",
                                                   "loop_loop_aware", "distill_base",
                                                   preds_all, labels, 0x2615006),
        "loop_aware_vs_shuffled_labels": compare("secondary_loop_aware_vs_shuffled_labels",
                                                 "loop_loop_aware", "loop_shuffled_labels",
                                                 preds_all, labels, 0x2615007),
        "loop_aware_vs_no_consistency": compare("secondary_loop_aware_vs_no_consistency",
                                                "loop_loop_aware", "loop_no_consistency",
                                                preds_all, labels, 0x2615008),
        "loop_aware_vs_no_loop": compare("secondary_loop_aware_vs_no_loop",
                                         "loop_loop_aware", "loop_no_loop",
                                         preds_all, labels, 0x2615009),
    }

    # Cross-check producer run_raw metrics against the independent judge.
    raw_path = run_dir / "run_raw.json"
    raw = json.loads(raw_path.read_text(encoding="utf-8")) if raw_path.exists() else {}
    reported_match = {}
    tol = 1e-9
    for name in distill_names:
        if name == "distill_base":
            rep = raw.get("baselines", {}).get("untrained_initial", {})
        else:
            arm_key = name[len("distill_"):]
            rep = raw.get("distill_train", {}).get("arms", {}).get(arm_key, {}).get(
                "final_eval", {})
        mine = distill[name]
        row = {"producer_ref": "baselines.untrained_initial" if name == "distill_base"
               else f"distill_train.arms.{name[len('distill_'):]}.final_eval",
               "accuracy_match": False, "loss_match": False, "brier_match": False,
               "ece_match": False}
        if rep.get("status") == "OBSERVED":
            row.update({
                "accuracy_match": abs(rep["accuracy"] - mine["accuracy"]) <= tol,
                "loss_match": abs(rep["loss"] - mine["loss"]) <= tol,
                "brier_match": abs(rep["brier"] - mine["brier"]) <= tol,
                "ece_match": abs(rep["ece"] - mine["ece"]) <= tol,
            })
        row["ok"] = all(row[k] for k in ("accuracy_match", "loss_match",
                                          "brier_match", "ece_match"))
        reported_match[name] = row
        all_ok = all_ok and row["ok"]
    for name in loop_names:
        arm_key = name[len("loop_"):]
        rep = raw.get("loop_distill", {}).get("arms", {}).get(arm_key, {}).get(
            "eval_after", {})
        mine = loop[name]
        row = {"producer_ref": f"loop_distill.arms.{arm_key}.eval_after",
               "accuracy_match": False, "loss_match": False,
               "residual_match": False, "consistency_match": False}
        if rep.get("status") == "OBSERVED":
            row.update({
                "accuracy_match": abs(rep["accuracy"] - mine["accuracy"]) <= tol,
                "loss_match": abs(rep["loss"] - mine["loss"]) <= tol,
                "residual_match": abs(rep["final_residual"] - mine["final_residual"]) <= tol,
                "consistency_match": abs(rep["consistency_loss"] - mine["consistency_loss"]) <= tol,
            })
        row["ok"] = all(row[k] for k in ("accuracy_match", "loss_match",
                                          "residual_match", "consistency_match"))
        reported_match[name] = row
        all_ok = all_ok and row["ok"]

    # Tamper tests on copies.
    main_cp_path = run_dir / "checkpoints" / "distill_main.txt"
    main_cp = main_cp_path.read_text(encoding="utf-8")
    tampered = main_cp.replace("weights_sha256=", "weights_sha256=0", 1)
    tamper_fields_ok = parse_checkpoint_bytes(tampered, "distill")
    manifest_tampered = (run_dir / "dataset_manifest.json").read_text(encoding="utf-8")
    marker = ',"manifest_sha256":"'
    pos = manifest_tampered.rfind(marker)
    tampered_manifest = manifest_tampered[:pos + len(marker)] + \
        ("0" if manifest_tampered[pos + len(marker)] != "0" else "1") + \
        manifest_tampered[pos + len(marker) + 1:]
    tmp = run_dir / ".judge_tamper_tmp.txt"
    try:
        tmp.write_text(tampered_manifest, encoding="utf-8")
        tampered_manifest_report = load_manifest(tmp)
    finally:
        tmp.unlink(missing_ok=True)

    verdict = "WIN" if primary_win else "NO_ADVANTAGE"
    report = {
        "schema": SCHEMA,
        "judge": "scripts/verify/plan26_independent_judge.py",
        "producer": "plan26_train_driver (cyber::build data plane + cyber_llama trainers)",
        "producer_ne_judge": True,
        "inputs": {
            "run_dir": str(run_dir),
            "manifest": manifest,
            "features_eval": {
                "path": str(run_dir / "features_eval.json"),
                "sha256": sha256_hex((run_dir / "features_eval.json").read_bytes()),
                "examples": len(examples),
                "feature_dim": features.get("feature_dim"),
                "feature_split_ok": feature_split_ok,
                "feature_ids_unique": feature_ids_unique,
                "feature_dims_ok": feature_dims_ok,
                "label_matches_path_extension": label_match_ok,
                "eval_label_counts": {CLASSES[i]: labels.count(i) for i in range(C)},
            },
            "run_raw_sha256": sha256_hex(raw_path.read_bytes()) if raw_path.exists() else None,
        },
        "checkpoints": checkpoints,
        "arms": {"distill": distill, "loop": loop},
        "primary_comparisons": primary,
        "primary_decision": {
            "sesoi": SESOI,
            "multiplicity": "Holm over the 2 pre-registered primary controls",
            "rule": "WIN iff delta >= SESOI vs untrained_initial AND shuffled_labels, "
                    "Holm-adjusted exact McNemar p<0.05 and bootstrap 95% CI lower > 0",
            "verdict": verdict,
        },
        "secondary_comparisons": secondary,
        "reported_vs_judge_match": reported_match,
        "tamper_tests": {
            "checkpoint_body_sha_tamper_detected": not tamper_fields_ok["body_sha256_ok"],
            "checkpoint_weights_field_tamper_detected": not tamper_fields_ok["weights_sha256_recomputes"],
            "manifest_sha_tamper_detected": not tampered_manifest_report["seal_ok"],
        },
        "all_checks_ok": bool(all_ok
                              and not tamper_fields_ok["body_sha256_ok"]
                              and not tamper_fields_ok["weights_sha256_recomputes"]
                              and not tampered_manifest_report["seal_ok"]),
    }
    report["payload_sha256"] = payload_sha256(report)
    if out_path is not None:
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "verdict": verdict,
        "all_checks_ok": report["all_checks_ok"],
        "primary": {k: {"delta": round(v["delta"], 6),
                        "holm_p": v["holm_p"],
                        "ci95": [round(x, 6) for x in v["bootstrap_95ci"]]}
                    for k, v in primary.items()},
        "distill_accuracy": {k: round(v["accuracy"], 6) for k, v in distill.items()},
        "loop_accuracy": {k: round(v["accuracy"], 6) for k, v in loop.items()},
        "loop_final_residual": {k: round(v["final_residual"], 6) for k, v in loop.items()},
    }, indent=2))
    return 0 if report["all_checks_ok"] else 1


def parse_checkpoint_bytes(text: str, kind: str) -> dict:
    lines = text.rstrip("\n").split("\n")
    last = lines[-1] if lines else ""
    claim = last[len("checkpoint_sha256="):] if last.startswith("checkpoint_sha256=") else ""
    body = "\n".join(lines[:-1]) + ("\n" if text.endswith("\n") else "")
    body_ok = bool(re.fullmatch(r"[0-9a-f]{64}", claim)) and sha256_hex(body) == claim
    fields = {}
    for ln in lines[:-1]:
        if "=" in ln:
            k, v = ln.split("=", 1)
            fields[k] = v
    weights_claim = fields.get("weights_sha256", "")
    weights_ok = False
    if kind == "distill":
        try:
            canon = (
                "schema=cyber-distill-parameters\n"
                f"feature_dim={int(fields['parameters.feature_dim'])}\n"
                f"num_classes={int(fields['parameters.num_classes'])}\n"
                f"rank={int(fields['parameters.rank'])}\n"
                f"base={c_hex_vector(parse_hex_vector(fields['parameters.base']))}\n"
                f"adapter_a={c_hex_vector(parse_hex_vector(fields['parameters.adapter_a']))}\n"
                f"adapter_b={c_hex_vector(parse_hex_vector(fields['parameters.adapter_b']))}\n"
            )
            weights_ok = sha256_hex(canon) == weights_claim
        except (KeyError, ValueError):
            weights_ok = False
    return {"body_sha256_ok": body_ok, "weights_sha256_recomputes": weights_ok}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--verify-receipt", default=None)
    args = ap.parse_args()
    if args.verify_receipt:
        return verify_receipt(Path(args.verify_receipt))
    if not args.run_dir:
        ap.error("--run-dir or --verify-receipt required")
    out = Path(args.out) if args.out else None
    return run_judge(Path(args.run_dir), out)


if __name__ == "__main__":
    sys.exit(main())
