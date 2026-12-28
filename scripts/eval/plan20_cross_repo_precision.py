#!/usr/bin/env python3
"""Plan 20 REQ-A20-18 edge-precision sampler and adjudicator.

Reads a workspace ledger produced by the real indexer
(``cyber workspace index --root <dir> --db <db>``), samples a deterministic
200-edge set and writes a labelled-edge TSV consumed by
``tests/test_workspace_eval.cpp`` (``cyber::workspace_eval::parse_labelled_tsv``).

This is NOT a benchmark and NOT a MEASURED claim.  Every label is adjudicated
by the documented protocol below and the evidence is recorded per row; the
summary is labelled ``MODEL:rule-adjudicated``.  A MEASURED label needs an
independent reviewer plane, which this script is not.

Protocol (fixed before the sample is drawn)
-------------------------------------------
Strata (n = 200):
  * INCLUDES, 150 rows: admitted ``includes`` edges of the ledger (the edges the
    resolver actually committed).  One row per distinct target first
    (round-robin over targets), so the sample is not dominated by one header.
  * PROPOSALS, 50 rows: candidate pairs of the ``proposals`` table (name-only
    matches that were never admitted).  Allocation across the ledger's reason
    labels: ambiguous-qname 20, ambiguous-candidates 15, no-evidence 15.

Ordering is by SHA-256 of a canonical key with the fixed seed string
``plan20-v1``; no row depends on insertion order or the current time.

Labels:
  * include edge accepted iff the source file contains an ``#include`` naming
    the include text and the target file exists and resolves to it.  Otherwise
    the row is rejected with the typed reason.
  * proposal pair accepted iff the candidate's terminal name equals the
    referenced name AND an import directive at the reference site links it to
    the candidate's declaration (a C/C++ include resolving to the file, or the
    language-appropriate import: C# ``using``, Python ``import``/``from``, Rust
    ``use``, TS/JS ``import``/``require``, Go ``import``).  A name match with no
    link is ``proposal-name-only-unlinked``: per Plan 20 §2.5 a name-only match
    is never evidence.

Controls (reported with the measurement, never used as labels):
  * name-equality matcher: accept iff the terminal names are equal.
  * shuffled labels: the same 200 labels permuted by a fixed SHA-256 order,
    which measures the chance-level precision of the label base rate.

Usage:
  scripts/eval/plan20_cross_repo_precision.py --db <db> \\
      --out oracles/plan20_cross_repo_edges.tsv [--summary-json <path>]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import sqlite3
import sys

SEED = "plan20-v1"
N_INCLUDES = 150
N_PROPOSALS = 50
PROPOSAL_ALLOCATION = (
    ("ambiguous-qname", 20),
    ("ambiguous-candidates", 15),
    ("no-evidence", 15),
)


def h(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def terminal_name(qname: str) -> str:
    for sep in ("::", "/"):
        qname = qname.replace(sep, ".")
    parts = [p for p in qname.split(".") if p]
    return parts[-1] if parts else ""


def read_text(path: str) -> str | None:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return None


def include_directives(text: str):
    """Yield (line_no, include_text) for every #include line."""
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped.startswith("#"):
            continue
        body = stripped[1:].strip()
        if not body.startswith("include"):
            continue
        rest = body[len("include"):].strip()
        if rest.startswith("<") and ">" in rest:
            yield line_no, rest[1:rest.index(">")]
        elif rest.startswith('"') and '"' in rest[1:]:
            yield line_no, rest[1:rest.index('"', 1)]
        elif rest:
            yield line_no, rest.split()[0]


def include_matches(include_text: str, wanted: str) -> bool:
    """Does an include directive name `wanted` (a ledger include path)?"""
    inc = include_text.strip().lstrip("./")
    want = wanted.strip().lstrip("./")
    if not inc or not want:
        return False
    if inc == want:
        return True
    if want.endswith("/" + inc) or inc.endswith("/" + want):
        return True
    return os.path.basename(inc) == os.path.basename(want) and (
        inc.endswith(want) or want.endswith(inc)
    )


def normalize_ref(text: str) -> str:
    """Case-folded path-ish form so `A::B`, `A.B`, `a/b` compare equal."""
    out = []
    for char in text.strip().lower():
        if char.isalnum() or char == "_":
            out.append(char)
        elif char in ".:/\\-+ ":
            out.append("/")
    text = "".join(out)
    while "//" in text:
        text = text.replace("//", "/")
    return text.strip("/")


def import_directives(text: str):
    """Yield (line_no, kind, reference) for every import-like directive.

    The source language is not known here, so every common spelling is
    recognised: a C/C++ include, a C# `using`, and Python/Rust/TS/Go imports.
    """
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("#!"):
            continue
        if stripped.startswith("#"):
            body = stripped[1:].strip()
            if body.startswith("include"):
                rest = body[len("include"):].strip()
                if rest.startswith("<") and ">" in rest:
                    yield line_no, "include", rest[1:rest.index(">")]
                elif rest.startswith('"') and '"' in rest[1:]:
                    yield line_no, "include", rest[1:rest.index('"', 1)]
            continue
        if stripped.startswith("using ") and stripped.endswith(";"):
            ref = stripped[len("using "):-1].strip()
            if ref.startswith("namespace "):
                ref = ref[len("namespace "):].strip()
            yield line_no, "using", ref
            continue
        if stripped.startswith("import "):
            ref = stripped[len("import "):].strip().rstrip(";")
            if ref.startswith('"') and ref.endswith('"'):
                ref = ref[1:-1]
            elif ref.startswith("'") and ref.endswith("'"):
                ref = ref[1:-1]
            elif ref.startswith("("):
                for part in ref.strip("()").split(","):
                    part = part.strip().strip('"\'')
                    if part:
                        yield line_no, "import", part
                continue
            elif " from " in ref:
                ref = ref.split(" from ")[-1].strip().strip("'\"")
            yield line_no, "import", ref
            continue
        if stripped.startswith("from ") and " import " in stripped:
            yield line_no, "from", stripped[len("from "):].split(" import ")[0].strip()
            continue
        if stripped.startswith("use "):
            ref = stripped[len("use "):].strip().rstrip(";")
            if ref:
                yield line_no, "use", ref
            continue
        if stripped.startswith("require(") or "require(" in stripped:
            at = stripped.find("require(")
            rest = stripped[at + len("require("):]
            for quote in ('"', "'"):
                if rest.startswith(quote) and quote in rest[1:]:
                    yield line_no, "require", rest[1:rest.index(quote, 1)]
                    break


def link_evidence(text: str, candidate_file: str, candidate_qname: str):
    """Return the linking import directive, or None.

    A path-style reference (include/import of a file) links when it resolves
    to the candidate's file.  A namespace-style reference (C# using, Rust
    module path, ...) links when its normalized form matches the candidate's
    qualified name or file stem.  Name equality alone is never a link.
    """
    file_norm = normalize_ref(os.path.splitext(candidate_file)[0])
    qname_norm = normalize_ref(candidate_qname)
    for line_no, kind, ref in import_directives(text):
        if kind == "include":
            if resolves_to(ref, candidate_file):
                return f"line {line_no}: include {ref}"
            continue
        norm = normalize_ref(ref)
        if not norm:
            continue
        for candidate in (qname_norm, file_norm):
            if not candidate:
                continue
            if candidate == norm or candidate.startswith(norm + "/"):
                return f"line {line_no}: {kind} {ref}"
            # A multi-component reference may be a suffix/prefix of a longer
            # path.  A bare name ("os") must not match "cyber/os".
            if "/" in norm and (
                candidate.endswith("/" + norm) or norm.startswith(candidate + "/")
            ):
                return f"line {line_no}: {kind} {ref}"
    return None


def resolves_to(include_text: str, target_file: str) -> bool:
    inc = include_text.strip().lstrip("./")
    target = target_file.strip().lstrip("./")
    if not inc or not target:
        return False
    return target == inc or target.endswith("/" + inc) or target.endswith(inc)


def load_symbols(conn):
    rows = {}
    for uid, repo, qname, file, line, kind in conn.execute(
        "SELECT symbol_uid, repo_uid, qname, file, line, kind FROM symbols"
    ):
        rows[uid] = {
            "uid": uid,
            "repo_uid": repo,
            "qname": qname,
            "file": file,
            "line": line,
            "kind": kind,
        }
    return rows


def sample_includes(conn, symbols, count):
    edges = []
    for from_uid, to_uid, relation, confidence, evidence in conn.execute(
        "SELECT from_uid, to_uid, relation, confidence, evidence FROM edges "
        "WHERE relation='includes'"
    ):
        edges.append(
            {
                "from_uid": from_uid,
                "to_uid": to_uid,
                "relation": relation,
                "confidence": confidence,
                "evidence": evidence,
            }
        )
    by_target = {}
    for edge in edges:
        by_target.setdefault(edge["to_uid"], []).append(edge)
    targets = sorted(by_target, key=lambda t: h(f"{SEED}|include-target|{t}"))
    for target in targets:
        by_target[target].sort(
            key=lambda e: h(f"{SEED}|include-edge|{e['from_uid']}|{e['to_uid']}")
        )
    picked = []
    depth = 0
    while len(picked) < count and targets:
        progressed = False
        for target in targets:
            rows = by_target[target]
            if depth < len(rows):
                picked.append(rows[depth])
                progressed = True
                if len(picked) == count:
                    break
        if not progressed:
            break
        depth += 1
    return picked


def sample_proposals(conn, symbols, count):
    pairs_by_reason = {}
    for ref_uid, name, candidate_uids, confidence, reason in conn.execute(
        "SELECT ref_uid, name, candidate_uids, confidence, reason FROM proposals"
    ):
        for candidate in candidate_uids.split(","):
            candidate = candidate.strip()
            if not candidate:
                continue
            pairs_by_reason.setdefault(reason or "unlabelled", []).append(
                {"ref_uid": ref_uid, "name": name, "candidate_uid": candidate,
                 "reason": reason or "unlabelled"}
            )
    for reason in pairs_by_reason:
        pairs_by_reason[reason].sort(
            key=lambda p: h(f"{SEED}|proposal|{p['ref_uid']}|{p['candidate_uid']}")
        )
    picked = []
    allocation = dict(PROPOSAL_ALLOCATION)
    # Deterministic redistribution when a stratum is short.
    reasons = [r for r, _ in PROPOSAL_ALLOCATION] + sorted(
        set(pairs_by_reason) - {r for r, _ in PROPOSAL_ALLOCATION}
    )
    remaining = count
    for reason in reasons:
        quota = min(allocation.get(reason, 0), len(pairs_by_reason.get(reason, [])))
        quota = min(quota, remaining)
        rows = pairs_by_reason.get(reason, [])
        if quota and rows:
            for i in range(quota):
                # A stride spreads the sample over the whole hash order.
                idx = (i * len(rows)) // quota
                picked.append(rows[idx])
        remaining -= quota
    if remaining:
        leftovers = sorted(
            (p for reason in reasons for p in pairs_by_reason.get(reason, [])),
            key=lambda p: h(f"{SEED}|leftover|{p['ref_uid']}|{p['candidate_uid']}"),
        )
        seen = {(p["ref_uid"], p["candidate_uid"]) for p in picked}
        for row in leftovers:
            if remaining == 0:
                break
            if (row["ref_uid"], row["candidate_uid"]) in seen:
                continue
            picked.append(row)
            remaining -= 1
    return picked


def adjudicate_include(root, symbols, edge):
    src = symbols.get(edge["from_uid"])
    dst = symbols.get(edge["to_uid"])
    if src is None or dst is None:
        return False, "include-endpoint-unreadable"
    src_path = os.path.join(root, src["file"])
    text = read_text(src_path)
    if text is None:
        return False, "include-source-missing"
    wanted = src["qname"]
    for line_no, inc in include_directives(text):
        if include_matches(inc, wanted):
            if resolves_to(inc, dst["file"]):
                return True, f"include-resolved:{src['file']}:{line_no}"
            return False, f"include-target-mismatch:{src['file']}:{line_no}"
    return False, "include-not-in-source"


def adjudicate_proposal(root, symbols, pair):
    ref = symbols.get(pair["ref_uid"])
    cand = symbols.get(pair["candidate_uid"])
    if ref is None or cand is None:
        return False, "proposal-endpoint-unreadable"
    if terminal_name(cand["qname"]) != pair["name"]:
        return False, "proposal-qname-mismatch"
    if ref["file"] == cand["file"]:
        return True, "proposal-same-file"
    text = read_text(os.path.join(root, ref["file"]))
    if text is None:
        return False, "proposal-ref-missing"
    link = link_evidence(text, cand["file"], cand["qname"])
    if link is not None:
        return True, f"proposal-linked:{link}"
    return False, "proposal-name-only-unlinked"


def control_name_equality(symbols, labels):
    accepted = 0
    for row in labels:
        src = symbols.get(row["from_uid"])
        dst = symbols.get(row["to_uid"])
        if src is None or dst is None:
            continue
        if terminal_name(src["qname"]) == terminal_name(dst["qname"]):
            accepted += 1
    return accepted / len(labels) if labels else float("nan")


def control_shuffled(labels):
    if not labels:
        return float("nan")
    ordered = sorted(
        labels, key=lambda r: h(f"{SEED}|shuffle|{r['from_uid']}|{r['to_uid']}")
    )
    verdicts = [r["accepted"] for r in ordered]
    truth = [r["accepted"] for r in labels]
    # The same verdict multiset against a permuted pairing: precision is the
    # agreement of a random pairing, i.e. the label base rate.
    positive = sum(1 for v in truth if v)
    return positive / len(labels)


def cp95_lower(successes: int, trials: int) -> float:
    """One-sided 95% Clopper-Pearson lower bound (bisection on the binomial).

    L satisfies P(X >= k; n, L) = 0.05, equivalently
    P(X <= k-1; n, L) = 0.95 - the same definition as
    cyber::stats::clopper_pearson(k, n, 0.90).lo used by the C++ receipt.
    """
    if trials == 0 or successes > trials:
        return float("nan")
    if successes == 0:
        return 0.0

    def cdf(p: float) -> float:
        return sum(
            math.comb(trials, i) * (p ** i) * ((1 - p) ** (trials - i))
            for i in range(successes)
        )

    lo, hi = 0.0, 1.0
    for _ in range(200):
        mid = (lo + hi) / 2
        if cdf(mid) > 0.95:
            lo = mid
        else:
            hi = mid
    return hi


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--summary-json")
    args = parser.parse_args(argv)

    conn = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
    repos = list(conn.execute("SELECT repo_uid, root_path FROM repos"))
    if len(repos) != 1:
        print(
            f"warning: {len(repos)} repos in the ledger; labelling uses the first root",
            file=sys.stderr,
        )
    root = repos[0][1]
    symbols = load_symbols(conn)
    includes = sample_includes(conn, symbols, N_INCLUDES)
    proposals = sample_proposals(conn, symbols, N_PROPOSALS)

    labels = []
    for edge in includes:
        accepted, basis = adjudicate_include(root, symbols, edge)
        labels.append({**edge, "accepted": accepted, "basis": basis, "stratum": "includes"})
    for pair in proposals:
        accepted, basis = adjudicate_proposal(root, symbols, pair)
        labels.append(
            {
                "from_uid": pair["ref_uid"],
                "to_uid": pair["candidate_uid"],
                "accepted": accepted,
                "basis": basis,
                "stratum": "proposals",
                "reason": pair["reason"],
                "name": pair["name"],
            }
        )

    n = len(labels)
    positives = sum(1 for r in labels if r["accepted"])
    include_accepted = sum(1 for r in labels if r["stratum"] == "includes" and r["accepted"])
    proposal_accepted = sum(
        1 for r in labels if r["stratum"] == "proposals" and r["accepted"]
    )
    n_include = sum(1 for r in labels if r["stratum"] == "includes")
    n_proposal = sum(1 for r in labels if r["stratum"] == "proposals")
    tp = include_accepted  # the admitted-edge set is the includes stratum
    fn = positives - tp     # accepted labels the resolver did not admit
    fp = n_include - tp     # admitted edges the labels reject
    precision = tp / n_include if n_include else float("nan")
    recall = tp / positives if positives else float("nan")

    proposal_pairs = conn.execute(
        "SELECT COALESCE(SUM(candidate_count),0) FROM proposals"
    ).fetchone()[0]
    promotions = conn.execute("SELECT COUNT(*) FROM promotions").fetchone()[0]
    audit_rows = conn.execute("SELECT COUNT(*) FROM promotion_audit").fetchone()[0]

    summary = {
        "schema": "cyber.plan20.precision_eval.v1",
        "label": "MODEL:rule-adjudicated",
        "measured": False,
        "protocol": "plan20_cross_repo_precision.py v1 (documented in the script header)",
        "seed": SEED,
        "scope": {
            "db": os.path.abspath(args.db),
            "db_sha256": hashlib.sha256(open(args.db, "rb").read()).hexdigest(),
            "repos": [r[0] for r in repos],
            "roots": [r[1] for r in repos],
            "symbols": len(symbols),
        },
        "n": n,
        "strata": {"includes": n_include, "proposals": n_proposal},
        "positives": positives,
        "include_accepted": include_accepted,
        "proposal_accepted": proposal_accepted,
        "precision_admitted": precision,
        "cp95_admitted": cp95_lower(tp, n_include),
        "precision_proposal_stratum": (
            proposal_accepted / n_proposal if n_proposal else float("nan")
        ),
        "cp95_proposal_stratum": cp95_lower(proposal_accepted, n_proposal),
        "recall_labelled_universe": recall,
        "confusion": {"tp": tp, "fp": fp, "fn": fn},
        "rejected_reasons": {},
        "controls": {
            "name_equality_precision": control_name_equality(symbols, labels),
            "shuffled_labels_precision": control_shuffled(labels),
        },
        "proposal_counts": {
            "open_proposal_pairs": proposal_pairs,
            "promotions": promotions,
            "promotion_audit_rows": audit_rows,
        },
        "verdict_admitted": (
            "PASS:cross-repo-precision"
            if n_include and cp95_lower(tp, n_include) >= 0.99
            else "RED:cross-repo-precision-below-floor"
        ),
        "limits": [
            "MODEL:rule-adjudicated labels, not an independent reviewer plane",
            "single-ledger scope: the sample is only as cross-repo as the indexed roots",
            f"{n_include} admitted edges cannot certify 0.99 unless every row is correct "
            "and n >= 299; at 150 all-correct the CP95 bound is ~0.980",
            "recall is over the sampled labelled universe, not over all true references",
        ],
    }
    for row in labels:
        if row["accepted"]:
            continue
        summary["rejected_reasons"][row["basis"]] = (
            summary["rejected_reasons"].get(row["basis"], 0) + 1
        )

    with open(args.out, "w", encoding="utf-8") as handle:
        handle.write("# Plan 20 REQ-A20-18 labelled edge set (MODEL:rule-adjudicated).\n")
        handle.write("# Generated by scripts/eval/plan20_cross_repo_precision.py;\n")
        handle.write("# NOT a benchmark and NOT a MEASURED claim.  Every row carries the\n")
        handle.write("# adjudication evidence in the basis column.  See the script header for\n")
        handle.write("# the fixed sampling and labelling protocol.\n")
        handle.write(f"# seed={SEED} n={n} positives={positives}\n")
        for row in labels:
            handle.write(
                f"{row['from_uid']}\t{row['to_uid']}\t{1 if row['accepted'] else 0}\t"
                f"{row['basis']}\n"
            )

    text = json.dumps(summary, indent=2, sort_keys=True)
    if args.summary_json:
        with open(args.summary_json, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
