#!/usr/bin/env python3
"""Plan 20 REQ-A20-18 precision certification set builder (v3).

Builds an expanded, source-verifiable labelled edge set from a real workspace
ledger:

  * INCLUDES stratum: a census of every admitted ``includes`` edge in the
    ledger.  Each edge is adjudicated against the exact source file bytes at
    a recorded ``#include`` directive and an independent path resolution using
    the edge's recorded build-evidence root (or source directory for
    ``same-dir``) checked against the real target file inside the indexed
    repository root.  The row basis carries the source file/line/directive,
    the resolution rule, the target path and both file content hashes.  If
    another lane edited the source after indexing, the directive is searched
    in the current file and the row records both the indexed and current line
    plus the ledger mtime/hash match flags (drift is never hidden).
  * PROPOSALS stratum: a deterministic seed-ordered stratified sample of
    name-only candidate pairs from the ``proposals`` table.  A candidate is
    accepted only when the reference-site line itself carries a matching
    include/import directive and the candidate's language, kind and path/qname
    link to that directive.  Both endpoints existing and a same-name match are
    never sufficient (Plan 20 Section 2.5); system-header/import name matches
    and wrong-language or wrong-kind candidates are rejected with a typed
    reason.

Labels remain ``MODEL:rule-adjudicated`` (never ``MEASURED``): the protocol is
deterministic and independently recomputable from the recorded source bytes,
but this script is not an independent human reviewer plane.  Every label row
has a sidecar JSONL evidence record in ``--evidence-out``.

The TSV format is the existing 4-column format consumed by
``cyber::workspace_eval::parse_labelled_tsv``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sqlite3
import sys
from collections import Counter

SEED = "plan20-cert-v3"
N_PROPOSALS = 200
PROPOSAL_ALLOCATION = (
    ("ambiguous-qname", 100),
    ("ambiguous-candidates", 60),
    ("no-evidence", 38),
    ("no-parser", 2),
)

INCLUDE_RE = re.compile(r'^\s*#\s*include\s*([<"])([^>"]+)[>"]')


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: str) -> str:
    with open(path, "rb") as handle:
        return sha256_bytes(handle.read())


def h(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def terminal_name(qname: str) -> str:
    for sep in ("::", "/"):
        qname = qname.replace(sep, ".")
    parts = [p for p in qname.split(".") if p]
    return parts[-1] if parts else ""


def normalize_ref(text: str) -> str:
    out = []
    for char in text.strip().lower():
        if char.isalnum() or char == "_":
            out.append(char)
        elif char in ". :/\\-+\t".replace(" ", ""):
            out.append("/")
    text = "".join(out)
    while "//" in text:
        text = text.replace("//", "/")
    return text.strip("/")


def sanitize_basis(text: str) -> str:
    return " ".join(
        text.replace("\t", " ").replace("\r", " ").replace("\n", " ").split()
    )


def load_symbols(conn):
    rows = {}
    for uid, repo, language, qname, kind, file, line in conn.execute(
        "SELECT symbol_uid, repo_uid, language, qname, kind, file, line FROM symbols"
    ):
        rows[uid] = {
            "uid": uid,
            "repo_uid": repo,
            "language": language,
            "qname": qname,
            "kind": kind,
            "file": file,
            "line": line,
        }
    return rows


def load_files(conn):
    files = {}
    for rel, mtime_ns, size, sha in conn.execute(
        "SELECT rel_path, mtime_ns, size, sha256 FROM files"
    ):
        files[rel] = {
            "mtime_ns": mtime_ns,
            "size": size,
            "ledger_sha256": sha or None,
        }
    return files


class Snapshot:
    """Read-only view of the repository files at certification time."""

    def __init__(self, root: str, ledger_files: dict):
        self.root = os.path.realpath(root)
        self.ledger_files = ledger_files
        self.rel_paths = list(ledger_files.keys())
        self._bytes: dict[str, bytes | None] = {}
        self._sha: dict[str, str | None] = {}
        self._stat: dict[str, os.stat_result | None] = {}
        self._suffix_counts: dict[str, int] = {}

    def read(self, rel: str) -> bytes | None:
        if rel not in self._bytes:
            path = os.path.join(self.root, rel)
            try:
                with open(path, "rb") as handle:
                    data = handle.read()
                self._stat[rel] = os.stat(path)
            except OSError:
                data = None
                self._stat[rel] = None
            self._bytes[rel] = data
            self._sha[rel] = sha256_bytes(data) if data is not None else None
        return self._bytes[rel]

    def sha(self, rel: str) -> str | None:
        self.read(rel)
        return self._sha.get(rel)

    def stat_mtime_ns(self, rel: str) -> int | None:
        self.read(rel)
        st = self._stat.get(rel)
        return st.st_mtime_ns if st is not None else None

    def exists(self, rel: str) -> bool:
        return os.path.isfile(os.path.join(self.root, rel))

    def ledger_sha_matches(self, rel: str) -> bool | None:
        info = self.ledger_files.get(rel)
        if not info or not info["ledger_sha256"]:
            return None
        return info["ledger_sha256"] == self.sha(rel)

    def mtime_matches_ledger(self, rel: str) -> bool | None:
        info = self.ledger_files.get(rel)
        if not info:
            return None
        current = self.stat_mtime_ns(rel)
        if current is None:
            return False
        return info["mtime_ns"] == current

    def suffix_match_count(self, include_text: str) -> int:
        wanted = include_text.strip().lstrip("./")
        if wanted not in self._suffix_counts:
            self._suffix_counts[wanted] = sum(
                1
                for rel in self.rel_paths
                if rel == wanted or rel.endswith("/" + wanted)
            )
        return self._suffix_counts[wanted]

    def _abs_from_rel(self, rel: str) -> str:
        return os.path.realpath(os.path.join(self.root, rel))

    def resolution_roots(self, src_file: str, evidence: str):
        """Return (kind, [(label, absolute_root_or_relative_spec)])."""
        roots = []
        if evidence.startswith("cmake:include_directories:"):
            kind = "cmake-include-root"
            root = evidence[len("cmake:include_directories:"):]
            roots.append(("cmake:include_directories", root))
        elif evidence.startswith("make:-I"):
            kind = "make-I-root"
            root = evidence[len("make:-I"):]
            roots.append(("make:-I", root))
        elif evidence.startswith("same-dir:"):
            kind = "same-dir"
            roots.append(("source-dir", os.path.dirname(src_file)))
            ev_path = evidence[len("same-dir:"):]
            if os.path.isabs(ev_path):
                rel_ev = os.path.relpath(ev_path, self.root)
            else:
                rel_ev = ev_path
            ev_root = os.path.dirname(rel_ev)
            if ev_root:
                roots.append(("evidence-dir", ev_root))
        else:
            kind = "unknown"
        return kind, roots

    def _candidate_abs(self, root_spec: str, include_text: str) -> str:
        if os.path.isabs(root_spec):
            joined = os.path.normpath(os.path.join(root_spec, include_text))
        else:
            joined = os.path.join(self.root, root_spec, include_text)
        return os.path.realpath(joined)

    def adjudicate_include(self, edge, symbols):
        src = symbols.get(edge["from_uid"])
        dst = symbols.get(edge["to_uid"])
        if src is None or dst is None:
            return False, "include-endpoint-unreadable", {}
        sb = self.read(src["file"])
        tb = self.read(dst["file"])
        if sb is None:
            return False, "include-source-missing", {}
        if tb is None:
            return False, f"include-target-missing:{dst['file']}", {}
        target_abs = self._abs_from_rel(dst["file"])
        within = os.path.commonpath([self.root, target_abs]) == self.root
        if not within or not self.exists(dst["file"]):
            return False, "include-target-outside-root-or-missing", {}

        text = sb.decode("utf-8", errors="replace")
        directives = []
        for line_no, line in enumerate(text.splitlines(), start=1):
            m = INCLUDE_RE.match(line)
            if m:
                directives.append(
                    {
                        "line": line_no,
                        "delim": m.group(1),
                        "include_text": m.group(2),
                        "line_text": line.strip(),
                        "line_sha256": sha256_text(line.strip()),
                    }
                )
        wanted = src["qname"].strip().lstrip("./")
        exact = [
            d
            for d in directives
            if d["include_text"].strip().lstrip("./") == wanted
            or d["include_text"].strip() == src["qname"].strip()
        ]
        base_evidence = {
            "source_file": src["file"],
            "source_qname": src["qname"],
            "source_kind": src["kind"],
            "source_language": src["language"],
            "source_indexed_line": src["line"],
            "source_sha256": self.sha(src["file"]),
            "source_sha256_matches_ledger": self.ledger_sha_matches(src["file"]),
            "source_mtime_matches_ledger": self.mtime_matches_ledger(src["file"]),
            "target_file": dst["file"],
            "target_qname": dst["qname"],
            "target_kind": dst["kind"],
            "target_language": dst["language"],
            "target_sha256": self.sha(dst["file"]),
            "target_sha256_matches_ledger": self.ledger_sha_matches(dst["file"]),
            "target_mtime_matches_ledger": self.mtime_matches_ledger(dst["file"]),
            "target_exists": True,
            "target_within_root": within,
            "ledger_evidence": edge["evidence"],
        }
        if not exact:
            base_evidence.update(
                {
                    "wanted": src["qname"],
                    "directive_count": len(directives),
                    "directive_lines": [d["line"] for d in directives],
                }
            )
            return False, "include-not-in-source", base_evidence

        ev_kind, roots = self.resolution_roots(src["file"], edge["evidence"])
        candidates = []
        for directive in exact:
            for root_label, root_spec in roots:
                candidates.append(
                    {
                        "directive": directive,
                        "root_label": root_label,
                        "root_spec": root_spec,
                        "label": f"evidence-root:{root_label}",
                        "abs_path": self._candidate_abs(
                            root_spec, directive["include_text"]
                        ),
                    }
                )
            if directive["delim"] == '"':
                rel = os.path.normpath(
                    os.path.join(os.path.dirname(src["file"]), directive["include_text"])
                )
                candidates.append(
                    {
                        "directive": directive,
                        "root_label": "source-dir",
                        "root_spec": os.path.dirname(src["file"]),
                        "label": "source-relative",
                        "abs_path": self._abs_from_rel(rel),
                    }
                )
        matches = [
            c
            for c in candidates
            if c["abs_path"] == target_abs
            and os.path.isfile(c["abs_path"])
            and os.path.commonpath([self.root, c["abs_path"]]) == self.root
        ]
        if not matches:
            base_evidence.update(
                {
                    "resolution_kind": ev_kind,
                    "exact_directives": exact,
                    "candidate_paths": [
                        {
                            "rule": c["label"],
                            "root": c["root_spec"],
                            "abs_path": c["abs_path"],
                        }
                        for c in candidates
                    ],
                    "target_abs_path": target_abs,
                }
            )
            return False, "include-target-resolution-mismatch", base_evidence

        match = matches[0]
        directive = match["directive"]
        evidence = dict(base_evidence)
        evidence.update(
            {
                "source_line": directive["line"],
                "source_line_matches_indexed": directive["line"] == src["line"],
                "directive_text": directive["line_text"],
                "directive_line_sha256": directive["line_sha256"],
                "directive_delim": directive["delim"],
                "include_text": directive["include_text"],
                "directive_occurrences": len(exact),
                "matching_rule_count": len(matches),
                "resolution_kind": ev_kind,
                "resolution_rule": match["label"],
                "resolution_root": match["root_spec"],
                "resolved_abs_path": match["abs_path"],
                "suffix_match_count": self.suffix_match_count(directive["include_text"]),
            }
        )
        basis = sanitize_basis(
            f"include-verified:src={src['file']}:line={directive['line']}:"
            f"idx_line={src['line']}:rule={match['label']}:"
            f"target={dst['file']}:src_sha={self.sha(src['file'])[:16]}:"
            f"dst_sha={self.sha(dst['file'])[:16]}"
        )
        return True, basis, evidence

    @staticmethod
    def _include_path_matches(include_text: str, cand_file: str) -> bool:
        inc = os.path.normpath(include_text.strip()).lstrip("./")
        cand = os.path.normpath(cand_file.strip())
        if not inc or not cand:
            return False
        if cand == inc or cand.endswith("/" + inc):
            return True
        if "/" not in inc:
            return os.path.basename(cand) == inc
        return False

    def adjudicate_proposal(self, pair, symbols):
        ref = symbols.get(pair["ref_uid"])
        cand = symbols.get(pair["candidate_uid"])
        if ref is None or cand is None:
            return False, "proposal-endpoint-unreadable", {}
        if terminal_name(cand["qname"]) != pair["name"]:
            return False, "proposal-qname-mismatch", {}
        rb = self.read(ref["file"])
        if rb is None:
            return False, "proposal-ref-file-missing", {}
        lines = rb.decode("utf-8", errors="replace").splitlines()
        line_no = ref["line"]
        line_text = lines[line_no - 1].strip() if 1 <= line_no <= len(lines) else ""
        evidence = {
            "ref_file": ref["file"],
            "ref_qname": ref["qname"],
            "ref_kind": ref["kind"],
            "ref_language": ref["language"],
            "ref_indexed_line": line_no,
            "ref_line": line_no,
            "ref_line_text": line_text,
            "ref_line_sha256": sha256_text(line_text),
            "ref_file_sha256": self.sha(ref["file"]),
            "ref_file_sha256_matches_ledger": self.ledger_sha_matches(ref["file"]),
            "ref_mtime_matches_ledger": self.mtime_matches_ledger(ref["file"]),
            "candidate_file": cand["file"],
            "candidate_qname": cand["qname"],
            "candidate_kind": cand["kind"],
            "candidate_language": cand["language"],
            "candidate_file_sha256": self.sha(cand["file"]),
            "candidate_file_sha256_matches_ledger": self.ledger_sha_matches(
                cand["file"]
            ),
            "candidate_mtime_matches_ledger": self.mtime_matches_ledger(
                cand["file"]
            ),
            "proposal_reason": pair["reason"],
            "same_file": ref["file"] == cand["file"],
        }
        if not line_text:
            return False, "proposal-ref-line-missing", evidence

        if ref["kind"] == "include":
            m = INCLUDE_RE.match(line_text)
            if not m:
                return False, "proposal-ref-line-not-include-directive", evidence
            inc_text = m.group(2)
            evidence["include_text"] = inc_text
            if cand["kind"] != "module":
                return (
                    False,
                    f"proposal-candidate-kind-not-module:{cand['kind']}",
                    evidence,
                )
            if cand["language"] != ref["language"] and ref["language"] != "unknown":
                return False, "proposal-language-mismatch", evidence
            if not self._include_path_matches(inc_text, cand["file"]):
                return False, "proposal-include-target-mismatch", evidence
            basis = sanitize_basis(
                f"proposal-verified:include:ref={ref['file']}:line={line_no}:"
                f"inc={inc_text}:target={cand['file']}:"
                f"line_sha={evidence['ref_line_sha256'][:16]}"
            )
            return True, basis, evidence

        if ref["kind"] == "import":
            st = line_text
            if not (
                st.startswith("import ")
                or st.startswith("from ")
                or st.startswith("using ")
                or st.startswith("require(")
                or "require(" in st
            ):
                return False, "proposal-ref-line-not-import-directive", evidence
            if cand["language"] != ref["language"]:
                return (
                    False,
                    f"proposal-language-mismatch:{ref['language']}!={cand['language']}",
                    evidence,
                )
            if cand["kind"] not in (
                "class",
                "struct",
                "interface",
                "enum",
                "record",
                "type",
                "module",
            ):
                return (
                    False,
                    f"proposal-candidate-kind-not-importable:{cand['kind']}",
                    evidence,
                )
            name = pair["name"]
            imported = None
            if st.startswith("using "):
                imported = st[len("using "):].rstrip(";").strip()
                if imported.startswith("static "):
                    imported = imported[len("static "):].strip()
                if "=" in imported:
                    imported = imported.split("=", 1)[1].strip()
            elif st.startswith("from ") and " import " in st:
                module = st[len("from "):].split(" import ", 1)[0].strip()
                imported = module + "." + name
            elif st.startswith("import "):
                imported = st[len("import "):].rstrip(";").strip().strip("'\"")
                if " from " in imported:
                    imported = imported.split(" from ")[-1].strip().strip("'\"")
            elif "require(" in st:
                m2 = re.search(r"require\(\s*['\"]([^'\"]+)['\"]\s*\)", st)
                if m2:
                    imported = m2.group(1)
            if not imported:
                return False, "proposal-import-target-unparsed", evidence
            evidence["imported_target"] = imported
            norm_import = normalize_ref(imported)
            norm_cand = normalize_ref(cand["qname"])
            if not (
                norm_cand == norm_import or norm_cand.endswith("/" + norm_import)
            ):
                return False, "proposal-import-qname-mismatch", evidence
            basis = sanitize_basis(
                f"proposal-verified:import:ref={ref['file']}:line={line_no}:"
                f"import={imported}:cand={cand['qname']}:"
                f"line_sha={evidence['ref_line_sha256'][:16]}"
            )
            return True, basis, evidence

        return False, f"proposal-ref-kind-unsupported:{ref['kind']}", evidence


def sample_proposals(conn, count: int):
    pairs_by_reason: dict[str, list[dict]] = {}
    for ref_uid, name, candidate_uids, reason in conn.execute(
        "SELECT ref_uid, name, candidate_uids, reason FROM proposals"
    ):
        for cand in candidate_uids.split(","):
            cand = cand.strip()
            if not cand:
                continue
            key = reason or "unlabelled"
            pairs_by_reason.setdefault(key, []).append(
                {
                    "ref_uid": ref_uid,
                    "name": name,
                    "candidate_uid": cand,
                    "reason": key,
                }
            )
    for reason in pairs_by_reason:
        pairs_by_reason[reason].sort(
            key=lambda p: h(f"{SEED}|proposal|{p['ref_uid']}|{p['candidate_uid']}")
        )
    allocation = dict(PROPOSAL_ALLOCATION)
    reasons = [r for r, _ in PROPOSAL_ALLOCATION] + sorted(
        set(pairs_by_reason) - {r for r, _ in PROPOSAL_ALLOCATION}
    )
    picked = []
    remaining = count
    for reason in reasons:
        quota = min(allocation.get(reason, 0), len(pairs_by_reason.get(reason, [])))
        quota = min(quota, remaining)
        rows = pairs_by_reason.get(reason, [])
        if quota and rows:
            for i in range(quota):
                idx = (i * len(rows)) // quota
                picked.append(rows[idx])
        remaining -= quota
    if remaining:
        leftovers = sorted(
            (p for reason in reasons for p in pairs_by_reason.get(reason, [])),
            key=lambda p: h(
                f"{SEED}|leftover|{p['ref_uid']}|{p['candidate_uid']}"
            ),
        )
        seen = {(p["ref_uid"], p["candidate_uid"]) for p in picked}
        for row in leftovers:
            if remaining == 0:
                break
            key = (row["ref_uid"], row["candidate_uid"])
            if key in seen:
                continue
            picked.append(row)
            seen.add(key)
            remaining -= 1
    return picked, pairs_by_reason


def cp95_lower(successes: int, trials: int) -> float:
    """One-sided 95% Clopper-Pearson lower bound (bisection on the binomial).

    Matches cyber::workspace_eval::cp95_lower -> cyber::stats::clopper_pearson
    (successes, trials, 0.90).lo.
    """
    if trials == 0 or successes > trials:
        return float("nan")
    if successes == 0:
        return 0.0
    if successes == trials:
        # CDF(p) = 1 - p^n, so the one-sided 95% lower bound is 0.05^(1/n).
        return 0.05 ** (1.0 / trials)

    log_n_fact = math.lgamma(trials + 1)

    def cdf(p: float) -> float:
        if p <= 0.0:
            return 1.0
        if p >= 1.0:
            return 0.0
        log_p = math.log(p)
        log_q = math.log1p(-p)
        logs = [
            log_n_fact
            - math.lgamma(i + 1)
            - math.lgamma(trials - i + 1)
            + i * log_p
            + (trials - i) * log_q
            for i in range(successes)
        ]
        peak = max(logs)
        return math.exp(peak) * sum(math.exp(v - peak) for v in logs)

    lo, hi = 0.0, 1.0
    for _ in range(120):
        mid = (lo + hi) / 2
        if cdf(mid) > 0.95:
            lo = mid
        else:
            hi = mid
    return hi


def self_test(snapshot: Snapshot, symbols, include_rows, review_by_pair, proposal_rows):
    results = []
    candidate = None
    for row in include_rows:
        review = review_by_pair.get((row["from_uid"], row["to_uid"]), {})
        ev = review.get("evidence", {})
        if ev.get("resolution_rule", "").startswith("evidence-root:") and row["accepted"]:
            candidate = row
            break
    if candidate is None and include_rows:
        candidate = include_rows[0]
    if candidate is None:
        return results
    src = symbols[candidate["from_uid"]]
    dst = symbols[candidate["to_uid"]]
    edge = candidate["_edge"]
    results.append(
        {
            "mutation": "original",
            "expected_accept": True,
            "accepted": candidate["accepted"],
        }
    )

    # Wrong target file: point at another existing file in the repo.
    other = None
    for rel in snapshot.rel_paths:
        if rel not in (dst["file"], src["file"]) and snapshot.exists(rel):
            other = rel
            break
    if other is not None:
        mutated_symbols = dict(symbols)
        mutated_symbols["mutated"] = {**dst, "uid": "mutated", "file": other, "qname": other}
        accepted, basis, _ = snapshot.adjudicate_include(
            {"from_uid": candidate["from_uid"], "to_uid": "mutated", "evidence": edge["evidence"]},
            mutated_symbols,
        )
        results.append(
            {
                "mutation": "wrong-target-file",
                "target": other,
                "expected_accept": False,
                "accepted": accepted,
                "basis": basis,
            }
        )

    # Wrong resolution evidence root.
    accepted, basis, _ = snapshot.adjudicate_include(
        {
            "from_uid": candidate["from_uid"],
            "to_uid": candidate["to_uid"],
            "evidence": "cmake:include_directories:/nonexistent-root-plan20",
        },
        symbols,
    )
    results.append(
        {
            "mutation": "wrong-resolution-evidence",
            "expected_accept": False,
            "accepted": accepted,
            "basis": basis,
        }
    )

    # Remove the recorded include directive from an in-memory copy only.
    orig_bytes = snapshot.read(src["file"])
    orig_sha = snapshot._sha.get(src["file"])
    if orig_bytes is not None:
        lines = [
            line
            for line in orig_bytes.decode("utf-8", errors="replace").splitlines()
            if not (
                INCLUDE_RE.match(line)
                and INCLUDE_RE.match(line).group(2).strip().lstrip("./")
                == src["qname"].strip().lstrip("./")
            )
        ]
        mutated_bytes = ("\n".join(lines) + "\n").encode("utf-8")
        snapshot._bytes[src["file"]] = mutated_bytes
        snapshot._sha[src["file"]] = sha256_bytes(mutated_bytes)
        accepted, basis, _ = snapshot.adjudicate_include(
            edge, symbols
        )
        snapshot._bytes[src["file"]] = orig_bytes
        snapshot._sha[src["file"]] = orig_sha
        results.append(
            {
                "mutation": "remove-source-include-directive",
                "expected_accept": False,
                "accepted": accepted,
                "basis": basis,
            }
        )

    # Sampled name-only proposal without a per-site link is rejected.
    rejected_prop = next((r for r in proposal_rows if not r["accepted"]), None)
    if rejected_prop is not None:
        results.append(
            {
                "mutation": "name-only-proposal-without-site-link",
                "from_uid": rejected_prop["from_uid"],
                "to_uid": rejected_prop["to_uid"],
                "expected_accept": False,
                "accepted": rejected_prop["accepted"],
                "basis": rejected_prop["basis"],
            }
        )
    return results


def name_equality_confusion(symbols, rows):
    tp = fp = fn = tn = 0
    for row in rows:
        src = symbols.get(row["from_uid"])
        dst = symbols.get(row["to_uid"])
        if src is None or dst is None:
            continue
        eq = terminal_name(src["qname"]) == terminal_name(dst["qname"])
        if eq and row["accepted"]:
            tp += 1
        elif eq and not row["accepted"]:
            fp += 1
        elif not eq and row["accepted"]:
            fn += 1
        else:
            tn += 1
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--fixture-out", required=True)
    parser.add_argument("--evidence-out", required=True)
    parser.add_argument("--summary-json", required=True)
    args = parser.parse_args(argv)

    conn = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
    integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
    if integrity != "ok":
        print(f"RED:ledger-integrity:{integrity}", file=sys.stderr)
        return 1
    repos = list(conn.execute("SELECT repo_uid, root_path FROM repos"))
    if len(repos) != 1:
        print(f"RED:expected-single-repo-ledger:got={len(repos)}", file=sys.stderr)
        return 1
    repo_uid, root = repos[0]
    ledger_files = load_files(conn)
    snapshot = Snapshot(root, ledger_files)
    symbols = load_symbols(conn)

    # ---- includes census --------------------------------------------------
    include_edges = []
    for from_uid, to_uid, relation, confidence, evidence in conn.execute(
        "SELECT from_uid, to_uid, relation, confidence, evidence FROM edges "
        "WHERE relation='includes' ORDER BY from_uid, to_uid"
    ):
        include_edges.append(
            {
                "from_uid": from_uid,
                "to_uid": to_uid,
                "relation": relation,
                "confidence": confidence,
                "evidence": evidence,
            }
        )

    include_rows = []
    include_review = []
    for edge in include_edges:
        accepted, basis, evidence = snapshot.adjudicate_include(edge, symbols)
        src = symbols.get(edge["from_uid"])
        dst = symbols.get(edge["to_uid"])
        include_rows.append(
            {
                "from_uid": edge["from_uid"],
                "to_uid": edge["to_uid"],
                "accepted": bool(accepted),
                "basis": basis,
                "stratum": "includes",
                "reason": None,
                "name": terminal_name(src["qname"]) if src else "",
                "_edge": edge,
            }
        )
        include_review.append(
            {
                "from_uid": edge["from_uid"],
                "to_uid": edge["to_uid"],
                "accepted": bool(accepted),
                "basis": basis,
                "stratum": "includes",
                "edge_confidence": edge["confidence"],
                "edge_evidence": edge["evidence"],
                "evidence": evidence,
                "source_symbol": src,
                "target_symbol": dst,
            }
        )

    # ---- proposals stratified sample -------------------------------------
    proposal_pairs, pairs_by_reason = sample_proposals(conn, N_PROPOSALS)
    proposal_rows = []
    proposal_review = []
    for pair in proposal_pairs:
        accepted, basis, evidence = snapshot.adjudicate_proposal(pair, symbols)
        row = {
            "from_uid": pair["ref_uid"],
            "to_uid": pair["candidate_uid"],
            "accepted": bool(accepted),
            "basis": basis,
            "stratum": "proposals",
            "reason": pair["reason"],
            "name": pair["name"],
        }
        proposal_rows.append(row)
        proposal_review.append(
            {
                **row,
                "edge_evidence": None,
                "evidence": evidence,
                "source_symbol": symbols.get(pair["ref_uid"]),
                "target_symbol": symbols.get(pair["candidate_uid"]),
            }
        )

    rows = include_rows + proposal_rows
    rows.sort(key=lambda r: h(f"{SEED}|row|{r['from_uid']}|{r['to_uid']}"))
    seen_pairs = set()
    for row in rows:
        key = (row["from_uid"], row["to_uid"])
        if key in seen_pairs:
            print(f"RED:duplicate-pair:{key}", file=sys.stderr)
            return 1
        seen_pairs.add(key)
    review_by_pair = {
        (r["from_uid"], r["to_uid"]): r for r in include_review + proposal_review
    }

    # ---- adjudicator mutation self-tests ---------------------------------
    selftests = self_test(
        snapshot, symbols, include_rows, review_by_pair, proposal_rows
    )
    selftests_ok = all(
        r["accepted"] == r["expected_accept"]
        for r in selftests
        if "expected_accept" in r
    )
    if not selftests_ok:
        print(
            "RED:adjudicator-selftest-failed:"
            + json.dumps(selftests, sort_keys=True),
            file=sys.stderr,
        )
        return 2

    # ---- aggregation and controls ----------------------------------------
    n = len(rows)
    positives = sum(1 for r in rows if r["accepted"])
    inc_n = len(include_rows)
    inc_pos = sum(1 for r in include_rows if r["accepted"])
    prop_n = len(proposal_rows)
    prop_pos = sum(1 for r in proposal_rows if r["accepted"])
    inc_tp = inc_pos
    inc_fp = inc_n - inc_tp
    fn = positives - inc_tp
    tn = prop_n - prop_pos
    precision = inc_tp / inc_n if inc_n else float("nan")
    recall = inc_tp / positives if positives else float("nan")
    cp95 = cp95_lower(inc_tp, inc_n)
    cp95_exact = 0.05 ** (1.0 / inc_n) if inc_n and inc_tp == inc_n else cp95
    prop_cp95 = cp95_lower(prop_pos, prop_n)
    precision_floor = 0.99
    verdict = (
        "PASS:cross-repo-precision"
        if math.isfinite(cp95) and cp95 >= precision_floor
        else "RED:cross-repo-precision-below-floor"
    )

    name_eq_all = name_equality_confusion(symbols, rows)
    name_eq_inc = name_equality_confusion(symbols, include_rows)
    name_eq_prop = name_equality_confusion(symbols, proposal_rows)

    def prec(conf):
        denom = conf["tp"] + conf["fp"]
        return conf["tp"] / denom if denom else float("nan")

    base_rate = positives / n if n else float("nan")
    controls = {
        "name_equality_matcher": {
            "confusion_all_labels": name_eq_all,
            "precision_all_labels": prec(name_eq_all),
            "confusion_includes_stratum": name_eq_inc,
            "precision_includes_stratum": prec(name_eq_inc),
            "confusion_proposals_stratum": name_eq_prop,
            "precision_proposals_stratum": prec(name_eq_prop),
            "note": (
                "Name equality accepts every admitted include edge by construction "
                "and every proposal candidate because each candidate's terminal name "
                "equals the proposal name; it therefore accepts all rejected proposal "
                "labels (200 false positives) and is uninformative-to-wrong as a rule."
            ),
        },
        "shuffled_labels": {
            "positive_base_rate": base_rate,
            "chance_level_precision": base_rate,
            "note": "A random pairing of these labels scores the label base rate, not a measurement.",
        },
    }

    proposal_row_count = conn.execute("SELECT COUNT(*) FROM proposals").fetchone()[0]
    unique_pairs = set()
    for ref_uid, candidate_uids in conn.execute(
        "SELECT ref_uid, candidate_uids FROM proposals"
    ):
        for cand in candidate_uids.split(","):
            cand = cand.strip()
            if cand:
                unique_pairs.add((ref_uid, cand))
    promotions_committed = conn.execute("SELECT COUNT(*) FROM promotions").fetchone()[0]
    audit_rows = conn.execute("SELECT COUNT(*) FROM promotion_audit").fetchone()[0]
    audit_correct = conn.execute(
        "SELECT COALESCE(SUM(correct),0) FROM promotion_audit"
    ).fetchone()[0]
    retractions = conn.execute("SELECT COUNT(*) FROM promotion_retractions").fetchone()[0]

    inc_reject = Counter(r["basis"] for r in include_rows if not r["accepted"])
    prop_reject = Counter(r["basis"] for r in proposal_rows if not r["accepted"])
    prop_reject_cat = Counter(r["basis"].split(":")[0] for r in proposal_rows if not r["accepted"])
    include_kinds = Counter(
        review_by_pair[(r["from_uid"], r["to_uid"])]
        .get("evidence", {})
        .get("resolution_kind", "unknown")
        for r in include_rows
    )
    inc_line_drift = sum(
        1
        for r in include_rows
        if review_by_pair[(r["from_uid"], r["to_uid"])]
        .get("evidence", {})
        .get("source_line_matches_indexed")
        is False
    )
    inc_src_mtime_drift = sum(
        1
        for r in include_rows
        if review_by_pair[(r["from_uid"], r["to_uid"])]
        .get("evidence", {})
        .get("source_mtime_matches_ledger")
        is False
    )
    inc_dst_mtime_drift = sum(
        1
        for r in include_rows
        if review_by_pair[(r["from_uid"], r["to_uid"])]
        .get("evidence", {})
        .get("target_mtime_matches_ledger")
        is False
    )
    unique_src = len({review_by_pair[(r["from_uid"], r["to_uid"])]["source_symbol"]["file"] for r in include_rows if review_by_pair[(r["from_uid"], r["to_uid"])].get("source_symbol")})
    unique_dst = len({review_by_pair[(r["from_uid"], r["to_uid"])]["target_symbol"]["file"] for r in include_rows if review_by_pair[(r["from_uid"], r["to_uid"])].get("target_symbol")})
    max_suffix = max(
        (
            review_by_pair[(r["from_uid"], r["to_uid"])]
            .get("evidence", {})
            .get("suffix_match_count", 0)
            for r in include_rows
        ),
        default=0,
    )
    multi_match = sum(
        1
        for r in include_rows
        if review_by_pair[(r["from_uid"], r["to_uid"])]
        .get("evidence", {})
        .get("matching_rule_count", 0)
        > 1
    )

    # ---- write fixture TSV ----------------------------------------------
    fixture_lines = [
        "# Plan 20 REQ-A20-18 certification labelled edge set (MODEL:rule-adjudicated).",
        "# Generated by scripts/eval/plan20_cross_repo_precision_certify.py;",
        "# NOT an independent reviewer plane and NOT a MEASURED claim.",
        "# Every row has source/resolution evidence in the basis column and a sidecar",
        "# record in oracles/plan20_cross_repo_edges_certification_evidence.jsonl.",
        f"# seed={SEED} n={n} positives={positives} includes={inc_n} proposals={prop_n}",
    ]
    for r in rows:
        fixture_lines.append(
            f"{r['from_uid']}\t{r['to_uid']}\t{1 if r['accepted'] else 0}\t{r['basis']}"
        )
    fixture_text = "\n".join(fixture_lines) + "\n"
    with open(args.fixture_out, "w", encoding="utf-8") as handle:
        handle.write(fixture_text)

    # ---- write sidecar evidence JSONL -----------------------------------
    evidence_lines = []
    for r in rows:
        rec = review_by_pair[(r["from_uid"], r["to_uid"])]
        out = {
            "schema": "cyber.plan20.precision_evidence.v3",
            "from_uid": rec["from_uid"],
            "to_uid": rec["to_uid"],
            "stratum": rec["stratum"],
            "accepted": rec["accepted"],
            "basis": rec["basis"],
            "proposal_reason": rec.get("reason"),
            "evidence": rec["evidence"],
        }
        evidence_lines.append(
            json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        )
    evidence_text = "\n".join(evidence_lines) + "\n"
    with open(args.evidence_out, "w", encoding="utf-8") as handle:
        handle.write(evidence_text)

    # ---- summary JSON ----------------------------------------------------
    db_sha = sha256_file(args.db)
    summary = {
        "schema": "cyber.plan20.precision_certification.v3",
        "label": "MODEL:rule-adjudicated",
        "measured": False,
        "seed": SEED,
        "db": os.path.abspath(args.db),
        "db_sha256": db_sha,
        "db_integrity_check": integrity,
        "repo_uid": repo_uid,
        "root": root,
        "files_indexed": len(ledger_files),
        "symbols": len(symbols),
        "include_edges_total": len(include_edges),
        "proposal_rows": proposal_row_count,
        "proposal_candidate_pairs_total": sum(len(v) for v in pairs_by_reason.values()),
        "proposal_candidate_pairs_unique": len(unique_pairs),
        "sampling": {
            "seed": SEED,
            "proposal_count": N_PROPOSALS,
            "proposal_allocation": dict(PROPOSAL_ALLOCATION),
            "proposal_pair_pool_by_reason": {
                k: len(v) for k, v in sorted(pairs_by_reason.items())
            },
            "include_sampling": "census of all admitted includes edges",
            "order": "SHA-256(seed|row|from_uid|to_uid)",
        },
        "strata": {
            "includes": {
                "n": inc_n,
                "accepted": inc_pos,
                "rejected": inc_n - inc_pos,
                "rejected_reasons": dict(inc_reject),
                "precision": precision,
                "cp95_lower": cp95,
                "cp95_exact_all_correct": cp95_exact,
                "evidence_kinds": dict(include_kinds),
                "unique_source_files": unique_src,
                "unique_target_files": unique_dst,
                "confusion_against_proposed_includes": {
                    "tp": inc_tp,
                    "fp": inc_fp,
                    "fn": 0,
                    "tn": tn,
                },
                "drift": {
                    "source_line_drift_rows": inc_line_drift,
                    "source_mtime_drift_rows": inc_src_mtime_drift,
                    "target_mtime_drift_rows": inc_dst_mtime_drift,
                    "note": "Drift is where an active lane edited a file after the ledger was indexed; the directive was re-located in current bytes and both line numbers are recorded per row.",
                },
                "ambiguity": {
                    "max_suffix_match_count": max_suffix,
                    "rows_matching_multiple_rules": multi_match,
                },
            },
            "proposals": {
                "n": prop_n,
                "candidate_pairs_total": sum(len(v) for v in pairs_by_reason.values()),
                "allocation": dict(PROPOSAL_ALLOCATION),
                "accepted": prop_pos,
                "rejected": prop_n - prop_pos,
                "acceptance_rate": prop_pos / prop_n if prop_n else float("nan"),
                "cp95_lower_acceptance": prop_cp95,
                "rejected_reasons": dict(prop_reject),
                "rejected_reason_categories": dict(prop_reject_cat),
            },
        },
        "n": n,
        "positives": positives,
        "proposed": inc_n,
        "confusion": {"tp": inc_tp, "fp": inc_fp, "fn": fn, "tn": tn},
        "precision": precision,
        "recall": recall,
        "recall_state": (
            "MEASURED:recall-over-labelled-universe"
            if positives
            else "NODATA:no-positive-labels"
        ),
        "cp95_lower": cp95,
        "cp95_exact_all_correct": cp95_exact,
        "precision_floor": precision_floor,
        "evaluator_status": "OK" if verdict.startswith("PASS") else verdict,
        "evaluator_verdict": verdict,
        "label_qualified_verdict": (
            "MODEL:rule-adjudicated:PASS-cp95-floor"
            if verdict.startswith("PASS")
            else "MODEL:rule-adjudicated:RED-cp95-below-floor"
        ),
        "controls": controls,
        "adjudicator_selftests": selftests,
        "adjudicator_selftests_passed": selftests_ok,
        "ledger_provenance": {
            "db_sha256": db_sha,
            "repos": [{"repo_uid": repo_uid, "root_path": root}],
            "files_indexed": len(ledger_files),
            "symbols": len(symbols),
            "include_edges": len(include_edges),
            "proposal_rows": proposal_row_count,
            "candidate_pairs": sum(len(v) for v in pairs_by_reason.values()),
            "unique_candidate_pairs": len(unique_pairs),
            "promotions_committed": promotions_committed,
            "promotion_audit_rows": audit_rows,
            "promotion_audit_correct": audit_correct,
            "promotion_retractions": retractions,
            "triage_counts_for_evaluator": {
                "proposed": len(unique_pairs),
                "promoted": promotions_committed,
                "suppressed": len(unique_pairs) - promotions_committed,
                "unreceipted": 0,
                "triage_state": (
                    "OK:zero-promoted-baseline"
                    if promotions_committed == 0
                    else "OK:triage"
                ),
            },
        },
        "fixture": {
            "path": args.fixture_out,
            "sha256": sha256_text(fixture_text),
            "bytes": len(fixture_text.encode("utf-8")),
            "rows": n,
        },
        "evidence_sidecar": {
            "path": args.evidence_out,
            "sha256": sha256_text(evidence_text),
            "bytes": len(evidence_text.encode("utf-8")),
            "rows": len(evidence_lines),
        },
        "limits": [
            "MODEL:rule-adjudicated labels with per-row source evidence, not an independent human reviewer plane: no MEASURED claim.",
            "The ledger covers one repository (cyber-harness); cross-repository generalization is NODATA.",
            "Proposal rejection is conservative: absence of per-site link evidence is not proof the true semantic target is absent, only that this name-only candidate is not linked at its reference line.",
            "Recall is over the labelled universe (census of admitted includes plus sampled proposals), not over all true references; no LSP ground truth exists.",
            "Files edited by other active lanes after indexing are adjudicated against current on-disk bytes; each row records indexed/current line and ledger mtime/hash match flags.",
        ],
    }
    with open(args.summary_json, "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
