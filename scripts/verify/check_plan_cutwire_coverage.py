#!/usr/bin/env python3
"""Plan 00-11 cut-wire coverage check.

Verifies that the additive Plans 00-11 registry
(src/metrology/contract_registry_plans_00_11.inc) is a truthful, complete
index of the cut-wire ids named by the plan corpus:

  1. every distinct non-numeric ``CW_*`` id named by plans 01..11 has exactly
     one registry row (family prefixes like ``CW_A01_`` and bare ``CW_32``
     prose wildcards are not ids and are ignored);
  2. numeric ``CW_<plan>_<nn>`` ids resolve through their own registry tables
     (Plan 30/31/32-39/44) or are declared as typed NODATA foreign ids;
  3. registry ids are unique and never numeric (so they cannot collide with
     the other tables);
  4. no ``RUNNABLE`` row lacks a canonical probe: it must name
     ``./build/<runner>`` and either ``tests/<runner>.cpp`` or
     ``build/<runner>`` must exist;
  5. a ``DECLARED`` row types the absence (``DECLARED`` or ``NODATA:...``);
  6. every ``alias_of`` resolves to a registered wire;
  7. every ``owner_file`` exists.

Exit codes: 0 all invariants hold, 1 at least one violation.  NODATA rows are
counted and printed but are not a failure - they are honest absences, never a
pass.

Usage: python3 scripts/verify/check_plan_cutwire_coverage.py [--root DIR] [-v]
"""

from __future__ import annotations

import argparse
import collections
import re
import sys
from pathlib import Path

CW_RE = re.compile(r"CW_[A-Za-z0-9_]+")
NUMERIC_RE = re.compile(r"^CW_\d\d_\d\d$")

REGISTRY_INC = Path("src/metrology/contract_registry_plans_00_11.inc")
EXISTING_INCS = (
    Path("src/metrology/contract_registry_p31.inc"),
    Path("src/metrology/contract_registry_p32_39.inc"),
    Path("src/metrology/contract_registry_p44.inc"),
)
REGISTRY_CPP = Path("src/metrology/contract_registry.cpp")

# Named by plans 01..11 but owned by a plan whose registry table does not
# exist yet.  Declared, never silently dropped; a stale declaration (the id
# became registered) is a failure.
FOREIGN_NODATA = {
    f"CW_40_{n:02d}": "NODATA:plan40-table-not-reachable-via-find-cutwire"
    for n in range(1, 19)
}

# POD arrays that find_cutwire() actually searches.  kPlan40Cutwires lives in
# the Plans 32-39 include but is not exposed by find_cutwire(), so its ids are
# declared foreign above instead of being silently counted as covered.
COVERED_ARRAYS = {
    "kPlan30Cutwires", "kPlan31Cutwires", "kPlan32_39Cutwires", "kPlan44Cutwires",
}


def is_fragment(token: str) -> bool:
    """`CW_A01_` family prefixes and `CW_32` plan wildcards are not ids."""
    return token.endswith("_") or bool(re.fullmatch(r"CW_\d\d", token))


def parse_row(line: str) -> dict[str, str] | None:
    """One `{"ID", "NN", "Lx", ...}` row of the generated include."""
    if not line.lstrip().startswith("{\"CW_"):
        return None
    values = re.findall(r'"([^"]*)"', line)
    if len(values) < 8:
        return None
    keys = ("id", "plan", "owner_plane", "owner_file", "red_token",
            "canonical_probe", "probe_status", "alias_of")
    return dict(zip(keys, values))


def parse_registry(path: Path) -> list[dict[str, str]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        row = parse_row(line)
        if row is not None:
            rows.append(row)
    return rows


def covered_numeric_ids(root: Path) -> set[str]:
    """Numeric ids inside the POD arrays find_cutwire() searches.

    Comment mentions and other arrays (kPlan40Cutwires) do not count: a bare
    prose reference is not a registration.
    """
    ids: set[str] = set()
    for path in (REGISTRY_CPP, *EXISTING_INCS):
        current = None
        for line in (root / path).read_text(encoding="utf-8").splitlines():
            decl = re.findall(r"\b(kPlan\w+)\s*(?=[\[=])", line)
            if decl:
                current = decl[-1]
            if current not in COVERED_ARRAYS:
                continue
            stripped = line.lstrip()
            if stripped.startswith('{"CW_') or stripped.startswith('{.id = "CW_'):
                ids.update(t for t in CW_RE.findall(line) if NUMERIC_RE.match(t))
    return ids


def plan_tokens(root: Path, low: int = 1, high: int = 11) -> set[str]:
    tokens: set[str] = set()
    plan_dir = root / "plans" / "plans"
    for path in sorted(plan_dir.glob("*.md")):
        try:
            number = int(path.name[:2])
        except ValueError:
            continue
        if low <= number <= high:
            tokens.update(CW_RE.findall(path.read_text(encoding="utf-8")))
    return tokens


def probe_runner(probe: str) -> str:
    match = re.search(r"build/([A-Za-z0-9_-]+)", probe)
    return match.group(1) if match else ""


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path,
                        help="repository root (default: two levels above this script)")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    root = args.root.resolve() if args.root else Path(__file__).resolve().parents[2]
    violations: list[str] = []

    if not (root / REGISTRY_INC).is_file():
        print(f"FAIL missing registry include: {root / REGISTRY_INC}")
        return 1

    rows = parse_registry(root / REGISTRY_INC)
    # Determinism: the same file parsed twice yields the same rows.
    if rows != parse_registry(root / REGISTRY_INC):
        violations.append("registry parse is not deterministic")

    by_id: dict[str, dict[str, str]] = {}
    for row in rows:
        cid = row["id"]
        if not cid.startswith("CW_") or len(cid) < 4:
            violations.append(f"invalid id: {cid!r}")
        elif NUMERIC_RE.match(cid):
            violations.append(f"numeric id belongs to a plan table: {cid}")
        elif cid in by_id:
            violations.append(f"duplicate id: {cid}")
        by_id[cid] = row

    for row in rows:
        cid = row["id"]
        if not row["plan"]:
            violations.append(f"empty plan: {cid}")
        if not re.fullmatch(r"L(10|[0-9])", row["owner_plane"]):
            violations.append(f"invalid plane: {cid}:{row['owner_plane']}")
        if not row["owner_file"]:
            violations.append(f"empty owner file: {cid}")
        elif not (root / row["owner_file"]).exists():
            violations.append(f"owner file missing: {cid}:{row['owner_file']}")
        if not row["red_token"] or not re.match(
                r"(NEGATIVE-CONTROL|RED|NODATA|REFUSE|BLOCK|FAIL):", row["red_token"]):
            violations.append(f"invalid red token: {cid}:{row['red_token']}")
        if not row["canonical_probe"]:
            violations.append(f"empty canonical probe: {cid}")
        status = row["probe_status"]
        if status not in ("RUNNABLE", "DECLARED"):
            violations.append(f"untyped probe status: {cid}:{status}")
        if status == "RUNNABLE":
            runner = probe_runner(row["canonical_probe"])
            if not runner:
                violations.append(f"RUNNABLE without a runner path: {cid}")
            elif not ((root / "tests" / f"{runner}.cpp").is_file()
                      or (root / "build" / runner).is_file()):
                violations.append(f"RUNNABLE runner missing: {cid}:{runner}")
        if status == "DECLARED":
            probe = row["canonical_probe"]
            if probe != "DECLARED" and not probe.startswith("NODATA:"):
                violations.append(f"DECLARED probe is not typed: {cid}:{probe}")
        alias = row["alias_of"]
        if alias and alias not in by_id and not NUMERIC_RE.match(alias):
            violations.append(f"alias unresolved: {cid}->{alias}")

    # Every non-numeric plan token is registered; numeric tokens resolve
    # through their own tables or are declared foreign NODATA.
    tokens = plan_tokens(root)
    numeric_registered = covered_numeric_ids(root)
    counts = collections.Counter()
    unregistered: list[str] = []
    for token in sorted(tokens):
        if is_fragment(token):
            counts["fragment"] += 1
        elif NUMERIC_RE.match(token):
            if token in numeric_registered:
                counts["numeric_registered"] += 1
            elif token in FOREIGN_NODATA:
                counts["foreign_nodata"] += 1
            else:
                unregistered.append(token)
        elif token in by_id:
            counts["local_registered"] += 1
        else:
            unregistered.append(token)
    violations.extend(f"plan token not registered: {t}" for t in unregistered)

    stale_foreign = [t for t in FOREIGN_NODATA
                     if t in numeric_registered or t in by_id]
    violations.extend(f"stale foreign NODATA declaration: {t}" for t in stale_foreign)

    status_counts = collections.Counter(r["probe_status"] for r in rows)
    print(f"root: {root}")
    print(f"registry rows: {len(rows)} "
          f"(RUNNABLE={status_counts['RUNNABLE']} DECLARED={status_counts['DECLARED']})")
    print(f"aliases: {sum(1 for r in rows if r['alias_of'])}")
    print(f"plan tokens 01..11: {len(tokens)} "
          f"(numeric_registered={counts['numeric_registered']} "
          f"local_registered={counts['local_registered']} "
          f"foreign_nodata={counts['foreign_nodata']} fragments={counts['fragment']})")
    if args.verbose:
        for token, reason in FOREIGN_NODATA.items():
            print(f"  NODATA {token} {reason}")

    if violations:
        print(f"FAIL {len(violations)} violation(s)")
        for violation in violations:
            print(f"  {violation}")
        return 1
    print("OK: every plan CW_* token is registered or typed NODATA; no fake RUNNABLE")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
