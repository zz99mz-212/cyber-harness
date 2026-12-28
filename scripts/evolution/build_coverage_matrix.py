#!/usr/bin/env python3
"""Build the evolution coverage matrix for cyber-harness and cyber-llama.

Every discovered source module and plane is mapped to one or more goal/research
plan ids (COVERED) or to an explicit typed NODATA non-goal reason
(NODATA:non-goal:...). The matrix is a planning/audit artifact, not a seal
receipt. It can be regenerated after every research/meta cycle.

Usage:
  build_coverage_matrix.py --harness-repo <path> --llama-repo <path> \
      --harness-goals <tsv> --llama-goals <tsv> \
      [--harness-arch-db <db>] [--llama-arch-db <db>] \
      [--out-dir <dir>]
"""
from __future__ import annotations

import argparse
import collections
import json
import pathlib
import sqlite3
import sys

PLANE_BY_DIR = {
    "core": "L1",
    "control": "L2",
    "storage": "L0",
    "adapter": "L0",
    "kg": "L0",
    "cognitive": "L6",
    "metrology": "L7",
    "fleet": "L5",
    "fortress": "L5",
    "surfaces": "L8",
    "upgrade": "L7",
    "license": "L10",
    "sandbox": "L2",
    "net_search": "L4",
    "cli": "L8",
    "transfer": "L6",
    "uscwm": "L3",
    "hw": "L2",
    "reason": "L4",
    "physics_latent": "L3",
    "mesh": "L5",
}


def parse_goals(path: pathlib.Path) -> list[dict]:
    rows: list[dict] = []
    if not path.is_file():
        return rows
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        f = line.split("\t")
        if len(f) < 6:
            print(f"coverage: malformed goal row {path}:{lineno}", file=sys.stderr)
            continue
        rows.append(
            {
                "id": f[0],
                "plane": f[1],
                "plan": f[2],
                "target_file": f[3].replace("\\", "/").lstrip("./"),
                "target_symbol": f[4],
                "statement": f[5],
                "source": "manifest",
            }
        )
    return rows


def parse_research_plans(db_path: pathlib.Path) -> list[dict]:
    rows: list[dict] = []
    if not db_path.is_file():
        return rows
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
        cols = {r[1] for r in conn.execute("pragma table_info(architecture_plan)")}
        if not {"plan_id", "target_file", "status"}.issubset(cols):
            conn.close()
            return rows
        plane_col = "master_plane" if "master_plane" in cols else "''"
        plan_col = "owning_plan" if "owning_plan" in cols else "''"
        sym_col = "target_symbol" if "target_symbol" in cols else "''"
        q = (
            f"SELECT plan_id, target_file, {sym_col}, status, {plane_col}, {plan_col} "
            "FROM architecture_plan WHERE target_file != '' "
            "AND status NOT IN ('refused','baseline_refused','retired','rejected','sealed')"
        )
        for pid, tf, sym, st, plane, plan in conn.execute(q):
            rows.append(
                {
                    "id": f"research:{pid}",
                    "plane": plane or "",
                    "plan": plan or "",
                    "target_file": str(tf).replace("\\", "/").lstrip("./"),
                    "target_symbol": sym or "",
                    "statement": f"research-plan:{pid}:{st}",
                    "source": f"research:{st}",
                    "status": st,
                }
            )
        conn.close()
    except sqlite3.Error:
        pass
    return rows


def discover_modules(repo: pathlib.Path, llama: bool) -> list[str]:
    mods: list[str] = []
    if llama:
        cyber = repo / "src" / "cyber"
        if cyber.is_dir():
            mods.extend(
                p.relative_to(repo).as_posix()
                for p in sorted(cyber.glob("*.cpp"))
            )
        for p in sorted((repo / "src").glob("*.cpp")):
            mods.append(p.relative_to(repo).as_posix())
    else:
        src = repo / "src"
        if src.is_dir():
            mods.extend(
                p.relative_to(repo).as_posix()
                for p in sorted(src.rglob("*.cpp"))
            )
        gui = repo / "gui" / "avalonia"
        if gui.is_dir():
            mods.extend(
                p.relative_to(repo).as_posix()
                for p in sorted(gui.rglob("*.cs"))
                if "/bin/" not in p.as_posix() and "/obj/" not in p.as_posix()
            )
    return mods


def test_mentions(repo: pathlib.Path, module: str) -> bool:
    stem = pathlib.Path(module).stem
    tests_dir = repo / "tests"
    if not tests_dir.is_dir():
        return False
    candidates = list(tests_dir.glob(f"test_{stem}.cpp"))
    if candidates:
        return True
    for t in tests_dir.rglob("test_*.cpp"):
        try:
            txt = t.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if stem and len(stem) >= 4 and stem in txt:
            return True
    return False


def build_for_repo(
    repo: pathlib.Path,
    goals_path: pathlib.Path,
    arch_db: pathlib.Path | None,
    llama: bool,
) -> tuple[list[dict], dict]:
    goals = parse_goals(goals_path)
    plans = parse_research_plans(arch_db) if arch_db else []
    by_file: dict[str, list[str]] = collections.defaultdict(list)
    by_plane: dict[str, list[str]] = collections.defaultdict(list)
    for g in goals:
        if g["target_file"]:
            by_file[g["target_file"]].append(g["id"])
        if g["plane"]:
            by_plane[g["plane"]].append(g["id"])
    for p in plans:
        if p["target_file"]:
            by_file[p["target_file"]].append(p["id"])
        if p["plane"]:
            by_plane[p["plane"]].append(p["id"])

    rows: list[dict] = []
    counts = collections.Counter()
    modules = discover_modules(repo, llama)
    for mod in modules:
        gids = sorted(set(by_file.get(mod, [])))
        if gids:
            status = "COVERED"
            reason = "manifest-or-research-plan"
        elif llama and not (
            mod.startswith("src/cyber/") or mod == "src/cyber_llama_ext.cpp"
        ):
            status = "NODATA:non-goal:upstream-llama-base"
            reason = "upstream llama.cpp base is maintained upstream"
        elif test_mentions(repo, mod):
            status = "NODATA:non-goal:tested-not-yet-in-manifest"
            reason = "covering test exists; add a goal in the next research wave"
        else:
            status = "NODATA:non-goal:no-covering-test-oracle"
            reason = "no test reference or runnable oracle identified"
        counts[status] += 1
        if llama:
            if mod.startswith("src/cyber/"):
                plane = PLANE_BY_DIR.get(pathlib.Path(mod).parts[1], "L4")
            else:
                plane = "upstream"
        else:
            parts = pathlib.Path(mod).parts
            if parts[0] == "src" and len(parts) > 2:
                plane = PLANE_BY_DIR.get(parts[1], "L0")
            elif parts[0] == "gui":
                plane = "L9"
            else:
                plane = "NODATA"
        rows.append(
            {
                "repo": repo.name,
                "module_kind": "module",
                "module": mod,
                "plane": plane,
                "goal_ids": ";".join(gids),
                "status": status,
                "reason": reason,
            }
        )

    # Plane rows: map every source plane to its goals or explicit non-goal.
    if llama:
        plane_dirs = {"L4": "src/cyber"}
        if (repo / "src").is_dir():
            plane_dirs["upstream"] = "src"
    else:
        plane_dirs = {v: f"src/{k}" for k, v in sorted(PLANE_BY_DIR.items())}
        if (repo / "gui").is_dir():
            plane_dirs["L9"] = "gui"
    for plane, path in sorted(plane_dirs.items()):
        gids = sorted(set(by_plane.get(plane, [])))
        if not gids:
            # Also count goals whose target file lives in this path.
            prefix = path.rstrip("/") + "/"
            gids = sorted({g["id"] for g in goals if g["target_file"].startswith(prefix)})
            gids += sorted(
                {
                    p["id"]
                    for p in plans
                    if p["target_file"].startswith(prefix)
                }
            )
            gids = sorted(set(gids))
        if gids:
            status = "COVERED"
            reason = "manifest-or-research-plan"
        elif llama and plane == "upstream":
            status = "NODATA:non-goal:upstream-llama-base"
            reason = "upstream llama.cpp base is maintained upstream"
        else:
            status = "NODATA:non-goal:plane-not-goalized"
            reason = "no goal targets this plane yet; add in next research wave"
        counts[status] += 1
        rows.append(
            {
                "repo": repo.name,
                "module_kind": "plane",
                "module": path,
                "plane": plane,
                "goal_ids": ";".join(gids),
                "status": status,
                "reason": reason,
            }
        )

    summary = {
        "repo": repo.name,
        "manifest_goals": len(goals),
        "research_plans": len(plans),
        "modules": len(modules),
        "covered": counts.get("COVERED", 0),
        "status_counts": dict(sorted(counts.items())),
    }
    return rows, summary


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--harness-repo", required=True)
    ap.add_argument("--llama-repo", required=True)
    ap.add_argument("--harness-goals", required=True)
    ap.add_argument("--llama-goals", required=True)
    ap.add_argument("--harness-arch-db", default="")
    ap.add_argument("--llama-arch-db", default="")
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()

    out_dir = pathlib.Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    rows_h, sum_h = build_for_repo(
        pathlib.Path(args.harness_repo).resolve(),
        pathlib.Path(args.harness_goals),
        pathlib.Path(args.harness_arch_db) if args.harness_arch_db else None,
        llama=False,
    )
    rows_l, sum_l = build_for_repo(
        pathlib.Path(args.llama_repo).resolve(),
        pathlib.Path(args.llama_goals),
        pathlib.Path(args.llama_arch_db) if args.llama_arch_db else None,
        llama=True,
    )
    cols = ["repo", "module_kind", "module", "plane", "goal_ids", "status", "reason"]
    matrix = out_dir / "coverage_matrix.tsv"
    with matrix.open("w", encoding="utf-8") as f:
        f.write("\t".join(cols) + "\n")
        for r in rows_h + rows_l:
            f.write("\t".join(str(r[c]).replace("\t", " ").replace("\n", " ") for c in cols) + "\n")
    summary = {"generated_utc": __import__("datetime").datetime.now(
        __import__("datetime").timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repos": [sum_h, sum_l], "rows": len(rows_h) + len(rows_l)}
    (out_dir / "coverage_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
