# ADR-0011: Project-memory retention is a 30-day archive, and the 512 MiB bar stays unmet

- **Date:** 2026-12-20
- **Status:** Accepted
- **Deciders:** operator (retention policy), harness engineers (tooling)
- **Confidence:** medium
- **Supersedes:** none (the earlier 90-day policy lived only in the Plan 30
  execution ledger, not in an ADR; it is superseded in practice)

## Context

`.cyber/project_memory.db` is the long-lived project memory (records, FTS5
index, quarantine). `REQ-31-05` asks for it to be bounded at `<= 512 MiB`
(`plans/plans/31-FRONTIER-CYBERNETIC-INTELLIGENCE-MODEL-ISOMORPHISM-AND-V1-TRANSCENDENCE.md`,
`plans/plans/11-MASTER-REQ-REGISTER-CUTWIRES-AND-RECEIPT-SCHEMAS.md`).

A previous operator decision kept the last 90 days; on the real DB that left
5.00 GiB and did **not** meet the bar (Plan 30 ledger, 2026-12-15). The
retention question was reopened, and the policy options were measured on a
verified byte copy of the real 3.7 GiB DB (never the live file):

- **14-day window** (records + quarantine): live DB **168 MiB**, archive
  **333 MiB** zstd (2.9 GiB uncompressed, 23,998 rows). The 512 MiB bar is
  **MET**. Receipt: `/tmp/opencode/b91b/receipt.json` (`bar.state=MET`),
  run log `/tmp/opencode/b91b/run.log`.
- **30-day window**: live DB **~3.3 GiB** (operator-brief measurement), the
  bar is **NOT MET**. A read-only dry run on the 2026-12-20 copy selects only
  3,696 records (6.7 MiB text) and 13 quarantine rows (97 KiB), with a
  post-archive upper bound of 3.94 GB - the bulk of the DB survives either
  way.
- **Compaction only** (VACUUM / WAL checkpoint, no retention): **~3.57 MiB**
  reclaimed on the measured copy, the bar is **NOT MET**.

The operator chose the **30-day archive** policy: it keeps more history and
still moves cold rows out of the live DB into a restorable, verified archive.

## Options considered

1. **14-day archive retention** - meets `REQ-31-05` (168 MiB live, 333 MiB
   zstd archive), but discards 14-30 day old records from the live DB.
2. **30-day archive retention (chosen)** - keeps a month of history in the
   archive; live DB stays at roughly 3.3 GiB, so the 512 MiB bar is **not**
   met.
3. **Compaction only (no retention)** - smallest policy change, but reclaims
   only megabytes (measured ~3.57 MiB; a dry-run on the 2026-12-20 copy models
   ~33 MiB of page slack + freelist) and leaves the bar unmet.
4. **Do nothing** - the DB keeps growing; the bar stays unmet with no
   archive at all.

## Decision

Records and quarantine rows older than **30 days** are cold and belong in the
verified archive, not in the live DB. This is the adopted policy of
`scripts/verify/compact_project_memory.sh --archive-cold`
(`--cold-records-days 30`, `--cold-quarantine-days 30`, the defaults), with
mandatory row-by-row archive verification before any delete and a restorable
archive (`scripts/verify/restore_project_memory.sh`).

**This ADR adopts the policy only.** It does not prune the live
`.cyber/project_memory.db`. Pruning is a separate destructive operation that
requires explicit operator confirmation (see Consequences).

## Consequences

- **Positive:** cold rows leave the live DB only after the archive is written
  and every row is read back identical; the archive keeps full rows and can be
  restored by sha256; the retention window is a month instead of a fortnight.
- **Negative:** `REQ-31-05`'s **512 MiB bar is NOT met** at 30 days - the live
  DB remains on the order of 3.3 GiB. The bar was only reachable at the 14-day
  window (measured 168 MiB). Any later claim that the bar is met must point to
  a new measurement at a tighter policy, not to this ADR.
- **Operational:** the live DB has **not** been pruned by this decision.
  Running `--archive-cold --apply` against `.cyber/project_memory.db` deletes
  rows from it (they survive only in the archive), so an operator must
  explicitly confirm: (a) the 30-day policy, (b) the verified backup location,
  and (c) that the resulting multi-GiB live DB is acceptable. Without that
  confirmation the DB is untouched.
- **Backout:** write a superseding ADR and change the tool's default window
  (or pass `--cold-records-days`/`--cold-quarantine-days` explicitly). The
  archives already produced remain restorable.

## Evidence

- `/tmp/opencode/b91b/receipt.json`, `/tmp/opencode/b91b/run.log` - 14-day
  run on a copy: `size 3949895680 -> 176144384`, archive
  `349020175 B` zstd, `bar.state=MET`, archive verified row-by-row.
- `/tmp/opencode/b204_30d_selection.log` - read-only 30-day dry run on the
  verified copy `/tmp/opencode/pm_backup_20261220T084041Z/project_memory.db`:
  `records=3696 text_bytes=6945226`, `quarantine_records=13
  text_bytes=99085`, `MODEL:post-archive-live-upper-bound=3942851369`, i.e. a
  30-day prune removes only a few MiB of text and leaves the bulk of the DB
  in place.
- `scripts/verify/compact_project_memory.sh` (policy, verification, prune
  transaction, bar reporting); `scripts/verify/restore_project_memory.sh`
  (restore one archived row).
- `.cyber/sessions/plan30-execution-ledger.md` - the earlier 90-day decision
  and the 2026-12-20 entry recording this operator decision.
