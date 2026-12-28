#!/usr/bin/env bash
# Plan 19 bounded real-workspace run under a 25% CPU-quota cgroup (Plan 19
# §3.6/§7: <=1 core at 25% duty, nice 10).  Measures the index's own max RSS
# and the cgroup cpu.stat before/after so the sustained duty constraint is
# observed, not asserted.  Writes logs into OUTDIR; never touches a source
# repository or the shared build/ tree.
set -euo pipefail

ROOT="${1:-/home/mike/Documents/Github}"
OUTDIR="${2:-/tmp/opencode/w13_plan19b/full_scale}"
MAX_FILES="${3:-60000}"
MAX_SECONDS="${4:-180}"
MAX_BYTES="${5:-2147483648}"
CYBER="${CYBER:-/tmp/opencode/w13_plan19b/cyber}"
MEMORY_MAX="${MEMORY_MAX:-512M}"

mkdir -p "$OUTDIR"
rm -f "$OUTDIR"/ws.sqlite "$OUTDIR"/ws.sqlite-wal "$OUTDIR"/ws.sqlite-shm \
      "$OUTDIR"/time.txt "$OUTDIR"/index.log "$OUTDIR"/stats.log \
      "$OUTDIR"/env.txt "$OUTDIR"/cpu.stat.before "$OUTDIR"/cpu.stat.after \
      "$OUTDIR"/cpu.max.txt

export ROOT OUTDIR MAX_FILES MAX_SECONDS MAX_BYTES CYBER MEMORY_MAX
systemd-run --user --scope -p CPUQuota=25% -p "MemoryMax=${MEMORY_MAX}" -- \
  nice -n 10 bash -c '
    set -euo pipefail
    CG="/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)"
    echo "cgroup=$CG" > "$OUTDIR/env.txt"
    echo "cpu.max=$(cat "$CG/cpu.max" 2>/dev/null || echo NODATA)" >> "$OUTDIR/env.txt"
    echo "memory.max=$(cat "$CG/memory.max" 2>/dev/null || echo NODATA)" >> "$OUTDIR/env.txt"
    echo "cpu.weight=$(cat "$CG/cpu.weight" 2>/dev/null || echo NODATA)" >> "$OUTDIR/env.txt"
    echo "uname=$(uname -srm)" >> "$OUTDIR/env.txt"
    echo "nproc=$(nproc)" >> "$OUTDIR/env.txt"
    echo "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$OUTDIR/env.txt"
    cat "$CG/cpu.stat" > "$OUTDIR/cpu.stat.before"
    cat "$CG/cpu.max" > "$OUTDIR/cpu.max.txt"
    /usr/bin/time -v -o "$OUTDIR/time.txt" nice -n 10 "$CYBER" workspace index \
      --root "$ROOT" --db "$OUTDIR/ws.sqlite" \
      --max-files "$MAX_FILES" --max-seconds "$MAX_SECONDS" \
      --max-bytes "$MAX_BYTES" > "$OUTDIR/index.log" 2>&1
    cat "$CG/cpu.stat" > "$OUTDIR/cpu.stat.after"
    nice -n 10 "$CYBER" workspace stats --db "$OUTDIR/ws.sqlite" \
      > "$OUTDIR/stats.log" 2>&1 || true
  '
echo "bounded run complete: $OUTDIR"
