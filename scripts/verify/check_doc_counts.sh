#!/usr/bin/env bash
# =============================================================================
# check_doc_counts.sh - deterministic count/claim drift checker.
#
# Computes live counts from the tree and compares them with the numbers the
# documents assert.  Read-only: it never writes, moves or deletes anything.
#
# Measured facts
#   makefile-test-bins   TEST_BINS entries in Makefile
#   cmake-test-list      test names in the CMakeLists.txt `foreach(t ...)` block
#   make/cmake-parity    set difference between the two lists (must be empty)
#   numbered-plans       plans/plans/*.md
#   recon-files          plans/recon/R*.md (R54/R56 presence is reported)
#   chart-manifest       reports/charts/chart_manifest.json: artifact_count,
#                        every artifact's bytes + sha256, and manifest_sha256
#
# Checked claims
#   AGENTS.md, plans/MASTER-*.md, plans/plans/45-*.md, plans/recon/INDEX.md:
#     "<N> binaries" / "all <N> of them"     -> makefile-test-bins
#     "R01..R<N>"                           -> highest R number on disk
#     "<N> files" / "<N> report files" on an R01..R line -> recon-files
#     "R54 ... absent" / "R56 ... absent"    -> actual presence
#     "<N> numbered plans"                  -> numbered-plans
#
#   Revision-history lines are changelog entries and are not treated as
#   current claims: blockquote "Revision N" notes, rows of the MASTER
#   `| Rev | Date | Change | Recon |` table, and `| \`R<n>...` recon INDEX
#   report rows are skipped.  Current scope/status lines are checked.
#
# Output (one row per fact or claim)
#   OK: <detail>
#   DRIFT: <file>:<line>: claims <x>, live <y>
#   NODATA:<reason>
#
# Exit: 0 consistent, 1 at least one DRIFT, 2 no DRIFT but at least one NODATA.
# Pure bash + awk + grep + coreutils; python3 only for the JSON manifest (a
# missing python3 is NODATA, never a pass).  LC_ALL=C; deterministic.
# =============================================================================
set -u -o pipefail
export LC_ALL=C

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd -- "$SCRIPT_DIR/../.." && pwd)
cd "$ROOT" || { echo "NODATA:cannot-cd-repo-root"; exit 2; }

drift=0
nodata=0
ok()  { printf 'OK: %s\n' "$*"; }
bad() { printf 'DRIFT: %s\n' "$*"; drift=$((drift + 1)); }
nd()  { printf 'NODATA:%s\n' "$*"; nodata=$((nodata + 1)); }
count_lines() { awk 'END { print NR }'; }

# Historical changelog lines preserve past numbers by design; they are not
# current claims.  Deterministic structural test, not a judgement call.
is_history_line() {
  local text=$1
  case "$text" in
    '>'*'Revision '[0-9]*) return 0 ;;
  esac
  if [[ "$text" =~ ^\|[[:space:]]*[0-9]+\.[0-9]+[[:space:]]*\| ]]; then
    return 0   # MASTER revision-history table row
  fi
  if [[ "$text" =~ ^\|[[:space:]]*\`(R[0-9]|DIMENSIONALITY) ]]; then
    return 0   # recon INDEX report row
  fi
  return 1
}

# ---------------------------------------------------------------------------
# Live facts
# ---------------------------------------------------------------------------
test_bins=""
make_names=""
cmake_names=""
plan_count=""
recon_count=""
max_r=""
r54=absent
r56=absent

if [ -f Makefile ]; then
  make_names=$(awk '
    /^TEST_BINS[[:space:]]*:=/ { inb = 1 }
    inb {
      line = $0
      sub(/^TEST_BINS[[:space:]]*:=/, "", line)
      gsub(/\\/, " ", line)
      n = split(line, a, /[[:space:]]+/)
      for (i = 1; i <= n; i++) {
        if (a[i] == "") continue
        x = a[i]
        sub(/^\$\(BUILD_DIR\)\//, "", x)
        print x
      }
      if ($0 !~ /\\[[:space:]]*$/) exit
    }
  ' Makefile | sort)
  test_bins=$(printf '%s\n' "$make_names" | sed '/^$/d' | count_lines)
  if [ "$test_bins" -gt 0 ]; then
    ok "makefile TEST_BINS count=$test_bins"
  else
    nd "makefile-test-bins-empty"
  fi
else
  nd "missing-file:Makefile"
fi

if [ -f CMakeLists.txt ]; then
  cmake_names=$(awk '
    /^[[:space:]]*foreach\(t[[:space:]]*$/ { inb = 1; next }
    inb && /^[[:space:]]*endforeach\(\)/ { exit }
    inb {
      line = $0
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
      if (line ~ /^[A-Za-z0-9_]+$/) print line
    }
  ' CMakeLists.txt | sort)
  cmake_count=$(printf '%s\n' "$cmake_names" | sed '/^$/d' | count_lines)
  ok "cmake test list count=$cmake_count"
  if [ -n "$test_bins" ] && [ "$test_bins" != "$cmake_count" ]; then
    bad "CMake test list: count=$cmake_count, live TEST_BINS=$test_bins"
  fi
  parity=$(diff <(printf '%s\n' "$make_names") <(printf '%s\n' "$cmake_names") || true)
  if [ -n "$parity" ]; then
    only_make=$(printf '%s\n' "$parity" | awk '/^</ { sub(/^< /, ""); print }' | paste -sd, -)
    only_cmake=$(printf '%s\n' "$parity" | awk '/^>/ { sub(/^> /, ""); print }' | paste -sd, -)
    bad "make/cmake test parity: only-Makefile=[${only_make}] only-CMake=[${only_cmake}]"
  else
    ok "make/cmake test parity: 0 differences"
  fi
else
  nd "missing-file:CMakeLists.txt"
fi

if [ -d plans/plans ]; then
  plan_count=$(find plans/plans -maxdepth 1 -type f -name '*.md' | count_lines)
  ok "numbered plan files=$plan_count"
else
  nd "missing-dir:plans/plans"
fi

if [ -d plans/recon ]; then
  recon_count=$(find plans/recon -maxdepth 1 -type f -name 'R*.md' | count_lines)
  max_r=$(find plans/recon -maxdepth 1 -type f -name 'R*.md' -printf '%f\n' \
    | sed -nE 's/^R([0-9]+).*/\1/p' | sort -n | tail -1)
  [ -n "$max_r" ] || max_r=0
  compgen -G 'plans/recon/R54*.md' >/dev/null && r54=present
  compgen -G 'plans/recon/R56*.md' >/dev/null && r56=present
  ok "recon R*.md files=$recon_count highest=R$max_r R54=$r54 R56=$r56"
else
  nd "missing-dir:plans/recon"
fi

# ---------------------------------------------------------------------------
# Claim checks
# ---------------------------------------------------------------------------
check_binaries_claim() {
  local file=$1 hits ln txt n
  [ -f "$file" ] || { nd "missing-file:$file"; return; }
  hits=$(grep -nE '[0-9]+`? binaries|all [0-9]+ of them' "$file" || true)
  if [ -z "$hits" ]; then
    ok "$file: no binaries-count claim"
    return
  fi
  while IFS= read -r row; do
    ln=${row%%:*}
    txt=${row#*:}
    is_history_line "$txt" && continue
    for n in $(printf '%s\n' "$txt" \
      | grep -oE '[0-9]+`? binaries|all [0-9]+ of them' \
      | grep -oE '[0-9]+' | sort -u); do
      if [ "$n" = "$test_bins" ]; then
        ok "$file:$ln claims $n binaries (live)"
      else
        bad "$file:$ln claims $n binaries, live TEST_BINS=$test_bins"
      fi
    done
  done <<< "$hits"
}

check_numbered_plans_claim() {
  local file=$1 hits ln txt n
  [ -f "$file" ] || { nd "missing-file:$file"; return; }
  hits=$(grep -nE '[0-9]+ numbered plans' "$file" || true)
  if [ -z "$hits" ]; then
    ok "$file: no numbered-plans claim"
    return
  fi
  while IFS= read -r row; do
    ln=${row%%:*}
    txt=${row#*:}
    is_history_line "$txt" && continue
    for n in $(printf '%s\n' "$txt" | grep -oE '[0-9]+ numbered plans' | grep -oE '[0-9]+' | sort -u); do
      if [ "$n" = "$plan_count" ]; then
        ok "$file:$ln claims $n numbered plans (live)"
      else
        bad "$file:$ln claims $n numbered plans, live=$plan_count"
      fi
    done
  done <<< "$hits"
}

check_recon_range_claim() {
  local file=$1 hits ln txt n c
  [ -f "$file" ] || { nd "missing-file:$file"; return; }
  hits=$(grep -nE 'R01\.\.R[0-9]+' "$file" || true)
  if [ -z "$hits" ]; then
    ok "$file: no R01..R<N> claim"
    return
  fi
  while IFS= read -r row; do
    ln=${row%%:*}
    txt=${row#*:}
    is_history_line "$txt" && continue
    for n in $(printf '%s\n' "$txt" | grep -oE 'R01\.\.R[0-9]+' | grep -oE '[0-9]+$' | sort -u); do
      if [ "$n" = "$max_r" ]; then
        ok "$file:$ln claims R01..R$n (live)"
      else
        bad "$file:$ln claims R01..R$n, live highest=R$max_r"
      fi
    done
    for c in $(printf '%s\n' "$txt" | grep -oE '[0-9]+ (report )?files' | grep -oE '[0-9]+' | sort -u); do
      if [ "$c" = "$recon_count" ]; then
        ok "$file:$ln claims $c recon files (live)"
      else
        bad "$file:$ln claims $c recon files, live=$recon_count"
      fi
    done
  done <<< "$hits"
}

check_absence_claim() {
  local file=$1 id=$2 actual=$3 hits ln txt
  [ -f "$file" ] || { nd "missing-file:$file"; return; }
  hits=$(grep -nE "${id}[^;]{0,60}absent" "$file" || true)
  if [ -z "$hits" ]; then
    ok "$file: no $id-absent claim"
    return
  fi
  while IFS= read -r row; do
    ln=${row%%:*}
    txt=${row#*:}
    is_history_line "$txt" && continue
    if [ "$actual" = absent ]; then
      ok "$file:$ln claims $id absent (live)"
    else
      bad "$file:$ln claims $id absent, live=$actual"
    fi
  done <<< "$hits"
}

check_doc() {
  local file=$1
  check_binaries_claim "$file"
  check_numbered_plans_claim "$file"
  check_recon_range_claim "$file"
  check_absence_claim "$file" R54 "$r54"
  check_absence_claim "$file" R56 "$r56"
}

master=$(find plans -maxdepth 1 -type f -name 'MASTER-*.md' | sort | head -1)
plan45=$(find plans/plans -maxdepth 1 -type f -name '45-*.md' | sort | head -1)
check_doc AGENTS.md
[ -n "$master" ] && check_doc "$master" || nd "missing-file:plans/MASTER-*.md"
[ -n "$plan45" ] && check_doc "$plan45" || nd "missing-file:plans/plans/45-*.md"
check_doc plans/recon/INDEX.md

# ---------------------------------------------------------------------------
# Chart manifest (JSON needs python3; without it this is NODATA, never OK)
# ---------------------------------------------------------------------------
manifest=reports/charts/chart_manifest.json
if [ ! -f "$manifest" ]; then
  nd "missing-file:$manifest"
elif command -v python3 >/dev/null 2>&1; then
  manifest_out=$(python3 - "$manifest" <<'PY'
import hashlib, json, os, sys

path = sys.argv[1]
try:
    with open(path, "rb") as fh:
        manifest = json.load(fh)
except Exception as exc:  # noqa: BLE001 - report, never raise
    print("NODATA:chart-manifest-unparsable:%s" % exc)
    sys.exit(0)

body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
recomputed = hashlib.sha256(
    json.dumps(body, separators=(",", ":")).encode("utf-8")
).hexdigest()
problems = []
if recomputed != manifest.get("manifest_sha256"):
    problems.append(
        "manifest_sha256 mismatch recomputed=%s recorded=%s"
        % (recomputed, manifest.get("manifest_sha256"))
    )
artifacts = manifest.get("artifacts", [])
if "artifact_count" in manifest and int(manifest["artifact_count"]) != len(artifacts):
    problems.append(
        "artifact_count=%s actual=%d" % (manifest["artifact_count"], len(artifacts))
    )
for artifact in artifacts:
    apath = artifact.get("path", "")
    if not os.path.isfile(apath):
        problems.append("%s missing" % apath)
        continue
    with open(apath, "rb") as fh:
        data = fh.read()
    if "bytes" in artifact and len(data) != int(artifact["bytes"]):
        problems.append(
            "%s bytes=%d recorded=%s" % (apath, len(data), artifact["bytes"])
        )
    if "sha256" in artifact:
        digest = hashlib.sha256(data).hexdigest()
        if digest != artifact["sha256"]:
            problems.append(
                "%s sha256=%s recorded=%s" % (apath, digest, artifact["sha256"])
            )

if problems:
    for problem in problems:
        print("DRIFT: chart_manifest %s" % problem)
else:
    print(
        "OK: chart_manifest %d/%d artifacts match bytes+sha256; manifest_sha256 valid"
        % (len(artifacts), len(artifacts))
    )
PY
)
  while IFS= read -r line; do
    case "$line" in
      OK:*)    ok "${line#OK: }" ;;
      DRIFT:*) bad "${line#DRIFT: }" ;;
      NODATA:*) nd "${line#NODATA:}" ;;
      *)       printf '%s\n' "$line" ;;
    esac
  done <<< "$manifest_out"
else
  nd "chart-manifest-check-requires-python3"
fi

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
printf '\n'
if [ "$drift" -gt 0 ]; then
  printf 'RESULT: DRIFT (%d drift, %d nodata)\n' "$drift" "$nodata"
  exit 1
elif [ "$nodata" -gt 0 ]; then
  printf 'RESULT: NODATA (%d nodata, 0 drift)\n' "$nodata"
  exit 2
else
  printf 'RESULT: CONSISTENT (0 drift, 0 nodata)\n'
  exit 0
fi
