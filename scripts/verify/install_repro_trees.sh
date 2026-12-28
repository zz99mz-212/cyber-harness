#!/usr/bin/env bash
# scripts/verify/install_repro_trees.sh
#
# Install a PROVEN pair of two-tree reproducible-build directories
# (repro_a + repro_b, each holding the four shipped ELF artifacts) into a
# target directory, but only after re-verifying every artifact hash against
# the recorded manifest.  A mismatched tree is never replaced silently.
#
# The R19 ELF gate (tests/test_r19_elf_gate.cpp) is the authority that a pair
# is bit-for-bit reproducible: it prints
#   REPRO_VERDICT:BITFORBIT_PROVEN:4/4
# This helper records the hashes of such a proven pair once (--record) and
# then refuses to install anything that no longer matches them.  It also
# re-checks that repro_a and repro_b are byte-identical for all four
# artifacts, so a manifest can never bless a non-reproducible pair.
#
# Usage:
#   scripts/verify/install_repro_trees.sh [--source DIR] [--target DIR]
#       [--manifest FILE] [--record] [--copy|--link] [--force] [--dry-run]
#
#   --source DIR    proven pair root holding repro_a/ and repro_b/
#                   (default: $CYBER_REPRO_ROOT, else <repo>/build)
#   --target DIR    destination for repro_a/ and repro_b/ (default: <repo>/build)
#   --manifest FILE recorded hash manifest (default: <source>/repro_pair.sha256)
#   --record        (re)write the manifest from --source after proving the pair
#                   is complete and bit-for-bit equal; installs nothing
#   --copy          copy the trees (default)
#   --link          symlink repro_a/repro_b to the source trees
#   --force         if the target already holds a MISMATCHED tree, move it
#                   aside to <name>.stale.<epoch> before installing; without
#                   this flag a mismatch is a refusal
#   --dry-run       verify and print what would happen, change nothing
#
# Exit: 0 installed / already correct / recorded
#       1 usage
#       2 verification failed or refused (mismatched manifest or target)
#
# The manifest is sha256sum-compatible, one line per artifact:
#   <hex>  repro_a/libcyber_harness.so
#   ...

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$SCRIPT_DIR/../.." && pwd)

ARTIFACTS=(libcyber_harness.so cyberd cyber cyber-mcp)
SIDES=(repro_a repro_b)
MANIFEST_NAME=repro_pair.sha256

SOURCE=${CYBER_REPRO_ROOT:-$REPO/build}
TARGET=$REPO/build
MANIFEST=""
RECORD=0
LINK=0
FORCE=0
DRY_RUN=0

usage() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"; }
say() { printf 'install_repro_trees: %s\n' "$*"; }
die() { printf 'install_repro_trees: ERROR: %s\n' "$*" >&2; exit 2; }

while (($# > 0)); do
    case "$1" in
        --source)   SOURCE=${2:?--source needs a value}; shift 2 ;;
        --target)   TARGET=${2:?--target needs a value}; shift 2 ;;
        --manifest) MANIFEST=${2:?--manifest needs a value}; shift 2 ;;
        --record)   RECORD=1; shift ;;
        --copy)     LINK=0; shift ;;
        --link)     LINK=1; shift ;;
        --force)    FORCE=1; shift ;;
        --dry-run)  DRY_RUN=1; shift ;;
        --help|-h)  usage; exit 0 ;;
        *) printf 'install_repro_trees: unknown argument: %s\n' "$1" >&2; usage >&2; exit 1 ;;
    esac
done

case "$SOURCE" in /*) ;; *) SOURCE="$PWD/$SOURCE" ;; esac
case "$TARGET" in /*) ;; *) TARGET="$PWD/$TARGET" ;; esac
MANIFEST=${MANIFEST:-$SOURCE/$MANIFEST_NAME}
case "$MANIFEST" in /*) ;; *) MANIFEST="$PWD/$MANIFEST" ;; esac

[[ -d "$SOURCE" ]] || die "source not found: $SOURCE"
if [[ "$(cd "$SOURCE" && pwd -P)" == "$(cd "$TARGET" 2>/dev/null && pwd -P || true)" ]]; then
    die "source and target are the same directory: $SOURCE"
fi

has_artifact() { [[ -f "$1/$2" ]]; }
hash_of() { sha256sum "$1" | awk '{print $1}'; }

# Every artifact present on both sides.  Extra files (objects, logs, the
# snapshot repo/ itself) are irrelevant: the four shipped ELFs are the proof.
require_complete_pair() {
    local dir=$1 side art
    for side in "${SIDES[@]}"; do
        for art in "${ARTIFACTS[@]}"; do
            has_artifact "$dir/$side" "$art" ||
                die "incomplete pair: missing $dir/$side/$art"
        done
    done
}

# The pair is only proven when both sides agree byte for byte.  This mirrors
# the R19 comparator's core assertion; the manifest records the hashes.
require_bitforbit_pair() {
    local dir=$1 side art
    for art in "${ARTIFACTS[@]}"; do
        cmp -s "$dir/repro_a/$art" "$dir/repro_b/$art" ||
            die "pair is NOT bit-for-bit reproducible: repro_a/$art != repro_b/$art"
    done
}

record_manifest() {
    local dir=$1 side art tmp
    require_complete_pair "$dir"
    require_bitforbit_pair "$dir"
    tmp=$(mktemp)
    for side in "${SIDES[@]}"; do
        for art in "${ARTIFACTS[@]}"; do
            printf '%s  %s/%s\n' "$(hash_of "$dir/$side/$art")" "$side" "$art" >> "$tmp"
        done
    done
    if ((DRY_RUN)); then
        say "would record $(wc -l < "$tmp") hashes to $MANIFEST"
        cat "$tmp"
        rm -f "$tmp"
        return 0
    fi
    mkdir -p "$(dirname "$MANIFEST")"
    mv "$tmp" "$MANIFEST"
    say "recorded $(wc -l < "$MANIFEST") artifact hashes in $MANIFEST"
}

# Verify one tree root (a source pair or an already-installed target) against
# the manifest.  Requires exactly the expected entries: a truncated or
# over-broad manifest is a refusal, not a partial pass.
verify_against_manifest() {
    local dir=$1 line hash rel side art
    local -A expected=()
    local count=0
    [[ -f "$MANIFEST" ]] || die "manifest not found: $MANIFEST (run --record on a proven pair first)"
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -z "$line" || "$line" == \#* ]] && continue
        hash=${line%% *}
        rel=${line##* }
        [[ "$hash" =~ ^[0-9a-f]{64}$ ]] || die "malformed manifest line: $line"
        case "$rel" in
            repro_a/*|repro_b/*) ;;
            *) die "unexpected manifest entry: $rel" ;;
        esac
        [[ -z "${expected[$rel]:-}" ]] || die "duplicate manifest entry: $rel"
        expected[$rel]=$hash
        count=$((count + 1))
    done < "$MANIFEST"
    ((count == ${#SIDES[@]} * ${#ARTIFACTS[@]})) ||
        die "manifest has $count entries, expected $((${#SIDES[@]} * ${#ARTIFACTS[@]})): $MANIFEST"
    for side in "${SIDES[@]}"; do
        for art in "${ARTIFACTS[@]}"; do
            rel="$side/$art"
            [[ -n "${expected[$rel]:-}" ]] || die "manifest lacks $rel"
            [[ -f "$dir/$rel" ]] || return 1
            hash=$(hash_of "$dir/$rel")
            if [[ "$hash" != "${expected[$rel]}" ]]; then
                say "MISMATCH $rel: recorded ${expected[$rel]} actual $hash"
                return 1
            fi
        done
    done
    # The manifest may not bless a pair the comparator would reject.
    for art in "${ARTIFACTS[@]}"; do
        if ! cmp -s "$dir/repro_a/$art" "$dir/repro_b/$art"; then
            say "NOT-BITFORBIT repro_a/$art != repro_b/$art"
            return 1
        fi
    done
    return 0
}

# Target handling: correct tree -> no-op, mismatched tree -> refusal unless
# --force, and even then it is archived, never deleted.
target_state() { # prints absent|correct|mismatch
    local dir=$1
    [[ -e "$dir/repro_a" || -e "$dir/repro_b" ]] || { echo absent; return; }
    if verify_against_manifest "$dir" >/dev/null 2>&1; then echo correct; else echo mismatch; fi
}

if ((RECORD)); then
    record_manifest "$SOURCE"
    exit 0
fi

require_complete_pair "$SOURCE"
verify_against_manifest "$SOURCE" || die "source pair does not match $MANIFEST (refusing to install)"

state=$(target_state "$TARGET")
case "$state" in
    correct)
        say "target already holds a verified pair: $TARGET (nothing to do)"
        exit 0
        ;;
    mismatch)
        if ((FORCE == 0)); then
            die "target holds a MISMATCHED tree: $TARGET (refusing; rerun with --force to archive it first)"
        fi
        if ((DRY_RUN)); then
            say "would archive mismatched $TARGET/repro_{a,b} to *.stale.<epoch>"
        else
            local_epoch=$(date +%s)
            for side in "${SIDES[@]}"; do
                if [[ -e "$TARGET/$side" ]]; then
                    mv "$TARGET/$side" "$TARGET/$side.stale.$local_epoch"
                    say "archived mismatched $side -> $side.stale.$local_epoch"
                fi
            done
        fi
        ;;
    absent) ;;
esac

if ((DRY_RUN)); then
    say "would install $SOURCE/repro_{a,b} into $TARGET as $([[ $LINK == 1 ]] && echo symlinks || echo copies)"
    exit 0
fi

mkdir -p "$TARGET"
for side in "${SIDES[@]}"; do
    if ((LINK)); then
        ln -sfn "$SOURCE/$side" "$TARGET/$side"
        say "linked $TARGET/$side -> $SOURCE/$side"
    else
        tmp="$TARGET/.$side.tmp.$$"
        rm -rf "$tmp"
        cp -a "$SOURCE/$side" "$tmp"
        rm -rf "$TARGET/$side"
        mv "$tmp" "$TARGET/$side"
        say "copied $SOURCE/$side -> $TARGET/$side"
    fi
done

# Post-install verification: what is on disk now must match the manifest.
verify_against_manifest "$TARGET" ||
    die "post-install verification failed for $TARGET"
say "verified $((${#SIDES[@]} * ${#ARTIFACTS[@]})) artifact hashes in $TARGET"
