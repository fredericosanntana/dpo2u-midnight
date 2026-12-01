#!/usr/bin/env bash
# Proof of concept: compile the three owner-check variants and report, per circuit, the k of the
# verifier key, the prover key size and the hash/ec op counts in the ZKIR. No deploy, no tx.
# Run on a machine with the Compact toolchain:  bash poc/owner-auth/measure.sh
# k is read with MIDNIGHT_EXPORT (path to midnight-export) when it is set.
set -euo pipefail
COMPILER_VERSION="${COMPACT_VERSION:-0.36.0}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT="$ROOT/build-poc"
rm -rf "$OUT"; mkdir -p "$OUT"
cd "$ROOT"
for src in "$HERE"/*.compact; do
  name="$(basename "$src" .compact)"
  if compact compile "+$COMPILER_VERSION" "$src" "$OUT/$name" >/dev/null 2>"$OUT/$name.err"; then
    rm -f "$OUT/$name.err"; echo "✓ $name"
  else
    echo "✗ $name"; sed 's/^/    /' "$OUT/$name.err"; continue
  fi
done
printf '\n| contract | circuit | k | prover KB | persistent_hash | transient_hash | ec ops |\n|---|---|---:|---:|---:|---:|---:|\n'
for dir in "$OUT"/*/; do
  name="$(basename "$dir")"
  for p in "$dir"keys/*.prover; do
    [ -e "$p" ] || continue
    c="$(basename "$p" .prover)"
    z="$dir/zkir/$c.zkir"
    k="?"
    if [ -n "${MIDNIGHT_EXPORT:-}" ]; then
      k="$({ "$MIDNIGHT_EXPORT" inspect "$dir/keys/$c.verifier" --network none 2>/dev/null || true; } | { grep -oE 'k=[0-9]+' || true; } | head -1 | cut -d= -f2)"
      k="${k:-?}"
    fi
    ph=$({ grep -o 'persistent_hash' "$z" 2>/dev/null || true; } | wc -l)
    th=$({ grep -o 'transient_hash' "$z" 2>/dev/null || true; } | wc -l)
    ec=$({ grep -oE 'ec_mul_generator|ec_mul|ec_add|hash_to_curve' "$z" 2>/dev/null || true; } | wc -l)
    printf '| %s | %s | %s | %s | %s | %s | %s |\n' "$name" "$c" "$k" "$(( $(stat -c %s "$p") / 1024 ))" "$ph" "$th" "$ec"
  done
done
