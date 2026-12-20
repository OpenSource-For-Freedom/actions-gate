#!/usr/bin/env bash
# Runs osv-gate against the real OSV API with known good and known bad lockfiles.
# Proves the gate still blocks real malware, not just a fake server.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
gate="$root/.github/scripts/osv-gate.py"
fix="$root/tests/fixtures"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failed=0

# expect EXIT_CODE FIXTURE REAL_NAME [TEXT_THAT_MUST_APPEAR]
expect() {
  local want="$1" fixture="$2" name="$3" text="${4:-}"
  local dir
  dir="$(mktemp -d "$work/case.XXXX")"
  cp "$fix/$fixture" "$dir/$name"
  set +e
  out="$(python3 "$gate" "$dir/$name" 2>&1)"
  got=$?
  set -e
  if [ "$got" -ne "$want" ]; then
    echo "FAIL $fixture: expected exit $want, got $got"
    echo "$out"
    failed=1
  elif [ -n "$text" ] && ! grep -qF -- "$text" <<<"$out"; then
    echo "FAIL $fixture: output missing '$text'"
    echo "$out"
    failed=1
  else
    echo "ok   $fixture (exit $got)"
  fi
}

expect 0 clean/npm.lock.json     package-lock.json
expect 0 clean/pypi.txt          requirements.txt
expect 0 clean/go.sum.txt        go.sum            GO-2020-0015
expect 1 malicious/npm.lock.json package-lock.json MAL-2025-6643
expect 1 malicious/pypi.txt      requirements.txt  MAL-2025-41700
expect 2 bad/pypi.txt            requirements.txt
expect 2 bad/npm.lock.json       package-lock.json

exit "$failed"
