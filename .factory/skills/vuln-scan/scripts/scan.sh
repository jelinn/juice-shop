#!/usr/bin/env bash
# Run the workshop scanners against a target repo and normalize the results.
# Usage: scan.sh [--target DIR] [--out DIR] [--tools semgrep,trivy,gitleaks,osv] [--mode docker|native]
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="$(pwd)"
OUT=""
TOOLS="semgrep,trivy,gitleaks,osv"
MODE="${VULN_KIT_SCAN_MODE:-auto}"
SEMGREP_CONFIGS="${VULN_KIT_SEMGREP_CONFIGS:-p/owasp-top-ten p/typescript}"
CACHE="${VULN_KIT_CACHE:-$HOME/.cache/vuln-kit}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target) TARGET="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --tools) TOOLS="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    -h|--help) sed -n '2,3p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

TARGET="$(cd "$TARGET" && pwd)"
OUT="${OUT:-$TARGET/.vuln-kit/scan}"
mkdir -p "$OUT/raw" "$CACHE/trivy"
OUT="$(cd "$OUT" && pwd)"

if [[ "$MODE" == "auto" ]]; then
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then MODE=docker; else MODE=native; fi
fi
echo "vuln-kit scan: target=$TARGET out=$OUT mode=$MODE tools=$TOOLS"

EXCLUDES=(node_modules frontend/node_modules .vuln-kit build dist .git)

run_semgrep() {
  local cfg=() ex=()
  for c in $SEMGREP_CONFIGS; do cfg+=(--config "$c"); done
  for e in "${EXCLUDES[@]}"; do ex+=(--exclude "$e"); done
  if [[ "$MODE" == docker ]]; then
    docker run --rm -v "$TARGET":/src:ro -v "$OUT/raw":/out semgrep/semgrep \
      semgrep scan "${cfg[@]}" "${ex[@]}" --metrics=off --json -o /out/semgrep.json -q /src
  else
    (cd "$TARGET" && semgrep scan "${cfg[@]}" "${ex[@]}" --metrics=off --json -o "$OUT/raw/semgrep.json" -q .)
  fi
}

run_trivy() {
  local skip="node_modules,frontend/node_modules,.vuln-kit"
  if [[ "$MODE" == docker ]]; then
    docker run --rm -v "$TARGET":/src:ro -v "$OUT/raw":/out -v "$CACHE/trivy":/root/.cache/trivy aquasec/trivy \
      fs --scanners vuln,misconfig --skip-dirs "$skip" --format json -o /out/trivy.json -q /src
  else
    (cd "$TARGET" && trivy fs --scanners vuln,misconfig --skip-dirs "$skip" --format json -o "$OUT/raw/trivy.json" -q .)
  fi
}

run_gitleaks() {
  if [[ "$MODE" == docker ]]; then
    docker run --rm -v "$TARGET":/src:ro -v "$OUT/raw":/out zricethezav/gitleaks \
      dir /src --report-format json --report-path /out/gitleaks.json --redact --no-banner --exit-code 0 --log-level warn
  else
    gitleaks dir "$TARGET" --report-format json --report-path "$OUT/raw/gitleaks.json" --redact --no-banner --exit-code 0 --log-level warn
  fi
}

run_osv() {
  # osv-scanner exits 1 when it finds vulnerabilities; only >1 is a failure.
  local rc=0
  if [[ "$MODE" == docker ]]; then
    docker run --rm -v "$TARGET":/src:ro -v "$OUT/raw":/out ghcr.io/google/osv-scanner \
      scan source -r --format json --output-file /out/osv.json /src >/dev/null 2>&1 || rc=$?
  else
    osv-scanner scan source -r --format json --output-file "$OUT/raw/osv.json" "$TARGET" >/dev/null 2>&1 || rc=$?
  fi
  [[ $rc -le 1 ]]
}

# Indexed arrays only: macOS ships Bash 3.2, which has no associative arrays.
PIDS=()
IFS=',' read -r -a SELECTED <<< "$TOOLS"
for t in "${SELECTED[@]}"; do
  rm -f "$OUT/raw/$t.json"
  ( "run_$t" > "$OUT/raw/$t.log" 2>&1 ) &
  PIDS+=($!)
done

FAILED=()
for i in "${!SELECTED[@]}"; do
  t="${SELECTED[$i]}"
  if wait "${PIDS[$i]}" && [[ -s "$OUT/raw/$t.json" ]]; then
    echo "  ok      $t"
  else
    echo "  FAILED  $t (see $OUT/raw/$t.log)"; FAILED+=("$t")
  fi
done

COMMIT="$(git -C "$TARGET" rev-parse --short HEAD 2>/dev/null || echo unknown)"
python3 "$HERE/normalize.py" --raw "$OUT/raw" --out "$OUT" --target "$TARGET" --commit "$COMMIT"

if [[ ${#FAILED[@]} -gt 0 ]]; then
  echo "scanners failed: ${FAILED[*]}" >&2
  exit 3
fi
