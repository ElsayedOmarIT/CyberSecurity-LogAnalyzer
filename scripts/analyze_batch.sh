#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 2 ]]; then
  printf 'Usage: bash scripts/analyze_batch.sh INPUT.csv OUTPUT_DIR\n' >&2
  exit 2
fi
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
input="$(realpath -- "$1")"
output="$(realpath -m -- "$2")"
cd "$root"
python3 -m log_analyzer "$input" --config config/rules.json --output "$output" --strict
