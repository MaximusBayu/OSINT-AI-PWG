#!/usr/bin/env bash
# C0b: the same ground truth prompts, executed on the base model with no adapter.
#
# The adapter is what the model learned from breach corpora. Removing it answers whether
# the crack rate comes from the PII in the prompt or from what the adapter already knew.
set -euo pipefail

cd /root/PassLLM
PY=/venv/main/bin/python3
OUT=${OUT:-/root/c0b-results}
mkdir -p "$OUT/full"

ran=0
for f in /root/matrix/prompts/C3__*.jsonl; do
  name=$(basename "$f" .jsonl)
  echo "== $name"
  rm -f results/guesses_*.json
  "$PY" app.py --file "$f" --base --fast
  cp results/guesses_*.json "$OUT/full/guesses_${name}.json"
  ran=$((ran+1))
done
echo "ran $ran"
