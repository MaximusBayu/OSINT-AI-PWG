#!/usr/bin/env bash
# Wait for the remote matrix run to finish, pull the results, and score them locally.
#
# The GPU job takes hours, so this runs in the background and only does work when the
# remote script is gone. Safe to interrupt: it exits without touching local files.
set -uo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HERE"

REMOTE=${REMOTE:-vast}
REMOTE_DIR=${REMOTE_DIR:-/root/matrix-results}
OUT=${OUT:-matrix-results/full}
POLL=${POLL:-60}

echo "waiting for the remote matrix run..."
while ssh -o BatchMode=yes -o ConnectTimeout=15 "$REMOTE" "pgrep -f 'bash run_matrix_gpu.sh' >/dev/null" 2>/dev/null; do
  sleep "$POLL"
done

echo "remote run finished; pulling results"
# tar over ssh, not rsync: rsync is not installed on this host and its absence failed
# silently on the first run, leaving the results on the GPU box overnight.
mkdir -p "$OUT"
ssh -o BatchMode=yes "$REMOTE" "tar czf - -C $REMOTE_DIR $(basename "$OUT")" \
  | tar xzf - -C "$(dirname "$OUT")" || { echo "pull failed"; exit 1; }

count=$(ls "$OUT" | wc -l)
echo "pulled $count result files"

PYTHONPATH=src python3 scripts/score_matrix.py --results "$OUT"
PYTHONPATH=src python3 scripts/merge_hybrid.py --matrix matrix
PYTHONPATH=src python3 scripts/plot_gnc.py --matrix matrix --out matrix/gnc.png
