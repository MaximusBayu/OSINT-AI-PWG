#!/usr/bin/env bash
# Run the C0/C3/C4 condition matrix on the GPU box.
#
# Identical prompt files are executed once and their result copied, because eighteen
# targets share the same empty prompt and five sparse targets lose every field when
# Identity is removed. Without this, a third of the runtime is spent recomputing the
# same list.
#
#   PROMPTS=/root/matrix/prompts OUT=/root/matrix-results bash run_matrix_gpu.sh
set -euo pipefail

PASSLLM_DIR="${PASSLLM_DIR:-/root/PassLLM}"
WEIGHTS="${WEIGHTS:-models/PassLLM_LoRA_Weights.pth}"
PROMPTS="${PROMPTS:-/root/matrix/prompts}"
OUT="${OUT:-/root/matrix-results}"

# The box keeps its interpreter in a venv and the activate script does not reliably
# prepend it in a non interactive shell, so call the interpreter by path.
PY="${PYTHON:-/venv/main/bin/python3}"
if [ ! -x "$PY" ]; then
  PY="python3"
fi

cd "$PASSLLM_DIR"
mkdir -p "$OUT/full"

"$PY" - <<'PY'
import pathlib, re
p = pathlib.Path("src/config.py")
s = p.read_text()
s = re.sub(r"MIN_PASSWORD_LENGTH = \d+", "MIN_PASSWORD_LENGTH = 4", s, count=1)
s = re.sub(r"INFERENCE_NUM_RUNS = \d+", "INFERENCE_NUM_RUNS = 10", s, count=1)
p.write_text(s)
print("config patched")
PY

declare -A seen
ran=0
copied=0
for f in "$PROMPTS"/*.jsonl; do
  name="$(basename "$f" .jsonl)"
  key="$(md5sum "$f" | cut -d' ' -f1)"
  if [[ -n "${seen[$key]:-}" ]]; then
    cp "$OUT/full/guesses_${seen[$key]}.json" "$OUT/full/guesses_${name}.json"
    copied=$((copied+1))
    echo "== $name (identical to ${seen[$key]})"
    continue
  fi
  echo "== $name"
  rm -f results/guesses_*.json
  "$PY" app.py --file "$f" --weights "$WEIGHTS" --fast
  cp results/guesses_*.json "$OUT/full/guesses_${name}.json"
  seen[$key]="$name"
  ran=$((ran+1))
done

echo
echo "ran $ran, copied $copied"
ls "$OUT/full" | wc -l
