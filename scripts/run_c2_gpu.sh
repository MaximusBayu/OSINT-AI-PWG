#!/usr/bin/env bash
# Run the C2 prompt files through PassLLM on the GPU box.
#
# Expects: PassLLM checked out with the cache fix (MaximusBayu/PassLLM), the LoRA
# weights in models/, and this bundle's prompts/ directory next to the script.
#
#   bash run_c2_gpu.sh
#
# Results land in $OUT/full/guesses_<name>.json, one per target. Download that
# directory and score it locally with:
#   PYTHONPATH=src python scripts/check_c3.py --condition C2 --variants full \
#       --results c2-results --targets max max2 RH
set -euo pipefail

PASSLLM_DIR="${PASSLLM_DIR:-/root/PassLLM}"
WEIGHTS="${WEIGHTS:-models/PassLLM_LoRA_Weights.pth}"
HERE="$(cd "$(dirname "$0")" && pwd)"
PROMPTS="${PROMPTS:-$HERE/prompts}"
OUT="${OUT:-/root/c2-results}"

cd "$PASSLLM_DIR"
mkdir -p "$OUT/full"

# The engine ships with a 50 pass budget and an 8 character floor. Both are wrong
# here: 50 passes triples the runtime for no rank gain at this beam width, and the
# floor silently discards short targets such as RH's five character password.
python3 - <<'PY'
import pathlib, re
p = pathlib.Path("src/config.py")
s = p.read_text()
s2 = re.sub(r"MIN_PASSWORD_LENGTH = \d+", "MIN_PASSWORD_LENGTH = 4", s, count=1)
s2 = re.sub(r"INFERENCE_NUM_RUNS = \d+", "INFERENCE_NUM_RUNS = 10", s2, count=1)
p.write_text(s2)
print("config:", re.search(r"MIN_PASSWORD_LENGTH = \d+", s2).group(0),
      "|", re.search(r"INFERENCE_NUM_RUNS = \d+", s2).group(0))
PY

for f in "$PROMPTS"/*.jsonl; do
  target="$(basename "$f" .jsonl)"
  echo "== $target"
  rm -f results/guesses_*.json
  python3 app.py --file "$f" --weights "$WEIGHTS" --fast
  # key the copy by target id: max and max2 share a name, so PassLLM writes the
  # same guesses_<name>.json for both and the second run would overwrite the first
  cp -v results/guesses_*.json "$OUT/full/guesses_${target}.json"
done

echo
echo "results in $OUT/full:"
ls -lh "$OUT/full"
