#!/usr/bin/env bash
# Rebuild the PassLLM demo box from nothing. Run ON the GPU instance, once, after the code is
# uploaded. Idempotent: anything already present is skipped, so a re-run is cheap.
#
#   tar czf - --exclude=.git --exclude=__pycache__ PassLLM | ssh <box> "tar xzf - -C /root"
#   ssh <box> 'bash /root/PassLLM/scripts/provision_gpu.sh'
#
# What it does, in order: dependencies, adapter weights, base model, service, health check.
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$(pwd)
PY=${PY:-/venv/main/bin/python}
PIP=${PIP:-/venv/main/bin/pip}
WEIGHTS="$ROOT/models/PassLLM_LoRA_Weights.pth"
WEIGHTS_URL="https://github.com/Tzohar/PassLLM/releases/download/v1.3.0/PassLLM-Qwen3-4B-v1.0.pth"

echo "== 1/5 dependencies"
if "$PY" -c "import transformers, peft, fastapi, uvicorn, gradio" 2>/dev/null; then
  echo "   present, skipping"
else
  "$PIP" install -q transformers peft accelerate fastapi uvicorn gradio
  echo "   installed"
fi

echo "== 2/5 adapter weights"
if [ -s "$WEIGHTS" ]; then
  echo "   present ($(du -h "$WEIGHTS" | cut -f1)), skipping"
else
  curl -sL "$WEIGHTS_URL" -o "$WEIGHTS"
  echo "   downloaded ($(du -h "$WEIGHTS" | cut -f1))"
fi

echo "== 3/5 base model"
"$PY" - <<'PY'
from transformers import AutoModelForCausalLM, AutoTokenizer
name = "Qwen/Qwen3-4B-Instruct-2507"
AutoTokenizer.from_pretrained(name)
AutoModelForCausalLM.from_pretrained(name, torch_dtype="bfloat16")
print("   cached")
PY

echo "== 4/5 service"
pkill -f "[u]vicorn service:app" 2>/dev/null || true
sleep 2
setsid nohup "$PY" -m uvicorn service:app --host 0.0.0.0 --port 8000 > /root/service.log 2>&1 &
for i in $(seq 1 60); do
  sleep 5
  if curl -sf -m 3 http://127.0.0.1:8000/health >/dev/null 2>&1; then
    echo "   up after $((i*5))s"
    break
  fi
done

echo "== 5/5 health"
curl -s -m 10 http://127.0.0.1:8000/health
echo
echo "== optional: web UI"
echo "   $PY webui.py  # listens on 127.0.0.1:7860, forward it with ssh -L"
