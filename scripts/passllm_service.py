"""PassLLM inference service, for the web app and for a live demo.

One model load at startup, then one HTTP call per profile. The web app already speaks this
contract, GET /health and POST /guess, so pointing PASSLLM_URL at this port is the whole
integration.

    uvicorn service:app --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

import os
import time
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from src.config import Config
from inference import predict_password
from src.loader import build_model, inject_lora_layers
import torch

MODEL = None
TOKENIZER = None
LOADED_AT = None
LOAD_SECONDS = None

app = FastAPI(title="PassLLM service")


class GuessRequest(BaseModel):
    profile: dict[str, Any] = {}
    mode: str = "fast"
    runs: int | None = None


SCHEDULES = {
    "superfast": lambda: Config.SCHEDULE_SUPERFAST,
    "fast": lambda: Config.SCHEDULE_FAST,
    "standard": lambda: Config.SCHEDULE_STANDARD,
    "deep": lambda: Config.SCHEDULE_DEEP,
}


@app.on_event("startup")
def load_model() -> None:
    global MODEL, TOKENIZER, LOADED_AT, LOAD_SECONDS
    t0 = time.time()
    print("[service] loading base model", flush=True)
    MODEL, TOKENIZER = build_model()
    MODEL = inject_lora_layers(MODEL)
    checkpoint = torch.load(Config.WEIGHTS_FILE, map_location="cpu")
    MODEL.load_state_dict(checkpoint, strict=False)
    MODEL.eval()
    LOADED_AT = time.time()
    LOAD_SECONDS = LOADED_AT - t0
    print(f"[service] ready in {LOAD_SECONDS:.0f}s", flush=True)


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok" if MODEL is not None else "loading",
        "model": Config.BASE_MODEL_ID,
        "weights": str(Config.WEIGHTS_FILE),
        "load_seconds": round(LOAD_SECONDS, 1) if LOAD_SECONDS else None,
        "device": str(next(MODEL.parameters()).device) if MODEL is not None else None,
        "cuda": torch.cuda.is_available(),
        "gpu": torch.cuda.get_device_name(0) if torch.cuda.is_available() else None,
    }


@app.post("/guess")
def guess(req: GuessRequest) -> dict[str, Any]:
    if MODEL is None:
        raise HTTPException(status_code=503, detail="model still loading")
    if req.mode not in SCHEDULES:
        raise HTTPException(status_code=400, detail=f"unknown mode {req.mode!r}")

    t0 = time.time()
    candidates = predict_password(MODEL, TOKENIZER, req.profile, beam_schedule=SCHEDULES[req.mode]())
    elapsed = time.time() - t0

    return {
        "guesses": [c["password"] for c in candidates],
        "candidates": [
            {"password": c["password"], "log_score": c["score"]} for c in candidates[:200]
        ],
        "count": len(candidates),
        "mode": req.mode,
        "seconds": round(elapsed, 1),
        "profile": req.profile,
    }
