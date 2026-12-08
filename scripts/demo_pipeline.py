"""One target, end to end: expansion layer plus live model, merged the way the pipeline merges.

The table's ranks are the better of two ranks, the model's and the deterministic expansion's.
The expansion half is reproducible to the digit; the model half samples, so it moves between
runs. This script shows both and the merged figure, which is the number in the thesis.

    PYTHONPATH=src python scripts/demo_pipeline.py t01 --condition C3
    PYTHONPATH=src python scripts/demo_pipeline.py t11 --condition C3 --mode superfast
    PYTHONPATH=src python scripts/demo_pipeline.py t01 --condition C2 --no-model

With --no-model it prints the expansion result alone, which takes a second and cannot fail.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

from osint_ai_pwg.guess.expand import expand_candidates
from osint_ai_pwg.guess.prompt import build_passllm_object
from osint_ai_pwg.personas.schema import GroundTruth
from osint_ai_pwg.schemas import Condition, FootprintTier, NormalizedProfile, ProfileField

GT_DIR = Path.home() / "pwg-data/ground_truth"
PROMPT_DIR = Path("matrix/prompts")
C2_DIR = Path("c2-persona")


def gt_profile(gt: GroundTruth) -> NormalizedProfile:
    fields: dict[str, ProfileField] = {}
    for group in gt.pii.values():
        for name, value in group.items():
            fields[name] = ProfileField(value=str(value), confidence=1.0, sources=1)
    return NormalizedProfile(target_id=gt.target_id, fields=fields, footprint_tier=gt.footprint_tier)


def collected_profile(target: str, condition: Condition) -> NormalizedProfile:
    """The prompt the pipeline actually sent, read back as a profile."""
    # C2 prompts live under c2-persona/, one file per target, no condition prefix.
    path = PROMPT_DIR / f"{condition.value}__{target}.jsonl"
    if not path.exists():
        path = C2_DIR / f"{target}.jsonl"
    if not path.exists():
        raise SystemExit(f"no prompt file for {condition.value} target {target}")
    data = json.loads(path.read_text(encoding="utf-8"))
    fields = {k: ProfileField(value=str(v), confidence=1.0, sources=1) for k, v in data.items()}
    return NormalizedProfile(target_id=target, fields=fields, footprint_tier=FootprintTier.MODERATE)


def rank_of(candidates: list[str], password: str) -> int | None:
    for i, candidate in enumerate(candidates, 1):
        if candidate == password:
            return i
    return None


def call_model(url: str, prompt: dict, mode: str) -> list[str]:
    body = json.dumps({"profile": prompt, "mode": mode}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/guess", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=900) as resp:
        return json.loads(resp.read())["guesses"]


def main() -> None:
    ap = argparse.ArgumentParser(description="Expansion plus live model, merged.")
    ap.add_argument("target")
    ap.add_argument("--condition", default="C3", choices=["C2", "C3"])
    ap.add_argument("--mode", default="superfast")
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    ap.add_argument("--no-model", action="store_true", help="skip the GPU call")
    ap.add_argument("--show-top", type=int, default=8)
    args = ap.parse_args()

    condition = Condition(args.condition)
    gt = GroundTruth.load(GT_DIR / f"{args.target}.json")
    profile = gt_profile(gt) if condition is Condition.C3 else collected_profile(args.target, condition)
    prompt = build_passllm_object(profile, condition)

    print(f"target      {args.target}  {condition.value}  tier={gt.footprint_tier.value}")
    print(f"prompt      {json.dumps(prompt)}")

    expansion = expand_candidates(profile, condition, 5000)
    r_exp = rank_of(expansion, gt.password)
    print(f"\nexpansion   {len(expansion)} candidates, password at rank {r_exp}")

    r_model = None
    if not args.no_model:
        print(f"model       calling {args.url} in {args.mode} mode, about two minutes")
        guesses = call_model(args.url, prompt, args.mode)
        r_model = rank_of(guesses, gt.password)
        print(f"model       {len(guesses)} candidates, password at rank {r_model}")
        print(f"            top {args.show_top}: {guesses[:args.show_top]}")

    best = min([r for r in (r_model, r_exp) if r], default=None)
    print(f"\nreported    model={r_model} expansion={r_exp} merged={best}")

    if len(expansion) > args.show_top:
        print(f"expansion top {args.show_top}: {expansion[:args.show_top]}")


if __name__ == "__main__":
    main()
