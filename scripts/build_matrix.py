"""Build the prompt files for the condition matrix that does not need OSINT.

C0 sends no PII. C3 sends the ground truth record. C4a to C4d remove one field group
from that record. None of these depend on collected observations, which exist for three
targets only, so all of them can run on every persona today.

C1 is absent on purpose: in this implementation C1 maps to the same empty prompt as C0,
so running both would produce the same list twice. That aliasing is an implementation
gap and is reported as one rather than hidden by a duplicate column.

Ground truth passwords are never written into this directory. It is uploaded to the GPU
box, and the password stays local until scoring.

Usage:
    PYTHONPATH=src python scripts/build_matrix.py
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from osint_ai_pwg.guess.prompt import build_passllm_object
from osint_ai_pwg.personas.schema import GroundTruth
from osint_ai_pwg.schemas import Condition, NormalizedProfile, ProfileField

CONDITIONS = [
    Condition.C0,
    Condition.C3,
    Condition.C4A,
    Condition.C4B,
    Condition.C4C,
    Condition.C4D,
]


def gt_profile(gt: GroundTruth) -> NormalizedProfile:
    """Ground-truth PII as a NormalizedProfile with certainty 1.0."""
    fields: dict[str, ProfileField] = {}
    for group in gt.pii.values():
        for name, value in group.items():
            if value in (None, ""):
                continue
            fields[name] = ProfileField(value=str(value), confidence=1.0, sources=1)
    return NormalizedProfile(target_id=gt.target_id, fields=fields, footprint_tier=gt.footprint_tier)


def main() -> None:
    ap = argparse.ArgumentParser(description="Build the C0/C3/C4 condition prompts.")
    ap.add_argument("--gt-dir", type=Path, default=Path.home() / "pwg-data/ground_truth")
    ap.add_argument("--out", type=Path, default=Path("matrix"))
    ap.add_argument("--targets", nargs="+", default=None)
    args = ap.parse_args()

    prompts = args.out / "prompts"
    prompts.mkdir(parents=True, exist_ok=True)
    for stale in prompts.glob("*.jsonl"):
        stale.unlink()

    rows = []
    skipped = []
    for path in sorted(args.gt_dir.glob("*.json")):
        gt = GroundTruth.load(path)
        target = gt.target_id or path.stem
        if args.targets and target not in args.targets:
            continue
        if not gt.password or gt.password == "-":
            skipped.append({"target": target, "reason": "no ground truth password"})
            continue

        profile = gt_profile(gt)
        if not profile.fields:
            skipped.append({"target": target, "reason": "no PII fields"})
            continue

        for condition in CONDITIONS:
            obj = build_passllm_object(profile, condition)
            name = f"{condition.value}__{target}".replace(" ", "_")
            (prompts / f"{name}.jsonl").write_text(json.dumps(obj) + "\n", encoding="utf-8")
            rows.append({
                "file": f"{name}.jsonl",
                "target": target,
                "condition": condition.value,
                "fields": sorted(obj),
                "n_fields": len(obj),
                "tier": str(gt.footprint_tier).split(".")[-1],
            })

    (args.out / "manifest.json").write_text(
        json.dumps({"rows": rows, "skipped": skipped}, indent=1), encoding="utf-8")
    print(f"wrote {len(rows)} prompts to {prompts}")
    print("skipped:", skipped)
    by_cond: dict[str, int] = {}
    for r in rows:
        by_cond[r["condition"]] = by_cond.get(r["condition"], 0) + 1
    print("per condition:", by_cond)
    print("empty-prompt rows:", sum(1 for r in rows if r["n_fields"] == 0))


if __name__ == "__main__":
    main()
