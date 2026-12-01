"""Build the C2 (OSINT PII) input files for the matrix run.

C2 is the condition the thesis is built on: the profile is assembled only from what
collection actually recovered, with the confidence model deciding which value wins when
sources disagree. C3 asks what the engine can do with perfect PII; C2 asks what is left
after the OSINT pipeline has done its work.

The gap between the two is the noise penalty. Nothing else in the matrix measures it.

Each target gets one file, the full nine field prompt, because C2 never projects. The
ground-truth password is deliberately NOT written here. Upload only c2-check/ to the
GPU box.

Usage:
    PYTHONPATH=src python scripts/build_c2.py --targets max max2 RH
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from osint_ai_pwg.collect.store import load_observations
from osint_ai_pwg.guess.prompt import build_passllm_object
from osint_ai_pwg.normalize.consistency import find_conflicts
from osint_ai_pwg.normalize.normalize import normalize
from osint_ai_pwg.normalize.summary import avg_confidence
from osint_ai_pwg.personas.schema import GroundTruth
from osint_ai_pwg.schemas import Condition


def _seed_values(gt: GroundTruth) -> dict[str, str]:
    """Identifiers the collection run starts from: identity fields, not the password."""
    flat: dict[str, str] = {}
    for group in gt.pii.values():
        if isinstance(group, dict):
            flat.update({k: str(v) for k, v in group.items() if v})
    return {f: flat[f] for f in ("name", "username", "email") if flat.get(f)}


def main() -> None:
    ap = argparse.ArgumentParser(description="Build C2 PassLLM input files.")
    ap.add_argument("--targets", nargs="+", required=True)
    ap.add_argument("--gt-dir", type=Path, default=Path.home() / "pwg-data/ground_truth")
    ap.add_argument("--obs-dir", type=Path, default=Path.home() / "pwg-data/observations")
    ap.add_argument("--out", type=Path, default=Path("c2-check"))
    ap.add_argument("--seeds", choices=("identity", "handle"), default="identity",
                    help="identity seeds name, username and email; handle seeds the handle only")
    args = ap.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    manifest = []
    skipped = []

    for target in args.targets:
        obs_path = args.obs_dir / f"{target}.jsonl"
        if not obs_path.exists():
            skipped.append({"target_id": target, "reason": "no observations"})
            continue

        observations = load_observations(obs_path)
        if not observations:
            skipped.append({"target_id": target, "reason": "empty observation file"})
            continue

        tier = None
        seeds: dict[str, str] = {}
        gt_path = args.gt_dir / f"{target}.json"
        if gt_path.exists():
            gt = GroundTruth.load(gt_path)
            tier = gt.footprint_tier
            seeds = (_seed_values(gt) if args.seeds == "identity"
                     else {"username": _seed_values(gt).get("username", target)})

        profile = (
            normalize(observations, footprint_tier=tier, seeds=seeds)
            if tier
            else normalize(observations, seeds=seeds)
        )
        obj = build_passllm_object(profile, Condition.C2)
        (args.out / f"{target}.jsonl").write_text(
            json.dumps(obj, ensure_ascii=False) + "\n", encoding="utf-8"
        )

        manifest.append({
            "target_id": target,
            "tier": profile.footprint_tier.value,
            "observations": len(observations),
            "fields": sorted(profile.fields),
            "prompt_keys": sorted(obj),
            "avg_confidence": round(avg_confidence(profile), 3),
            "provenance": {f: pf.provenance for f, pf in profile.fields.items()},
            "conflicts": find_conflicts({f: pf.value for f, pf in profile.fields.items()}),
            "empty_fields": sorted(set(profile.fields) - set(obj)),
        })

    (args.out / "manifest.json").write_text(
        json.dumps({"built": manifest, "skipped": skipped}, indent=2),
        encoding="utf-8",
    )
    print(json.dumps({"built": manifest, "skipped": skipped}, indent=2))
    print(f"\nwrote {args.out}")


if __name__ == "__main__":
    main()
