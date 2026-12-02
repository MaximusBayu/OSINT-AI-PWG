"""C5: does the confidence model predict which profiles crack?

The normaliser assigns each field a confidence from three signals, and the tier is meant to
say how much of a profile an attacker can trust. If that number is worth anything, profiles
whose fields carry higher confidence should crack more often than profiles whose fields are
guesses. This regroups the C2 run that already happened, so it needs no inference.

Usage:
    PYTHONPATH=src python scripts/score_c5.py
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from osint_ai_pwg.collect.store import obs_from_dict
from osint_ai_pwg.normalize.normalize import normalize
from osint_ai_pwg.personas.schema import GroundTruth
from osint_ai_pwg.schemas import Condition


def main() -> None:
    ap = argparse.ArgumentParser(description="Regroup C2 by confidence tier.")
    ap.add_argument("--obs-dir", type=Path, default=Path.home() / "pwg-data/persona-observations")
    ap.add_argument("--gt-dir", type=Path, default=Path.home() / "pwg-data/ground_truth")
    ap.add_argument("--c2", type=Path, default=Path("matrix/c2_compare.csv"))
    ap.add_argument("--out", type=Path, default=Path("matrix/c5.csv"))
    args = ap.parse_args()

    ranks = {r["target"]: r for r in csv.DictReader(args.c2.open(encoding="utf-8"))}

    rows = []
    for path in sorted(args.obs_dir.glob("*.jsonl")):
        target = path.stem
        if target not in ranks:
            continue
        gt = GroundTruth.load(args.gt_dir / f"{target}.json")
        obs = [obs_from_dict(json.loads(line)) for line in
               path.read_text(encoding="utf-8").splitlines() if line.strip()]
        profile = normalize(obs, gt.footprint_tier, seeds={"username": target})

        values = [pf.confidence for pf in profile.fields.values()]
        if not values:
            continue
        mean = sum(values) / len(values)
        # The tier is the confidence of the weakest field, because a profile is only as
        # trustworthy as its shakiest ingredient.
        weakest = min(values)
        r = ranks[target]
        rows.append({
            "target": target,
            "fields": len(values),
            "mean_confidence": round(mean, 3),
            "min_confidence": round(weakest, 3),
            "tier": ("high" if mean >= 0.85 else "medium" if mean >= 0.7 else "low"),
            "rank_c2": r["rank_c2"],
            "rank_c3": r["rank_c3"],
        })

    with args.out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    print(f"{'tier':8}{'n':>3}{'mean conf':>11}{'cracked@5k':>12}")
    for tier in ("high", "medium", "low"):
        sub = [r for r in rows if r["tier"] == tier]
        if not sub:
            continue
        conf = sum(r["mean_confidence"] for r in sub) / len(sub)
        hits = sum(1 for r in sub if r["rank_c2"] and int(r["rank_c2"]) <= 5000)
        print(f"{tier:8}{len(sub):>3}{conf:>11.2f}{hits:>12}")

    for r in sorted(rows, key=lambda x: -x["mean_confidence"]):
        print(f"  {r['target']:5} conf {r['mean_confidence']:.2f} (min {r['min_confidence']:.2f}) "
              f"fields {r['fields']:>2}  C2 {r['rank_c2'] or '-':>6}")
    print("wrote", args.out)


if __name__ == "__main__":
    main()
