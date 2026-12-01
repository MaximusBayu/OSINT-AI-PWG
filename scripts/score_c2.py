"""Score the C2 run against the C3 ceiling, one row per profile.

C2 is the condition an attacker can reach and C3 is the ceiling, so the useful number is
the difference, not either rate alone. Ranks are taken twice: the model list as returned,
and the merged list the pipeline ships, which puts an expansion candidate ahead of a model
candidate whenever the expansion layer ranks it earlier.

Usage:
    PYTHONPATH=src python scripts/score_c2.py --results c2-persona-results/full
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from osint_ai_pwg.guess.expand import expand_candidates
from osint_ai_pwg.personas.schema import GroundTruth
from osint_ai_pwg.schemas import Condition, FootprintTier, NormalizedProfile, ProfileField


def _profile(path: Path, target: str) -> NormalizedProfile:
    data = json.loads(path.read_text(encoding="utf-8"))
    fields = {k: ProfileField(value=str(v), confidence=1.0, sources=1) for k, v in data.items()}
    return NormalizedProfile(target_id=target, fields=fields, footprint_tier=FootprintTier.MODERATE)


def _rank(candidates: list[str], password: str) -> int | None:
    for i, candidate in enumerate(candidates, 1):
        if candidate == password:
            return i
    return None


def main() -> None:
    ap = argparse.ArgumentParser(description="Score C2 against C3.")
    ap.add_argument("--results", type=Path, default=Path("c2-persona-results/full"))
    ap.add_argument("--prompts", type=Path, default=Path("c2-persona"))
    ap.add_argument("--gt-dir", type=Path, default=Path.home() / "pwg-data/ground_truth")
    ap.add_argument("--c3", type=Path, default=Path("matrix/hybrid.csv"))
    ap.add_argument("--out", type=Path, default=Path("matrix/c2_compare.csv"))
    args = ap.parse_args()

    c3 = {r["target"]: r for r in csv.DictReader(args.c3.open(encoding="utf-8"))
          if r["condition"] == "C3"}

    rows = []
    for path in sorted(args.results.glob("guesses_*.json")):
        target = path.stem.replace("guesses_", "")
        gt = GroundTruth.load(args.gt_dir / f"{target}.json")
        model = [c if isinstance(c, str) else c.get("password") for c in
                 json.loads(path.read_text(encoding="utf-8"))]
        profile = _profile(args.prompts / f"{target}.jsonl", target)
        expansion = expand_candidates(profile, Condition.C2)

        r_model = _rank(model, gt.password)
        r_exp = _rank(expansion, gt.password)
        both = [r for r in (r_model, r_exp) if r]
        r_hybrid = min(both) if both else None

        rows.append({
            "target": target,
            "keys_c2": len(profile.fields),
            "keys_c3": c3.get(target, {}).get("tier", ""),
            "rank_c2_model": r_model or "",
            "rank_c2_expansion": r_exp or "",
            "rank_c2": r_hybrid or "",
            "rank_c3": c3.get(target, {}).get("rank_hybrid", ""),
        })

    with args.out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    def rate(key: str, budget: int) -> tuple[int, int]:
        hit = sum(1 for r in rows if r[key] and int(r[key]) <= budget)
        return hit, len(rows)

    print(f"{'':16}{'C2':>10}{'C3':>10}")
    for budget in (100, 1000, 5000):
        c2, n = rate("rank_c2", budget)
        c3n = sum(1 for r in rows if r["rank_c3"] and int(r["rank_c3"]) <= budget)
        print(f"@{budget:<15}{c2:>4}/{n}{c3n:>8}/{n}")
    print()
    for r in sorted(rows, key=lambda x: (x["rank_c2"] == "", x["rank_c2"] or 10**9)):
        print(f"  {r['target']:5} keys {r['keys_c2']:>2}  C2 {str(r['rank_c2'] or '-'):>6}  "
              f"C3 {str(r['rank_c3'] or '-'):>6}")
    print("wrote", args.out)


if __name__ == "__main__":
    main()
