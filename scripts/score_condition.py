"""Score one results directory against the ground truth, without a manifest.

The matrix scorer reads a manifest because it runs six conditions at once. A single
condition, such as C0b, arrives as a directory of guesses files and needs nothing else.

Usage:
    PYTHONPATH=src python scripts/score_condition.py --results c0b-results/full --label C0b
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from osint_ai_pwg.personas.schema import GroundTruth


def main() -> None:
    ap = argparse.ArgumentParser(description="Score one condition directory.")
    ap.add_argument("--results", type=Path, required=True)
    ap.add_argument("--label", default="condition")
    ap.add_argument("--gt-dir", type=Path, default=Path.home() / "pwg-data/ground_truth")
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()

    rows = []
    for path in sorted(args.results.glob("guesses_*.json")):
        # Files carry the condition in the name, C3__t04, and the condition that was run
        # may differ from the condition whose prompts were reused.
        target = path.stem.replace("guesses_", "").split("__")[-1]
        gt_path = args.gt_dir / f"{target}.json"
        if not gt_path.exists():
            print(f"  no ground truth for {target}, skipped")
            continue
        gt = GroundTruth.load(gt_path)
        candidates = [c if isinstance(c, str) else c.get("password")
                      for c in json.loads(path.read_text(encoding="utf-8"))]
        rank = next((i for i, c in enumerate(candidates, 1) if c == gt.password), None)
        rows.append({"target": target, "rank": rank or "", "candidates": len(candidates)})

    n = len(rows)
    for budget in (100, 1000, 5000):
        hit = sum(1 for r in rows if r["rank"] and int(r["rank"]) <= budget)
        print(f"{args.label} @{budget:<5} {hit}/{n}")

    if args.out:
        with args.out.open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
        print("wrote", args.out)

    for r in sorted(rows, key=lambda x: (x["rank"] == "", x["rank"] or 10**9))[:6]:
        print(f"  {r['target']:6} rank {str(r['rank'] or '-'):>6}  of {r['candidates']:,}")


if __name__ == "__main__":
    main()
