"""Score the C0/C3/C4 matrix against the ground truth passwords.

Reads matrix/manifest.json plus the fetched result files, and writes:

  matrix/results.csv      one row per (target, condition)
  matrix/summary.json     per condition: crack rate at 100 and 1,000, median rank of a hit

Exact match is the primary metric. Case insensitive positions are recorded separately,
because the same list can report rank 166 exact and rank 7 case insensitive and only one
of those is the protocol number.

Usage:
    PYTHONPATH=src python scripts/score_matrix.py --results matrix-results/full
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
from pathlib import Path

from osint_ai_pwg.personas.schema import GroundTruth


def load_guesses(path: Path) -> list[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out: list[str] = []
    for item in data:
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, dict):
            value = item.get("password") or item.get("guess") or item.get("value")
            if value:
                out.append(str(value))
    return out


def rank_of(candidates: list[str], password: str, case_sensitive: bool) -> int | None:
    if case_sensitive:
        for i, c in enumerate(candidates, 1):
            if c == password:
                return i
        return None
    target = password.lower()
    for i, c in enumerate(candidates, 1):
        if c.lower() == target:
            return i
    return None


def main() -> None:
    ap = argparse.ArgumentParser(description="Score the C0/C3/C4 matrix.")
    ap.add_argument("--matrix", type=Path, default=Path("matrix"))
    ap.add_argument("--results", type=Path, default=Path("matrix-results/full"))
    ap.add_argument("--gt-dir", type=Path, default=Path.home() / "pwg-data/ground_truth")
    args = ap.parse_args()

    manifest = json.loads((args.matrix / "manifest.json").read_text(encoding="utf-8"))
    rows = []
    missing = []
    for entry in manifest["rows"]:
        result_path = args.results / f"guesses_{Path(entry['file']).stem}.json"
        if not result_path.exists():
            missing.append(entry["file"])
            continue
        gt = GroundTruth.load(args.gt_dir / f"{entry['target']}.json")
        candidates = load_guesses(result_path)
        rank = rank_of(candidates, gt.password, case_sensitive=True)
        rank_ci = rank_of(candidates, gt.password, case_sensitive=False)
        rows.append({
            "target": entry["target"],
            "condition": entry["condition"],
            "tier": entry.get("tier", ""),
            "n_fields": entry["n_fields"],
            "candidates": len(candidates),
            "rank_exact": rank,
            "rank_ci": rank_ci,
            "hit100": int(bool(rank) and rank <= 100),
            "hit1000": int(bool(rank) and rank <= 1000),
        })

    out_csv = args.matrix / "results.csv"
    with out_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0]) if rows else ["target"])
        writer.writeheader()
        writer.writerows(rows)

    summary: dict[str, dict] = {}
    conditions = sorted({r["condition"] for r in rows})
    for cond in conditions:
        subset = [r for r in rows if r["condition"] == cond]
        ranks = [r["rank_exact"] for r in subset if r["rank_exact"]]
        summary[cond] = {
            "targets": len(subset),
            "hit100": sum(r["hit100"] for r in subset),
            "hit1000": sum(r["hit1000"] for r in subset),
            "crack_rate_100": round(sum(r["hit100"] for r in subset) / len(subset), 3),
            "crack_rate_1000": round(sum(r["hit1000"] for r in subset) / len(subset), 3),
            "median_rank_of_hit": statistics.median(ranks) if ranks else None,
            "ranks": sorted(ranks),
        }

    (args.matrix / "summary.json").write_text(
        json.dumps({"by_condition": summary, "missing": missing}, indent=1), encoding="utf-8")

    print(f"scored {len(rows)} runs, {len(missing)} missing")
    for cond, s in summary.items():
        print(f"  {cond:5} n={s['targets']:2}  crack@100={s['crack_rate_100']:.2f} "
              f" crack@1000={s['crack_rate_1000']:.2f}  median rank={s['median_rank_of_hit']}")
    if missing:
        print("missing files:", missing[:5], "..." if len(missing) > 5 else "")


if __name__ == "__main__":
    main()
