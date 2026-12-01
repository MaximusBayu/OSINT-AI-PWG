"""Merge model and expansion ranks into the pipeline's actual candidate order.

The pipeline presents one list, built from the model output and the deterministic PII
expansion, and truncates it. Reporting the model rank alone understates the pipeline and
understates C3, which is the wrong direction for a ceiling: it makes the engine look
worse than the thing that ships.

A target's rank is the better of its two ranks. A target absent from both stays absent.

Usage:
    PYTHONPATH=src python scripts/merge_hybrid.py --matrix matrix
"""

from __future__ import annotations

import argparse
import csv
from pathlib import Path


def _rank(value: str) -> int | None:
    value = (value or "").strip()
    return int(value) if value.isdigit() else None


def main() -> None:
    ap = argparse.ArgumentParser(description="Merge model and expansion ranks.")
    ap.add_argument("--matrix", type=Path, default=Path("matrix"))
    args = ap.parse_args()

    model = {(r["target"], r["condition"]): r
             for r in csv.DictReader((args.matrix / "results.csv").open(encoding="utf-8"))}
    expansion = {(r["target"], r["condition"]): r
                 for r in csv.DictReader((args.matrix / "expansion.csv").open(encoding="utf-8"))}

    rows = []
    for key, m in model.items():
        e = expansion.get(key, {})
        r_model = _rank(m["rank_exact"])
        r_exp = _rank(e.get("expansion_rank", ""))
        candidates = [r for r in (r_model, r_exp) if r]
        best = min(candidates) if candidates else None
        rows.append({
            "target": key[0],
            "condition": key[1],
            "tier": m.get("tier", ""),
            "rank_model": r_model or "",
            "rank_expansion": r_exp or "",
            "rank_hybrid": best or "",
            "hit100": int(bool(best) and best <= 100),
            "hit1000": int(bool(best) and best <= 1000),
        })

    out = args.matrix / "hybrid.csv"
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    print(f"{'cond':5} {'model':>12} {'expansion':>12} {'hybrid':>10}")
    for cond in sorted({r["condition"] for r in rows}):
        sub = [r for r in rows if r["condition"] == cond]
        m = sum(1 for r in sub if r["rank_model"] and int(r["rank_model"]) <= 1000)
        e = sum(1 for r in sub if r["rank_expansion"] and int(r["rank_expansion"]) <= 1000)
        h = sum(r["hit1000"] for r in sub)
        print(f"{cond:5} {m:>6}/{len(sub):<5} {e:>6}/{len(sub):<5} {h:>4}/{len(sub):<5}")
    print("wrote", out)


if __name__ == "__main__":
    main()
