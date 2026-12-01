"""Guess Number Curves from the matrix results.

A curve plots the share of targets cracked against the guess budget on a log axis. It is
the same information as a crack rate table, read at every budget instead of two.

Usage:
    PYTHONPATH=src python scripts/plot_gnc.py --matrix matrix --out matrix/gnc.png
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

LABELS = {
    "C0": "C0, no PII",
    "C1": "C1, trawling",
    "C2": "C2, OSINT PII",
    "C3": "C3, ground truth",
    "C4a": "C4a, minus Identity",
    "C4b": "C4b, minus Temporal",
    "C4c": "C4c, minus Location",
    "C4d": "C4d, minus Contact",
}
ORDER = ["C0", "C4a", "C4b", "C4c", "C4d", "C3"]
COLOURS = {
    "C0": "#999999", "C3": "#1F3B57",
    "C4a": "#C0504D", "C4b": "#E8A33D", "C4c": "#5B9BD5", "C4d": "#70AD47",
}


def main() -> None:
    ap = argparse.ArgumentParser(description="Plot Guess Number Curves.")
    ap.add_argument("--matrix", type=Path, default=Path("matrix"))
    ap.add_argument("--out", type=Path, default=Path("matrix/gnc.png"))
    ap.add_argument("--max-budget", type=int, default=5000)
    args = ap.parse_args()

    # Hybrid by default: the pipeline ships model output merged with the expansion layer.
    hybrid = args.matrix / "hybrid.csv"
    source = hybrid if hybrid.exists() else args.matrix / "results.csv"
    rank_key = "rank_hybrid" if source is hybrid else "rank_exact"
    rows = list(csv.DictReader(source.open(encoding="utf-8")))
    by_cond: dict[str, list[int | None]] = {}
    for r in rows:
        value = r.get(rank_key, "")
        by_cond.setdefault(r["condition"], []).append(int(value) if value.isdigit() else None)

    fig, ax = plt.subplots(figsize=(7.4, 4.6), dpi=200)
    for cond in ORDER:
        if cond not in by_cond:
            continue
        ranks = by_cond[cond]
        n = len(ranks)
        hits = sorted(r for r in ranks if r)
        xs, ys = [1], [0.0]
        for i, r in enumerate(hits, 1):
            xs.extend([r, r])
            ys.extend([(i - 1) / n, i / n])
        xs.append(args.max_budget)
        ys.append(len(hits) / n)
        ax.step(xs, ys, where="post", label=f"{LABELS.get(cond, cond)} (n={n})",
                color=COLOURS.get(cond, "#777777"), linewidth=1.8)

    ax.set_xscale("log")
    ax.set_xlim(1, args.max_budget)
    ax.set_ylim(0, 1.02)
    ax.set_xlabel("Guess budget")
    ax.set_ylabel("Share of targets cracked")
    ax.grid(True, which="both", linestyle=":", linewidth=0.6, alpha=0.6)
    ax.axvline(100, color="#444444", linestyle="--", linewidth=0.9, alpha=0.7)
    ax.axvline(1000, color="#444444", linestyle="--", linewidth=0.9, alpha=0.5)
    ax.text(105, 0.02, "100", fontsize=7, color="#444444")
    ax.text(1050, 0.02, "1,000", fontsize=7, color="#444444")
    ax.legend(fontsize=7.5, loc="upper left", frameon=False)
    ax.set_title("Guess Number Curves, exact match, model plus expansion", fontsize=10, color="#1F3B57", loc="left")
    fig.tight_layout()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(args.out, facecolor="white")
    fig.savefig(args.out.with_suffix(".pdf"), facecolor="white")
    print("wrote", args.out, "and", args.out.with_suffix(".pdf"))
    print(json.dumps({c: len(v) for c, v in by_cond.items()}))


if __name__ == "__main__":
    main()
