"""Everything else the result files can say.

The report currently reports four numbers per condition: crack counts at three budgets and a
rank. Each result file carries the full candidate list with the model's own confidence for
every entry, and each target carries a password kind and a field count. That supports a
number of comparisons the report does not make yet:

  * interval estimates, because four of eighteen is not four of eighteen
  * crack rate by password kind, which is the claim the thesis actually makes
  * crack rate by field count in C2, which is the coverage argument
  * calibration, whether the model's confidence orders the true password meaningfully
  * overlap between conditions, as a check that the ablation did what it claims

Usage:
    PYTHONPATH=src python scripts/describe_results.py
"""

from __future__ import annotations

import argparse
import csv
import json
import math
from collections import Counter
from pathlib import Path

from osint_ai_pwg.guess.expand import expand_candidates
from osint_ai_pwg.personas.schema import GroundTruth
from osint_ai_pwg.schemas import Condition, NormalizedProfile, ProfileField


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, centre - half), min(1.0, centre + half))


def pct(x: float) -> str:
    return f"{100 * x:.0f}%"


def load_result(path: Path) -> list[dict]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for c in raw:
        if isinstance(c, str):
            out.append({"password": c, "confidence": None})
        else:
            conf = c.get("confidence")
            if isinstance(conf, str) and conf.endswith("%"):
                conf = float(conf.rstrip("%")) / 100
            out.append({"password": c.get("password"), "confidence": conf})
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description="Secondary statistics over the result files.")
    ap.add_argument("--gt", type=Path, default=Path.home() / "pwg-data/ground_truth")
    ap.add_argument("--matrix", type=Path, default=Path("matrix-results/full"))
    ap.add_argument("--c2", type=Path, default=Path("c2-persona-results/full"))
    ap.add_argument("--c0b", type=Path, default=Path("c0b-results/full"))
    ap.add_argument("--c2-prompts", type=Path, default=Path("c2-persona"))
    args = ap.parse_args()

    gt = {p.stem: GroundTruth.load(p) for p in args.gt.glob("*.json")}

    # The report's headline numbers are hybrid, the better of the model rank and the rule
    # layer's rank, because the pipeline ships one merged list. Model ranks alone understate it.
    expansion: dict[tuple[str, str], int] = {}
    exp_csv = Path("matrix/expansion.csv")
    if exp_csv.exists():
        for r in csv.DictReader(exp_csv.open(encoding="utf-8")):
            if (r.get("expansion_rank") or "").strip().isdigit():
                expansion[(r["target"], r["condition"])] = int(r["expansion_rank"])

    def expansion_rank_from_prompt(prompt_path: Path) -> int | None:
        line = prompt_path.read_text(encoding="utf-8").strip().splitlines()[0]
        data = json.loads(line)
        fields = {k: ProfileField(value=str(v), confidence=1.0, sources=1)
                  for k, v in data.items() if v}
        prof = NormalizedProfile(target_id=prompt_path.stem, fields=fields)
        cands = expand_candidates(prof, Condition.C2, 5000)
        pw = gt[prompt_path.stem].password
        return next((i for i, c in enumerate(cands, 1) if c == pw), None)
    sources = {"matrix": args.matrix, "c2": args.c2, "c0b": args.c0b}

    rows = []
    for label, directory in sources.items():
        for path in sorted(directory.glob("guesses_*.json")):
            stem = path.stem.replace("guesses_", "")
            if label == "c2":
                cond, target = "C2", stem          # the C2 files carry no condition prefix
            elif label == "c0b":
                # the C0b run reuses the C3 prompts, so the file name still says C3
                cond, target = "C0b", stem.rpartition("__")[2]
            else:
                cond, _, target = stem.partition("__")
            if cond == "C2" and label == "matrix":
                continue
            if target not in gt or not gt[target].password:
                continue
            cands = load_result(path)
            pw = gt[target].password
            rank = next((i for i, c in enumerate(cands, 1) if c["password"] == pw), None)
            exp_rank = expansion.get((target, cond)) if cond != "C2" else None
            if cond == "C2":
                prompt = args.c2_prompts / f"{target}.jsonl"
                exp_rank = expansion_rank_from_prompt(prompt) if prompt.exists() and target in gt else None
            both = [r for r in (rank, exp_rank) if r]
            rank_hybrid = min(both) if both else None
            confs = [c["confidence"] for c in cands if c["confidence"] is not None]
            rows.append({
                "condition": "C0b" if label == "c0b" else cond,
                "target": target,
                "kind": gt[target].password_kind.value,
                "n_candidates": len(cands),
                "rank": rank,
                "rank_hybrid": rank_hybrid,
                "unique_ratio": (len({c["password"] for c in cands}) / len(cands)) if cands else 0,
                "median_conf": sorted(confs)[len(confs) // 2] if confs else None,
                "hit_conf": next((c["confidence"] for c in cands if c["password"] == pw), None),
            })

    print("== crack rate with 95% Wilson interval, per condition (hybrid ranks)")
    print(f"{'cond':5}{'n':>4}{'@100':>7}{'@1k':>7}{'@5k':>7}{'@5k interval':>18}{'median rank':>13}{'cands':>8}")
    for cond in ("C0", "C1", "C3", "C0b", "C4a", "C4b", "C4c", "C4d"):
        sub = [r for r in rows if r["condition"] == cond]
        if not sub:
            continue
        n = len(sub)
        hits = [sum(1 for r in sub if r["rank_hybrid"] and r["rank_hybrid"] <= b) for b in (100, 1000, 5000)]
        lo, hi = wilson(hits[2], n)
        ranks = sorted(r["rank_hybrid"] for r in sub if r["rank_hybrid"])
        med = ranks[len(ranks) // 2] if ranks else 0
        med_n = sorted(r["n_candidates"] for r in sub)[n // 2]
        print(f"{cond:5}{n:>4}{hits[0]:>7}{hits[1]:>7}{hits[2]:>7}"
              f"{pct(lo) + ' to ' + pct(hi):>18}{med:>13}{med_n:>8,}")

    print("\n== C3 by password kind")
    for kind in ("pii_laden", "random"):
        sub = [r for r in rows if r["condition"] == "C3" and r["kind"] == kind]
        if not sub:
            continue
        hit = sum(1 for r in sub if r["rank_hybrid"] and r["rank_hybrid"] <= 5000)
        lo, hi = wilson(hit, len(sub))
        print(f"{kind:11} {hit}/{len(sub)} at 5,000   {pct(lo)} to {pct(hi)}")

    print("\n== C2 by number of recovered fields")
    buckets: dict[int, list] = {}
    for path in sorted(args.c2_prompts.glob("*.jsonl")):
        target = path.stem
        prompt = json.loads(path.read_text(encoding="utf-8").strip().splitlines()[0])
        n_fields = len([k for k, v in prompt.items() if v])
        row = next((r for r in rows if r["condition"] == "C2" and r["target"] == target), None)
        if row:
            buckets.setdefault(n_fields, []).append(row)
    for nf in sorted(buckets):
        sub = buckets[nf]
        hit = sum(1 for r in sub if r["rank_hybrid"] and r["rank_hybrid"] <= 5000)
        lo, hi = wilson(hit, len(sub))
        print(f"{nf} fields: {hit}/{len(sub)} at 5,000   {pct(lo)} to {pct(hi)}")

    print("\n== calibration, C3: is the model's confidence informative?")
    c3 = [r for r in rows if r["condition"] == "C3" and r["median_conf"]]
    if c3:
        med = sum(r["median_conf"] for r in c3) / len(c3)
        print(f"mean median confidence per list: {100 * med:.2f}%")
        for label, sub in (("cracked at 5,000", [r for r in c3 if r["rank"] and r["rank"] <= 5000]),
                           ("not cracked", [r for r in c3 if not r["rank"] or r["rank"] > 5000])):
            if sub:
                m = sum(r["median_conf"] for r in sub) / len(sub)
                print(f"  {label:18} n={len(sub):>2}  mean median confidence {100 * m:.2f}%")
        # Where the true password sits in its own list by confidence, which is what a
        # threshold would have to beat.
        pctiles = []
        for r in c3:
            path = next((q for q in args.matrix.glob(f"guesses_C3__{r['target']}.json")), None)
            if not path:
                continue
            cands = [c["confidence"] for c in load_result(path) if c["confidence"] is not None]
            if not cands or r["hit_conf"] is None:
                continue
            above = sum(1 for c in cands if c > r["hit_conf"])
            pctiles.append(above / len(cands))
        if pctiles:
            print(f"  the true password sits above {100 * (1 - sum(pctiles) / len(pctiles)):.1f}% "
                  f"of its list by confidence, over {len(pctiles)} profiles")

    print("\n== manipulation check, overlap of candidate lists with C3")
    def top(cond: str, target: str, k: int) -> set[str]:
        p = args.matrix / f"guesses_{cond}__{target}.json"
        if not p.exists():
            return set()
        return {c["password"] for c in load_result(p)[:k]}

    for cond in ("C4c", "C4d", "C4b"):
        pairs = [(t, top("C3", t, 100), top(cond, t, 100)) for t in sorted({r["target"] for r in rows})]
        pairs = [p for p in pairs if p[1] and p[2]]
        if not pairs:
            continue
        jac = [len(a & b) / len(a | b) for _, a, b in pairs]
        print(f"  C3 vs {cond}: mean Jaccard at top 100 = {sum(jac) / len(jac):.2f} over {len(pairs)} profiles")

    out = Path("matrix/secondary.csv")
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print("\nwrote", out)


if __name__ == "__main__":
    main()
