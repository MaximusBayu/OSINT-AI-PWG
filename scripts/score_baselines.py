"""C1 and C7, the two baselines that need no model.

C1 is trawling: a frequency ordered dictionary, no knowledge of the target. It is what an
attacker tries before doing any research, and it is the condition the matrix previously
aliased to C0 because both sent an empty prompt.

C7 is random: candidates drawn from the password's own character set, which is the
theoretical floor. Sampling cannot demonstrate it, because an eight character alphanumeric
password sits in a space of 2.8e12, so the analytic budget is reported alongside the sample.

Usage:
    PYTHONPATH=src python scripts/score_baselines.py --dictionary /tmp/pwdb10k.txt
"""

from __future__ import annotations

import argparse
import csv
import random
import string
from pathlib import Path

from osint_ai_pwg.personas.schema import GroundTruth


def charset_of(password: str) -> str:
    pools = ""
    if any(c.islower() for c in password):
        pools += string.ascii_lowercase
    if any(c.isupper() for c in password):
        pools += string.ascii_uppercase
    if any(c.isdigit() for c in password):
        pools += string.digits
    if any(not c.isalnum() for c in password):
        pools += string.punctuation
    return pools or string.ascii_lowercase


def main() -> None:
    ap = argparse.ArgumentParser(description="Score the C1 and C7 baselines.")
    ap.add_argument("--dictionary", type=Path, required=True)
    ap.add_argument("--gt-dir", type=Path, default=Path.home() / "pwg-data/ground_truth")
    ap.add_argument("--samples", type=int, default=5000)
    ap.add_argument("--out", type=Path, default=Path("matrix/baselines.csv"))
    args = ap.parse_args()

    words = [w.strip() for w in args.dictionary.read_text(errors="ignore").splitlines() if w.strip()]
    index = {w: i for i, w in enumerate(words, 1)}
    rng = random.Random(20261202)

    rows = []
    for path in sorted(args.gt_dir.glob("*.json")):
        gt = GroundTruth.load(path)
        target = gt.target_id or path.stem
        password = gt.password
        # One record carries a single character password, which is a broken fixture rather
        # than a target: a one character secret is inside any random draw and would make the
        # random baseline look non zero.
        if not password or len(password) < 4:
            print(f"  skipping {target}: password shorter than four characters")
            continue
        pool = charset_of(password)
        analytic = len(pool) ** len(password)
        hits = 0
        for _ in range(args.samples):
            if "".join(rng.choice(pool) for _ in range(len(password))) == password:
                hits += 1
        rows.append({
            "target": target,
            "password_len": len(password),
            "charset": len(pool),
            "c1_rank": index.get(password, ""),
            "c7_expected_guesses": analytic,
            "c7_hits_in_sample": hits,
        })

    with args.out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    n = len(rows)
    for budget in (100, 1000, len(words)):
        hit = sum(1 for r in rows if r["c1_rank"] and r["c1_rank"] <= budget)
        print(f"C1 @{budget:<6} {hit}/{n}")
    print(f"C7 sampled: {sum(r['c7_hits_in_sample'] for r in rows)} hits in "
          f"{args.samples} draws per target")
    print(f"C7 analytic median budget: {sorted(r['c7_expected_guesses'] for r in rows)[n // 2]:,}")
    print("wrote", args.out)


if __name__ == "__main__":
    main()
