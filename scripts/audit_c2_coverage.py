"""Audit what collection recovered against what each password is built from.

The C2 run showed the noise penalty tracking one thing: whether the field the
password was made from survived collection. This script checks that per target
before any GPU time is spent, so a target that cannot possibly demonstrate the
penalty is identified up front instead of after a run.

For every ground truth record it reports the fields present, the fields missing,
which fields the password is actually built from (its anchors), and whether those
anchors came back.

Usage:
    PYTHONPATH=src python scripts/audit_c2_coverage.py
    PYTHONPATH=src python scripts/audit_c2_coverage.py --targets max RH
"""

from __future__ import annotations

import argparse
from pathlib import Path

from osint_ai_pwg.collect.store import load_observations
from osint_ai_pwg.normalize.normalize import normalize
from osint_ai_pwg.personas.schema import GroundTruth

# The flat name a passllm prompt uses for each ground truth field.
FIELD_ALIASES = {
    "birthdate": ("birthdate", "birth_year"),
}


def flatten(pii: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    for group in pii.values():
        if isinstance(group, dict):
            out.update({k: str(v) for k, v in group.items() if v})
    return out


def tokens(field: str, value: str) -> list[str]:
    """Strings that would show up in a password derived from this field."""
    value = value.strip().lower()
    if not value:
        return []
    if field == "name":
        return [t for t in value.replace(",", " ").split() if len(t) >= 3]
    if field == "birthdate":
        year = value[:4]
        return [year, year[2:]] if year.isdigit() else []
    if field == "username":
        return [value] + ([value[:4]] if len(value) >= 4 else [])
    if field == "email":
        return [value.split("@")[0]]
    if field == "phone":
        digits = "".join(c for c in value if c.isdigit())
        return [digits[-4:]] if len(digits) >= 4 else []
    if field == "city":
        return [value] if len(value) >= 4 else []
    return [value]


def anchors(pii: dict[str, str], password: str) -> list[str]:
    pw = password.lower()
    hits = []
    for field, value in pii.items():
        if any(tok and tok in pw for tok in tokens(field, value)):
            hits.append(field)
    return hits


def recovered(profile_fields: set[str], field: str) -> bool:
    return any(alias in profile_fields for alias in FIELD_ALIASES.get(field, (field,)))


def main() -> None:
    ap = argparse.ArgumentParser(description="Audit C2 field coverage.")
    ap.add_argument("--targets", nargs="+", default=None)
    ap.add_argument("--gt-dir", type=Path, default=Path.home() / "pwg-data/ground_truth")
    ap.add_argument("--obs-dir", type=Path, default=Path.home() / "pwg-data/observations")
    args = ap.parse_args()

    rows = []
    for path in sorted(args.gt_dir.glob("*.json")):
        target = path.stem
        if args.targets and target not in args.targets:
            continue
        gt = GroundTruth.load(path)
        pii = flatten(gt.pii)
        pw_anchors = anchors(pii, gt.password)

        obs_path = args.obs_dir / f"{target}.jsonl"
        if not obs_path.exists():
            rows.append((target, gt.footprint_tier.value, gt.password_kind.value, 0, "", "", pw_anchors, None, None))
            continue

        observations = load_observations(obs_path)
        profile = normalize(observations, footprint_tier=gt.footprint_tier) if observations else None
        fields = set(profile.fields) if profile else set()
        got = [f for f in pii if recovered(fields, f)]
        missing = [f for f in pii if f not in got]
        anchor_state = [f"{f}:{'ok' if f in got else 'lost'}" for f in pw_anchors]
        critical = [f for f in pw_anchors if f not in got]
        rows.append((target, gt.footprint_tier.value, gt.password_kind.value, len(observations),
                     f"{len(got)}/{len(pii)}", ",".join(missing), pw_anchors,
                     ",".join(anchor_state), "yes" if critical else "no"))

    print(f"{'target':6} {'tier':7} {'kind':10} {'obs':>4} {'fields':7} {'missing':28} {'anchors':16} {'anchor state':22} risk")
    print("-" * 118)
    for r in rows:
        target, tier, kind, n, cover, missing, anch, state, risk = r
        print(f"{target:6} {tier:7} {kind:10} {n:4} {cover or '-':7} {missing or '-':28} "
              f"{','.join(anch) or '-':16} {state or 'no observations':22} {risk or '-'}")

    usable = [r for r in rows if r[7]]
    print(f"\n{len(usable)} target(s) with observations: {', '.join(r[0] for r in usable) or 'none'}")
    at_risk = [r[0] for r in rows if r[8] == "yes"]
    print(f"anchor already lost before the run: {', '.join(at_risk) or 'none'}")


if __name__ == "__main__":
    main()
