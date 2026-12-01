"""Collect against the constructed persona pages.

The pages are static, so this run is deterministic: one URL per persona, one collector,
no search and no enumeration. That is deliberate. The question C2 asks is what the
pipeline can recover from a page that states a field, not how lucky a search engine is.

Seeds are the handle and the page URL only. The name, the email and the birth date are
never seeded, because an attacker who already had them would not be doing OSINT.

Usage:
    PYTHONPATH=src python scripts/collect_personas.py
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from osint_ai_pwg.collect.orchestrator import collect_target
from osint_ai_pwg.collect.store import save_observations
from osint_ai_pwg.collect.tools.profile_reader import ProfileReaderCollector


def main() -> None:
    ap = argparse.ArgumentParser(description="Collect against the persona pages.")
    ap.add_argument("--personas", type=Path, default=Path.home() / "pwg-data/personas")
    ap.add_argument("--obs-dir", type=Path, default=Path.home() / "pwg-data/observations")
    ap.add_argument("--targets", nargs="+", default=None)
    ap.add_argument("--base", default=None,
                    help="override the public base, e.g. http://172.18.0.8:8000/personas")
    args = ap.parse_args()

    manifest = json.loads((args.personas / "manifest.json").read_text(encoding="utf-8"))
    args.obs_dir.mkdir(parents=True, exist_ok=True)

    total = 0
    for page in manifest["pages"]:
        target = page["target"]
        if args.targets and target not in args.targets:
            continue
        url = page["url"]
        if args.base:
            url = args.base.rstrip("/") + "/" + url.rstrip("/").rsplit("/", 1)[-1] + "/"
        seed = {"username": target, "profile_urls": url}
        status: dict[str, dict] = {}
        obs = collect_target(target, seed, [ProfileReaderCollector()], timeout_s=60,
                             status_sink=status)
        save_observations(target, obs, args.obs_dir)
        total += len(obs)
        fields = sorted({o.field for o in obs})
        print(f"{target:6} {page['tier']:9} {len(obs):2} obs  fields={fields}  "
              f"status={status.get('profile-reader', {}).get('status')}")

    print(f"\n{total} observations written to {args.obs_dir}")


if __name__ == "__main__":
    main()
