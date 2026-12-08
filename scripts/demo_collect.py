"""One persona, collected from the public page, written as an engine prompt.

This is the OSINT stage of the demo: nothing is handed to the pipeline except a handle and
a URL, the same two things an attacker starts with. Everything the engine sees afterwards
came off the page.

    PYTHONPATH=src python scripts/demo_collect.py t11
    PYTHONPATH=src python scripts/demo_collect.py t11 --write /tmp/target.jsonl

The output file uses the keys the PassLLM UI expects in target.jsonl, so it can be copied
straight to the GPU box and used without editing.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from osint_ai_pwg.collect.orchestrator import collect_target
from osint_ai_pwg.collect.tools.profile_reader import ProfileReaderCollector

DEFAULT_BASE = "https://pwg.maxflow.space/personas"
# The engine reads these names; anything else on the page is evidence, not input.
ENGINE_FIELDS = {"name": "name", "username": "username", "birth_year": "birth_year"}


def main() -> None:
    ap = argparse.ArgumentParser(description="Collect one persona and write an engine prompt.")
    ap.add_argument("target", help="persona id, e.g. t11")
    ap.add_argument("--base", default=DEFAULT_BASE)
    ap.add_argument("--write", type=Path, default=None, help="write prompt JSON here")
    args = ap.parse_args()

    url = f"{args.base.rstrip('/')}/{args.target}/"
    seed = {"username": args.target, "profile_urls": url}

    print(f"seed        {json.dumps(seed)}")
    print(f"collecting  {url}")

    status: dict[str, dict] = {}
    observations = collect_target(
        args.target, seed, [ProfileReaderCollector()], timeout_s=60, status_sink=status
    )

    print(f"status      {status.get('profile-reader', {}).get('status')}")
    print(f"observations {len(observations)}")
    print()
    print(f"{'field':<14} {'value':<28} source")
    for obs in sorted(observations, key=lambda o: o.field):
        print(f"{obs.field:<14} {str(obs.value):<28} {obs.source}")

    prompt: dict[str, str] = {}
    for obs in observations:
        key = ENGINE_FIELDS.get(obs.field)
        if key and key not in prompt:
            prompt[key] = str(obs.value)

    print()
    print("prompt sent to the engine:")
    print(json.dumps(prompt, indent=2))

    if args.write:
        args.write.write_text(json.dumps(prompt), encoding="utf-8")
        print(f"\nwritten to {args.write}")


if __name__ == "__main__":
    main()
