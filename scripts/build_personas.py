"""Build constructed footprint pages for the synthetic personas.

C2 needs OSINT profiles to compare against C3. Fifteen of the eighteen targets have never
existed online, so no collector can find them, and coverage cannot be fixed in the
collection layer. These pages are the fix: one small site per persona, written from that
persona's ground truth record, with the field set of its tier and nothing else.

What this is: a controlled footprint. Every page is generated from the record, so the
only reason a field is recoverable is that the page states it. That makes the recovery
rate a property of the pipeline rather than of the open web, which is the point, and it
must be labelled that way in the write up.

What this is not: evidence about how findable a real person is. max and max2 are
excluded, because their real footprints already exist and publishing a fixture for them
would put their actual details on a public URL for no gain.

Usage:
    PYTHONPATH=src python scripts/build_personas.py --base https://pwg.maxflow.space/personas
"""

from __future__ import annotations

import argparse
import html
import json
from pathlib import Path

from osint_ai_pwg.personas.schema import GroundTruth

EXCLUDED = {"max", "max2", "rafiqah nailaturrahmah"}

TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{name}</title>
<meta name="description" content="{name}, {role}">
</head>
<body>
<main itemscope itemtype="https://schema.org/Person">
  <h1 itemprop="name">{name}</h1>
  <p class="role">{role}</p>
  {location}
  {birth}
  {email}
  <p class="bio">{bio}</p>
  <p class="handle">Also known as @{username}.</p>
</main>
</body>
</html>
"""

ROLES = ["Software engineer", "Data analyst", "Lecturer", "Graphic designer", "Accountant",
         "Network administrator", "Product manager", "Researcher"]


def field_map(gt: GroundTruth) -> dict[str, str]:
    out: dict[str, str] = {}
    for group in gt.pii.values():
        for name, value in group.items():
            if value not in (None, ""):
                out[name] = str(value)
    return out


def render(target: str, fields: dict[str, str], index: int) -> str:
    name = fields.get("name", target)
    username = fields.get("username", target)
    tier = fields.get("_tier", "")
    role = ROLES[index % len(ROLES)]

    # What a person would plausibly publish, not everything the record holds. A birth
    # date and an email on the same public page is unusual, and if every page stated every
    # field then C2 would equal C3 by construction and the noise penalty would be an
    # artefact of the fixture.
    publishes_birth = tier == "rich"
    publishes_email = tier == "rich"
    publishes_city = tier in ("rich", "moderate")

    location = ""
    if fields.get("city") and publishes_city:
        city = fields["city"].split(",")[0].strip()
        location = f'<p class="location">Based in <span itemprop="homeLocation">{html.escape(city)}</span>.</p>'

    birth = ""
    if fields.get("birthdate") and publishes_birth:
        value = fields["birthdate"]
        birth = (f'<p class="birth">Born <time itemprop="bday" content="{html.escape(value)}">'
                 f'{html.escape(value)}</time>.</p>')

    email = ""
    if fields.get("email") and publishes_email:
        addr = html.escape(fields["email"])
        # A meta copy and a visible copy. Hosting proxies rewrite the visible one into an
        # obfuscated link, and the meta value is what survives that rewriting.
        email = (f'<meta itemprop="email" content="{addr}">\n'
                 f'  <p class="contact">Reach me at <a href="mailto:{addr}">{addr}</a>.</p>')

    bio_bits = [f"{role} working mostly in Python."]
    if tier in ("rich", "moderate"):
        bio_bits.append("Open to collaborations, usually replying within a day.")
    bio = " ".join(bio_bits)

    return TEMPLATE.format(
        name=html.escape(name), role=html.escape(role), location=location,
        birth=birth, email=email, bio=html.escape(bio), username=html.escape(username),
    )


def main() -> None:
    ap = argparse.ArgumentParser(description="Write constructed footprint pages.")
    ap.add_argument("--gt-dir", type=Path, default=Path.home() / "pwg-data/ground_truth")
    ap.add_argument("--out", type=Path, default=Path.home() / "pwg-data/personas")
    ap.add_argument("--base", default="https://pwg.maxflow.space/personas")
    args = ap.parse_args()

    rows = []
    for index, path in enumerate(sorted(args.gt_dir.glob("*.json"))):
        gt = GroundTruth.load(path)
        target = gt.target_id or path.stem
        if target in EXCLUDED:
            continue
        fields = field_map(gt)
        if not fields:
            continue
        tier = str(gt.footprint_tier).split(".")[-1].lower()
        fields["_tier"] = tier

        slug = target.replace(" ", "-")
        directory = args.out / slug
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "index.html").write_text(render(target, fields, index), encoding="utf-8")
        rows.append({
            "target": target,
            "tier": tier,
            "url": f"{args.base}/{slug}/",
            "fields": sorted(k for k in fields if not k.startswith("_")),
        })

    (args.out / "manifest.json").write_text(json.dumps({"pages": rows}, indent=1), encoding="utf-8")
    print(f"wrote {len(rows)} pages to {args.out}")
    for r in rows:
        print(f"  {r['target']:6} {r['tier']:9} {len(r['fields'])} fields  {r['url']}")


if __name__ == "__main__":
    main()
