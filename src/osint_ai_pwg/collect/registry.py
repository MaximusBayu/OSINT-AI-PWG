"""Assemble the collector list for a run: general tools + region plugins.

General OSINT tools always run (subject to the seed having the fields they need). Region
scrapers come from config/regions.yaml, keeping the core region-agnostic. SpiderFoot and
theHarvester are live web services and are added only when their URLs are provided.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from osint_ai_pwg.collect.base import Collector
from osint_ai_pwg.collect.scrapers import REGION_SCRAPERS
from osint_ai_pwg.collect.tools.ghunt import GhuntCollector
from osint_ai_pwg.collect.tools.github_api import GitHubAPICollector
from osint_ai_pwg.collect.tools.h8mail import H8mailCollector
from osint_ai_pwg.collect.tools.instaloader import InstaloaderCollector
from osint_ai_pwg.collect.tools.nexfil import NexfilCollector
from osint_ai_pwg.collect.tools.toutatis import ToutatisCollector
from osint_ai_pwg.collect.tools.holehe import HoleheCollector
from osint_ai_pwg.collect.tools.maigret import MaigretCollector
from osint_ai_pwg.collect.tools.sherlock import SherlockCollector
from osint_ai_pwg.collect.tools.spiderfoot import SpiderFootCollector
from osint_ai_pwg.collect.tools.fediverse import BlueskyCollector, MastodonCollector
from osint_ai_pwg.collect.tools.instagram_graph import InstagramGraphCollector
from osint_ai_pwg.collect.tools.profile_reader import ProfileReaderCollector
from osint_ai_pwg.collect.tools.tavily import TavilyCollector
from osint_ai_pwg.collect.tools.theharvester import TheHarvesterCollector

_DEFAULT_CONFIG = Path("config/regions.yaml")


def _region_scraper_names(region: str | None, config_path: Path) -> list[str]:
    if region is None or not config_path.exists():
        return []
    cfg = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    return list((cfg.get("regions", {}).get(region, {}) or {}).get("scrapers", []) or [])


def build_collectors(
    region: str | None = None,
    config_path: Path = _DEFAULT_CONFIG,
    runner=None,
    spiderfoot_url: str | None = None,
    theharvester_url: str | None = None,
    instagram_token: str | None = None,
    instagram_user_id: str | None = None,
) -> list[Collector]:
    """General tools + any region scrapers configured for `region`.

    SpiderFoot and theHarvester are hosted web services (not CLI tools on PATH like
    sherlock/holehe), so they are included only when their URLs are passed in. This keeps
    the offline default to the subprocess tools plus region scrapers.
    """
    collectors: list[Collector] = [
        TavilyCollector(),
        ProfileReaderCollector(),
        BlueskyCollector(),
        MastodonCollector(),
        SherlockCollector(runner),
        HoleheCollector(runner),
        MaigretCollector(),
        H8mailCollector(),
        NexfilCollector(),
        GitHubAPICollector(),
        GhuntCollector(),
        InstaloaderCollector(),
        ToutatisCollector(),
    ]
    if spiderfoot_url:
        collectors.append(SpiderFootCollector(spiderfoot_url))
    if theharvester_url:
        collectors.append(TheHarvesterCollector(theharvester_url))
    if instagram_token and instagram_user_id:
        # Official API for professional accounts only; personal accounts stay invisible.
        collectors.append(InstagramGraphCollector(instagram_token, instagram_user_id))
    for scraper_name in _region_scraper_names(region, config_path):
        cls = REGION_SCRAPERS.get(scraper_name)
        if cls is not None:
            collectors.append(cls(runner))
    return collectors
