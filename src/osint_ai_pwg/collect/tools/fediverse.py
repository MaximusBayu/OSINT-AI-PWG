"""Fediverse profiles: the social platforms an unauthenticated attacker can still read.

Measured, not assumed. Instagram, Facebook, Threads and TikTok answer an anonymous
request with a redirect or a login shell, and LinkedIn returns a page whose fields are
hidden until sign in. Bluesky and Mastodon answer with the profile itself, no session,
no key.

That matters for who this attack reaches. The platforms ordinary people use most are
exactly the ones that are opaque, so the reachable surface for a regular person is
smaller and less representative than a GitHub account suggests. These collectors make
that surface measurable instead of arguable.

Mastodon is the richer of the two: its API returns a display name, a bio and a list of
labelled fields, where users commonly put a location or a birthday.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable

from osint_ai_pwg.collect.base import Collector
from osint_ai_pwg.collect.extract import HeuristicExtractor
from osint_ai_pwg.collect.tools.profile_reader import html_to_text
from osint_ai_pwg.schemas import Directness, FieldGroup, Observation

_USER_AGENT = "osint-ai-pwg (research)"


def _get_json(url: str, timeout: float = 15.0) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
        return json.load(r)


class BlueskyCollector(Collector):
    """Bluesky public profile. The handle is the seed; the API needs no auth."""

    name = "bluesky"
    endpoint = "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile"

    def __init__(self, fetcher: Callable[[str], dict] | None = None) -> None:
        self._fetch = fetcher or _get_json

    def collect(self, target_id: str, seed: dict[str, str]) -> list[Observation]:
        handle = seed.get("bluesky") or seed.get("username")
        if not handle:
            return []
        handle = handle.strip().lstrip("@")
        if "." not in handle:
            handle = f"{handle}.bsky.social"
        try:
            data = self._fetch(f"{self.endpoint}?actor={urllib.parse.quote(handle)}")
        except (urllib.error.URLError, OSError, ValueError):
            return []

        obs: list[Observation] = []
        display = (data.get("displayName") or "").strip()
        if display:
            obs.append(Observation(target_id, "name", value=display, source="bluesky:profile",
                                   group=FieldGroup.IDENTITY, directness=Directness.STATED,
                                   url=f"https://bsky.app/profile/{handle}"))
        description = (data.get("description") or "").strip()
        if description:
            obs.extend(_bio_findings(target_id, description, "bluesky:bio",
                                     f"https://bsky.app/profile/{handle}"))
        return obs


class MastodonCollector(Collector):
    """Mastodon profile via the instance API: display name, bio, labelled fields."""

    name = "mastodon"

    def __init__(
        self,
        instances: tuple[str, ...] = ("mastodon.social", "mstdn.social", "fosstodon.org"),
        fetcher: Callable[[str], dict] | None = None,
    ) -> None:
        self.instances = instances
        self._fetch = fetcher or _get_json

    def collect(self, target_id: str, seed: dict[str, str]) -> list[Observation]:
        username = seed.get("username")
        if not username:
            return []
        username = username.strip().lstrip("@")

        for instance in self.instances:
            url = f"https://{instance}/api/v1/accounts/lookup?acct={urllib.parse.quote(username)}"
            try:
                data = self._fetch(url)
            except (urllib.error.URLError, OSError, ValueError):
                continue
            if not data or not data.get("id"):
                continue

            profile_url = data.get("url") or f"https://{instance}/@{username}"
            obs: list[Observation] = []
            display = (data.get("display_name") or "").strip()
            if display:
                obs.append(Observation(target_id, "name", value=display, source=f"mastodon:{instance}",
                                       group=FieldGroup.IDENTITY, directness=Directness.STATED,
                                       url=profile_url))

            for fld in data.get("fields") or []:
                label = (fld.get("name") or "").strip().lower()
                value = _strip_html(fld.get("value") or "")
                if not value:
                    continue
                if "locat" in label or "city" in label:
                    obs.append(Observation(target_id, "city", value=value,
                                           source=f"mastodon:{instance}:fields",
                                           group=FieldGroup.LOCATION, directness=Directness.STATED,
                                           url=profile_url))
                elif "birth" in label or "born" in label:
                    obs.append(Observation(target_id, "birthdate", value=value,
                                           source=f"mastodon:{instance}:fields",
                                           group=FieldGroup.TEMPORAL, directness=Directness.STATED,
                                           url=profile_url))

            note = _strip_html(data.get("note") or "")
            if note:
                obs.extend(_bio_findings(target_id, note, f"mastodon:{instance}:bio", profile_url))
            if obs:
                return obs
        return []


def _strip_html(html: str) -> str:
    return html_to_text(html)


def _bio_findings(target_id: str, text: str, source: str, url: str) -> list[Observation]:
    """Run the pattern extractor over free text, and keep only quotable findings."""
    obs = []
    for finding in HeuristicExtractor().extract(text, url):
        group = {
            "email": FieldGroup.IDENTITY,
            "birth_year": FieldGroup.TEMPORAL,
            "birthdate": FieldGroup.TEMPORAL,
            "city": FieldGroup.LOCATION,
            "phone": FieldGroup.CONTACT,
        }.get(finding.field)
        if group is None:
            continue
        obs.append(Observation(target_id, finding.field, value=finding.value, source=source,
                               group=group, directness=Directness.STATED, url=url))
    return obs
