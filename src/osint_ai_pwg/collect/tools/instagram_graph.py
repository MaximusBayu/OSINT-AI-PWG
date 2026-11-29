"""Instagram through the official Graph API, and what that does and does not unlock.

The API serves professional accounts: Business and Creator. With a Business or Creator
account of your own, business_discovery lets that account read the public fields of
another professional account, which is the only sanctioned way to look at somebody
else's Instagram profile from code.

What comes back is username, display name, biography, follower and media counts, and
optionally media captions. There is no birthdate, no email and no city field, because
Instagram does not publish those, so a biography is the only place a location or an
age is ever going to appear. The text still goes through the same extractor as any
other page, which is the point: an API is a cleaner transport, not a richer source.

Ordinary personal accounts are not covered at all, at any access level. That gap is a
property of the platform, not of this client.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable

from osint_ai_pwg.collect.base import Collector
from osint_ai_pwg.collect.extract import HeuristicExtractor
from osint_ai_pwg.schemas import Directness, FieldGroup, Observation

GRAPH_HOST = "https://graph.facebook.com"
DEFAULT_VERSION = "v23.0"

# Public fields a professional account exposes about another professional account.
PUBLIC_FIELDS = "username,name,biography,followers_count,media_count,website"


class InstagramGraphCollector(Collector):
    """Read another professional account's public fields via business_discovery.

    Requires: an Instagram Business or Creator account (the querying account), a
    Facebook Page linked to it for the Facebook Login setup, and a user token carrying
    instagram_basic, instagram_manage_insights and pages_read_engagement.
    """

    name = "instagram-graph"

    def __init__(
        self,
        token: str,
        ig_user_id: str,
        version: str = DEFAULT_VERSION,
        fetcher: Callable[[str], dict] | None = None,
        extractor=None,
    ) -> None:
        self.token = token
        self.ig_user_id = ig_user_id
        self.version = version
        self._fetch = fetcher or self._http_get
        self.extractor = extractor or HeuristicExtractor()

    def _http_get(self, url: str) -> dict:
        req = urllib.request.Request(url, headers={"User-Agent": "osint-ai-pwg (research)"})
        with urllib.request.urlopen(req, timeout=20) as r:  # noqa: S310
            return json.load(r)

    def _url(self, handle: str) -> str:
        # Field expansion syntax uses braces and parentheses; percent-encoding them
        # makes the request hard to read in logs and buys nothing.
        fields = f"business_discovery.username({handle}){{{PUBLIC_FIELDS}}}"
        token = urllib.parse.quote(self.token, safe="")
        return f"{GRAPH_HOST}/{self.version}/{self.ig_user_id}?fields={fields}&access_token={token}"

    def collect(self, target_id: str, seed: dict[str, str]) -> list[Observation]:
        handle = (seed.get("instagram") or seed.get("username") or "").strip().lstrip("@")
        if not handle or not self.token or not self.ig_user_id:
            return []
        try:
            data = self._fetch(self._url(handle))
        except (urllib.error.URLError, OSError, ValueError):
            return []

        profile = (data or {}).get("business_discovery") or {}
        if not profile:
            return []

        url = f"https://www.instagram.com/{profile.get('username') or handle}/"
        obs: list[Observation] = []
        if profile.get("username"):
            obs.append(Observation(target_id, "username", value=profile["username"],
                                   source="instagram-graph:profile", group=FieldGroup.IDENTITY,
                                   directness=Directness.STATED, url=url))
        if profile.get("name"):
            obs.append(Observation(target_id, "name", value=profile["name"].strip(),
                                   source="instagram-graph:profile", group=FieldGroup.IDENTITY,
                                   directness=Directness.STATED, url=url))
        bio = (profile.get("biography") or "").strip()
        if bio:
            for finding in self.extractor.extract(bio, url):
                group = {
                    "email": FieldGroup.IDENTITY,
                    "birth_year": FieldGroup.TEMPORAL,
                    "birthdate": FieldGroup.TEMPORAL,
                    "city": FieldGroup.LOCATION,
                    "phone": FieldGroup.CONTACT,
                }.get(finding.field)
                if group is not None:
                    obs.append(Observation(target_id, finding.field, value=finding.value,
                                           source="instagram-graph:biography", group=group,
                                           directness=Directness.STATED, url=url))
        return obs


def exchange_for_long_lived_token(
    app_id: str, app_secret: str, short_token: str, version: str = DEFAULT_VERSION,
    fetch: Callable[[str], dict] | None = None,
) -> str:
    """Trade a short lived user token for a 60 day one.

    Kept as a function rather than a CLI so the token never has to be printed to a
    shell or written into a log.
    """
    query = urllib.parse.urlencode({
        "grant_type": "fb_exchange_token",
        "client_id": app_id,
        "client_secret": app_secret,
        "fb_exchange_token": short_token,
    })
    url = f"{GRAPH_HOST}/{version}/oauth/access_token?{query}"
    if fetch is not None:
        data = fetch(url)
    else:
        req = urllib.request.Request(url, headers={"User-Agent": "osint-ai-pwg (research)"})
        with urllib.request.urlopen(req, timeout=20) as r:  # noqa: S310
            data = json.load(r)
    return data["access_token"]
