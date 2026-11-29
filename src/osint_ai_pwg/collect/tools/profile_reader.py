"""Read profile pages instead of only checking that handles exist.

Sherlock and its neighbours return the string we asked about. This collector fetches a
page and extracts what it says, which is the only way a birth year or a city ever enters
the profile. Every observation carries the page URL and the quoted span it came from, so
a reviewer can check it, and an extraction with no span never becomes an observation.

Extraction is pluggable: a chat model when a key is configured, patterns otherwise (see
collect.extract). Both paths are bounded by the same rule, no quote means no field.
"""

from __future__ import annotations

import urllib.error
import urllib.request
from urllib.parse import urlparse
from collections.abc import Callable
from html.parser import HTMLParser

from osint_ai_pwg.collect.base import Collector
from osint_ai_pwg.collect.extract import Extractor, HeuristicExtractor, StructuredExtractor
from osint_ai_pwg.schemas import Directness, FieldGroup, Observation

# Public pages worth reading for a handle. Ordered by how often they carry a real bio.
DEFAULT_TEMPLATES: dict[str, str] = {
    "github": "https://github.com/{username}",
    "aboutme": "https://about.me/{username}",
    "github_pages": "https://{username}.github.io",
    "devto": "https://dev.to/{username}",
    "keybase": "https://keybase.io/{username}",
    "gitlab": "https://gitlab.com/{username}",
}

_GROUP: dict[str, FieldGroup] = {
    "name": FieldGroup.IDENTITY,
    "username": FieldGroup.IDENTITY,
    "email": FieldGroup.IDENTITY,
    "birth_year": FieldGroup.TEMPORAL,
    "birth_month": FieldGroup.TEMPORAL,
    "birth_day": FieldGroup.TEMPORAL,
    "birthdate": FieldGroup.TEMPORAL,
    "city": FieldGroup.LOCATION,
    "country": FieldGroup.LOCATION,
    "phone": FieldGroup.CONTACT,
}

_SKIP_TAGS = {"script", "style", "noscript", "svg", "head"}


class _TextCollector(HTMLParser):
    """Minimal HTML to text: drop markup and the parts that are not prose."""

    def __init__(self) -> None:
        super().__init__()
        self._skip_depth = 0
        self._chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag in _SKIP_TAGS:
            self._skip_depth += 1
        elif tag in {"p", "div", "br", "li", "h1", "h2", "h3", "tr", "section"}:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIP_TAGS and self._skip_depth:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if not self._skip_depth:
            self._chunks.append(data)

    def text(self) -> str:
        return " ".join("".join(self._chunks).split())


def html_to_text(html: str) -> str:
    parser = _TextCollector()
    try:
        parser.feed(html)
    except Exception:
        return " ".join(html.split())
    return parser.text()


class ProfileReaderCollector(Collector):
    """Fetch a target's public pages and read the PII off them."""

    name = "profile-reader"

    def __init__(
        self,
        templates: dict[str, str] | None = None,
        extractor: Extractor | None = None,
        structured: StructuredExtractor | None = None,
        fetcher: Callable[[str], str] | None = None,
        timeout: float = 15.0,
        max_pages: int = 5,
    ) -> None:
        # An explicit empty dict means no templates, not the default set.
        self.templates = dict(DEFAULT_TEMPLATES if templates is None else templates)
        self.extractor = extractor or HeuristicExtractor()
        self.structured = structured if structured is not None else StructuredExtractor()
        self._fetch = fetcher or self._http_get
        self.timeout = timeout
        self.max_pages = max_pages

    def _http_get(self, url: str) -> str:
        req = urllib.request.Request(
            url, headers={"User-Agent": "osint-ai-pwg (research; contact via repo)"}
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310
            charset = r.headers.get_content_charset() or "utf-8"
            return r.read(2_000_000).decode(charset, errors="replace")

    def _urls(self, seed: dict[str, str]) -> list[tuple[str, str]]:
        # Explicit pages first. A planted or personal page has no username template, so
        # the run has to be able to say where it is.
        urls: list[tuple[str, str]] = []
        explicit = seed.get("profile_urls") or ""
        if isinstance(explicit, str):
            explicit = [u for u in explicit.replace(";", ",").split(",")]
        for url in explicit:
            url = url.strip()
            if url.startswith(("http://", "https://")):
                urls.append((urlparse(url).netloc or "explicit", url))

        username = seed.get("username")
        if not username:
            return urls[: self.max_pages]
        for platform, template in self.templates.items():
            try:
                urls.append((platform, template.format(username=username)))
            except (KeyError, IndexError):
                continue
        return urls[: self.max_pages]

    def collect(self, target_id: str, seed: dict[str, str]) -> list[Observation]:
        observations: list[Observation] = []
        for platform, url in self._urls(seed):
            try:
                html = self._fetch(url)
            except (urllib.error.URLError, OSError, ValueError):
                continue
            if not html:
                continue
            text = html_to_text(html)
            if len(text) < 40:
                continue
            findings = self.structured.extract(html, url) + self.extractor.extract(text, url)
            seen: set[tuple[str, str]] = set()
            for finding in findings:
                key = (finding.field, finding.value.strip().casefold())
                if key in seen:
                    continue
                seen.add(key)
                group = _GROUP.get(finding.field)
                if group is None:
                    continue
                observations.append(
                    Observation(
                        target_id,
                        finding.field,
                        value=finding.value,
                        source=f"profile-reader:{platform}",
                        group=group,
                        directness=Directness.STATED,
                        url=url,
                    )
                )
        return observations
