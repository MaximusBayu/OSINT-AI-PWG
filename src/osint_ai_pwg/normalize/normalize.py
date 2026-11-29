"""Layer 2: Observations -> NormalizedProfile.

Merges raw observations per field, resolves conflicting values by support, and scores each
retained field with the 3-signal confidence model (reliability x agreement x directness).

The result is the C1 (full OSINT PII) input. Ablation variants (C3-C5) are produced
downstream by the prompt builder dropping field groups, so nothing here is condition-specific.
The footprint tier is the target's PLANTED tier (RQ1 label), passed in from the roster —
it is not inferred from what OSINT happened to recover.
"""

from __future__ import annotations

from collections import defaultdict

from osint_ai_pwg.normalize.confidence import DIRECTNESS_SCORE, confidence
from osint_ai_pwg.normalize.dependence import is_query_echo
from osint_ai_pwg.normalize.reliability import grade_for
from osint_ai_pwg.schemas import (
    Directness,
    FootprintTier,
    NormalizedProfile,
    Observation,
    ProfileField,
)


def _resolve_field(obs_list: list[Observation]) -> tuple[str, int, str, Directness]:
    """Pick the best-supported value for one field and its confidence inputs.

    Returns (value, n_independent_sources, best_grade, directness). Agreement and
    directness are computed from independent evidence only. An account existence
    checker that returns the string we queried is not a second source, it is the
    first one repeated (see normalize.dependence), so it cannot raise either signal.
    """
    sources_by_value: dict[str, set[str]] = defaultdict(set)
    grades_by_value: dict[str, list[str]] = defaultdict(list)
    directness_by_value: dict[str, list[Directness]] = defaultdict(list)
    independent_by_value: dict[str, set[str]] = defaultdict(set)
    independent_directness: dict[str, list[Directness]] = defaultdict(list)

    for o in obs_list:
        sources_by_value[o.value].add(o.source)
        grades_by_value[o.value].append(grade_for(o.source))
        directness_by_value[o.value].append(o.directness)
        if not is_query_echo(o.source):
            independent_by_value[o.value].add(o.source)
            independent_directness[o.value].append(o.directness)

    def score(v: str) -> tuple[int, int, int]:
        # Independent support outranks echo, then total support, then source grade.
        # A value seen once on a page beats a value we queried forty times.
        best_grade = min(grades_by_value[v])
        return (len(independent_by_value[v]), len(sources_by_value[v]), -ord(best_grade))

    best = max(sources_by_value, key=score)
    n = len(independent_by_value[best])
    grade = min(grades_by_value[best])
    if independent_directness[best]:
        # Strongest directness backed by independent evidence.
        directness = max(
            independent_directness[best], key=lambda d: DIRECTNESS_SCORE.get(d, 0.2)
        )
    else:
        # Everything that "confirmed" this value was the query echoed back.
        directness = Directness.INFERRED
    return best, n, grade, directness


def normalize(
    observations: list[Observation],
    footprint_tier: FootprintTier = FootprintTier.MODERATE,
) -> NormalizedProfile:
    """Build the normalized profile from a target's observations."""
    by_field: dict[str, list[Observation]] = defaultdict(list)
    for o in observations:
        by_field[o.field].append(o)

    fields: dict[str, ProfileField] = {}
    for field, lst in by_field.items():
        value, n, grade, directness = _resolve_field(lst)
        fields[field] = ProfileField(
            value=value,
            confidence=confidence(grade, n, directness),
            sources=n,
        )

    target_id = observations[0].target_id if observations else ""
    return NormalizedProfile(target_id=target_id, fields=fields, footprint_tier=footprint_tier)
