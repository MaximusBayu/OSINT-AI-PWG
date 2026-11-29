"""Run collectors for a target concurrently, tolerating per-tool failure/timeout.

OSINT tools hang and fail often, so a slow or crashing collector must not sink the run.
Each collector runs in a thread; failures and timeouts are dropped. Results are deduped.

Dropping is not the same as forgetting. Every collector's outcome is recorded, because
a crashed tool and an idle tool produce the same empty observation list, and a run that
cannot tell them apart cannot be debugged or reported honestly.
"""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed

from osint_ai_pwg.collect.base import Collector
from osint_ai_pwg.schemas import Observation


def _dedupe(obs: list[Observation]) -> list[Observation]:
    seen: set[tuple[str, str, str]] = set()
    out: list[Observation] = []
    for o in obs:
        key = (o.field, o.value, o.source)
        if key not in seen:
            seen.add(key)
            out.append(o)
    return out


def collect_target(
    target_id: str,
    seed: dict[str, str],
    collectors: list[Collector],
    timeout_s: float = 60.0,
    on_collector: Callable[..., None] | None = None,
    status_sink: dict[str, dict] | None = None,
) -> list[Observation]:
    """Gather observations from all collectors; drop any that error or exceed timeout_s.

    `on_collector(event, name, count)` fires "start" before each collector runs and
    "done"/"fail"/"timeout" as each finishes — lets the caller drive a verbose progress
    UI that shows which tool is currently running.

    `status_sink`, if given, is filled with one entry per collector: its status, how
    many observations it returned, and the error text when it failed.
    """
    if not collectors:
        return []
    on_collector = on_collector or (lambda *a, **k: None)
    status_sink = status_sink if status_sink is not None else {}
    results: list[Observation] = []
    ex = ThreadPoolExecutor(max_workers=len(collectors))
    fut_map = {ex.submit(c.collect, target_id, seed): c for c in collectors}
    for c in collectors:
        on_collector("start", c.name)
    try:
        for fut in as_completed(fut_map, timeout=timeout_s):
            c = fut_map[fut]
            try:
                obs = fut.result()
                results.extend(obs)
                status_sink[c.name] = {"status": "ok", "observations": len(obs)}
                on_collector("done", c.name, len(obs))
            except Exception as exc:  # collector error -> skip, but record why
                status_sink[c.name] = {
                    "status": "error",
                    "error": f"{type(exc).__name__}: {exc}"[:200],
                }
                on_collector("fail", c.name)
    except TimeoutError:  # remaining collectors still running -> drop them
        for fut, c in fut_map.items():
            if not fut.done():
                status_sink[c.name] = {"status": "timeout"}
                on_collector("timeout", c.name)
    finally:
        # Never block the job on a hung tool. Its own subprocess timeout reaps it;
        # waiting here is what pinned the UI at 60% for ten minutes.
        ex.shutdown(wait=False, cancel_futures=True)
    return _dedupe(results)
