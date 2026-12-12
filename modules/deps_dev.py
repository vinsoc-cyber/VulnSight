"""What a package registry knows about a coordinate, from deps.dev.

`repo_kind` reads what a project says about itself. Some projects say
nothing: GeoServer's description is "Official GeoServer repository", Tomcat
describes a specification, and neither carries a topic or a name ending
that decides anything. Those arrive on a board as `unknown`, which is
honest and useless.

There is one more fact available about them that is not an opinion and not
a model's guess: whether anybody can actually depend on the thing. A
library arrives in your build because you asked for it, so it is published
to a registry and other published packages depend on it. An application
arrives because you deployed it. That difference is recorded, per
coordinate, in Open Source Insights (deps.dev), which is free and needs no
key:

    GET /v3alpha/systems/MAVEN/packages/org.geoserver:gs-wms
        -> 404. The jar is not on Maven Central, so no build anywhere can
           pull it in.
    GET .../versions/{v}:dependents
        -> {"dependentCount": 18231}   for dompurify
        -> {"dependentCount": 0}       for nocodb, weblate, langflow

What this does NOT support is the opposite reading. `org.apache.tomcat:
tomcat-catalina` is on Maven Central with two dependents, and Tomcat is not
a library. So a high count is evidence of a library and a count of zero is
evidence of an application, while the middle of the range is read as
nothing at all: `repo_kind` keeps `unknown` rather than guess. The
thresholds and the measurement behind them are in `repo_kind`.

Two limits worth knowing before trusting a gap in the results:

* deps.dev holds no dependent data for Go modules at all, and does not
  cover Packagist. A Go or PHP repository therefore gets no answer here,
  which is reported as "could not be asked" and never as "nothing depends
  on it".
* The dependents endpoint lags the newest release by weeks, so the newest
  version of a live project answers 404 while an older one answers
  properly. Several versions are tried before giving up.
"""

from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from . import db, http_retry

logger = logging.getLogger(__name__)

BASE = "https://api.deps.dev/v3alpha"
USER_AGENT = "vulnsight/1.0 (+deps.dev)"
TIMEOUT_SECONDS = 15

#: GHSA names ecosystems its own way. Only the ones deps.dev answers for
#: are here: a `composer` or `erlang` coordinate is not looked up at all,
#: rather than looked up and reported as missing.
SYSTEMS: dict[str, tuple[str, str]] = {
    "npm": ("NPM", "npm"),
    "pip": ("PYPI", "PyPI"),
    "maven": ("MAVEN", "Maven Central"),
    "nuget": ("NUGET", "NuGet"),
    "rust": ("CARGO", "crates.io"),
}

#: How long a registry answer is reused. A package does not leave a
#: registry, and its dependent count moves by fractions of a percent in a
#: week, so this matches the board's own age limit.
MAX_AGE_SECONDS = 7 * 24 * 3600

#: The whole budget for one board build. Classification is an enrichment:
#: a slow or dead deps.dev must cost some labels, never the board.
FETCH_DEADLINE_SECONDS = 30.0
#: A dead endpoint looks like a slow one, one coordinate at a time.
MAX_CONSECUTIVE_FAILURES = 3
#: Dependent counts to try per coordinate. The newest release is usually
#: not processed yet, so asking only about it answers "no data" for every
#: actively maintained project.
MAX_VERSION_ATTEMPTS = 3


@dataclass(frozen=True)
class RegistryFact:
    """What the registry says about one coordinate.

    `published` False means deps.dev returned 404 for the package itself:
    the coordinate is not in that registry. `dependents` None means the
    question could not be answered, which is not the same as zero and must
    never be read as one.
    """

    system: str
    registry: str
    name: str
    published: bool
    dependents: int | None = None


class Budget:
    """The time one board build may spend asking deps.dev.

    Held by the caller rather than kept as module state, so two builds in
    one process do not share a deadline and a test does not have to reset
    anything.
    """

    def __init__(self, seconds: float = FETCH_DEADLINE_SECONDS) -> None:
        self.deadline = time.monotonic() + seconds
        self.failures = 0

    def spent(self) -> bool:
        if time.monotonic() >= self.deadline:
            return True
        return self.failures >= MAX_CONSECUTIVE_FAILURES


def _get(url: str) -> dict | None:
    """Parsed JSON, or None when deps.dev says it holds no such thing.

    A 404 is an answer, not a failure: it is the whole point of the
    `published` question, and no retry can change it.
    """
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})

    def _once() -> bytes:
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS) as resp:
                return http_retry.read_capped(resp, what="deps.dev response")
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return b""
            raise

    raw = http_retry.with_retries(_once, what="deps.dev request", attempts=2)
    if not raw:
        return None
    return json.loads(raw)


def _version_candidates(versions: list[dict]) -> list[str]:
    """Versions to ask the dependents endpoint about, best first.

    The default version is what a reader would pick and what a fresh
    dependency resolution would get. It is also the one most likely to be
    too new to have been processed, so two older points in the list follow
    it. The list order is not documented, so these are positions rather
    than an age: a candidate that answers nothing simply costs the next.
    """
    names = [v["versionKey"]["version"] for v in versions
             if isinstance(v, dict) and (v.get("versionKey") or {}).get("version")]
    if not names:
        return []
    default = [v["versionKey"]["version"] for v in versions
               if isinstance(v, dict) and v.get("isDefault")
               and (v.get("versionKey") or {}).get("version")]
    picked = [*default, names[len(names) // 2], names[len(names) * 3 // 4]]
    return list(dict.fromkeys(picked))[:MAX_VERSION_ATTEMPTS]


def _fetch(system: str, registry: str, name: str) -> RegistryFact:
    """Ask deps.dev about one coordinate. Raises if it cannot be asked."""
    quoted = urllib.parse.quote(name, safe="")
    package = _get(f"{BASE}/systems/{system}/packages/{quoted}")
    if package is None:
        return RegistryFact(system, registry, name, published=False)

    for version in _version_candidates(package.get("versions") or []):
        answer = _get(f"{BASE}/systems/{system}/packages/{quoted}"
                      f"/versions/{urllib.parse.quote(version, safe='')}:dependents")
        count = (answer or {}).get("dependentCount")
        if isinstance(count, int):
            return RegistryFact(system, registry, name, published=True,
                                dependents=count)
    # Published, but nothing could be learned about who depends on it.
    # Reported as unknown rather than as zero: zero is the evidence that
    # makes a repository an application, and inventing it here would turn
    # "deps.dev has not processed this yet" into a label on a board.
    return RegistryFact(system, registry, name, published=True)


def _read_cached(system: str, name: str) -> RegistryFact | None:
    with db.autocommit() as conn:
        row = conn.execute(
            "SELECT published, dependents, fetched_at FROM package_registry_facts"
            " WHERE system = %s AND name = %s", (system, name)).fetchone()
    if row is None or time.time() - row["fetched_at"] >= MAX_AGE_SECONDS:
        return None
    registry = next((r for s, r in SYSTEMS.values() if s == system), system)
    return RegistryFact(system, registry, name, bool(row["published"]),
                        row["dependents"])


def _write_cached(fact: RegistryFact) -> None:
    with db.autocommit() as conn:
        conn.execute(
            """INSERT INTO package_registry_facts
                   (system, name, published, dependents, fetched_at)
                    VALUES (%s, %s, %s, %s, %s)
               ON CONFLICT (system, name) DO UPDATE
                    SET published = excluded.published,
                        dependents = excluded.dependents,
                        fetched_at = excluded.fetched_at""",
            (fact.system, fact.name, fact.published, fact.dependents, time.time()))


def cached(system: str, name: str) -> RegistryFact | None:
    """The kept answer, or None. A database that cannot be reached costs
    the caller the cache and not the answer, as everywhere else here."""
    try:
        return _read_cached(system, name)
    except db.DatabaseNotConfigured:
        return None
    except Exception:
        logger.warning("registry fact cache read failed; asking deps.dev",
                       exc_info=True)
        return None


def keep(fact: RegistryFact) -> None:
    try:
        _write_cached(fact)
    except db.DatabaseNotConfigured:
        return
    except Exception:
        logger.warning("registry fact cache write failed; the fact still "
                       "stands for this board", exc_info=True)


def fact_for(ecosystem: str, name: str, *, budget: Budget | None = None
             ) -> RegistryFact | None:
    """What the registry says about `name`, or None when nothing can be said.

    None covers every way the question goes unanswered: an ecosystem
    deps.dev does not carry, a spent budget, an outage. The caller is
    expected to leave the repository `unknown` rather than read None as a
    verdict.
    """
    known = SYSTEMS.get((ecosystem or "").strip().lower())
    if known is None or not name:
        return None
    system, registry = known

    kept = cached(system, name)
    if kept is not None:
        return kept
    if budget is not None and budget.spent():
        return None

    try:
        fact = _fetch(system, registry, name)
    except Exception as exc:
        if budget is not None:
            budget.failures += 1
        logger.warning("deps.dev could not be asked about %s %s: %s",
                       system, name, exc)
        return None
    if budget is not None:
        budget.failures = 0
    keep(fact)
    return fact


def facts_for(coordinates: list[tuple[str, str]], *, limit: int = 3,
              budget: Budget | None = None) -> list[RegistryFact]:
    """The registry's answers about one repository's coordinates.

    Several because one repository publishes several artifacts and they do
    not all answer: Angular's `@angular/platform-server` has 18 dependents
    where `@angular/core` has tens of thousands, and reading only the first
    coordinate an advisory happened to name would decide a project on its
    least used piece.
    """
    found = []
    for ecosystem, name in coordinates[:limit]:
        fact = fact_for(ecosystem, name, budget=budget)
        if fact is not None:
            found.append(fact)
    return found
