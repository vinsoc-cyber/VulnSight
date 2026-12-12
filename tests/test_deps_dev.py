"""What a package registry says about a coordinate (modules/deps_dev.py).

This is the only evidence `repo_kind` uses that comes from outside the
project's own words, and the only one that can be wrong because an API was
slow rather than because a rule was. So the tests here are mostly about the
ways an answer can fail to arrive, and about keeping each of those apart
from the answer "nothing depends on it", which is the one that puts
`application` on a board.
"""

import email.message
import json
import os
import sys
import time
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules import db, deps_dev


class _Response:
    def __init__(self, payload):
        self._body = json.dumps(payload).encode()

    def read(self, amount: int | None = None):
        """Takes a size, like http.client.HTTPResponse: the clients read a
        bounded number of bytes so an upstream cannot choose this process's
        memory, and a double that refuses the argument hides that."""
        return self._body if amount is None else self._body[:amount]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _not_found(url):
    return urllib.error.HTTPError(url, 404, "Not Found",
                                  email.message.Message(), None)


class ServedByDepsDev:
    """A fake deps.dev. Keys are the path after /v3alpha/, so a test reads
    as the two questions the client actually asks."""

    def __init__(self, routes):
        self.routes = routes
        self.asked = []

    def __call__(self, request, timeout=None):
        url = request.full_url
        self.asked.append(url)
        path = url.split("/v3alpha/", 1)[1]
        if path not in self.routes:
            raise _not_found(url)
        answer = self.routes[path]
        if isinstance(answer, Exception):
            raise answer
        return _Response(answer)


def _versions(*names, default=None):
    return {"versions": [{"versionKey": {"version": n}, "isDefault": n == default}
                         for n in names]}


class RegistryFactsTestCase(unittest.TestCase):
    """Every test here runs with no database: the cache is an optimisation
    and the client has to work without one."""

    def setUp(self):
        patch = mock.patch.object(
            deps_dev.db, "autocommit",
            side_effect=db.DatabaseNotConfigured("DATABASE_URL is not set"))
        patch.start()
        self.addCleanup(patch.stop)

    def serve(self, routes):
        served = ServedByDepsDev(routes)
        patch = mock.patch.object(deps_dev.urllib.request, "urlopen", served)
        patch.start()
        self.addCleanup(patch.stop)
        return served


class TestWhatTheRegistryIsAsked(RegistryFactsTestCase):

    def test_an_ecosystem_deps_dev_does_not_carry_is_not_asked_about(self):
        """A Packagist or Hex coordinate has no answer there. Asking anyway
        would spend a request to be told 404, which reads identically to
        "this is not published" and would put `application` on every PHP
        repository on the board."""
        served = self.serve({})
        for ecosystem in ("composer", "erlang", "pub", "swift", "actions", ""):
            with self.subTest(ecosystem=ecosystem):
                self.assertIsNone(deps_dev.fact_for(ecosystem, "vendor/thing"))
        self.assertEqual(served.asked, [])

    def test_a_coordinate_absent_from_the_registry_is_a_fact(self):
        """GeoServer's jars are not on Maven Central, so no build anywhere
        can pull one in. That is the strongest thing this module can say."""
        self.serve({})
        fact = deps_dev.fact_for("maven", "org.geoserver:gs-wms")
        assert fact is not None
        self.assertFalse(fact.published)
        self.assertIsNone(fact.dependents)
        self.assertEqual(fact.registry, "Maven Central")

    def test_a_name_is_quoted_into_the_path(self):
        """A Maven coordinate carries a colon and a Go module carries
        slashes. Unquoted, the slashes become path segments and the request
        asks about a package that does not exist."""
        served = self.serve({
            "systems/MAVEN/packages/org.keycloak%3Akeycloak-core":
                _versions("1.0", default="1.0"),
            "systems/MAVEN/packages/org.keycloak%3Akeycloak-core/versions/1.0:dependents":
                {"dependentCount": 7},
        })
        fact = deps_dev.fact_for("maven", "org.keycloak:keycloak-core")
        assert fact is not None
        self.assertEqual(fact.dependents, 7)
        self.assertIn("org.keycloak%3Akeycloak-core", served.asked[0])


class TestTheDependentCountComesFromAVersionThatHasOne(RegistryFactsTestCase):
    """deps.dev answers the dependents question per version, and lags the
    newest release by weeks. Asking only about the newest one answers
    "no data" for exactly the projects that are alive."""

    def test_the_newest_version_is_asked_about_first(self):
        served = self.serve({
            "systems/NPM/packages/dompurify": _versions("1.0", "2.0", "3.0", default="3.0"),
            "systems/NPM/packages/dompurify/versions/3.0:dependents":
                {"dependentCount": 18231},
        })
        fact = deps_dev.fact_for("npm", "dompurify")
        assert fact is not None
        self.assertEqual(fact.dependents, 18231)
        self.assertEqual(len(served.asked), 2, "one package call, one version call")

    def test_an_older_version_answers_when_the_newest_has_not_been_processed(self):
        """Weblate's current release 404s on the dependents endpoint while
        5.0 answers 0. Without the fallback this reads as "could not be
        asked", and the repository stays unlabelled forever."""
        self.serve({
            "systems/PYPI/packages/weblate":
                _versions(*[f"{n}.0" for n in range(1, 9)], default="8.0"),
            "systems/PYPI/packages/weblate/versions/5.0:dependents":
                {"dependentCount": 0},
        })
        fact = deps_dev.fact_for("pip", "weblate")
        assert fact is not None
        self.assertTrue(fact.published)
        self.assertEqual(fact.dependents, 0)

    def test_it_gives_up_rather_than_walking_every_version(self):
        """Traefik has 816 versions on deps.dev and an answer for none of
        them. One coordinate must not cost 816 requests."""
        served = self.serve({"systems/NPM/packages/thing": _versions(
            *[f"1.{n}" for n in range(200)], default="1.199")})
        fact = deps_dev.fact_for("npm", "thing")
        assert fact is not None
        self.assertIsNone(fact.dependents)
        self.assertLessEqual(len(served.asked), 1 + deps_dev.MAX_VERSION_ATTEMPTS)

    def test_a_published_package_with_no_dependent_data_is_not_reported_as_zero(self):
        """deps.dev holds no dependent data for Go at all. Zero is the
        evidence that makes a repository an application, so "not processed"
        has to arrive as None and stay distinguishable."""
        self.serve({"systems/NPM/packages/thing": _versions("1.0", default="1.0")})
        fact = deps_dev.fact_for("npm", "thing")
        assert fact is not None
        self.assertTrue(fact.published)
        self.assertIsNone(fact.dependents)

    def test_a_count_that_is_not_a_number_is_not_believed(self):
        self.serve({
            "systems/NPM/packages/thing": _versions("1.0", default="1.0"),
            "systems/NPM/packages/thing/versions/1.0:dependents":
                {"dependentCount": "lots"},
        })
        fact = deps_dev.fact_for("npm", "thing")
        assert fact is not None
        self.assertIsNone(fact.dependents)

    def test_a_package_with_no_versions_at_all_is_published_and_unmeasured(self):
        self.serve({"systems/NPM/packages/thing": {"versions": []}})
        fact = deps_dev.fact_for("npm", "thing")
        assert fact is not None
        self.assertTrue(fact.published)
        self.assertIsNone(fact.dependents)


class TestAnOutageCostsLabelsAndNotTheBoard(RegistryFactsTestCase):

    def test_a_failed_request_is_not_an_answer(self):
        """Not published, not zero dependents: nothing. Anything else turns
        a deps.dev outage into a board full of `application`."""
        self.serve({"systems/NPM/packages/thing":
                    urllib.error.HTTPError("u", 503, "nope", email.message.Message(), None)})
        self.assertIsNone(deps_dev.fact_for("npm", "thing"))

    def test_a_spent_deadline_stops_asking(self):
        served = self.serve({"systems/NPM/packages/thing":
                             _versions("1.0", default="1.0")})
        budget = deps_dev.Budget(seconds=0)
        self.assertIsNone(deps_dev.fact_for("npm", "thing", budget=budget))
        self.assertEqual(served.asked, [])

    def test_a_run_of_failures_stops_asking(self):
        """A dead endpoint looks like a slow one, one coordinate at a time.
        Sixty rows times two requests each, all timing out, is the board's
        whole budget spent to learn nothing."""
        served = self.serve({})
        with mock.patch.object(deps_dev, "_get",
                               side_effect=OSError("connection reset")):
            budget = deps_dev.Budget()
            for _ in range(deps_dev.MAX_CONSECUTIVE_FAILURES + 3):
                deps_dev.fact_for("npm", "thing", budget=budget)
            self.assertTrue(budget.spent())
        self.assertEqual(served.asked, [])

    def test_an_answer_resets_the_run(self):
        """Consecutive, not cumulative: an upstream that answers nine
        questions and fails the tenth is working."""
        self.serve({"systems/NPM/packages/thing": _versions("1.0", default="1.0")})
        budget = deps_dev.Budget()
        budget.failures = deps_dev.MAX_CONSECUTIVE_FAILURES - 1
        deps_dev.fact_for("npm", "thing", budget=budget)
        self.assertEqual(budget.failures, 0)

    def test_a_404_is_an_answer_and_not_a_failure(self):
        """It is the whole point of the published question, and counting it
        as a failure would stop the run after three unpublished packages."""
        self.serve({})
        budget = deps_dev.Budget()
        for _ in range(deps_dev.MAX_CONSECUTIVE_FAILURES + 2):
            fact = deps_dev.fact_for("maven", "org.geoserver:gs-wms", budget=budget)
            assert fact is not None
            self.assertFalse(fact.published)
        self.assertFalse(budget.spent())


class TestSeveralCoordinatesForOneRepository(RegistryFactsTestCase):

    def test_each_coordinate_is_asked_about(self):
        """Angular's platform-server has 18 dependents and its core has
        hundreds. Reading only the first coordinate an advisory named would
        decide a project on its least used piece."""
        self.serve({
            "systems/NPM/packages/%40angular%2Fplatform-server":
                _versions("1.0", default="1.0"),
            "systems/NPM/packages/%40angular%2Fplatform-server/versions/1.0:dependents":
                {"dependentCount": 18},
            "systems/NPM/packages/%40angular%2Fcore": _versions("1.0", default="1.0"),
            "systems/NPM/packages/%40angular%2Fcore/versions/1.0:dependents":
                {"dependentCount": 468},
        })
        facts = deps_dev.facts_for([("npm", "@angular/platform-server"),
                                    ("npm", "@angular/core")])
        self.assertEqual([f.dependents for f in facts], [18, 468])

    def test_the_number_asked_about_is_bounded(self):
        """A repository whose advisories name forty artifacts is not forty
        questions: the first few are the ones named most often."""
        self.serve({})
        coordinates = [("maven", f"org.x:a{n}") for n in range(40)]
        facts = deps_dev.facts_for(coordinates)
        self.assertEqual(len(facts), 3)

    def test_an_unanswerable_coordinate_is_left_out_rather_than_guessed(self):
        self.serve({"systems/NPM/packages/thing":
                    urllib.error.HTTPError("u", 500, "nope", email.message.Message(), None)})
        self.assertEqual(deps_dev.facts_for([("npm", "thing"), ("composer", "a/b")]), [])


class TestTheAnswerIsKept(unittest.TestCase):
    """A board build asks about dozens of coordinates and runs weekly. The
    answers barely move, so asking twice is a request spent on a number
    already known."""

    def setUp(self):
        self.rows = {}
        self.written = []
        self.conn = mock.MagicMock()
        self.conn.execute.side_effect = self._execute
        autocommit = mock.MagicMock()
        autocommit.return_value.__enter__.return_value = self.conn
        patch = mock.patch.object(deps_dev.db, "autocommit", autocommit)
        patch.start()
        self.addCleanup(patch.stop)

    def _execute(self, sql, params=()):
        result = mock.MagicMock()
        if sql.lstrip().upper().startswith("SELECT"):
            result.fetchone.return_value = self.rows.get((params[0], params[1]))
        else:
            self.written.append(params)
        return result

    def test_a_kept_answer_is_served_without_a_request(self):
        self.rows[("NPM", "dompurify")] = {
            "published": True, "dependents": 18231, "fetched_at": time.time()}
        with mock.patch.object(deps_dev, "_get") as asked:
            fact = deps_dev.fact_for("npm", "dompurify")
        asked.assert_not_called()
        assert fact is not None
        self.assertEqual((fact.dependents, fact.registry), (18231, "npm"))

    def test_an_answer_older_than_the_limit_is_asked_again(self):
        self.rows[("NPM", "dompurify")] = {
            "published": True, "dependents": 1,
            "fetched_at": time.time() - deps_dev.MAX_AGE_SECONDS - 1}
        with mock.patch.object(deps_dev, "_get", return_value=None) as asked:
            deps_dev.fact_for("npm", "dompurify")
        self.assertTrue(asked.called)

    def test_a_fresh_answer_is_written_back(self):
        with mock.patch.object(deps_dev, "_get", return_value=None):
            deps_dev.fact_for("maven", "org.geoserver:gs-wms")
        self.assertEqual(len(self.written), 1)
        system, name, published, dependents, _ = self.written[0]
        self.assertEqual((system, name, published, dependents),
                         ("MAVEN", "org.geoserver:gs-wms", False, None))

    def test_a_database_that_cannot_be_reached_costs_the_cache_not_the_answer(self):
        self.conn.execute.side_effect = RuntimeError("the pool is gone")
        with mock.patch.object(deps_dev, "_get", return_value=None):
            fact = deps_dev.fact_for("maven", "org.geoserver:gs-wms")
        assert fact is not None
        self.assertFalse(fact.published)


if __name__ == "__main__":
    unittest.main()
