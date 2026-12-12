"""What a repository is (modules/repo_kind.py).

The label decides whether a reader treats a bug as reaching them through
their dependencies or only if they run the thing, so a wrong label is worse
than none: every case below is a real repository, with the description and
topics GitHub serves for it.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import unittest
from functools import partial

from modules import deps_dev, repo_kind
from modules.repo_kind import APPLICATION, LIBRARY, PLUGIN, UNKNOWN


def kind(repo, description="", topics=(), packages=()):
    return repo_kind.classify(repo, description=description, topics=list(topics),
                              packages=list(packages)).kind


class TestThingsYouDependOn(unittest.TestCase):
    """A framework, an SDK and a client are one kind here: all three arrive
    in your build rather than on your servers."""

    def test_the_author_calls_it_a_library_a_framework_or_an_sdk(self):
        for description in (
            "Apache Camel is an open source integration framework with 350+ connectors",
            "A2A Java SDK",
            "General data-binding package for Jackson",
            "The Simple HTTP toolkit for Kotlin",
            "A client library for talking to the thing",
            "Java wrapper for the popular chat & VOIP service: Discord",
            "A reference implementation of the specification",
            "Appium Java language binding",
            "A fast XML parser",
            "JDBC driver for PostgreSQL",
        ):
            with self.subTest(description=description):
                self.assertEqual(kind("owner/name", description), LIBRARY)

    def test_the_topics_say_so(self):
        for topic in ("library", "framework", "sdk", "api-wrapper", "toolkit", "parser"):
            with self.subTest(topic=topic):
                self.assertEqual(kind("owner/name", topics=[topic]), LIBRARY)

    def test_the_name_says_so_when_nothing_else_does(self):
        for repo in ("aws/aws-sdk", "square/okhttp-client", "acme/thing-api",
                     "nl-portal/nl-portal-backend-libraries"):
            with self.subTest(repo=repo):
                self.assertEqual(kind(repo), LIBRARY)


class TestThingsYouDeploy(unittest.TestCase):
    def test_the_author_calls_it_a_product_you_run(self):
        for description in (
            "An API/Schema registry - stores APIs and Schemas.",
            "Enterprise job scheduling middleware with distributed computing ability.",
            "Advanced manager and monitor for Apache Tomcat",
            "ArcadeDB Multi-Model Database, one DBMS that supports SQL",
            "A web application for tracking invoices",
            "The open source application server for Java",
            "A self-hosted bookmark manager",
            "Apache Kafka, a distributed event streaming platform",
        ):
            with self.subTest(description=description):
                self.assertEqual(kind("owner/name", description), APPLICATION)

    def test_the_topics_say_so(self):
        for topic in ("application-server", "database", "dbms", "control-plane",
                      "job-scheduler", "cms", "self-hosted", "webapp"):
            with self.subTest(topic=topic):
                self.assertEqual(kind("owner/name", topics=[topic]), APPLICATION)


class TestThingsThatExtendSomethingElse(unittest.TestCase):
    def test_the_package_coordinate_settles_it(self):
        """A Jenkins plugin cannot be published under another groupId, so
        this outranks everything the prose claims."""
        self.assertEqual(
            kind("jenkinsci/ldap-plugin",
                 description="The open source application server for Java",
                 packages=["org.jenkins-ci.plugins:ldap"]), PLUGIN)
        self.assertEqual(kind("x/y", packages=["io.jenkins.plugins:something"]), PLUGIN)

    def test_the_author_says_what_it_extends(self):
        for description in ("A macro for rendering UML diagrams",
                            "A plugin for Jenkins that does the thing",
                            "An extension for Grafana",
                            "Add-on for Eclipse"):
            with self.subTest(description=description):
                self.assertEqual(kind("owner/name", description), PLUGIN)

    def test_the_name_says_so(self):
        self.assertEqual(kind("jenkinsci/active-directory-plugin"), PLUGIN)


class TestTheReadingsThatLookObviousAndAreWrong(unittest.TestCase):
    """Both found by running this against 28 real repositories."""

    def test_a_tool_for_building_applications_is_not_an_application(self):
        """Capacitor: "Build cross-platform Native Progressive Web Apps"."""
        self.assertNotEqual(
            kind("ionic-team/capacitor",
                 description="Build cross-platform Native Progressive Web Apps for iOS, Android, and the Web"),
            APPLICATION)
        for description in ("Create web applications quickly",
                            "Develop a platform for your team",
                            "Write apps in Kotlin"):
            with self.subTest(description=description):
                self.assertNotEqual(kind("owner/name", description), APPLICATION)

    def test_cross_platform_is_not_a_platform(self):
        self.assertNotEqual(kind("owner/name", description="A cross-platform thing"), APPLICATION)
        self.assertNotEqual(kind("owner/name", description="Multi-platform support"), APPLICATION)

    def test_applications_it_serves_are_not_what_it_is(self):
        """Keycloak: "Identity and Access Management For Modern Applications
        and Services". The applications are the customers, not the
        product, so this is `unknown` rather than guessed at."""
        self.assertEqual(
            kind("keycloak/keycloak",
                 description="Open Source Identity and Access Management For Modern Applications and Services"),
            UNKNOWN)


class TestWhatItWillNotPretendToKnow(unittest.TestCase):
    def test_a_project_that_says_nothing_says_nothing(self):
        for repo, description, topics in (
            ("liferay/liferay-portal", "", []),
            ("hapifhir/org.hl7.fhir.core", "", ["fhir"]),
            ("geoserver/geoserver", "Official GeoServer repository", ["geoserver", "maps"]),
        ):
            with self.subTest(repo=repo):
                self.assertEqual(kind(repo, description, topics), UNKNOWN)

    def test_the_reason_is_always_given(self):
        for repo, description in (("owner/name", "A framework"), ("owner/name", "")):
            verdict = repo_kind.classify(repo, description=description)
            self.assertTrue(verdict.reason, "a verdict with no evidence behind it")
            self.assertIn(verdict.kind, repo_kind.KINDS)

    def test_the_evidence_is_quoted_so_a_reader_can_disagree_with_it(self):
        verdict = repo_kind.classify("owner/name", description="An integration framework")
        self.assertIn("framework", verdict.reason)
        verdict = repo_kind.classify("owner/name", topics=["sdk"])
        self.assertIn("sdk", verdict.reason)


class TestTheOrderOfEvidence(unittest.TestCase):
    def test_a_package_coordinate_beats_a_topic_beats_prose_beats_a_name(self):
        self.assertEqual(
            kind("acme/thing-sdk", description="A plugin for Jenkins", topics=["database"],
                 packages=["org.jenkins-ci.plugins:x"]), PLUGIN)
        self.assertEqual(
            kind("acme/thing-sdk", description="A plugin for Jenkins", topics=["database"]),
            APPLICATION)
        self.assertEqual(kind("acme/thing-sdk", description="A plugin for Jenkins"), PLUGIN)
        self.assertEqual(kind("acme/thing-sdk"), LIBRARY)


class TestWhatARegistryKnows(unittest.TestCase):
    """The last evidence, and the only one that is not the project's own
    words: whether anything can actually depend on the thing. Every number
    below was measured against deps.dev on 12 December 2026.
    """

    def fact(self, name, published=True, dependents=None, registry="npm"):
        return deps_dev.RegistryFact("SYSTEM", registry, name, published, dependents)

    def verdict(self, *facts, **kw):
        return repo_kind.classify("acme/thing", registry=lambda: list(facts), **kw)

    def test_a_package_nothing_can_depend_on_is_an_application(self):
        """GeoServer's jars are not on Maven Central. Whatever its README
        says, no build anywhere pulls one in."""
        found = self.verdict(self.fact("org.geoserver:gs-wms", published=False,
                                       registry="Maven Central"))
        self.assertEqual(found.kind, APPLICATION)
        self.assertIn("org.geoserver:gs-wms", found.reason)
        self.assertIn("Maven Central", found.reason)

    def test_a_package_nothing_does_depend_on_is_an_application(self):
        """nocodb, weblate and langflow are all published and all have zero
        dependents. They are deployed, not depended on."""
        found = self.verdict(self.fact("nocodb", dependents=0))
        self.assertEqual(found.kind, APPLICATION)
        self.assertIn("nocodb", found.reason)

    def test_a_package_thousands_depend_on_is_a_library(self):
        found = self.verdict(self.fact("dompurify", dependents=18231))
        self.assertEqual(found.kind, LIBRARY)
        self.assertIn("18,231", found.reason)

    def test_the_middle_of_the_range_is_read_as_nothing(self):
        """org.apache.tomcat:tomcat-catalina is on Maven Central with two
        dependents and Tomcat is not a library; org.keycloak:keycloak-
        services has 65 and Keycloak is not one either. A rule that reads a
        small count as evidence of a library puts a wrong label on both, and
        a wrong label is worse than none."""
        for count in (1, 2, 6, 18, 65, repo_kind.LIBRARY_DEPENDENTS - 1):
            with self.subTest(dependents=count):
                self.assertEqual(self.verdict(self.fact("x", dependents=count)).kind,
                                 UNKNOWN)

    def test_no_dependent_data_is_never_read_as_none_depending_on_it(self):
        """deps.dev holds nothing about Go modules. "Not processed" and
        "nothing depends on it" are one keystroke apart here and opposite
        in meaning: the second one labels the repository."""
        self.assertEqual(self.verdict(self.fact("github.com/x/y")).kind, UNKNOWN)

    def test_one_artifact_with_no_answer_leaves_the_question_open(self):
        """A repository publishing a used library and an artifact deps.dev
        has not processed is not an application because one of the two came
        back empty."""
        self.assertEqual(
            self.verdict(self.fact("a", dependents=0), self.fact("b")).kind, UNKNOWN)

    def test_the_most_depended_on_artifact_decides(self):
        """Angular's platform-server has 18 dependents and its core has
        468. Reading the first coordinate an advisory happened to name
        would decide the project on its least used piece."""
        found = self.verdict(self.fact("@angular/platform-server", dependents=18),
                             self.fact("@angular/core", dependents=468))
        self.assertEqual(found.kind, LIBRARY)
        self.assertIn("@angular/core", found.reason)

    def test_every_artifact_has_to_be_unused_before_it_is_an_application(self):
        found = self.verdict(self.fact("@budibase/server", dependents=0),
                             self.fact("@budibase/backend-core", dependents=6))
        self.assertEqual(found.kind, UNKNOWN)

    def test_nothing_to_ask_about_decides_nothing(self):
        self.assertEqual(self.verdict().kind, UNKNOWN)

    def test_a_project_that_says_what_it_is_is_never_asked(self):
        """It is the only evidence here that costs a request, and the
        cheap evidence is better: a registry can only say how the code
        travels, while a topic says what the author built."""
        def explode():
            raise AssertionError("the registry was asked about a settled question")

        settled = (
            partial(repo_kind.classify, "acme/thing",
                    description="A self-hosted wiki"),
            partial(repo_kind.classify, "acme/thing", topics=["sdk"]),
            partial(repo_kind.classify, "acme/thing",
                    packages=["org.jenkins-ci.plugins:git"]),
            partial(repo_kind.classify, "acme/thing-sdk"),
        )
        for says_so in settled:
            with self.subTest(says_so.keywords or says_so.args[0]):
                self.assertNotEqual(says_so(registry=explode).kind, UNKNOWN)

    def test_a_board_built_without_one_still_classifies(self):
        """`registry=None` is the whole of what happens when deps.dev is
        switched off, and it must not change any other answer."""
        self.assertEqual(kind("acme/thing", description="A parser"), LIBRARY)
        self.assertEqual(kind("acme/thing"), UNKNOWN)


class TestTheFilter(unittest.TestCase):
    def test_what_a_caller_may_ask_to_see(self):
        self.assertEqual(repo_kind.valid_kinds(["library", "plugin"]), ["library", "plugin"])
        self.assertEqual(repo_kind.valid_kinds(["LIBRARY", " library "]), ["library"])
        self.assertEqual(repo_kind.valid_kinds([]), [])
        self.assertEqual(repo_kind.valid_kinds(None), [])

    def test_a_kind_that_does_not_exist_is_refused(self):
        for raw in (["framework"], ["library", "nonsense"], ["app"]):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                repo_kind.valid_kinds(raw)

    def test_something_that_is_not_a_list_is_refused(self):
        for raw in ("library", 3, {"library": True}):
            with self.subTest(raw=raw), self.assertRaises((TypeError, ValueError)):
                repo_kind.valid_kinds(raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
