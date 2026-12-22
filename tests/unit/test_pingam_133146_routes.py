#!/usr/bin/env python3
"""Unit tests for lab/pingam-133146's route rows - `gen_store_entry.py`, `build-vhost.py`,
`app/routes.json`, `app/arms/*.json` and the `poc.py` that reads them.

Purpose
-------
friction-179. One logical field had two names in artefacts produced by one generator:
`gen_store_entry.variant_requests()` returned rows whose body field was `body`, and `app/routes.json`
- those rows written out - agreed, while `build-vhost.py` renamed the same field to `request_body`
when it copied the rows into `app/arms/<arm>.json`, which is the spelling `app/amserver.py`,
`bin/lab-session.py` and the sibling-lane harness pattern (`lab/apim-139934/poc.py`) read. A harness
that read the other name got `None`, sent an empty body, and the vulnerable victim answered every
registration POST with `400 No user name was supplied.` - the patched arm's answer, from the vuln
target, with the run still exiting 0. The measured run is recorded in
`lab/exploits/CVE-2026-133146/manifest.json`; the class of failure (a harness broken but reporting a
measurement) is the same one `tests/unit/test_gw_ab.py` exists for.

The fix is `gen_store_entry.route_row()`: one constructor, both keys, one value, used by
`variant_requests()`, by `build-vhost.staged_routes()`, by `build-vhost.build_rows()` and therefore by
both committed artefacts. "Emit one spelling" would have renamed a field in a committed artefact whose
digest the ledger quotes; "emit both, from one place" leaves every existing reader correct and removes
the guess, which is why the conservative option was chosen.

What this file pins
-------------------
* `route_row()` always emits `body` and `request_body`, equal - including for a GET, where both are
  `None`. A missing key and a `null` value answer `row.get(...)` identically, so the *key* has to be
  asserted, not only the value; that is exactly what was silent before.
* every row of the committed `app/routes.json` carries both names, and the rows are exactly the ones
  `variant_requests()` returns - the artefact and the generator cannot drift (the 63030 rule this lane
  inherits).
* every POST row's body is a registration payload a real PoC would send (it parses, and it names a
  `userName`), because the symptom was "no user name was supplied" rather than a wrong name.
* both arm specs carry the same field with the same value as the route row it came from, so the
  `build_rows()` rename that caused the defect cannot come back.
* `build-vhost.py --check` exits 0: the committed artefacts are the current render, which is the
  cheapest statement that nothing in `app/` was hand-edited or left behind by a generator change.

Exit status: 0 = every check passed, 1 = at least one failed. The generator needs PyYAML; on an
interpreter without it the cases skip and say so, the same answer `tests/unit/test_gen_store_entry.py`
gives with its exit 2.
"""

import importlib.util
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LANE = os.path.join(ROOT, "lab", "pingam-133146")
GEN = os.path.join(LANE, "gen_store_entry.py")
BUILD_VHOST = os.path.join(LANE, "build-vhost.py")
POC = os.path.join(LANE, "poc.py")
ROUTES = os.path.join(LANE, "app", "routes.json")
ARMS = [os.path.join(LANE, "app", "arms", "%s.json" % arm) for arm in ("vuln", "patched")]


def load(path, name):
    """Import one of the lane's scripts by path - lab/pingam-133146 is not a package.

    `build-vhost.py` and `poc.py` carry hyphens or sit outside any package, so `import` cannot reach
    them; `spec_from_file_location` is how the other lane suites load their subject.
    """
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def routes_document(path=ROUTES):
    """The committed routes document, parsed."""
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def requires_yaml():
    """False only on an interpreter without PyYAML, where the generator cannot load at all."""
    return importlib.util.find_spec("yaml") is not None


@unittest.skipUnless(requires_yaml(), "PyYAML is required to import lab/pingam-133146/gen_store_entry.py")
class RouteRowShape(unittest.TestCase):
    """`route_row()` is the single place a row's field names are decided (friction-179)."""

    @classmethod
    def setUpClass(cls):
        """Load the generator once for the class."""
        cls.gen = load(GEN, "ff_pingam_gen_store_entry")

    def test_the_body_field_is_written_both_ways_with_one_value(self):
        """A POST row names its body `body` and `request_body`, and both hold the same payload."""
        body = '{"type":"selfRegistration","userName":"amadmin"}'
        row = self.gen.route_row("POST", "/am/json/selfservice/userRegistration", body,
                                 "self_service_user_registration_submission", "positive")
        self.assertEqual(body, row["body"], "`body` must hold the payload")
        self.assertEqual(body, row["request_body"], "`request_body` must hold the same payload")
        self.assertEqual({"method", "request", "body", "request_body", "variant", "group"},
                         set(row), "a row's fields are exactly the ones poc.py, amserver.py and the "
                                   "route table read - nothing left for a consumer to guess")

    def test_a_get_row_records_none_in_both_spellings(self):
        """A GET row carries the key with a null value rather than omitting it.

        `row.get("request_body")` answers None for a missing key and for a null value, which is why the
        defect was invisible to a value-only check; the key itself is what has to be present.
        """
        row = self.gen.route_row("GET", "/", None, "app_surface", "app")
        self.assertIn("request_body", row)
        self.assertIn("body", row)
        self.assertIsNone(row["request_body"])
        self.assertIsNone(row["body"])


@unittest.skipUnless(requires_yaml(), "PyYAML is required to import lab/pingam-133146/gen_store_entry.py")
class CommittedRoutesAndGeneratorAgree(unittest.TestCase):
    """The committed `app/routes.json` is the generator's rows, spelled the way every reader expects."""

    @classmethod
    def setUpClass(cls):
        """Load the generator and the committed document once for the class."""
        cls.gen = load(GEN, "ff_pingam_gen_store_entry_for_routes")
        cls.document = routes_document()
        cls.rows = cls.document["routes"]

    def test_the_document_is_this_lane(self):
        """routes.json belongs to CVE-2026-133146, the check poc.py makes before it trusts the file."""
        self.assertEqual("CVE-2026-133146", self.document["cve"])
        self.assertEqual("lab/pingam-133146/build-vhost.py", self.document["generated_by"])

    def test_every_committed_row_names_the_body_both_ways(self):
        """The assertion that fails on the pre-fix artefact: `row["request_body"]` on routes.json rows.

        Before friction-179 was fixed this raised KeyError for all 53 rows, which is what a harness
        following the `lab/apim-139934/poc.py` pattern hit - it read None and posted an empty body.
        """
        self.assertTrue(self.rows, "routes.json declares no rows")
        for row in self.rows:
            self.assertIn("request_body", row,
                          "%s %s has no `request_body`: %s"
                          % (row.get("method"), row.get("request"), sorted(row)))
            self.assertIn("body", row, "%s %s has no `body`" % (row.get("method"), row.get("request")))
            self.assertEqual(row["body"], row["request_body"],
                             "%s %s spells its body twice with two values"
                             % (row.get("method"), row.get("request")))

    def test_the_committed_rows_are_the_generator_rows(self):
        """The file's rows equal `variant_requests()`'s rows, so artefact and generator cannot drift."""
        self.assertEqual([dict(row) for row in self.gen.variant_requests()],
                         [dict(row) for row in self.rows])

    def test_every_post_row_carries_a_body_a_registration_needs(self):
        """Every POST body parses as a registration payload naming a user name.

        The failure was `400 No user name was supplied.` - an empty body, not a wrong one - so a row
        that parses and names a `userName` is the check, and `poc.py classify()` reads that same field
        out of the answer to name the account an unauthenticated call claimed.
        """
        for row in self.rows:
            if row["method"] != "POST":
                continue
            self.assertTrue(row["request_body"],
                            "POST %s has an empty body" % row["request"])
            payload = json.loads(row["request_body"])
            self.assertIn("userName", payload,
                          "POST %s sends a body with no userName" % row["request"])


@unittest.skipUnless(requires_yaml(), "PyYAML is required to import lab/pingam-133146/gen_store_entry.py")
class ArmSpecRowsMatchTheirRouteRow(unittest.TestCase):
    """`app/arms/<arm>.json` rows carry the same body field as the route row they were built from.

    This is where the rename lived (`build_rows()` wrote `request_body` from `route["body"]`), so it is
    where a regression would show up again.
    """

    @classmethod
    def setUpClass(cls):
        """Load the generator and both arm documents once for the class."""
        cls.gen = load(GEN, "ff_pingam_gen_store_entry_for_arms")
        cls.routes = routes_document()["routes"]
        cls.arms = {}
        for path in ARMS:
            with open(path, encoding="utf-8") as handle:
                cls.arms[os.path.basename(path)] = json.load(handle)

    def test_both_arms_name_the_body_both_ways(self):
        """Every arm row carries `body` and `request_body`, equal, as the route table does."""
        for name, spec in sorted(self.arms.items()):
            self.assertTrue(spec["routes"], "%s declares no routes" % name)
            for row in spec["routes"]:
                self.assertIn("request_body", row, "%s: %s %s" % (name, row.get("method"),
                                                                  row.get("request")))
                self.assertIn("body", row, "%s: %s %s" % (name, row.get("method"), row.get("request")))
                self.assertEqual(row["body"], row["request_body"],
                                 "%s: %s %s spells its body twice with two values"
                                 % (name, row.get("method"), row.get("request")))

    def test_an_arm_row_agrees_with_the_route_row_it_came_from(self):
        """Every arm row's body is one the route table declares for that request.

        A POST fixture is declared once per registration body, so (method, request, variant, group) is
        not unique - the route table's bodies for a key are a set, and the arm's row has to be one of
        them. The counts have to match as well: `build_rows()` writes one row per route, so an arm that
        dropped or invented a row is a spec the route table does not describe.
        """
        declared = {}
        for row in self.routes:
            declared.setdefault((row["method"], row["request"], row["variant"], row["group"]),
                                set()).add(row["body"])
        for name, spec in sorted(self.arms.items()):
            self.assertEqual(len(self.routes), len(spec["routes"]),
                             "%s declares %d rows, routes.json declares %d"
                             % (name, len(spec["routes"]), len(self.routes)))
            for row in spec["routes"]:
                key = (row["method"], row["request"], row["variant"], row["group"])
                self.assertIn(key, declared, "%s: %s is not a request routes.json declares" % (name, key))
                self.assertIn(row["request_body"], declared[key],
                              "%s: %s answers a body routes.json does not declare for it"
                              % (name, key))

    def test_build_vhost_says_the_committed_artefacts_are_its_render(self):
        """`build-vhost.py --check` exits 0 - the artefacts were generated, not hand-edited.

        Asserted through the CLI because that is how the Containerfile and every lane runbook invoke
        it; a hand-edited JSON file passes the tests above and still fails here.
        """
        proc = subprocess.run([sys.executable, BUILD_VHOST, "--check"], capture_output=True,
                              text=True, timeout=120)
        self.assertEqual(0, proc.returncode,
                         "build-vhost.py --check: %s" % (proc.stdout + proc.stderr).strip()[:400])


@unittest.skipUnless(requires_yaml(), "PyYAML is required to import lab/pingam-133146/poc.py")
class PocHarnessReadsTheDeclaredBodies(unittest.TestCase):
    """poc.py - the harness that sends the requests - gets a body for every POST row."""

    @classmethod
    def setUpClass(cls):
        """Load the PoC harness and the committed document once for the class."""
        cls.poc = load(POC, "ff_pingam_poc")
        cls.rows = routes_document()["routes"]

    def test_store_rows_returns_one_row_per_declared_request(self):
        """The harness replays exactly the rows the artefact declares, in order."""
        rows = self.poc.store_rows()
        self.assertEqual(len(self.rows), len(rows))
        self.assertEqual([row["request"] for row in self.rows], [row[1] for row in rows])

    def test_the_harness_never_posts_an_empty_body_for_a_post(self):
        """The regression itself: every POST the harness sends carries the declared payload.

        `store_rows()` now reads a field that exists in both spellings, so the fallback that used to
        paper over the missing name is no longer load-bearing.
        """
        for row, (method, request, body, _variant, _group) in zip(self.rows, self.poc.store_rows()):
            self.assertEqual(row["request_body"], body,
                             "poc.py sends %r for %s %s, the artefact declares %r"
                             % (body, method, request, row["request_body"]))
            if method == "POST":
                self.assertTrue(body, "poc.py would send an empty body for POST %s" % request)


if __name__ == "__main__":
    unittest.main()
