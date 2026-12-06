#!/usr/bin/env python3
"""Tests for `bin/packet-freshness.py` - the answer to "does this packet still match its pull request?".

Why this suite exists
---------------------
Friction item 41: PR 80's packet was built against head `a40125c3` (3 paths); the drift timer
republished the branch while the review was running, so the pull request became `a854f963` (13 paths, a
new title) and the packet - which recorded a head but no date - still read as current. The session
ended up querying GitHub by hand to learn what the packet should have said, and the verdict it posted
was earned on a commit the pull request had replaced.

`tests/unit/test_review_packet.py` asserts on packets, but it can only do that when a packet can be
built, and building one needs the diff endpoint (friction item 60: a pull request over 300 files answers
HTTP 406, which is why that suite skips on most releases). Friction item 46 named the result: a suite
that reports green because it ran nothing. So the logic here is tested directly, with no pull request,
no token and no network - the live answer is a JSON argument (`--pull`), the same seam
`bin/private-commits.py` uses for `--paths-file`.

What is pinned
--------------
* `stamp()` - the exact fields `bin/review-packet.sh` merges into `meta.json` (friction item 41's fix),
  so the packet's content and this module cannot drift into two different answers;
* `same_sha()` - a 12-character `head` counts as the commit it abbreviates, and a 6-character string
  does not count as a sha at all;
* `assess()` - fresh, stale (with every difference named), and unknown, which the exit codes separate;
* the command line - the exit status for each answer, and the refusal to call an unreadable packet fresh.
"""

import contextlib
import datetime
import importlib.util
import io
import json
import os
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "bin", "packet-freshness.py")

SPEC = importlib.util.spec_from_file_location("packet_freshness", SCRIPT)
FRESHNESS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FRESHNESS)

# A pull request as GitHub answers it: the head is an object, and the timestamps are GitHub's format.
PULL = {
    "number": 80,
    "title": "Publish drift: 3 path(s) behind the private tree",
    "head": {"ref": "release/drift-20261204", "sha": "a40125c32d82" + "0" * 28},
    "base": {"sha": "e487de5bf7d5" + "1" * 28},
    "updated_at": "2026-12-04T12:20:31Z",
    "changed_files": 3,
    "commits": 1,
}


def scratch():
    """A throwaway directory on the repository's disk; /tmp here is a quota-limited tmpfs."""
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(ROOT, "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(dir=base)


def packet_dir(root, meta):
    """A packet directory holding exactly one meta.json; returns the directory."""
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, "meta.json"), "w") as handle:
        json.dump(meta, handle, indent=1)
    return root


def run_cli(*argv):
    """Run the command line and return (exit code, stdout, stderr) without printing anything."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = FRESHNESS.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class Stamp(unittest.TestCase):
    """The fields `bin/review-packet.sh` writes into meta.json, computed here and nowhere else."""

    def test_the_full_head_sha_is_recorded_not_the_12_character_form(self):
        """friction item 41's field: `head_sha` has to be the value `publish-review.py --head` accepts.

        The pre-fix packet stored `head` as `meta["head"]["sha"][:12]`, so the reviewer holding the
        packet had the display form and not the sha - and `--head` rejects anything the pull request
        does not contain, which sent them back to the API for a string the packet already had.
        """
        stamped = FRESHNESS.stamp(PULL)
        self.assertEqual(PULL["head"]["sha"], stamped["head_sha"],
                         "head_sha is not the full head commit the pull request names")
        self.assertNotEqual(12, len(stamped["head_sha"]),
                            "head_sha repeats the truncated value that caused the friction")

    def test_the_pull_request_timestamp_and_a_generation_time_are_recorded_together(self):
        """`pr_updated_at` comes from GitHub, `generated_at` from this call - both are needed to date a packet."""
        stamped = FRESHNESS.stamp(PULL)
        self.assertEqual(PULL["updated_at"], stamped["pr_updated_at"],
                         "pr_updated_at is not the pull request's own updated_at")
        stamp_time = FRESHNESS.instant(stamped["generated_at"])
        self.assertIsNotNone(stamped["generated_at"], "generated_at is not a parseable instant")
        delta = abs(datetime.datetime.now(datetime.timezone.utc) - stamp_time)
        self.assertLess(delta, datetime.timedelta(minutes=5),
                        "generated_at is not the current instant: %s" % stamped["generated_at"])

    def test_a_caller_that_stamps_the_build_once_gets_that_exact_value(self):
        """The shell may stamp once and pass it down; the value must arrive unchanged, not re-stamped."""
        self.assertEqual("2026-12-04T12:21:04Z", FRESHNESS.stamp(PULL, "2026-12-04T12:21:04Z")["generated_at"])

    def test_a_pull_request_with_no_head_still_stamps_something(self):
        """A payload with no head is odd, not fatal: an empty sha is honest where a crash would not be."""
        self.assertEqual("", FRESHNESS.stamp({"number": 1})["head_sha"])


class ShaComparison(unittest.TestCase):
    """`same_sha()`: the packet's abbreviated head and GitHub's full one name one commit."""

    CASES = (("full equals full", ("a40125c32d82" + "0" * 28, "a40125c32d82" + "0" * 28), True),
             ("twelve characters match forty", ("a40125c32d82", "a40125c32d82" + "0" * 28), True),
             ("seven characters match forty", ("a40125c", "a40125c32d82" + "0" * 28), True),
             ("six characters are not a sha", ("a40125", "a40125c32d82" + "0" * 28), False),
             ("a different commit", ("a40125c32d82" + "0" * 28, "a854f963" + "0" * 32), False),
             ("empty matches nothing", ("", "a40125c32d82" + "0" * 28), False),
             ("upper and lower case", ("A40125C32D82", "a40125c32d82" + "0" * 28), True))

    def test_which_pairs_count_as_the_same_commit(self):
        """Every case in one test, because each one is a way the old equality check gave the wrong answer."""
        for label, (left, right), expected in self.CASES:
            with self.subTest(case=label):
                self.assertEqual(expected, FRESHNESS.same_sha(left, right))
                self.assertEqual(expected, FRESHNESS.same_sha(right, left),
                                 "same_sha() is not symmetric for %s" % label)


class Assess(unittest.TestCase):
    """The three answers - fresh, stale, unknown - and the reasons each one has to state."""

    def setUp(self):
        """A throwaway directory shared by the cases in this test."""
        self.tmp = scratch()

    def tearDown(self):
        """Remove the throwaway files written by this case."""
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def packet_for(self, pull=PULL, generated_at="2026-12-04T12:21:04Z", **overrides):
        """A summary meta.json exactly as `bin/review-packet.sh` writes it, from a pull request payload.

        Built with `stamp()`, so the fixture is the product: a field the script writes and this fixture
        omits cannot pass here and fail there, which is the second copy of a rule friction item 12
        recorded.
        """
        summary = {"number": pull["number"], "title": pull["title"],
                   "base": pull["base"]["sha"][:12], "head": pull["head"]["sha"][:12],
                   "head_ref": pull["head"]["ref"], "public_clone": "/nonexistent/clone",
                   "public_clone_has_head": False, "commits": pull["commits"],
                   "changed_files": pull["changed_files"], "mergeable_state": "blocked",
                   "body": "Automated publish."}
        summary.update(FRESHNESS.stamp(pull, generated_at) if generated_at else {})
        summary.update(overrides)
        return packet_dir(os.path.join(self.tmp, "packet"), summary)

    def test_a_packet_built_from_the_current_head_is_fresh(self):
        """The normal case, and the one the old packet could not answer: same head, same everything."""
        assessment = FRESHNESS.assess(self.packet_for(), PULL)
        self.assertEqual("fresh", assessment["status"], json.dumps(assessment.get("reasons")))
        self.assertEqual([], assessment["reasons"])

    def test_a_packet_behind_the_head_is_stale_and_says_every_way_it_is(self):
        """friction item 41 in one assertion: 3 paths and the old sha against 13 paths and the new one.

        The item complained that a reviewer could not tell *what* had changed without querying GitHub, so
        one reason per moved field is the contract: head, title and count are all named, not just the
        first difference found.
        """
        packet = self.packet_for(generated_at="2026-12-04T12:21:04Z")
        moved = dict(PULL, title="Publish drift: 13 path(s) behind the private tree",
                     head={"ref": "release/drift-20261204", "sha": "a854f963" + "0" * 32},
                     changed_files=13, updated_at="2026-12-04T17:27:00Z")
        assessment = FRESHNESS.assess(packet, moved)
        self.assertEqual("stale", assessment["status"])
        joined = " ".join(assessment["reasons"])
        self.assertIn("head moved: the packet holds a40125c32d82", joined)
        self.assertIn("a854f9630000", joined, "the reason does not name the head the pull request moved to")
        self.assertIn("title changed", joined)
        self.assertIn("changed files: the packet says 3, the pull request now says 13", joined)

    def test_a_pre_fix_packet_without_a_stamp_is_stale_even_on_the_right_head(self):
        """A packet whose age cannot be established is the defect itself; the answer says "rebuild it"."""
        packet = self.packet_for(generated_at=None)
        # packet_for() writes meta.json and hands back the directory; a pre-friction-41 packet is one
        # with a 12-character `head` and no `head_sha` field at all.
        with open(os.path.join(packet, "meta.json")) as handle:
            meta = json.load(handle)
        meta.pop("head_sha", None)
        with open(os.path.join(packet, "meta.json"), "w") as handle:
            json.dump(meta, handle)
        assessment = FRESHNESS.assess(packet, PULL)
        self.assertEqual("stale", assessment["status"])
        self.assertIn("no generated_at", " ".join(assessment["reasons"]))

    def test_a_pull_request_that_moved_without_changing_a_recorded_field_is_stale(self):
        """GitHub's `updated_at` after the build, nothing recorded different: labels, merges, anything."""
        packet = self.packet_for(generated_at="2026-12-04T12:21:04Z")
        assessment = FRESHNESS.assess(packet, dict(PULL, updated_at="2026-12-04T13:00:00Z"))
        self.assertEqual("stale", assessment["status"])
        self.assertIn("no field the packet records moved", " ".join(assessment["reasons"]))

    def test_a_packet_is_never_stale_for_an_update_that_predates_it(self):
        """An `updated_at` before the build is the packet's own fetch, not a change: that is the fresh case."""
        self.assertEqual("fresh", FRESHNESS.assess(self.packet_for(generated_at="2026-12-04T12:21:04Z"),
                                                   dict(PULL, updated_at="2026-12-04T12:20:31Z"))["status"])

    def test_a_packet_for_another_pull_request_is_refused_rather_than_answered(self):
        """Checking #80's packet against #81's head would print a confidently wrong answer."""
        assessment = FRESHNESS.assess(self.packet_for(), dict(PULL, number=81))
        self.assertEqual("unknown", assessment["status"])
        self.assertIn("81", " ".join(assessment["reasons"]))

    def test_a_packet_or_an_answer_with_no_head_is_unknown_not_fresh(self):
        """"Could not tell" and "it matches" are different answers; conflating them is friction item 33."""
        for label, packet, pull in (
                ("no head in the packet", packet_dir(os.path.join(self.tmp, "empty"), {"number": 80}), PULL),
                ("no head in the answer", self.packet_for(), {"number": 80, "title": "x"})):
            with self.subTest(case=label):
                self.assertEqual("unknown", FRESHNESS.assess(packet, pull)["status"])


class CommandLine(unittest.TestCase):
    """The command line, because an exit code is the interface a gate consumes."""

    def setUp(self):
        """A throwaway directory shared by the cases in this test."""
        self.tmp = scratch()

    def tearDown(self):
        """Remove the throwaway files written by this case."""
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_the_exit_status_is_the_answer_and_the_output_says_why(self):
        """0 fresh, 1 stale, and the printed line names the pull request the answer is about."""
        summary = {"number": 80, "title": "t", "base": "e487de5bf7d5" + "1" * 28,
                   "head": "a40125c32d82", "head_sha": "a40125c32d82" + "0" * 28,
                   "generated_at": "2026-12-04T12:21:04Z", "changed_files": 3, "commits": 1}
        packet = packet_dir(os.path.join(self.tmp, "packet"), summary)
        pull = os.path.join(self.tmp, "pr.json")
        with open(pull, "w") as handle:
            json.dump({"number": 80, "title": "t", "head": {"sha": "a40125c32d82" + "0" * 28},
                       "updated_at": "2026-12-04T12:20:31Z", "changed_files": 3, "commits": 1}, handle)
        code, printed, _ = run_cli("--packet", packet, "--pull", pull)
        self.assertEqual(0, code, printed)
        self.assertIn("pull request 80: FRESH", printed)

        with open(pull, "w") as handle:
            json.dump({"number": 80, "title": "t", "head": {"sha": "a854f963" + "0" * 32},
                       "updated_at": "2026-12-04T17:27:00Z", "changed_files": 13, "commits": 1}, handle)
        code, printed, _ = run_cli("--packet", packet, "--pull", pull)
        self.assertEqual(1, code, printed)
        self.assertIn("STALE", printed)
        self.assertIn("head moved", printed)

    def test_the_number_is_read_from_the_packet_when_it_is_not_named(self):
        """`--pr` is optional: the packet says which pull request it is, and that is what gets checked."""
        packet = packet_dir(os.path.join(self.tmp, "packet"),
                            {"number": 80, "title": "t", "head": "a40125c32d82",
                             "head_sha": "a40125c32d82" + "0" * 28,
                             "generated_at": "2026-12-04T12:21:04Z"})
        pull = os.path.join(self.tmp, "pr.json")
        with open(pull, "w") as handle:
            json.dump({"number": 80, "title": "t", "head": {"sha": "a40125c32d82" + "0" * 28},
                       "updated_at": "2026-12-04T12:21:04Z"}, handle)
        self.assertEqual(0, run_cli("--packet", packet, "--pull", pull)[0])
        missing = run_cli("--packet", os.path.join(self.tmp, "nothing"), "--pr", "80", "--pull", pull)
        self.assertEqual(2, missing[0], "a missing packet must exit 2, the code for could not tell")

    def test_an_unreadable_answer_is_reported_instead_of_raised(self):
        """A corrupt payload exits 2 with a line; a traceback would be a tool failing, not answering."""
        broken = os.path.join(self.tmp, "broken.json")
        with open(broken, "w") as handle:
            handle.write("not json at all")
        packet = packet_dir(os.path.join(self.tmp, "packet"),
                            {"number": 80, "head": "a40125c32d82",
                             "head_sha": "a40125c32d82" + "0" * 28,
                             "generated_at": "2026-12-04T12:21:04Z"})
        code, _, error = run_cli("--packet", packet, "--pull", broken)
        self.assertEqual(2, code)
        self.assertIn("broken.json", error)

    def test_json_output_carries_both_sides_of_the_comparison(self):
        """A caller that automates the check reads the fields, not the prose line."""
        packet = packet_dir(os.path.join(self.tmp, "packet"),
                            {"number": 80, "title": "t", "head": "a40125c32d82",
                             "head_sha": "a40125c32d82" + "0" * 28,
                             "generated_at": "2026-12-04T12:21:04Z"})
        pull = os.path.join(self.tmp, "pr.json")
        with open(pull, "w") as handle:
            json.dump({"number": 80, "title": "t", "head": {"sha": "a40125c32d82" + "0" * 28},
                       "updated_at": "2026-12-04T12:21:04Z"}, handle)
        code, printed, _ = run_cli("--packet", packet, "--pull", pull, "--json")
        self.assertEqual(0, code, printed)
        payload = json.loads(printed)
        # `reasons` is part of the answer - it is what tells a reviewer a republish from a title edit -
        # so the three required keys are a subset, not the whole payload.
        self.assertTrue({"status", "packet", "live"}.issubset(set(payload)), sorted(payload))
        self.assertEqual("a40125c32d82" + "0" * 28, payload["live"]["head_sha"])
        self.assertEqual("2026-12-04T12:21:04Z", payload["packet"]["generated_at"])


if __name__ == "__main__":
    unittest.main()
