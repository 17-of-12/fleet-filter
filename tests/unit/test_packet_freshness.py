#!/usr/bin/env python3
"""Tests for `bin/packet-freshness.py` - the answer to "does this packet still match its pull request?".

Why this suite exists
---------------------
Friction item 41: PR 80's packet was built against head `a40125c3` (3 paths); the drift timer
republished the branch while the review was running, so the pull request became `a854f963` (13 paths, a
new title) and the packet - which recorded a head but no date - still read as current. The session
ended up querying GitHub by hand to learn what the packet should have said, and the verdict it posted
was earned on a commit the pull request had replaced.

Friction item 148 is the same defect on the other half of the git record: PR 151's packet matched its
head exactly, and its own meta.json said `mergeable_state: "behind"` with a base two commits behind main
- so the pull request could not be merged as it stood and had to be re-cut with `bin/recut-pr.py` - while
`bin/packet-freshness.py` answered `fresh`, because it had never been given a base half. The reviewer
measured the base in `tmp/public-clone` while the script's answer said otherwise. The `BaseFreshness`
class and the `--main` cases in `CommandLine` are the tests that were missing then.

`tests/unit/test_review_packet.py` asserts on packets, but it can only do that when a packet can be
built, and building one needs the diff endpoint (friction item 60: a pull request over 300 files answers
HTTP 406, which is why that suite skips on most releases). Friction item 46 named the result: a suite
that reports green because it ran nothing. So the logic here is tested directly, with no pull request,
no token and no network - the live answer is a JSON argument (`--pull`), the same seam
`bin/private-commits.py` uses for `--paths-file`.

Friction item 166 is the third report on the same file. PR #161 was published at base `55ef8a05b9ca`,
left open with no verdict while main moved to `56fb1267a42d`, and became `mergeable_state: "dirty"` - so
its only fix was `bin/recut-pr.py` - while `--check` answered `STALE`/exit 1, the code every caller
reads as "rebuild the packet". The friction 148 commit had named that cost and the condition that would
change it ("a caller that needs to branch on rebuild-vs-recut in code should get its own status rather
than parsing prose"), and this is that caller: a session had to rebuild a packet the recut would not have
touched - a diff fetch, which fails outright past 300 files - to learn nothing it had not been told. The
`StatusVocabulary` class pins the widened answer: `stale`/1 rebuild, `stale_base`/3 re-cut, and which of
the two a packet that is stale in both halves gets.

Friction item 181 is the same file's fourth report, and it is not about the verdict but about the
evidence: PR #166's check answered "the packet was built on 52f52a5feaf5, main is now 12f72cbad621" and
the packet it was asked about had no field for the second sha, so a reviewer holding the packet could not
check the claim that made it stale and spent the next round measuring it from a clone that was at neither
value. `fetch_base_tip()` had computed the number and `render()` had printed it; nothing stored it. The
`BaseTip` class below pins the module's half of the fix (`base_tip()` resolving the candidates, and
`assess()`/`--json` carrying the value in a field as well as in a sentence); the packet's half - writing
it into `meta.json` - is pinned by `tests/unit/test_review_packet.py`.

Friction item 207 is the fifth report on the same file, and the first one about a pull request that
finished. PR #189 merged at 2026-12-23T09:00:48Z, and `--check` on its packet went on answering
`stale_base` - "base moved: the packet was built on d05e2f0a5264, main is now 8c82f1f4c7e3; the pull
request needs bin/recut-pr.py" - because a merged pull request keeps the base it was cut from while main
moves to its own merge commit. A session following the skill rule (a moved base is answered with
`bin/recut-pr.py`) was sent to re-cut a pull request that had already merged, which is the same cost
friction item 130 recorded for `bin/publish-review.py --merge-only` and fixed there by asking whether the
pull request had merged before asking whether the base moved. The `MergedPullRequest` class below pins the
fourth status (`merged`), the field it is read from (`merged_at`, now stamped into `meta.json`) and the
rule that a merged pull request reports no base reason at all.

What is pinned
--------------
* `stamp()` - the exact fields `bin/review-packet.sh` merges into `meta.json` (friction item 41's fix,
  plus `merged_at` from friction item 207), so the packet's content and this module cannot drift into two
  different answers;
* `same_sha()` - a 12-character `head` counts as the commit it abbreviates, and a 6-character string
  does not count as a sha at all;
* `assess()` - fresh, merged, stale (with every difference named), stale_base and unknown, which the exit
  codes separate;
* `EXIT_CODES` - the status-to-exit-code table a gate branches on, including the 3 it shares with
  `bin/publish-review.py`'s `STALE_BASE_EXIT`, the 0 it shares with that script's "already merged" answer
  (friction item 207) and `bin/lane-preconditions.py`'s two verdicts on one code, and the precedence rule
  for a packet that is stale in both halves (friction item 166);
* `base_reasons()` and both of its sources - the base sha a packet recorded against the base tip named by
  `--main` or by the payload, and `mergeable_state`, with one case per state so that only `behind` and
  `dirty` can ever call a pull request unmergeable (friction item 148);
* `base_tip()` - the one order the base tip is resolved in (`--main`, the payload's `base.sha`, the
  packet's own `base_tip`), and the same value in `assess()`'s answer, so the number in the reason and the
  number in the record cannot be two different numbers (friction item 181);
* the command line - the exit status for each answer, the refusal to call an unreadable packet fresh, and
  `--main` reaching the answer (friction items 41, 148 and 166).
"""

import contextlib
import datetime
import importlib.util
import io
import json
import os
import re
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

# PR 151 exactly as friction item 148 recorded it: the packet's head matched the pull request and its base
# sat two commits behind main (`mergeable_state: "behind"` next to `"behind": 0`), so the answer was
# `fresh` while the only real action was `bin/recut-pr.py`. The fixture is the real packet's payload, not
# a made-up one, because a made-up one can dodge the shape the bug lived in.
PR151 = {
    "number": 151,
    "title": "Publish drift: 1 path(s) behind the private tree",
    "head": {"ref": "release/drift-20261216", "sha": "c730c253e9f78009e9f03a152067a4f4c24037e4"},
    "base": {"ref": "main", "sha": "e628941a0d8e5a5e2f0f546481a1fb89fca38e43"},
    "updated_at": "2026-12-16T20:11:21Z",
    "changed_files": 1,
    "commits": 1,
    "mergeable_state": "behind",
}

# main, two commits later (a3eb2b8 pyjwt 2.15.1, then 7f065ae ruff 0.17.7): the value the reviewer had to
# measure in tmp/public-clone to learn what the packet should have printed.
MAIN_AFTER_151 = "7f065aec6dfb" + "4" * 28

# PR #166 exactly as friction item 181 recorded it: 556 changed files, `mergeable_state: "dirty"`, a
# packet built on base `52f52a5feaf5` with head `d31fe262543b`, and a check that answered "main is now
# 12f72cbad621" - a value no field of that packet carried, so the next stage re-measured it from a clone
# parked at `6404dc5fb223`, which is neither the base nor the tip, and got the file counts wrong besides.
PR166 = {
    "number": 166,
    "title": "signatures: CVE-2026-150739",
    "head": {"ref": "release/cve-2026-150739", "sha": "d31fe262543be5e94919b9940fd62022a986f75b"},
    "base": {"ref": "main", "sha": "52f52a5feaf5" + "0" * 28},
    "updated_at": "2026-12-18T23:05:03Z",
    "changed_files": 556,
    "commits": 2,
    "mergeable_state": "dirty",
}

# main as measured by `fetch_base_tip()` on that run - the sha the verdict named and the packet omitted.
MAIN_AFTER_166 = "12f72cbad621" + "0" * 28

# PR #189 exactly as friction item 207 recorded it, read off `GET /pulls/189`: `Publish drift: 7 path(s)
# behind the private tree`, closed and merged at 2026-12-23T09:00:48Z as `8c82f1f4c7e3...`, base
# `d05e2f0a5264`, head `d7120ef947e6`, `mergeable_state: "unknown"`. The real payload again, for the same
# reason PR151 and PR166 are: the shape the bug lived in is a merged pull request whose `mergeable_state`
# is not `behind` or `dirty`, so a fixture that merely sets `merged` cannot reproduce why the base half
# went on complaining.
PR189 = {
    "number": 189,
    "title": "Publish drift: 7 path(s) behind the private tree",
    "state": "closed",
    "head": {"ref": "release/drift-20261223", "sha": "d7120ef947e6df5d4ac0fdeaaaf53b47df5ac124"},
    "base": {"ref": "main", "sha": "d05e2f0a52648519f451cf99374344f5857ffd60"},
    "updated_at": "2026-12-23T09:00:50Z",
    "changed_files": 150,
    "commits": 2,
    "mergeable_state": "unknown",
    "merged": True,
    "merged_at": "2026-12-23T09:00:48Z",
    "merge_commit_sha": "8c82f1f4c7e3567b5a639cc6d5d787b2495adac7",
}

# main after that merge: the base tip the check measured, and the whole reason it printed.
MAIN_AFTER_189 = PR189["merge_commit_sha"]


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


def summary_packet(root, pull, generated_at="2026-12-04T12:21:04Z", **overrides):
    """A summary meta.json exactly as `bin/review-packet.sh` writes it, from a pull request payload.

    Built with `stamp()`, so the fixture is the product: a field the script writes and this fixture omits
    cannot pass here and fail there, which is the second copy of a rule friction item 12 recorded. Shared
    by `Assess` and `BaseFreshness` so the head half and the base half are tested against one fixture.
    """
    summary = {"number": pull["number"], "title": pull["title"],
               "base": pull["base"]["sha"][:12], "head": pull["head"]["sha"][:12],
               # The builder fills this from `fetch_base_tip()` (friction item 181) and this fixture cannot
               # ask the API, so it starts empty - the pre-181 shape - and a case that wants a value passes
               # one, which is what keeps `BaseTip` testing the real field instead of a copy of the rule.
               "base_tip": "", "head_ref": pull["head"]["ref"], "public_clone": "/nonexistent/clone",
               "public_clone_has_head": False, "commits": pull["commits"],
               "changed_files": pull["changed_files"], "mergeable_state": "blocked",
               "body": "Automated publish."}
    summary.update(FRESHNESS.stamp(pull, generated_at) if generated_at else {})
    summary.update(overrides)
    return packet_dir(root, summary)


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

    def test_the_merge_timestamp_is_recorded_and_an_open_pull_request_records_empty(self):
        """friction item 207's field: `merged_at` in meta.json, so `--check` can tell merged from open.

        The report's own words were "meta.json carries mergeable_state but not merged_at" - the packet
        could say a pull request was unmergeable without being able to say it had merged, and
        `bin/review-packet.sh --check` answered a finished pull request as a drifting one. The field is
        written by `stamp()` for the same reason `head_sha` and `pr_updated_at` are (friction item 41):
        the packet, this module and the test beside it then share one implementation. An open pull request
        records `""` - the same spelling friction item 181 settled on for a value that has no answer - and
        not `null`, which a shell reader would have to special-case.
        """
        self.assertEqual("", FRESHNESS.stamp(PULL)["merged_at"],
                         "friction item 207: an open pull request's merged_at is not the empty string")
        self.assertEqual(PR189["merged_at"], FRESHNESS.stamp(PR189)["merged_at"],
                         "merged_at is not the merge timestamp the pull request reports")
        # `merged_at` has to be a string even when GitHub sends something that is not one: a number or an
        # object would blow up the `.strip()` every reader here performs, and friction item 33's rule for
        # a reader is to answer "nothing" rather than to raise.
        self.assertEqual("", FRESHNESS.stamp({"number": 1, "merged_at": 0})["merged_at"])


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

        Built with `stamp()` (see `summary_packet`), so the fixture is the product: a field the script
        writes and this fixture omits cannot pass here and fail there.
        """
        return summary_packet(os.path.join(self.tmp, "packet"), pull, generated_at, **overrides)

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


class BaseFreshness(unittest.TestCase):
    """The base half of the answer (friction item 148): the packet matched its head and its base was gone.

    PR 151's packet was built at 23:54:07 against head `c730c253e9f7` and base `e628941a0d8e`, and its
    meta.json carried `mergeable_state: "behind"`; main had moved to `7f065aec6dfb` two commits earlier,
    so the pull request needed `bin/recut-pr.py`. `assess()` had no base half, so it answered `fresh` and
    the reviewer measured the base in the clone to find out what the packet already knew.
    """

    def setUp(self):
        """A throwaway directory shared by the cases in this test."""
        self.tmp = scratch()

    def tearDown(self):
        """Remove the throwaway files written by this case."""
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def packet(self, pull=PR151, generated_at="2026-12-16T23:54:07Z", **overrides):
        """PR 151's packet, written the way the builder writes one, with whatever this case needs changed."""
        return summary_packet(os.path.join(self.tmp, "packet-%s" % self.id()), pull, generated_at, **overrides)

    def test_a_packet_whose_base_the_branch_has_moved_off_is_stale_base_and_sends_the_caller_to_recut(self):
        """The report in one assertion: the head still matches, the base is not the branch tip, and the
        only fix is `bin/recut-pr.py` - so a caller can tell a re-cut from a rebuild without git.

        Friction item 166 renamed this answer. It used to be plain `stale` - the head half's word, whose
        only reading was "rebuild the packet" - which is why every session after PR #161 rebuilt a packet
        that rebuilding could not fix. `StatusVocabulary` pins the new word and its exit code.
        """
        assessment = FRESHNESS.assess(self.packet(), PR151, main=MAIN_AFTER_151)
        self.assertEqual("stale_base", assessment["status"], json.dumps(assessment.get("reasons")))
        joined = " ".join(assessment["reasons"])
        self.assertIn("base moved", joined)
        self.assertIn("e628941a0d8e", joined, "the reason does not name the base the packet recorded")
        self.assertIn("main", joined, "the reason does not name which branch the base is")
        self.assertIn("7f065aec6dfb", joined, "the reason does not name where the base is now")
        self.assertIn("bin/recut-pr.py", joined,
                      "the reason does not name the fix, so a caller cannot tell a re-cut from a rebuild")

    def test_a_behind_state_is_stale_even_when_every_sha_the_packet_knows_still_matches(self):
        """The exact contradiction the report quoted: `mergeable_state: "behind"` answered as `fresh`.

        A payload can keep naming the old base sha while already reporting `behind` - GitHub refreshes
        `base.sha` late - so the state has to be read as well as the sha, and the packet records it too.
        The answer is `stale_base` and not `stale`: the packet is intact, the pull request is not (friction
        item 166).
        """
        assessment = FRESHNESS.assess(self.packet(), PR151)
        self.assertEqual("stale_base", assessment["status"], json.dumps(assessment.get("reasons")))
        joined = " ".join(assessment["reasons"])
        self.assertIn("mergeable_state behind", joined)
        self.assertIn("bin/recut-pr.py", joined)

    def test_only_behind_and_dirty_are_staleness_and_every_other_state_is_proved_otherwise(self):
        """One case per `mergeable_state`, because widening the set would call review problems stale.

        `blocked` is a missing approval and `unstable` is a failing check - the tree is exactly what the
        packet recorded - so pinning each state is what stops a future edit turning "needs approval" into
        "needs a rebuild", which is the friction-33 mistake of answering a different question than asked.
        """
        for state, expected in (("behind", "stale_base"), ("dirty", "stale_base"), ("clean", "fresh"),
                                ("blocked", "fresh"), ("unstable", "fresh"), ("draft", "fresh"),
                                ("has_hooks", "fresh"), ("unknown", "fresh")):
            with self.subTest(state=state):
                assessment = FRESHNESS.assess(self.packet(mergeable_state=state),
                                              dict(PR151, mergeable_state=state))
                self.assertEqual(expected, assessment["status"], json.dumps(assessment.get("reasons")))

    def test_the_live_state_wins_and_a_recorded_one_never_holds_a_current_pull_request_hostage(self):
        """Precedence, in both directions, plus the fallback for a payload that leaves the field out.

        The live answer is the current fact and the packet's is a snapshot, so a re-cut pull request must
        not stay stale because of the state it recorded before the re-cut.
        """
        cases = (("live behind, packet clean", "clean", "behind", "stale_base"),
                 ("live clean, packet behind", "behind", "clean", "fresh"),
                 ("live dirty, packet clean", "clean", "dirty", "stale_base"),
                 ("live clean, packet dirty", "dirty", "clean", "fresh"))
        for label, recorded_state, live_state, expected in cases:
            with self.subTest(case=label):
                assessment = FRESHNESS.assess(self.packet(mergeable_state=recorded_state),
                                              dict(PR151, mergeable_state=live_state))
                self.assertEqual(expected, assessment["status"], json.dumps(assessment.get("reasons")))
        with self.subTest(case="live omits the field, packet recorded behind"):
            pull = {k: v for k, v in PR151.items() if k != "mergeable_state"}
            assessment = FRESHNESS.assess(self.packet(mergeable_state="behind"), pull)
            self.assertEqual("stale_base", assessment["status"], json.dumps(assessment.get("reasons")))

    def test_a_base_no_side_can_name_is_never_reported_as_moved(self):
        """"I cannot tell" must not become "it moved": a missing base adds no reason and no exit status.

        Two shapes have no comparable base - a packet whose `base` is too short to be a sha, and a payload
        with no base at all - and both have to leave the head half's answer standing on its own.
        """
        clean_pr151 = dict(PR151, mergeable_state="clean")
        no_base_answer = {k: v for k, v in PR151.items() if k != "base"}
        no_base_answer["mergeable_state"] = "clean"  # the only open question left is the base sha
        cases = (("base too short to be a sha",
                  packet_dir(os.path.join(self.tmp, "short"),
                             {"number": 151, "title": PR151["title"], "base": "abc123",
                              "head": PR151["head"]["sha"][:12], "head_sha": PR151["head"]["sha"],
                              "generated_at": "2026-12-16T23:54:07Z", "commits": 1,
                              "changed_files": 1}),
                  clean_pr151),
                 ("no base in the answer", self.packet(mergeable_state="clean"), no_base_answer))
        for label, packet, pull in cases:
            with self.subTest(case=label):
                assessment = FRESHNESS.assess(packet, pull)
                self.assertEqual("fresh", assessment["status"], json.dumps(assessment.get("reasons")))
                self.assertEqual([], FRESHNESS.base_reasons(FRESHNESS.recorded(packet),
                                                            FRESHNESS.from_pull(pull)),
                                 "an unanswerable base still produced a reason")
                self.assertIn("base_sha", assessment["packet"], "the packet side lost the base field")
                self.assertIn("base_ref", assessment["live"], "the live side lost the base ref field")

    def test_both_packet_shapes_and_the_payload_answer_for_the_base_the_same_way(self):
        """`base` arrives as a 12-character string or as a `{sha, ref}` object; both have to read.

        The same two-shape problem `head` has (friction item 41), now on the field friction item 148 needs.
        """
        raw = FRESHNESS.recorded(dict(PR151, head_sha=PR151["head"]["sha"]))
        self.assertEqual(PR151["base"]["sha"], raw["base_sha"],
                         "the raw payload shape does not give up its base sha")
        summary = FRESHNESS.recorded({"number": 151, "base": PR151["base"]["sha"][:12]})
        self.assertTrue(FRESHNESS.same_sha(PR151["base"]["sha"], summary["base_sha"]),
                        "the 12-character `base` is not read as the commit it abbreviates")
        live = FRESHNESS.from_pull(PR151)
        self.assertEqual((PR151["base"]["sha"], "main", "behind"),
                         (live["base_sha"], live["base_ref"], live["mergeable_state"]))


class BaseTip(unittest.TestCase):
    """The field friction item 181 filed for: the base tip a check measured, kept instead of printed.

    PR #166's `bin/review-packet.sh --pr 166` answered "base moved: the packet was built on
    52f52a5feaf5, main is now 12f72cbad621" - and `tmp/review-166/meta.json` had fields for `base`
    52f52a5feaf5 and `head` d31fe262543b and none for the tip it had just fetched, while `published.txt`
    named a clone at 6404dc5fb223, which is neither. So the one claim that made the packet stale could not
    be checked from the packet, the reviewer could not tell private main (9c4de188afcb) from public main,
    and stage 2 re-derived it from the stale clone and reported 555/556 files where the real count was
    556/556. That is friction item 129's shape - a value in prose and not in the record - on the
    freshness field: `fetch_base_tip()` computes a number, `render()` prints it inside a sentence, and
    nothing stores it. `bin/review-packet.sh` writing the value into meta.json and the header advertising
    it are pinned by `tests/unit/test_review_packet.py`; this class pins the module's half - that the
    answer names the same tip its reason sentence printed, in both output shapes.
    """

    def setUp(self):
        """A throwaway directory shared by the cases in this test."""
        self.tmp = scratch()

    def tearDown(self):
        """Remove the throwaway files written by this case."""
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def packet(self, pull=PR166, **overrides):
        """PR #166's packet, written the way the builder writes one, with whatever this case needs changed."""
        return summary_packet(os.path.join(self.tmp, "packet-%s" % self.id()), pull, **overrides)

    def recorded(self, pull=PR166, **overrides):
        """The same packet read back through the module, the way `assess()` reads it (friction item 12).

        `recorded()` takes the mapping and `assess()` takes the directory through `read_meta()`; passing a
        directory to `recorded()` is the mistake this helper exists to prevent - it answers `{}` for
        anything it cannot parse, so the assertion below would have been checking an empty packet.
        """
        return FRESHNESS.recorded(FRESHNESS.read_meta(self.packet(pull, **overrides)))

    def test_the_tip_the_answer_names_is_the_tip_the_reason_sentence_printed(self):
        """The report in one assertion: `base_tip` and the reason carry the same sha, not two shas.

        Before the fix the number lived only inside "main is now 12f72cbad621", so checking it meant
        running the measurement again - the cost the friction entry was filed over. Now the field and the
        sentence come from one call to `base_tip()` (friction item 12's rule: read the value that gets
        used, not one that happens to be nearby), so they cannot disagree.

        `main=` is the value the live check passed - the sha `fetch_base_tip()` read off
        `GET /git/refs/heads/main`, which is the measurement the report quoted. The packet here is
        PR #166's own: `base 52f52a5feaf5`, `mergeable_state dirty`, and no tip of its own.
        """
        assessment = FRESHNESS.assess(self.packet(), PR166, main=MAIN_AFTER_166)
        self.assertEqual("stale_base", assessment["status"], json.dumps(assessment["reasons"]))
        self.assertEqual(MAIN_AFTER_166, assessment["base_tip"],
                         "the answer does not carry the tip its own reason named")
        joined = " ".join(assessment["reasons"])
        self.assertIn("12f72cbad621", joined, "the reason does not name the tip the field carries")
        self.assertIn("52f52a5feaf5", joined, "the reason does not name the base the packet recorded")
        self.assertIn("bin/recut-pr.py", joined, "the reason names the fix a moved base needs")

    def test_every_source_of_the_tip_answers_and_in_one_documented_order(self):
        """Where the tip comes from, decided once: `--main`, then the payload, then the packet.

        The first two are the order friction item 148 settled (the caller's measurement, else the pull
        request's own `base.sha`, because the ref endpoint was proven able to disagree with the packet);
        `base_tip()`'s third candidate is the field friction item 181 added, and it only answers when
        neither of the first two can - a live answer describes the pull request better than its packet
        does, and the packet is all there is when the payload names no base. Anything `is_sha()` rejects is
        passed over rather than returned, so "I cannot tell" never becomes "the base moved" (friction
        item 33) - the invariant `BaseFreshness` pins for the reason half.
        """
        other = "abcdef012345" + "0" * 28
        live = FRESHNESS.from_pull(PR166)
        recorded = self.recorded(base_tip=MAIN_AFTER_166)
        self.assertEqual(MAIN_AFTER_166, recorded["base_tip"],
                         "the tip the builder wrote is not the tip the module reads back")
        bare = FRESHNESS.recorded({"number": 166})  # a pre-181 packet: neither base nor tip
        for label, packet, main, live_sha, expected in (
                ("the caller's --main wins over the payload and the packet", recorded, other,
                 PR166["base"]["sha"], other),
                ("with no --main, the payload's base wins over the packet's tip", recorded, None,
                 PR166["base"]["sha"], PR166["base"]["sha"]),
                ("a payload with no base falls back to what the packet recorded", recorded, None, "",
                 MAIN_AFTER_166),
                ("a --main too short to be a sha is passed over, not returned", recorded, "abc123",
                 PR166["base"]["sha"], PR166["base"]["sha"]),
                ("no side names a base at all", bare, None, "", "")):
            with self.subTest(case=label):
                self.assertEqual(expected, FRESHNESS.base_tip(packet, dict(live, base_sha=live_sha),
                                                              main=main))

    def test_a_pre_fix_packet_without_the_field_still_answers_and_reports_no_tip(self):
        """Every packet built before this fix read as "no tip", which is not the same as "the base moved".

        Friction item 33's rule again, on a field that used not to exist: an absent value has to stay an
        absent answer. `BaseFreshness.test_a_base_no_side_can_name_is_never_reported_as_moved` pins that
        for the reason half; this pins it for the field, because defaulting it to `None` or to the
        packet's own `base` would report a tip the builder never measured.
        """
        self.assertEqual("", FRESHNESS.recorded({"number": 166})["base_tip"],
                         "a packet with no `base_tip` field must read as empty, not as a guessed tip")
        self.assertEqual("", FRESHNESS.assess(packet_dir(os.path.join(self.tmp, "bare"),
                                                         {"number": 166}), {"number": 166})["base_tip"],
                         "an unknown answer invented a tip out of nothing")

    def test_json_reports_the_tip_alongside_the_verdict_it_was_measured_with(self):
        """`--json` is the half a gate parses; the text half only ever mentioned the tip in a sentence.

        The first call reproduces PR #166's check (the packet records the tip, the payload names no base)
        and the second passes `--main`, which is the documented seam for a caller that measured the branch
        itself - the answer has to report *that* value, not the one in the file.
        """
        packet = self.packet(base_tip=MAIN_AFTER_166)
        pull = os.path.join(self.tmp, "pr-166.json")
        with open(pull, "w") as handle:
            json.dump({k: v for k, v in PR166.items() if k != "base"}, handle)
        code, printed, _ = run_cli("--packet", packet, "--pull", pull, "--json")
        self.assertEqual(3, code, printed)
        self.assertEqual(MAIN_AFTER_166, json.loads(printed)["base_tip"], printed)
        code, printed, _ = run_cli("--packet", packet, "--pull", pull,
                                   "--main", "abcdef012345" + "0" * 28, "--json")
        self.assertEqual("abcdef012345" + "0" * 28, json.loads(printed)["base_tip"],
                         "--main changed the verdict but not the tip the answer reports")


class MergedPullRequest(unittest.TestCase):
    """The fourth status (friction item 207): a pull request that has merged, answered as one.

    PR #189 merged at 2026-12-23T09:00:48Z and `bin/review-packet.sh --check` still answered
    `stale_base`/3 - "base moved: the packet was built on d05e2f0a5264, main is now 8c82f1f4c7e3; the
    pull request needs bin/recut-pr.py" - which is true of every merged pull request and tells the caller
    nothing: the base tip became the merge commit while the pull request's own `base.sha` stayed where it
    was. The skill rule a session follows - a moved base is answered with `bin/recut-pr.py` - sent it to
    re-cut a pull request that had already merged, and `bin/recut-pr.py` does not ask whether the pull
    request merged before it starts.

    `bin/publish-review.py:1641` has answered that case since friction item 130 with
    `publish-review: #109 is already merged (3f3e85c96c2f...)` and exit 0, asked *before* the base
    comparison. This module is the same defect one command earlier, and the class pins the same answer:
    the status is `merged`, its code is the 0 that script already uses, no base reason is printed (the
    base half was the half that lied), and the packet's own `merged_at` answers for a saved payload that
    leaves the field out.
    """

    def setUp(self):
        """A throwaway directory shared by the cases in this test."""
        self.tmp = scratch()

    def tearDown(self):
        """Remove the throwaway files written by this case."""
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def packet(self, pull=PR189, **overrides):
        """PR #189's packet directory, written the way the builder writes one, plus what this case needs."""
        return summary_packet(os.path.join(self.tmp, "packet-%s" % self.id()), pull, **overrides)

    def recorded(self, pull=PR189, **overrides):
        """The same packet read back through the module, the way `assess()` reads it (friction item 12).

        `recorded()` takes the mapping and `assess()` takes the directory through `read_meta()`; handing
        `recorded()` a directory answers `{}` for anything it cannot parse, which is how the first draft of
        this class passed its `base_reasons` assertion on an empty packet - the same mistake `BaseTip`
        documents and the reason this helper exists next to it.
        """
        return FRESHNESS.recorded(FRESHNESS.read_meta(self.packet(pull, **overrides)))

    def test_a_merged_pull_request_answers_merged_instead_of_sending_the_caller_to_recut_pr(self):
        """The report in one assertion: merged, and the answer says nothing can change what happened.

        The pair is PR #189's own packet and payload with `main` at the merge commit - exactly the state
        that produced "base moved ... bin/recut-pr.py" - so this asserts both halves of the fix: the
        status word a session reads, and the sentence it used to act on being gone.
        """
        assessment = FRESHNESS.assess(self.packet(), PR189, main=MAIN_AFTER_189)
        self.assertEqual("merged", assessment["status"], json.dumps(assessment.get("reasons")))
        joined = " ".join(assessment["reasons"])
        self.assertIn("pull request #189 has merged at 2026-12-23T09:00:48Z", joined,
                      "the answer does not say the pull request merged, or when")
        self.assertIn("8c82f1f4c7e3", joined,
                      "the answer does not name the commit it merged as - the value "
                      "bin/publish-review.py prints in the same sentence")
        self.assertIn("neither a rebuilt packet nor bin/recut-pr.py", joined,
                      "the answer does not rule out both actions, so a caller cannot tell this from "
                      "a stale packet that needs one of them")
        self.assertNotIn("base moved", joined,
                         "a merged pull request was still reported as a drifted one: %r" % joined)
        self.assertEqual(MAIN_AFTER_189, assessment["base_tip"],
                         "the answer stopped reporting the tip it measured just because it is merged")

    def test_a_merged_pull_request_has_no_base_reason_however_its_base_moved(self):
        """`base moved` and `mergeable_state: behind|dirty` are what a merge leaves behind, not findings.

        Pinned on `base_reasons()` directly because `assess()` could hide it and `--check`'s text is what a
        session acts on: with a `behind` state and a base two commits off, an open pull request answers
        "the pull request needs bin/recut-pr.py" and the same pull request, merged, must not.
        """
        for state in (PR189["mergeable_state"], "behind", "dirty"):
            with self.subTest(mergeable_state=state):
                self.assertEqual([], FRESHNESS.base_reasons(self.recorded(),
                                                            FRESHNESS.from_pull(
                                                                dict(PR189, mergeable_state=state)),
                                                            MAIN_AFTER_189),
                                 "a merged pull request still produced a base reason for %s" % state)
        # ...and the same sha pair with no merge answers stale_base, so the silence above is about the
        # merge and not about these shas being uncomparable.
        open_pr = {k: v for k, v in PR189.items() if k not in ("merged", "merged_at", "merge_commit_sha")}
        assessment = FRESHNESS.assess(packet_dir(os.path.join(self.tmp, "open-pr"),
                                                 {"number": 189, "title": PR189["title"],
                                                  "base": PR189["base"]["sha"][:12],
                                                  "head": PR189["head"]["sha"][:12],
                                                  "head_sha": PR189["head"]["sha"],
                                                  "generated_at": "2026-12-23T08:00:00Z",
                                                  "changed_files": 150, "commits": 2}),
                                     open_pr, main=MAIN_AFTER_189)
        self.assertEqual("stale_base", assessment["status"], json.dumps(assessment["reasons"]))
        self.assertIn("base moved", " ".join(assessment["reasons"]),
                      "an unmerged pull request with the same shas stopped answering as a moved base")

    def test_merged_wins_over_a_packet_behind_the_head_and_still_prints_that_reason(self):
        """A packet that describes an older commit is still reported - the merge does not hide it.

        `bin/publish-review.py --verdict pass` answers "already merged" without reposting the verdict, and
        friction item 130 called that the right call because "the pass being re-run is the pass that
        merged"; the same reasoning here means the answer is `merged` whatever the head half says, but the
        head reason stays printed because a packet that is not the merged content is information the
        reviewer would otherwise have to re-derive (friction item 41's whole point).
        """
        assessment = FRESHNESS.assess(self.packet(head_sha="aaaaaaaa" + "0" * 32),
                                      PR189, main=MAIN_AFTER_189)
        self.assertEqual("merged", assessment["status"], json.dumps(assessment["reasons"]))
        self.assertIn("head moved: the packet holds aaaaaaaa0000, pull request #189 is now at "
                      "d7120ef947e6", " ".join(assessment["reasons"]))

    def test_the_live_answer_wins_and_the_packet_s_field_answers_for_a_payload_that_omits_it(self):
        """Precedence, both ways - the same rule `BaseFreshness` pins for `mergeable_state`.

        The live payload answers whenever it says anything (`merged`, or the `merged_at` GitHub sets with
        it); the packet's own field answers only for a payload that carries neither, which is what makes an
        older packet usable and stops a snapshot contradicting a fact. A payload that answers
        `merged: false` is believed over a packet that recorded a merge - a pull request whose merge was
        reverted keeps its `merged_at`, and the answer that keeps asking beats the one that stops.
        """
        with self.subTest(case="payload omits both fields, packet recorded a merge"):
            bare = {k: v for k, v in PR189.items() if k not in ("merged", "merged_at", "merge_commit_sha")}
            self.assertEqual((True, PR189["merged_at"]),
                             FRESHNESS.merged_state(self.recorded(),
                                                    FRESHNESS.from_pull(bare)))
            self.assertEqual("merged",
                             FRESHNESS.assess(self.packet(), bare, MAIN_AFTER_189)["status"])
        with self.subTest(case="payload says open, packet recorded a merge"):
            self.assertEqual((False, ""),
                             FRESHNESS.merged_state(self.recorded(),
                                                    FRESHNESS.from_pull({"number": 189, "merged": False,
                                                                         "merged_at": None})))
        with self.subTest(case="neither side mentions a merge"):
            self.assertEqual((False, ""), FRESHNESS.merged_state({}, FRESHNESS.from_pull(PULL)))
        with self.subTest(case="merged true with no timestamp is still merged"):
            self.assertEqual((True, ""), FRESHNESS.merged_state({}, {"number": 1, "merged": True,
                                                                     "merged_at": None}))

    def test_the_command_line_prints_merged_in_both_output_shapes_and_exits_zero(self):
        """`--json` and the text line both carry it, and the code is the 0 a caller already accepts.

        The exit code is the half a gate branches on; the two output shapes are what friction item 46
        refuses to let one test assert for the other.
        """
        packet = self.packet()
        pull = os.path.join(self.tmp, "pr-189.json")
        with open(pull, "w") as handle:
            json.dump(PR189, handle)
        code, printed, _ = run_cli("--packet", packet, "--pull", pull, "--main", MAIN_AFTER_189)
        self.assertEqual(0, code, printed)
        self.assertIn("pull request 189: MERGED", printed)
        code, printed, _ = run_cli("--packet", packet, "--pull", pull, "--main", MAIN_AFTER_189, "--json")
        self.assertEqual(0, code, printed)
        payload = json.loads(printed)
        self.assertEqual("merged", payload["status"], printed)
        self.assertEqual(PR189["merged_at"], payload["live"]["merged_at"], printed)
        self.assertEqual(MAIN_AFTER_189, payload["base_tip"], printed)


class StatusVocabulary(unittest.TestCase):
    """Which answer maps to which exit code, and which answer a packet that is stale twice over gets.

    Friction item 166, PR #161: published at base `55ef8a05b9ca`, left open with no verdict while main
    moved to `56fb1267a42d`, so it reports `mergeable_state: "dirty"` and its only fix is
    `bin/recut-pr.py` - but `--check` answered `STALE`/1, the head half's word, and every session after it
    read that as "rebuild the packet" and paid a diff fetch (friction item 60: past 300 files that fetch
    cannot even be made) to refresh a packet the recut had not changed. The friction 148 commit had left
    the note this class now honours - "a caller that needs to branch on rebuild-vs-recut in code should get
    its own status rather than parsing prose" - so the base half has its own status, its own code, and
    these tests, which is what stops the two halves being merged back into one word by the next edit.
    """

    def setUp(self):
        """A throwaway directory shared by the cases in this test."""
        self.tmp = scratch()

    def tearDown(self):
        """Remove the throwaway files written by this case."""
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_the_table_is_the_documented_contract_and_every_status_has_exactly_one_code(self):
        """The five answers and their codes, in one assertion, because the table IS the interface.

        A test on the literal dict is not tautology here: the docstring publishes 0 (twice), 1, 2 and 3 to
        every caller in the repository, and this is the only place all five are compared at once.

        Two statuses share 0 and that is the shape friction item 207 chose deliberately: `merged` is what
        `bin/publish-review.py` answers with 0 for the same fact (its usage block: "Exit status is 0 when
        the verdict was posted, or when the pull request had already merged"), and `bin/lane-
        preconditions.py:86` already maps two verdicts - READY and NOTHING - onto 0. A fifth code for
        "finished" would have left a caller with two codes for one fact across two scripts, which is the
        complaint friction item 166 filed in the other direction.
        """
        self.assertEqual({"fresh": 0, "merged": 0, "stale": 1, "stale_base": 3, "unknown": 2},
                         FRESHNESS.EXIT_CODES,
                         "the exit-code table drifted from the one the module docstring publishes")

    def test_the_base_answer_uses_the_code_publish_review_already_gives_a_stale_base(self):
        """Two scripts, one meaning for 3.

        `bin/publish-review.py:466` defines `STALE_BASE_EXIT = 3` - "the base the PR was cut from is not
        `main`; the worker re-cuts on this" - and `bin/pr-review-worker.sh:281` tells a session to read 3
        as `bin/recut-pr.py`. If this module answered the same finding with a different number, a caller
        would have to learn one code per script, which is how friction 35's "a check that passes because it
        asks a different question" starts. The number is read out of the sibling script rather than
        restated here so the two cannot drift.

        The sibling is `bin/publish-review.py`, which bin/export-public.py excludes from the published
        tree (it is a GitHub App internal). Opening it unguarded turned the *export* gate red with
        FileNotFoundError while the private gate stayed green - friction 187, and the reason every
        release from bbf642b6 was refused at `publish-public`. The other 26 cases in this module run in
        the export, so the case skips itself there rather than the whole suite being excluded, which is
        what the comment on bin/export-public.py's own bad #75 exclusions asks for.
        """
        sibling = os.path.join(ROOT, "bin", "publish-review.py")
        if not os.path.exists(sibling):
            self.skipTest("bin/publish-review.py is not published, so the shared 3 has no sibling to "
                          "read it from in this tree")
        with open(sibling) as handle:
            published = handle.read()
        declared = re.search(r"^STALE_BASE_EXIT\s*=\s*(\d+)", published, re.MULTILINE)
        self.assertIsNotNone(declared,
                             "bin/publish-review.py no longer declares STALE_BASE_EXIT, so the shared "
                             "meaning of 3 needs to be re-established before this code is trusted")
        self.assertEqual(int(declared.group(1)), FRESHNESS.EXIT_CODES["stale_base"],
                         "packet-freshness answers a moved base with a different code than "
                         "bin/publish-review.py does")

    def test_a_packet_stale_in_both_halves_is_stale_not_stale_base_and_still_prints_the_base_reason(self):
        """The precedence call, pinned: rebuild wins, and the recut is still named.

        A moved head means the packet has to be rebuilt whatever the base says - and a re-cut moves the
        head, so the packet built after the re-cut answers this question again. Answering `stale_base`
        here would tell `bin/review-packet.sh` to reuse a packet that describes a commit the pull request
        no longer has, which is friction item 64's defect put back. The base reason is printed alongside so
        the caller still learns the pull request has to be re-cut.
        """
        moved_head = dict(PR151, head={"ref": PR151["head"]["ref"], "sha": "deadbeef" + "0" * 32})
        assessment = FRESHNESS.assess(summary_packet(os.path.join(self.tmp, "both"), PR151), moved_head)
        self.assertEqual("stale", assessment["status"], json.dumps(assessment["reasons"]))
        self.assertEqual(FRESHNESS.EXIT_CODES["stale"], 1)
        joined = " ".join(assessment["reasons"])
        self.assertIn("head moved: the packet holds c730c253e9f7", joined)
        self.assertIn("mergeable_state behind", joined,
                      "the head half's answer stopped reporting the base the packet also outgrew")
        self.assertIn("bin/recut-pr.py", joined)

    def test_the_command_line_prints_the_new_status_in_both_output_shapes(self):
        """`--json` and the text line both have to carry it - a gate reads one and a human reads the other."""
        packet = packet_dir(os.path.join(self.tmp, "packet"),
                            {"number": 151, "title": PR151["title"], "base": PR151["base"]["sha"][:12],
                             "head": PR151["head"]["sha"][:12], "head_sha": PR151["head"]["sha"],
                             "generated_at": "2026-12-16T23:54:07Z", "changed_files": 1, "commits": 1,
                             "mergeable_state": "clean"})
        pull = os.path.join(self.tmp, "pr.json")
        with open(pull, "w") as handle:
            json.dump(dict(PR151, mergeable_state="clean"), handle)
        code, printed, _ = run_cli("--packet", packet, "--pull", pull, "--main", MAIN_AFTER_151, "--json")
        self.assertEqual(3, code, printed)
        self.assertEqual("stale_base", json.loads(printed)["status"], printed)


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

    def test_the_main_flag_is_the_seam_for_a_base_the_caller_measured_themself(self):
        """friction item 148's own workflow: the reviewer measured main, and `--main` makes that the answer.

        The payload here agrees with the packet on every sha and reports `clean`, so the only thing that can
        make it stale is the base tip the caller passes - which is the number the report had to go and get
        from tmp/public-clone by hand.
        """
        packet = packet_dir(os.path.join(self.tmp, "packet"),
                            {"number": 151, "title": PR151["title"], "base": PR151["base"]["sha"][:12],
                             "head": PR151["head"]["sha"][:12], "head_sha": PR151["head"]["sha"],
                             "generated_at": "2026-12-16T23:54:07Z", "changed_files": 1, "commits": 1,
                             "mergeable_state": "clean"})
        pull = os.path.join(self.tmp, "pr.json")
        with open(pull, "w") as handle:
            json.dump(dict(PR151, mergeable_state="clean"), handle)
        self.assertEqual(0, run_cli("--packet", packet, "--pull", pull)[0],
                         "a packet that matches its pull request must still answer fresh with no --main")
        code, printed, _ = run_cli("--packet", packet, "--pull", pull, "--main", MAIN_AFTER_151)
        # 3, not 1 (friction item 166): 1 is the answer for a packet that has to be rebuilt, and this one
        # does not - only its base moved. 3 is the code `bin/publish-review.py:466` already uses for a
        # stale base, which `StatusVocabulary` pins so the two scripts cannot drift apart again.
        self.assertEqual(3, code, printed)
        self.assertIn("STALE_BASE", printed)
        self.assertIn("base moved", printed)
        self.assertIn("7f065aec6dfb", printed)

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
