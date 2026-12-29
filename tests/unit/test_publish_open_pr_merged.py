"""The answer `bin/publish-open-pr.py` gives for a branch whose pull request already merged.

friction item 246, with the ledger's own repro (PR #212, branch `release/cve-2026-139968`):

    $ GH_TOKEN=$(cat /tmp/ff212.token) bin/publish-open-pr.py --branch release/cve-2026-139968 \
          --title "signatures: CVE-2026-139968"
    publish-open-pr: could not open the pull request: 422 {"message":"Validation Failed","errors":
    [{"resource":"PullRequest","field":"head","code":"invalid"}],...}                    # exit 1

The pull request had merged and GitHub had deleted the branch, so there was no `head` to open a pull
request from. That command is the last line of the documented stage-3 sequence, so what the session
read was a failed publish for a release that had landed - and the loop dispatches another session for
work that is already on `main`. `bin/publish-review.py --merge-only` was fixed for the same shape by
friction item 207: ask the merge question first and answer 0. This suite pins that answer for the
command that names a *branch* instead of a pull request number.

The scope call, written down because it is a decision and not a detail
---------------------------------------------------------------------
Answering "already merged" to *any* pull request found for the branch would fix the repro and quietly
break the re-release path. `bin/release-cve.sh` names the branch after the CVE and reuses it, so a
second release of the same CVE pushes `release/cve-<cve>` again after the first pull request merged,
and that push needs its own pull request. So the merged answer is given only when the branch still
carries the commit that merged - or no commit at all, which is what a merge with branch deletion
leaves behind. Both directions are pinned here: the merged branch answers 0 without creating, and a
branch that has moved since the merge still gets the pull request its new work needs.

Reading the branch's sha is a second API call, and it is asked only when a merged pull request exists,
so the two common answers - one open, or none at all - still cost the one call they always cost.
"""

import importlib.util
import io
import pathlib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "publish_open_pr", pathlib.Path(__file__).resolve().parent.parent.parent / "bin" / "publish-open-pr.py")
OPEN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(OPEN)

BRANCH = "release/cve-2026-139968"
TITLE = "signatures: CVE-2026-139968"
# The two shas the branch can hold: the commit PR #212 merged, and one pushed after it.
MERGED_SHA = "5986fa14e0f4b8ba6b7d1e46b8f4c1c65f2f0d21"
NEW_SHA = "dd378e1ee0719bf590ec2d70789639dd64b433bd"
# PR #212 as the list endpoint reports it: closed, with the merge recorded.
PR_212 = {"number": 212, "state": "closed", "title": TITLE, "merged_at": "2026-12-29T02:31:00Z",
          "merge_commit_sha": MERGED_SHA, "head": {"ref": BRANCH, "sha": MERGED_SHA},
          "base": {"ref": "main", "sha": "1" * 40}}

# The three endpoints one run can touch, keyed the way the fake below matches them.
LOOKUP = ("GET", "/pulls?state=all")
REF = ("GET", "/git/refs/heads/%s" % BRANCH)
CREATE = ("POST", "/repos/%s/%s/pulls" % (OPEN.OWNER, OPEN.REPO))
CREATED = (201, {"number": 7})


def run(answers, argv=None):
    """Run `main()` against a canned API; return (code or refusal, stdout, stderr, calls made).

    `answers` maps `(method, a substring of the path)` to the `(status, body)` the script's `call`
    returns; a request no entry claims is answered 200 with an empty list. A `SystemExit` becomes the
    code - for this script the refusal and the printed number are both answers worth reading.
    """
    calls = []

    def fake_call(path, token_value, method="GET", body=None):
        """Record the request and answer it from the table."""
        calls.append((method, path))
        for key, answer in answers.items():
            if key[0] == method and key[1] in path:
                return answer
        return 200, []

    arguments = ["--branch", BRANCH, "--title", TITLE] if argv is None else list(argv)
    with mock.patch.object(OPEN, "token", return_value="t"), \
            mock.patch.object(OPEN, "call", fake_call):
        out, err = io.StringIO(), io.StringIO()
        try:
            with redirect_stdout(out), redirect_stderr(err):
                code = OPEN.main(arguments)
        except SystemExit as refused:
            return refused.code, out.getvalue(), err.getvalue(), calls
    return code, out.getvalue(), err.getvalue(), calls


def table(pulls, ref=(404, "Not Found"), create=CREATED):
    """The answer table for a branch: its pull requests, its ref, and what a create would return.

    `ref=None` leaves the ref endpoint unclaimed - a 502 answer is supplied by the caller - and
    `create=None` leaves the create unclaimed, which the fake reads as an empty 200.
    """
    answers = {LOOKUP: (200, list(pulls))}
    if ref is not None:
        answers[REF] = ref
    if create is not None:
        answers[CREATE] = create
    return answers


def creates(calls):
    """The create requests among the calls the script made."""
    return [call for call in calls if call[0] == "POST"]


class AlreadyMerged(unittest.TestCase):
    """The repro itself: a branch GitHub deleted when its pull request merged answers 0, not 422."""

    def test_the_recorded_repro_exits_zero(self):
        """The exact command from the ledger's proof now exits 0 instead of refusing."""
        code, _, err, calls = run(table([PR_212]))
        self.assertEqual(code, 0, "still answering a merged branch with a refusal: %s" % code)
        self.assertIn("already", err.lower())
        self.assertIn(BRANCH, err)
        self.assertIn("212", err)
        self.assertFalse(creates(calls), "it answered 0 and created one anyway: %s" % calls)

    def test_the_number_is_still_what_lands_on_stdout(self):
        """`PR=$(bin/publish-open-pr.py ...)` is how bin/release-cve.sh reads it; the prose is stderr."""
        code, printed, err, _ = run(table([PR_212]))
        self.assertEqual((code, printed.strip()), (0, "212"),
                         "stdout must carry the number alone, the way the open and created paths do")
        self.assertNotIn("publish-open-pr:", printed, "the explanation belongs on stderr")

    def test_the_lookup_it_asks_is_the_one_that_can_see_a_merged_pull_request(self):
        """`state=open` could not answer this at all; the fix starts at the query, not the handling."""
        _, _, _, calls = run(table([PR_212]))
        self.assertIn(("GET", "/repos/%s/%s/pulls?state=all&head=%s:%s"
                       % (OPEN.OWNER, OPEN.REPO, OPEN.OWNER, BRANCH)), calls)
        self.assertIn(("GET", "/repos/%s/%s/git/refs/heads/%s" % (OPEN.OWNER, OPEN.REPO, BRANCH)), calls)


class TheBranchHasToStillHoldTheMergedWork(unittest.TestCase):
    """The scope call: a merged pull request only answers "merged" for the branch that merged."""

    def test_a_branch_moved_since_the_merge_still_gets_its_own_pull_request(self):
        """bin/release-cve.sh reuses `release/cve-<cve>`; the re-release must not be swallowed."""
        code, printed, _, calls = run(table([PR_212], ref=(200, {"object": {"sha": NEW_SHA}})))
        self.assertEqual((code, printed.strip()), (0, "7"))
        self.assertEqual(creates(calls), [("POST", "/repos/%s/%s/pulls" % (OPEN.OWNER, OPEN.REPO))])

    def test_a_branch_still_at_the_merged_commit_answers_merged_without_creating(self):
        """A repository that keeps the branch after merging is answered as one that deletes it is."""
        code, printed, _, calls = run(table([PR_212], ref=(200, {"object": {"sha": MERGED_SHA}})))
        self.assertEqual((code, printed.strip()), (0, "212"))
        self.assertFalse(creates(calls), calls)

    def test_a_ref_lookup_that_cannot_be_answered_invents_no_answer(self):
        """A 502 on the ref is not a merge: fall through to the create, which is what ran before."""
        code, printed, _, calls = run(table([PR_212], ref=(502, "bad gateway")))
        self.assertEqual((code, printed.strip()), (0, "7"), str(calls))
        self.assertEqual(len(creates(calls)), 1)

    def test_a_closed_pull_request_that_never_merged_is_not_called_merged(self):
        """`closed` is not `merged`: that branch was refused, and a re-publish still opens a pull request."""
        closed = dict(PR_212, merged_at=None)
        closed.pop("merged", None)
        code, printed, err, calls = run(table([closed]))
        self.assertEqual((code, printed.strip()), (0, "7"))
        self.assertNotIn("already", err)
        self.assertEqual(len(creates(calls)), 1)

    def test_a_merged_pull_request_on_another_base_is_not_this_publish(self):
        """`--base` defaults to main; a pull request that merged somewhere else says nothing about this."""
        code, printed, _, calls = run(table([dict(PR_212, base={"ref": "next", "sha": "1" * 40})]))
        self.assertEqual((code, printed.strip()), (0, "7"))
        self.assertEqual(len(creates(calls)), 1)


class TheOtherAnswersStillWork(unittest.TestCase):
    """The answers this suite shares with test_publish_open_pr_lookup.py, now through one lookup."""

    def test_an_open_pull_request_is_still_the_first_answer(self):
        """An open pull request wins over a merged one, and nothing is created."""
        open_pr = {"number": 9, "state": "open", "title": TITLE,
                   "head": {"ref": BRANCH, "sha": NEW_SHA}, "base": {"ref": "main", "sha": "1" * 40}}
        code, printed, _, calls = run(table([PR_212, open_pr], ref=None))
        self.assertEqual((code, printed.strip()), (0, "9"))
        self.assertFalse(creates(calls), calls)

    def test_a_branch_with_no_pull_request_at_all_still_opens_one(self):
        """The pre-fix path, unchanged: an empty `state=all` list means this publish has no pull request."""
        code, printed, _, calls = run(table([]))
        self.assertEqual((code, printed.strip()), (0, "7"))
        self.assertEqual(len(creates(calls)), 1)

    def test_a_lookup_that_cannot_be_answered_still_refuses(self):
        """friction item 35's rule survives the wider query: a 502 is not an empty list."""
        code, printed, _, calls = run({LOOKUP: (502, "bad gateway")})
        self.assertIsInstance(code, str)
        self.assertIn("could not look", str(code))
        self.assertFalse(creates(calls), calls)

    def test_a_two_hundred_whose_body_is_not_a_list_is_not_an_empty_list(self):
        """A body the script cannot read used to crash on `existing[0]`; now it refuses like a 502 does.

        The fake GitHub can answer a list endpoint with an object, and the pre-fix code treated any
        truthy body as "there is a pull request" - `existing[0]` on a dict raises TypeError, and a
        future refactor that coerces the body to a list would open a duplicate pull request instead.
        """
        code, _, _, calls = run({("GET", "/pulls?state=all"): (200, {"message": "not a list"})})
        self.assertIsInstance(code, str)
        self.assertIn("not a list", str(code))
        self.assertFalse(creates(calls), calls)


if __name__ == "__main__":
    unittest.main()
