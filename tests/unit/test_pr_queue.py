"""Who may enter the unattended review queue, and in which mode."""

import contextlib
import importlib.util
import io
import json
import os
import pathlib
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "queue", pathlib.Path(__file__).resolve().parent.parent.parent / "bin" / "prs-needing-review.py")
QUEUE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(QUEUE)


def pull(fork=None, author=None, branch="release/x", title="signatures: x", sha="0" * 40, number=None):
    """A pull request shaped like the API's, with the fields classify() and main() each read."""
    result = {"head": {"ref": branch, "sha": sha, "repo": {"full_name": fork or QUEUE.REPO}},
              "user": {"login": author or QUEUE.BOT}, "title": title}
    if number is not None:
        result["number"] = number
    return result


def state(gate="success", verdict=None, finished=None):
    """A check-run map, as checks() returns it."""
    return {"gate": (gate, None), "agent-review": (verdict, finished)}


def minutes_ago(minutes):
    """A check-run completion stamp, as the API formats it."""
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()


class Queue(unittest.TestCase):
    """Provenance cannot be typed: the head repository and the author decide."""

    def test_a_fork_is_refused(self):
        """A branch name proves nothing; an external head never reaches the review session."""
        ok, why = QUEUE.classify(pull(fork="someone/fleet-filter"), state())
        self.assertFalse(ok)
        self.assertIn("fork", why)

    def test_a_human_author_is_refused(self):
        """Only the release App opens work this queue may touch."""
        ok, _ = QUEUE.classify(pull(author="a-person"), state())
        self.assertFalse(ok)

    def test_a_gate_that_failed_is_work_and_not_a_refusal(self):
        """Friction-236: #209 spent seven hours at gate=failure and the queue named nothing.

        The rule was "a red tree is not worth reviewing". For a release pull request that made a red
        gate ownerless: the repair is stage 3 of a review session (fix in the private tree,
        `bin/publish-public.sh --branch <head branch>`, `bin/publish-review.py --head <packet sha>`),
        and stage 3 only runs on a pull request this queue is willing to name. The two paths that could
        move it without a review are closed too - `bin/publish-if-drift.sh` refuses to publish while a
        `release/cve-*` pull request is open, and `bin/close-published-releases.py` waits
        `FLEET_FILTER_RELEASE_STALE_HOURS=24` - so the goal `pr-verdicts` stayed violated for seven
        hours on a head whose fix already existed in private.
        """
        self.assertEqual(QUEUE.classify(pull(), state(gate="failure")), (True, "gate"))

    def test_a_pass_on_a_red_gate_is_offered_as_gate_work_not_as_a_merge(self):
        """A pass cannot merge while its gate is red, so `merge` would only end the tick in a refusal.

        `bin/publish-review.py --merge-only` exits on `cannot merge: agent-review=success,
        gate=failure`, so the mode this returns decides whether the lane republishes the branch or
        dies on a merge that can never land.
        """
        self.assertEqual(QUEUE.classify(pull(), state(gate="failure", verdict="success")),
                         (True, "gate"))

    def test_a_gate_that_has_not_concluded_is_waited_on(self):
        """The half of the old rule that stays: no conclusion is not the same as a failed one.

        Queued, running, or absent - there is nothing to read yet, and a verdict on a tree CI has not
        finished checking is a guess. `bin/publish-review.py` answers the same way (exit 4, `not
        mergeable yet`) instead of merging an unfinished check.
        """
        ok, why = QUEUE.classify(pull(), state(gate=None))
        self.assertFalse(ok)
        self.assertIn("missing", why)

    def test_a_misnamed_branch_is_refused(self):
        """An App-authored branch that is neither `release/*` nor `signatures:` is not release work.

        The dependabot-shaped branch here is paired with the App author on purpose: a pull request
        actually authored by dependabot is covered in DependabotBumps below, and it is not refused.
        """
        self.assertFalse(QUEUE.classify(pull(branch="dependabot/x", title="chore(deps): x"), state())[0])

    def test_a_fresh_pull_request_needs_a_review(self):
        """A pull request with no agent-review check is selected in review mode."""
        self.assertEqual(QUEUE.classify(pull(), state()), (True, "review"))

    def test_a_pass_without_a_merge_is_finished_not_reviewed(self):
        """A posted pass whose merge failed is stranded otherwise - nothing else looks at it."""
        self.assertEqual(QUEUE.classify(pull(), state(verdict="success")), (True, "merge"))

    def test_a_failure_backs_off_instead_of_re_reviewing_every_tick(self):
        """A ten-minute timer must not spend an agent session on the same FAIL each tick."""
        self.assertTrue(QUEUE.recent_failure(("failure", minutes_ago(5)), 30))
        self.assertFalse(QUEUE.recent_failure(("failure", minutes_ago(90)), 30))
        self.assertFalse(QUEUE.recent_failure(("success", minutes_ago(5)), 30))


class DependabotBumps(unittest.TestCase):
    """A version bump is mechanical: the deterministic check decides it, not a session."""

    def test_a_dependabot_bump_is_checked_by_machine(self):
        """No verdict yet on a dependabot/* branch means mode `machine`, not mode `review`."""
        bump = pull(author="dependabot[bot]", branch="dependabot/pip/pyjwt-2.15.0",
                    title="chore(deps): bump pyjwt from 2.10.1 to 2.15.0")
        self.assertEqual(QUEUE.classify(bump, state()), (True, "machine"))

    def test_a_dependabot_bump_with_a_pass_is_merged(self):
        """The verdict exists already, so finishing it needs no second check."""
        bump = pull(author="dependabot[bot]", branch="dependabot/pip/pyjwt-2.15.0",
                    title="chore(deps): bump pyjwt from 2.10.1 to 2.15.0")
        self.assertEqual(QUEUE.classify(bump, state(verdict="success")), (True, "merge"))

    def test_a_refused_dependabot_bump_is_not_re_selected_for_ever(self):
        """A FAIL from the machine check is an answer about this head, not a reason to loop.

        PR #146, refused for a non-pin diff, was re-selected every 30 minutes through the backoff and
        - lowest number in the queue - kept the release pull request behind it (#151) waiting all
        evening on 2026-12-16. A new head from dependabot has no verdict and is checked again.
        """
        bump = pull(author="dependabot[bot]", branch="dependabot/cargo/gateway/rust-minor",
                    title="chore(deps): bump the rust-minor group")
        eligible, why = QUEUE.classify(bump, state(verdict="failure", finished=minutes_ago(90)))
        self.assertFalse(eligible)
        self.assertIn("refused this bump", why)

    def test_a_dependabot_bump_needs_a_green_gate_too(self):
        """A red tree is not merged by a green pin check either."""
        bump = pull(author="dependabot[bot]", branch="dependabot/pip/pyjwt-2.15.0",
                    title="chore(deps): bump pyjwt from 2.10.1 to 2.15.0")
        self.assertFalse(QUEUE.classify(bump, state(gate="failure"))[0])

    def test_an_author_named_dependabot_on_another_branch_is_refused(self):
        """The branch has to be dependabot's own, so the author claim cannot be typed by hand."""
        odd = pull(author="dependabot[bot]", branch="feature/x", title="chore(deps): x")
        ok, why = QUEUE.classify(odd, state())
        self.assertFalse(ok)
        self.assertIn("dependabot branch", why)


class Selection(unittest.TestCase):
    """The queue names one pull request, and the failure timer must not name the same one forever."""

    def setUp(self):
        """Pin the state directory so a live claim on this host cannot answer the test (friction-237).

        main() asks claim() about every candidate, and claim() reads FLEET_FILTER_STATE from the
        environment (default /var/lib/fleet-filter). With it unset, the test suite asked the live
        queue whether the work-in-progress pull request was claimed - and on the host running a
        session, it always was: the timed-out session's claim of PR 209 answered (1, "") to the
        test that pins the queue answering `209 gate`, while CI (no claims) passed it. Only the
        published-leftover test isolated the directory; every other Selection test inherits one now.
        """
        state_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, state_dir, ignore_errors=True)
        patcher = mock.patch.dict(os.environ, {"FLEET_FILTER_STATE": state_dir})
        patcher.start()
        self.addCleanup(patcher.stop)

    def _select(self, pulls, states):
        """What the queue prints and returns, with the three API calls replaced by given answers."""
        with mock.patch.object(QUEUE, "token", return_value="t"), \
                mock.patch.object(QUEUE, "get_all_pages", return_value=pulls), \
                mock.patch.object(QUEUE, "checks", side_effect=lambda sha, value: states[sha]):
            captured = io.StringIO()
            with contextlib.redirect_stdout(captured):
                code = QUEUE.main([])
        return code, captured.getvalue().strip()

    def test_a_refused_bump_does_not_starve_the_prs_behind_it(self):
        """A bump refused five minutes ago is skipped, so the next pull request still gets worked."""
        refused = pull(number=21, author="dependabot[bot]", branch="dependabot/pip/pyjwt-2.15.0",
                       title="chore(deps): x", sha="sha-21")
        waiting = pull(number=22, branch="release/y", sha="sha-22")
        states = {"sha-21": state(verdict="failure", finished=minutes_ago(5)), "sha-22": state()}
        self.assertEqual(self._select([waiting, refused], states), (0, "22 review"))

    def test_a_refused_bump_is_not_re_posted_on_the_next_tick(self):
        """With nothing but the refused bump open, the queue is empty until the backoff expires."""
        refused = pull(number=21, author="dependabot[bot]", branch="dependabot/pip/pyjwt-2.15.0",
                       title="chore(deps): x", sha="sha-21")
        states = {"sha-21": state(verdict="failure", finished=minutes_ago(5))}
        self.assertEqual(self._select([refused], states), (1, ""))

    def test_a_refused_release_pr_still_backs_off(self):
        """The timer applies to every mode that would redo work, not only to the one it started with."""
        failed = pull(number=20, branch="release/z", sha="sha-20")
        states = {"sha-20": state(verdict="failure", finished=minutes_ago(5))}
        self.assertEqual(self._select([failed], states), (1, ""))

    def test_a_bump_awaiting_a_verdict_is_selected_in_machine_mode(self):
        """main() prints the mode classify() chose, so a fresh bump reaches the check."""
        bump = pull(number=21, author="dependabot[bot]", branch="dependabot/pip/pyjwt-2.15.0",
                    title="chore(deps): x", sha="sha-21")
        self.assertEqual(self._select([bump], {"sha-21": state()}), (0, "21 machine"))

    def test_a_published_release_pr_is_not_reviewed_again(self):
        """#169 on 2026-12-21: a leftover whose record reads published is skipped, not re-reviewed."""
        leftover = pull(number=31, branch="release/cve-2026-151056",
                        title="signatures: CVE-2026-151056", sha="sha-31")
        fresh = pull(number=32, branch="release/cve-2026-151057",
                     title="signatures: CVE-2026-151057", sha="sha-32")
        with tempfile.TemporaryDirectory() as state_dir:
            os.makedirs(os.path.join(state_dir, "lifecycle"))
            with open(os.path.join(state_dir, "lifecycle", "CVE-2026-151056.json"), "w") as handle:
                json.dump({"state": "published"}, handle)
            with mock.patch.dict(os.environ, {"FLEET_FILTER_STATE": state_dir}):
                code, out = self._select([leftover, fresh],
                                         {"sha-31": state(), "sha-32": state()})
        self.assertEqual((code, out), (0, "32 review"))

    def test_a_red_gate_release_pr_is_the_one_the_queue_names(self):
        """The #209 case end to end: the queue answers `209 gate` instead of exiting 1 on nothing.

        The ledger's repro for friction-236 was `bin/prs-needing-review.py` - exit 1, no output - while
        #209 sat open with a red gate. The queue's answer is what triggers stage 3, so an empty answer
        is the defect, not a detail of the report.
        """
        red = pull(number=209, branch="release/cve-2026-155980",
                   title="signatures: CVE-2026-155980", sha="sha-209")
        self.assertEqual(self._select([red], {"sha-209": state(gate="failure")}), (0, "209 gate"))

    def test_a_red_gate_backs_off_the_way_a_review_does(self):
        """A red gate the lane cannot fix must not buy a fresh session on every tick.

        `gate` is not exempt the way `merge` is: merging is free, a session is not. The failure timer
        already covers a head whose session just failed, so the cheapest repair - post the verdict the
        session wrote, then re-cut or republish - is what stops the loop spinning.
        """
        red = pull(number=209, branch="release/cve-2026-155980",
                   title="signatures: CVE-2026-155980", sha="sha-209")
        states = {"sha-209": state(gate="failure", verdict="failure", finished=minutes_ago(5))}
        self.assertEqual(self._select([red], states), (1, ""))

    def test_a_pass_waiting_only_on_a_merge_is_never_backed_off(self):
        """Finishing a merge is not a redo, so a fresh pass is picked seconds after it posted."""
        waiting = pull(number=22, branch="release/y", sha="sha-22")
        states = {"sha-22": state(verdict="success", finished=minutes_ago(0))}
        self.assertEqual(self._select([waiting], states), (0, "22 merge"))


if __name__ == "__main__":
    unittest.main()
