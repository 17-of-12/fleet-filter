"""Which check run is "the verdict" when a check has been re-triggered.

Measured defect: `checks()` ranked the runs of one name by `completed_at`, which is null while a run
is in progress. A re-triggered `agent-review` therefore sorted *behind* the run it replaced, so the
queue read the previous verdict: a new run that was going to fail read as the previous success, and a
pull request whose verdict is being re-decided was selected in mode `merge` - finished on a pass that
no longer stands. `started_at` is the field that orders a run the moment it is queued, and a run with
no completion is the newest fact about the check, not the oldest.
"""

import importlib.util
import pathlib
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "queue_rank", pathlib.Path(__file__).resolve().parent.parent.parent / "bin" / "prs-needing-review.py")
QUEUE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(QUEUE)

OLD_SHA = "a" * 40


def run(name, status, conclusion=None, started=None, completed=None):
    """One check run as the API shapes it: a null `completed_at` is what an unfinished run looks like."""
    return {"name": name, "status": status, "conclusion": conclusion,
            "started_at": started, "completed_at": completed}


def checks_for(runs):
    """`checks()` over a canned payload, with the token and the HTTP read replaced."""
    with mock.patch.object(QUEUE, "token", return_value="t"), \
            mock.patch.object(QUEUE, "get", return_value={"check_runs": runs}):
        return QUEUE.checks(OLD_SHA, "t")


class AnInProgressRunIsTheNewestRun(unittest.TestCase):
    """The live run decides the conclusion, and "no conclusion yet" is that conclusion."""

    def test_a_retriggered_check_is_not_read_as_the_verdict_before_it(self):
        """The re-trigger came later and has no completion yet, so it is the run that counts."""
        state = checks_for([
            run("gate", "completed", "success", "2026-12-08T10:00:00Z", "2026-12-08T10:02:00Z"),
            run("agent-review", "completed", "success", "2026-12-08T10:00:00Z",
                "2026-12-08T10:05:00Z"),
            run("agent-review", "in_progress", None, "2026-12-08T10:06:00Z", None),
        ])
        self.assertEqual(state["agent-review"], (None, None),
                         "a run in progress read as the verdict it replaced")
        self.assertEqual(state["gate"], ("success", "2026-12-08T10:02:00Z"),
                         "the untouched check must still answer with its own conclusion")

    def test_the_order_the_api_returns_the_runs_in_does_not_matter(self):
        """The old rule compared completion stamps; a live run has none, so position had to save it."""
        live = run("agent-review", "in_progress", None, "2026-12-08T10:06:00Z", None)
        done = run("agent-review", "completed", "failure", "2026-12-08T10:00:00Z",
                   "2026-12-08T10:05:00Z")
        for runs in ([done, live], [live, done]):
            with self.subTest(first=runs[0]["status"]):
                self.assertEqual(checks_for(runs)["agent-review"], (None, None))

    def test_two_finished_runs_are_still_ordered_by_their_own_history(self):
        """With nothing live, the later start wins - the rule this replaced, kept for the finished case."""
        state = checks_for([
            run("gate", "completed", "failure", "2026-12-08T10:09:00Z", "2026-12-08T10:12:00Z"),
            run("gate", "completed", "success", "2026-12-08T10:00:00Z", "2026-12-08T10:02:00Z"),
        ])
        self.assertEqual(state["gate"], ("failure", "2026-12-08T10:12:00Z"))

    def test_a_queued_run_outranks_a_concluded_one_too(self):
        """A check the API has queued but not started has no completion either, and is still newest."""
        state = checks_for([
            run("agent-review", "completed", "success", "2026-12-08T10:00:00Z",
                "2026-12-08T10:05:00Z"),
            run("agent-review", "queued", None, "2026-12-08T10:20:00Z", None),
        ])
        self.assertEqual(state["agent-review"], (None, None))

    def test_a_verdict_that_is_being_re_decided_is_not_a_merge(self):
        """The mode the queue chooses is what the stale pass costs: it must not say `merge`."""
        pull = {"head": {"ref": "release/x", "sha": OLD_SHA, "repo": {"full_name": QUEUE.REPO}},
                "user": {"login": QUEUE.BOT}, "title": "signatures: x"}
        state = checks_for([
            run("gate", "completed", "success", "2026-12-08T10:00:00Z", "2026-12-08T10:02:00Z"),
            run("agent-review", "completed", "success", "2026-12-08T10:00:00Z",
                "2026-12-08T10:05:00Z"),
            run("agent-review", "in_progress", None, "2026-12-08T10:06:00Z", None),
        ])
        self.assertEqual(QUEUE.classify(pull, state), (True, "review"))


if __name__ == "__main__":
    unittest.main()
