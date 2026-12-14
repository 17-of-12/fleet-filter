"""Did the review session leave a verdict? The check that used to be unable to say no.

Measured defect: the worker's post-session block ran the selector WITHOUT `--claim` and read "this pull
request is not in the output" as "it has a verdict". The selector's `claim()` returns False for a file
that is fresh and not yours - and the file it was looking at was this worker's own claim, written
minutes earlier and released by the EXIT trap only after that line. So the pull request was skipped as
claimed, `STILL_PR` was empty or another pull request's number, and the documented alarm "the session
posted no verdict" was unreachable: it fired for no session at all, including one that wrote nothing,
and the selector's own exit 2 (could not look) was swallowed by `|| true` into the same silence.

The check now asks the pull request itself - `prs-needing-review.py --verdict-of N`, the same
`agent-review` check-run read `classify()` makes - and a session that exits 0 having written nothing
exits this unit non-zero. Both halves are pinned here: the answer the lookup gives, and what the
worker does with it, the second one by running the shipped worker against stubs.
"""

import contextlib
import importlib.util
import io
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SPEC = importlib.util.spec_from_file_location(
    "selector_verdict", os.path.join(ROOT, "bin", "prs-needing-review.py"))
SELECTOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SELECTOR)

HEAD = "c" * 40


def run(name, conclusion=None, started="2026-12-08T10:00:00Z", completed="2026-12-08T10:05:00Z"):
    """One check run as the API shapes it."""
    return {"name": name, "status": "completed" if conclusion else "in_progress",
            "conclusion": conclusion, "started_at": started, "completed_at": completed}


class TheVerdictLookup(unittest.TestCase):
    """Three answers, and only the first of them is a success."""

    def _ask(self, pull, runs, broken=None, commits=None):
        """`--verdict-of 22` with the token and the reads replaced; returns (exit code, stdout, paths).

        `runs` answers the head commit's check runs. `commits` is the pull request's commit list, which
        the mode walks only when the head carries no verdict; it defaults to the head alone.
        """
        asked = []
        listed = commits if commits is not None else [{"sha": (pull.get("head") or {}).get("sha", "")}]

        def fake_get(path, value):
            """Route the reads the mode makes and record every path it was asked for."""
            asked.append(path)
            if broken is not None and path.startswith(broken):
                raise RuntimeError("502 from the API")
            if path.startswith("/pulls/") and "/commits" in path:
                return listed
            if path.startswith("/pulls/"):
                return pull
            if path.startswith("/commits/"):
                # `runs` is either the head's check-run list, or a map of commit sha to the payload the
                # API answers for it - the shape a pinned verdict needs two commits to express.
                if isinstance(runs, dict):
                    for sha, payload in runs.items():
                        if path.startswith("/commits/%s" % sha):
                            return payload
                    return {"check_runs": []}
                return {"check_runs": runs or []}
            raise AssertionError("unexpected read: " + path)

        with mock.patch.object(SELECTOR, "token", return_value="t"), \
                mock.patch.object(SELECTOR, "get", fake_get):
            captured = io.StringIO()
            with contextlib.redirect_stdout(captured):
                code = SELECTOR.main(["--verdict-of", "22"])
        return code, captured.getvalue().strip(), asked

    def test_a_posted_pass_is_read_as_the_verdict_it_is(self):
        """A session that finished its job answers 0 and names the conclusion."""
        code, printed, _ = self._ask({"head": {"sha": HEAD}}, [run("agent-review", "success")])
        self.assertEqual((code, printed), (0, "success"))

    def test_a_posted_failure_is_a_verdict_too(self):
        """A FAIL is a decision the session made; "wrote nothing" is not the same as "failed it"."""
        code, printed, _ = self._ask({"head": {"sha": HEAD}}, [run("agent-review", "failure")])
        self.assertEqual((code, printed), (0, "failure"))

    def test_a_session_that_wrote_nothing_has_no_verdict(self):
        """The pull request the alarm exists for: open, worked, and no check run was ever posted."""
        code, _, _ = self._ask({"head": {"sha": HEAD}}, [run("gate", "success")])
        self.assertEqual(code, 1)

    def test_a_verdict_still_being_posted_is_not_a_verdict(self):
        """An in-progress run has no conclusion, and the queue's ranking says so here as well."""
        code, _, _ = self._ask({"head": {"sha": HEAD}},
                               [run("agent-review", "success"),
                                run("agent-review", None, "2026-12-08T11:00:00Z", None)])
        self.assertEqual(code, 1)

    def test_a_read_that_cannot_be_answered_is_cannot_look(self):
        """Exit 2, not 1 and not 0: "the API said nothing" is not "the session wrote nothing"."""
        self.assertEqual(self._ask({"head": {"sha": HEAD}}, [], broken="/pulls/")[0], 2)
        self.assertEqual(self._ask({"head": {"sha": HEAD}}, [], broken="/commits/")[0], 2)

    def test_a_pull_request_with_no_head_commit_is_cannot_look(self):
        """A pull request the API answered with no head is a broken read, not an empty verdict."""
        self.assertEqual(self._ask({"head": {}}, [])[0], 2)

    def test_the_whole_queue_is_not_asked_for_one_answer(self):
        """The defect's shape: reading the queue for one pull request is what let a claim mask it."""
        _, _, asked = self._ask({"head": {"sha": HEAD}}, [run("agent-review", "success")])
        self.assertEqual(asked, ["/pulls/22", "/commits/%s/check-runs" % HEAD])

    def test_a_verdict_pinned_to_an_earlier_commit_is_still_the_verdict(self):
        """A fix pushed during the review moves the head; the verdict stays on the commit it read.

        `publish-review.py --head` pins a verdict to the commit the review read, and the review prompt
        tells the session to use it, so the branch tip can be clean while the pull request carries its
        verdict. Reading the tip alone would fail a release that finished - the alarm has to be about
        a session that wrote nothing, not about where the verdict was pinned.
        """
        earlier = "e" * 40
        runs = {HEAD: {"check_runs": []}, earlier: {"check_runs": [run("agent-review", "success")]}}
        code, printed, asked = self._ask({"head": {"sha": HEAD}}, runs,
                                         commits=[{"sha": earlier}, {"sha": HEAD}])
        self.assertEqual((code, printed), (0, "success"))
        self.assertIn("/pulls/22/commits?per_page=100", asked)
        self.assertIn("/commits/%s/check-runs" % earlier, asked)

    def test_the_walk_stops_at_the_pull_requests_own_commits(self):
        """The walk stops at the pull request's own commits, so a merged fix on a later branch is not
        mistaken for a verdict this session posted."""
        outside = "f" * 40
        runs = {HEAD: {"check_runs": []}, outside: {"check_runs": [run("agent-review", "failure")]}}
        code, _, asked = self._ask({"head": {"sha": HEAD}}, runs,
                                   commits=[{"sha": HEAD}])
        self.assertEqual(code, 1)
        self.assertNotIn("/commits/%s/check-runs" % outside, asked)


class TheWorkerFailsLoudly(unittest.TestCase):
    """The shipped worker, run to the post-session check, with the session and its tools stubbed.

    Everything the worker touches before that check is a stub in a scratch checkout - the preconditions
    checker, the selector, the preflight, the budget, the watchdog, the agent binary - so the only real
    code under test is `bin/pr-review-worker.sh` itself and the exit status it returns. Nothing here
    reaches the network: the stub selector answers from an environment variable.
    """

    STUBS = {
        "lane-preconditions.py": "#!/usr/bin/env python3\n"
                                 "\"\"\"The scratch precondition checker: nothing blocks.\"\"\"\n"
                                 "raise SystemExit(0)\n",
        "budget.py": "#!/usr/bin/env python3\n"
                     "\"\"\"The scratch budget: every check is inside it.\"\"\"\n"
                     "raise SystemExit(0)\n",
    }
    SHELL_STUBS = {
        "pi-preflight.sh": "#!/bin/bash\nexit 0\n",
        "stall-watch.sh": "#!/bin/bash\nexit 0\n",
        "push-private.sh": "#!/bin/bash\nexit 0\n",
    }
    SELECTOR_STUB = """#!/usr/bin/env python3
\"\"\"The scratch selector: it claims one pull request and answers the verdict from the environment.\"\"\"

import os
import sys

if "--claim" in sys.argv:
    print("22 review")
    raise SystemExit(0)
print(os.environ.get("STUB_VERDICT_TEXT", ""))
raise SystemExit(int(os.environ.get("STUB_VERDICT_EXIT", "1")))
"""

    def scratch(self):
        """A scratch checkout holding the real worker and stubs for everything around it."""
        base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(ROOT, "tmp")
        os.makedirs(base, exist_ok=True)
        home = tempfile.mkdtemp(dir=base)
        self.addCleanup(shutil.rmtree, home, True)
        repo = os.path.join(home, "repo")
        os.makedirs(os.path.join(repo, "bin"))
        shutil.copy(os.path.join(ROOT, "bin", "pr-review-worker.sh"), repo + "/bin")
        # The worker sources the one repo_python resolver, from $REPO/bin when it is there.
        shutil.copy(os.path.join(ROOT, "bin", "repo-python.sh"), repo + "/bin")
        for name, body in list(self.STUBS.items()) + list(self.SHELL_STUBS.items()):
            path = os.path.join(repo, "bin", name)
            with open(path, "w") as handle:
                handle.write(body)
            os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        selector = os.path.join(repo, "bin", "prs-needing-review.py")
        with open(selector, "w") as handle:
            handle.write(self.SELECTOR_STUB)
        agent = os.path.join(home, "pi-that-writes-nothing")
        with open(agent, "w") as handle:
            handle.write("#!/bin/bash\n# A session that exits 0 and writes nothing at all.\nexit 0\n")
        os.chmod(agent, 0o755)
        return home, repo, agent

    def run_worker(self, verdict_exit, verdict_text=""):
        """Run the worker once; return its exit status and stderr."""
        home, repo, agent = self.scratch()
        env = dict(os.environ, FLEET_FILTER_REPO=repo, FLEET_FILTER_STATE=os.path.join(home, "state"),
                   FLEET_FILTER_PR_LOCK=os.path.join(home, "pr-review.lock"),
                   FLEET_FILTER_LOG_DIR=os.path.join(home, "logs"),
                   PI_BIN=agent, PR_REVIEW_TIMEOUT="60", PR_REVIEW_STALL_MINUTES="5",
                   STUB_VERDICT_EXIT=str(verdict_exit), STUB_VERDICT_TEXT=verdict_text)
        done = subprocess.run(["bash", os.path.join(repo, "bin", "pr-review-worker.sh")], env=env,
                              capture_output=True, text=True, timeout=180)
        return done.returncode, done.stderr

    def test_a_session_that_writes_nothing_fails_the_unit(self):
        """The whole point of the check: exit 0 from the session is not a verdict."""
        code, stderr = self.run_worker(1)
        self.assertNotEqual(code, 0, stderr)
        self.assertEqual(code, 1, stderr)
        self.assertIn("posted no agent-review verdict", stderr)

    def test_a_verdict_that_cannot_be_read_is_not_reported_as_success(self):
        """Cannot-look is its own status: the unit fails, and the reason is on the record."""
        code, stderr = self.run_worker(2)
        self.assertNotEqual(code, 0, stderr)
        self.assertEqual(code, 2, stderr)
        self.assertIn("cannot look", stderr)

    def test_a_session_that_posted_its_verdict_still_closes(self):
        """The control: with a verdict on the pull request the same run exits 0."""
        code, stderr = self.run_worker(0, "success")
        self.assertEqual(code, 0, stderr)
        self.assertIn("has an agent-review verdict: success", stderr)


if __name__ == "__main__":
    unittest.main()
