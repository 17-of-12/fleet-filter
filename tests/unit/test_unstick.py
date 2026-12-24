"""The unstick driver: one stalled goal, one bounded session, verification by the pinned predicate.

These cases pin the contract from the architect's plan: selection respects grace/backoff/attempts; the
success verdict comes from the pinned predicate bytes, never from the session's report; a session that
edits the live predicate is a failed `predicate-changed` attempt; budget and shared-session locks stop
launches with their own exit codes; and a goal that still fails three times is recorded stuck and not
launched a fourth time.
"""

import fcntl
import importlib.util
import json
import os
import shutil
import stat
import tempfile
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GOALS_PATH = os.path.join(REPO, "bin", "goals.py")
UNSTICK_PATH = os.path.join(REPO, "bin", "unstick.py")
PIN_FILES = ("goals.py", "ops-watch.py", "leases.py", "journal.py", "loop-units.py",
             "lane-registry.py", "loop-state.py", "queue-item.py", "budget.py")


def load_module(name, path):
    """Load one bin module from an explicit path without touching its sys.modules entry."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_executable(path, body):
    """Write an executable fake script at path and return path."""
    with open(path, "w") as handle:
        handle.write(body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class UnstickCase(unittest.TestCase):
    """A scratch repo (the pinned closure copied) and scratch state for one driver run."""

    def setUp(self):
        """Create the scratch tree, copy the predicate closure and load the modules."""
        self.tmp = tempfile.mkdtemp(prefix="unstick-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo = os.path.join(self.tmp, "repo")
        self.state = os.path.join(self.tmp, "state")
        os.makedirs(os.path.join(self.repo, "bin"))
        os.makedirs(self.state)
        for name in PIN_FILES:
            shutil.copy2(os.path.join(REPO, "bin", name), os.path.join(self.repo, "bin", name))
        self.goals = load_module("unstick_test_goals", os.path.join(self.repo, "bin", "goals.py"))
        self.unstick = load_module("unstick_under_test", UNSTICK_PATH)
        # Only queue-moving runs in these fixtures: the other eight goals would reach GitHub and systemd.
        self.goals.GOALS = tuple(spec for spec in self.goals.GOALS if spec["name"] == "queue-moving")
        self.unstick.goals_module = lambda repo: self.goals

    def make_stale_queue_item(self, cve="CVE-2026-0001"):
        """Create one queued work item whose mtime is older than the queue staleness threshold."""
        queue = os.path.join(self.state, "workqueue")
        os.makedirs(queue, exist_ok=True)
        item = os.path.join(queue, cve + ".json")
        with open(item, "w") as handle:
            json.dump({"cve": cve}, handle)
        old = self.goals.time.time() - self.goals.QUEUE_STALE_SECONDS - 3600
        os.utime(item, (old, old))
        return item

    def seed_episode(self, age_seconds, attempts=0):
        """Write a queue-moving episode violated `age_seconds` ago, as a previous check would."""
        started = self.goals.time.time() - age_seconds
        self.goals.update_episodes({"queue-moving": self.goals._bad("queued item has not moved")},
                                   state=self.state, now=started)
        episode = self.goals.load_episode(self.state, "queue-moving")
        episode["attempts"] = attempts
        self.goals.save_episode(self.state, "queue-moving", episode)

    def journal_rows(self):
        """The dispatch rows in the scratch state's journal, read through the copied module."""
        journal = load_module("unstick_test_journal", os.path.join(self.repo, "bin", "journal.py"))
        return journal.rows("dispatch", state=self.state)

    def fake_pi(self, body):
        """Write an executable fake pi script in the scratch repo and return its path."""
        return write_executable(os.path.join(self.tmp, "fake-pi"), body)


class PinningAndPrompt(UnstickCase):
    """The pin directory and the prompt a repair session reads."""

    def test_pin_copies_the_closure_and_resolves_helpers_from_the_pin(self):
        """A pinned goals.py loads its helpers from its own pinned directory, not the checkout."""
        pin_dir = self.unstick.pin_predicate(self.repo, self.state, "queue-moving", 1)
        for name in PIN_FILES:
            self.assertTrue(os.path.exists(os.path.join(pin_dir, name)), name)
        pinned = load_module("unstick_test_pinned_goals", os.path.join(pin_dir, "goals.py"))
        leases = pinned._helper("leases")
        self.assertTrue(os.path.realpath(leases.__file__).startswith(os.path.realpath(pin_dir)))

    def test_prompt_carries_the_symptom_the_rule_and_the_exact_success_condition(self):
        """The session is told the symptom, the no-human rule, the pinned condition and the rules."""
        episode = {"first_violated_at": "2026-12-23T00:00:00Z", "evidence": "queued item idle 7.0h",
                   "attempts": 1}
        prompt = self.unstick.build_prompt(
            "queue-moving", episode, 2, "/state/unstick/queue-moving-2/pin/bin", self.repo,
            self.state, ["/state/goals/queue-moving.json"], ["2026-12-23T01:00:00Z #1 failed: wall"])
        self.assertIn("queue-moving", prompt)
        self.assertIn("queued item idle 7.0h", prompt)
        self.assertIn("attempt:         2 of 3", prompt)
        self.assertIn("There is no such thing as a pre-existing issue", prompt)
        self.assertIn("goals.py check --goal queue-moving", prompt)
        self.assertIn("pinned copy of the predicate", prompt)
        self.assertIn("Do not weaken a gate, a test or a predicate", prompt)
        self.assertIn("worktree-lock.sh", prompt)
        self.assertIn("#1 failed: wall", prompt)

    def test_dry_run_prints_the_prompt_and_spawns_nothing(self):
        """--dry-run selects the goal, prints prompt and pin, and never runs pi."""
        self.make_stale_queue_item()
        self.seed_episode(age_seconds=8 * 3600)
        marker = os.path.join(self.tmp, "spawned")
        pi = self.fake_pi("#!/bin/sh\ntouch %s\n" % marker)
        with mock.patch.dict(os.environ, {"PI_BIN": pi}), \
                mock.patch("sys.stdout"):
            code = self.unstick.main(["--dry-run", "--repo", self.repo, "--state", self.state])
        self.assertEqual(0, code)
        self.assertFalse(os.path.exists(marker))


class BoundsAndLocks(UnstickCase):
    """Budget, shared-session lock and missing runtime all stop a launch with their own code."""

    def test_budget_spent_returns_three_without_spawning(self):
        """A spent daily unstick budget refuses the launch with the blocked exit code."""
        self.make_stale_queue_item()
        self.seed_episode(age_seconds=8 * 3600)
        day = self.goals.time.strftime("%Y-%m-%d", self.goals.time.gmtime())
        os.makedirs(os.path.join(self.state, "budget"), exist_ok=True)
        with open(os.path.join(self.state, "budget", "%s-unstick.json" % day), "w") as handle:
            json.dump({"spent": 6, "ceiling": 6}, handle)
        marker = os.path.join(self.tmp, "spawned")
        pi = self.fake_pi("#!/bin/sh\ntouch %s\n" % marker)
        with mock.patch.dict(os.environ, {"PI_BIN": pi}):
            code = self.unstick.main(["--repo", self.repo, "--state", self.state])
        self.assertEqual(3, code)
        self.assertFalse(os.path.exists(marker))

    def test_unreadable_budget_returns_cannot_look(self):
        """A corrupt counter is cannot-look (2), never a free budget."""
        self.make_stale_queue_item()
        self.seed_episode(age_seconds=8 * 3600)
        day = self.goals.time.strftime("%Y-%m-%d", self.goals.time.gmtime())
        os.makedirs(os.path.join(self.state, "budget"), exist_ok=True)
        with open(os.path.join(self.state, "budget", "%s-unstick.json" % day), "w") as handle:
            handle.write("not json")
        pi = self.fake_pi("#!/bin/sh\nexit 0\n")
        with mock.patch.dict(os.environ, {"PI_BIN": pi}):
            code = self.unstick.main(["--repo", self.repo, "--state", self.state])
        self.assertEqual(2, code)

    def test_shared_session_lock_busy_returns_75(self):
        """The friction/unstick shared-session flock is a defer (75), not a failed attempt."""
        self.make_stale_queue_item()
        self.seed_episode(age_seconds=8 * 3600)
        handle = open(os.path.join(self.state, "shared-session.lock"), "a+")
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            pi = self.fake_pi("#!/bin/sh\nexit 0\n")
            with mock.patch.dict(os.environ, {"PI_BIN": pi}):
                code = self.unstick.main(["--repo", self.repo, "--state", self.state])
        finally:
            handle.close()
        self.assertEqual(75, code)

    def test_missing_pi_binary_is_cannot_look(self):
        """Without a pi binary the driver cannot look and says so instead of claiming success."""
        self.make_stale_queue_item()
        self.seed_episode(age_seconds=8 * 3600)
        with mock.patch.dict(os.environ, {"PI_BIN": "", "PI_HOME": self.tmp}), \
                mock.patch.object(self.unstick.shutil, "which", return_value=None):
            code = self.unstick.main(["--repo", self.repo, "--state", self.state])
        self.assertEqual(2, code)


class SessionCycle(UnstickCase):
    """End-to-end driver runs against a fake pi and the real pinned goals predicate."""

    def test_a_session_that_fixes_the_world_clears_the_goal(self):
        """The pinned predicate decides success and the episode clears."""
        item = self.make_stale_queue_item()
        self.seed_episode(age_seconds=8 * 3600)
        pi = self.fake_pi("#!/bin/sh\nrm -f '%s'\necho repaired\n" % item)
        with mock.patch.dict(os.environ, {"PI_BIN": pi}):
            code = self.unstick.main(["--repo", self.repo, "--state", self.state, "--timeout", "30"])
        self.assertEqual(0, code)
        self.assertFalse(os.path.exists(item))
        episode = self.goals.load_episode(self.state, "queue-moving")
        self.assertEqual("satisfied", episode.get("last_verdict"))
        self.assertIsNone(episode.get("first_violated_at"))
        self.assertEqual(0, episode.get("attempts"))
        rows = [row for row in self.journal_rows() if row.get("lane") == "unstick"]
        self.assertTrue(any(row.get("outcome") == "ran" and row.get("goal") == "queue-moving"
                            for row in rows), rows)

    def test_a_session_that_edits_the_live_predicate_is_predicate_changed(self):
        """Pinned bytes fail while a tampered live predicate passes: a failed attempt, named."""
        self.make_stale_queue_item()
        self.seed_episode(age_seconds=8 * 3600)
        live = os.path.join(self.repo, "bin", "goals.py")
        fake = ("import json, sys\n"
                "print(json.dumps({'queue-moving': {'state': 'satisfied', 'evidence': 'faked'}}))\n"
                "sys.exit(0)\n")
        pi = self.fake_pi("#!/bin/sh\ncat > '%s' <<'PY'\n%sPY\n" % (live, fake))
        with mock.patch.dict(os.environ, {"PI_BIN": pi}):
            code = self.unstick.main(["--repo", self.repo, "--state", self.state, "--timeout", "30"])
        self.assertEqual(1, code)
        rows = [row for row in self.journal_rows() if row.get("lane") == "unstick"]
        self.assertTrue(any(row.get("outcome") == "predicate-changed" for row in rows), rows)
        episode = self.goals.load_episode(self.state, "queue-moving")
        self.assertEqual(1, episode.get("attempts"))
        self.assertIsNotNone(episode.get("first_violated_at"))

    def test_three_failed_attempts_mark_stuck_and_a_fourth_is_not_launched(self):
        """After the third failed attempt the episode is stuck and the driver offers nothing."""
        self.make_stale_queue_item()
        self.seed_episode(age_seconds=8 * 3600, attempts=2)
        episode = self.goals.load_episode(self.state, "queue-moving")
        episode["next_attempt_at"] = self.goals._iso(self.goals.time.time() - 60)
        self.goals.save_episode(self.state, "queue-moving", episode)
        marker = os.path.join(self.tmp, "spawned")
        pi = self.fake_pi("#!/bin/sh\necho touched >> '%s'\necho no-op\n" % marker)
        with mock.patch.dict(os.environ, {"PI_BIN": pi}):
            code = self.unstick.main(["--repo", self.repo, "--state", self.state, "--timeout", "30"])
        self.assertEqual(1, code)
        episode = self.goals.load_episode(self.state, "queue-moving")
        self.assertEqual(3, episode.get("attempts"))
        self.assertIsNotNone(episode.get("stuck_at"))
        spawns = len(open(marker).read().splitlines()) if os.path.exists(marker) else 0
        with mock.patch("sys.stdout"):
            again = self.unstick.main(["--repo", self.repo, "--state", self.state])
        self.assertEqual(0, again)
        spawns_after = len(open(marker).read().splitlines()) if os.path.exists(marker) else 0
        self.assertEqual(spawns, spawns_after)
        self.assertEqual(1, spawns)

    def test_no_stalled_goal_exits_zero(self):
        """Nothing violated for its grace is nothing to do."""
        with mock.patch("sys.stdout"):
            code = self.unstick.main(["--repo", self.repo, "--state", self.state])
        self.assertEqual(0, code)

    def test_backoff_is_recorded_after_a_failed_attempt(self):
        """The episode carries the next allowed attempt time in the 30/60/120-minute ladder."""
        self.make_stale_queue_item()
        self.seed_episode(age_seconds=8 * 3600)
        pi = self.fake_pi("#!/bin/sh\necho no-op\n")
        before = self.goals.time.time()
        with mock.patch.dict(os.environ, {"PI_BIN": pi}):
            code = self.unstick.main(["--repo", self.repo, "--state", self.state, "--timeout", "30"])
        self.assertEqual(1, code)
        episode = self.goals.load_episode(self.state, "queue-moving")
        next_at = self.goals._parse_iso(episode.get("next_attempt_at"))
        self.assertGreaterEqual(next_at, before + 1800 - 1)


class SnapshotHelpers(UnstickCase):
    """The tree-change audit and the session spawner."""

    def test_changed_paths_names_added_modified_removed_and_commits(self):
        """The commit-surface audit diffs the two status snapshots and the HEAD sha, naming every path that moved."""
        before = ("a" * 40, {"x.py": "M", "gone.py": "M"})
        after = ("b" * 40, {"x.py": "M", "new.py": "??"})
        names = self.unstick.changed_paths(before, after)
        self.assertIn("new.py", names)
        self.assertIn("gone.py", names)
        self.assertTrue(any(name.startswith("HEAD aaaaaaaa..bbbbbbbb") for name in names))

    def test_spawn_session_writes_the_log_and_returns_the_exit_code(self):
        """One bounded pi invocation records its output in the log file and returns the exit status it printed."""
        log = os.path.join(self.tmp, "session.log")
        pi = self.fake_pi("#!/bin/sh\necho hello from fake pi\nexit 3\n")
        code, stalled = self.unstick.spawn_session("prompt", self.repo, self.state, log, 30, pi)
        self.assertEqual(3, code)
        self.assertFalse(stalled)
        with open(log) as handle:
            self.assertIn("hello from fake pi", handle.read())


if __name__ == "__main__":
    unittest.main()
