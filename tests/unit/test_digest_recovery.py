"""The digest reads goal episodes and goal history: the verdicts, and what staying true costs.

The first section is what is not satisfied (violated, stuck, or blind goals from bin/goals.py); the
"Running unattended" section is per-goal uptime, mean violation-to-satisfied time and unstick session
count. The old journalctl recovery arithmetic and the lane-failure clean-day count are gone.
"""

import importlib.util
import json
import os
import shutil
import tempfile
import time
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load_digest():
    """Import bin/digest.py by path; it is a script, not a module."""
    spec = importlib.util.spec_from_file_location("digest_under_test",
                                                  os.path.join(REPO_ROOT, "bin", "digest.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def stamp(epoch):
    """A UTC ISO stamp the digest and the goal reader parse."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


class GoalEpisodeSection(unittest.TestCase):
    """section_failures renders the episode files bin/goals.py check writes."""

    def setUp(self):
        """A scratch state directory for episode files."""
        self.root = tempfile.mkdtemp()
        self.digest = load_digest()
        self.digest.STATE = self.root
        self.goals = os.path.join(self.root, "goals")
        os.makedirs(self.goals)

    def tearDown(self):
        """Remove the scratch directory."""
        shutil.rmtree(self.root, ignore_errors=True)

    def write_episode(self, name, record):
        """Write one goal episode JSON exactly as goals.py saves it."""
        with open(os.path.join(self.goals, name + ".json"), "w") as handle:
            json.dump(dict(record, goal=name), handle)

    def test_a_violated_goal_names_age_evidence_attempts_and_next_retry(self):
        """A goal violated past grace is the first thing a reader sees, with the retry state."""
        now = time.time()
        self.write_episode("queue-moving", {
            "last_verdict": "violated", "evidence": "CVE-2026-0001 idle 7.0h",
            "first_violated_at": stamp(now - 8 * 3600), "attempts": 2,
            "next_attempt_at": stamp(now + 1800)})
        text = "\n".join(self.digest.section_failures())
        self.assertIn("queue-moving", text)
        self.assertIn("violated for 8.0h", text)
        self.assertIn("CVE-2026-0001 idle 7.0h", text)
        self.assertIn("attempt 2/3", text)

    def test_a_stuck_goal_names_the_reopen_command(self):
        """Stuck means no further session launches until a session re-opens the episode."""
        self.write_episode("runtime-installed", {
            "last_verdict": "violated", "evidence": "installed runtime differs",
            "first_violated_at": stamp(time.time() - 7200), "attempts": 3,
            "stuck_at": stamp(time.time())})
        text = "\n".join(self.digest.section_failures())
        self.assertIn("STUCK", text)
        self.assertIn('goals.py reopen --goal runtime-installed', text)

    def test_unknown_is_reported_blind_and_satisfied_is_not_a_finding(self):
        """An unmeasurable goal is named as blind in the first section; a satisfied goal is not a finding there."""
        self.write_episode("github-reachable", {
            "last_verdict": "unknown", "evidence": "no token", "first_violated_at": None,
            "attempts": 0})
        self.write_episode("queue-moving", {
            "last_verdict": "satisfied", "evidence": "workqueue is empty",
            "first_violated_at": None, "attempts": 0})
        text = "\n".join(self.digest.section_failures())
        self.assertIn("github-reachable", text)
        self.assertIn("unknown (blind)", text)
        self.assertNotIn("queue-moving", text)

    def test_all_good_or_no_episodes_are_distinct_statements(self):
        """No episodes directory is not the same claim as every goal satisfied."""
        self.digest.STATE = os.path.join(self.root, "missing-state")
        text = "\n".join(self.digest.section_failures())
        self.assertIn("no goal episodes at", text)
        self.digest.STATE = self.root
        self.write_episode("queue-moving", {"last_verdict": "satisfied", "evidence": "empty"})
        text = "\n".join(self.digest.section_failures())
        self.assertIn("every goal satisfied or suppressed", text)


class InterventionUptime(unittest.TestCase):
    """section_interventions: per-goal uptime, repair time, and unstick sessions counted once."""

    def setUp(self):
        """A scratch state with goal history and a dispatch journal."""
        self.root = tempfile.mkdtemp()
        self.digest = load_digest()
        self.digest.STATE = self.root
        self.goals = os.path.join(self.root, "goals")
        os.makedirs(self.goals)
        spec = importlib.util.spec_from_file_location(
            "journal_for_digest_test", os.path.join(REPO_ROOT, "bin", "journal.py"))
        self.journal = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.journal)

    def tearDown(self):
        """Remove the scratch directory."""
        shutil.rmtree(self.root, ignore_errors=True)

    def test_uptime_percentages_blind_counts_and_repair_time(self):
        """Satisfied/suppressed count as good, unknown as blind, violated as bad; MTTR from history."""
        now = time.time()
        samples = [
            {"at": stamp(now - 3000), "verdicts": {"good": "satisfied", "mixed": "satisfied",
                                                   "blind": "satisfied"}},
            {"at": stamp(now - 1500), "verdicts": {"good": "suppressed", "mixed": "violated",
                                                   "blind": "unknown"}},
            {"at": stamp(now - 60), "verdicts": {"good": "satisfied", "mixed": "violated",
                                                 "blind": "satisfied"}},
        ]
        with open(os.path.join(self.goals, "checks.jsonl"), "w") as handle:
            for row in samples:
                handle.write(json.dumps(row) + "\n")
        with open(os.path.join(self.goals, "mixed.history.jsonl"), "w") as handle:
            handle.write(json.dumps({"at": stamp(now - 9000), "verdict": "violated"}) + "\n")
            handle.write(json.dumps({"at": stamp(now - 5400), "verdict": "satisfied"}) + "\n")
            handle.write(json.dumps({"at": stamp(now - 3600), "verdict": "violated"}) + "\n")
            handle.write(json.dumps({"at": stamp(now - 60), "verdict": "satisfied"}) + "\n")
        text = "\n".join(self.digest.section_interventions(days=3))
        self.assertIn("good: 100.0% satisfied (3/3 samples)", text)
        self.assertIn("mixed: 33.3% satisfied", text)
        self.assertIn("blind: 66.7% satisfied", text)
        self.assertIn("1 blind", text)
        self.assertIn("mixed 1.0h", text)

    def test_unstick_sessions_are_attempt_rows_not_every_pass(self):
        """The dispatcher journals each lane pass; only rows carrying a goal are repair attempts."""
        now = time.time()
        with open(os.path.join(self.goals, "checks.jsonl"), "w") as handle:
            handle.write(json.dumps({"at": stamp(now), "verdicts": {"queue-moving": "satisfied"}}) + "\n")
        self.journal.append("dispatch", {"at": stamp(now), "lane": "unstick", "outcome": "started",
                                         "goal": "queue-moving", "attempt": 1}, state=self.root)
        self.journal.append("dispatch", {"at": stamp(now), "lane": "unstick", "outcome": "ran",
                                         "goal": "queue-moving", "attempt": 1}, state=self.root)
        self.journal.append("dispatch", {"at": stamp(now), "lane": "unstick", "outcome": "ran",
                                         "detail": "unstick: no stalled goal"}, state=self.root)
        text = "\n".join(self.digest.section_interventions(days=3))
        self.assertIn("unstick sessions in the last 3 day(s): 1", text)

    def test_no_history_says_so_instead_of_zero(self):
        """An absent goal history is a statement, not a measured percentage."""
        text = "\n".join(self.digest.section_interventions(days=14))
        self.assertIn("no goal check history yet", text)


if __name__ == "__main__":
    unittest.main()
