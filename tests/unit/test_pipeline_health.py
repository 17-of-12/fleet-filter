"""The stuck probe: one exit status over records, queue, lanes, pull requests and drift."""

import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent


def load_probe():
    """bin/pipeline-health.py by path - its file name is not an importable module name."""
    spec = importlib.util.spec_from_file_location("pipeline_health", str(ROOT / "bin" / "pipeline-health.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def row(lane, outcome, at, **extra):
    """One journal line: the record a lane writes, wrapped the way journal.jsonl wraps it."""
    record = {"lane": lane, "outcome": outcome, "at": at}
    record.update(extra)
    return {"at": at, "rec": record, "src": "test", "stream": "dispatch", "v": 1}


class AFailedLaneWithARetryInFlight(unittest.TestCase):
    """Five STUCK samples on 2026-12-22 10:02-11:02Z named a lane whose retry was running.

    publish-drift failed at 09:53:48Z, the dispatcher started the next attempt at 10:40:58Z and that
    attempt passed at 11:06Z. The probe read completed rows only, so the failed row stayed the
    lane's last row for the whole cadence grace and broke the clean-day stretch by measurement alone.
    """

    def probe(self, rows):
        """The findings check_journal reports for a journal holding `rows`."""
        with tempfile.TemporaryDirectory() as state:
            with open(os.path.join(state, "journal.jsonl"), "w") as handle:
                for entry in rows:
                    handle.write(json.dumps(entry) + "\n")
            probe = load_probe()
            findings = []
            probe.check_journal(probe.journal(state), 1797937200.0, False, findings,
                                probe.retrying(state))
        return findings

    def retrying(self, rows, now=None):
        """What the probe counts as an in-flight retry for a journal holding `rows`."""
        with tempfile.TemporaryDirectory() as state:
            with open(os.path.join(state, "journal.jsonl"), "w") as handle:
                for entry in rows:
                    handle.write(json.dumps(entry) + "\n")
            return load_probe().retrying(state, now)

    def test_a_started_row_older_than_a_session_is_not_a_retry_in_flight(self):
        """The exemption used to have no end, so a killed attempt silenced its lane forever.

        The shape: `started` written, the session killed before its outcome was written (the janitor
        group-kills timed-out republishes), so the row never gains a completion and every later
        failure of that lane was excused by an attempt that stopped existing. Past the four-hour
        session ceiling the row is a dead attempt, which is why check_journal's caller passes it a
        clock.
        """
        rows = [
            row("publish-drift", "failed", "2026-12-21T06:45:00+00:00",
                finished_at="2026-12-21T07:00:00+00:00", detail="the gate failed"),
            row("publish-drift", "started", "2026-12-21T07:30:00+00:00"),
        ]
        self.assertIn("publish-drift", self.retrying(rows),
                      "an open `started` row stopped counting as in flight at all")
        self.assertNotIn("publish-drift", self.retrying(rows, 1797937200.0),
                         "a `started` row 27 h old still exempts its lane, 27 h after the attempt died")

    def test_a_retry_already_started_is_not_stuck(self):
        """The shape of 2026-12-22 10:02-11:02Z: failed at 09:53:48Z, retry started 10:40:58Z."""
        rows = [
            row("publish-drift", "started", "2026-12-22T09:30:01+00:00"),
            row("publish-drift", "failed", "2026-12-22T09:30:01+00:00",
                finished_at="2026-12-22T09:53:48+00:00", detail="the gate failed"),
            row("publish-drift", "started", "2026-12-22T10:40:58+00:00"),
        ]
        self.assertEqual([f for f in self.probe(rows) if "last run failed" in f], [])

    def test_a_failure_with_no_retry_still_fails_the_probe(self):
        """The rule still catches a lane that failed and was never picked up again."""
        rows = [
            row("publish-drift", "started", "2026-12-22T09:30:01+00:00"),
            row("publish-drift", "failed", "2026-12-22T09:30:01+00:00",
                finished_at="2026-12-22T09:53:48+00:00", detail="the gate failed"),
        ]
        self.assertTrue([f for f in self.probe(rows) if "last run failed" in f])

    def test_a_cadence_lane_mid_retry_is_not_called_starved(self):
        """The 2026-12-22 13:17-13:47Z shape: a retry 42 minutes into its gate, last success 5 h back."""
        rows = [
            row("publish-drift", "ran", "2026-12-22T08:00:00+00:00",
                finished_at="2026-12-22T08:00:00+00:00", detail="public tree is current"),
            row("publish-drift", "failed", "2026-12-22T11:43:13+00:00",
                finished_at="2026-12-22T12:23:07+00:00", detail="the publish failed"),
            row("publish-drift", "started", "2026-12-22T13:13:22+00:00"),
        ]
        findings = self.probe(rows)
        self.assertEqual([f for f in findings if "last ran successfully" in f], [])

    def test_a_completed_retry_is_not_stuck_either(self):
        """A retry that finished `ran` replaces the failed row, so there is nothing to report."""
        rows = [
            row("publish-drift", "failed", "2026-12-21T21:11:09+00:00",
                finished_at="2026-12-21T21:42:55+00:00", detail="the gate failed"),
            row("publish-drift", "started", "2026-12-22T10:40:58+00:00"),
            row("publish-drift", "ran", "2026-12-22T10:40:58+00:00",
                finished_at="2026-12-22T11:06:00+00:00", detail="publish-site: opened #184"),
        ]
        self.assertEqual([f for f in self.probe(rows) if "last run failed" in f], [])


class Installed(unittest.TestCase):
    """The timer runs the installed copy from /usr/local/sbin, not from the repository's bin/."""

    def test_a_copy_outside_bin_still_loads_the_repository_modules(self):
        """The first timer run died on '/usr/local/sbin/leases.py' (2026-12-21T12:47Z)."""
        if not os.path.exists(str(ROOT / "bin" / "github-token.py")):
            self.skipTest("the published tree carries no token minter; the probe cannot run there")
        with tempfile.TemporaryDirectory() as tmp:
            copy = os.path.join(tmp, "pipeline-health")
            shutil.copy(str(ROOT / "bin" / "pipeline-health.py"), copy)
            state = os.path.join(tmp, "state")
            os.makedirs(os.path.join(state, "lifecycle"))
            os.makedirs(os.path.join(state, "workqueue"))
            done = subprocess.run(
                [sys.executable, copy, "--state", state, "--repo", str(ROOT)],
                capture_output=True, text=True, timeout=180)
        self.assertIn(done.returncode, (0, 1), done.stderr)
        self.assertNotIn("check could not run", done.stderr)


if __name__ == "__main__":
    unittest.main()
