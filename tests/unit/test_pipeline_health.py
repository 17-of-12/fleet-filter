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

    # 2026-12-22T11:00:00Z. This was a literal inside probe(), so a fixture whose rows sat at another
    # instant passed without measuring anything (friction 35's shape, in the probe whose job is to
    # decide whether the loop is stuck): see test_a_cadence_lane_mid_retry_is_not_called_starved.
    # Named here, and handed to check_journal AND to retrying(), so the clock the findings are
    # computed at and the clock the in-flight retries are judged by cannot disagree.
    NOW = 1797937200.0

    def probe(self, rows, now=None):
        """The findings check_journal reports for a journal holding `rows`, evaluated at `now`."""
        clock = self.NOW if now is None else now
        with tempfile.TemporaryDirectory() as state:
            with open(os.path.join(state, "journal.jsonl"), "w") as handle:
                for entry in rows:
                    handle.write(json.dumps(entry) + "\n")
            probe = load_probe()
            findings = []
            probe.check_journal(probe.journal(state), clock, False, findings,
                                probe.retrying(state, clock))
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

    # 2026-12-23T06:00:00Z, 71 minutes into the session that began at 04:49:07Z.
    HANDOVER = 1798005600.0

    def test_a_retry_started_in_the_same_second_as_the_failure_still_counts(self):
        """The 2026-12-23 04:49:07Z handover: 127507 failed at that stamp, 138442 began at that stamp.

        Comparing finished_at against the next start's `at` with `>` lost it - the two stamps are
        equal - and the probe logged `lane cve-worker last run failed 81 min ago` at 06:02Z against a
        session that was running. The newest row for the lane is what decides, by journal order.
        """
        rows = [
            row("cve-worker", "started", "2026-12-23T00:48:00+00:00", cve="CVE-2026-127507"),
            row("cve-worker", "failed", "2026-12-23T00:48:00+00:00",
                finished_at="2026-12-23T04:49:07+00:00", cve="CVE-2026-127507",
                detail="cve-worker-drain: session exited 1; attempt 1 of 3"),
            row("cve-worker", "started", "2026-12-23T04:49:07+00:00", cve="CVE-2026-138442"),
        ]
        self.assertIn("cve-worker", self.retrying(rows, self.HANDOVER),
                      "a retry that began in the same second as the failure is not counted as in flight")
        self.assertEqual([f for f in self.probe(rows, self.HANDOVER) if "last run failed" in f], [])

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

    # The instant the 13:17/13:32/13:47Z samples were taken at; 13:32Z is inside the gate the fixture
    # describes, 2026-12-22T13:32:00+00:00.
    MID_GATE = 1797946320.0

    def test_a_cadence_lane_mid_retry_is_not_called_starved(self):
        """The 2026-12-22 13:17-13:47Z shape, asked at 13:32Z: a retry in flight, last success 5 h 32 m back.

        The first version ran this fixture on the class default clock, 11:00Z, where its own rows are
        in the future and the last success is 180 min old - under the 300 min (CADENCE_GRACE_MINUTES
        240 + cadence 60) the rule needs - so it passed with the `if lane in retries: continue` it
        was written for deleted; measured, the class reports `Ran 6 tests ... OK (skipped=1)` either
        way.  At 13:32Z the pre-fix probe says `cadence lane publish-drift last ran successfully 332
        min ago (cadence 60 min)` and the fix has to silence it, which is what the pair of assertions
        below checks: the first pins the premise (an attempt really is in flight at that clock), the
        second pins the finding that premise is supposed to suppress.
        """
        rows = [
            row("publish-drift", "ran", "2026-12-22T08:00:00+00:00",
                finished_at="2026-12-22T08:00:00+00:00", detail="public tree is current"),
            row("publish-drift", "failed", "2026-12-22T11:43:13+00:00",
                finished_at="2026-12-22T12:23:07+00:00", detail="the publish failed"),
            row("publish-drift", "started", "2026-12-22T13:13:22+00:00"),
        ]
        self.assertIn("publish-drift", self.retrying(rows, self.MID_GATE),
                      "the fixture has no attempt in flight at 13:32Z, so it tests nothing")
        self.assertEqual([f for f in self.probe(rows, self.MID_GATE) if "last ran successfully" in f],
                         [])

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
