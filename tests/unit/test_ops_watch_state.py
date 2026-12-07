"""G3: the watch must measure the queue it is configured for, and the units it reports on.

PURPOSE
-------
Three separate claims about bin/ops-watch.py, all of them the same defect in different clothes - an
assertion where a measurement belonged:

1. the queue path was the literal `/var/lib/fleet-filter/workqueue`, so a run with
   FLEET_FILTER_QUEUE or FLEET_FILTER_STATE set watched a directory the loop it was watching never
   wrote to, and reported the production queue's backlog as that loop's;
2. a finding said "%s is not active" for a dispatcher-driven unit without ever asking systemd about
   that unit, so a running timer could be reported as dead on the strength of another unit's state;
3. the wedge threshold was a hardcoded 120 minutes against session ceilings of 180 (pr-review) and
   240 (cve-worker) minutes, so a review that was working - and therefore updating nothing - was
   reported as wedged.

The module-level `WEDGED_MINUTES` is computed at import from the lane scripts, which is why these
tests read it rather than a constant they also assert.
"""

import importlib.util
import os
import pathlib
import shutil
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("ops_watch_state", ROOT / "bin" / "ops-watch.py")
OPS_WATCH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(OPS_WATCH)


class QueuePath(unittest.TestCase):
    """The watch reads the queue it was told to read, or the one under its state directory."""

    def setUp(self):
        """A scratch tree standing in for both the queue and the state directory."""
        self.tmp = pathlib.Path(tempfile.mkdtemp(dir=str(ROOT / "tmp")))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.saved = {name: os.environ.pop(name, None)
                      for name in ("FLEET_FILTER_QUEUE", "FLEET_FILTER_STATE")}
        self.addCleanup(self.restore)

    def restore(self):
        """Put back exactly the variables the other tests inherited."""
        for name, value in self.saved.items():
            os.environ.pop(name, None)
            if value is not None:
                os.environ[name] = value

    def test_the_configured_queue_is_the_one_measured(self):
        """FLEET_FILTER_QUEUE used to be ignored in favour of a literal path."""
        queue = self.tmp / "queue"
        queue.mkdir()
        (queue / "CVE-2026-0001.json").write_text("{}")
        (queue / "notes.txt").write_text("not an item\n")
        (queue / "blocked").mkdir()
        (queue / "blocked" / "CVE-2026-0002.json").write_text("{}")
        os.environ["FLEET_FILTER_QUEUE"] = str(queue)
        self.assertEqual(OPS_WATCH.queue_dir(), str(queue))
        waiting, blocked = OPS_WATCH.check_queue()
        self.assertEqual(waiting, ["CVE-2026-0001.json"])
        self.assertEqual(blocked, ["CVE-2026-0002.json"])

    def test_the_queue_defaults_below_the_configured_state_directory(self):
        """One variable has to move the queue for a run whose state directory is not the production one."""
        os.environ["FLEET_FILTER_STATE"] = str(self.tmp)
        self.assertEqual(OPS_WATCH.queue_dir(), str(self.tmp / "workqueue"))
        os.environ["FLEET_FILTER_QUEUE"] = str(self.tmp / "elsewhere")
        self.assertEqual(OPS_WATCH.queue_dir(), str(self.tmp / "elsewhere"))
        self.assertEqual(OPS_WATCH.check_queue(), ([], []), "a missing queue is empty, not a crash")

    def test_the_production_path_is_still_the_default(self):
        """An installed run with nothing set must keep watching the loop it always watched."""
        self.assertEqual(OPS_WATCH.queue_dir(), "/var/lib/fleet-filter/workqueue")


class UnitStateIsMeasured(unittest.TestCase):
    """A finding names the state systemd returned for that unit, not the state of another one."""

    def setUp(self):
        """Replace the two subprocess boundaries: the measurement and the repair."""
        self.states = {}
        self.started = []
        patches = [
            mock.patch.object(OPS_WATCH, "unit_state", side_effect=lambda unit: self.states.get(unit, "inactive")),
            mock.patch.object(OPS_WATCH, "start_unit", side_effect=lambda unit: self.started.append(unit) or True),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def test_a_running_dispatcher_driven_unit_is_not_reported_as_dead(self):
        """The finding was emitted while only the dispatcher's own state had been read."""
        driven = OPS_WATCH.DISPATCH_DRIVEN[0]
        self.states = {driven: "active", "fleet-filter-dispatch.timer": "inactive"}
        findings, _ = OPS_WATCH.check_timers()
        self.assertEqual([f for f in findings if f.startswith(driven)], [])

    def test_a_stopped_dispatch_driven_unit_reports_both_measured_states(self):
        """When the dispatcher is down the lane is reported, and the line says what was measured."""
        driven = OPS_WATCH.DISPATCH_DRIVEN[0]
        self.states = {driven: "inactive", "fleet-filter-dispatch.timer": "failed"}
        findings, _ = OPS_WATCH.check_timers()
        line = next(f for f in findings if f.startswith(driven))
        self.assertIn("inactive", line)
        self.assertIn("failed", line)

    def test_an_owned_timer_reports_its_own_state_and_is_started_once(self):
        """A failed unit is named as failed, and the one repair attempted is a start."""
        unit = next(u for u in OPS_WATCH.UNITS if u not in OPS_WATCH.DISPATCH_DRIVEN)
        self.states = {candidate: "active" for candidate in OPS_WATCH.UNITS}
        self.states[unit] = "failed"
        findings, repaired = OPS_WATCH.check_timers()
        self.assertIn("%s is failed" % unit, findings)
        self.assertEqual(repaired, [unit])
        self.assertEqual(self.started, [unit])

    def test_an_active_unit_produces_no_finding(self):
        """Nothing to report is the normal state, and it must not be invented."""
        self.states = {unit: "active" for unit in OPS_WATCH.UNITS}
        self.states["fleet-filter-dispatch.timer"] = "active"
        self.assertEqual(OPS_WATCH.check_timers(), ([], []))


class WedgeThreshold(unittest.TestCase):
    """The threshold has to sit outside the longest session a lane may run, or it fires on work."""

    def ceilings(self):
        """Each session lane's default ceiling in minutes, read from the script that ships it."""
        found = {}
        for name in OPS_WATCH.SESSION_LANES:
            match = OPS_WATCH.CEILING_PATTERN.search((ROOT / "bin" / name).read_text())
            self.assertIsNotNone(match, "%s states no default ceiling" % name)
            found[name] = int(match.group(1)) // 60
        return found

    def test_the_threshold_exceeds_every_session_ceiling(self):
        """120 minutes was below the review lane's own 180 and the CVE lane's 240."""
        for name, minutes in self.ceilings().items():
            self.assertGreater(OPS_WATCH.WEDGED_MINUTES, minutes,
                               "the wedge threshold is inside %s's ceiling" % name)

    def test_the_threshold_is_derived_from_the_scripts_not_restated(self):
        """Reading the ceilings is what stops the two numbers drifting apart again."""
        longest = max(self.ceilings().values())
        self.assertEqual(OPS_WATCH.longest_session_minutes(), longest)
        self.assertEqual(OPS_WATCH.WEDGED_MINUTES, longest + OPS_WATCH.WEDGE_MARGIN_MINUTES)

    def test_an_unreadable_lane_tree_falls_back_to_the_longest_shipped_ceiling(self):
        """An installed copy with no checkout behind it must not fall back to something smaller."""
        with mock.patch.object(OPS_WATCH, "REPO", str(ROOT / "tmp" / "no-such-tree")):
            self.assertEqual(OPS_WATCH.longest_session_minutes(), OPS_WATCH.FALLBACK_CEILING_SECONDS // 60)


if __name__ == "__main__":
    unittest.main()
