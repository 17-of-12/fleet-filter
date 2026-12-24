"""The digest reports the park's outcome: how many items are parked, the oldest, and what expired.

A park is only visible while it is parked. The page an operator reads has to say how many items are
parked, which is the oldest, how old it is, and how many the last gate run expired - otherwise the
park is invisible again the day after the gate writes it.
"""

import datetime
import importlib.util
import json
import os
import shutil
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load():
    """Import bin/digest.py, whose name is not a module identifier."""
    spec = importlib.util.spec_from_file_location("digest_under_test",
                                                  os.path.join(ROOT, "bin", "digest.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FrictionQueueSection(unittest.TestCase):
    """The friction queue section: parked count, oldest age, last run's expiry."""

    def setUp(self):
        """A scratch queue and state directory, wired into the digest module."""
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.digest = load()
        self.digest.STATE = self.tmp
        self.queue = os.path.join(self.tmp, "friction-queue")
        self.blocked = os.path.join(self.queue, "blocked")
        os.makedirs(self.blocked)
        os.environ["FLEET_FILTER_FRICTION_QUEUE"] = self.queue
        self.addCleanup(os.environ.pop, "FLEET_FILTER_FRICTION_QUEUE", None)

    def park(self, friction_id=1, name="friction-1.json", age_days=5, decided_at=None):
        """A parked item: a blocked work file, its reason, and a matching ledger record."""
        stamp = decided_at or (datetime.datetime.now(datetime.timezone.utc)
                               - datetime.timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        # A parked item's work file lives in blocked/, never in the root - the root copy is what the
        # worker picks up, so an empty root would show as queued rather than parked.
        with open(os.path.join(self.blocked, name), "w") as handle:
            json.dump({"id": "friction-%d" % friction_id, "friction_id": friction_id,
                       "kind": "doc", "what": "the runbook does not mention the flag",
                       "where": "docs/x.md:4", "lane": "worker"}, handle)
        with open(os.path.join(self.blocked, name[:-5] + ".reason"), "w") as handle:
            handle.write("low-evidence: seen once (1), waiting for a second sighting\n")
        with open(os.path.join(self.tmp, "friction.jsonl"), "a") as handle:
            handle.write(json.dumps({
                "id": friction_id, "at": stamp, "lane": "worker", "kind": "doc",
                "what": "the runbook does not mention the flag", "where": "docs/x.md:4",
                "decision": "defer", "decided_at": stamp, "because": "seen once"},
                sort_keys=True) + "\n")

    def test_the_oldest_parked_item_and_its_age_are_reported(self):
        """The page says which item has been parked longest and how long it has waited."""
        self.park(age_days=5)
        lines = self.digest.friction_queue()
        self.assertIn("- friction queue: 0 queued, 1 parked", lines)
        self.assertIn("- oldest parked: friction-1 (5 day(s))", lines)

    def test_the_oldest_parked_item_is_the_one_left_longest(self):
        """Two parks at different ages must report the older one, never the fresh park - otherwise the
        page shows the newest park as the oldest waiting item and the reader chases the wrong one."""
        self.park(friction_id=1, name="friction-1.json", age_days=9)
        self.park(friction_id=2, name="friction-2.json", age_days=2)
        lines = self.digest.friction_queue()
        self.assertIn("- friction queue: 0 queued, 2 parked", lines)
        self.assertIn("- oldest parked: friction-1 (9 day(s))", lines)

    def test_the_expired_count_comes_from_the_marker(self):
        """The digest shows what the last gate run expired, and from when."""
        self.park(age_days=1)
        with open(os.path.join(self.tmp, "friction-last-expiry.json"), "w") as handle:
            json.dump({"at": "2026-12-08T17:00:00Z", "count": 3, "ids": [1, 2, 3]}, handle)
        lines = self.digest.friction_queue()
        self.assertIn("- expired on the last run: 3 (at 2026-12-08T17:00)", lines)

    def test_a_missing_marker_is_an_unknown_not_a_zero(self):
        """The gate has not run yet: the page says so rather than reporting 0."""
        self.park(age_days=1)
        lines = self.digest.friction_queue()
        self.assertIn("- expired on the last run: unknown (no expiry marker from the gate)", lines)

    def test_the_retired_count_is_reported_when_the_gate_retired_a_park(self):
        """A gave-up park that went terminal is not the same as an expired one: the page says what
        the last run retired, so an operator reads the park's true fate before the queue is re-checked.
        """
        self.park(age_days=1)
        with open(os.path.join(self.tmp, "friction-last-expiry.json"), "w") as handle:
            json.dump({"at": "2026-12-08T17:00:00Z", "count": 0, "ids": [], "retired": 2}, handle)
        lines = self.digest.friction_queue()
        self.assertIn("- expired on the last run: 0 (at 2026-12-08T17:00)", lines)
        self.assertIn("- retired on the last run: 2 gave-up park(s), terminal", lines)

    def test_no_retirements_says_nothing_about_retirements(self):
        """A zero retirement count is not news: the line exists only when the last run retired one."""
        self.park(age_days=1)
        with open(os.path.join(self.tmp, "friction-last-expiry.json"), "w") as handle:
            json.dump({"at": "2026-12-08T17:00:00Z", "count": 1, "ids": [7]}, handle)
        lines = self.digest.friction_queue()
        self.assertFalse(any("retired" in line for line in lines))

    def test_no_parked_items_says_none(self):
        """An empty park is not silence: the section answers the question."""
        lines = self.digest.friction_queue()
        self.assertIn("- oldest parked: none", lines)


if __name__ == "__main__":
    unittest.main()
