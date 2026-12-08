"""The digest must not report a lane as unrecovered when the dispatcher has run it since.

A dispatcher-driven unit is installed but disabled: its systemd journal can only ever show the failure
that made somebody demote it. On 2026-12-07 the page reported "fleet-filter-pr-review.timer logged
errors and has not recovered" while pr-review ran clean every ten minutes, because recovery was judged
from that unit's own journal and it never ran again.
"""

import importlib.util
import json
import os
import shutil
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load_digest():
    """Import bin/digest.py by path; it is a script, not a module."""
    spec = importlib.util.spec_from_file_location("digest_under_test",
                                                  os.path.join(REPO_ROOT, "bin", "digest.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DispatcherRecoveryTest(unittest.TestCase):
    """Recovery is judged from the journal that actually has rows for this lane."""

    def setUp(self):
        """A scratch state directory holding one outcomes journal."""
        self.root = tempfile.mkdtemp()
        self.digest = load_digest()
        self.digest.STATE = self.root
        os.makedirs(os.path.join(self.root, "dispatch"))
        self.journal = os.path.join(self.root, "dispatch", "outcomes.jsonl")

    def tearDown(self):
        """Remove the scratch directory."""
        shutil.rmtree(self.root, ignore_errors=True)

    def write_rows(self, rows):
        """Append outcome rows in the shape dispatch.py writes."""
        with open(self.journal, "a") as handle:
            for row in rows:
                handle.write(json.dumps(row) + "\n")

    def test_a_clean_run_after_the_failure_is_recovery(self):
        """The lane ran at 17:37; the unit's last error was the previous evening."""
        self.write_rows([{"at": "2026-12-07T17:37:11+00:00", "lane": "pr-review", "outcome": "ran"}])
        recent = ("Dec 06 20:41:36 host systemd[1]: Failed to start fleet-filter-pr-review.service\n"
                  "Dec 06 20:41:36 host systemd[1]: fleet-filter-pr-review.service: Failed")
        self.assertTrue(self.digest.recovered_by_dispatch("fleet-filter-pr-review.timer", recent))

    def test_a_run_before_the_failure_is_not_recovery(self):
        """Recovery means a clean run after the failure; an earlier pass says nothing about it."""
        self.write_rows([{"at": "2026-12-06T10:00:00+00:00", "lane": "pr-review", "outcome": "ran"}])
        recent = "Dec 06 20:41:36 host systemd[1]: Failed to start fleet-filter-pr-review.service"
        self.assertFalse(self.digest.recovered_by_dispatch("fleet-filter-pr-review.timer", recent))

    def test_failed_rows_are_not_recovery(self):
        """A failed pass is not evidence the lane works."""
        self.write_rows([{"at": "2026-12-07T17:37:11+00:00", "lane": "pr-review", "outcome": "failed"}])
        recent = "Dec 06 20:41:36 host systemd[1]: Failed to start fleet-filter-pr-review.service"
        self.assertFalse(self.digest.recovered_by_dispatch("fleet-filter-pr-review.timer", recent))

    def test_another_lanes_run_does_not_count(self):
        """Lane names are what the journal keys on; a drift pass says nothing about review."""
        self.write_rows([{"at": "2026-12-07T17:37:11+00:00", "lane": "publish-drift", "outcome": "ran"}])
        recent = "Dec 06 20:41:36 host systemd[1]: Failed to start fleet-filter-pr-review.service"
        self.assertFalse(self.digest.recovered_by_dispatch("fleet-filter-pr-review.timer", recent))

    def test_a_missing_journal_is_not_recovery(self):
        """No journal means nothing was observed, which is not the same as healthy."""
        recent = "Dec 06 20:41:36 host systemd[1]: Failed to start fleet-filter-pr-review.service"
        self.assertFalse(self.digest.recovered_by_dispatch("fleet-filter-pr-review.timer", recent))


if __name__ == "__main__":
    unittest.main()
