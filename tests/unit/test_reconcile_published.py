"""Recording published work the public tree already has.

Why this suite exists
---------------------
`published` was written only when a release pull request merged, but the hourly drift publish copies the
whole private tree - so most content reaches public without a release merge. Eleven records sat at
`released` on 2026-12-12 while public main already carried their manifests. The repair is mechanical and
belongs to the lane that owns publication, which is why it is a script with an `--apply` that defaults
off: a report is free, a write is a decision.

The four answers pinned here are: a record whose work is public moves; a report moves nothing; a
`published` claim with no manifest is reported and never "repaired" by moving it; and a token that
cannot be minted exits 2 instead of answering "nothing to do".
"""

import importlib.util
import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
SPEC = importlib.util.spec_from_file_location("reconcile_published", ROOT / "bin" / "reconcile-published.py")
REC = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REC)


class TheReconciliation(unittest.TestCase):
    def setUp(self):
        """A scratch state root with one lifecycle record, and the environment pointing at it."""
        self.state = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.state, "lifecycle"))
        self.environ = mock.patch.dict(os.environ, {"FLEET_FILTER_STATE": self.state})
        self.environ.start()

    def tearDown(self):
        """Restore the environment and remove the scratch state root."""
        self.environ.stop()
        import shutil
        shutil.rmtree(self.state, ignore_errors=True)

    def record(self, cve, state):
        """Write one lifecycle record in the shape bin/loop-state.py stores it."""
        with open(os.path.join(self.state, "lifecycle", cve + ".json"), "w") as handle:
            json.dump({"cve": cve, "state": state, "history": [], "attempts": 1}, handle)

    def read(self, cve):
        """The record as it stands on disk, which is what the next reader will see."""
        with open(os.path.join(self.state, "lifecycle", cve + ".json")) as handle:
            return json.load(handle)

    def test_a_record_whose_work_is_public_moves(self):
        """The manifest on public main is the evidence; the history entry has to carry it."""
        self.record("CVE-2026-0001", "released")
        with mock.patch.object(REC, "token", return_value="t"), \
                mock.patch.object(REC, "on_public_main", return_value=True), \
                mock.patch("sys.stdout"):
            self.assertEqual(REC.main(["--apply", "--state", self.state]), 0)
        record = self.read("CVE-2026-0001")
        self.assertEqual(record["state"], "published")
        self.assertIn("on public main", record["history"][-1]["because"])
        self.assertEqual(record["history"][-1]["owner"], "reconcile-published")

    def test_a_report_moves_nothing(self):
        """Without --apply the script is a measurement, and a measurement writes no record."""
        self.record("CVE-2026-0002", "reviewing")
        with mock.patch.object(REC, "token", return_value="t"), \
                mock.patch.object(REC, "on_public_main", return_value=True):
            buffer = mock.patch("sys.stdout", new_callable=lambda: __import__("io").StringIO())
            with buffer as out:
                self.assertEqual(REC.main(["--state", self.state]), 0)
        self.assertIn("would move", out.getvalue())
        self.assertEqual(self.read("CVE-2026-0002")["state"], "reviewing")

    def test_a_published_claim_with_no_manifest_is_reported_not_moved(self):
        """A false claim is not repaired by moving the record; the tree is the thing that is wrong."""
        self.record("CVE-2026-0003", "published")
        with mock.patch.object(REC, "token", return_value="t"), \
                mock.patch.object(REC, "on_public_main", return_value=False):
            buffer = mock.patch("sys.stdout", new_callable=lambda: __import__("io").StringIO())
            with buffer as out:
                self.assertEqual(REC.main(["--apply", "--state", self.state]), 0)
        self.assertIn("contradicts", out.getvalue())
        self.assertEqual(self.read("CVE-2026-0003")["state"], "published")

    def test_a_token_that_cannot_be_minted_is_cannot_look(self):
        """No token is exit 2: the caller reports unknown, it does not read silence as agreement."""
        self.record("CVE-2026-0004", "released")
        with mock.patch.object(REC, "token", return_value=None), mock.patch("sys.stdout"):
            self.assertEqual(REC.main(["--apply", "--state", self.state]), REC.CANNOT_LOOK)
        self.assertEqual(self.read("CVE-2026-0004")["state"], "released")

    def test_a_state_that_is_not_terminal_is_left_alone(self):
        """The reconciler's subject is publication; a `working` record is the worker's business."""
        self.record("CVE-2026-0005", "working")
        with mock.patch.object(REC, "token", return_value="t"), \
                mock.patch.object(REC, "on_public_main", return_value=True), \
                mock.patch("sys.stdout"):
            self.assertEqual(REC.main(["--apply", "--state", self.state]), 0)
        self.assertEqual(self.read("CVE-2026-0005")["state"], "working")


if __name__ == "__main__":
    unittest.main()
