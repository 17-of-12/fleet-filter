"""Recording `published` at the merge, where every merge path passes through.

Why this suite exists
---------------------
`published` was unreachable for a while (nothing wrote it, OA4), then reachable only from
`bin/pr-review-worker.sh`'s `merge_or_recut`, which covers the merges the worker performs. The
documented procedure tells a session to post its verdict and then merge with
`bin/publish-review.py --pr N --merge-only` itself, and that merge left the record where it was:
PR #126 merged at 2026-12-12T01:46:59Z and CVE-2026-105519 was still `released` seven minutes later;
CVE-2026-0342 has sat at `reviewing` since its own merge on 2026-12-11T01:54Z. Four records were
reconciled by hand because of it.

So the record is written where the merge happens. These tests pin the three answers that matters:
a release branch is recorded, a branch that is not a release is not touched at all, and an already
`published` record is left alone so a second merge attempt cannot append a duplicate history entry.
"""

import importlib.util
import pathlib
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "publish_review_record",
    pathlib.Path(__file__).resolve().parent.parent.parent / "bin" / "publish-review.py")
PUBLISH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PUBLISH)


def release(number, branch):
    """The two fields the recorder reads, in the shape the API answers them."""
    return {"number": number, "head": {"ref": branch}}


class BranchNamesTheCve(unittest.TestCase):
    def test_a_release_branch_names_its_cve(self):
        """The release lane pushes `release/<cve>`, so that is the only shape that moves a record."""
        self.assertEqual(PUBLISH.published_cve(release(126, "release/cve-2026-105519")),
                         "CVE-2026-105519")

    def test_a_drift_branch_names_nothing(self):
        """A drift publish carries the whole tree and is no evidence that any single CVE shipped."""
        self.assertIsNone(PUBLISH.published_cve(release(130, "release/drift-20261212")))

    def test_a_dependabot_branch_names_nothing(self):
        """A dependency bump is reconciled on the public tree by another lane and ships no exploit."""
        self.assertIsNone(PUBLISH.published_cve(release(131, "dependabot/cargo/gateway/rust-minor")))

    def test_a_missing_head_names_nothing(self):
        """The merge path may hold args rather than the document, so a missing head means read it."""
        self.assertIsNone(PUBLISH.published_cve({"number": 132}))


class Recording(unittest.TestCase):
    def setUp(self):
        """Record the calls each fake receives, so a test asserts the sequence and not only the answer."""
        self.answers = {}

    def fake_loop_state(self, *arguments):
        """Answer `show` from the state the test set and record every call it is given."""
        self.calls = getattr(self, "calls", [])
        self.calls.append(arguments)
        if arguments[0] == "show":
            return 0, '{"state": "%s"}' % self.answers.get("state", "released")
        return 0, ""

    def test_a_released_record_is_moved_to_published(self):
        """`released` is the private merge; the public merge is the moment the claim becomes true."""
        with mock.patch.object(PUBLISH, "loop_state", self.fake_loop_state):
            cve = PUBLISH.record_published("token", release(126, "release/cve-2026-105519"))
        self.assertEqual(cve, "CVE-2026-105519")
        self.assertEqual([call[0] for call in self.calls], ["show", "record"])
        record = self.calls[1]
        self.assertIn("--to", record)
        self.assertEqual(record[record.index("--to") + 1], "published")
        self.assertIn("CVE-2026-105519", record)
        because = record[record.index("--because") + 1]
        self.assertIn("#126", because)

    def test_a_reviewing_record_is_moved_to_published(self):
        """#123's merge left CVE-2026-0342 at `reviewing`, which is the same defect one state over."""
        self.answers["state"] = "reviewing"
        with mock.patch.object(PUBLISH, "loop_state", self.fake_loop_state):
            cve = PUBLISH.record_published("token", release(123, "release/cve-2026-0342"))
        self.assertEqual(cve, "CVE-2026-0342")
        self.assertEqual(len(self.calls), 2)

    def test_an_already_published_record_is_left_alone(self):
        """A merge is merged once, but a retried command must not append a second history entry."""
        self.answers["state"] = "published"
        with mock.patch.object(PUBLISH, "loop_state", self.fake_loop_state):
            cve = PUBLISH.record_published("token", release(126, "release/cve-2026-105519"))
        self.assertIsNone(cve)
        self.assertEqual([call[0] for call in self.calls], ["show"])

    def test_a_branch_that_is_not_a_release_records_nothing_and_asks_nothing(self):
        """Attributing a whole-tree merge to one CVE would be a guess, so nothing is asked or written."""
        with mock.patch.object(PUBLISH, "loop_state",
                               mock.MagicMock(side_effect=self.fake_loop_state)) as loop_state, \
                mock.patch.object(PUBLISH, "call") as call:
            cve = PUBLISH.record_published("token", release(130, "release/drift-20261212"))
        self.assertIsNone(cve)
        loop_state.assert_not_called()
        call.assert_not_called()

    def test_a_pull_request_fetched_without_a_head_is_read_once(self):
        """The verdict path merges with its arguments, so the branch may not be in the document."""
        with mock.patch.object(PUBLISH, "loop_state", self.fake_loop_state), \
                mock.patch.object(PUBLISH, "call",
                                  return_value=(200, release(126, "release/cve-2026-105519"))) as call:
            cve = PUBLISH.record_published("token", {"number": 126})
        call.assert_called_once()
        self.assertEqual(cve, "CVE-2026-105519")

    def test_a_record_that_cannot_be_written_does_not_turn_a_merge_into_a_failure(self):
        """The pull request is merged and the branch deleted by now; a print is the worst case."""
        def refuse(*arguments):
            """Answer the write with a failure, the way a read-only or full ledger would."""
            if arguments[0] == "show":
                return 0, '{"state": "released"}'
            return 1, ""
        with mock.patch.object(PUBLISH, "loop_state", refuse), \
                mock.patch("sys.stdout"):
            self.assertIsNone(PUBLISH.record_published("token", release(126, "release/cve-2026-105519")))


class MergeRequestRecords(unittest.TestCase):
    def test_a_successful_merge_records_published(self):
        """The merge itself is the trigger, not a later step a session may forget or perform elsewhere."""
        pr = {"number": 126, "head": {"ref": "release/cve-2026-105519", "sha": "a" * 40}}
        with mock.patch.object(PUBLISH, "wait_for_checks", return_value=None), \
                mock.patch.object(PUBLISH, "call", return_value=(200, {"message": "merged"})), \
                mock.patch.object(PUBLISH, "delete_release_branch"), \
                mock.patch.object(PUBLISH, "record_published") as record, \
                mock.patch("sys.stdout"):
            self.assertEqual(PUBLISH.merge_request("token", pr), 0)
        record.assert_called_once()
        self.assertEqual(record.call_args[0][1], pr)


if __name__ == "__main__":
    unittest.main()
