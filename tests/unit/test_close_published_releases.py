"""A release pull request whose CVE is already published is a leftover, not a review."""

import calendar
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
SPEC = importlib.util.spec_from_file_location("closer", ROOT / "bin" / "close-published-releases.py")
CLOSER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CLOSER)


def pull(number, ref, title):
    """A pull request shaped like the API's open rows."""
    return {"number": number, "title": title, "head": {"ref": ref}}


class ClosesLeftovers(unittest.TestCase):
    """Only a release pull request whose record reads published is closed."""

    def _run(self, pulls, records, extra=()):
        """Run main() against a scratch state dir; return (code, closed numbers, printed text)."""
        with tempfile.TemporaryDirectory() as state_dir:
            os.makedirs(os.path.join(state_dir, "lifecycle"))
            for cve, state in records.items():
                with open(os.path.join(state_dir, "lifecycle", cve + ".json"), "w") as handle:
                    json.dump({"state": state}, handle)
            closed = []
            with mock.patch.object(CLOSER, "token", return_value="t"), \
                    mock.patch.object(CLOSER, "open_releases", return_value=pulls), \
                    mock.patch.object(CLOSER, "close_pull",
                                      side_effect=lambda number, value, body: closed.append(number)):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = CLOSER.main(["--state", state_dir, *extra])
        return code, closed, out.getvalue()

    def test_a_published_release_pr_is_closed(self):
        """#169 on 2026-12-21: the record reads published, so the pull request is a leftover."""
        code, closed, _ = self._run(
            [pull(169, "release/cve-2026-151056", "signatures: CVE-2026-151056")],
            {"CVE-2026-151056": "published"})
        self.assertEqual(code, 0)
        self.assertEqual(closed, [169])

    def test_an_unpublished_release_pr_is_left_alone(self):
        """A release that still has work to do keeps its pull request."""
        _code, closed, _text = self._run(
            [pull(180, "release/cve-2026-999999", "signatures: CVE-2026-999999")],
            {"CVE-2026-999999": "reviewing"})
        self.assertEqual(closed, [])

    def test_a_dependabot_pr_is_never_closed(self):
        """The rule is for release leftovers; a bump is the machine check's, whatever a record says."""
        _code, closed, _text = self._run(
            [pull(146, "dependabot/cargo/x", "chore(deps): bump CVE-2026-151056")],
            {"CVE-2026-151056": "published"})
        self.assertEqual(closed, [])

    def test_dry_run_lists_without_acting(self):
        """The drift lane's dry run lists and does not comment or close."""
        code, closed, text = self._run(
            [pull(169, "release/cve-2026-151056", "signatures: CVE-2026-151056")],
            {"CVE-2026-151056": "published"}, extra=["--dry-run"])
        self.assertEqual(closed, [])
        self.assertIn("would close #169", text)
        self.assertEqual(code, 0)

    def test_the_drift_lane_closes_them_before_its_guard_looks(self):
        """Reconcile first, close second, then the guard - in that order, or the guard still defers."""
        source = (ROOT / "bin" / "publish-if-drift.sh").read_text()
        self.assertIn("close-published-releases.py", source)
        self.assertIn("--close-published-only", source)
        self.assertLess(source.index("reconcile-published.py"),
                        source.index("close-published-releases.py"))
        self.assertLess(source.index("close-published-releases.py"),
                        source.index("OPEN_RELEASE_JSON="))


class StaleReleases(unittest.TestCase):
    """A stale release pull request with no green gate is closed; a green gate is a merge candidate."""

    NOW = calendar.timegm(time.strptime("2026-12-21T00:00:00", "%Y-%m-%dT%H:%M:%S"))

    def _stalled(self, runs, created="2026-12-19T00:00:00Z"):
        """Ask stalled() about one release pull request with the given check runs."""
        pull = {"created_at": created, "head": {"sha": "abc"}}
        with mock.patch.object(CLOSER, "call", return_value={"check_runs": runs}):
            return CLOSER.stalled(pull, "t", self.NOW, 24)

    def test_a_failing_verdict_over_the_limit_is_closed(self):
        """A verdict of failure is work that was refused - it is not a merge candidate."""
        runs = [{"name": "gate", "conclusion": "success", "started_at": "2026-12-19T00:01:00Z"},
                {"name": "agent-review", "conclusion": "failure", "started_at": "2026-12-19T00:02:00Z"}]
        doomed, reason = self._stalled(runs)
        self.assertTrue(doomed)
        self.assertIn("agent-review verdict is failure", reason)

    def test_a_failed_gate_over_the_limit_is_closed(self):
        """A gate that failed is not green, whatever the verdict says."""
        runs = [{"name": "gate", "conclusion": "failure", "started_at": "2026-12-19T00:01:00Z"}]
        doomed, reason = self._stalled(runs)
        self.assertTrue(doomed)
        self.assertIn("gate is not green", reason)

    def test_no_gate_check_over_the_limit_is_closed(self):
        """Nothing reviewing it: a conflicted head gets no check run at all."""
        self.assertTrue(self._stalled([])[0])

    def test_a_green_gate_over_the_limit_is_kept(self):
        """Green means merge candidate; the janitor must not close the one outcome the loop wants."""
        runs = [{"name": "gate", "conclusion": "success", "started_at": "2026-12-19T00:01:00Z"}]
        self.assertFalse(self._stalled(runs)[0])

    def test_a_stale_gate_conclusion_that_is_not_success_is_closed(self):
        """`skipped` is not green: an enumerated FAILING set let such a gate block drift for ever."""
        runs = [{"name": "gate", "conclusion": "skipped", "started_at": "2026-12-19T00:01:00Z"}]
        self.assertTrue(self._stalled(runs)[0])

    def test_a_pull_request_updated_within_the_grace_window_is_kept(self):
        """A reused release branch republished minutes ago has no check runs yet; do not close it."""
        pull = {"created_at": "2026-12-19T00:00:00Z", "head": {"sha": "abc"},
                "updated_at": "2026-12-20T23:30:00Z"}
        with mock.patch.object(CLOSER, "call", return_value={"check_runs": []}):
            self.assertFalse(CLOSER.stalled(pull, "t", self.NOW, 24)[0])

    def test_a_fresh_release_is_never_closed(self):
        """Age is the first gate: a release PR inside the limit is the review lane's."""
        runs = [{"name": "gate", "conclusion": "failure", "started_at": "2026-12-20T23:00:00Z"}]
        self.assertFalse(self._stalled(runs, created="2026-12-20T22:00:00Z")[0])


class LostReleases(unittest.TestCase):
    """A `released` record with no open pull request is a session that died between merge and PR."""

    def _lost(self, state_name, pulls):
        """Run released_without_pr against a scratch lifecycle with one record."""
        with tempfile.TemporaryDirectory() as state_dir:
            lifecycle = os.path.join(state_dir, "lifecycle")
            os.makedirs(lifecycle)
            with open(os.path.join(lifecycle, "CVE-2026-146888.json"), "w") as handle:
                json.dump({"cve": "CVE-2026-146888", "state": state_name,
                           "state_at": "2026-12-20T22:00:00+00:00"}, handle)
            now = calendar.timegm(time.strptime("2026-12-21T01:00:00", "%Y-%m-%dT%H:%M:%S"))
            return CLOSER.released_without_pr(lifecycle, pulls, now)

    def test_a_released_record_with_no_pr_is_listed(self):
        """CVE-2026-146888: merged to main, the session died before opening the pull request."""
        self.assertEqual(["CVE-2026-146888"], self._lost("released", []))

    def test_a_released_record_with_an_open_pr_is_left(self):
        """A pull request naming the CVE is the release in flight, not a lost one."""
        pulls = [pull(176, "release/cve-2026-146888", "signatures: CVE-2026-146888")]
        self.assertEqual([], self._lost("released", pulls))

    def test_a_reviewing_record_is_not_republished(self):
        """`reviewing` is the review lane's; only `released` has no owner but this repair."""
        self.assertEqual([], self._lost("reviewing", []))


if __name__ == "__main__":
    unittest.main()
