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
import urllib.error
import urllib.parse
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
                    mock.patch.object(CLOSER, "prune_branches", return_value=0), \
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

    def test_main_calls_the_branch_sweep_after_closing(self):
        """The reconcile pass that closes leftovers also polices the public branch list."""
        with tempfile.TemporaryDirectory() as state_dir:
            calls = []
            with mock.patch.object(CLOSER, "token", return_value="t"), \
                    mock.patch.object(CLOSER, "open_releases", return_value=[]), \
                    mock.patch.object(CLOSER, "prune_branches",
                                      side_effect=lambda *a, **kw: calls.append((a, kw)) or 0):
                with contextlib.redirect_stdout(io.StringIO()):
                    CLOSER.main(["--state", state_dir, "--close-published-only"])
        self.assertEqual(1, len(calls))
        self.assertTrue(calls[0][1].get("open_heads") is not None)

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


class ReleaseBranchShapes(unittest.TestCase):
    """The drift guard and the closer agree on every release branch, not only two prefixes."""

    def test_generic_release_branches_are_releases_but_drift_branches_are_not(self):
        """A release/security-* PR must block drift publishing like a release/cve-* one."""
        for ref in ("release/cve-2026-0001", "release/2026-12-30-security",
                    "release/security-20261230"):
            self.assertTrue(CLOSER.is_release({"head": {"ref": ref}}), ref)
        for ref in ("release/drift-20261230", "dependabot/cargo/x", "main"):
            self.assertFalse(CLOSER.is_release({"head": {"ref": ref}}), ref)

    def test_the_drift_guard_uses_the_same_release_rule(self):
        """The shell guard must not fall back to the two old prefixes."""
        source = (ROOT / "bin" / "publish-if-drift.sh").read_text()
        self.assertIn('r.startswith("release/") and not r.startswith("release/drift-")', source)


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


class BranchPolice(unittest.TestCase):
    """Stale public branches are deleted; open, waiting and non-loop branches are left alone."""

    BRANCHES = [
        {"name": "main"}, {"name": "gh-pages"},
        {"name": "release/cve-2026-0001"},
        {"name": "release/cve-2026-0002"},
        {"name": "release/drift-20261216"},
        {"name": "dependabot/pip/example"},
        {"name": "release/cve-2026-0003"},
        {"name": "feature/human-branch"},
    ]

    def _prune(self, state_dir, dry_run=False, delete_status=204):
        """Run prune_branches over the fixture branches and return (failed, deleted, text)."""
        pulls = {
            "release/drift-20261216": [{"state": "closed"}],
            "dependabot/pip/example": [{"state": "closed"}],
            "release/cve-2026-0002": [{"state": "closed"}],
        }
        deleted = []
        failures = []

        def deleter(value, branch):
            """Record one delete call and answer the configured status."""
            if delete_status in (204, 404):
                deleted.append(branch)
            else:
                failures.append(branch)
            return delete_status

        with mock.patch.object(CLOSER, "list_branches", return_value=self.BRANCHES), \
                mock.patch.object(CLOSER, "branch_pulls",
                                  side_effect=lambda value, branch: pulls.get(branch, [])), \
                mock.patch.object(CLOSER, "delete_branch", side_effect=deleter):
            out = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                failed = CLOSER.prune_branches("t", state_dir, dry_run=dry_run,
                                               open_heads={"release/cve-2026-0003"})
        return failed, deleted, failures, out.getvalue() + err.getvalue()

    def _state_dir(self, tmp):
        """Seed lifecycle records: one published CVE, one still in flight."""
        os.makedirs(os.path.join(tmp, "lifecycle"), exist_ok=True)
        with open(os.path.join(tmp, "lifecycle", "CVE-2026-0001.json"), "w") as handle:
            json.dump({"state": "published"}, handle)
        with open(os.path.join(tmp, "lifecycle", "CVE-2026-0002.json"), "w") as handle:
            json.dump({"state": "reviewing"}, handle)
        return tmp

    def test_only_branches_with_no_live_owner_and_nothing_waiting_are_deleted(self):
        """Published CVEs, closed drift/dependabot branches go; main, open, requeued and human stay."""
        with tempfile.TemporaryDirectory() as tmp:
            failed, deleted, _failures, _text = self._prune(self._state_dir(tmp))
        self.assertEqual(0, failed)
        self.assertEqual(sorted(deleted), ["dependabot/pip/example", "release/cve-2026-0001",
                                           "release/drift-20261216"])

    def test_a_dry_run_names_the_branches_and_deletes_nothing(self):
        """The reconcile lane's dry run reports what would go without touching a ref."""
        with tempfile.TemporaryDirectory() as tmp:
            failed, deleted, _failures, text = self._prune(self._state_dir(tmp), dry_run=True)
        self.assertEqual(0, failed)
        self.assertEqual([], deleted)
        self.assertIn("would delete branch release/cve-2026-0001", text)

    def test_a_refused_delete_is_counted_not_swallowed(self):
        """A 422 from the refs API fails the lane's status instead of pretending the branch is gone."""
        with tempfile.TemporaryDirectory() as tmp:
            failed, deleted, _failures, text = self._prune(self._state_dir(tmp), delete_status=422)
        self.assertEqual(3, failed)
        self.assertEqual([], deleted)
        self.assertIn("HTTP 422", text)


class NetworkReads(unittest.TestCase):
    """The three network helpers run as code here; only the socket is mocked (friction item 35).

    BranchPolice above patches list_branches, branch_pulls and delete_branch, so every test in that
    class passes whether the helpers page or not - and the one suite that does patch open_releases
    covers the other three by name only. These cases call the real functions over a fake urlopen so
    the pagination the code promises is what the test measures: each one names the URLs the code
    actually asked for, so a single-page read of any of the four endpoints fails it.
    """

    class _Response:
        """A urlopen answer: a JSON body for json.load and the status delete_branch returns."""

        def __init__(self, payload, status=200):
            """Hold the JSON body the caller will read and the status code it will see."""
            self.body = json.dumps(payload).encode()
            self.status = status

        def read(self):
            """The encoded body, which is all json.load and delete_branch ever take from it."""
            return self.body

        def __enter__(self):
            """Yield self, so `with urlopen(...)` works the way the module uses it."""
            return self

        def __exit__(self, *_exc):
            """Close quietly; the client never raises out of the with-block."""
            return False

    def _route(self, pages):
        """Serve each request from {url: response-or-error}; return (urlopen, requests_asked)."""
        asked = []

        def urlopen(request, timeout=30):
            """Answer one API call from the table, recording the method and URL it was asked for."""
            if request.full_url not in pages:
                raise AssertionError("unexpected request: %s" % request.full_url)
            asked.append((request.get_method(), request.full_url))
            answer = pages[request.full_url]
            if isinstance(answer, Exception):
                raise answer
            return answer

        return urlopen, asked

    def _patches(self, urlopen):
        """Run the block with the module's urlopen replaced by the router."""
        return mock.patch.object(CLOSER.urllib.request, "urlopen", side_effect=urlopen)

    def _pulls_url(self, query):
        """The URL one /pulls page of this query resolves to."""
        return CLOSER.API + "/pulls?" + query

    def test_branch_pulls_pages_past_a_full_first_page(self):
        """100 closed PRs on page one cannot be the answer when page two holds three more."""
        first = [{"number": n, "state": "closed"} for n in range(100)]
        second = [{"number": n, "state": "closed"} for n in range(100, 103)]
        pages = {
            self._pulls_url("state=all&head=17-of-12%3Arelease%2Fcve-2026-0001"
                            "&per_page=100&page=1"): self._Response(first),
            self._pulls_url("state=all&head=17-of-12%3Arelease%2Fcve-2026-0001"
                            "&per_page=100&page=2"): self._Response(second),
        }
        urlopen, asked = self._route(pages)
        with self._patches(urlopen):
            pulls = CLOSER.branch_pulls("t", "release/cve-2026-0001")
        self.assertEqual(103, len(pulls))
        self.assertEqual([("GET", url) for url in sorted(pages)], asked)

    def test_open_releases_pages_past_a_full_first_page(self):
        """The list prune_branches refuses to delete beside is not a single page either."""
        first = [{"number": n, "head": {"ref": "release/cve-2026-%04d" % n}} for n in range(100)]
        second = [{"number": n, "head": {"ref": "release/cve-2026-%04d" % n}} for n in range(100, 102)]
        pages = {self._pulls_url("state=open&per_page=100&page=1"): self._Response(first),
                 self._pulls_url("state=open&per_page=100&page=2"): self._Response(second)}
        urlopen, asked = self._route(pages)
        with self._patches(urlopen):
            pulls = CLOSER.open_releases("t")
        self.assertEqual(102, len(pulls))
        self.assertEqual([("GET", url) for url in sorted(pages)], asked)

    def test_list_branches_pages_past_a_full_first_page(self):
        """A 27-branch repository fits one page today; the sweep must still see the 28th."""
        first = [{"name": "release/drift-2026%04d" % n} for n in range(100)]
        second = [{"name": "release/drift-20261228"}, {"name": "release/drift-20261229"}]
        pages = {CLOSER.API + "/branches?per_page=100&page=1": self._Response(first),
                 CLOSER.API + "/branches?per_page=100&page=2": self._Response(second)}
        urlopen, asked = self._route(pages)
        with self._patches(urlopen):
            branches = CLOSER.list_branches("t")
        self.assertEqual(102, len(branches))
        self.assertEqual([("GET", url) for url in sorted(pages)], asked)

    def test_a_page_that_is_not_a_list_is_refused_rather_than_read_as_empty(self):
        """An error shaped like a body raises instead of becoming "no pull requests exist"."""
        pages = {self._pulls_url("state=all&head=17-of-12%3Arelease%2Fcve-2026-0001"
                                 "&per_page=100&page=1"): self._Response({"message": "Not Found"})}
        urlopen, _asked = self._route(pages)
        with self._patches(urlopen):
            with self.assertRaises(ValueError):
                CLOSER.branch_pulls("t", "release/cve-2026-0001")

    def test_delete_branch_returns_the_status_it_was_answered(self):
        """204 and 404 are both gone and 422 comes back as 422, as prune_branches' caller reads it."""
        url = CLOSER.API + "/git/refs/heads/release/drift-20261216"
        for status in (204, 404):
            urlopen, asked = self._route({url: self._Response("", status=status)})
            with self._patches(urlopen):
                self.assertEqual(status, CLOSER.delete_branch("t", "release/drift-20261216"))
            self.assertEqual([("DELETE", url)], asked)
        refused = urllib.error.HTTPError(url, 422, "Unprocessable Entity", dict(), None)
        urlopen, _asked = self._route({url: refused})
        with self._patches(urlopen):
            self.assertEqual(422, CLOSER.delete_branch("t", "release/drift-20261216"))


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
