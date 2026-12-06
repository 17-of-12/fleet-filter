"""The closure paths: a record that reaches the end, a claim that stops a double review, a stale PR that
does not block publishing, and a digest that says what it could not read.

Four findings from the orchestrator audit (OA4, OA6, OA7, OA8). Each assertion names the behaviour that
was missing, not the shape of the code that now provides it - except where the code shape *is* the
behaviour, which for a shell script it sometimes is.
"""

import importlib.util
import os
import shutil
import tempfile
import unittest
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def read(*parts):
    """One file from the repository."""
    with open(os.path.join(ROOT, *parts)) as handle:
        return handle.read()


def load(name, filename):
    """Import a bin/ script that is not a module."""
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "bin", filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RecordReachesTheEnd(unittest.TestCase):
    """OA4: nothing wrote `reviewing` or `published`, so the success states were unreachable."""

    def test_opening_the_release_pull_request_records_reviewing(self):
        """A record that stops at `released` describes a pull request that may never be reviewed."""
        self.assertIn("--to reviewing", read("bin", "release-cve.sh"))

    def test_a_merge_records_published(self):
        """The merge is the only moment the claim becomes true in public."""
        worker = read("bin", "pr-review-worker.sh")
        self.assertIn("--to published", worker)
        self.assertIn("cve_of_pr", worker)


class OneLanePerPull_Request(unittest.TestCase):
    """OA6: the worker reviews its own release, and the timer selected the same PR again."""

    def test_the_selector_has_a_grace_window_and_a_claim(self):
        """Ten minutes after a release opens, the session that opened it is usually still working."""
        source = read("bin", "prs-needing-review.py")
        self.assertIn("grace_minutes", source)
        self.assertIn("def claim(", source)
        self.assertIn('entry["why"] = "young"', source)
        self.assertIn("O_CREAT | os.O_EXCL", source)

    def test_the_worker_claims_and_releases(self):
        """A claim nobody releases costs the lane one grace window per pull request."""
        worker = read("bin", "pr-review-worker.sh")
        self.assertIn("--claim", worker)
        self.assertIn("trap release_claim EXIT", worker)


class AStuckReleaseDoesNotBlockPublishing(unittest.TestCase):
    """OA7: a red release PR blocked the drift lane for ever, and nothing aged it out."""

    def test_the_publisher_ages_a_stale_release(self):
        """Deferring to a branch that never merges is not a guard, it is a stop."""
        source = read("bin", "publish-if-drift.sh")
        self.assertIn("repo_python() {", source)
        self.assertIn("release-pr-age.py", source)
        self.assertIn("FLEET_FILTER_RELEASE_STALE_HOURS", source)
        # Requeued rather than parked: a red release PR is usually red from a lane defect that has since
        # been fixed, and the loop can re-cut its own work. When no CVE can be read from the branch or
        # the title, the pull request is closed with a comment and no loop-state record is written -
        # there is no key to park, so nothing is requeued into the wrong item either.
        self.assertIn("--to decided --force", source)
        self.assertIn("re-cut after stale release", source)
        self.assertIn("could not measure the age of", source)

    def test_finished_work_is_reconciled_by_the_ledger(self):
        """A `.json.done` queue entry and a `working` record is a record nobody closed.

        CVE-2026-87887 sat at `working` for three days after its release merged, because reconcile only
        walked `.json` entries and never saw the retired one; the dispatcher then ordered a session to
        finish work that was already finished. The ledger is the evidence of record, so the reconciler
        reads it rather than inferring from a queue file any lane could have written.
        """
        source = read("bin", "loop-state.py")
        self.assertIn('.json.done', source)
        self.assertIn("def ledger_status(", source)
        self.assertIn('record["state"] == "working"', source)

    def test_the_age_helper_reports_hours_and_number(self):
        """The guard needs two numbers: how long, and which pull request to close."""
        source = read("bin", "release-pr-age.py")
        self.assertIn("%.1f %d", source)

    def test_the_guard_believes_the_close_before_it_acts(self):
        """Acting on a pull request that is still open re-recorded the same decision on every later run."""
        source = read("bin", "publish-if-drift.sh")
        self.assertIn("${CLOSED:0:1}", source)
        self.assertLess(source.index("-o /dev/null -w '%{http_code}' -X PATCH"),
                        source.index("--to decided --force"),
                        "the close has to be confirmed before the record is written")

    def test_a_failed_drift_measurement_is_not_reported_as_a_number(self):
        """rev-list succeeds against a stale ref, so the fetch result is part of the measurement."""
        source = read("bin", "ops-watch.py")
        self.assertIn("fetch.returncode", source)


class TheDigestKnowsWhenItIsBlind(unittest.TestCase):
    """OA8: a failed journal read printed 'nothing failed', which is a claim the run did not earn."""

    def setUp(self):
        """Load the digest fresh, with an empty failure list."""
        self.digest = load("digest_closure", "digest.py")

    def test_a_failed_command_is_remembered(self):
        """The banner used to depend on one probe; every failed read now counts."""
        self.digest.run("definitely-not-a-command-here")
        self.assertTrue(self.digest.BLIND)

    def test_the_banner_names_what_could_not_be_read(self):
        """'Unknown, not absent' needs the list, or the reader cannot judge what to trust."""
        self.digest.note_blind("journalctl")
        lines, _ = self.digest.build()
        text = "\n".join(lines)
        self.assertIn("BLIND", text)
        self.assertIn("journalctl", text)

    def test_a_failed_github_read_is_remembered_not_only_a_missing_token(self):
        """A minted token plus an unreachable API used to return None in silence: the one probe the
        banner used to trust, with its result thrown away."""
        self.digest.run = lambda *args, **kwargs: "token-for-the-test"
        real_exists = self.digest.os.path.exists
        self.digest.os.path.exists = lambda path: True
        real = urllib.request.urlopen

        def broken(*args, **kwargs):
            """Stand in for an unreachable API: the failure that used to return None in silence."""
            raise OSError("network unreachable")

        urllib.request.urlopen = broken
        try:
            self.assertIsNone(self.digest.api("/pulls?state=open&per_page=1"))
        finally:
            urllib.request.urlopen = real
            self.digest.os.path.exists = real_exists
        self.assertTrue(any("/pulls?state=open" in blind for blind in self.digest.BLIND))


class ClaimsOnlyThePullRequestItSelected(unittest.TestCase):
    """OA6, second half: a claim must cover the pull request the lane works, not every candidate."""

    def setUp(self):
        """Point the state directory at a temporary tree, as the worker's `:-` default does."""
        self.selector = load("prs_needing_review_closure", "prs-needing-review.py")
        self.state = tempfile.mkdtemp()
        self.saved = os.environ.get("FLEET_FILTER_STATE")
        os.environ["FLEET_FILTER_STATE"] = self.state

    def tearDown(self):
        """Restore the environment the other tests inherit."""
        if self.saved is None:
            os.environ.pop("FLEET_FILTER_STATE", None)
        else:
            os.environ["FLEET_FILTER_STATE"] = self.saved
        shutil.rmtree(self.state, ignore_errors=True)

    def test_the_claim_lands_where_the_worker_releases_it(self):
        """The Python selector and the bash `rm -f` must agree on one path, empty value included."""
        self.assertTrue(self.selector.claim(78, True))
        self.assertTrue(os.path.exists(os.path.join(self.state, "review-claims", "78")))
        self.assertFalse(self.selector.claim(78, True), "a fresh claim must be refused")

    def test_the_claim_is_taken_after_the_backoff_rule_not_before(self):
        """A pull request rejected on backoff used to leave a 90-minute claim on a review it never did."""
        source = read("bin", "prs-needing-review.py")
        backoff = source.index('if why != "merge" and recent_failure(state.get("agent-review")')
        claim = source.index('if not claim(pull["number"], args.claim):')
        self.assertLess(backoff, claim, "claiming before the backoff check orphans claims")


if __name__ == "__main__":
    unittest.main()
