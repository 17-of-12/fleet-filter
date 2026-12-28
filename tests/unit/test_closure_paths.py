"""The closure paths: a record that reaches the end, a claim that stops a double review, a stale PR that
does not block publishing, and a digest that says what it could not read.

Four findings from the orchestrator audit (OA4, OA6, OA7, OA8). Each assertion names the behaviour that
was missing, not the shape of the code that now provides it - except where the code shape *is* the
behaviour, which for a shell script it sometimes is.
"""

import importlib.util
import os
import subprocess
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

    def test_a_lost_reviewing_transition_is_reported_rather_than_swallowed(self):
        """CVE-2026-128988: PR #161 opened, the record stayed `working`, and `|| true` hid the why."""
        release = read("bin", "release-cve.sh")
        self.assertIn("did not move to reviewing", release)
        self.assertNotIn("--owner release >/dev/null 2>&1 || true", release)

    def test_the_drain_does_not_move_a_reviewed_record_back_to_released(self):
        """CVE-2026-150630 read `released` 48 seconds after #164 merged and `published` was written."""
        drain = read("bin", "cve-worker-drain.sh")
        self.assertIn("reviewing|published) ;;", drain)
        self.assertIn("belongs to the review lane", drain)

    def test_a_failed_session_retires_the_item_when_the_record_says_reviewing(self):
        """CVE-2026-150739: reviewing at 23:05, the ceiling at 23:44, and the .json sat in the queue since."""
        drain = read("bin", "cve-worker-drain.sh")
        self.assertIn("the release lane owns it after the session, queue entry retired", drain)

    def test_a_merged_worktree_retires_with_the_record_released(self):
        """CVE-2026-150728 and 146888: merged to main, then the session hit its ceiling before the PR."""
        drain = read("bin", "cve-worker-drain.sh")
        self.assertIn("session exited ${status} after the merge", drain)

    def test_the_drain_survives_work_state_exiting_non_zero(self):
        """work-state exits 10 for ahead; set -e killed the drain at the assignment before the retire.

        CVE-2026-150185, CVE-2026-150739 and CVE-2026-151070 all hit it: the drain exited 10 the moment
        it read `ahead`, so the ceiling park and the reviewing retire below that line never ran.
        """
        drain = read("bin", "cve-worker-drain.sh")
        self.assertEqual(drain.count("| head -1 || true)"), 2)

    @unittest.skipUnless(os.path.exists(os.path.join(ROOT, "bin", "publish-review.py")),
                         "bin/publish-review.py stays private, so its body cannot be read in the "
                         "published tree (the same exclusion bin/export-public.py records for its "
                         "own suites)")
    def test_a_merge_records_published(self):
        """The merge is the only moment the claim becomes true in public, so it is recorded at the merge.

        The record used to be written by the worker after `--merge-only` returned 0, which covered only
        the merges the worker performed: PR #126 merged inside its session at 01:46:59Z and
        CVE-2026-105519 was still `released` when it was read seven minutes later. The tool that
        performs the merge writes the record now, so the session, the worker and the machine mode all
        get it.
        """
        publish = read("bin", "publish-review.py")
        self.assertIn('"--to", "published"', publish)
        self.assertIn("def record_published(", publish)
        worker = read("bin", "pr-review-worker.sh")
        self.assertIn("record_published", worker)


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
        drift = read("bin", "publish-if-drift.sh")
        # The resolver lives once, in bin/repo-python.sh, and the script sources it: fifteen copies of
        # this function drifted apart (release-cve.sh needed an argument, rehearse-failures.sh a
        # default for an unset $REPO), so the check is that the publisher still has one.
        self.assertIn('. "${REPO}/bin/repo-python.sh"', drift)
        # The aging itself moved from the bash guard into the Python janitor (reconcile lane), which
        # owns the whole release-PR lifecycle and runs every 30 minutes rather than only on a drift
        # pass the guard could block.
        source = read("bin", "close-published-releases.py")
        self.assertIn("FLEET_FILTER_RELEASE_STALE_HOURS", source)
        # Requeued rather than parked: a red release PR is usually red from a lane defect that has since
        # been fixed, and the loop can re-cut its own work. When no CVE can be read from the branch or
        # the title, the pull request is closed with a comment and no loop-state record is written -
        # there is no key to park, so nothing is requeued into the wrong item either.
        self.assertIn('"--to", "decided", "--force"', source)
        self.assertIn("re-cut after stale release", source)
        self.assertIn("could not close", source)

    def test_release_cve_has_a_pr_only_repair(self):
        """A session that merged to main and died before the PR leaves released + no PR; this repairs it."""
        source = read("bin", "release-cve.sh")
        self.assertIn("--pr-only)", source)
        self.assertIn('if [ "$PR_ONLY" -eq 0 ]; then', source)

    def test_the_guard_never_downgrades_a_published_record(self):
        """CVE-2026-128988 was forced published->decided by the guard and requeued though it was out."""
        source = read("bin", "close-published-releases.py")
        self.assertIn('if record_state(cve, args.state) == "published":', source)
        self.assertIn("already reads `published`", source)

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

    def test_the_guard_believes_the_close_before_it_acts(self):
        """Acting on a pull request that is still open re-recorded the same decision on every later run."""
        source = read("bin", "close-published-releases.py")
        # close_pull raises on any non-2xx answer (urlopen), so the record is only written once the
        # close is confirmed: the comment-and-close precedes the loop-state record in the aging loop.
        self.assertIn("def close_pull", source)
        self.assertIn("with urllib.request.urlopen(request, timeout=30) as response:", source)
        self.assertLess(source.index("Closed automatically: measured open"),
                        source.index('"loop-state.py"'),
                        "the close has to be confirmed before the record is written")

    def test_the_guard_reads_the_gate_before_it_closes(self):
        """G1: the close was decided by age alone while the comment and the echo claimed a gate.

        The behaviour is replayed end to end by the lane rehearsal (case G: a green gate over the age
        limit must leave the pull request open). What is pinned here is the shape that makes that
        possible - a check-run read for the `gate` check, before the close, and a posted comment that
        names which measurement it used.
        """
        source = read("bin", "close-published-releases.py")
        self.assertIn("/check-runs?per_page=100", source)
        self.assertIn('"gate")', source)
        self.assertLess(source.index("/check-runs?per_page=100"),
                        source.index("Closed automatically: measured open"),
                        "the gate has to be measured before the pull request is closed")

    def test_the_stale_measurement_reads_the_review_verdict_too(self):
        """A green gate is not a merge candidate on its own: the verdict is the other half.

        The guard measured `gate` alone, so a release pull request whose agent-review verdict was a
        failure was never closed and never published past - every hour, for ever - and it blocked every
        drift publish behind it, because this lane defers to every open release branch. Lane case I of
        the rehearsal replays it end to end; pinned here is the shape: the same check-run read looks for
        `agent-review`, and the close reason carries whichever measurement decided it.
        """
        source = read("bin", "close-published-releases.py")
        self.assertIn('"agent-review")', source)
        self.assertIn('verdict_said != "success" and verdict_said not in WAITING', source)
        # The reason is one string for both measurements, and the record quotes it: a reason that can
        # only say "the gate was red" is a lie when the gate was green and the verdict was not.
        self.assertIn("the agent-review verdict is %s", source)
        self.assertIn("closed after %.0fh: %s; re-cut from current main", source)
        self.assertIn("limit, and %s", source)
        self.assertNotIn("without a green gate", source,
                         "the record claims a red gate for a close the verdict decided")
        self.assertIn("the gate is not green - it reported %s", source)

    def test_a_failed_drift_measurement_is_not_reported_as_a_number(self):
        """rev-list succeeds against a stale ref, so the fetch result is part of the measurement."""
        source = read("bin", "ops-watch.py")
        self.assertIn("fetch.returncode", source)

    def test_the_export_is_measured_against_the_tree_it_was_built_from(self):
        """Friction-68: PR #88 shipped seven paths from a tree that published eleven, and was green.

        The publisher checked one thing about the export directory - that `README.md` is there - which a
        short export always passes, so a release narrower than its own tree could be reviewed, approved
        and shipped without anybody noticing. The behaviour is replayed as lane J of the rehearsal; what
        is pinned here is the shape that makes it impossible: the export the run publishes is the one it
        measures, the measurement is the exporter's own list rather than a second publish rule written
        in bash (friction-12), and the refusal happens before the publish call, not after it.
        """
        source = read("bin", "publish-if-drift.sh")
        self.assertIn('--check "$EXPORT_DIR"', source)
        self.assertIn("refusing to publish", source)
        self.assertLess(source.index("EXPORT_DIR=$(build_export)"), source.index('--check "$EXPORT_DIR"'),
                        "the check has to judge the export the run built, not another one")
        self.assertLess(source.index('--check "$EXPORT_DIR"'),
                        source.index('--export-dir "$EXPORT_DIR" --dry-run'),
                        "the check has to gate the publish, not follow it")
        # The answer comes from the exporter itself, so it cannot drift from the tool that ships files.
        self.assertIn('"${REPO}/bin/export-public.py" --check', source)


class TheDigestKnowsWhenItIsBlind(unittest.TestCase):
    """OA8: a failed journal read printed 'nothing failed', which is a claim the run did not earn.

    G5 is the same class of defect one step further out: a missing state directory printed
    `work queue: 0 item(s)` - a measured-looking zero - and an unreadable one raised out of `build()`,
    so no page was written at all and the previous day's page silently stood as today's.
    """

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

    def test_a_missing_state_directory_is_rendered_as_such(self):
        """G5: `os.path.isdir(QUEUE)` false printed the same '0 item(s)' an empty queue prints."""
        with tempfile.TemporaryDirectory() as tmp:
            self.digest.QUEUE = os.path.join(tmp, "workqueue")
            lines, _ = self.digest.build()
        text = "\n".join(lines)
        self.assertIn("no work queue at", text)
        self.assertNotIn("work queue: 0 item(s)", text)

    def test_an_empty_state_directory_is_still_zero_items(self):
        """The other side of the same distinction: present and empty is a real measurement of zero."""
        with tempfile.TemporaryDirectory() as tmp:
            self.digest.QUEUE = tmp
            lines, _ = self.digest.build()
        text = "\n".join(lines)
        self.assertIn("work queue: 0 item(s)", text)
        self.assertNotIn("no work queue at", text)

    def test_a_queue_path_that_is_not_a_directory_still_produces_a_page(self):
        """G5: the read raised out of build(), so main() wrote nothing at all.

        A queue path that is a file is the OSError case a test can build without a permission change:
        os.listdir raises NotADirectoryError. The page has to appear, and the banner has to say the
        queue could not be read - the old code printed a measured-looking `0 item(s)` instead.
        """
        with tempfile.TemporaryDirectory() as tmp:
            self.digest.QUEUE = os.path.join(tmp, "workqueue")
            with open(self.digest.QUEUE, "w") as handle:
                handle.write("not a directory\n")
            self.digest.OUT_DIR = os.path.join(tmp, "digest")
            self.assertEqual(self.digest.main([]), 0, "the digest raised instead of writing a page")
            pages = os.listdir(self.digest.OUT_DIR)
            self.assertEqual(len(pages), 1, "no page was written for an unreadable queue")
            with open(os.path.join(self.digest.OUT_DIR, pages[0])) as handle:
                text = handle.read()
        self.assertIn("BLIND", text)
        self.assertIn("work queue", text)
        self.assertIn("unknown (could not be read)", text)

    def test_a_queue_directory_that_cannot_be_listed_still_produces_a_page(self):
        """The case that raised: a directory that exists and that this run may not read.

        Skipped where the directory is still readable after chmod (a root-owned test runner), because
        the failure cannot be manufactured there - a skip is reported, not silently passed.
        """
        with tempfile.TemporaryDirectory() as tmp:
            queue = os.path.join(tmp, "workqueue")
            os.makedirs(queue)
            os.chmod(queue, 0o000)
            try:
                try:
                    os.listdir(queue)
                except OSError:
                    pass
                else:
                    self.skipTest("the queue directory is still readable: cannot manufacture the failure")
                self.digest.QUEUE = queue
                self.digest.OUT_DIR = os.path.join(tmp, "digest")
                self.assertEqual(self.digest.main([]), 0, "the digest raised instead of writing a page")
                pages = os.listdir(self.digest.OUT_DIR)
                self.assertEqual(len(pages), 1, "no page was written for an unreadable queue")
                with open(os.path.join(self.digest.OUT_DIR, pages[0])) as handle:
                    text = handle.read()
            finally:
                # Before the temporary directory is removed, or the removal itself fails.
                os.chmod(queue, 0o700)
        self.assertIn("BLIND", text)
        self.assertIn("unknown (could not be read)", text)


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


class ThePublishDirtyCheck(unittest.TestCase):
    """A file no commit can carry must not stop publication.

    `git archive HEAD` is what gets exported, so an untracked file cannot make a broken HEAD look
    green. Refusing on one anyway took publication down for eight hours on 2026-12-13: a 22 MB
    ImageMagick `sys` at the root failed every drift pass from 05:13 with `?? sys` while ten commits
    waited to go out.
    """

    def setUp(self):
        """A throwaway repository holding the script and the few things it sources."""
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(os.path.join(self.repo, "bin"))
        os.makedirs(os.path.join(self.repo, "config"))
        shutil.copy(os.path.join(ROOT, "bin", "publish-if-drift.sh"), os.path.join(self.repo, "bin"))
        # The script sources the one repo_python resolver, from $REPO/bin when it is there.
        shutil.copy(os.path.join(ROOT, "bin", "repo-python.sh"), os.path.join(self.repo, "bin"))
        self.stub("bin/token-file.sh", 'FLEET_FILTER_TOKEN_FILE=%s/token\nexport FLEET_FILTER_TOKEN_FILE\n'
                  % self.tmp)
        self.stub("bin/worktree-lock.sh", 'worktree_lock() { shift 2; "$@"; }\n')
        self.stub("bin/export-public.py", "import sys\nsys.exit(0)\n")
        self.stub("bin/reconcile-published.py", "import sys\nsys.exit(0)\n")
        self.stub("bin/publish-public.sh", 'echo "public tree is current"\n')
        self.stub("bin/github-token.py", 'echo token\n')
        with open(os.path.join(self.repo, "config", "lanes.json"), "w") as handle:
            handle.write("{}\n")
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "init")

    def stub(self, name, body):
        """Write an executable stand-in for a command the script calls."""
        path = os.path.join(self.repo, name)
        shebang = "#!/usr/bin/env python3\n" if name.endswith(".py") else "#!/bin/bash\n"
        with open(path, "w") as handle:
            handle.write(shebang + body)
        os.chmod(path, 0o755)

    def git(self, *args):
        """Run git in the throwaway repository."""
        return subprocess.run(["git", "-C", self.repo] + list(args), capture_output=True, text=True)

    def run_drift(self):
        """A dry run of the drift script; it stops at the stubbed export, which is past the check."""
        env = dict(os.environ)
        env.update({"FLEET_FILTER_REPO": self.repo, "FLEET_FILTER_STATE": self.tmp,
                    "FLEET_FILTER_PUBLISH_LOCK": os.path.join(self.tmp, "lock"),
                    "FLEET_FILTER_GATE_LOG": os.path.join(self.tmp, "gate.log")})
        return subprocess.run(["bash", os.path.join(self.repo, "bin", "publish-if-drift.sh"),
                               "--dry-run"], capture_output=True, text=True, env=env)

    def test_an_untracked_file_is_named_and_ignored(self):
        """The dirty refusal is not what stops a run holding only a foreign file at the root."""
        with open(os.path.join(self.repo, "sys"), "w") as handle:
            handle.write("%!PS-Adobe-3.0\n")
        done = self.run_drift()
        self.assertIn("ignoring untracked file", done.stdout)
        self.assertNotIn("the working tree is dirty", done.stdout)

    def test_a_modified_tracked_file_still_refuses(self):
        """Uncommitted work is the case the refusal exists for: HEAD is not what the gate saw."""
        with open(os.path.join(self.repo, "config", "lanes.json"), "w") as handle:
            handle.write('{"cadence_seconds": 1}\n')
        done = self.run_drift()
        self.assertIn("the working tree is dirty", done.stdout)
        self.assertEqual(done.returncode, 1)


class TheDriftPassReadsTheGateAsThreeAnswers(unittest.TestCase):
    """friction-208: a gate that could not run (75) is a deferral, not a failed publish-drift lane.

    `bin/check.sh --all` answers 0 passed, 1 failed and 75 could-not-run (friction-194: another lane held
    the cargo lock). The drift lane ran it under `if !`, so 75 became "the gate failed": the journal for
    2026-12-23 16:57Z reads `publish-if-drift: the gate failed (rust: cargo lock)` and the digest charged
    the loop a lane failure while the tree was fine. The publish-public call below the gate had the same
    shape through a `tail -3` pipeline (friction-197 gave publish-public its own 75). Both are pinned
    here by running the real script against stubs that answer each stage: 75 in, 75 out, and nothing
    published; 1 in, 1 out.
    """

    def setUp(self):
        """A throwaway repository with every stage after the dirty check stubbed and logging its calls."""
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(os.path.join(self.repo, "bin"))
        os.makedirs(os.path.join(self.repo, "config"))
        self.calls = os.path.join(self.tmp, "publish-calls.log")
        shutil.copy(os.path.join(ROOT, "bin", "publish-if-drift.sh"), os.path.join(self.repo, "bin"))
        shutil.copy(os.path.join(ROOT, "bin", "repo-python.sh"), os.path.join(self.repo, "bin"))
        self.stub("bin/token-file.sh", 'FLEET_FILTER_TOKEN_FILE=%s/token\nexport FLEET_FILTER_TOKEN_FILE\n'
                  % self.tmp)
        self.stub("bin/worktree-lock.sh", 'worktree_lock() { shift 2; "$@"; }\n')
        self.stub("bin/reconcile-published.py", "import sys\nsys.exit(0)\n")
        self.stub("bin/close-published-releases.py", "import sys\nsys.exit(0)\n")
        self.stub("bin/check.sh", 'echo "rust: cargo lock FAIL"\nexit "${STUB_GATE_RC:-0}"\n')
        self.stub("bin/export-public.py",
                  "import os, sys\n"
                  "args = sys.argv[1:]\n"
                  "if '--out' in args:\n"
                  "    out = args[args.index('--out') + 1]\n"
                  "    os.makedirs(out, exist_ok=True)\n"
                  "    open(os.path.join(out, 'README.md'), 'w').write('# Public\\n')\n"
                  "sys.exit(0)\n")
        self.stub("bin/github-token.py", 'print("ghs_stub")\n')
        self.stub("bin/publish-open-pr.py", 'print("42")\n')
        self.stub("bin/publish-public.sh", (
            'echo "$*" >> %s\n'
            'case " $* " in\n'
            '  *" --dry-run "*) printf "changes to publish:\\n   M README.md\\n"; exit 0 ;;\n'
            'esac\n'
            'exit "${STUB_PUBLISH_RC:-0}"\n' % self.calls))
        stubs = os.path.join(self.tmp, "stubs")
        os.makedirs(stubs)
        with open(os.path.join(stubs, "curl"), "w") as handle:
            handle.write("#!/bin/bash\necho '[]'\n")
        os.chmod(os.path.join(stubs, "curl"), 0o755)
        with open(os.path.join(self.repo, "config", "lanes.json"), "w") as handle:
            handle.write("{}\n")
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "init")
        self.stubs = stubs

    def stub(self, name, body):
        """Write an executable stand-in for a command the script calls."""
        path = os.path.join(self.repo, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        shebang = "#!/usr/bin/env python3\n" if name.endswith(".py") else "#!/bin/bash\n"
        with open(path, "w") as handle:
            handle.write(shebang + body)
        os.chmod(path, 0o755)

    def git(self, *args):
        """Run git in the throwaway repository."""
        return subprocess.run(["git", "-C", self.repo] + list(args), capture_output=True, text=True)

    def run_live(self, gate_rc=0, publish_rc=0):
        """A live drift run (no --dry-run) with the stubbed gate and publish answering `gate_rc`/`publish_rc`."""
        env = dict(os.environ)
        env.update({"FLEET_FILTER_REPO": self.repo, "FLEET_FILTER_STATE": self.tmp,
                    "FLEET_FILTER_PUBLISH_LOCK": os.path.join(self.tmp, "lock"),
                    "FLEET_FILTER_CLONE": os.path.join(self.tmp, "clone"),
                    "FLEET_FILTER_GATE_LOG": os.path.join(self.tmp, "gate.log"),
                    "PATH": self.stubs + os.pathsep + env.get("PATH", ""),
                    "STUB_GATE_RC": str(gate_rc), "STUB_PUBLISH_RC": str(publish_rc)})
        return subprocess.run(["bash", os.path.join(self.repo, "bin", "publish-if-drift.sh")],
                              capture_output=True, text=True, env=env, timeout=60)

    def publish_calls(self):
        """The publish-public invocations the run made, one line each; [] when the file was never written."""
        try:
            with open(self.calls) as handle:
                return [line for line in handle.read().splitlines() if line.strip()]
        except OSError:
            return []

    def test_a_gate_that_could_not_run_defers_the_drift_pass(self):
        """75 in, 75 out: the log names the unmeasured step and no publish is attempted."""
        done = self.run_live(gate_rc=75)
        self.assertEqual(75, done.returncode, done.stdout + done.stderr)
        self.assertIn("the gate could not run (rust: cargo lock)", done.stdout)
        self.assertIn("not measured, the next tick retries", done.stdout)
        self.assertNotIn("the gate failed", done.stdout)
        self.assertEqual([], self.publish_calls(),
                         "a tree the gate could not measure reached the publish step")
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, "gate.failed.log")),
                        "the gate log of the deferred run was not kept")

    def test_a_gate_that_failed_still_fails_the_drift_pass(self):
        """The 75 branch must not turn a real red gate into a deferral."""
        done = self.run_live(gate_rc=1)
        self.assertEqual(1, done.returncode, done.stdout + done.stderr)
        self.assertIn("the gate failed (rust: cargo lock)", done.stdout)
        self.assertNotIn("the gate could not run", done.stdout)
        self.assertEqual([], self.publish_calls())

    def test_a_deferred_publish_answers_75_through_the_tail_pipeline(self):
        """friction-208: publish-public.sh's 75 was collapsed to 1 by `| tail -3 || { ...; exit 1; }`."""
        done = self.run_live(gate_rc=0, publish_rc=75)
        self.assertEqual(75, done.returncode, done.stdout + done.stderr)
        self.assertIn("the publish was not measured (exit 75)", done.stdout)
        self.assertNotIn("the publish failed", done.stdout)
        self.assertTrue(any("--pr" in call for call in self.publish_calls()),
                        "the run never reached the publish call this case is about")

    def test_a_failed_publish_still_fails_the_drift_pass(self):
        """Only 75 defers: a publish-public exit 1 is a refusal and must keep the drift lane red."""
        done = self.run_live(gate_rc=0, publish_rc=1)
        self.assertEqual(1, done.returncode, done.stdout + done.stderr)
        self.assertIn("the publish failed", done.stdout)
        self.assertIn("publish-public.log", done.stdout)

    def test_an_unreadable_pull_list_refuses_to_publish_blind(self):
        """An API failure in the release guard is a refusal, not an empty list that publishes past review."""
        curl = os.path.join(self.stubs, "curl")
        with open(curl) as handle:
            original = handle.read()
        try:
            with open(curl, "w") as handle:
                handle.write("#!/bin/bash\nexit 22\n")
            os.chmod(curl, 0o755)
            done = self.run_live(gate_rc=0, publish_rc=0)
        finally:
            with open(curl, "w") as handle:
                handle.write(original)
            os.chmod(curl, 0o755)
        self.assertEqual(1, done.returncode, done.stdout + done.stderr)
        self.assertIn("could not list open pull requests; refusing to publish blind",
                      done.stdout + done.stderr)
        self.assertFalse(any("--pr" in call for call in self.publish_calls()),
                         "an unreadable PR list reached the publish call")


if __name__ == "__main__":
    unittest.main()
