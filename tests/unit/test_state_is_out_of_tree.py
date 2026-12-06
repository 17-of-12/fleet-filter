#!/usr/bin/env python3
"""Invariant I1: no run writes a tracked path - the deferred-CVE ledger is state, not source.

PURPOSE
-------
Pin the rule that a run writes only under `$FLEET_FILTER_STATE` (or the scratch directory
`FLEET_FILTER_TMP` names), never into the checkout. The failure it prevents is invisible until it is
expensive: `bin/cve-backlog.py` rewrote a tracked `data/intake/deferred.jsonl` from the four-hourly
triage timer, so the working tree was permanently dirty, and every lane that publishes or releases
refuses a dirty tree - the drift and review lanes failed for 29 hours on 2026-12-05. The commit added
to paper over that made the timer an unguarded fourth writer to the shared checkout, holding no
`bin/worktree-lock.sh`.

How it is checked
-----------------
Each test runs the real write path (`record_skip`, the dispatcher's write, and `main`, the re-check
pass) against a scratch state directory, and then asks git whether the repository changed. Three
comparisons, because each one alone has a hole: `git status --porcelain` before against after (a clean
tree therefore has to come out empty), the size and mtime of every tracked path (a write to a file that
was already edited leaves the status line identical), and `git rev-parse HEAD` (the old fix committed
from the timer, and a commit is the write that crosses the worktree lock).
"""

import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent.parent
ENTRY = {"id": "CVE-2026-00001", "product": "php", "epss": 0.4, "kev": False}


def scratch():
    """A scratch directory on the repository's disk, because /tmp here is a quota-limited tmpfs."""
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(REPO, "tmp")
    os.makedirs(base, exist_ok=True)
    return Path(tempfile.mkdtemp(dir=base))


def load_backlog():
    """Import bin/cve-backlog.py by path: bin/ is not a package and the file name has a hyphen."""
    spec = importlib.util.spec_from_file_location("cve_backlog", REPO / "bin" / "cve-backlog.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def git(*args):
    """Run one git command in the repository and return its stripped stdout."""
    done = subprocess.run(["git", "-C", str(REPO)] + list(args), capture_output=True, text=True)
    return done.stdout.strip()


def tracked_fingerprint():
    """Size and mtime of every tracked path, so a write is visible even to a file already dirty.

    `git status` alone cannot see this: a run that writes a file somebody else has already edited leaves
    the status line textually identical, and the comparison passes over a real write. That hole was
    found by injecting a write to an edited tracked file and watching the test stay green.
    """
    listed = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z"], capture_output=True,
                            text=True).stdout.split("\0")
    fingerprint = {}
    for rel in listed:
        if not rel:
            continue
        try:
            stat = (REPO / rel).stat()
        except OSError:
            fingerprint[rel] = None
            continue
        fingerprint[rel] = (stat.st_size, stat.st_mtime_ns)
    return fingerprint


BACKLOG = load_backlog()


class StateLedger(unittest.TestCase):
    """Where the ledger is resolved to, and what the first run does with the old in-tree copy."""

    def setUp(self):
        """A scratch tree per test, holding the state directory and any seed it needs."""
        self.work = scratch()
        self.addCleanup(shutil.rmtree, str(self.work), True)
        self.state = self.work / "state"

    def set_env(self, **values):
        """Point the state variables at this test's scratch and unset the ones it does not name.

        patch.dict keeps a failing test from leaking a state directory into the next one, and the
        overrides are popped explicitly because a developer's own `FLEET_FILTER_DEFERRED` would
        otherwise decide where the test writes - the test would pass by writing somewhere else.
        """
        patcher = mock.patch.dict(os.environ, values)
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in ("FLEET_FILTER_STATE", "FLEET_FILTER_DEFERRED"):
            if name not in values:
                os.environ.pop(name, None)

    def test_the_default_ledger_is_in_the_state_directory(self):
        """`FLEET_FILTER_STATE/intake/deferred.jsonl`, and never the path the tree used to track."""
        self.set_env(FLEET_FILTER_STATE=str(self.state))
        self.assertEqual(BACKLOG.default_ledger(), self.state / "intake" / "deferred.jsonl")
        self.assertNotEqual(BACKLOG.default_ledger(), REPO / "data" / "intake" / "deferred.jsonl")

    def test_the_override_wins_over_the_state_directory(self):
        """`FLEET_FILTER_DEFERRED` names the file outright, so a second state dir is one variable."""
        named = self.work / "elsewhere" / "ledger.jsonl"
        self.set_env(FLEET_FILTER_STATE=str(self.state), FLEET_FILTER_DEFERRED=str(named))
        self.assertEqual(BACKLOG.default_ledger(), named)

    def test_the_first_run_copies_the_seed_into_state_and_leaves_it_alone(self):
        """The in-tree copy migrates in once and is then read-only, so nothing writes it again."""
        self.set_env(FLEET_FILTER_STATE=str(self.state))
        seed = self.work / "seed.jsonl"
        original = json.dumps({"cve": "CVE-2026-00009", "first_seen": "2026-11-25"}) + "\n"
        seed.write_text(original)
        with mock.patch.object(BACKLOG, "SEED_LEDGER", seed), \
                contextlib.redirect_stdout(io.StringIO()):
            path = BACKLOG.default_ledger()

        self.assertEqual(path.read_text(), original, "the existing watch list must survive the move")
        self.assertEqual(seed.read_text(), original, "the seed is read, never written")

        # A second resolution must not re-seed over what the run has written since.
        path.write_text(json.dumps({"cve": "CVE-2026-00010"}) + "\n")
        with mock.patch.object(BACKLOG, "SEED_LEDGER", seed), \
                contextlib.redirect_stdout(io.StringIO()):
            BACKLOG.default_ledger()
        self.assertIn("CVE-2026-00010", path.read_text())


class IntakeWritesStayOutOfTree(unittest.TestCase):
    """The write paths themselves, run for real against a scratch state directory."""

    def setUp(self):
        """A scratch state directory, a run directory and a queue, all on the repository's disk."""
        self.work = scratch()
        self.addCleanup(shutil.rmtree, str(self.work), True)
        self.state = self.work / "state"
        patcher = mock.patch.dict(os.environ, {"FLEET_FILTER_STATE": str(self.state)})
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("FLEET_FILTER_DEFERRED", None)

    def test_the_intake_write_path_leaves_the_repository_unchanged(self):
        """I1: a deferral and a re-check pass write state, and produce no dirty path and no commit.

        Both writers run in one test because the incident was their combination: the dispatcher wrote
        the record and the four-hourly re-check pass committed it. Either one writing into the tree is
        the same defect, and one `git status` comparison covers both.
        """
        before_status = git("status", "--porcelain")
        before_head = git("rev-parse", "HEAD")
        before_files = tracked_fingerprint()

        ledger = BACKLOG.default_ledger()
        BACKLOG.record_skip(ledger, ENTRY, "no reference code")

        run_dir = self.work / "run"
        run_dir.mkdir()
        # No raw/kev.json on purpose: a run with no KEV feed is the ordinary case, and it must not
        # need network access to finish. The lookup is stubbed because poc-index is the tool that
        # reaches outside this machine.
        with mock.patch.object(BACKLOG, "reference_code", return_value={}), \
                contextlib.redirect_stdout(io.StringIO()):
            BACKLOG.main(["--run", str(run_dir), "--queue-dir", str(self.work / "queue")])

        self.assertEqual(git("status", "--porcelain"), before_status,
                         "an intake run must not add a dirty path to the repository")
        after_files = tracked_fingerprint()
        written = sorted(path for path in after_files
                         if after_files[path] != before_files.get(path))
        self.assertEqual(written, [],
                         "an intake run wrote tracked path(s): %s" % ", ".join(written))
        self.assertEqual(git("rev-parse", "HEAD"), before_head,
                         "the write path must not commit")
        self.assertIn("CVE-2026-00001", ledger.read_text(),
                      "the record belongs in the state ledger, not nowhere")
        self.assertTrue(str(ledger).startswith(str(self.state)),
                        "the ledger written was not the state one: %s" % ledger)

    def test_nothing_commits_from_the_ledger_path(self):
        """`commit_ledger` is gone: a timer that commits is a writer the worktree lock never sees."""
        self.assertFalse(hasattr(BACKLOG, "commit_ledger"),
                         "a writer that commits from a timer takes no bin/worktree-lock.sh")

    def test_the_old_in_tree_ledger_is_untracked_and_ignored(self):
        """The tracked path was the whole problem: nothing tracks it, and a leftover copy is ignored."""
        self.assertEqual(git("ls-files", "--", "data/intake/deferred.jsonl"), "",
                         "data/intake/deferred.jsonl must not be tracked")
        ignored = subprocess.run(["git", "-C", str(REPO), "check-ignore", "-q",
                                  "data/intake/deferred.jsonl"])
        self.assertEqual(ignored.returncode, 0,
                         "a leftover copy must not be able to make the tree dirty again")


if __name__ == "__main__":
    unittest.main()
