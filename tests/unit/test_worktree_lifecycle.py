"""The worktree lifecycle: a terminal path retires the queue entry, removes the worktree, and keeps the branch.

Purpose
-------
WORKTREES ARE NEVER REMOVED. Every terminal path in bin/cve-worker-drain.sh retired the queue
entry and none of them removed the worktree, so `bin/work-state.py` answered from a stale tree
forever and a re-queued CVE could not be reworked - `git worktree add -b cve/<CVE>` died with
"branch already exists" before a session started. The drain now removes the worktree on every
merged/done and blocked path, keeping the branch: the branch and its commits are reviewable
history, and the worktree is only the registration and the directory.

WORKTREE RE-CREATION REFUSED AN EXISTING BRANCH. bin/cve-worker.sh always passed `-b`, so the
moment the directory was gone but the branch remained, every attempt died before a session and the
item parked after three attempts. The creation path now attaches the existing branch - the commits
on it are work another session produced - and creates the branch only when it is absent.

A FAILED ATTEMPT WRITE WAS UNGUARDED, AFTER THE BUDGET WAS SPENT. The drain wrote the attempts
file with a bare redirect after budget.py --spend; an unwritable file killed the drain with no
reason anywhere while the day's budget was spent - the exact shape the friction lane already
fixed. The write is now guarded and the file is created 0664, so a failed write exits 1 with the
reason and no session starts.

RELEASE MERGED INTO WHATEVER BRANCH HEAD IS ON. bin/release-cve.sh merged --ff-only cve/<CVE>
into $REPO's current branch and then pushed main explicitly, so while a lane held the primary
checkout a lane/* HEAD absorbed the merge while the push sent an unrelated main (or failed) -
the release was recorded and never reached main. The script now checks out main first; the merge,
the push and the recorded branch all land on main, and an uncommitted checkout refuses the switch
rather than landing the release on top of an unfinished lane.

RELEASE TOOK THE LOCK LAST, SO A BUSY CHECKOUT COST THE WHOLE GATE. friction-262: the gate ran
unlocked, the merge asked for the worktree lock, and a checkout held by another writer -
bin/publish-if-drift.sh holds it across its own gate and export - turned a green gate into exit 75
and a retry that paid for the gate again. The script now takes the lock first and runs the checklist,
the gate and the merge inside it; the case that pins the order is
`ReleaseDoesNotPayTheGateForALockedCheckout`, which holds the lock from another process and asserts
the release defers without the gate having run.

This file builds a scratch git repository on the repository's disk (never /tmp, never the
network): the drain and the worker are run against it, and their side effects are asserted there.
"""

import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
BIN = REPO / "bin"
DRAIN = BIN / "cve-worker-drain.sh"
WORKER = BIN / "cve-worker.sh"
RELEASE = BIN / "release-cve.sh"
QUEUE_ITEM = BIN / "queue-item.py"

CVE = "CVE-2026-99999"
BRANCH = "cve/%s" % CVE

# The real scripts the drain drives, copied into the scratch repository so the test runs the same
# code it runs in production; everything that would need a runtime or the network is a stub.
REAL_SCRIPTS = ("queue-item.py", "budget.py", "loop-state.py", "journal.py", "work-state.py",
                "stall-watch.sh")


def scratch_base():
    """A throwaway directory under the repository's tmp/, which is where scratch files live."""
    base = os.environ.get("FLEET_FILTER_TMP") or str(REPO / "tmp")
    os.makedirs(base, exist_ok=True)
    return pathlib.Path(tempfile.mkdtemp(dir=base, prefix="worktree-lifecycle-"))


def git(repo, *args, check=True, **kwargs):
    """Run git in the repository with a fixed identity, the way the other suites do."""
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=test", "-c", "user.email=test@example.invalid",
         *args],
        capture_output=True, text=True, check=check, **kwargs)


def make_stub(root, path, content, executable=False):
    """Write a scratch file, optionally making it executable like a real lane script."""
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)
    if executable:
        target.chmod(0o755)
    return target


def make_scratch_repo(root):
    """Create a scratch repository holding the real scripts and the stubs the drain needs.

    Returns the repo path; the worktree is created by the caller, because whether one exists yet is
    the whole point of the cases under test.
    """
    repo = root / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")

    (repo / "bin").mkdir(exist_ok=True)
    for name in REAL_SCRIPTS:
        shutil.copy(BIN / name, repo / "bin" / name)

    make_stub(repo, "bin/exploit-status.py",
              "#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n")
    make_stub(repo, "bin/pi-preflight.sh", "#!/bin/bash\nexit 0\n", executable=True)
    make_stub(repo, "skills/exploit-signature-pipeline.md", "stub skill\n")
    # The drain runs the COPY of this script with no session attached; a real pi is not present.
    make_stub(repo, "bin/cve-worker.sh", "#!/bin/bash\nexit 0\n")

    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "chore: seed a scratch repository")
    return repo


def make_item(queue_dir):
    """Queue an item through the real producer, the same way the live producers do."""
    result = subprocess.run([sys.executable, str(QUEUE_ITEM), "--cve", CVE, "--source", "dispatch",
                             "--reason", "a scratch item", "--queue-dir", str(queue_dir)],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    item = pathlib.Path(queue_dir) / (CVE + ".json")
    assert item.exists(), "queue-item.py did not write %s" % item
    return item


def make_worktree(repo):
    """Add tmp/worktrees/<cve> the way bin/cve-worker.sh does, and return its path."""
    worktree = repo / "tmp" / "worktrees" / CVE
    git(repo, "worktree", "add", "-q", "-b", BRANCH, str(worktree))
    return worktree


class ScratchCase(unittest.TestCase):
    """A scratch root, and the teardown that removes it."""

    def setUp(self):
        """Make a scratch root and remember it for the teardown."""
        self.root = scratch_base()
        self.addCleanup(shutil.rmtree, self.root, True)

    def env(self, **extra):
        """An environment pointed at the scratch tree; nothing else may leak in."""
        values = {
            "PATH": "/usr/bin:/bin:/usr/local/bin",
            "HOME": str(self.root / "home"),
            "FLEET_FILTER_REPO": str(self.root / "repo"),
            "FLEET_FILTER_QUEUE": str(self.root / "queue"),
            "FLEET_FILTER_STATE": str(self.root / "state"),
            "FLEET_FILTER_DECISIONS": str(self.root / "decisions.jsonl"),
            "CVE_WORKER_LOG_DIR": str(self.root / "logs"),
            # Never the host's own unit: these cases run on the same machine that serves the lab,
            # and a test must not be able to read - let alone stop - the listener a real CVE owns.
            "FLEET_FILTER_GATEWAY_UNIT": "fleet-filter-gateway-lifecycle-test",
        }
        values.update(extra)
        return values


def merged_fixture(case):
    """A scratch repo, an accepted item and a worktree whose branch is already at origin/main.

    Shared by the cases that drive a terminal path, so each one asserts the thing it is about
    instead of rebuilding twenty lines of fixture.
    """
    case.repo = make_scratch_repo(case.root)
    case.queue = case.root / "queue"
    case.queue.mkdir()
    # The ledger entry a live queue item carries: without it the drain parks the item as
    # "missing" before the item is ever validated.
    case.root.joinpath("decisions.jsonl").write_text(
        json.dumps({"id": CVE, "decision": "accept", "reason": "", "why": "review accepted"}) + "\n")
    case.worktree = make_worktree(case.repo)
    # The branch is already at origin/main: the work is merged and there is nothing to release.
    git(case.repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    case.item = make_item(case.queue)
    (case.root / "state").mkdir()


class AMergedWorktreeIsRemoved(ScratchCase):
    """A merged item leaves no registered worktree on the terminal path, and keeps its branch."""

    def setUp(self):
        """A scratch repository with a worktree and an accepted item, no network."""
        super().setUp()
        merged_fixture(self)

    def test_a_terminal_path_leaves_no_registered_worktree(self):
        """Drain a fake merged item: the worktree goes, the branch stays."""
        result = subprocess.run(["bash", str(DRAIN)],
                                capture_output=True, text=True,
                                env=self.env(), timeout=120)
        self.assertEqual(result.returncode, 0,
                         msg=result.stdout + result.stderr)
        listing = git(self.repo, "worktree", "list", check=False).stdout
        self.assertNotIn(CVE, listing, "the merged worktree is still registered")
        branch = git(self.repo, "branch", "--list", BRANCH, check=False).stdout
        self.assertIn(BRANCH, branch, "the branch holding the work was removed")
        self.assertTrue((self.queue / (CVE + ".json.done")).exists(),
                        "the item was not retired as done")


class TheGatewayIsStoppedBeforeItsWorktreeIsRemoved(ScratchCase):
    """A per-CVE lab listener whose policy lives in the worktree is stopped before the removal.

    This is the shape that recorded two released CVEs as failures. The deploy starts
    `systemd-run --unit=fleet-filter-gateway ... StandardOutput=append:$PWD/var/deploy/gateway.log`,
    so the unit holds an open descriptor on a log inside the worktree. Unlinking it while open does
    not free the file: on the NFS home this checkout lives on the client renames it to `.nfs<inode>`
    and `rm -rf` gets EBUSY - after the CVE has already merged.
    """

    def gateway_fixture(self, owner="worktree"):
        """A merged scratch item, a live holder process and stub systemctl/sudo on PATH."""
        merged_fixture(self)
        if owner == "worktree":
            policy = self.worktree / "var" / "deploy" / "policy.toml"
        else:
            # Another CVE's deploy owns the shared listener: its policy is not in this worktree.
            policy = self.root / "other-cve" / "var" / "deploy" / "policy.toml"
        policy.parent.mkdir(parents=True, exist_ok=True)
        policy.write_text("stub policy\n")
        log = policy.parent / "gateway.log"
        log.write_text("")
        # A process with the deployed argv: the drain reads --policy from /proc rather than from
        # var/deploy/gateway.pid, so the holder carries the same shape the real unit has.
        code = "import time\nf = open(%r, 'ab')\nf.write(b'x')\nf.flush()\ntime.sleep(120)\n" % str(log)
        holder = subprocess.Popen([sys.executable, "-c", code, "--policy", str(policy)])

        def stop_holder():
            """Leave no process behind, whatever the assertions did."""
            if holder.poll() is None:
                holder.kill()
            holder.wait(timeout=30)

        self.addCleanup(stop_holder)
        self.marker = self.root / "stop-order.txt"
        stubs = self.root / "stub-bin"
        # `stop` records whether the worktree still existed when it ran: that is the ordering the
        # real fix depends on, so it is the thing the test asserts rather than the exit status.
        make_stub(self.root, "stub-bin/systemctl", (
            "#!/bin/bash\n"
            "if [ \"$1\" = show ]; then printf '%%s\\n' %d; exit 0; fi\n"
            "if [ \"$1\" = stop ]; then\n"
            "  if [ -d %r ]; then echo present; else echo gone; fi > %r\n"
            "  kill %d 2>/dev/null\n"
            "  exit 0\n"
            "fi\n"
            "exit 0\n"
        ) % (holder.pid, str(self.worktree), str(self.marker), holder.pid), executable=True)
        make_stub(self.root, "stub-bin/sudo",
                  '#!/bin/bash\nwhile [ "${1#-}" != "$1" ]; do shift; done\nexec "$@"\n',
                  executable=True)
        self.holder = holder
        self.stub_bin = stubs
        return self.holder

    def drain(self):
        """Run the drain with the stubs first on PATH; return its completed process."""
        return subprocess.run(["bash", str(DRAIN)], capture_output=True, text=True,
                              env=self.env(PATH="%s:/usr/bin:/bin" % self.stub_bin), timeout=120)

    def test_the_unit_holding_the_policy_is_stopped_before_the_worktree_goes(self):
        """Stop happens while the worktree still exists, and the drain reports success."""
        holder = self.gateway_fixture()
        result = self.drain()
        self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
        self.assertTrue(self.marker.exists(), "the gateway was never asked to stop")
        self.assertEqual(self.marker.read_text().strip(), "present",
                         "the worktree was removed before the gateway that owns its log was stopped")
        self.assertIsNotNone(holder.poll(), "the gateway process outlived the drain")
        self.assertNotIn(CVE, git(self.repo, "worktree", "list", check=False).stdout)

    def test_a_unit_running_another_cve_policy_is_left_alone(self):
        """The shared listener belongs to whichever CVE deployed it; another CVE's teardown is not it."""
        holder = self.gateway_fixture("other")
        result = self.drain()
        self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
        self.assertFalse(self.marker.exists(),
                         "a teardown stopped a listener that was serving another CVE")
        self.assertIsNone(holder.poll(), "the other CVE's listener was killed")
        # The two assertions above only prove nothing was stopped; a drain that exited early or
        # parked the item would pass them too. Assert the work was actually done, the way
        # AMergedWorktreeIsRemoved does, so this cannot pass for the wrong reason.
        self.assertNotIn(CVE, git(self.repo, "worktree", "list", check=False).stdout,
                         "the drain never removed this CVE's worktree, so it never reached the stop")
        self.assertTrue((self.queue / (CVE + ".json.done")).exists(),
                        "the drain never retired the item, so it never reached the stop")


class WorktreeCreationAttachesAnExistingBranch(ScratchCase):
    """The creation path runs without dying when the branch outlives its worktree."""

    def setUp(self):
        """A scratch repository with a stub pi and a home, ready for real worker runs."""
        super().setUp()
        self.repo = make_scratch_repo(self.root)
        self.queue = self.root / "queue"
        self.queue.mkdir()
        self.home = self.root / "home"
        self.home.mkdir()
        # A stub pi: the session exits 0 immediately, which is what a finished session means here.
        self.pi = self.root / "pi"
        self.pi.write_text("#!/bin/sh\nexit 0\n")
        self.pi.chmod(0o755)
        self.item = make_item(self.queue)
        self.worktree = self.repo / "tmp" / "worktrees" / CVE

    def run_worker(self, label):
        """One worker run with no release; returns the completed process and its merged log.

        stdout and stderr go to a log file, not a pipe: the worker's watchdog outlives the session
        and inherits the pipe, so a caller waiting on capture_output would block for the watchdog's
        full interval - the worker itself exits in a fraction of a second.
        """
        env = self.env(PI_HOME=str(self.home), PI_BIN=str(self.pi),
                       PATH="/usr/bin:/bin")
        log = self.root / ("worker-%s.log" % label)
        with open(log, "w") as out:
            result = subprocess.run(["bash", str(WORKER), "--item", str(self.item), "--no-release"],
                                    stdout=out, stderr=subprocess.STDOUT, env=env, timeout=180)
        return result, log.read_text()

    def test_the_creation_path_survives_a_retired_worktree(self):
        """Create the branch, remove the directory, then run the creation path twice."""
        first, first_log = self.run_worker("first")
        self.assertEqual(first.returncode, 0, msg=first_log)
        self.assertTrue(self.worktree.is_dir(), "the first run did not create the worktree")
        # The branch carries a session's work; removing the worktree must not discard it.
        (self.worktree / "work").write_text("a session's work\n")
        git(self.worktree, "add", ".")
        git(self.worktree, "commit", "-q", "-m", "work that a session produced")
        work_sha = git(self.worktree, "rev-parse", "HEAD").stdout.strip()
        git(self.repo, "worktree", "remove", "--force", str(self.worktree))

        second, second_log = self.run_worker("second")
        self.assertEqual(second.returncode, 0,
                         msg="the creation path died on a branch that exists: %s" % second_log)
        self.assertTrue(self.worktree.is_dir(), "the second run did not re-create the worktree")
        attach_sha = git(self.worktree, "rev-parse", "HEAD").stdout.strip()
        self.assertEqual(attach_sha, work_sha,
                         "the attach discarded the commit another session produced")

        git(self.repo, "worktree", "remove", "--force", str(self.worktree))
        third, third_log = self.run_worker("third")
        self.assertEqual(third.returncode, 0,
                         msg="the creation path died a second time: %s" % third_log)
        self.assertTrue(self.worktree.is_dir(), "the third run did not re-create the worktree")



class AttemptsFileFailureIsGuarded(ScratchCase):
    """An unwritable attempts file exits 1 with a reason after the budget is spent."""

    def setUp(self):
        """The same scratch tree, with the attempts path made unwritable."""
        super().setUp()
        self.repo = make_scratch_repo(self.root)
        self.queue = self.root / "queue"
        self.queue.mkdir()
        self.root.joinpath("decisions.jsonl").write_text(
            json.dumps({"id": CVE, "decision": "accept", "reason": "", "why": "review accepted"}) + "\n")
        self.worktree = make_worktree(self.repo)
        git(self.repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        self.item = make_item(self.queue)
        (self.root / "state").mkdir()
        # A bare `printf > file` cannot be made unwritable by permission bits here (the test user
        # may be root); a directory at the attempts path fails the write for any user.
        (self.queue / (CVE + ".attempts")).mkdir()

    def test_a_failed_attempt_write_exits_1_with_a_reason(self):
        """The budget is spent, then the write fails: exit 1 with the reason, no session."""
        result = subprocess.run(["bash", str(DRAIN)],
                                capture_output=True, text=True,
                                env=self.env(), timeout=120)
        self.assertEqual(result.returncode, 1,
                         msg="the drain survived an unwritable attempts file: %s" % (result.stdout + result.stderr))
        self.assertIn("cannot record the attempt", result.stderr,
                      "the drain died with no reason anywhere")
        spent = list((self.root / "state" / "budget").glob("*-worker.json"))
        self.assertTrue(spent, "the budget was not spent before the write failed")


def make_release_repo(root, check_body="exit 0\n"):
    """A scratch repository holding the real release script's dependencies, stubbed where it would mint.

    Everything that would need a credential, a network or a session is a stub; the git operations,
    the lock and the token resolver are real. `check_body` is the body of the check.sh stub, so a
    case can watch the gate run: the stub is committed, so it is the file the release actually runs.
    """
    repo = root / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.name", "test")
    git(repo, "config", "user.email", "test@example.invalid")

    (repo / "bin").mkdir(exist_ok=True)
    for name in ("token-file.sh", "worktree-lock.sh", "loop-state.py"):
        shutil.copy(BIN / name, repo / "bin" / name)

    make_stub(repo, "bin/check.sh", "#!/bin/bash\n%s" % check_body, executable=True)
    make_stub(repo, "bin/exploit-status.py", "#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n")
    make_stub(repo, "bin/github-token.py", "#!/bin/bash\necho ghs_test_token\n", executable=True)
    make_stub(repo, "bin/publish-public.sh",
              "#!/bin/bash\nprintf 'publish-public: release branch: release/cve-2026-99999\n'\n", executable=True)
    make_stub(repo, "bin/publish-open-pr.py", "#!/bin/bash\necho 123\n", executable=True)

    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "chore: seed a scratch repository")
    return repo


class ReleaseCase(ScratchCase):
    """The fixture every release-cve.sh case shares, and the way to run the real script on it.

    The check.sh stub the repository carries touches `self.gate_ran` instead of only exiting, because
    an exit status cannot tell "the gate ran and passed" from "the gate was skipped": friction-262 is
    exactly that difference, so every release case can now observe whether the gate ran at all.
    """

    def setUp(self):
        """A scratch repository on a lane branch, with a worktree one commit ahead of origin/main."""
        super().setUp()
        self.gate_ran = self.root / "gate-ran"
        self.repo = make_release_repo(self.root, 'touch "%s"\nexit 0\n' % self.gate_ran)
        # The remote that the merge fetches and pushes: a bare repository on disk.
        self.origin = self.root / "origin.git"
        # The origin must be created first; the git() helper always passes -C, and its target must exist.
        subprocess.run(["git", "init", "-q", "--bare", str(self.origin)], check=True)
        git(self.repo, "remote", "add", "origin", str(self.origin))
        git(self.repo, "push", "-q", "origin", "main")
        seed = git(self.repo, "rev-parse", "main").stdout.strip()
        self.seed = seed

        self.worktree = self.repo / "tmp" / "worktrees" / CVE
        git(self.repo, "worktree", "add", "-q", "-b", BRANCH, str(self.worktree))
        (self.worktree / "work").write_text("a session's work\n")
        git(self.worktree, "add", ".")
        git(self.worktree, "commit", "-q", "-m", "work that a session produced")
        self.work_sha = git(self.worktree, "rev-parse", "HEAD").stdout.strip()
        # The primary checkout sits on a lane branch - the state a lane leaves it in.
        git(self.repo, "checkout", "-q", "-b", "lane/review")

        self.home = self.root / "home"
        self.home.mkdir()
        # The state root is expected to exist in production (the ledger, the budget, the lock).
        self.state = self.root / "state"
        self.state.mkdir()
        self.env = self.env(FLEET_FILTER_STATE=str(self.state),
                            HOME=str(self.home))

    def run_release(self):
        """One release run from the repository root, as the worker invokes it."""
        env = dict(self.env)
        env["PATH"] = "/usr/bin:/bin"
        return subprocess.run(["bash", str(RELEASE), "--cve", CVE, "--worktree", str(self.worktree)],
                              capture_output=True, text=True,
                              cwd=str(self.repo), env=env, timeout=180)


class ReleaseMergesIntoMain(ReleaseCase):
    """The release's merge lands on main whatever branch the primary checkout holds."""

    def test_the_merge_lands_on_main_and_not_on_the_lane_branch(self):
        """A release from a lane-held primary checkout still reaches main."""
        result = self.run_release()
        self.assertEqual(result.returncode, 0,
                         msg="the release failed: %s%s" % (result.stdout, result.stderr))
        origin_main = git(self.origin, "rev-parse", "main").stdout.strip()
        self.assertEqual(origin_main, self.work_sha,
                         "main in the remote does not carry the work: the merge landed on the lane branch")
        lane_head = git(self.repo, "rev-parse", "lane/review").stdout.strip()
        self.assertEqual(lane_head, self.seed,
                         "the lane branch absorbed the merge instead of main")
        self.assertEqual(git(self.repo, "branch", "--show-current").stdout.strip(), "main",
                         "the primary checkout did not end on main")


class ReleaseDoesNotPayTheGateForALockedCheckout(ReleaseCase):
    """friction-262: a checkout another writer holds is refused before the gate is paid for.

    The release used to run the gate and only then ask for the worktree lock, so a release that
    arrived while bin/publish-if-drift.sh was mid-gate (it holds that lock across its own gate and
    export) spent twenty-five minutes measuring a tree, exited 75, and spent another twenty-five on
    the retry. An order like that needs a test that can tell the two orders apart, so this case runs
    the script twice: once with the lock held, where the gate must not have run, and once with the
    lock free, where it must have - otherwise "refuse everything" would pass for the same reason.
    """

    def hold_the_checkout(self, name):
        """Take the scratch worktree lock from another process, with the project's own lock script.

        The holder runs in its own process group and the cleanup kills the whole group: the lock lives
        in an open file descriptor, so a `sleep` left behind by a killed bash would keep holding it and
        the next case would inherit a busy checkout.
        """
        lock = self.state / "worktree.lock"
        holder = subprocess.Popen(["bash", str(self.repo / "bin" / "worktree-lock.sh"),
                                   name, "--", "sleep", "60"],
                                  env=dict(self.env), stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, start_new_session=True)

        def stop():
            """Kill the holder and everything it forked, then reap it."""
            try:
                os.killpg(os.getpgid(holder.pid), signal.SIGTERM)
            except ProcessLookupError:
                pass
            holder.wait()

        self.addCleanup(stop)
        # The lock script publishes the holder's name in a sidecar before it runs the command, so the
        # sidecar is the only evidence the lock is actually held. Without waiting for it, the release
        # could win the race, take the lock for real, and pass a case meant to see it refused.
        sidecar = self.state / "worktree.lock.holder"
        for _ in range(200):
            if sidecar.exists() and name in sidecar.read_text():
                return holder
            time.sleep(0.05)
        self.fail("the holder never took the lock at %s" % lock)

    def test_a_held_checkout_defers_without_running_the_gate(self):
        """Exit 75, and the gate stub never ran: that is the whole of friction-262."""
        self.hold_the_checkout("publish-if-drift: gate and export")
        done = self.run_release()
        self.assertEqual(done.returncode, 75,
                         msg="a busy checkout did not defer the release: %s%s" % (done.stdout, done.stderr))
        self.assertIn("the worktree is locked by publish-if-drift: gate and export", done.stderr,
                      "the refusal is not the lock's, so something else answered with 75")
        self.assertFalse(self.gate_ran.exists(),
                         "the gate ran before the lock was asked for: the release paid for it again")
        self.assertEqual(git(self.origin, "rev-parse", "main").stdout.strip(), self.seed,
                         "main moved even though the merge was refused")

    def test_a_free_checkout_still_runs_the_gate_and_merges(self):
        """The fix is not a lock check that replaced the gate: with the lock free the gate still runs."""
        done = self.run_release()
        self.assertEqual(done.returncode, 0,
                         msg="the release failed: %s%s" % (done.stdout, done.stderr))
        self.assertTrue(self.gate_ran.exists(), "the gate never ran")
        self.assertEqual(git(self.origin, "rev-parse", "main").stdout.strip(), self.work_sha,
                         "the release that had the lock to itself did not merge the branch")


if __name__ == "__main__":
    unittest.main()
