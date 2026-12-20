#!/usr/bin/env python3
"""bin/gateway-reload.sh --pid signals the process the pid file names, whoever owns it.

Why this file exists: friction-162. The script's `--pid FILE --log FILE` form - the form
`lab/apps/apim.md:237` tells a lane to use, because the unit form needs an interactive polkit answer
a headless session cannot give - ran a bare `kill -HUP "$(cat FILE)"`. `kill` is a permission check
rather than a polkit action: a non-root caller may signal a process only if it owns it or holds
CAP_KILL. Every recent lane leaves the gateway running as a root-owned transient `systemd-run` unit
and copies `systemctl show -p MainPID --value` into the pid file, so the documented form died with
`kill: (3213641) - Operation not permitted` while the `--unit` form beside it had used `sudo -n`
since bb7811fb. The fix escalates the signal when the owner demands it, and these tests pin both
halves of that decision - the old code would have passed any test that only ever signalled the
caller's own process.

What is covered here is the `--pid` path and the evidence pattern. The `--unit` path is not: proving
it needs a real systemd unit, and `bin/check-privilege.sh` already pins that its `systemctl` call
carries `sudo -n`.
"""

import os
import pathlib
import shutil
import subprocess
import tempfile
import time
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
RELOAD = REPO / "bin" / "gateway-reload.sh"

# The three lines a gateway can print, from gateway/src/main.rs. The script has to recognise all
# three: `ok:` after a real reload, `unchanged` when the policy did not change, and `rejected` when
# the policy was refused and the old one is still live.
RELOAD_OK = "policy reload ok: policy version=test-1 sha256=00000000000000000000000000000000"
RELOAD_UNCHANGED = "policy reload: unchanged (policy version=test-1 sha256=0123456789abcdef)"
RELOAD_REJECTED = "policy reload rejected: policy version=test-1 (parse error)"


def wait_for_file(path, timeout=5.0):
    """Wait for a file a background process is about to create, and return its stripped contents.

    Polling instead of sleeping a fixed amount keeps the test honest about a process that never got
    that far, which is exactly the failure these tests exist to catch.
    """
    for _ in range(int(timeout * 10)):
        if path.exists():
            return path.read_text().strip()
        time.sleep(0.1)
    raise AssertionError("{} was never created".format(path))


def spawn_responder(tmp, *prefix):
    """Start a process that records its own pid and answers SIGHUP by marking a file and exiting.

    Returns (Popen, pid) - the Popen of the process the test started, which for a `sudo` prefix is the
    sudo wrapper rather than the process named in the pid file. Three details decide whether a test
    proves anything:

    * the trap is installed *before* the pid file is written, so a reader that can see the pid file is
      reading the pid of a process already listening for SIGHUP;
    * the pid comes from `$BASHPID`, not from the Popen, because a `sudo` wrapper forks - the process
      the script has to signal is the command sudo ran, which is what a real pid file holds too;
    * the answer is a file *and* an exit, so a test proves the signal arrived rather than that some
      `kill` command exited zero - the failure class this project calls "a command that exits 0
      having done nothing";
    """
    pidfile, marker = tmp / "gateway.pid", tmp / "hup"
    script = ('trap "echo signalled > {marker}; exit 0" HUP; echo "$BASHPID" > {pidfile}; '
              "while :; do sleep 0.1; done").format(marker=marker, pidfile=pidfile)
    proc = subprocess.Popen([*prefix, "bash", "-c", script], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    return proc, int(wait_for_file(pidfile))


def reap(proc):
    """Wait for a spawned child and collect it, so no test leaves a child behind as a zombie.

    The wait is bounded because the child only exits once something signals it: a test that fails
    before the signal still has to finish. A root-owned child cannot be killed by a non-root test, so
    the kill is attempted and its PermissionError ignored rather than turned into a cleanup error.
    """
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except PermissionError:
            pass
        proc.poll()


class GatewayReloadTest(unittest.TestCase):
    """One pid file, one log file, and the four things the script has to get right about them."""

    def setUp(self):
        """Give every test its own scratch directory, so one responder cannot answer for another."""
        self._tmp = tempfile.mkdtemp()
        self.tmp = pathlib.Path(self._tmp)
        self.addCleanup(shutil.rmtree, self._tmp, True)

    def spawn(self, *prefix):
        """Start a responder in this test's directory, arrange to reap it, and return its pid."""
        proc, pid = spawn_responder(self.tmp, *prefix)
        self.addCleanup(reap, proc)
        return pid

    def run_reload(self, log_text, env=None, timeout="1"):
        """Run the script against the pid file in this test's directory and return the completed run."""
        log = self.tmp / "gateway.log"
        log.write_text(log_text)
        environ = dict(os.environ)
        environ.update(env or {})
        return subprocess.run(["bash", str(RELOAD), "--pid", str(self.tmp / "gateway.pid"),
                               "--log", str(log), "--timeout", timeout], capture_output=True,
                              text=True, timeout=60, env=environ)

    def test_a_process_owned_by_another_user_is_still_signalled(self):
        """friction-162: the pid file names a root process and the caller is not root.

        This is the shape every recent lane leaves behind - a root-owned transient systemd-run unit
        whose MainPID was copied into the pid file - and the command that used to die with
        `Operation not permitted`. The test asserts both that the run succeeded and that it escalated:
        `sudo -n kill` has to appear in the report, so a script that skipped the signal cannot pass.
        """
        if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode != 0:
            self.skipTest("no passwordless sudo here, so no process can be owned by someone else")
        pid = self.spawn("sudo", "-n")
        done = self.run_reload(RELOAD_OK)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("sudo -n kill", done.stderr)
        self.assertIn("sent SIGHUP to {}".format(pid), done.stderr)
        self.assertIn("signalled", wait_for_file(self.tmp / "hup"))

    def test_a_process_the_caller_owns_needs_no_sudo(self):
        """The call that always worked must not start requiring a sudoers rule.

        bb7811fb records accounts with no sudoers entry at all, and friction-162's workaround -
        `sudo -n bash bin/gateway-reload.sh ...` - is fine for a root gateway and breaks the
        hand-started one. So a process the caller owns is signalled with the builtin `kill`, and the
        test proves it by pointing SUDO at a fake that fails the moment it is invoked.
        """
        fake = self.tmp / "fake-sudo"
        fake.write_text("#!/usr/bin/env bash\necho \"fake sudo invoked\" >&2\nexit 123\n")
        fake.chmod(0o755)
        pid = self.spawn()
        done = self.run_reload(RELOAD_OK, env={"SUDO": str(fake)})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("sent SIGHUP to {} (owner {})".format(pid, os.getuid()), done.stderr)
        self.assertIn("with kill", done.stderr)
        self.assertNotIn("fake sudo invoked", done.stderr)
        self.assertIn("signalled", wait_for_file(self.tmp / "hup"))

    def test_a_pid_that_does_not_exist_is_not_reported_as_a_reload(self):
        """A missing process fails even though the log still holds last reload's confirmation line."""
        (self.tmp / "gateway.pid").write_text("99999999")       # above every Linux kernel's pid_max
        done = self.run_reload(RELOAD_OK)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("could not signal", done.stderr)

    def test_a_rejected_policy_is_reported_as_a_failure(self):
        """`policy reload rejected:` must fail the run rather than read as a successful reload."""
        self.spawn()
        done = self.run_reload(RELOAD_REJECTED)
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn("refused the policy", done.stderr)

    def test_an_unchanged_policy_still_counts_as_confirmation(self):
        """The `policy reload: unchanged (...)` form confirms; it is not a timeout (20116374)."""
        self.spawn()
        done = self.run_reload(RELOAD_UNCHANGED)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("confirmed:", done.stderr)


if __name__ == "__main__":
    unittest.main()
