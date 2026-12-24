#!/usr/bin/env python3
"""bin/gateway-reload.sh --pid signals the process the pid file names, whoever owns it, and then
reads the gateway's answer from wherever that output actually lands (friction-168).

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

What is covered here is the `--pid` path, the evidence pattern, and where the evidence is read from -
the `--log`-less case friction-168 filed: the script grepped the journal even when the gateway's stdout
was a file (a transient `systemd-run` unit with `StandardOutput=append:FILE`), so a reload that happened
was reported as a failure. The `--unit` branch is now reachable from a test because the script asks for
its `systemctl` and its `journalctl` through variables the same way it asks for `sudo`, so a stub can
answer for a unit without a systemd one.

friction-212 added the suite's own contract test, `test_the_harness_is_the_same_under_nohup_as_here`.
Three tests in this file - always the same three - failed every run `bin/check.sh` had been launched
with `nohup`, and the cause was the harness rather than the script or the load friction-198 blamed:
the responder is a shell, and a shell cannot trap a signal it inherited ignored, so it never answered
a SIGHUP the script had really sent. See `child_sighup_default` for the fix and that test for the pin.
"""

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
RELOAD = REPO / "bin" / "gateway-reload.sh"
TEST_MODULE = pathlib.Path(__file__).resolve()

# The three lines a gateway can print, from gateway/src/main.rs. The script has to recognise all
# three: `ok:` after a real reload, `unchanged` when the policy did not change, and `rejected` when
# the policy was refused and the old one is still live.
RELOAD_OK = "policy reload ok: policy version=test-1 sha256=00000000000000000000000000000000"
RELOAD_UNCHANGED = "policy reload: unchanged (policy version=test-1 sha256=0123456789abcdef)"
RELOAD_REJECTED = "policy reload rejected: policy version=test-1 (parse error)"


WAIT_SECONDS = float(os.environ.get("GATEWAY_RELOAD_WAIT", "30"))


def wait_for_file(path, timeout=None):
    """Wait for a file a background process is about to create, and return its stripped contents.

    Polling instead of sleeping a fixed amount keeps the test honest about a process that never got
    that far, which is exactly the failure these tests exist to catch.

    The window is generous (friction-198): it bounds how long the test waits for a child the test
    itself just started, so a tight one measures the machine rather than the script. This file used
    to wait 5s here and 1s in the script's own `--timeout`, and flipped between green and red with
    the load on the host - two `publish-if-drift` gate failures were logged against those flips.
    It was raised again from 15s to 30s after a `bin/check.sh --all` run on a host carrying several
    other sessions red-passed this suite: 15s for a `sudo` + `bash` child's SIGHUP reply is a number
    the loaded host can exceed, and every wait here is a poll that returns the moment the reply
    lands, so the larger ceiling costs a healthy run nothing. Set `GATEWAY_RELOAD_WAIT` to tighten
    it again on a quiet box; if 30s is still exceeded under load the next step is to measure the
    child's own startup rather than raise the ceiling again.
    """
    timeout = WAIT_SECONDS if timeout is None else float(timeout)
    for _ in range(int(timeout * 10)):
        if path.exists():
            return path.read_text().strip()
        time.sleep(0.1)
    raise AssertionError("{} was never created".format(path))


def spawn_responder(tmp, *prefix, **kwargs):
    """Start a process that records its own pid and answers SIGHUP by marking a file and exiting.

    Returns (Popen, pid) - the Popen of the process the test started, which for a `sudo` prefix is the
    sudo wrapper rather than the process named in the pid file. `answer=`, when given, is echoed to
    stdout as well, and `stdout_path=` redirects stdout to a file the way a shell redirect or a
    `StandardOutput=append:FILE` unit does, so a test can watch the gateway's reply appear in the file
    the script is supposed to find it in. Three details decide whether a test proves anything:

    * the trap is installed *before* the pid file is written, so a reader that can see the pid file is
      reading the pid of a process already listening for SIGHUP;
    * the pid comes from `$BASHPID`, not from the Popen, because a `sudo` wrapper forks - the process
      the script has to signal is the command sudo ran, which is what a real pid file holds too;
    * the answer is a file *and* an exit, so a test proves the signal arrived rather than that some
      `kill` command exited zero - the failure class this project calls "a command that exits 0
      having done nothing";
    * the child is exec'd with SIGHUP restored to its default (`child_sighup_default`), because a
      bash that inherited the signal ignored cannot trap it at all (friction-212);
    """
    pidfile, marker = tmp / "gateway.pid", tmp / "hup"
    answer = kwargs.pop("answer", None)
    stdout_path = kwargs.pop("stdout_path", None)
    assert not kwargs, "unexpected keyword arguments: {}".format(sorted(kwargs))
    reply = "echo {}; ".format(answer) if answer else ""
    script = ('trap "{reply}echo signalled > {marker}; exit 0" HUP; echo "$BASHPID" > {pidfile}; '
              "while :; do sleep 0.1; done").format(reply=reply, marker=marker, pidfile=pidfile)
    handle = open(stdout_path, "w") if stdout_path else None
    proc = subprocess.Popen([*prefix, "bash", "-c", script],
                            stdout=handle if handle is not None else subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            preexec_fn=child_sighup_default)
    if handle is not None:
        handle.close()          # the child holds its own descriptor; the parent's copy is not needed
    return proc, int(wait_for_file(pidfile))


CHILD_IGNORING_SIGHUP = '''
import importlib.util, pathlib, signal, sys

signal.signal(signal.SIGHUP, signal.SIG_IGN)   # the state `nohup` leaves a command in
spec = importlib.util.spec_from_file_location("gateway_reload_under_nohup", sys.argv[1])
module = importlib.util.module_from_spec(spec)
sys.modules["gateway_reload_under_nohup"] = module
spec.loader.exec_module(module)
proc, pid = module.spawn_responder(pathlib.Path(sys.argv[2]))
proc.send_signal(signal.SIGHUP)
sys.stdout.write(module.wait_for_file(pathlib.Path(sys.argv[2], "hup"), 5))
proc.wait(timeout=5)
'''


def child_sighup_default():
    """preexec_fn: give a freshly forked child a default SIGHUP instead of the one this process holds.

    friction-212. `nohup` execs its command with SIGHUP set to SIG_IGN, and bash documents that the
    signals a non-interactive shell inherits ignored "cannot be trapped or reset" - so the
    responder's `trap ... HUP` is accepted and does nothing, the SIGHUP the script sends is
    discarded, and `hup` is never written. Measured on 2026-12-24:
    `bash -c "trap \\"\\" HUP && exec .venv/bin/python tests/unit/test_gateway_reload.py"` fails the
    three tests that wait for a responder's answer, the same file in a normal shell passes 9/9, and
    `GATEWAY_RELOAD_WAIT=45` changes nothing because the handler is unreachable rather than slow -
    friction-198 had already raised this ceiling twice for the same class of failure.

    A real gateway does not have this problem, which is why the script may rely on catching SIGHUP:
    an ignored disposition is inherited across `exec`, but only *shells* refuse to install a handler
    over one, so a binary started under `nohup` still traps it. This restores in the child the
    disposition that binary would have had, so the suite measures bin/gateway-reload.sh rather than
    the way the suite itself happened to be launched.
    """
    signal.signal(signal.SIGHUP, signal.SIG_DFL)


STUB_SYSTEMCTL = """#!/usr/bin/env bash
printf '%s\\n' "$*" >> {argv}
if [ "$1" = show ]; then
  case "$3" in
{cases}  esac
  exit 0
fi
if [ "$1" = kill ]; then
  {kill}
  exit 0
fi
exit 0
"""


def stub_systemctl(tmp, properties, kill="true"):
    """Write a fake systemctl in tmp and return (path, argv_log).

    `show -p PROPERTY --value UNIT` answers from `properties`; every other call exits 0 having printed
    nothing; every call is appended to argv_log so a test can name what the script asked for. This is
    how the `--unit` branch gets tested without a unit: the file-shaped `StandardOutput` is what
    friction-168 is about, and it is a property of a unit, not of the test.
    """
    argv = tmp / "systemctl-argv.txt"
    cases = "".join("  {}) printf '%s\\n' '{}' ;;\n".format(prop, value)
                    for prop, value in sorted(properties.items()))
    stub = tmp / "systemctl"
    stub.write_text(STUB_SYSTEMCTL.format(argv=argv, cases=cases, kill=kill))
    stub.chmod(0o755)
    return stub, argv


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

    def run_script(self, args, env=None):
        """Run the script with `args` and extra `env`; named run_script, not run, because
        `unittest.TestCase.run` is the method that executes a test and takes a TestResult.

        Every lookup the script makes - SUDO, SYSTEMCTL, JOURNALCTL - is an environment variable, so a
        test can answer for a sudoers rule, a unit, or a journal without owning one. That is the change
        friction-168 needed to make the journal branch testable at all; before it, only a real unit on a
        real systemd could exercise it, and every test in this file passed --log and skipped it.
        """
        environ = dict(os.environ)
        environ.update(env or {})
        return subprocess.run(["bash", str(RELOAD), *args], capture_output=True, text=True,
                              timeout=60, env=environ)

    def run_reload(self, log_text, env=None, timeout=None):
        """Run the script against the pid file in this test's directory and return the completed run."""
        log = self.tmp / "gateway.log"
        log.write_text(log_text)
        timeout = str(int(WAIT_SECONDS)) if timeout is None else timeout
        return self.run_script(["--pid", str(self.tmp / "gateway.pid"), "--log", str(log),
                                "--timeout", timeout], env=env)

    def test_the_harness_is_the_same_under_nohup_as_here(self):
        """friction-212: a responder that cannot catch SIGHUP tests the launcher, not the script.

        Every other test here asks "did the responder answer the signal", and that question is only
        meaningful if the responder is able to answer one. The suite used to pass 9/9 in a terminal
        and fail the same three tests whenever `bin/check.sh` - and with it `bin/release-cve.sh` -
        had been started with `nohup`, because `nohup` leaves SIGHUP ignored and bash will not trap
        an inherited-ignored signal in a non-interactive shell. This test reproduces the launcher
        instead of inheriting it: a Python that sets SIGHUP to SIG_IGN for itself, the way `nohup`
        does, imports this file and calls the same `spawn_responder`, and the run has to produce a
        responder that marks `hup` and exits. Without `child_sighup_default` that child dies with
        `AssertionError: /tmp/tmpXXXX/hup was never created`; its waits are capped at 5s through
        `GATEWAY_RELOAD_WAIT` instead of the suite's 30s, so a regression here costs seconds and not
        a whole gate run.
        """
        env = dict(os.environ, GATEWAY_RELOAD_WAIT="5")
        done = subprocess.run([sys.executable, "-c", CHILD_IGNORING_SIGHUP,
                               str(TEST_MODULE), str(self.tmp)],
                              capture_output=True, text=True, timeout=60, env=env)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), "signalled", done.stderr)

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

    def test_a_gateway_started_without_the_log_flag_is_read_through_its_own_stdout(self):
        """friction-168: with no --log the script read the journal of a gateway that never writes one.

        A gateway whose stdout is a file - started by hand, or by a unit with StandardOutput=append:FILE -
        has to be read from that file. The old code grepped the journal and timed out; the fix asks the
        process itself where its output goes, through /proc/<pid>/fd/1. The responder's stdout is
        redirected to a log the way a redirect or an `append:` unit does it, and its SIGHUP handler writes
        the reply there, so the file gains the line only once the signal has actually arrived.
        """
        fake = self.tmp / "fake-sudo"
        fake.write_text("#!/usr/bin/env bash\necho \"fake sudo invoked\" >&2\nexit 123\n")
        fake.chmod(0o755)
        log = self.tmp / "gateway.log"
        log.write_text("")                             # empty until the gateway answers
        proc, pid = spawn_responder(self.tmp, answer=RELOAD_OK, stdout_path=str(log))
        self.addCleanup(reap, proc)
        done = self.run_script(["--pid", str(self.tmp / "gateway.pid"),
                                "--timeout", str(int(WAIT_SECONDS))],
                               env={"SUDO": str(fake), "SYSTEMCTL": str(self.tmp / "no-systemctl")})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("sent SIGHUP to {}".format(pid), done.stderr)
        self.assertIn("confirmed: {}".format(RELOAD_OK), done.stderr)
        self.assertIn(RELOAD_OK, log.read_text())      # the reply really landed in the file it read

    def test_a_unit_that_logs_to_a_file_is_read_from_that_file_not_the_journal(self):
        """friction-168's own shape: a transient unit with StandardOutput=append:/path/gateway.log.

        The journal holds systemd's `Sent signal SIGHUP to main process 1196274` and nothing the gateway
        said, so the journal-only script reported a healthy reload as a failure. The unit form now asks
        systemd where the unit sends its output and greps that. The test asserts both halves: the
        confirmation it printed, and the `show -p StandardOutput` call in the stub's argv log that
        produced it - a script that guessed the answer without asking cannot pass.
        """
        if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode != 0:
            self.skipTest("no passwordless sudo here, so the unit form cannot signal anything")
        log = self.tmp / "gateway.log"
        log.write_text(RELOAD_UNCHANGED + "\n")
        stub, argv = stub_systemctl(self.tmp, {"MainPID": "99999999",        # gone: only config answers
                                               "StandardOutput": "append:{}".format(log),
                                               "StandardError": "journal"})
        done = self.run_script(["--unit", "fleet-filter-gateway", "--timeout", "1"],
                               env={"SYSTEMCTL": str(stub)})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("confirmed: {}".format(RELOAD_UNCHANGED), done.stderr)
        self.assertIn("show -p StandardOutput --value fleet-filter-gateway", argv.read_text())

    def test_a_unit_reporting_the_systemd_259_dialect_is_read_from_its_fragment(self):
        """The same question has two spellings, and the fix has to answer both (measured 2026-12-21).

        Older systemd answers `show -p StandardOutput --value` with `append:/path`; systemd 259 - what
        this host runs - answers a bare `append` and keeps the path only in the unit fragment. A script
        that parses only the first form still cannot find the log on a current systemd, so the fragment
        named by FragmentPath is read when the property carries no path.
        """
        if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode != 0:
            self.skipTest("no passwordless sudo here, so the unit form cannot signal anything")
        log = self.tmp / "gateway.log"
        log.write_text(RELOAD_OK + "\n")
        fragment = self.tmp / "fleet-filter-gateway.service"
        fragment.write_text("[Service]\nExecStart=/usr/bin/gateway\nStandardOutput=append:{}\n"
                            "StandardError=inherit\n".format(log))
        stub, argv = stub_systemctl(self.tmp, {"MainPID": "99999999",
                                               "StandardOutput": "append",
                                               "FragmentPath": str(fragment)})
        done = self.run_script(["--unit", "fleet-filter-gateway", "--timeout", "1"],
                               env={"SYSTEMCTL": str(stub)})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("confirmed: {}".format(RELOAD_OK), done.stderr)
        self.assertIn("show -p StandardOutput --value fleet-filter-gateway", argv.read_text())
        self.assertIn("show -p FragmentPath --value fleet-filter-gateway", argv.read_text())

    def test_a_journal_that_only_reports_the_signal_is_not_a_confirmation(self):
        """The gate the fix must not weaken: a delivered signal is not an accepted policy.

        systemd's own `Sent signal SIGHUP to main process 1196274` line proves the signal arrived and
        nothing else, so it is not in the script's evidence pattern. A stub journalctl that prints only
        that line has to end in a failure naming the journal it searched - not in a confirmation, and not
        in silence.
        """
        fake = self.tmp / "fake-sudo"
        fake.write_text("#!/usr/bin/env bash\nexit 123\n")
        fake.chmod(0o755)
        proc, pid = spawn_responder(self.tmp)
        self.addCleanup(reap, proc)
        journal = self.tmp / "journal.txt"
        journal.write_text("systemd[1]: Sent signal SIGHUP to main process {}\n".format(pid))
        journalctl = self.tmp / "journalctl"
        journalctl.write_text("#!/usr/bin/env bash\ncat {}\n".format(journal))
        journalctl.chmod(0o755)
        done = self.run_script(["--pid", str(self.tmp / "gateway.pid"), "--timeout", "1",
                                "--unit", "fleet-filter-gateway"],
                               env={"SUDO": str(fake), "SYSTEMCTL": str(self.tmp / "no-systemctl"),
                                    "JOURNALCTL": str(journalctl)})
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn("no reload confirmation within 1s; looked in: the journal of",
                      done.stderr)


if __name__ == "__main__":
    unittest.main()
