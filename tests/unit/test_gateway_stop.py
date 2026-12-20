"""bin/gateway-stop.sh stops a listener by identity: unit, port or pid, never by argv pattern.

Why these tests exist: the command it replaces, `pkill -f <pattern>`, matches the invoking shell's
own command line, and three fleet-filter CVE sessions were killed by exactly that on 2026-12-11.
So the thing to prove is not that the script can signal a process - `kill` can - but that it finds
the right process from an identity that cannot collide with the caller, and that finding nothing is
a success rather than a failure the lane would record as an outage.
"""

import pathlib
import socket
import subprocess
import sys
import time
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
STOP = REPO / "bin" / "gateway-stop.sh"


def a_free_port():
    """A TCP port nothing is listening on, so a test can claim it and know the number."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def gone(pid):
    """Whether a pid has exited, treating a zombie as gone.

    `os.kill(pid, 0)` succeeds for a zombie, and these children stay zombies until this test reaps
    them - the same distinction bin/gateway-stop.sh has to make, for the same reason.
    """
    for _ in range(50):
        try:
            with open("/proc/%d/stat" % pid) as handle:
                state = handle.read().rsplit(")", 1)[1].split()[0]
        except (FileNotFoundError, IndexError):
            return True
        if state == "Z":
            return True
        time.sleep(0.05)
    return False


class GatewayStopTest(unittest.TestCase):
    """An identity names a process; nothing to stop is not a failure."""

    def run_stop(self, *args):
        """Run the script and return its completed process."""
        return subprocess.run(["bash", str(STOP), *args], capture_output=True, text=True, timeout=60)

    def test_a_pid_is_terminated(self):
        """The explicit case: the caller already knows which process, so nothing is matched."""
        proc = subprocess.Popen(["sleep", "30"])
        try:
            done = self.run_stop("--pid", str(proc.pid), "--timeout", "5")
            self.assertEqual(done.returncode, 0, done.stderr)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
        self.assertTrue(gone(proc.pid), "the named pid survived the stop")

    def test_a_listener_is_found_by_port(self):
        """The port is how a lab listener is known; the pid behind it is what gets signalled."""
        port = a_free_port()
        server = subprocess.Popen([sys.executable, "-m", "http.server", str(port),
                                   "--bind", "127.0.0.1"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(60):                      # wait for the socket, not for a sleep
                with socket.socket() as probe:
                    if probe.connect_ex(("127.0.0.1", port)) == 0:
                        break
                time.sleep(0.1)
            else:
                self.fail("the scratch listener never started on %d" % port)
            done = self.run_stop("--port", str(port), "--timeout", "5")
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertTrue(gone(server.pid), "the listener on the port survived the stop")
        finally:
            if server.poll() is None:
                server.kill()
            server.wait()

    def test_nothing_listening_is_not_a_failure(self):
        """A lane that stops an already-stopped listener must not record an outage for it."""
        done = self.run_stop("--port", str(a_free_port()))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("nothing is listening", done.stderr)

    def test_a_dry_run_stops_nothing(self):
        """The rehearsal path: say what would go, touch nothing."""
        proc = subprocess.Popen(["sleep", "30"])
        try:
            done = self.run_stop("--pid", str(proc.pid), "--dry-run")
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("would stop", done.stderr)
            self.assertIsNone(proc.poll(), "a dry run killed the process")
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()

    def test_a_process_owned_by_another_user_is_stopped(self):
        """friction-162: a root-owned pid is stoppable, and a refused signal is not "survived SIGKILL".

        `kill` may signal a process only if the caller owns it, so the old
        `kill -TERM "$pid" 2>/dev/null || true` swallowed EPERM, waited out the timeout, failed the
        SIGKILL the same way, and reported a live process as having survived it (measured 2026-12-20:
        exit 1, "pid 3473629 survived SIGKILL", the root `sleep 30` still running). The script now
        signals with `sudo -n` whenever the owner is not the caller, which is the case every
        root-owned transient unit leaves behind.
        """
        if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode != 0:
            self.skipTest("no passwordless sudo here, so no process can be owned by someone else")
        spawned = subprocess.Popen(["sudo", "-n", "bash", "-c", 'echo "$BASHPID"; exec sleep 30'],
                                   stdout=subprocess.PIPE, text=True)
        # bash names its own pid before it becomes `sleep`, and that is the process to stop: the sudo
        # wrapper is a different pid, and signalling it would not prove the child was reachable.
        pid = int(spawned.stdout.readline().strip())
        done = self.run_stop("--pid", str(pid), "--timeout", "5")
        spawned.wait(timeout=30)              # reap the wrapper, or /proc keeps a zombie of it
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(gone(pid), "the root-owned pid survived the stop")


if __name__ == "__main__":
    unittest.main()
