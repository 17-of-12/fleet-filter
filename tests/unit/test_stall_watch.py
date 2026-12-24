"""Behaviour of bin/stall-watch.sh, the one watchdog every lane now invokes.

Three inline copies had drifted: the review lane globbed transcripts on the checkout name, so any
concurrent lane's session kept a stalled review looking alive; the CVE lane matched the worktree
basename anywhere in the path, so CVE-2026-129 was kept alive by CVE-2026-1294; the friction lane had no
watchdog. These tests drive the shared script against real processes, because the bugs were all in
which signal it measured and against which directory.
"""

import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WATCHER = os.path.join(REPO_ROOT, "bin", "stall-watch.sh")


def session_dir_name(path):
    """The directory pi would create for a session started in `path`.

    Mirrors the encoding the watcher uses: leading slash dropped, slashes to dashes, wrapped in
    double dashes. Written out here rather than imported so a change to one side fails the test.
    """
    return "--" + path.lstrip("/").replace("/", "-") + "--"


class StallWatchTest(unittest.TestCase):
    """A silent session is stopped; a working one is not; a sibling's session does not count."""

    def setUp(self):
        """Make a scratch root with a worktree and a private pi home."""
        self.root = tempfile.mkdtemp()
        self.pi_home = os.path.join(self.root, "pihome")
        self.worktree = os.path.join(self.root, "work", "CVE-2026-129")
        os.makedirs(self.worktree)
        os.makedirs(os.path.join(self.pi_home, ".pi", "agent", "sessions"))
        self.log = os.path.join(self.root, "session.log")
        open(self.log, "w").close()

    def tearDown(self):
        """Remove the scratch root."""
        shutil.rmtree(self.root, ignore_errors=True)

    def start_watcher(self, pid, stall_seconds, session_cwd=None):
        """Start the watcher without waiting: it runs until the watched pid ends or it stops it."""
        argv = [WATCHER, "--pid", str(pid), "--log", self.log,
                "--worktree", self.worktree, "--interval", "1",
                "--stall-seconds", str(stall_seconds), "--label", "test"]
        if session_cwd:
            argv += ["--session-cwd", session_cwd]
        env = dict(os.environ, PI_HOME=self.pi_home)
        return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                env=env)

    def finish(self, watcher, proc):
        """End the watched process, reap it, and return the watcher's exit code and stderr."""
        if proc.poll() is None:
            proc.kill()
        proc.wait()                      # reaped, so the watcher's kill -0 sees it gone
        out, err = watcher.communicate(timeout=30)
        return watcher.returncode, err

    def sleeper(self, seconds=30):
        """Start a process that produces nothing, standing in for a silent session."""
        return subprocess.Popen(["sleep", str(seconds)])

    def test_a_silent_session_is_stopped_and_marked(self):
        """Silence with no new file, commit or transcript is the state the watchdog exists for."""
        os.utime(self.log, (time.time() - 60, time.time() - 60))
        proc = self.sleeper()
        watcher = self.start_watcher(proc.pid, stall_seconds=2)
        try:
            code = watcher.wait(timeout=20)
        finally:
            proc.kill()
            proc.wait()
        self.assertEqual(code, 1)
        self.assertTrue(os.path.exists(self.log + ".stalled"))
        self.assertIn("stopping the session", watcher.stderr.read() if watcher.stderr else "")

    def test_a_watchdog_log_inside_the_worktree_does_not_hide_the_stall(self):
        """Both shared-checkout lanes keep the session log in $REPO/tmp/worker-logs, inside the very
        directory the watcher scans, so the heartbeat it writes beside that log is a worktree file. It
        used to be the newest one, which pinned silence at one interval and made the watcher unable to
        fire in exactly the two lanes that pass --worktree "$REPO"."""
        log_dir = os.path.join(self.worktree, "worker-logs")
        os.makedirs(log_dir)
        self.log = os.path.join(log_dir, "session.log")
        open(self.log, "w").close()
        os.utime(self.log, (time.time() - 60, time.time() - 60))
        proc = self.sleeper()
        watcher = self.start_watcher(proc.pid, stall_seconds=2)
        try:
            code = watcher.wait(timeout=20)
        finally:
            proc.kill()
            proc.wait()
        self.assertEqual(code, 1, "the watchdog counted its own heartbeat as this session's work")
        self.assertTrue(os.path.exists(self.log + ".stalled"))

    def test_a_working_session_is_not_stopped(self):
        """A session that keeps writing files is alive even when it commits nothing."""
        proc = self.sleeper()
        watcher = self.start_watcher(proc.pid, stall_seconds=30)
        try:
            for _ in range(4):
                with open(os.path.join(self.worktree, "progress.txt"), "a") as handle:
                    handle.write("x")
                time.sleep(1)
            code, _err = self.finish(watcher, proc)
        finally:
            proc.poll() is None and proc.kill()
        self.assertEqual(code, 0)
        self.assertFalse(os.path.exists(self.log + ".stalled"))

    def test_a_sibling_lane_cannot_keep_this_session_alive(self):
        """CVE-2026-129 must not be kept alive by CVE-2026-1294's transcript.

        The old glob matched on the basename as a prefix, which is exactly this pair.
        """
        sibling = self.worktree + "4"
        os.makedirs(sibling)
        sibling_dir = os.path.join(self.pi_home, ".pi", "agent", "sessions",
                                   session_dir_name(sibling))
        os.makedirs(sibling_dir)
        transcript = os.path.join(sibling_dir, "live.jsonl")
        open(transcript, "w").close()
        os.utime(self.log, (time.time() - 60, time.time() - 60))
        proc = self.sleeper()
        watcher = self.start_watcher(proc.pid, stall_seconds=2)
        try:
            for _ in range(5):              # keep the sibling busy the whole time
                with open(transcript, "a") as handle:
                    handle.write("{}\n")
                time.sleep(1)
            code = watcher.wait(timeout=20)
        finally:
            proc.kill()
            proc.wait()
        self.assertEqual(code, 1,
                         "the sibling's transcript was counted as this session's work")

    def test_scratch_in_the_worktrees_tmp_does_not_keep_the_session_alive(self):
        """tmp/ inside the worktree is scratch - clones, scratch checkouts, logs - that every other
        session writes to constantly. Counting it kept a dead session alive by another lane's noise, and
        on a large NFS tree the unbounded walk of it is what stalled the watcher itself (friction-219,
        2026-12-24). A session whose only activity is writing into the worktree's tmp/ is silent."""
        scratch = os.path.join(self.worktree, "tmp", "clones")
        os.makedirs(scratch)
        noise = os.path.join(scratch, "noise.txt")
        os.utime(self.log, (time.time() - 60, time.time() - 60))
        proc = self.sleeper()
        watcher = self.start_watcher(proc.pid, stall_seconds=2)
        try:
            for _ in range(5):
                with open(noise, "a") as handle:
                    handle.write("{}\n")
                time.sleep(1)
            code = watcher.wait(timeout=20)
        finally:
            proc.kill()
            proc.wait()
        self.assertEqual(code, 1, "the worktree's tmp/ scratch was counted as this session's work")
        self.assertTrue(os.path.exists(self.log + ".stalled"))

    def test_the_worktree_scan_is_bounded(self):
        """A watchdog that spends minutes walking a tree is not measuring silence, it is producing it:
        the scan runs under a hard timeout and reports what it found so far when the bound trips."""
        with open(WATCHER) as handle:
            script = handle.read()
        self.assertIn("timeout 20 find", script)

    def subagent_transcript(self, cwd, name="subagent.jsonl"):
        """A subagent transcript the way pi writes one: the session header carries its cwd."""
        directory = os.path.join(self.pi_home, ".pi", "agent", "sessions", "subagents")
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, name)
        with open(path, "w") as handle:
            # Compact, exactly as pi writes it - a fixture that is prettier than production is how
            # the re-cut push test came to pin a shape the real call never had.
            handle.write(json.dumps({"type": "session", "version": 3, "id": "scratch",
                                     "timestamp": "2026-12-10T21:58:19.888Z", "cwd": cwd},
                                    separators=(",", ":")) + "\n")
        return path

    def test_a_subagent_in_this_cwd_counts_as_progress(self):
        """A parent waiting on its reviewer is silent in every other signal.

        Measured 2026-12-10 on CVE-2026-0342: the parent wrote nothing for 1847s while its reviewer
        ran, and the watchdog stopped the session one second after the reviewer's last byte.
        """
        transcript = self.subagent_transcript(self.worktree)
        os.utime(self.log, (time.time() - 60, time.time() - 60))
        proc = self.sleeper()
        watcher = self.start_watcher(proc.pid, stall_seconds=2)
        try:
            for _ in range(8):              # the reviewer works; the parent says nothing
                with open(transcript, "a") as handle:
                    handle.write("{}\n")
                time.sleep(0.4)
            code, _err = self.finish(watcher, proc)
        finally:
            proc.poll() is None and proc.kill()
        self.assertEqual(code, 0,
                         "the reviewer's own transcript was not counted as this session's progress")

    def test_a_subagent_in_another_cwd_cannot_keep_this_session_alive(self):
        """Another lane's reviewer must not count, for the reason the sibling session must not."""
        sibling = self.worktree + "4"
        os.makedirs(sibling)
        transcript = self.subagent_transcript(sibling)
        os.utime(self.log, (time.time() - 60, time.time() - 60))
        proc = self.sleeper()
        watcher = self.start_watcher(proc.pid, stall_seconds=2)
        try:
            for _ in range(5):
                with open(transcript, "a") as handle:
                    handle.write("{}\n")
                time.sleep(1)
            code = watcher.wait(timeout=20)
        finally:
            proc.kill()
            proc.wait()
        self.assertEqual(code, 1,
                         "a sibling lane's subagent was counted as this session's work")

    def test_this_sessions_own_transcript_counts_as_progress(self):
        """pi appends to the transcript while generating, so it is the signal that proves liveness."""
        mine = os.path.join(self.pi_home, ".pi", "agent", "sessions",
                            session_dir_name(self.worktree))
        os.makedirs(mine)
        transcript = os.path.join(mine, "session.jsonl")
        open(transcript, "w").close()
        os.utime(self.log, (time.time() - 60, time.time() - 60))
        proc = self.sleeper()
        watcher = self.start_watcher(proc.pid, stall_seconds=30)
        try:
            for _ in range(3):
                with open(transcript, "a") as handle:
                    handle.write("{}\n")
                time.sleep(1)
            code, _err = self.finish(watcher, proc)
        finally:
            proc.poll() is None and proc.kill()
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
