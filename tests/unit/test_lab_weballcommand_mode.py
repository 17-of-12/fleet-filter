"""Pin the committed mode of every lab copy of app/WebAllCommand.sh - friction-264.

The defect this file pins: lab/icpdas-128802 shipped its copy of the vendor's dispatcher at git
mode 100644 while the sibling lanes (icpdas-128801, icpdas-128803) committed the same blob at
100755. A lane that copies the app then gets a stub /bin/sh cannot execute, and the host-side
`--execute` self-check fails every portable row ("/bin/sh printed ''") - while the container build
never notices, because the Containerfile `install -m 755`s the stub regardless of what git says
(lab/icpdas-128802/Containerfile). The image, not the tree, was hiding the mode.

Two things are asserted, because the failure had two faces:

* the *index* mode of every tracked `lab/*/app/WebAllCommand.sh` is 100755 - a fresh clone gets
  the worktree mode from the index, so a 100644 entry propagates to whoever copies the app next;
* the worktree copy *executes* through the same door the victims use: `/bin/sh -c` with the app
  directory on PATH prints the argv line the shell model predicts, which is the exact check
  `app/pingapi.py --execute` runs against the declared rows.

All copies must also be the same blob: they are one vendor program shipped in several lanes
(lab/apps/icp-das.md: "app/WebAllCommand.sh must be committed executable (git mode 100755)"),
and a copy that drifted in content would make the modes comparison meaningless.

Runs under Python 3.6+ with no third-party modules; `git` must be on PATH and the tests run from
a checkout, which is the only place a mode pin has anything to say.
"""

import os
import subprocess
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

EXEC_MODE = "100755"
NAME = "WebAllCommand.sh"


def tracked_weballcommand():
    """Return the tracked lab/*/app/WebAllCommand.sh paths as (path, mode, blob) triples.

    The mode is read from the git index (`git ls-files -s`), not the worktree: the index is what a
    clone inherits and what a lane's `git show branch:path > path` copy carries, and the worktree
    bit can be corrected locally while the entry that keeps regenerating stays 100644.
    """
    result = subprocess.run(
        ["git", "ls-files", "-s", "-z", "--", "lab"],
        cwd=REPO_ROOT, capture_output=True, text=True, check=True,
    )
    triples = []
    for record in result.stdout.split("\0"):
        if not record:
            continue
        meta, path = record.split("\t", 1)
        mode, blob = meta.split()[0], meta.split()[1]
        if path.endswith(os.path.join("app", NAME)):
            triples.append((path, mode, blob))
    return triples


class WebAllCommandMode(unittest.TestCase):
    """The assertions: every tracked copy executable, identical, and actually running."""

    def test_every_copy_is_tracked_and_present(self):
        """At least the lanes named in lab/apps/icp-das.md ship this program."""
        entries = tracked_weballcommand()
        self.assertTrue(entries, "no tracked lab/*/app/%s found - the glob or the lanes moved" % NAME)
        lanes = {entry[0].split(os.sep)[1] for entry in entries}
        self.assertIn("icpdas-128802", lanes, "the lane friction-264 came from disappeared")

    def test_every_copy_is_committed_executable(self):
        """Index mode 100755, so a clone and a `git show` copy inherit an executable stub."""
        for path, mode, _blob in tracked_weballcommand():
            self.assertEqual(EXEC_MODE, mode, "%s is committed mode %s; a copied app loses its "
                             "stub and host-side --execute prints '' (friction-264)" % (path, mode))

    def test_every_copy_is_the_same_program(self):
        """One blob across lanes: the copies are one vendor program, not three variants."""
        entries = tracked_weballcommand()
        blobs = {blob for _path, _mode, blob in entries}
        self.assertEqual(1, len(blobs), "the copies diverge, blobs=%s paths=%s"
                         % (sorted(blobs), [path for path, _m, _b in entries]))

    def test_worktree_copies_execute_through_a_shell(self):
        """The failure's own door: /bin/sh -c with the app dir on PATH must print the argv line."""
        for path, _mode, _blob in tracked_weballcommand():
            workdir = os.path.join(REPO_ROOT, os.path.dirname(path))
            env = dict(os.environ, PATH=workdir + os.pathsep + os.environ.get("PATH", ""))
            executed = subprocess.run(["/bin/sh", "-c", "%s ping x" % NAME],
                                      cwd=workdir, capture_output=True, text=True, env=env)
            self.assertEqual(0, executed.returncode,
                             "%s exited %d: %s" % (path, executed.returncode, executed.stderr.strip()))
            self.assertEqual("WebAllCommand.sh: ping x\n", executed.stdout,
                             "%s did not print the argv line the shell model predicts "
                             "(friction-264's '/bin/sh printed' failure)" % path)


if __name__ == "__main__":
    unittest.main(verbosity=1)
