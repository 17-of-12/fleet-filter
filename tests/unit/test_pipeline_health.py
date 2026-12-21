"""The stuck probe: one exit status over records, queue, lanes, pull requests and drift."""

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent


class Installed(unittest.TestCase):
    """The timer runs the installed copy from /usr/local/sbin, not from the repository's bin/."""

    def test_a_copy_outside_bin_still_loads_the_repository_modules(self):
        """The first timer run died on '/usr/local/sbin/leases.py' (2026-12-21T12:47Z)."""
        if not os.path.exists(str(ROOT / "bin" / "github-token.py")):
            self.skipTest("the published tree carries no token minter; the probe cannot run there")
        with tempfile.TemporaryDirectory() as tmp:
            copy = os.path.join(tmp, "pipeline-health")
            shutil.copy(str(ROOT / "bin" / "pipeline-health.py"), copy)
            state = os.path.join(tmp, "state")
            os.makedirs(os.path.join(state, "lifecycle"))
            os.makedirs(os.path.join(state, "workqueue"))
            done = subprocess.run(
                [sys.executable, copy, "--state", state, "--repo", str(ROOT)],
                capture_output=True, text=True, timeout=180)
        self.assertIn(done.returncode, (0, 1), done.stderr)
        self.assertNotIn("check could not run", done.stderr)


if __name__ == "__main__":
    unittest.main()
