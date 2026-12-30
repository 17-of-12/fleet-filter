"""The release-cve.sh token mint keeps the token off world-readable files and off failure paths.

Q4-03/FF-L1: the mint used to redirect github-token.py into `${TOKEN_FILE}.new` under whatever
umask the session carried - so the installation token sat in a file the group and others could read
for the moment between creation and the `chmod 600` - and a mint that failed partway left the
residue behind the `die`, a partial token file nobody cleaned up. The fix mints under `umask 077`
in a subshell (the tightened umask cannot leak into the rest of the script) and removes the residue
when the mint cannot complete. These tests run the real script against a stub repository - the
minter, the token resolver and the worktree lock are stubs, the mint block itself is the script's
own - and assert what lands on disk in the success and the failure case. `--pr-only` is the path
that runs the mint and then stops at the publish step, which is the last word these cases need.
"""

import os
import pathlib
import stat
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
RELEASE = ROOT / "bin" / "release-cve.sh"


def write(path, text, mode=0o644):
    """One file in the scratch tree, with a mode the test can assert on later."""
    path.write_text(text)
    os.chmod(path, mode)


class TheTokenMint(unittest.TestCase):
    """release-cve.sh --pr-only mints, then stops at the stubbed publish step."""

    def setUp(self):
        """A scratch repository of stubs and a state directory for the token file."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.repo = self.root / "repo"
        (self.repo / "bin").mkdir(parents=True)
        self.token = self.root / "state" / "installation-token"
        self.token.parent.mkdir()
        # The stubs: the resolver answers with the scratch token path, and the worktree lock marks
        # the moment the script reaches the publish step - after the mint, in the script's own
        # process, so the marker's mode is the umask the script is carrying at that point.
        write(self.repo / "bin" / "repo-python.sh", "repo_python() { echo python3; }\n")
        write(self.repo / "bin" / "token-file.sh",
              'export FLEET_FILTER_TOKEN_FILE=%s\n'
              'token_file_use() { echo "$FLEET_FILTER_TOKEN_FILE"; }\n'
              % self.token)
        self.marker = self.root / "marker-after-mint"
        write(self.repo / "bin" / "worktree-lock.sh",
              "worktree_lock() { echo marker > %s; return 0; }\n" % self.marker)
        self.env = dict(os.environ, FLEET_FILTER_REPO=str(self.repo))

    def _minter(self, body):
        """Install the github-token.py stub with this body, executable."""
        write(self.repo / "bin" / "github-token.py",
              "#!/usr/bin/env bash\n%s\n" % body, mode=0o755)

    def run_release(self):
        """Run the real script to its stubbed publish step and return the completed process."""
        return subprocess.run(["bash", str(RELEASE), "--cve", "CVE-2026-12345", "--pr-only"],
                              capture_output=True, text=True, timeout=120, env=self.env)

    def residue(self):
        """The `.new` file beside the token, when one is left behind."""
        return pathlib.Path(str(self.token) + ".new")

    def test_a_successful_mint_lands_a_mode_600_token_and_no_residue(self):
        """The token exists only in the mode-600 file, and the scratch `.new` is gone after the mv."""
        self._minter('echo "ghs_stub_installation_token"')
        done = self.run_release()
        self.assertIn("minting a fresh installation token", done.stderr,
                      "the script never reached the mint block")
        self.assertTrue(self.marker.exists(), "the script never reached the publish step")
        self.assertEqual(self.token.read_text().strip(), "ghs_stub_installation_token")
        self.assertEqual(stat.S_IMODE(os.stat(self.token).st_mode), 0o600)
        self.assertFalse(self.residue().exists(), "the .new file outlived the mint")

    def test_a_failed_mint_leaves_no_residue(self):
        """A minter that dies partway must not leave a partial token file behind the die."""
        self._minter('echo partial-token; exit 1')
        done = self.run_release()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("could not mint a GitHub token", done.stderr)
        self.assertFalse(self.residue().exists(),
                         "the failed mint left its residue beside the token file")
        self.assertFalse(self.token.exists(), "a failed mint must not produce a token file")
        self.assertFalse(self.marker.exists(), "the script must stop at the mint, not reach publish")

    def test_the_mint_umask_does_not_leak_into_the_rest_of_the_script(self):
        """umask 077 is set in a subshell: the publish step runs after the mint in the script's
        own process, and the file its lock stub creates keeps the session's umask - which is what
        proves the tightening could not travel. A leaked 077 would make the marker 600."""
        self._minter('echo "ghs_stub_installation_token"')
        self.run_release()
        self.assertTrue(self.marker.exists(), "the script never reached the publish step")
        umask = os.umask(0o022)
        os.umask(umask)                      # read the session umask without changing it
        expected = 0o666 & ~umask
        self.assertEqual(stat.S_IMODE(os.stat(self.marker).st_mode), expected,
                         "the mint's umask leaked into the script proper")


if __name__ == "__main__":
    unittest.main()
