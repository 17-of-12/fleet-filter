"""One resolver for the installation token file, so three lanes stop answering differently.

The failure this removes is on the record: release-cve.sh and publish-if-drift.sh minted into two
different paths, and push-private.sh bridged the gap with a newest-wins guess that, on a quiet
drift day, found no token at all while a lane had minted one elsewhere. bin/token-file.sh is the
one authority now: it resolves the path, exports it so every child process agrees, and carries
the one-release legacy window - the old home path is read from only while the new path holds no
token, the resolver says so when it does, and nothing is ever written back to it.
"""

import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RESOLVER = os.path.join(ROOT, "bin", "token-file.sh")
LEGACY_NAME = "config/fleet-filter/installation-token"


def scratch():
    """A scratch directory under the repository's tmp/; the host's /tmp is quota-limited here."""
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(ROOT, "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(dir=base)


def controlled_env(home, state=None, token_file=None):
    """The resolver's environment with HOME, the state root and the override pinned.

    `state` or `token_file` of None means the variable is unset, which is what the default chain
    is for; every other variable is inherited, so bash itself resolves as it does on the host.
    """
    env = dict(os.environ)
    env["HOME"] = home
    env.pop("FLEET_FILTER_TOKEN_FILE", None)
    env.pop("FLEET_FILTER_STATE", None)
    if state is not None:
        env["FLEET_FILTER_STATE"] = state
    if token_file is not None:
        env["FLEET_FILTER_TOKEN_FILE"] = token_file
    return env


def resolver(home, state=None, token_file=None):
    """Run bin/token-file.sh executed: stdout is the authoritative path, stderr the legacy notice."""
    return subprocess.run(["bash", RESOLVER], env=controlled_env(home, state, token_file),
                          capture_output=True, text=True)


def sourced(home, code, state=None, token_file=None):
    """Source the resolver and run `code` in its shell, with the same controlled environment."""
    return subprocess.run(["bash", "-c", '. "%s"; %s' % (RESOLVER, code)],
                          env=controlled_env(home, state, token_file),
                          capture_output=True, text=True)


class TheAuthority(unittest.TestCase):
    """The new path is the answer, the override is the answer, the legacy one is a window."""

    def setUp(self):
        """A scratch home and state root, so the operator's home and the real state stay out."""
        self.home = scratch()
        self.addCleanup(shutil.rmtree, self.home, True)
        self.state = os.path.join(self.home, "state")
        os.makedirs(self.state)
        self.new_path = os.path.join(self.state, "installation-token")
        self.legacy_path = os.path.join(self.home, ".config", "fleet-filter", "installation-token")
        os.makedirs(os.path.dirname(self.legacy_path))

    def token(self, path, value):
        """Write `value` as a token file at `path`, so its presence is a fact the resolver sees."""
        with open(path, "w") as handle:
            handle.write(value + "\n")

    def test_the_new_path_wins_when_both_exist(self):
        """Both writers' files present: the state path is the answer, and nothing is said about legacy."""
        self.token(self.new_path, "ghs_new")
        self.token(self.legacy_path, "ghs_legacy")
        done = resolver(self.home, state=self.state)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertEqual(self.new_path, done.stdout.strip())
        self.assertEqual("", done.stderr)

    def test_without_a_state_root_the_answer_is_the_default_path(self):
        """No override, no state root: the chain ends at /var/lib/fleet-filter/installation-token."""
        done = resolver(self.home)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertEqual("/var/lib/fleet-filter/installation-token", done.stdout.strip())

    def test_the_legacy_path_is_read_only_while_the_new_path_is_absent(self):
        """The window opens on the new path's absence and closes the moment it holds a token."""
        self.token(self.legacy_path, "ghs_legacy")
        done = sourced(self.home, "token_file_use", state=self.state)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertEqual(self.legacy_path, done.stdout.strip())
        self.assertIn(self.legacy_path, done.stderr)
        self.assertIn("legacy", done.stderr)
        self.token(self.new_path, "ghs_new")
        done = sourced(self.home, "token_file_use", state=self.state)
        self.assertEqual(self.new_path, done.stdout.strip())
        self.assertEqual("", done.stderr, "the legacy window closed without being noticed")

    def test_the_legacy_fallback_says_which_path_and_that_it_is_legacy(self):
        """The announcement is one stderr line naming the path, so the transcript keeps one truth."""
        self.token(self.legacy_path, "ghs_legacy")
        done = resolver(self.home, state=self.state)
        lines = done.stderr.strip().splitlines()
        self.assertEqual(1, len(lines), done.stderr)
        self.assertIn(self.legacy_path, lines[0])
        self.assertIn("legacy", lines[0])
        # And the authoritative path is still the new one: the legacy file is read, not adopted.
        self.assertEqual(self.new_path, done.stdout.strip())

    def test_the_legacy_path_is_not_touched_when_the_new_one_exists(self):
        """A present new path means no fallback and no announcement in either mode."""
        self.token(self.new_path, "ghs_new")
        for done in (resolver(self.home, state=self.state),
                     sourced(self.home, "token_file_use", state=self.state)):
            self.assertEqual(self.new_path, done.stdout.strip())
            self.assertEqual("", done.stderr)

    def test_an_explicit_token_file_overrides_everything(self):
        """A named file is authoritative even while the legacy one holds the only token around."""
        explicit = os.path.join(self.home, "explicit-token")
        self.token(explicit, "ghs_explicit")
        self.token(self.legacy_path, "ghs_legacy")
        done = resolver(self.home, state=self.state, token_file=explicit)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertEqual(explicit, done.stdout.strip())
        self.assertEqual("", done.stderr)
        done = sourced(self.home, "token_file_use", state=self.state, token_file=explicit)
        self.assertEqual(explicit, done.stdout.strip())

    def test_sourcing_under_strict_mode_does_not_fail(self):
        """A lane sources the resolver under set -euo pipefail; an unset variable must not kill it."""
        code = 'set -euo pipefail; . "%s"; printf "%%s\\n" "$FLEET_FILTER_TOKEN_FILE"' % RESOLVER
        for state in (self.state, None):
            done = subprocess.run(["bash", "-c", code], env=controlled_env(self.home, state=state),
                                  capture_output=True, text=True)
            self.assertEqual(0, done.returncode, done.stderr)

    def test_the_exported_variable_reaches_child_processes(self):
        """The resolver exports, so a child the lane spawns answers the question identically."""
        done = sourced(self.home, "printenv FLEET_FILTER_TOKEN_FILE", state=self.state)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertEqual(self.new_path, done.stdout.strip())


class NoSecondAuthority(unittest.TestCase):
    """The legacy path may be named in bin/ by the resolver and by comments only."""

    def test_no_script_hardcodes_the_legacy_token_path(self):
        """A hardcoded legacy path outside the resolver is a second answer to one question."""
        offenders = []
        bin_dir = os.path.join(ROOT, "bin")
        for name in sorted(os.listdir(bin_dir)):
            if name == "token-file.sh":
                continue
            path = os.path.join(bin_dir, name)
            if not os.path.isfile(path):
                continue
            if not (name.endswith(".sh") or name.endswith(".py") or "." not in name):
                continue
            with open(path, errors="replace") as handle:
                for line in handle:
                    if line.lstrip().startswith("#"):
                        continue
                    if LEGACY_NAME in line:
                        offenders.append("%s: %s" % (name, line.strip()))
        self.assertEqual([], offenders, "bin/ hardcodes the legacy token path: %s" % offenders)


if __name__ == "__main__":
    unittest.main()
