#!/usr/bin/env python3
"""Friction-27: the venv advice `bin/check.sh` prints must match how venvs are actually handed out.

Purpose
-------
`bin/check.sh` refuses to run Python checks without a venv, and the one line it prints used to be
`create it with: python3.12 -m venv $VENV && ...`. Every existing worktree - all ten under
`tmp/worktrees/`, the three under `tmp/lanes/`, and the pattern `.gitignore:3-4` exists to record -
has a *symlink* to the shared venv of the main checkout instead. An agent following the printed
advice inside a fresh CVE worktree installs a second venv per CVE, with a second copy of every
pinned dev dependency, and the branch it is reviewing stops being the branch the gate ran on.
The same line also named an interpreter this host does not have (`.venv/pyvenv.cfg`: 3.14), the
mistake the script's own interpreter-matrix comment says it removed elsewhere.

How it is checked
-----------------
Each case builds a throwaway checkout on the repository's disk, puts the real `bin/check.sh` in it,
runs `check.sh --python` and reads the advice off the output. Building a checkout rather than
grepping the script is the point: the fix could have been a string that merely contains "ln -s", and
only running the script proves the guidance printed *for this checkout* is the guidance that applies.

* a worktree of a checkout that has a venv  -> link the shared venv (`ln -s <main>/.venv <here>/.venv`)
* a plain checkout with no venv              -> create one with `python3 -m venv`
* a worktree of a checkout without a venv    -> create one, never link a venv that does not exist
* every case still exits 1                   -> the gate got smarter, not softer
* the pre-fix message, run as a fixture      -> produces no link line, so the assertion is not vacuous

Both invocation styles have to work, because `bin/check.sh` runs this file as a command and CI runs
it under pytest: `python tests/unit/test_check_venv_guidance.py` and
`pytest tests/unit/test_check_venv_guidance.py`.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
CHECK_SH = REPO / "bin" / "check.sh"

# The message from before friction-27, kept verbatim as the negative fixture.
OLD_MESSAGE = "         create it with: python3.12 -m venv {venv} && {venv}/bin/pip install -r requirements-dev.txt"


def scratch():
    """Make a throwaway directory on the repository's disk; /tmp here is a quota-limited tmpfs."""
    base = os.environ.get("FLEET_FILTER_TMP") or str(REPO / "tmp")
    os.makedirs(base, exist_ok=True)
    return Path(tempfile.mkdtemp(dir=base))


def git(repo, *args):
    """Run git as a fixed identity in `repo`; the harness user may have no git config at all."""
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=check", "-c", "user.email=check@example.invalid",
         *args],
        capture_output=True, text=True, check=True)


def make_checkout(root, with_venv):
    """Create a committed git checkout holding the real check.sh, optionally with a .venv.

    `.venv` is ignored rather than tracked, the way the real repository ignores it, so that a
    worktree of this checkout does not receive a copy of it from `git worktree add`.
    """
    (root / "bin").mkdir(parents=True)
    shutil.copy(CHECK_SH, root / "bin" / "check.sh")
    (root / ".gitignore").write_text(".venv\n")
    subprocess.run(["git", "init", "-q", "-b", "main", str(root)], capture_output=True, text=True,
                   check=True)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "chore: seed a checkout for the gate")
    if with_venv:
        (root / ".venv" / "bin").mkdir(parents=True)
        os.symlink(sys.executable, str(root / ".venv" / "bin" / "python"))
    return root


def add_worktree(repo, name="CVE-2099-0001"):
    """Add `tmp/worktrees/<name>` to a checkout the way bin/cve-worker.sh does, and return its path."""
    worktree = repo / "tmp" / "worktrees" / name
    git(repo, "worktree", "add", "-q", "-b", "cve/" + name, str(worktree))
    return worktree


def run_check(script, cwd, home_tmp):
    """Run check.sh --python from a scratch checkout and return the completed process.

    `--python` keeps the run cheap and hermetic: no cargo, and the ledger/doc gates are skipped
    because a scratch checkout has no `bin/exploit-regress.py`. Scratch is redirected onto the
    scratch directory so the run does not depend on /tmp having room.
    """
    # The gate runs this suite with VENV exported, and the advice under test is exactly what check.sh
    # prints when nobody has told it where a venv is. Inheriting VENV made the case pass alone and fail
    # under bin/check.sh --all, which is how it was found.
    env = {k: v for k, v in os.environ.items() if k not in ("VENV", "PYTHONPATH")}
    env["TMPDIR"] = str(home_tmp)
    return subprocess.run(["bash", str(script), "--python"], cwd=str(cwd), env=env,
                          capture_output=True, text=True)


def suggested_link(output):
    """Return the `ln -s ...` line the gate printed, or None when it printed no such advice."""
    for line in output.splitlines():
        if line.strip().startswith("ln -s "):
            return line.strip()
    return None


class VenvGuidance(unittest.TestCase):
    """What `bin/check.sh` tells a caller who has no venv, per kind of checkout."""

    def setUp(self):
        """Give every case its own scratch directory and remove it afterwards."""
        self.scratch_dir = scratch()
        self.addCleanup(shutil.rmtree, str(self.scratch_dir), True)

    def test_worktree_advice_links_the_shared_venv(self):
        """A worktree with no .venv is told to symlink its parent checkout's venv, not build one."""
        repo = make_checkout(self.scratch_dir / "repo", with_venv=True)
        worktree = add_worktree(repo)
        result = run_check(worktree / "bin" / "check.sh", worktree, self.scratch_dir)
        self.assertIn("python:  no venv at %s/.venv" % worktree, result.stdout)
        self.assertEqual(
            suggested_link(result.stdout),
            "ln -s %s/.venv %s/.venv" % (repo, worktree),
            "friction-27: the advice named the shared venv convention nowhere; output was:\n%s"
            % result.stdout,
        )
        self.assertNotIn("python3.12", result.stdout,
                         "a pinned interpreter is wrong on a host that does not ship it")
        self.assertEqual(result.returncode, 1, "the gate must still fail without a venv")

    def test_plain_checkout_advice_creates_a_venv(self):
        """A real checkout with nothing to borrow is still told to make a venv - with `python3`."""
        repo = make_checkout(self.scratch_dir / "repo", with_venv=False)
        result = run_check(repo / "bin" / "check.sh", repo, self.scratch_dir)
        self.assertIn("python:  no venv at %s/.venv" % repo, result.stdout)
        self.assertIn("create it with: python3 -m venv %s/.venv" % repo, result.stdout)
        self.assertIsNone(suggested_link(result.stdout),
                          "no shared venv exists here, so linking one would be a new lie")
        self.assertNotIn("python3.12", result.stdout)
        self.assertEqual(result.returncode, 1)

    def test_worktree_of_a_checkout_without_a_venv_creates_one(self):
        """Never recommend a symlink to a venv that does not exist; fall back to creating one."""
        repo = make_checkout(self.scratch_dir / "repo", with_venv=False)
        worktree = add_worktree(repo)
        result = run_check(worktree / "bin" / "check.sh", worktree, self.scratch_dir)
        self.assertIsNone(suggested_link(result.stdout), result.stdout)
        self.assertIn("create it with: python3 -m venv %s/.venv" % worktree, result.stdout)
        self.assertEqual(result.returncode, 1)

    def test_the_assertion_would_have_failed_before_the_fix(self):
        """Prove the check bites by running the pre-fix message as a fixture.

        A test written against the fixed script can be satisfied by any string containing `ln -s`;
        this runs the old wording - the one friction-27 was filed against - through the same
        extractor and shows it produced no advice about a shared venv.
        """
        old = self.scratch_dir / "old" / "bin"
        old.mkdir(parents=True)
        (old / "check.sh").write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'VENV="${VENV:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.venv}"\n'
            'echo "python:  no venv at $VENV"\n'
            + ("echo '%s'\n" % OLD_MESSAGE.format(venv="$VENV"))
            + "exit 1\n"
        )
        result = run_check(old / "check.sh", old.parent, self.scratch_dir)
        self.assertIn("python3.12 -m venv", result.stdout)
        self.assertIsNone(suggested_link(result.stdout))


if __name__ == "__main__":
    unittest.main()
