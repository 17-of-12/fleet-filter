#!/usr/bin/env python3
"""Friction-6: a screenshot left at the repository root gets committed, and then published.

Purpose
-------
Four development screenshots (`modal-live.png`, `modal-open.png`, `ticker-live.png`,
`ticker-single.png`, 440 KiB) sat tracked at the repository root. Nothing referenced them, no commit
message explained them, and the drift timer shipped them into the public tree because `git archive`
publishes whatever is tracked. The tooling never wrote them on purpose: a session checking a page by
hand saved Playwright's output into the working directory, and the next `git add -A` took the file.
The accepted fix added root image patterns to `.gitignore` - and left no test, so the rule could be
narrowed or deleted and the suite stayed green while the next batch of scratch went back into the
tree. This file is the missing half: the rule and the proof of the rule in one place.

What the rule covers, stated as a decision (`.gitignore` carries the same wording): root-anchored
only, because an image inside a tracked directory is a fixture and still ships - and every case of
png, jpg, jpeg, webp, gif and bmp. The first version covered lowercase png, jpeg and jpg, which is
the set the four offenders happened to be: Playwright also writes webp, and `Screenshot.PNG` survives
a lowercase pattern because git's patterns are case-sensitive with `core.ignorecase` unset, the
default on Linux. So the same class of scratch came back through a different spelling. `svg` and
`tif` stay trackable on purpose; those are assets someone adds deliberately, not screenshots.

How it is checked
-----------------
The rules are executed in a throwaway checkout rather than grepped, the way
`tests/unit/test_check_venv_guidance.py` runs the real `bin/check.sh` instead of matching its
strings. Only git's own matcher can tell a rule from a decoration: `/*.{png,webp}` looks correct and
matches nothing, because git does not expand braces in a gitignore (measured on git 2.53), and a
`.gitignore` full of lines like that passes any amount of text matching.

* the reproduction - a scratch repository holding this repository's real `.gitignore`, the four
  screenshots by name plus one file per covered extension in both spellings, staged with `git add -A`,
  the command that committed them in the first place. The index must end up holding the non-images
  only, including `web/img/logo.png`, which proves the rules are root-anchored and not a blanket
  image ignore;
* the same file list in a repository whose `.gitignore` is empty, so the assertion above cannot pass
  vacuously - with no rules, every one of those images is staged;
* this repository's own index - a gitignore rule only governs untracked files, so a root image that
  is tracked today (force-added, or added before the rule existed) is invisible to the first two
  checks and has to be caught directly.

Both invocation styles have to work, because `bin/check.sh` runs this file as a command and CI runs it
under pytest: `python tests/unit/test_root_images_are_ignored.py` and
`pytest tests/unit/test_root_images_are_ignored.py`.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent

# The extensions the tooling in this environment can put in a working directory: Playwright's
# take_screenshot writes png, jpeg or webp, and describe_image accepts jpg, png, gif, webp and bmp.
IMAGE_SUFFIXES = ("png", "jpg", "jpeg", "webp", "gif", "bmp")

# The four files friction-6 named, plus each covered extension in its lowercase and uppercase
# spelling. Git's patterns are case-sensitive here, so both spellings have to be probed: a rule that
# only ever ignored lowercase files would let `DASHBOARD.JPEG` through and stay untested.
CAPTURES = (
    "modal-live.png",
    "modal-open.png",
    "ticker-live.png",
    "ticker-single.png",
    "page-2026-12-08T07-01-22Z.png",
    "page-2026-12-08T07-01-22Z.PNG",
    "console-home.jpg",
    "CONTRACT-REVIEW.JPG",
    "dashboard.jpeg",
    "DASHBOARD.JPEG",
    "console-home.webp",
    "Console-Home.WebP",
    "onboarding.gif",
    "Onboarding.GIF",
    "diagram.bmp",
    "Diagram.BMP",
)

# The rest of the scratch tree. `web/img/logo.png` stands for an image inside a tracked directory,
# which is a fixture and must still be staged; README.md and app.py prove the rules are not a pattern
# that ignores the world.
ORDINARY = ("README.md", "app.py", "web/img/logo.png")


def git(repo, *args):
    """Run one git command inside `repo` and return its stdout, stripped.

    The identity, the default branch and the global ignore file are all passed on the command line
    rather than configured, so the scratch repository behaves the same on a developer's box and in
    CI without either having to be prepared first. `core.excludesFile=/dev/null` is the part that
    used to be left to luck: a developer's own global ignore file can cover image extensions, and
    `TheGuardItselfBites` - which expects every one of those images to be staged in a repository
    with an empty `.gitignore` - would then fail for that reason instead of proving anything.
    """
    done = subprocess.run(
        ["git", "-C", str(repo),
         "-c", "user.email=t@example.com", "-c", "user.name=t", "-c", "init.defaultBranch=main",
         "-c", "core.excludesFile=/dev/null"]
        + list(args),
        capture_output=True, text=True)
    if done.returncode != 0:
        raise SystemExit("git %s failed in %s: %s" % (" ".join(args), repo, done.stderr.strip()[:200]))
    return done.stdout.strip()


def scratch_repo(gitignore_text, paths):
    """A throwaway git repository on this repository's disk, holding `gitignore_text` and `paths`.

    Scratch goes under `FLEET_FILTER_TMP` (or `tmp/`) rather than `/tmp`, which is a quota-limited
    tmpfs shared with the rest of the box - the reason recorded in
    `tests/unit/test_scratch_is_local.py`.
    """
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(str(REPO), "tmp")
    os.makedirs(base, exist_ok=True)
    repo = Path(tempfile.mkdtemp(dir=base))
    (repo / ".gitignore").write_text(gitignore_text)
    for relative in paths:
        target = repo / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("scratch\n")
    git(repo, "init", "-q")
    return repo


def stage_all(repo):
    """Every path `git add -A` takes from `repo`, sorted - what a commit would then contain.

    Staging and listing are one function because the defect is the staging step: the screenshots were
    never `git add`ed on purpose, they were swept up by `-A`.
    """
    git(repo, "add", "-A")
    return sorted(git(repo, "ls-files").splitlines())


class CapturesAtTheRootAreNotStaged(unittest.TestCase):
    """The repository's real `.gitignore`, run against the file list that caused the incident."""

    @classmethod
    def setUpClass(cls):
        """One scratch repository with the real rules, built once and reused by both assertions.

        Building a checkout costs a `git init` per class instead of one per test, and the rules under
        test do not depend on which file is being looked at.
        """
        cls.repo = scratch_repo((REPO / ".gitignore").read_text(), CAPTURES + ORDINARY)
        cls.staged = stage_all(cls.repo)

    @classmethod
    def tearDownClass(cls):
        """Remove the scratch repository the class built."""
        shutil.rmtree(str(cls.repo), ignore_errors=True)

    def test_root_captures_stay_out_of_the_index(self):
        """`git add -A` with the shipped rules stages the two source files, not the sixteen images."""
        self.assertEqual(self.staged, sorted([".gitignore"] + list(ORDINARY)))

    def test_an_image_in_a_tracked_directory_is_still_staged(self):
        """Root-anchored means root-only: `web/img/logo.png` is a fixture and ships.

        Naming it separately from the test above means a widening to `*.png` (no leading slash) fails
        with a message about the fixture, not a diff of two lists.
        """
        self.assertIn("web/img/logo.png", self.staged)

    def test_the_rules_are_not_a_blanket_ignore(self):
        """`app.py` and `README.md` are staged too, so the equalities above are not passing on nothing."""
        self.assertIn("app.py", self.staged)
        self.assertIn("README.md", self.staged)


class TheGuardItselfBites(unittest.TestCase):
    """A check that matches nothing protects nothing, so prove the check can fail."""

    def test_the_same_files_are_staged_when_there_is_no_rule(self):
        """With an empty `.gitignore`, all sixteen captures are staged - the incident, reproduced."""
        repo = scratch_repo("", CAPTURES + ORDINARY)
        self.addCleanup(shutil.rmtree, str(repo), True)
        self.assertEqual(stage_all(repo), sorted([".gitignore"] + list(CAPTURES) + list(ORDINARY)))


class NothingImageLikeIsTrackedAtTheRoot(unittest.TestCase):
    """The rule governs untracked files only, so the tracked state is checked directly."""

    @classmethod
    def setUpClass(cls):
        """The paths this repository tracks, and the subset of them that sits at the root."""
        cls.tracked = sorted(git(REPO, "ls-files").splitlines())
        cls.root_images = sorted(path for path in cls.tracked
                                 if "/" not in path
                                 and os.path.splitext(path)[1].lstrip(".").lower() in IMAGE_SUFFIXES)

    def test_no_image_is_tracked_at_the_root(self):
        """A root image that is tracked cannot be fixed by a gitignore rule, so nothing may be one."""
        self.assertEqual(self.root_images, [])

    def test_the_four_screenshots_the_report_named_are_not_tracked(self):
        """`modal-live.png`, `modal-open.png`, `ticker-live.png`, `ticker-single.png` are gone."""
        for capture in ("modal-live.png", "modal-open.png", "ticker-live.png", "ticker-single.png"):
            self.assertNotIn(capture, self.tracked, "%s is still tracked at the repository root" % capture)


if __name__ == "__main__":
    unittest.main()
