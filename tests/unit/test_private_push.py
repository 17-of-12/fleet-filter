"""The private remote is the record of what this host did, so it must not lag its own main.

Measured: after PR #88 merged, public main held the merge and private origin/main was one commit behind,
because the review lane merges on GitHub and commits its fixes to this checkout with nothing to publish
them. That is the state where "are we checked in?" has two answers.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def read(*parts):
    """A shipped file's text, so a property of it can be asserted."""
    with open(os.path.join(ROOT, *parts), errors="replace") as handle:
        return handle.read()


def scratch():
    """A scratch directory under the repository's tmp/; the host's /tmp is quota-limited here."""
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(ROOT, "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(dir=base)


def git(cwd, *args):
    """Run git as a fixed identity in `cwd`, so a commit does not depend on the host's git config."""
    return subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t",
                           "-c", "init.defaultBranch=main", "-C", str(cwd)] + list(args),
                          capture_output=True, text=True)


class ThePusher(unittest.TestCase):
    """One script does the push, and it keeps the token out of argv."""

    def push(self, env):
        """Run bin/push-private.sh with `env`; the returncode and stderr are the measurement."""
        return subprocess.run(["bash", os.path.join(ROOT, "bin", "push-private.sh")], env=env,
                              capture_output=True, text=True)

    def test_the_review_lane_pushes_after_a_verdict(self):
        """A verdict that leaves the private remote behind is half a close."""
        source = read("bin", "pr-review-worker.sh")
        self.assertIn("push-private.sh", source)
        self.assertLess(source.index('has a verdict'), source.index("push-private.sh"),
                        "the push belongs after the verdict, not before it")

    def test_the_dispatcher_retries_it_every_pass(self):
        """A lane with nothing left to do would never retry its own failed push."""
        source = read("bin", "dispatch.py")
        self.assertIn("def push_private(", source)
        # The call site, with whatever arguments it needs: the claim is that every pass pushes, not how
        # many keywords it passes (the push takes the checkout lease as well as the repository now).
        self.assertRegex(source, r"push_private\(repo=repo[,)]")

    def test_the_token_is_not_passed_in_argv(self):
        """ps is world-readable; the header goes through GIT_CONFIG_* in the environment."""
        source = read("bin", "push-private.sh")
        self.assertIn("GIT_CONFIG_COUNT", source)
        self.assertNotRegex(source, r"push[^\n]*\$\{?TOKEN\}?[^\n]*origin",
                            "the token must not appear on the git command line")

    def test_a_failed_push_says_how_many_commits_are_unpublished(self):
        """The reader has to learn how far behind the private remote is, from the failure itself."""
        source = read("bin", "push-private.sh")
        self.assertTrue(re.search(r"still unpublished", source))

    def test_the_script_publishes_main_and_refuses_a_detached_head(self):
        """Run the script against a scratch origin: a text assertion cannot catch a wrong refspec.

        The four tests above read the script; none of them can tell a push of `main:main` from a push of
        whatever HEAD happens to be, which is the difference between publishing the work and publishing
        the checkout. This builds a scratch origin and a scratch work tree, commits one commit, and asks
        the shipped script to publish it - then detaches HEAD and asks again.
        """
        home = scratch()
        self.addCleanup(shutil.rmtree, home, True)
        origin, work = os.path.join(home, "origin.git"), os.path.join(home, "work")
        self.assertEqual(0, git(home, "init", "--quiet", "--bare", "origin.git").returncode)
        self.assertEqual(0, git(home, "init", "--quiet", "work").returncode)
        self.assertEqual(0, git(work, "remote", "add", "origin", origin).returncode)
        # The script is sourced from the checkout it serves, so the scratch checkout carries the
        # resolver the same way the real one does: a lane tree without bin/ is not a state this
        # script can be pointed at.
        os.makedirs(os.path.join(work, "bin"))
        shutil.copy(os.path.join(ROOT, "bin", "token-file.sh"), os.path.join(work, "bin", "token-file.sh"))
        with open(os.path.join(work, "a.txt"), "w") as handle:
            handle.write("first\n")
        self.assertEqual(0, git(work, "add", "-A").returncode)
        self.assertEqual(0, git(work, "commit", "-qm", "first").returncode)
        self.assertEqual(0, git(work, "push", "-q", "origin", "main").returncode)
        token = os.path.join(home, "token")
        with open(token, "w") as handle:
            handle.write("s3cr3t\n")
        env = dict(os.environ, FLEET_FILTER_REPO=work, FLEET_FILTER_STATE=home,
                   FLEET_FILTER_TOKEN_FILE=token)
        with open(os.path.join(work, "b.txt"), "w") as handle:
            handle.write("second\n")
        self.assertEqual(0, git(work, "add", "-A").returncode)
        self.assertEqual(0, git(work, "commit", "-qm", "second").returncode)
        done = self.push(env)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertIn("pushed 1 commit(s) to origin/main", done.stderr)
        self.assertEqual(git(work, "rev-parse", "main").stdout.strip(),
                         git(work, "rev-parse", "origin/main").stdout.strip(),
                         "origin/main does not hold the commit the script claimed to publish")
        self.assertEqual(0, git(work, "checkout", "-q", "--detach").returncode)
        detached = self.push(env)
        self.assertEqual(2, detached.returncode, detached.stderr)
        self.assertIn("detached", detached.stderr,
                      "a detached HEAD was published under the name main")


class TheQuietTick(unittest.TestCase):
    """A tick with nothing to push is the common case, and it must not journal a push.

    Measured: 17 of the last 20 dispatch rows for this lane said `pushed` while the script's own line
    said "private origin/main is at main" - the zero-ahead path exits 0, and the row took its outcome
    from the exit code. The dispatcher runs this at the end of every pass, so the quiet days are the
    majority of the rows, and the digest counts (lane, outcome) pairs: a lane that published nothing
    read as a lane that published twenty times.
    """

    def build(self):
        """A scratch origin and checkout whose origin/main is already at main."""
        home = scratch()
        self.addCleanup(shutil.rmtree, home, True)
        origin, work = os.path.join(home, "origin.git"), os.path.join(home, "work")
        self.assertEqual(0, git(home, "init", "--quiet", "--bare", "origin.git").returncode)
        self.assertEqual(0, git(home, "init", "--quiet", "-b", "main", "work").returncode)
        self.assertEqual(0, git(work, "remote", "add", "origin", origin).returncode)
        # The journal writer is resolved from the checkout the script serves, exactly as the shipped
        # one is: a scratch checkout without bin/journal.py drops the row instead of writing it.
        os.makedirs(os.path.join(work, "bin"))
        for name in ("token-file.sh", "journal.py"):
            shutil.copy(os.path.join(ROOT, "bin", name), os.path.join(work, "bin", name))
        with open(os.path.join(work, "a.txt"), "w") as handle:
            handle.write("first\n")
        self.assertEqual(0, git(work, "add", "-A").returncode)
        self.assertEqual(0, git(work, "commit", "-qm", "first").returncode)
        self.assertEqual(0, git(work, "push", "-q", "origin", "main").returncode)
        token = os.path.join(home, "token")
        with open(token, "w") as handle:
            handle.write("s3cr3t\n")
        env = dict(os.environ, FLEET_FILTER_REPO=work, FLEET_FILTER_STATE=home,
                   FLEET_FILTER_TOKEN_FILE=token)
        return home, work, env

    def rows(self, home):
        """The dispatch rows the script journalled, in write order."""
        with open(os.path.join(home, "journal.jsonl")) as handle:
            return [json.loads(line)["rec"] for line in handle.read().splitlines() if line.strip()]

    def test_the_up_to_date_path_journals_up_to_date_not_pushed(self):
        """Zero commits ahead: the row says nothing was sent, and the detail still says why."""
        home, work, env = self.build()
        done = subprocess.run(["bash", os.path.join(ROOT, "bin", "push-private.sh")], env=env,
                              capture_output=True, text=True)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertIn("private origin/main is at main", done.stderr)
        rows = self.rows(home)
        self.assertEqual(1, len(rows), rows)
        self.assertEqual("up-to-date", rows[0]["outcome"],
                         "a quiet tick claimed a push that did not happen")
        self.assertEqual(0, rows[0]["exit"])
        self.assertEqual("private origin/main is at main", rows[0]["detail"],
                         "the detail is what tells the two exit-0 paths apart")
        self.assertEqual(("schedule", "push-private"), (rows[0]["kind"], rows[0]["lane"]))

    def test_a_real_push_still_says_pushed(self):
        """The control: with a commit to send, the same reader gets the word it got before."""
        home, work, env = self.build()
        with open(os.path.join(work, "b.txt"), "w") as handle:
            handle.write("second\n")
        self.assertEqual(0, git(work, "add", "-A").returncode)
        self.assertEqual(0, git(work, "commit", "-qm", "second").returncode)
        done = subprocess.run(["bash", os.path.join(ROOT, "bin", "push-private.sh")], env=env,
                              capture_output=True, text=True)
        self.assertEqual(0, done.returncode, done.stderr)
        row = self.rows(home)[0]
        self.assertEqual("pushed", row["outcome"])
        self.assertEqual("pushed 1 commit(s) to origin/main", row["detail"])
        # And the tick after it is quiet: origin/main is now at main, which is the state the defect
        # mislabelled on every one of those runs.
        again = subprocess.run(["bash", os.path.join(ROOT, "bin", "push-private.sh")], env=env,
                               capture_output=True, text=True)
        self.assertEqual(0, again.returncode, again.stderr)
        self.assertEqual(["pushed", "up-to-date"], [row["outcome"] for row in self.rows(home)])


class OneJournalShape(unittest.TestCase):
    """Two writers, one file: the row must mean what every other row means."""

    def test_the_outcome_row_uses_the_dispatch_schema(self):
        """A second shape counted in the 24h total but invisible per lane is a second truth."""
        source = read("bin", "push-private.sh")
        for key in ('"at"', '"lane"', '"kind"', '"outcome"', '"exit"', '"detail"'):
            self.assertIn(key, source, key)
        self.assertNotIn('\\"ts\\"', source, "ts belongs to the shape dispatch.py does not write")
        self.assertNotIn('\\"status\\"', source, "status was the digest-invisible twin of outcome")

    def test_the_outcome_words_match_the_digest(self):
        """The digest reads `outcome`; a push must say pushed or unpublished, not 0 or 1.

        `up-to-date` is the third word and the one the defect was about: the digest counts
        (lane, outcome) pairs, so the quiet path has to carry a word of its own rather than borrow
        `pushed`. The value is passed to the row by the call site, so the word appears next to the
        exit it belongs to.
        """
        source = read("bin", "push-private.sh")
        self.assertIn("pushed", source)
        self.assertIn("unpublished", source)
        self.assertIn("finish 0 up-to-date", source)
        self.assertNotRegex(source, r"case \"\$1\" in\s*\n\s*0\) outcome=pushed",
                            "the outcome is derived from the exit code again")


if __name__ == "__main__":
    unittest.main()
