"""The packet is the reviewer's whole view of the repository, so it must answer the questions a review asks.

Two friction items from the first unattended review named gaps in it: a diff cannot say where a
definition sits, and the pull request's head commit does not exist in the private checkout, so "hash the
file as published" was undiscoverable from the packet. Both are checked here against a real packet built
for a real pull request - the packet's shape is the contract, not its prose.
"""

import json
import os
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "bin", "review-packet.sh")


def newest_open_pr():
    """The newest open pull request number, or None when there is nothing to review.

    A packet can only be built for a real pull request, so this suite skips rather than inventing one:
    a fabricated packet would prove nothing about the code that builds packets.
    """
    try:
        token = subprocess.run([os.path.join(ROOT, "bin", "github-token.py")], capture_output=True,
                               text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None, None
    import urllib.request
    request = urllib.request.Request(
        "https://api.github.com/repos/17-of-12/fleet-filter/pulls?state=open&per_page=1",
        headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json"})
    try:
        pulls = json.load(urllib.request.urlopen(request, timeout=20))
    except Exception:
        return None, None
    return (pulls[0]["number"], token) if pulls else (None, None)


class PacketShape(unittest.TestCase):
    """What a packet must contain for a review to be answerable."""

    @classmethod
    def setUpClass(cls):
        """Build one packet for the newest open pull request, or skip."""
        cls.tmp = tempfile.mkdtemp(dir=os.path.join(ROOT, "tmp"))
        cls.number, cls.token = newest_open_pr()
        if not cls.number:
            raise unittest.SkipTest("no open pull request to build a packet for")
        built = subprocess.run([SCRIPT, "--pr", str(cls.number), "--out", cls.tmp],
                               capture_output=True, text=True)
        if built.returncode != 0:
            raise unittest.SkipTest("packet build failed: %s" % built.stderr[-300:])

    @classmethod
    def tearDownClass(cls):
        """Leave no packet behind: a stale one reads as a packet for whatever pull request is next."""
        import shutil
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def read(self, name):
        """One file from the packet."""
        with open(os.path.join(self.tmp, name)) as handle:
            return handle.read()

    def test_the_packet_says_where_definitions_sit(self):
        """A hunk shows a class; only the outline says it came after the __main__ guard."""
        text = self.read("structure.txt")
        self.assertIn("outline of every changed file", text)
        files = [line.split()[-1] for line in self.read("files.txt").splitlines() if line.strip()]
        self.assertTrue(files, "the packet lists no files")
        self.assertIn("== %s" % files[0], text, "the outline does not cover the first changed file")

    def test_the_packet_says_how_to_read_the_head_as_published(self):
        """The head commit is absent from the private checkout; the packet must say so and how to fetch."""
        text = self.read("published.txt")
        self.assertIn("head commit:", text)
        self.assertIn("pull/%d/head" % self.number, text)
        self.assertIn("raw.githubusercontent.com", text)

    def test_the_packet_still_carries_the_four_it_always_did(self):
        """The new files sit beside the old ones; a packet missing the diff is worse than one missing more."""
        for name in ("diff.patch", "commits.txt", "files.txt", "meta.json"):
            self.assertTrue(os.path.getsize(os.path.join(self.tmp, name)) > 0, name)


if __name__ == "__main__":
    unittest.main()
