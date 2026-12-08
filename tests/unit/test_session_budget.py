"""How long a session may run, and what actually stops it.

Measured over 125 sessions in this checkout: review median 30 minutes, p90 48; CVE median 89 with p90 and
maximum both 119 minutes, one minute under the old 120-minute ceiling; friction median 14, p90 23. A
distribution whose p90 and maximum are the same number is a ceiling doing the work of a budget, and a
wall-clock cap cannot tell a build that takes forty minutes from a hang. The guard is a stall watchdog
that watches three signals; the ceiling exists to bound a session that is slow but still moving.
"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN = os.path.join(ROOT, "bin")

# Measured per lane, in seconds. Naming them here is what keeps a ceiling and the distribution it
# bounds in the same file: the first version of this test asserted fixed hours while its docstring
# promised "four times the p90", and the CVE ceiling (14400s, 2.02x its 7140s p90) violated that.
P90_SECONDS = {"cve-worker.sh": 7140, "pr-review-worker.sh": 2880, "friction-worker.sh": 1380}
MAX_SECONDS = {"cve-worker.sh": 7140, "pr-review-worker.sh": 4500, "friction-worker.sh": 1800}
# The multiple of its own p90 each lane ships. Deliberately not uniform: the review and friction
# distributions are short, so their ceilings can afford a wider margin.
MULTIPLE = {"cve-worker.sh": 2, "pr-review-worker.sh": 3, "friction-worker.sh": 5}


def read(name):
    """A script's text, so a property of the shipped file can be asserted."""
    with open(os.path.join(BIN, name), errors="replace") as handle:
        return handle.read()


def default_timeout(source):
    """The ceiling a script uses when nothing overrides it, in seconds."""
    match = re.search(r'TIMEOUT="\$\{[A-Z_]+:-(\d+)\}"', source)
    return int(match.group(1)) if match else None


class Ceilings(unittest.TestCase):
    """Every session lane states a ceiling as a multiple of its own measured p90."""

    def assert_ceiling(self, name):
        """The ceiling is the multiple of this lane's p90 that this file declares."""
        ceiling = default_timeout(read(name))
        self.assertIsNotNone(ceiling, name)
        self.assertGreaterEqual(
            ceiling, MULTIPLE[name] * P90_SECONDS[name],
            "%s: ceiling %ss is under %dx its p90 (%ss)"
            % (name, ceiling, MULTIPLE[name], P90_SECONDS[name]))

    def test_the_cve_lane_fits_its_own_distribution(self):
        """p90 and maximum are both 7140s; two hours was the end of the data, four is headroom."""
        self.assert_ceiling("cve-worker.sh")

    def test_the_review_lane_is_not_the_limiting_factor(self):
        """p90 is 48 minutes; a three-hour ceiling cannot truncate a normal review."""
        self.assert_ceiling("pr-review-worker.sh")

    def test_no_lane_is_capped_at_its_own_maximum(self):
        """A maximum that equals the ceiling is the signature of a truncated distribution."""
        for name in P90_SECONDS:
            self.assertGreater(default_timeout(read(name)), MAX_SECONDS[name],
                               "%s: the ceiling equals the longest session ever measured" % name)


class TheRealGuard(unittest.TestCase):
    """The watchdog, not the clock, is what stops a stuck session."""

    def test_every_session_lane_watches_for_a_stall(self):
        """A long ceiling without a watchdog would hold the checkout lease for hours.

        The rule lives in one script now: three inline copies disagreed, and the friction lane had none
        at all while its header claimed parity.
        """
        for name in ("cve-worker.sh", "pr-review-worker.sh", "friction-worker.sh"):
            source = read(name)
            self.assertIn("bin/stall-watch.sh", source, name)
            self.assertIn("STALL_MINUTES", source, name)

    def test_no_lane_carries_its_own_watchdog_loop(self):
        """A second implementation is how the rule drifts; the lanes must only invoke the shared one."""
        for name in ("cve-worker.sh", "pr-review-worker.sh", "friction-worker.sh"):
            self.assertNotIn("while kill -0 \"$SESSION_PID\"", read(name),
                             "%s still loops on its own watchdog" % name)

    def test_the_watchdog_counts_more_than_commits(self):
        """A build or a long read writes nothing to git; judging only by commits killed working sessions."""
        source = read("stall-watch.sh")
        self.assertIn("transcript", source)
        self.assertIn(".jsonl", source)

    def test_silence_is_measured_once_not_twice(self):
        """A -newermt window plus a tick counter stops at sixty minutes of silence while documenting
        thirty, so the watchdog must compare timestamps and hold no window."""
        source = read("stall-watch.sh")
        self.assertIn("silent=$(( $(date +%s) - newest ))", source)
        # The comment may explain the old window; the code must not use one.
        self.assertNotIn('newermt "-${STALL_MINUTES}', source)

    def test_the_transcript_is_found_by_cwd_not_by_name(self):
        """A glob on the checkout name was satisfied by any lane's session, so a stalled review read as
        alive; a basename glob on a CVE matched its siblings (CVE-2026-129 kept by CVE-2026-1294)."""
        source = read("stall-watch.sh")
        self.assertIn("SESSION_DIR=", source)
        self.assertIn("s#^/##; s#/#-#g", source)
        for name in ("cve-worker.sh", "pr-review-worker.sh"):
            self.assertNotIn("-path '*fleet-filter*'", read(name))
            self.assertNotIn('*$(basename "$WORKTREE")*', read(name))


if __name__ == "__main__":
    unittest.main()
