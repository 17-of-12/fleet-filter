"""Scratch belongs on the repository's disk, not in a shared per-user-quota /tmp.

The control node's /tmp is a tmpfs with a per-user quota, and this repository shares that account with
other work. A script that parks scratch there can fail the gate for reasons that have nothing to do with
the code, and can starve everything else on the box. This test reads the production scripts and refuses
scratch that resolves to /tmp by default.
"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPTS = os.path.join(ROOT, "bin")

# Tests may use tempfile freely: they clean up after themselves and run where the harness runs. These
# are the scripts that execute on the control node while the loop is unattended.
PATTERNS = [
    (re.compile(r"mktemp\s+-d\s+/tmp/"), "mktemp into /tmp"),
    (re.compile(r"TemporaryDirectory\(\)"), "TemporaryDirectory with the default directory"),
    (re.compile(r"NamedTemporaryFile\([^)]*delete=False\)"), "NamedTemporaryFile with the default directory"),
    (re.compile(r"mkdtemp\(\)"), "mkdtemp with the default directory"),
]


class ScratchLocation(unittest.TestCase):
    """The scripts the loop runs unattended must not depend on /tmp having room."""

    def test_no_control_node_script_puts_scratch_in_tmp(self):
        """A full /tmp must not be able to break the loop, or be broken by it."""
        offenders = []
        for name in sorted(os.listdir(SCRIPTS)):
            if not name.endswith((".py", ".sh")):
                continue
            path = os.path.join(SCRIPTS, name)
            with open(path) as handle:
                for lineno, line in enumerate(handle, 1):
                    if line.lstrip().startswith("#"):
                        continue
                    for pattern, why in PATTERNS:
                        if pattern.search(line):
                            offenders.append("%s:%d %s" % (name, lineno, why))
        self.assertEqual(offenders, [], "scratch in /tmp: %s" % offenders)

    def test_the_guard_would_catch_a_regression(self):
        """A guard that matches nothing protects nothing, so prove the patterns bite."""
        sample = 'WORK=$(mktemp -d /tmp/x.XXXXXX)\nwith tempfile.TemporaryDirectory():\n'
        hits = [why for pattern, why in PATTERNS for line in sample.splitlines() if pattern.search(line)]
        self.assertEqual(len(hits), 2, hits)


if __name__ == "__main__":
    unittest.main()
