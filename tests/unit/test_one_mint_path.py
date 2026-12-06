"""One mint path: the App key is read by the broker and by nothing else.

The incident this prevents is on the record: an agent minted an installation token with no repository
or permission scope, the App holds `administration: write` on every repository in the org, and a
repository was deleted. GitHub narrows a token only if the request names a scope, so the invariant is
that exactly one script reads the key and every caller asks that script for a scoped token.
"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN = os.path.join(ROOT, "bin")

# The broker is allowed to name the key; everyone else asks the broker.
BROKER = "gh-token"


def scripts():
    """Every script in bin/, so a new one cannot quietly mint on its own."""
    for name in sorted(os.listdir(BIN)):
        path = os.path.join(BIN, name)
        if os.path.isfile(path) and (name.endswith(".py") or name.endswith(".sh")) and name != BROKER:
            yield name, open(path, errors="replace").read()


class OneMintPath(unittest.TestCase):
    """What the gate must refuse, stated as a property over bin/."""

    def test_only_the_broker_names_the_private_key(self):
        """A second reader of the key is a second way to get an unscoped token."""
        # Prose may name the key - a docstring explaining where it lives is helpful. A *read* may not.
        read = re.compile(r"(open\(|read_text\(|expanduser\()[^\n]*\.pem")
        offenders = [name for name, text in scripts() if read.search(text)]
        self.assertEqual(offenders, [], "these scripts read the App key directly: %s" % offenders)

    def test_nobody_calls_the_installation_endpoint_directly(self):
        """Minting happens in one place; a direct call dodges the broker's policy check."""
        offenders = [name for name, text in scripts() if "app/installations" in text]
        self.assertEqual(offenders, [], "these scripts mint without a policy: %s" % offenders)

    def test_every_mint_names_a_policy(self):
        """A caller that asks the broker must say which policy; the default would be the widest."""
        for name, text in scripts():
            lines = text.splitlines()
            for number, line in enumerate(lines):
                if BROKER not in line or line.strip().startswith("#"):
                    continue
                if "with_name" not in line and "subprocess" not in line and "sudo" not in line:
                    continue
                # The call may wrap: read the statement it belongs to, not the physical line.
                statement = " ".join(lines[number:number + 4])
                self.assertIn("--policy", statement,
                              "%s calls the broker without naming a policy: %s" % (name, line.strip()))


if __name__ == "__main__":
    unittest.main()
