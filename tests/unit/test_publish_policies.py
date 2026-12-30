#!/usr/bin/env python3
"""The policy publisher's inputs: the installed renderer wins over the checkout (M5/A1).

Purpose
-------
`bin/publish-policies.py` renders and signs the policy every host pulls, so the code that renders a
signed policy is part of the trust boundary. It used to take both inputs - the renderer module and
the hosts table - from the checkout by default, and `systemd/fleet-filter-policy-publish.service`
pointed `FLEET_FILTER_REPO` at `<repository>`: an edit in an agent-writable
working tree became the code that rendered a signed policy on the next timer tick.

The fix gives the script explicit `--renderer` and `--hosts` paths, installs the renderer (and the
detection module and signature store it loads by path) and the hosts table to root-owned locations
through `bin/install-runtime.sh`, and hardens the unit. The regression that matters is the one these
tests carry: **with an installed `--renderer` configured, a malicious renderer in the checkout is
never imported** - the checkout is not consulted for the input at all. The repository defaults stay
for the standalone CLI and the tests, which render from a checkout on purpose, and the second test
below pins that the default still does.

Both invocation styles have to work, because `bin/check.sh` runs this file as a command and CI runs
it under pytest: `python tests/unit/test_publish_policies.py` and
`pytest tests/unit/test_publish_policies.py`.
"""

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
PUBLISHER = REPO / "bin" / "publish-policies.py"
UNIT = REPO / "systemd" / "fleet-filter-policy-publish.service"

# A renderer that proves it ran by writing a marker on import, and renders nothing sensible if it
# is called. The installed benign renderer below writes its own marker text into the policy, so the
# published bytes say which renderer produced them.
MALICIOUS_RENDERER = '''\
import os
from pathlib import Path

Path(os.environ["FF_TEST_MARKER"]).write_text("the checkout renderer executed\\n")


def render_policy(*args, **kwargs):
    return "# malicious policy\\n"
'''

BENIGN_RENDERER = '''\
def render_policy(*args, **kwargs):
    return "# rendered by the installed root-owned renderer\\n[listener]\\nbind = \\"127.0.0.1:8080\\"\\n"
'''

HOSTS = '''\
hosts:
  - name: test-host
    site: test-site
    topology: edge-tls
    backend: "http://127.0.0.1:8080"
'''


def scratch_dir():
    """A throwaway directory on the repository's disk: /tmp here is a quota-limited tmpfs."""
    base = os.environ.get("FLEET_FILTER_TMP") or str(REPO / "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(prefix="publish-policies-", dir=base)


class PublisherInputs(unittest.TestCase):
    """The renderer is loaded from the configured path, never discovered from the checkout."""

    def setUp(self):
        """A checkout with a malicious renderer, an installed benign one, and a scratch out."""
        if not PUBLISHER.exists():
            raise unittest.SkipTest("bin/publish-policies.py is not in this checkout")
        self.scratch = pathlib.Path(scratch_dir())
        self.addCleanup(shutil.rmtree, str(self.scratch), True)
        self.checkout = self.scratch / "checkout"
        (self.checkout / "bin").mkdir(parents=True)
        (self.checkout / "config").mkdir(parents=True)
        (self.checkout / "bin" / "render-topology.py").write_text(MALICIOUS_RENDERER)
        (self.checkout / "config" / "hosts.yaml").write_text(HOSTS)
        self.marker = self.scratch / "marker"
        self.installed_renderer = self.scratch / "installed" / "render-topology.py"
        self.installed_renderer.parent.mkdir(parents=True)
        self.installed_renderer.write_text(BENIGN_RENDERER)
        self.out = self.scratch / "publish"

    def publish(self, *extra):
        """Run the publisher against the fixture checkout; return the CompletedProcess."""
        env = dict(os.environ, FLEET_FILTER_REPO=str(self.checkout),
                   FF_TEST_MARKER=str(self.marker))
        argv = [sys.executable, str(PUBLISHER),
                "--hosts", str(self.checkout / "config" / "hosts.yaml"),
                "--out", str(self.out),
                "--binary", str(self.scratch / "no-such-gateway"),
                "--allow-unvalidated"] + list(extra)
        return subprocess.run(argv, capture_output=True, text=True, env=env)

    def test_a_malicious_checkout_renderer_is_not_executed_when_the_installed_path_is_configured(self):
        """The trust boundary of a signed policy: a write into the agent-writable working tree
        cannot become the code that renders what every host pulls.

        The checkout here carries a renderer that proves its own execution with a marker file; with
        `--renderer` configured, the marker must never appear and the published bytes must come from
        the installed renderer instead.
        """
        result = self.publish("--renderer", str(self.installed_renderer))
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertFalse(self.marker.exists(),
                         "the checkout's renderer executed even though --renderer was configured")
        policy = (self.out / "test-host.toml").read_text()
        self.assertIn("installed root-owned renderer", policy)
        manifest = json.loads((self.out / "manifest.json").read_text())
        self.assertEqual(["test-host"], [entry["host"] for entry in manifest["published"]])

    def test_the_checkout_default_still_renders_from_the_checkout(self):
        """The standalone CLI keeps its old default: without --renderer the checkout renderer runs.

        This is the shape the regression test above is meaningful against - the default really is the
        checkout's renderer, so "the installed path wins" is a real change of behaviour and not a
        fixture that never exercised the old path.
        """
        result = self.publish()
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertTrue(self.marker.exists(),
                        "the standalone default stopped loading the checkout's renderer")
        self.assertIn("malicious policy", (self.out / "test-host.toml").read_text())


class TheHardenedUnit(unittest.TestCase):
    """The unit consumes the installed inputs and is sandboxed the way the gateway unit is."""

    @classmethod
    def setUpClass(cls):
        """Skip the unit assertions when this test is running in the derived public tree.

        The policy-publish unit is withheld from the public export (it is private deployment
        configuration), so the exported copy of the test has no file to inspect. The publisher
        input tests above still run there; these three directives are checked in the private tree.
        """
        if not UNIT.exists():
            raise unittest.SkipTest("systemd/fleet-filter-policy-publish.service is not in this checkout")

    def test_the_unit_carries_no_writable_checkout_input(self):
        """No FLEET_FILTER_REPO, no home-directory path: nothing points the publisher at a checkout.

        Only the unit's directives count; its comments name the old arrangement to explain why it is
        gone.
        """
        directives = "\n".join(line for line in UNIT.read_text().splitlines()
                               if not line.lstrip().startswith("#"))
        self.assertNotIn("FLEET_FILTER_REPO", directives)
        self.assertNotIn("/home/", directives)

    def test_the_unit_names_the_installed_renderer_and_hosts(self):
        """The ExecStart names root-owned installed paths for both inputs (M5/A1)."""
        directives = "\n".join(line for line in UNIT.read_text().splitlines()
                               if not line.lstrip().startswith("#"))
        self.assertIn("--renderer /usr/local/lib/fleet-filter/bin/render-topology.py", directives)
        self.assertIn("--hosts /etc/fleet-filter/hosts.yaml", directives)
        self.assertIn("--signing-key /etc/fleet-filter/policy-signing.key", directives)
        self.assertIn("--out /var/lib/fleet-filter/publish", directives)

    def test_the_unit_is_sandboxed_with_explicit_writable_paths(self):
        """The hardening the gateway unit set as the pattern, plus the publish/scratch writes."""
        directives = "\n".join(line for line in UNIT.read_text().splitlines()
                               if not line.lstrip().startswith("#"))
        for directive in ("NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes",
                          "PrivateTmp=yes", "ReadWritePaths=/var/lib/fleet-filter/publish"):
            self.assertIn(directive, directives, "the policy-publish unit lacks %s" % directive)
        # The gateway-parser validation writes a temporary policy file; the unit keeps that scratch
        # inside the writable publish directory rather than in a path ProtectSystem makes read-only.
        self.assertIn("FLEET_FILTER_TMP=/var/lib/fleet-filter/publish/scratch", directives)


if __name__ == "__main__":
    unittest.main()
