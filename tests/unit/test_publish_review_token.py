"""The token `bin/publish-review.py` mints has to be able to do what the script then tries to do.

Why this suite exists (friction item 61)
----------------------------------------
On 2026-12-06 the release loop could neither record a verdict nor merge PR 83. `token()` asked the
broker for the `fleet-filter` policy and got a token carrying `contents`, `issues`, `metadata` and
`pull_requests` - the set the 2026-12-05 incident settled on - but not `checks`, which is the
permission `POST /repos/17-of-12/fleet-filter/check-runs` needs. The API answered
`403 Resource not accessible by integration`, the ruleset then answered
`405 Required status check "agent-review" is expected` on the merge, and the reason had to be
rebuilt from the broker's audit log, because the script had never said what it needed the token
for: the policy *name* was the whole contract.

The policy was widened the same day (the audit log's first `checks`-bearing fleet-filter grant is
2026-12-06T18:17:40Z), which repairs this host and proves nothing about the next one. So the
assertion is what this file adds, and the module now states the same thing next to the calls that
need it:

* the script's requirements are a constant, so a future narrowing of `checks: write` is a change to
  a declared contract instead of a silent loss;
* a policy that cannot meet them is refused before the mint, naming the shortfall, instead of two
  API calls later as a 403 that the merge reports as a 405;
* the policy checked and the policy requested are one name, `POLICY`, so they cannot drift apart;
  and
* a policy file that cannot be read is not mistaken for a policy that grants nothing.
"""

import importlib.util
import json
import os
import pathlib
import shutil
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("publish_review", ROOT / "bin" / "publish-review.py")
PUBLISH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PUBLISH)

# The grant the 2026-12-05 incident settled on, as the audit log recorded it for the mint that
# failed. Friction item 61 is this dict minus one key, so it is written out rather than built from
# the module's own requirement: a test that derives its fixture from the constant under test cannot
# notice the constant losing a key.
PRE_FIX_GRANT = {"contents": "write", "issues": "write", "metadata": "read", "pull_requests": "write"}
# The same policy after it was widened on 2026-12-06 - the state of this host now.
CURRENT_GRANT = dict(PRE_FIX_GRANT, checks="write")

# Built from parts so the source carries no credential-shaped literal: bin/export-public.py:262
# refuses a `gh[pousr]_[A-Za-z0-9]{16,}` anywhere in the tracked tree, and the same trick is what
# lets tests/lanes/shims/gh-token ship a fake token at all.
FAKE_TOKEN = "gh" + "s_faketokenfromthebroker"


def policy_file(directory, permissions, name="fleet-filter"):
    """Write a broker-shaped policy file with one policy, and return its path."""
    path = pathlib.Path(directory) / "gh-policies.json"
    path.write_text(json.dumps({"policies": {
        name: {"why": "fixture", "repositories": ["fleet-filter"], "permissions": permissions}}}))
    return path


class Requirements(unittest.TestCase):
    """What the script declares it needs, and how it resolves the policy that supplies it."""

    def test_checks_write_is_a_requirement_this_script_states(self):
        """The friction-61 assertion: `checks: write` is named by the script that posts check runs.

        Dropping this key is what let the 403 happen; requiring it here means the next removal is a
        deliberate edit to a stated contract instead of an oversight in a root-owned config file.
        """
        self.assertEqual(PUBLISH.REQUIRED_PERMISSIONS.get("checks"), "write",
                         "bin/publish-review.py posts check runs but no longer requires checks=write")

    def test_the_policy_file_follows_the_brokers_own_rule(self):
        """`$GH_POLICIES_FILE`, else /etc/17of12/gh-policies.json - the same resolution as bin/gh-token."""
        self.assertEqual(PUBLISH.POLICY_FILE,
                         os.environ.get("GH_POLICIES_FILE") or "/etc/17of12/gh-policies.json")

    def test_a_read_grant_does_not_satisfy_a_write_requirement(self):
        """A token that can read check runs cannot post one, so `read` is a shortfall, not a match."""
        granted = {"checks": "read", "contents": "write", "pull_requests": "write"}
        self.assertEqual(PUBLISH.missing_permissions(PUBLISH.REQUIRED_PERMISSIONS, granted),
                         ["checks=write (granted read)"])

    def test_a_grant_wider_than_the_requirement_is_not_reported(self):
        """The broker owns what a policy may carry; this script only names what it is missing."""
        granted = dict(CURRENT_GRANT, actions="write", discussions="read")
        self.assertEqual(PUBLISH.missing_permissions(PUBLISH.REQUIRED_PERMISSIONS, granted), [])

    def test_every_required_permission_is_granted_by_the_policy_on_this_host(self):
        """The live version of the check: the installed `fleet-filter` policy must cover the calls.

        This is the test that would have caught friction item 61 on the day it happened. Like
        `test_gh_token_broker.py`'s look at the same file, it skips on a host with no installed
        policy rather than inventing one.
        """
        installed = "/etc/17of12/gh-policies.json"
        if not os.path.exists(installed):
            self.skipTest("no installed policy file on this host")
        granted = PUBLISH.policy_permissions(PUBLISH.POLICY, installed)
        self.assertIsNotNone(granted, "%s has no %s policy" % (installed, PUBLISH.POLICY))
        self.assertEqual(PUBLISH.missing_permissions(PUBLISH.REQUIRED_PERMISSIONS, granted), [],
                         "the installed %s policy cannot do what bin/publish-review.py does"
                         % PUBLISH.POLICY)


class Mint(unittest.TestCase):
    """`token()` itself, with the policy file and the broker both replaced by fixtures."""

    def setUp(self):
        """A scratch directory for fixture policy files, removed when the test ends."""
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def mint(self, permissions=CURRENT_GRANT, path=None, returncode=0, stdout=FAKE_TOKEN + "\n",
             stderr=""):
        """Call `token()` against one policy file and a recording broker; return argv, token, refusal.

        The broker is replaced by a mock module so the real key is never needed; the recorded argv
        is the assertion, not the printed output. A `SystemExit` is returned as a value, because the
        refusal is what most of these tests are reading.
        """
        policy_path = path if path is not None else policy_file(self.tmp, permissions)

        def fake_run(command, **kwargs):
            """Answer the broker call with the canned mint and keep the command that was run."""
            calls.append([str(part) for part in command])
            return mock.Mock(returncode=returncode, stdout=stdout, stderr=stderr)

        calls = []
        value = None
        error = None
        with mock.patch.object(PUBLISH, "subprocess", mock.Mock(run=fake_run)), \
                mock.patch.object(PUBLISH, "POLICY_FILE", str(policy_path)):
            try:
                value = PUBLISH.token()
            except SystemExit as refused:
                error = refused
        return calls, value, error

    def test_the_named_policy_is_the_policy_the_broker_is_asked_for(self):
        """One policy name: the string checked against the requirement is the string passed as --policy."""
        calls, value, error = self.mint()
        self.assertIsNone(error, "a complete policy must not be refused: %s" % error)
        self.assertEqual(value, FAKE_TOKEN)
        self.assertEqual(calls[0], ["sudo", "-n", str(ROOT / "bin" / "gh-token"),
                                   "--policy", PUBLISH.POLICY])

    def test_a_policy_without_checks_write_is_refused_before_the_mint(self):
        """Friction item 61, reproduced: four permissions, no `checks`, and nothing reaches the API.

        The old behaviour was to mint the token anyway and let `POST /check-runs` answer 403. Here
        the refusal happens first, so the recorded evidence names `checks` instead of a status code.
        """
        calls, value, error = self.mint(permissions=PRE_FIX_GRANT)
        self.assertIsNotNone(error, "a policy that cannot post the check still minted a token")
        self.assertIn("checks=write", str(error))
        self.assertIn("nothing was minted", str(error))
        self.assertEqual(calls, [], "the mint was spent on a policy already known to be unusable")

    def test_a_policy_file_that_cannot_be_read_is_not_reported_as_granting_nothing(self):
        """Unreadable is not empty: the broker refuses its own missing file better than this can."""
        calls, value, error = self.mint(path=pathlib.Path(self.tmp) / "absent.json")
        self.assertIsNone(error, "a missing policy file was called a missing permission: %s" % error)
        self.assertEqual(value, FAKE_TOKEN)
        self.assertEqual(len(calls), 1)

    def test_a_policy_file_that_is_not_json_is_not_reported_as_granting_nothing(self):
        """A file that is present but unparseable is unreadable, not empty: the broker's own refusal "
        "says more, so the script mints instead of listing permissions it never read."""
        broken = pathlib.Path(self.tmp) / "gh-policies.json"
        broken.write_text("{not json")
        calls, value, error = self.mint(path=broken)
        self.assertIsNone(error, "an unparseable policy file was called a missing permission: %s" % error)
        self.assertEqual(len(calls), 1)

    def test_an_empty_mint_is_a_failure_rather_than_a_token_to_try(self):
        """A broker that answers 0 with nothing printed used to hand "" to every later call."""
        calls, value, error = self.mint(stdout="")
        self.assertIsNotNone(error, "an empty token came back as if it were a token")
        self.assertIn("empty token", str(error))
        self.assertIsNone(value)


if __name__ == "__main__":
    unittest.main()
