"""The repository audit must read the fields GitHub actually returns."""

import contextlib
import importlib.util
import io
import pathlib
import unittest

SPEC = importlib.util.spec_from_file_location(
    "audit", pathlib.Path(__file__).resolve().parent.parent.parent / "bin" / "github-audit.py")
AUDIT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUDIT)

REPO = {"security_and_analysis": {
    "secret_scanning": {"status": "enabled"},
    "secret_scanning_push_protection": {"status": "enabled"},
    "dependabot_security_updates": {"status": "enabled"}}}
ACTIONS = {"default_workflow_permissions": "read", "sha_pinning_required": True}
RULESETS = [{"id": 1, "name": "main protection", "rules": [{"type": "pull_request"}]}]


def status(**kwargs):
    """The audit results as a name -> ok mapping, with overrides applied."""
    repo = {**REPO, **kwargs.pop("repo", {})}
    results = AUDIT.audit(repo, kwargs.pop("actions", ACTIONS), kwargs.pop("rulesets", RULESETS),
                          kwargs.pop("pvr", {"enabled": True}))
    return {name: ok for name, ok, _ in results}


def run_main(responses, argv=()):
    """Run `AUDIT.main(argv)` with every API call answered from `responses`; (code, stdout, calls).

    `responses` maps (METHOD, url) to the (status, payload) pair `call()` would return; an absent key is
    a 404. `token()` is stubbed so no credential file or mint is involved - the stubbed `call()` never
    sends the value anywhere - and every call is recorded, so a test can assert what was PATCHed as well
    as what was printed.
    """
    calls = []
    real_call, real_token = AUDIT.call, AUDIT.token

    def fake_token():
        """A stand-in token value; nothing receives it because call() is stubbed too."""
        return "stub-token"

    def fake_call(url, value, method="GET", body=None):
        """Answer one endpoint from `responses` and record the request."""
        calls.append((method, url, body))
        return responses.get((method, url), (404, "404: Not Found"))

    out, err = io.StringIO(), io.StringIO()
    try:
        AUDIT.call, AUDIT.token = fake_call, fake_token
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = AUDIT.main(list(argv))
    finally:
        AUDIT.call, AUDIT.token = real_call, real_token
    return code, out.getvalue(), calls


class Audit(unittest.TestCase):
    """Each check is one fact about the repository, read from the endpoint that carries it."""

    def test_a_hardened_repository_passes_every_check(self):
        """The baseline: everything on means nothing is reported missing."""
        self.assertTrue(all(status().values()), status())

    def test_push_protection_off_is_reported(self):
        """Finding a secret after the push is the failure push protection exists to prevent."""
        self.assertFalse(status(repo={"security_and_analysis": {
            "secret_scanning": {"status": "enabled"},
            "secret_scanning_push_protection": {"status": "disabled"},
            "dependabot_security_updates": {"status": "enabled"}}})["secret_scanning_push_protection"])

    def test_a_write_default_token_is_reported(self):
        """A workflow that can write by default is a compromised workflow that can write."""
        self.assertFalse(status(actions={"default_workflow_permissions": "write",
                                         "sha_pinning_required": True})["actions_default_read_token"])

    def test_mutable_actions_are_reported(self):
        """A tag that moves can change what CI runs without a commit."""
        self.assertFalse(status(actions={"default_workflow_permissions": "read",
                                         "sha_pinning_required": False})["actions_sha_pinning"])

    def test_private_reporting_is_read_from_its_own_endpoint(self):
        """The repository payload does not carry it; assuming so reported a working channel as missing."""
        self.assertFalse(status(pvr={"enabled": False})["private_vulnerability_reporting"])

    def test_a_ruleset_without_a_pull_request_rule_is_reported(self):
        """Linear history and checks do not stop a direct push; the pull_request rule does."""
        self.assertFalse(status(rulesets=[{"id": 1, "name": "x", "rules": [{"type": "deletion"}]}])
                         ["ruleset_pr_required"])

    def test_a_ruleset_whose_rules_only_the_detail_endpoint_carries_is_still_found(self):
        """The list endpoint omits `rules`, so the code reads the `_detail` copy - the shape the API gives.

        This is the second bug the commit message admits to: the summary alone reported "no pull request
        rule" for a repository that has one. The other fixtures pass rules inline, so without this one
        the per-ruleset detail fetch in main() could be deleted and every audit test would stay green.
        """
        self.assertTrue(status(rulesets=[{"id": 1, "name": "main protection",
                                          "_detail": {"rules": [{"type": "pull_request"}]}}])
                        ["ruleset_pr_required"])
        self.assertFalse(status(rulesets=[{"id": 1, "name": "main protection"}])
                         ["ruleset_pr_required"])

    def test_a_reply_that_is_not_an_object_from_the_reporting_endpoint_reads_as_off(self):
        """The endpoint answers 404 with an error body when reporting is off; `.get()` on that raised.

        The audit had to distinguish "off" from "unreadable", and the unreadable cases now exit 2 in
        main(); for this one endpoint off is what a 404 means, so it must not crash the report.
        """
        self.assertFalse(status(pvr="404: Not Found")["private_vulnerability_reporting"])
        reported = [detail for name, _, detail in AUDIT.audit(REPO, ACTIONS, [], "404: Not Found")
                    if name == "private_vulnerability_reporting"]
        self.assertEqual(reported, ["not enabled"])

    def test_an_absent_security_block_names_the_checks_unverifiable(self):
        """A token without admin is served no `security_and_analysis` block: that is not four settings off.

        GitHub's Get a repository note: the block is visible only to admin permissions or an org security
        manager, and the fleet-filter policy deliberately holds neither. The per-feature endpoints
        (vulnerability-alerts, automated-security-fixes) answer 403 "Resource not accessible by
        integration" to this installation token (measured against 17-of-12/fleet-filter on 2026-12-23).
        """
        self.assertEqual(set(), AUDIT.unverifiable_checks(REPO, 200, 200))
        self.assertEqual({"secret_scanning", "secret_scanning_push_protection",
                          "dependabot_alerts", "dependabot_security_updates"},
                         AUDIT.unverifiable_checks({}, 200, 200))
        self.assertEqual({"actions_sha_pinning", "actions_default_read_token"},
                         AUDIT.unverifiable_checks(REPO, 403, 403))

    def test_the_weekly_run_exits_ok_when_the_only_unreadable_block_is_security(self):
        """fleet-filter-github-audit.service's red: four MISSING lines for fields the token cannot see.

        End to end through `main(['--apply'])`: the repository payload carries no security_and_analysis
        block, the two actions endpoints answer 403, rulesets and private reporting are readable and on.
        The run has to exit 0, print UNVERIFIABLE for all four, and send no PATCH - the old code printed
        MISSING and exited 1 forever, and `--apply` PATCHed into a 403 it could not fix.
        """
        responses = {
            ("GET", AUDIT.API): (200, {"name": "fleet-filter", "private": False}),
            ("GET", AUDIT.ACTIONS_API): (403, "403: Forbidden"),
            ("GET", AUDIT.WORKFLOW_PERMS): (403, "403: Forbidden"),
            ("GET", AUDIT.API + "/rulesets"): (200, RULESETS),
            ("GET", AUDIT.API + "/private-vulnerability-reporting"): (200, {"enabled": True}),
        }
        code, out, calls = run_main(responses, ["--apply"])
        self.assertEqual(AUDIT.EXIT_OK, code, out)
        for name in AUDIT.SECURITY_FEATURES:
            self.assertRegex(out, r"(?m)^%s\s+UNVERIFIABLE" % name,
                             "%s was not reported as unverifiable: %s" % (name, out))
        self.assertNotIn("MISSING", out)
        self.assertEqual([], [call for call in calls if call[0] == "PATCH"],
                         "an unreadable setting was PATCHed, which can only 403")

    def test_a_security_block_that_is_served_still_reports_a_disabled_feature(self):
        """The fix does not blind the audit: when GitHub serves the block, a disabled setting is MISSING.

        Same fixture as the weekly case but with the block present and push protection disabled - the
        run exits 1 and names that one setting, which is the behaviour the audit exists for.
        """
        served = {"secret_scanning": {"status": "enabled"},
                  "secret_scanning_push_protection": {"status": "disabled"},
                  "dependabot_security_updates": {"status": "enabled"}}
        responses = {
            ("GET", AUDIT.API): (200, {"name": "fleet-filter", "private": False,
                                        "security_and_analysis": served}),
            ("GET", AUDIT.ACTIONS_API): (403, "403: Forbidden"),
            ("GET", AUDIT.WORKFLOW_PERMS): (403, "403: Forbidden"),
            ("GET", AUDIT.API + "/rulesets"): (200, RULESETS),
            ("GET", AUDIT.API + "/private-vulnerability-reporting"): (200, {"enabled": True}),
        }
        code, out, _calls = run_main(responses)
        self.assertEqual(AUDIT.EXIT_MISSING, code, out)
        self.assertRegex(out, r"(?m)^secret_scanning_push_protection\s+MISSING")
        self.assertRegex(out, r"(?m)^secret_scanning\s+ok")


if __name__ == "__main__":
    unittest.main()
