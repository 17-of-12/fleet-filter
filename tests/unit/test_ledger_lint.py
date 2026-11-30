"""A verdict is a claim about evidence, so the lint must catch claims the evidence cannot support."""

import contextlib
import importlib.util
import io
import json
import os
import pathlib
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location(
    "ledger_lint", pathlib.Path(__file__).resolve().parents[2] / "bin" / "ledger-lint.py")
LINT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LINT)

SESSION = [{"path": "data/lab/sessions/x", "shows": "the control refused it"}]


def kinds(manifest, directory="CVE-1"):
    """The finding kinds for one manifest, as a plain set of strings."""
    return {kind for kind, _ in LINT.problems(directory, manifest)}


def lint_cli(manifests, *args):
    """Run the CLI over a throwaway ledger; return (exit_code, stdout) without touching this repo.

    main() reads the module-level LEDGER when it is called, so pointing it at a temporary directory is
    enough to exercise the CLI. That matters because bin/check.sh trusts nothing else: the exit code is
    the contract the gate depends on, and testing problems() alone leaves the wiring untested.
    """
    with tempfile.TemporaryDirectory() as work:
        for name, body in manifests.items():
            os.makedirs(os.path.join(work, name))
            with open(os.path.join(work, name, "manifest.json"), "w") as handle:
                handle.write(body if isinstance(body, str) else json.dumps(body))
        return run_in(work, *args)


def run_in(root, *args):
    """Run main() with LEDGER pointed at root, and return (exit_code, stdout)."""
    saved = LINT.LEDGER
    try:
        LINT.LEDGER = root
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = LINT.main(list(args))
        return code, out.getvalue()
    finally:
        LINT.LEDGER = saved


class Contradictions(unittest.TestCase):
    """A verdict that asserts an outcome needs the run behind it."""

    def test_blocked_without_a_session_is_a_contradiction(self):
        """This is the failure that matters: a reader trusts the ledger, so a false blocked is worse than a gap."""
        self.assertIn("contradiction", kinds({"id": "CVE-1", "status": "blocked",
                                              "signatures": ["s"], "sessions": []}))

    def test_blocked_without_a_signature_is_a_contradiction(self):
        """Nothing in the store refuses it, so nothing should be able to claim that it does."""
        self.assertIn("contradiction", kinds({"id": "CVE-1", "status": "blocked",
                                              "signatures": [], "sessions": SESSION}))

    def test_a_protocol_layer_neutralisation_needs_no_signature(self):
        """Structural controls refuse a protocol, not a request shape; demanding a signature called one a lie."""
        self.assertNotIn("contradiction", kinds({"id": "LAB-1", "status": "neutralized",
                                                 "layer": "protocol", "signatures": [],
                                                 "sessions": SESSION}, "LAB-1"))

    def test_a_protocol_layer_claim_still_needs_a_recorded_run(self):
        """Without a run the claim rests on how the control is built, which is not evidence."""
        self.assertIn("contradiction", kinds({"id": "LAB-1", "status": "neutralized",
                                              "layer": "protocol", "signatures": [],
                                              "sessions": []}, "LAB-1"))

    def test_an_id_that_disagrees_with_its_directory_is_a_contradiction(self):
        """The directory names the entry a reader looks up; two names for one entry is a lookup bug."""
        self.assertIn("contradiction", kinds({"id": "CVE-2", "status": "unverified"}, "CVE-1"))

    def test_an_unknown_status_is_a_contradiction(self):
        """A typo in a verdict silently becomes a verdict nobody can interpret."""
        self.assertIn("contradiction", kinds({"id": "CVE-1", "status": "mostly-fine"}))

    def test_a_manifest_that_is_not_an_object_is_reported_not_a_crash(self):
        """Valid JSON of the wrong shape used to raise AttributeError out of problems(): a gate that
        dies with a traceback names no entry, so the author has nothing to fix."""
        code, output = lint_cli({"CVE-1": "[1, 2, 3]"})
        self.assertEqual(code, 1)
        self.assertIn("CVE-1", output)
        self.assertIn("cannot read the manifest", output)
        self.assertNotIn("Traceback", output)


class Decisions(unittest.TestCase):
    """Evidence under an unverified verdict is a judgement, and it must be written down."""

    def test_evidence_under_unverified_asks_for_the_reason(self):
        """'unverified' does not distinguish 'tried and failed' from 'never updated'."""
        found = LINT.problems("CVE-1", {"id": "CVE-1", "status": "unverified",
                                        "signatures": ["s"], "sessions": SESSION})
        self.assertEqual([kind for kind, _ in found], ["decision"])

    def test_a_recorded_reason_satisfies_it(self):
        """One sentence is enough: the point is that a reader can tell which case it was."""
        self.assertEqual(LINT.problems("CVE-1", {"id": "CVE-1", "status": "unverified",
                                                 "signatures": ["s"], "sessions": SESSION,
                                                 "unverified_because": "the race was not hit"}), [])

    def test_blocked_by_also_answers_the_reason(self):
        """blocked_by already says why the verdict cannot be proven, so the lint accepts it as the
        reason; that precedence is now pinned instead of accidental."""
        self.assertEqual(LINT.problems("CVE-1", {"id": "CVE-1", "status": "unverified",
                                                 "signatures": ["s"], "sessions": SESSION,
                                                 "blocked_by": "needs fastcgi_keep_conn on"}), [])

    def test_an_untried_entry_is_not_asked_for_a_reason(self):
        """No evidence means nothing to explain; the decision rule is about evidence that exists."""
        self.assertEqual(LINT.problems("CVE-1", {"id": "CVE-1", "status": "unverified",
                                                 "signatures": [], "sessions": []}), [])


class Cli(unittest.TestCase):
    """The exit code is what bin/check.sh runs on, and the shipped gate passes --strict."""

    def test_a_clean_ledger_exits_zero(self):
        """Nothing to report means nothing to fail on, in either mode."""
        self.assertEqual(lint_cli({"CVE-1": {"id": "CVE-1", "status": "unverified"}})[0], 0)
        self.assertEqual(lint_cli({"CVE-1": {"id": "CVE-1", "status": "unverified"}}, "--strict")[0], 0)

    def test_a_contradiction_exits_one_in_both_modes(self):
        """The one answer the gate exists for: a verdict without its evidence must not merge."""
        code, output = lint_cli({"CVE-1": {"id": "CVE-1", "status": "blocked"}})
        self.assertEqual(code, 1)
        self.assertEqual(lint_cli({"CVE-1": {"id": "CVE-1", "status": "blocked"}}, "--strict")[0], 1)
        self.assertIn("no recorded session", output)

    def test_a_decision_exits_zero_by_default_and_one_when_strict(self):
        """The flag the gate passes is what turns "decisions require a written reason" into a rule;
        without it the field the body promises is only ever reported, never enforced."""
        undecided = {"CVE-1": {"id": "CVE-1", "status": "unverified", "signatures": ["s"],
                               "sessions": SESSION}}
        self.assertEqual(lint_cli(undecided)[0], 0)
        self.assertEqual(lint_cli(undecided, "--strict")[0], 1)

    def test_a_missing_ledger_exits_two(self):
        """A ledger we cannot read differs from a ledger that is wrong: exit 2, said out loud, instead
        of an empty report that looks like a clean run."""
        with tempfile.TemporaryDirectory() as work:
            self.assertEqual(run_in(os.path.join(work, "absent"))[0], 2)

    def test_this_repository_s_ledger_passes_the_lint_strict(self):
        """The gate lints this tree; a suite that passes while its own ledger fails has stopped
        checking what it claims to. Measured on the real lab/exploits, not a fixture."""
        self.assertEqual(run_in(LINT.LEDGER, "--strict")[0], 0)


if __name__ == "__main__":
    unittest.main()
