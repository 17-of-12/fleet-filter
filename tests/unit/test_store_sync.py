#!/usr/bin/env python3
"""Tests for bin/store-sync.py - the gate that runs every lane generator's own store check.

Purpose
-------
friction-159. The CVE-2026-150387 store entry shipped declaring the pre-measurement payload set
(`%3cimg`/`%3csvg`) while `lab/fpm-150387/gen_store_entry.py` derived the measured set
(`%3cdetails`/`%3cvideo`) - and `bin/check.sh --all`, `bin/exploit-regress.py`,
`bin/exploit-upstream.py` and `bin/exploit-status.py --require-deploy` all exited 0 while the lane's
own `--check-sync` exited 1 with:

    DRIFT: variant pool_script_markup_in_query.gateway_prefixes differ from the derivation
    DRIFT: variant pool_script_markup_in_query.tests.positive differ from the derivation

Nothing in `bin/` ran a generator's check, so it existed only when someone remembered to run it.
`bin/store-sync.py` is now that gate, and this suite is the test that would have caught the original
defect. The cases are written so the defect cannot come back quietly:

  * the tree as it stands has no findings and `fpm-150387` reports `in-sync` - the friction's own
    lane, so an entry hand-edited away from its generator fails the gate the way it should have;
  * **the friction replayed**: a scratch checkout holding the fpm lane's real generator and a store
    whose entry carries the pre-measurement payloads - the state the report describes as `was` - makes
    the tool exit 1 and name `pool_script_markup_in_query`;
  * a generator that cannot be run is reported as `error`, never as a silent pass (friction-33's class:
    a check that exits 0 having looked at nothing);
  * a declared lane never fails the gate, in either direction, and its written reason is still on the
    report - the rule that keeps the declaration table from becoming a place to hide;
  * the repository comes from `--repo` or the script's own tree and never from `$FLEET_FILTER_REPO`
    (friction-158: an environment answer for "which checkout" is what made the commit gate lint the
    wrong tree);
  * the store digest in the report is the sha256 of the store's bytes, computed here independently
    (friction-105: a quoted hash nothing else could reproduce).

Exit status: 0 = every check passed, 1 = at least one failed, 2 = PyYAML is missing on this
interpreter (the same answer tests/unit/test_gen_store_entry.py gives, so an interpreter without yaml
reports the gap instead of passing silently).
"""

import copy
import glob
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOL = os.path.join(ROOT, "bin", "store-sync.py")
STORE = os.path.join(ROOT, "controller", "signatures", "signatures.yaml")
FPM_LANE = "fpm-150387"
FPM_CVE = "CVE-2026-150387"
FPM_VARIANT = "pool_script_markup_in_query"
DOTNET_LANE = "dotnet-142748"
DOTNET_CVE = "CVE-2026-142748"

# The payloads the fpm entry declared before the lane measured them (friction-159's `was`), keyed by
# the tag the generator's PAYLOADS table ships today. Swapping the tag words is what turns the shipped
# entry back into the one the report complained about; `%3cimg` is the encoded spelling and the upper
# case is covered by the `.upper()` twin in `swap`.
PRE_MEASUREMENT = {"details": "img", "video": "svg"}


def scratch_root():
    """A per-run directory on the repository's disk; /tmp here is a quota-limited tmpfs."""
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.dirname(ROOT)
    os.makedirs(base, exist_ok=True)
    return base


def load_tool():
    """Import bin/store-sync.py - the name has a dash, so it comes in by path like the other tools."""
    spec = importlib.util.spec_from_file_location("fleet_store_sync", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def swap(node, pairs):
    """Replace (old, new) pairs in every string inside a parsed node, returning a copy-safe value."""
    if isinstance(node, str):
        for old, new in pairs:
            node = node.replace(old, new).replace(old.upper(), new.upper())
        return node
    if isinstance(node, list):
        return [swap(item, pairs) for item in node]
    if isinstance(node, dict):
        return {key: swap(value, pairs) for key, value in node.items()}
    return node


def store_entries():
    """The shipped store, parsed."""
    with open(STORE) as handle:
        return yaml.safe_load(handle)["signatures"]


def entry_for(cve):
    """One entry from the shipped store, as parsed data (the only honest copy of an entry is the one)."""
    return next(item for item in store_entries() if isinstance(item, dict) and item.get("id") == cve)


def fpm_entry(measured=True):
    """The fpm entry, optionally with the pre-measurement payloads put back (friction-159's `was`).

    Only the payload tags change, so the entry differs from its generator exactly where the friction
    says it did - `gateway_prefixes` and `tests.positive` of `pool_script_markup_in_query`.
    """
    entry = copy.deepcopy(entry_for(FPM_CVE))
    if measured:
        return entry
    variant = next(item for item in entry["variants"] if item.get("name") == FPM_VARIANT)
    pairs = [(tag, PRE_MEASUREMENT[tag]) for tag in ("details", "video")]
    variant["gateway_prefixes"] = swap(variant["gateway_prefixes"], pairs)
    variant["tests"] = swap(variant["tests"], pairs)
    return entry


class Scratch(unittest.TestCase):
    """A base case that owns a scratch directory under the repository's tmp/ and runs the real tool."""

    def setUp(self):
        """One scratch directory per case, removed afterwards."""
        self.root = tempfile.mkdtemp(prefix="store-sync-", dir=scratch_root())
        self.addCleanup(shutil.rmtree, self.root, True)

    def scratch_repo(self, lanes, entries, store_text=None):
        """Build a checkout: a store file plus the named lab lanes copied out of the real tree.

        The lanes are copied rather than stubbed, because the thing under test is whether the tool runs
        *the lane's own* comparison - a stub would prove the plumbing and nothing about the answer. A
        lane name with no directory in the real tree becomes a one-line script that exits 1, which is
        how the fake-lane fixtures supply a generator without adding one to the repository.
        """
        repo = os.path.join(self.root, "repo")
        os.makedirs(os.path.join(repo, "controller", "signatures"), exist_ok=True)
        with open(os.path.join(repo, "controller", "signatures", "signatures.yaml"), "w") as handle:
            handle.write(store_text if store_text is not None
                         else yaml.safe_dump({"signatures": entries}, width=1000, sort_keys=False))
        for lane in lanes:
            target = os.path.join(repo, "lab", lane)
            source = os.path.join(ROOT, "lab", lane)
            if os.path.isdir(source):
                shutil.copytree(source, target, ignore=shutil.ignore_patterns("__pycache__"))
            else:
                os.makedirs(target)
                self.write(os.path.join(target, "gen_store_entry.py"),
                           '#!/usr/bin/env python3\n"""A fake generator: it has a --check and it fails.\"\"\"\n'
                           'import sys\n'
                           'sys.exit(1) if "--check" in sys.argv else sys.exit(0)\n')
        return repo

    def write(self, path, text):
        """Write a file, creating its directory."""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as handle:
            handle.write(text)
        return path

    def run_tool(self, repo, *args, **overrides):
        """Run the real tool against `repo` and return (exit_code, output)."""
        env = dict(os.environ, **overrides.pop("env", {}))
        proc = subprocess.run([sys.executable, TOOL, "--repo", repo, *args], cwd=repo, env=env,
                              capture_output=True, text=True, timeout=300)
        return proc.returncode, proc.stdout + proc.stderr

    def report(self, repo, *args, **overrides):
        """The tool's `--json` answer as (exit_code, json text); callers parse what they need.

        The text is returned rather than the parsed dict so that `output[:600]` in an assertion message
        *is* the report - the thing a reader needs - and a report that is not valid JSON fails here.
        """
        code, output = self.run_tool(repo, "--json", *args, **overrides)
        self.assertIn(code, (0, 1), "the tool refused to report at all:\n%s" % output)
        json.loads(output)
        return code, output


class Discovers(Scratch):
    """What the tool looks at: the lab layout and the comparison flag each generator ships."""

    @classmethod
    def setUpClass(cls):
        """Load the tool once for the class: its name has a dash, so it comes in by path."""
        cls.tool = load_tool()

    def test_every_generator_on_disk_is_discovered(self):
        """Discovery is the `lab/<lane>/gen_store_entry.py` layout, and nothing else."""
        on_disk = sorted(os.path.relpath(p, ROOT)
                         for p in glob.glob(os.path.join(ROOT, "lab", "*", "gen_store_entry.py")))
        found = sorted(os.path.relpath(p, ROOT) for _, p in self.tool.discover(ROOT))
        self.assertEqual(on_disk, found)
        self.assertIn(os.path.join("lab", FPM_LANE, "gen_store_entry.py"), found,
                      "friction-159's own lane is not discoverable")

    def test_the_check_flag_is_read_from_the_source_not_from_running_it(self):
        """The three shapes that exist, and what each one yields.

        lab/php-128988 declares `--check-sync` through argparse, lab/panos-0342:437 tests
        `"--check" in argv`, and lab/dotnet-142748 has no parser at all. Asking a generator `--help`
        would run the generator to answer a one-word question, and matching only `add_argument(` would
        miss the second shape - so the fixture is all three.
        """
        cases = [
            ('#!/usr/bin/env python3\nimport argparse\n'
             'p = argparse.ArgumentParser()\np.add_argument("--check-sync")\n', "--check-sync"),
            ('#!/usr/bin/env python3\nimport argparse\n'
             "p = argparse.ArgumentParser()\np.add_argument('--check')\n", "--check"),
            ('#!/usr/bin/env python3\nimport sys\n'
             'if "--check" in sys.argv:\n    sys.exit(0)\n', "--check"),
            ('#!/usr/bin/env python3\n"""No comparison here at all."""\n', None),
        ]
        for index, (source, expected) in enumerate(cases):
            path = self.write(os.path.join(self.root, "fixtures", "generator-%d.py" % index), source)
            self.assertEqual(expected, self.tool.check_flag(path),
                             "wrong flag for fixture %d:\n%s" % (index, source))

    def test_the_store_digest_matches_the_store_bytes(self):
        """friction-105's rule, applied here: the digest the report prints is the file's sha256."""
        with open(STORE, "rb") as handle:
            expected = hashlib.sha256(handle.read()).hexdigest()
        self.assertEqual(expected, self.tool.store_digest(ROOT))


class ReportsTheTree(Scratch):
    """The verdict for this checkout, and the friction-159 condition replayed against a scratch one."""

    @classmethod
    def setUpClass(cls):
        """Load the tool once; the per-case scratch directory comes from `Scratch.setUp`."""
        cls.tool = load_tool()

    def test_the_tree_as_it_stands_has_no_findings(self):
        """The gate an agent needed: run it on the tree and every lane answers for itself.

        This is the assertion that would have been red on the day friction-159 was filed - the entry
        was not what the generator derived - and it is the reason the other lanes' known drift is
        written down in the tool rather than left in a session's memory.
        """
        code, output = self.report(ROOT)
        self.assertEqual(0, code, output[:600])
        report = json.loads(output)
        self.assertEqual([], report["findings"], json.dumps(report["findings"], indent=2))

    def test_fpm_150387_reports_in_sync(self):
        """The friction's own lane, named: `in-sync` with the `--check-sync` the report quoted."""
        code, output = self.report(ROOT)
        self.assertEqual(0, code, output[:600])
        row = next(row for row in json.loads(output)["rows"] if row["lane"] == FPM_LANE)
        self.assertEqual("in-sync", row["state"], json.dumps(row, indent=2))
        self.assertEqual("--check-sync", row["flag"], json.dumps(row, indent=2))

    def test_friction_159_replayed_the_gate_refuses_the_entry(self):
        """The report's repro, run for real: the fpm generator against the pre-measurement entry.

        A scratch checkout gets the fpm lane's own generator (copied, not stubbed) and a store holding
        the same entry with `%3cimg`/`%3csvg` back in place of the measured payloads. The tool exits 1
        and its row names the variant, the way the recorded `--check-sync` output did. Without the
        gate, this is the state that sat in the published tree for a day with every check green.
        """
        repo = self.scratch_repo([FPM_LANE], [fpm_entry(measured=False)])
        code, output = self.report(repo)
        self.assertEqual(1, code, output)
        row = next(row for row in json.loads(output)["rows"] if row["lane"] == FPM_LANE)
        self.assertEqual("drift", row["state"], json.dumps(row, indent=2))
        self.assertIn(FPM_VARIANT, row["detail"], row["detail"])
        self.assertIn("gateway_prefixes", row["detail"], row["detail"])
        self.assertEqual("--check-sync", row["flag"], json.dumps(row, indent=2))
        self.assertEqual(1, len(json.loads(output)["findings"]), output[:600])

    def test_the_same_lane_with_the_right_entry_is_clean_and_is_the_only_row(self):
        """`--lane` answers for one lane - what a lane session runs before it commits its entry."""
        repo = self.scratch_repo([FPM_LANE], [fpm_entry()])
        code, output = self.report(repo, "--lane", FPM_LANE)
        self.assertEqual(0, code, output[:600])
        report = json.loads(output)
        self.assertEqual([FPM_LANE], [row["lane"] for row in report["rows"]], output[:600])
        self.assertEqual("in-sync", report["rows"][0]["state"], output[:600])

    def test_a_generator_that_cannot_run_is_a_finding_not_a_pass(self):
        """friction-33's class in this tool's shape: an invocation that produced nothing cannot be green."""
        repo = self.scratch_repo([FPM_LANE], [fpm_entry()])
        code, output = self.report(repo, "--python", os.path.join(self.root, "no-such-python"))
        self.assertEqual(1, code, output)
        report = json.loads(output)
        self.assertEqual("error", report["rows"][0]["state"], output[:600])
        self.assertEqual(1, len(report["findings"]), output[:600])

    def test_a_declared_lane_never_fails_and_still_prints_its_reason(self):
        """The table's contract, both halves: declared means not a finding, and the reason is printed.

        `dotnet-142748` is declared because its generator ships no comparison at all. The store here is
        built from that entry, so the tool has nothing to grade and says so - and if the row ever stops
        being a declaration (the lane grows a `--check`), the same table turns the answer into a verdict.
        """
        entries = [entry_for(DOTNET_CVE)]
        repo = self.scratch_repo([DOTNET_LANE], entries)
        code, output = self.report(repo)
        self.assertEqual(0, code, output[:600])
        report = json.loads(output)
        self.assertEqual([], report["findings"], output[:600])
        self.assertEqual("declared-no-check", report["rows"][0]["state"], output[:600])
        self.assertIn("no comparison flag", report["rows"][0]["detail"], output[:600])

    def test_an_undeclared_lane_that_fails_is_a_finding(self):
        """The general rule, without the fpm fixture: any failing generator nobody declared fails the gate."""
        repo = self.scratch_repo(["zzz-999999"], [])
        code, output = self.report(repo)
        self.assertEqual(1, code, output)
        report = json.loads(output)
        self.assertEqual("drift", report["rows"][0]["state"], output[:600])

    def test_an_empty_tree_says_it_cannot_look_rather_than_passing(self):
        """Exit 2: no lab/ and no store is not a green gate, it is a tree the tool cannot read."""
        empty = os.path.join(self.root, "empty")
        os.makedirs(empty)
        proc = subprocess.run([sys.executable, TOOL, "--repo", empty], cwd=empty,
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(2, proc.returncode, proc.stdout + proc.stderr)
        self.assertIn("nothing to check", proc.stdout + proc.stderr, proc.stdout + proc.stderr)


class TheRepositoryIsNotAnEnvironment(Scratch):
    """friction-158's lesson, applied here: `--repo` or the script's tree, never `$FLEET_FILTER_REPO`."""

    def test_the_environment_does_not_choose_the_checkout(self):
        """With FLEET_FILTER_REPO naming a tree that does not exist, the script's own tree still answers.

        A tool that answered "which repository" from the environment - the way bin/commit-lint.py did
        before friction-158 - would report 2 here (`no lab/, no store`) instead of the real tree's
        verdict, and a lane session in a worktree would grade its entry against somebody else's store.
        """
        env = dict(os.environ, FLEET_FILTER_REPO=os.path.join(self.root, "not-a-checkout"))
        proc = subprocess.run([sys.executable, TOOL], cwd=self.root, env=env,
                              capture_output=True, text=True, timeout=300)
        self.assertIn("store: %s" % os.path.abspath(STORE), proc.stdout,
                      "the tool answered for a tree other than its own:\n%s" % proc.stdout[:600])
        self.assertNotEqual(2, proc.returncode, proc.stdout + proc.stderr)

    def test_repo_is_the_checkout_that_gets_checked(self):
        """`--repo` moves both halves at once: which generators are found, and which store they check."""
        repo = self.scratch_repo([FPM_LANE], [fpm_entry(measured=False)])
        code, output = self.report(repo)
        self.assertEqual(1, code, output[:600])
        report = json.loads(output)
        self.assertEqual(os.path.join(repo, "controller", "signatures", "signatures.yaml"),
                         report["store"], "the report named a store other than the --repo one")


def main():
    """Run the suite and exit the way the gate expects (2 when this interpreter cannot run it)."""
    if yaml is None:
        print("PyYAML is required (use the project .venv); no checks run on %s" % sys.executable,
              file=sys.stderr)
        return 2
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
