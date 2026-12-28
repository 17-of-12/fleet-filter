#!/usr/bin/env python3
"""What `bin/install-runtime.sh` installs, and what its `--check` count actually means.

Purpose
-------
The installer exists because a fix in `bin/` is not live until `/usr/local/sbin` is replaced, and its
`--check` mode is the answer the dispatcher and the goals reader quote: "N installed file(s) differ
from the repository". That number is evidence, so it has to count *files*, not list entries.
Friction-240 is the case where it did not: the hand-written `SCRIPTS` list carried
`loop-state.py:fleet-filter-loop-state` while `config/lanes.json` also publishes
`bin/loop-state.py:fleet-filter-loop-state`, so one stale installed file was measured twice and the
2026-12-28T01:49Z runtime-installed violation reported "2 installed file(s) differ from the
repository" when one file differed.

The script's own header already rules on the arrangement - "The lane scripts, lane units and retired
timers are the registry's answer, never a second list here" - and the pair list was the half that
stopped honouring it. The fix merges the two lists by installed destination instead of concatenating
them, so one destination is compared once while both lists keep their guarantees: the hand list still
installs the infrastructure scripts no single lane owns, and the registry still names every lane's own
scripts.

What is checked
---------------
* **One entry per installed file** - every destination the installer announces appears exactly once,
  for scripts and for units. This is the assertion that was missing; it is the ledger's repro, written
  against the script's own answer instead of a re-parse of the bash source.
* **The union is intact** - the merged lists are exactly the hand-written entries plus the registry's
  answer. A dedupe that silently *dropped* a destination would turn a loud double count into a quiet
  missing file, which is friction-35's shape: the fix's own test green, the contract test red.
* **The count is the number of differing files** - with a populated `SBIN` and `UNITDIR` the check
  reports nothing and exits 0; breaking one installed file - the one both lists named - reports exactly
  one difference, not two. Both directions come from the same fixture, because a check that only ever
  prints "differs" is as unproven as one that only ever prints "matches".

Both invocation styles have to work, because `bin/check.sh` runs this file as a command and CI runs it
under pytest: `python tests/unit/test_install_runtime.py` and
`pytest tests/unit/test_install_runtime.py`.
"""

import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
BIN = REPO / "bin"
INSTALLER = BIN / "install-runtime.sh"
SYSTEMD = REPO / "systemd"

# The installed name both lists used to carry, and the file the 2026-12-28T01:49Z violation was about.
# Breaking this exact destination is what makes the count test the same measurement the incident
# reported: the pre-fix script walks the pair list, so it names this file twice.
DUPLICATED_DESTINATION = "fleet-filter-loop-state"


def scratch_dir(prefix):
    """A throwaway directory on the repository's disk: /tmp here is a small quota-limited tmpfs."""
    base = os.environ.get("FLEET_FILTER_TMP") or str(REPO / "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(prefix=prefix, dir=base)


def registry(*args):
    """Ask `bin/lane-registry.py` a question the way the installer asks it."""
    return subprocess.run([sys.executable, str(BIN / "lane-registry.py")] + list(args),
                          capture_output=True, text=True)


def registry_answers_tree():
    """Whether the registry agrees with this checkout's systemd/, which the installer requires.

    The published tree drops the control-node units on purpose, so a partial tree cannot run the
    installer at all - `registry check` stops it before it prints anything. Same rule and same reason as
    `full_tree()` in `tests/unit/test_lane_registry.py`: skip and name the tree, never weaken the check.
    """
    return registry("check").returncode == 0


def array_entries(name):
    """The quoted entries of the installer's `(HAND_)NAME=( ... )` array, in file order.

    Both spellings are accepted so the assertion works on the merged list and on the concatenated one it
    replaced: the fix renames the hand-written arrays to `HAND_SCRIPTS`/`HAND_UNITS` and derives
    `SCRIPTS`/`UNITS` from them, and either shape has to name the same installed files.
    """
    match = re.search(r"^(?:HAND_)?%s=\((.*?)^\)" % name, INSTALLER.read_text(), re.S | re.M)
    if match is None:
        raise AssertionError("bin/install-runtime.sh declares no %s array" % name)
    return [line.strip().strip('"') for line in match.group(1).splitlines()
            if line.strip() and not line.strip().startswith("#")]


def run_installer(args, **overrides):
    """Run this checkout's installer with the environment a caller hands it."""
    env = dict(os.environ, PYTHON=sys.executable, FLEET_FILTER_REPO=str(REPO))
    env.update(overrides)
    return subprocess.run(["bash", str(INSTALLER)] + list(args), capture_output=True, text=True,
                          env=env)


def dry_run(sbin, unitdir):
    """Every `(source, destination, mode)` the installer announces for one `SBIN` and `UNITDIR`."""
    result = run_installer(["--dry-run"], SBIN=sbin, UNITDIR=unitdir)
    pairs = [match.groups() for match in
             (re.match(r"install-runtime: would install (\S+) -> (\S+) \((\d+)\)", line)
              for line in result.stdout.splitlines())
             if match]
    return result, pairs


def check(sbin, unitdir):
    """`--check` one `SBIN` and `UNITDIR`, as `(exit_code, stdout)`, installing nothing."""
    result = run_installer(["--check"], SBIN=sbin, UNITDIR=unitdir)
    return result.returncode, result.stdout


def populate(sbin, unitdir):
    """Fill `sbin` and `unitdir` with byte-identical copies of everything the installer installs.

    The layout comes from the installer's own dry run rather than from a parsed copy of its arrays, so
    the fixture is exactly the set the check will walk - and the pairs are returned for the tests that
    need to name a destination.
    """
    result, pairs = dry_run(sbin, unitdir)
    assert result.returncode == 0, result.stdout + result.stderr
    for source, destination, _mode in pairs:
        os.makedirs(os.path.dirname(destination), exist_ok=True)
        shutil.copyfile(source, destination)
    return pairs


class InstallerCase(unittest.TestCase):
    """Shared ground: the installer only answers on a checkout it can fully resolve."""

    scratch_prefix = "install-runtime-"

    @classmethod
    def setUpClass(cls):
        """Skip a tree the installer refuses, and make one scratch directory for the whole class."""
        if not INSTALLER.exists():
            raise unittest.SkipTest("bin/install-runtime.sh is not in this checkout")
        if not registry_answers_tree():
            raise unittest.SkipTest("config/lanes.json and systemd/ disagree; the installer runs no check")
        cls.scratch = scratch_dir(cls.scratch_prefix)
        cls.sbin = os.path.join(cls.scratch, "sbin")
        cls.unitdir = os.path.join(cls.scratch, "unitdir")

    @classmethod
    def tearDownClass(cls):
        """Remove the scratch tree the class built."""
        shutil.rmtree(cls.scratch, ignore_errors=True)


class TheAnnouncedInstallList(InstallerCase):
    """The pair list both install loops walk: one entry per installed file, from both sources."""

    @classmethod
    def setUpClass(cls):
        """Run the dry run once for the class; every assertion here reads that one answer."""
        super().setUpClass()
        cls.result, cls.pairs = dry_run(cls.sbin, cls.unitdir)

    def test_the_dry_run_succeeds_and_names_something(self):
        """A dry run that dies or says nothing can support no other assertion here."""
        self.assertEqual(0, self.result.returncode, self.result.stdout + self.result.stderr)
        self.assertTrue(self.pairs, "the dry run announced nothing to install")

    def test_no_installed_name_is_listed_twice(self):
        """The friction-240 assertion: one destination was walked twice, so it was counted twice.

        Scripts and units are both checked, because both lists are assembled the same way - a
        hand-written block plus the registry's answer - and the double count is a property of that
        assembly rather than of one array.
        """
        for mode, label in (("0755", "script"), ("0644", "unit")):
            destinations = [dest for _src, dest, m in self.pairs if m == mode]
            duplicated = sorted({dest for dest in destinations if destinations.count(dest) > 1})
            self.assertEqual([], duplicated, "%s destination(s) installed twice: %s" % (label, duplicated))

    def test_the_script_list_is_the_hand_list_plus_the_registry(self):
        """Dedupe must merge the two sources of pairs, never drop a destination from either one.

        A merge that quietly lost a file would still exit 0 from `--check` while the timer stopped
        running something the repository ships - friction-35's shape, where the fix's own test passed and
        the test that pinned the contract went red. The expected set is read from the two sources the
        installer itself reads: its hand-written script array and `registry scripts`.
        """
        expected = {pair.split(":")[-1] for pair in array_entries("SCRIPTS")}
        expected |= {pair.split(":")[-1] for pair in registry("scripts").stdout.split()}
        actual = [os.path.basename(dest) for _src, dest, mode in self.pairs if mode == "0755"]
        self.assertEqual(sorted(expected), sorted(actual),
                         "the installed script set is not the hand list plus the registry")

    def test_the_unit_list_is_the_hand_list_plus_the_registry(self):
        """The same rule on the other list: the units installed are the hand entries plus the lane units.

        Units are named bare (no `source:installed` pair), so the check is on names, and the
        registry-side names come from `registry units`, which `registry check` has already proven exist in
        systemd/ - the hand list is filtered on existence because a partial export ships fewer of them.
        """
        hand = {name for name in array_entries("UNITS") if (SYSTEMD / name).exists()}
        lane = {name for name in registry("units").stdout.split() if (SYSTEMD / name).exists()}
        expected = hand | lane
        actual = [dest for _src, dest, mode in self.pairs if mode == "0644"]
        self.assertEqual(sorted(expected), sorted(os.path.basename(dest) for dest in actual),
                         "the installed unit set is not the hand list plus the registry")


class TheCheckReport(InstallerCase):
    """What `--check` prints for a known-good tree, and for one stale installed file."""

    @classmethod
    def setUpClass(cls):
        """Install a copy of everything into scratch, so a difference is the only variable left."""
        super().setUpClass()
        cls.pairs = populate(cls.sbin, cls.unitdir)

    def test_a_matching_installation_reports_no_difference(self):
        """The green half: with every destination byte-identical, the check says so and exits 0."""
        exit_code, output = check(self.sbin, self.unitdir)
        self.assertEqual(0, exit_code, output)
        self.assertIn("install-runtime: installed files match the repository", output)
        self.assertNotIn("differs:", output)

    def test_one_stale_file_is_reported_as_one_difference(self):
        """The measurement itself: one differing file is reported as one, not as the length of a list.

        The file broken here is the name both lists used to carry, so the pre-fix script - which walked
        the pair list instead of the set of destinations - reports this one file twice and prints
        "2 installed file(s) differ from the repository".
        """
        scripts = [dest for _src, dest, mode in self.pairs if mode == "0755"]
        target = next((dest for dest in scripts if os.path.basename(dest) == DUPLICATED_DESTINATION),
                      scripts[0])
        with open(target, "rb") as handle:
            original = handle.read()
        try:
            with open(target, "ab") as handle:
                handle.write(b"\n")
            exit_code, output = check(self.sbin, self.unitdir)
        finally:
            with open(target, "wb") as handle:
                handle.write(original)
        self.assertEqual(1, exit_code, output)
        reported = [line.split("differs:", 1)[1].strip()
                    for line in output.splitlines() if "differs:" in line]
        self.assertEqual([target], reported,
                         "the check named a different set of files than the one file that differs")
        self.assertIn("install-runtime: 1 installed file(s) differ from the repository", output)



def list_pairs(**overrides):
    """`--list-pairs` as `(CompletedProcess, [(source, installed), ...])`."""
    result = run_installer(["--list-pairs"], **overrides)
    rows = []
    for line in result.stdout.splitlines():
        if line.strip():
            rows.append(tuple(line.split("\t", 1)))
    return result, rows


class TheListPairsAnswer(InstallerCase):
    """The one answer bin/coherence.py consumes instead of parsing the installer's bash arrays."""

    def test_the_answer_is_the_installed_script_pairs(self):
        """Every script the dry run would install is named once as `source<TAB>installed`."""
        result, rows = list_pairs(SBIN=self.sbin, UNITDIR=self.unitdir)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertTrue(rows, "the installer named no pair")
        destinations = [installed for _source, installed in rows]
        self.assertEqual(len(destinations), len(set(destinations)),
                         "a destination appeared twice in --list-pairs")
        dry, pairs = dry_run(self.sbin, self.unitdir)
        self.assertEqual(0, dry.returncode, dry.stdout + dry.stderr)
        expected = sorted((os.path.relpath(source, REPO), os.path.basename(destination))
                          for source, destination, mode in pairs if mode == "0755")
        self.assertEqual(expected, sorted(rows))

    def test_it_answers_without_the_registry_check(self):
        """A partial tree whose units disagree still gets its script pairs: the check is skipped.

        bin/coherence.py runs --list-pairs on a tree that may ship no systemd units; running the
        registry's byte-compare first would make the listing fail for a reason unrelated to the pairs.
        """
        root = os.path.join(self.scratch, "partial-tree")
        os.makedirs(os.path.join(root, "bin"))
        os.makedirs(os.path.join(root, "config"))
        os.makedirs(os.path.join(root, "systemd"))
        shutil.copy(str(INSTALLER), os.path.join(root, "bin", "install-runtime.sh"))
        shutil.copy(str(BIN / "lane-registry.py"), os.path.join(root, "bin", "lane-registry.py"))
        shutil.copy(str(REPO / "config" / "lanes.json"), os.path.join(root, "config", "lanes.json"))
        result, rows = list_pairs(SBIN=os.path.join(root, "sbin"),
                                  UNITDIR=os.path.join(root, "units"),
                                  FLEET_FILTER_REPO=root)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("fleet-filter-loop-state", [installed for _source, installed in rows])

    def test_a_registry_that_cannot_answer_exits_two_with_no_pairs(self):
        """The listing fails closed: no silent empty answer that would turn scripts into orphans."""
        root = os.path.join(self.scratch, "broken-tree")
        os.makedirs(os.path.join(root, "bin"))
        shutil.copy(str(INSTALLER), os.path.join(root, "bin", "install-runtime.sh"))
        result, rows = list_pairs(SBIN=os.path.join(root, "sbin"),
                                  UNITDIR=os.path.join(root, "units"),
                                  FLEET_FILTER_REPO=root)
        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertEqual([], rows)


if __name__ == "__main__":
    unittest.main()
