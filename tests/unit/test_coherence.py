#!/usr/bin/env python3
"""The coherence check catches every hard failure by a shape of its own, and passes the shapes that are legitimate.

Purpose
-------
bin/coherence.py is the council's five-minute test as one command. A check that only ever passes
proves nothing, so every hard failure gets a fixture that must trip it:

1. a state record kind with a writer and no operational reader - including a reader that is only a
   test or a document, because those are prose about the record, not readers of it;
2. a known fact with a second writer that is neither the owner nor a declared appender;
3. a lane with a second scheduling surface - another unit running the lane's scripts, which is a
   scheduler racing the dispatcher;
4. a bin/ script that is neither reachable from a unit, the registry or another reachable script,
   nor declared in the tooling manifest.

And the legitimate shapes get fixtures that must pass: a script reached through a unit's ExecStart
or through another script's code, a script named only in a docstring (which is not a reference), a
fact with an appender declared with its reason, a dispatcher-driven lane whose own timer is
disabled, a script declared in the manifest. Finally the shipped tree itself must pass the check -
that is the whole point of the check - and a manifest that cannot be believed must fail closed.
"""

import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]


def load(name, filename):
    """Import a bin/ script by path: bin/ is not a package and every file name carries a hyphen."""
    spec = importlib.util.spec_from_file_location(name, REPO / "bin" / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


COH = load("coherence_under_test", "coherence.py")
REGISTRY = load("fixture_lane_registry", "lane-registry.py")

DEMO_LANE = {
    "name": "demo",
    "chain": ["bin/demo.sh"],
    "install": {"bin/demo.sh": "fleet-filter-demo"},
    "sessions": [],
    "dispatcher_driven": True,
    "agent": "demo",
    "cadence_seconds": None,
    "item_argument": None,
    "unit": {
        "service": "fleet-filter-demo.service",
        "timer": "fleet-filter-demo.timer",
        "description": "the fixture's only lane",
        "timer_description": "the fixture's only cadence",
        "environment": {},
        "timeout_start_sec": 3600,
        "nice": None,
        "schedule": {"OnCalendar": "hourly"},
        "notes": [],
    },
}


def write(root, relpath, text):
    """Write one fixture file, creating its directories."""
    path = os.path.join(root, relpath)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as handle:
        handle.write(text)


def build_tree(root, lanes=None, tools=None, extra_units=None, files=None):
    """A minimal tree the coherence check can judge: one registry, one lane, generated units.

    The fixture's bin/lane-registry.py is a copy of the real one: the fixture's lanes.json must
    pass the real validator, and testing lane-registry.py itself is not this test's job. The
    registry loader runs under nothing else in the fixture, so the builder declares it in the
    manifest - the same way the shipped tree declares the tools nothing runs.
    """
    os.makedirs(os.path.join(root, "bin"), exist_ok=True)
    os.makedirs(os.path.join(root, "systemd"), exist_ok=True)
    os.makedirs(os.path.join(root, "config"), exist_ok=True)
    shutil.copy(str(REPO / "bin" / "lane-registry.py"), os.path.join(root, "bin", "lane-registry.py"))
    write(root, "bin/demo.sh", "#!/bin/sh\n# bin/demo.sh - the fixture lane's only chain step.\necho demo\n")
    document = {"lanes": lanes if lanes is not None else [json.loads(json.dumps(DEMO_LANE))]}
    write(root, "config/lanes.json", json.dumps(document, indent=2))
    tools = [dict(tool) for tool in (tools or [])]
    tools.append({"script": "bin/lane-registry.py",
                  "document": "config/lanes.json",
                  "when": "the registry loader the fixture's lanes.json is validated and emitted through"})
    write(root, "config/tooling.json", json.dumps({"tools": tools}, indent=2))
    # The lane's units come out of the real registry module, so the fixture's units are byte for
    # byte what the registry generates - a fixture with hand-written units would prove nothing
    # about the drift finding.
    registry = REGISTRY
    registry.emit_units(root, document=registry.load(os.path.join(root, "config", "lanes.json")))
    for name, text in (extra_units or {}).items():
        write(root, os.path.join("systemd", name), text)
    for relpath, text in (files or {}).items():
        write(root, relpath, text)
    return root


class CoherenceFixtureTest(unittest.TestCase):
    """Each hard failure caught by a fixture, each legitimate shape passing."""

    def setUp(self):
        """Every test gets a fresh fixture tree root, removed after the test."""
        self.root = tempfile.mkdtemp(prefix="coherence-fixture-")
        self.addCleanup(shutil.rmtree, self.root, True)

    # -------------------------------------------------------------------------------------
    # The legitimate shape first: everything below is a deviation from it.
    # -------------------------------------------------------------------------------------

    def test_a_connected_tree_passes(self):
        """One dispatcher-driven lane, one scheduler, nothing unreachable: no findings at all."""
        build_tree(self.root)
        model = COH.collect(self.root, records=(), outputs=())
        self.assertEqual([], model["hard_failures"])
        self.assertEqual([], model["model_errors"])
        self.assertEqual(["dispatcher (fleet-filter-dispatch.service)"],
                         model["lanes"][0]["surfaces"])
        self.assertEqual([], model["stale_manifest"])

    # -------------------------------------------------------------------------------------
    # Hard failure 1: a record kind with a writer and no operational reader.
    # -------------------------------------------------------------------------------------

    def test_a_record_kind_with_a_writer_and_no_reader_fails(self):
        """A state record written under the state root that no operational file reads."""
        build_tree(self.root, files={"web/recorded.py":
                                     '"""The writer."""\nRECORD = "orphan-record-token"\n'})
        record = {"name": "orphan record", "tokens": ("orphan-record-token",),
                  "writers": ("web/recorded.py",), "readers": (), "roles": {}, "fact": None}
        model = COH.collect(self.root, records=(record,), outputs=())
        self.assertTrue(any("writers and no reader" in finding
                            for finding in model["hard_failures"]), model["hard_failures"])

    def test_a_reader_that_is_only_a_test_fails(self):
        """A reader under tests/ is prose about the record, not a reader of it."""
        build_tree(self.root, files={
            "web/recorded.py": '"""The writer."""\nRECORD = "orphan-record-token"\n',
            "tests/unit/test_recorded.py": '"""The test."""\nRECORD = "orphan-record-token"\n'})
        record = {"name": "orphan record", "tokens": ("orphan-record-token",),
                  "writers": ("web/recorded.py",),
                  "readers": ("tests/unit/test_recorded.py",), "roles": {}, "fact": None}
        model = COH.collect(self.root, records=(record,), outputs=())
        self.assertTrue(any("not an operational file" in finding
                            for finding in model["hard_failures"]), model["hard_failures"])

    def test_an_undeclared_file_touching_a_record_fails(self):
        """A second writer the model never admitted: it touches the record in code with no role."""
        build_tree(self.root, files={
            "web/recorded.py": '"""The owner."""\nRECORD = "shared-record-token"\n',
            "web/undeclared.py": '"""Touches it."""\nRECORD = "shared-record-token"\n'})
        record = {"name": "shared record", "tokens": ("shared-record-token",),
                  "writers": ("web/recorded.py",), "readers": ("web/recorded.py",),
                  "roles": {}, "fact": None}
        model = COH.collect(self.root, records=(record,), outputs=())
        self.assertTrue(any("carries no declared role" in finding
                            for finding in model["hard_failures"]), model["hard_failures"])

    # -------------------------------------------------------------------------------------
    # Hard failure 2: two writers for one fact.
    # -------------------------------------------------------------------------------------

    def test_a_second_writer_for_a_fact_fails(self):
        """A writer that is neither the fact's owner nor a declared appender."""
        build_tree(self.root, files={
            "web/fact_owner.py": '"""The owner."""\nFACT = "known-fact-token"\n',
            "web/fact_second.py": '"""The second writer."""\nFACT = "known-fact-token"\n'})
        record = {"name": "known fact", "tokens": ("known-fact-token",),
                  "writers": ("web/fact_owner.py", "web/fact_second.py"),
                  "readers": ("web/fact_owner.py",), "roles": {},
                  "fact": {"owner": "web/fact_owner.py", "appenders": {}, "claim": "test"}}
        model = COH.collect(self.root, records=(record,), outputs=())
        self.assertTrue(any("second writer" in finding for finding in model["hard_failures"]),
                        model["hard_failures"])

    def test_an_appender_declared_with_its_reason_passes(self):
        """The legitimate shape: a second writer is an appender written down with its reason."""
        build_tree(self.root, files={
            "web/fact_owner.py": '"""The owner."""\nFACT = "known-fact-token"\n',
            "web/fact_second.py": '"""The appender."""\nFACT = "known-fact-token"\n'})
        record = {"name": "known fact", "tokens": ("known-fact-token",),
                  "writers": ("web/fact_owner.py", "web/fact_second.py"),
                  "readers": ("web/fact_owner.py",), "roles": {},
                  "fact": {"owner": "web/fact_owner.py",
                           "appenders": {"web/fact_second.py":
                                         "files the review outcome; the lane lease serialises it"},
                           "claim": "test"}}
        model = COH.collect(self.root, records=(record,), outputs=())
        self.assertEqual([], model["hard_failures"])

    # -------------------------------------------------------------------------------------
    # Hard failure 3: a lane with more than one scheduling surface.
    # -------------------------------------------------------------------------------------

    def test_a_lane_with_a_second_scheduling_surface_fails(self):
        """Another unit running the lane's scripts is a scheduler racing the dispatcher."""
        build_tree(self.root, extra_units={
            "fleet-filter-extra.service":
                "[Unit]\nDescription=an extra scheduler\n\n[Service]\nType=oneshot\n"
                "ExecStart=/usr/local/sbin/fleet-filter-demo\n"})
        model = COH.collect(self.root, records=(), outputs=())
        self.assertTrue(any("2 scheduling surfaces" in finding
                            for finding in model["hard_failures"]), model["hard_failures"])

    def test_a_lane_unit_that_disagrees_with_the_registry_is_drift(self):
        """A unit whose bytes differ from what the registry generates is a surface nobody can reason about."""
        build_tree(self.root)
        path = os.path.join(self.root, "systemd", "fleet-filter-demo.service")
        with open(path) as handle:
            text = handle.read()
        write(self.root, "systemd/fleet-filter-demo.service",
              text.replace("Type=oneshot", "Type=simple", 1))
        model = COH.collect(self.root, records=(), outputs=())
        self.assertTrue(any("drift" in finding for finding in model["hard_failures"]),
                        model["hard_failures"])

    # -------------------------------------------------------------------------------------
    # Hard failure 4: a bin/ script neither reachable nor declared.
    # -------------------------------------------------------------------------------------

    def test_a_bin_script_that_is_neither_reachable_nor_declared_fails(self):
        """The orphan rule: a bin/ script is reachable from a unit, the dispatch registry, or
        another reachable script, or declared in config/tooling.json; this one is neither."""
        build_tree(self.root, files={"bin/orphan.sh": "#!/bin/sh\n# nothing runs me\n"})
        model = COH.collect(self.root, records=(), outputs=())
        self.assertTrue(any("bin/orphan.sh" in finding and "neither reachable" in finding
                            for finding in model["hard_failures"]), model["hard_failures"])

    def test_an_unreachable_script_declared_in_the_manifest_passes(self):
        """The legitimate shape: manual tooling the manifest names, with its document."""
        build_tree(self.root,
                   files={"bin/orphan.sh": "#!/bin/sh\n", "README-fixture.md": "# Fixture doc\n"},
                   tools=[{"script": "bin/orphan.sh", "document": "README-fixture.md",
                           "when": "run by hand when the fixture needs it"}])
        model = COH.collect(self.root, records=(), outputs=())
        self.assertEqual([], model["hard_failures"])

    def test_a_manifest_entry_that_is_now_reachable_is_reported_as_stale(self):
        """A manifest entry for a script the tree runs again is noise: reported, not hidden."""
        build_tree(self.root, tools=[{"script": "bin/demo.sh", "document": "config/lanes.json",
                                      "when": "stale on purpose"}])
        model = COH.collect(self.root, records=(), outputs=())
        self.assertEqual(["bin/demo.sh"], model["stale_manifest"])
        self.assertEqual([], model["hard_failures"])

    # -------------------------------------------------------------------------------------
    # Reachability reads code, never prose.
    # -------------------------------------------------------------------------------------

    def two_step_lane(self):
        """The demo lane with a second chain step, so helper.py is a root through the registry."""
        lane = json.loads(json.dumps(DEMO_LANE))
        lane["chain"] = ["bin/demo.sh", "bin/helper.py"]
        lane["install"]["bin/helper.py"] = "fleet-filter-helper"
        lane["unit"]["timeout_start_sec"] = 7200
        return [lane]

    def test_a_script_named_only_in_a_docstring_is_still_unreachable(self):
        """A docstring naming a script is prose about it, not an invocation of it."""
        build_tree(self.root, lanes=self.two_step_lane(), files={
            "bin/helper.py": '"""Runs bin/orphan.py, one day.\n\nMaybe.\n"""\nprint("helper")\n',
            "bin/orphan.py": "print('orphan')\n"})
        model = COH.collect(self.root, records=(), outputs=())
        self.assertTrue(any("bin/orphan.py" in finding and "neither reachable" in finding
                            for finding in model["hard_failures"]), model["hard_failures"])

    def test_a_script_reached_through_another_scripts_code_passes(self):
        """The legitimate shape: a root's code references the script, so it is reachable."""
        build_tree(self.root, lanes=self.two_step_lane(), files={
            "bin/helper.py": '"""The helper."""\nORPHAN = "bin/orphan.py"\n',
            "bin/orphan.py": "print('orphan')\n"})
        model = COH.collect(self.root, records=(), outputs=())
        self.assertEqual([], model["hard_failures"])

    # -------------------------------------------------------------------------------------
    # The installer's half of the install map: the installer's own --list-pairs answer.
    # -------------------------------------------------------------------------------------

    def installer_tree(self, installer_text):
        """The fixture tree plus an installer whose --list-pairs answer the checker consumes, and its unit.

        The installer itself is declared in the fixture's manifest - the same way the shipped tree
        declares the tooling nothing runs - because the fixture's demo lane does not call it, and an
        unmanifested bin/install-runtime.sh would be reported as an orphan on top of the shape under
        test.
        """
        return build_tree(self.root,
                          files={
                              "bin/install-runtime.sh": installer_text,
                              "bin/handy.py":
                                  '#!/bin/sh\n# bin/handy.py - installed as fleet-filter-handy.\n'
                                  'echo handy\n',
                              "systemd/fleet-filter-handy.service":
                                  "[Unit]\nDescription=the hand-installed script\n\n[Service]\n"
                                  "Type=oneshot\nExecStart=/usr/local/sbin/fleet-filter-handy\n"},
                          tools=[{"script": "bin/install-runtime.sh",
                                  "document": "config/lanes.json",
                                  "when": "the fixture's installer, whose pair lists the checker "
                                          "reads"}])

    @staticmethod
    def pairs_stub(*pairs):
        """A runnable installer stub that answers --list-pairs with the given source/installed pairs."""
        lines = ["#!/usr/bin/env bash",
                 'if [ "${1:-}" != "--list-pairs" ]; then echo "stub: only --list-pairs" >&2; exit 2; fi']
        for source, installed in pairs:
            lines.append("printf '%%s\\t%%s\\n' '%s' '%s'" % (source, installed))
        return "\n".join(lines) + "\n"

    def test_the_checker_consumes_the_installers_list_pairs_answer(self):
        """friction-244: the contract is the installer's resolved pair list, not the name of its array.

        The old checker regex-matched a bash variable whose name ended in SCRIPTS; friction-240 renamed
        the hand array to HAND_SCRIPTS and the map vanished, so bin/github-audit.py and
        bin/prune-scratch.py were reported as orphans. The checker now runs the installer's own
        --list-pairs and consumes that answer, so no spelling of a bash array is part of the contract.
        """
        root = self.installer_tree(
            'HAND_SCRIPTS=(\n    "handy.py:fleet-filter-handy"\n)\n' + self.pairs_stub(
                ("bin/handy.py", "fleet-filter-handy")))
        document = REGISTRY.load(os.path.join(root, "config", "lanes.json"))
        self.assertEqual("bin/handy.py",
                         COH.install_map(root, document)["fleet-filter-handy"])
        self.assertEqual([], COH.collect(root, records=(), outputs=())["hard_failures"])

    def test_every_pair_the_installer_answers_is_read(self):
        """The answer is the whole list: a second pair contributes just as the first does."""
        root = self.installer_tree(self.pairs_stub(
            ("bin/handy.py", "fleet-filter-handy"),
            ("bin/install-runtime.sh", "fleet-filter-install-runtime")))
        document = REGISTRY.load(os.path.join(root, "config", "lanes.json"))
        mapping = COH.install_map(root, document)
        self.assertEqual("bin/handy.py", mapping["fleet-filter-handy"])
        self.assertEqual("bin/install-runtime.sh", mapping["fleet-filter-install-runtime"])

    def test_a_failing_list_pairs_is_a_named_error_not_orphans(self):
        """A listing that cannot run fails closed with exit 2, never a pass that turns scripts into orphans."""
        root = self.installer_tree('#!/usr/bin/env bash\necho "stub: cannot list" >&2\nexit 2\n')
        status, lines = COH.check(root)
        self.assertEqual(2, status, lines)
        self.assertTrue(any("cannot list installer pairs" in line for line in lines), lines)
        self.assertFalse(any("orphan" in line for line in lines), lines)

    def test_a_malformed_list_pairs_line_fails_closed(self):
        """A line the checker cannot parse is a failed answer, not a silently ignored one."""
        root = self.installer_tree('#!/usr/bin/env bash\necho "handy.py fleet-filter-handy"\n')
        status, lines = COH.check(root)
        self.assertEqual(2, status, lines)
        self.assertTrue(any("not source<TAB>installed" in line for line in lines), lines)

    # -------------------------------------------------------------------------------------
    # Fail closed, and the shipped tree itself.
    # -------------------------------------------------------------------------------------

    def test_a_manifest_naming_a_missing_document_fails_closed(self):
        """A manifest the checker cannot believe - a named document that does not exist - is an error, not a pass."""
        build_tree(self.root,
                   files={"bin/orphan.sh": "#!/bin/sh\n"},
                   tools=[{"script": "bin/orphan.sh", "document": "nowhere.md", "when": "x"}])
        status, lines = COH.check(self.root)
        self.assertEqual(2, status, lines)
        self.assertTrue(any("cannot run" in line for line in lines), lines)

    def test_the_shipped_tree_is_coherent(self):
        """The point of the check: the tree as shipped passes it."""
        status, lines = COH.check(str(REPO))
        self.assertEqual(0, status, lines)

    def test_the_cli_reports_and_checks_a_tree(self):
        """The command's surface: check exits 0 on a clean tree; report --json emits the model.

        Against the shipped tree, because the CLI carries the declared model - the fixture tests
        above override the tables at the collect() level, which is where a fixture can be judged
        without the tree's real files.
        """
        script = str(REPO / "bin" / "coherence.py")
        result = subprocess.run([sys.executable, script, "check", "--root", str(REPO)],
                                capture_output=True, text=True, timeout=120)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        result = subprocess.run([sys.executable, script, "report", "--json", "--root", str(REPO)],
                                capture_output=True, text=True, timeout=120)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        model = json.loads(result.stdout)
        self.assertEqual([], model["hard_failures"])
        self.assertIn("records", model)
        self.assertIn("facts", model)
        self.assertIn("lanes", model)


if __name__ == "__main__":
    unittest.main()
