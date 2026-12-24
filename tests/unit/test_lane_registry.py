#!/usr/bin/env python3
"""The lane registry is the authority, and every consumer is checked against it.

Purpose
-------
The registry exists to delete six hand-maintained tables, so the tests that matter are the parity ones:
the constants the dispatcher, the monitors and the installer use must be *derived* from
config/lanes.json, not merely equal to it today. Three failures are worth a test each:

1. a consumer keeps a literal copy, so the next registry edit misses it;
2. the registry and systemd/ disagree, so a hand-started unit runs a different chain or ceiling from a
   dispatcher pass;
3. a lane is added to the registry without the unit or agent definition that makes it startable, which
   is the three-file contract the registry is supposed to buy.

The generated-unit comparison is byte for byte, because a generated file that is only semantically
equal is a file the next emit silently rewrites.
"""

import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

def scratch_dir():
    """A scratch directory under the repository, created if a fresh export has no tmp/ yet."""
    base = pathlib.Path(os.environ.get("FLEET_FILTER_TMP") or REPO / "tmp")
    base.mkdir(parents=True, exist_ok=True)
    return tempfile.mkdtemp(dir=str(base))


REPO = pathlib.Path(__file__).resolve().parents[2]
BIN = REPO / "bin"


def load(name, filename):
    """Import a bin/ script by path: bin/ is not a package and every file name carries a hyphen."""
    spec = importlib.util.spec_from_file_location(name, BIN / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


REGISTRY = load("lane_registry_tests", "lane-registry.py")
DISPATCH = load("dispatch_for_registry", "dispatch.py")
LOOP_UNITS = load("loop_units_for_registry", "loop-units.py")
OPS_WATCH = load("ops_watch_for_registry", "ops-watch.py")


def full_tree():
    """Whether this checkout ships every lane unit.

    The published tree drops the control-node units on purpose (they name this deployment's account
    and paths), so a partial tree cannot assert unit parity. The private tree - where the installer
    runs - can, and the skip names the tree rather than weakening the check.
    """
    return all((REPO / "systemd" / unit).exists()
               for lane in REGISTRY.load().values()
               for unit in (lane["unit"]["service"], lane["unit"]["timer"]))


FULL_TREE = full_tree()


class TheRegistryValidates(unittest.TestCase):
    """A registry a consumer could not use fails here, before a pass runs with it."""

    def document(self):
        """A minimal valid registry, so a bad field is the only thing under test."""
        return {"lanes": [{
            "name": "sample",
            "chain": ["bin/sample.sh"],
            "sessions": [{"script": "bin/sample-session.sh", "variable": "SAMPLE_TIMEOUT",
                          "seconds": 60, "owner_step": "bin/sample.sh"}],
            "item_argument": None,
            "cadence_seconds": None,
            "dispatcher_driven": True,
            "agent": "sample",
            "install": {"bin/sample.sh": "fleet-filter-sample",
                        "bin/sample-session.sh": "fleet-filter-sample-session"},
            "unit": {"service": "fleet-filter-sample.service",
                     "timer": "fleet-filter-sample.timer",
                     "description": "Sample lane",
                     "timer_description": "Sample timer",
                     "environment": {"HOME": "/home/sample"},
                     "nice": None,
                     "timeout_start_sec": 3660,
                     "schedule": {"OnCalendar": "*-*-* *:00:00"}},
        }]}

    def test_the_shipped_registry_loads_and_keeps_its_order(self):
        """The order is the work order's tie-break, so the file's lane order is the contract."""
        document = REGISTRY.load()
        self.assertEqual(list(document), list(REGISTRY.lanes()))
        self.assertEqual(len(document), 8)

    def test_every_lane_has_the_answers_its_consumers_ask_for(self):
        """All nine accessors answer for every lane, including the lanes with no session or cadence."""
        names = REGISTRY.lanes()
        self.assertEqual(tuple(REGISTRY.chains()), names)
        self.assertEqual(tuple(REGISTRY.session_ceilings()), names)
        self.assertEqual(tuple(REGISTRY.step_sessions()), names)
        self.assertEqual(set(REGISTRY.scheduled()), {"publish-drift", "candidate-intake",
                                                     "cve-triage", "friction", "reconcile",
                                                     "unstick"})
        self.assertEqual(REGISTRY.item_arguments(), {"cve-worker": "--item"})
        self.assertEqual(len(REGISTRY.unit_pairs()), len(names))
        self.assertEqual(len(REGISTRY.dispatch_driven()), len(names))

    def test_the_unstick_cadence_leaves_room_for_every_timer_tick(self):
        """A 15-minute timer must never find the unstick lane not due and skip a sample interval."""
        self.assertLessEqual(int(REGISTRY.scheduled()["unstick"]), 300)

    def test_a_duplicate_lane_name_is_refused(self):
        """Two lanes with one name would silently share a lease and a work-order position."""
        document = self.document()
        document["lanes"].append(dict(document["lanes"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate lane name"):
            REGISTRY.validate(document)

    def test_an_owner_step_that_is_not_in_the_chain_is_refused(self):
        """A session ceiling attached to a step that never runs is a ceiling nobody enforces."""
        document = self.document()
        document["lanes"][0]["sessions"][0]["owner_step"] = "bin/elsewhere.sh"
        with self.assertRaisesRegex(ValueError, "owner_step"):
            REGISTRY.validate(document)

    def test_a_session_script_the_installer_does_not_ship_is_refused(self):
        """A session the installer does not install cannot run on the host the unit starts."""
        document = self.document()
        document["lanes"][0]["install"].pop("bin/sample-session.sh")
        with self.assertRaisesRegex(ValueError, "not in install"):
            REGISTRY.validate(document)


class TheConsumersDeriveIt(unittest.TestCase):
    """Equality today is not enough: the consumers must not carry a second copy at all."""

    CONSUMERS = ("dispatch.py", "loop-units.py", "ops-watch.py", "install-runtime.sh")

    def consumer_text(self, name):
        """One consumer's source text, for the grep test."""
        return (BIN / name).read_text()

    def test_dispatch_tables_equal_the_registry(self):
        """The five tables the dispatcher used to keep are the registry's values, in shape and order."""
        self.assertEqual(DISPATCH.LANES, REGISTRY.chains())
        self.assertEqual(DISPATCH.SESSION_CEILINGS, REGISTRY.session_ceilings())
        self.assertEqual(DISPATCH.STEP_SESSIONS, REGISTRY.step_sessions())
        self.assertEqual(DISPATCH.SCHEDULED, REGISTRY.scheduled())
        self.assertEqual(DISPATCH.ITEM_ARGUMENT, REGISTRY.item_arguments())
        self.assertEqual(DISPATCH.POST_SESSION_ALLOWANCE, REGISTRY.POST_SESSION_ALLOWANCE)
        self.assertEqual(DISPATCH.NO_SESSION_ALLOWANCE, REGISTRY.NO_SESSION_ALLOWANCE)

    def test_the_monitors_and_installer_equal_the_registry(self):
        """The two monitors and the installer answer the same questions with the same values."""
        lane_pairs = REGISTRY.unit_pairs()
        self.assertEqual(LOOP_UNITS.TIMERS[:len(lane_pairs)], lane_pairs)
        self.assertEqual(set(LOOP_UNITS.units()) - set(timer for timer, _ in LOOP_UNITS.INFRA_TIMERS),
                         set(timer for timer, _ in lane_pairs))
        self.assertEqual(OPS_WATCH.DISPATCH_DRIVEN, REGISTRY.dispatch_driven())
        self.assertEqual(OPS_WATCH.FALLBACK_CEILING_SECONDS,
                         max(seconds for lane in REGISTRY.load().values()
                             for session in lane["sessions"] for seconds in [session["seconds"]]))
        if not FULL_TREE:
            self.skipTest("partial export: the installer's unit check needs every lane unit")
        dry_run = subprocess.run(
            ["bash", str(BIN / "install-runtime.sh"), "--dry-run"],
            capture_output=True, text=True, env=dict(os.environ, PYTHON=sys.executable))
        self.assertEqual(0, dry_run.returncode, dry_run.stdout + dry_run.stderr)
        for lane in REGISTRY.load().values():
            self.assertIn("%s -> " % lane["unit"]["service"], dry_run.stdout)

    def test_no_consumer_keeps_a_literal_lane_table(self):
        """The grep that proves the replacement: no lane's script, service or timer is named twice."""
        literals = ("LANES = collections.OrderedDict", "SESSION_CEILINGS = collections.OrderedDict",
                    "STEP_SESSIONS = collections.OrderedDict", "SCHEDULED = collections.OrderedDict",
                    "ITEM_ARGUMENT = {", "DISPATCH_DRIVEN = (")
        for name in self.CONSUMERS:
            text = self.consumer_text(name)
            for literal in literals:
                self.assertNotIn(literal, text, "%s still carries %r" % (name, literal))
        for lane in REGISTRY.load().values():
            script = lane["chain"][0].split()[0]
            tokens = (lane["unit"]["service"], lane["unit"]["timer"],
                      '"%s"' % script, "'%s'" % script)
            for name in self.CONSUMERS:
                text = self.consumer_text(name)
                for token in tokens:
                    self.assertNotIn(token, text, "%s still names %s" % (name, token))


class TheUnitsAndAgentsExist(unittest.TestCase):
    """A lane is addable in three files: the registry entry, the unit pair and the agent definition."""

    def test_every_lane_has_both_units_on_disk(self):
        """A registry lane with no unit is a lane the installer cannot start."""
        if not FULL_TREE:
            self.skipTest("partial export: not every lane unit ships in this tree")
        for lane in REGISTRY.load().values():
            for unit in (lane["unit"]["service"], lane["unit"]["timer"]):
                self.assertTrue((REPO / "systemd" / unit).exists(), unit)

    def test_every_lane_has_an_agent_definition_when_a_roster_is_named(self):
        """The agent file is the third file, and the roster is the one `bin/pi-preflight.sh` resolves.

        The version friction-211 closed asked for `PI_AGENTS_DIR` and nothing else - a variable no unit
        and no env file on this host sets (systemd/fleet-filter-pr-review.service:16-20 sets `HOME`,
        `PATH` and the two `FLEET_FILTER_*` values; `/etc/fleet-filter` holds no `.env` at all), so it
        skipped on the one host that has a roster while the shell two directories away listed 45
        definitions. An empty iteration is not an all-clear, so the skip now stands or falls on the
        condition that means it - the host exposes no roster at all, decided by `REGISTRY.agent_roster`,
        the single Python copy of the rule - and the assertion covers every lane that names an agent.
        A lane that runs no agent answers `agent: null` instead of naming a definition nobody has.
        """
        where, agents = REGISTRY.agent_roster()
        if agents is None:
            self.skipTest("no pi agent roster: no PI_AGENTS, no PI_AGENTS_DIR and no ~/.pi/agent/agents")
        named = [(lane["name"], lane["agent"]) for lane in REGISTRY.load().values() if lane["agent"]]
        self.assertTrue(named, "%s exposes %d agent(s) and no lane names one, so the check is blind"
                      % (where, len(agents)))
        for name, agent in named:
            self.assertIn(agent, agents, "%s names %s, which %s does not define" % (name, agent, where))

    def test_the_roster_rule_is_the_one_bin_pi_preflight_sh_implements(self):
        """The defect was two readings of one rule, so this compares the two texts instead of restating it.

        `bin/pi-preflight.sh` and `bin/lane-registry.py` now hold the same rule in two languages, and
        nothing but this test stops them drifting again: the shell's default is read out of the script,
        expanded by bash against a fixture home, and has to be the directory the module resolves for the
        same environment. The `PI_AGENTS` override is pinned the same way - by the script's own
        `if [ -z "${PI_AGENTS:-}" ]` line and by the tuple the module returns for a pinned roster - so
        removing either half fails here rather than silently shrinking the roster to nothing.
        """
        script = (BIN / "pi-preflight.sh").read_text()
        assignments = re.findall(r"(?m)^PI_AGENTS_DIR=.*$", script)
        self.assertEqual(1, len(assignments),
                         "bin/pi-preflight.sh derives the roster directory in %d places, one is expected"
                         % len(assignments))
        self.assertIn('if [ -z "${PI_AGENTS:-}" ]; then', script,
                      "bin/pi-preflight.sh no longer lets PI_AGENTS override the derived roster")
        home = scratch_dir()
        home_dir = pathlib.Path(home)
        (home_dir / ".pi" / "agent" / "agents").mkdir(parents=True)
        (home_dir / ".pi" / "agent" / "agents" / "alpha.md").write_text("")
        # Run the script's own assignment line instead of restating it: bash expands it with HOME set to
        # the fixture home, and the module has to resolve that same directory from that same environment.
        expanded = subprocess.run(["bash", "-c", "%s\nprintf %%s \"$PI_AGENTS_DIR\"" % assignments[0]],
                                  env={"HOME": home}, capture_output=True, text=True)
        self.assertEqual(0, expanded.returncode, expanded.stderr)
        self.assertEqual("%s/.pi/agent/agents" % home, expanded.stdout)
        self.assertEqual(expanded.stdout, REGISTRY.agent_roster(environ={"HOME": home})[0])
        self.assertEqual({"alpha"}, REGISTRY.agent_roster(environ={"HOME": home})[1])
        self.assertEqual(("PI_AGENTS", {"alpha", "beta"}),
                         REGISTRY.agent_roster(environ={"PI_AGENTS": "alpha beta", "HOME": home}))

    def test_a_lane_without_a_unit_or_agent_fails_the_check(self):
        """The gate the registry buys: add a lane, forget a file, and the contract fails."""
        document = REGISTRY.load()
        document["ghost"] = {
            "name": "ghost", "chain": ["bin/ghost.sh"], "sessions": [],
            "item_argument": None, "cadence_seconds": None, "dispatcher_driven": False,
            "agent": "ghost", "install": {"bin/ghost.sh": "fleet-filter-ghost"},
            "unit": {"service": "fleet-filter-ghost.service", "timer": "fleet-filter-ghost.timer",
                     "description": "Ghost lane", "timer_description": "Ghost timer",
                     "environment": {"HOME": "/home/ghost"}, "nice": None,
                     "timeout_start_sec": 3600, "schedule": {"OnCalendar": "*-*-* *:00:00"}}}
        agents = scratch_dir()
        self.addCleanup(os.rmdir, agents)
        problems = REGISTRY.check(document=document, agents_directory=agents)
        self.assertTrue(any("ghost" in problem and "service" in problem for problem in problems),
                        problems)
        self.assertTrue(any("ghost" in problem and "agent definition" in problem for problem in problems),
                        problems)


class TheGeneratedUnitsMatch(unittest.TestCase):
    """The generated file is the contract, so the comparison is the bytes, not the meaning."""

    def test_emit_units_output_is_byte_identical_to_systemd(self):
        """A hand edit to a generated unit is a registry value that no longer has one authority."""
        if not FULL_TREE:
            self.skipTest("partial export: not every lane unit ships in this tree")
        self.assertEqual(REGISTRY.check(), [])
        for unit, text in REGISTRY.render_units().items():
            self.assertEqual((REPO / "systemd" / unit).read_text(), text, unit)

    def test_timeout_start_sec_covers_every_lanes_chain(self):
        """systemd must not kill a lane inside its own declared ceiling and its post-session work."""
        if not FULL_TREE:
            self.skipTest("partial export: not every lane unit ships in this tree")
        for name, lane in REGISTRY.load().items():
            body = (REPO / "systemd" / lane["unit"]["service"]).read_text()
            found = re.search(r"^TimeoutStartSec=(\d+)$", body, re.M)
            self.assertIsNotNone(found, "%s has no TimeoutStartSec" % name)
            self.assertGreaterEqual(int(found.group(1)), REGISTRY.chain_seconds(name),
                                    "%s: unit timeout is below its chain" % name)
            self.assertGreaterEqual(int(found.group(1)), DISPATCH.chain_timeout(name),
                                    "%s: unit timeout is below the dispatcher's chain" % name)

    def test_the_registry_is_valid_json_in_the_repository(self):
        """The file ships to hosts and to the public export, so it is read as data, not imported."""
        with open(REPO / "config" / "lanes.json") as handle:
            self.assertEqual(json.load(handle), {"lanes": list(REGISTRY.load().values())})

    def test_emit_units_writes_the_same_bytes_back(self):
        """Running emit-units twice is a no-op; a change means the renderer is not deterministic."""
        scratch = pathlib.Path(scratch_dir())
        self.addCleanup(shutil.rmtree, str(scratch), True)
        (scratch / "systemd").mkdir()
        before = {unit: text for unit, text in REGISTRY.render_units().items()}
        REGISTRY.emit_units(repo=str(scratch))
        after = {unit: text for unit, text in REGISTRY.render_units().items()}
        self.assertEqual(before, after)
        for unit, text in before.items():
            self.assertEqual((scratch / "systemd" / unit).read_text(), text)


if __name__ == "__main__":
    unittest.main()
