"""One definition of a work item, and a worker that refuses one it cannot use.

The defect these cases pin, reproduced on the live host: bin/publish-if-drift.sh requeued a CVE by
printf-ing five hand-rolled fields (`id, cve, reason, source, queued_at`), bin/cve-worker.sh read
`item['definition_of_done']` with an unguarded `python3 -c` inside a command substitution, and the
result was a prompt printed with that paragraph missing and exit status 0 - a spent session that did
nothing, once per queue tick. Four producers spelled four different items; there is now one
(bin/queue-item.py), and the worker, the drain and this file all ask it.

What is asserted here: a drift-shaped requeue is accepted by the worker; the old hand-rolled shape is
refused non-zero with the field named; the drain parks a malformed item instead of spending a session
on it; and no producer carries its own copy of the schema.
"""

import importlib.util
import datetime
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
QUEUE_ITEM = REPO / "bin" / "queue-item.py"
WORKER = REPO / "bin" / "cve-worker.sh"
DRAIN = REPO / "bin" / "cve-worker-drain.sh"

# Every script that writes a file into the CVE work queue. cve-worker.sh reads them and
# bin/friction-dispatch.py writes the *friction* queue, which is a different item read by a different
# worker, so neither belongs here.
PRODUCERS = ("cve-dispatch.py", "cve-backlog.py", "candidate-review.sh", "close-published-releases.py")

# What bin/publish-if-drift.sh wrote before this change, byte for byte.
DRIFT_REQUEUE = ('{"id": "%s", "cve": "%s", "reason": "re-cut after stale release #84", '
                 '"source": "drift", "queued_at": "2026-12-06T03:10:39Z"}')
CVE = "CVE-2026-139934"


def load_queue_item():
    """bin/queue-item.py as a module: bin/ is not a package and the file name carries a hyphen."""
    spec = importlib.util.spec_from_file_location("queue_item", QUEUE_ITEM)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_script(name):
    """Any bin/*.py as a module, by path, the same way the tests above load theirs."""
    spec = importlib.util.spec_from_file_location(name.replace("-", "_").replace(".py", ""),
                                                  REPO / "bin" / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read(name):
    """One file from bin/, as text, for the assertions about what a script spells."""
    return (REPO / "bin" / name).read_text()


class Scratch(unittest.TestCase):
    """A scratch queue and state directory, and the three subprocess entry points used throughout."""

    def setUp(self):
        """Create the scratch tree and load the schema module."""
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.queue = self.tmp / "workqueue"
        self.queue.mkdir()
        self.state = self.tmp / "state"
        self.state.mkdir()
        self.schema = load_queue_item()

    def env(self, **extra):
        """The environment a control-node script needs, pointed at the scratch tree."""
        values = {
            "PATH": "/usr/bin:/bin:/usr/local/bin",
            "FLEET_FILTER_REPO": str(REPO),
            "FLEET_FILTER_QUEUE": str(self.queue),
            "FLEET_FILTER_STATE": str(self.state),
            "FLEET_FILTER_DECISIONS": str(self.tmp / "decisions.jsonl"),
            "CVE_WORKER_LOG_DIR": str(self.tmp / "worker-logs"),
            # Worktrees are run state. Without this the drain deletes the real tmp/worktrees/<CVE>,
            # which is exactly what happened when this test first ran against the removal fix.
            "FLEET_FILTER_WORKTREES": str(self.tmp / "worktrees"),
        }
        values.update(extra)
        return values

    def queue_item(self, *argv, **extra):
        """Run bin/queue-item.py with the scratch queue and return the completed process."""
        return subprocess.run([sys.executable, str(QUEUE_ITEM)] + list(argv),
                              capture_output=True, text=True, env=self.env(**extra), timeout=120)

    def worker(self, *argv):
        """Run bin/cve-worker.sh and return the completed process."""
        return subprocess.run(["bash", str(WORKER)] + list(argv),
                              capture_output=True, text=True, env=self.env(), timeout=120)

    def drain(self):
        """Run one pass of bin/cve-worker-drain.sh and return the completed process."""
        return subprocess.run(["bash", str(DRAIN)], capture_output=True, text=True,
                              env=self.env(), timeout=120)

    def write_drift_requeue(self, name=CVE):
        """Write the item the old drift producer wrote, for the refusal cases."""
        path = self.queue / (name + ".json")
        path.write_text((DRIFT_REQUEUE % (name, name)) + "\n")
        return path

    def build_drift_item(self, reason="re-cut after stale release #84"):
        """Build a drift-shaped item through the CLI, the way publish-if-drift.sh now does."""
        result = self.queue_item("--cve", CVE, "--source", "drift", "--reason", reason)
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        return self.queue / (CVE + ".json")


class ADriftRequeueIsUsable(Scratch):
    """The shape that broke the worker most recently: a CVE returned to the queue by the drift lane."""

    def test_a_drift_requeue_is_an_item_the_worker_accepts(self):
        """The producer writes it, the consumer validates it: the handoff is the whole contract."""
        path = self.build_drift_item()
        item = json.loads(path.read_text())
        self.assertEqual(item["cve"], CVE)
        self.assertEqual(item["source"], "drift")
        self.assertEqual(item["reason"], "re-cut after stale release #84")
        self.assertEqual(path.name, CVE + ".json")
        self.assertEqual(set(self.schema.FIELDS) - set(item), set(),
                         "the item is missing a field every item is supposed to carry")

        accepted = self.worker("--item", str(path), "--validate")
        self.assertEqual(accepted.returncode, 0, msg=accepted.stderr)
        self.assertIn(CVE, accepted.stdout)

    def test_the_prompt_takes_the_sentence_from_the_validated_field(self):
        """The bug's symptom was a prompt paragraph that silently vanished; it comes from --field now.

        The old prompt ran `python3 -c "...['definition_of_done']"` inside the heredoc, so a missing
        field left the paragraph empty and a dead session behind. The worker asks the schema for the
        field before it builds anything, so the prompt has the sentence or no prompt is built.
        """
        path = self.build_drift_item()
        read_back = self.queue_item("--item", str(path), "--field", "definition_of_done")
        self.assertEqual(read_back.returncode, 0, msg=read_back.stderr)
        self.assertEqual(read_back.stdout.strip(), self.schema.DEFAULT_DONE)
        worker = read("cve-worker.sh")
        self.assertIn("${DEFINITION_OF_DONE}", worker)
        self.assertNotIn("['definition_of_done']\"", worker)

    def test_a_valid_item_still_reaches_the_dry_run(self):
        """The gate must pass a usable item, or it would only ever be seen refusing."""
        path = self.build_drift_item()
        dry = self.worker("--item", str(path), "--dry-run")
        self.assertEqual(dry.returncode, 0, msg=dry.stderr)
        self.assertIn("Work one security item end to end", dry.stdout)
        self.assertIn("Definition of done", read("cve-worker.sh"))

    def test_an_earlier_queue_stamp_survives_a_rewrite(self):
        """Repairing a live item must not jump the queue: the stamp is the item's place in line."""
        path = self.build_drift_item()
        before = json.loads(path.read_text())
        again = self.queue_item("--cve", CVE, "--source", "drift",
                                "--reason", before["reason"],
                                "--queued-at", before["queued_at"])
        self.assertEqual(again.returncode, 0, msg=again.stderr)
        self.assertEqual(json.loads(path.read_text())["queued_at"], before["queued_at"])


class AMalformedItemIsRefused(Scratch):
    """The failing part of the old contract: a partial prompt and exit status 0."""

    def test_the_worker_refuses_an_item_with_no_definition_of_done(self):
        """Exit non-zero, name the missing field, and do not print a session prompt at all."""
        path = self.write_drift_requeue()
        result = self.worker("--item", str(path), "--dry-run")
        self.assertNotEqual(result.returncode, 0,
                            "the worker accepted the item that cost a live session: %s" % result.stdout)
        self.assertIn("definition_of_done", result.stderr)
        self.assertNotIn("Work one security item end to end", result.stdout,
                         "a partial prompt was printed for an item the worker cannot use")

    def test_validate_is_the_mode_a_gate_calls(self):
        """`--validate` answers the same question without building a prompt or a worktree."""
        path = self.write_drift_requeue()
        result = self.worker("--item", str(path), "--validate")
        self.assertEqual(result.returncode, 1)
        self.assertIn("definition_of_done", result.stderr)

    def test_the_validator_names_every_missing_field_at_once(self):
        """One run has to tell an operator everything that is wrong, not the first thing."""
        path = self.write_drift_requeue()
        result = self.queue_item("--validate", str(path))
        self.assertEqual(result.returncode, 1)
        self.assertIn("definition_of_done", result.stderr)
        self.assertIn("schema", result.stderr)

    def test_a_valid_item_passes_the_same_validator(self):
        """The gate is only useful if it can pass: the control for the two cases above."""
        path = self.build_drift_item()
        self.assertEqual(self.queue_item("--validate", str(path)).returncode, 0)

    def test_the_writer_refuses_an_item_the_reader_would_refuse(self):
        """build_item and write_item are the producer's end of the same gate."""
        with self.assertRaises(ValueError):
            self.schema.build_item("", "drift")
        with self.assertRaises(ValueError):
            self.schema.build_item(CVE, "not-a-source")
        item = self.schema.build_item(CVE, "drift")
        with self.assertRaises(ValueError):
            self.schema.write_item(str(self.queue / "CVE-2026-00002.json"), item)

    def test_unreadable_or_truncated_json_is_a_finding_not_a_traceback(self):
        """A drain can read the file while it is being written, so half an item must be reportable."""
        path = self.queue / (CVE + ".json")
        path.write_text('{"cve": "%s", "definition_of_done": ' % CVE)
        problems = self.schema.check_path(str(path))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("could not be read", problems[0])


class TheCveIdIsAIdAndNotAPath(Scratch):
    """Q4-04: the CVE id is validated as `CVE-YYYY-NNNNN` at every boundary it crosses.

    The id becomes the item's filename, the worker's worktree path (`tmp/worktrees/<cve>`) and its
    branch (`cve/<cve>`), so a malformed id is a traversal waiting to happen. The rule is one regex
    in bin/queue-item.py: every producer builds through it (`build_item` -> `validate_item`) and
    every consumer reads through it, so the worker and the drain cannot be handed an id the schema
    would refuse.
    """

    def test_a_malformed_id_is_refused_by_the_builder(self):
        """The producer fails at the moment it tries to queue nonsense, not two hours later."""
        for bad in ("CVE-1", "cve-2026-123456", "CVE-2026-123", "CVE-20261-23456",
                    "../../etc/passwd", "CVE-2026-123456\n", "CVE-2026-", "CVE--123456",
                    "CVE-2026-123456/../../x"):
            with self.subTest(cve=bad):
                with self.assertRaises(ValueError):
                    self.schema.build_item(bad, "dispatch")

    def test_the_validator_names_the_malformed_id(self):
        """One rule, read the same way by the builder, the writer, the CLI and every consumer."""
        item = self.schema.build_item(CVE, "dispatch")
        item["cve"] = "CVE-2026-123"
        problems = self.schema.validate_item(item)
        self.assertTrue(any("not a CVE id" in p for p in problems), problems)
        # Four digits or more: a seven-digit sequence is still a CVE id, and the shape must not
        # refuse it.
        item["cve"] = "CVE-2026-1234567"
        self.assertEqual(self.schema.validate_item(item), [])

    def test_the_cli_refuses_to_build_an_item_for_a_malformed_id(self):
        """The traversal-shaped id exits 2 with the reason and writes no file."""
        result = self.queue_item("--cve", "../../etc/passwd", "--source", "dispatch")
        self.assertEqual(result.returncode, 2)
        self.assertIn("not a CVE id", result.stderr)
        self.assertEqual(list(self.queue.iterdir()), [], "a malformed id wrote an item file")

    def test_an_item_file_with_a_malformed_id_is_refused_by_every_reader(self):
        """--validate and --field cve - the worker's own read - answer with the same refusal."""
        path = self.queue / "malformed.json"
        item = self.schema.build_item(CVE, "dispatch")
        item["cve"] = "CVE-2026-123"
        path.write_text(json.dumps(item))
        result = self.queue_item("--validate", str(path))
        self.assertEqual(result.returncode, 1)
        self.assertIn("not a CVE id", result.stderr)
        result = self.queue_item("--item", str(path), "--field", "cve")
        self.assertEqual(result.returncode, 1)
        self.assertIn("not a CVE id", result.stderr)

    def test_the_worker_refuses_an_item_whose_id_is_not_an_id(self):
        """The worker asks the validator before it builds a worktree or a branch from the id."""
        path = self.queue / "malformed-worker.json"
        item = self.schema.build_item(CVE, "dispatch")
        item["cve"] = "../../etc/passwd"
        path.write_text(json.dumps(item))
        result = self.worker("--item", str(path), "--validate")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not a CVE id", result.stderr)
        self.assertFalse((self.tmp / "worktrees").exists() and
                         any(".." in name for name in os.listdir(str(self.tmp / "worktrees"))),
                         "a malformed id reached the worktree path")


class TheDrainParksWhatItCannotWork(Scratch):
    """Parking beats retrying: a malformed item never repairs itself, and a session costs a budget unit."""

    def test_a_malformed_item_is_parked_without_a_session_or_an_attempt(self):
        """The drain finds the missing field, parks the item with the reason, and fails loudly."""
        self.write_drift_requeue()
        # An accept in the decision ledger, so the run reaches the item gate instead of stopping at
        # the verdict check - this is the live host's situation, where the review accepted the CVE.
        (self.tmp / "decisions.jsonl").write_text(
            json.dumps({"id": CVE, "decision": "accept", "reason": "", "why": "review accepted"}) + "\n")
        result = self.drain()
        self.assertEqual(result.returncode, 1, msg=result.stdout + result.stderr)
        self.assertFalse((self.queue / (CVE + ".json")).exists(), "the malformed item was left queued")
        parked = self.queue / "blocked" / (CVE + ".json")
        self.assertTrue(parked.exists(), "the item was neither queued nor parked")
        reason = (self.queue / "blocked" / (CVE + ".reason")).read_text()
        self.assertIn("definition_of_done", reason)
        self.assertIn("queue-item.py", reason)
        self.assertFalse((self.queue / (CVE + ".attempts")).exists(),
                         "an attempt was counted for a session that never started")
        self.assertNotIn("worker session spawned", json.dumps(result.stderr + result.stdout))


class TheDrainBlocksAMissingVerdictWithoutRejecting(Scratch):
    """`missing` is not a decision: the drain blocks the item and says why, and records nothing.

    A reject is a review's no, and the lifecycle says rejected. A missing fold means no path
    reviewed the CVE yet, and recording rejected for it would burn the state before a review
    ever happened - the only way out of rejected is a session retracting a decision that was
    never made.
    """

    def test_missing_blocks_the_item_but_records_no_rejection(self):
        """The item parks in blocked/ with the reason, and the lifecycle record stays untouched."""
        path = self.build_drift_item()
        result = self.drain()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(path.exists(), "the item was left queued for a session")
        parked = self.queue / "blocked" / (CVE + ".json")
        self.assertTrue(parked.exists(), "the item was neither queued nor parked")
        reason = (self.queue / "blocked" / (CVE + ".reason")).read_text()
        self.assertIn("missing", reason, "the reason does not say the ledger is undecided")
        self.assertIn("missing", result.stderr)
        record = self.state / "lifecycle" / (CVE + ".json")
        if record.exists():
            self.assertNotEqual(json.loads(record.read_text()).get("state"), "rejected",
                                "missing was recorded as a rejection")

    def test_a_reject_still_records_rejected(self):
        """The reject half of the same branch keeps its contract: the lifecycle says rejected."""
        self.build_drift_item()
        (self.tmp / "decisions.jsonl").write_text(
            json.dumps({"id": CVE, "decision": "reject", "reason": "not-http",
                        "why": "the proxy does not parse it"}) + "\n")
        result = self.drain()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((self.queue / "blocked" / (CVE + ".json")).exists())
        record = self.state / "lifecycle" / (CVE + ".json")
        self.assertTrue(record.exists(), "a reject is a decision and must be recorded")
        self.assertEqual(json.loads(record.read_text()).get("state"), "rejected")


class TheDrainRefusesAnUnreadableBudget(Scratch):
    """Exit 2 from the budget check is "cannot look", not "the day is spent".

    The old block collapsed the two into the spent branch and exited 0 either way, and the spend
    beside it was swallowed by `|| true`: a corrupt counter bought a full day of sessions against
    a number nobody had measured, and a failed spend ran the session unbudgeted.
    """

    def day(self):
        """Today's UTC date, as bin/budget.py names the counter file."""
        return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")

    def test_an_unreadable_counter_fails_loudly_and_starts_no_session(self):
        """Check exit 2 is not the check's exit 1: the run refuses, and the reason says why."""
        self.build_drift_item()
        # An accept, so the run reaches the budget check instead of stopping at the verdict gate.
        (self.tmp / "decisions.jsonl").write_text(
            json.dumps({"id": CVE, "decision": "accept", "reason": "", "why": "review accepted"}) + "\n")
        counter = self.state / "budget" / (self.day() + "-worker.json")
        counter.parent.mkdir(parents=True, exist_ok=True)
        counter.write_text("not json at all\n")
        result = self.drain()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("budget", result.stderr.lower())
        self.assertIn("could not be read", result.stderr)
        self.assertTrue((self.queue / (CVE + ".json")).exists(),
                        "the item was retired without a budget decision")
        self.assertFalse((self.queue / "blocked" / (CVE + ".json")).exists())

    def test_the_spent_day_still_exits_zero(self):
        """The other half of the contract: exit 1 is the honest no, said quietly and once."""
        self.build_drift_item()
        (self.tmp / "decisions.jsonl").write_text(
            json.dumps({"id": CVE, "decision": "accept", "reason": "", "why": "review accepted"}) + "\n")
        counter = self.state / "budget" / (self.day() + "-worker.json")
        counter.parent.mkdir(parents=True, exist_ok=True)
        counter.write_text(json.dumps({"spent": 0, "ceiling": 12}))
        env = self.env(FLEET_FILTER_SESSION_BUDGET="0")
        result = subprocess.run(["bash", str(DRAIN)], capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("budget is spent", result.stderr)
        self.assertTrue((self.queue / (CVE + ".json")).exists(), "a spent day leaves the item queued")

    def test_a_failed_spend_refuses_the_session(self):
        """The old `|| true` ran the session unbudgeted; a spend that fails must not do that."""
        drain = read("cve-worker-drain.sh")
        spend = drain.index("--kind worker --spend")
        self.assertNotIn("|| true", drain[spend:spend + 120],
                         "a failed spend is swallowed and the session runs unbudgeted")
        self.assertIn("refusing to run unbudgeted", drain)


class TheSchemaHasOneDefinition(Scratch):
    """Four producers used to spell four items. One of them cost a session; this stops the fifth."""

    def test_every_producer_goes_through_the_builder(self):
        """Each producer names bin/queue-item.py, so a new field cannot arrive in one of them only."""
        for name in PRODUCERS:
            text = read(name)
            self.assertIn("queue-item", text, "%s does not use the one work-item definition" % name)
        for name in ("cve-dispatch.py", "cve-backlog.py", "candidate-review.sh"):
            self.assertIn("build_item", read(name), "%s does not build through build_item()" % name)

    def test_no_producer_still_spells_the_item_itself(self):
        """The definition-of-done field outside bin/queue-item.py is a second schema, whatever it calls it."""
        for name in PRODUCERS:
            self.assertNotIn("definition_of_done", read(name),
                             "%s still spells the item instead of using bin/queue-item.py" % name)

    def test_the_python_producers_emit_items_the_validator_accepts(self):
        """Behavioural, not textual: the two importable producers are run and their item is checked."""
        dispatch = load_script("cve-dispatch.py")
        backlog = load_script("cve-backlog.py")
        dispatched = dispatch.work_item(
            {"id": CVE, "product": "proxy", "kev": True, "epss": 0.9,
             "matched_via": "cpe", "description": "an advisory summary"}, ["https://example.test/poc"],
            "/var/lib/fleet-filter/triage/2026-12-06")
        promoted = backlog.work_item({"cve": CVE, "kev": False, "first_seen": "2026-11-01"},
                                     "/var/lib/fleet-filter/triage/2026-12-06", ["nvd"], in_kev=False)
        for label, item in (("dispatch", dispatched), ("backlog", promoted)):
            self.assertEqual(self.schema.validate_item(item), [], label)
            self.assertEqual(item["definition_of_done"], self.schema.DEFAULT_DONE, label)

    def test_the_worker_reads_only_fields_the_schema_declares(self):
        """A worker reading an undeclared field is how the missing one went unnoticed."""
        fields = re.findall(r"--field (\w+)", read("cve-worker.sh"))
        self.assertIn("definition_of_done", fields)
        for field in fields:
            self.assertIn(field, self.schema.FIELDS,
                          "the worker reads %r, which the schema does not define" % field)


if __name__ == "__main__":
    unittest.main()
