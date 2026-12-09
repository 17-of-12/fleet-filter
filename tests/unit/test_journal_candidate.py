"""The candidate stream's writers, cut over to bin/journal.py and read back through journal.rows.

Purpose
-------
`bin/journal.py` is the one place a candidate decision is appended and the one place the ledger is read,
and every reader (`bin/loop-state.py` fold, `bin/candidate-intake.sh`, `bin/cve-dispatch.py`) already
goes through it. This suite pins the other half for the four writers that still opened the ledger:

1. `bin/candidate-review.sh` files each verdict through the journal instead of `open(decisions, "a")`;
2. `bin/candidate-intake.sh` files its `review-never-answered` block row the same way - and only once,
   because the block it writes is what stops the next run re-offering the candidate;
3. `bin/loop-state.py` retract appends its retraction through the journal, and the fold still pops the
   verdict it names;
4. `bin/cve-dispatch.py` record - the producer the migration plan did not list, and the one that would
   have gone on writing a file nobody reads after the rename - appends through the journal too.

Each test asserts the same three things, because they are the migration's contract: the row is readable
through `journal.rows` (beside the old file's history, not instead of it), the payload keeps the shape
the readers parse, and the old file is byte-for-byte what it was before the writer ran. The two scripts
are run for real (with their collaborators stubbed), not imported, so the wiring is measured and not
assumed.

The ledger path and the journal are two different things: `FLEET_FILTER_DECISIONS` may move the ledger
anywhere, while the journal always lives in `FLEET_FILTER_STATE`. Every test here sets both, so a writer
that conflated them would write into the scratch state directory and be caught, instead of into the
host's real one.

Scratch trees live under the repository's `tmp/` (never /tmp, which is a quota-limited tmpfs here).
"""

import datetime
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load(name, filename):
    """Import one bin/ script by path: bin/ is not a package and every name carries a hyphen."""
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "bin", filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def scratch():
    """A scratch directory under the repository's tmp/, which this host does not quota."""
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(ROOT, "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(dir=base)


JOURNAL = load("candidate_journal", "journal.py")
CVE_DISPATCH = load("candidate_cve_dispatch", "cve-dispatch.py")
LOOPS = load("candidate_loop_state", "loop-state.py")

# The ledger row a previous review left behind: the old file's history, and what "untouched" is measured
# against. It is a real row of the stream, in the shape the review writes.
OLD = {"id": "CVE-2026-0000", "decision": "reject", "reason": "duplicate", "why": "an earlier review",
       "at": "2026-12-08T07:00:00+00:00", "product": "php", "kev": False, "epss": 0.1}


class CandidateReviewWriterCutover(unittest.TestCase):
    """`bin/candidate-review.sh` --replay: one accepted and one rejected verdict reach the journal."""

    CANDIDATES = {"queue": [{"id": "CVE-2026-0001", "product": "php", "kev": True, "epss": 0.5},
                            {"id": "CVE-2026-0002", "product": "nginx", "kev": False, "epss": 0.2}]}
    VERDICTS = [{"id": "CVE-2026-0001", "decision": "accept", "reason": "",
                 "why": "a request shape exists that the proxy can refuse"},
                {"id": "CVE-2026-0002", "decision": "reject", "reason": "needs-authentication",
                 "why": "the attacker is already logged in"}]

    def setUp(self):
        """A scratch state directory whose ledger already holds one row, and a candidate list."""
        self.tmp = scratch()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.state = os.path.join(self.tmp, "state")
        self.ledger = os.path.join(self.state, "candidate-decisions.jsonl")
        os.makedirs(self.state)
        with open(self.ledger, "w") as handle:
            handle.write(json.dumps(OLD) + "\n")
        self.candidates = os.path.join(self.tmp, "candidates.json")
        with open(self.candidates, "w") as handle:
            json.dump(self.CANDIDATES, handle)
        self.replay = os.path.join(self.tmp, "replay.jsonl")
        with open(self.replay, "w") as handle:
            for verdict in self.VERDICTS:
                handle.write(json.dumps(verdict) + "\n")

    def run_review(self):
        """Run the shipped script in replay mode, against the scratch tree; return the completed run."""
        env = dict(os.environ, FLEET_FILTER_REPO=ROOT, FLEET_FILTER_STATE=self.state,
                   FLEET_FILTER_DECISIONS=self.ledger,
                   FLEET_FILTER_QUEUE=os.path.join(self.state, "workqueue"),
                   FLEET_FILTER_REVIEW_LOG=os.path.join(self.state, "candidate-review"))
        return subprocess.run(["bash", os.path.join(ROOT, "bin", "candidate-review.sh"), self.candidates,
                               "--replay", self.replay],
                              env=env, capture_output=True, text=True, timeout=180)

    def test_a_verdict_reads_back_and_the_old_ledger_is_untouched(self):
        """Both verdicts land in the journal, the old file keeps its history, and the rows keep shape."""
        with open(self.ledger) as handle:
            before = handle.read()
        done = self.run_review()
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)
        rows = JOURNAL.rows("candidate", state=self.state)
        self.assertEqual(3, len(rows), "the review did not file one row per candidate")
        self.assertEqual(OLD, rows[0], "the old ledger's history moved or changed")
        accept, reject = rows[1], rows[2]
        self.assertEqual(("CVE-2026-0001", "accept"), (accept["id"], accept["decision"]))
        self.assertTrue(accept["at"], "the verdict carries no stamp")
        # The fields the ledger always carried, read off the candidate rather than invented here.
        self.assertEqual(("php", True, 0.5), (accept["product"], accept["kev"], accept["epss"]))
        self.assertEqual(("CVE-2026-0002", "needs-authentication"),
                         (reject["id"], reject["reason"]))
        with open(self.ledger) as handle:
            self.assertEqual(before, handle.read(),
                             "the writer still appended to the old candidate ledger")

    def test_an_accept_still_reaches_the_queue_and_a_reject_does_not(self):
        """The cutover moved the ledger write, not the queue handoff the worker depends on."""
        self.assertEqual(0, self.run_review().returncode)
        queue = os.path.join(self.state, "workqueue")
        self.assertTrue(os.path.exists(os.path.join(queue, "CVE-2026-0001.json")),
                        "the accepted candidate never reached the queue")
        self.assertFalse(os.path.exists(os.path.join(queue, "CVE-2026-0002.json")),
                         "a rejected candidate was queued")


class CandidateIntakeWriterCutover(unittest.TestCase):
    """`bin/candidate-intake.sh`: the missing-cap block row is filed once, through the journal."""

    CANDIDATE = {"id": "CVE-2026-0009", "product": "php", "kev": True, "epss": 0.4}

    # The intake calls the funnel by path, so a stub stands in for it and writes the queue the intake
    # would have received. Everything else the script loads (loop-state, journal) is the real module.
    FUNNEL = '''
import json, sys
args = sys.argv[1:]
with open(args[args.index("--json") + 1], "w") as handle:
    json.dump({"queue": [%r]}, handle)
'''

    def build(self):
        """A scratch checkout, state directory and triage run the shipped intake can read."""
        home = scratch()
        self.addCleanup(shutil.rmtree, home, True)
        repo, state = os.path.join(home, "repo"), os.path.join(home, "state")
        os.makedirs(os.path.join(repo, "bin"))
        os.makedirs(os.path.join(state, "triage", "2026-12-08", "raw"))
        for name in ("loop-state.py", "journal.py"):
            shutil.copy(os.path.join(ROOT, "bin", name), os.path.join(repo, "bin", name))
        with open(os.path.join(repo, "bin", "web-candidates.py"), "w") as handle:
            handle.write(self.FUNNEL % (self.CANDIDATE,))
        # The run has to look usable, not be usable: the stub funnel reads nothing.
        for name in ("nvd.json", "kev.json"):
            with open(os.path.join(state, "triage", "2026-12-08", "raw", name), "w") as handle:
                handle.write("{}\n")
        os.makedirs(os.path.join(state, "intake"), exist_ok=True)
        ledger = os.path.join(state, "candidate-decisions.jsonl")
        with open(ledger, "w") as handle:
            handle.write(json.dumps(OLD) + "\n")
            # Three unanswered reviews: the streak that reaches the intake's missing cap.
            for offset in range(3):
                handle.write(json.dumps({"id": self.CANDIDATE["id"], "decision": "missing",
                                         "reason": "", "why": "the review timed out",
                                         "at": "2026-12-0%dT08:00:00+00:00" % (6 + offset)}) + "\n")
        env = dict(os.environ, FLEET_FILTER_REPO=repo, FLEET_FILTER_STATE=state,
                   FLEET_FILTER_DECISIONS=ledger, FLEET_FILTER_TRIAGE=os.path.join(state, "triage"),
                   FLEET_FILTER_INTAKE_WORK=os.path.join(state, "intake"),
                   FLEET_FILTER_INTAKE_LOCK=os.path.join(state, "candidate-intake.lock"),
                   FLEET_FILTER_QUEUE=os.path.join(state, "workqueue"))
        return home, repo, state, ledger, env

    def run_intake(self, env):
        """Run the shipped intake against the scratch tree; the completed run is the measurement."""
        return subprocess.run(["bash", os.path.join(ROOT, "bin", "candidate-intake.sh")], env=env,
                              capture_output=True, text=True, timeout=180)

    def test_the_block_row_reads_back_and_the_old_ledger_is_untouched(self):
        """The cap files one `review-never-answered` reject, and the old file is not where it lands."""
        _home, _repo, state, ledger, env = self.build()
        with open(ledger) as handle:
            before = handle.read()
        done = self.run_intake(env)
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)
        self.assertIn("1 blocked at the missing cap", done.stdout)
        rows = JOURNAL.rows("candidate", state=state)
        self.assertEqual(5, len(rows), "the intake's block row did not reach the journal")
        self.assertEqual(before.splitlines()[0], json.dumps(OLD),
                         "the old ledger's history is not the first row a reader gets")
        blocked = rows[-1]
        self.assertEqual(("CVE-2026-0009", "reject", "review-never-answered"),
                         (blocked["id"], blocked["decision"], blocked["reason"]))
        self.assertEqual("candidate-intake", blocked["by"])
        self.assertEqual(("php", True, 0.4),
                         (blocked["product"], blocked["kev"], blocked["epss"]))
        with open(ledger) as handle:
            self.assertEqual(before, handle.read(),
                             "the writer still appended to the old candidate ledger")

    def test_a_second_run_does_not_file_the_block_again(self):
        """The block row is what stops the next run: read back, it counts as a decision already taken."""
        _home, _repo, state, _ledger, env = self.build()
        self.assertEqual(0, self.run_intake(env).returncode)
        again = self.run_intake(env)
        self.assertEqual(0, again.returncode, again.stdout + again.stderr)
        self.assertIn("0 blocked at the missing cap", again.stdout)
        self.assertEqual(5, len(JOURNAL.rows("candidate", state=state)),
                         "the second run filed the block row again")


class LoopStateRetractCutover(unittest.TestCase):
    """`bin/loop-state.py` retract: a retraction goes to the journal and the fold still honours it."""

    def setUp(self):
        """A scratch state directory whose ledger holds one rejection to retract."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, self.state, True)
        self.ledger = os.path.join(self.state, "candidate-decisions.jsonl")
        with open(self.ledger, "w") as handle:
            handle.write(json.dumps(dict(OLD, id="CVE-2026-0007")) + "\n")
        # The module resolves both of these from its own globals, so the test repoints them and puts
        # them back: a leaked STATE would send the next test's writes into this scratch directory.
        for name, value in (("STATE", self.state), ("RECORDS", os.path.join(self.state, "lifecycle")),
                            ("DECISIONS", self.ledger)):
            original = getattr(LOOPS, name)
            setattr(LOOPS, name, value)
            self.addCleanup(setattr, LOOPS, name, original)

    def test_a_retraction_reads_back_and_pops_the_folded_verdict(self):
        """The retraction is a new row - never an edit - and the fold it feeds drops the verdict."""
        with open(self.ledger) as handle:
            before = handle.read()
        self.assertEqual({"CVE-2026-0007": "reject"},
                         {cve: row["decision"] for cve, row in LOOPS.fold(self.ledger).items()})
        entry = LOOPS.retract("CVE-2026-0007", "the rejection was about another product",
                              decisions_path=self.ledger)
        rows = JOURNAL.rows("candidate", state=self.state)
        self.assertEqual(2, len(rows), "the retraction did not read back beside the old ledger")
        self.assertEqual(dict(OLD, id="CVE-2026-0007"), rows[0])
        self.assertEqual(entry, rows[1])
        self.assertEqual("retracted", rows[1]["decision"])
        self.assertEqual({}, LOOPS.fold(self.ledger),
                         "the retraction did not pop the verdict it names")
        with open(self.ledger) as handle:
            self.assertEqual(before, handle.read(), "the writer still appended to the old ledger")


class CveDispatchWriterCutover(unittest.TestCase):
    """`bin/cve-dispatch.py` record: the estate funnel's accept reaches the journal, not the old file."""

    def setUp(self):
        """A scratch state directory whose ledger holds one row, and the environment it is read in."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, self.state, True)
        self.ledger = os.path.join(self.state, "candidate-decisions.jsonl")
        with open(self.ledger, "w") as handle:
            handle.write(json.dumps(OLD) + "\n")
        # The journal lives in the state root, which this producer reads from the environment while the
        # ledger path comes from its caller: patch both so nothing can reach the host's state directory.
        patcher = mock.patch.dict(os.environ, {"FLEET_FILTER_STATE": self.state,
                                               "FLEET_FILTER_DECISIONS": self.ledger})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_queued_cve_reads_back_and_the_old_ledger_is_untouched(self):
        """The funnel's accept is a journal row in the dispatcher's own shape, and the other path sees it."""
        with open(self.ledger) as handle:
            before = handle.read()
        CVE_DISPATCH.record(self.ledger, "CVE-2026-0005", "queued by cve-dispatch",
                            product="php", epss=0.5, kev=True)
        rows = JOURNAL.rows("candidate", state=self.state)
        self.assertEqual(2, len(rows), "the accept did not read back beside the old ledger")
        self.assertEqual(OLD, rows[0])
        entry = rows[1]
        self.assertEqual(("CVE-2026-0005", "accept", "cve-dispatch"),
                         (entry["id"], entry["decision"], entry["by"]))
        self.assertEqual(("php", True, 0.5), (entry["product"], entry["kev"], entry["epss"]))
        # A stamp in the offset form every other record uses, not a local-zone one.
        self.assertIsNotNone(datetime.datetime.fromisoformat(entry["at"]).tzinfo)
        # The reader the other intake path uses must see it: one writer, one fold.
        self.assertEqual("accept", CVE_DISPATCH.decisions(self.ledger)["CVE-2026-0005"]["decision"])
        with open(self.ledger) as handle:
            self.assertEqual(before, handle.read(),
                             "the writer still appended to the old candidate ledger")


if __name__ == "__main__":
    unittest.main()
