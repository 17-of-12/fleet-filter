"""The friction channel: per-obstacle records, one fold, and a decision that does not erase history.

The research report this programme produced measured an end-of-session friction instruction at 34 of 73
short dispatches and 0 of 1 long ones. This ledger exists because this loop is the long regime: the
report has to happen where the obstacle is, not where the session ends.
"""

import importlib.util
import os
import shutil
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load():
    """Import bin/friction.py, whose name is not a module identifier only by convention."""
    spec = importlib.util.spec_from_file_location("friction", os.path.join(ROOT, "bin", "friction.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_digest():
    """Import bin/digest.py the same way, so the digest sections can be called, not quoted."""
    spec = importlib.util.spec_from_file_location("digest", os.path.join(ROOT, "bin", "digest.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FRICTION = load()
DIGEST = load_digest()


class Recording(unittest.TestCase):
    """What gets written, and what a torn line costs."""

    def setUp(self):
        """A scratch state directory."""
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        """Remove the scratch tree."""
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_an_item_records_where_and_kind(self):
        """A report without a location cannot be turned into a change on disk."""
        record = FRICTION.add("worker", "the reload command exits 0 doing nothing", "gate",
                              "bin/gateway-reload.sh:41", "CVE-1", self.tmp)
        self.assertEqual((record["id"], record["kind"], record["lane"]), (1, "gate", "worker"))
        self.assertEqual(record["where"], "bin/gateway-reload.sh:41")

    def test_ids_are_unique_across_lanes(self):
        """Two lanes write to one ledger; a repeated id would let one decision answer both."""
        FRICTION.add("worker", "first", "tool", "", "", self.tmp)
        second = FRICTION.add("review", "second", "doc", "", "", self.tmp)
        self.assertEqual(second["id"], 2)

    def test_a_torn_line_does_not_lose_the_rest(self):
        """The ledger is appended by two processes; one bad line must not blind the digest."""
        path = FRICTION.ledger_path(self.tmp)
        os.makedirs(self.tmp, exist_ok=True)
        with open(path, "w") as handle:
            handle.write('{"id": 1, "what": "kept"}\n')
            handle.write('{"id": 2, "what": "torn"\n')
        items = FRICTION.open_items(FRICTION.read(path))
        self.assertEqual([i["id"] for i in items], [1])

    def test_a_refusal_is_recorded_rather_than_deleted(self):
        """A rejection is a judgement about the environment, and the next session should see it."""
        FRICTION.add("worker", "unclear instruction", "prompt", "", "", self.tmp)
        FRICTION.decide(1, "reject", "the instruction was clear; the agent misread it", self.tmp)
        self.assertEqual(FRICTION.open_items(FRICTION.read(FRICTION.ledger_path(self.tmp))), [])
        folded = FRICTION.fold(FRICTION.read(FRICTION.ledger_path(self.tmp)))
        self.assertEqual(folded[1]["decision"], "reject")

    def test_a_decision_can_be_revisited(self):
        """Last record wins, so a person can change their mind without rewriting history."""
        FRICTION.add("worker", "slow reload", "host", "", "", self.tmp)
        FRICTION.decide(1, "reject", "not worth a change", self.tmp)
        FRICTION.decide(1, "accept", "reproduced twice; worth a timer", self.tmp)
        folded = FRICTION.fold(FRICTION.read(FRICTION.ledger_path(self.tmp)))
        self.assertEqual(folded[1]["decision"], "accept")

    def test_an_empty_report_is_refused(self):
        """A blank line would record compliance without saying what went wrong."""
        with self.assertRaises(SystemExit):
            FRICTION.add("worker", "   ", "tool", "", "", self.tmp)


class Wiring(unittest.TestCase):
    """The channel is only a channel if the lanes write to it and the digest reads it."""

    def test_both_session_prompts_ask_for_a_report_where_it_happens(self):
        """The measured failure mode was saving the report for the end of a long session."""
        for name in ("cve-worker.sh", "pr-review-worker.sh"):
            with open(os.path.join(ROOT, "bin", name)) as handle:
                text = handle.read()
            self.assertIn("bin/friction.py add", text, name)
            self.assertNotIn("## Friction\n\nAt the end", text, name)

    def test_the_digest_shows_items_awaiting_a_decision(self):
        """An unread channel teaches the next session that reporting is theatre.

        Reading digest.py for the word "section_friction" proves only that the word is in the file: the
        section raised on a ledger with a non-integer id while the string check still passed. So the
        ledger is seeded and the section is actually called, then its lines are asserted on.
        """
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        with open(os.path.join(ROOT, "bin", "digest.py")) as handle:
            text = handle.read()
        self.assertIn("section_friction", text)
        self.assertIn("friction.jsonl", text)

        old_state = DIGEST.STATE
        self.addCleanup(setattr, DIGEST, "STATE", old_state)
        DIGEST.STATE = tmp
        self.assertEqual(DIGEST.section_friction(), ["- none recorded"])
        FRICTION.add("review", "the packet script exits 0 and writes nothing", "gate",
                     "bin/review-packet.sh:1", "CVE-1", tmp)
        lines = DIGEST.section_friction()
        self.assertIn("- 1 awaiting adjudication", lines)
        self.assertIn("- **#1 (gate)** the packet script exits 0 and writes nothing"
                      " \u2014 bin/review-packet.sh:1", lines)


if __name__ == "__main__":
    unittest.main()
