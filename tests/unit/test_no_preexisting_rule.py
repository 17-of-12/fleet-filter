"""The owner rule that no issue is pre-existing, and the prompts that carry it to every session.

The friction this pins: the tooling and prompts used to leave work for "a person" - a human who does not
exist in this loop. The project defends at machine speed against AI attackers; the operator's latency is
human and cannot be in the path. Every lane session that reads a prompt must be told that what it sees is
its own to fix, and SKILL.md records the directive for a session that reads the skill instead.
"""

import pathlib
import re
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]

RULE = "There is no such thing as a pre-existing issue"

PROMPT_SCRIPTS = ("bin/cve-worker.sh", "bin/friction-worker.sh", "bin/friction-review.sh",
                  "bin/candidate-review.sh", "bin/pr-review-worker.sh")


class NoPreexistingIssueRule(unittest.TestCase):
    """What every session is told about who fixes what it finds."""

    def test_every_lane_prompt_states_the_rule(self):
        """A session only knows what its prompt says; the prompt has to say nobody is stepping in."""
        for rel in PROMPT_SCRIPTS:
            text = re.sub(r"\s+", " ", (REPO / rel).read_text())
            self.assertIn(RULE.lower(), text.lower(),
                          "%s does not state the no-pre-existing rule" % rel)
            self.assertIn("no human", text, "%s does not say there is no human to bail it out" % rel)

    @unittest.skipUnless((REPO / "SKILL.md").exists(),
                         "SKILL.md stays private, so its text cannot be read in the published tree "
                         "(the same exclusion bin/export-public.py records for it, friction-217); the "
                         "private tree still runs the assertion")
    def test_the_skill_records_the_owner_directive(self):
        """A session that reads the skill gets the same rule, with its date and why."""
        text = re.sub(r"\s+", " ", (REPO / "SKILL.md").read_text())
        self.assertIn("No pre-existing issues (owner directive, 2026-12-23)", text)
        self.assertIn(RULE, text)
        self.assertIn("machine speed", text)

    def test_the_digest_heading_names_the_session_not_a_person(self):
        """The page an operator reads must not say work is waiting on a person who is not coming."""
        digest = (REPO / "bin" / "digest.py").read_text()
        self.assertIn("## Needs a session", digest)
        self.assertNotIn("Needs a person", digest)

    def test_no_tool_still_tells_a_session_to_wait_for_a_person(self):
        """The state and refusal messages name a session as the actor that re-opens work."""
        for rel, forbidden in (("bin/dispatch.py", "only a person unsticks it"),
                               ("bin/cve-worker-drain.sh", "a person has to requeue it"),
                               ("bin/recut-pr.py", "a person has to resolve it"),
                               ("bin/loop-state.py", "a person has to unstick it"),
                               ("bin/cve-dispatch.py", "a person has to unstick it")):
            self.assertNotIn(forbidden, (REPO / rel).read_text(), rel)


if __name__ == "__main__":
    unittest.main()
