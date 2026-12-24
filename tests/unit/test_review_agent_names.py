"""Every subagent the tooling tells a session to spawn has to be named, and the name has to exist.

Friction-203. `skills/exploit-signature-pipeline.md:168` and `bin/pr-review-worker.sh:258` both wrote
stage 2 as "Spawn a SECOND subagent" with no agent named, while `bin/cve-worker.sh:185` and
`bin/release-cve.sh:246` name `fleet-filter-reviewer` for the same role. The review lane runs
unattended, so a blank is not a style gap: the session dispatched `general-purpose`, the harness
answered `Unknown agent`, and the fix cost a dispatch plus a round trip listing the agent set to
learn the one name the skill printed seven lines above. This is friction-96's class one file over -
the procedure and the runtime live in separate files and nothing compared them - and it is
friction-20's class on the other side, where a roster name the runtime could not serve cost a session
its reviewer. Four checks, all here so a failure names the line:

  1. every line in the skill or in a `bin/` prompt that tells a session to spawn a subagent names one;
  2. the skill's stage 2 and `bin/pr-review-worker.sh`'s STAGE 2 name the *same* agent - the rule
     friction-96 set for verdict commands, applied to agent names, because they are one procedure
     written twice and two answers is one too many;
  3. every agent they name is a definition this host's runtime exposes (friction-20's half);
  4. the two files are still readable as instructions, so a rename cannot turn the check into nothing.

What counts as naming an agent: it is written in backticks (`` `fleet-filter-reviewer` ``), in
parentheses (`(fleet-filter-reviewer)`), or as the bare word straight after "spawn". "a", "the",
"second" and "subagent" are not names - which is exactly why the pre-fix line names nothing. A
script's instructions are the prompt text it hands a session, not its `#` comments: a comment
describes the runtime (`bin/release-cve.sh:236`, "a shell process cannot spawn a subagent") instead
of asking for one, so comments are skipped and prompt prose is not.
"""

import importlib.util
import pathlib
import re
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
SKILL = REPO / "skills" / "exploit-signature-pipeline.md"
REVIEW_WORKER = REPO / "bin" / "pr-review-worker.sh"


def registry_module():
    """bin/lane-registry.py, loaded by path: bin/ is not a package and every file name carries a hyphen."""
    spec = importlib.util.spec_from_file_location(
        "lane_registry_review_agent_names", REPO / "bin" / "lane-registry.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LANE_REGISTRY = registry_module()

# A backticked or parenthesised token. A plain word in prose is not a name, so "Spawn a second
# subagent" yields no candidate while "Spawn a `fleet-filter-reviewer` subagent" yields one.
QUOTED = re.compile(r"`(?P<backtick>[A-Za-z0-9_.][A-Za-z0-9_.-]*)`|\(\s*(?P<paren>[A-Za-z0-9_.][A-Za-z0-9_.-]*)\s*\)")
# The same instruction written bare: "Spawn fleet-filter-reviewer with the packet directory".
BARE = re.compile(r"^\s*spawn\s+(?:a\s+|an\s+|the\s+)?(?P<name>[A-Za-z0-9_.-]+)", re.IGNORECASE)
BARE_STOPWORDS = {"a", "an", "the", "second", "another", "separate", "new", "it", "itself", "subagent"}

SPAWNED = re.compile(r"\bspawn(?:s|ing|ed)?\b", re.IGNORECASE)
SUBAGENT = re.compile(r"\bsubagents?\b", re.IGNORECASE)

# The two heading syntaxes the repo uses for the same roles, and where stage 2's text lives under each:
# the skill puts the instruction in the paragraph after the heading, the worker puts it on the next line.
SKILL_STAGE2 = re.compile(r"^\*\*2\. Verifier")
WORKER_STAGE2 = re.compile(r"^STAGE 2 - verifier")


def names_on_spawn_line(line):
    """The agent names one spawn instruction gives: quoted names, else a bare name after "spawn"."""
    names = [m.group("backtick") or m.group("paren") for m in QUOTED.finditer(line)]
    if names:
        return names
    bare = BARE.match(line)
    if bare and bare.group("name").lower() not in BARE_STOPWORDS:
        return [bare.group("name")]
    return []


def spawn_lines_in(lines):
    """`(line_number, line)` for the lines of `lines` that ask a session for a subagent.

    `#` comments are skipped - a comment describes the runtime, a prompt asks for work - and so is any
    line that mentions spawning without asking for a subagent.
    """
    return [(number + 1, line) for number, line in enumerate(lines)
            if not line.strip().startswith("#")
            and SPAWNED.search(line) and SUBAGENT.search(line)]


def spawn_lines(path):
    """`(line_number, line)` for every spawn instruction in `path`."""
    return spawn_lines_in(path.read_text().splitlines())


def all_sources():
    """The skill plus every shell script under bin/ - everything that hands a session instructions."""
    paths = list(sorted((REPO / "skills").glob("*.md"))) + list(sorted((REPO / "bin").glob("*.sh")))
    return [path for path in paths if path.is_file()]


def paragraph(path, heading):
    """The block under the first line matching `heading`: the heading line plus its unwrapped lines.

    Read the way the shell reads a heredoc and the way markdown reads a paragraph - a block runs to the
    first blank line - so a name written on a wrapped continuation line still counts as given.
    """
    lines = path.read_text().splitlines()
    start = next((i for i, line in enumerate(lines) if heading.match(line)), None)
    if start is None:
        return None
    block = [lines[start]]
    for following in lines[start + 1:]:
        if not following.strip():
            break
        block.append(following)
    return "\n".join(block)


def names_in(block):
    """Every agent named by the spawn instructions inside a block of text, without duplicates."""
    found = []
    for _, line in spawn_lines_in(block.split("\n")):
        for name in names_on_spawn_line(line):
            if name not in found:
                found.append(name)
    return found


def roster_names():
    """The agents this host's runtime exposes, or None when the host names no roster at all.

    This used to be a second copy of the rule, written for friction-203 because the copy in
    `tests/unit/test_lane_registry.py:206` read `PI_AGENTS_DIR` and nothing else and skipped on this host
    (friction-211, and the cost that report recorded: "the new test had to reimplement the roster
    discovery instead of reusing that check"). It is now the same call the registry test makes -
    `bin/lane-registry.py`'s `agent_roster`, the one Python expression of `bin/pi-preflight.sh`'s rule -
    so the two checks cannot answer differently about what this host exposes. A tree with no reachable
    roster still returns None, and `NamedAgentsExist` skips the half only the runtime can answer.
    """
    return LANE_REGISTRY.agent_roster()[1]


class SpawnedAgentsAreNamed(unittest.TestCase):
    """An instruction to spawn a subagent that names none is a dispatch the session has to guess at."""

    def test_every_spawn_instruction_names_an_agent(self):
        """friction-203: stage 2 said "spawn a second subagent", so the session guessed and lost a dispatch."""
        unnamed = []
        for path in all_sources():
            for number, line in spawn_lines(path):
                if not names_on_spawn_line(line):
                    unnamed.append("%s:%d  %s" % (path.relative_to(REPO), number, line.strip()))
        self.assertEqual(unnamed, [], "these lines tell a session to spawn a subagent and name no agent:\n"
                                     + "\n".join(unnamed))

    def test_the_files_the_check_reads_are_the_files_it_was_written_for(self):
        """A check that stopped matching its sources passes by going blind (friction-96's own failure mode)."""
        for path in (SKILL, REVIEW_WORKER):
            self.assertTrue(path.is_file(), "%s is gone" % path)
            self.assertTrue(spawn_lines(path), "%s no longer tells a session to spawn anything" % path)
        self.assertIsNotNone(paragraph(SKILL, SKILL_STAGE2),
                             "skills/exploit-signature-pipeline.md no longer documents a stage 2 to check")
        self.assertIsNotNone(paragraph(REVIEW_WORKER, WORKER_STAGE2),
                             "bin/pr-review-worker.sh no longer documents a STAGE 2 to check")


class TheTwoCopiesAgree(unittest.TestCase):
    """The skill and the review worker's prompt are one procedure written twice (friction-96's rule)."""

    def test_stage_two_names_the_same_agent_in_both_files(self):
        """Stage 2 cannot be served by two different agents depending on which copy the session read."""
        given = {"skills/exploit-signature-pipeline.md": names_in(must_read(SKILL, SKILL_STAGE2)),
                 "bin/pr-review-worker.sh": names_in(must_read(REVIEW_WORKER, WORKER_STAGE2))}
        for label, names in sorted(given.items()):
            self.assertTrue(names, "%s stage 2 routes work to a subagent and names no agent" % label)
        self.assertEqual(given["skills/exploit-signature-pipeline.md"], given["bin/pr-review-worker.sh"],
                         "stage 2 names %s in the skill and %s in bin/pr-review-worker.sh"
                         % (given["skills/exploit-signature-pipeline.md"], given["bin/pr-review-worker.sh"]))


def must_read(path, heading):
    """The stage block under `heading` in `path`, with the failure wording this check needs."""
    block = paragraph(path, heading)
    if block is None:
        raise AssertionError("%s no longer documents the stage this check exists to police" % path)
    return block


class NamedAgentsExist(unittest.TestCase):
    """The other half of friction-203, and of friction-20: a name the runtime does not have is not an agent."""

    def test_every_agent_the_tooling_names_is_on_the_roster(self):
        """Every agent named in a spawn instruction has a definition the subagent extension can serve."""
        roster = roster_names()
        if roster is None:
            self.skipTest("no PI_AGENTS, no PI_AGENTS_DIR and no ~/.pi/agent/agents: this host names no roster")
        for path in all_sources():
            for number, line in spawn_lines(path):
                for name in names_on_spawn_line(line):
                    self.assertIn(name, roster, "%s:%d names %s, which this host's roster does not define"
                                  % (path.relative_to(REPO), number, name))


if __name__ == "__main__":
    unittest.main()
