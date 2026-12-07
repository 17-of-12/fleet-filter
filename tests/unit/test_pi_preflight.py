"""Tests for bin/pi-preflight.sh: the gate that refuses to dispatch on a runtime that cannot run.

Friction-20 is the reason the roster is checked here. The `review` agent declared
`model: deepseek-v4-flash`, a reference pi refuses with "ambiguous across providers ... No matching
provider is authenticated", so spawning the subagent exited with an error and the session silently lost
its second set of eyes. The preflight at the time confirmed that pi, the settings file and the subagent
extension were present and said nothing about whether any agent they expose can actually be started -
so the gate passed on a runtime that could not review anything. The checks below pin the roster half of
that gate, and the last class runs the real roster on a host that has pi installed.

Friction-51 is the second reason, and it is the reason the fixture below is written the way it is. The
`architect` entry on this host declared `model: Step-3.7-Flash-casper`, a reference casper no longer
serves, and the gate that exists to catch exactly that said nothing: it matched `Error` against only the
first line of pi's stderr, and an installed extension prints a banner line there before pi answers, so
the check read the banner and passed. The fixture now prints what the real binary prints, and
`TestRoster` pins both halves - a refusal found behind another line, and a default roster derived from
the definitions directory so no entry can sit outside the list unchecked.
"""

import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PREFLIGHT = os.path.join(ROOT, "bin", "pi-preflight.sh")

# The behaviour of the real binary, in shell, for the two calls the gate makes. Two shapes matter and both
# were measured against a real `pi` rather than guessed, because the first fixture was closer to a
# favourite than to the binary and hid a broken check (friction-51): pi exits 0 from --list-models even
# when it refuses the reference, so the status never carries the answer; and anything installed under
# ~/.pi/agent/extensions writes to stderr before pi answers - on this host
# `[blackhole-patches] all rules already applied — nothing to write`, printed on every invocation - so a
# refusal is never the first line the gate sees. A fixture answering with `Error:` alone, on an otherwise
# clean stderr and with a non-zero status, is easier to pass than the real thing.
FAKE_PI = """#!/bin/sh
[ "$1" = "--version" ] && { echo 1.5.0; exit 0; }
echo "[blackhole-patches] all rules already applied — nothing to write" >&2
model=$2
if [ -f "{catalogue}" ] && grep -qx -- "$model" "{catalogue}"; then
    echo "provider  model"
    exit 0
fi
echo "Error: Model \\"$model\\" not found. Use --list-models to see available models." >&2
exit 0
"""

OLD_PI = """#!/bin/sh
echo 1.4.9
"""

# Two more shapes of the same binary, both previously unexercised by the suite: a non-zero exit that
# prints no `Error:` line - the only case the script's exit-status fallback exists for - and an exit 0
# that answers with nothing at all, which the gate used to report as a resolved model.
PI_NO_REASON = """#!/bin/sh
[ "$1" = "--version" ] && { echo 1.5.0; exit 0; }
echo "[blackhole-patches] all rules already applied — nothing to write" >&2
echo "provider  model"
exit 3
"""

PI_SILENT = """#!/bin/sh
[ "$1" = "--version" ] && { echo 1.5.0; exit 0; }
exit 0
"""


def write(path, content):
    """Write a fixture file, creating its parent directory; used for settings, extensions and agents."""
    directory = os.path.dirname(path)
    if directory and not os.path.isdir(directory):
        os.makedirs(directory)
    with open(path, "w") as handle:
        handle.write(content)


def agent_definition(name, model, description="Read-only reviewer."):
    """Render agent-definition front matter the way the subagent extension expects to read it."""
    return "---\nname: {}\ndescription: {}\ntools: read, grep, find, ls\nmodel: {}\n---\n\nBody.\n".format(
        name, description, model
    )


def fake_pi(directory, resolvable):
    """Build a stand-in for the pi binary that resolves exactly the models in `resolvable`.

    The gate asks the runtime whether a model reference is usable. A unit test cannot ask the real
    runtime on a host that has no pi, and asking the real one on a host that does would make the fixture
    depend on whatever that host happens to have configured, so the tests use this and the host class
    below uses the real binary. The script answers the way the real one does - banner line on stderr,
    exit 0 either way - so a check that only looks at the first line cannot pass here and fail outside.
    """
    path = os.path.join(directory, "pi")
    catalogue = os.path.join(directory, "pi.models")
    write(catalogue, "\n".join(resolvable) + ("\n" if resolvable else ""))
    write(path, FAKE_PI.replace("{catalogue}", catalogue))
    os.chmod(path, 0o755)
    return path


class PreflightCase(unittest.TestCase):
    """A scratch pi home plus a chosen roster, so the gate is run rather than quoted."""

    def setUp(self):
        """Create an empty pi home; each test fills in the settings, the extension and the roster."""
        self.home = tempfile.mkdtemp(prefix="fleet-filter-preflight-")
        self.addCleanup(shutil.rmtree, self.home, True)
        write(os.path.join(self.home, ".pi", "agent", "settings.json"), '{"defaultProvider": "halogen"}\n')
        write(os.path.join(self.home, ".pi", "agent", "extensions", "subagent", "index.ts"), "// extension\n")

    def preflight(self, agents, pi=None):
        """Run the gate against this home with `agents` as the roster; return (exit, stdout, stderr)."""
        env = {"PATH": "/usr/bin:/bin", "HOME": self.home, "FLEET_FILTER_REPO": ROOT}
        env["PI_BIN"] = pi if pi is not None else fake_pi(os.path.join(self.home, "bin"), [])
        if agents is not None:
            env["PI_AGENTS"] = " ".join(agents)
        completed = subprocess.run(["bash", PREFLIGHT], env=env, capture_output=True, text=True, timeout=120, cwd=ROOT)
        return completed.returncode, completed.stdout, completed.stderr

    def roster(self, **definitions):
        """Write roster definitions into the scratch home, keyed by agent name: roster(review=...)."""
        for name, content in definitions.items():
            write(os.path.join(self.home, ".pi", "agent", "agents", name + ".md"), content)


class TestRoster(PreflightCase):
    """Every name on the roster has to be an agent pi can actually start."""

    def test_resolvable_roster_passes_and_names_each_model(self):
        """A roster whose definitions all resolve passes, and reports what each agent resolves to."""
        self.roster(
            **{
                "qwen-reviewer": agent_definition("qwen-reviewer", "melchior/Qwen3.6-27B-melchior"),
                "review": agent_definition("review", "alibaba-token/deepseek-v4.1-flash"),
            }
        )
        code, out, err = self.preflight(
            ["qwen-reviewer", "review"],
            pi=fake_pi(
                os.path.join(self.home, "bin"),
                ["melchior/Qwen3.6-27B-melchior", "alibaba-token/deepseek-v4.1-flash"],
            ),
        )
        self.assertEqual(code, 0, err)
        self.assertIn("agent qwen-reviewer -> melchior/Qwen3.6-27B-melchior", out)
        self.assertIn("agent review -> alibaba-token/deepseek-v4.1-flash", out)

    def test_unresolvable_model_fails_the_gate_and_names_the_agent(self):
        """friction-20: `review` declared a model no provider serves; the gate has to fail, not nod."""
        self.roster(
            **{
                "qwen-reviewer": agent_definition("qwen-reviewer", "melchior/Qwen3.6-27B-melchior"),
                "review": agent_definition("review", "deepseek-v4-flash"),
            }
        )
        code, out, err = self.preflight(
            ["qwen-reviewer", "review"],
            pi=fake_pi(os.path.join(self.home, "bin"), ["melchior/Qwen3.6-27B-melchior"]),
        )
        self.assertEqual(code, 1, out + err)
        self.assertIn("agent review:", err)
        self.assertIn("deepseek-v4-flash", err)
        self.assertIn("not found", err)
        # The healthy entry is still reported, so the output says what is usable and what is not.
        self.assertIn("agent qwen-reviewer -> melchior/Qwen3.6-27B-melchior", out)

    def test_missing_definition_fails_the_gate(self):
        """A roster name with no definition file is a dispatch that cannot happen, said as such."""
        code, out, err = self.preflight(["qwen-reviewer", "review"])
        self.assertEqual(code, 1, out + err)
        self.assertIn("agent qwen-reviewer: no readable agent definition at", err)
        self.assertIn("agent review: no readable agent definition at", err)

    def test_missing_model_field_fails_the_gate(self):
        """An agent with no `model:` has nothing to start with, which the extension reports by silence."""
        self.roster(**{"review": "---\nname: review\ndescription: Reviewer.\ntools: read\n---\n\nBody.\n"})
        code, out, err = self.preflight(["review"])
        self.assertEqual(code, 1, out + err)
        self.assertIn("declares no model", err)

    def test_name_field_has_to_match_the_file(self):
        """The tool looks agents up by the front-matter `name`, so a mismatch hides the roster entry."""
        self.roster(**{"review": agent_definition("code-review", "melchior/Qwen3.6-27B-melchior")})
        code, out, err = self.preflight(["review"])
        self.assertEqual(code, 1, out + err)
        self.assertIn("declares name 'code-review'", err)

    def test_missing_description_fails_the_gate(self):
        """The extension skips a definition with no description, so the agent does not exist at all."""
        self.roster(**{"review": "---\nname: review\ntools: read\nmodel: melchior/Qwen3.6-27B-melchior\n---\n"})
        code, out, err = self.preflight(["review"])
        self.assertEqual(code, 1, out + err)
        self.assertIn("declares no description", err)

    def test_a_refusal_behind_another_stderr_line_is_still_the_reported_reason(self):
        """friction-51: pi prints an extension banner before the refusal, and the gate read one line."""
        self.roster(**{"architect": agent_definition("architect", "Step-3.7-Flash-casper")})
        code, out, err = self.preflight(["architect"], pi=fake_pi(os.path.join(self.home, "bin"), []))
        self.assertEqual(code, 1, out + err)
        # The refusal itself is the report, not the line printed in front of it,
        # and not the file the roster name resolves to.
        self.assertIn("agent architect: model 'Step-3.7-Flash-casper'", err)
        self.assertIn('Error: Model "Step-3.7-Flash-casper" not found', err)
        self.assertNotIn("blackhole-patches", out + err)

    def test_the_default_roster_is_the_definitions_directory(self):
        """friction-51: a hand-listed roster left `architect` unchecked, so the default is now what exists."""
        # The three names the old default hard-coded, plus a fourth no list could account for: without
        # it, a script that merely looks derived (the same three names back in a default) still passes.
        self.roster(
            **{
                "qwen-reviewer": agent_definition("qwen-reviewer", "melchior/Qwen3.6-27B-melchior"),
                "review": agent_definition("review", "alibaba-token/deepseek-v4.1-flash"),
                "architect": agent_definition("architect", "casper/Qwen3.6-35B-A3B-casper"),
                "scribe": agent_definition("scribe", "kasparov/gpt-oss-20b"),
            }
        )
        code, out, err = self.preflight(
            None,
            pi=fake_pi(
                os.path.join(self.home, "bin"),
                [
                    "melchior/Qwen3.6-27B-melchior",
                    "alibaba-token/deepseek-v4.1-flash",
                    "casper/Qwen3.6-35B-A3B-casper",
                    "kasparov/gpt-oss-20b",
                ],
            ),
        )
        self.assertEqual(code, 0, out + err)
        for line in (
            "agent qwen-reviewer -> melchior/Qwen3.6-27B-melchior",
            "agent review -> alibaba-token/deepseek-v4.1-flash",
            "agent architect -> casper/Qwen3.6-35B-A3B-casper",
            "agent scribe -> kasparov/gpt-oss-20b",
        ):
            self.assertIn(line, out)

    def test_a_missing_definitions_directory_fails_the_gate(self):
        """The other half of friction-51: no directory at all, named as such rather than passed over."""
        code, out, err = self.preflight(None, pi=fake_pi(os.path.join(self.home, "bin"), []))
        self.assertEqual(code, 1, out + err)
        self.assertIn("no agent definitions at", err)
        self.assertIn("set PI_AGENTS or PI_AGENTS_DIR", err)

    def test_a_nonzero_exit_that_names_no_reason_fails_the_gate(self):
        """The exit-status fallback: pi fails without an `Error:` line, and the status is the report."""
        pi = os.path.join(self.home, "bin", "pi-no-reason")
        write(pi, PI_NO_REASON)
        os.chmod(pi, 0o755)
        self.roster(**{"architect": agent_definition("architect", "casper/Qwen3.6-35B-A3B-casper")})
        code, out, err = self.preflight(["architect"], pi=pi)
        self.assertEqual(code, 1, out + err)
        self.assertIn("agent architect: model 'casper/Qwen3.6-35B-A3B-casper'", err)
        self.assertIn("pi exited 3 without naming a reason", err)
        # The quoted line is pi's own answer, not the extension banner printed in front of it.
        self.assertIn("provider  model", err)
        self.assertNotIn("blackhole-patches", err)

    def test_an_empty_answer_with_exit_zero_fails_the_gate(self):
        """An exit 0 that prints nothing is not a resolved model; the check now says so."""
        pi = os.path.join(self.home, "bin", "pi-silent")
        write(pi, PI_SILENT)
        os.chmod(pi, 0o755)
        self.roster(**{"architect": agent_definition("architect", "casper/Qwen3.6-35B-A3B-casper")})
        code, out, err = self.preflight(["architect"], pi=pi)
        self.assertEqual(code, 1, out + err)
        self.assertIn("agent architect: model 'casper/Qwen3.6-35B-A3B-casper': pi answered nothing", err)

    def test_an_empty_definitions_directory_fails_the_gate(self):
        """A derived roster that resolves to nothing is a runtime with no agents, not an empty checklist."""
        os.makedirs(os.path.join(self.home, ".pi", "agent", "agents"))
        code, out, err = self.preflight(None, pi=fake_pi(os.path.join(self.home, "bin"), []))
        self.assertEqual(code, 1, out + err)
        self.assertIn("holds no agent definitions", err)

    def test_roster_is_overridable(self):
        """A deployment that spawns other agents names them; the default is this project's reviewers."""
        self.roster(**{"arbiter": agent_definition("arbiter", "halogen/halogen-qwen3.8-flash-next")})
        code, out, err = self.preflight(
            ["arbiter"], pi=fake_pi(os.path.join(self.home, "bin"), ["halogen/halogen-qwen3.8-flash-next"])
        )
        self.assertEqual(code, 0, err)
        self.assertIn("agent arbiter -> halogen/halogen-qwen3.8-flash-next", out)


class TestRuntime(PreflightCase):
    """The rest of the gate, checked while the roster check is added: nothing here may pass by nodding."""

    def test_missing_pi_fails_and_says_so(self):
        """Without the interpreter there is nothing to dispatch, and the run has to exit non-zero."""
        code, out, err = self.preflight([], pi=os.path.join(self.home, "nonexistent-pi"))
        self.assertEqual(code, 1, out + err)
        self.assertIn("pi is not executable", err)

    def test_settings_without_a_provider_fail(self):
        """A settings file with no defaultProvider means the session uses whatever is compiled in."""
        write(os.path.join(self.home, ".pi", "agent", "settings.json"), "{}\n")
        code, out, err = self.preflight([])
        self.assertEqual(code, 1, out + err)
        self.assertIn("names no defaultProvider", err)

    def test_missing_extension_fails(self):
        """A release cannot be reviewed without the subagent extension; the check is an existence test."""
        os.remove(os.path.join(self.home, ".pi", "agent", "extensions", "subagent", "index.ts"))
        code, out, err = self.preflight([])
        self.assertEqual(code, 1, out + err)
        self.assertIn("subagent extension is not installed", err)

    def test_older_pi_than_pinned_fails(self):
        """The runtime is pinned at 1.5.0; an older one fails the gate rather than surprising a session."""
        stale = os.path.join(self.home, "pi-old")
        write(stale, OLD_PI)
        os.chmod(stale, 0o755)
        code, out, err = self.preflight([], pi=stale)
        self.assertEqual(code, 1, out + err)
        self.assertIn("older than the required 1.5.0", err)


# PI_AGENTS is the documented escape hatch; honouring it here keeps a deployment that pins its own
# roster from being failed by whatever else happens to live in this host's agents directory.
@unittest.skipIf(os.environ.get("PI_AGENTS"), "PI_AGENTS pins a roster, so this host's directory is not it")
@unittest.skipUnless(shutil.which("pi"), "no pi on this host; the real roster is checked where it exists")
class TestHostRoster(unittest.TestCase):
    """The assertion that would have caught friction-20: this host's roster, resolved by this host's pi."""

    def test_the_default_roster_resolves_against_the_installed_pi(self):
        """Run the gate the way a worker does, on the real ~/.pi, with no fixtures in the way."""
        env = {k: v for k, v in os.environ.items() if not k.startswith(("PI_", "FLEET_FILTER_"))}
        env["FLEET_FILTER_REPO"] = ROOT
        completed = subprocess.run(
            ["bash", PREFLIGHT], env=env, capture_output=True, text=True, timeout=180, cwd=ROOT
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("agent review", completed.stdout)
        self.assertIn("agent qwen-reviewer", completed.stdout)


if __name__ == "__main__":
    unittest.main()
