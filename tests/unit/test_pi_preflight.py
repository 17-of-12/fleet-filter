"""Tests for bin/pi-preflight.sh: the gate that refuses to dispatch on a runtime that cannot run.

Friction-20 is the reason the roster is checked here. The `review` agent declared
`model: deepseek-v4-flash`, a reference pi refuses with "ambiguous across providers ... No matching
provider is authenticated", so spawning the subagent exited with an error and the session silently lost
its second set of eyes. The preflight at the time confirmed that pi, the settings file and the subagent
extension were present and said nothing about whether any agent they expose can actually be started -
so the gate passed on a runtime that could not review anything. The checks below pin the roster half of
that gate, and the last class runs the real roster on a host that has pi installed.
"""

import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PREFLIGHT = os.path.join(ROOT, "bin", "pi-preflight.sh")

# The behaviour of the real binary, in shell, for the two flags the gate uses. pi exits 0 from
# --list-models even when it refuses the reference, so the fixture mirrors that and the gate has to read
# the message rather than the status.
FAKE_PI = """#!/bin/sh
[ "$1" = "--version" ] && { echo 1.5.0; exit 0; }
model=$2
if [ -f "{catalogue}" ] && grep -qx -- "$model" "{catalogue}"; then exit 0; fi
echo "Error: Model \\"$model\\" not found. Use --list-models to see available models." >&2
exit 1
"""

OLD_PI = """#!/bin/sh
echo 1.4.9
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
    below uses the real binary.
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
