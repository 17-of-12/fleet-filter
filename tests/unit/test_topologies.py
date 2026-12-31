"""The shipped topologies are validated examples, not illustrations.

Three things are checked, and each has already been the failure mode somewhere in this repo:

  * drift - a committed policy that no longer matches what the renderer produces from the current
    signature store. Hand-copied examples go stale the first time a signature is added, and a stale
    example is worse than none because it looks authoritative.
  * impossible combinations - a certificate on a profile that terminates nothing, or a trusted proxy
    on the edge profile. Both parse, and both then behave as something other than what their name
    says.
  * the binary rejecting the file - the renderer's own idea of a valid policy is not evidence. The
    gateway's parser is, so every shipped topology is run through `--show-policy` when the binary is
    available.
"""

import contextlib
import importlib.util
import inspect
import io
import re
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
RENDERER = REPO / "bin" / "render-topology.py"
TOPOLOGIES_DIR = REPO / "deploy" / "topologies"
GATEWAY = Path.home() / ".cache" / "fleet-filter-gateway" / "target" / "release" / "fleet-filter-gateway"

# Both the policy table and the generated detection block record when they were rendered.
VOLATILE = re.compile(r"^(generated_at|source_commit) = |^#\s+generated_at: ")


def load_renderer():
    """Import bin/render-topology.py, whose name is not a valid module identifier."""
    spec = importlib.util.spec_from_file_location("render_topology", RENDERER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The arguments each shipped example was rendered with, read from the renderer itself.
#
# They used to be a dict written here (friction-233), which made this file the only place the shipped
# command lines existed: a re-render meant reading the test or the last re-render's commit message to
# learn what the tool already does. Restating them here would recreate the duplicate the item was about,
# and it would not strengthen anything - every render below is compared against a committed policy, so
# a wrong value in the renderer's table still fails the drift test, it just fails with a better message.
EXAMPLE_INPUTS = load_renderer().EXAMPLE_INPUTS


def without_volatile_fields(text):
    """Strip the lines that change on every render, so drift means something else changed."""
    return "\n".join(line for line in text.splitlines() if not VOLATILE.match(line))


class TopologyTest(unittest.TestCase):
    def setUp(self):
        """Load the renderer once per test and read the shipped files."""
        self.renderer = load_renderer()
        self.shipped = {}
        for name in EXAMPLE_INPUTS:
            path = TOPOLOGIES_DIR / name / "policy.toml"
            self.assertTrue(path.exists(), "missing shipped topology: %s" % path)
            self.shipped[name] = path.read_text()

    def render(self, name):
        """Render a topology with the inputs the shipped example was produced from."""
        inputs = EXAMPLE_INPUTS[name]
        return self.renderer.render_policy(
            name,
            inputs["host"],
            "http://127.0.0.1:8080",
            cert=inputs["cert"],
            key=inputs["key"],
            trusted_proxies=inputs["trusted_proxies"],
            source_commit="test",
        )

    def test_the_spool_directory_is_one_the_unit_may_write(self):
        """A spool under a path the unit cannot write drops detections without an error.

        ProtectSystem=strict plus ReadWritePaths is what makes /usr and /var read-only to the
        process. A rendered policy naming a spool outside the writable path validated, installed and
        reloaded cleanly, and then silently failed to record anything - the failure mode a detector
        can least afford.
        """
        unit = (REPO / "systemd" / "fleet-filter-gateway.service").read_text()
        allowed = [
            line.split("=", 1)[1].strip()
            for line in unit.splitlines()
            if line.startswith("ReadWritePaths=")
        ]
        self.assertTrue(allowed, "the unit must declare ReadWritePaths")
        for name in EXAMPLE_INPUTS:
            text = self.shipped[name]
            spool = [
                line.split('"')[1]
                for line in text.splitlines()
                if line.strip().startswith("dir = ")
            ]
            self.assertTrue(spool, "%s has no [spool] dir" % name)
            for path in spool:
                self.assertTrue(
                    any(path == root or path.startswith(root.rstrip("/") + "/") for root in allowed),
                    "%s spools to %s, outside the unit's %s" % (name, path, allowed),
                )

    def test_every_shipped_topology_matches_a_fresh_render(self):
        """Drift guard: the shipped file must be what the renderer produces today."""
        for name in EXAMPLE_INPUTS:
            with self.subTest(topology=name):
                self.assertEqual(
                    without_volatile_fields(self.shipped[name]),
                    without_volatile_fields(self.render(name)),
                    "deploy/topologies/%s/policy.toml is stale; re-render it" % name,
                )

    def test_the_topology_decides_whether_tls_and_proxy_trust_are_present(self):
        """A profile that claims no TLS must have none, and a balancer profile must trust one.

        This is the check that stops the shipped examples from describing a topology they are not:
        an `alpn = ["h2", "http/1.1"]` on a cleartext listener cannot start, and a TLS block on the
        plaintext profile would silently make it a second `behind-lb-tls`.
        """
        edge = self.shipped["edge-tls"]
        self.assertIn("tls_cert", edge)
        self.assertNotIn("trusted_proxies", edge)
        self.assertIn('alpn = ["h2", "http/1.1"]', edge)

        plain = self.shipped["behind-lb-plain"]
        self.assertNotIn("tls_cert", plain)
        self.assertIn("trusted_proxies", plain)
        # A plaintext listener that advertises h2 is a listener that cannot start; h2 needs TLS here.
        self.assertIn('alpn = ["http/1.1"]', plain)

        reencrypt = self.shipped["behind-lb-tls"]
        self.assertIn("tls_cert", reencrypt)
        self.assertIn("trusted_proxies", reencrypt)
        self.assertIn('alpn = ["h2", "http/1.1"]', reencrypt)

    def test_contradictory_inputs_are_refused(self):
        """A profile whose flags contradict it is refused, not rendered into a misleading file."""
        with self.assertRaises(ValueError):
            self.renderer.render_policy("edge-tls", "h", "http://127.0.0.1:1")
        with self.assertRaises(ValueError):
            self.renderer.render_policy(
                "behind-lb-plain", "h", "http://127.0.0.1:1",
                cert="/x.crt", key="/x.key", trusted_proxies=("10.0.0.0/8",),
            )
        with self.assertRaises(ValueError):
            # The edge profile believing a forwarding header would let a client name itself.
            self.renderer.render_policy(
                "edge-tls", "h", "http://127.0.0.1:1",
                cert="/x.crt", key="/x.key", trusted_proxies=("10.0.0.0/8",),
            )
        with self.assertRaises(ValueError):
            self.renderer.render_policy("behind-lb-plain", "h", "http://127.0.0.1:1")
        with self.assertRaises(ValueError):
            self.renderer.render_policy("no-such-topology", "h", "http://127.0.0.1:1")

    def test_the_gateway_binary_accepts_every_shipped_topology(self):
        """The parser is the authority; skip only when no binary has been built."""
        if not GATEWAY.exists():
            self.skipTest("gateway binary not built")
        for name in EXAMPLE_INPUTS:
            with self.subTest(topology=name):
                result = subprocess.run(
                    [str(GATEWAY), "--policy", str(TOPOLOGIES_DIR / name / "policy.toml"),
                     "--show-policy"],
                    capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("policy version=%s" % name, result.stdout)

    def test_every_topology_carries_the_detection_surface(self):
        """A shipped policy without detection would be a proxy, which is not what this ships."""
        for name in EXAMPLE_INPUTS:
            with self.subTest(topology=name):
                text = self.shipped[name]
                self.assertIn("[detection]", text)
                self.assertIn("prefixes = [", text)
                self.assertIn("body_markers = [", text)


class CLIOutTest(unittest.TestCase):
    """The --out path is the deployment path, and a fresh checkout has no var/deploy.

    friction-21: `bin/render-topology.py --out var/deploy/policy.toml` exited 1 with
    FileNotFoundError on a fresh worktree, because the parent directory was never created -
    unlike render-gateway-detection.py, which has always makedirs the --out parent. Calling
    render_policy() directly (as TopologyTest does) never exercised the write path at all.
    """

    def setUp(self):
        """Load the renderer, so the write-path tests exercise the module the CLI runs."""
        self.renderer = load_renderer()

    def test_out_to_a_missing_directory_creates_the_parent(self):
        """The renderer must create the parent directory it writes into."""
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "var" / "deploy" / "policy.toml"
            rc = self.renderer.main(
                [
                    "--topology", "edge-tls",
                    "--host", "gateway.example.edu",
                    "--cert", "/etc/fleet-filter/tls/gateway.crt",
                    "--key", "/etc/fleet-filter/tls/gateway.key",
                    "--source-commit", "test",
                    "--spool-dir", "/var/lib/fleet-filter-gateway/spool",
                    "--out", str(out),
                ]
            )
            self.assertEqual(rc, 0, "main(--out) must exit 0 when the parent directory is absent")
            self.assertTrue(out.exists(), "--out %s was not written" % out)
            self.assertEqual(
                without_volatile_fields(out.read_text()),
                without_volatile_fields(self.renderer.render_policy(
                    "edge-tls", "gateway.example.edu", "http://127.0.0.1:8080",
                    cert="/etc/fleet-filter/tls/gateway.crt",
                    key="/etc/fleet-filter/tls/gateway.key",
                    trusted_proxies=(),
                    source_commit="test",
                )),
            )

    def test_out_to_an_existing_directory_still_writes(self):
        """The makedirs must not break (or silently skip) the case where the parent exists."""
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "policy.toml"
            out.write_text("stale\n")
            rc = self.renderer.main(
                [
                    "--topology", "edge-tls",
                    "--host", "gateway.example.edu",
                    "--cert", "/etc/fleet-filter/tls/gateway.crt",
                    "--key", "/etc/fleet-filter/tls/gateway.key",
                    "--source-commit", "test",
                    "--out", str(out),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertIn("[detection]", out.read_text())

    def test_out_also_creates_the_spool_directory_the_policy_declares(self):
        """The `[spool] dir` a render writes down is created by that render (friction-254).

        `--out var/deploy/policy.toml --spool-dir var/deploy/spool` used to write the file and nothing
        else. A gateway that cannot create that directory for itself - a read-only mount, another
        owner, `ProtectSystem=strict` - served, detected, and answered every claim with
        `spool=failed`: CVE-2026-149118's session recorded `claims_recorded: 0` with three
        `spool=failed` lines in the gateway.log beside it, because the spool the policy named had
        never been made. Spooling is the only route a gateway's detection has to the store, so the
        render that declares one has to provision it (as `bin/local-stack.sh` already does).
        """
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "var" / "deploy" / "policy.toml"
            spool = Path(tmp) / "var" / "deploy" / "spool"
            argv = [
                "--topology", "edge-tls",
                "--host", "gateway.example.edu",
                "--cert", "/etc/fleet-filter/tls/gateway.crt",
                "--key", "/etc/fleet-filter/tls/gateway.key",
                "--source-commit", "test",
                "--spool-dir", str(spool),
                "--out", str(out),
            ]
            self.assertEqual(self.renderer.main(argv), 0)
            self.assertTrue(spool.is_dir(), "--spool-dir %s was not created" % spool)
            self.assertIn('dir = "%s"' % spool, out.read_text(),
                          "the written policy does not declare the spool directory it created")
            # Re-rendering a deployment must never disturb a queue that is already holding claims.
            queued = spool / "1798683017-127.0.1.7-shape_CVE-2026-149118.json"
            queued.write_text("{}\n")
            self.assertEqual(self.renderer.main(argv), 0)
            self.assertTrue(queued.exists(), "re-rendering removed a queued claim")

    def test_a_relative_spool_dir_resolves_where_the_gateway_would_look(self):
        """`var/deploy/spool` means the checkout's own, the rule `lab-session.py` documents too.

        The documented deploy renders `--spool-dir var/deploy/spool` into `var/deploy/policy.toml` and
        starts the gateway with `WorkingDirectory=$PWD` in that same checkout, so a relative value
        belongs to the repo root rather than to whichever directory the renderer was invoked from - and
        in a worktree, the repo root is the worktree, which is where that run's spool had to appear.
        """
        self.assertEqual(str(self.renderer.spool_path("var/deploy/spool")),
                         str(REPO / "var" / "deploy" / "spool"))
        self.assertEqual(str(self.renderer.spool_path("/var/lib/fleet-filter-gateway/spool")),
                         "/var/lib/fleet-filter-gateway/spool")

    def test_an_unwritable_spool_directory_warns_instead_of_failing_the_render(self):
        """A spool that cannot be created is reported on stderr, and the policy is still written.

        Policies are routinely rendered for a host the caller is not standing on -
        `bin/publish-policies.py` renders one per entry in `config/hosts.yaml`, and this CLI's own
        default, `/var/lib/fleet-filter-gateway/spool`, cannot be created on a machine without the
        gateway installed - so an uncreatable spool is a warning rather than a refused render. Silence
        was the old defect, so the message names the path and the error in one greppable line.
        """
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "policy.toml"
            blocker = Path(tmp) / "spool-is-a-file.json"
            blocker.write_text("not a directory\n")
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors):
                rc = self.renderer.main(
                    [
                        "--topology", "edge-tls",
                        "--host", "gateway.example.edu",
                        "--cert", "/etc/fleet-filter/tls/gateway.crt",
                        "--key", "/etc/fleet-filter/tls/gateway.key",
                        "--source-commit", "test",
                        "--spool-dir", str(blocker),
                        "--out", str(out),
                    ]
                )
            self.assertEqual(rc, 0, "an uncreatable spool must not fail the render: %s"
                             % errors.getvalue())
            self.assertTrue(out.exists(), "the policy was not written when the spool could not be")
            self.assertIn("could not create the declared spool directory", errors.getvalue())
            self.assertIn(str(blocker), errors.getvalue())


class CLIRecordedInputsTest(unittest.TestCase):
    """A render that names only the topology reproduces the shipped example (friction-233).

    The reported failure was `bin/render-topology.py --topology behind-lb-plain --out <path>` exiting 2
    with "needs at least one --trusted-proxy prefix" - and the same for the two TLS profiles, which
    want --cert/--key - while `--list` printed three names with none of their inputs. So a store edit,
    which forces all three re-renders, cost a round of recovering command lines from this file or from
    the last re-render's commit message. The inputs now live in the renderer and every omitted flag
    falls back to them, which makes the printed line and the runnable line one thing: this class runs
    exactly what `--list` prints, so a command that only looks right cannot survive.
    """

    def setUp(self):
        """Load the renderer and read the shipped examples once for the four checks."""
        self.renderer = load_renderer()
        self.shipped = {
            name: (TOPOLOGIES_DIR / name / "policy.toml").read_text()
            for name in EXAMPLE_INPUTS
        }

    def render_via_cli(self, argv, tmp, name):
        """Run `argv` through main() writing under `tmp`, and return what was written."""
        out = Path(tmp) / name / "policy.toml"
        self.assertEqual(self.renderer.main(argv + ["--out", str(out)]), 0,
                         "main(%s) exited non-zero" % " ".join(argv))
        return out.read_text()

    def test_every_topology_has_recorded_inputs(self):
        """The topology table and the inputs table describe the same shapes.

        Adding a fourth topology without recording how its example is rendered is the failure this
        catches; before friction-233 the two tables lived in two files and nothing compared them.
        """
        self.assertEqual(set(EXAMPLE_INPUTS), set(self.renderer.TOPOLOGIES))

    def test_a_bare_render_of_each_topology_reproduces_the_shipped_file(self):
        """The reported command - topology and --out, nothing else - exits 0 and writes that policy."""
        with tempfile.TemporaryDirectory() as tmp:
            for name in EXAMPLE_INPUTS:
                with self.subTest(topology=name):
                    text = self.render_via_cli(["--topology", name], tmp, name)
                    self.assertEqual(without_volatile_fields(text),
                                     without_volatile_fields(self.shipped[name]))

    def test_an_explicit_flag_wins_and_the_rest_still_comes_from_the_record(self):
        """Overriding one input must not lose the others - the shape bin/publish-policies.py renders.

        A host that changes its identity still gets its recorded certificate and trusted proxies, and an
        override that contradicts the topology (a proxy on the edge profile) is still refused, because
        the fallback fills arguments rather than relaxing render_policy()'s checks.
        """
        with tempfile.TemporaryDirectory() as tmp:
            text = self.render_via_cli(
                ["--topology", "behind-lb-tls", "--host", "ff-apache02"], tmp, "behind-lb-tls"
            )
            self.assertIn('version = "behind-lb-tls-ff-apache02"', text)
            self.assertIn('tls_cert = "/etc/fleet-filter/tls/pool.crt"', text)
            self.assertIn('trusted_proxies = ["10.0.0.0/8"]', text)

    def test_list_prints_a_command_for_every_topology_and_that_command_renders_it(self):
        """--list is executable: each printed command, re-pointed at a temp file, produces that file.

        Checking the string alone would let it drift into something plausible but wrong, which is the
        state friction-233 reported - so the captured line is parsed and run instead of eyeballed.
        """
        with tempfile.TemporaryDirectory() as tmp:
            captured = io.StringIO()
            with contextlib.redirect_stdout(captured):
                self.assertEqual(self.renderer.main(["--list"]), 0)
            lines = captured.getvalue().splitlines()
            # The paths it prints are this repo's paths, not literals copied from a document.
            self.assertEqual(str(RENDERER.relative_to(REPO)), self.renderer.CLI_PATH)
            self.assertEqual(str(TOPOLOGIES_DIR.relative_to(REPO)), self.renderer.SHIPPED_DIR)
            for name in EXAMPLE_INPUTS:
                with self.subTest(topology=name):
                    self.assertIn("%-16s %s" % (name, self.renderer.TOPOLOGIES[name]["summary"]), lines)
                    commands = [
                        line.strip() for line in lines
                        if line.strip().startswith("%s --topology %s " % (self.renderer.CLI_PATH, name))
                    ]
                    self.assertEqual(len(commands), 1, "expected one command line for %s" % name)
                    argv = shlex.split(commands[0])
                    self.assertEqual(
                        argv[-2:], ["--out", "%s/%s/policy.toml" % (self.renderer.SHIPPED_DIR, name)],
                        "the printed command does not write the shipped file for %s" % name,
                    )
                    text = self.render_via_cli(argv[1:-2], tmp, name)
                    self.assertEqual(without_volatile_fields(text),
                                     without_volatile_fields(self.shipped[name]))


class CLIDefaultsTest(unittest.TestCase):
    """The values the CLI supplies when an operator omits a flag.

    TopologyTest renders by calling `render_policy()` directly, so it exercises that function's
    defaults; the command deploy/topologies/README.md documents goes through the argument parser, and
    for a while the two sets of defaults were unrelated literals. Friction-139: `--spool-dir` defaulted
    to `/var/lib/fleet-filter/spool` while `render_policy()` - and the three shipped policies,
    `gateway/policies/lab-web01.toml` and `systemd/fleet-filter-gateway.service`'s
    `ReadWritePaths=/var/lib/fleet-filter-gateway` - all said
    `/var/lib/fleet-filter-gateway/spool`. The documented command therefore rendered a policy that
    spooled somewhere the unit cannot write, and the friction-136 re-render (8928d24) only matched the
    shipped files because it passed `--spool-dir` by hand.

    Two checks, because the defect had two halves: the value (the parser must default to what the
    function it calls defaults to) and the path (a render performed through `main()` must reproduce
    the shipped file, not only one performed through `render_policy()`).
    """

    # Flags whose value is passed straight through to render_policy(), so a default exists on both
    # sides and the two must agree. `--trusted-proxy` is excluded on purpose: the CLI accumulates a
    # list from a repeatable flag and the function takes a tuple, so comparing them would assert what
    # argparse's `append` does rather than anything this repo decided. `--host` and `--backend` have
    # no counterpart either, because the function requires them positionally.
    SHARED_DEFAULTS = (
        ("cert", "cert"),
        ("key", "key"),
        ("spool_dir", "spool_dir"),
        ("map_path", "map_path"),
        ("source_commit", "source_commit"),
        ("bind", "bind"),
    )

    def setUp(self):
        """Load the renderer and read the shipped examples once for both checks."""
        self.renderer = load_renderer()
        self.shipped = {
            name: (TOPOLOGIES_DIR / name / "policy.toml").read_text()
            for name in EXAMPLE_INPUTS
        }

    def test_every_default_the_cli_shares_with_render_policy_is_the_same_value(self):
        """Every default the parser ships must be the value render_policy() itself defaults to.

        A flag whose default disagrees with the function it feeds renders a policy that says something
        the CLI never asked for, which is what friction-139 was.
        """
        defaults = vars(self.renderer.build_parser().parse_args([]))
        signature = inspect.signature(self.renderer.render_policy).parameters
        for flag, param in self.SHARED_DEFAULTS:
            with self.subTest(flag="--%s" % flag.replace("_", "-")):
                self.assertIn(param, signature, "render_policy() no longer takes %s" % param)
                self.assertEqual(
                    defaults[flag],
                    signature[param].default,
                    "the CLI's --%s default is %r but render_policy() defaults it to %r"
                    % (flag.replace("_", "-"), defaults[flag], signature[param].default),
                )
        # The value itself, named, so a rename of the constant cannot move it unnoticed: the gateway
        # may only write under the unit's ReadWritePaths (see test_..._unit_may_write above).
        self.assertEqual(
            defaults["spool_dir"],
            "/var/lib/fleet-filter-gateway/spool",
            "the renderer's default spool must be the directory fleet-filter-gateway.service grants",
        )

    def test_the_documented_render_command_reproduces_the_shipped_file(self):
        """Render each example the way the README says to, with no flag the README does not show.

        Passing only the arguments the documented command carries is the point: the friction-136
        re-render passed --spool-dir explicitly, so nothing but this call exercises the defaults an
        operator actually gets.
        """
        with tempfile.TemporaryDirectory() as tmp:
            for name in EXAMPLE_INPUTS:
                inputs = EXAMPLE_INPUTS[name]
                argv = [
                    "--topology", name,
                    "--host", inputs["host"],
                    "--backend", "http://127.0.0.1:8080",
                    "--source-commit", "test",
                ]
                for flag in ("cert", "key"):
                    if inputs[flag]:
                        argv += ["--%s" % flag, inputs[flag]]
                for proxy in inputs["trusted_proxies"]:
                    argv += ["--trusted-proxy", proxy]
                out = Path(tmp) / name / "policy.toml"
                argv += ["--out", str(out)]
                with self.subTest(topology=name):
                    self.assertEqual(
                        self.renderer.main(argv), 0,
                        "the documented command exited non-zero for %s" % name,
                    )
                    self.assertEqual(
                        without_volatile_fields(out.read_text()),
                        without_volatile_fields(self.shipped[name]),
                        "rendering %s with the CLI defaults produced a policy other than the "
                        "shipped one" % name,
                    )


if __name__ == "__main__":
    unittest.main(verbosity=2)
