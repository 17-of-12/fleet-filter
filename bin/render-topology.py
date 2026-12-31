#!/usr/bin/env python3
"""Render a complete gateway policy for one deployment topology.

Why a renderer rather than three hand-maintained example files: the `[detection]` table is
generated from the signature store, and a hand-copied example goes stale the first time a
signature is added. Shipping examples that no longer match the store is worse than shipping none,
because they look authoritative. Here the topologies own the topology-specific decisions and the
store owns the detection surface, so a re-render is the only way to produce one.

The topologies are the shapes this component is actually deployed in, and each one changes what
the gateway can see:

  edge-tls         The gateway is the TLS endpoint. It sees the client address directly, and it
                   sees HTTP/2 when the client negotiates it.
  behind-lb-plain  A load balancer terminates TLS and speaks plaintext HTTP/1.1 to the pool. The
                   gateway must trust the balancer's forwarding header or every client collapses
                   into one source. It never sees HTTP/2, so protocol shapes cannot fire.
  behind-lb-tls    A load balancer terminates the client's TLS and re-encrypts to the pool. The
                   gateway terminates that second connection: it keeps the client address from the
                   forwarding header and still sees HTTP/2.

Every topology carries the detection surface, the spool and the quarantine map, so a rendered policy
is runnable rather than illustrative. Values that must change per site are arguments, and the
rendered file names the topology in a header so an operator reading the installed policy knows which
shape it describes.
"""

import argparse
import importlib.util
import sys
import datetime
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RENDERER = REPO / "bin" / "render-gateway-detection.py"
STORE = REPO / "controller" / "signatures" / "signatures.yaml"

# The spool every shipped policy names, stated once.
#
# Why this value and not the shorter one: systemd/fleet-filter-gateway.service runs the gateway with
# ProtectSystem=strict and ReadWritePaths=/var/lib/fleet-filter-gateway, so a spool anywhere else is
# a spool the running process cannot create - it serves, it detects, it logs `spool=failed` and the
# claim is gone. Friction-139: this value existed as two separate literals. render_policy()'s default
# said /var/lib/fleet-filter-gateway/spool, the CLI's --spool-dir default said
# /var/lib/fleet-filter/spool, and every artefact on the host side (the three shipped topologies,
# gateway/policies/lab-web01.toml, the unit's ReadWritePaths) agreed with the function. So the
# render command deploy/topologies/README.md documents produced a policy the drift test rejected and
# the unit could not spool to, and the friction-136 re-render (8928d24) had to pass --spool-dir
# explicitly to get the shipped value. The call in that item was to move the minority value rather
# than re-provision the gateway's writable path: one constant, read by both the function signature
# and the parser, so there is no second literal left to drift. What would change it: a host that
# genuinely spools elsewhere - then the site passes --spool-dir, which is what the flag is for.
DEFAULT_SPOOL_DIR = "/var/lib/fleet-filter-gateway/spool"

# The topologies as data. Each entry states the facts the rest of the file depends on, so the
# invariants in tests/unit/test_topologies.py are assertions about this table rather than about three
# files that could each drift in a different direction.
TOPOLOGIES = {
    "edge-tls": {
        "summary": "gateway terminates TLS; it is the edge",
        "tls": True,
        "trusted_proxies": False,
        "alpn": ["h2", "http/1.1"],
        "bind": "0.0.0.0:443",
        "consequences": [
            "the peer address is the client address; no forwarding header is believed",
            "HTTP/2 is visible, so protocol shapes can fire",
            "the gateway holds the certificate and owns its renewal",
            "the private key lives on this host, which makes it secret-bearing",
        ],
    },
    "behind-lb-plain": {
        "summary": "load balancer terminates TLS and speaks plaintext HTTP/1.1 to the pool",
        "tls": False,
        "trusted_proxies": True,
        "alpn": ["http/1.1"],
        "bind": "0.0.0.0:8080",
        "consequences": [
            "the forwarding header from a configured proxy is believed; every other peer is itself",
            "HTTP/2 is not visible here - it ended at the balancer, so protocol shapes cannot fire",
            "no certificate on this host; the balancer owns renewal",
            "the balancer-to-pool segment is cleartext and must be on a trusted network",
        ],
    },
    "behind-lb-tls": {
        "summary": "load balancer terminates the client's TLS and re-encrypts to the pool",
        "tls": True,
        "trusted_proxies": True,
        "alpn": ["h2", "http/1.1"],
        "bind": "0.0.0.0:8443",
        "consequences": [
            "the forwarding header from a configured proxy is believed; every other peer is itself",
            "HTTP/2 is visible when the balancer negotiates it to the pool, so protocol shapes apply",
            "this host holds a certificate too - usually an internal one - and renews it",
            "two TLS legs means two places a certificate can expire",
        ],
    },
}


# Where the shipped examples live, and what the tool is called, both repo-relative, so a command the
# renderer prints is written the way the docs and the re-render commits write it.
CLI_PATH = "bin/render-topology.py"
SHIPPED_DIR = "deploy/topologies"

# The arguments each shipped example was rendered with.
#
# Friction-233: this record used to live in tests/unit/test_topologies.py, and before that only in the
# message of whichever commit re-rendered the examples last. The tool that renders the examples was the
# one thing that did not know how they are rendered: `--topology behind-lb-plain` with no other flags
# exited 2 asking for --trusted-proxy, the TLS profiles exited 2 asking for --cert/--key, and `--list`
# printed three names without one input attached - so every store edit, which forces all three
# re-renders, cost a round of recovering a command line from the test file or the git log.
#
# The call: the renderer owns the inputs of the *shipped examples* and an omitted flag means "use the
# recorded value". A real host still passes its own --host/--cert/--key/--trusted-proxy - that is how
# bin/publish-policies.py renders from config/hosts.yaml - and an explicit flag always beats the
# record. Nothing here softens render_policy()'s rules: it still refuses a certificate on a profile
# that terminates nothing and a proxy on the edge profile, so a fallback can only ever hand back a
# value that topology accepts. What would change it: a fourth shipped example - add it here and to
# TOPOLOGIES, and test_every_topology_has_recorded_inputs is what makes the omission visible.
EXAMPLE_INPUTS = {
    "edge-tls": {
        "host": "gateway.example.edu",
        "backend": "http://127.0.0.1:8080",
        "cert": "/etc/fleet-filter/tls/gateway.crt",
        "key": "/etc/fleet-filter/tls/gateway.key",
        "trusted_proxies": (),
    },
    "behind-lb-plain": {
        "host": "origin.example.edu",
        "backend": "http://127.0.0.1:8080",
        "cert": None,
        "key": None,
        "trusted_proxies": ("10.0.0.0/8", "10.30.0.0/16"),
    },
    "behind-lb-tls": {
        "host": "origin.example.edu",
        "backend": "http://127.0.0.1:8080",
        "cert": "/etc/fleet-filter/tls/pool.crt",
        "key": "/etc/fleet-filter/tls/pool.key",
        "trusted_proxies": ("10.0.0.0/8",),
    },
}


def example_argv(topology_name):
    """The recorded inputs for one shipped example, as the argument list that reproduces it.

    The single place the shipped command lines are written down; `--list` prints them and
    tests/unit/test_topologies.py runs them, so the line an operator copies is the line that was checked.
    `--source-commit` is deliberately absent from every form of it: it names the tree being rendered
    from, so it differs at each render and cannot be recorded here.
    """
    if topology_name not in EXAMPLE_INPUTS:
        raise ValueError("no recorded inputs for topology %r; choose one of %s"
                         % (topology_name, ", ".join(sorted(EXAMPLE_INPUTS))))
    example = EXAMPLE_INPUTS[topology_name]
    argv = ["--topology", topology_name, "--host", example["host"], "--backend", example["backend"]]
    for flag in ("cert", "key"):
        if example[flag]:
            argv += ["--%s" % flag, example[flag]]
    for prefix in example["trusted_proxies"]:
        argv += ["--trusted-proxy", prefix]
    return argv


def example_command(topology_name, out=None):
    """One line of shell: the command that re-renders `topology_name`'s shipped example."""
    return " ".join([CLI_PATH] + example_argv(topology_name)
                    + ["--out", out or "%s/%s/policy.toml" % (SHIPPED_DIR, topology_name)])


def spool_path(spool_dir):
    """Absolute path of the spool directory a rendered policy names, for any spelling of it.

    A relative `--spool-dir` (the deploy procedure's `--spool-dir var/deploy/spool`) is written the
    way the gateway will read it. A relative `[spool] dir` resolves against the gateway's working
    directory, and `lab/apps/geoserver.md` documents starting that gateway with
    `WorkingDirectory=$PWD` inside the checkout, so the checkout root is the answer - the same rule
    `bin/lab-session.py::resolve_state()` applies to the same value, and the reason both scripts pick
    the repo root over cwd is stated there: a script invoked by absolute path from elsewhere still
    has to name the spool the policy means. An absolute value is returned unchanged, because that is
    what the systemd unit's `ReadWritePaths` spelling is and there is nothing to resolve.
    """
    candidate = Path(spool_dir)
    return candidate if candidate.is_absolute() else REPO / candidate


def ensure_spool_dir(spool_dir):
    """Create the spool directory a rendered policy declares; return `(path, error_or_None)`.

    Friction-254: the renderer wrote the file that *names* a spool and never the spool itself. The
    gateway does create a missing spool for itself, but only where it is allowed to write, so a
    deployment whose `var/deploy/spool` had been removed or owned by someone else answered every
    detection with `spool=failed` and lost the claim while the policy still looked correct. Spooling
    is the only path a network-facing detection has to reach the store, so provisioning it belongs to
    the render; `bin/local-stack.sh` has always created `${VAR}/spool` in `up`, and `--out` already
    creates `var/deploy` here for the same reason (friction-21).

    The call: a directory that cannot be created is a warning on stderr, not a failed render, and the
    policy is still written. A render frequently describes a host the caller is not standing on
    (`bin/publish-policies.py` renders every host in `config/hosts.yaml`, and this CLI's own default,
    `/var/lib/fleet-filter-gateway/spool`, is unwritable on a machine without the gateway installed),
    so refusing to write a correct policy because a path on someone else's box is unwritable would be
    a new failure mode with no bug behind it. What would change it: a flow that renders and starts the
    gateway on the same host - there the mkdir is part of the deployment and its failure should abort.
    The message is written as one greppable line (`could not create the declared spool directory`) so
    such a caller can fail on it without reparsing.
    """
    path = spool_path(spool_dir)
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        return path, error
    return path, None


def load_detection_renderer():
    """Import bin/render-gateway-detection.py, whose name is not a valid module identifier."""
    spec = importlib.util.spec_from_file_location("render_gateway_detection", RENDERER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def render_policy(topology_name, host, backend, cert=None, key=None, trusted_proxies=(),
                  version=None, spool_dir=DEFAULT_SPOOL_DIR,
                  map_path="/etc/fleet-filter/quarantine.map", source_commit="unknown",
                  generated_at=None,
                  bind=None):
    """Render one complete policy bundle for `topology_name`.

    Raises ValueError when the arguments contradict the topology: a certificate on a profile that
    terminates nothing, a trusted proxy on the edge profile, and so on. Those contradictions are the
    ones that produce a policy which parses and then behaves as something other than what its name
    says, so they are refused rather than tolerated.
    """
    if topology_name not in TOPOLOGIES:
        raise ValueError(
            "unknown topology %r; choose one of %s"
            % (topology_name, ", ".join(sorted(TOPOLOGIES)))
        )
    topology = TOPOLOGIES[topology_name]

    if topology["tls"] and not (cert and key):
        raise ValueError("%s terminates TLS and needs --cert and --key" % topology_name)
    if not topology["tls"] and (cert or key):
        raise ValueError(
            "%s does not terminate TLS; drop --cert/--key or use behind-lb-tls" % topology_name
        )
    if topology["trusted_proxies"] and not trusted_proxies:
        raise ValueError(
            "%s sits behind a load balancer and needs at least one --trusted-proxy prefix"
            % topology_name
        )
    if not topology["trusted_proxies"] and trusted_proxies:
        raise ValueError(
            "%s is the edge; a trusted proxy there would let a client name itself" % topology_name
        )

    detection = load_detection_renderer()
    store_text = STORE.read_text()
    detection_section, _, _ = detection.render(store_text, str(STORE), generated_at=generated_at)

    header = [
        "# Gateway policy - topology: %s" % topology_name,
        "# %s" % topology["summary"],
        "#",
        "# Generated by bin/render-topology.py; edit the topology or the inputs, not this file.",
        "# The [detection] table comes from controller/signatures/signatures.yaml.",
        "#",
        "# What this topology means for what the gateway can see:",
    ]
    header += ["#   * %s" % line for line in topology["consequences"]]
    header += [
        "#",
        "# Re-render rather than editing by hand: a hand-edited policy and the topology it claims to",
        "# be are the two things this file is supposed to keep together.",
        "",
    ]

    # The topology supplies a default bind; a deployment supplies the real one. Both are needed: the
    # example files must be runnable as themselves, and the published file must bind where that host
    # actually listens - an ignored bind field is a policy that starts on the wrong port.
    listener = ['[listener]', 'bind = "%s"' % (bind or topology["bind"])]
    if topology["tls"]:
        listener += ['tls_cert = "%s"' % cert, 'tls_key = "%s"' % key]
    listener.append("alpn = [%s]" % ", ".join('"%s"' % protocol for protocol in topology["alpn"]))
    if topology["trusted_proxies"]:
        listener.append(
            "trusted_proxies = [%s]"
            % ", ".join('"%s"' % prefix for prefix in trusted_proxies)
        )

    # `generated_at` and `source_commit` are required by the parser: a policy that cannot say when
    # it was produced and from which tree cannot be told apart from one somebody edited in place.
    body = [
        "[policy]",
        "schema_version = 1",
        'version = "%s"' % (version or ("%s-%s" % (topology_name, host))),
        # Deterministic when asked: the public export renders these files on every publish, and a
        # timestamp that moves on every render turns a no-op release into three modified files.
        'generated_at = "%s"' % (generated_at or
                                  datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
        'source_commit = "%s"' % source_commit,
        'mode = "serve"',
        "",
    ]
    body += listener
    body += [
        "",
        "[limits]",
        "# 0 disables a limit. The per-source cap is not applied to a trusted proxy, which",
        "# multiplexes every client onto one address.",
        "max_connections = 512",
        "max_connections_per_source = 16",
        "max_body_bytes = 8388608",
        "max_headers = 100",
        "header_read_timeout_secs = 30",
        "",
        "[routing]",
        'default_backend = "%s"' % backend,
        "forward_headers = true",
        "",
        "[quarantine]",
        'map = "%s"' % map_path,
        "map_ttl = 300",
        "map_memo_ttl = 300",
        'fallback = "allow"',
        'on_quarantined = "inline"',
        "",
        "[spool]",
        'dir = "%s"' % spool_dir,
        "min_interval = 300",
        "max_entries = 10000",
        "",
        "[posture]",
        "# What a request is allowed to be before it is refused as malformed. `min_tls_version` is",
        "# only consulted on a TLS listener; on a plaintext one the balancer is the TLS endpoint.",
        'active = "standard"',
        'methods = ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"]',
        "header_names = []",
        "content_types = []",
        "max_path_bytes = 4096",
        "max_query_bytes = 4096",
        "max_path_segments = 128",
        'min_tls_version = "1.2"',
        "admission_cap_per_authority = 0",
        "",
        "[deception]",
        "# The budget is the control: `max_concurrent_drips` keeps a scanner burst from turning a",
        "# deliberate slowdown into a memory problem, and surplus requests are refused, not queued.",
        'detected_profile = "exploit-probe"',
        'quarantined_profile = "generic"',
        "max_concurrent_drips = 32",
        "max_drip_ms = 8000",
        "per_connection_max_bytes = 65536",
        "",
    ]
    return "\n".join(header + body) + "\n" + detection_section + "\n"


def resolve_arguments(args):
    """Fill the arguments the caller left out from EXAMPLE_INPUTS (friction-233).

    An omitted flag means "the value the shipped example of that topology uses", which is what makes
    `--topology behind-lb-plain --out ...` work instead of exiting 2; an explicit flag always wins, and
    render_policy() re-checks every value against the topology, so a fallback cannot smuggle in a
    combination the profile refuses. Raises ValueError for a topology with no record, in the same words
    render_policy() uses, so `main()` prints one message and exits 2 either way.
    """
    if args.topology not in EXAMPLE_INPUTS:
        raise ValueError("unknown topology %r; choose one of %s"
                         % (args.topology, ", ".join(sorted(TOPOLOGIES))))
    example = EXAMPLE_INPUTS[args.topology]
    return {
        "host": args.host or example["host"],
        "backend": args.backend or example["backend"],
        "cert": args.cert if args.cert is not None else example["cert"],
        "key": args.key if args.key is not None else example["key"],
        "trusted_proxies": tuple(args.trusted_proxy) or tuple(example["trusted_proxies"]),
        "bind": args.bind,
        "spool_dir": args.spool_dir,
        "map_path": args.map_path,
        "source_commit": args.source_commit,
    }


def build_parser():
    """Build the argument parser, apart from parsing, so the shipped defaults are inspectable.

    main() used to construct the parser inline, which meant the defaults it ships could only be read
    by running a render. Friction-139 is the cost: the CLI's --spool-dir default disagreed with
    render_policy()'s own default and nothing could say so without rendering twice. tests/unit/
    test_topologies.py now compares these defaults against render_policy()'s signature.

    The site arguments carry no literals any more (friction-233). --host used to default to
    "gateway.example.edu" for every topology - so rendering behind-lb-tls without --host stamped an
    edge hostname onto an origin policy - and --cert/--key/--trusted-proxy had no default at all, which
    is why a re-render of a profile that needs them exited 2. They now default to "unspecified" (None,
    or [] for the repeatable flag) and resolve_arguments() fills them from the recorded example, because
    the right default depends on the topology and argparse fills defaults before it knows that.
    """
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--list", action="store_true",
                        help="list the shipped topologies and the command that re-renders each")
    parser.add_argument("--topology", help="which topology to render")
    parser.add_argument("--host",
                        help="site identity for the version string; defaults to the recorded host of "
                             "that topology's shipped example")
    parser.add_argument("--backend",
                        help="upstream origin; defaults to the recorded backend of that topology's "
                             "shipped example")
    parser.add_argument("--cert",
                        help="certificate path (topologies that terminate TLS); defaults to the "
                             "recorded certificate")
    parser.add_argument("--key",
                        help="key path (topologies that terminate TLS); defaults to the recorded key")
    parser.add_argument(
        "--trusted-proxy",
        action="append",
        default=[],
        help="prefix whose forwarding header is believed; repeatable",
    )
    # render_policy() has taken a bind since the topology table was written, and its comment says a
    # deployment supplies the real one - but the CLI never exposed it, so a host listening anywhere
    # other than the topology's example port could not render its own policy without editing the
    # generated file, which is the one thing the header tells it not to do.
    parser.add_argument(
        "--bind",
        help="address this host actually listens on; defaults to the topology's example bind",
    )
    parser.add_argument("--spool-dir", default=DEFAULT_SPOOL_DIR)
    parser.add_argument("--map", dest="map_path", default="/etc/fleet-filter/quarantine.map")
    parser.add_argument("--source-commit", default="unknown", help="tree the policy was rendered from")
    parser.add_argument("--out", help="write here instead of stdout")
    return parser


def main(argv=None):
    """Command line entry point: `--list`, or render one topology to stdout or `--out`.

    Every argument left out is filled from EXAMPLE_INPUTS, so re-rendering a shipped example is
    `bin/render-topology.py --topology <name> --out <path>` and `--list` prints that line for all three
    (friction-233: the inputs used to live only in the test, so the tool could not say its own command).

    Writing a policy provisions what that policy declares: the parent directory (friction-21) and, for
    friction-254, the `[spool] dir` too - see `ensure_spool_dir()` for why the spool is created next to
    the file and why a failure to create it is a warning. Rendering to stdout creates nothing, because a
    preview is not a deployment.
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list:
        # The name and the summary are what to pick; the line under each is how to render it. Names
        # alone were the complaint: the inputs were the part that had to be recovered from a test.
        for name in sorted(TOPOLOGIES):
            print("%-16s %s" % (name, TOPOLOGIES[name]["summary"]))
            print("  %s" % example_command(name))
        return 0

    if not args.topology:
        parser.error("--topology is required unless --list is given")

    try:
        rendered = render_policy(args.topology, **resolve_arguments(args))
    except ValueError as error:
        print("render-topology: %s" % error, file=sys.stderr)
        return 2

    if args.out:
        out = Path(args.out)
        # Every deploy path (--out var/deploy/policy.toml, gateway-reload.sh's pidfile,
        # lab-session.py's spool) assumes var/deploy exists; a fresh worktree has no var/. The
        # renderer must create the parent it writes into, like render-gateway-detection.py does
        # (friction-21: --out on a fresh worktree exited 1 with FileNotFoundError).
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered)
        # The policy names a spool in the same breath; writing only the file is friction-254. The
        # gateway cannot always make good on it, and a session recorded against that deployment
        # reported `claims recorded: 0` while its own gateway.log said `spool=failed` on every claim.
        spool, error = ensure_spool_dir(args.spool_dir)
        if error is not None:
            print("render-topology: wrote %s but could not create the declared spool directory "
                  "%s: %s" % (out, spool, error), file=sys.stderr)
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    sys.exit(main())
