#!/usr/bin/env python3
r"""Run the CVE-2026-160619 gateway A/B: the same probes at two rule sets, and record both.

Why two rule sets and not one
-----------------------------
The A/B answers one question - "does this entry do anything?" - by sending one request set at a
gateway rendered **with** the entry and the same store rendered **without** it
(`bin/render-gateway-detection.py --exclude CVE-2026-160619`), so every sibling signature is present
in both arms and the only difference between the two policies is the entry under test. Policies are
rendered, never edited; both arms reuse the deployed policy's own header, and only `bind`, `map` and
the spool `dir` are rewritten per arm (the way lab/activemq-149118/gw-ab.py and bin/lab-ab.py do).

Why this lane's A/B also carries the exploit's effect
----------------------------------------------------
For a CWE-502 lane an inline-vs-proxy diff is not enough on its own: the claim is that the *vulnerable
code* would have run. So the `with` and `without` arms are pointed at the **same** backend - the
vulnerable container, 10.20.0.226:8198 - and every exploit request sent at the arm that lacks the
entry is bracketed by a check of the marker file inside that container
(`rm -f /tmp/ff-160619-rce`, request, `test -e`). That is the difference between "the rule matched"
and "the rule stopped something that would otherwise have happened", and it is what
`verification.exploit_works_without_control` and `control_stopped_it` are filled from:

    without the entry -> the request reaches the victim and the marker appears  (exploit works)
    with the entry    -> the gateway answers inline, no request reaches the victim, no marker (it stopped it)

The patched container is not the control here: `poc.py` measures it directly (its ObjectInputFilter
refuses the class and no marker appears), which is the *vendor* control; this file measures the
*gateway* control. Both are recorded because the two answers are different claims - see
docs/spec/DETECTION-INPUTS.md section 3a on vuln_layer `app`.

Usage
-----
    lab/papercut-160619/gw-ab.py --out data/lab/poc-runs/CVE-2026-160619-<stamp> \
        [--backend http://10.20.0.226:8198] [--port-with 8818] [--port-without 8819] \
        [--gateway <repository>/dist/fleet-filter-gateway] \
        [--policy-source var/deploy/policy.toml]
"""
import argparse
import base64
import glob
import hashlib
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
PROBES = os.path.join(HERE, "session-probes.json")
MEASUREMENTS = os.path.join(HERE, "measurements.json")
CVE = "CVE-2026-160619"
MARKER = "/tmp/ff-160619-rce"
GATEWAY = os.environ.get("FF_GATEWAY", "<repository>/dist/fleet-filter-gateway")
# var/ is gitignored, so a worktree only has a policy once a lane renders one; the main checkout's is
# the fallback (lab/apps/activemq.md records that the deployed policy lives there and nowhere in a
# fresh worktree).
POLICY_SOURCES = (os.path.join(REPO, "var", "deploy", "policy.toml"),
                  "<repository>/var/deploy/policy.toml")
ARMS = {}


def sha256(data):
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode("utf-8")).hexdigest()


def commit_sha():
    try:
        return subprocess.run(["git", "-C", REPO, "rev-parse", "HEAD"], capture_output=True,
                              text=True).stdout.strip()
    except OSError:
        return ""


def load_arms():
    table = {}
    with open(os.path.join(HERE, "arms.tsv"), encoding="utf-8") as handle:
        for row in [line.rstrip("\n").split("\t") for line in handle][1:]:
            table[row[0]] = {"role": row[0], "image": row[3], "container": row[4], "port": int(row[5]),
                             "host": row[6], "ip": row[7]}
    return table


SSH_KEY = os.environ.get("SSH_KEY", os.path.expanduser("~/.ssh/fleet_dispatch_key"))


def container_shell(row, shell_command, ssh=""):
    """Run `sh -c` inside a container on its host; the fleet containers are rootful, hence sudo -n.

    The address comes from arms.tsv's own `ip` column rather than a name table, so a row written for
    a pair built on the workstation (no ip) falls back to the local runtime instead of sshing to a
    hostname ssh cannot resolve - which is how the first A/B run here recorded
    `no container with name or ID ... found` for every marker read.
    """
    target = ssh or ("operator@%s" % row["ip"] if row.get("ip") else "")
    if target:
        cmd = "ssh -n -i %s -o StrictHostKeyChecking=no -o BatchMode=yes %s %s" % (
            SSH_KEY, target, 'sudo -n "podman exec %s sh -c \'%s\'"' % (row["container"], shell_command))
    else:
        cmd = "%s exec %s sh -c '%s'" % (os.environ.get("RUNTIME", "podman"), row["container"],
                                        shell_command)
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return (proc.stdout + proc.stderr).strip()


# --------------------------------------------------------------------------- policy rendering

def server_header(policy_source):
    """Everything the topology renderer writes before the generated `[detection]` table."""
    with open(policy_source, encoding="utf-8") as handle:
        text = handle.read()
    marker = "# Generated by bin/render-gateway-detection.py"
    head, sep, _ = text.partition(marker)
    if not sep:
        raise SystemExit("%s has no generated [detection] table; render it first" % policy_source)
    return head


def render_arm(variant, port, backend, workdir, policy_source):
    root = os.path.join(workdir, variant)
    os.makedirs(os.path.join(root, "bodies"), exist_ok=True)
    map_path = os.path.join(root, "tarpit-ips.map")
    if os.path.exists(map_path):
        os.remove(map_path)
    # The spool is emptied as well: the run directory is immutable once published, so re-running the
    # A/B into a directory that already holds one leaves the previous run's claim files behind and
    # `claims` counts both sets (measured here: 9 inline answers, 18 claim files).
    for stale in glob.glob(os.path.join(root, "spool", "*")):
        os.remove(stale)
    os.makedirs(os.path.join(root, "spool"), exist_ok=True)
    render_args = [sys.executable, os.path.join(REPO, "bin", "render-gateway-detection.py"),
                   "--store", STORE]
    if variant == "without":
        render_args += ["--exclude", CVE]
    detection = subprocess.run(render_args, capture_output=True, text=True, check=True).stdout
    if not detection.strip():
        raise SystemExit("render-gateway-detection produced nothing for %s" % variant)
    lines = []
    for line in server_header(policy_source).split("\n"):
        if line.startswith("bind = "):
            line = 'bind = "127.0.0.1:%d"' % port
        elif line.startswith("map = "):
            line = 'map = "%s"' % map_path
        elif line.startswith("dir = "):
            line = 'dir = "%s"' % os.path.join(root, "spool")
        elif line.startswith("backend = "):
            line = 'backend = "%s"' % backend
        lines.append(line)
    policy = os.path.join(root, "policy.toml")
    with open(policy, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + detection)
    return {"variant": variant, "root": root, "policy": policy, "port": port, "map": map_path,
            "spool": os.path.join(root, "spool"),
            "policy_sha256": sha256(open(policy, encoding="utf-8").read())}


def port_free(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.3):
            return False
    except OSError:
        return True


def start_gateway(arm):
    """Start one arm's gateway and confirm from its own log line that this process holds the port."""
    log_path = os.path.join(arm["root"], "gateway.log")
    if not port_free(arm["port"]):
        raise SystemExit("port %d is already in use - a leftover gateway would answer the replay "
                         "instead of this arm" % arm["port"])
    with open(log_path, "w") as log:
        # cwd=arm root: the policy's spool and map paths are relative, and a gateway started from a
        # different working directory writes them somewhere else and answers `spool=failed`
        # (friction-255, lab/apps/activemq.md).
        proc = subprocess.Popen([GATEWAY, "--policy", arm["policy"]], stdout=log,
                                stderr=subprocess.STDOUT, cwd=arm["root"])
        deadline = time.time() + 10
        while time.time() < deadline:
            if not port_free(arm["port"]):
                break
            time.sleep(0.1)
        else:
            proc.terminate()
            raise SystemExit("gateway for %s did not listen on %d" % (arm["variant"], arm["port"]))
    with open(log_path) as handle:
        if "listening on 127.0.0.1:%d" % arm["port"] not in handle.read():
            proc.terminate()
            raise SystemExit("the process on %d is not %s's gateway" % (arm["port"], arm["variant"]))
    return proc


# --------------------------------------------------------------------------- requests

def body_of(probe):
    if probe.get("data_b64"):
        return base64.b64decode(probe["data_b64"])
    return probe.get("data", "").encode("utf-8")


def send(port, probe):
    headers = {"User-Agent": probe.get("ua", "curl/8.18.0")}
    for line in probe.get("headers", []):
        name, _, value = line.partition(":")
        headers[name.strip()] = value.strip()
    body = body_of(probe)
    # source_address pins the client address the gateway sees, so each probe arrives as its own
    # client rather than all twelve sharing one source and one quarantine.
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15,
                                      source_address=(probe["source"], 0))
    try:
        conn.request(probe.get("method", "GET"), probe["path"], body=body or None, headers=headers)
        response = conn.getresponse()
        return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
    finally:
        conn.close()


def classify(headers):
    if headers.get("x-fleet-filter-deception"):
        return "gateway-inline(%s)" % headers["x-fleet-filter-deception"].split(";")[0]
    return "origin-proxy" if headers.get("server") else "other"


def slug(probe):
    flat = re.sub(r"[^A-Za-z0-9.]+", "_", "%s%s" % (probe.get("method", "GET"), probe["path"])).strip("_")
    return "%s.%s" % (flat[:110], sha256("%s %s %s" % (probe.get("method"), probe["path"],
                                                       probe.get("group")))[:8])


def probe_arm(arm, probes, backend_arm, ssh=""):
    """Send every probe at one arm; for exploit probes, bracket the request with the marker check."""
    rows, lines, seen = [], [], set()
    for probe in probes:
        row = {"probe": probe["group"], "source": probe["source"],
               "request": "%s %s" % (probe.get("method", "GET"), probe["path"]),
               "request_bytes": len(body_of(probe)), "note": probe.get("note", "")}
        # The side effect is only attributable to a request the origin actually saw, so the marker is
        # only read for requests this arm forwards (an inline answer touches the container at all).
        if probe["group"] == "exploit":
            row["marker_before"] = container_shell(
                backend_arm, "rm -f %s; test -e %s && echo yes || echo no" % (MARKER, MARKER), ssh)
        try:
            status, headers, payload = send(arm["port"], probe)
            row.update({"status": status, "body_bytes": len(payload), "body_sha256": sha256(payload),
                        "server": headers.get("server"),
                        "deception": headers.get("x-fleet-filter-deception"),
                        "class": classify(headers),
                        "origin_headers": {k: v for k, v in sorted(headers.items())
                                           if k.startswith("x-papercut") or k == "content-type"}})
            with open(os.path.join(arm["root"], "bodies", slug(probe)), "wb") as handle:
                handle.write(payload)
            lines.append("%-9s %-46s %-4s %6s %s %s" % (
                probe["group"], probe["path"], status, len(payload), row["body_sha256"][:12],
                row["class"]))
        except (OSError, http.client.HTTPException) as exc:
            row.update({"status": None, "class": "error", "error": "%s: %s" % (type(exc).__name__, exc)})
            lines.append("%-9s %-46s %-6s %s" % (probe["group"], probe["path"], "error", str(exc)[:80]))
        if probe["group"] == "exploit":
            # Only an answer from the origin means the deserialiser ran; an inline answer must leave
            # the marker absent, which is the whole point of the A/B.
            row["marker_after"] = container_shell(backend_arm, "test -e %s && echo yes || echo no"
                                                   % MARKER, ssh)
            lines[-1] += "  marker=%s" % row["marker_after"]
        time.sleep(0.1)
        # Only the spool files this request produced: the spool is cumulative, so listing it whole
        # would credit the first detection's claim to every row that follows (lab/trendnet-155980).
        present = set(os.listdir(os.path.join(arm["root"], "spool")))
        row["new_spool_files"] = sorted(present - seen)
        seen |= present
        rows.append(row)
    with open(os.path.join(arm["root"], "check-%s.txt" % arm["variant"]), "w", encoding="utf-8") as h:
        h.write("\n".join(lines) + "\n")
    return rows


def summarise(rows):
    inline = [r for r in rows if r.get("deception")]
    by_group = {}
    for row in rows:
        bucket = by_group.setdefault(row["probe"], {"probes": 0, "inline": 0, "proxied": 0,
                                                    "errors": 0, "effects": 0})
        bucket["probes"] += 1
        if row.get("deception"):
            bucket["inline"] += 1
        elif row.get("error"):
            bucket["errors"] += 1
        else:
            bucket["proxied"] += 1
        if row.get("marker_after") == "yes":
            bucket["effects"] += 1
    claims = sorted({f for row in rows for f in row.get("new_spool_files", [])})
    return {"probes": len(rows), "inline": len(inline), "claims": len(claims), "claim_files": claims,
            "by_group": by_group}


def main(argv=None):
    global GATEWAY
    parser = argparse.ArgumentParser(description="run the CVE-2026-160619 gateway A/B")
    parser.add_argument("--out", required=True, help="run directory (data/lab/poc-runs/<id>-<stamp>)")
    parser.add_argument("--backend", default="http://10.20.0.226:8198")
    parser.add_argument("--backend-arm", default="vuln", choices=("vuln", "patched"),
                        help="which arm of the pair the backend URL points at")
    parser.add_argument("--port-with", type=int, default=8818)
    parser.add_argument("--port-without", type=int, default=8819)
    parser.add_argument("--gateway", default=GATEWAY)
    parser.add_argument("--policy-source", default="", help="policy whose header the arms reuse")
    parser.add_argument("--ssh", default=os.environ.get("SSH", ""),
                        help="user@host of the victim host; empty means the local runtime")
    args = parser.parse_args(argv)
    GATEWAY = args.gateway

    policy_source = args.policy_source
    if not policy_source:
        missing = [p for p in POLICY_SOURCES if not os.path.isfile(p)]
        policy_source = next((p for p in POLICY_SOURCES if os.path.isfile(p)), "")
    if not policy_source:
        raise SystemExit("no policy to reuse: %s missing - render one with bin/render-topology.py"
                         % ", ".join(missing))

    out = args.out if os.path.isabs(args.out) else os.path.join(REPO, args.out)
    os.makedirs(out, exist_ok=True)
    with open(PROBES, encoding="utf-8") as handle:
        probes = json.load(handle)
    arms_table = load_arms()
    backend_arm = arms_table[args.backend_arm]
    if ":%d" % backend_arm["port"] not in args.backend:
        raise SystemExit("--backend %s does not match arms.tsv %s (%s:%d) - the A/B would credit the "
                         "wrong container" % (args.backend, args.backend_arm, backend_arm["ip"],
                                              backend_arm["port"]))

    result = {"cve": CVE, "backend": args.backend, "backend_arm": args.backend_arm,
              "policy_source": policy_source,
              "generated_by": "lab/papercut-160619/gw-ab.py @ " + commit_sha(), "arms": {}}
    for variant, port in (("with", args.port_with), ("without", args.port_without)):
        arm = render_arm(variant, port, args.backend, out, policy_source)
        proc = start_gateway(arm)
        try:
            rows = probe_arm(arm, probes, backend_arm, args.ssh)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        result["arms"][variant] = {"port": port, "policy": arm["policy"],
                                   "policy_sha256": arm["policy_sha256"],
                                   "gateway_log": os.path.join(arm["root"], "gateway.log"),
                                   "probes": rows, "summary": summarise(rows)}

    with open(os.path.join(out, "gateway-ab.json"), "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2, sort_keys=True)
        handle.write("\n")
    command = " ".join(sys.argv)
    lines = [command, "", "gateway binary: %s" % GATEWAY,
             "policy reused for both arms: %s" % policy_source,
             "with policy sha256: %s" % result["arms"]["with"]["policy_sha256"],
             "without policy sha256: %s" % result["arms"]["without"]["policy_sha256"]]
    with open(os.path.join(out, "gw-ab-command.txt"), "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")

    measurements = {}
    if os.path.exists(MEASUREMENTS):
        with open(MEASUREMENTS, encoding="utf-8") as handle:
            measurements = json.load(handle)
    measurements["gateway_ab"] = {
        "probes": result["arms"]["with"]["summary"]["probes"],
        "inline_with": result["arms"]["with"]["summary"]["inline"],
        "claims_with": result["arms"]["with"]["summary"]["claims"],
        "inline_without": result["arms"]["without"]["summary"]["inline"],
        "claims_without": result["arms"]["without"]["summary"]["claims"],
        "effects_with": result["arms"]["with"]["summary"]["by_group"].get("exploit", {}).get("effects", 0),
        "effects_without": result["arms"]["without"]["summary"]["by_group"].get("exploit", {})
                                                                     .get("effects", 0),
        "with_policy_sha256": result["arms"]["with"]["policy_sha256"],
        "without_policy_sha256": result["arms"]["without"]["policy_sha256"],
        "port_with": result["arms"]["with"]["port"],
        "port_without": result["arms"]["without"]["port"],
        "backend": args.backend,
        "backend_arm": args.backend_arm,
        "generated_by": result["generated_by"],
    }
    with open(MEASUREMENTS, "w", encoding="utf-8") as handle:
        json.dump(measurements, handle, indent=2, sort_keys=True)
        handle.write("\n")
    for variant in ("with", "without"):
        summary = result["arms"][variant]["summary"]
        print("%-8s probes=%d inline=%d claims=%d policy=%s"
              % (variant, summary["probes"], summary["inline"], summary["claims"],
                 result["arms"][variant]["policy_sha256"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
