#!/usr/bin/env python3
"""Record a full gateway-in-front experiment so it can be replayed and argued with later.

Purpose
-------
The first live run of something is the most informative data the project will ever get, and it is
usually lost to scrollback. This writes a **self-describing session directory**: every request with
its timing and the answer it got, the gateway's own log of its decisions, the claims it spooled, every
map render, and the victim's access log for the same seconds. Then `--replay` sends the same request
list at a different configuration and writes the same schema, so two sessions diff row by row instead
of being remembered.

Design notes
------------
* **Two client sources, on purpose.** `127.0.0.1` is the attacker and `127.0.0.2` is a bystander.
  Quarantine is per source, so a single-source session cannot show whether a tarpit hit the attacker
  only or took innocent traffic with it - which is the false-positive question the whole design turns
  on. `--interface` binds the client, so this needs no extra host.
* **curl, not urllib**, because the experiment needs real HTTP/2 with ALPN, and because `-w '%{json}'`
  reports timings measured inside the client rather than around the process.
* **The victim's log is sliced by byte offset**, recorded at session start, so the session contains
  exactly the requests it made and not a month of background noise from the lab.
* **`--no-victim-log` is how a target says "I have no log to read".** `--victim` wants the ssh form
  `user@host:/vhost/dir`; a target whose access log this node cannot reach (a container that serves it
  on stdout) is recorded with `--no-victim-log`, which skips the fetch so every HTTP row reads
  `no victim log available` - a `RAW` row records no wire note in that or any other case, because
  `wire_check()` only judges rows it can match to a logged request line. Reading a log that is not
  there and calling its absence a mismatch is friction-151, and the flag used to be ignored.
* **Nothing is inferred after the fact.** The drain is run by the recorder, mid-session, and its output
  and the map before/after are recorded: the session shows the chain happening rather than asserting
  that it would.
* **`--replay` re-sends the recorded request spec**, not the current code's idea of a probe list - a
  replay that regenerates its input is a new experiment.
* **The runbook's flag names are part of the interface.** `--probe-file` and `--victims` are accepted
  as aliases for `--probes` and `--victim` (friction-155: a lane's first recording attempt died on
  `unrecognized arguments: --probe-file ...` and the retry, with the argument dropped, recorded the
  built-in matrix instead of the lane's probe list). `session.json` now also carries `probes_source` -
  the file the rows came from, or `built-in matrix` - so that second failure is visible in the record
  instead of only in the row list. See `build_parser()`.
* **State paths come from the policy being recorded against.** `--spool`, `--map` and the gateway log
  used to default to `var/lab-gw/*` no matter what `--policy` said, so recording a session against a
  deployed policy (`var/deploy/policy.toml`, `[spool] dir var/deploy/spool`) recorded the wrong -
  usually absent - spool and exited 0 anyway (friction-215). Unset state flags now take their values
  from the policy file: spool from `[spool] dir`, map from `[quarantine] map`, gateway log as the
  policy's sibling `gateway.log`. Explicit flags win; an unreadable policy keeps the old `var/lab-gw`
  defaults. See `resolve_state()`.
* **Two claim counters, because the spool is a queue this script empties.** `claims_recorded` counts the
  claims the session captured in its own `spool/`; `claims_in_spool` is what the live spool still held at
  the last snapshot. A single counter over the live spool reported 0 for a session that had filed 13 -
  the drain had already moved them (friction-25) - so the summary now prints the record and shows the
  residue next to it, from one function both paths share.

Usage
-----
    bin/lab-session.py --name front-2.4.49 --url https://127.0.0.1:8443 \\
        --victim operator@10.20.0.226:/var/lib/ff-httpd/2.4.49 --drain
    bin/lab-session.py --name front-8806 --url http://127.0.0.1:8806 \\
        --probes lab/asaftd-131524/session-probes.json --no-victim-log --drain
    bin/lab-session.py --replay data/lab/sessions/front-2.4.49 --url https://127.0.0.1:9443
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SESSIONS = os.path.join(REPO_ROOT, "data", "lab", "sessions")

BROWSER_UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/131.0.0.0 Safari/537.36")
ATTACKER = "127.0.0.1"
BYSTANDER = "127.0.0.2"
# A third source for signature A/B. Its own address because quarantine is per source: if the
# traversal came from the attacker, a policy that detects it would quarantine the attacker and every
# later row would change too, which turns a one-signature comparison into an unreadable diff.
SIGNATURE = "127.0.0.3"

# The probe list IS the experiment. Each entry is a request the recorder sends and later replays.
# `group` decides when the drain runs: everything before "after" is pre-drain, everything after it is
# answered with the map already rendered.
PROBES = (
    # First, from an otherwise unused source, so the A/B comparison sees exactly one changed row.
    {"group": "signature", "source": SIGNATURE, "method": "GET",
     "path": "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd", "ua": "curl/8.18.0",
     "note": "CVE-2021-41773 encoded traversal: the signature A/B target"},
    {"group": "signature", "source": SIGNATURE, "method": "GET",
     "path": "/cgi-bin/%%32%65%%32%65/%%32%65%%32%65/etc/passwd", "ua": "curl/8.18.0",
     "note": "CVE-2021-42013 double-encoded traversal"},
    {"group": "signature", "source": SIGNATURE, "method": "POST",
     "path": "/cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh", "ua": "curl/8.18.0",
     "data": "echo Content-Type: text/plain; echo; id",
     "note": "traversal to /bin/sh, the RCE shape"},
    {"group": "signature", "source": SIGNATURE, "method": "GET", "path": "/.env",
     "ua": "curl/8.18.0", "note": "control: a probe with no signature in the store"},

    {"group": "baseline", "source": BYSTANDER, "method": "GET", "path": "/",
     "ua": BROWSER_UA, "note": "bystander baseline: normal visit"},
    {"group": "baseline", "source": BYSTANDER, "method": "GET", "path": "/index.html",
     "ua": BROWSER_UA, "note": "bystander baseline: second request"},
    {"group": "baseline", "source": ATTACKER, "method": "GET", "path": "/nope-404",
     "ua": "curl/8.18.0", "note": "attacker, harmless: is the source clean before the exploit"},

    {"group": "exploit", "source": ATTACKER, "method": "GET", "path": "/h2probe-12075394",
     "ua": "curl/8.18.0", "note": "CVE-2026-119618 probe_path - the only enforced signature prefix"},
    {"group": "exploit", "source": ATTACKER, "method": "GET", "path": "/wp-json/batch/v1",
     "ua": "curl/8.18.0", "note": "CVE-2026-63030 enforced prefix"},
    {"group": "exploit", "source": ATTACKER, "method": "POST", "path": "/.env",
     "ua": "curl/8.18.0", "note": "credential probe, no signature"},
    {"group": "exploit", "source": BYSTANDER, "method": "GET", "path": "/",
     "ua": BROWSER_UA, "note": "bystander during exploitation: must stay fast"},

    {"group": "raw", "source": ATTACKER, "raw": "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
     "note": "h2c preface on a cleartext socket: logged as method PRI"},

    {"group": "after", "source": ATTACKER, "method": "GET", "path": "/h2probe-22222222",
     "ua": "curl/8.18.0", "note": "attacker after the drain: should be quarantined and dripped"},
    {"group": "after", "source": ATTACKER, "method": "GET", "path": "/",
     "ua": "curl/8.18.0", "note": "attacker after quarantine, benign path: is the whole source dripped"},
    {"group": "after", "source": BYSTANDER, "method": "GET", "path": "/",
     "ua": BROWSER_UA, "note": "bystander after the drain: must be untouched"},
)


def now():
    """UTC ISO-8601 with microseconds - the format every row in the session uses."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def sha256_bytes(data):
    """Hex digest, used for bodies and artifacts so a session can prove what it captured."""
    return hashlib.sha256(data).hexdigest()


def run(argv, **kwargs):
    """Run a subprocess and return (returncode, stdout, stderr) without raising on failure."""
    kwargs.setdefault("stdout", subprocess.PIPE)
    kwargs.setdefault("stderr", subprocess.PIPE)
    kwargs.setdefault("timeout", 120)
    try:
        proc = subprocess.run(argv, **kwargs)
        return proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.SubprocessError) as error:
        return 127, b"", str(error).encode()


def victim_log_source(args):
    """Reconcile `--victim` with `--no-victim-log` and return the ssh location to read, or "".

    Friction-151: the flag was parsed at one line and read at none, so the fetch was keyed off
    `--victim` alone. A run that passed `--victim ff-apache02:8138 --no-victim-log` - the `host:port`
    form the lab manifest uses, on a target the flag exists for - still ssh'd, and `victim_log_tail`
    handed back ssh's error text as the log body, which made `wire_check()` mark every proxied row
    `proxied but absent from the victim log` and the tally print `wire mismatches: [6, 7, 10]` for
    rows the origin had answered with 200s. Both the recording path and the replay path ask here now,
    and the flag wins: asking to skip the log means there is no log, whatever `--victim` says.
    """
    return "" if args.no_victim_log else args.victim


def victim_log_offset(victim):
    """Byte length of the victim's access log right now, so the session can slice its own lines."""
    user_host, _, path = victim.partition(":")
    code, out, _ = run(["ssh", "-i", os.path.expanduser("~/.ssh/fleet_dispatch_key"),
                        "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "LogLevel=ERROR",
                        user_host, "sudo -n stat -c %%s %s/log/access_log" % path.rstrip("/")])
    return int(out.decode().strip()) if code == 0 and out.strip().isdigit() else 0


def victim_log_tail(victim, offset):
    """Read the victim's access log from `offset` to now, or return "" when the read failed.

    A failed read used to come back as `log read failed: ssh: Could not resolve hostname ff-apache02`,
    and any non-empty string is a log as far as `wire_check()` is concerned: the error line contains no
    request, so every proxied row was marked absent from a log that never existed (friction-151). The
    failure now goes to stderr and the log stays empty, which is the case `wire_check()` already
    reports honestly - the check did not run, rather than the check failed.
    """
    user_host, _, path = victim.partition(":")
    log = "%s/log/access_log" % path.rstrip("/")
    code, out, err = run(["ssh", "-i", os.path.expanduser("~/.ssh/fleet_dispatch_key"),
                          "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "LogLevel=ERROR",
                          user_host, "sudo -n tail -c +%d %s" % (offset + 1, log)])
    if code != 0:
        sys.stderr.write("victim log unreadable (ssh exit %d): %s\n"
                         % (code, err.decode("utf-8", "replace").strip()))
        return ""
    return out.decode("utf-8", "replace")


def header_args(probe):
    """Every header the probe declares, as curl wants one "Name: value" string per header.

    Two shapes have to work, because the lane probe files have always written both. The shape the
    tests document is a list of "Name: value" strings (`tests/unit/test_lab_session.py`
    `CurlArgv.PROBE`, CVE-2026-145705's multi-range probe). The shape lanes reach for when they
    generate the file is a JSON object - `{"x-halo-api-key": "b7d9f4c2-..."}` - and iterating that
    object hands curl the *key* alone (`-H x-halo-api-key`), which curl reads as "remove this
    header" and sends no header at all. CVE-2026-160777's deploy session is the recorded cost: its
    three keyed probes (`lab/halopsa-160777/session-probes.json` entries 5, 9 and 11) went out
    anonymously, so the two the arm answers 201 with a key were recorded as 401 while their own
    notes still said "authenticated POST, 201 on both arms" (PR #220 review, F1). The dict is now
    converted instead of iterated.
    """
    headers = probe.get("headers") or ()
    if isinstance(headers, dict):
        return ["%s: %s" % (name, value) for name, value in headers.items()]
    return list(headers)


def curl_argv(url, probe, body_path, header_path, insecure=True):
    """Build the curl command line for one probe, as a list.

    Split out of `curl_request` so the tests can assert on the command actually run: the first
    CVE-2026-145705 session recorded its `protocol: h2c` probe with `"http_version": "1.1"`, because
    the field was read by nobody - curl was invoked the same way for every probe, so the row showed
    the origin's HTTP/1.1 answer to a request the store says only exists in HTTP/2. A probe's
    `protocol` is now honoured where curl can honour it: `--http2-prior-knowledge` on a cleartext
    socket (h2c), and nothing on a TLS one, where the version comes from ALPN rather than a flag
    (`lab/iis-145705/poc.py:probe` does the same for the A/B harness).
    """
    argv = ["curl", "-sS", "--path-as-is", "-o", body_path, "-D", header_path, "-w", "%{json}",
            "--max-time", "40", "--interface", probe["source"], "-X", probe["method"],
            "-H", "User-Agent: %s" % probe["ua"]]
    protocol = probe.get("protocol", "http/1.1")
    if protocol == "h2c" and url.startswith("http://"):
        argv.append("--http2-prior-knowledge")
    if insecure:
        argv.append("-k")
    for header in header_args(probe):
        argv += ["-H", header]
    if probe.get("data"):
        argv += ["--data-binary", probe["data"]]
    argv.append(url + probe["path"])
    return argv


def curl_request(url, probe, body_dir, seq, insecure=True):
    """Send one probe with curl and return the recorded row.

    Response headers go to a file because they carry the gateway's own verdict
    (`X-Fleet-Filter-Deception`), which is the difference between "the backend was slow" and "we
    decided to be slow".
    """
    body_path = os.path.join(body_dir, "%03d.body" % seq)
    header_path = os.path.join(body_dir, "%03d.headers" % seq)
    argv = curl_argv(url, probe, body_path, header_path, insecure)

    started = now()
    code, out, err = run(argv)
    finished = now()

    metrics = {}
    try:
        metrics = json.loads(out.decode() or "{}")
    except ValueError:
        metrics = {"unparsed_writeout": out.decode("utf-8", "replace")[:200]}

    body = b""
    try:
        with open(body_path, "rb") as handle:
            body = handle.read()
    except OSError:
        pass
    headers = {}
    try:
        with open(header_path) as handle:
            for line in handle:
                if ":" in line:
                    name, _, value = line.partition(":")
                    headers[name.strip().lower()] = value.strip()
    except OSError:
        pass

    return {
        "seq": seq, "group": probe["group"], "note": probe["note"],
        "source": probe["source"], "method": probe["method"], "path": probe["path"],
        "url": url + probe["path"], "ua": probe["ua"],
        "request_protocol": probe.get("protocol", "http/1.1"),
        "started_at": started, "finished_at": finished,
        "curl_exit": code, "curl_error": err.decode("utf-8", "replace").strip()[:300],
        "status": metrics.get("http_code"), "http_version": metrics.get("http_version"),
        "time_total_s": metrics.get("time_total"), "time_starttransfer_s": metrics.get("time_starttransfer"),
        "size_download": metrics.get("size_download"), "remote_ip": metrics.get("remote_ip"),
        "request_body": (probe.get("data") or "")[:4096],
        "body_sha256": sha256_bytes(body), "body_bytes": len(body),
        "body_head": body[:160].decode("utf-8", "replace"),
        "deception": headers.get("x-fleet-filter-deception", ""),
        "server": headers.get("server", ""),
        "response_headers": headers,
    }


def raw_probe(url, probe, raw_dir, seq):
    """Send raw bytes on a cleartext socket and record what came back, hex-encoded.

    Some of the signature shapes are not expressible as an HTTP request (the RFC 7540 preface is the
    obvious one), so the session records bytes rather than pretending it can be a URL.
    """
    host, _, port = url.split("://", 1)[-1].partition(":")
    payload = probe["raw"].encode()
    started = now()
    received = b""
    error = ""
    try:
        with socket.create_connection((host, int(port or 80)), timeout=10) as connection:
            connection.sendall(payload)
            connection.settimeout(10)
            try:
                received = connection.recv(4096)
            except socket.timeout:
                received = b""
    except OSError as problem:
        error = str(problem)
    finished = now()

    with open(os.path.join(raw_dir, "%03d.sent.hex" % seq), "w") as handle:
        handle.write(payload.hex() + "\n")
    with open(os.path.join(raw_dir, "%03d.received.hex" % seq), "w") as handle:
        handle.write(received.hex() + "\n")

    return {
        "seq": seq, "group": probe["group"], "note": probe["note"], "source": "socket",
        "method": "RAW", "path": payload[:32].decode("latin-1").replace("\r", "\\r").replace("\n", "\\n"),
        "url": url, "ua": "", "started_at": started, "finished_at": finished,
        "curl_exit": 0 if not error else 1, "curl_error": error,
        "status": None, "http_version": None, "time_total_s": None, "time_starttransfer_s": None,
        "size_download": len(received), "remote_ip": None,
        "body_sha256": sha256_bytes(received), "body_bytes": len(received),
        "body_head": received[:160].hex(), "deception": "", "server": "", "response_headers": {},
    }


def wire_check(rows, victim_log):
    """Mark each HTTP row with whether the victim logged the path the row claims it sent.

    A recorder that trusts its own argv records intentions, not traffic: curl's default dot-segment
    squashing turned an encoded traversal into `/etc/passwd` on the wire while the row still said
    `/cgi-bin/.%2e/...`, and the first A/B run credited a signature for catching nothing. The log is
    the only witness, so the claim is only true if the log shows it.
    """
    targets = []
    for line in victim_log.splitlines():
        match = re.search(r'"([A-Z]+) (\S+)', line)
        if match:
            targets.append(match.group(2))
    if not victim_log.strip():
        # No log to compare against: every row would read as a mismatch, which is noise, not a
        # finding. Say the check did not run rather than that it failed.
        for row in rows:
            if row.get("method") != "RAW":
                row["wire_ok"] = None
                row["wire_note"] = "no victim log available"
        return rows
    for row in rows:
        if row.get("method") == "RAW":
            continue
        row["wire_targets_seen"] = sorted({target for target in targets if target == row["path"]})
        if row["path"] in targets:
            row["wire_ok"] = True
        elif row.get("deception"):
            # Answered by the gateway's own profile: the victim was never contacted, so its log is
            # right to be silent. Treating that as a mismatch would flag every detection as a
            # recording failure and train the reader to ignore the check.
            row["wire_ok"] = None
            row["wire_note"] = "answered inline, backend not contacted"
        else:
            row["wire_ok"] = False
            row["wire_note"] = "proxied but absent from the victim log"
    return rows


def drain(session_dir, gw_state):
    """Run the controller's spool drain and snapshot the map before and after."""
    map_path = gw_state["map"]
    before = ""
    if os.path.exists(map_path):
        with open(map_path) as handle:
            before = handle.read()
    # The controller's --db/--map are top-level options, so they must precede the subcommand;
    # passing them after `drain-spool` exits 2 and renders nothing, which is how the first recorded
    # session ended up with an empty map and a drain that looked like a config typo.
    argv = [sys.executable, os.path.join(REPO_ROOT, "controller", "adaptive-tarpit.py"),
            "--db", gw_state["db"], "--map", map_path,
            "drain-spool", "--spool", gw_state["spool"], "--render"]
    code, out, err = run(argv, timeout=180)
    after = ""
    if os.path.exists(map_path):
        with open(map_path) as handle:
            after = handle.read()
    with open(os.path.join(session_dir, "drain.log"), "w") as handle:
        handle.write("# argv: %s\n# exit: %d\n\n%s\n%s\n" % (" ".join(argv), code,
                                                             out.decode("utf-8", "replace"),
                                                             err.decode("utf-8", "replace")))
    with open(os.path.join(session_dir, "map-before.txt"), "w") as handle:
        handle.write(before)
    with open(os.path.join(session_dir, "map-after.txt"), "w") as handle:
        handle.write(after)
    return {"exit": code, "output": out.decode("utf-8", "replace").strip()[-500:],
            "map_before": before, "map_after": after}


def snapshot_spool(session_dir, spool_dir):
    """Copy the live spool's claims into the session and report both the copy and the record.

    Returns `copied` (the files this call moved out of the live spool) and `recorded` (every claim the
    session directory holds afterwards, so repeated snapshots accumulate instead of overwriting the
    count). The distinction is friction-25: the summary counted `copied`, and the spool is a queue this
    script itself empties. A session whose drain moved 13 claims out of the spool then printed
    `claims spooled: 0` while its own `spool/` and `drain.log` held 13 - the number measured the
    residue of a directory that had just been drained, not the evidence the session captured.
    """
    target = os.path.join(session_dir, "spool")
    os.makedirs(target, exist_ok=True)
    copied = []
    if os.path.isdir(spool_dir):
        for name in sorted(os.listdir(spool_dir)):
            if not name.endswith(".json"):
                continue
            with open(os.path.join(spool_dir, name)) as source:
                content = source.read()
            with open(os.path.join(target, name), "w") as destination:
                destination.write(content)
            copied.append(name)
    return {"copied": copied, "recorded": sorted(os.listdir(target))}


def session_counts(rows, spool, drains):
    """The counters every session.json carries, the same whether the session was recorded or replayed.

    Two claim counts, not one. `claims_recorded` is what the session captured in its own `spool/`;
    `claims_in_spool` is what the live gateway spool still held at the last snapshot. The first version
    had only the second, so a drained session recorded zero claims in the file that also listed the
    claims it had filed (friction-25). Keeping the old key means every session recorded before the fix
    still parses; adding the honest one stops the summary contradicting the evidence beside it.
    """
    return {"requests": len(rows),
            "claims_recorded": len(spool["recorded"]),
            "claims_in_spool": len(spool["copied"]),
            "drains": drains,
            "groups": sorted({row["group"] for row in rows})}


def tally_line(rows, spool, victim_log, drains):
    """The closing line the session prints, built from the numbers session.json gets.

    Split out of `main()` so the tally is assertable without a live gateway - friction-25 was filed
    twice on a script nothing tested. Deriving it from `session_counts()` is what stops stdout and the
    manifest disagreeing, which is the complaint the item records.
    """
    counts = session_counts(rows, spool, drains)
    mismatched = [row["seq"] for row in rows if row.get("wire_ok") is False]
    # `mismatched or "none"` folded two answers into one word. An empty list means either "nothing
    # disagreed" or "nothing was compared", and `wire_check` above sets every non-RAW row to None
    # precisely when there is no victim log to compare - so a session that never ran the wire check
    # published "wire mismatches: none" and read as a clean one. Pull request #215's stage 2 counted
    # it: 39 rows in the deploy session, all of them wire_ok null (the copied victim log is 0 bytes),
    # and the manifest still said none. Name the third answer instead of shipping the passing one.
    checked = [row for row in rows if row.get("wire_ok") is not None]
    if checked:
        wire = "wire mismatches: %s" % (mismatched or "none")
    else:
        wire = "wire mismatches: not run (no victim log)"
    return ("claims recorded: %d (spool now holds %d) | victims lines: %d | drains: %d | %s"
            % (counts["claims_recorded"], counts["claims_in_spool"], len(victim_log.splitlines()),
               len(drains), wire))


def probes_source(args):
    """Name the probe list whose rows a session holds, so the record cannot be silent about it.

    Friction-155. `--probes ""` and "the caller meant the defaults" produced the same file, so a run
    that lost the probes argument recorded the built-in Apache matrix and still looked complete -
    13 rows, five groups, none of them the variants the lane was sent to exercise. The path, the
    replayed session, or the literal `built-in matrix` is now recorded, which is the only way to tell
    the two apart after the rows are written.
    """
    if args.replay:
        return os.path.abspath(args.replay)
    return args.probes or "built-in matrix"


def policy_strings(path):
    """Read quoted string values out of a rendered policy file without a TOML dependency.

    The policies this repo ships are generated flat - one `key = "value"` line per setting under a
    `[table]` header (`bin/render-topology.py` writes exactly this shape), and the script still runs
    on Python 3.6 with no third-party modules, where `tomllib` does not exist. Table-aware on
    purpose: a `map` under `[quarantine]` and a `map` under any other table are different settings.
    An unopenable file yields `{}` - the caller decides what that means.
    """
    values = {}
    table = ""
    try:
        with open(path) as handle:
            text = handle.read()
    except OSError:
        return values
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            table = line[1:-1].strip()
        elif "=" in line and not line.startswith("#"):
            key, _, value = line.partition("=")
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                values.setdefault((table, key.strip()), value[1:-1])
    return values


def resolve_state(args):
    """Point unset `--spool`/`--map`/`--gateway-log` at the deployment the `--policy` file describes.

    Friction-215. The three defaults were hardcoded to `var/lab-gw/*`, but every lane that follows
    the deploy procedure renders to `var/deploy/policy.toml` with `[spool] dir var/deploy/spool`, so
    the first recording of cve-2026-156441-gw-20261224T041402Z printed `claims recorded: 0 (spool
    now holds 0)` and an empty gateway.log while `var/deploy/spool` held that session's 8 claims -
    and exited 0 either way. The policy is the one artifact that names the live spool and map, so
    the recorder reads them from it: spool from `[spool] dir`, map from `[quarantine] map`, and the
    gateway log as the policy's sibling `gateway.log` (the layout both `var/lab-gw` and `var/deploy`
    use). Explicit flags win over the policy; a policy we cannot read falls back to the old
    `var/lab-gw` triplet, so a default-only run on an unrendered checkout behaves as before. The
    call you make here is which root a *relative* policy value resolves against: rendered relative
    paths (`--spool-dir var/deploy/spool`) are written relative to the repo root and the gateway
    resolves them from a cwd inside the repo, so REPO_ROOT is chosen over cwd - it is also the
    answer when the script is invoked by absolute path from elsewhere. `--db` is not derived:
    the policy has no key for it, and the friction-215 repro shows a correct record with the
    default db left in place.
    """
    legacy = {"spool": os.path.join(REPO_ROOT, "var", "lab-gw", "spool"),
              "map": os.path.join(REPO_ROOT, "var", "lab-gw", "tarpit-ips.map"),
              "gateway_log": os.path.join(REPO_ROOT, "var", "lab-gw", "gateway.log")}
    derived = policy_strings(args.policy)
    if os.path.isfile(args.policy):
        policy_dir = os.path.dirname(os.path.abspath(args.policy))

        def from_policy(value, fallback):
            """The policy's value, absolutised the way the renderer wrote it; else the fallback."""
            if not value:
                return fallback
            return value if os.path.isabs(value) else os.path.join(REPO_ROOT, value)

        legacy = {
            "spool": from_policy(derived.get(("spool", "dir")), legacy["spool"]),
            "map": from_policy(derived.get(("quarantine", "map")), legacy["map"]),
            "gateway_log": os.path.join(policy_dir, "gateway.log"),
        }
    for dest, key in (("spool", "spool"), ("map", "map"), ("gateway_log", "gateway_log")):
        if getattr(args, dest, None) is None:
            setattr(args, dest, legacy[key])
    return args


def manifest(args, session_dir):
    """Record what produced this session: commit, policy, store, which probe list, tool versions, hosts."""
    def git(*argv):
        """Run a git command in the repo and return its stdout, or "" when it fails."""
        code, out, _ = run(["git", "-C", REPO_ROOT] + list(argv))
        return out.decode().strip() if code == 0 else ""

    info = {
        "recorded_at": now(), "name": args.name, "url": args.url, "victim": args.victim,
        "probes_source": probes_source(args),
        "git_head": git("rev-parse", "HEAD"), "git_short": git("rev-parse", "--short", "HEAD"),
        "git_dirty": bool(git("status", "--porcelain")),
        "policy_path": args.policy, "policy_sha256": "", "store_sha256": "",
        "gateway_binary": args.gateway, "gateway_version": git(),
    }
    for key, path in (("policy_sha256", args.policy),
                      ("store_sha256", os.path.join(REPO_ROOT, "controller", "signatures",
                                                    "signatures.yaml"))):
        try:
            with open(path, "rb") as handle:
                info[key] = sha256_bytes(handle.read())
        except OSError:
            pass
    for argv in (["curl", "-V"], ["--version"]):
        code, out, _ = run([args.gateway] + argv if argv[0] == "--version" else argv)
        if code == 0:
            info.setdefault("tool_versions", {})[" ".join(argv)] = out.decode().splitlines()[0]
    code, out, _ = run(["ssh", "-i", os.path.expanduser("~/.ssh/fleet_dispatch_key"), "-o",
                        "BatchMode=yes", "-o", "ConnectTimeout=8", args.victim.split(":")[0],
                        "sudo -n podman ps --format '{{.Names}} {{.Image}} {{.Status}}'"])
    info["victim_containers"] = out.decode().strip().splitlines() if code == 0 else []
    return info


def build_parser():
    """The argument parser, including the flag names the runbooks have actually been printed with.

    Friction-155. `lab/apps/php.md` told workers to pass `--probe-file` and `--victims`; the script
    accepted `--probes` and `--victim`, so the first recording attempt of CVE-2026-128988 ended with
    `error: unrecognized arguments: --probe-file lab/php-128988/session-probes.json` and exit 2, and
    the retry - which dropped the word it could not spell - recorded the built-in matrix. A command
    copied out of a runbook has to run, so the runbook names are aliases on the same two destinations
    and `--probes`/`--victim` stay canonical (every other app doc and the usage block above use them).
    `--containers` is deliberately not added: it names nothing this script takes, because the manifest
    reads the victim's own containers over ssh. The parser is a function so the tests can parse the
    runbook's command line without recording a session (friction-25: the script had no tests at all).

    Friction-215. `--gateway-log`, `--spool` and `--map` no longer carry `var/lab-gw/*` defaults;
    their default is "unset", and `main()` fills the gap from the `--policy` file via
    `resolve_state()` (see its docstring for the ranking and the repro). `--policy` itself still
    defaults to `var/lab-gw/policy.toml`, so a bare invocation on this checkout resolves to exactly
    the paths it used to hardcode.
    """
    parser = argparse.ArgumentParser(description="Record a gateway-in-front session")
    parser.add_argument("--name", default="")
    parser.add_argument("--probes", "--probe-file", default="",
                        help="JSON file with the probe list; also accepted as --probe-file, the name "
                             "the app runbooks printed. The default matrix is for the Apache "
                             "victims, and a different target (WordPress) needs its own experiment "
                             "without editing this script")
    parser.add_argument("--url", default="https://127.0.0.1:8443")
    parser.add_argument("--victim", "--victims", default="",
                        help="user@host:/vhost/dir of the victim; also accepted as --victims, the "
                             "name the app runbooks printed")
    parser.add_argument("--no-victim-log", action="store_true",
                        help="the target has no access log we can read (a container serving from "
                             "stdout); skip the victim slice instead of pretending it is empty")
    parser.add_argument("--policy", default=os.path.join(REPO_ROOT, "var", "lab-gw", "policy.toml"))
    parser.add_argument("--gateway", default=os.path.expanduser(
        "~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway"))
    parser.add_argument("--gateway-log", default=None,
                        help="defaults to the gateway.log beside --policy (friction-215)")
    parser.add_argument("--spool", default=None,
                        help="defaults to [spool] dir from --policy (friction-215)")
    parser.add_argument("--map", default=None,
                        help="defaults to [quarantine] map from --policy (friction-215)")
    parser.add_argument("--db", default=os.path.join(REPO_ROOT, "var", "lab-gw", "state.db"))
    parser.add_argument("--drain", action="store_true", help="run the spool drain mid-session")
    parser.add_argument("--settle", type=float, default=0.0,
                        help="seconds to wait after the drain, to outlive the gateway's memo window "
                             "so a quarantine in the 'after' group can only be the map's doing")
    parser.add_argument("--replay", default="", help="replay a recorded session directory")
    parser.add_argument("--reset-map", action="store_true",
                        help="with --replay: delete the map first, because a replay inherits the "
                             "quarantine state the previous run left behind and a comparison that "
                             "starts from a different state is not a comparison")
    return parser


def main(argv=None):
    """Record one session, or replay a recorded one against a different URL."""
    args = build_parser().parse_args(argv)
    resolve_state(args)

    if args.replay:
        return replay(args)

    name = args.name or "front-%s" % datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    session_dir = os.path.join(SESSIONS, name)
    for sub in ("bodies", "raw", "spool", "victim"):
        os.makedirs(os.path.join(session_dir, sub), exist_ok=True)

    probes = PROBES
    if args.probes:
        with open(args.probes) as handle:
            probes = json.load(handle)
    victim = victim_log_source(args)
    offset = victim_log_offset(victim) if victim else 0
    gateway_offset = os.path.getsize(args.gateway_log) if os.path.exists(args.gateway_log) else 0
    gw_state = {"map": args.map, "spool": args.spool, "db": args.db}
    rows, drains = [], []
    seq = 0
    for probe in probes:
        if probe["group"] == "after" and args.drain and not drains:
            pre_drain = snapshot_spool(session_dir, args.spool)
            drains.append(dict(drain(session_dir, gw_state), claims_copied=pre_drain["copied"]))
            if args.settle:
                time.sleep(args.settle)
        seq += 1
        if "raw" in probe:
            rows.append(raw_probe(args.url, probe, os.path.join(session_dir, "raw"), seq))
        else:
            rows.append(curl_request(args.url, probe, os.path.join(session_dir, "bodies"), seq))

    spool = snapshot_spool(session_dir, args.spool)
    victim_log = victim_log_tail(victim, offset) if victim else ""
    rows = wire_check(rows, victim_log)
    with open(os.path.join(session_dir, "requests.jsonl"), "w") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")

    with open(os.path.join(session_dir, "victim", "access.log"), "w") as handle:
        handle.write(victim_log)

    gateway_log = ""
    try:
        with open(args.gateway_log) as handle:
            handle.seek(gateway_offset)
            gateway_log = handle.read()
    except OSError:
        pass
    with open(os.path.join(session_dir, "gateway.log"), "w") as handle:
        handle.write(gateway_log)

    info = manifest(args, session_dir)
    info.update(session_counts(rows, spool, drains))
    with open(os.path.join(session_dir, "session.json"), "w") as handle:
        json.dump(info, handle, indent=2, sort_keys=True)

    print("session: %s" % session_dir)
    print("probes: %s" % info["probes_source"])
    print("%3s %-9s %-6s %-32s %5s %7s %8s %s"
          % ("seq", "group", "src", "path", "stat", "seconds", "bytes", "deception"))
    for row in rows:
        print("%3d %-9s %-6s %-32s %5s %7s %8s %s" % (
            row["seq"], row["group"], row["source"].split(".")[-1], row["path"][:32],
            row["status"], row["time_total_s"], row["size_download"], row["deception"]))
    print(tally_line(rows, spool, victim_log, drains))
    return 0


def replay(args):
    """Re-send a recorded session's request list at a new URL and record the same schema."""
    source_dir = args.replay
    if args.reset_map and os.path.exists(args.map):
        os.remove(args.map)
        print("map cleared: %s" % args.map)
    with open(os.path.join(source_dir, "requests.jsonl")) as handle:
        rows = [json.loads(line) for line in handle if line.strip()]
    name = "%s-replay-%s" % (os.path.basename(source_dir.rstrip("/")),
                             datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    session_dir = os.path.join(SESSIONS, name)
    for sub in ("bodies", "raw", "spool", "victim"):
        os.makedirs(os.path.join(session_dir, sub), exist_ok=True)

    victim = victim_log_source(args)
    offset = victim_log_offset(victim) if victim else 0
    results = []
    for row in rows:
        probe = {"group": row["group"], "source": row["source"], "method": row["method"],
                 "path": row["path"], "ua": row["ua"], "note": row["note"],
                 "data": row.get("request_body") or None}
        if row["method"] == "RAW":
            results.append(raw_probe(args.url, dict(probe, raw=row["body_head"].encode().decode("latin-1")),
                                     os.path.join(session_dir, "raw"), row["seq"]))
        else:
            results.append(curl_request(args.url, probe, os.path.join(session_dir, "bodies"), row["seq"]))

    spool = snapshot_spool(session_dir, args.spool)
    victim_log = victim_log_tail(victim, offset) if victim else ""
    results = wire_check(results, victim_log)
    with open(os.path.join(session_dir, "requests.jsonl"), "w") as handle:
        for row in results:
            handle.write(json.dumps(row, sort_keys=True) + "\n")
    with open(os.path.join(session_dir, "victim", "access.log"), "w") as handle:
        handle.write(victim_log)
    info = manifest(args, session_dir)
    # Every session.json carries the same keys, so a diff between a recording and a replay is a
    # diff of behaviour and not of schema. The spool is snapshotted after the requests for the same
    # reason the recording does it then: a replay that counted the spool before sending anything could
    # only ever record 0 claims (friction-25, the replay half of the same counter).
    info.update(session_counts(results, spool, []))
    info["replayed_from"] = os.path.abspath(source_dir)
    with open(os.path.join(session_dir, "session.json"), "w") as handle:
        json.dump(info, handle, indent=2, sort_keys=True)

    print("replay: %s" % session_dir)
    for original, again in zip(rows, results):
        print("%3d %-32s %5s -> %5s  %6.3fs -> %6s  %s" % (
            original["seq"], original["path"][:32], original["status"], again["status"],
            float(original["time_total_s"] or 0), again["time_total_s"], again["deception"]))
    print(tally_line(results, spool, victim_log, []))
    return 0


if __name__ == "__main__":
    sys.exit(main())
