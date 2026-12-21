#!/usr/bin/env python3
r"""Probe the CVE-2026-146888 victims and write the evidence the store entry quotes.

Three modes, the same surface lab/micollab-146879/poc.py exposes:

    ./poc.py check   --target http://10.20.0.226:8172 --arm vuln
    ./poc.py exploit --target http://10.20.0.226:8172 --arm vuln
    ./poc.py both    --vuln http://10.20.0.226:8172 --patched http://10.20.0.226:8173

`check` asks the victim every request the lane's route table declares and compares the bytes it
sends back with the digest the arm spec records for that row. That comparison is the point of the
lane: an arm whose `--self-test` passes but whose socket answers something else is the failure
lab/apps/micollab.md records for the 146879 lane (a handler with no `do_GET` answered 501 while
both offline modes were green), and it is only visible by asking the socket.

`exploit` runs the vendored upstream PoC (lab/micollab-146888/ref/poc.py) as a subprocess against
the victim and records its own words and exit code. That is not a re-implementation of the decision:
the upstream script decides between VULNERABLE / NOT VULNERABLE / UNDETERMINED by measuring the
response against its own `--sleep` and by grepping the body for `code="1500"` / `code="4015"`, so
running it is the only way to say "the public exploit works here" rather than "our emulation agrees
with itself". The lane's arm answers in 1 second for a `$(sleep 1)` payload, so `--sleep 1` is the
default here and 10 (upstream's default) would work unchanged.

`both` runs `check` and `exploit` against both arms and writes the two artefacts the store entry's
`verify:` text and the ledger manifest cite:

    probes/measured.json      every probe: {variant, arm, method, request, status, sha256, seconds}
                              - one row per (route, declaring variant, arm), the shape
                              gen_store_entry.measure_text() reads
    probes/exploit-both.txt   the transcript: both arms' probe tables and both PoC verdicts

Every request probed comes from `gen_store_entry.routes_document()`, so the store's fixtures, the
victim's table and this probe list are one list (the rule lab/iis-145705 and lab/dotnet-142748
record after their store and vhost disagreed).
"""

import argparse
import datetime
import hashlib
import http.client
import json
import os
import re
import string
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gen_store_entry as gse                                # noqa: E402  the tables and the entry

PROBES = os.path.join(HERE, "probes")
MEASURED = os.path.join(PROBES, "measured.json")
TRANSCRIPT = os.path.join(PROBES, "exploit-both.txt")
REF_POC = os.path.join(HERE, "ref", "poc.py")
CVE = gse.CVE
DEFAULT_VULN = "http://%s:%s" % (gse.ARM_TABLE["vuln"]["ip"], gse.ARM_TABLE["vuln"]["port"])
DEFAULT_PATCHED = "http://%s:%s" % (gse.ARM_TABLE["patched"]["ip"], gse.ARM_TABLE["patched"]["port"])
USER_AGENT = "cve-2026-146888-lane-poc"
# The characters `http.client` sends as-is in a request-target. Anything else has to go on the wire
# percent-encoded - the reference PoC's `urlencode` does the same thing - with one rule: a row
# already declared in encoded form (`legid=%24%28sleep%201%29`) must be sent byte for byte, or it
# stops being the row it names (the lab/micollab-146879 friction-161 class of bug), so `%` is left
# alone here and only the genuinely illegal characters (a raw space in `legid=$(sleep 1)`) are
# escaped. The victim decodes the query before it looks the row up, so both spellings hit one row.
# The set is RFC 3986's unreserved plus the gen-delims/sub-delims a request-target may carry (`_`
# belongs here: an early version left it out and escaped `call_callid` into `call%5Fcallid`, which
# is a different query and therefore a different row - the probe answered 404 for a row the arm
# serves). `#` stays escaped always, or the server would see a fragment instead of a query.
WIRE_SAFE = set(string.ascii_letters + string.digits + "/?=&%~-_!$'()*,;:++.") - {"#"}


def wire_target(target):
    """The request-target to send for a declared target, leaving existing escapes untouched."""
    return "".join(c if c in WIRE_SAFE else "%%%02X" % ord(c) for c in target)


def sha256_bytes(data):
    """sha256 of raw bytes - the digest shape the arm specs and the store both record."""
    return hashlib.sha256(data).hexdigest()


def request_target(route):
    """The request-target (path[?query]) a routes.json row asks for, without its method."""
    return route["request"].split(" ", 1)[1]


def probe_raw(base, target, method="GET", headers=None, timeout=60, source_address=None):
    """One HTTP request as a dict: status, bytes, sha256, response headers, body text, seconds.

    `http.client` rather than `curl`, and no redirect following: this app's `/` answers 302, so a
    curl-based probe would record `/awv/`'s bytes for `/` and never show the redirect the arm spec
    records (the `lab/apps/apache.md` lesson about normalised request targets).

    `source_address` is what `gw-ab.py` passes to give each probe its own client address: the
    gateway quarantines per *source* (`on_quarantined = "inline"`, `map_memo_ttl = 300`), so every
    probe from an already-claimed address is answered from the memo rather than by the rule under
    test (`lab/apps/apache.md` records that failure mode; `lab/apps/dlink.md` the case where one
    claimed address read 40 rows as claims from one rule).
    """
    host, _, port = base.partition("://")[2].partition(":")
    port = int(port or 80)
    connection = http.client.HTTPConnection(host, port, timeout=timeout,
                                            source_address=source_address)
    try:
        started = time.monotonic()
        connection.request(method, target, headers={**(headers or {}), "User-Agent": USER_AGENT})
        response = connection.getresponse()
        body = response.read()
        elapsed = time.monotonic() - started
    finally:
        connection.close()
    return {"method": method, "request": target, "headers": dict(headers or {}),
            "status": response.status, "bytes": len(body), "sha256": sha256_bytes(body),
            "response_headers": dict(response.getheaders()),
            "body_text": body.decode("utf-8", "replace"), "seconds": round(elapsed, 4)}


def probe(base, target, method="GET", headers=None, timeout=60, source_address=None):
    """The same request as the four-tuple the arm checks use: (status, body, sha256, seconds).

    The elapsed time is part of the record rather than a log line because for this CVE latency *is*
    the observable - the upstream PoC decides VULNERABLE by comparing it with its `sleep` value.
    """
    result = probe_raw(base, target, method, headers, timeout, source_address)
    return result["status"], result["body_text"].encode("utf-8"), result["sha256"], result["seconds"]


VCS_RESPONSE = re.compile(r"<vcs_call_response[^>]*code=\"([0-9]+)\"")


def classify(result):
    """Who answered, and with what - the field `gw-ab.py` records per probe.

    The `x-fleet-filter-deception` header is the gateway's own answer (`X-Fleet-Filter-Deception:
    exploit-probe;drip_ms=...`); a request the gateway *proxied* carries no such header, which is the
    only thing that tells the two arms of an A/B apart from a response alone.
    """
    lowered = {k.lower(): v for k, v in result["response_headers"].items()}
    if "x-fleet-filter-deception" in lowered:
        return "gateway-inline(%s)" % lowered["x-fleet-filter-deception"]
    if result["status"] == 302 and lowered.get("location") == "/awv/":
        return "app-redirect"
    match = VCS_RESPONSE.search(result["body_text"])
    if match:
        return "vcs-call(code=%s)" % match.group(1)
    if "<title>AWV</title>" in result["body_text"]:
        return "awv-page"
    if result["status"] == 404:
        return "http-404"
    return "other(%d)" % result["status"]


def check_arm(base, arm):
    """Ask the arm every route its own spec declares; return one result row per (route, variant).

    A route no variant declares (the landing page, the catch-all) is still probed, with an empty
    `variant`, because the benign control the A/B needs is exactly the request the rule does not
    claim - and because the row's digest is the only proof that the socket and the table agree.
    """
    spec = json.load(open(os.path.join(HERE, "app", "arms", "%s.json" % arm), encoding="utf-8"))
    # The arm spec is the only place that records which headers a row requires (the session cookie on
    # the authenticated family); routes.json names the request, the spec says how to ask for it.
    required = {row["request"]: dict(row.get("required_headers") or {}) for row in spec["rows"]}
    rows = []
    for route in gse.routes_document()["routes"]:
        target = request_target(route)
        expected = route["arms"][arm]
        status, _body, digest, seconds = probe(base, wire_target(target), route["method"],
                                               required.get(route["request"], {}))
        for variant in route["declared_by"] or [""]:
            rows.append({
                "variant": variant,
                "arm": arm,
                "method": route["method"],
                "request": target,
                "wire": wire_target(target),
                "status": status,
                "sha256": digest,
                "seconds": round(seconds, 4),
                "declared_status": expected["response_status"],
                "declared_sha256": expected["response_body_sha256"],
                "matches_spec": status == expected["response_status"]
                                and digest == expected["response_body_sha256"],
            })
    return rows


def run_reference_poc(base, arm, sleep=1):
    """Run the vendored upstream PoC against one arm and capture its verdict verbatim.

    The script exits 0 VULNERABLE, 1 NOT VULNERABLE, 2 UNDETERMINED (lab/micollab-146888/ref/poc.py);
    the lane records the exit code next to the sentence that produced it, so the claim is the
    upstream tool's own output rather than this lane's summary of it.
    """
    argv = [sys.executable, REF_POC, base, "--call-id", gse.KNOWN_CALL_ID, "--sleep", str(sleep)]
    completed = subprocess.run(argv, capture_output=True, text=True, check=False)
    output = (completed.stdout + completed.stderr).strip()
    verdict = output.splitlines()[-1] if output else ""
    return {
        "arm": arm,
        "command": " ".join(argv[1:]),
        "exit_code": completed.returncode,
        "output": output,
        "verdict": verdict,
        "expected_exit": {"vuln": 0, "patched": 1}[arm],
        "matches_expectation": completed.returncode == {"vuln": 0, "patched": 1}[arm],
    }


def check_text(base, arm, rows):
    """The human-readable form of one arm's probe table."""
    lines = ["# %s %s" % (arm, base), "# expected columns: the arm spec's own recorded answer"]
    for group in sorted({row["variant"] for row in rows}):
        lines.append("\n## variant %s" % (group or "(declared by no variant - benign control)"))
        for row in [r for r in rows if r["variant"] == group]:
            lines.append("  %s %s -> %s %s [%s] %.3fs %s" % (
                row["method"], row["request"], row["status"], str(row["sha256"])[:12],
                str(row["declared_sha256"])[:12], row["seconds"],
                "OK" if row["matches_spec"] else "DIFFERS-FROM-SPEC"))
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description="probe the CVE-2026-146888 victims")
    parser.add_argument("mode", choices=("check", "exploit", "both"),
                        help="check = ask every declared route; exploit = run the vendored PoC; "
                             "both = both arms, and write probes/measured.json")
    parser.add_argument("--target", help="http://host:port of the victim (check/exploit)")
    parser.add_argument("--arm", default="vuln", choices=("vuln", "patched"),
                        help="which arm --target is (default vuln)")
    parser.add_argument("--vuln", default=DEFAULT_VULN, help="the vulnerable victim's URL")
    parser.add_argument("--patched", default=DEFAULT_PATCHED, help="the fixed victim's URL")
    parser.add_argument("--sleep", type=int, default=1,
                        help="the PoC's sleep value (default 1: the arm's payload is $(sleep 1))")
    parser.add_argument("--out", default=None, help="write the transcript here")
    parser.add_argument("--json", dest="json_out", default=MEASURED,
                        help="write the machine-readable probe log here (default probes/measured.json)")
    args = parser.parse_args(argv)

    if args.mode == "both":
        targets = {"vuln": args.vuln, "patched": args.patched}
    else:
        if not args.target:
            parser.error("%s needs --target" % args.mode)
        targets = {args.arm: args.target}

    started = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    documents, probe_rows, exploits = [], [], []
    for arm, base in targets.items():
        if args.mode in ("check", "both"):
            rows = check_arm(base, arm)
            probe_rows.extend(rows)
            documents.append(check_text(base, arm, rows))
        if args.mode in ("exploit", "both"):
            result = run_reference_poc(base, arm, args.sleep)
            exploits.append(result)
            documents.append("# exploit %s %s\n$ python3 ref/poc.py %s\n%s\nexit %d (expected %d)\n"
                             % (arm, base, "--call-id %s --sleep %d" % (gse.KNOWN_CALL_ID, args.sleep),
                                result["output"], result["exit_code"], result["expected_exit"]))

    text = "\n".join(documents)
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text)
    elif args.mode == "both":
        os.makedirs(PROBES, exist_ok=True)
        with open(TRANSCRIPT, "w", encoding="utf-8") as handle:
            handle.write(text)

    if args.mode == "both" and probe_rows:
        timing = "; ".join("%s: %s (exit %d)" % (e["arm"], e["verdict"], e["exit_code"])
                           for e in exploits)
        payload = {
            "schema": 1,
            "cve": gse.CVE,
            "started": started,
            "targets": targets,
            "probes": probe_rows,
            "timing": timing or None,
            "exploits": exploits,
            "reference_poc": {"path": "lab/micollab-146888/ref/poc.py",
                              "sha256": sha256_bytes(open(REF_POC, "rb").read())},
        }
        os.makedirs(os.path.dirname(os.path.abspath(args.json_out)), exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
    if args.mode != "both" and not args.out:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
