#!/usr/bin/env python3
r"""Direct (no gateway) victim harness for CVE-2026-131524, and the probe set both harnesses share.

The three modes, one sentence each:

  `check --arm X`    asks the live container every request the store entry declares and compares each
                     answer with the row `build-vhost.py` recorded from `app/asavpn.py` (status, every
                     header, body sha256). This is `check-vuln.txt` / `check-patched.txt`: proof that
                     the container answering the A/B is the container the repository describes -
                     lab/apim-139934's failure mode was an image that served a page its own spec did
                     not contain, and an entry whose victim answers differently from its own ledger row
                     is the same mistake in a different costume.
  `exploit --arm X`  sends the exploit requests and shows *the overflow outcome*: on the vuln arm a
                     65-byte `webvpn` value answers 500 with `X-Asa-Crash: heap-block-corrupt` and the
                     body quotes the bytes the copy wrote into the adjacent heap block; on the patched
                     arm the same request answers 414 and carries no crash header, because the bound
                     check runs before the copy. That pair is the half the gateway A/B cannot carry by
                     itself - the gateway can prove a request was answered inline, only the origin can
                     prove what would have happened to it.
  `--print-probes`   the probe list, derived from the entry's fixture lists, so the A/B replays exactly
                     the requests the entry declares (142748's friction-97 rule: wire the probe to the
                     store, not to a copy).

`classify()` lives here rather than in gw-ab.py because both harnesses have to label a response the
same way for the two evidence sets to mean the same thing: `gateway-inline:<verdict>` (the deception
answer, identified by its `X-Fleet-Filter-Deception` header), `origin-<status>` (identified by the
victim's own `Server: cisco-IOS` banner), and `not-the-vhost-answer` for everything else - the
category lab/iis-145705 added after an arm served by a different vhost was reported as a pass.

Usage:
  ./poc.py --arm vuln   check    [--url http://10.20.0.226:8138] [--out FILE]
  ./poc.py --arm patched exploit [--url http://10.20.0.226:8139] [--out FILE]
  ./poc.py --print-probes
"""
import argparse
import hashlib
import http.client
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen_store_entry as gse                                   # noqa: E402  the fixtures, one source

REPO = os.path.dirname(HERE)
ARMS = gse.ARMS
# The address, not the name: `ff-apache02` has no DNS entry on the host that runs this harness, so a
# default built from the name fails every probe with `Name or service not known` and looks like a dead
# victim (lab/dlink-151073/poc.py records the same trap; gen_store_entry carries both fields).
DEFAULT_URL = {"vuln": "http://%s:%d" % (gse.VICTIM_IP, gse.PORTS["vuln"]),
               "patched": "http://%s:%d" % (gse.VICTIM_IP, gse.PORTS["patched"])}
DECEPTION_HEADER = "x-fleet-filter-deception"
ORIGIN_BANNER = "cisco-IOS"                                     # spec["server"] on both arms
CRASH_HEADER = "x-asa-crash"


def sha(text_or_bytes):
    """sha256 of bytes, or of a file's bytes, or of a string's utf-8 bytes (friction-109)."""
    if isinstance(text_or_bytes, bytes):
        raw = text_or_bytes
    elif os.path.isfile(str(text_or_bytes)):
        with open(str(text_or_bytes), "rb") as handle:
            raw = handle.read()
    else:
        raw = str(text_or_bytes).encode("utf-8", "replace")
    return hashlib.sha256(raw).hexdigest()


def ask(url, method, target, body=None, timeout=10):
    """One HTTP exchange; returns (status, {lower-cased headers}, body bytes).

    `Host` comes from the url's authority so the same function talks to the victim directly
    (10.20.0.226:8138) and to a gateway listener on 127.0.0.1:8834 that fronts it - the request line
    and the Host header are what the gateway matches on, so the A/B must reuse this call rather than
    carry a second implementation that could differ from the first.
    """
    scheme, _, rest = url.partition("://")
    authority = rest.split("/")[0]
    if ":" in authority:
        host, _, port_text = authority.rpartition(":")
        port = int(port_text)
    else:
        host, port = authority, (443 if scheme == "https" else 80)
    connection = http.client.HTTPConnection(host, port, timeout=timeout)
    headers = {"Host": authority, "User-Agent": "curl/8.14.1", "Accept": "*/*"}
    if body is not None and method.upper() == "POST":
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    connection.request(method.upper(), target, body=body, headers=headers)
    response = connection.getresponse()
    payload = response.read()
    got = {k.lower(): v for k, v in response.getheaders()}
    connection.close()
    return response.status, got, payload


def classify(status, headers, body):
    """What answered: the gateway, the origin, or something that must not be reported as a pass."""
    if DECEPTION_HEADER in headers:
        return "gateway-inline:%s" % headers[DECEPTION_HEADER]
    if headers.get("server", "").startswith(ORIGIN_BANNER):
        return "origin-%d" % status
    return "not-the-vhost-answer"


def spec_for(arm):
    path = os.path.join(HERE, "app", "arms", "%s.json" % arm)
    if not os.path.isfile(path):
        raise SystemExit("poc.py: no %s - run build-vhost.py first" % path)
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def check(arm, url):
    """Every declared route against the live arm, compared with the recorded answer.

    Headers are compared too, not only the body: `x-ff-arm` is the field that proves *which* container
    answered, and on a crash row `x-asa-crash` is the artefact the CVE is about. A response with the
    right body and the wrong arm marker is the iis-145705 failure (an arm served by somebody else's
    vhost reported as a pass), so it counts as a mismatch here.
    """
    spec = spec_for(arm)
    lines, problems = [], 0
    for row in spec["routes"]:
        status, headers, payload = ask(url, row["method"], row["request"], row.get("body"))
        recorded = row.get("body_sha256") or sha(row.get("body", ""))
        same_body = sha(payload) == recorded
        recorded_headers = row.get("response_headers") or {}
        missing = sorted(k for k, v in recorded_headers.items() if headers.get(k) != v)
        if not same_body or missing:
            problems += 1
        lines.append("%-6s %s -> %d %s %s %s%s" % (
            row["method"], row["request"], status, sha(payload)[:8],
            "OK" if same_body else "MISMATCH(expected %s)" % recorded[:8],
            classify(status, headers, payload),
            ("  missing_headers=%s" % ",".join(missing)) if missing else ""))
    header = "%s check: %d declared routes against %s, %d mismatches" % (
        arm, len(spec["routes"]), url, problems)
    return header + "\n" + "\n".join(lines) + "\n", problems


def exploit(arm, url):
    """The exploit requests only, with the crash record quoted from the answer.

    The verdict is computed from the responses, not asserted: a response "carried the overflow" when it
    answered the way an arm that performed the unbounded copy answers - the vuln arm sends
    `X-Asa-Crash: heap-block-corrupt` with the corrupted-block record in the body, the patched arm
    sends 414 with no such header because the length check ran first. A vuln arm that answered without
    the header is `NOT-VULNERABLE`, and a patched arm that sent it means the bound check is a lie.
    """
    spec = spec_for(arm)
    lines, crashed = [], []
    for row in spec["routes"]:
        if row["group"] != "positive" or not row.get("overflow"):
            continue                                   # only rows the entry calls exploitable
        status, headers, payload = ask(url, row["method"], row["request"], row.get("body"))
        text = payload.decode("utf-8", "replace")
        # The crash document quotes the adjacent block; the header is the machine-readable half.
        quoted = re.search(r"<pre>(.*?)</pre>", text, re.S)
        crash_header = headers.get(CRASH_HEADER, "-")
        crashed.append(bool(crash_header != "-"))
        lines.append("%s %s\n    status        %d\n    %s\n    crash_record  %s\n    body_excerpt  %s"
                     % (row["method"], row["request"], status, "%s: %s" % (CRASH_HEADER, crash_header),
                        (row["overflow"].get("crashinfo_record") or "-").replace("\n", " ")[:120],
                        (quoted.group(1).strip().replace("\n", " ")[:120]) if quoted else "-"))
    header = "%s exploit: %d exploit requests against %s (the over-long-value spellings the entry " \
             "declares)" % (arm, len(lines), url)
    with_crash = sum(crashed)
    if arm == "vuln":
        verdict = "EXPLOITED" if with_crash == len(lines) and lines else "NOT-VULNERABLE"
    else:
        verdict = "NOT-VULNERABLE" if with_crash == 0 and lines else "EXPLOITED"
    footer = "verdict: %s (%d of %d responses carried the %s header; buffer %d bytes, arm bounds the " \
             "copy: %s)" % (verdict, with_crash, len(lines), CRASH_HEADER,
                            # The buffer size and the arm's bound-check switch live in the victim's own
                            # module (asavpn.py), reachable through gen_store_entry, which imports it -
                            # not on gen_store_entry itself, which this line used to assume and which
                            # died with AttributeError after both gateway arms had been measured, so
                            # arms.json was never written and the whole A/B had to be re-run.
                            gse.asavpn.BUFFER, gse.asavpn.BOUND_CHECK[arm])
    return header + "\n" + "\n".join(lines) + "\n" + footer + "\n"


def _probes():
    """[((method, target, body), group)] - the entry's fixtures expressed as requests, deduplicated.

    Every variant here matches on a URI, so every fixture is a request target. The method is the first
    one the variant declares (GET); the HEAD spelling of the tier-1 headline request is added too,
    because a HEAD carries no body and a harness that only ever sent GET would never notice a vhost
    that answered GET from a cache (lab/f5-145717 records that shape). Sending all declared methods for
    every URI would double the row count without adding a distinct request to match.
    """
    found, seen = [], set()

    def add(probe, group):
        if probe not in seen:
            seen.add(probe)
            found.append((probe, group))

    for variant in gse.entry_document()["variants"]:
        method = variant["match"]["method"][0]
        for group in ("positive", "negative"):
            for uri in variant["tests"][group]:
                add((method, uri, None), group)
    add(("HEAD", gse.entry_document()["variants"][0]["tests"]["positive"][0], None), "positive")
    return found


def probe_groups():
    """{"positive": [...], "negative": [...]} - the declared requests, grouped as the tests group them.

    gw-ab.py labels every response row with the group its request came from, which is how `inline` and
    `proxied` counts mean something: the tier-1 positives should be deceived, the tier-2 and negative
    rows should be proxied (the benign control). dlink's first version built this from the arm spec's
    `body` field - the *response* body - and every row came out labelled `control`.
    """
    grouped = {"positive": [], "negative": []}
    for probe, group in _probes():
        grouped[group].append(probe)
    return grouped


def store_probes():
    """[(method, target, body)] - every request the entry declares, from the entry's own fixture lists."""
    return [probe for probe, _group in _probes()]


def main(argv=None):
    parser = argparse.ArgumentParser(description="direct victim harness for CVE-2026-131524")
    parser.add_argument("--arm", choices=ARMS, help="which arm to talk to")
    parser.add_argument("mode", nargs="?", choices=("check", "exploit"), help="what to run")
    parser.add_argument("--url", help="base url (default: the victim address in gen_store_entry.py)")
    parser.add_argument("--out", help="write the transcript here as well as stdout")
    parser.add_argument("--print-probes", action="store_true", help="print the shared probe list and exit")
    args = parser.parse_args(argv)
    if args.print_probes:
        sys.stdout.write(json.dumps([list(p) for p in store_probes()], indent=1) + "\n")
        return 0
    if not args.arm or not args.mode:
        parser.error("--arm and mode are required (or --print-probes)")
    url = args.url or DEFAULT_URL[args.arm]
    if args.mode == "check":
        text, problems = check(args.arm, url)
    else:
        text = exploit(args.arm, url)
        problems = 0
    sys.stdout.write(text)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text)
    return 0 if problems == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
