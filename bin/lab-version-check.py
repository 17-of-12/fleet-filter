#!/usr/bin/env python3
"""Compare each ledger entry's recorded victim version against the version the lab is actually serving.

Why this exists
---------------
On 2026-12-07 a verification attempt against the container recorded as WordPress 6.9.4 found it serving
7.1.5. Core had auto-updated, nothing pinned it, and the entry's advisory range was 6.9.x < 6.9.5 - so
the victim had been quietly outside the range the whole time, and any attempt against it would have been
an attempt against a patched install. The ledger was not lying about the exploit; it was lying about the
victim, which is worse because nothing in the tree could notice.

A manifest's `victim.version` is a claim about a running system, and claims about running systems rot.
This tool re-reads the claim from the running system over the network, with no ssh and no container
names, so it can run anywhere the lab is reachable.

What it can and cannot see
--------------------------
Version detection is per application and deliberately narrow:

* WordPress serves its own version in asset query strings (`...?ver=6.9.4`), so a front-page fetch is
  enough.
* An entry whose title names Apache, httpd or mod_http2 *is* the server that answers `Server:`, so
  that header is read for it.
* Anything else is `unknown`, deliberately: a PHP-FPM or Drupal victim behind Apache answers
  `Server: Apache/2.4.69`, which is the proxy's version and not the application's, and reading it as
  one is the mistake that cost eight false drifts on the first run of this tool. (The old wording here
  said anything else fell back to the `Server` header; that is the pre-fix behaviour, and `check()`
  no longer does it.)

When it cannot determine a version it says `unknown` and does not fail: a check that cries drift on
every un-instrumented app is a check people switch off.

Usage
-----
    bin/lab-version-check.py                 # every entry with a recorded victim
    bin/lab-version-check.py --only CVE-2026-63030
    bin/lab-version-check.py --json

Exit status: 0 when nothing drifted or nothing could be determined, 1 when a victim's version differs
from the manifest (the state that must be fixed before the next verification run).
"""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXPLOITS = os.path.join(REPO_ROOT, "lab", "exploits")

WP_ASSET_VERSION = re.compile(r"wp-includes/[^\"']+\?ver=([0-9]+(?:\.[0-9]+){1,3})")
HEADER_VERSION = re.compile(r"([0-9]+(?:\.[0-9]+){1,3})")


def manifests(only=None):
    """Yield (id, manifest) for every entry that records a victim address."""
    if not os.path.isdir(EXPLOITS):
        return
    for name in sorted(os.listdir(EXPLOITS)):
        path = os.path.join(EXPLOITS, name, "manifest.json")
        if not os.path.isfile(path):
            continue
        try:
            with open(path) as handle:
                entry = json.load(handle)
        except (OSError, ValueError):
            continue
        if only and entry.get("id", name) != only:
            continue
        victim = entry.get("victim") or {}
        if isinstance(victim, dict) and victim.get("ip") and victim.get("port"):
            yield entry.get("id", name), entry, victim


def fetch(url, timeout):
    """Return (headers, body) for a GET, or raise OSError with the reason it could not be read."""
    request = urllib.request.Request(url, headers={"User-Agent": "fleet-filter-lab-version-check"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.headers, response.read(65536).decode("utf-8", "replace")


def detect_version(headers, body, allow_header):
    """Say which version the response names, or None when it names none this tool understands.

    The probe has to know what it is looking at before it reads a version. The first run of this tool
    did not, and it reported eight false drifts: a PHP-FPM or Drupal victim behind Apache answers
    `Server: Apache/2.4.69`, which says nothing about the application, so comparing it to a recorded
    `8.4.26` produced a confident wrong answer - the one failure mode worse than `unknown`.

    So WordPress is detected from its own asset query string, and the `Server` header is consulted only
    for an entry whose title names Apache, httpd or mod_http2 - the same test `check()` applies when it
    sets `app_of`. Anything else is `unknown` with a reason.
    """
    match = WP_ASSET_VERSION.search(body)
    if match:
        return match.group(1), "wordpress"
    if not allow_header:
        return None, None
    server = headers.get("Server") if headers else ""
    if server:
        match = HEADER_VERSION.search(server)
        if match:
            return match.group(1), "server-header"
    return None, None


def check(entry_id, victim, timeout=8, title=""):
    """Compare one manifest's recorded version to the running victim and say what was observed."""
    url = "http://%s:%s/" % (victim.get("ip"), victim.get("port"))
    # The manifest's title decides whether the Server header is about the victim or about its proxy.
    if re.search(r"apache|httpd|mod_http2", title, re.IGNORECASE):
        victim = dict(victim, app_of="apache")
    recorded = str(victim.get("version") or "")
    result = {"id": entry_id, "url": url, "recorded": recorded, "live": None,
              "source": None, "verdict": "unknown", "detail": ""}
    try:
        headers, body = fetch(url, timeout)
    except (urllib.error.URLError, OSError, ValueError) as error:
        result["detail"] = "could not read the victim: %s" % error
        return result
    live, source = detect_version(headers, body, allow_header=victim.get("app_of") == "apache")
    result["live"], result["source"] = live, source
    if not live:
        result["detail"] = ("the response names no version this tool can read; no probe is known for "
                            "this application, so nothing is claimed")
        return result
    if not recorded:
        result["verdict"] = "unrecorded"
        result["detail"] = "the manifest records no victim version"
        return result
    # WordPress writes "6.9.4"; the recorded string may carry a distro suffix like "8.4.26-vuln".
    if recorded.split("-")[0] == live or recorded == live:
        result["verdict"] = "ok"
        return result
    result["verdict"] = "drift"
    result["detail"] = "recorded %s, serving %s" % (recorded, live)
    return result


def main(argv=None):
    """CLI entry point: print one line per entry and exit 1 when a victim has drifted."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--only", help="one entry id")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--timeout", type=float, default=8, help="seconds per victim (default 8)")
    args = parser.parse_args(argv)

    results = [check(entry_id, victim, args.timeout, entry.get("title") or "")
               for entry_id, entry, victim in manifests(args.only)]
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for result in results:
            print("%-18s %-8s %-26s %s" % (result["id"], result["verdict"],
                                           "%s -> %s" % (result["recorded"] or "-",
                                                         result["live"] or "-"),
                                           result["detail"]))
        drifted = [r for r in results if r["verdict"] == "drift"]
        if drifted:
            print("\n%d victim(s) drifted from the ledger. A verification run against a drifted victim "
                  "proves nothing about the advisory." % len(drifted))
    return 1 if any(r["verdict"] == "drift" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
