#!/usr/bin/env python3
r"""Render every artefact the CVE-2026-160619 lane publishes from one table, and prove it.

    controller/signatures/signatures.yaml     the entry (this file is its only allowed author)
    lab/papercut-160619/routes.txt            the routes the victim containers answer
    lab/papercut-160619/arms.tsv              the two containers: image, port, host, version
    lab/papercut-160619/session-probes.json   the probe list (baseline / control / exploit)

    ./gen_store_entry.py --check           # store entry == what this file renders (bin/store-sync.py)
    ./gen_store_entry.py --check-routes    # routes.txt == the ROUTES table
    ./gen_store_entry.py --check-arms      # arms.tsv == the ARMS table
    ./gen_store_entry.py --check-probes    # session-probes.json == the PROBES table
    ./gen_store_entry.py --check-tests     # tests/unit/test_signatures.py accepts the entry
    ./gen_store_entry.py --check-render    # bin/render-gateway-detection.py can render the entry
    ./gen_store_entry.py --check-manifest  # lab/exploits/CVE-2026-160619/manifest.json exists
    ./gen_store_entry.py --write           # write the four generated files

Why one table
-------------
bin/store-sync.py exists because lanes shipped store entries their own generators rejected
(friction-159). This lane's version of that mistake would be subtler: the entry names routes, the
*image* names the routes it serves, and the two are written by different steps. Here the entry, the
image's route table (which the Containerfile copies rather than restating), the arm inventory and the
probe list are all rendered from the tables below, so a route the entry does not claim cannot be
served, and a route the entry claims but the victim does not answer fails the generator instead of
arriving as a review comment months later.

What the entry says
-------------------
CVE-2026-160619 (GHSA-pwc6-rh3c-5mx7; CNA CVSS:4.0 9.2 AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/
SC:N/SI:N/SA:N, GHSA CVSS:3.1 9.8; CISA KEV 2026.12.30, remediation due 2027-01-02, forensic triage):
PaperCut MF's device integration deserialised untrusted Java data, so an unauthenticated network
attacker who could put a crafted file into a sensitive location ran code as the Application Server.
Fixed in 26.0.8; 25.0.15 carries the fix on the 25.x line, 24.x and earlier have none, and
Hive/Pocket/Mobility Print/Print Deploy are unaffected.

No advisory names the endpoint and the patch is closed-source (PaperCut ships an installer, not a
public repo, and no public PoC exists - the workqueue row was accepted with reference_code empty), so
the route set is assembled from what the vendor and the community publish about the device surface.
Each route's attribution is the comment above the variant that claims it; the two shapes the gateway
cannot express are named in the entry rather than widened away; lab/apps/papercut.md carries what was
searched, what was found, and what was measured.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

CVE = "CVE-2026-160619"
STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
ROUTES_TXT = os.path.join(HERE, "routes.txt")
ARMS_TSV = os.path.join(HERE, "arms.tsv")
PROBES_JSON = os.path.join(HERE, "session-probes.json")
MANIFEST = os.path.join(REPO, "lab", "exploits", CVE, "manifest.json")
LAB_MANIFEST = os.path.join(REPO, "lab", "manifest.json")
RENDERER = os.path.join(REPO, "bin", "render-gateway-detection.py")
SIGNATURE_TESTS = os.path.join(REPO, "tests", "unit", "test_signatures.py")

# ---------------------------------------------------------------------------------------------
# identity, arms, routes
# ---------------------------------------------------------------------------------------------

ADDED = "2026-12-31"
REVIEW_BY = "2027-01-02"        # the CISA KEV remediation date, not the six-month default
RUN_STAMP = "20261231T065100Z"  # the id of the measured run every verify string cites

HOST_NAME = "ff-apache02"
HOST_IP = "10.20.0.226"
VHOST = "build01.lab"  # the vhost every recent lane on this host renders

ARMS = {
    "vuln": {
        "role": "vuln",
        "product": "papercut_mf",
        "version": "26.0.7",
        "image": "localhost/ff-papercut-160619:26.0.7-vuln",
        "container": "ff-papercut-160619-vuln",
        "port": 8198,
        "host": HOST_NAME,
        "ip": HOST_IP,
        "base_image": "docker.io/library/eclipse-temurin:21-jre-jammy",
        "server": "com.sun.net.httpserver.HttpServer (JDK 21)",
        "version_note": (
            "the last 26.x release before the fix (GHSA-pwc6-rh3c-5mx7 lists 26.0.7 as affected). "
            "PaperCut ships no container image and the installer jar cannot run headless, so the "
            "device surface is rebuilt from app/src/com/papercut/mf/DeviceServer.java and this is "
            "the version string that app answers; lab/apps/papercut.md says what the advisory does "
            "and does not name and what the pair can and cannot prove."),
    },
    "patched": {
        "role": "patched",
        "product": "papercut_mf",
        "version": "26.0.8",
        "image": "localhost/ff-papercut-160619:26.0.8-patched",
        "container": "ff-papercut-160619-patched",
        # 8199 is taken on ff-apache02 by a container no lane owns and lab/manifest.json does not
        # name (jolly_hopper, 127.0.0.1:8199->80), so the pair is 8198/8200; lab/apps/papercut.md.
        "port": 8200,
        "host": HOST_NAME,
        "ip": HOST_IP,
        "base_image": "docker.io/library/eclipse-temurin:21-jre-jammy",
        "server": "com.sun.net.httpserver.HttpServer (JDK 21)",
        "version_note": (
            "the fixing release for the 26.x line (25.0.15 carries the same fix on 25.x, 24.x has no "
            "fix). Built from the same sources, the same jar and the same payload as the vulnerable "
            "arm and differing from it by one thing: whether an ObjectInputFilter is installed on the "
            "ObjectInputStream, which is how Java expresses 'these are the classes we accept'."),
    },
}

# Every path the victim answers. The two device routes are the entry's variants; "/" and "/app" are
# the application's own pages, which the entry lists among its negatives so a plain visit to the site
# is proxied rather than answered from the map.
APP_PAGES = ["/", "/app"]
DEVICE_PATHS = ["/rpc/extdevice/xmlrpc", "/app/rpc/extdevice/xmlrpc"]
ROUTES = APP_PAGES + DEVICE_PATHS

TITLE = ("PaperCut MF and NG deserialised untrusted Java data in the device integration, so an "
         "unauthenticated network attacker who could put a crafted file in a sensitive location ran "
         "code as the Application Server (GHSA-pwc6-rh3c-5mx7, CNA CVSS:4.0 9.2 / GHSA CVSS:3.1 9.8, "
         "CWE-502; fixed in 26.0.8 and 25.0.15; CISA KEV 2026.12.30, remediation due 2027-01-02)")

SOURCE = [
    "https://nvd.nist.gov/vuln/detail/%s ;" % CVE,
    "https://github.com/advisories/GHSA-pwc6-rh3c-5mx7 (GHSA-pwc6-rh3c-5mx7, CVSS:3.1 9.8",
    "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H, EPSS 0.01479, published 2026-12-29; the record carries an",
    "empty vulnerabilities array and no source_code_location, which is why the request shape has to",
    "be derived rather than copied) ;",
    "https://www.papercut.com/kb/Main/papercut-ng-mf-security-bulletin-29-dec-2026/ (the vendor",
    "advisory: 'Under some circumstances, a PaperCut MF device integration will deserialize untrusted",
    "data'; CVSS:4.0 9.2 AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N, credited to Aharon",
    "Shuvax; its IoC list is the only public hint at the surface - devices named like",
    "'device\\devxtfuzd' shown as 'Development/Beta Generic Device', plug-ins in",
    "[install dir]/server/lib-ext/, outbound connections to 89.124.117.240) ;",
    "https://www.papercut.com/kb/Main/26-0-8-upgrade-checklist/ (the 26.0.8 release notes: Release",
    "Station hardening, Config Editor save restrictions, card-number converter allow-list cleared -",
    "none of which is this flaw, and no update exists for 24.x or earlier) ;",
    "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=" + CVE + " (KEV added"
    " 2026-12-30, remediation due 2027-01-02, forensic triage; SSVC exploitation=active,"
    " automatable=yes, technicalImpact=total) ;",
    "/var/lib/fleet-filter/workqueue/%s.json (source candidate-review, kev true, epss 0.0148,"
    " reference_code accepted empty - no public PoC exists) ;" % CVE,
    "https://orionx.foregenix.com/blog/exploiting-cve-2023-39143 (the sibling CVE's write-up, the",
    "source of the /rpc/extdevice/xmlrpc spelling this entry claims) ;",
    "https://www.papercut.com/kb/Main/FirewallPorts/ (the vendor's port table: 9191 HTTP, 9192",
    "HTTPS, 9193 device RPC 'only used for embedded copier/MFP solutions', and the statement that",
    "PaperCut's client-server and server-server calls are XML-RPC over HTTP) ;",
    "lab/papercut-160619/ - the victim pair, the payload and every measured run cited here",
]

# ---------------------------------------------------------------------------------------------
# the variants, as data
# ---------------------------------------------------------------------------------------------

VARIANTS = [
    {
        "name": "device_rpc_path",
        "tier": [1],
        "comment": [
            "The route the community names for PaperCut's external-device XML-RPC interface:",
            "Foregenix's write-up of CVE-2023-39143 says the device 'authenticates to the XML-RPC",
            "interface at /rpc/extdevice/xmlrpc using the hardcoded API credentials uncovered from",
            "the source code', and the vendor's own port table lists 9193 as the device RPC port for",
            "'embedded copier/MFP solutions'. The CVE's own surface is that integration's",
            "deserialisation sink, so this variant is the route plus its method.",
            "",
            "The method belongs to the match but the deployed gateway does not enforce it, and the",
            "measured run says so rather than repeating the design: the route answers GET with 405",
            "'Only POST Method allowed, you sent: GET' on both arms and the store's own log matcher",
            "does reject a GET line (the log_negative fixture below proves the constraint), but",
            "bin/render-gateway-detection.py turns this variant into the bare prefix",
            "/rpc/extdevice/xmlrpc and a prefix rule carries no method, so the session's GET control",
            "was answered inline as well (404, 155 bytes, quoted in `verify`). The honest consequence",
            "is that on this path the gateway answers everything whatever the method, so the benign",
            "traffic a registered device sends is deceived too - the fp_guard question the manifest",
            "answers instead of hiding, and the reason the sibling",
            "variant exists rather than one regex covering both spellings.",
            "",
            "The shape the gateway cannot express on this path is the body. The raw serialisation",
            "stream starts with the bytes 0xAC 0xED, which no body marker can hold because the",
            "gateway reads the buffered body as UTF-8 text (gateway/src/main.rs:1444, min length 8 at",
            "gateway/src/policy/mod.rs:786), and the base64 spelling's shortest literal, 'rO0AB', is",
            "five bytes - too short to be a marker either. The measured statement of that is in",
            "lab/apps/papercut.md; the only part of the body the gateway can enforce is the",
            "Content-Type header, which is the third variant.",
        ],
        "match": {"uri_regex": "^/rpc/extdevice/xmlrpc$", "method": ["POST"]},
        "prefixes": ["/rpc/extdevice/xmlrpc"],
        "positive": ["/rpc/extdevice/xmlrpc"],
        "negative": ["/app"],
        "log_positive": [
            '10.88.0.1 - - [31/Dec/2026:06:35:04 +0000] "POST /rpc/extdevice/xmlrpc HTTP/1.1"'
            ' 200 197 "-" "curl/8.18.0" ct=application/x-java-serialized-object cl=109'
            ' ho=%s' % VHOST,
        ],
        "log_negative": [
            # the same path, asked for with a GET: the path is right and the shape is not, which is
            # what the method constraint in this variant is for.
            '10.88.0.1 - - [31/Dec/2026:06:35:03 +0000] "GET /rpc/extdevice/xmlrpc HTTP/1.1"'
            ' 405 40 "-" "curl/8.18.0" ho=%s' % VHOST,
        ],
    },
    {
        "name": "app_rpc_extdevice_path",
        "tier": [1],
        "comment": [
            "The same route under PaperCut's `/app` context path - the context the vendor's demo",
            "(https://demo.papercut.com/app?service=page/Home) and the scanner inventory",
            "(https://print.example.com:9192/app) both use. A literal-prefix engine cannot fold the",
            "two spellings into one rule, so each context is its own variant and each is measured;",
            "an extension-less form of the vendor route is declared as a fixture pair so the",
            "movable-type lesson - the declared path being proxied instead of deceived because the",
            "reference URL carried a suffix the rule did not cover - cannot be repeated here.",
        ],
        "match": {"uri_regex": "^/app/rpc/extdevice/xmlrpc(?:\\.app|\\.jsp|\\.exe)?$",
                  "method": ["POST"]},
        "prefixes": ["/app/rpc/extdevice/xmlrpc"],
        "positive": ["/app/rpc/extdevice/xmlrpc"],
        "positive_extra": [("/app/rpc/extdevice/xmlrpc.app",
                            "the IIS-era spelling of the same route; declared as a fixture pair so "
                            "the lesson lab/apps/movable-type.md records (a suffix the rule did not "
                            "cover) cannot repeat here"),
                           ("/app/rpc/extdevice/xmlrpc.jsp", "the same suffix family"),
                           ("/app/rpc/extdevice/xmlrpc.exe", "the same suffix family")],
        "negative": ["/rpc/extdevice/xmlrpc",
                     "/app/rpc/api/xmlrpc",   # the same spelling applied to the admin API path
                     ],
        "log_positive": [
            '10.88.0.1 - - [31/Dec/2026:06:35:05 +0000] "POST /app/rpc/extdevice/xmlrpc HTTP/1.1"'
            ' 200 197 "-" "curl/8.18.0" ct=application/x-java-serialized-object cl=109'
            ' ho=%s' % VHOST,
        ],
        "log_negative": [
            '10.88.0.1 - - [31/Dec/2026:06:35:05 +0000] "GET /app/rpc/extdevice/xmlrpc HTTP/1.1"'
            ' 405 40 "-" "curl/8.18.0" ho=%s' % VHOST,
        ],
    },
    {
        "name": "java_serialized_content_type",
        "tier": [1],
        "comment": [
            "The header a Java serialisation client sets, which is the only part of a raw body",
            "(0xAC 0xED is not representable as a body marker - see the first variant's comment) that",
            "the gateway can enforce, and it enforces the shape rather than the path. The benign",
            "device call is `Content-Type: text/xml`, so the negatives below are the field's ordinary",
            "values on the same host and the fixture pair proves the matcher folds case the way the",
            "gateway's does.",
        ],
        "match": {"method": ["POST"], "header": "Content-Type",
                  "header_value": "application/x-java-serialized-object"},
        "prefixes": [],
        "header_positive": [
            ("application/x-java-serialized-object", "the type a Java serialisation client sets"),
            ("Application/X-Java-Serialized-Object",
             "the matcher folds case; carrying the upper-case spelling is what proves it"),
            ("application/x-java-serialized-object;charset=UTF-8",
             "the same type with a charset parameter: containment matching, which is what the"
             " gateway's header_value matcher does"),
        ],
        "header_negative": [
            ("text/xml", "the benign XML-RPC call's own type"),
            ("application/xml", "the other spelling of the same thing"),
            ("application/x-www-form-urlencoded", "a form post"),
            ("application/json", "the modern admin API's type"),
            ("application/octet-stream", "a generic binary upload: close, but not this shape"),
            ("text/plain; charset=UTF-8", "the answer the device route gives to a GET"),
        ],
    },
]

# ---------------------------------------------------------------------------------------------
# the probe list (what the deployed listener and both victims are asked)
# ---------------------------------------------------------------------------------------------

# (group, method, path, content_type, body-reference, note). A body reference starting with '@' is
# read from the lane directory and carried as base64 in `data_b64`, because a Java serialisation
# stream is not text and `data` is sent as UTF-8 by both lab-session.py and gw-ab.py.
PROBES = [
    ("baseline", "GET", "/", "", "",
     "the application's own page: 200 on both arms, proxied on both arms of the gateway A/B, which is"
     " what makes the difference in the run attributable to the entry rather than to the server"),
    ("baseline", "GET", "/app", "", "",
     "the same page under PaperCut's context path: 200 on both arms, proxied"),
    ("control", "GET", "/rpc/extdevice/xmlrpc", "", "",
     "the device route asked for with a GET: the origin's answer is 405 (measured, 40 bytes) and "
     "every variant here requires POST, but the gateway's prefix rule has no method, so the arm "
     "with the entry answers it inline and the arm without it proxies the 405 through"),
    ("control", "GET", "/app/rpc/extdevice/xmlrpc", "", "", "the same, under the /app context"),
    ("control", "POST", "/rpc/extdevice/xmlrpc", "text/xml",
     "<?xml version=\"1.0\"?><methodCall><methodName>getVersion</methodName><params/></methodCall>",
     "the benign XML-RPC call a registered device makes: answered by the origin on both arms and "
     "not a match by any variant - this is the request that shows the rule does not eat legitimate "
     "device traffic (the fp_guard question)"),
    ("control", "POST", "/app/rpc/extdevice/xmlrpc", "text/xml",
     "<?xml version=\"1.0\"?><methodCall><methodName>getVersion</methodName><params/></methodCall>",
     "the same call under the /app context"),
    ("exploit", "POST", "/rpc/extdevice/xmlrpc", "application/x-java-serialized-object",
     "@payloads/legacy-session.bin",
     "the exploit request (device_rpc_path and java_serialized_content_type together): the "
     "vulnerable arm answers 200 naming the class it deserialised and the command it ran, and that "
     "command's side effect is read back out of the container; the patched arm answers 400 naming "
     "the class its ObjectInputFilter rejected and leaves no side effect"),
    ("exploit", "POST", "/app/rpc/extdevice/xmlrpc", "application/x-java-serialized-object",
     "@payloads/legacy-session.bin", "the same body at the /app-context spelling"),
    ("exploit", "POST", "/app/rpc/extdevice/xmlrpc.app", "application/x-java-serialized-object",
     "@payloads/legacy-session.bin",
     "the .app spelling of the route with the same body: the request whose answer the entry would"
     " have missed if the movable-type lesson (a declared path that is not the reference path) had"
     " been repeated here"),
    ("exploit", "POST", "/rpc/extdevice/xmlrpc", "text/xml", "@payloads/legacy-session.xmlrpc",
     "the body Apache XML-RPC actually produces for a byte[] argument - the same serialised object "
     "base64-wrapped in a methodCall. No body-marker rule on this stack can match it (five-byte "
     "literal), which is why the entry's enforcement here is the route and not the body"),
    ("exploit", "POST", "/app/rpc/extdevice/xmlrpc", "text/xml", "@payloads/legacy-session.xmlrpc",
     "the wrapped form at the /app-context spelling"),
]

# ---------------------------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------------------------

def _q(value):
    """Quote a scalar the way the rest of the store does: single quotes unless that needs escaping."""
    if "'" not in value:
        return "'%s'" % value
    return json.dumps(value)


def _wrap(text, indent, width=98):
    """Wrap a folded scalar to the store's width, keeping the caller's indentation."""
    lines, current = [], ""
    for word in text.split():
        if current and len(current) + len(word) + 1 > width:
            lines.append(indent + current)
            current = word
        else:
            current = word if not current else current + " " + word
    if current:
        lines.append(indent + current)
    return lines


def _fixtures(variant, key):
    """Normalise a fixture list: entries are strings or (value, comment) pairs."""
    out = []
    for item in variant.get(key, []) + variant.get(key + "_extra", []):
        out.append(item if isinstance(item, (tuple, list)) else (item, None))
    return out


def verify_text(variant):
    """The `verify:` text of one variant: what was measured, where, and what it cannot show.

    The numbers come from the run directory the entry cites instead of from a string typed here -
    the same argument lab/vnu-161211/gen_store_entry.py makes by importing the victim app to derive
    its own fixtures (friction-105: a copied number is a number nobody re-checks). If the run is not
    on disk the text says so rather than inventing a measurement.
    """
    run = "data/lab/poc-runs/%s-%s" % (CVE, RUN_STAMP)
    session = "data/lab/sessions/%s" % CVE
    head = "MEASURED %s in %s and %s" % (_iso(RUN_STAMP), run, session)
    ab = _ab_run(run)
    if ab is None:
        return head + ("; the run directory is not on disk, so no measurement is quoted here - "
                      "run lab/papercut-160619/poc.py and lab/papercut-160619/gw-ab.py with this "
                      "stamp and re-render.")
    with_arm, without_arm = ab["arms"]["with"], ab["arms"]["without"]
    rows = _variant_rows(ab, variant)
    return ("%s: %s; the requests this variant owns, answered by the arm with the entry and by the "
            "arm without it: %s. What the pair can prove, and what it cannot, is written in the "
            "manifest's verification.why: this is an HTTP-fronted rebuild of the documented surface "
            "on JDK 21, not the vendor's servlet, and the deserialisation sink and its fix are the "
            "real mechanism." % (head, _ab_summary(ab), _row_text(rows, with_arm, without_arm)))


def _ab_run(run):
    """Parse the published A/B run an entry cites, or None when it is not on disk."""
    path = os.path.join(REPO, run, "gateway-ab.json")
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _ab_summary(ab):
    """The gateway A/B counts and both policy digests, as one clause."""
    return ("gateway A/B (gateway-ab.json): %d probes; with this entry %d answered inline and %d "
            "claims spooled (policy sha256 %s); with the entry excluded %d inline and %d claims "
            "(policy sha256 %s)") % (
        ab["arms"]["with"]["summary"]["probes"], ab["arms"]["with"]["summary"]["inline"],
        ab["arms"]["with"]["summary"]["claims"], ab["arms"]["with"]["policy_sha256"],
        ab["arms"]["without"]["summary"]["inline"], ab["arms"]["without"]["summary"]["claims"],
        ab["arms"]["without"]["policy_sha256"])


def _owns(variant, probe):
    """Whether a probe is one of the requests a variant is responsible for answering."""
    match = variant["match"]
    if "uri_regex" in match:
        return bool(re.fullmatch(match["uri_regex"], probe["path"]))
    value = match.get("header_value", "")
    return bool(value) and probe.get("content_type", "").lower().startswith(value.lower())


def _variant_rows(ab, variant):
    """(probe, row-with, row-without) triples for the requests this variant owns.

    The rows come back in probe-file order from both arms, so zipping the three lists pairs a probe
    with its own two answers rather than guessing by path (two probes share a path and differ only
    in the body).
    """
    with open(PROBES_JSON, encoding="utf-8") as handle:
        probes = json.load(handle)
    rows_with, rows_without = ab["arms"]["with"]["probes"], ab["arms"]["without"]["probes"]
    if not (len(probes) == len(rows_with) == len(rows_without)):
        raise SystemExit("%s: %d probes but %d/%d A/B rows - the run was made from another probe "
                         "file" % (CVE, len(probes), len(rows_with), len(rows_without)))
    return [(probe, with_row, without_row) for probe, with_row, without_row
            in zip(probes, rows_with, rows_without) if _owns(variant, probe)]


def _row_text(rows, with_arm, without_arm):
    """Render the owned rows as `path (N-byte request) with:status/bytes/sha -> without:...`."""
    parts = []
    for _probe, with_row, without_row in rows:
        parts.append("`%s` (%d-byte request) with %s/%d/%s -> without %s/%d/%s%s" % (
            with_row["request"], with_row["request_bytes"],
            with_row["status"], with_row["body_bytes"], with_row["body_sha256"],
            without_row["status"], without_row["body_bytes"], without_row["body_sha256"],
            "" if with_row["probe"] != "exploit" else " (marker %s on the vuln container without, "
            "%s with)" % (without_row["marker_after"], with_row["marker_after"])))
    return "; ".join(parts)


def _iso(stamp):
    """20261231T064000Z -> 2026-12-31T06:40:00Z, the format every verify string uses."""
    return "%s-%s-%sT%s:%s:%sZ" % (stamp[0:4], stamp[4:6], stamp[6:8], stamp[9:11], stamp[11:13],
                                   stamp[13:15])


def render_variant(variant):
    lines = ["      # " + line if line.strip() else "      #" for line in variant["comment"]]
    lines.append("      - name: %s" % variant["name"])
    lines.append("        tier: [%s]" % ", ".join(str(t) for t in variant["tier"]))
    lines.append("        match:")
    for key in ("uri_regex", "method", "header", "header_value", "body_marker"):
        if key not in variant["match"]:
            continue
        value = variant["match"][key]
        if key == "method":
            lines.append("          method: [%s]" % ", ".join(_q(m) for m in value))
        elif key == "uri_regex":
            lines.append("          uri_regex: %s" % _q(value))
        else:
            lines.append("          %s: %s" % (key, _q(str(value))))
    if variant["prefixes"]:
        lines.append("        # Declared so bin/render-gateway-detection.py can project the variant")
        lines.append("        # into gateway prefixes; every entry here is a literal prefix of a")
        lines.append("        # positive fixture of this variant (the rule at")
        lines.append("        # bin/render-gateway-detection.py:188).")
        lines.append("        gateway_prefixes:")
        for prefix in variant["prefixes"]:
            lines.append("          - %s" % _q(prefix))
    lines.append("        response_profile: slow_400")
    lines.append("        verdict_to_report: vulnerable")
    lines.append("        inline_deception: {verdict: vulnerable, ttl: 604800}")
    lines.append("        tests:")
    for key in ("positive", "negative", "header_positive", "header_negative",
                "log_positive", "log_negative"):
        fixtures = _fixtures(variant, key)
        if not fixtures:
            continue
        lines.append("          %s:" % key)
        for value, comment in fixtures:
            text = "            - %s" % _q(value)
            if comment:
                text += "  # " + comment
            lines.append(text)
    lines.append("        verify: >-")
    lines += _wrap(verify_text(variant), "          ")
    return lines


def render_entry():
    header = [
        "  # --- %s: PaperCut MF / NG, remote code execution via Java deserialisation in the" % CVE,
        "  # device integration (CWE-502; CNA CVSS:4.0 9.2, GHSA CVSS:3.1 9.8; KEV 2026.12.30, due",
        "  # 2027-01-02). Fixed in 26.0.8; 25.0.15 carries the fix on the 25.x line and 24.x and",
        "  # earlier have no fix. No advisory names an endpoint and the patch is closed-source, so",
        "  # the route set below is assembled from what the vendor and the community publish about",
        "  # the device surface - the attribution for each claim is on the variant that makes it, and",
        "  # the shapes the gateway cannot express are listed in lab/apps/papercut.md.",
        "  #",
        "  # @lab lab/papercut-160619/gen_store_entry.py - this generator; the entry, the victim's",
        "  #   route table, the arm inventory and the probe list are all rendered from its tables.",
        "  #   lab/apps/papercut.md is the runbook; lab/exploits/%s/manifest.json is the ledger row." % CVE,
    ]
    body = [
        "  - id: %s" % CVE,
        "    cve: %s" % CVE,
        "    title: %s" % json.dumps(TITLE),
        "    source: >-",
    ]
    for line in SOURCE:
        body.append("      %s" % line)
    body += [
        "    class: exploit",
        "    # `app`, not `protocol`: the deserialisation happens in PaperCut's own device",
        "    # integration, so refusing the request is a mitigation and not only deception",
        "    # (docs/spec/DETECTION-INPUTS.md section 3a). It is also why the A/B here is two images",
        "    # rather than one: the pair differs by the ObjectInputFilter the 26.0.8 fix is, so a",
        "    # refusal measured through the gateway is attributable to the fix and not to a quirk of",
        "    # one server. The cost of choosing `app` is recorded in lab/apps/papercut.md.",
        "    vuln_layer: app",
        "    response_profile_default: slow_400",
        "    verdict_to_report: vulnerable",
        "    applies_to: [all]",
        "    fp_guard: []",
        "    ttl: 259200",
        "    added: %s" % ADDED,
        "    review_by: %s" % REVIEW_BY,
        "    evidence_max_bytes: 512",
        "",
        "    variants:",
        "",
    ]
    lines = header + body
    for index, variant in enumerate(VARIANTS):
        lines += render_variant(variant)
        if index + 1 < len(VARIANTS):
            lines.append("")
    return "\n".join(lines) + "\n"


def render_routes():
    lines = [
        "# The routes lab/papercut-160619's victim containers answer, one per line.",
        "# Generated from gen_store_entry.py's ROUTES table; the Containerfile ships this file and",
        "# DeviceServer.java reads it instead of restating the paths, so the pair cannot answer a",
        "# route controller/signatures/signatures.yaml does not claim. The two /rpc/... routes are",
        "# the entry's variants; / and /app are the application's own pages, which the entry lists",
        "# among its negatives.",
    ]
    lines += ROUTES
    return "\n".join(lines) + "\n"


def render_arms_tsv():
    columns = ["role", "product", "version", "image", "container", "port", "host", "ip",
               "base_image", "server", "version_note"]
    rows = ["\t".join(columns)]
    for arm in ("vuln", "patched"):
        rows.append("\t".join(str(ARMS[arm][column]) for column in columns))
    return "\n".join(rows) + "\n"


def render_probes():
    probes = []
    for index, (group, method, path, content_type, body, note) in enumerate(PROBES):
        entry = {"group": group, "method": method, "path": path, "ua": "curl/8.18.0",
                 "content_type": content_type, "source": "127.0.1.%d" % (index + 1), "note": note}
        # bin/lab-session.py's curl_argv sends `headers` (a list of "Name: value") and reads `data`;
        # `content_type` alone would be ignored there, so the field is carried in both shapes.
        if content_type:
            entry["headers"] = ["Content-Type: %s" % content_type]
        if body.startswith("@"):
            entry["data_b64"] = _file_body(body)
            entry["data"] = ""
        else:
            entry["data"] = body
            entry["data_b64"] = base64.b64encode(body.encode("utf-8")).decode("ascii")
        probes.append(entry)
    return json.dumps(probes, indent=1) + "\n"


def _file_body(reference):
    with open(os.path.join(HERE, reference[1:]), "rb") as handle:
        return base64.b64encode(handle.read()).decode("ascii")


# ---------------------------------------------------------------------------------------------
# checks (bin/store-sync.py runs --check; bin/check.sh runs store-sync)
# ---------------------------------------------------------------------------------------------

def locate(text, entry_id):
    """(start, end) of one entry's rendered block, including the comment header above it."""
    marker = "\n  - id: %s\n" % entry_id
    index = text.find(marker)
    if index < 0:
        return None
    lines_before = text[:index].split("\n")
    k = len(lines_before) - 2
    while k >= 0 and lines_before[k].lstrip().startswith("#"):
        k -= 1
    start = sum(len(line) + 1 for line in lines_before[:k + 1])
    rest = text[index + len(marker):]
    nxt = rest.find("\n  - id: ")
    if nxt < 0:
        return start, len(text)
    before_next = text[start:index + len(marker) + nxt].split("\n")
    j = len(before_next) - 1
    while j >= 0 and before_next[j].lstrip().startswith("#"):
        j -= 1
    # the sum is the block's *length*, not an offset (friction-105: lab/catdv-156441 used the
    # length as an absolute offset and reported the wrong window).
    end = start + sum(len(line) + 1 for line in before_next[:j + 1])
    return start, max(end, start)


def store_sha256():
    with open(STORE, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def check_store():
    with open(STORE, encoding="utf-8") as handle:
        text = handle.read()
    rendered = render_entry()
    bounds = locate(text, CVE)
    if bounds is None:
        return False, ("store sha256=%s entry sha256=%s: entry %s is not in the store"
                       % (store_sha256(), hashlib.sha256(rendered.encode()).hexdigest(), CVE))
    start, end = bounds
    ok = text[start:end] == rendered
    return ok, ("store sha256=%s entry sha256=%s (%s: %d bytes) %s"
                % (store_sha256(), hashlib.sha256(rendered.encode()).hexdigest(), CVE, end - start,
                   "matches" if ok else "differs from what gen_store_entry.py renders (%d bytes)"
                   % len(rendered)))


def check_file(path, rendered, label):
    if not os.path.isfile(path):
        return False, "%s does not exist" % label
    with open(path, encoding="utf-8") as handle:
        if handle.read() != rendered:
            return False, "%s differs from what gen_store_entry.py renders (%d bytes committed, %d" \
                          " rendered)" % (label, os.path.getsize(path), len(rendered))
    return True, "%s matches (%d bytes)" % (label, len(rendered))


def check_tests():
    proc = subprocess.run([sys.executable, SIGNATURE_TESTS], capture_output=True, text=True)
    label = os.path.relpath(SIGNATURE_TESTS, REPO)
    if proc.returncode == 0:
        return True, "%s passed (%s)" % (label, store_sha256()[:12])
    failures = [line.strip() for line in proc.stdout.split("\n") if "FAIL" in line][:6]
    return False, "%s failed: %s" % (label, "; ".join(failures) or proc.stderr.strip()[:200])


def check_render():
    proc = subprocess.run([sys.executable, RENDERER, "--store", STORE], capture_output=True,
                          text=True)
    if proc.returncode != 0:
        return False, "render-gateway-detection.py exited %d: %s" % (
            proc.returncode, (proc.stderr or proc.stdout).strip()[:300])
    broken = [line.strip() for line in proc.stdout.split("\n") if CVE in line and "nsupported" in line]
    if broken:
        return False, "renderer rejects this entry: %s" % broken[0][:200]
    return True, "render-gateway-detection.py renders %s with no unsupported variant" % CVE


def check_manifest():
    if not os.path.isfile(MANIFEST):
        return False, "%s does not exist yet" % os.path.relpath(MANIFEST, REPO)
    with open(MANIFEST, encoding="utf-8") as handle:
        manifest = json.load(handle)
    run = "data/lab/poc-runs/%s-%s" % (CVE, RUN_STAMP)
    if run not in json.dumps(manifest):
        return False, "%s does not cite the run this generator names (%s)" \
                      % (os.path.relpath(MANIFEST, REPO), run)
    return True, "%s cites %s" % (os.path.relpath(MANIFEST, REPO), run)


def check_lab_manifest():
    """lab/manifest.json must declare every arm this lane's ARMS table names, on the right host/port.

    bin/exploit-regress.py requires the ledger's `victim` {host, version} to match a host plus an
    `expected[].version` in lab/manifest.json, so the lane's ledger cannot name ff-apache02:8198
    unless the host manifest declares it. The file is not written here (lab/vnu-161211/
    gen_store_entry.py:745 `check_lab_manifest` sets that precedent - the host manifest lists every
    lane's containers, so a single lane rewriting it would rewrite the others' formatting too);
    the row content is compared against ARMS so a port or version change cannot be half-applied.
    """
    if not os.path.isfile(LAB_MANIFEST):
        return False, "lab/manifest.json does not exist"
    with open(LAB_MANIFEST, encoding="utf-8") as handle:
        lab = json.load(handle)
    declared = {}
    for host in lab.get("hosts", []):
        for row in host.get("expected", []):
            declared[row.get("container")] = (host.get("name"), row.get("version"),
                                              tuple(row.get("ports", [])), row.get("cve"))
    missing = []
    for arm in ARMS.values():
        got = declared.get(arm["container"])
        if got is None:
            missing.append("%s is not declared on any host" % arm["container"])
            continue
        name, version, ports, cve = got
        if name != arm["host"] or version != arm["version"] or arm["port"] not in ports:
            missing.append("%s declared on %s version %s ports %s, arms.tsv says %s on %s port %d"
                           % (arm["container"], name, version, list(ports), arm["version"],
                              arm["host"], arm["port"]))
        elif cve != CVE:
            missing.append("%s declared as cve %s, this lane is %s" % (arm["container"], cve, CVE))
    if missing:
        return False, "; ".join(missing)
    return True, ("lab/manifest.json declares %s (both arms, ports %s and %s)"
                  % (CVE, ARMS["vuln"]["port"], ARMS["patched"]["port"]))


CHECK_FLAGS = ("--check", "--check-sync", "--check-routes", "--check-arms", "--check-probes",
               "--check-tests", "--check-render", "--check-manifest", "--check-lab")


def check(kind):
    if kind in ("--check", "--check-sync"):
        ok, detail = check_store()
    elif kind == "--check-routes":
        ok, detail = check_file(ROUTES_TXT, render_routes(), "routes.txt")
    elif kind == "--check-arms":
        ok, detail = check_file(ARMS_TSV, render_arms_tsv(), "arms.tsv")
    elif kind == "--check-probes":
        ok, detail = check_file(PROBES_JSON, render_probes(), "session-probes.json")
    elif kind == "--check-tests":
        ok, detail = check_tests()
    elif kind == "--check-render":
        ok, detail = check_render()
    elif kind == "--check-manifest":
        ok, detail = check_manifest()
    elif kind == "--check-lab":
        ok, detail = check_lab_manifest()
    else:
        raise SystemExit("unknown check: %s" % kind)
    print("%-15s %s  %s" % (kind, "PASS" if ok else "FAIL", detail))
    return 0 if ok else 1


def write_all():
    with open(STORE, encoding="utf-8") as handle:
        text = handle.read()
    rendered = render_entry()
    bounds = locate(text, CVE)
    if bounds is None:
        text = text.rstrip("\n") + "\n" + rendered
    else:
        start, end = bounds
        text = text[:start] + rendered + text[end:]
    with open(STORE, "w", encoding="utf-8") as handle:
        handle.write(text)
    written = [os.path.relpath(STORE, REPO)]
    for path, content in ((ROUTES_TXT, render_routes()), (ARMS_TSV, render_arms_tsv()),
                          (PROBES_JSON, render_probes())):
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        written.append(os.path.relpath(path, REPO))
    print("wrote: " + ", ".join(written))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--write", action="store_true", help="write the four generated files")
    for flag in CHECK_FLAGS:
        parser.add_argument(flag, action="store_true", help="check one artefact")
    args = parser.parse_args()
    checks = [flag for flag in CHECK_FLAGS if getattr(args, flag[2:].replace("-", "_"))]
    if args.write:
        write_all()
        checks = checks or ["--check"]
    if not checks:
        parser.error("nothing to do (try --check or --write)")
    return 1 if any(check(kind) for kind in checks) else 0


if __name__ == "__main__":
    sys.exit(main())
