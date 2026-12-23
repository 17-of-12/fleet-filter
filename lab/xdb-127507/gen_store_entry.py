#!/usr/bin/env python3
"""Render the CVE-2026-127507 store entry, the victim's arm specs and the probe matrix from one file.

Why a generator rather than a hand-written block. Every rule this project has learned about entries
that were written instead of derived is in `lab/dotnet-142748/gen_store_entry.py`, and the failure it
prevents keeps recurring: `lab/apim-139934` shipped an answer table the server did not implement, and
`lab/micollab-155111` shipped a page whose recorded body was the script source rather than its output.
Both survived because the entry and the victim were two lists. Here one file holds:

  * the two builds (23.26.3.0.0 vulnerable, 23.26.4.0.0 fixed) and the account/identity the container
    runs as - the same values `Containerfile` and `arms.tsv` carry, so the image tag, the arm spec and
    the manifest cannot name three different versions;
  * every response body the emulation can produce (`RESPONSES`), which `app/xdbserver.py` reads
    instead of containing - the fix for the apim-139934 class;
  * the route set (`RESOURCES`, `MISSING_PATHS`), which is also the fixture list of the tier-2 variant
    (63030's rule: the vhost's routes and the entry's fixtures are one list);
  * the Authorization values the reference PoC really sends plus the ones its grammar accepts, which
    are also the header variant's `header_positive` / `header_negative` fixtures;
  * the entry text itself, and the measured numbers quoted in its `verify:` blocks (MEASURED), so the
    store cannot quote a result its run directory disagrees with.

Verbs:

    ./gen_store_entry.py --print                    # the entry text
    ./gen_store_entry.py --write                    # put the render in the store (append or replace)
    ./gen_store_entry.py --check                    # the store's block IS this render (used by provision)
    ./gen_store_entry.py --write-app                # app/routes.json, app/arms/*.json, arms.tsv,
                                                    # session-probes.json  (all derived, never hand-edited)
    ./gen_store_entry.py --rendered-entry-sha256    # friction-105: the digest of the render alone
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
APP = os.path.join(HERE, "app")
sys.path.insert(0, os.path.join(HERE, "app"))

CVE = "CVE-2026-127507"
PRODUCT = "Oracle Database Server - Oracle XML DB (XDB) HTTP presentation"
ADVISORY = "https://www.oracle.com/security-alerts/cspudec2026.html"
REFERENCE_REPO = "https://github.com/dinosn/CVE-2026-127507"
ORIGINAL_REFERENCE = "https://github.com/ProbiusOfficial/CVE-2026-127507"
ADVISORY_URL = "https://xint.io/blog/oracle24shell-remote-code-execution"

HOST, IP = "ff-apache02", "10.20.0.226"
BASE_IMAGE = "docker.io/library/python:3.12-alpine"

# The two builds. The vulnerable one is not inferred: NVD's affected range for the 23c line is
# `23.4.0 - 23.26.3`, the December 2026 CSPU fixes it in 23.26.4, and the reference PoC ships a
# built-in exploit profile keyed `23.26.3.0.0` (reference_poc.py:86-104) - the build its ROP gadgets
# were derived from. The lab emulates that pair and nothing else.
BUILDS = {
    "vuln": {
        "arm": "vuln",
        "build": "23.26.3.0.0",
        "port": 8180,
        "image": "localhost/ff-xdb-127507:23.26.3.0.0-vuln",
        "container": "ff-xdb-127507-vuln",
        "server": "Oracle XML DB HTTP listener (emulated)",
        "version_note": ("NVD's affected range for the 23c line ends at 23.26.3 and the reference "
                         "PoC's built-in profile is keyed 23.26.3.0.0 (reference_poc.py:86-104, "
                         "cred_len 0x33EC); the advisory fixes it in 23.26.4. The queue recorded the "
                         "product as `(no CPE)`, so this string - not a CPE - is step 0's answer."),
        # The fix, in the bytes the reference quotes from the patched binary: `cmp rax,0xffff` +
        # `ja error` in the quote branch of qmhParseAuth, which turns the 16-bit length underflow into
        # a rejection. Kept as data so the patched arm's behaviour has a cited cause.
        "qmh_parse_auth": {
            "grammar": 'Authorization: <scheme> "<identity-token>":<credential>',
            "schemes": ["aws", "SNS", "OCI", "Basic"],
            "empty_identity_token": "accepted (16-bit credential length underflows, credential "
                                    "pointer is corrupted, the payload at that address runs)",
            "fix_bytes": "48 3d ff ff 00 00 0f 87",
            "fix_asm": "cmp rax, 0xffff ; ja error",
        },
    },
    "patched": {
        "arm": "patched",
        "build": "23.26.4.0.0",
        "port": 8181,
        "image": "localhost/ff-xdb-127507:23.26.4.0.0-patched",
        "container": "ff-xdb-127507-patched",
        "server": "Oracle XML DB HTTP listener (emulated)",
        "version_note": ("Quoted from the December 2026 CSPU's fixed version (23.26.4) and from the "
                         "reference README's `fixed in 19.33+, 23.26.4+ and 21.x` line; the .0.0 patch "
                         "suffix follows the same form the vulnerable build's profile uses."),
        "qmh_parse_auth": {
            "grammar": 'Authorization: <scheme> "<identity-token>":<credential>',
            "schemes": ["aws", "SNS", "OCI", "Basic"],
            "empty_identity_token": "rejected (the bounds check added in 23.26.4 refuses an "
                                    "out-of-range credential length before dispatch)",
            "fix_bytes": "48 3d ff ff 00 00 0f 87",
            "fix_asm": "cmp rax, 0xffff ; ja error",
        },
    },
}

# The account XDB's HTTP presentation runs as. 54321/oinstall is the Oracle installer's uid/gid for
# the `oracle` owner, and the reference's own 19c recipe captures `uid=54321(oracle)
# gid=54321(oinstall) groups=54321(oinstall)` from a command the exploit ran. The Containerfile creates
# exactly this user and runs as it, so the identity the entry quotes is measured rather than asserted -
# the fix for the fidelity gap `lab/apps/micollab.md` records for CVE-2026-146879 (a root container
# standing in for a process that runs as the service account, on a CVE whose whole claim is *who* the
# code runs as).
IDENTITY = {
    "user": "oracle",
    "uid": "54321",
    "group": "oinstall",
    "gid": "54321",
    "groups": ["54321(oinstall)"],
    "id_output": "uid=54321(oracle) gid=54321(oinstall) groups=54321(oinstall)",
}

BANNER = "Oracle XML DB/Oracle Database"
MARKER = "Not a recovery appliance servlet."

# --------------------------------------------------------------------------- every response body (once)
def folder_listing(build: str, display: str, children: list) -> str:
    """XDB's answer for a repository folder: the XML serialisation of the XDBResource.

    `<Version>` is the lab's addition and the row's note says so: XDB states its build in the Oracle
    Net NA handshake (which is where the reference PoC reads it, `reference_poc.py:245
    fingerprint_version`), and an HTTP-only emulation has no NA response to carry it in. Without it
    neither arm would state its own version anywhere an auditor could check it, which is the position
    `lab/micollab-146879` took for its `Server:` header and `lab/micollab-155111` for its landing page.
    """
    body = ['<?xml version="1.0" encoding="UTF-8"?>',
            '<URLCollectionElement xmlns="http://xmlns.oracle.com/xdb/XDBResource.xsd">',
            "  <ElementType>URLCollection</ElementType>",
            "  <DisplayName>%s</DisplayName>" % display]
    for child in children:
        body.append("  <Child><ElementType>URLFolder</ElementType><Name>%s</Name></Child>" % child)
    body.append('  <dc:creator xmlns:dc="http://purl.org/dc/elements/1.1/">Oracle XML DB'
                "</dc:creator>")
    body.append("  <Version>%s</Version>" % build)
    body.append("</URLCollectionElement>")
    return "\n".join(body) + "\n"


def welcome_page(build: str) -> str:
    return ('<html><head><title>Welcome to Oracle XML DB</title></head>\n'
            '<body><h1>Welcome to Oracle XML DB</h1>\n'
            '<p>Oracle Database 23ai Free, XDB build %s</p>\n'
            '<p><a href="/oradb/home/">/oradb/home/</a></p></body></html>\n' % build)


def error_page(status: int, reason: str, message: str) -> str:
    """XDB's XML error document. `ORA-31001: invalid resource path or url path` is the real string the
    server returns for a path that is not in the repository; the document carries no `<target>` so one
    response can answer every missing path without the table needing a row per spelling."""
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<error xmlns="http://xmlns.oracle.com/xdb">\n'
            "  <status>%d</status>\n"
            "  <reason>%s</reason>\n"
            "  <message>%s</message>\n"
            "</error>\n" % (status, reason, message))


def auth_page(title: str, detail: str) -> str:
    return ('<html><head><title>%s</title></head>\n'
            "<body><h1>%s</h1>\n"
            "<p>%s</p></body></html>\n" % (title, title, detail))


def responses_for(build: str) -> dict:
    """Every body the arm can answer with, keyed by name. `app/xdbserver.py` reads this table and
    contains no body of its own, so a served byte and a recorded byte cannot differ by accident."""
    xml = "application/xml"
    html = "text/html; charset=utf-8"

    def r(status: int, content_type: str, body: str, **extra) -> dict:
        headers = {"Server": BANNER, "Content-Type": content_type}
        headers.update(extra)
        return {"status": status, "content_type": content_type, "body": body,
                "response_headers": headers}

    return {
        # The repository surface (the tier-2 variant's whole fixture list, from one dict).
        "home": r(200, xml, folder_listing(build, "/", ["oradb", "i"])),
        "oradb": r(200, xml, folder_listing(build, "/oradb", ["home"])),
        "oradb_home": r(200, xml, folder_listing(build, "/oradb/home", ["welcome.html"])),
        "welcome": r(200, html, welcome_page(build)),
        "i_folder": r(200, xml, folder_listing(build, "/i", [])),
        "not_found": r(404, xml, error_page(404, "Not Found", "ORA-31001: invalid resource path or "
                                                           "url path")),
        "method_not_allowed": r(405, xml, error_page(405, "Method Not Allowed",
                                                     "the resource does not implement this method"),
                                Allow="GET, HEAD, PROPFIND"),
        "bad_request_method": r(400, html, auth_page("Bad Request", "unparsable request method")),
        # The two authentication answers. `servlet_error` is qmh_error's page and carries the marker
        # string the reference PoC greps for; `unauthorized_*` are the answers a build gives when it
        # refuses a credential outright, and they carry no marker - which is the whole differential.
        "servlet_error": r(401, html,
                           auth_page("Error Page", "Oracle XML DB could not authorize this request "
                                                   "with the credential it was given.\n"
                                                   "<!-- %s -->" % MARKER),
                           **{"WWW-Authenticate": 'aws realm="XDB"'}),
        "unauthorized_aws": r(401, html,
                              auth_page("Unauthorized", "invalid authorization credential"),
                              **{"WWW-Authenticate": 'aws realm="XDB"'}),
        "unauthorized_basic": r(401, html,
                                auth_page("Unauthorized",
                                          "the credential presented does not match an account in this "
                                          "XDB repository"),
                                **{"WWW-Authenticate": 'Basic realm="XDB"'}),
        "bad_request": r(400, html, auth_page("Bad Request", "unsupported authorization scheme")),
    }


# --------------------------------------------------------------------------- the route table (once)
# The repository paths the emulated vhost serves, and the paths it answers 404 for. The tier-2 variant's
# fixture list is exactly this set (63030's rule), and the fixture rule `tests/unit/test_signatures.py`
# enforces - a positive must be a path the victim answers - is satisfied by construction.
RESOURCES = {
    "/": {"methods": {"GET": "home", "HEAD": "home"},
          "note": "the repository root listing; the anonymous request, and the baseline every A/B needs"},
    "/oradb/": {"methods": {"GET": "oradb", "HEAD": "oradb"},
                "note": "the Database Access Gateway root, the path under which XDB publishes the "
                        "repository over HTTP"},
    "/oradb/home/": {"methods": {"GET": "oradb_home", "HEAD": "oradb_home"},
                     "note": "the public folder XDB ships"},
    "/oradb/home/welcome.html": {"methods": {"GET": "welcome", "HEAD": "welcome"},
                                 "note": "the resource in that folder; a real asset whose 200 must "
                                         "survive any rule on this product"},
    "/i/": {"methods": {"GET": "i_folder", "HEAD": "i_folder"},
            "note": "the image-prefix folder every XDB install has, empty on Free (APEX is not "
                    "installed), which is the honest answer rather than a path the victim lacks"},
}
MISSING_PATHS = ["/favicon.ico", "/nope", "/apex/", "/robots.txt", "/.env"]
METHODS = ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "PROPFIND"]

# Every Authorization value the entry claims or refuses, and the answer each one produces. The values
# marked `reference` are the bytes the PoC puts on the wire (reference_poc.py:825 and :829); the others
# are the shapes its own grammar accepts, so a rule written from the CVE and a rule written from the
# PoC are the same rule.
BASE_USER, BASE_PASS = "oracle", "oracle"


def basic_header(user: str = BASE_USER, password: str = BASE_PASS) -> str:
    """The `Authorization` value for one account, computed - the same rule `app/xdbserver.py` uses, so
    the store's fixture and the container's row cannot be two different spellings of a credential."""
    return base64.b64encode(("%s:%s" % (user, password)).encode()).decode()


REFERENCE_BENIGN_AUTH = 'aws "A":x'
REFERENCE_MALFORMED_AUTH = 'aws ":x'


def auth_rows(arm: str) -> list:
    """The arm's auth rows: one per declared Authorization value.

    `arm` changes exactly one thing - the verdict on an *empty* identity token - because that is the
    only input on which the two builds disagree. Every other row is shared, which is what makes the
    patched container a control instead of a different server.
    """
    vulnerable = arm == "vuln"
    empty_verdict = "credential_corrupted" if vulnerable else "credential_rejected"
    empty_response = "servlet_error" if vulnerable else "unauthorized_aws"
    rows = [
        {"name": "aws_empty_token", "value": REFERENCE_MALFORMED_AUTH, "verdict": empty_verdict,
         "response": empty_response, "executes": vulnerable, "probe_path": "/",
         "reference": "reference_poc.py:829 (the PoC's malformed probe, sent as the exploit request)",
         "note": "the CVE in one header: the reference's own probe, and the value its exploit request "
                 "carries as `aws \":<credential>`"},
        {"name": "aws_empty_token_id", "value": 'aws ":id', "verdict": empty_verdict,
         "response": empty_response, "executes": vulnerable, "probe_path": "/",
         "reference": "the reference README's 19c recipe, `--cmd 'id > /tmp/pwn19'`; the PoC's exploit "
                      "header is `aws \":<credential>`, so the credential text is the command",
         "note": "the same parse with the reference's 19c command in the credential field"},
        {"name": "aws_uppercase_empty_token", "value": 'AWS ":x', "verdict": empty_verdict,
         "response": empty_response, "executes": vulnerable, "probe_path": "/",
         "reference": "the same grammar with the scheme spelled uppercase; the gateway folds case, so "
                      "this is a second declared fixture rather than a duplicate",
         "note": "case-folded spelling of the exploit credential"},
        {"name": "aws_wellformed", "value": REFERENCE_BENIGN_AUTH, "verdict": "credential_rejected",
         "response": "servlet_error", "executes": False, "probe_path": "/",
         "reference": "reference_poc.py:825 (the PoC's benign probe)",
         "note": "the request the reference uses as ITS control, and the over-match this entry accepts: "
                 "the `\":` literal the gateway can spell also matches this well-formed credential, so "
                 "the entry's benign control is the anonymous GET and the Basic credential instead - "
                 "stated instead of left to be discovered"},
        {"name": "sns_wellformed", "value": 'sns "A":x', "verdict": "credential_rejected",
         "response": "servlet_error", "executes": False, "probe_path": "/",
         "reference": "qmhParseAuth's other scheme (SNS), same grammar",
         "note": "an SNS-style credential: same shape, same over-match class"},
        {"name": "aws_no_colon", "value": 'aws "SYSTEM"', "verdict": "unsupported_scheme",
         "response": "bad_request", "executes": False, "probe_path": "/",
         "reference": "the grammar without its colon - a value qmhParseAuth cannot parse on either build",
         "note": "a malformed aws value that the rule does NOT match, because the literal needs the "
                 "quote followed by a colon"},
        {"name": "basic_oracle", "value": "Basic %s" % basic_header(), "verdict": "authenticated",
         "response": "route", "executes": False, "probe_path": "/",
         "reference": "the lab install's own account (oracle/%s), computed rather than retyped"
                      % BASE_PASS,
         "note": "an authenticated read of `/`: the origin answers its 200, which is the half of the "
                 "A/B that shows the entry does not eat the product it protects"},
        {"name": "basic_wrong_password", "value": "Basic %s" % basic_header("test", "test"),
         "verdict": "bad_password", "response": "unauthorized_basic",
         "executes": False, "probe_path": "/",
         "reference": "a credential this install rejects",
         "note": "the origin's own 401 for an unknown account - a negative fixture that is answered, "
                 "not a path that is missing"},
        {"name": "bearer_token", "value": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
         "verdict": "unsupported_scheme", "response": "bad_request", "executes": False,
         "probe_path": "/", "reference": "a scheme qmhParseAuth does not implement",
         "note": "the common modern credential, refused identically on both arms and unmatched by the "
                 "rule"},
        {"name": "digest_credential", "value": 'Digest username="oracle", realm="XDB"',
         "verdict": "unsupported_scheme", "response": "bad_request", "executes": False,
         "probe_path": "/", "reference": "XDB's other RFC-7616 style credential",
         "note": "contains a quote followed by a comma, never `\":`, so it is a negative fixture"},
        {"name": "oci_credential", "value": "OCI-SHA256 credential=Zm9vYmFy",
         "verdict": "unsupported_scheme", "response": "bad_request", "executes": False,
         "probe_path": "/", "reference": "the OCI scheme qmhParseAuth shares with AWS/SNS signing",
         "note": "no quotes at all, so the `\":` literal cannot match it"},
    ]
    return rows


# --------------------------------------------------------------------------- the entry's variants
VARIANT_NAMES = ("xdb_aws_style_authorization", "xdb_http_presentation_surface")


def surface_regex() -> str:
    """The tier-2 variant's regex: the resource set and the 404 set, exactly, anchored on both ends.

    Enumerated rather than generalised on purpose: a tier-1 rule that enumerated paths stops detecting
    when a fifth file appears (`lab/micollab-155111`'s own critique of its earlier shape), but the job
    of a tier-2 surface variant is to be the vhost's route list, and the only way it stays that list is
    to be generated from it. XDB paths are case-sensitive (a POSIX repository namespace), so no
    `[Ww]eb` style folding is applied - unlike IIS, where `lab/iis-145705` had to fold.
    """
    paths = list(RESOURCES) + MISSING_PATHS
    escaped = [p.replace(".", r"\.") for p in paths]
    return "^(?:%s)$" % "|".join(sorted(escaped, key=len, reverse=True))


def header_fixtures() -> tuple:
    """(positive, negative) Authorization values for the header variant, derived from the auth rows.

    The gateway evaluates a `header_value` variant as case-folded containment of the declared literal
    (`gateway/src/main.rs:1601 contains_folded`), so a value is positive iff it contains `":` - which is
    exactly what the row table says, and why this entry's fixture list cannot drift from the victim's.
    """
    positive = [row["value"] for row in auth_rows("vuln") if '":' in row["value"]]
    negative = [row["value"] for row in auth_rows("vuln") if '":' not in row["value"]]
    return positive, negative


# --------------------------------------------------------------------------- what the runs measured
# Every `verify:` string is assembled from here, so the store cannot quote a number its run directory
# disagrees with (the split `lab/iis-145705` documents: the entry quotes the run, the manifest carries
# the policy hashes, the run directory holds the transcripts).
MEASURED = {
    "measured_on": "2026-12-23",
    "poc_run": "CVE-2026-127507-20261223T014803Z",
    "session": "data/lab/sessions/cve-2026-127507-deploy-20261223T020200Z",
    "vuln_direct": ("26/26 declared requests answered as app/arms/vuln.json declares; the exploit "
                    "request (`GET /` with `Authorization: aws \":x`) answered 401 with a 216-byte body "
                    "(sha256 7b2fd02b909dc880) carrying the `Not a recovery appliance servlet.` marker, "
                    "and `--execute` read /tmp/pwned back as `uid=54321(oracle) gid=54321(oinstall) "
                    "groups=54321(oinstall)` after having removed it"),
    "patched_direct": ("26/26 declared requests answered as app/arms/patched.json declares; the same "
                       "request answered 401 with a 129-byte body (sha256 70b35e6c6da096e5) reading "
                       "`invalid authorization credential`, no marker, and /tmp/pwned absent before and "
                       "after"),
    "with_line": ("`GET /` + `Authorization: aws \":x` from a fresh source: 404 in 2.6 s, "
                  "`X-Fleet-Filter-Deception: exploit-probe;drip_ms=2550;chunks=52`, `Server: "
                  "fleet-filter-gateway 0.1.0`, /tmp/pwned absent - the gateway answered, so the "
                  "payload never ran. The same arm proxied the three other probes (Basic 200, "
                  "`GET /oradb/` 200, `GET /oradbak` 404) with no deception header."),
    "without_line": ("the same four requests: `GET /` + `aws \":x` proxied and answered 401 by the origin "
                     "(`Server: Oracle XML DB/Oracle Database`), leaving /tmp/pwned holding "
                     "`uid=54321(oracle) gid=54321(oinstall) groups=54321(oinstall)`; Basic 200, "
                     "`/oradb/` 200, `/oradbak` 404, none of them deceived."),
    "surface_line": ("the same session replays the declared surface: the ten baseline rows (five "
                     "served paths, five missing paths) are proxied and answered by the origin - "
                     "200 470 B for `/`, 200 for `/oradb/`, `/oradb/home/`, `/oradb/home/"
                     "welcome.html` and 404 210 B for the missing five - while the five "
                     "tier-1 spellings are answered inline and file five claims, and a "
                     "bystander address that never claimed is still proxied in ~1 ms"),
    "vuln_pwned": IDENTITY["id_output"],
    "note": ("The entry is rendered before the run and rewritten from the run: `--check` compares the "
             "committed block with this render, so a PENDING value here and a measured value in the "
             "manifest cannot coexist silently."),
}


def _wrap(text: str, indent: int = 10, width: int = 96) -> str:
    """Prose as a YAML folded scalar, one line per word-wrapped line at the right indent."""
    words, lines, current = text.split(), [], ""
    for word in words:
        if current and len(current) + len(word) + 1 > width:
            lines.append(current)
            current = word
        else:
            current = word if not current else current + " " + word
    if current:
        lines.append(current)
    # The first line needs the indent too: a folded scalar's content must be indented deeper than the
    # `verify: >-` line that opens it, and a column-0 first line ends the mapping instead.
    return (" " * indent + ("\n" + " " * indent).join(lines))


def measured(field: str) -> str:
    value = MEASURED.get(field, "")
    return value if value else "not yet measured"


# --------------------------------------------------------------------------- the entry text
def render() -> str:
    """The store entry, as text."""
    positive, negative = header_fixtures()
    lines = []
    add = lines.append
    add("  # ------------------------------------------------------------------")
    add("  # CVE-2026-127507 - \"Oracle24Shell\": Oracle XML DB (XDB) pre-auth RCE, disclosed 2026-12-15.")
    add("  #   NVD: \"Vulnerability in the XML Database component of Oracle Database Server\", CWE-284,")
    add("  #   CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H 9.8, affected 19.3-19.32, 21.3-21.24 and")
    add("  #   23.4.0-23.26.3; fixed by the December 2026 CSPU (reference below) in 19.33+, 23.26.4+,")
    add("  #   21.x. The only NVD reference is the alert page, so the request shape comes from the PoC,")
    add("  #   vendored as lab/xdb-127507/reference_poc.py (%s, the published PoC of %s, ZDI-26-1268)."
        % (REFERENCE_REPO, ORIGINAL_REFERENCE))
    add("  #   Everything in this entry is derived from that file or from the run the manifest names -")
    add("  #   rendered by lab/xdb-127507/gen_store_entry.py, never retyped.")
    add("  #")
    add("  #   The bug: a 16-bit length underflow in qmhParseAuth, XDB's parser for the")
    add("  #   `Authorization: <scheme> \"<identity-token>\":<credential>` form. An empty identity token")
    add("  #   (`aws \":x`) makes the credential length wrap to 0xffff-ish, the parser writes a NUL past")
    add("  #   the buffer, and on the vulnerable build the bytes there are the ROP chain - so a request")
    add("  #   that only looks like a bad credential executes code as the oracle account. The fix, in the")
    add("  #   bytes the reference quotes from the patched binary, is `48 3d ff ff 00 00 0f 87`")
    add("  #   (`cmp rax,0xffff; ja error`): refuse the credential instead of writing past it.")
    add("  #")
    add("  #   Why this needs a lane of its own: XDB's HTTP presentation is reached through Oracle Net")
    add("  #   (TCP/1521, CONNECT_DATA=(SERVICE_NAME=FREEXDB)(PRESENTATION=HTTP)(SESSION=RAW)), and the")
    add("  #   reference sends its HTTP bytes inside TNS DATA packets. An HTTP-only gateway cannot parse")
    add("  #   TNS framing, so the matchable request shape exists here only as the HTTP request the TNS")
    add("  #   tunnel carries. The lab therefore emulates the HTTP presentation (lab/xdb-127507) rather")
    add("  #   than the database, and the entry claims the HTTP request the exploit carries - not the")
    add("  #   Oracle Net session that carries it. That limit is stated here as well as in the runbook:")
    add("  #   a fleet that fronts Oracle with an HTTP proxy sees the inner request; a fleet that routes")
    add("  #   1521 somewhere else does not, and no HTTP rule can see it.")
    add("  #")
    add("  #   No CPE in the queue (`(no CPE)`), and Oracle's product string is not in")
    add("  #   config/estate.yaml, which is why the earlier triage runs excluded it and the")
    add("  #   candidate-review queue is what the lane proceeds on. The version confirmation lives in the")
    add("  #   manifest's victim block (the emulated build pair), the way lab/iis-145705 handles a")
    add("  #   product whose bulletin names KB builds instead of one checkable string.")
    add("  # ------------------------------------------------------------------")
    add(f"  - id: {CVE}")
    add(f"    cve: {CVE}")
    add("    title: Oracle XML DB executes the payload an empty aws-style Authorization credential"
        " corrupts, pre-auth over the XDB HTTP presentation")
    add(f"    source: {ADVISORY}")
    add("    class: exploit")
    add("    # `protocol`, not `request`: the vulnerable code is the XDB HTTP presentation's own")
    add("    # authentication parser, upstream of every resource, every ACL and every application - so")
    add("    # the header shape IS the vulnerability's surface, and a gateway match can only refuse or")
    add("    # deceive the request that would trigger it. The vendor fix is a patch (the CSPU), and there")
    add("    # is no vendor workaround to mirror, unlike lab/iis-145705's `~` request-filtering rule.")
    add("    vuln_layer: protocol")
    add("    response_profile_default: generic_slow")
    add("    verdict_to_report: vulnerable")
    add("    applies_to: [all]")
    add("    fp_guard: []")
    add("    ttl: 259200")
    add("    added: 2026-12-22")
    add("    review_by: 2027-06-22")
    add("    evidence_max_bytes: 512")
    add("")
    add("    variants:")
    add("")
    add("      # The CVE's own shape. The reference PoC's exploit and probe requests both carry")
    add("      #     Authorization: aws \":<credential>")
    add("      # - an empty quoted identity token followed by a colon - and the gateway can only compare")
    add("      # a header value against a case-folded *literal* that contains no whitespace")
    add("      # (gateway/src/policy/mod.rs Shape::parse splits the shape line on whitespace;")
    add("      # bin/render-gateway-detection.py states the rule and friction-182 records it), so")
    add("      # `aws \":` cannot be declared and `\":` is the tightest literal that covers it.")
    add("      # What that over-matches, stated rather than left to be discovered: it also matches a")
    add("      # well-formed credential (`aws \"A\":x`, the reference's own benign probe, and")
    add("      # `sns \"A\":x`). Those requests are answered inline too, which is why the entry's benign")
    add("      # control is the anonymous GET and the Basic credential rather than PoC-benign request, and")
    add("      # why the row table in lab/xdb-127507 is what the fixture list is built from.")
    add("      - name: xdb_aws_style_authorization")
    add("        tier: [1, 2]")
    add("        match:")
    add("          header: Authorization")
    add("          header_value: '\":'")
    add("        response_profile: generic_slow")
    add("        verdict_to_report: vulnerable")
    add("        verify: >-")
    add(_wrap(_verify_header()))
    add("        tests:")
    add("          header_positive:")
    for value in positive:
        add("            - '%s'" % value.replace("'", "''"))
    add("          header_negative:")
    for value in negative:
        add("            - '%s'" % value.replace("'", "''"))
    add("")
    add("      # Every path the emulated XDB vhost answers - the five repository paths plus the five it")
    add("      # answers 404 for - as one anchored regex, generated from the same table the container")
    add("      # serves (63030's rule; lab/iis-145705's `site_static_surface` is the precedent). Tier 2")
    add("      # only: these are legitimate reads that a browser and a scanner both issue, and claiming")
    add("      # them inline would tariff honest traffic whenever this signature is on. It is also the")
    add("      # surface the A/B replays to show that honest traffic to the same victim is still proxied")
    add("      # while the tier-1 variant above is firing.")
    add("      - name: xdb_http_presentation_surface")
    add("        tier: [2]")
    add("        match:")
    add("          uri_regex: '%s'" % surface_regex())
    add("        gateway_prefixes:")
    for path in sorted(list(RESOURCES) + MISSING_PATHS, key=lambda p: (-len(p), p)):
        add("          - '%s'" % path.lower())
    add("        response_profile: generic_slow")
    add("        verdict_to_report: vulnerable")
    add("        verify: >-")
    add(_wrap(_verify_surface()))
    add("        tests:")
    add("          positive:")
    for path in sorted(list(RESOURCES) + MISSING_PATHS):
        add("            - %s" % path)
    add("          negative:")
    for path in ("/oradbak", "/i18n/", "/oradb/home/welcome.htm", "/wp-login.php", "/cgi-bin/test.sh"):
        add("            - %s" % path)
    add("")
    add("      # Not shipped, and the reason is worth keeping: the reference's discriminator is a string")
    add("      # in the *response* (`Not a recovery appliance servlet.`), and the gateway does not inspect")
    add("      # response bodies - PTN-03 streams them - so there is no body_marker projection for this")
    add("      # CVE either. A body_marker variant here would have to claim the request side")
    add("      # (`Authorization`), which is the first variant, so a second one would bill the same")
    add("      # finding twice; that is the reason lab/micollab-155111 gives for declaring no header")
    add("      # variant, applied from the other side.")
    return "\n".join(lines) + "\n"


def _verify_header() -> str:
    return (
        "MEASURED %s. Direct at ff-xdb-127507-vuln (23.26.3.0.0): %s. Direct at ff-xdb-127507-patched"
        " (23.26.4.0.0): %s. Through the with-arm gateway: %s. Through the without arm: %s. The file the"
        " vulnerable build's payload wrote reads `%s`, which is the identity the Containerfile creates,"
        " so the uid the entry quotes is measured in the container that answered, not asserted by this"
        " text (%s)."
        % (measured("measured_on"), measured("vuln_direct"), measured("patched_direct"),
           measured("with_line"), measured("without_line"), measured("vuln_pwned"), measured("note")))


def _verify_surface() -> str:
    return (
        "Not enforceable at tier 1 by design (see the comment): every path the emulated vhost answers is"
        " listed here, generated from the same table the container serves, and it is the surface the A/B"
        " replays to show that honest traffic to the same victim is proxied while the tier-1 variant"
        " above fires. %s" % MEASURED.get("surface_line", "PENDING - lab/xdb-127507/gw-ab.py")
    )


def block_marker() -> str:
    return "  # ------------------------------------------------------------------\n  # CVE-2026-127507"


def replace_in_store(text: str, dry: bool = False) -> str:
    """Put the render in the store, replacing this CVE's block or appending it at the end.

    Replacing in place keeps every other entry's bytes untouched, which is what keeps a re-render from
    becoming a rewrite (the 142748 friction class). If another entry was appended after this one the
    generator refuses instead of guessing where the block ends.
    """
    with open(STORE, encoding="utf-8") as handle:
        existing = handle.read()
    marker = block_marker()
    if marker in existing:
        start = existing.index(marker)
        own = existing.find("\n  - id: %s\n" % CVE, start)
        if own == -1:
            raise SystemExit("marker for %s found without its `- id:` line; store is malformed" % CVE)
        if "\n  - id: " in existing[own + 1:]:
            raise SystemExit("%s is not the last entry in %s; refusing to guess the block end"
                             % (CVE, STORE))
        updated = existing[:start] + text
    else:
        updated = existing.rstrip("\n") + "\n\n" + text
    if not dry:
        with open(STORE, "w", encoding="utf-8") as handle:
            handle.write(updated)
    return updated


def entry_dict() -> dict:
    """The rendered entry as a dict (what bin/exploit-status.py and the A/B harnesses read)."""
    import yaml
    text = render()
    return yaml.safe_load("signatures:\n" + text)["signatures"][0]


def store_sha256(path: str | None = None) -> str:
    """sha256 of the store file's bytes - the same definition bin/render-gateway-detection.py stamps."""
    target = path or STORE
    with open(target, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def rendered_entry_sha256() -> str:
    """sha256 of the rendered entry text (friction-105: distinct from hashing a whole file)."""
    return hashlib.sha256(render().encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- the victim's files
def arm_spec(arm: str) -> dict:
    """`app/arms/<arm>.json`: the arm's identity, build, routes, responses and auth rows."""
    build = BUILDS[arm]
    server = os.path.join(APP, "xdbserver.py")
    with open(server, "rb") as handle:
        app_sha256 = hashlib.sha256(handle.read()).hexdigest()
    spec = {
        "arm": arm,
        "cve": CVE,
        "product": PRODUCT,
        "build": build["build"],
        "version": build["build"],
        "version_note": build["version_note"],
        "banner": BANNER,
        "image": build["image"],
        "container": build["container"],
        "host": HOST,
        "ip": IP,
        "port": build["port"],
        "base_image": BASE_IMAGE,
        "generated_by": "lab/xdb-127507/gen_store_entry.py",
        "build_string": "built by lab/xdb-127507/provision.sh from lab/xdb-127507/Containerfile",
        "app_sha256": app_sha256,
        "rendered_entry_sha256": rendered_entry_sha256(),
        "identity": IDENTITY,
        "qmh_parse_auth": build["qmh_parse_auth"],
        "marker": MARKER,
        # The responses on this arm whose body carries the vulnerable-build marker. Listing them is how
        # the arm spec says which answers are the vulnerable build's own, so a patched.json that grew the
        # marker on a second row fails `--self-test` instead of shipping a control that is not one.
        "marker_responses": ["servlet_error"],
        "methods": METHODS,
        "resources": RESOURCES,
        "missing_paths": MISSING_PATHS,
        "fallbacks": {"not_found": "not_found", "method_not_allowed": "method_not_allowed",
                      "bad_request_method": "bad_request_method"},
        "responses": responses_for(build["build"]),
        "auth": {"basic_accounts": {BASE_USER: BASE_PASS},
                 "payload": ({"command": "id > /tmp/pwned", "path": "/tmp/pwned",
                              "content": IDENTITY["id_output"] + "\n",
                              "reference": "the reference README's exploit command (`--cmd 'id >"
                                           " /tmp/pwn19'` in the 19c recipe, `touch /tmp/pwned` by"
                                           " default); `id >` is the form whose output can be checked"}
                             if arm == "vuln" else None),
                 "empty_identity_token": {"name": "aws_empty_token",
                                          "verdict": ("credential_corrupted" if arm == "vuln"
                                                      else "credential_rejected"),
                                          "response": ("servlet_error" if arm == "vuln"
                                                       else "unauthorized_aws"),
                                          "executes": arm == "vuln"},
                 "rows": auth_rows(arm)},
    }
    return spec


def routes_document() -> dict:
    """`app/routes.json`: the shared route table, the same document `app/arms/*.json` repeat per arm."""
    return {"cve": CVE, "generated_by": "lab/xdb-127507/gen_store_entry.py", "product": PRODUCT,
            "banner": BANNER, "methods": METHODS, "resources": RESOURCES,
            "missing_paths": MISSING_PATHS,
            "arms": {arm: {"build": BUILDS[arm]["build"], "image": BUILDS[arm]["image"],
                           "container": BUILDS[arm]["container"], "port": BUILDS[arm]["port"]}
                     for arm in ("vuln", "patched")}}


def arms_tsv() -> str:
    """`arms.tsv`: the table provision.sh and the manifest read the image/container/port triplets from."""
    header = ("role\tproduct\tversion\timage\tcontainer\tport\thost\tip\tbase_image\tserver"
              "\tversion_note")
    rows = []
    for arm in ("vuln", "patched"):
        build = BUILDS[arm]
        rows.append("\t".join([arm, "Oracle XML DB (XDB)", build["build"], build["image"],
                               build["container"], str(build["port"]), HOST, IP, BASE_IMAGE,
                               build["server"], build["version_note"]]))
    return "\n".join([header] + rows) + "\n"


def probe_matrix() -> list:
    """Every request the harness replays, as {group, source, method, path, headers, note} rows.

    One list for `bin/lab-session.py --probes`, `poc.py` and `gw-ab.py`, so the session, the direct run
    and the A/B replay the same set - and a path added to the entry but not to the harness (or the
    reverse) shows up as a diff instead of a silence.
    """
    rows = []
    for path in sorted(RESOURCES):
        rows.append({"group": "baseline", "source": "127.0.0.21", "method": "GET", "path": path,
                     "ua": "curl/8.18.0",
                     "note": "the XDB repository path %s, sent with no credential: the origin's own %s"
                             % (path, RESOURCES[path]["methods"]["GET"])})
    for path in MISSING_PATHS:
        rows.append({"group": "baseline", "source": "127.0.0.21", "method": "GET", "path": path,
                     "ua": "curl/8.18.0",
                     "note": "%s: a path no entry claims on this victim - the reference for what an "
                             "unclaimed path looks like, so a claimed path answered inline is "
                             "distinguishable from one that merely failed" % path})
    for row in auth_rows("vuln"):
        group = "signature" if '":' in row["value"] else "auth"
        source = {"signature": "127.0.0.31", "auth": "127.0.0.41"}[group]
        rows.append({"group": group, "source": source, "method": "GET",
                     "path": row.get("probe_path", "/"), "ua": "cve-2026-127507-poc",
                     "headers": ["Authorization: %s" % row["value"]],
                     "note": "%s: %s" % (row["name"], row["note"])})
    rows.append({"group": "after", "source": "127.0.0.21", "method": "GET", "path": "/",
                 "ua": "curl/8.18.0",
                 "note": "the claimed-address-and-a-bystander pair the ledger wants: this address is the"
                         " one the baseline rows came from and, once the drain files the signature"
                         " claims, the address the quarantine answer is measured on - and the bystander"
                         " below stays proxied"})
    rows.append({"group": "after", "source": "127.0.0.22", "method": "GET", "path": "/oradb/",
                 "ua": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
                 "note": "bystander after the drain: must still be proxied to the origin"})
    return rows


def session_probes() -> list:
    """The probe list `bin/lab-session.py` records, with sources that have never claimed before.

    Two facts the earlier lanes had to learn twice (`lab/exploits/CVE-2026-155111/manifest.json`): the
    drain only runs on a probe whose group is literally `after`, and the gateway files at most one claim
    per (source, key) per `[spool] min_interval_s` (300 s) - so every signature row here gets its own
    fresh address, and the file ends with the `after` group the drain needs.
    """
    rows = probe_matrix()
    # One fresh source per signature row, so no two rows of the same key collide in the spool.
    signature = 31
    for row in rows:
        if row["group"] == "signature":
            row["source"] = "127.0.0.%d" % signature
            signature += 1
    return rows


def write_app() -> None:
    """Write every derived artefact in the lane: routes, both arms, arms.tsv, session-probes.json."""
    os.makedirs(os.path.join(APP, "arms"), exist_ok=True)
    with open(os.path.join(APP, "routes.json"), "w", encoding="utf-8") as handle:
        json.dump(routes_document(), handle, indent=1, sort_keys=True)
        handle.write("\n")
    for arm in ("vuln", "patched"):
        with open(os.path.join(APP, "arms", "%s.json" % arm), "w", encoding="utf-8") as handle:
            json.dump(arm_spec(arm), handle, indent=1, sort_keys=True)
            handle.write("\n")
    with open(os.path.join(HERE, "arms.tsv"), "w", encoding="utf-8") as handle:
        handle.write(arms_tsv())
    with open(os.path.join(HERE, "session-probes.json"), "w", encoding="utf-8") as handle:
        json.dump(session_probes(), handle, indent=1)
        handle.write("\n")


def app_files_current() -> bool:
    """Whether the committed app/ and arms.tsv match this render (provision.sh refuses if not)."""
    import re
    checks = [(os.path.join(APP, "routes.json"), json.dumps(routes_document(), indent=1,
                                                             sort_keys=True) + "\n")]
    for arm in ("vuln", "patched"):
        checks.append((os.path.join(APP, "arms", "%s.json" % arm),
                       json.dumps(arm_spec(arm), indent=1, sort_keys=True) + "\n"))
    checks.append((os.path.join(HERE, "arms.tsv"), arms_tsv()))
    checks.append((os.path.join(HERE, "session-probes.json"),
                   json.dumps(session_probes(), indent=1) + "\n"))
    stale = [path for path, want in checks
             if not os.path.isfile(path) or open(path, encoding="utf-8").read() != want]
    for path in stale:
        print("stale or missing: %s" % path)
    del re
    return not stale


def latest_run() -> str:
    """The newest `data/lab/poc-runs/CVE-2026-127507-*` directory, if any."""
    root = os.path.join(REPO, "data", "lab", "poc-runs")
    if not os.path.isdir(root):
        return ""
    runs = sorted(name for name in os.listdir(root) if name.startswith("%s-" % CVE))
    return runs[-1] if runs else ""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="render the CVE-2026-127507 store entry and app")
    parser.add_argument("--print", action="store_true", help="print the entry text")
    parser.add_argument("--write", action="store_true", help="write the entry into the store")
    parser.add_argument("--check", action="store_true",
                        help="fail unless the store's block for this CVE is exactly this render")
    parser.add_argument("--write-app", action="store_true",
                        help="write app/routes.json, app/arms/*.json, arms.tsv, session-probes.json")
    parser.add_argument("--check-app", action="store_true",
                        help="fail unless the committed app/ matches this render")
    parser.add_argument("--all", action="store_true", help="equivalent to --write --write-app")
    parser.add_argument("--rendered-entry-sha256", action="store_true",
                        help="print the sha256 of the rendered entry text (friction-105)")
    args = parser.parse_args(argv)

    if args.rendered_entry_sha256:
        print(rendered_entry_sha256())
        return 0
    if args.all:
        args.write = True
        args.write_app = True
    if not (args.write or args.write_app or args.check or args.check_app):
        args.print = True
    if args.print:
        sys.stdout.write(render())
    if args.check:
        with open(STORE, encoding="utf-8") as handle:
            current = handle.read()
        start = current.find(block_marker())
        stored = current[start:].rstrip() + "\n" if start != -1 else ""
        ok = bool(stored) and rendered_entry_sha256() == hashlib.sha256(stored.encode()).hexdigest()
        print("store entry matches generator: %s (generator sha256 %s)"
              % (ok, rendered_entry_sha256()[:16]))
        if not ok:
            return 1
    if args.write:
        replace_in_store(render())
        print("wrote entry (sha256 %s) to %s" % (rendered_entry_sha256()[:16], STORE))
    if args.check_app and not app_files_current():
        return 1
    if args.write_app:
        write_app()
        print("wrote app/routes.json, app/arms/vuln.json, app/arms/patched.json, arms.tsv, "
              "session-probes.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
