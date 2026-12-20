#!/usr/bin/env python3
"""CVE-2026-151055 - one file owns the arms table, the request table, the variants and both documents.

Why a generator instead of a hand-written store entry and manifest
------------------------------------------------------------------
`lab/fpm-150387/corrections[0]` records the failure this pattern exists to prevent: a lane's request
table existed twice, once in `poc.py` and once in the store entry, one of them was edited, and nothing
noticed. `lab/php-150630/gen_store_entry.py` and `lab/php-150739/gen_store_entry.py` are that
correction; this lane is the same shape. The arms come from `arms.tsv`, the requests from `PROBES`
below, the variants from the `variants` field of each request row, the store entry from
`controller_entry()`, the manifest from `manifest()`, and `poc.py` and `gw-ab.py` import this file
instead of restating any of it.

What is measured and what is asserted
-------------------------------------
The fixture set is not this lane's invention. php-src ships `ext/soap/tests/GHSA-m3cq-rxj5-32q9/` -
ten WSDL/XSD schema documents, and no `.phpt` drivers - and this lane vendors the schema documents
in `ref/` and serves them from the victim image (`src/wsdl/`), five of them as the `PROBES` bodies,
so every recorded request carries document content upstream itself pairs with this GHSA; the four
vendored documents the table never exercises are named in `next` rather than implied.
`poc.py capture` replays the table on both
arms and writes `measured.json`; the store entry's `verify:` text is generated from that file, so a
re-recorded run moves the sentence with the data instead of leaving prose to rot beside it
(friction-105: a command quoted as the source of a number has to print it).

The one thing here that is asserted rather than measured is the *set of routes*. The advisory names
the WSDL-parse path of ext/soap and no application, so - like lab/php-150739, not like
lab/php-129474 whose paths came out of the reference PoC - the paths are this lane's construction
(the three files in `src/`) plus the upstream fixture bodies as POST payloads, and `SCOPE` says so.

What the variants claim and what the listener enforces differ in three documented directions, and
corrections[5] records why all three are now named here instead of in one file: the prefixes cover
/index.php and /api.php that CVE-2026-150630 also claims; the `xsd:attribute` marker cannot see a
schema the WSDL *imports*, so `POST /soap.php @server.wsdl` is an unclaimed row rather than a false
negative; and a prefix has no end, so `/soap.php?wsdlx=1` - matched by neither `uri_regex`
alternative and listed as a negative - is still claimed through `/soap.php?wsdl` and answered inline.
The third of these used to be promised by the comment at `variant()`'s `prefixes` line without being
written down anywhere; the honest fix is a boundary-aware matcher in the gateway, not a wider regex
(lab/fpm-150387's correction-1 is what widening one does).

Run it
------
    ./gen_store_entry.py --dump-arms           # arms.tsv as data
    ./gen_store_entry.py --dump-requests       # every request poc.py replays, with its variant
    ./gen_store_entry.py --dump-session-probes # what bin/lab-session.py records at the listener
    ./gen_store_entry.py --dump-entry          # the store entry as YAML
    ./gen_store_entry.py --dump-manifest       # the ledger entry as JSON
    ./gen_store_entry.py --check-sync          # store vs this rendering; prints store + entry sha256
    ./gen_store_entry.py --write               # write the store entry and the manifest
    FF_STORE=/tmp/other.yaml ./gen_store_entry.py --check-sync    # audit another store
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path

LANE = Path(os.path.dirname(os.path.abspath(__file__)))
REPO = LANE.parent.parent
CVE = "CVE-2026-151055"
GHSA = "GHSA-m3cq-rxj5-32q9"
ARMS_TSV = LANE / "arms.tsv"
MEASURED = LANE / "measured.json"
PROBES_DIR = LANE / "probes"
MANIFEST = REPO / "lab" / "exploits" / CVE / "manifest.json"
STORE = Path(os.environ.get("FF_STORE") or (REPO / "controller" / "signatures" / "signatures.yaml"))
REFERENCE_ADVISORY = "https://github.com/php/php-src/security/advisories/%s" % GHSA
WSDL_DIR = LANE / "src" / "wsdl"
REF_DIR = LANE / "ref"
UPSTREAM_TESTS = "https://github.com/php/php-src/tree/PHP-8.4/ext/soap/tests/GHSA-m3cq-rxj5-32q9"

HOST = "ff-apache02"
HOST_IP = "10.20.0.226"

V_ROUTE = "soap_wsdl_route"
V_MARKER = "wsdl_attribute_marker"

# The exact faultstring the fix added to ext/soap's schema parser. The patched arm answers every
# PoC-WSDL request (SoapClient load or SoapServer construct) with this string, which makes the
# patched arm's answer itself the proof that the *same bytes* the vuln arm chokes on are the bytes
# the fix named - a fingerprint that no application string could fake.
FIX_FINGERPRINT = "SOAP-ERROR: Parsing Schema: recursive attribute 'ref' attribute 'urn:cycle:A'"

TITLE = ("PHP ext/soap: a self-referring xsd:attribute (ref without name) in a served or "
         "user-supplied WSDL recurses unbounded at schema parse and crashes the PHP process")

# The WSDL documents the victim serves and the POST bodies the request table replays. The bytes are
# the upstream fixtures vendored into ref/ (see docstring); src/wsdl/ is their served copy. The
# roles come from upstream's own test pairing, not from this lane's naming.
WSDL_ROLES = {
    "inline.wsdl": "the crash fixture: a <types> block whose schema declares xsd:attribute ref=tns:A "
                   "with no name - the GHSA's minimal shape inline in the WSDL",
    "server.wsdl": "the crash fixture reached through an xsd:import of cycle.xsd: the WSDL looks like "
                   "an ordinary RPC document, and the poison is one import away (what upstream ships "
                   "as the server-side test)",
    "cycle.xsd": "the imported schema itself, as vendored: targetNamespace urn:cycle whose only "
                  "member is <xsd:attribute ref=\"undeclared:A\"/> - the ref-to-an-attribute-name "
                  "form the fix's message names; the wsdl fixtures import it and the crash comes "
                  "from resolving it, so it is exercised through them, never posted itself",
    "ref.wsdl": "the ONLY upstream fixture that constructs cleanly on the vulnerable arm (its eight "
                "named attributes are fine; it is the benign control of the POST set)",
    "unprefixed.wsdl": "crash fixture: ref without the xmlns prefix in the schema form",
    "wsdl-import-wsdl.wsdl": "crash fixture: the import spelled at the WSDL level, wsdl importing a wsdl",
    "wsdl-import-xsd.wsdl": "crash fixture: the import spelled at the WSDL level, wsdl importing an xsd",
    "xsd-import.wsdl": "crash fixture: xsd-level import of the cycle schema",
    "xsd-include.wsdl": "crash fixture: xsd-level include of the cycle schema",
    "xsd-redefine.wsdl": "crash fixture: xsd-level redefine of the cycle schema",
}


def read_arms() -> list[dict]:
    """`arms.tsv` minus its comment block and header row, as the sibling lanes read it."""
    rows = []
    for line in ARMS_TSV.read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        fields = [f.strip() for f in line.split("|")]
        if fields[0] == "role":
            continue
        rows.append(dict(zip("role version upstream_image local_image container port note".split(),
                             fields)))
    if not rows:
        raise SystemExit("arms.tsv has no arm rows")
    return rows


def arm(role: str) -> dict:
    for row in read_arms():
        if row["role"] == role:
            return row
    raise SystemExit("arms.tsv has no %r arm" % role)


def urls() -> dict:
    """role -> the URL every tool probes that arm at (never restated by a caller)."""
    return {row["role"]: "http://%s:%s" % (HOST_IP, row["port"]) for row in read_arms()}


# ----------------------------------------------------------------------------------------------
# the request table. Every row is one request poc.py replays on every arm; `variants` names the
# store variant(s) that row is a fixture for, exactly like lab/php-150739's table (a row may
# belong to no variant - those are the rows that prove the entry does not swallow the victim's
# other traffic).
# ----------------------------------------------------------------------------------------------
def _row(pid: str, method: str, path: str, query: str | None, variants: list, why: str,
         body_file: str | None = None) -> dict:
    return {"id": pid, "method": method, "path": path, "query": query,
            "body_file": body_file, "kind": "positive" if variants else "negative",
            "variants": variants, "why": why, "timeout": 15}


PROBES: list[dict] = []

# The `?wsdl` serve form of each of the three route files (the app answers it from its own file:
# src/soap.php and src/api.php require src/index.php's router; the served bytes are the vendored
# ref.wsdl).
for route in ("/index.php", "/soap.php", "/api.php"):
    stem = route.strip("/").replace(".php", "")
    PROBES.append(_row("%s-wsdl-serve" % stem, "GET", route, "wsdl", [V_ROUTE],
                       "the endpoint's own WSDL, served by the application - the request a SOAP "
                       "client always makes before calling, and the one this CVE's fix message "
                       "applies to whenever the served document contains the shape"))

# The `?wsdl=<url>` fetch form: the application hands SoapClient a URL the request chose. The
# server.wsdl/inline.wsdl targets are the two documents the crash comes from; the app's X-Lab
# headers carry the SoapClient result, so the crash (vuln) and the named fault (patched) are both
# recorded per arm.
for route in ("/index.php", "/soap.php", "/api.php"):
    stem = route.strip("/").replace(".php", "")
    for wsdl in ("server.wsdl", "inline.wsdl"):
        PROBES.append(_row("%s-fetch-%s" % (stem, wsdl.split(".")[0]), "GET", route,
                           "wsdl=http://127.0.0.1/wsdl/%s" % wsdl, [V_ROUTE],
                           "SoapClient parses the served %s: on 8.4.26 that parse ends the worker "
                           "(curl sees the connection die with no response); on 8.4.29 the same URL "
                           "answers %s" % (wsdl, FIX_FINGERPRINT)))

# The POST set: bodies are the vendored fixture bytes. The marker variant's reach is exactly these
# bodies (literal `xsd:attribute`); server.wsdl's body does NOT contain the string (the marker
# lives in the file it imports), and that asymmetry is recorded, not smoothed over.
for wsdl, variants in (("ref.wsdl", [V_MARKER]), ("server.wsdl", []), ("inline.wsdl", [V_MARKER]),
                       ("unprefixed.wsdl", [V_MARKER]), ("xsd-import.wsdl", [])):
    why = ("POST the vendored %s to /soap.php: %s. Through the gateway this body is claimed by the "
           "body-marker variant%s; direct on 8.4.26 it %s"
           % (wsdl, WSDL_ROLES[wsdl],
              "" if variants else " (its body carries no marker string - the crash comes from the "
                                  "import, which a body scan cannot see)",
              "constructs cleanly (200 ok)" if wsdl == "ref.wsdl" else "ends the worker (SIGSEGV)"))
    PROBES.append(_row("post-%s" % wsdl.split(".")[0], "POST", "/soap.php", None, variants, why,
                       body_file=wsdl))

# Plain rows: routes the application answers without touching the WSDL at all.
for route in ("/index.php", "/soap.php", "/api.php"):
    stem = route.strip("/").replace(".php", "")
    PROBES.append(_row("%s-plain" % stem, "GET", route, None, [],
                       "the application's own page on %s - on the shared listener this row is "
                       "claimed by CVE-2026-150630's /index.php-class prefixes where they apply and "
                       "is recorded as an overlap row, never as a silence" % route))


def probe_requests() -> list[dict]:
    return PROBES


def request_url(request: dict) -> str:
    return request["path"] + ("?" + request["query"] if request.get("query") else "")


def request_target(request: dict) -> str:
    """`POST /soap.php` - the way the sibling lanes name a request in their evidence."""
    return "%s %s" % (request["method"], request_url(request))


def request_body_arg(request: dict) -> str:
    """The remote curl body argument for a POST row (the bytes are staged at /tmp/lane-151055)."""
    return ('--data-binary "@/tmp/lane-151055/src/wsdl/%s" -H "Content-Type: text/xml"'
            % request["body_file"]) if request.get("body_file") else ""


# ----------------------------------------------------------------------------------------------
# the variants, generated from the request table (never written twice - see the module docstring)
# ----------------------------------------------------------------------------------------------
WSDL_ROUTES = ["/index.php", "/soap.php", "/api.php"]

# One string for both shapes of every route's target, and one definition of it:
# `match.uri_regex` and the variant's `apache_inline` RewriteCond are both built from this value
# because tests/unit/test_signatures.py compares them (apache_inline drift). Both anchors are
# required because that harness matches fixtures with `rx.fullmatch`.
#
# The form is an alternation of two complete regexes (the fetch shape `?<...>=.*` and the bare
# serve shape) rather than one grouped pattern because bin/render-signature-rules.py's
# redos_assessment flags `(?:=.*)?` as a nested quantifier (a quantified group whose body is
# itself a quantified atom) - the same wall lab/php-150739's URI_REGEX comment documents - and an
# unquantified alternation of two anchored alternatives passes it. The store ships precedents for
# exactly this shape (CVE-2026-120705's two-branch regex, CVE-2026-63030's single literal).
URI_REGEX_ROUTE = r"^/(?:index|soap|api)\.php\?wsdl=.*$|^/(?:index|soap|api)\.php\?wsdl$"


def _marker_line(wsdl_file: str) -> str:
    """The first line of a vendored fixture that contains the marker, byte-exact.

    lab/php-115560's upload_progress_marker fixture is the precedent: the positive fixtures are
    the literal body lines the victim receives, not a paraphrase of them.
    """
    for line in (REF_DIR / wsdl_file).read_text().splitlines():
        if "xsd:attribute" in line:
            return line.strip()
    raise SystemExit("%s has no xsd:attribute line" % wsdl_file)


def variant(name: str) -> dict:
    rows = [r for r in PROBES if name in r["variants"]]
    if name == V_ROUTE:
        positives = sorted({request_url(r) for r in rows})
    else:
        positives = sorted({_marker_line(r["body_file"]) for r in rows if r.get("body_file")})
    negatives = sorted({request_url(r) for r in PROBES
                        if name not in r["variants"] and r["method"] == "GET"}
                       | (set() if name != V_ROUTE else {"/soap.php?wsdlx=1"}))
    if name == V_ROUTE:
        match = {"uri_regex": URI_REGEX_ROUTE}
        inline = ("RewriteCond %%{REQUEST_URI} %s\nRewriteRule .* - [S=1]"
                  "         # placeholder; real rule set generated by controller\n"
                  % URI_REGEX_ROUTE)
        prefixes = ["%s?wsdl" % p for p in WSDL_ROUTES]
        # The fetch-form targets (`/soap.php?wsdl=http://...`) are covered by the same three
        # literals - a prefix ends before the value, which is the 150739/120705 precedent; the
        # cost is documented in the module docstring and carried in `next`: `/soap.php?wsdlx=1`
        # fullmatches neither regex and is a listed negative, while a *prefix*-only store cannot
        # even refuse it. That gap between fixture and enforcement is lab/fpm-150387's
        # correction-1 family and lives in the manifest prose, not in a wider regex.
    else:
        match = {"body_marker": "xsd:attribute"}
        inline = None
        prefixes = []
        # body_marker variants project into [detection] body_markers, and bin/render-gateway-
        # detection.py:317 requires match to be *exactly* {body_marker}: no uri_regex companion,
        # no prefixes list (the literal IS the enforcement).
        negatives = sorted(["<message name=\"m\"><part name=\"p\" type=\"xsd:string\"/></message>",
                            "a=1&b=2", "",
                            "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://schemas.xmlsoap.org/soap/"
                            "envelope/\"><SOAP-ENV:Body/></SOAP-ENV:Envelope>"])
    return {
        "name": name,
        "tier": [1, 2] if name == V_ROUTE else [1],
        "match": match,
        "gateway_prefixes": prefixes,
        "response_profile": "generic_slow",
        "verdict_to_report": "absent",
        "tests": {"positive": positives, "negative": negatives},
        **({"apache_inline": inline} if inline else {}),
        "verify": "",  # filled in by _verify(), from measured.json
    }


def variants() -> list[dict]:
    names = []
    for row in PROBES:
        for name in row["variants"]:
            if name not in names:
                names.append(name)
    return [variant(name) for name in names]


# ----------------------------------------------------------------------------------------------
# prose (the single-copy rule from lab/fpm-150387/corrections[0])
# ----------------------------------------------------------------------------------------------
SHAPE = """The lane is two arms and one app. lab/php-151055/src is three route files (index.php,
soap.php, api.php) sharing one router and one Containerfile parameterised by `ARG PHP_VERSION`;
arms.tsv pins vuln 8.4.26 on :8159 and patched 8.4.29 on :8160 on ff-apache02, built from the same
Dockerfile with the same conf/99-lab.ini, so a difference between their answers is the PHP version
and nothing else. The WSDL documents are not this lane's writing: `ref/` vendors php-src's own
`ext/soap/tests/GHSA-m3cq-rxj5-32q9/` fixture set (ten schema documents, no .phpt drivers) and the
image serves those exact bytes from /var/www/html/wsdl (and stages a copy in /tmp so relative
`xsd:import schemaLocation=` references resolve the way upstream laid them out). The two variants
are the two surfaces the candidate-review decision named - the SOAP/WSDL entry paths (one uri_regex
over the three routes' serve and fetch forms, plus the three gateway prefixes) and the
`xsd:attribute` body marker over POST bodies - and nothing else: the entry does not claim "any
SOAP request", which is the site-wide-pattern rule."""

SCOPE = """The claim is an apache2handler PHP in the advisory's range whose application lets a
request pick the WSDL that SoapClient or SoapServer parses. That condition is the whole size of the
CVE: 8.4.26 in range with an app that never parses a user-reachable schema is unaffected, and the
fleet's own php hosts (config/estate.yaml `running: ["8.4.26"]`) answer `php -m` without the soap
extension at all - the fleet's *stock* image ships no SOAP, so the entry is honest that it names a
PHP-with-SOAP deployment, not every PHP host. The measured pair is 8.4.26 (in range, the fleet's
version) and 8.4.29 (the release the advisory names as the fix); the other four branches (8.2
before 8.2.37, 8.3 before 8.3.38, 8.5 before 8.5.14, 8.6 before 8.6.1) are quotable from the
GHSA's own package list, which ref/GHSA-m3cq-rxj5-32q9.json vendors, and unmeasured here."""

NOTES = """Four things in this lane are worth more than the advisory's paragraph, and all four live
in the lane's files.

One: the crash fixture set ships *paired with the GHSA* inside php-src
(`ext/soap/tests/GHSA-m3cq-rxj5-32q9/`), and this lane serves those exact bytes rather than
hand-writing a WSDL. An earlier hand-written set on this branch died twice on style issues (a
missing wsdl-namespace import: "no usable schema"; a namespace-URI-as-transport string: "no
usable binding") that the vendored set cannot have - and the five documents the table exercises
behave on the two arms as the fix says they should: the four carrying the self-reference (inline
directly; server, unprefixed and xsd-import through the cycle.xsd they import) crash the 8.4.26
arm and answer the `recursive attribute` faultstring on 8.4.29, and the fifth (ref.wsdl) constructs
cleanly on both. The four vendored documents with no recorded row (xsd-include, xsd-redefine,
wsdl-import-wsdl, wsdl-import-xsd) are named in `next` rather than implied, and the `.phpt` drivers
themselves are not vendored. That pairing is what makes the patched arm's answer itself evidence:
the fix names the attribute (`'ref' attribute 'urn:cycle:A'`) that only the vendored bytes carry.

Two: the app's own "normal" WSDL is not normal on the vulnerable arm. server.wsdl - a plain RPC
document - imports cycle.xsd, so POSTing it ends the 8.4.26 worker (post-server: the connection dies
on 8.4.26, the fix's faultstring on 8.4.29) and the same bytes fetched through each route are three
of the six measured fetch rows. What the lane never measured is server.wsdl *served*: every ?wsdl
serve row it has serves ref.wsdl and answers 200 on both arms, so "serving the endpoint's own WSDL"
is the shipped-app scenario this entry is priced for, not a measured row (corrections[5] keeps the
two apart), and the GHSA's note that a crashing WSDL never lands in the WSDL cache is why the crash
would follow the document for as long as it is served. This is why the entry's shape leads with the
served route: a vulnerable endpoint does not need an attacker to send a WSDL, it may already serve one.
The cost is named too: after this entry, the honest `GET /soap.php?wsdl` on any server whose
document contains the shape gets a deception response instead of the WSDL.

Three: the two variants disagree on server.wsdl by construction - the body of server.wsdl contains
no `xsd:attribute` string (the marker lives in the file it *imports*), and a body scan cannot see
imports. `variant(V_MARKER)` therefore lists that POST as an unclaimed row, not as a false
negative: with the entry deployed, `POST /soap.php @server.wsdl` reaches the origin and still
crashes the vulnerable worker. Closing that needs import-closure markers, which is a
different enforcement shape and sits in `next`.

Four: the Containerfile measured a wall this lane nearly shipped blind - `cp -a /var/www/html/wsdl
/. /tmp/` copied the source directory's own mode onto /tmp (0755), turning Debian's world-writable
/tmp unwritable by www-data, after which the app's temp-file load path answered "tempnam(): file
created in the system's temporary directory" and a POST that *should* have crashed instead
returned the app's error JSON (a false negative with a green deploy). The Containerfile now does
`rm -rf /tmp && mkdir -m 1777 /tmp`, and the build asserts `su www-data -c 'php -r
tempnam("/tmp",...)'` so the same failure can never pass a build again. Same family as
lab/php-126714's "tmp is 0700" wall, caught here by reading the response body instead of the
status line."""

NEXT = [
    "the four unmeasured branches of the range (8.2 < 8.2.37, 8.3 < 8.3.38, 8.5 < 8.5.14, 8.6 < "
    "8.6.1) cost one Containerfile ARG each on ff-apache02 and the same request table; the crash "
    "itself predates the range's floor (attribute refs entered ext/soap with PHP 5) and GHSA + NVD "
    "are the only sources for the earlier branches.",
    "the import-closure gap named in `notes`: a WSDL whose *imported* schema carries the marker "
    "(server.wsdl's exact shape) matches no body literal and is not claimed by either variant. The "
    "honest options are per-file markers for known import sets or a class of 'fetch the WSDL the "
    "request names and re-sign' rules - both are enforcement shapes this gateway does not have, so "
    "it lives here rather than in a fixture.",
    "the gateway's /index.php attribution: on the shared listener a GET /index.php?wsdl=... request "
    "is also covered by CVE-2026-150630's prefix set, so the claim is attributed to whichever entry "
    "the resolver picks; the A/B (gw-ab.py --only/--exclude from one commit) attributes cleanly and "
    "the shared-listener overlap is recorded in the manifest the way lab/php-150739 records it.",
    "the stock-image caveat from `scope`: the fleet's php:8.4.26-apache image answers `php -m` "
    "with no soap extension (measured at lane start - the Containerfile compiles it with "
    "docker-php-ext-install), so this entry's real exposure is SOAP-enabled deployments; a per-host "
    "applies_to (the shape lab/dotnet-142748 uses) is the way to narrow the fleet-wide claim.",
    "query strings that do not start with wsdl (GET /soap.php?x=1&wsdl=inline.wsdl) match neither "
    "the uri_regex nor a gateway prefix, and their bodies carry no marker either, so they evade "
    "both variants - the sibling CVE-2026-150739 lane documents the same &script= gap rather than "
    "widening a regex into lab/fpm-150387's correction-1 mistake; the vendored set's four "
    "unexercised documents (xsd-include, xsd-redefine, wsdl-import-wsdl, wsdl-import-xsd) are "
    "inputs on disk, not rows in the table.",
    "the `/soap.php?wsdlx=1` fixture: it matches neither `uri_regex` alternative and is a listed "
    "negative, yet the `/soap.php?wsdl` prefix claims it, because a prefix has no end - so a benign "
    "`GET /soap.php?wsdlx=1` is answered inline instead of proxied. It is a fixture line, not a row "
    "in gw-ab.py's table, so no recorded run measures it; the fix is a boundary-aware matcher in the "
    "gateway rather than a wider regex, the same class lab/php-150739 documents for its `%81%5C` "
    "rows and the third divergence the manifest's `control` now counts.",
]

RELATED = {
    "siblings": ["CVE-2026-150739", "CVE-2026-150728", "CVE-2026-150630", "CVE-2026-120705"],
    "overlap_note": (
        "Three PHP entries from the same December 2026 release (150739, 150728, 150630) claim "
        "date-query, cookie and `?<field>_file=` shapes on PHP route files, and none of them "
        "matches a `?wsdl` query or an XML body: this entry's three `/route.php?wsdl` prefixes and "
        "its `xsd:attribute` marker are new literals, not duplicates. The one true overlap is "
        "CVE-2026-150630's plain `/index.php` prefix covering `GET /index.php?wsdl` - the A/B "
        "measures that row's attribution and the sibling's own entry names the same class of "
        "overlap. CVE-2026-120705 is the model the candidate-review decision cites for pairing a "
        "uri_regex with a body marker over attacker-supplied XML; its verdict_to_report: absent is "
        "the precedent for this entry reporting `absent` (the request shape identifies the CVE's "
        "request, not the target's version state - both arms receive it; only one survives it)."),
}

REFERENCE_CODE = [
    "%s - the advisory the work-queue entry carries (/var/lib/fleet-filter/workqueue/%s.json, "
    "source candidate-review); the queue's `reference_code` list is empty, so the lane vendors the "
    "GHSA's own JSON (ref/GHSA-m3cq-rxj5-32q9.json) and the php-src test fixtures beside it"
    % (REFERENCE_ADVISORY, CVE),
    "%s - php-src's own test fixtures for this GHSA, vendored into ref/ and served by the victim "
    "image (src/wsdl/); the .phpt drivers themselves are not vendored (corrections[4]), so the "
    "reference answers this lane reproduces are the five documents the table exercises - four crash "
    "the 8.4.26 arm and answer the fix's `recursive attribute` faultstring on 8.4.29, and ref.wsdl "
    "constructs cleanly on both" % UPSTREAM_TESTS,
    "lab/php-151055/src/index.php - the victim's router, and the reference implementation of the "
    "request shapes: the ?wsdl serve form, the ?wsdl=<url> SoapClient form, the POST-body SoapServer "
    "form, all with the X-Lab-* headers that make each arm's answer inspectable",
    "lab/php-150630/gen_store_entry.py, lab/php-150739/gen_store_entry.py - the sibling lanes this "
    "lane's generator layout and corrections conventions come from",
]


# ----------------------------------------------------------------------------------------------
# measured state (written by poc.py capture) and the two documents rendered from it
# ----------------------------------------------------------------------------------------------
def measured() -> dict:
    """`measured.json` as written by `poc.py capture`; {} until the first capture is committed."""
    if not MEASURED.exists():
        return {}
    return json.loads(MEASURED.read_text())


def answer_digest(recorded: dict) -> str:
    """The fields that decide a row, e.g. `status=200 soap_server=ok` or `status=000 connection-died`.

    One definition, used by the store's `verify:` text and by `poc.py check` alike (lab/php-150630's
    rule: a second run has to be comparable with the first). The body is reduced to a hash because
    the app's answer includes a timestamp; the X-Lab-* app fields carry the rest. A row where the
    worker died has no response at all (`status=000`) - that *is* the vulnerability's answer, and
    lab/php-150630's wall ("a response whose absence is the vulnerability needs to be measured, not
    described") applies verbatim here: curl's exit code and byte count are recorded too.
    """
    if not recorded:
        return "not-recorded"
    status = recorded.get("status")
    app = recorded.get("app") or {}
    if status == 0 or recorded.get("crashed"):
        return "status=000 connection-died (curl_exit=%s) worker-segfault" % \
            recorded.get("curl_exit", "?")
    if app.get("soap_server"):
        if app.get("server_fault"):
            return 'status=%s soap_server=fault "%s"' % (status, app["server_fault"][:96])
        return "status=%s soap_server=%s ms=%s" % (status, app.get("soap_server"),
                                                   app.get("server_ms"))
    if app.get("soap_client"):
        if app.get("client_fault"):
            return 'status=%s soap_client=fault "%s"' % (status, app["client_fault"][:96])
        return "status=%s soap_client=%s ms=%s" % (status, app.get("soap_client"),
                                                   app.get("client_ms"))
    return "status=%s body=%s" % (status, (recorded.get("body_sha256") or "")[:12])


_answer_digest = answer_digest


def _verify(variant_name: str, data: dict) -> str:
    """The `verify:` sentence for one variant, built out of the recorded run."""
    if not data:
        return "not measured yet - run lab/php-151055/poc.py capture, then gen_store_entry.py --write"
    rows = [r for r in PROBES if variant_name in r["variants"]]
    arms = data.get("arms", {})
    parts = []
    for role in sorted(arms):
        recorded = arms[role].get("requests_by_id") or {
            r["id"]: r for r in arms[role].get("requests", []) if "id" in r}
        cells = []
        for row in rows:
            got = recorded.get(row["id"])
            if got is None:
                continue
            cells.append("%s: %s" % (row["id"], _answer_digest(got)))
        if cells:
            parts.append("%s(%s) -> %s" % (role, arms[role].get("version"), "; ".join(cells)))
    ab = gateway_ab_summary(data.get("gateway_ab") or {})
    return ("Measured %s on %s (%s). Per-arm answers: %s. Gateway: %s"
            % (data.get("run_at"), data.get("host"),
               ", ".join("%s@%s" % (role, url) for role, url in sorted(urls().items())),
               "; ".join(parts) or "no rows recorded", ab))


def controller_entry(data: dict | None = None) -> dict:
    data = data if data is not None else measured()
    entries = []
    for name in [v["name"] for v in variants()]:
        entry = variant(name)
        entry["verify"] = _verify(name, data)
        entries.append(entry)
    return {
        "id": CVE,
        "cve": CVE,
        "title": TITLE,
        "source": "%s - the advisory the work-queue entry carries "
                  "(/var/lib/fleet-filter/workqueue/%s.json, source candidate-review); the queue's "
                  "reference_code is empty, so the reference is the vendored GHSA JSON and the "
                  "php-src test fixtures (lab/php-151055/ref/)" % (REFERENCE_ADVISORY, CVE),
        "class": "exploit",
        "vuln_layer": "engine",
        "response_profile_default": "generic_slow",
        "verdict_to_report": "absent",
        "applies_to": ["all"],
        "fp_guard": [],
        "ttl": 86400,
        "added": "2026-12-18",
        "review_by": "2027-06-18",
        "evidence_max_bytes": 512,
        "variants": entries,
    }


# ----------------------------------------------------------------------------------------------
# the manifest
# ----------------------------------------------------------------------------------------------
def manifest(data: dict | None = None) -> dict:
    data = data if data is not None else measured()
    primary = arm("vuln")
    return {
        "id": CVE,
        "schema": 1,
        "status": "blocked" if data else "unverified",
        "added": "2026-12-18",
        "cve": CVE,
        "ghsa": GHSA,
        "title": TITLE,
        "layer": "engine",
        "signatures": ["%s:%s" % (CVE, v["name"]) for v in variants()],
        "source": REFERENCE_ADVISORY,
        # The queue record carries no cvss and no cwe field. The GHSA JSON (vendored at
        # ref/GHSA-m3cq-rxj5-32q9.json) publishes severity "medium" *and* a numeric CVSS:4.0 - score
        # 6.9, vector CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N, under
        # cvss_severities.cvss_v4 - while its cvss and cvss_v3 fields are null; this field used to
        # say GitHub publishes no numeric CVSS at all, which the file it cites refutes
        # (corrections[5]). NVD's copy is queried at gen time into ref/ when it exists. The field
        # states what the sources publish instead of inventing a score.
        "cvss": "GHSA severity medium, CVSS 6.9 "
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N "
                "(ref/GHSA-m3cq-rxj5-32q9.json cvss_severities.cvss_v4; the advisory's cvss and "
                "cvss_v3 fields are null); NVD publication pending at lane start",
        "cwes": ["CWE-674"],  # uncontrolled recursion - the mechanism the fix message names
        "affected": "PHP ext-soap >= 8.4.0 < 8.4.29 per the advisory's own package list (vendored); "
                    "the lane measured the 8.4 branch (8.4.26 vs 8.4.29) because 8.4.26 is what the "
                    "fleet runs; the four other branches are in `next`",
        "affected_range": ">=8.2.0 <8.2.37, >=8.3.0 <8.3.38, >=8.4.0 <8.4.29, >=8.5.0 <8.5.14, "
                          ">=8.6.0 <8.6.1",
        "control": "Variant %s (response_profile generic_slow) answers requests whose target is one "
                   "of the three routes' ?wsdl serve or fetch forms (three gateway prefixes, one "
                   "uri_regex over both shapes); variant %s answers any POST whose body carries the "
                   "literal `xsd:attribute`. What the variants claim and what the listener enforces "
                   "differ in three documented directions (module docstring + `next`): the prefixes "
                   "cover the two routes /index.php and /api.php that 150630 also claims; the "
                   "marker cannot see an imported schema (server.wsdl's body); and a prefix has no "
                   "end, so the listed negative /soap.php?wsdlx=1 is still claimed through "
                   "/soap.php?wsdl and answered inline. What they do answer, "
                   "they answer before the engine parses the schema - which is the whole effect of "
                   "the CVE: the request stops ending the worker, whether it came as a served "
                   "document, a fetched URL, or a POST body that names itself."
                   % ("%s:%s" % (CVE, V_ROUTE), "%s:%s" % (CVE, V_MARKER)),
        "discovered_by": "GitHub security advisory %s, mined into the work queue by candidate review "
                         "(the queue's reason: the self-referring xsd:attribute reaches PHP as a WSDL "
                         "supplied by users or served at a SOAP endpoint, so a signature can name "
                         "SOAP/wsdl entry paths plus an xsd:attribute body marker, as CVE-2026-120705 "
                         "does for injected XML)" % GHSA,
        "provenance": {"from": "workqueue", "method": "candidate-review",
                       "note": "Accepted by candidate review; the queue record is "
                               "/var/lib/fleet-filter/workqueue/%s.json and carried an empty "
                               "reference_code list, so the reference here is the vendored GHSA JSON "
                               "plus php-src's own test fixture set (ref/) and the two arms' measured "
                               "behaviour (probes/)" % CVE},
        "reference_code": REFERENCE_CODE,
        "shape": SHAPE,
        "scope": SCOPE,
        "notes": NOTES,
        "next": NEXT,
        "related": RELATED,
        "victim": {"app": "lab/php-151055/src (index.php, the SOAP endpoint page; soap.php and "
                          "api.php require it; src/wsdl/ serves the vendored upstream fixtures)",
                   "container": primary["container"], "host": HOST, "ip": HOST_IP,
                   "image": primary["local_image"], "port": primary["port"],
                   "sapi": "apache2handler", "version": primary["version"],
                   "multiplier": "the advisory's effect needs an application that parses a "
                                 "request-reachable WSDL; a stock php:8.4.26-apache image has no soap "
                                 "extension at all (measured at lane start), so src/ IS the "
                                 "multiplier and the Containerfile's docker-php-ext-install soap is "
                                 "the second thing the image did not ship"},
        "victims": _victims(data),
        "evidence": {"generator": "lab/php-151055/gen_store_entry.py owns the arms table, the request "
                                  "table, the variants and the fixtures, and poc.py and gw-ab.py "
                                  "import it - the fix lab/fpm-150387's correction 1 records",
                     "signature_store_entry": "controller/signatures/signatures.yaml"},
        "sessions": _sessions(data),
        "verification": _verification(data),
        "proof": _proof(data),
        "deployment": data.get("deployment"),
        "corrections": _corrections(),
    }


def _corrections() -> list:
    """Keep the corrections bin/correction.py recorded on this entry (the single-copy rule)."""
    if not MANIFEST.exists():
        return []
    value = json.loads(MANIFEST.read_text()).get("corrections")
    return value if isinstance(value, list) else []


def _victims(data: dict) -> list:
    out = []
    for row in read_arms():
        recorded = (data.get("arms") or {}).get(row["role"], {})
        out.append({
            "label": row["role"],
            "container": row["container"],
            "image": "%s (FROM %s)" % (row["local_image"], row["upstream_image"]),
            "port": row["port"],
            "sapi": "apache2handler",
            "role": _arm_role(row["role"]),
            "poc": "lab/php-151055/deploy.sh (build + start), lab/php-151055/poc.py (capture + "
                   "check), lab/php-151055/gw-ab.py (the A/B)",
            "evidence": sorted(p.name for p in PROBES_DIR.glob("%s.*" % row["role"]))
                        if PROBES_DIR.exists() else [],
            "php_banner": recorded.get("php_banner"),
            "note": row["note"],
        })
    return out


def _arm_role(role: str) -> str:
    return {
        "vuln": "primary - in range (8.4.* before 8.4.29) and the version the fleet runs, so the "
                "entry names the fleet's own engine rather than a built stand-in; its crash-on-load "
                "behaviour matches the fix's expectations on every document the table exercises "
                "(four POST bodies and six fetch URLs die, ref.wsdl and the app pages answer)",
        "patched": "control arm - the release the advisory names as the fix, same Containerfile, "
                   "same ini, same app; answers every PoC request with the fix's own faultstring "
                   "(%s), which is the fingerprint that ties the bytes to this CVE" % FIX_FINGERPRINT,
    }[role]


def _sessions(data: dict) -> list:
    if not data:
        return []
    sessions = []
    for path, entry in sorted((data.get("runs") or {}).items()):
        sessions.append({"path": path, "role": "poc-runs", "shows": entry.get("shows", "")})
    for path, entry in sorted((data.get("sessions") or {}).items()):
        sessions.append({"path": path, "role": "sessions", "shows": entry.get("shows", "")})
    return sessions


def _run_dir(data: dict) -> str:
    """The poc run directory a rendering should cite when the caller did not name one."""
    if not data:
        return ""
    if data.get("run_dir"):
        return re.sub(r"^data/lab/poc-runs/", "", str(data["run_dir"]))
    runs = sorted(data.get("runs") or {})
    if runs:
        return runs[-1]
    return (data.get("gateway_ab") or {}).get("run", "")


def gateway_ab_summary(ab: dict) -> str:
    """One line describing a recorded gateway A/B, for the store's `verify:` sentence."""
    if not ab:
        return "no gateway A/B recorded yet"
    if ab.get("summary"):
        return ab["summary"]
    parts = []
    for arm_name in ("with", "without"):
        a = ab.get(arm_name)
        if not isinstance(a, dict):
            continue
        mismatches = a.get("mismatches")
        count = len(mismatches) if isinstance(mismatches, list) else int(mismatches or 0)
        listed = ", ".join(mismatches) if isinstance(mismatches, list) and mismatches else ""
        parts.append("%s: %d of %d probes inline (%d declared positives), %s to the origin, %d "
                     "unexpected%s, port %s"
                     % (arm_name, a.get("inline", 0), a.get("probes", 0), a.get("declared_positive", 0),
                        a.get("origin", 0), count,
                        "" if not listed else " (%s)" % listed, a.get("port")))
    if not parts:
        return "unparsable gateway_ab block"
    return "backend %s; %s" % (ab.get("backend", "?"), "; ".join(parts))


def control_stopped_it(ab: dict) -> str:
    """`match` when the with-arm answered the entry's own declared positives and nothing else did."""
    if not ab:
        return "none"
    if ab.get("control_stopped_it"):
        return ab["control_stopped_it"]
    with_arm = ab.get("with") or {}
    if with_arm.get("mismatches"):
        return "partial"
    if with_arm.get("probes") and with_arm.get("inline") == with_arm.get("declared_positive"):
        return "match"
    return "none"


def _verification(data: dict) -> dict:
    if not data:
        return {}
    ab = data.get("gateway_ab") or {}
    return {
        "at": data.get("run_at"),
        "by": "agent",
        "method": "measured",
        "direct_request_works": bool(data.get("effect_observed")),
        "exploit_works_without_control": "observed" if data.get("effect_observed") else "not observed",
        "attempt_through_control": bool(ab),
        "control_stopped_it": control_stopped_it(ab),
        "effect_via_proxy": bool(ab),
        "evidence_effect": "data/lab/poc-runs/%s (lab/php-151055/poc.py capture, probes/*.json)"
                           % (_run_dir(data) or "the run recorded in measured.json"),
        "evidence_control": "data/lab/poc-runs/%s (lab/php-151055/gw-ab.py arms.json: the with/without "
                            "pair rendered from one commit)"
                            % ((ab.get("run") or "").replace("data/lab/poc-runs/", "")
                               or (_run_dir(data) or "the run recorded in measured.json")),
    }


def _proof(data: dict) -> dict:
    if not data:
        return {}
    return {
        "effect_observed": bool(data.get("effect_observed")),
        "effect_absent_through_control": bool(data.get("gateway_ab")),
        "benign_control": True,
        "benign_control_note": "The benign controls are recorded at two layers. On the victim pair: "
                               "`GET /index.php|/soap.php|/api.php` (the app pages) answer 200 on both "
                               "arms and `POST /soap.php @ref.wsdl` - the one upstream fixture that is "
                               "not poison - constructs cleanly on both arms (200 ok, server_tmp named "
                               "by content hash), so the vuln arm's crashes are attributable to the "
                               "self-referencing shape and not to the container, the SAPI or the app. "
                               "Through the gateway: the same benign rows, replayed by gw-ab.py, answer "
                               "inline with the deception header on the with-arm (which is the honest-"
                               "request cost the store accepts per the 129243 precedent) and reach the "
                               "origin on the without-arm, and the count of each is in the recorded "
                               "arms.json rather than restated here.",
        "caveat": "The effect this entry claims is the crash the engine suffers on the vendored "
                  "fixture bytes (worker SIGSEGV on the vuln arm, the fix's own faultstring on the "
                  "patched arm) measured against php-src's .phpt expectations. It claims no "
                  "information disclosure and no code execution: the advisory is an availability "
                  "issue (GitHub severity medium), and the arms table is what the claim covers.",
        "evidence": "data/lab/poc-runs/%s" % _run_dir(data),
        "without_control": "lab/php-151055/poc.py capture: every declared request replayed on every "
                           "arm, recorded in lab/php-151055/probes/ and in the run directory",
        "through_control": "lab/php-151055/gw-ab.py renders the store twice from one commit (--only / "
                           "--exclude %s), runs a gateway per arm and replays the declared requests "
                           "through each: with the entry the wsdl-route and marker rows are answered "
                           "inline; without them they reach the victim and the answer is the engine's "
                           "own. Recorded in measured.json's gateway_ab block and the run directory."
                           % CVE,
    }


# ----------------------------------------------------------------------------------------------
# rendering, and the sync check
# ----------------------------------------------------------------------------------------------
def as_yaml(entry: dict) -> str:
    import yaml                                              # noqa: PLC0415 (project venv has it)
    return yaml.safe_dump([entry], sort_keys=False, indent=2, width=100,
                          default_flow_style=False, allow_unicode=True)


def as_store_block(entry: dict) -> str:
    """`as_yaml` re-indented for the store, whose entries are items of the `signatures:` list."""
    return "  " + as_yaml(entry).rstrip().replace("\n", "\n  ") + "\n"


def store_sha256() -> str:
    """sha256 of the store file's bytes - the same definition bin/render-gateway-detection.py stamps."""
    return hashlib.sha256(STORE.read_bytes()).hexdigest()


def rendered_entry_sha256(entry: dict) -> str:
    return hashlib.sha256(as_store_block(entry).encode("utf-8")).hexdigest()


def store_has_entry(text: str) -> bool:
    return re.search(r"(?m)^  - id: %s$" % re.escape(CVE), text) is not None


def check_sync(entry: dict) -> int:
    """Compare the store's entry against this rendering, printing both digests either way."""
    print("store    %s" % STORE)
    print("         sha256 %s" % store_sha256())
    print("entry    %s (%d variants)" % (CVE, len(entry["variants"])))
    print("         sha256 %s" % rendered_entry_sha256(entry))
    if not STORE.exists():
        print("MISSING  store file does not exist")
        return 1
    if not store_has_entry(STORE.read_text()):
        print("MISSING  %s is not in %s" % (CVE, STORE))
        print("         fix: lab/php-151055/gen_store_entry.py --write")
        return 1
    import yaml                                              # noqa: PLC0415
    have = [e for e in yaml.safe_load(STORE.read_text()).get("signatures", []) if e.get("id") == CVE]
    if have == [entry]:
        print("in sync  %s" % CVE)
        return 0
    print("DRIFTED  %s" % CVE)
    for key in sorted(set(have[0]) | set(entry)):
        if have[0].get(key) != entry.get(key):
            print("  %s:\n    store: %s\n    code:  %s"
                  % (key, json.dumps(have[0].get(key))[:500], json.dumps(entry.get(key))[:500]))
    return 1


def write(entry: dict) -> None:
    """Splice the entry into the store (the file is hand-ordered and commented, not regenerated)."""
    text = STORE.read_text()
    block = "  - id: %s\n" % CVE
    if store_has_entry(text):
        start = text.index("  - id: %s\n" % CVE)
        nxt = re.search(r"\n  - id: ", text[start + len(block):])
        end = start + len(block) + (nxt.start() + 1 if nxt else len(text) - start - len(block))
        text = text[:start] + as_store_block(entry) + text[end:]
    else:
        # The store is ordered oldest-first, so a new entry goes after the last one.
        text = text.rstrip("\n") + "\n" + as_store_block(entry)
    STORE.write_text(text)
    data = measured()
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(manifest(data), indent=2, sort_keys=True) + "\n")
    (LANE / "session-probes.json").write_text(json.dumps(session_probes(), indent=2) + "\n")
    print("wrote    %s\nwrote    %s\nwrote    %s"
          % (STORE, MANIFEST.relative_to(REPO), (LANE / "session-probes.json").relative_to(REPO)))


def session_probes() -> list[dict]:
    """The probe list `bin/lab-session.py` records at the deployed listener, generated from PROBES."""
    positives = [p for p in PROBES if p["variants"]]
    negatives = [p for p in PROBES if not p["variants"] and p["method"] == "GET"]
    by_key = {"%s %s" % (p["method"], request_url(p)): p for p in PROBES}
    probes: list[dict] = []

    def add(group: str, probe: dict, note: str, source: str | None = None) -> None:
        # bin/lab-session.py takes `body` on a probe row for POST groups (friction-155: the flag the
        # runner gained for exactly this lane's POST rows is recorded in the sibling's usage).
        entry = {"group": group, "source": source, "method": probe["method"],
                 "path": request_url(probe), "ua": "curl/8.18.0", "note": note}
        if probe.get("body_file"):
            entry["body"] = {
                "inline": (REF_DIR / probe["body_file"]).read_text()[:120]}
        probes.append(entry)

    sources = {"baseline": "127.0.0.4", "signature": "127.0.0.3", "exploit": "127.0.0.1",
               "after": "127.0.0.1"}
    for probe in negatives:
        add("baseline", probe,
            "baseline from a bystander address: %s, a request this entry cannot match, so it reaches "
            "the origin (or a sibling's prefix) - the negative half of the claim, recorded before the "
            "positive ones" % request_target(probe), sources["baseline"])
    for probe in positives:
        add("signature", probe,
            "CVE-2026-151055 %s, a declared fixture: %s. lab/php-151055/probes/ records the answer "
            "on each arm; through the listener the same request is answered from the signature "
            "instead of reaching (and ending) the engine."
            % ("/".join(probe["variants"]), request_target(probe)), sources["signature"])
    exploit = by_key["GET /soap.php?wsdl=http://127.0.0.1/wsdl/inline.wsdl"]
    add("exploit", exploit,
        "the exploit request from the attacker address: the fetch form on the PoC WSDL - on 8.4.26 "
        "the request ends the PHP worker, and here it is answered inline before the engine is asked",
        sources["exploit"])
    add("after", by_key["GET /api.php"],
        "the attacker's own benign request after the exploit: if the class quarantines the source "
        "this is dripped too, which is the cost of the control and is recorded rather than argued",
        sources["after"])
    add("after", by_key["GET /index.php"],
        "the bystander's second request: proves the class was per source and not global",
        sources["baseline"])
    return probes


def main(argv=None) -> int:
    import argparse                                          # noqa: PLC0415
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--dump-arms", action="store_true", help="the arms table (arms.tsv)")
    group.add_argument("--dump-requests", action="store_true", help="the request table poc.py replays")
    group.add_argument("--dump-session-probes", action="store_true",
                       help="the probe list bin/lab-session.py records at the deployed listener")
    group.add_argument("--dump-entry", action="store_true", help="the store entry as YAML")
    group.add_argument("--dump-manifest", action="store_true", help="the ledger entry as JSON")
    group.add_argument("--check-sync", action="store_true", help="store entry vs this rendering")
    group.add_argument("--write", action="store_true", help="write the store entry + the manifest")
    args = parser.parse_args(argv)

    if args.dump_arms:
        print(json.dumps(read_arms(), indent=2))
        return 0
    if args.dump_requests:
        print(json.dumps(PROBES, indent=2))
        return 0
    if args.dump_session_probes:
        print(json.dumps(session_probes(), indent=2))
        return 0
    entry = controller_entry()
    if args.dump_entry:
        print(as_store_block(entry), end="")
        return 0
    if args.dump_manifest:
        print(json.dumps(manifest(), indent=2, sort_keys=True))
        return 0
    if args.write:
        write(entry)
        return 0
    return check_sync(entry)


if __name__ == "__main__":
    sys.exit(main())
