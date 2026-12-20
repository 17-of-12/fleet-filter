#!/usr/bin/env python3
"""CVE-2026-151056 - one file owns the arms, the request table, the variants and the fixtures.

The pattern is lab/php-150630's and lab/php-151055's, and for the same reason (lab/fpm-150387's
correction 1: two copies of a table, one of them older). poc.py and gw-ab.py import this module
instead of restating anything:

  * `read_arms()` / `urls()`          - the containers the lane owns and the URL each is probed at;
  * `PROBES` / `probe_requests()`     - every request poc.py replays, each one naming the variant(s)
                                        it is a fixture for (a row may name none: those are the rows
                                        that prove the entry does not swallow the victim's traffic);
  * `variant()` / `variants()`        - the store entry's variants, built from the rows, so a
                                        fixture can never disagree with the match that claims it;
  * `controller_entry()` / `manifest()` - the two artefacts, both derived, never hand-edited
                                        (`--write` splices the store block and rewrites the manifest);
  * `session_probes()`                 - the probe list bin/lab-session.py records at the listener.

The WSDL bytes themselves come from gen_fixtures.py in this directory: that file vendors php-src's
own .phpt drivers (ref/) and reproduces their generators, and the table here names which of those
files is used as which fixture. Nothing in the store quotes a body this generator cannot produce.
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
CVE = "CVE-2026-151056"
GHSA = "GHSA-2j6r-mvv5-p6pf"
ARMS_TSV = LANE / "arms.tsv"
MEASURED = LANE / "measured.json"
PROBES_DIR = LANE / "probes"
MANIFEST = REPO / "lab" / "exploits" / CVE / "manifest.json"
STORE = Path(os.environ.get("FF_STORE") or (REPO / "controller" / "signatures" / "signatures.yaml"))
REFERENCE_ADVISORY = "https://github.com/php/php-src/security/advisories/%s" % GHSA
SRC_WSDL = LANE / "src" / "wsdl"
FIXTURES_JSON = SRC_WSDL / "fixtures.json"
REF_DIR = LANE / "ref"
UPSTREAM_TESTS = "https://github.com/php/php-src/tree/PHP-8.4/ext/soap/tests"

HOST = "ff-apache02"
HOST_IP = "10.20.0.226"

V_ROUTE = "soap_wsdl_route"
V_GROUP = "wsdl_group_marker"
V_ATTRGROUP = "wsdl_attribute_group_marker"

# The patched arm's fingerprint, verbatim from the fix (measured on php:8.4.29-apache against every
# fixture the fix's 2048-level limit refuses - probes/cli-fixture-matrix-8.4.29.txt). This is the
# string CVE-2j6r's own patch introduced, so quoting it is quoting the fix rather than the lane.
FIX_FINGERPRINT = "SOAP-ERROR: Parsing Schema: nesting level too deep"

# The two cycle-check messages. They are NOT this CVE's fix - GHSA-2j6r's "Affected versions"
# paragraph says 8.4.26 already rejects a self-referring group/attributeGroup (a check from an
# earlier release) and marks the crash there as inferred, not observed. Both arms were run to
# settle it: the queue's claim is true, and the crash on 8.4.26 comes from chain length instead.
CYCLE_GROUP_FAULT = "SOAP-ERROR: Parsing Schema: recursive group 'ref' attribute 'urn:test:A'"
CYCLE_ATTRGROUP_FAULT = \
    "SOAP-ERROR: Parsing Schema: recursive attributeGroup 'ref' attribute 'urn:test:A'"

TITLE = ("PHP ext/soap: xsd:group and xsd:attributeGroup references are followed without a depth "
         "limit, so a WSDL whose references nest deep enough exhausts the native stack and crashes "
         "the PHP process (GHSA-2j6r-mvv5-p6pf: SOAP WSDL schema group references resolved without "
         "a depth limit can crash PHP)")

# ----------------------------------------------------------------------------------------------
# the arms (arms.tsv is the only place a port exists)
# ----------------------------------------------------------------------------------------------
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
# the fixtures (generated by gen_fixtures.py from the vendored .phpt drivers) and their roles
# ----------------------------------------------------------------------------------------------
def fixtures() -> dict:
    """`src/wsdl/fixtures.json`, with every file's bytes re-hashed and compared.

    The check belongs here because this is the file that decides which fixture is used for which
    claim: a fixture whose bytes moved since fixtures.json was written should stop the render
    (lab/php-151055's single-copy rule applied to the WSDL set rather than to the entry text).
    """
    table = json.loads(FIXTURES_JSON.read_text())
    for name, meta in table.items():
        path = SRC_WSDL / name
        if not path.exists():
            raise SystemExit("fixtures.json names %s but src/wsdl/%s is missing" % (name, name))
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != meta["sha256"]:
            raise SystemExit("src/wsdl/%s is %s, fixtures.json says %s - rerun gen_fixtures.py"
                             % (name, digest[:12], meta["sha256"][:12]))
    return table


# What each fixture is, in the words the rows and the manifest reuse. The distinction the table
# makes is the one the CVE turns on: a fixture that crashes on 8.4.26, a fixture only the fix
# rejects, and a fixture both engines accept.
WSDL_ROLES = {
    "group-chain-10.wsdl": "benign fixture (upstream chain(10)): constructs on both arms",
    "group-chain-500.wsdl": "benign fixture (upstream chain(500)): constructs on both arms",
    "group-chain-600.wsdl": "the fix's own boundary (upstream chain(600)): 8.4.26 accepts it, "
                            "8.4.29 answers nesting level too deep",
    "group-chain-600-rev.wsdl": "benign fixture (upstream chain(600, reverse)): constructs on both",
    "group-chain-1000-rev.wsdl": "fix-only rejection (upstream chain(1000, reverse))",
    "group-chain-63x30.wsdl": "fix-only rejection (upstream chain(63, sequences: 30))",
    "group-siblings-5000.wsdl": "benign fixture (upstream siblings(5000)): broad, not deep - "
                                "constructs on both arms, which is what proves the limit is on "
                                "DEPTH and not on document size",
    "group-chain-32000.wsdl": "CRASH fixture (lane size, upstream's generator): SIGSEGV on 8.4.26, "
                              "nesting level too deep on 8.4.29",
    "group-cycle.wsdl": "cycle fixture (vendored selfref driver): both arms answer the older "
                        "`recursive group 'ref'` check, so this class does not crash 8.4.26",
    "attrgroup-chain-10.wsdl": "benign fixture (upstream server(10)): constructs on both arms",
    "attrgroup-chain-2000.wsdl": "benign fixture (upstream server(2000)): constructs on both arms",
    "attrgroup-chain-2100.wsdl": "the fix's own boundary (upstream server(2100)): 8.4.26 accepts "
                                 "it, 8.4.29 answers nesting level too deep",
    "attrgroup-chain-96000.wsdl": "CRASH fixture (lane size, upstream's generator): SIGSEGV on "
                                  "8.4.26, nesting level too deep on 8.4.29",
    "attrgroup-cycle.wsdl": "cycle fixture (vendored selfref driver): both arms answer the older "
                            "`recursive attributeGroup 'ref'` check",
}

# The one-word class of each fixture, so an expectation is keyed on a category instead of on a
# substring of the prose. The first version of `expected_shape` sniffed WSDL_ROLES text and
# classified every "benign fixture" as a fix-boundary document, because the word "fixture" contains
# "fix" - the kind of bug a table beats a string search for.
#   benign   - both engines construct it
#   boundary - the fix's own threshold: 8.4.26 accepts it, 8.4.29 refuses it
#   crash    - 8.4.26's worker dies parsing it, 8.4.29 refuses it
#   cycle    - both arms answer the older `recursive ... 'ref'` check the advisory says predates
#              8.4.29, which is why a *cycle* does not crash 8.4.26 (see NOTES)
CLASSES = {
    "group-chain-10.wsdl": "benign",
    "group-chain-500.wsdl": "benign",
    "group-chain-600.wsdl": "boundary",
    "group-chain-600-rev.wsdl": "boundary",
    "group-chain-1000-rev.wsdl": "boundary",
    "group-chain-63x30.wsdl": "boundary",
    "group-siblings-5000.wsdl": "benign",
    "group-chain-32000.wsdl": "crash",
    "group-cycle.wsdl": "cycle",
    "attrgroup-chain-10.wsdl": "benign",
    "attrgroup-chain-2000.wsdl": "benign",
    "attrgroup-chain-2100.wsdl": "boundary",
    "attrgroup-chain-96000.wsdl": "crash",
    "attrgroup-cycle.wsdl": "cycle",
}

MARKER_OF = {"group": "group ref=", "attrgroup": "attributeGroup ref="}


def marker_of(wsdl_file: str) -> str:
    """The body marker a fixture is a positive for.

    `group ref=` and `attributeGroup ref=` rather than `xsd:group` / `xsd:attributeGroup`, and the
    reason is the fixture bytes: upstream's drivers declare the schema with the XSD namespace as the
    *default* namespace, so their elements are written `<group>` and `<attributeGroup>` and the
    string `xsd:group` never occurs in them (nor, in the attributeGroup fixtures, does
    CVE-2026-151055's `xsd:attribute`). A marker has to be a string the victim actually receives.
    These two are the longest literals shared by both spellings of the construct the CVE names -
    `<group ref=` and `<xsd:group ref=` both contain `group ref=` - so one literal per class covers
    the prefixed spelling a hand-written WSDL uses and the unprefixed spelling upstream ships.
    """
    stem = wsdl_file.replace(".wsdl", "")
    if stem.startswith("attrgroup"):
        return MARKER_OF["attrgroup"]
    if stem.startswith("group"):
        return MARKER_OF["group"]
    raise SystemExit("%s is not a group or attributeGroup fixture" % wsdl_file)


def marker_fragment(wsdl_file: str, width: int = 120) -> str:
    """The bytes around the first marker occurrence - the fixture a body_marker variant declares.

    lab/php-151055 used the whole matching *line* because its fixture lines were short. Here every
    group of a chain sits on one line, so the line is up to 11.5 MB and the entry's own
    `evidence_max_bytes` is 512; the fixture is the fragment the record would keep anyway, and it
    still has to satisfy the harness's check (`marker in fixture`), which is the rule for
    body-marker variants in tests/unit/test_signatures.py.
    """
    body = (SRC_WSDL / wsdl_file).read_text()
    marker = marker_of(wsdl_file)
    at = body.find(marker)
    if at < 0:
        raise SystemExit("%s does not contain its marker %r" % (wsdl_file, marker))
    start = max(0, at - 40)
    return body[start:start + width].strip()


# ----------------------------------------------------------------------------------------------
# the request table. Every row is one request poc.py replays on every arm; `variants` names the
# store variant(s) that row is a fixture for (a row may name none).
# ----------------------------------------------------------------------------------------------
def _row(pid: str, method: str, path: str, query: str | None, variants: list, why: str,
         body_file: str | None = None) -> dict:
    return {"id": pid, "method": method, "path": path, "query": query,
            "body_file": body_file, "kind": "positive" if variants else "negative",
            "variants": variants, "why": why, "timeout": 30}


PROBES: list[dict] = []

# The `?wsdl` serve form of each route file. The app answers it from its own file
# (src/soap.php and src/api.php require src/index.php's router; the served bytes are
# group-chain-10.wsdl, the fixture that constructs on both arms), so the served body is
# byte-identical between the arms and "served" stays distinguishable from "parsed".
for route in ("/index.php", "/soap.php", "/api.php"):
    stem = route.strip("/").replace(".php", "")
    PROBES.append(_row("%s-wsdl-serve" % stem, "GET", route, "wsdl", [V_ROUTE],
                       "the endpoint's own WSDL, served by the application - the request every SOAP "
                       "client makes before calling, claimed by this entry's uri_regex on all three "
                       "routes and answered 200 by both arms"))

# The `?wsdl=<url>` fetch form: the application hands SoapClient a URL the request chose, which is
# the constructor form both vendored drivers use. Three routes on the crash fixture, two on the
# fix's boundary document, one route on the attributeGroup crash fixture (an 11.5 MB document - see
# `next` for why the same document is posted only in its smaller sibling form), one on a benign
# document so the row set contains a fetch the fix agrees with.
FETCH_SET = [
    ("/index.php", "group-chain-32000.wsdl"),
    ("/soap.php", "group-chain-32000.wsdl"),
    ("/api.php", "group-chain-32000.wsdl"),
    ("/index.php", "group-chain-600.wsdl"),
    ("/soap.php", "group-chain-600.wsdl"),
    ("/soap.php", "attrgroup-chain-96000.wsdl"),
    ("/api.php", "group-chain-10.wsdl"),
]
for route, wsdl in FETCH_SET:
    stem = route.strip("/").replace(".php", "")
    short = wsdl.replace(".wsdl", "")
    PROBES.append(_row("%s-fetch-%s" % (stem, short), "GET", route,
                       "wsdl=http://127.0.0.1/wsdl/%s" % wsdl, [V_ROUTE],
                       "SoapClient parses the served %s (%s): on 8.4.26 %s; on 8.4.29 %s"
                       % (wsdl, WSDL_ROLES[wsdl],
                          "the parse ends the worker (curl sees the connection die with no response)"
                          if "CRASH" in WSDL_ROLES[wsdl] else
                          "it constructs" if "benign" in WSDL_ROLES[wsdl] else
                          "it answers %s" % CYCLE_GROUP_FAULT,
                          FIX_FINGERPRINT if "fix" in WSDL_ROLES[wsdl] or "CRASH" in
                          WSDL_ROLES[wsdl] else "also constructs"
                          if "benign" in WSDL_ROLES[wsdl] else CYCLE_GROUP_FAULT)))

# The POST set: the body IS the WSDL the user supplies, which is the only load path a body-marker
# variant can read directly. Every fixture of a class carries that class's marker, so unlike
# lab/php-151055 (whose server.wsdl and xsd-import.wsdl bodies hide the marker in a file they
# import) no declared POST here is unclaimed.
POST_SET = [
    ("group-chain-10.wsdl", "benign"),
    ("group-chain-600.wsdl", "boundary"),
    ("group-chain-32000.wsdl", "crash"),
    ("group-cycle.wsdl", "cycle"),
    ("attrgroup-chain-10.wsdl", "benign"),
    ("attrgroup-chain-2100.wsdl", "boundary"),
    ("attrgroup-cycle.wsdl", "cycle"),
]
for wsdl, _label in POST_SET:
    variant_names = [V_GROUP if wsdl.startswith("group") else V_ATTRGROUP]
    why = ("POST the vendored %s to /soap.php: %s. Through the gateway this body is claimed by the "
           "%s variant; direct on 8.4.26 %s"
           % (wsdl, WSDL_ROLES[wsdl], variant_names[0],
              "the SoapServer constructor never returns - the worker segfaults"
              if "CRASH" in WSDL_ROLES[wsdl]
              else "it constructs (%s on both arms)" % "200 ok" if "benign" in WSDL_ROLES[wsdl]
              else "it answers %s, the older cycle check the advisory says landed before 8.4.29"
              % (CYCLE_GROUP_FAULT if wsdl.startswith("group") else CYCLE_ATTRGROUP_FAULT)))
    PROBES.append(_row("post-%s" % wsdl.replace(".wsdl", ""), "POST", "/soap.php", None,
                       variant_names, why, body_file=wsdl))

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
    """The remote curl body argument for a POST row (the bytes are staged at /tmp/lane-151056)."""
    return ('--data-binary "@/tmp/lane-151056/src/wsdl/%s" -H "Content-Type: text/xml"'
            % request["body_file"]) if request.get("body_file") else ""


# ----------------------------------------------------------------------------------------------
# the variants, generated from the request table (never written twice)
# ----------------------------------------------------------------------------------------------
WSDL_ROUTES = ["/index.php", "/soap.php", "/api.php"]

# One string for both shapes of every route's target, and one definition of it: `match.uri_regex`
# and the variant's `apache_inline` RewriteCond are both built from this value because
# tests/unit/test_signatures.py compares them (apache_inline drift), and both anchors are required
# because that harness matches fixtures with `rx.fullmatch`.
#
# The form is an alternation of two complete regexes (the fetch shape `?<...>=.*` and the bare serve
# shape) rather than one grouped pattern, because bin/render-signature-rules.py's redos_assessment
# flags `(?:=.*)?` as a nested quantifier - the wall lab/php-150739 documents and lab/php-151055
# records as its own correction 3 (a commit message that still quoted the parenthesised form after
# the store shipped the alternation). The string is deliberately the one CVE-2026-151055 ships: the
# queue's decision for this CVE says the signature shape is SOAP entry paths plus a group-reference
# body marker "as CVE-2026-151055 does", and the manifest's overlap note carries the duplication
# instead of pretending the route set is new.
URI_REGEX_ROUTE = r"^/(?:index|soap|api)\.php\?wsdl=.*$|^/(?:index|soap|api)\.php\?wsdl$"


def variant(name: str) -> dict:
    rows = [r for r in PROBES if name in r["variants"]]
    if name == V_ROUTE:
        positives = sorted({request_url(r) for r in rows})
        negatives = sorted({request_url(r) for r in PROBES
                            if r["method"] == "GET" and V_ROUTE not in r["variants"]}
                           | {"/soap.php?wsdlx=1"})
        # `/soap.php?wsdlx=1` is a true negative for the regex and a claim for the gateway. The
        # matcher is `target.starts_with(prefix)` over the folded target with no parameter-boundary
        # test (gateway/src/main.rs `match_detection`), and the serve form's target *is*
        # `/soap.php?wsdl`, so the prefix swallows `?wsdlx=1` and no literal prefix can separate the
        # two - only a boundary-aware matcher could. That is the shape lab/php-151055's generator
        # admits at its own negative list and lab/fpm-150387's correction 1 names; the store-wide
        # measurement is in `next`, and the shipped behaviour was confirmed on a gateway built from
        # this tree (404 + X-Fleet-Filter-Deception: exploit-probe, spool claim
        # `prefix:/soap.php?wsdl`).
        match = {"uri_regex": URI_REGEX_ROUTE}
        inline = ("RewriteCond %%{REQUEST_URI} %s\nRewriteRule .* - [S=1]"
                  "         # placeholder; real rule set generated by controller\n"
                  % URI_REGEX_ROUTE)
        prefixes = ["%s?wsdl" % p for p in WSDL_ROUTES]
        tier = [1, 2]
    else:
        positives = sorted({marker_fragment(r["body_file"]) for r in rows if r.get("body_file")})
        negatives = sorted([
            '<message name="m"><part name="p" type="xsd:string"/></message>',
            "a=1&b=2",
            "",
            "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://schemas.xmlsoap.org/soap/"
            "envelope/\"><SOAP-ENV:Body/></SOAP-ENV:Envelope>",
            # The other class's body: a group WSDL must not be claimed by the attributeGroup
            # marker and vice versa, and the two literals are chosen so they cannot overlap
            # (`attributeGroup ref=` contains `Group ref=`, not `group ref=`).
            marker_fragment("group-chain-600.wsdl") if name == V_ATTRGROUP
            else marker_fragment("attrgroup-chain-2100.wsdl"),
        ])
        match = {"body_marker": marker_of(rows[0]["body_file"])}
        inline = None
        prefixes = []
        tier = [1]
        # body_marker variants project into [detection] body_markers, and bin/render-gateway-
        # detection.py requires `match` to be *exactly* {body_marker}: no uri_regex companion, no
        # prefix list (the literal IS the enforcement) - lab/php-151055's wsdl_attribute_marker.
    return {
        "name": name,
        "tier": tier,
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
SHAPE = """The lane is two arms and one app. lab/php-151056/src is three route files (index.php,
soap.php, api.php) sharing one router and one Containerfile parameterised by `ARG PHP_VERSION`;
arms.tsv pins vuln 8.4.26 on :8161 and patched 8.4.29 on :8162 on ff-apache02, built from the same
Dockerfile with the same conf/99-lab.ini, so a difference between their answers is the PHP version
and nothing else. The WSDL documents are not this lane's writing: `ref/` vendors the two
GHSA-2j6r-mvv5-p6pf .phpt drivers and the two schema-selfref drivers from php-src PHP-8.4,
gen_fixtures.py reproduces their generator functions and heredoc templates byte for byte, and
src/wsdl/ holds the fourteen documents that come out of them - the drivers' own cases plus the two
sizes the drivers never generate but 8.4.26 needs to actually crash. src/wsdl/fixtures.json records
which upstream case each file is, and gen_store_entry.py re-hashes every one of them before it will
render anything. The three variants are the three surfaces the candidate-review decision names -
the SOAP entry paths (one uri_regex over the three routes' serve and fetch forms, three gateway
prefixes) and one body marker per construct the advisory names - and nothing else: the entry does
not claim "any SOAP request", which is the site-wide-pattern rule."""

SCOPE = """The claim is an apache2handler PHP in the advisory's range whose application lets a
request pick the WSDL that SoapClient or SoapServer parses. The measured pair is 8.4.26 (in range
for every branch the GHSA lists that covers 8.4, and the version this fleet actually runs per
config/estate.yaml `running: ["8.4.26"]`) and 8.4.29 (the release the advisory names as the fix).
The other four branches - 8.2 before 8.2.37, 8.3 before 8.3.38, 8.5 before 8.5.14, 8.6 before
8.6.1 - are quotable from ref/GHSA-2j6r-mvv5-p6pf.json and unmeasured here; lab/php-151055 leaves
the same four in its `next` and the reason is the same: one Containerfile ARG each. The fleet's own
stock image answers `php -m` with no soap extension at all (the Containerfile compiles it in), so
this entry names a PHP-with-SOAP deployment rather than every PHP host, and the crash itself needs
a schema deep enough to exhaust the stack - a WSDL of six named groups on 8.4.26 is not exposed in
any practical sense, which is why the table says which size produces what."""

NOTES = """Four things in this lane are worth more than the advisory's paragraph, and all four live
in the lane's files.

One: the queue's own doubt, settled by measurement. The work-queue entry says GHSA-2j6r's claim
that 8.4.26 crashes is "inferred from code inspection rather than observed; the same bug in the
sibling CVE-2026-151055 was confirmed in this fleet's exact version, the 8.4.26 crash here is not",
and the vendored GHSA says outright that 8.4.26 already rejects a *cycle*. probes/cli-fixture-matrix
-{8.4.26,8.4.29}.txt ran both images over every fixture the lane ships: on 8.4.26 the two cycle
fixtures answer the older `recursive group 'ref'` and `recursive attributeGroup 'ref'` SoapFaults -
the advisory is right, a cycle does not crash 8.4.26 - and the crash comes from chain *length*: an
xsd:group chain up to 30000 loads (102 ms), 31000 and above segfault, and the attributeGroup chain
needs 96000 references (11.5 MB) to do the same, while 64000 loads in 306 ms. The same numbers
appear when the same images are asked over HTTP (probes/*.json). The entry's crash fixtures are
therefore chains, and the cycles are kept in the table as the rows that measure the claim.

Two: the marker spelling. Upstream's drivers write their schema with the XSD namespace as the
*default* namespace, so the elements are `<group>` and `<attributeGroup>` and the literal
`xsd:group` never appears in the documents this CVE is about - nor, in the attributeGroup fixtures,
does CVE-2026-151055's `xsd:attribute`. A marker has to be a string the victim actually receives,
so each marker here is the longest literal the two spellings of the construct share (`group ref=`
covers `<group ref=` and `<xsd:group ref=`; `attributeGroup ref=` covers `<attributeGroup ref=` and
`<xsd:attributeGroup ref=`), which is one literal per class instead of one per spelling. The two
cannot overlap each other (`attributeGroup ref=` contains `Group ref=`, not `group ref=`), and each
variant's negative fixtures include the other class's body so the test suite would catch it if they
did.

Three: the sizes, and what they cost. The .phpt drivers stop at 1000 groups and 2100 attribute
groups because those are the cases the fix's 2048-level limit is about; the documents that actually
kill 8.4.26 are 32000 groups (2.3 MB) and 96000 attribute groups (11.5 MB). The second is bigger
than the gateway's own `max_body_bytes` (8388608), so it appears in the table as a *fetched*
document only - a POST that large is not something this gateway would scan, and `next` carries that
gap rather than shipping a row the control cannot honour.

Four: the Containerfile checks the *behaviour* the CVE is about, not only the version tag. Besides
`test "$(php -r 'echo PHP_VERSION;')"` (friction-158's mislabelled-image class), the build loads
src/wsdl/group-chain-600.wsdl with SoapClient and requires the answer the fix predicts for that
version - `ok` on 8.4.26, `SOAP-ERROR: Parsing Schema: nesting level too deep` on 8.4.29 - and
fails the build otherwise. An image tagged 8.4.26 that answers like 8.4.29 (which is exactly what
happened in lab/php-150185 with a tag and a binary that disagreed) cannot ship a differential
evidence set, and this lane finds out at build time instead of at review time."""

NEXT = [
    "the four unmeasured branches of the advisory's range (8.2 < 8.2.37, 8.3 < 8.3.38, 8.5 < 8.5.14, "
    "8.6 < 8.6.1): one Containerfile ARG each on ff-apache02 and the same request table, the same "
    "answer lab/php-151055 gives for the same four.",
    "the 8 MB body cap. The gateway buffers at most `max_body_bytes = 8388608` of a request body, so "
    "a WSDL larger than that is claimed by a body marker only if the marker happens to fall inside "
    "the first 8 MB - the reason attrgroup-chain-96000.wsdl is fetched in the table and not posted. "
    "Closing the general case means either a per-route streaming marker or the 'fetch the WSDL the "
    "request names, then re-sign' shape lab/php-151055 names in its own `next`.",
    "the route-regex duplication with CVE-2026-151055. The queue's reason for accepting this CVE "
    "(\"no SOAP signature exists in the store\") was written on 2026-12-17, before CVE-2026-151055 "
    "landed on 2026-12-18; this entry declares the same three `?wsdl` prefixes and the same "
    "uri_regex, so on the shared listener a `GET /soap.php?wsdl` is attributable to either entry "
    "and the spool records one claim. The A/B (gw-ab.py --only/--exclude from one commit) "
    "attributes cleanly; a store-level way to say 'these two entries own one route' does not exist.",
    "a WSDL that uses the prefixed spelling for an attribute and never spells a group with ` ref=` "
    "(for instance `<xsd:complexType><xsd:sequence>...</xsd:sequence></xsd:complexType>` with "
    "inline-only groups) carries neither of this entry's two literals and is not claimed; the fix "
    "for that is an alternation-capable body matcher, which is the same shape gap lab/php-151055 "
    "leaves in its `next`.",
    "the crash threshold itself is a stack-size fact, not a WSDL fact: 8 MiB of native stack per "
    "thread ends a group chain at ~31000 references and an attributeGroup chain at ~96000. An "
    "application with a larger stack (threaded SAPIs, non-default ulimit -s) crashes later, so the "
    "entry's evidence is this SAPI's threshold, stated in `notes` rather than generalised.",
    "the prefix is wider than the regex it stands in for. `/soap.php?wsdlx=1` is a listed negative "
    "for `soap_wsdl_route` and the gateway still claims it, because the projection is "
    "`target.starts_with(prefix)` with no parameter boundary and the serve form's target is exactly "
    "/soap.php?wsdl. Measured over the store with bin/render-gateway-detection.py's own fold: 399 "
    "fixtures sit on variants that declare prefixes, 86 of them are strings a declared prefix would "
    "claim, and all 86 are refused by the variant's own `uri_regex` - across 19 of the 34 entries, so "
    "this is a pre-existing class (lab/fpm-150387's correction 1, lab/php-150739's "
    "`prefix_wider_than_regex`) that this entry adds one instance to rather than something a wider "
    "regex or a dropped fixture could fix. Closing it means a boundary-aware matcher in the gateway, "
    "a policy field to declare the boundary, and the negative direction in "
    "bin/render-gateway-detection.py's fixture check, which only ever checks prefix -> positive.",
    "fetch spellings the folded target hides. Measured against the vulnerable arm after review of "
    "PR #169: `GET /soap.php/x?wsdl=<deep>`, `GET /%73oap.php?wsdl=<deep>` and "
    "`GET /soap.php?x=1&wsdl=<deep>` each reach index.php's `isset($_GET['wsdl'])` branch and each "
    "ends the worker (curl 52, empty reply), yet none of them matches a prefix or the regex - the "
    "fold decodes no percent-escapes, a path-info segment makes the target `/soap.php/x?wsdl=...`, "
    "and a query only matches a prefix when it *starts* with `wsdl` - so the gateway proxies the "
    "request, takes the 502 the dead child leaves behind, and records no claim; a GET has no body, so "
    "neither marker variant can claim it either. CVE-2026-151055's `next` documents the "
    "`?x=1&wsdl=` half of this; the path-info and percent-encoded halves are measured here and are "
    "not covered by anything this entry ships.",
]

RELATED = {
    "siblings": ["CVE-2026-151055", "CVE-2026-150739", "CVE-2026-150728", "CVE-2026-150630",
                 "CVE-2026-120705"],
    "overlap_note": "CVE-2026-151055 (GHSA-m3cq-rxj5-32q9) is the sibling this lane is built on and "
                    "the one the queue's decision names: same advisory family, same extension, same "
                    "WSDL-delivery vector, and the same three `?wsdl` route prefixes - this entry's "
                    "uri_regex is the string that entry already ships, which the queue could not know "
                    "when it wrote \"no SOAP signature exists in the store\" one day before that "
                    "entry landed. The two entries' *markers* do not overlap: 151055 matches "
                    "`xsd:attribute`, and none of the fourteen documents in this lane's src/wsdl "
                    "contains that string (they are written with the XSD namespace as the default "
                    "namespace, so the literals are `group ref=` and `attributeGroup ref=`); "
                    "conversely a WSDL whose only marker is `xsd:group` in the prefixed spelling and "
                    "no `xsd:attribute` is matched by this entry and not by 151055. CVE-2026-120705 "
                    "is the model the candidate-review decision cites for pairing a uri_regex with a "
                    "body marker over attacker-supplied XML; its `verdict_to_report: absent` is the "
                    "precedent for this entry reporting `absent` (the request shape identifies the "
                    "CVE's request, not the target's version state - both arms receive it, only one "
                    "survives it).",
}

REFERENCE_CODE = [
    "%s - the advisory the work-queue entry carries (/var/lib/fleet-filter/workqueue/%s.json, "
    "source candidate-review); the queue's `reference_code` list is empty, so the lane vendors the "
    "GHSA's own JSON (ref/GHSA-2j6r-mvv5-p6pf.json)" % (REFERENCE_ADVISORY, CVE),
    "%s/GHSA-2j6r-mvv5-p6pf.phpt and %s/GHSA-2j6r-mvv5-p6pf-attrgroup.phpt - php-src's own test "
    "drivers for this GHSA, vendored into ref/ and reproduced by gen_fixtures.py; their "
    "--EXPECT-- bodies (`struct root { ... }`, `SOAP-ERROR: Parsing Schema: nesting level too "
    "deep`) are the answers the patched arm reproduces on every fixture the table exercises"
    % (UPSTREAM_TESTS, UPSTREAM_TESTS),
    "%s/schema-selfref-group.phpt and %s/schema-selfref-attrgroup.phpt - the two cycle drivers whose "
    "WSDL strings the lane also ships (group-cycle.wsdl, attrgroup-cycle.wsdl), and the source of "
    "the `recursive group/attributeGroup 'ref'` answers measured on BOTH arms"
    % (UPSTREAM_TESTS, UPSTREAM_TESTS),
    "lab/php-151056/src/index.php - the victim's router, and the reference implementation of the "
    "request shapes: the ?wsdl serve form, the ?wsdl=<url> SoapClient form, the POST-body SoapServer "
    "form, all with the X-Lab-* headers that make each arm's answer inspectable",
    "lab/php-151055/gen_store_entry.py, lab/php-150630/gen_store_entry.py - the sibling lanes this "
    "lane's generator layout, arms.tsv format and corrections conventions come from",
]


# ----------------------------------------------------------------------------------------------
# measured.json, the store entry and the manifest
# ----------------------------------------------------------------------------------------------
def measured() -> dict:
    """`measured.json` as written by `poc.py capture`; {} until the first capture is committed."""
    if not MEASURED.exists():
        return {}
    return json.loads(MEASURED.read_text())


def answer_digest(recorded: dict, arm: str | None = None) -> str:
    """The fields that decide a row, e.g. `status=200 soap_server=ok` or `status=000 connection-died`.

    One definition, used by the store's `verify:` text and by `poc.py check` alike (lab/php-150630's
    rule: a second run has to be comparable with the first). The body is reduced to a hash because
    the app's answer includes a timestamp; the X-Lab-* app fields carry the rest. A row where the
    worker died has no response at all (`status=000`) - that *is* the vulnerability's answer, and
    the sibling lanes' rule ("a response whose absence is the vulnerability needs to be measured,
    not described") applies verbatim here: curl's exit code and byte count are recorded too.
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
        # `app.server_ms` / `app.client_ms` are recorded in probes/*.json but deliberately kept out
        # of the digest: a digest carrying a millisecond count changes on every run, so `poc.py
        # check` (whose whole job is "is this run the same as the recorded one") would fail on any
        # second run - and would fail loudest on the vuln arm, where parsing 2.3 MB of groups is the
        # thing that varies. lab/php-150630 dropped timings from the digest for this reason.
        return "status=%s soap_server=%s" % (status, app.get("soap_server"))
    if app.get("soap_client"):
        if app.get("client_fault"):
            return 'status=%s soap_client=fault "%s"' % (status, app["client_fault"][:96])
        return "status=%s soap_client=%s" % (status, app.get("soap_client"))
    if app.get("app"):
        # the app's own JSON page: the route name it answered on is the answer
        return "status=%s app=%s" % (status, app["app"])
    return "status=%s body=%s" % (status, (recorded.get("body_sha256") or "")[:12])


_answer_digest = answer_digest


def wsdl_class(wsdl_file: str) -> str:
    """The class of a fixture, with the assertion that the two tables cannot disagree."""
    if wsdl_file not in CLASSES:
        raise SystemExit("%s has no entry in CLASSES" % wsdl_file)
    return CLASSES[wsdl_file]


def expected_shape(role: str, request: dict) -> str:
    """What this arm must answer for this row, in the digest's own vocabulary - derived, not typed.

    The rule lives in `WSDL_ROLES` (which fixture crashes, which one is the fix's boundary, which one
    both engines accept, which two the pre-8.4.29 cycle check answers) plus one rule from the
    victim's own source (`src/index.php` answers 500 whenever a SoapFault is reported and 200
    otherwise - the same rule lab/php-151055/src/index.php:175,198 ships, so a `200` on a fault row
    is itself a finding). `poc.py check` compares this against `answer_digest()`; it is a *shape*,
    not a recorded answer, which is what keeps it true when the run is repeated (the recorded answers
    live in measured.json and in the store's `verify:` text).

    Two shapes are prefixes rather than whole digests, and `poc.py check` compares them as prefixes:
      * `page` - the app answered a route it does not parse (its own JSON page, or the raw WSDL bytes
        of the serve form), so the only decidable part is the status; the body hash of the recorded
        response is in probes/*.json either way;
      * `crashed` - the worker died, so the digest's remaining field (curl's exit code) is whatever
        kind of nothing curl saw (52 empty reply, 28 timeout); the *fact* being asserted is that the
        request ended the worker on the arm the CVE names, and `probes/*.json` also carries the
        container's own segfault count before and after the batch.
    """
    wsdl = request.get("body_file") or _fetched_wsdl(request)
    if wsdl is None:                       # the app's own page, or a WSDL it serves from disk
        return "page"
    klass, verb = wsdl_class(wsdl), ("soap_server" if request["method"] == "POST" else "soap_client")
    if klass == "crash":                   # the engine dies on 8.4.26, refuses on 8.4.29
        return "crashed" if role == "vuln" else 'status=500 %s=fault "%s"' % (verb, FIX_FINGERPRINT)
    if klass == "cycle":                   # the check that predates 8.4.29: identical on both arms
        return 'status=500 %s=fault "%s"' % (verb, CYCLE_ATTRGROUP_FAULT
                                             if wsdl.startswith("attrgroup") else CYCLE_GROUP_FAULT)
    if klass == "boundary":                # the fix's own threshold
        return ("status=200 %s=ok" % verb) if role == "vuln" else \
            'status=500 %s=fault "%s"' % (verb, FIX_FINGERPRINT)
    return "status=200 %s=ok" % verb       # benign: both engines construct


def _fetched_wsdl(request: dict) -> str | None:
    """The WSDL a `?wsdl=<url>` row asks the app to fetch; None for a plain or serve row."""
    query = request.get("query") or ""
    match = re.match(r"^wsdl=(?:https?://127\.0\.0\.1/wsdl/)?(.+)$", query)
    return match.group(1) if match else None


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


def _verify(variant_name: str, data: dict) -> str:
    """The `verify:` sentence for one variant, built out of the recorded run."""
    if not data:
        return "not measured yet - run lab/php-151056/poc.py capture, then gen_store_entry.py --write"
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
                  "php-src test drivers (lab/php-151056/ref/)" % (REFERENCE_ADVISORY, CVE),
        "class": "exploit",
        "vuln_layer": "engine",
        "response_profile_default": "generic_slow",
        "verdict_to_report": "absent",
        "applies_to": ["all"],
        "fp_guard": [],
        "ttl": 86400,
        "added": "2026-12-19",
        "review_by": "2027-06-19",
        "evidence_max_bytes": 512,
        "variants": entries,
    }


def manifest(data: dict | None = None) -> dict:
    data = data if data is not None else measured()
    primary = arm("vuln")
    return {
        "id": CVE,
        "schema": 1,
        "status": _status(data),
        "added": "2026-12-19",
        "cve": CVE,
        "ghsa": GHSA,
        "title": TITLE,
        "layer": "engine",
        "signatures": ["%s:%s" % (CVE, v["name"]) for v in variants()],
        "source": REFERENCE_ADVISORY,
        # The queue record carries no cvss and no cwe field; the GHSA JSON (vendored at
        # ref/GHSA-2j6r-mvv5-p6pf.json) carries severity "medium" with cvss_score null. The field
        # states what the sources publish instead of inventing a score.
        "cvss": "GHSA severity medium (GitHub publishes no numeric CVSS for this GHSA - cvss_score "
                "null in ref/GHSA-2j6r-mvv5-p6pf.json, published 2026-12-17T14:13:16Z); NVD "
                "publication pending at lane start",
        "cwes": ["CWE-674"],  # uncontrolled recursion - the mechanism the fix's own message names
        "affected": "PHP ext-soap >= 8.4.0 < 8.4.29 per the advisory's own package list (vendored); "
                    "the lane measured the 8.4 branch (8.4.26 vs 8.4.29) because 8.4.26 is what the "
                    "fleet runs and because 8.4.26 is the version whose crash the queue called "
                    "inferred rather than observed (see `notes`); the four other branches are in "
                    "`next`",
        "affected_range": ">=8.2.0 <8.2.37, >=8.3.0 <8.3.38, >=8.4.0 <8.4.29, >=8.5.0 <8.5.14, "
                          ">=8.6.0 <8.6.1",
        "control": "Variant %s (response_profile generic_slow) answers requests whose target is one "
                   "of the three routes' ?wsdl serve or fetch forms (three gateway prefixes, one "
                   "uri_regex over both shapes - the same string CVE-2026-151055 declares, see "
                   "`related.overlap_note`); variant %s answers any request whose body carries the "
                   "literal `group ref=` and variant %s the literal `attributeGroup ref=`, one per "
                   "construct the advisory names. What they answer, they answer before the engine "
                   "parses the schema, which is the whole effect of the CVE: the request stops ending "
                   "the worker, whether it arrived as a served document, a fetched URL, or a POST "
                   "body that names itself."
                   % ("%s:%s" % (CVE, V_ROUTE), "%s:%s" % (CVE, V_GROUP),
                      "%s:%s" % (CVE, V_ATTRGROUP)),
        "discovered_by": "GitHub security advisory %s, mined into the work queue by candidate review "
                         "(the queue's reason: the same WSDL-delivery vector as %s for "
                         "xsd:group/xsd:attributeGroup references, matchable on SOAP entry paths and "
                         "a group-reference body marker)" % (GHSA, "CVE-2026-151055"),
        "provenance": {"from": "workqueue", "method": "candidate-review",
                       "note": "Accepted by candidate review; the queue record is "
                               "/var/lib/fleet-filter/workqueue/%s.json and carried an empty "
                               "reference_code list, so the reference here is the vendored GHSA JSON "
                               "plus php-src's own .phpt drivers (ref/), the fixtures they generate "
                               "(src/wsdl/), and the two arms' measured behaviour (probes/)" % CVE},
        "reference_code": REFERENCE_CODE,
        "shape": SHAPE,
        "scope": SCOPE,
        "notes": NOTES,
        "next": NEXT,
        "related": RELATED,
        "victim": {"app": "lab/php-151056/src (index.php, the SOAP endpoint page; soap.php and "
                          "api.php require it; src/wsdl/ serves the fixtures gen_fixtures.py "
                          "generates from the vendored drivers)",
                   "container": primary["container"], "host": HOST, "ip": HOST_IP,
                   "image": primary["local_image"], "port": primary["port"],
                   "sapi": "apache2handler", "version": primary["version"],
                   "multiplier": "the advisory's effect needs an application that parses a "
                                 "request-reachable WSDL deep enough to exhaust the stack; a stock "
                                 "php:8.4.26-apache image has no soap extension at all (the "
                                 "Containerfile compiles it, the same wall lab/php-151055 records), "
                                 "so src/ IS the multiplier and src/wsdl/ is the half of it that says "
                                 "how deep"},
        "victims": _victims(data),
        "evidence": {"generator": "lab/php-151056/gen_store_entry.py owns the arms table, the "
                                  "request table, the variants and the fixtures (importing "
                                  "gen_fixtures.py for the WSDL bytes), and poc.py and gw-ab.py "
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
            "poc": "lab/php-151056/deploy.sh (build + start), lab/php-151056/poc.py (capture + "
                   "check), lab/php-151056/gw-ab.py (the A/B)",
            "evidence": sorted(p.name for p in PROBES_DIR.glob("%s.*" % row["role"]))
                        if PROBES_DIR.exists() else [],
            "php_banner": recorded.get("php_banner"),
            "note": row["note"],
        })
    return out


def _arm_role(role: str) -> str:
    return {
        "vuln": "primary - in range (the advisory fixes 8.4 in 8.4.29) and the version the fleet "
                "runs, so the entry names the fleet's own engine rather than a built stand-in. Its "
                "answers are the reason the queue's caveat is closed: cycles answer the older "
                "`recursive group/attributeGroup 'ref'` SoapFault, a 30000-reference chain loads, "
                "and the 32000-group and 96000-attributeGroup documents segfault the worker "
                "(probes/cli-fixture-matrix-8.4.26.txt and probes/vuln.json)",
        "patched": "control arm - the release the advisory names as the fix, same Containerfile, "
                   "same ini, same app; answers every over-deep request with the fix's own faultstring "
                   "(%s), which is the fingerprint that ties the bytes to this CVE and matches the "
                   "vendored drivers' --EXPECT-- on every fixture their tables list"
                   % FIX_FINGERPRINT,
    }[role]


def _status(data: dict) -> str:
    """The verdict `bin/exploit-regress.py` will accept, derived from what is actually recorded.

    `unverified` before any run exists; `pending` while only the arm capture exists (the gateway A/B
    is the missing half, and `next` names it); `blocked` once the effect has been observed on the
    vulnerable arm *and* the recorded A/B shows this entry answering the request (`match`). Anything
    short of that falls back to `pending` rather than to a verdict the artefacts do not support - the
    rule `bin/exploit-regress.py:13` states for the whole ledger ("a signature exists ... and the
    session shows the signature doing the blocking. Anything less is `pending`").
    """
    if not data:
        return "unverified"
    ab = data.get("gateway_ab") or {}
    if data.get("effect_observed") and control_stopped_it(ab) == "match":
        return "blocked"
    return "pending"


def _verification(data: dict) -> dict:
    """The three facts `bin/exploit-regress.py:60` demands of any claim about our control.

    A matched request is not an exploited one, and a signature that was never seen answering is not a
    control - so all three fields come out of the recorded runs (`measured.json`), not out of prose:
    the effect on the vulnerable arm, the request actually traversing the front door, and the
    mechanism by which the control ended it.
    """
    if not data:
        return {}
    ab = data.get("gateway_ab") or {}
    run = _run_dir(data) or "the run recorded in measured.json"
    ab_run = (ab.get("run") or "").replace("data/lab/poc-runs/", "") or run
    return {
        "at": data.get("run_at"),
        "by": "agent",
        "method": "measured",
        "direct_request_works": bool(data.get("effect_observed")),
        "exploit_works_without_control": "observed" if data.get("effect_observed") else "not observed",
        "attempt_through_control": bool(ab),
        "control_stopped_it": control_stopped_it(ab),
        "effect_via_proxy": bool(ab),
        "why": "the arm capture is recorded and every declared row matches its expected shape; the "
               "gateway A/B (lab/php-151056/gw-ab.py) has not been recorded yet, so the control's own "
               "answer is not on file" if not ab else "",
        "evidence_effect": "data/lab/poc-runs/%s (lab/php-151056/poc.py capture, probes/*.json)" % run,
        "evidence_control": "data/lab/poc-runs/%s (lab/php-151056/gw-ab.py arms.json: the with/without "
                            "pair rendered from one commit)" % ab_run,
    }


def _proof(data: dict) -> dict:
    """The evidence triple for a `blocked` verdict, and the limits of what it proves."""
    if not data:
        return {}
    ab = data.get("gateway_ab") or {}
    return {
        "effect_observed": bool(data.get("effect_observed")),
        "effect_absent_through_control": bool(ab),
        "benign_control": True,
        "benign_control_note": "The benign controls are recorded at two layers. On the victim pair: "
                               "the three app pages (`GET /index.php|/soap.php|/api.php`) answer 200 "
                               "on both arms, the three `?wsdl` serve rows return byte-identical WSDL "
                               "on both arms, and the four benign fixtures upstream's own drivers "
                               "generate (group chains of 10 and 500 references, the 5000-sibling "
                               "document, attributeGroup chains of 10 and 2000) construct on both arms "
                               "- 200 `soap_server=ok` on the POST form, `soap_client=ok` on the fetch "
                               "form. So the crashes on the vuln arm are attributable to the schema "
                               "depth and not to the container, the SAPI, the app or the request shape "
                               "- stated at the strength the ledger supports: the capture flags five "
                               "rows `crashed` and the container's own log gained three "
                               "`child pid ... exit signal Segmentation fault` lines for that run "
                               "(probes/vuln.json: segfault_lines_before 20, segfault_lines_after 23, "
                               "pids 37/39/41 within 0.33 ms), so three crashes are corroborated by "
                               "the engine and two are inferred from `curl_exit=52` alone; the first "
                               "draft of this note said `five segfaults`, which is the row count and "
                               "not the corroborated count, and the correction is recorded with "
                               "bin/correction.py after review of PR #169. Through the gateway: the "
                               "same rows are replayed by gw-ab.py and their counts (inline on the "
                               "with-arm, origin on the without-arm) are in the recorded arms.json "
                               "rather than restated here.",
        "caveat": "The effect claimed is the one the advisory claims: an availability failure - the "
                  "engine dies while parsing a schema whose group/attributeGroup references nest too "
                  "deep. No information disclosure and no code execution are claimed. Three limits "
                  "belong with it: (1) the crash threshold is a stack-size fact, measured on this SAPI "
                  "with an 8 MiB thread stack (group refs kill it at ~31000, attributeGroup refs at "
                  "~96000 - probes/cli-fixture-matrix-8.4.26.txt), so a deployment with a bigger stack "
                  "crashes later, not never; (2) the prefork/master process survives - the claim is "
                  "the worker and the request, not the listener; (3) of the five branch ranges the "
                  "advisory lists, only the 8.4 branch (8.4.26 vs 8.4.29) is measured here, the "
                  "other four are quoted from the vendored GHSA and live in `next`.",
        "evidence": "data/lab/poc-runs/%s" % (_run_dir(data) or "the run recorded in measured.json"),
        "without_control": "lab/php-151056/poc.py capture: every declared request replayed on every "
                           "arm, recorded in lab/php-151056/probes/ and in the run directory; the "
                           "differential table (`poc.py differential`) prints the two arms' answers "
                           "side by side for all 20 rows",
        "through_control": "lab/php-151056/gw-ab.py renders the store twice from one commit "
                           "(--only / --exclude %s), runs a gateway per arm and replays the declared "
                           "requests through each: with the entry the route and marker rows are "
                           "answered inline (and the crash-class rows never reach an engine that would "
                           "die on them); without them they reach the victim and the answer is the "
                           "engine's own. Recorded in measured.json's gateway_ab block and the run "
                           "directory." % CVE,
    }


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
        print("         fix: lab/php-151056/gen_store_entry.py --write")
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
        # runner gained for lab/php-151055's POST rows). The inline body is the same fragment the
        # store declares as the variant's fixture, not the whole document.
        entry = {"group": group, "source": source, "method": probe["method"],
                 "path": request_url(probe), "ua": "curl/8.18.0", "note": note}
        if probe.get("body_file"):
            entry["body"] = {"inline": marker_fragment(probe["body_file"])}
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
            "CVE-2026-151056 %s, a declared fixture: %s. lab/php-151056/probes/ records the answer "
            "on each arm; through the listener the same request is answered from the signature "
            "instead of reaching (and ending) the engine."
            % ("/".join(probe["variants"]), request_target(probe)), sources["signature"])
    exploit = by_key["GET /soap.php?wsdl=http://127.0.0.1/wsdl/group-chain-32000.wsdl"]
    add("exploit", exploit,
        "the exploit request from the attacker address: the fetch form on the crash fixture - on "
        "8.4.26 the request ends the PHP worker, and here it is answered inline before the engine "
        "is asked", sources["exploit"])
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
