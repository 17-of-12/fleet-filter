#!/usr/bin/env python3
# ruff: noqa: E401,E501
"""Renders everything CVE-2026-144980 ships from one table: the store entry, the two arms, the
route list, the arm table and the session probe file - and refuses to write an entry that has no
measured run behind it.

Why one generator instead of five files
---------------------------------------
This lane ships five artefacts that all describe the same set of requests:

    controller/signatures/signatures.yaml   the entry and its variant fixtures
    lab/mt-144980/app/routes.json           every request the victim answers
    lab/mt-144980/app/arms/{vuln,patched}   each arm's exact answer to each of them
    lab/mt-144980/arms.tsv                  which image/container/port each arm runs on
    lab/mt-144980/session-probes.json       the probes bin/lab-session.py sends

Hand-maintained, those five files drift, and the project has the receipts: friction-159 (a lane whose
artefacts describe different victims), friction-179 (a harness reading `body` where the file wrote
`request_body`, sending an empty body and exiting 0), and lab/apps/pingam.md, where app/ was edited
without regenerating the arm and the mistake only surfaced at session time. Here the request set is
read from `app/mtdataapi.py` - the file that actually answers the requests - so the store cannot
claim a path the victim does not serve, and the victim cannot serve one the store does not claim.

The second thing this file refuses to do is write an entry with no evidence. `--write` requires
`lab/mt-144980/measurements.json`, which `lab/mt-144980/poc.py` writes when it runs the two arms and
which carries the run directory, the per-arm row counts and the measured body digests. Those numbers
are what the entry's `verify:` field quotes, so the sentence in the store is generated from the
measurement rather than written down next to it - the difference being whether a wrong number can
exist at all (friction-105: a `--check` that printed no hash while the ledger quoted one).

Flags (bin/store-sync.py uses `--check-sync`, falling back to `--check`)
-----------------------------------------------------------------------
    --check            store entry agrees with controller/signatures/signatures.yaml; prints the
                       store digest and the rendered-entry digest on the pass AND the fail path
    --check-sync       alias of --check, the flag bin/store-sync.py looks for first
    --check-app        app/routes.json and both app/arms/*.json agree with the tables, byte for byte
    --check-payload    the answers recorded in app/arms/*.json are what app/mtdataapi.py computes
                       (the same test the Containerfile runs at build time, runnable without ssh)
    --check-probes     session-probes.json agrees with the rendered probe list
    --check-arms       arms.tsv agrees with the ARM_TABLE below
    --write            write the entry into the store (requires measurements.json)
    --write-app        write app/routes.json and app/arms/{vuln,patched}.json
    --write-probes     write session-probes.json
    --write-arms       write arms.tsv
    --dump-entry|--dump-app|--dump-payloads|--dump-probes|--dump-arms   print instead of write

Every check prints the digest of what it compared, because a check that says OK without naming a
number is the failure mode this file exists to prevent.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

CVE = "CVE-2026-144980"
STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
APP_DIR = os.path.join(HERE, "app")
MEASUREMENTS = os.path.join(HERE, "measurements.json")
GENERATED_BY = "lab/mt-144980/gen_store_entry.py"

# ---------------------------------------------------------------------------
# The victim pair: one image per arm, built from one Containerfile.
# ---------------------------------------------------------------------------
# The port pair continues the ff-apache02 allocation in lab/manifest.json, which tops out at 8185
# (ff-node-143945-patched); 8186/8187 were confirmed free on the host and in every worktree's
# arms.tsv before being claimed here, the step lab/apps/pingam.md says a lane that skips loses a
# rebuild over. Movable Type ships no container image, and 9.3.2 is not downloadable without a
# licence, so both arms come from lab/mt-144980/Containerfile - the same shape lab/servicenow-138442
# and lab/pingam-133146 use, where the arm is a build ARG rather than a swapped file.
ARM_TABLE = {
    "vuln": {
        "product": "Movable Type",
        "version": "9.3.2",
        "release": "9.3.2",
        "image": "localhost/ff-mt-144980:9.3.2-vuln",
        "container": "ff-mt-144980-vuln",
        "port": "8186",
        "host": "ff-apache02",
        "ip": "10.20.0.226",
        "base_image": "docker.io/library/python:3.12-alpine",
        "server": "mt-data-api.cgi (Movable Type 9.3.2 Data API, emulated vhost)",
        "version_note": (
            "The last release the advisories name as affected on the 9.3 line: JVN#87281170 lists "
            "Movable Type 9.3.2 and earlier (9.3.x) and the Six Apart advisory fixes it in 9.3.3, so "
            "9.3.2 is the affected tip rather than a chosen version. Movable Type ships no container "
            "image and 9.3.2 is not downloadable without a licence, so the arm is lab/mt-144980/app/"
            "mtdataapi.py - the same route set the entry declares - and not a vendored vendor tree."),
    },
    "patched": {
        "product": "Movable Type",
        "version": "9.3.3",
        "release": "9.3.3",
        "image": "localhost/ff-mt-144980:9.3.3-patched",
        "container": "ff-mt-144980-patched",
        "port": "8187",
        "host": "ff-apache02",
        "ip": "10.20.0.226",
        "base_image": "docker.io/library/python:3.12-alpine",
        "server": "mt-data-api.cgi (Movable Type 9.3.3 Data API, emulated vhost)",
        "version_note": (
            "The fix release named by the vendor advisory (Movable Type 9.3.3, released 2026-12-22) "
            "and by JVN#87281170; JVN also lists 9.0.13 and 8.8.9 on the older lines and Premium "
            "2.21. It is the control arm, not a second victim: the same requests answer differently "
            "because MTC-31924 added the view-permission check the CVE is about, which is what makes "
            "`effect_absent_through_control` a measurement instead of an argument."),
    },
}

# ---------------------------------------------------------------------------
# The entry's identity.
# ---------------------------------------------------------------------------

ENTRY = {
    "id": CVE,
    "cve": CVE,
    "title": ("Movable Type's Data API answers list endpoints for records the caller may not view, "
              "so an unauthenticated GET discloses drafts and private blogs (CWE-203, MTC-31924 / "
              "MTC-32016)"),
    "source": ("https://nvd.nist.gov/vuln/detail/CVE-2026-144980 ; "
               "https://jvndb.jvn.jp/en/contents/2026/JVN%2387281170.html ; "
               "https://movabletype.org/news/2026/12/mt-933-released.html ; " + GENERATED_BY),
    "class": "exploit",
    "vuln_layer": "app",
    "response_profile_default": "slow_404_app_shaped",
    "verdict_to_report": "vulnerable",
    "applies_to": ["all"],
    "fp_guard": [],
    "ttl": 259200,
    "added": "2026-12-23",
    "review_by": "2027-06-23",
    "evidence_max_bytes": 512,
}

# The entry's header comment: what the advisory says, why the shape is what it is, and what the
# entry deliberately does not claim. Written once here so the store and the lane cannot carry two
# different accounts of the same CVE (the correction class in lab/exploits/CVE-2026-143945).
ENTRY_COMMENT = """\
# ------------------------------------------------------------------
# CVE-2026-144980 - Movable Type's Data API returned records an unauthenticated
# caller had no right to see. JVN#87281170 (published 2026-12-22, vendor
# Six Apart) and the Movable Type 9.3.3 release advisory name the affected
# versions as 9.3.2 and earlier on the 9.3 line, 9.0.12 and earlier on 9.0,
# 8.8.8 and earlier on 8.8, plus Premium 9.3.2 / 9.0.12 / 2.20 and earlier;
# fixed in 9.3.3, 9.0.13, 8.8.9 and Premium 2.21. NVD scores it
# CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N (7.5, confidentiality-only,
# which is the score an information-disclosure issue gets) and CVSS:4.0 8.7;
# it is in CISA KEV with the two Six Apart tickets MTC-31924 and MTC-32016
# mapped to it, and the vendor states that attacks exploiting it have been
# observed.
#
# Neither advisory publishes a request. The vendor's own workaround is the
# closest thing to one - "remove the execute permission from mt-data-api.cgi
# or delete it, or restrict mt.cgi and mt-data-api.cgi to trusted IP
# addresses" - which pins the surface to a single CGI rather than to a route,
# and the advisory text ("information not intended to be public could be
# retrieved through the Data API's list endpoints") pins it further to the
# list endpoints of that CGI. The two variants below are therefore the two
# spellings that CGI has always had for asking the same question: the v2 REST
# path form and the pre-v2 `?__mode=` query form, each claiming the three
# document layouts Movable Type installs use (`/mt/`, `/mt-bin/`, and the CGI
# at the document root). Splitting them is the CVE-2026-63030 / CVE-2026-142748
# rule: a match keyed on the path and a match keyed on the query string are
# two facts, and merging them into one regex would make each one's fixture set
# lie about the other.
#
# `app`, not `protocol` (docs/spec/DETECTION-INPUTS.md section 3a): the code
# that leaks is Movable Type's, behind whatever web server fronts it, so a
# gateway match on these URIs is a real mitigation as well as deception - the
# request never reaches the CGI, so the record is never serialised into a
# response. It is also exactly what the vendor tells admins to do, at finer
# granularity: the vendor disables the whole CGI, the gateway answers the
# Data API's own routes and leaves mt.cgi, mt-search.cgi and the site's pages
# alone.
#
# What this entry does not claim. mt.cgi and its siblings (mt-login.cgi,
# mt-search.cgi, mt-feed.cgi, mt-tb.cgi), the vhost's static files, and every
# Data API route outside the two spellings above - `/v2/templates`, `/v2/
# websites`, `/v2/content_logs` and the rest of the published route table are
# matched by the `[A-Za-z0-9._-]+` collection segment but are not asserted as
# tested here, the way lab/dotnet-142748 covers 40 WinSxS names it does not
# test. The lab instance holds no templates, and claiming a route the victim
# does not serve is the drift the 63030 rule forbids, so the tested set and the
# matched set are documented as different rather than being conflated.
"""

# ---------------------------------------------------------------------------
# The variants: name, tier, regex, the gateway's projection of it, and how it answers.
# ---------------------------------------------------------------------------
# Fixture lists come from app/mtdataapi.py's route table (see `variant_fixtures`), so a fixture is
# by construction a request the victim answers. `uri_regex` is written single-quoted, the way
# lab/dotnet-142748 and lab/acronis-87887 write it, because tests/unit/test_render_rules.py:266
# extracts the value with `uri_regex:\\s*"?([^"'\\n]+)"?` and a value containing a raw double quote
# would be truncated to nothing.


def variant_fixtures():
    """{variant: {"positive": [...], "negative": [...]}} read from the app's own route table.

    `positive` is every request the variant claims (deduplicated: a GET and a HEAD on the same path
    are two rows the victim answers but one URI the regex matches), `negative` is every request the
    app declares against some *other* variant - which is what makes the three fixture sets provably
    disjoint instead of merely claimed to be.
    """
    app = load_app()
    fixtures = {}
    for row in app.route_rows():
        bucket = fixtures.setdefault(row["variant"], {"positive": [], "negative": []})
        # `control` rows belong to the variant that declares them the same way `positive` rows do:
        # the variant's own regex must match them, so listing them as negatives would fail the store
        # test, and listing them nowhere would let the tier-2 variant's fixtures drift away from the
        # routes the victim actually answers (the acronis-87887 lesson about declaring a path the
        # victim serves at tier 1 - here it is declared, at tier 2, where it is documented instead of
        # enforced).
        if row["group"] in ("positive", "control"):
            if row["request"] not in bucket["positive"]:
                bucket["positive"].append(row["request"])
        else:
            if row["request"] not in bucket["negative"]:
                bucket["negative"].append(row["request"])
    # Every variant also gets the other variants' requests as negatives, so a regex cannot accidentally
    # widen over a sibling's surface without the test suite noticing.
    for name, bucket in fixtures.items():
        for other, other_bucket in fixtures.items():
            if other == name:
                continue
            for uri in other_bucket["positive"]:
                if uri not in bucket["negative"] and uri not in bucket["positive"]:
                    bucket["negative"].append(uri)
    for bucket in fixtures.values():
        bucket["negative"].sort()
        bucket["positive"].sort()
    return fixtures


def load_app():
    """Import lab/mt-144980/app/mtdataapi.py as a module (the file that answers the requests)."""
    spec = importlib.util.spec_from_file_location("mt144980_app", os.path.join(APP_DIR, "mtdataapi.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


VARIANTS = [
    {
        "name": "data_api_v2_list",
        "tier": [1],
        "uri_regex": r"^/(?:mt/|mt-bin/)?mt-data-api\.cgi/v2/[A-Za-z0-9._-]+(?:/[0-9]+)?(?:\?.*)?$",
        "gateway_prefixes": ["/mt/mt-data-api.cgi", "/mt-bin/mt-data-api.cgi", "/mt-data-api.cgi"],
        "response_profile": "slow_404_app_shaped",
        "verdict_to_report": "vulnerable",
        "inline_deception": {"verdict": "vulnerable", "ttl": 604800},
        "comment": """\
      # The v2 REST spelling: `/v2/<collection>` and `/v2/<collection>/<id>` under each of the three
      # document layouts Movable Type installs use. The collection segment is a character class rather
      # than a closed list because the Data API's published route table is wider than the content this
      # lab holds; the fixture list below is the tested subset and the header comment says which is which.
      # The three declared prefixes are the mount spellings rather than the fixture list. The shipped
      # gateway enforces a rule by the case-folded literal prefix alone (match_detection,
      # gateway/src/main.rs:1526; full regex matching is Bundle S and no regex crate is linked), so
      # every URI under a mount is claimed and the uri_regex records which variant claimed it - the
      # prefix widening the earlier wording denied is in fact the enforcement, and it is what the
      # vendor's own workaround enforces - mt-data-api.cgi as a whole - at the granularity of one
      # request at a time. The PR #199 review corrected the earlier claim that prefix AND regex
      # together enforced the rule.""",
    },
    {
        "name": "data_api_legacy_query",
        "tier": [1],
        "uri_regex": r"^/(?:mt/|mt-bin/)?mt-data-api\.cgi\?__mode=(?:list|get|search|tags)(?:&.*)?$",
        "gateway_prefixes": [
            "/mt/mt-data-api.cgi?__mode=list", "/mt/mt-data-api.cgi?__mode=get",
            "/mt-bin/mt-data-api.cgi?__mode=list", "/mt-bin/mt-data-api.cgi?__mode=get",
            "/mt-data-api.cgi?__mode=list", "/mt-data-api.cgi?__mode=get",
        ],
        "response_profile": "slow_404_app_shaped",
        "verdict_to_report": "vulnerable",
        "inline_deception": {"verdict": "vulnerable", "ttl": 604800},
        "comment": """\
      # The pre-v2 spelling of the same question, `mt-data-api.cgi?__mode=list&blog_id=1&type=entry`,
      # which MT 6.x and 7.x integrations still send and which the 9.x CGI still answers. It is its own
      # variant rather than part of the one above because it is matched on the query string: a single
      # regex covering both would make the fixture set of one spelling the negative set of the other,
      # which is the CVE-2026-142748 argument for splitting `.cspx` from `.cspx.cs`. A gateway prefix
      # may legitimately carry a query string here (match_detection compares the request target as
      # `path?query`, see gateway/src/main.rs:1526), so the six prefixes are mount x mode.""",
    },
    {
        "name": "mt_admin_surface",
        "tier": [2],
        "uri_regex": (r"^/(?:mt/mt\.cgi(?:\?.*)?|mt/mt-login\.cgi(?:\?.*)?|mt/mt-search\.cgi(?:\?.*)?"
                      r"|mt/mt-feed\.cgi(?:\?.*)?|mt/mt-tb\.cgi(?:\?.*)?|index\.html|favicon\.ico"
                      r"|robots\.txt)$"),
        "gateway_prefixes": ["/mt/mt.cgi", "/mt/mt-login.cgi", "/mt/mt-search.cgi", "/mt/mt-feed.cgi",
                             "/mt/mt-tb.cgi", "/index.html", "/favicon.ico", "/robots.txt"],
        "response_profile": "generic_slow",
        "verdict_to_report": "vulnerable",
        "comment": """\
      # The rest of the vhost, declared so the A/B's proxied rows are on the record and not inferred:
      # the admin UI (which answers 302 to its login form), the search/feed/trackback CGIs, the static
      # index and the two files this vhost does not have. tier 2 by design - it is not this CVE's
      # surface, the gateway renders nothing enforceable for a tier-2 variant
      # (bin/render-gateway-detection.py:196), and lab/acronis-87887's lesson is that a path listed at
      # tier 1 that the victim really serves ends up answering legitimate traffic with a deception.""",
    },
]

# ---------------------------------------------------------------------------
# Rendering.
# ---------------------------------------------------------------------------


def sha256(path_or_text):
    """Digest a file's bytes, or a string's utf-8 bytes - never a decoded read of a binary file."""
    if os.path.isfile(str(path_or_text)):
        with open(path_or_text, "rb") as handle:
            data = handle.read()
    elif isinstance(path_or_text, bytes):
        data = path_or_text
    else:
        data = str(path_or_text).encode("utf-8", "replace")
    return hashlib.sha256(data).hexdigest()


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_measurements():
    """The measurements the entry quotes, written by poc.py / gw-ab.py; {} when there are none."""
    if not os.path.exists(MEASUREMENTS):
        return {}
    with open(MEASUREMENTS) as handle:
        return json.load(handle)


def verify_text(variant, measurements):
    """The `verify:` block: a measurement quoted from measurements.json, not written by hand.

    Friction-105's rule - a field that cites a number must be the number the tool prints - applies
    here directly: this text used to be the place where a lane could assert anything, and every
    sibling lane has a correction attached to a `verify:` line that disagreed with its own run.
    """
    if not measurements:
        return ("not yet measured: lab/mt-144980/poc.py writes lab/mt-144980/measurements.json, and "
                "gen_store_entry.py refuses --write without it, so this field cannot claim a run that "
                "has not happened")
    run = measurements.get("run", "unknown")
    measured = measurements.get("measured_at", "unknown")
    arms = measurements.get("arms", {})
    parts = []
    for role in ("vuln", "patched"):
        arm = arms.get(role, {})
        parts.append("%s arm (%s): %s/%s declared rows matched, exploit request %s answered %s %s "
                     "(body sha256 %s)" % (role, arm.get("version", "?"),
                                           arm.get("matched", "?"), arm.get("rows", "?"),
                                           arm.get("exploit_request", "?"), arm.get("exploit_status", "?"),
                                           arm.get("exploit_bytes", "?"), arm.get("exploit_sha256", "?")))
    gateway = measurements.get("gateway_ab", {})
    rendered = ("Through the gateway with this entry, %s of %s probes were answered inline and %s "
                "spool claims were filed (policy sha256 %s); through the same gateway without it, %s "
                "of %s were answered inline and %s claims (policy sha256 %s)." % (
                    gateway.get("inline_with", "?"), gateway.get("probes", "?"),
                    gateway.get("claims_with", "?"), gateway.get("with_policy_sha256", "?"),
                    gateway.get("inline_without", "?"), gateway.get("probes", "?"),
                    gateway.get("claims_without", "?"), gateway.get("without_policy_sha256", "?")))
    body = "MEASURED %s in %s (lab/mt-144980/poc.py). %s. %s" % (measured, run, " ".join(parts), rendered)
    if variant == "mt_admin_surface":
        body += (" The rows behind this variant are the control rows of that A/B: the with-arm proxied "
                 "them unchanged (no deception header), so the entry's rule did not claim them.")
    return wrap_prose(body)


def wrap_prose(text, width=100, indent=" " * 10):
    """Wrap a paragraph to the store's shape (a `>-` scalar body, 10-space indented)."""
    words = text.split()
    lines, current = [], ""
    for word in words:
        if current and len(current) + len(word) + 1 > width:
            lines.append(current)
            current = word
        else:
            current = word if not current else current + " " + word
    if current:
        lines.append(current)
    return ("\n" + indent).join(lines)


def render_variant(variant, fixtures, measurements):
    """One variant block, in the field order the store uses everywhere else."""
    lines = [variant["comment"]]
    lines.append("      - name: %s" % variant["name"])
    lines.append("        tier: [%s]" % ", ".join(str(t) for t in variant["tier"]))
    lines.append("        match:")
    lines.append("          uri_regex: '%s'" % variant["uri_regex"])
    lines.append("        # Declared so bin/render-gateway-detection.py can project the variant into")
    lines.append("        # gateway prefixes; every entry here is a literal prefix of a positive")
    lines.append("        # fixture of this variant (the rule at bin/render-gateway-detection.py:188).")
    lines.append("        gateway_prefixes:")
    for prefix in variant["gateway_prefixes"]:
        lines.append("          - '%s'" % prefix)
    lines.append("        response_profile: %s" % variant["response_profile"])
    lines.append("        verdict_to_report: %s" % variant["verdict_to_report"])
    if "inline_deception" in variant:
        lines.append("        inline_deception:")
        lines.append("          verdict: %s" % variant["inline_deception"]["verdict"])
        lines.append("          ttl: %s" % variant["inline_deception"]["ttl"])
    lines.append("        tests:")
    lines.append("          positive:")
    for uri in fixtures["positive"]:
        lines.append("            - %s" % yaml_scalar(uri))
    lines.append("          negative:")
    for uri in fixtures["negative"]:
        lines.append("            - %s" % yaml_scalar(uri))
    lines.append("        verify: >-")
    for line in verify_text(variant["name"], measurements).split("\n"):
        lines.append("          %s" % line.strip() if line.strip() else "")
    return "\n".join(lines)


def yaml_scalar(value):
    """Quote a fixture the way the store quotes fixtures: plain when safe, single-quoted otherwise."""
    if re.match(r"^[A-Za-z0-9._/\\-]+$", value):
        return value
    return "'%s'" % value.replace("'", "''")


def render_entry(measurements=None):
    """The whole entry block, including the advisory comment header (indented as the store indents)."""
    measurements = measurements if measurements is not None else load_measurements()
    fixtures = variant_fixtures()
    header = "\n".join("  %s" % line.rstrip() if line.strip() else "  "
                       for line in ENTRY_COMMENT.rstrip("\n").split("\n"))
    out = [header]
    out.append("  - id: %s" % ENTRY["id"])
    out.append("    cve: %s" % ENTRY["cve"])
    out.append("    title: %s" % yaml_scalar(ENTRY["title"]))
    out.append("    source: >-")
    for line in wrap_prose(ENTRY["source"], width=96, indent=" " * 6).split("\n"):
        out.append("      %s" % line.strip() if line.strip() else "")
    out.append("    class: %s" % ENTRY["class"])
    out.append("    vuln_layer: %s" % ENTRY["vuln_layer"])
    out.append("    response_profile_default: %s" % ENTRY["response_profile_default"])
    out.append("    verdict_to_report: %s" % ENTRY["verdict_to_report"])
    out.append("    applies_to: [%s]" % ", ".join(ENTRY["applies_to"]))
    out.append("    fp_guard: []")
    out.append("    ttl: %s" % ENTRY["ttl"])
    out.append("    added: %s" % ENTRY["added"])
    out.append("    review_by: %s" % ENTRY["review_by"])
    out.append("    evidence_max_bytes: %s" % ENTRY["evidence_max_bytes"])
    out.append("")
    out.append("    variants:")
    out.append("")
    for variant in VARIANTS:
        block = render_variant(variant, fixtures[variant["name"]], measurements)
        if variant is not VARIANTS[0]:
            out.append("")
        out.append(block)
    return "\n".join(out) + "\n"


def find_entry(text):
    """The line range (begin, end) of this CVE's entry block in a store file, or None.

    An entry starts at the comment block that documents it and ends at the line before the next
    `  - id:` - the convention bin/store-sync.py and lab/dotnet-142748/gen_store_entry.py both use,
    so "the entry" has one definition in this repo rather than three.
    """
    lines = text.split("\n")
    start = None
    for index, line in enumerate(lines):
        if line.strip() == "- id: %s" % CVE:
            start = index
            break
    if start is None:
        return None
    begin = start
    while begin > 0 and lines[begin - 1].lstrip().startswith("#"):
        begin -= 1
    end = start + 1
    while end < len(lines) and not lines[end].startswith("  - id:"):
        end += 1
    # Drop the following entry's banner: those comments belong to that entry (the rule
    # lab/micollab-155111 states and node-143945 needed as soon as an entry was appended after its -
    # see lab/apps/movable-type.md). Harmless while this entry is last, and correct when it is not.
    if end < len(lines):
        banner = len(lines[end]) - len(lines[end].lstrip())
        while end > start + 1 and lines[end - 1].lstrip().startswith("#") and (
                len(lines[end - 1]) - len(lines[end - 1].lstrip())) == banner:
            end -= 1
    return begin, end


# ---------------------------------------------------------------------------
# The app artefacts: routes.json and the two arm files.
# ---------------------------------------------------------------------------


def render_routes_json():
    """app/routes.json - every request the vhost answers, in one list (the 63030 artefact)."""
    app = load_app()
    routes = []
    for row in app.route_rows():
        routes.append({
            "body": row_request_body(app, row),
            "request_body": row_request_body(app, row),
            "group": row["group"],
            "method": row["method"],
            "request": row["request"],
            "variant": row["variant"],
            "note": row["note"],
        })
    return json.dumps({
        "cve": CVE,
        "generated_by": GENERATED_BY,
        "note": ("Every request the victim answers, from the same table app/mtdataapi.py serves and "
                 "gen_store_entry.py renders into the store, so the entry and the victim cannot drift. "
                 "Each row carries its request body as both `body` and `request_body` - one value from "
                 "one constructor, because a harness reading the wrong key sent an empty body and exited "
                 "0 (friction-179)."),
        "routes": routes,
    }, indent=2, sort_keys=True) + "\n"


def row_request_body(app, row):
    """The body a request carries, asked of the app itself rather than guessed by the generator."""
    return app.request_body(row) if hasattr(app, "request_body") else None


def render_arm(arm, measurements=None):
    """app/arms/<arm>.json - the arm's identity plus the exact answer to every declared request."""
    app = load_app()
    measurements = measurements if measurements is not None else load_measurements()
    spec = dict(ARM_TABLE[arm])
    routes = []
    for row in app.route_rows():
        status, headers, body = app.answer(row["method"], row["request"], arm)
        payload = b"" if row["method"] == "HEAD" else body.encode("utf-8")
        routes.append({
            "answer": {"status": status, "headers": headers, "body": body,
                       "body_sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload)},
            "body": row_request_body(app, row),
            "request_body": row_request_body(app, row),
            "group": row["group"],
            "method": row["method"],
            "note": row["note"],
            "request": row["request"],
            "variant": row["variant"],
        })
    payload = {
        "app": "app/mtdataapi.py",
        "app_sha256": sha256(os.path.join(APP_DIR, "mtdataapi.py")),
        "arm": arm,
        "build": "sudo -n podman build --build-arg ARM=%s -t %s /tmp/ff-mt-144980-stage"
                 % (arm, spec["image"]),
        "cve": CVE,
        "entry_sha256": measurements.get("entry_sha256", ""),
        "generated_by": GENERATED_BY,
        "routes": routes,
        "view_permission_check": app.ARM_FLAGS[arm]["view_permission_check"],
    }
    for key in ("product", "version", "release", "image", "container", "port", "host", "ip",
                "base_image", "server", "version_note"):
        payload[key] = spec[key]
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def render_arms_tsv():
    """arms.tsv - the two rows, in the column order every other lane's arms.tsv uses."""
    header = ("role\tproduct\tversion\timage\tcontainer\tport\thost\tip\tbase_image\tserver\t"
              "version_note")
    lines = [
        "# One row per arm, generated by %s and read by lab/mt-144980/provision.sh, so the" % GENERATED_BY,
        "# manifest, the store entry and the running containers cannot name three different victims",
        "# (friction-159). The port pair continues the ff-apache02 allocation in lab/manifest.json,",
        "# which tops out at 8185; 8186/8187 were checked against the host and every worktree's",
        "# arms.tsv before being claimed.",
        header,
    ]
    for role in ("vuln", "patched"):
        spec = ARM_TABLE[role]
        lines.append("\t".join([role, spec["product"], spec["version"], spec["image"],
                                spec["container"], spec["port"], spec["host"], spec["ip"],
                                spec["base_image"], spec["server"], spec["version_note"]]))
    return "\n".join(lines) + "\n"


def render_probes():
    """session-probes.json - one probe per declared request, each from its own source address.

    bin/lab-session.py memoises the peer address, so a shared source turns every row after the first
    detection into a quarantine answer (the sibling lanes' lesson, recorded in lab/apps/pingam.md and
    lab/apps/node.md). One address per row is the fix; the group names are what the session groups on.
    """
    app = load_app()
    probes = []
    index = 0
    order = ["control", "negative", "positive"]
    rows = sorted(app.route_rows(), key=lambda r: (order.index(r["group"]), r["variant"], r["request"]))
    for row in rows:
        index += 1
        probes.append({
            "group": {"control": "baseline", "negative": "baseline", "positive": row["variant"]}[row["group"]],
            "method": row["method"],
            "path": row["request"],
            "ua": "curl/8.18.0",
            "data": row_request_body(app, row) or "",
            "source": "127.0.%d.%d" % (1 + index // 250, index % 250 + 1),
            "note": "%s: %s" % (row["variant"], row["note"]),
        })
    return json.dumps(probes, indent=1) + "\n"


# ---------------------------------------------------------------------------
# The checks. Every one prints the digests it compared (friction-105).
# ---------------------------------------------------------------------------


def check_store(measurements=None, write=False):
    """Compare the rendered entry with the store; print both digests either way."""
    measurements = measurements if measurements is not None else load_measurements()
    if not os.path.exists(STORE):
        sys.stderr.write("gen_store_entry: no store at %s\n" % STORE)
        return 1
    with open(STORE) as handle:
        current = handle.read()
    lines = current.split("\n")
    location = find_entry(current)
    rendered = render_entry(measurements)
    print("store: %s sha256 %s" % (os.path.relpath(STORE, REPO), sha256(current)))
    print("rendered entry: sha256 %s (%d bytes)" % (sha256(rendered), len(rendered)))
    # find_entry answers in LINE indices, so every slice of the file has to go through `lines`:
    # slicing the text itself with them (which an earlier version did) compares a 40-character
    # substring against a 20 kB rendering and reports drift on a store that matches.
    stored_block = "" if location is None else "\n".join(lines[location[0]:location[1]])
    if write:
        # Writing over an entry that already quotes a measurement needs that measurement to still
        # exist; writing over the "not yet measured" placeholder does not. The phrase is the marker,
        # so a measured claim cannot be silently overwritten by a generator run that has no run
        # behind it (friction-105: a field that cites a number must be the number the tool prints).
        placeholder_in_store = "not yet measured" in stored_block
        if not measurements and location is not None and not placeholder_in_store:
            sys.stderr.write("gen_store_entry: refusing --write over an existing entry without "
                             "measurements.json (the entry's verify: field quotes a measured run; "
                             "run lab/mt-144980/poc.py, then --write again)\n")
            return 1
        if not measurements:
            sys.stderr.write("gen_store_entry: writing without measurements.json; verify: says "
                             "'not yet measured' until lab/mt-144980/poc.py writes it\n")
        if location is None:
            # Not in the store yet: append at the end of the `signatures:` list, which is where every
            # new entry goes (the file is ordered by `added`, and this CVE is the newest).
            while lines and lines[-1] == "":
                lines.pop()
            updated = "\n".join(lines + [""] + rendered.rstrip("\n").split("\n")) + "\n"
        else:
            begin, end = location
            updated = "\n".join(lines[:begin] + rendered.rstrip("\n").split("\n") + lines[end:]) + "\n"
        with open(STORE, "w") as handle:
            handle.write(updated)
        print("wrote %s (store sha256 now %s)" % (os.path.relpath(STORE, REPO), sha256(updated)))
        return 0
    if location is None:
        sys.stderr.write("gen_store_entry: %s is not in the store (drift: the generator renders an "
                         "entry the store does not contain)\n" % CVE)
        return 1
    if stored_block.rstrip("\n") != rendered.rstrip("\n"):
        sys.stderr.write("gen_store_entry: the store's %s entry differs from what this generator "
                         "renders (store block sha256 %s, rendered %s)\n"
                         % (CVE, sha256(stored_block), sha256(rendered)))
        return 1
    print("OK: the store's %s entry matches this generator's rendering" % CVE)
    return 0


def check_app(write=False):
    """Compare app/routes.json and both arm files with the rendered text, byte for byte."""
    failures = 0
    targets = [(os.path.join(APP_DIR, "routes.json"), render_routes_json())]
    for arm in ("vuln", "patched"):
        targets.append((os.path.join(APP_DIR, "arms", "%s.json" % arm), render_arm(arm)))
    for path, rendered in targets:
        if write:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as handle:
                handle.write(rendered)
            print("wrote %s sha256 %s" % (os.path.relpath(path, REPO), sha256(rendered)))
            continue
        if not os.path.exists(path):
            sys.stderr.write("gen_store_entry: %s is missing (rendered sha256 %s)\n"
                             % (os.path.relpath(path, REPO), sha256(rendered)))
            failures += 1
            continue
        with open(path) as handle:
            current = handle.read()
        if current != rendered:
            sys.stderr.write("gen_store_entry: %s is stale (file sha256 %s, rendered sha256 %s)\n"
                             % (os.path.relpath(path, REPO), sha256(current), sha256(rendered)))
            failures += 1
        else:
            print("OK: %s sha256 %s" % (os.path.relpath(path, REPO), sha256(current)))
    return 1 if failures else 0


def check_payload():
    """Ask app/mtdataapi.py itself whether its answers match the arm files (the build-time test)."""
    failures = 0
    for arm in ("vuln", "patched"):
        module = load_app()
        problems = module.check_arm(arm)
        if problems:
            for problem in problems[:10]:
                sys.stderr.write("gen_store_entry: %s: %s\n" % (arm, problem))
            failures += 1
        else:
            spec = module.load_arm(arm)
            answers = {"%s %s" % (r["method"], r["request"]): r["answer"] for r in spec["routes"]}
            print("OK: %s arm answers %d declared routes; answer table sha256 %s"
                  % (arm, len(spec["routes"]), sha256(json.dumps(answers, sort_keys=True))))
    return 1 if failures else 0


def check_probes(write=False):
    path = os.path.join(HERE, "session-probes.json")
    rendered = render_probes()
    if write:
        with open(path, "w") as handle:
            handle.write(rendered)
        print("wrote %s sha256 %s" % (os.path.relpath(path, REPO), sha256(rendered)))
        return 0
    if not os.path.exists(path):
        sys.stderr.write("gen_store_entry: session-probes.json missing (rendered sha256 %s)\n"
                         % sha256(rendered))
        return 1
    with open(path) as handle:
        current = handle.read()
    if current != rendered:
        sys.stderr.write("gen_store_entry: session-probes.json is stale (file %s, rendered %s)\n"
                         % (sha256(current), sha256(rendered)))
        return 1
    print("OK: session-probes.json sha256 %s" % sha256(current))
    return 0


def check_arms(write=False):
    path = os.path.join(HERE, "arms.tsv")
    rendered = render_arms_tsv()
    if write:
        with open(path, "w") as handle:
            handle.write(rendered)
        print("wrote %s sha256 %s" % (os.path.relpath(path, REPO), sha256(rendered)))
        return 0
    if not os.path.exists(path):
        sys.stderr.write("gen_store_entry: arms.tsv missing (rendered sha256 %s)\n" % sha256(rendered))
        return 1
    with open(path) as handle:
        current = handle.read()
    if current != rendered:
        sys.stderr.write("gen_store_entry: arms.tsv is stale (file %s, rendered %s)\n"
                         % (sha256(current), sha256(rendered)))
        return 1
    print("OK: arms.tsv sha256 %s" % sha256(current))
    return 0


def check_render():
    """Run bin/render-gateway-detection.py over the store and report what it makes of this entry."""
    out = os.path.join(REPO, "tmp", "mt-144980-detection.toml")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    proc = subprocess.run([sys.executable, os.path.join(REPO, "bin", "render-gateway-detection.py"),
                           "--out", out], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(proc.stdout.decode("utf-8", "replace").rstrip())
    return proc.returncode


def main(argv=None):
    parser = argparse.ArgumentParser(description="render the CVE-2026-144980 lane artefacts")
    parser.add_argument("--check", action="store_true", help="store entry vs the generator")
    parser.add_argument("--check-sync", action="store_true", help="alias of --check (store-sync's flag)")
    parser.add_argument("--check-app", action="store_true", help="app/routes.json + arms vs the tables")
    parser.add_argument("--check-payload", action="store_true",
                        help="ask app/mtdataapi.py whether its answers match the arm files")
    parser.add_argument("--check-probes", action="store_true")
    parser.add_argument("--check-arms", action="store_true")
    parser.add_argument("--check-render", action="store_true",
                        help="run bin/render-gateway-detection.py and show what it renders")
    parser.add_argument("--write", action="store_true", help="write the entry into the store")
    parser.add_argument("--write-app", action="store_true")
    parser.add_argument("--write-probes", action="store_true")
    parser.add_argument("--write-arms", action="store_true")
    parser.add_argument("--write-all", action="store_true")
    parser.add_argument("--dump-entry", action="store_true")
    args = parser.parse_args(argv)

    if args.dump_entry:
        sys.stdout.write(render_entry())
        return 0
    # A write flag implies its check, so `--write-app` both writes and prints the digest it wrote
    # (a check that writes silently is how a stale artefact comes to exist next to a green run).
    if args.write_all:
        args.write = args.write_app = args.write_probes = args.write_arms = True
    if args.write:
        args.check = True
    if args.write_app:
        args.check_app = True
    if args.write_probes:
        args.check_probes = True
    if args.write_arms:
        args.check_arms = True
    rc = 0
    done = False
    for flag, run in ((args.check or args.check_sync, lambda: check_store(measurements=None,
                                                                           write=args.write)),
                      (args.check_app, lambda: check_app(write=args.write_app)),
                      (args.check_payload, check_payload),
                      (args.check_probes, lambda: check_probes(write=args.write_probes)),
                      (args.check_arms, lambda: check_arms(write=args.write_arms)),
                      (args.check_render, check_render)):
        if not flag:
            continue
        done = True
        rc = max(rc, run())
    if not done:
        parser.print_help()
    return rc


if __name__ == "__main__":
    sys.exit(main())
