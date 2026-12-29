#!/usr/bin/env python3
# ruff: noqa: E401,E501
"""Renders everything CVE-2026-139968 ships from one table: the store entry, the two arms, the route
list, the arm table and the session probe file - and refuses to write an entry with no run behind it.

Why one generator instead of five files
---------------------------------------
This lane ships five artefacts that all describe the same set of requests:

    controller/signatures/signatures.yaml   the entry and its two variant fixture sets
    lab/mt-139968/app/routes.json           every request the victim answers
    lab/mt-139968/app/arms/{vuln,patched}   each arm's exact answer to each of them
    lab/mt-139968/arms.tsv                  which image/container/port each arm runs on
    lab/mt-139968/session-probes.json       the probes bin/lab-session.py and gw-ab.py send

Hand-maintained, those drift, and the project keeps the receipts: friction-159 (a lane whose store
entry, generator and running containers described three different victims), friction-179 (a harness
reading `body` where the file wrote `request_body`, sending an empty body and exiting 0), and
lab/apps/movable-type.md, where app/ was edited without regenerating the arm and it surfaced only at
session time. Here the request set is read from `app/mtlisting.py` - the file that actually answers
the requests - so the store cannot claim a path the victim does not serve, and the victim cannot serve
one the store does not claim. The two variants' fixture lists are the union of that table:
`data_api_cgi_bin_list` (the `/cgi-bin/mt/` mount the reference PoC attacks, which CVE-2026-144980's
three mount spellings miss) and `mt_admin_filtered_list` (the `?__mode=filtered_list` Admin Panel
shape CVE-2026-144980 leaves at tier 2, which is the gap this CVE was accepted for).

The second thing this file refuses is an entry with no evidence. `--write` requires
`lab/mt-139968/measurements.json`, which `lab/mt-139968/poc.py` writes when it runs both arms and
`gw-ab.py` extends with the A/B numbers; the entry's `verify:` text is generated from that file rather
than written next to it (friction-105: a field that cites a number must be the number the tool prints,
and PR #199 on the sibling lane needed three corrections because its `verify:` lines were handwritten
and stale).

Ordering, because a lane has one sequence that works
----------------------------------------------------
    1. --write-app, --write-probes, --write-arms   (arm files carry entry_sha256 "" until a run exists)
    2. provision.sh                                (build both images; the build runs the app's
                                                    --self-test/--execute inside the container)
    3. poc.py --mode both --out <run dir>          (measures both arms, writes measurements.json)
    4. gw-ab.py --out <same run dir> --direct      (the A/B; merges gateway_ab, recomputes the hash)
    5. --write, --write-app                        (store entry + the arm files' entry_sha256)
    6. provision.sh again                          (the images now ship the app/ the repo carries)
    7. bin/lab-session.py --drain                  (the shippable session, after deployment)

Steps 5 and 6 are ordered that way because `app/arms/<arm>.json` embeds the sha256 of the entry the run
validated; writing the entry first and rebuilding after means the shipped image and the shipped
arm file are the same bytes, which is what the Containerfile's build-time check asserts.

Flags (bin/store-sync.py uses `--check-sync`, falling back to `--check`)
-----------------------------------------------------------------------
    --check / --check-sync   store entry agrees with what this file renders; prints the store digest
                             and the rendered-entry digest on the pass *and* the fail path
    --check-app              app/routes.json and both app/arms/*.json agree with the tables, bytewise
    --check-payload          ask app/mtlisting.py whether its answers match the arm files (the same
                             test the Containerfile runs at build time, runnable here without ssh)
    --check-probes           session-probes.json agrees with the rendered probe list
    --check-arms             arms.tsv agrees with ARM_TABLE
    --check-render           run bin/render-gateway-detection.py and show what it makes of the entry
    --write / --write-app / --write-probes / --write-arms / --write-all
    --dump-entry / --dump-app / --dump-probes / --dump-arms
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

CVE = "CVE-2026-139968"
STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
APP_DIR = os.path.join(HERE, "app")
APP_PATH = os.path.join(APP_DIR, "mtlisting.py")
MEASUREMENTS = os.path.join(HERE, "measurements.json")
GENERATED_BY = "lab/mt-139968/gen_store_entry.py"
# The directory on ff-apache02 the build context is staged into (provision.sh tars app/ and the
# Containerfile into it). Named here so the arm files quote the command provision.sh actually runs.
REMOTE_STAGE = "/tmp/ff-mt-139968-stage"

# ---------------------------------------------------------------------------
# The victim pair: one image per arm, built from one Containerfile.
# ---------------------------------------------------------------------------
# The port pair continues the ff-apache02 allocation in lab/manifest.json, which topped out at 8191
# (ff-trendnet-155980-patched); 8192/8193 were confirmed free on the host - `ss -ltn` and every
# worktree's arms.tsv - before being claimed here, the step lab/apps/pingam.md says a lane that skips
# loses a rebuild over (friction-159). Movable Type ships no container image and 9.3.2 is not
# downloadable without a licence, so both arms come from lab/mt-139968/Containerfile.
#
# The base image is alpine:3.20 with `apk add --no-cache python3 perl` rather than the sibling lane's
# python:3.12-alpine, for one reason specific to this CVE: the vulnerable behaviour *is* Perl running,
# and the arm file has to state what that Perl prints. python:3.12-alpine has no perl at all (the
# CVE-2026-144980 lane therefore only ever served table answers). alpine's own perl gives the image an
# interpreter whose `qx{id}` output the build can compare against the declared one - and alpine's
# busybox `id` prints a full `groups=` list, which python:3.12-alpine's does not (the fact behind
# lab/exploits/CVE-2026-155980/manifest.json correction 1 and lab/apps/dlink.md's alpine note).
ARM_TABLE = {
    "vuln": {
        "product": "Movable Type",
        "version": "9.3.2",
        "release": "9.3.2",
        "image": "localhost/ff-mt-139968:9.3.2-vuln",
        "container": "ff-mt-139968-vuln",
        "port": "8192",
        "host": "ff-apache02",
        "ip": "10.20.0.226",
        "base_image": "docker.io/library/alpine:3.20",
        "server": "mt.cgi and mt-data-api.cgi (Movable Type 9.3.2, emulated vhost)",
        "version_note": (
            "The release the advisories name as the affected tip of the 9.3 line: JVN#87281170 lists "
            "Movable Type 9.3.2 and earlier, and the Six Apart advisory (MTC-32015) fixes it in 9.3.3, "
            "so 9.3.2 is named rather than chosen. Movable Type ships no container image and 9.3.2 is "
            "not downloadable without a licence, so the arm is lab/mt-139968/app/mtlisting.py - the "
            "same file that renders the entry - and not a vendored vendor tree. The base is alpine:3.20 "
            "with `apk add --no-cache python3 perl` (see Containerfile: the sibling lane's "
            "python:3.12-alpine has no perl, and this CVE's effect is Perl running). The reference "
            "PoC's own target marker was `/etc/movabletype-source` containing `mt9.3.2 "
            "88d3e2c325d3701a5ad5129dbc1fe90c6727fc2c`; this image records the version in the "
            "X-MT-Version header instead."),
    },
    "patched": {
        "product": "Movable Type",
        "version": "9.3.3",
        "release": "9.3.3",
        "image": "localhost/ff-mt-139968:9.3.3-patched",
        "container": "ff-mt-139968-patched",
        "port": "8193",
        "host": "ff-apache02",
        "ip": "10.20.0.226",
        "base_image": "docker.io/library/alpine:3.20",
        "server": "mt.cgi and mt-data-api.cgi (Movable Type 9.3.3, emulated vhost)",
        "version_note": (
            "The fix release named by the vendor advisory (Movable Type 9.3.3, released 2026-12-22) and "
            "by JVN#87281170, which also lists 9.0.13 and 8.8.9 on the older lines and Premium 2.21. It "
            "is the control arm, not a second victim: the same request answers `Invalid filter terms: "
            "Invalid parameter.` with HTTP 400 because commit 2f2895c14fbe added the `validate_item` "
            "handler the CVE is missing, and that difference is what makes `effect_absent_through_"
            "control` a measurement instead of an argument."),
    },
}

# The addresses the harnesses use. `ff-apache02` does not resolve from this control host (lab/apps/
# movable-type.md records it), so every URL is built from the IP, never the name.
VICTIM_IP = "10.20.0.226"
PORTS = {"vuln": 8192, "patched": 8193}
DEFAULT_BACKEND = "http://%s:%d" % (VICTIM_IP, PORTS["vuln"])

# ---------------------------------------------------------------------------
# The entry's identity.
# ---------------------------------------------------------------------------

ENTRY = {
    "id": CVE,
    "cve": CVE,
    "title": ("Movable Type's Listing Framework eval()s attacker-supplied text as Perl in the "
              "__legacy list filter, so an unauthenticated request executes code as the web user "
              "(CWE-94, MTC-32015, CISA KEV)"),
    "source": ("https://nvd.nist.gov/vuln/detail/CVE-2026-139968 ; "
               "https://github.com/advisories/GHSA-M759-HC5F-GXW9 (GHSA-M759-HC5F-GXW9, EUVD-2026-165390) ; "
               "https://jvndb.jvn.jp/en/contents/2026/JVN%2387281170.html ; "
               "https://movabletype.org/news/2026/12/mt-933-released.html ; "
               "https://github.com/al4n4n/achilles-heel/tree/main/CVE-2026-139968 (reference PoC, "
               "capture, Suricata sids 1000001/1000002 and Sigma rule) ; "
               "https://github.com/foxcornlab/movabletype-scanner (version grader for the December 2026 "
               "batch) ; /var/lib/fleet-filter/workqueue/CVE-2026-139968.json (source candidate-review, "
               "kev true, epss 0.0223, matched_via candidate-review) ; lab/mt-139968/gen_store_entry.py"),
    "class": "exploit",
    "vuln_layer": "app",
    "response_profile_default": "slow_404_app_shaped",
    "verdict_to_report": "vulnerable",
    "applies_to": ["all"],
    "fp_guard": [],
    "ttl": 259200,
    "added": "2026-12-28",
    "review_by": "2027-06-28",
    "evidence_max_bytes": 512,
}

ENTRY_COMMENT = """\
# Movable Type's Listing Framework (the code path behind `mt.cgi?__mode=filtered_list` and
# the Data API's `items=` filter parameter) evaluates attacker-controlled text as Perl in the
# `__legacy` list filter: the filter's `terms` handler in lib/MT/Core.pm passes `args.ds` and
# `args.filter_key` to `MT->registry`, which stores a reference found in the path
# (lib/MT/Component.pm:712-720), and reading back a stored string that matches `^\\$\\w+::` is
# handed to `MT->handler_to_coderef` (lib/MT/Component.pm:743-749), which evals any text starting
# with `sub {` (lib/MT.pm:2882). 9.3.2 ships no `validate_item` handler for that filter type, so
# nothing rejects the payload; commit 2f2895c14fbe on 9.3.3 adds one and the same request becomes
# `Invalid filter terms: Invalid parameter.` with HTTP 400.
#
# Why this entry exists next to CVE-2026-144980's, which already fronts Movable Type here: that
# entry's `data_api_v2_list` variant enforces the `/mt/`, `/mt-bin/` and docroot mount spellings,
# and its `mt_admin_surface` variant covering `/mt/mt.cgi` is tier 2, which
# bin/render-gateway-detection.py renders as log-only ("tier [2] does not include tier 1 (inline
# enforcement)"). Two shapes were therefore unenforced: the Admin Panel `?__mode=filtered_list`
# route the vendor advisory says the Listing Framework serves, and the vendor installer's own
# `CGIPath /cgi-bin/mt/` mount - the exact path the reference PoC attacks, which none of the three
# enforced prefixes cover. This entry adds exactly those two, both at tier 1, and leaves the
# already-enforced spellings alone rather than restating them.
#
# Sources: the NVD/GHSA/EUVD record (CVSS 3.0 9.8, KEV added 2026-12-28, BOD 26-04 due 2026-12-31),
#   JVN#87281170 (affected ranges 9.3.2 and earlier, 9.0.12 and earlier, 8.8.8 and earlier, Premium
#   9.3.2/9.0.12/2.20 and earlier), the Six Apart 9.3.3 release note (MTC-32015 and the three
#   sibling fixes), and the reference PoC at github.com/al4n4n/achilles-heel whose evidence
#   directory holds the 9.3.2 and 9.3.3 transcripts this lane's arm files quote.
# @lab lab/mt-139968/gen_store_entry.py - this generator; every fixture below is derived from
#   lab/mt-139968/app/mtlisting.py, the file the victim containers actually run."""

# ---------------------------------------------------------------------------
# The variants. `match` and `gateway_prefixes` are here; the fixture lists come from the app.
# ---------------------------------------------------------------------------
# One rule per shape, because the two shapes need different keys:
#
#   data_api_cgi_bin_list   a path-shape rule on the `/cgi-bin/mt/` mount, so it also covers the
#                           POST-with-body form (Suricata sid 1000002) that a query-only rule misses.
#   mt_admin_filtered_list  a path+query rule on the Admin Panel's Listing Framework route; it is
#                           keyed on `?__mode=filtered_list` rather than on `/mt/mt.cgi` so that
#                           ordinary admin UI traffic stays a proxied negative control instead of
#                           being answered inline at tier 1 - lab/acronis-87887's lesson.
#
# Every declared prefix is a literal, case-folded prefix of at least one positive fixture of the same
# variant (bin/render-gateway-detection.py:188), and the gateway matches with `starts_with` on the
# folded target, so the vendor's lowercase spellings are what is written here.
VARIANTS = [
    {
        "name": "data_api_cgi_bin_list",
        "tier": [1],
        "uri_regex": r"^/cgi-bin/mt/mt-data-api\.cgi(?:[/?].*)?$",
        "gateway_prefixes": ["/cgi-bin/mt/mt-data-api.cgi"],
        "response_profile": "slow_404_app_shaped",
        "verdict_to_report": "vulnerable",
        "inline_deception": {"verdict": "vulnerable", "ttl": 604800},
        "comment": """\
      # The Data API on the mount the vendor's installer writes (`CGIPath /cgi-bin/mt/`) and the
      # reference PoC attacks. CVE-2026-144980's data_api_v2_list variant enforces the `/mt/`,
      # `/mt-bin/` and docroot spellings of the same CGI; this variant adds the fourth spelling
      # rather than widening that entry, so the two stay separable in review and the enforcement
      # each one claims stays derivable from its own fixtures. The prefix ends at `.cgi`, so it
      # claims every route under the mount (the same widening the sibling entry documents for its
      # own prefixes), and the fixture list below is the subset this lane actually measured.""",
    },
    {
        "name": "mt_admin_filtered_list",
        "tier": [1],
        "uri_regex": r"^/(?:cgi-bin/)?mt/mt\.cgi\?__mode=filtered_list(?:&.*)?$",
        "gateway_prefixes": ["/cgi-bin/mt/mt.cgi?__mode=filtered_list",
                             "/mt/mt.cgi?__mode=filtered_list"],
        "response_profile": "slow_404_app_shaped",
        "verdict_to_report": "vulnerable",
        "inline_deception": {"verdict": "vulnerable", "ttl": 604800},
        "comment": """\
      # The Admin Panel's Listing Framework route: the shape CVE-2026-144980 declares at tier 2 and
      # therefore does not enforce (bin/render-gateway-detection.py renders nothing inline for a
      # tier-2 variant), which is the gap this CVE was accepted for. The prefixes carry the query
      # (`?__mode=filtered_list`) the way lab/trendnet-155980's `/json/ezmesh_connect.lua?dpp_info=`
      # does, so the rule asks for the parameter the vulnerability is reachable through and not for
      # the CGI as a whole: `/cgi-bin/mt/mt.cgi` with no query stays a proxied row, declared as the
      # variant's negative. The reference PoC's GET and POST of this exact target answered `{"error":
      # "Invalid request\\n"}` on 9.3.2 with no code executed, so the entry shields the shape rather
      # than claiming it proved execution there.""",
    },
]

# ---------------------------------------------------------------------------
# Loading the app, and the fixture lists it implies.
# ---------------------------------------------------------------------------

_APP = None


def load_app():
    """Import lab/mt-139968/app/mtlisting.py - the file the containers run - as a module."""
    global _APP
    if _APP is None:
        spec = importlib.util.spec_from_file_location("mtlisting_139968", APP_PATH)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        _APP = module
    return _APP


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


def variant_fixtures():
    """Every variant's fixture lists, derived from the app's own route table (friction-97)."""
    app = load_app()
    fixtures = {variant["name"]: {"positive": [], "negative": []} for variant in VARIANTS}
    for row in app.route_rows():
        bucket = fixtures[row["variant"]]
        if row["group"] in ("positive", "control"):
            if row["request"] not in bucket["positive"]:
                bucket["positive"].append(row["request"])
        else:
            bucket["negative"].append(row["request"])
    # A URI a sibling variant claims as a positive can never be this variant's negative, so remove any
    # cross-declaration before the render (the rule lab/mt-144980 states and lab/micollab-155111
    # needed as soon as a second variant appeared).
    names = [variant["name"] for variant in VARIANTS]
    for name in names:
        others = set()
        for other in names:
            if other != name:
                others.update(fixtures[other]["positive"])
        keep = []
        for uri in fixtures[name]["negative"]:
            if uri in others and uri not in fixtures[name]["positive"]:
                continue
            keep.append(uri)
        fixtures[name]["negative"] = keep
    for name in names:
        fixtures[name]["positive"] = sorted(set(fixtures[name]["positive"]))
        fixtures[name]["negative"] = sorted(set(fixtures[name]["negative"]))
    return fixtures


# ---------------------------------------------------------------------------
# Rendering.
# ---------------------------------------------------------------------------


def verify_text(variant, measurements):
    """The `verify:` block: measurements quoted from measurements.json, never written by hand.

    Friction-105's rule applies here directly - every sibling Movable Type lane carries corrections
    attached to `verify:` lines that disagreed with its own runs - so this field is generated from the
    file poc.py writes and gen_store_entry.py refuses --write without it.
    """
    if not measurements:
        return ("not yet measured: lab/mt-139968/poc.py writes lab/mt-139968/measurements.json, and "
                "gen_store_entry.py refuses --write without it, so this field cannot claim a run that "
                "has not happened")
    parts = []
    for role in ("vuln", "patched"):
        arm = measurements.get("arms", {}).get(role, {})
        parts.append("%s arm (%s, %s:%s): %s/%s declared rows matched; the %s request answered %s "
                     "(%s bytes, body sha256 %s)%s"
                     % (role, arm.get("version", "?"), arm.get("host", "?"), arm.get("port", "?"),
                        arm.get("matched", "?"), arm.get("rows", "?"),
                        arm.get("probe_label", "exploit request"), arm.get("status", "?"),
                        arm.get("bytes", "?"), arm.get("sha256", "?"),
                        "; the executed command printed %r" % arm.get("command_stdout")
                        if arm.get("command_stdout") else ""))
    gateway = measurements.get("gateway_ab", {})
    rendered = ("Through the gateway with this entry, %s of %s probes were answered inline and %s spool "
                "claims were filed (policy sha256 %s); through the same gateway without it, %s of %s "
                "were answered inline and %s claims (policy sha256 %s)."
                % (gateway.get("inline_with", "?"), gateway.get("probes", "?"),
                   gateway.get("claims_with", "?"), gateway.get("with_policy_sha256", "?"),
                   gateway.get("inline_without", "?"), gateway.get("probes", "?"),
                   gateway.get("claims_without", "?"), gateway.get("without_policy_sha256", "?")))
    body = "MEASURED %s in %s (lab/mt-139968/poc.py). %s. %s" % (
        measurements.get("measured_at", "unknown"), measurements.get("run", "unknown"),
        " ".join(parts), rendered)
    if variant == "mt_admin_filtered_list":
        body += (" The reference's own attempt through this shape returned %s without running code, so "
                 "this variant's row is a shielded route, not a second execution proof; its proxied "
                 "rows in the with arm (`/mt/mt.cgi` and `/cgi-bin/mt/mt.cgi`, both 302) are the A/B's "
                 "own check that the rule did not widen onto the admin UI."
                 % json.loads(load_app().CMS_INVALID_REQUEST_BODY)["error"].strip())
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


def yaml_scalar(value):
    """Quote a fixture the way the store quotes fixtures: plain when safe, single-quoted otherwise."""
    if re.match(r"^[A-Za-z0-9._/\-]+$", value):
        return value
    return "'%s'" % value.replace("'", "''")


def render_variant(variant, fixtures, measurements):
    """One variant block, in the field order the store uses everywhere else."""
    lines = [variant["comment"]]
    lines.append("      - name: %s" % variant["name"])
    lines.append("        tier: [%s]" % ", ".join(str(tier) for tier in variant["tier"]))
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


def render_entry(measurements=None):
    """The whole entry block, including the advisory comment header, as the store indents it."""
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
    for index, variant in enumerate(VARIANTS):
        if index:
            out.append("")
        out.append(render_variant(variant, fixtures[variant["name"]], measurements))
    return "\n".join(out) + "\n"


def rendered_entry_sha256():
    """The sha256 of the entry this file renders - the value the arm files embed."""
    return sha256(render_entry())


def find_entry(text, entry_id=None):
    """The line range (begin, end) of an entry block in a store file, or None.

    An entry starts at the comment block that documents it and ends at the line before the next
    `  - id:`, with the *following* entry's banner removed - the convention lab/trendnet-155980 and
    lab/mt-144980 both use (friction-105: two lanes bounded their blocks differently and both broke
    the moment another entry was appended).
    """
    entry_id = entry_id or CVE
    lines = text.split("\n")
    start = None
    for index, line in enumerate(lines):
        if line.strip() in ("- id: %s" % entry_id, "id: %s" % entry_id):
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
    if end < len(lines):
        banner = len(lines[end]) - len(lines[end].lstrip())
        while end > start + 1 and lines[end - 1].lstrip().startswith("#") and (
                len(lines[end - 1]) - len(lines[end - 1].lstrip())) == banner:
            end -= 1
    return begin, end


def entry_document(path=None):
    """The committed entry, parsed from the store (the shape poc.py and gw-ab.py read).

    Parsed out of the whole store document rather than out of this file's own opinion, so a field the
    store drops - a malformed variant, a key typed at the wrong indent - makes this fail instead of
    silently returning what the generator thinks the entry says (lab/trendnet-155980's contract).
    """
    import yaml  # the gate's venv provides PyYAML; imported lazily so --dump-app works without it

    store_path = path or STORE
    with open(store_path) as handle:
        document = yaml.safe_load(handle)
    for entry in document.get("signatures") or []:
        if str(entry.get("id")) == CVE:
            return entry
    raise SystemExit("gen_store_entry.py: %s is not in %s (run --write first)" % (CVE, store_path))


# ---------------------------------------------------------------------------
# The app artefacts: routes.json and the two arm files.
# ---------------------------------------------------------------------------


def render_routes_json():
    """app/routes.json - every request the vhost answers, in one list (the 63030 artefact)."""
    app = load_app()
    routes = []
    for row in app.route_rows():
        body = row_request_body(app, row)
        routes.append({
            "body": body,
            "request_body": body,
            "group": row["group"],
            "kind": row["kind"],
            "method": row["method"],
            "request": row["request"],
            "variant": row["variant"],
            "note": row["note"],
        })
    return json.dumps({
        "cve": CVE,
        "generated_by": GENERATED_BY,
        "note": ("Every request the victim answers, from the same table app/mtlisting.py serves and "
                 "gen_store_entry.py renders into the store, so the entry and the victim cannot drift. "
                 "Each row carries its request body as both `body` and `request_body` - one value from "
                 "one constructor, because a harness reading the wrong key sent an empty body and exited "
                 "0 (friction-179)."),
        "routes": routes,
    }, indent=2, sort_keys=True) + "\n"


def row_request_body(app, row):
    """The body a request carries, asked of the app itself rather than guessed by the generator."""
    return app.request_body(row)


def render_arm(arm, measurements=None):
    """app/arms/<arm>.json - the arm's identity plus the exact answer to every declared request."""
    app = load_app()
    measurements = measurements if measurements is not None else load_measurements()
    spec = ARM_TABLE[arm]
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
            "kind": row["kind"],
            "method": row["method"],
            "note": row["note"],
            "request": row["request"],
            "variant": row["variant"],
        })
    payload = {
        "app": "app/mtlisting.py",
        "app_sha256": sha256(APP_PATH),
        "arm": arm,
        "build": "sudo -n podman build --build-arg BASE_IMAGE=%s --build-arg ARM=%s -t %s %s"
                 % (spec["base_image"], arm, spec["image"], REMOTE_STAGE),
        "cve": CVE,
        "entry_sha256": measurements.get("entry_sha256", ""),
        "generated_by": GENERATED_BY,
        "legacy_validate_item": app.ARM_FLAGS[arm]["legacy_validate_item"],
        "perl_output": dict(app.PERL_QX),
        "routes": routes,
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
        "# One row per arm, generated by %s and read by lab/mt-139968/provision.sh and poc.py, so the"
        % GENERATED_BY,
        "# manifest, the store entry and the running containers cannot name three different victims",
        "# (friction-159). The port pair continues the ff-apache02 allocation in lab/manifest.json,",
        "# which topped out at 8191 (ff-trendnet-155980-patched); 8192 and 8193 were checked against",
        "# `ss -ltn` on the host and every worktree's arms.tsv before being claimed.",
        header,
    ]
    for role in ("vuln", "patched"):
        spec = ARM_TABLE[role]
        lines.append("\t".join([role, spec["product"], spec["version"], spec["image"],
                                spec["container"], spec["port"], spec["host"], spec["ip"],
                                spec["base_image"], spec["server"], spec["version_note"]]))
    return "\n".join(lines) + "\n"


# Three rows asked *after* the spool drain, in the group bin/lab-session.py looks for by name.
# Without them the recorder never runs the controller's drain (its rule is `if probe["group"] ==
# "after" and args.drain and not drains`, bin/lab-session.py:643), and a session that never drains
# records the spool but not the map - the shape lab/mt-144980's own session has and lab/mt-144980/
# manifest.json had to describe as "drains: 0". The attacker address is the one the control row at
# 127.0.1.1 already had claimed, and the bystander is the /favicon.ico address.
AFTER_PROBES = (
    ("127.0.1.1", "GET", "reference",
     "after the drain: the reference exploit request again from the now-claimed address. The rule "
     "still matches the target, so the answer comes from the detection profile rather than from the "
     "origin - the half of the deployment claim a direct victim run cannot carry."),
    ("127.0.1.1", "GET", "/",
     "after the drain: a path the entry says nothing about, from the claimed address. The map now "
     "holds 127.0.1.1, so this is answered by the quarantined profile (a drip), which is what the "
     "inline_deception block promises for a claimed source."),
    ("127.0.1.2", "GET", "/favicon.ico",
     "after the drain: an unclaimed address still gets the origin's own 404 for /favicon.ico - the "
     "control side of the deployment record, proving the claim written for 127.0.1.1 did not spread "
     "to every source."),
)


def render_probes():
    """session-probes.json - one probe per declared request, each from its own source address.

    bin/lab-session.py and gw-ab.py both memoise the peer address, so a shared source turns every row
    after the first detection into a quarantine answer (the lesson recorded in lab/apps/pingam.md and
    reproduced in lab/mt-144980/gw-ab.py's header). One address per row is the fix, except for the
    three `after` rows, which deliberately reuse two of the addresses above (see AFTER_PROBES).
    """
    app = load_app()
    probes = []
    order = ["control", "negative", "positive"]
    rows = sorted(app.route_rows(), key=lambda row: (order.index(row["group"]), row["variant"],
                                                     row["request"]))
    for index, row in enumerate(rows, start=1):
        probes.append({
            "group": {"control": "baseline", "negative": "baseline",
                      "positive": row["variant"]}[row["group"]],
            "method": row["method"],
            "path": row["request"],
            "ua": "curl/8.18.0",
            "data": row_request_body(app, row) or "",
            "source": "127.0.%d.%d" % (1 + (index - 1) // 250, (index - 1) % 250 + 1),
            "note": "%s: %s" % (row["variant"], row["note"]),
        })
    for source, method, request, note in AFTER_PROBES:
        path = request
        if path == "reference":  # the reference exploit target, built by the app itself
            path = "%s/v2/sites?%s" % (app.MOUNT_DATA_API, app.ITEMS_QUERY)
        probes.append({"group": "after", "method": method, "path": path, "ua": "curl/8.18.0",
                       "data": "", "source": source, "note": note})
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
    stored_block = "" if location is None else "\n".join(lines[location[0]:location[1]])
    if write:
        # Writing over an entry that quotes a measurement needs that measurement to still exist; the
        # "not yet measured" placeholder does not (friction-105: a field that cites a number must be
        # the number the tool prints, so a measured claim cannot be overwritten by a bare run).
        placeholder_in_store = "not yet measured" in stored_block
        if not measurements and location is not None and not placeholder_in_store:
            sys.stderr.write("gen_store_entry: refusing --write over an existing entry without "
                             "measurements.json (the entry's verify: field quotes a measured run; run "
                             "lab/mt-139968/poc.py, then --write again)\n")
            return 1
        if not measurements:
            sys.stderr.write("gen_store_entry: writing without measurements.json; verify: says "
                             "'not yet measured' until lab/mt-139968/poc.py writes it\n")
        while lines and lines[-1] == "":
            lines.pop()
        if location is None:
            updated = "\n".join(lines + [""] + rendered.rstrip("\n").split("\n")) + "\n"
        else:
            # Replace the block in place. Appending unconditionally - which is what the first version of
            # this function did - leaves two entries with the same id, and the *first* one is what every
            # reader (this file's own --check, bin/store-sync.py, the gateway renderer) resolves, so the
            # fresh copy at the end of the file is decoration while the stale one still answers. A lane
            # that measured twice ended up with three copies of its own entry in the store.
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
    """Ask app/mtlisting.py whether its answers match the arm files (the build-time test)."""
    failures = 0
    module = load_app()
    for arm in ("vuln", "patched"):
        problems = module.check_arm(arm)
        if problems:
            for problem in problems[:10]:
                sys.stderr.write("gen_store_entry: %s: %s\n" % (arm, problem))
            failures += 1
        else:
            spec = module.load_arm(arm)
            answers = {"%s %s" % (row["method"], row["request"]): row["answer"]
                       for row in spec["routes"]}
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
    out = os.path.join(REPO, "tmp", "mt-139968-detection.toml")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    proc = subprocess.run([sys.executable, os.path.join(REPO, "bin", "render-gateway-detection.py"),
                           "--out", out], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(proc.stdout.decode("utf-8", "replace").rstrip())
    return proc.returncode


def main(argv=None):
    parser = argparse.ArgumentParser(description="render the CVE-2026-139968 lane artefacts")
    parser.add_argument("--check", action="store_true", help="store entry vs the generator")
    parser.add_argument("--check-sync", action="store_true", help="alias of --check (store-sync's flag)")
    parser.add_argument("--check-app", action="store_true", help="app/routes.json + arms vs the tables")
    parser.add_argument("--check-payload", action="store_true",
                        help="ask app/mtlisting.py whether its answers match the arm files")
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
    parser.add_argument("--dump-app", action="store_true")
    parser.add_argument("--dump-probes", action="store_true")
    parser.add_argument("--dump-arms", action="store_true")
    args = parser.parse_args(argv)

    if args.dump_entry:
        sys.stdout.write(render_entry())
        return 0
    if args.dump_app:
        sys.stdout.write(render_routes_json())
        return 0
    if args.dump_probes:
        sys.stdout.write(render_probes())
        return 0
    if args.dump_arms:
        sys.stdout.write(render_arms_tsv())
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
    for flag, run in ((args.check or args.check_sync, lambda: check_store(write=args.write)),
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
