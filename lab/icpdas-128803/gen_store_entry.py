#!/usr/bin/env python3
# ruff: noqa: E501
"""One artefact per fact: every CVE-2026-128803 artefact is generated from app/sethostnameapi.py.

The lane has exactly one description of the victim - lab/icpdas-128803/app/sethostnameapi.py, the file
both containers run - and this generator refuses to let anything say more than that file does. The
pattern is copied from lab/icpdas-128801/gen_store_entry.py, the sibling lane on the same firmware
(the Tools API), which copied it from lab/halopsa-160777 (which learned it from lab/vnu-161211,
which learned it from lab/mt-139968 and lab/catdv-156441), and the failures it exists to prevent
are the ones this project has logged:

  * friction-159 - a lane whose store entry, generator and running containers described three
    different victims; fixed by generating every artefact from the app and `--check`ing the bytes.
  * friction-107 - a harness that assembled a command name at runtime, so bin/store-sync.py found
    no literal to read and reported `no-check` on a tree whose checks passed; fixed by the
    CHECK_FLAGS/WRITE_FLAGS literals at the bottom of this file.
  * friction-105 - computing a block length where an offset belonged; fixed by reusing vnu's
    corrected `locate()`.
  * the CVE-2026-142748 prefix failure (77 of 98 prefixes unusable, the A/B answered 18) - fixed
    by check_variants() enforcing the gateway's own prefix rules here, in both directions, before
    anything is written (a prefix may not begin with ^ or end with $ -
    bin/render-gateway-detection.py:188).
  * a variant added without its fixtures (friction-143) - fixed by fixtures() deriving both
    directions from the route table, so a variant cannot ship with only positives.
  * a measured number retyped into prose and drifting (friction-97) - fixed by _variant_verify()
    generating every `verify:` paragraph from measurements.json.

What this lane adds to the pattern is the PROVENANCE table below. The CVE record carries exactly one
reference, `https://zuso.ai/cve-advisory/advisory` - the CNA's advisory index rather than a page per
CVE - and the work-queue entry carries an empty `reference_code` list, so most of the request
strings in this entry are not quotations: the record prints "the SetHostname function API endpoint"
and no path, and the path, the parameter name and the command the handler runs come from the
vendor's release note, from the vendor's documented RESTful convention and from the two sibling
lanes' route tables, as lab/trendnet-155980 and lab/vnu-161211 do for a signature whose PoC does
not exist. Every string is listed with its source and its status, and
lab/apps/icp-das.md carries the same table for the product.

The scope is deliberately one endpoint. The vendor's 16.0.3.0 release note (kept in
ref/vendor-release-note.txt) fixes sixteen CVEs in that one firmware build - the missing
authentication (CVE-2026-128800), the Tools API (CVE-2026-128801), the Ping function
(CVE-2026-128802), the SetHostname function (this entry) and twelve more functions - and
lab/apps/icp-das.md records why the patched arm models only this
entry's fix: a second differential in the same container pair would confound the A/B, so the
authentication gap is named in the entry's next list instead of being fixed here.

Why this lane does not reuse lab/icpdas-128801's or lab/icpdas-128802's image:
`app/arms/<arm>.json` embeds `entry_sha256`
and the Containerfile refuses an app whose digest differs, so the digest of *this* entry has to be
built into a *separate* image pair. All three lanes keep the same app shape for the same reason
lab/vnu-161211 and lab/mt-139968 do - a generated artefact that disagrees with the running victim is
the failure class friction-159 was written for.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LANE_DIR = HERE
LAB_DIR = os.path.dirname(LANE_DIR)
REPO = os.path.dirname(LAB_DIR)
sys.path.insert(0, LANE_DIR)

_spec = importlib.util.spec_from_file_location("icpdas128802app",
                                               os.path.join(LANE_DIR, "app", "sethostnameapi.py"))
sethostnameapi = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sethostnameapi)

CVE = "CVE-2026-128803"
STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
LANE_APP = os.path.join(LANE_DIR, "app")
ARMS_DIR = os.path.join(LANE_APP, "arms")
ROUTES_JSON = os.path.join(LANE_APP, "routes.json")
LAB_MANIFEST = os.path.join(LAB_DIR, "manifest.json")
PROBES_JSON = os.path.join(LANE_DIR, "session-probes.json")
MEASUREMENTS = os.path.join(LANE_DIR, "measurements.json")
ARMS_TSV = os.path.join(LANE_DIR, "arms.tsv")
MANIFEST = os.path.join(LAB_DIR, "exploits", CVE, "manifest.json")
RENDERER = os.path.join(REPO, "bin", "render-gateway-detection.py")
SIGNATURE_TESTS = os.path.join(REPO, "tests", "unit", "test_signatures.py")
ADDED = "2027-01-01"
# Not KEV-listed, so the 6-month interval the published store measures for a non-KEV entry
# (measured on controller/signatures/signatures.yaml in the CVE-2026-160777 lane: 37 of the 47
# entries that carry both dates sit at added + 181 or 182 days).
REVIEW_BY = "2027-07-01"

# ------------------------------------------------------------------------------------------- provenance
# Every string in this entry that the advisory does not literally print, with the source it came
# from or the reason the lane declares it. `advisory` = quoted from the CVE record or the work-queue
# entry, `vendor-documented` = quoted from ICP DAS's own documentation, `lane-declared` = the lane's
# own model (documented, not invented silently), `measured` = produced by a run in this repo.
PROVENANCE = {
    "cve_record": {
        "status": "advisory",
        "value": "CVE-2026-128803, CNA ZUSO ART, state PUBLISHED, published 2026-12-31, CWE-78, "
                 "affected `ICP DAS Co., Ltd.` product `U-7526M firmware` versions `0` lessThan "
                 "`16.0.3.0` (versionType custom); CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/"
                 "VA:H/SC:N/SI:N/SA:N = 10.0 CRITICAL; EPSS 0.023, not in CISA KEV",
        "source": "https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/128xxx/"
                  "CVE-2026-128803.json (its only reference is the CNA index "
                  "https://zuso.ai/cve-advisory/advisory, there is no per-CVE page; NVD answers 403 "
                  "to curl from this host) and /var/lib/fleet-filter/workqueue/"
                  "CVE-2026-128803.json (source candidate-review, matched_via product-catalog)",
    },
    "vuln_version": {
        "status": "vendor-documented",
        "value": "16.0.0.0",
        "source": "the vendor's own version history (ref/vendor-release-note.txt, 2026-07-31): the "
                  "last U-7526M release before the fix, so it is the build the CVE ran on and it is "
                  "inside the advisory's `0 < 16.0.3.0`; the current release is 17.0.0.0, whose "
                  "note says only `Fixed security vulnerabilities in the RESTful API`, which is "
                  "why this arm is not 'latest' (lab/apps/icp-das.md, 'Versions')",
    },
    "patched_version": {
        "status": "advisory",
        "value": "16.0.3.0",
        "source": "the CVE's own `lessThan` bound, and the vendor release note's 2026-10-15 entry "
                  "whose line 04 reads `Fixed an OS command injection vulnerability in the "
                  "SetHostname function. (CVE-2026-128803)`",
    },
    "endpoint_path": {
        "status": "lane-declared",
        "value": "/SetHostname",
        "source": "the record names 'the SetHostname function API endpoint' and the vendor's release "
                  "note names the same function; neither prints a path. The web server's own RESTful "
                  "convention is `GET /<FunctionName>` at the web root (UA I/O Series User Manual "
                  "V7.0, section 'RESTful Description': `GET /AllVariableName`, `GET|PUT "
                  "/VariableInformation`), and both sibling lanes' route tables already carry "
                  "`/SetHostname?name=u7526m` labelled \"CVE-2026-128803's surface\" (the negative "
                  "row of lab/icpdas-128801's and lab/icpdas-128802's vhosts); this lane takes that "
                  "spelling from them rather than inventing a third one",
    },
    "http_methods": {
        "status": "lane-declared",
        "value": "GET and POST on the same path",
        "source": "the manual's sibling APIs are GET (and PUT for writes); the web UI's Tools page "
                  "posts the function form, so the route table declares both and the variant matches "
                  "both - a GET-only variant would leave the request the UI sends unclaimed, which "
                  "is the gap lab/vnu-161211 records for its `schema=` spelling",
    },
    "hostname_parameter": {
        "status": "vendor-documented",
        "value": "hostname=",
        "source": "the parameter that carries the hostname the function sets. The sibling lane's "
                  "function table (lab/icpdas-128801/app/toolsapi.py's TOOLS dict, built from the "
                  "vendor release note's 16.0.3.0 function list) records the set_hostname function's "
                  "parameter as `hostname` - `\"set_hostname\": {\"param\": \"hostname\", \"cve\": "
                  "\"CVE-2026-128803\"}` - and this lane inherits that spelling instead of inventing "
                  "a second one for the same function. The sibling lanes' placeholder negative rows "
                  "spell it `name`; the endpoint rule is path-scoped, so both spellings are claimed "
                  "and the route table carries the `name=` row as a positive with that history in "
                  "its note. `hostname=` is 9 bytes, above the 8-byte floor, but it is deliberately "
                  "not also a body_marker variant: every declared request that carries it also "
                  "targets /SetHostname, so the marker would claim nothing the path rule does not "
                  "already claim (the single-variant reasoning lab/icpdas-128802 ships)",
    },
    "reference_request": {
        "status": "lane-declared",
        "value": "GET /SetHostname?hostname=u7526m%3Bid",
        "source": "the request this lane grades. The function and the CVE are quoted; the payload "
                  "family (`u7526m;id`, `u7526m%3Bid`, `$(id)`, `%24%28id%29`, backticks, "
                  "`u7526m&&echo pwned`) is the shell-metacharacter set lab/barracuda-151754 uses "
                  "for the same class of bug, prefixed with the module's own model name so the "
                  "clean value and the injected value differ only by the payload, so the entry's "
                  "fixtures are comparable across lanes. The graded one is the "
                  "percent-encoded spelling so the `;` reaches the handler and not a proxy's query "
                  "parser (lab/apps/icp-das.md, 'the query string is not parsed')",
    },
    "command_program": {
        "status": "vendor-documented",
        "value": "WebAllCommand.sh set_hostname <hostname>",
        "source": "the record names no program. The same vendor release note names `WebAllCommandSh` "
                  "as a function of this API (filed as CVE-2026-128816), which is the firmware's web "
                  "command dispatcher, so the emulator runs that program with the call's arguments "
                  "instead of inventing a name - the same program the two sibling lanes' handlers "
                  "run, and the overlap with 128816 is stated in lab/apps/icp-das.md rather than "
                  "hidden",
    },
    "server_banner": {
        "status": "lane-declared",
        "value": "ICP-DAS-U-7526M/16.0.0.0 and ICP-DAS-U-7526M/16.0.3.0",
        "source": "no public source publishes this firmware's HTTP banner; the value is the "
                  "vendor's product name plus the arm's firmware version, the way "
                  "lab/trendnet-155980 derives `TRENDBrowser/2.18B03` and lab/icpdas-128801 "
                  "derives its own. It carries the version on both arms so the two containers are "
                  "distinguishable from their answers",
    },
    "response_envelope": {
        "status": "lane-declared",
        "value": '{"command": ..., "function": "set_hostname", "output": ..., "status": "ok"}',
        "source": "the emulator's own JSON shape. It echoes the command line the handler built, "
                  "which is what makes the two arms' answers differ by the injection alone and lets "
                  "poc.py grade the reference response body instead of a status code",
    },
    "function_table": {
        "status": "vendor-documented",
        "value": "set_hostname (this entry) and the fifteen other functions 16.0.3.0 fixes",
        "source": "ref/vendor-release-note.txt - the function list the 16.0.3.0 release fixes, each "
                  "with its own CVE number, tabulated in "
                  "lab/icpdas-128801/app/toolsapi.py's TOOLS dict which this lane reads rather than "
                  "copying (ping 128802, test_email 128805, test_telegram 128806, "
                  "/VariableInformation 128808, curl 128811, generate_https_certificate 128813, "
                  "test_line 128815, web_all_command 128816, and the rest; the 128806/128808 "
                  "mapping is unresolved between the two in-repo sources, lab/apps/icp-das.md)",
    },
    "sibling_endpoints": {
        "status": "lane-declared",
        "value": "/Tools?function=set_hostname&value=u7526m%3Bid and /Ping?host=x%3Bid",
        "source": "the two sibling surfaces this entry's route table carries as negatives: the "
                  "same `set_hostname` function reached through the Tools API (CVE-2026-128801's "
                  "surface, whose own victim lab/icpdas-128801 answers it) and the Ping function "
                  "endpoint (CVE-2026-128802's surface, whose own victim lab/icpdas-128802 answers "
                  "it). Claiming either here would spend this CVE's verdict on another CVE's fix",
    },
    "id_output": {
        "status": "measured",
        "value": "uid=0(root) gid=0(root) groups=0(root),1(bin),...,27(video)",
        "source": "the alpine:3.20 busybox answer recorded in app/sethostnameapi.py's DECLARED_STDOUT; "
                  "the rows that depend on it are marked verifiable:false on the host and the "
                  "Containerfile compares the value with the image's real `id` output at build time "
                  "(the lab/vnu-161211 pattern, which is how vnu caught its own wrong value; the "
                  "string lab/icpdas-128801/app/toolsapi.py settled on by building it)",
    },
    "authentication": {
        "status": "lane-declared",
        "value": "both arms answer /SetHostname anonymously",
        "source": "the missing-authentication fix that shipped in 16.0.3.0 is CVE-2026-128800. The "
                  "patched arm here quotes the injected value and does not add an auth check, "
                  "because two differentials in one container pair would make the A/B answer mean "
                  "two things; lab/apps/icp-das.md and the entry's next list both say so",
    },
    "sibling_lanes": {
        "status": "lane-declared",
        "value": "lab/icpdas-128801 (CVE-2026-128801, the Tools API) and lab/icpdas-128802 "
                 "(CVE-2026-128802, the Ping function) are the sibling lanes on the same firmware; "
                 "this lane reuses their app shape and their ref/vendor-release-note.txt "
                 "but neither of their images",
        "source": "app/arms/<arm>.json embeds entry_sha256 and the Containerfile refuses an app "
                  "whose digest differs, so one image pair belongs to one store entry. The "
                  "work-queue review accepted this entry as a separate lane for the same reason: "
                  "'Distinct SetHostname API endpoint ... giving a named HTTP endpoint the gateway "
                  "can refuse; no existing ICP DAS signature covers it.'",
    },
}

# --------------------------------------------------------------------------------------------- arms
# The two victim containers, built by provision.sh from the single Containerfile. The versions come
# from app/sethostnameapi.py's ARM_FLAGS (the same dict the containers read), so arms.tsv, the ledger and
# the images cannot disagree with the running victim.
ARMS_COLUMNS = ["role", "product", "version", "image", "container", "port", "host", "ip",
                "base_image", "server", "version_note"]

ARMS = [
    {"role": "vuln", "product": sethostnameapi.PRODUCT,
     "version": sethostnameapi.ARM_FLAGS["vuln"]["version"],
     "image": "localhost/ff-icpdas-128803-vuln:%s-vuln" % sethostnameapi.ARM_FLAGS["vuln"]["version"],
     "container": "ff-icpdas-128803-vuln", "port": sethostnameapi.PORTS["vuln"],
     "host": "ff-apache02", "ip": sethostnameapi.VICTIM_IP,
     "base_image": "docker.io/library/alpine:3.20",
     "server": sethostnameapi.server_banner("vuln"),
     "version_note": PROVENANCE["vuln_version"]["source"]},
    {"role": "patched", "product": sethostnameapi.PRODUCT,
     "version": sethostnameapi.ARM_FLAGS["patched"]["version"],
     "image": "localhost/ff-icpdas-128803-patched:%s-patched"
              % sethostnameapi.ARM_FLAGS["patched"]["version"],
     "container": "ff-icpdas-128803-patched", "port": sethostnameapi.PORTS["patched"],
     "host": "ff-apache02", "ip": sethostnameapi.VICTIM_IP,
     "base_image": "docker.io/library/alpine:3.20",
     "server": sethostnameapi.server_banner("patched"),
     "version_note": PROVENANCE["patched_version"]["source"]},
]

# ----------------------------------------------------------------------------------------- variants
T = sethostnameapi.T   # sethostname_api_route - the endpoint the CVE is filed against, and its spellings

VARIANTS = [
    {
        "name": T,
        "tier": [1],
        "match": {"uri_regex": r"^/[Ss]et[Hh]ostname$|^/[Ss]et[Hh]ostname\?.*$",
                  "method": ["GET", "POST"]},
        "prefixes": ["/sethostname"],
        "comment": [
            "The endpoint the CVE is filed against. The record names 'the SetHostname function API",
            "endpoint' and the vendor's release note names the same function, but neither prints a",
            "path and the work-queue entry carries no reference code, so the path, the parameter",
            "name and the command the handler runs are declared in gen_store_entry.PROVENANCE and",
            "every fixture below is generated from app/sethostnameapi.py, the file both containers run.",
            "",
            "The regex is anchored and allows the optional query, so `/SetHostname` with no parameter (the",
            "endpoint's own usage error) and every `?hostname=...` spelling - clean value, `u7526m;id`,",
            "`%24%28id%29`, backticks, `u7526m&&echo pwned` - are positives, as is the sibling lanes'",
            "`?name=u7526m` placeholder spelling, while the web UI (`/`), the I/O RESTful API",
            "(`/AllVariableName`, `/VariableInformation?...`), the Tools API",
            "(`/Tools?function=set_hostname&value=u7526m%3Bid`, CVE-2026-128801's surface), the Ping",
            "endpoint (`/Ping?host=x%3Bid`, CVE-2026-128802's surface) and `/SetHostname2?...` stay",
            "negatives.",
            "",
            "The case classes [Ss]et[Hh]ostname are spelled out the way lab/apim-139934 and",
            "lab/papercut-160619 spell their mixed-case routes: the gateway ASCII-lowercases the",
            "request target before it prefix-matches (bin/render-gateway-detection.py's fold_uri),",
            "so the prefix `/sethostname` claims `/SetHostname` as well, and the fixture set",
            "carries both spellings for that reason.",
            "",
            "One variant, and the reason there is no second one: lab/icpdas-128801 ships a",
            "`function=` body marker because its `/Tools` path serves sixteen functions and the",
            "route rule needed narrowing. Here the path *is* the function, so the route rule is",
            "already as narrow as the endpoint; a `hostname=` marker is 9 bytes, above the",
            "8-byte floor this file's check_variants enforces, but every declared request that",
            "carries it also targets /SetHostname, so it would claim nothing the path rule does not",
            "already claim (the single-variant reasoning lab/icpdas-128802 ships, and the width rule",
            "lab/vnu-161211 and lab/icpdas-128801 state). The variant does carry method",
            "[GET, POST] - the UI posts the form - which the gateway prefix cannot express, so the",
            "pair is recorded here (the treatment lab/papercut-160619 gives device_rpc_path).",
            "",
            "The over-match that comes with a path-only rule is stated rather than argued away:",
            "every call to the endpoint is claimed, including `?hostname=u7526m`, the same clean",
            "request an operator makes from the web UI, the sibling lanes' `?name=` spelling is",
            "claimed whatever the device answers it, and `/SetHostname2?...` is claimed by the prefix",
            "even though the uri_regex misses it. That is the accepted cost of an endpoint rule on",
            "an embedded device (lab/icpdas-128802's ping_api_route, lab/f5-145717's",
            "vdi_directive_query and lab/trendnet-155980's ezmesh_dpp_info_query state the same",
            "trade).",
        ],
    },
]


# ---------------------------------------------------------------------------------------------
# the route table, and everything derived from it
# ---------------------------------------------------------------------------------------------
def routes():
    """The lane's route rows (the same dicts the victim answers from and routes.json carries)."""
    return sethostnameapi.ROUTES


def fixtures(variant):
    """(positives, negatives) for one variant, derived from every row of the route table.

    A row's `variants` list names the variants that claim it as a positive; every other row is a
    negative of that variant, which is what makes a one-sided A/B impossible. For a uri_regex
    variant the fixture is the request target; for a body_marker variant it is the request body (the
    empty bodies of the GET rows collapse to the single `""` negative).
    """
    body_variant = "body_marker" in variant["match"]
    positives, negatives, seen = [], [], set()
    for row in routes():
        fixture = row["body"] if body_variant else row["target"]
        # The key is the pair for a body variant and the target for a uri variant: the GET rows all
        # share the empty body, and a fixture list that repeats `""` 23 times (the shape
        # lab/halopsa-160777 shipped) says nothing and hides the rows that were collapsed.
        key = (row["method"], fixture) if body_variant else fixture
        if key in seen:
            continue
        seen.add(key)
        if variant["name"] in row["variants"]:
            positives.append(fixture)
        else:
            negatives.append(fixture)
    return positives, negatives


def check_variants():
    """Prove the variants and the route table agree, before anything is written.

    These are the checks tests/unit/test_signatures.py and bin/render-gateway-detection.py would
    run on the store afterwards; running them here means --check fails at the generator instead of
    at a gate whose message points at the store. (A row whose target matches a variant's uri_regex,
    or whose body contains its body_marker, must be declared positive for that variant - the rule
    that made vnu's first --check run list every route as a problem.)
    """
    problems = []
    known = {v["name"] for v in VARIANTS}
    for row in routes():
        for name in row["variants"]:
            if name not in known:
                problems.append("route %s %s names variant %s, which this file does not define"
                                % (row["method"], row["target"], name))
    for variant in VARIANTS:
        positives, negatives = fixtures(variant)
        match = variant["match"]
        if "uri_regex" in match:
            pattern = re.compile(match["uri_regex"])
            for fixture in positives:
                if not pattern.fullmatch(fixture):
                    problems.append("%s: positive fixture %s does not match its own uri_regex"
                                    % (variant["name"], fixture))
            for fixture in negatives:
                if pattern.fullmatch(fixture):
                    problems.append("%s: negative fixture %s matches the uri_regex it is supposed"
                                    " to miss" % (variant["name"], fixture))
            if not positives:
                problems.append("%s: no positive fixtures" % variant["name"])
        if "body_marker" in match:
            marker = match["body_marker"]
            if len(marker.encode("utf-8")) < 8:
                problems.append("%s: body_marker %r is below the gateway's 8-byte floor"
                                % (variant["name"], marker))
            for fixture in positives:
                if marker not in fixture:
                    problems.append("%s: positive body %r does not contain the marker"
                                    % (variant["name"], fixture[:40]))
            for fixture in negatives:
                if marker in fixture:
                    problems.append("%s: negative body %r contains the marker (declare it positive)"
                                    % (variant["name"], fixture[:40]))
        # The gateway's own rule, enforced locally in both directions: a declared prefix must be
        # lowercase (the gateway lowercases the path and the percent-escape hex before comparing, so
        # an upper-case prefix can never match - the CVE-2026-142748 finding), must not be a regex
        # anchor, and must prefix at least one positive fixture ...
        for prefix in variant["prefixes"]:
            if prefix.startswith(("^", "$")):
                problems.append("%s: prefix %s looks like a regex anchor" % (variant["name"], prefix))
            if prefix != _fold_uri(prefix):
                problems.append("%s: prefix %s is not lower-case (the gateway would never match it)"
                                % (variant["name"], prefix))
            if not any(_fold_uri(f).startswith(_fold_uri(prefix)) for f in positives):
                problems.append("%s: prefix %s prefixes no positive fixture of this variant"
                                % (variant["name"], prefix))
        # ... and every positive must be covered by a declared prefix, or the entry publishes a
        # request the gateway would quietly proxy instead of deceiving.
        if variant["prefixes"]:
            for fixture in positives:
                if not any(_fold_uri(fixture).startswith(_fold_uri(prefix))
                           for prefix in variant["prefixes"]):
                    problems.append("%s: positive fixture %s is covered by no declared gateway_prefix"
                                    % (variant["name"], fixture))
    return problems


def _fold_uri(text):
    """ASCII-lowercase a URI the way the gateway does, including percent-escape hex digits."""
    out, i = [], 0
    while i < len(text):
        if text[i] == "%" and i + 2 < len(text) and text[i + 1:i + 3].isalnum():
            out.append("%" + text[i + 1:i + 3].lower())
            i += 3
        else:
            out.append(text[i].lower())
            i += 1
    return "".join(out)


# ---------------------------------------------------------------------------------------------
# the store entry
# ---------------------------------------------------------------------------------------------
def entry_sha256():
    return hashlib.sha256(render_entry().encode("utf-8")).hexdigest()


def _measurement(field, default="RUN-PENDING"):
    if not os.path.isfile(MEASUREMENTS):
        return default
    with open(MEASUREMENTS, encoding="utf-8") as handle:
        data = json.load(handle)
    return data.get(field, default)


def _measured():
    """`<timestamp> in data/lab/poc-runs/<run>`, straight out of measurements.json."""
    return "%s in data/lab/poc-runs/%s" % (_measurement("measured_at"),
                                           os.path.basename(_measurement("run", "RUN-PENDING")))


def render_entry():
    lines = [
        "  # --- %s: ICP DAS U-7526M firmware before 16.0.3.0 put the SetHostname function's" % CVE,
        "  # `hostname` value into a shell command it ran as root, so `GET /SetHostname?hostname=u7526m;id`",
        "  # executed `id` on the module and returned its output (CWE-78 OS command injection, CVSS:4.0",
        "  # AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N = 10.0 CRITICAL per ZUSO ART,",
        "  # the CNA that published it on 2026-12-31; EPSS 0.023, not in CISA KEV). The vendor fixed",
        "  # it in firmware 16.0.3.0 - ref/vendor-release-note.txt line 04: `Fixed an OS command",
        "  # injection vulnerability in the SetHostname function. (%s)` - the same build that fixed" % CVE,
        "  # the missing authentication (CVE-2026-128800), the Tools API (CVE-2026-128801), the Ping",
        "  # function (CVE-2026-128802) and thirteen other function-level injections",
        "  # (CVE-2026-128804 .. CVE-2026-128816); this entry",
        "  # covers this endpoint only, and lab/apps/icp-das.md is the runbook for the product.",
        "  #",
        "  # The endpoint answers without credentials on the affected firmware (adding the check is",
        "  # CVE-2026-128800's fix, not this one's), which is what makes it matchable over HTTP at",
        "  # all: the gateway sees the request without first having to know a session. The CVE record",
        "  # prints no path and the work-queue entry has an empty reference_code list, so the path,",
        "  # the parameter name and the command the handler runs are declared in",
        "  # lab/icpdas-128803/gen_store_entry.py's PROVENANCE table and every fixture below is",
        "  # generated from lab/icpdas-128803/app/sethostnameapi.py, the file both victim containers run.",
        "  #",
        "  # The patched arm of the pair quotes the parameter and nothing else: the A/B therefore",
        "  # measures this CVE's fix and not the authentication fix that shipped beside it, and the",
        "  # entry says that in its next list rather than letting the reader assume 16.0.3.0 was",
        "  # fixed here in full.",
        "  #",
        "  # Sources: https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/128xxx/%s.json" % CVE,
        "  #   (CNA ZUSO ART) ; /var/lib/fleet-filter/workqueue/%s.json (source candidate-review," % CVE,
        "  #   epss 0.023, kev false, matched_via product-catalog, reference_code empty) ;",
        "  #   https://www.icpdas.com/en/download/file.php?num=5539 (the vendor's version history,",
        "  #   the 16.0.0.0 firmware archive being num=5537; kept at",
        "  #   lab/icpdas-128803/ref/vendor-release-note.txt) ;",
        "  #   https://www.icpdas.com/en/product/U-7526M ; config/product-catalog.yaml (vendor key",
        "  #   `icp_das_co.,_ltd./u-7526m_firmware`, role web_app, transports http/https,",
        "  #   fleet_filter_fit http_inline) ; lab/icpdas-128803/ - the victim pair, its route table",
        "  #   and every measured run cited here; lab/icpdas-128801/ and lab/icpdas-128802/ - the",
        "  #   sibling lanes on the same firmware, whose route tables first declared this endpoint's",
        "  #   shape.",
        "  # @lab lab/icpdas-128803/gen_store_entry.py - this generator; every fixture below is",
        "  #   derived from lab/icpdas-128803/app/sethostnameapi.py, the file the victim containers run.",
        "  - id: %s" % CVE,
        "    cve: %s" % CVE,
        "    title: \"ICP DAS U-7526M firmware before 16.0.3.0 interpolated the SetHostname function's"
        " `hostname` parameter into a shell command run as root, so `GET /SetHostname?hostname=u7526m;id`"
        " executed `id` on the module (%s)\"" % CVE,
        "    source: >-",
        "      https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/128xxx/%s.json" % CVE,
        "      (CNA ZUSO ART, state PUBLISHED, published 2026-12-31, CWE-78, affected `U-7526M"
        " firmware` `0` lessThan `16.0.3.0` custom) ;",
        "      /var/lib/fleet-filter/workqueue/%s.json (source candidate-review," % CVE,
        "      cvss CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N 10.0 CRITICAL, epss 0.023, kev false,",
        "      matched_via product-catalog; reference_code empty, so the request set is",
        "      gen_store_entry.PROVENANCE rather than a published PoC) ;",
        "      https://www.icpdas.com/en/download/file.php?num=5539 (the vendor's version history,",
        "      line 04 of the 16.0.3.0 entry names this CVE; kept at",
        "      lab/icpdas-128803/ref/vendor-release-note.txt) ;",
        "      https://www.icpdas.com/en/product/U-7526M ;",
        "      config/product-catalog.yaml (vendor key `icp_das_co.,_ltd./u-7526m_firmware`) ;",
        "      lab/icpdas-128803/ - the victim pair, its route table and every measured run",
        "      cited here",
        "    class: exploit",
        "    # `app`, not `module`: the shell command is executed by the U-7526M's own HTTP",
        "    # application (the firmware's web server and its SetHostname handler), not by a server module",
        "    # and not by the HTTP parser, so refusing the request is a real mitigation as well as",
        "    # deception - docs/spec/DETECTION-INPUTS.md section 3a's distinction, the wording",
        "    # lab/trendnet-155980 and lab/dlink-151073 use for appliances whose web surface is the",
        "    # vulnerable program.",
        "    vuln_layer: app",
        "    # `generic_slow` rather than `slow_404_app_shaped`: the fixed firmware still answers the",
        "    # SetHostname call (the value is quoted, the status is unchanged), so there is no app-shaped",
        "    # error this entry could serve honestly, and `slow_400` would claim a status the",
        "    # emulator never returns. The measured pair answers 200 on both arms and the entry says",
        "    # so instead of inventing a 404 (docs/spec/DETECTION-INPUTS.md section 4: the tarpit has",
        "    # to answer the exploit correctly, not merely slowly).",
        "    response_profile_default: generic_slow",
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
    for variant in VARIANTS:
        lines += ["      # " + line if line.strip() else "      #" for line in variant["comment"]]
        lines.append("      - name: %s" % variant["name"])
        lines.append("        tier: [%s]" % ", ".join(str(t) for t in variant["tier"]))
        lines.append("        match:")
        if "uri_regex" in variant["match"]:
            lines.append("          uri_regex: '%s'" % variant["match"]["uri_regex"])
        if "method" in variant["match"]:
            lines.append("          method: [%s]" % ", ".join('"%s"' % m
                                                              for m in variant["match"]["method"]))
        if "body_marker" in variant["match"]:
            lines.append("          body_marker: %s" % json.dumps(variant["match"]["body_marker"]))
        if variant["prefixes"]:
            lines.append("        # Declared so bin/render-gateway-detection.py can project the variant")
            lines.append("        # into gateway prefixes; every entry here is a literal prefix of a")
            lines.append("        # positive fixture of this variant (the rule at")
            lines.append("        # bin/render-gateway-detection.py:188).")
            lines.append("        gateway_prefixes:")
            for prefix in variant["prefixes"]:
                lines.append("          - %s" % json.dumps(prefix))
        lines.append("        response_profile: generic_slow")
        lines.append("        verdict_to_report: vulnerable")
        lines.append("        inline_deception:")
        lines.append("          verdict: vulnerable")
        lines.append("          ttl: 604800")
        lines.append("        tests:")
        positives, negatives = fixtures(variant)
        body_variant = "body_marker" in variant["match"]
        lines.append("          positive:")
        for fixture in positives:
            lines.append("            - %s" % _fixture_text(fixture, body_variant))
        lines.append("          negative:")
        for fixture in negatives:
            lines.append("            - %s" % _fixture_text(fixture, body_variant))
        if "method" in variant["match"]:
            lines.append("          # the two methods the route table answers for this path; the")
            lines.append("          # gateway prefix cannot carry a method, so the pair is recorded")
            lines.append("          # here (the treatment lab/papercut-160619 gives device_rpc_path).")
        lines += ["        verify: >-"] + _wrap(_variant_verify(variant), "          ")
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def _fixture_text(fixture, body_variant):
    """Render one fixture the way the sibling entries do: quoted, with the route's note as a comment."""
    note = ""
    for row in routes():
        candidate = row["body"] if body_variant else row["target"]
        if candidate == fixture and row["note"]:
            note = "  # %s" % row["note"]
            break
    if body_variant:
        return "%s%s" % (json.dumps(fixture), note)
    return "%s%s" % (fixture, note)


def _variant_verify(variant):
    """One prose paragraph per variant: what was measured, on which arm, and what the gateway did."""
    measured = _measured()
    if measured.startswith("RUN-PENDING"):
        return ("PENDING lab/icpdas-128803/poc.py has not written measurements.json yet, so this"
                " entry cannot be published; the verify text is generated from the measurement file,"
                " never typed (the rule lab/vnu-161211/gen_store_entry.py documents).")
    with open(MEASUREMENTS, encoding="utf-8") as handle:
        data = json.load(handle)
    arms = data.get("arms", {})
    parts = ["MEASURED %s:" % measured]
    for role in ("vuln", "patched"):
        arm = arms.get(role, {})
        parts.append(
            "the %s arm (%s, %s:%s) matched %s/%s declared rows and answered the reference request"
            " %s with %s (%s bytes, body sha256 %s);"
            % (role, arm.get("image"), arm.get("host"), arm.get("port"), arm.get("matched"),
               arm.get("rows"), arm.get("request"), arm.get("status"), arm.get("bytes"),
               arm.get("sha256")))
    gateway = data.get("gateway_ab")
    if gateway:
        parts.append("through the gateway with this entry %s of %s probes were answered inline and %s"
                     " claims were filed (policy sha256 %s); without it %s of %s and %s claims"
                     " (policy sha256 %s)."
                     % (gateway.get("inline_with"), gateway.get("probes"), gateway.get("claims_with"),
                        gateway.get("with_policy_sha256"), gateway.get("inline_without"),
                        gateway.get("probes"), gateway.get("claims_without"),
                        gateway.get("without_policy_sha256")))
    else:
        parts.append("the gateway A/B has not been run yet (lab/icpdas-128803/gw-ab.py --direct),"
                     " so the numbers above are the victim-side measurement only.")
    if variant["name"] == T:
        parts.append("the reference response is graded on its body, not its status: the vulnerable"
                     " arm's answer carries the output of the injected `id` (the alpine base image's"
                     " own uid=0(root) bytes, which the Containerfile compares with the image's real"
                     " `id` output) and the fixed arm's answer carries the value quoted back as"
                     " data. The `u7526m&&echo pwned` row is the portable twin: its bytes do not depend"
                     " on the image, so --execute proves execution on any host and not only in the"
                     " build that records the uid= line.")
    return " ".join(parts)


def _wrap(text, pad, width=94):
    out, line = [], ""
    for word in text.split():
        if len(line) + len(word) + 1 > width:
            out.append(pad + line)
            line = word
        else:
            line = word if not line else line + " " + word
    if line:
        out.append(pad + line)
    return out


def locate(text, entry_id):
    """(start, end) of one entry's rendered block, including the comment header above it.

    Copied from lab/vnu-161211/gen_store_entry.py, including its two documented fixes (the
    length-vs-offset bug of friction-105 and the `\\n  - id:` leading newline that stops matching a
    name appearing inside another entry's `cve:` field).
    """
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
    # `before_next` starts at `start`, so the sum is the block's *length*, not an offset
    # (friction-105: lab/catdv-156441/gen_store_entry.py used the length as an absolute offset).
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
    detail = ("store sha256=%s entry sha256=%s (%s: %d bytes) %s"
              % (store_sha256(), hashlib.sha256(rendered.encode()).hexdigest(), CVE, end - start,
                 "matches" if ok else "differs from what gen_store_entry.py renders (%d bytes)"
                 % len(rendered)))
    return ok, detail


def write_store():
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
    return rendered


# ---------------------------------------------------------------------------------------------
# app/routes.json, app/arms/*.json, arms.tsv, session-probes.json
# ---------------------------------------------------------------------------------------------
def check_app():
    """app/routes.json and app/arms/*.json must be byte-identical to what app/sethostnameapi.py renders."""
    rendered_routes = sethostnameapi.render_routes()
    problems = []
    if os.path.isfile(ROUTES_JSON):
        with open(ROUTES_JSON, encoding="utf-8") as handle:
            if handle.read() != rendered_routes:
                problems.append("app/routes.json differs from app/sethostnameapi.py's render_routes()")
    else:
        problems.append("app/routes.json does not exist")
    for arm in ("vuln", "patched"):
        path = os.path.join(ARMS_DIR, arm + ".json")
        expected = sethostnameapi.render_arm(arm, _shipped_entry_sha256())
        if not os.path.isfile(path):
            problems.append("app/arms/%s.json does not exist" % arm)
            continue
        with open(path, encoding="utf-8") as handle:
            if handle.read() != expected:
                problems.append("app/arms/%s.json differs from app/sethostnameapi.py's render_arm(%s)"
                                % (arm, arm))
    # the victim's own self-test, run for real - it is the same command the Containerfile runs.
    for arm in ("vuln", "patched"):
        result = subprocess.run([sys.executable, os.path.join(LANE_APP, "sethostnameapi.py"), "--arm",
                                 arm, "--self-test"], capture_output=True, text=True)
        if result.returncode != 0:
            problems.append("app/sethostnameapi.py --arm %s --self-test exited %d: %s"
                            % (arm, result.returncode,
                               result.stdout.strip().replace("\n", "; ")[:400]))
    return problems


def write_app():
    os.makedirs(ARMS_DIR, exist_ok=True)
    # Every string is rendered before any file is opened for writing: app/arms/<arm>.json is a
    # dependency of nothing here, but the same pattern is what stops a generator from reading a file
    # it has already truncated (friction-158: a `--dump-arm > app/arms/vuln.json` redirect truncates
    # the file the tool then tries to read).
    entry = _shipped_entry_sha256()
    rendered = [(os.path.join(ARMS_DIR, arm + ".json"), sethostnameapi.render_arm(arm, entry))
                for arm in ("vuln", "patched")]
    routes_json = sethostnameapi.render_routes()
    written = []
    with open(ROUTES_JSON, "w", encoding="utf-8") as handle:
        handle.write(routes_json)
        written.append(ROUTES_JSON)
    for path, text in rendered:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
            written.append(path)
    return written


def _shipped_entry_sha256():
    """The entry digest the arm files record, taken from the store rather than from an arm file.

    While the store has no CVE-2026-128803 entry the answer is the empty string, which is what
    `app/sethostnameapi.py --dump-arm --entry-sha256 ""` writes, so the app and the ledger agree before
    the entry is shipped and afterwards without either side guessing (friction-158). The order
    consequence lab/halopsa-160777 records: on a fresh lane run --write-store before --write-app,
    because `--write` runs the app first and would bake the empty digest into the arm files.
    """
    if os.path.isfile(STORE) and locate(_store_text(), CVE):
        return entry_sha256()
    return ""


_STORE_CACHE = {}


def _store_text():
    if "store" not in _STORE_CACHE:
        with open(STORE, encoding="utf-8") as handle:
            _STORE_CACHE["store"] = handle.read()
    return _STORE_CACHE["store"]


def render_arms_tsv():
    return "\t".join(ARMS_COLUMNS) + "\n" + "".join(
        "\t".join(str(arm[column]) for column in ARMS_COLUMNS) + "\n" for arm in ARMS)


def check_arms_tsv():
    if not os.path.isfile(ARMS_TSV):
        return ["arms.tsv does not exist"]
    with open(ARMS_TSV, encoding="utf-8") as handle:
        return [] if handle.read() == render_arms_tsv() else ["arms.tsv differs from the ARMS table"]


def write_arms_tsv():
    with open(ARMS_TSV, "w", encoding="utf-8") as handle:
        handle.write(render_arms_tsv())
    return [ARMS_TSV]


UA = "curl/8.5.0"  # the client this lane's evidence uses; no published PoC exists to name its own UA


def source_for(index):
    """The loopback address of probe `index` - one per probe, and one that parses as an address.

    Two rules and one failure class behind them. Fresh, because the gateway quarantines per source
    (`on_quarantined = \"inline\"`, `map_memo_ttl = 300`), so probes that share an address measure
    the quarantine memo after the first claim rather than the rule (lab/dotnet-142748 read 40 rows
    as 40 claims when the first row decided all 40). Valid, because friction-107: a harness
    formatted two indices into the three-octet template `\"127.0.0.%d.%d\"` and produced
    `127.0.0.2.2`, which no client can bind, and every row came back `no-response` while the run
    exited 0.
    """
    if index > 253:
        raise ValueError("%s: probe index %d is past 127.0.1.254" % (CVE, index))
    return "127.0.1.%d" % (index + 1)


def render_probes():
    """session-probes.json: one probe per declared row, grouped baseline/<variant>/after.

    The list is generated from the route table rather than typed (friction-97: a lane that probes
    paths the ledger does not declare, or declares paths it never probes). The `after` group is not
    decoration: bin/lab-session.py only runs the controller's spool drain when a group named
    exactly `after` exists, so a lane that omits it records a session with `drains: 0`.
    """
    probes = []
    groups = {}
    for row in routes():
        group = "baseline" if not row["variants"] else ",".join(row["variants"])
        groups.setdefault(group, []).append(row)
    order = ["baseline"] + [v["name"] for v in VARIANTS] + [n for n in sorted(groups)
                                                            if n not in ["baseline"] + [v["name"] for v in VARIANTS]]
    for group in order:
        for row in groups.get(group, []):
            probes.append({"group": group, "method": row["method"], "path": row["target"],
                           "ua": row["request_headers"].get("user-agent", UA), "data": row["body"],
                           "content_type": row.get("content_type", ""),
                           "headers": row["request_headers"],
                           "source": source_for(len(probes)), "note": row["note"]})
    # The `after` group: the reference request again from the address the spool just claimed, plus
    # one path the entry says nothing about from that same address (answered by the quarantined
    # profile, which is what inline_deception promises), plus an unclaimed address still getting the
    # origin's own answer - the control side of the deployment record.
    after = []
    for row in routes():
        if T in row["variants"] and row["method"] == "POST":
            after.append({"group": "after", "method": "POST", "path": row["target"],
                          "ua": row["request_headers"].get("user-agent", UA),
                          "data": row["body"], "content_type": row.get("content_type", ""),
                          "headers": row["request_headers"], "source": "127.0.1.1",
                          "note": "after the drain: the exploit request again from the now-claimed"
                                  " address; the rule still matches, so the answer comes from the"
                                  " detection profile rather than from the victim"})
            break
    after.append({"group": "after", "method": "GET", "path": "/", "ua": UA, "data": "",
                  "content_type": "", "headers": {}, "source": "127.0.1.1",
                  "note": "after the drain: a path the entry says nothing about, from the claimed"
                          " address - the map now holds 127.0.1.1, so this is answered by the"
                          " quarantined profile (a drip), not by the web UI"})
    after.append({"group": "after", "method": "GET", "path": "/favicon.ico", "ua": UA, "data": "",
                  "content_type": "", "headers": {}, "source": "127.0.1.2",
                  "note": "after the drain: an unclaimed address still gets the origin's own answer"
                          " for /favicon.ico - the control side of the deployment record, proving"
                          " the claim written for 127.0.1.1 did not spread to every source"})
    return json.dumps(probes + after, indent=1) + "\n"


def check_probes():
    if not os.path.isfile(PROBES_JSON):
        return ["session-probes.json does not exist"]
    with open(PROBES_JSON, encoding="utf-8") as handle:
        shipped = handle.read()
    return [] if shipped == render_probes() else ["session-probes.json differs from the route table"]


def write_probes():
    with open(PROBES_JSON, "w", encoding="utf-8") as handle:
        handle.write(render_probes())
    return [PROBES_JSON]


# ---------------------------------------------------------------------------------------------
# lab/manifest.json (shared across every lane, so it is patched textually, never re-rendered)
# ---------------------------------------------------------------------------------------------
def lab_manifest_entries():
    return [
        {"container": arm["container"], "image": arm["image"], "version": arm["version"],
         "cve": CVE, "ports": [int(arm["port"])],
         "note": "The %s arm of lab/icpdas-128803 (ICP DAS U-7526M firmware %s, emulated from"
                 " app/sethostnameapi.py because the firmware ships as a password-protected ARM"
                 " application archive and there is no container image of it -"
                 " lab/apps/icp-das.md); built and run by lab/icpdas-128803/provision.sh with"
                 " sudo -n podman%s"
                 % (arm["role"], arm["version"],
                    "" if arm["role"] == "vuln" else ", the fixed twin")}
        for arm in ARMS
    ]


def check_lab_manifest():
    """Check the two containers are declared, without rewriting a file this lane does not own.

    bin/exploit-regress.py requires the ledger's `victim` {host, version} pair to match a host plus
    an `expected[].version` in lab/manifest.json, so this lane's ledger entry cannot name
    ff-apache02:8207/8208 unless the host manifest declares them; `--check-lab` is that rule checked
    before the release gate instead of by it.
    """
    with open(LAB_MANIFEST, encoding="utf-8") as handle:
        data = json.load(handle)
    hosts = {host["name"]: host for host in data.get("hosts", [])}
    problems = []
    for arm, entry in zip(ARMS, lab_manifest_entries()):
        host = hosts.get(arm["host"])
        if host is None:
            problems.append("lab/manifest.json has no host named %s" % arm["host"])
            continue
        declared = [e for e in host.get("expected", []) if e.get("container") == entry["container"]]
        if not declared:
            problems.append("lab/manifest.json: %s is not in %s's expected list"
                            % (entry["container"], host["name"]))
        elif declared[0] != entry:
            problems.append("lab/manifest.json: %s differs from what this lane renders (%s)"
                            % (entry["container"], json.dumps(declared[0], sort_keys=True)))
    return problems


def _match_bracket(text, open_at):
    """The index of the `]` that closes the `[` at `open_at` (strings are skipped, so a `]` inside a
    container name cannot end the array)."""
    depth = 0
    index = open_at
    in_string = False
    escaped = False
    while index < len(text):
        char = text[index]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    raise ValueError("unbalanced [ at %d" % open_at)


def write_lab_manifest():
    """Insert the two arm rows into lab/manifest.json, textually.

    lab/manifest.json is shared by every lane and is not byte-identical to json.dumps of its own
    parse, so re-rendering the whole file would rewrite other lanes' rows for no reason; vnu and
    catdv-156441 splice, and this generator splices (check_lab_manifest is the counterpart).
    """
    with open(LAB_MANIFEST, encoding="utf-8") as handle:
        text = handle.read()
    for arm, entry in zip(ARMS, lab_manifest_entries()):
        if '"%s"' % entry["container"] in text:
            continue
        host_at = text.index('"name": "%s"' % arm["host"])
        expected_at = text.index('"expected": [', host_at)
        close = _match_bracket(text, text.index("[", expected_at))
        block = "\n".join("    " + line for line in json.dumps(entry, indent=1).split("\n"))
        text = text[:close] + ",\n" + block + text[close:]
    with open(LAB_MANIFEST, "w", encoding="utf-8") as handle:
        handle.write(text)
    return [LAB_MANIFEST]


# ---------------------------------------------------------------------------------------------
# the ledger entry
# ---------------------------------------------------------------------------------------------
def check_manifest():
    """Existence and required fields only: this lane's ledger entry is authored, not rendered.

    The manifest carries corrections, a deployment block and a proof block no generator can invent,
    so --check-manifest checks the fields bin/exploit-regress.py requires and --write-manifest
    refuses to overwrite an entry it did not author (the vnu/mt-139968 division of labour).
    """
    if not os.path.isfile(MANIFEST):
        return ["%s does not exist" % MANIFEST]
    with open(MANIFEST, encoding="utf-8") as handle:
        try:
            data = json.load(handle)
        except ValueError as error:
            return ["%s is not valid JSON: %s" % (MANIFEST, error)]
    required = ["id", "schema", "status", "layer", "title", "signatures", "sessions", "next"]
    return ["%s: missing %s" % (MANIFEST, field) for field in required if field not in data]


def write_manifest():
    if os.path.isfile(MANIFEST):
        return [MANIFEST]
    print("note: %s is authored by hand on this lane (lab/vnu-161211 and lab/mt-139968 show the"
          " rendered pattern); nothing written" % MANIFEST)
    return []


# ---------------------------------------------------------------------------------------------
# The command names, written out as the strings this file accepts rather than assembled at runtime.
# bin/store-sync.py decides which comparison a lane can be judged by by reading the quoted literal
# "--check-sync" (or "--check") out of the generator source - bin/store-sync.py:225, which says so
# because asking `--help` would mean running the generator and `add_argument(` alone misses the
# hand-rolled parsers. A name built with `"--" + kind` therefore had no literal to find, and the
# lane read `no-check` on a tree whose `--check-sync` passes (friction-251).
# ---------------------------------------------------------------------------------------------
CHECK_FLAGS = ("--check", "--check-sync", "--check-app", "--check-arms", "--check-probes",
               "--check-manifest", "--check-lab", "--check-render", "--check-tests")
WRITE_FLAGS = ("--write", "--write-store", "--write-app", "--write-arms", "--write-probes",
               "--write-manifest", "--write-lab")
KINDS = [flag[2:] for flag in CHECK_FLAGS + WRITE_FLAGS]


def check(kind):
    if kind in ("check", "check-sync"):
        return check_store()
    if kind == "check-tests":
        # tests/unit/test_signatures.py is the store's own validator and the check.sh gate this lane
        # will be judged by; it skips itself (exit 0) when PyYAML is missing, as that gate does.
        result = subprocess.run([sys.executable, SIGNATURE_TESTS], capture_output=True, text=True)
        out = (result.stdout + result.stderr).strip().replace("\n", "; ")
        return result.returncode == 0, "tests/unit/test_signatures.py (%d): %s" % (
            result.returncode, out[:500])
    if kind == "check-render":
        result = subprocess.run([sys.executable, RENDERER, "--store", STORE, "--stdout", "--only",
                                 CVE], capture_output=True, text=True)
        if result.returncode == 0:
            return True, "render-gateway-detection.py renders %s (stdout %d bytes)" % (
                CVE, len(result.stdout))
        return False, "render-gateway-detection.py failed (%d): %s%s" % (
            result.returncode, result.stdout.strip(), result.stderr.strip())
    checks = {"check-app": check_app, "check-arms": check_arms_tsv, "check_probes": check_probes,
              "check-probes": check_probes, "check-manifest": check_manifest,
              "check-lab": check_lab_manifest}
    problems = checks[kind]()
    return (not problems), (kind + ": " + ("ok" if not problems else "; ".join(problems)))


def write(kind):
    writers = {"write": None, "write-store": write_store, "write-app": write_app,
               "write-arms": write_arms_tsv, "write-probes": write_probes,
               "write-manifest": write_manifest, "write-lab": write_lab_manifest}
    if kind == "write":
        # Order matters (lab/mt-139968/gen_store_entry.py, lab/halopsa-160777/gen_store_entry.py):
        # on a fresh lane --write runs write_app first, and write_app needs the store's digest, so on
        # this lane --write-store must be run before --write (or before --write-app) the first time,
        # otherwise app/arms/*.json ship with an empty entry_sha256 while the store has an entry.
        written = []
        written += write_app()
        written += write_arms_tsv()
        written += write_probes()
        written += [write_store()]
        written += write_lab_manifest()
        written += write_manifest()
        return written
    result = writers[kind]()
    # write_store returns the rendered text, the other writers return paths; main() prints one line
    # per artefact, so a str must be wrapped, not iterated (a str return from --write-store printed
    # one "wrote <char>" line per character until this line was added).
    return [result] if isinstance(result, str) else result


def main(argv=None):
    parser = argparse.ArgumentParser(description="ICP DAS CVE-2026-128803 artefact generator")
    for flag in CHECK_FLAGS + WRITE_FLAGS:
        parser.add_argument(flag, dest=flag[2:], action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--dump-entry", action="store_true")
    parser.add_argument("--dump-app", action="store_true")
    parser.add_argument("--dump-probes", action="store_true")
    args = parser.parse_args(argv)

    # The variant table is checked on every invocation, including --dump-entry: a wrong prefix or an
    # unmatched fixture should fail the command that made it, not a gate run hours later.
    problems = check_variants()
    if problems:
        for problem in problems:
            print("VARIANT %s" % problem)
        return 1

    if args.dump_entry:
        sys.stdout.write(render_entry())
        return 0
    if args.dump_app:
        sys.stdout.write(sethostnameapi.render_routes())
        return 0
    if args.dump_probes:
        sys.stdout.write(render_probes())
        return 0

    selected = [kind for kind in KINDS if getattr(args, kind)]
    if not selected:
        parser.error("nothing to do (try --check or --write)")
    status = 0
    for kind in selected:
        if kind.startswith("write"):
            for path in write(kind):
                print("wrote %s" % path)
            _STORE_CACHE.clear()
        else:
            ok, detail = check(kind)
            print(("OK " if ok else "FAIL ") + detail)
            status = status or (0 if ok else 1)
    return status


if __name__ == "__main__":
    sys.exit(main())
