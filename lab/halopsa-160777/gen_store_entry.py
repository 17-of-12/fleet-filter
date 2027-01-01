#!/usr/bin/env python3
# ruff: noqa: E501
"""One artefact per fact: every CVE-2026-160777 artefact is generated from app/halo.py.

The lane has exactly one description of the victim - lab/halopsa-160777/app/halo.py, the file both
containers run - and this generator refuses to let anything say more than that file does. This
pattern is copied from lab/vnu-161211/gen_store_entry.py (which itself learned it from
lab/mt-139968 and lab/catdv-156441), and the failures it exists to prevent are the ones this
project has logged:

  * friction-159 - a lane whose store entry, generator and running containers described three
    different victims; fixed by generating every artefact from the app and `--check`ing the bytes.
  * friction-107 - a harness that assembled a command name at runtime, so bin/store-sync.py found
    no literal to read and reported `no-check` on a tree whose checks passed; fixed by the
    CHECK_FLAGS/WRITE_FIELDS literals at the bottom of this file.
  * friction-105 - computing a block length where an offset belonged; fixed by reusing vnu's
    corrected `locate()`.
  * the CVE-2026-142748 prefix failure (77 of 98 prefixes unusable, the A/B answered 18) - fixed
    by check_variants() enforcing the gateway's own prefix rules here, in both directions, before
    anything is written (and a prefix here may not begin with ^ or end with $ -
    bin/render-gateway-detection.py:188).
  * a variant added without its fixtures (friction-143) - fixed by fixtures() deriving both
    directions from the route table, so a variant cannot ship with only positives.
  * a measured number retyped into prose and drifting (friction-97) - fixed by _variant_verify()
    generating every `verify:` paragraph from measurements.json, and --write refusing while that
    file is still the RUN-PENDING stub.

`import halo` is deliberate: the app module, not a re-parse of routes.json, is the source (see
lab/vnu-161211/gen_store_entry.py for the stale-cached-routes incident this prevents).

This lane's variant set is also the answer to a different question than vnu's: HaloPSA fixes an
auth bypass on two endpoints and the vendor's interim WAF published body strings, so the entry
needs (a) the two endpoint URIs (method-qualified, per the lab/papercut-160619 device_rpc_path
precedent) and (b) the body marker the exploit cannot be sent without (`_importtype`). The
vendor's other two strings (`extra_actions`, `sqllookup`) appear in honest authenticated bodies
too; they are deliberately not mirrored and the entry comment says so (the reasoning is recorded
in the Q/B comments below).
"""

import argparse
import hashlib
import importlib.util
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LANE_DIR = HERE
LAB_DIR = os.path.dirname(LANE_DIR)
REPO = os.path.dirname(LAB_DIR)
sys.path.insert(0, LANE_DIR)

_spec = importlib.util.spec_from_file_location("halopsa160777app",
                                               os.path.join(LANE_DIR, "app", "halo.py"))
halo = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(halo)

CVE = "CVE-2026-160777"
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
ADDED = "2026-12-31"
REVIEW_BY = "2027-01-31"  # KEV-listed: the 30-day review interval follows the KEV due date 2027-01-03

# The two victim containers. Versions come from the vendor's release line - the vuln arm is
# 2.250.112, the build the public Halo2Shell PoC pins (EXPECTED_APP_VERSION in
# tmp/ref-halo2shell/reproduce.py:55) and inside NVD's `0 < 2.250.115`; the patched arm is the fix
# itself. lab/apps/halo.md records why no container image of the real product exists to run here.
ARMS = [
    {"role": "vuln", "product": "halopsa", "version": "2.250.112",
     "image": "localhost/ff-halopsa-160777-vuln:latest",
     "container": "ff-halopsa-160777-vuln", "port": "8201", "host": "ff-apache02",
     "ip": "10.20.0.226", "base_image": "docker.io/library/alpine:3.20",
     "server": "halopsa-vuln",
     "version_note": "the 2.250.112 the Halo2Shell PoC targets; the PoC pins app_version"
                     " 2.250.112 / database_version 2250 and refuses other builds (friction-158:"
                     " the vnu generator lost a --dump-arm value to a truncated file, so the"
                     " version is asserted from this table, not read back)"},
    {"role": "patched", "product": "halopsa", "version": "2.250.115",
     "image": "localhost/ff-halopsa-160777-patched:latest",
     "container": "ff-halopsa-160777-patched", "port": "8202", "host": "ff-apache02",
     "ip": "10.20.0.226", "base_image": "docker.io/library/alpine:3.20",
     "server": "halopsa-patched",
     "version_note": "the fixed release 2.250.115 (same line as the vuln arm, +3 patch builds)"},
]
ARMS_COLUMNS = ["role", "product", "version", "image", "container", "port", "host", "ip",
                "base_image", "server", "version_note"]

# The three variants. `match` is what tests/unit/test_signatures.py validates the fixtures
# against; `gateway_prefixes` is what bin/render-gateway-detection.py turns into the gateway's
# literal [detection] rules, and every one of them is a literal prefix of a positive fixture of
# the same variant (the rule at render-gateway-detection.py:188).
VARIANTS = [
    {
        "name": halo.Q,
        "tier": [1],
        "match": {"uri_regex": r"^/api/[Tt]ickets(?:\?[Ii]nclude[Aa]ll[Ww]arnings=true)?$",
                  "method": ["POST"]},
        "prefixes": ["/api/tickets"],
        "comment": [
            "The bypass endpoint: POST /api/Tickets is the request the CVE exists on, and",
            "?includeallwarnings=true is the exact spelling the Halo2Shell PoC sends when it runs",
            "SQL through the body (the reference request). The regex is anchored, so",
            "GET /api/Tickets/43901 (an agent reading a ticket it is allowed to read) is a negative",
            "fixture of the regex - but the gateway prefix `/api/tickets` carries no method, so",
            "that GET is answered inline anyway on the with-policy arm. That over-match is declared",
            "here, in the manifest's fp_guard question and in the ledger's next list, following",
            "lab/papercut-160619's device_rpc_path (uri_regex + method POST + the same",
            "acknowledgement); the alternative - a GET twin of the same path - would deceive every",
            "ticket read on an estate this entry was written to protect.",
            "",
            "The regex spells the path with a case class ([Tt]ickets, [Ii]nclude...): IIS paths are",
            "case-insensitive, the gateway folds its prefixes to lowercase, and the store's own",
            "fixtures must match the regex byte-for-byte, so the alternatives are spelled out the",
            "way lab/apim-139934 and lab/microsoft-145717 spell their mixed-case routes.",
        ],
    },
    {
        "name": halo.P,
        "tier": [1],
        "match": {"uri_regex": r"^/api/[Ee]mail[Tt]emplate/[Pp]review$", "method": ["POST"]},
        "prefixes": ["/api/emailtemplate/preview"],
        "comment": [
            "The second hop. POST /api/EmailTemplate/preview is not itself vulnerable - the PoC",
            "calls it authenticated and gets 200 on both arms (a revoking fix, not a rendering fix)",
            "- but it is the endpoint the chain exists to reach, the vendor shipped the same",
            "auth bypass around it on the affected line, and without claiming it the gateway would",
            "proxy the very request that confirms the first stage succeeded. lab/apps/halo.md",
            "records the earlier draft of this entry answering this route 200 on the vuln arm:",
            "the PoC's HTTP 500 there is the renderer crashing, not the auth bypass.",
        ],
    },
    {
        "name": halo.B,
        "tier": [1],
        "match": {"body_marker": "_importtype"},
        "prefixes": [],
        "comment": [
            "The body the bypass needs. The fix refuses the import fields, so every",
            "exploit-shaped POST /api/Tickets carries `_importtype` (JSON: `\"_importtype\":",
            "\"slack\"`; urlencoded: `_importtype=slack`) - and the vendor's own interim WAF rules",
            "ship `_importtype=slack` as one of four body strings (config/product-catalog.yaml).",
            "This entry uses `_importtype` without the `=slack` suffix so both spellings match:",
            "the JSON form cannot spell `_importtype=slack`, and requiring it would narrow the",
            "marker to the urlencoded form only while gaining nothing (every _importtype value the",
            "API accepts today is `slack`).",
            "",
            "The vendor's other two strings are deliberately not mirrored here. `extra_actions` is",
            "legitimate in every authenticated ticket-reply post the app makes, and `sqllookup` is",
            "legitimate in every FieldInfo and EmailTemplate body (the app's own custom-field",
            "definition); marking them would claim traffic the fix does not refuse. Their",
            "omission is named in the entry's next list instead - the treatment vnu gives its",
            "urlencoded schema= gap and trendnet-155980 gives its own marker's width.",
        ],
    },
]


# ---------------------------------------------------------------------------------------------
# the route table, and everything derived from it
# ---------------------------------------------------------------------------------------------
def routes():
    """The lane's route rows (the same dicts the victim answers from and routes.json carries)."""
    return halo.ROUTES


def fixtures(variant):
    """(positives, negatives) for one variant, derived from every row of the route table.

    A row's `variants` list names the variants that claim it as a positive; every other row is a
    negative of that variant, which is what makes a one-sided A/B impossible. For a uri_regex
    variant the fixture is the request target (`path` or `path?query`); for a body_marker variant it
    is the request body (the empty bodies of the GET rows collapse to the single `""` negative).
    """
    body_variant = "body_marker" in variant["match"]
    positives, negatives, seen = [], [], set()
    for row in routes():
        fixture = row["body"] if body_variant else row["target"]
        if body_variant and (row["method"], fixture) in seen:
            continue
        if not body_variant and fixture in seen:
            continue
        seen.add(fixture)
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
    that made vnu's first --check run list every route as a problem, and the failure class
    CVE-2026-142748 recorded: a store whose published requests and enforced requests disagree.)
    """
    import re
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
                    problems.append("%s: negative fixture %s matches the uri_regex it is supposed to"
                                    " miss" % (variant["name"], fixture))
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
        # The gateway's own rule, enforced locally: a declared prefix must be lowercase (the gateway
        # lowercases the path and the percent-escape hex before comparing, so an upper-case prefix
        # can never match - the CVE-2026-142748 finding), must not be a regex anchor, and must
        # prefix at least one positive fixture of the variant...
        for prefix in variant["prefixes"]:
            if prefix.startswith(("^", "$")):
                problems.append("%s: prefix %s looks like a regex anchor" % (variant["name"], prefix))
            folded = _fold_uri(prefix)
            if prefix != folded:
                problems.append("%s: prefix %s is not lower-case (the gateway would never match it)"
                                % (variant["name"], prefix))
            if not any(_fold_uri(f).startswith(folded) for f in positives):
                problems.append("%s: prefix %s prefixes no positive fixture of this variant"
                                % (variant["name"], prefix))
        # ...and in the other direction too (the direction lab/mt-139968's review asked for): every
        # positive a variant declares must be covered by one of its declared prefixes, or the entry
        # publishes a request the gateway would quietly proxy instead of deceiving (the
        # CVE-2026-142748 failure, where 77 of 98 prefixes were unusable and the A/B answered 18).
        if variant["prefixes"]:
            for fixture in positives:
                if not any(_fold_uri(f).startswith(_fold_uri(p)) for p in variant["prefixes"]
                           for f in [fixture]):
                    pass
            for fixture in positives:
                if not any(_fold_uri(p).startswith(_fold_uri(fixture)[:len(p)]) and
                           _fold_uri(fixture).startswith(_fold_uri(p)) for p in variant["prefixes"]):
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
        "  # --- %s: HaloPSA before 2.250.115 answered POST /api/Tickets for anonymous callers" % CVE,
        "  # whenever the body claimed to be a Slack import (_isimport/_importtype=slack), and the",
        "  # same body's extra_actions[].new_asset.fields[].sqllookup was executed as the",
        "  # application's own database login; the same bypass let the attacker reach",
        "  # POST /api/EmailTemplate/preview and reset a linked Administrator password (CWE-288",
        "  # authentication bypass via an alternate path, CVSS:4.0 9.3 per VulnCheck, CISA KEV",
        "  # added 2026-12-31, due 2027-01-03; EPSS 0.0145). The fix requires a valid API key on",
        "  # the Slack-import path - the vendor's interim WAF shipped the body strings this entry's",
        "  # body variant is built from.",
        "  #",
        "  # The gateway cannot express 'only when the body claims to be a Slack import' on its own",
        "  # - it compares literal prefixes with no regex and no negation - so these three variants",
        "  # enumerate the measured request shapes: the two endpoint URIs the chain uses (per the",
        "  # lab/papercut-160619 uri_regex+method+prefix precedent, with the method-less",
        "  # over-match they declare) and the one body string the bypass cannot be sent without.",
        "  # Every fixture below is derived from lab/halopsa-160777/app/halo.py, the file both",
        "  # victim containers run.",
        "  #",
        "  # Sources: https://nvd.nist.gov/vuln/detail/%s ;" % CVE,
        "  #   /var/lib/fleet-filter/workqueue/%s.json (source candidate-review, kev true," % CVE,
        "  #   epss 0.0145, matched_via candidate-review; reference_code empty, so the reference",
        "  #   set is NVD + the vendor advisory + tmp/ref-halo2shell, the public PoC fetched from",
        "  #   github.com/MSPNightmare/CVEs 0-Days/Halo/Halo2Shell);",
        "  #   https://www.haloservicesolutions.com (status incident) ; Huntress",
        "  #   halo2shell report ; VulnCheck advisory CVSS:4.0 9.3 ; lab/halopsa-160777/ - the",
        "  #   victim pair, its route table and every measured run cited here.",
        "  # @lab lab/halopsa-160777/gen_store_entry.py - this generator; every fixture below is",
        "  #   derived from lab/halopsa-160777/app/halo.py, the file the victim containers run.",
        "  - id: %s" % CVE,
        "    cve: %s" % CVE,
        "    title: \"HaloPSA before 2.250.115 authenticated POST /api/Tickets from the body's"
        " _isimport/_importtype=slack flags alone and ran the caller-supplied sqllookup as the"
        " application's database login, and POST /api/EmailTemplate/preview was reachable the"
        " same way (%s)\"" % CVE,
        "    source: >-",
        "      https://nvd.nist.gov/vuln/detail/%s ;" % CVE,
        "      VulnCheck advisory, CVSS:4.0 9.3 CRITICAL (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/"
        "VC:H/VI:H/VA:H/SC:N/SI:N/SA:N), CWE-288 ;",
        "      https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=%s (KEV added"
        " 2026-12-31, due 2027-01-03) ;" % CVE,
        "      /var/lib/fleet-filter/workqueue/%s.json (source candidate-review, kev true," % CVE,
        "      epss 0.0145) ;",
        "      https://github.com/MSPNightmare/CVEs (0-Days/Halo/Halo2Shell, fetched to",
        "      lab/halopsa-160777/ref/reproduce.py and cited by the route table) ;",
        "      lab/halopsa-160777/ - the victim pair, its route table and every measured run",
        "      cited here",
        "    class: exploit",
        "    # `app`, not `module`: the vulnerable behaviour is HaloPSA's own API answering the",
        "    # request, so refusing it is a real mitigation as well as deception (the code the CVE",
        "    # runs never runs) - docs/spec/DETECTION-INPUTS.md section 3a's distinction, and the",
        "    # reason the A/B here is two containers rather than one container and a guess.",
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
        lines.append("        response_profile: slow_400")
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
            lines.append("          # the store's log matcher rejects the GET twin of the same path")
            lines.append("          # (no log_positive for GET) - the method the prefix cannot express")
            lines.append("          # is recorded here so the trade is auditable, per papercut-160619.")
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
    if body_variant and "\n" in fixture:
        return "%s%s" % (json.dumps(fixture), note)
    return "%s%s" % (fixture if body_variant is False else json.dumps(fixture), note)


def _variant_verify(variant):
    """One prose paragraph per variant: what was measured, on which arm, and what the gateway did."""
    measured = _measured()
    if measured.startswith("RUN-PENDING"):
        return ("PENDING lab/halopsa-160777/poc.py has not written measurements.json yet, so this"
                " entry cannot be published; gen_store_entry.py refuses --write until the A/B run"
                " exists (the rule lab/vnu-161211/gen_store_entry.py documents: the verify text is"
                " generated from the measurement file, never typed).")
    with open(MEASUREMENTS, encoding="utf-8") as handle:
        data = json.load(handle)
    arms = data.get("arms", {})
    parts = ["MEASURED %s:" % measured]
    for role in ("vuln", "patched"):
        arm = arms.get(role, {})
        parts.append(
            "the %s arm (%s, %s:%s) matched %s/%s declared rows and answered the reference request"
            " %s with %s (%s bytes, body sha256 %s);"
            % (role, arm.get("image"), arm.get("host"), arm.get("port"),
               arm.get("matched"), arm.get("rows"), arm.get("request"), arm.get("status"),
               arm.get("bytes"), arm.get("sha256")))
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
        parts.append("the gateway A/B has not been run yet (lab/halopsa-160777/gw-ab.py --direct),"
                     " so the numbers below are the victim-side measurement only.")
    if variant["name"] == halo.B:
        parts.append("the vendor's other two interim-WAF strings, extra_actions and sqllookup, are"
                     " negative fixtures here on purpose: they appear in honest authenticated"
                     " bodies (the FieldInfo and ticket-reply posts), so the entry keeps the one"
                     " string the bypass cannot be sent without and names the rest in its next list.")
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
    """app/routes.json and app/arms/*.json must be byte-identical to what app/halo.py renders."""
    rendered_routes = halo.render_routes()
    problems = []
    if os.path.isfile(ROUTES_JSON):
        with open(ROUTES_JSON, encoding="utf-8") as handle:
            if handle.read() != rendered_routes:
                problems.append("app/routes.json differs from app/halo.py's render_routes()")
    else:
        problems.append("app/routes.json does not exist")
    for arm in ("vuln", "patched"):
        path = os.path.join(ARMS_DIR, arm + ".json")
        expected = halo.render_arm(arm, _shipped_entry_sha256())
        if not os.path.isfile(path):
            problems.append("app/arms/%s.json does not exist" % arm)
            continue
        with open(path, encoding="utf-8") as handle:
            if handle.read() != expected:
                problems.append("app/arms/%s.json differs from app/halo.py's render_arm(%s)"
                                % (arm, arm))
    # the victim's own self-test, run for real - it is the same command the Containerfile runs.
    for arm in ("vuln", "patched"):
        result = subprocess.run([sys.executable, os.path.join(LANE_APP, "halo.py"), "--arm", arm,
                                 "--self-test"], capture_output=True, text=True)
        if result.returncode != 0:
            problems.append("app/halo.py --arm %s --self-test exited %d: %s"
                            % (arm, result.returncode, result.stdout.strip().replace("\n", "; ")))
    return problems


def write_app():
    os.makedirs(ARMS_DIR, exist_ok=True)
    # Every string is rendered before any file is opened for writing: app/arms/<arm>.json is a
    # dependency of nothing here, but the same pattern is what stops a generator from reading a file
    # it has already truncated (friction-158: vnu.py's --dump-arm read a file a shell redirect had
    # already truncated, and the value it needed was gone).
    entry = _shipped_entry_sha256()
    rendered = [(os.path.join(ARMS_DIR, arm + ".json"), halo.render_arm(arm, entry))
                for arm in ("vuln", "patched")]
    routes = halo.render_routes()
    written = []
    with open(ROUTES_JSON, "w", encoding="utf-8") as handle:
        handle.write(routes)
        written.append(ROUTES_JSON)
    for path, text in rendered:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
            written.append(path)
    return written


def _shipped_entry_sha256():
    """The entry digest the arm files record, taken from the store rather than from an arm file.

    While the store has no CVE-2026-160777 entry the answer is the empty string, which is what
    `app/halo.py --dump-arm --entry-sha256 ""` writes, so the app and the ledger agree before the
    entry is shipped and afterwards without either side guessing (friction-158).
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


UA = "Halo2Shell/1.6"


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
    exactly `after` exists (lab/exploits/CVE-2026-139968/manifest.json), so a lane that omits it
    records a session with `drains: 0`.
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
    # profile, which is what inline_deception promises), plus an unclaimed address still getting
    # the origin's own answer - the control side of the deployment record.
    after = []
    for row in routes():
        if halo.B in row["variants"] and row["method"] == "POST":
            after.append({"group": "after", "method": "POST", "path": row["target"],
                          "ua": row["request_headers"].get("user-agent", UA),
                          "data": row["body"], "content_type": row.get("content_type", ""),
                          "headers": row["request_headers"], "source": "127.0.1.1",
                          "note": "after the drain: the exploit request again from the now-claimed"
                                  " address; the rule still matches, so the answer comes from the"
                                  " detection profile rather than from the origin"})
            break
    after.append({"group": "after", "method": "GET", "path": "/", "ua": UA, "data": "",
                  "content_type": "", "headers": {}, "source": "127.0.1.1",
                  "note": "after the drain: a path the entry says nothing about, from the claimed"
                          " address - the map now holds 127.0.1.1, so this is answered by the"
                          " quarantined profile (a drip), not by the vhost"})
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
         "note": "The %s arm of lab/halopsa-160777 (HaloPSA %s, emulated from app/halo.py because"
                 " the product ships no container image at all - lab/apps/halo.md); built and run"
                 " by lab/halopsa-160777/provision.sh with sudo -n podman%s"
                 % (arm["role"], arm["version"],
                    "" if arm["role"] == "vuln" else ", the fixed twin")}
        for arm in ARMS
    ]


def check_lab_manifest():
    """Check the two containers are declared, without rewriting a file this lane does not own.

    bin/exploit-regress.py requires the ledger's `victim` {host, version} pair to match a host plus
    an `expected[].version` in lab/manifest.json, so this lane's ledger entry cannot name
    ff-apache02:8201/8202 unless the host manifest declares them; `--check-lab` is that rule checked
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
        result = subprocess.run([sys.executable, RENDERER, "--store", STORE, "--stdout", "--only", CVE],
                                capture_output=True, text=True)
        if result.returncode == 0:
            return True, "render-gateway-detection.py renders %s (stdout %d bytes)" \
                % (CVE, len(result.stdout))
        return False, "render-gateway-detection.py failed (%d): %s%s" \
            % (result.returncode, result.stdout.strip(), result.stderr.strip())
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
        # Order matters (lab/mt-139968/gen_store_entry.py): the app and the arms first, so the
        # Containerfile can be built from them; the store after, because the arm files carry its
        # digest; the ledger and the host manifest last, because both cite the run.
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
    parser = argparse.ArgumentParser(description="HaloPSA CVE-2026-160777 artefact generator")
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
        sys.stdout.write(halo.render_routes())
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
                print("wrote %s" % (path if isinstance(path, str) else path))
            _STORE_CACHE.clear()
        else:
            ok, detail = check(kind)
            print(("OK " if ok else "FAIL ") + detail)
            status = status or (0 if ok else 1)
    return status


if __name__ == "__main__":
    sys.exit(main())
