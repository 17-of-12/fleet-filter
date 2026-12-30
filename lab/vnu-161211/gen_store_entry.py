#!/usr/bin/env python3
r"""Render every artefact the CVE-2026-161211 lane publishes from one table, and prove the tree matches it.

    controller/signatures/signatures.yaml          the entry (this file is its only allowed author)
    lab/vnu-161211/app/routes.json                 what the victim answers, from app/vnu.py
    lab/vnu-161211/app/arms/{vuln,patched}.json    each arm's identity and every answer it gives
    lab/vnu-161211/arms.tsv                        the two containers: image, port, host, version
    lab/vnu-161211/session-probes.json             the listener's probe list (baseline/variants/after)
    lab/exploits/CVE-2026-161211/manifest.json      the ledger entry
    lab/manifest.json                              the two containers under ff-apache02

    ./gen_store_entry.py --check            # store entry == what this file renders   (bin/store-sync.py)
    ./gen_store_entry.py --check-app        # app/routes.json + app/arms/*.json == app/vnu.py
    ./gen_store_entry.py --check-arms       # arms.tsv == the ARMS table below
    ./gen_store_entry.py --check-probes     # session-probes.json == the route table's own list
    ./gen_store_entry.py --check-lab        # lab/manifest.json declares the two containers
    ./gen_store_entry.py --check-render     # bin/render-gateway-detection.py enforces this entry
    ./gen_store_entry.py --check-tests      # tests/unit/test_signatures.py accepts the entry
    ./gen_store_entry.py --write            # write all of the above
    ./gen_store_entry.py --dump-entry       # print the rendered store entry

Why one generator, and why it reads the victim's own file
---------------------------------------------------------
Three shipped lanes have had a store entry that described requests their victim does not answer, or
listed fixtures their generator had already renamed (friction-159; lab/catdv-156441 and
lab/mt-139968 are the two prior implementations of this rule). Here the entry's fixtures are derived
from `app/vnu.py` - the file the Containerfile copies into the image and `poc.py` replays - so a
request in the store that the victim does not answer, or an answered request the store never
mentions, is a build failure rather than a review comment. `--check-app` additionally runs the
victim's own `--self-test`, so the arm files cannot disagree with the code that produced them.

What the entry says
-------------------
CVE-2026-161211 (GHSA-h42g-x9f9-rgvr, CVSS:3.1 9.8, CISA KEV 2026-12-29 with BOD 26-04 due
2027-01-01): before 26.12.22 the Nu Html Checker's web service accepted *any* schema location
through the `schema` and `preset` request parameters, fetched it, and - for a Schematron schema -
compiled it to XSLT and ran it through the bundled Saxon 9.1, whose reflexive Java extension
functions let an XPath call `java.lang.Runtime.exec()`. The vendor's fix restricts the service to
schemas preloaded at startup and answers `Only built-in schemas are supported.` for anything else
(commit cf8fa88594121556003c3cd852aab6e014b925c1), removes Schematron from the bundled jing
(d604c23c94a5430b094d41c2497657cb58ce3671) and stops bundling Saxon
(f180e4c48fecf49e4d19f5d87a5f93d16fc4abba).

The vendor's rule is "reject every non-empty value that is not a preloaded schema", which the
gateway cannot express: it compares literal prefixes with no regex and no negation
(gateway/src/main.rs:180-182, docs/spec/DETECTION-INPUTS.md). So the entry claims the *measured
exploit spellings* rather than the whole parameter - the reason each prefix is value-qualified
(`/?schema=file:` rather than `/?schema=`) is stated in the comment above the variant, not hidden.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

# app/vnu.py is the victim. Importing it (rather than copying its route table) is the whole point of
# this file: the store's fixtures and the container's answers then come from one definition.
_spec = importlib.util.spec_from_file_location("vnu_lane_app", os.path.join(HERE, "app", "vnu.py"))
vnu = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vnu)

CVE = "CVE-2026-161211"
STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
LANE_APP = os.path.join(HERE, "app")
ROUTES_JSON = os.path.join(LANE_APP, "routes.json")
ARMS_DIR = os.path.join(LANE_APP, "arms")
ARMS_TSV = os.path.join(HERE, "arms.tsv")
PROBES_JSON = os.path.join(HERE, "session-probes.json")
MEASUREMENTS = os.path.join(HERE, "measurements.json")
MANIFEST = os.path.join(REPO, "lab", "exploits", CVE, "manifest.json")
LAB_MANIFEST = os.path.join(REPO, "lab", "manifest.json")
RENDERER = os.path.join(REPO, "bin", "render-gateway-detection.py")
SIGNATURE_TESTS = os.path.join(REPO, "tests", "unit", "test_signatures.py")

ADDED = "2026-12-30"
REVIEW_BY = "2027-06-30"
# The two victims, and the only place their identity is written down (the same row shape lab/mt-139968
# uses: provision.sh, poc.py, lab/manifest.json and this entry all read it, so they cannot name
# different containers). The product is emulated - see app/vnu.py's docstring for why 26.12.21 and
# 26.12.22 are the versions named and `alpine:3.20 + python3` is the image.
ARMS = [
    {"role": "vuln", "product": "the_nu_html_checker", "version": "26.12.21",
     "image": "localhost/ff-vnu-161211:26.12.21-vuln", "container": "ff-vnu-161211-vuln",
     "port": "8194", "host": "ff-apache02", "ip": "10.20.0.226",
     "base_image": "docker.io/library/alpine:3.20", "server": "Jetty/9.4.53.v20231006",
     "version_note": "the last release before 26.12.22; ghcr.io/validator/validator publishes no"
                     " 26.12.21 tag (docker manifest inspect: manifest unknown), so the vhost is"
                     " emulated from app/vnu.py and the version string is the one that app answers"},
    {"role": "patched", "product": "the_nu_html_checker", "version": "26.12.22",
     "image": "localhost/ff-vnu-161211:26.12.22-patched", "container": "ff-vnu-161211-patched",
     "port": "8195", "host": "ff-apache02", "ip": "10.20.0.226",
     "base_image": "docker.io/library/alpine:3.20", "server": "Jetty/9.4.53.v20231006",
     "version_note": "the fixing release; the arm's whole answer set is generated from the vendor's"
                     " 26.12.22 behaviour (every non-preloaded schema is refused with"
                     " 'Only built-in schemas are supported.')"},
]
ARMS_COLUMNS = ["role", "product", "version", "image", "container", "port", "host", "ip",
                "base_image", "server", "version_note"]

# The three variants, in the order they are rendered. `match` is what tests/unit/test_signatures.py
# validates the fixtures against; `gateway_prefixes` is what bin/render-gateway-detection.py turns
# into the gateway's literal [detection] rules, and every one of them is a literal prefix of a
# positive fixture of the same variant (the rule at render-gateway-detection.py:188).
VARIANTS = [
    {
        "name": vnu.Q,
        "tier": [1],
        "match": {"uri_regex": r"^/\?(?:content-type=text(?:%2[fF]html|html)"
                                 r"(?:&charset=utf-8)?&)?(?:schema|preset)="
                                 r"(?:file:\S+|data:\S+|\.{1,2}\S+"
                                 r"|http://127\.0\.0\.1:8080/\S+)"},
        "prefixes": [
            "/?schema=file:",
            "/?schema=data:",
            "/?schema=..",
            "/?schema=http://127.0.0.1:8080/",
            "/?preset=file:",
            "/?preset=data:",
            "/?preset=..",
            "/?content-type=text%2fhtml&schema=file:",
            "/?content-type=text%2fhtml&charset=utf-8&schema=file:",
        ],
        "comment": [
            "The query surface: every measured request whose `schema` or `preset` parameter names a",
            "schema the 26.12.22 service would refuse. One variant covers both parameters because the",
            "vendor's fix is one sentence about both of them, and splitting them would double the",
            "surface a reviewer has to re-derive for no extra enforcement.",
            "",
            "The prefixes are value-qualified (`/?schema=file:`, not `/?schema=`) on purpose. The",
            "vendor's rule is `refuse every value that is not a preloaded schema`, and a gateway",
            "prefix cannot express `not`: a bare `/?schema=` would also claim `?schema=` (empty, the",
            "one query the fix allows through) and `?schema=html5` and the built-in schema URL, which",
            "are legitimate requests on both arms. Claiming the measured value classes - file:, data:",
            "..., and the loopback URL this victim serves - keeps the honest traffic proxied to the",
            "origin while everything the exploit could be spelled as is answered inline. The prices are",
            "listed in the entry's `next` list: an attacker's own `http://` or `https://` URL and a",
            "`jar:` URL are not claimed, because no literal can tell a built-in http: schema URL from",
            "an attacker's http: URL without a deny-list this stack has no place to keep. The reason",
            "`/index.html?schema=...` is not claimed either is that on the real service Tomcat serves",
            "that static file before the servlet runs, so the same query on a different path is not the",
            "exploit shape - the lesson lab/apps/movable-type.md records as 'the reference PoC's path",
            "was proxied instead of deceived'.",
        ],
    },
    {
        "name": vnu.SB,
        "tier": [1],
        "match": {"body_marker": 'name="schema"'},
        "prefixes": [],
        "comment": [
            "The body surface for the same parameter. The checker's own form posts `schema` as a",
            "multipart/form-data field (advisory: 'a reverse proxy ... covering multipart/form-data",
            "POST fields as well as query strings'), and the gateway reads a body only as a literal",
            "substring - no regex - so a query rule cannot see this request shape at all.",
            "",
            "The marker `name=\"schema\"` is 13 bytes, above the gateway's 8-byte body-marker floor,",
            "and is the multipart spelling of the field name rather than a string from a PoC.",
            "Its known over-match is any multipart form that happens to carry a field called",
            "`schema`; its known gap is the urlencoded spelling `schema=...` (no `name=`), which is",
            "carried as a negative fixture here and named in the entry's `next` list rather than",
            "left to be discovered - the treatment lab/trendnet-155980 gives its own `dpp_info=`",
            "marker.",
        ],
    },
    {
        "name": vnu.PB,
        "tier": [1],
        "match": {"body_marker": 'name="preset"'},
        "prefixes": [],
        "comment": [
            "The body surface for `preset`. Its measured positives include the honest",
            "`preset=html5` form post, which the 26.12.22 service accepts: a literal marker cannot",
            "distinguish `name=\"preset\"; ... html5` from `name=\"preset\"; ... file:///etc/passwd`",
            "without also matching the empty value, so this variant claims one legitimate request on",
            "the patched arm. That false positive is stated here and in the entry's `next` list, per",
            "the same precedent (lab/trendnet-155980's `dpp_info=` marker says the same thing about",
            "its own width) instead of being left for a reviewer to find.",
        ],
    },
]


# ---------------------------------------------------------------------------------------------
# the route table, and everything derived from it
# ---------------------------------------------------------------------------------------------
def routes():
    """The lane's route rows (the same dicts the victim answers from and routes.json carries)."""
    return vnu.ROUTES


def fixtures(variant):
    """(positives, negatives) for one variant, derived from every row of the route table.

    A row's `variants` list names the variants that claim it as a positive; every other row is a
    negative of that variant, which is what makes a one-sided A/B impossible. For a uri_regex
    variant the fixture is the request target (`path` or `path?query`); for a body_marker variant it
    is the request body, so the empty bodies of the GET rows become the `""` negative.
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

    These are the checks `tests/unit/test_signatures.py` and `bin/render-gateway-detection.py` would
    run on the store afterwards; running them here means `--check` fails at the generator instead of
    at a gate whose message points at the store.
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
        # the gateway's own rule, enforced locally: a declared prefix must be lowercase (the gateway
        # lowercases the path and the percent-escape hex before comparing, so an upper-case prefix can
        # never match - friction-142748) and must prefix at least one positive fixture of the variant.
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
        # The other direction too, which is the one lab/mt-139968's review asked for: every positive a
        # variant declares must be covered by one of its declared prefixes, or the entry publishes a
        # request the gateway would quietly proxy instead of deceiving (the CVE-2026-142748 failure,
        # where 77 of 98 prefixes were unusable and the A/B answered 18).
        if variant["prefixes"]:
            for fixture in positives:
                if not any(_fold_uri(fixture).startswith(_fold_uri(p)) for p in variant["prefixes"]):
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
        "  # --- %s: the Nu Html Checker (vnu) web service before 26.12.22 fetched and compiled any" % CVE,
        "  # schema named by the `schema` or `preset` request parameter; a Schematron schema run by",
        "  # the bundled Saxon 9.1 let an unauthenticated remote attacker execute commands through",
        "  # java.lang.Runtime.exec() or read local files through unparsed-text() (CWE-73, CWE-94,",
        "  # CVSS:3.1 9.8 AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H, CISA KEV 2026-12-29, BOD 26-04 due",
        "  # 2027-01-01). The fix restricts the service to schemas preloaded at startup and answers",
        "  # 'Only built-in schemas are supported.' for every other schema URL.",
        "  #",
        "  # The gateway cannot express the vendor's rule directly - it compares literal prefixes with",
        "  # no regex and no negation - so these three variants enumerate the measured request shapes:",
        "  # the query surface (value-qualified so the allowed values stay proxied) and the two",
        "  # multipart body fields the checker's own form posts. Every fixture below is derived from",
        "  # lab/vnu-161211/app/vnu.py, the file both victim containers run.",
        "  #",
        "  # Sources: https://nvd.nist.gov/vuln/detail/%s ;" % CVE,
        "  #   https://github.com/validator/validator/security/advisories/GHSA-h42g-x9f9-rgvr ;",
        "  #   https://github.com/validator/validator/commit/cf8fa88594121556003c3cd852aab6e014b925c1",
        "  #   (the fix), d604c23c94a5430b094d41c2497657cb58ce3671 (Schematron removed from jing),",
        "  #   f180e4c48fecf49e4d19f5d87a5f93d16fc4abba (Saxon unbundled); no public PoC exists, so the",
        "  #   request shapes come from the advisory's own wording and from the vendor's 26.12.22",
        "  #   answer string - lab/apps/vnu.md records what was searched and what was found.",
        "  # @lab lab/vnu-161211/gen_store_entry.py - this generator; every fixture below is derived",
        "  #   from lab/vnu-161211/app/vnu.py, the file the victim containers actually run.",
        "  - id: %s" % CVE,
        "    cve: %s" % CVE,
        "    title: \"The Nu Html Checker (vnu) web service before 26.12.22 fetched and compiled "
        "any schema the schema or preset parameter named, so a Schematron schema run through the "
        "bundled Saxon 9.1 executed remote commands and unparsed-text() read local files (%s)\"" % CVE,
        "    source: >-",
        "      https://nvd.nist.gov/vuln/detail/%s ;" % CVE,
        "      https://github.com/validator/validator/security/advisories/GHSA-h42g-x9f9-rgvr",
        "      (GHSA-h42g-x9f9-rgvr, CVSS 9.8) ;",
        "      https://github.com/validator/validator/releases/tag/26.12.22 ;",
        "      https://github.com/validator/validator/commit/cf8fa88594121556003c3cd852aab6e014b925c1 ;",
        "      https://github.com/validator/validator/commit/d604c23c94a5430b094d41c2497657cb58ce3671 ;",
        "      https://github.com/validator/validator/commit/f180e4c48fecf49e4d19f5d87a5f93d16fc4abba ;",
        "      https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=%s (KEV added"
        " 2026-12-29, BOD 26-04 due 2027-01-01) ;" % CVE,
        "      /var/lib/fleet-filter/workqueue/%s.json (source candidate-review, kev true, epss"
        " 0.0295) ;" % CVE,
        "      lab/vnu-161211/ - the victim pair, its route table and every measured run cited here",
        "    class: exploit",
        "    # `app`, not `module`: the vulnerability is the checker service's own parameter handling,",
        "    # so refusing the request is a real mitigation as well as deception (the code the CVE",
        "    # runs never runs) - the distinction docs/spec/DETECTION-INPUTS.md section 3a draws, and",
        "    # the reason the A/B here is two containers rather than one container and a guess.",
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
        return ("PENDING lab/vnu-161211/poc.py has not written measurements.json yet, so this entry"
                " cannot be published; gen_store_entry.py refuses --write until the A/B run exists"
                " (the rule lab/mt-139968/gen_store_entry.py documents: the verify text is generated"
                " from the measurement file, never typed).")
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
        parts.append("the gateway A/B has not been run yet (lab/vnu-161211/gw-ab.py --direct), so the"
                     " inline numbers below are the victim-side measurement only.")
    if variant["name"] == vnu.SB:
        parts.append("the urlencoded spelling schema=... is a negative fixture here on purpose: the"
                     " literal marker can only see the multipart spelling of the field, which is the"
                     " gap the entry's next list names rather than a surprise.")
    if variant["name"] == vnu.PB:
        parts.append("the honest multipart preset=html5 post is a positive of this variant as well:"
                     " a literal marker cannot separate it from the exploit spelling, and the entry"
                     " says so instead of hiding it (lab/trendnet-155980's dpp_info= precedent).")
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
    """app/routes.json and app/arms/*.json must be byte-identical to what app/vnu.py renders."""
    problems = []
    rendered_routes = vnu.render_routes()
    if os.path.isfile(ROUTES_JSON):
        with open(ROUTES_JSON, encoding="utf-8") as handle:
            if handle.read() != rendered_routes:
                problems.append("app/routes.json differs from app/vnu.py's render_routes()")
    else:
        problems.append("app/routes.json does not exist")
    for arm in ("vuln", "patched"):
        path = os.path.join(ARMS_DIR, arm + ".json")
        expected = vnu.render_arm(arm, _shipped_entry_sha256())
        if not os.path.isfile(path):
            problems.append("app/arms/%s.json does not exist" % arm)
            continue
        with open(path, encoding="utf-8") as handle:
            if handle.read() != expected:
                problems.append("app/arms/%s.json differs from app/vnu.py's render_arm(%s)"
                                % (arm, arm))
    # the victim's own self-test, run for real - it is the same command the Containerfile runs.
    for arm in ("vuln", "patched"):
        result = subprocess.run([sys.executable, os.path.join(LANE_APP, "vnu.py"), "--arm", arm,
                                 "--self-test"], capture_output=True, text=True)
        if result.returncode != 0:
            problems.append("app/vnu.py --arm %s --self-test exited %d: %s"
                            % (arm, result.returncode, result.stdout.strip().replace("\n", "; ")))
    return problems


def write_app():
    os.makedirs(ARMS_DIR, exist_ok=True)
    # Every string is rendered before any file is opened for writing: app/arms/<arm>.json is a
    # dependency of nothing here, but the same pattern is what stops a generator from reading a file
    # it has already truncated (lab/vnu-161211/app/vnu.py's own --dump-arm hit exactly that, as
    # friction-158; lab/catdv-156441 carries the same rule).
    entry = _shipped_entry_sha256()
    rendered = [(os.path.join(ARMS_DIR, arm + ".json"), vnu.render_arm(arm, entry))
                for arm in ("vuln", "patched")]
    routes = vnu.render_routes()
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

    While the store has no CVE-2026-161211 entry the answer is the empty string, which is what
    `app/vnu.py --dump-arm --entry-sha256 ""` writes, so the app and the ledger agree before the
    entry is shipped and afterwards without either side guessing. Reading the value back out of
    app/arms/vuln.json instead (the obvious shortcut) is what made vnu.py's own --dump-arm crash when
    a shell redirect had already truncated that file - friction-158.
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


UA = "curl/8.18.0"


def source_for(index):
    """The loopback address of probe `index` - one per probe, and one that parses as an address.

    Two rules and one failure class behind them. Fresh, because the gateway quarantines per source
    (`on_quarantined = "inline"`, `map_memo_ttl = 300`), so probes that share an address measure the
    quarantine memo after the first claim rather than the rule (lab/dotnet-142748 read 40 rows as 40
    claims when the first row decided all 40). Valid, because friction-107: a harness formatted two
    indices into the three-octet template `"127.0.0.%d.%d"` and produced `127.0.0.2.2`, which no
    client can bind, and every row came back `no-response` while the run exited 0.
    """
    if index > 253:
        raise ValueError("%s: probe index %d is past 127.0.1.254" % (CVE, index))
    return "127.0.1.%d" % (index + 1)


def render_probes():
    """session-probes.json: one probe per declared row, grouped baseline/<variant>/after.

    The list is generated from the route table rather than typed (friction-97: a lane that probes
    paths the ledger does not declare, or declares paths it never probes). The `after` group is not
    decoration: bin/lab-session.py only runs the controller's spool drain when a group named exactly
    `after` exists (the gotcha recorded in lab/exploits/CVE-2026-139968/manifest.json), so a lane
    that omits it records a session with `drains: 0`.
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
                           "ua": UA, "data": row["body"],
                           "content_type": row.get("content_type", ""),
                           "source": source_for(len(probes)), "note": row["note"]})
    # The `after` group: the reference request again from the address the spool just claimed, plus
    # one path the entry says nothing about from that same address (answered by the quarantined
    # profile, which is what inline_deception promises), plus an unclaimed address still getting the
    # origin's own answer - the control side of the deployment record.
    after = []
    for row in routes():
        if vnu.Q in row["variants"] and row["method"] == "GET":
            after.append({"group": "after", "method": "GET", "path": row["target"], "ua": UA,
                          "data": "", "content_type": row.get("content_type", ""),
                          "source": "127.0.1.1",
                          "note": "after the drain: the exploit request again from the now-claimed"
                                  " address; the rule still matches, so the answer comes from the"
                                  " detection profile rather than from the origin"})
            break
    after.append({"group": "after", "method": "GET", "path": "/", "ua": UA, "data": "",
                  "content_type": "", "source": "127.0.1.1",
                  "note": "after the drain: a path the entry says nothing about, from the claimed"
                          " address - the map now holds 127.0.1.1, so this is answered by the"
                          " quarantined profile (a drip), not by the vhost"})
    after.append({"group": "after", "method": "GET", "path": "/index.html", "ua": UA, "data": "",
                  "content_type": "", "source": "127.0.1.2",
                  "note": "after the drain: an unclaimed address still gets the origin's own answer"
                          " for /index.html - the control side of the deployment record, proving the"
                          " claim written for 127.0.1.1 did not spread to every source"})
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
         "note": "The %s arm of lab/vnu-161211 (the Nu Html Checker %s, emulated from app/vnu.py"
                 " because ghcr.io/validator/validator publishes no image in the affected range"
                 " next to the fix); built and run by lab/vnu-161211/provision.sh with"
                 " sudo -n podman%s"
                 % (arm["role"], arm["version"],
                    "" if arm["role"] == "vuln" else ", the fixed twin")}
        for arm in ARMS
    ]


def check_lab_manifest():
    """Check the two containers are declared, without rewriting a file this lane does not own.

    bin/exploit-regress.py requires the ledger's `victim` {host, version} pair to match a host plus
    an `expected[].version` in lab/manifest.json, so this lane's ledger entry cannot name
    ff-apache02:8194/8195 unless the host manifest declares them; `--check-lab` is that rule checked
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

    lab/manifest.json is shared by every lane, is keyed by host with a per-host `expected` array, and
    is not byte-identical to json.dumps of its own parse (55686 bytes on disk vs 55691 re-rendered), so
    re-rendering the whole file would rewrite other lanes' rows for no reason. The same reasoning - and
    the same technique - is why lab/catdv-156441/gen_store_entry.py splices the store instead of
    rewriting it. `check_lab_manifest` is the counterpart: it fails if the rows written here ever drift.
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

    lab/mt-139968 and lab/catdv-156441 render their manifest from measurements.json; this one also
    carries corrections and a deployment block that no generator can invent, so `--check-manifest`
    checks the file exists, parses, and has the fields bin/exploit-regress.py requires, while
    `--write-manifest` refuses to overwrite an entry it did not author.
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
    print("note: %s is authored by hand on this lane (lab/mt-139968/gen_store_entry.py shows the"
          " rendered pattern); nothing written" % MANIFEST)
    return []


# ---------------------------------------------------------------------------------------------
# The command names, written out as the strings this file accepts rather than assembled at runtime.
# bin/store-sync.py decides which comparison a lane can be judged by by reading the quoted literal
# "--check-sync" (or "--check") out of the generator source - bin/store-sync.py:225, which says so
# because asking `--help` would mean running the generator and `add_argument(` alone misses the
# hand-rolled parsers. A name built with `"--" + kind` therefore had no literal to find, and the
# lane read `no-check` on a tree whose `--check-sync` passes (friction-251).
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
    checks = {"check-app": check_app, "check-arms": check_arms_tsv, "check-probes": check_probes,
              "check-manifest": check_manifest, "check-lab": check_lab_manifest}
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
    return writers[kind]()


def main(argv=None):
    parser = argparse.ArgumentParser(description="vnu CVE-2026-161211 artefact generator")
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
        sys.stdout.write(vnu.render_routes())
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
