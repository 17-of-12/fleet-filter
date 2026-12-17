#!/usr/bin/env python3
"""Render the CVE-2026-131524 entry for controller/signatures/signatures.yaml.

One source of truth for the entry text and for the victim's declared route set, so the two cannot
drift apart (63030's rule, implemented as code in lab/dlink-151073 and lab/f5-145717: the store text
and `app/arms/*.json` are both rendered from this file). Every string that quotes a source carries
that source in `PROVENANCE` next to it, which is the rule the 63030 generator states and the rule
lab/panos-0342's friction-061/096 recorded being violated when a description was written from memory.

Usage:
  ./gen_store_entry.py                       # print the entry
  ./gen_store_entry.py --write               # append or replace it in the store
  ./gen_store_entry.py --check               # fail if the store does not contain this render
"""

import argparse
import hashlib
import os
import re
import sys
import textwrap

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")

sys.path.insert(0, os.path.join(HERE, "app"))
import asavpn                                                # noqa: E402  (the victim's rules)

CVE = "CVE-2026-131524"
ADVISORY = "cisco-sa-asaftd-vpn-rce-r4rHZ4QV"
BUG_ID = "CSCwu17860"
ARMS = asavpn.ARMS
VERSIONS = dict(asavpn.VERSIONS)

# Every port this lane needs on ff-apache02, and the reason. The pool is the scarce resource and the
# registry is the only thing that keeps two lanes off one port, so the whole allocation goes here
# (friction-091: a CVE whose `ports` block missed one of its own variants could not be rendered).
PORTS = {"vuln": 8138, "patched": 8139}
VICTIM_HOST = "ff-apache02"
VICTIM_IP = "10.20.0.226"          # pool.yaml: ff-apache02, role victim, provider ssh
LANE = os.path.basename(HERE)         # "asaftd-131524", the directory name every artefact is named after
ADDED = "2026-12-16"                  # the day Cisco disclosed it; the store's `added` field
REVIEW_BY = "2027-06-16"              # added + 6 months, the ttl every current entry uses
RESPONSE_PROFILE = "slow_404_app_shaped"   # the app-layer profile (33 entries use it, 4 use slow_400)
DECEPTION_TTL = 604800                # the inline-deception claim ttl every current entry uses

# Every quoted claim, with the page it came from. The rule the 63030 generator states ("Source every
# string - every string is source-tagged in the generator") and the rule that keeps getting broken
# (lab/panos-0342 friction-061/096: a description written from memory, corrected twice).
PROVENANCE = {
    "description": "Cisco's own wording, from cve.org's CVE-2026-131524 record: \"In multiple "
                   "products, a vulnerability in the VPN web server of Cisco Secure Firewall ASA "
                   "Software and Cisco Secure Firewall Threat Defense (FTD) Software could allow an "
                   "unauthenticated, remote attacker to execute arbitrary code on an affected "
                   "device. This vulnerability is due to improper handling of an internal buffer. "
                   "An attacker could exploit this vulnerability by sending a series of crafted "
                   "HTTP requests to the VPN web server. A successful exploitation of this "
                   "vulnerability could cause an increase in memory utilization or a crash of the "
                   "device, or allow remote code execution on the affected device with root "
                   "privileges.\"",
    "advisory": "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/"
                + ADVISORY + " - Cisco's advisory for " + BUG_ID + ", published 2026-12-16, CVSS "
                "3.1 10.0 (AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H), CWE-122, fixed in ASA "
                "9.16.4.103 / 9.18.4.94 / 9.20.4.49 / 9.22.3.26 / 9.23.1.47 / 9.24.1.26 and FTD "
                "7.0.10 / 7.2.12 / 7.4.8 / 7.6.6 / 7.7.13 / 10.0.2 / 10.1.0, no workarounds.",
    "kev": "https://www.cyber.gc.ca/en/alerts-advisories/cisco-security-advisory-av26-1273 - "
           "Canadian Centre for Cyber Security AV26-1273 mirrors the Cisco advisory and its "
           "\"prior to\" version list; CISA added CVE-2026-131524 to the KEV catalog on 2026-12-16 "
           "with a 2026-12-19 due date (Rapid7 and The Hacker News both report active exploitation "
           "known to Cisco since November 2026).",
    "versions": "https://www.cisco.com/c/en/us/td/docs/security/asa/asa924/release/notes/asarn924.html "
                "- the ASA 9.24(x) release notes, used to pick a real 9.24 release for the "
                "vulnerable arm (`9.24.1`, first release of that train, 2025-12-03, which is prior to "
                "the fixing version `9.24.1.26`). The FTD twins were not used for the arm labels "
                "because the fix comes as the ASA image to an FTD-managed device (the advisory's "
                "\"For Cisco Secure Firewall Threat Defense ... customers\" upgrade note).",
    "surface": "https://raw.githubusercontent.com/pjcampbe11/asaftd-vpn-detection/main/queries/spl/"
               "01_vpn_portal_scan_and_bursts.spl - the ASA portal path set that detection engineers "
               "watch on this appliance: `*/+CSCOE+/*`, `*/+CSCOU+/*`, `*/+webvpn+/*`, "
               "`*/CACHE/sdesktop*`, `*/+CSCOT+/*`. Used verbatim as the prefixes the variant "
               "declares and as the page set the victim serves. Only `/CACHE/sdesktop/spinstall.html` "
               "is chosen rather than cited: the source gives a glob with no document name, and the "
               "cited fact is the prefix (lab/apps/cisco-asa.md).",
    "fingerprint": "https://preview.rubydoc.info/gems/intrigue-ident/0.68/Intrigue/Ident/Check/Cisco "
                   "- the Cisco fingerprint checks, which identify an ASA SSL VPN portal by the "
                   "`webvpn=` cookie and by `document.location.replace(\"/+CSCOE+/logon.html\")` in "
                   "the served HTML. Used for the `@banner` line (the real server sends "
                   "`Server: cisco-IOS`, which carries no version) and as the reason the `webvpn` "
                   "query parameter is the field the victim treats as the request's value.",
    "poc": "https://github.com/pjcampbe11/asaftd-vpn-detection (its iocs.csv: \"CVE-2026-131524: "
           "Cisco published no IOCs\") and https://cve.vigilbase.com/nvd/CVE-2026-131524 - no "
           "public PoC, and 0 of 8 tracked WAF vendors (including Cisco's own ASA Software ACE "
           "module and ModSecurity CRS) had a named signature at disclosure; the only exploit module "
           "is Sable-Research/CVE-2026-131524-Private-Module. Because nothing publishes the request, "
           "the request shape is derived here and labelled (see app/asavpn.py's docstring).",
    "title": "Cisco ASA/FTD VPN web server heap overflow via a long request value, unauthenticated"
               " RCE as root",
}

# The request shape, in one place, imported by both the victim and this entry.
#
# The advisory says "a series of crafted HTTP requests" and names no field; the field the victim
# parses (`asavpn.field_of`) is the `webvpn` parameter when a request carries one and the last path
# segment otherwise, and the buffer it is copied into is `asavpn.BUFFER` bytes. The three variants
# are the three things the entry can be asked to recognise, and each one's regex is *generated from
# those two constants*, so an entry that lies about the victim is impossible:
#
#   tier 1  a long `webvpn` value on a portal page           -> the CVE, exactly as modelled
#   tier 2  a long document name under a portal prefix        -> the other spelling of the same value
#   tier 2+ the portal surface itself, short or not            -> what the vhost exists to serve
A_SURFACED = ("/+CSCOE+/logon.html", "/+CSCOE+/ac/logon.html", "/+CSCOE+/session.html",
              "/+webvpn+/index.html", "/+CSCOU+/home%20page.html")


def _pad(length, alphabet="A"):
    return (alphabet * length)[:length]


# The values > BUFFER that the tier-1 variant declares, in the spellings a URL can actually carry.
# `%2E` and `/..%2f` are here because a heap overflow does not care what the bytes mean, and because
# a WAF rule written for `[A-Za-z]+` alone misses the percent-encoded spellings (friction-061's
# encoded-quote lesson in lab/dotnet-142748).
LONG_VALUES = (_pad(asavpn.BUFFER + 1), _pad(asavpn.BUFFER + 32), _pad(asavpn.BUFFER + 8, "0123456789"),
               _pad(asavpn.BUFFER + 8, "ABCD"), ("%2E" * ((asavpn.BUFFER + 11) // 3)))
SHORT_VALUES = ("", _pad(asavpn.BUFFER - 1), _pad(asavpn.BUFFER), "DefaultWEBVPNGroup",
                "TestWEBVPNGroup", "SSL-FullAccess", "sales_portal", _pad(12, "z"))
# A parameter the fix does not touch: same class, different name, so it cannot be the CVE's field.
OTHER_PARAMS = (("webtok", _pad(asavpn.BUFFER + 1)), ("lang", "en-US"), ("login", "Submit"))


def _target(path, **params):
    if not params:
        return path
    return "%s?%s" % (path, "&".join("%s=%s" % kv for kv in params.items()))


# tier 1: the documented injection - a long `webvpn` value on each page that takes one.
VARIANT_A_POSITIVES = tuple(
    [_target(path, webvpn=value) for path in A_SURFACED for value in LONG_VALUES[:1]]
    + [_target("/+CSCOE+/logon.html", webvpn=value) for value in LONG_VALUES[1:]]
    + [_target("/+webvpn+/index.html", webvpn=_pad(asavpn.BUFFER + 16, "0123456789"))]
    + [_target("/+CSCOU+/home%20page.html", webvpn=_pad(asavpn.BUFFER + 24))]
    # PR #156's review moved this here from the negatives. `field_of` reads the `webvpn` value and
    # ignores every other parameter, so `?webvpn=<BUFFER+1>&webtok=x` overflows exactly like
    # `?webvpn=<BUFFER+1>`: the run directory answers it origin-500 on the vulnerable arm
    # (`check-vuln.txt:74-75`, GET and POST) and the ledger counts it as the one origin-500 among the
    # negatives (`lab/exploits/CVE-2026-131524/manifest.json`). A request the victim crashes on cannot
    # be declared benign; the regex that could not express it is fixed in `variant_a_regex`.
    + [_target("/+CSCOE+/logon.html", webvpn=_pad(asavpn.BUFFER + 1), webtok="x")]
)
VARIANT_A_NEGATIVES = tuple(
    [_target(path, webvpn=value) for path in A_SURFACED[:3] for value in SHORT_VALUES]
    + [_target("/+CSCOE+/logon.html", **dict([(name, value) for name, value in OTHER_PARAMS]))]
    + ["/+CSCOE+/logon.html", "/+webvpn+/index.html"]
)

# tier 2: the same value delivered as the document name instead of the parameter.
LONG_NAMES = (_pad(asavpn.BUFFER + 1) + ".html", _pad(asavpn.BUFFER + 6) + ".css",
              _pad(asavpn.BUFFER + 8, "ABCD") + ".html", ("%2E" * 24) + ".mst")
VARIANT_B_PREFIXES = asavpn.SURFACE_PREFIXES      # one surface list, imported, not re-spelled
VARIANT_B_POSITIVES = tuple([prefix + name for prefix in VARIANT_B_PREFIXES
                             for name in LONG_NAMES[:2]]
                            + ["/+CSCOE+/ac/" + LONG_NAMES[0], "/CACHE/sdesktop/" + LONG_NAMES[2]])
VARIANT_B_NEGATIVES = tuple(list(A_SURFACED)
                            + ["/+CSCOE+/logon.html?webvpn=DefaultWEBVPNGroup", "/favicon.ico"])

# tier 2+: the whole surface the victim serves, which is what "this vhost exists to answer" means.
VARIANT_C_POSITIVES = tuple(sorted(asavpn.PAGES)) + tuple(
    _target(path, webvpn=value) for path, value in zip(A_SURFACED, LONG_VALUES[:len(A_SURFACED)]))
VARIANT_C_NEGATIVES = ("/favicon.ico", "/login.html", "/+CSCOE", "/cache/staticdev/main.css",
                       "/mydlink.css", "/phpmyindex.php", "/wp-login.php")


def escape(value):
    return re.escape(value)


def variant_a_regex():
    r"""The tier-1 pattern: the declared pages, with a `webvpn` value longer than asavpn.BUFFER.

    Rendered from A_SURFACED and LONG_VALUES plus the victim's own BUFFER constant, which is what
    keeps the length class honest: `webvpn=[A-Za-z0-9._~%/+-]{65,}` is `{BUFFER+1,}` and if the
    victim's buffer ever changes, this pattern changes with it.

    The `(?:&[^\s]*)?` group is what PR #156's review asked for. The first render anchored the value
    with a bare `$`, so `?webvpn=<BUFFER+1>&webtok=x` - the same overflow with a second parameter
    behind it - was rejected while `?webvpn=<BUFFER+1>` was claimed, and the fixture sat among the
    negatives. A fixture move alone would not fix it (the store's regex-vs-fixture test would refuse
    the positive), and the request would still go unclaimed by the rule even though the literal
    prefix happened to catch it.
    """
    pages = "|".join(escape(p) for p in A_SURFACED)
    return r"^(?:%s)\?webvpn=[A-Za-z0-9._~%%/+-]{%d,}(?:&[^\s]*)?$" % (pages, asavpn.BUFFER + 1)


def variant_b_regex():
    """The tier-2 pattern: a long document name under any portal prefix (the other spelling)."""
    prefixes = "|".join(escape(p) for p in VARIANT_B_PREFIXES)
    return (r"^(?:%s)[A-Za-z0-9._~%%/+-]{%d,}(?:\?[^\s]*)?$"
            % (prefixes, asavpn.BUFFER + 1))


def variant_c_regex():
    """The surface pattern: the two root documents and every prefix at any length.

    Generated from asavpn.SURFACE_PREFIXES and asavpn.PAGES_PATHS - the same lists dispatch() routes
    with - so a fixture cannot exist outside the pattern (the failure lab/dotnet-142748's `--check`
    that compared nothing was built to catch, and the reason this lane has no hand-written URI list).
    The class allows both the short names and the long-name spelling, so tier-2+ covers tier-2's shape.
    """
    prefixes = "|".join(escape(p) for p in asavpn.SURFACE_PREFIXES)
    roots = "|".join(escape(p) for p in ("/", "/index.html"))
    return (r"^(?:%s|(?:%s)[A-Za-z0-9._~%%/+-]*)(?:\?[^\s]*)?$"
            % (roots, prefixes))


VARIANTS = (
    {"name": "vpn_webvpn_long_value", "tier": [1],
     "regex": variant_a_regex, "positives": VARIANT_A_POSITIVES, "negatives": VARIANT_A_NEGATIVES,
     # The enforceable projection, and it is not the fixture list: `bin/render-gateway-detection.py`
     # requires every declared prefix to be a literal that some positive fixture starts with, so the
     # five portal pages are declared ending at the injection point (`<page>?webvpn=`) the way
     # lab/dlink-151073 declares `/mydlink/mydlink_api.asp?api_name=login&api_page=`. Deriving the
     # regex's own prefix is impossible here (it opens with an alternation), which is why the field has
     # to be declared at all.
     "prefixes": tuple("%s?webvpn=" % p for p in A_SURFACED)},
    {"name": "vpn_portal_long_document_name", "tier": [2],
     "regex": variant_b_regex, "positives": VARIANT_B_POSITIVES, "negatives": VARIANT_B_NEGATIVES,
     "prefixes": ()},                                  # tier 2: log-only, no inline projection
    {"name": "vpn_portal_surface", "tier": [2],
     "regex": variant_c_regex, "positives": VARIANT_C_POSITIVES, "negatives": VARIANT_C_NEGATIVES,
     "prefixes": ()},
)


# What each variant is for, in its own words, printed above it in the store. Kept in code so the
# comment a reviewer reads next to the regex is the one the generator owns (lab/panos-0342 and
# lab/dlink-151073 both put their variant prose in the generator for the same reason).
VARIANT_NOTES = {
    # Paragraphs are stored unwrapped and wrapped at render time (textwrap, 76 columns), because a
    # note written with hard breaks in a Python string always ends up ragged in the store - the shape
    # lab/dlink-151073's first generator produced and its readers complained about.
    "vpn_webvpn_long_value": r"""
        tier 1, the advisory's vulnerability. The victim's own field rule (app/asavpn.py: field_of)
        and its buffer size (app/asavpn.py: BUFFER = %(buffer)d) are what this regex is rendered from,
        so the entry cannot claim a longer value than the victim actually overflowed on. Both arms are
        declared on their own ports (%(vuln_port)d vuln, %(patched_port)d patched), which is what lets
        the A/B front each arm with its own rendered policy and keep the two sets of responses apart:
        63030's rule that a patched arm is what proves the fix, not just the app.

        What the prefix over-matches, stated rather than left to be discovered (the format
        lab/iis-105519's correction 2 and lab/dlink-151073's PR #140 note use for this): the
        projection ends at `?webvpn=`, so in the gateway's view *any* value follows it - including the
        honest portal values in the negatives below, which the anchored regex rejects but a literal
        prefix cannot. That is the accepted cost of a query-value signature; the alternative, one
        prefix per payload spelling, would make the enforceable set exactly the payloads already known.

        What the regex under-matched, and what closed it (PR #156's review): the first render ended the
        value at `$`, so `?webvpn=<64+1 A's>&webtok=x` - the same overflow with a second parameter
        behind it - was declared negative while the victim answered it origin-500. The literal prefix
        caught it by accident, and the entry's own next step (moving the length condition into the
        enforceable set) would have removed that accident. The pattern now carries `(?:&[^\s]*)?` and
        the fixture is in the positive list.
        """,
    "vpn_portal_long_document_name": """
        tier 2, reachable surface. The same value the tier-1 variant names, delivered as the document
        being requested instead of as the `webvpn` parameter (app/asavpn.py: field_of's fallback),
        under each prefix the detection source names. The victim-side half is that the server parses
        and stores the name before it decides whether the document exists, which is why the patched
        arm answers 414 where the vulnerable arm crashes - the counterfactual is measured, not
        asserted.
        """,
    "vpn_portal_surface": """
        tier 2+, the vhost's whole served surface: every page in app/asavpn.py: PAGES, plus the root
        and every declared spelling. A vhost built for one CVE should not answer for pages nobody
        asked it to serve; the 63030 generator's `served_surface` variant and lab/f5-145717's
        `iwp_surface` are the two precedents. The negatives are the paths this vhost does not serve,
        so a claim about `/favicon.ico` still has to be earned.
        """,
}



# ---------------------------------------------------------------------------------------------
# The values this run measured. Everything the `verify:` fields claim is assembled from here, so the
# store cannot quote a number its own run directory disagrees with (friction-105, and the
# CVE-2026-142748 correction 3). Filled from the run named in `run`; `bin/exploit-regress.py` refuses
# a proven entry whose `run` directory does not exist.
#
# The self-reference every lane ends up documenting (lab/iis-105519 correction 2, lab/dlink-151073's
# `next` note): the A/B policies in that run directory were rendered while this block still said
# "pending", and this block is then filled from that run.
# ---------------------------------------------------------------------------------------------
MEASURED = {
    # Everything here is copied out of the run directory named in `run`; `verify:` texts are built from
    # this table so the store cannot quote a number no artefact produced (friction-105).
    "state": "measured",
    "run": "CVE-2026-131524-20261217T062110Z",
    "measured_on": "2026-12-17T06:24:35Z",                  # arms.json `generated`
    "vuln_image": "localhost/ff-asaftd-131524@sha256:1989069acb79b440cf48bb1510c512a106a6166c60b49"
                   "a14d060c550392cc145",
    "patched_image": "localhost/ff-asaftd-131524@sha256:296572dd4fa66073d95356c619554238d24fbdecca0d"
                      "617f91b1d81b84495b27",
    "vuln_rows": "116 declared routes, 0 mismatches",
    "patched_rows": "116 declared routes, 0 mismatches",
    "vuln_verdict": "EXPLOITED (38 of 38 responses carried the x-asa-crash header; buffer 64 bytes, "
                    "arm bounds the copy: False)",
    "patched_verdict": "NOT-VULNERABLE (0 of 38 responses carried the x-asa-crash header; buffer 64 "
                       "bytes, arm bounds the copy: True)",
    "self_test": "vuln self-test: 116 declared routes, 0 mismatches; patched self-test: 116 declared "
                 "routes, 0 mismatches; vuln --execute: 40/40 declared buffer copies re-run, 0 "
                 "problems; patched --execute: 40/40 declared buffer copies re-run, 0 problems",
    "with_line": "with probes 76 inline 76 proxied 0 not_the_vhost_answer 0 spool 41",
    "without_line": "without probes 76 inline 0 proxied 76 not_the_vhost_answer 0 spool 0",
    "with_policy_sha256": "77bcb3f98a9fc745cdee0f132ef3f055c13d1ecf5cedc0ef49857a759a85716f",
    "without_policy_sha256": "543fad1e27543edeea555ee36b73464518670e65e10fa4f85aeaa3a0bcb46fbc",
    "parity": "app/arms/vuln.json ab08ccfe5199dafcf1e5e8e216aef3b75af5358c83446a67b47f04758e7d1a09, "
              "app/arms/patched.json f603e21e3f5b36aad8c4a683e2450b927977ae8ba39f2892eee29086e20dc33c, "
              "app/routes.json 16b7c3c50821ae8b802b9b7dfbec50edf45f07a905e9eafcee71d61fabee5313, "
              "app/asavpn.py bae878bc84cfa2214317cbc204b8994f73d8f426bced415e90372abffea3b3b7 "
              "(lab/asaftd-131524/provision.log, also copied into the run directory - the build-time "
              "generation, as PR #156's review noted: the three JSON artefacts embed this entry's own "
              "sha256, so every edit of the entry rewrites them and their shipped bytes hash to a later "
              "generation than that log line; app/asavpn.py, which is not rewritten either, still "
              "matches it byte for byte)",
    "over_matched": "the with arm answered all 76 probes inline (41 of them classified "
                    "`{\"verdict\": \"confirmed\"}`) and filed 41 spool claims, and 35 of those 76 are "
                    "requests no rule of this entry matches - the `generic` profile of a claimed source, "
                    "answered from the map, not a second detection. This listener has one source address "
                    "and `on_quarantined = inline` with `map_memo_ttl = 300`, so the first claim answers "
                    "every later request from that address and a single-listener host cannot separate "
                    "prefix matches from map hits the way the multi-homed lanes do (lab/apps/cisco-asa.md); "
                    "the without arm proxies all 76 with 0 claims, which is the victim's own answer set: "
                    "28 origin-500 plus 10 origin-200 on the positives and 30 origin-200, 7 origin-404 "
                    "and 1 origin-500 on the negatives.",
}


def store_sha256(path=None):
    """sha256 of the store file, so an artefact can be traced back to the entry it was built from."""
    with open(path or STORE, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def entry_document(path=None):
    """The same tables `render()` prints, in the shape code reads (lab/dlink-151073's contract).

    `path` is accepted and ignored; the dict comes from these tables, not from parsing a rendered
    store, so `app/arms/*.json` and the entry's fixture lists are provably one list (63030's rule).
    """
    variants = []
    for variant in VARIANTS:
        row = {"name": variant["name"], "tier": list(variant["tier"]),
               "match": {"method": ["GET", "POST"], "uri_regex": variant["regex"]()}}
        if variant["prefixes"]:
            row["gateway_prefixes"] = list(variant["prefixes"])
        row["tests"] = {"positive": list(variant["positives"]),
                        "negative": list(variant["negatives"])}
        variants.append(row)
    return {"cve": CVE,
            "arms": list(ARMS),
            "versions": dict(VERSIONS),
            "ports": dict(PORTS),
            "victim": {"host": VICTIM_HOST, "ip": VICTIM_IP},
            "variants": variants}


def render(path=None):
    """The store entry as text, in the schema `bin/render-gateway-detection.py` and the unit test read.

    The field set is the 63030 one (`id, cve, title, source, class, vuln_layer,
    response_profile_default, verdict_to_report, applies_to, fp_guard, ttl, added, review_by,
    evidence_max_bytes, variants[]`, and per variant `name, tier, match{method, uri_regex},
    gateway_prefixes, response_profile, verdict_to_report, inline_deception, verify, tests`) - the
    shape lab/dlink-151073 and lab/panos-0342 ship. The first draft of this file rendered the
    pre-63030 shape instead (`name`/`vendor`/`product`/`cvss`/`cwe`/`status` at the entry level and
    `uri_regex` straight on the variant), which `tests/unit/test_signatures.py` caught by answering
    every fixture of this entry with "input is neither a bare URI/header nor a parseable log line":
    `evaluate()` reads `variant["match"]["uri_regex"]`, so an entry in the old shape is present and
    entirely unevaluable. Recorded in lab/apps/cisco-asa.md so the next lane does not re-copy the old
    file. `path` is accepted and ignored, as in every other lane's generator.
    """
    m = MEASURED
    run = m["run"] or "PENDING"
    lines = []

    def add(line=""):
        lines.append(line)

    add("  # ------------------------------------------------------------------")
    add('  # CVE-2026-131524 - "%s",' % PROVENANCE["title"])
    add("  #   disclosed 2026-12-16 by Cisco as %s (Bug ID %s), CVSS" % (ADVISORY, BUG_ID))
    add("  #   3.1 10.0, CWE-122, KEV-listed 2026-12-16 with a 2026-12-19 due date, no public PoC.")
    add("  # @source %s" % PROVENANCE["advisory"])
    add("  # @cve https://www.cve.org/CVERecord?id=%s - %s" % (CVE, PROVENANCE["description"]))
    add("  # @kev %s" % PROVENANCE["kev"])
    add("  # @versions %s" % PROVENANCE["versions"])
    add("  # @surface %s" % PROVENANCE["surface"])
    add("  # @banner %s" % PROVENANCE["fingerprint"])
    add("  # @poc %s" % PROVENANCE["poc"])
    add("  # @victims lab/%s: %s (vuln, %s), patched (%s) - %s"
        % (LANE, VERSIONS["vuln"], m["vuln_image"] or "image pending",
           VERSIONS["patched"], m["patched_image"] or "image pending"))
    corpus = ("data/lab/poc-runs/%s: %s" % (run, m["over_matched"]) if run != "PENDING"
              else "data/lab/poc-runs/ (pending)")
    add("  # @corpus %s" % corpus)
    add("  # ------------------------------------------------------------------")
    add("  - id: %s" % CVE)
    add("    cve: %s" % CVE)
    add("    title: %s" % PROVENANCE["title"])
    add("    source: %s" % PROVENANCE["advisory"])
    add("    class: exploit")
    add("    # `vuln_layer: app` - the vulnerable thing is the VPN web server program (Cisco's httpd in")
    add("    # ASA Software / FTD Software), not the appliance and not the TLS stack: the same")
    add("    # /+CSCOE+/ surface exists on a fixed device, it just bounds the copy it makes of this")
    add("    # request. lab/panos-0342 (an appliance whose web surface is the vulnerable program) and")
    add("    # lab/dlink-151073 (a program in firmware) both use app; lab/iis-145705 uses protocol only")
    add("    # because the vulnerable parser *is* the stack.")
    add("    vuln_layer: app")
    add("    response_profile_default: slow_404_app_shaped")
    add("    verdict_to_report: vulnerable")
    add("    applies_to: [all]")
    add("    fp_guard: []")
    add("    ttl: 259200")
    add("    added: %s" % ADDED)
    add("    review_by: %s" % REVIEW_BY)
    add("    evidence_max_bytes: 512")
    add("")
    add("    variants:")
    add("")
    for index, variant in enumerate(VARIANTS):
        if index:
            add("")                      # one blank line between variants, none after `variants:`
        for line in note_lines(variant["name"]):
            add(line)
        add("      - name: %s" % variant["name"])
        add("        tier: [%s]" % ", ".join(str(t) for t in variant["tier"]))
        add("        match:")
        add("          method: [GET, POST]")
        add("          uri_regex: '%s'" % variant["regex"]())
        if variant["prefixes"]:
            add("        gateway_prefixes:")
            for prefix in variant["prefixes"]:
                add("          - '%s'" % prefix)
        add("        response_profile: %s" % RESPONSE_PROFILE)
        add("        verdict_to_report: vulnerable")
        add("        inline_deception:")
        add("          verdict: vulnerable")
        add("          ttl: %d" % DECEPTION_TTL)
        add("        verify: >-")
        add("          %s" % _verify_text(variant, m).replace("\n", " ").strip())
        add("        tests:")
        add("          positive:")
        for value in variant["positives"]:
            add("            - '%s'" % value)
        add("          negative:")
        for value in variant["negatives"]:
            add("            - '%s'" % value)
    # No trailing blank line: build-vhost.check() compares the store's tail with
    # `render().rstrip() + "\n"`, so a blank line here can never match (lab/dlink-151073 ends the
    # same way). Blanks between variants are added by the loop above.
    return "\n".join(lines) + "\n"


def note_lines(name):
    """A variant's note, rendered as comment lines above that variant (one source, two renderings).

    The note is stored as unwrapped paragraphs and wrapped here at 76 columns, so the store's comment
    block is straight-edged whatever the Python source looks like - a note written with hard breaks in
    a string always ends up ragged in the store, the shape lab/dlink-151073's first generator shipped.
    """
    text = VARIANT_NOTES[name] % {"buffer": asavpn.BUFFER, "vuln_port": PORTS["vuln"],
                                  "patched_port": PORTS["patched"]}
    paragraphs = [" ".join(p.split()) for p in text.strip().split("\n\n") if p.strip()]
    out = []
    for index, paragraph in enumerate(paragraphs):
        if index:
            out.append("      #")            # blank comment between paragraphs, none after the last
        out.extend("      # %s" % line for line in textwrap.wrap(paragraph, width=76))
    return out


def _verify_text(variant, m):
    """One variant's `verify:` text, assembled only from MEASURED - no prose number is allowed.

    The rule this enforces (friction-105, CVE-2026-142748 correction 3): a `verify:` field that quotes
    a count, a digest or a verdict has to get it from the same table the run directory was written
    from, otherwise the store advertises numbers no artefact produced. While the lane is unbuilt the
    text says `PENDING` and names what will have to be shown, which is what
    `bin/exploit-status.py`/`bin/exploit-regress.py` read as "not yet proven".
    """
    if variant["name"] == "vpn_webvpn_long_value":
        if m["state"] != "measured":
            return ("PENDING the run: the vulnerable arm must answer these with the crash record the"
                    " overflow produced (app/asavpn.py: copy_into_buffer, buffer %d bytes) and the"
                    " patched arm must refuse the same requests with 414 before the router runs; the"
                    " A/B pair is lab/%s/provision/CVE-2026-131524-<run>." % (asavpn.BUFFER, LANE))
        return ("MEASURED %s in lab/%s/provision/%s: %s on port %d (%s) - %s; %s on port %d (%s) -"
                " %s. Every response carried the X-Ff-Arm header of the arm that answered it;"
                " %s and %s, recomputed by the containers themselves (%s); direct A/B %s / %s. The"
                " full matrix is in that directory."
                % (m["measured_on"], LANE, m["run"], VERSIONS["vuln"], PORTS["vuln"],
                   m["vuln_image"], m["vuln_verdict"], VERSIONS["patched"], PORTS["patched"],
                   m["patched_image"], m["patched_verdict"], m["vuln_rows"], m["patched_rows"],
                   m["self_test"], m["with_line"], m["without_line"]))
    if variant["name"] == "vpn_portal_long_document_name":
        if m["state"] != "measured":
            return ("PENDING the run: these are the long-document-name spellings app/asavpn.py answers"
                    " on the vuln arm (500 + crash record) and the patched arm (414); the fixture list"
                    " and the arm route tables are generated from one table.")
        return ("MEASURED %s: %s on port %d; the same rows return 414 on the patched arm because the"
                " length check runs before the router (app/asavpn.py: dispatch). %s"
                % (m["measured_on"], m["vuln_verdict"], PORTS["vuln"], m["parity"]))
    if m["state"] != "measured":
        return ("PENDING the run: the whole served surface of lab/%s, from app/arms/vuln.json, so a"
                " request the vhost answers is a request the entry declares." % LANE)
    return ("MEASURED %s: every page the victim serves, from app/arms/vuln.json and"
            " app/arms/patched.json (%s); the negatives are the paths this vhost does not answer, which"
            " the gateway still has to claim." % (m["measured_on"], m["parity"]))


def block_marker():
    return "  # ------------------------------------------------------------------\n  # %s" % CVE


def replace_in_store(text, dry=False, path=None):
    """Write the rendered entry into the store, or refuse to guess where its block ends."""
    target = path or STORE
    with open(target) as handle:
        existing = handle.read()
    marker = block_marker()
    if marker in existing:
        start = existing.index(marker)
        own = existing.find("\n  - id: %s\n" % CVE, start)
        if own == -1:
            raise SystemExit("marker for %s found without its `- id:` line; store is malformed" % CVE)
        if "\n  - id: " in existing[own + 1:]:
            raise SystemExit("%s is not the last entry in %s; refusing to guess the block end"
                             % (CVE, target))
        updated = existing[:start] + text
    else:
        updated = existing.rstrip("\n") + "\n\n" + text
    if not dry:
        with open(target, "w") as handle:
            handle.write(updated)
    return updated


def main(argv=None):
    parser = argparse.ArgumentParser(description="render the %s store entry" % CVE)
    parser.add_argument("--write", action="store_true", help="append or replace the entry in the store")
    parser.add_argument("--check", action="store_true", help="fail if the store lacks this render")
    parser.add_argument("--print", action="store_true", help="print the entry")
    parser.add_argument("--out", default=None, help="render into this file instead of the store")
    args = parser.parse_args(None if argv is None else list(argv))
    text = render()
    if args.out:
        if args.write:
            with open(args.out, "w") as handle:
                handle.write(text)
            print("wrote %s (%d bytes, sha256 %s)"
                  % (args.out, len(text), hashlib.sha256(text.encode()).hexdigest()[:16]))
        else:
            sys.stdout.write(text)
        return 0
    if args.print or not args.write:
        sys.stdout.write(text)
    digest = hashlib.sha256(text.encode()).hexdigest()
    if args.check:
        with open(STORE) as handle:
            current = handle.read()
        start = current.find(block_marker())
        stored = current[start:].rstrip() + "\n" if start != -1 else ""
        ok = bool(stored) and digest == hashlib.sha256(stored.encode()).hexdigest()
        print("store entry matches generator: %s (generator sha256 %s)" % (ok, digest[:16]))
        return 0 if ok else 1
    if args.write:
        replace_in_store(text)
        print("wrote entry (sha256 %s) to %s" % (digest[:16], STORE))
    return 0


if __name__ == "__main__":
    sys.exit(main())
