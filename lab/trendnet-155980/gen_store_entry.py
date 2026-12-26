#!/usr/bin/env python3
r"""Generate the CVE-2026-155980 signature entry, and hold the tables every other file reads.

Why a generator and not an edit
-------------------------------
`controller/signatures/signatures.yaml` is one file every lane appends to, and the failure this
project keeps recording (friction-57, the iis-145705 correction, 63030's rule) is an entry whose
fixture list and whose running victim are two documents that drift. So the tables live here once and
three consumers read them:

  * `controller/signatures/signatures.yaml` - the entry, written by `render()`;
  * `lab/trendnet-155980/build-vhost.py` - the victim's route table and arm specs, built from
    `PAYLOADS` and `VARIANTS` below (it imports this module rather than copying the lists);
  * `lab/trendnet-155980/poc.py` - the requests to send, from `entry_document()["variants"]`.

`bin/exploit-status.py` and `bin/exploit-regress.py` read the committed entry, so what this module
renders is what the ledger is graded on; a wrong fixture here fails the gate rather than passing
quietly.

The entry itself is generated from the tables (like `lab/dlink-151073/gen_store_entry.py` and
`lab/catdv-156441/gen_store_entry.py`) rather than maintained as a third copy of them. The older
lanes' fix for a generated file that drifts from the store is to *check* the store against the render;
that is what `--check` is for here, and it exits 1 naming the file that differs.

Usage
-----
    ./gen_store_entry.py --print              # the entry text, to stdout
    ./gen_store_entry.py --check              # exit 1 if the committed entry is not this render
    ./gen_store_entry.py --print --out DIR    # stage the entry instead of reading the repo's
    ./gen_store_entry.py --check --store F    # audit another store file (FF_STORE env also works)

Exit status: 0 ok, 1 mismatch/failure, 2 PyYAML missing on this interpreter (the same answer
`tests/unit/test_signatures.py` gives, so an interpreter without yaml reports the gap instead of
passing silently).
"""

import argparse
import hashlib
import os
import re
import sys

try:
    import yaml  # PyYAML: the store reader bin/exploit-regress.py and tests/unit/test_signatures.py use
except ImportError:  # pragma: no cover
    sys.stderr.write("PyYAML is required (python3 -m pip install pyyaml)\n")
    sys.exit(2)

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
DEFAULT_STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")

CVE = "CVE-2026-155980"
TITLE = ("TRENDnet TEW-921DAP 2.13B02/2.18B03: handle_request in /www/json/ezmesh_connect.lua "
         "interpolates the unauthenticated dpp_info argument into a shell command (CWE-78, "
         "VDB-461648)")

# The two arms. The vendor published no fix for either firmware - IONIX records "no confirmed patch
# ... The vendor did not respond to disclosure" and TRENDnet's own notice for this product line says
# the device is end-of-life/end-of-support - so the second arm is the same build with the fix applied
# and the version says so with the `-patched` suffix rather than inventing a release. lab/acronis-87887
# (`1.9.3.1031-patched` on the identical image), lab/php-115560 (`8.4.26-mit`) and lab/dlink-151073
# (`1.01ALB12-patched`, "D-Link ships no fixed firmware") are the precedents for the shape.
ARMS = ("vuln", "patched")
VERSIONS = {"vuln": "2.18B03", "patched": "2.18B03-patched"}
PORTS = {"vuln": 8190, "patched": 8191}
VICTIM_HOST = "ff-apache02"
VICTIM_IP = "10.20.0.226"

# The two URL spellings the entry declares, and the file behind them. The advisory names the *file*
# `/www/json/ezmesh_connect.lua`; the URL that file answers on a TRENDnet AP whose docroot is /www is
# `/json/ezmesh_connect.lua`, and `/www/json/ezmesh_connect.lua` is also answered because the docroot
# spelling survives in the leaked path and on devices served from `/`. Both are routes on both arms and
# both are prefixes on the variant, so neither is a claim the victim does not serve.
HANDLER_URL = "/json/ezmesh_connect.lua"
HANDLER_URL_DOCROOT = "/www/json/ezmesh_connect.lua"
HANDLER_FILE = "/www/json/ezmesh_connect.lua"

# The reference list the entry and the ledger both quote, one entry per line (so the store's `source:`
# block and lab/exploits/CVE-2026-155980/manifest.json's `provenance` cannot disagree about a URL).
REFERENCES = (
    "https://www.cve.org/CVERecord?id=CVE-2026-155980",
    "https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/155xxx/CVE-2026-155980.json",
    "https://vuldb.com/vuln/461648 (VDB-461648, the disclosing source the CVE record cites)",
    "https://vuldb.com/submit/1101386 (the VulDB submission the record is built from)",
    "https://www.ionix.io/vulnerabilities/cve-2026-155980.html (IONIX bulletin, 20 December 2026)",
    "https://cpst.checkpoint.com/vulnerabilities/cve-2026-155980 (CPAI-2026-21675, 22 December 2026)",
    "https://nvd.nist.gov/vuln/detail/CVE-2026-155980",
    "/var/lib/fleet-filter/workqueue/CVE-2026-155980.json (source candidate-review, epss 0.13,"
    " kev false, reference_code [])",
)


# ---------------------------------------------------------------------------------------------
# The reference strings, and where each one comes from. Nothing in the entry may be a string that is
# not in this table or derived from a string in it (lab/dlink-151073's rule, stated in its generator's
# docstring and enforced by --check finding a store that the render refuses).
# ---------------------------------------------------------------------------------------------
PROVENANCE = {
    "product":          "TRENDnet TEW-921DAP firmware 2.13B02 and 2.18B03 - the two versions every "
                        "source agrees on: the work-queue row (`description`: \"A vulnerability was "
                        "determined in TRENDnet TEW-921DAP 2.13B02/2.18B03. Affected is the function "
                        "handle_request\"), the CVE record, and IONIX's bulletin (\"Affected software: "
                        "TRENDnet TEW-921DAP firmware 2.13B02 / TRENDnet TEW-921DAP firmware "
                        "2.18B03\"). The queue row's `product` field says \"(no CPE)\"; the CVE record "
                        "carries `cpe:2.3:a:trendnet:tew-921dap:*`, which is the correction recorded in "
                        "lab/exploits/CVE-2026-155980/manifest.json.",
    "cve_source":       "https://www.cve.org/CVERecord?id=CVE-2026-155980 (also "
                        "https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/155xxx/"
                        "CVE-2026-155980.json) - the CVE Program record, assigned via VulDB.",
    "vuldb":            "https://vuldb.com/vuln/461648 and https://vuldb.com/submit/1101386 - "
                        "VDB-461648, the source the CVE record cites. It credits the reporter `shuoshe"
                        "ng1`, marks the exploit \"publicly available ... declared as proof-of-concept\", "
                        "lists CWE-77 and CWE-78, and CVSS 3.1 10.0 (AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/"
                        "A:H). The queue row carries epss 0.13 and kev false.",
    "ionix":            "https://www.ionix.io/vulnerabilities/cve-2026-155980.html (published December "
                        "20, 2026) - the bulletin quoted in the work-queue row for the root cause: "
                        "\"The `handle_request` function in `/www/json/ezmesh_connect.lua` does not "
                        "safely handle the `dpp_info` parameter. Manipulating that parameter results in "
                        "OS command injection\", and for the fix question: \"We found no confirmed patch "
                        "for this CVE. The vendor did not respond to disclosure. TRENDnet's support page "
                        "also carries a notice for similar TEW-921DAP issues, saying the product is "
                        "end-of-life and end-of-support and that no fix will be provided.\"",
    "checkpoint":       "https://cpst.checkpoint.com/vulnerabilities/cve-2026-155980 (CPAI-2026-21675, "
                        "published 22 Dec 2026, severity High) - describes it as unauthenticated command "
                        "injection, publishes no signature pattern, which is why the request shape here is "
                        "declared from the file and parameter names rather than copied from a vendor rule.",
    "handler_file":     "the string every source repeats: `/www/json/ezmesh_connect.lua`, the file whose "
                        "`handle_request` function the CVE record names. The same file answers the URL "
                        "spellings in HANDLER_URL / HANDLER_URL_DOCROOT.",
    "dpp_info":         "the parameter the CVE names (`dpp_info`). `dpp_info` is the DPP (Device "
                        "Provisioning Protocol) URI the Wi-Fi EasyMesh configuration handler receives, "
                        "which is what the file name `ezmesh_connect` says it is doing - connecting a "
                        "client by DPP URI. The value's own shape (a base64-ish URI with no shell "
                        "metacharacters) is the reason the shell-metacharacter payloads in PAYLOADS are "
                        "the exploit and a plain URI is the benign control.",
    "shell_command":    "the command the handler builds is not named by any source - the advisories say "
                        "a command is built from the parameter and executed, not which program. The lane "
                        "declares `wifi_dpp --uri <dpp_info>` as the stand-in (see the Containerfile: "
                        "`app/wifi_dpp.sh` is installed as `/usr/local/bin/wifi_dpp`, so the command the "
                        "vuln arm builds really runs and really prints the argument it was handed). The "
                        "claim the entry makes is `a command is built from dpp_info and run through a "
                        "shell`, which is the CVE's claim; the specific argv is this lane's declaration "
                        "and docs/EXPLOIT-CORPUS.md lists it under \"still open\" rather than quoting a "
                        "source that does not exist.",
    "fix":              "the only remediation any source states is IONIX's and OpenCVE's: remove or "
                        "sanitize `dpp_info` before using it. The patched arm implements exactly that - "
                        "the value is quoted before it is interpolated (app/ezmesh.py's `shell_quote`), "
                        "which is the minimal form of \"sanitize\" that keeps the route answering; "
                        "lab/dlink-151073 documents the same choice for the same reason (quoting the "
                        "argument is the fix the mechanism implies, and an arm that 404s instead would "
                        "prove the request was refused, not that the injection was fixed).",
    "reference_code":   "the work-queue row's `reference_code` is empty ([]), and no PoC repository is "
                        "linked from the CVE record or the advisories, so there is no script to vendor: "
                        "the victim is an emulation and the request shape is declared here (the same "
                        "honesty lab/catdv-156441 records for its own no-reference-code row).",
}

# ---------------------------------------------------------------------------------------------
# The payload family: the dpp_info values the entry declares, in the URL spellings it declares.
#
# Two rules govern this table, both from the earlier lanes:
#
#   * the raw/percent-encoded pair rule (CVE-2026-133469, CVE-2026-130196): a gateway that compares
#     literals sees `%3B` and `;` as different bytes, so every payload is declared in both spellings
#     where both are sendable. A raw `"`, space or backtick in a request target is *not* sendable -
#     the gateway's own request-line parser answers 400 before detection runs (lab/apps/dlink.md
#     records that wall) - so those payloads are declared encoded-only and the reason is in the
#     entry's own comment rather than left to be discovered.
#   * one list, two consumers (63030's rule): `poc.py` sends exactly these requests and
#     `build-vhost.py` puts exactly these rows in the victim, so a fixture the store declares but the
#     victim does not answer, or a route the victim answers that the store never claimed, fails the
#     gate instead of reading as a pass.
#
# `command` and the answer body are generated from `value` by app/ezmesh.py, so the entry cannot
# claim an exploit string the victim does not build (lab/apim-139934's `api_for_pair` pattern).
# ---------------------------------------------------------------------------------------------
PAYLOADS = (
    {
        "spelling": "dpp_uri",
        "value": "A1B2C3D4E5",
        "family": "clean",
        "targets": ["/json/ezmesh_connect.lua?dpp_info=A1B2C3D4E5",
                    "/json/ezmesh_connect.lua?dpp_info=A1B2C3D%34E5",
                    "/www/json/ezmesh_connect.lua?dpp_info=A1B2C3D4E5"],
        "note": "a well-formed DPP URI fragment: no shell metacharacter, so both arms run the same "
                "command and print the same bytes. It is on the *positive* list because the variant "
                "claims the route whenever dpp_info is present - the honest content of that claim is "
                "the arm pair, not a command the patched device would refuse.",
    },
    {
        "spelling": "quoted_id",
        "value": '";id;"',
        "family": "quoted",
        "targets": ["/json/ezmesh_connect.lua?dpp_info=%22%3Bid%3B%22",
                    "/www/json/ezmesh_connect.lua?dpp_info=%22%3Bid%3B%22"],
        "note": "the payload family's own shape (the D-Link/TRENDnet `\";id;\"` family): it closes the "
                "quote the command would wrap the argument in, names a command, reopens. On the vuln "
                "arm this is the value that stops being data - the command line becomes "
                "`wifi_dpp --uri \"\";id;\"` and `id` runs - and the encoded spelling is the sendable "
                "one (a raw `\"` in the target gets the gateway's 400).",
    },
    {
        "spelling": "semi_echo",
        "value": "A1B2C3D4E5;echo pwned",
        "family": "injected",
        "targets": ["/json/ezmesh_connect.lua?dpp_info=A1B2C3D4E5;echo%20pwned",
                    "/json/ezmesh_connect.lua?dpp_info=A1B2C3D4E5%3Becho%20pwned"],
        "note": "the classic `;` injection, with the injected command chosen so the evidence is "
                "byte-checkable on any base image: `echo pwned` prints `pwned` on busybox ash, dash "
                "and bash alike, so the Containerfile's `--execute` can run the built command through "
                "the real /bin/sh and compare the captured stdout with the bytes the store quotes "
                "(lab/dlink-151073's `model_stdout` reasoning, applied to the payload choice). The "
                "value `A1B2C3D4E5;id` - the spelling the PoC family uses - is also declared, below.",
    },
    {
        "spelling": "semi_id",
        "value": "A1B2C3D4E5;id",
        "family": "injected",
        "targets": ["/json/ezmesh_connect.lua?dpp_info=A1B2C3D4E5%3Bid"],
        "note": "the PoC family's spelling, `;id`. Declared as a route but excluded from the "
                "byte-for-byte `--execute` comparison, because `id`'s output is the *base image's* user "
                "database rather than a derivable string (its line is quoted from the provisioned "
                "container in lab/exploits/CVE-2026-155980/manifest.json instead of being generated).",
        "verifiable": False,
    },
    {
        "spelling": "amp_echo",
        "value": "A1B2C3D4E5&&echo pwned",
        "family": "injected",
        "targets": ["/json/ezmesh_connect.lua?dpp_info=A1B2C3D4E5%26%26echo%20pwned"],
        "note": "the `&&` spelling. Encoded only, because a raw `&` after the value would end the "
                "parameter in the handler's own query parser (the value would be `A1B2C3D4E5` and the "
                "injection would be an unrelated parameter), which is the difference between an "
                "encoded-pair fixture and a request that silently tests something else.",
    },
    {
        "spelling": "backtick_echo",
        "value": "A1B2C3D4E5`echo pwned`",
        "family": "injected",
        "targets": ["/json/ezmesh_connect.lua?dpp_info=A1B2C3D4E5%60echo%20pwned%60"],
        "note": "command substitution *inside* the argument: the value is unchanged in kind (a DPP URI) "
                "but expands to `A1B2C3D4E5pwned`. On the patched arm the quotes stop the expansion and "
                "the backticks are printed - the second row pair that separates \"the value was quoted\" "
                "from \"the request was refused\".",
    },
    {
        "spelling": "dollar_echo",
        "value": "$(echo pwned)",
        "family": "injected",
        "targets": ["/json/ezmesh_connect.lua?dpp_info=%24(echo%20pwned)",
                    "/json/ezmesh_connect.lua?dpp_info=$(echo%20pwned)"],
        "note": "the `$()` spelling of the same substitution, in both spellings the pair rule asks for "
                "(`$` and `(`/`)` are all sendable raw, so the encoded spelling exists to prove the "
                "matcher does not depend on one encoding).",
    },
)

# Every dpp_info value the lane models, in the order the routes are generated.
VALUES = tuple(payload["value"] for payload in PAYLOADS)

# The static pages the device serves, so the A/B has a benign control that is not the vulnerable route.
# The markup is the lane's own (no source publishes the TEW-921DAP login page), which is recorded here
# rather than presented as the vendor's HTML. /json/ezmesh_status.lua is a second handler in the same
# docroot that the emulation answers from a fixture rather than by dispatching: the CVE does not touch
# it, so it cannot differ between arms and has no reason to be a dispatch row - and leaving a path the
# entry names unserved is exactly the drift 63030's rule forbids.
STATIC_PAGES = {
    "/": ("200", "<!DOCTYPE html>\n<html><head><title>TEW-921DAP</title></head>\n<body><!-- "
                "TRENDnet TEW-921DAP management page. The firmware's markup is not published; this "
                "stub is what the emulated victim serves so that a request for the site and a request "
                "for the vulnerable handler are distinguishable. --></body></html>\n"),
    "/index.html": ("200", "<!DOCTYPE html>\n<html><head><title>TEW-921DAP</title></head>\n<body>"
                           "TRENDnet TEW-921DAP</body></html>\n"),
    "/json/ezmesh_status.lua": ("200", '{"status":"ok","mesh":"master","nodes":1}\n'),
}

# The handler's answer when the request is for the handler but carries no usable dpp_info: an error
# envelope on both arms (the file's own `handle_request` requires the parameter). Declared here so the
# store's `/json/ezmesh_connect.lua` fixture and the victim's answer are the same fact.
MISSING_DPP_RESPONSE = ("200", '{"status":"error","message":"missing dpp_info"}\n')
MISSING_DPP_BODY = MISSING_DPP_RESPONSE[1]

# The vhost's catch-all, for a path the victim does not serve (`/favicon.ico`, `/json/ezmesh_connect.LUA`
# - both are declared negatives). The body is the lane's own 404 page; what matters for the lane is that
# the answer is the *victim's* 404 and not the gateway's, which is what poc.py's `not_the_vhost_answer`
# classifier checks.
CATCH_ALL = ("404", '<html><head><title>404 Not Found</title></head><body>404 Not Found</body></html>\n')

# ---------------------------------------------------------------------------------------------
# The variants, and the fixtures each declares. `uri_regex` is built from the targets, so a target
# added to PAYLOADS without rebuilding the entry is caught by --check rather than passing unnoticed.
# ---------------------------------------------------------------------------------------------
VARIANTS = (
    {
        "name": "ezmesh_dpp_info_query",
        "tier": [1, 2],
        "match": {"method": ["GET", "POST"], "uri_regex": None},   # regex filled in by uri_regex()
        "gateway_prefixes": [HANDLER_URL + "?dpp_info=", HANDLER_URL_DOCROOT + "?dpp_info="],
        "response_profile": "slow_404_app_shaped",
        "verdict_to_report": "vulnerable",
        "inline_deception": {"verdict": "vulnerable", "ttl": 604800},
        "positive": [target for payload in PAYLOADS for target in payload["targets"]]
                    + ["/json/ezmesh_connect.lua?dpp_info=A1B2C3D4E5&node=1"],
        "negative": [
            "/json/ezmesh_connect.lua",
            "/json/ezmesh_connect.lua?dpp_info=",
            "/json/ezmesh_connect.lua?info=A1B2C3D4E5",
            "/json/ezmesh_connect.lua?node=1&dpp_info=A1B2C3D4E5",
            "/json/ezmesh_status.lua?dpp_info=A1B2C3D4E5",
            "/json/EZMesh_Connect.lua?dpp_info=A1B2C3D4E5",
            "/www/json/ezmesh_connect.lua",
            "/index.html?dpp_info=A1B2C3D4E5",
        ],
        "comment": """\
The request the CVE names: the handler file as a URL, and a `dpp_info` parameter. The declared
prefix ends at `dpp_info=`, so the rule still requires the parameter the vulnerability is in -
and over-matches every value of it, including the clean DPP URI above, which is the accepted cost
of a query-parameter rule (lab/f5-145717's vdi_directive_query and lab/dlink-151073's
mydlink_asp_login_api_page both state the same trade). It also under-matches in one direction that
has to be said out loud: a literal prefix can only ever read `?dpp_info=` in first position, so
`GET /json/ezmesh_connect.lua?node=1&dpp_info=A1B2C3D4E5` - a request the handler dispatches and
executes - matches neither this prefix nor the regex, and is listed as the negative that documents
it (the same shape as the dotnet-142748 under-match note in lab/dlink-151073).
`/json/EZMesh_Connect.lua` is a second documented negative with a different reason: the regex is
case-sensitive, the device would 404 the mixed-case spelling, but the gateway ASCII-lowercases the
request target before prefix-matching (bin/render-gateway-detection.py's `fold_uri`), so it claims
it anyway. The entry states that rather than leaving it to be discovered.""",
    },
    {
        "name": "ezmesh_dpp_info_body",
        "tier": [1],
        "match": {"body_marker": "dpp_info="},
        "response_profile": "slow_404_app_shaped",
        "verdict_to_report": "vulnerable",
        "inline_deception": {"verdict": "vulnerable", "ttl": 604800},
        "positive": ["dpp_info=A1B2C3D4E5",
                     "dpp_info=%22%3Bid%3B%22",
                     "dpp_info=A1B2C3D4E5%3Becho%20pwned",
                     "dpp_info=A1B2C3D4E5&node=1"],
        "negative": ["info=A1B2C3D4E5",
                     "dpp_info",
                     "dpp_infoX=A1B2C3D4E5",
                     "node=1",
                     "api_name=login&api_page=x;id"],
        "comment": """\
The same call when the client sends it as a POST body, which is how a mesh controller posts a DPP
URI and the only half of this CVE the gateway can enforce at tier 1 without a URI: the gateway
searches a body for a literal (there is no body regex), so the marker is the parameter name the CVE
is named after and the positives are *bodies*, not URIs (lab/dlink-151073's mydlink_api_login_body,
lab/catdv-156441's admin_role_grant_body, lab/apim-139934's saml_response_body are the precedents).
Because a literal cannot say "and the value carries a metacharacter", this variant claims every POST
that names `dpp_info`, honest ones included - the same trade those entries record. The negatives are
the shapes that are not this parameter: `info=A1B2C3D4E5` and `dpp_infoX=...` (a different name and
a name with a suffix, which a substring search must not treat as the parameter), a body with no `=`
at all, and `api_name=login&api_page=x;id` - another entry's marker, listed so a future edit that
widens this one has to notice it.""",
    },
    {
        "name": "ezmesh_connect_surface",
        "tier": [2],
        "match": {"uri_regex": None},
        "gateway_prefixes": ["/json/", "/www/json/", "/", "/index.html"],
        "response_profile": "generic_slow",
        "verdict_to_report": "vulnerable",
        "positive": ["/json/ezmesh_connect.lua", "/www/json/ezmesh_connect.lua", "/", "/index.html",
                     "/json/ezmesh_status.lua"],
        "negative": ["/json/ezmesh_connect.LUA", "/JSON/ezmesh_connect.lua",
                     "/json/ezmesh_connect.lua.bak", "/favicon.ico"],
        "comment": """\
Tier 2 (log-replay) only, by design: `/` and `/index.html` are the device's own pages and claiming
them inline would tariff the whole management UI whenever this signature is on (lab/dlink-151073's
mydlink_dispatcher_surface and lab/iis-145705's site_static_surface reason). Listing them is what
keeps the victim's route table and this entry one list (63030's rule), and it is the surface the A/B
replays to show that honest traffic to the same device is still proxied while the tier-1 variants
fire. `/json/ezmesh_status.lua` is listed because the emulated victim serves it (a second handler in
the same docroot) - a route the victim serves that the entry refused to claim is the drift the rule
forbids, so it is declared here rather than invented silently.""",
    },
)


def uri_regex(variant):
    """The variant's `uri_regex`, built from the tables rather than written beside them.

    For the query variant the pattern is the two declared URL spellings with the declared
    `dpp_info` values as an alternation - which is what makes every positive match by construction
    and every declared negative miss, and is the same construction lab/dlink-151073 and
    lab/catdv-156441 use (a pattern written next to the fixture list drifts from it; a pattern built
    from it cannot).
    """
    if "body_marker" in variant["match"]:
        return None
    if variant["name"] == "ezmesh_connect_surface":
        return (r"^(?:/json/ezmesh_[A-Za-z0-9_\-]{3,32}\.lua|/www/json/ezmesh_[A-Za-z0-9_\-]{3,32}"
                r"\.lua|/index\.html|/)(?:\?[^\s]*)?$")
    pages = r"(?:/json/ezmesh_connect\.lua|/www/json/ezmesh_connect\.lua)"
    values = "|".join(re.escape(value)
                      for value in sorted({target.partition("?dpp_info=")[2]
                                           for target in variant["positive"]
                                           if "?dpp_info=" in target},
                                          key=lambda value: (-len(value), value)))
    return r"^%s\?dpp_info=(?:%s)(?:&(?:[A-Za-z0-9_\-.%%]+=[A-Za-z0-9_\-.%%]*)?)?$" % (pages, values)


def variants():
    """The variant dicts with every derived field filled in (the shape `render()` and poc.py read)."""
    built = []
    for variant in VARIANTS:
        filled = dict(variant)
        filled["tests"] = {"positive": list(variant["positive"]),
                           "negative": list(variant["negative"])}
        filled.pop("positive", None)
        filled.pop("negative", None)
        match = dict(variant["match"])
        if match.get("uri_regex") is None:
            built_regex = uri_regex(variant)
            if built_regex is not None:
                match["uri_regex"] = built_regex
        filled["match"] = match
        built.append(filled)
    return built


def render(path=None):
    """The entry text, as it is committed in the store.

    `path` is accepted for the staging pattern the older lanes use (`--print --out DIR`) and ignored:
    the entry is rendered from this module's tables, not read back out of a store, which is the point
    of the generator (lab/dlink-151073's `render(path)` contract, and the reason a copy of the entry
    cannot drift from the code that produced it).
    """
    lines = []
    lines.append("  # ------------------------------------------------------------------")
    lines.append("  # CVE-2026-155980 - \"TRENDnet TEW-921DAP firmware 2.13B02 and 2.18B03: OS command")
    lines.append("  #   injection via the dpp_info parameter of /www/json/ezmesh_connect.lua,")
    lines.append("  #   unauthenticated\", disclosed 2026-12-20 by VulDB (VDB-461648, submission")
    lines.append("  #   1101386, reporter shuosheng1); CVSS 3.1 10.0 CRITICAL")
    lines.append("  #   (AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H), CVSS 4.0 10.0, EPSS 0.13, KEV false.")
    lines.append("  #   The vendor published no fix (IONIX: \"no confirmed patch ... The vendor did not")
    lines.append("  #   respond to disclosure\", the product line is end-of-life), so the patched arm is")
    lines.append("  #   the mitigation twin lab/dlink-151073 uses rather than a release that never")
    lines.append("  #   happened. The queue row's reference_code is empty and no PoC repository is")
    lines.append("  #   linked from the record, so this is an emulated victim with a declared request")
    lines.append("  #   shape, and lab/trendnet-155980/gen_store_entry.py is the source of every string")
    lines.append("  #   in it (its PROVENANCE table names the reference for each).")
    lines.append("  # @source https://www.cve.org/CVERecord?id=CVE-2026-155980 - the CVE Program record")
    lines.append("  #   (assigned via VulDB); https://vuldb.com/vuln/461648 - VDB-461648, the")
    lines.append("  #   disclosing source the record cites, with the CWE-77/CWE-78 classification, the")
    lines.append("  #   10.0 vector and the \"exploit is publicly available ... proof-of-concept\"")
    lines.append("  #   statement; https://www.ionix.io/vulnerabilities/cve-2026-155980.html - the")
    lines.append("  #   bulletin quoted by the work-queue row for the root cause (\"The `handle_request`")
    lines.append("  #   function in `/www/json/ezmesh_connect.lua` does not safely handle the")
    lines.append("  #   `dpp_info` parameter\"); https://cpst.checkpoint.com/vulnerabilities/")
    lines.append("  #   cve-2026-155980 (CPAI-2026-21675) - second opinion, no pattern published;")
    lines.append("  #   /var/lib/fleet-filter/workqueue/CVE-2026-155980.json - the queue row")
    lines.append("  #   (source candidate-review, epss 0.13, kev false, reference_code []).")
    lines.append("  # @lab lab/trendnet-155980/gen_store_entry.py - this generator; every fixture")
    lines.append("  #   below comes from its PAYLOADS/VARIANTS tables.")
    lines.append("  - id: %s" % CVE)
    lines.append("    cve: %s" % CVE)
    lines.append("    title: %s" % _quote(TITLE))
    lines.append("    source: >-")
    for reference in REFERENCES:
        lines.append("      %s" % reference)
    lines.append("    class: exploit")
    lines.append("    # `vuln_layer: app` - the vulnerable code is the Lua handler in the firmware, not")
    lines.append("    # the device's HTTP server and not a protocol: the same /json/ezmesh_connect.lua")
    lines.append("    # route exists on the patched handler, it just does not hand your argument to a")
    lines.append("    # shell. lab/dlink-151073 and lab/panos-0342 (appliances whose web surface is the")
    lines.append("    # vulnerable program) use app for the same reason.")
    lines.append("    vuln_layer: app")
    lines.append("    response_profile_default: slow_404_app_shaped")
    lines.append("    verdict_to_report: vulnerable")
    lines.append("    applies_to: [all]")
    lines.append("    fp_guard: []")
    lines.append("    ttl: 259200")
    lines.append("    added: 2026-12-26")
    lines.append("    review_by: 2027-06-26")
    lines.append("    evidence_max_bytes: 512")
    lines.append("")
    lines.append("    variants:")
    for variant in variants():
        lines.append("")
        for line in (variant.get("comment") or "").rstrip().split("\n"):
            lines.append("      # " + line.rstrip())
        lines.append("      - name: %s" % variant["name"])
        lines.append("        tier: [%s]" % ", ".join(str(t) for t in variant["tier"]))
        if "gateway_prefixes" in variant:
            lines.append("        gateway_prefixes:")
            for prefix in variant["gateway_prefixes"]:
                lines.append("          - %s" % _yaml_scalar(prefix))
        if "response_profile" in variant:
            lines.append("        response_profile: %s" % variant["response_profile"])
        if "verdict_to_report" in variant:
            lines.append("        verdict_to_report: %s" % variant["verdict_to_report"])
        if "inline_deception" in variant:
            lines.append("        inline_deception:")
            lines.append("          verdict: %s" % variant["inline_deception"]["verdict"])
            lines.append("          ttl: %d" % variant["inline_deception"]["ttl"])
        lines.append("        match:")
        for key in sorted(variant["match"]):
            value = variant["match"][key]
            if isinstance(value, list):
                lines.append("          %s: [%s]" % (key, ", ".join(str(v) for v in value)))
            else:
                lines.append("          %s: %s" % (key, _yaml_scalar(str(value))))
        lines.append("        verify: >-")
        for line in _wrap(_variant_verify(variant)):
            lines.append("          " + line)
        lines.append("        tests:")
        for key in ("positive", "negative"):
            lines.append("          %s:" % key)
            for fixture in variant["tests"][key]:
                lines.append("            - %s" % _yaml_scalar(fixture))
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _variant_verify(variant):
    """The `verify` text for one variant: the claim, and the measurement that backs it.

    Kept in a function so the MEASURED block is the only place a run's numbers are written; before a
    run is recorded the text says PENDING in front of every claim it cannot yet make, which is the
    shape lab/dlink-151073 uses so an unverified entry cannot read as a measured one.
    """
    measured = MEASURED
    run_ref = "data/lab/poc-runs/%s" % (measured.get("run") or "<run>")
    if variant["name"] == "ezmesh_dpp_info_query":
        body = ("%s %s on ff-trendnet-155980-vuln: %s; the same requests against"
                " ff-trendnet-155980-patched answer %s - the fix removes the effect and keeps the route"
                " serving (check-vuln.txt / check-patched.txt, %s and %s; verdicts %s / %s). Through the"
                " gateway: %s with this entry's rule against %s without it, both fronting the same"
                " vulnerable victim - the full matrix is in %s." % (
                    "MEASURED" if measured.get("state") == "measured" else "PENDING",
                    measured.get("measured_on", ""),
                    measured.get("exploit_line", "the executed command and its output"),
                    measured.get("patched_line", "the same page with no command output"),
                    measured.get("vuln_rows", "the rows"), measured.get("patched_rows", "the rows"),
                    measured.get("vuln_verdict", "the verdict"),
                    measured.get("patched_verdict", "the verdict"),
                    measured.get("with_line", "the A/B arm"), measured.get("without_line", "the A/B arm"),
                    run_ref))
        return body
    if variant["name"] == "ezmesh_dpp_info_body":
        return ("%s on the same victim: the four declared bodies are POSTed to %s, the endpoint the"
                " handler answers, and the vuln arm answers each with the dispatch result quoted above"
                " while `info=A1B2C3D4E5` and `dpp_infoX=A1B2C3D4E5` answer the handler's"
                " missing-parameter error - the rows that prove the marker is this parameter and not any"
                " body with an `=`. A body_marker form is the only way to enforce the POST half of this"
                " CVE at tier 1 (the gateway compares a body against a literal, there is no body regex),"
                " so this variant also claims the honest `dpp_info=A1B2C3D4E5` POST, stated above rather"
                " than left to be discovered. Full matrix: %s." % (
                    "MEASURED" if measured.get("state") == "measured" else "PENDING", HANDLER_URL,
                    run_ref))
    return ("Not enforceable at tier 1 by design (see the comment): every path the victim serves is"
            " listed here so the victim's route table and this entry's fixture set stay one list"
            " (63030's rule), and it is the surface the A/B replays to show that honest traffic to the"
            " same device is still proxied while the two tier-1 variants above are firing. Full matrix:"
            " %s." % run_ref)


# The block every `verify` string reads. Filled in from the recorded run; `state` is the switch that
# keeps an unmeasured entry saying so.
MEASURED = {
    # The single run every `verify` string in this entry quotes. Written from
    # data/lab/poc-runs/CVE-2026-155980-20261226T155945Z after the containers were built by
    # provision.sh; the rule here is lab/dlink-151073's - one run, named everywhere a number is quoted,
    # rather than a number without a run.
    "state": "measured",
    "measured_on": "2026-12-26T15:59:45Z",
    "run": "CVE-2026-155980-20261226T155945Z",
    "exploit_line": (
        "`GET /json/ezmesh_connect.lua?dpp_info=A1B2C3D4E5` answers "
        "`{\"command\":\"wifi_dpp --uri A1B2C3D4E5\",\"command_stdout\":"
        "\"ZHBwLXVyaT1BMUIyQzNENEU1Cg==\"}` (decoded `dpp-uri=A1B2C3D4E5`) and "
        "`?dpp_info=A1B2C3D4E5;echo pwned` answers `command_stdout` `dpp-uri=A1B2C3D4E5` plus "
        "`pwned`, which is the second command executing"),
    "patched_line": (
        "the same JSON with `command_stdout` unchanged and the command "
        "`wifi_dpp --uri 'A1B2C3D4E5;echo pwned'` - the value quoted, so no second command ran"),
    "vuln_rows": "58 declared routes, 0 mismatches",
    "patched_rows": "58 declared routes, 0 mismatches",
    "vuln_verdict": "EXPLOITED (9 of 30 responses carried output the injected command produced)",
    "patched_verdict": "NOT-VULNERABLE (0 of 30 responses carried the same output)",
    "with_line": (
        "38 probes, 38 inline, 0 proxied, 20 spool claims (policy sha256 "
        "cc2d2ed3fcc5f1b2e4a4e8036a1ebc0330e73beabfbc62150559114e0f695a87, detection sha256 "
        "aebc68da7f50777e9416df23061dc57d1390979ae20f552ec282b8a3a94bae52)"),
    "without_line": (
        "38 probes, 8 inline, 30 proxied, 1 spool claim (policy sha256 "
        "6e7fd600481895aea55f6e931e6a4fe847eac65c70735ea7eb0318cc2effdd78, detection sha256 "
        "fad5f2afb8876abd207513e83abc3c825d8ddcd6bad0075ef85875ad93fd2b8e); the single claim is "
        "`body:api_name=login&api_page=` from CVE-2026-151073, which matches the body this entry "
        "declares as a negative of ezmesh_dpp_info_body, and the seven `generic` answers after it are "
        "that claim's quarantine on the shared 127.0.0.1 source, not this entry firing"),
}


def _yaml_scalar(value):
    """Quote a YAML scalar only when it needs it (`;`, `%`, a leading quote, and `{}` all do)."""
    plain = not any(ch in value for ch in ":{}[],&*#?|-<>=!%@`\"'") and not value.startswith(" ")
    if plain and value.strip() == value and value != "":
        return value
    return _quote(value)


def _quote(value):
    return "'" + value.replace("'", "''") + "'"


def _wrap(text, indent=6, width=100):
    """Wrap prose for a `>-` block at `indent` (the store's own wrapping, ~100 columns)."""
    words = str(text).split(" ")
    lines, line = [], ""
    for word in words:
        candidate = word if not line else line + " " + word
        if len(candidate) <= width or not line:
            line = candidate
        else:
            lines.append(line)
            line = word
    if line:
        lines.append(line)
    return lines


def entry_document(path=None):
    """The committed entry for this CVE, parsed from the store (the shape poc.py and build-vhost read).

    Parsed out of the whole store document rather than out of the rendered block: a field the store drops
    (a malformed variant, a key typed at the wrong indent) has to make this fail, not silently return the
    generator's own opinion of the entry.
    """
    store_path = path or os.environ.get("FF_STORE") or DEFAULT_STORE
    with open(store_path) as handle:
        document = yaml.safe_load(handle)
    for entry in document.get("signatures") or []:
        if str(entry.get("id")) == CVE:
            return entry
    raise SystemExit("gen_store_entry.py: %s is not in %s (run without --out, or add it)"
                     % (CVE, store_path))


def store_sha256(path=None):
    """The sha256 of the store file's bytes - the same value bin/render-gateway-detection.py stamps."""
    store_path = path or os.environ.get("FF_STORE") or DEFAULT_STORE
    with open(store_path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def rendered_entry_sha256():
    """The sha256 of the text this module renders (a different question from the store's hash)."""
    return hashlib.sha256(render().encode("utf-8")).hexdigest()


def check(path=None):
    """Exit 1 unless the committed entry is exactly this render; print both digests either way."""
    store_path = path or os.environ.get("FF_STORE") or DEFAULT_STORE
    try:
        committed = _entry_text_in_store(store_path)
    except SystemExit as error:
        # The store has no such entry block: print the store digest and the reason before propagating,
        # so a failing --check says which file it audited and why (the same contract as the passing path).
        sys.stdout.write("gen_store_entry.py: store %s sha256 %s\n" % (store_path, store_sha256(
            store_path)))
        sys.stdout.write("gen_store_entry.py: %s\n" % error)
        raise
    mine = render(store_path)
    sys.stdout.write("gen_store_entry.py: store %s sha256 %s\n" % (store_path, store_sha256(store_path)))
    sys.stdout.write("gen_store_entry.py: rendered entry sha256 %s\n"
                     % hashlib.sha256(mine.encode("utf-8")).hexdigest())
    if committed.rstrip() == mine.rstrip():
        sys.stdout.write("OK: %s matches lab/trendnet-155980/gen_store_entry.py\n" % store_path)
        return 0
    sys.stdout.write("MISMATCH: %s differs from the render (regenerate it)\n" % store_path)
    return 1


def locate(text, entry_id=CVE):
    """(start, end) character offsets of one entry's block, including the comment header above it.

    Bounding from the entry's own header to the *next* entry's header is the shape lab/catdv-156441
    settled on after two lanes got it wrong in opposite directions: lab/xdb-127507 bounded its block "to
    end-of-file" and lab/node-143945 bounded it "to the next `- id:` line" (which swallows the following
    entry's header comment), and both started reporting drift the moment another entry was appended after
    them (friction-105). This lane is the store's last entry today, so a naive "to end-of-file" bound
    would pass here and break the moment someone appends the next CVE - which is the failure worth
    designing against now. The offsets are characters, not line numbers: lab/catdv-156441's first version
    returned line numbers where its callers wanted offsets, which is the friction-105 class in one line of
    code.
    """
    lines = text.split("\n")
    for index, line in enumerate(lines):
        if line.strip() in ("- id: %s" % entry_id, "id: %s" % entry_id):
            start = index
            while start > 0 and lines[start - 1].lstrip().startswith("#"):
                start -= 1
            stop = index + 1
            while stop < len(lines) and not lines[stop].lstrip().startswith("- id: "):
                stop += 1
            while stop > index + 1 and (not lines[stop - 1].strip()
                                        or lines[stop - 1].lstrip().startswith("#")):
                stop -= 1
            block = "\n".join(lines[start:stop])
            offset = len("\n".join(lines[:start])) + (1 if start else 0)
            return offset, offset + len(block)
    return None


def _entry_text_in_store(store_path):
    """The entry's text as committed, from its comment header to the entry below it."""
    with open(store_path, encoding="utf-8") as handle:
        text = handle.read()
    bounds = locate(text)
    if bounds is None:
        raise SystemExit("gen_store_entry.py: no `- id: %s` in %s (run --write to add it)"
                         % (CVE, store_path))
    start, end = bounds
    return text[start:end] + "\n"


def write_store(path=None):
    """Put the render into the store, replacing this entry's block in place (catdv's/dlink's `--write`).

    Replacing the located block rather than appending means the generator can be re-run after the entry
    exists without duplicating it, and it is what makes `--check` fixable from the same file that found
    the drift (dlink's `replace_in_store` refuses when its entry is not last; `locate()` bounds the block
    here instead, so this lane stays checkable after the next CVE is appended).
    """
    store_path = path or os.environ.get("FF_STORE") or DEFAULT_STORE
    with open(store_path, encoding="utf-8") as handle:
        text = handle.read()
    rendered = render(store_path)
    bounds = locate(text)
    if bounds is None:
        updated = text.rstrip("\n") + "\n\n" + rendered
    else:
        start, end = bounds
        updated = text[:start] + rendered.rstrip("\n") + text[end:]
    with open(store_path, "w", encoding="utf-8") as handle:
        handle.write(updated)
    return store_path


def main(argv=None):
    parser = argparse.ArgumentParser(description="render the CVE-2026-155980 store entry")
    parser.add_argument("--print", dest="printing", action="store_true", help="print the entry text")
    parser.add_argument("--check", action="store_true", help="fail if the committed entry differs")
    parser.add_argument("--write", action="store_true", help="write the entry into the store in place")
    parser.add_argument("--out", help="write the entry text here instead of stdout")
    parser.add_argument("--store", help="store file to audit (default: the repo's, or FF_STORE)")
    args = parser.parse_args(argv)
    if args.write:
        print("wrote %s" % write_store(args.store))
        return 0
    if args.check:
        return check(args.store)
    text = render(args.store)
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text)
        sys.stdout.write("%s\n" % args.out)
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
