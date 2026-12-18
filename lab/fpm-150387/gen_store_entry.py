#!/usr/bin/env python3
"""CVE-2026-150387 - one source for the arms, the app's routes, the fixtures and the store entry.

The CVE in one paragraph
------------------------
PHP-FPM ships two things that this CVE is about, and neither of them is libphp: the status
endpoint (`pm.status_path`, answered inside the FPM master's request handler) and the sample page
`sapi/fpm/www/status_scripts_src/status.html`, the file that renders that endpoint's JSON for a
human. The page assigns the JSON fields into the DOM as HTML, so the `request uri` field - which
FPM keeps verbatim for the last request each worker handled, up to 511 bytes - becomes markup in
the page. An attacker does not need a vulnerable script: any ordinary request that carries markup
in its own request target gets remembered, and the next operator who opens the status page
executes it. The fix in 8.4.29 (GHSA-q8fm-p8fx-h6r6, CVSS 4.0 5.3 MEDIUM, also fixed in 8.2.37 /
8.3.38 / 8.5.14 / 8.6.1) writes those fields as text instead of HTML.

Why this lane has two victims instead of one
--------------------------------------------
`lab/apps/php.md` says the version pair is the proof and that a victim outside the range cannot
reproduce the bug however the payload is shaped. For this CVE the vulnerable artifact is a *file*
inside the image, so the two arms differ in exactly the file the advisory changed:

    vuln     docker.io/library/php:8.4.26-fpm   (in range: 8.4.0 <= 8.4.26 < 8.4.29)
    patched  docker.io/library/php:8.4.29-fpm   (the first 8.4 release with the fix)

`web/vuln/status.html` and `web/patched/status.html` are those two files, copied out of the two
images by deploy.sh and committed with their sha256, so the difference the A/B shows is the
difference the release made and not something this lane wrote. `poc.py` proves the vulnerability
by **diffing the two pages rendered from the same plant request**: the 8.4.26 page contains the
attacker's markup as an element (with the `details` payload below, `document.title` becomes `1`),
the 8.4.29 page contains the same bytes escaped. That comparison is the ledger's `effect_observed` /
`effect_absent_through_control` pair in the only form this CVE can produce it - a page that never
contained the markup at all would also fail to execute, so "the same request, two pages" is what
separates *the fix stopped it* from *nothing was planted*.

Everything is generated from the tables below
---------------------------------------------
    --dump-arms        role / php version / image / containers / port, for deploy.sh and poc.py
    --dump-fixtures    every fixture as JSON, for poc.py and gw-ab.py (probes/fixtures.json)
    --dump-entry       the YAML entry to stdout (this is what goes into the store)
    --check-sync       the store's entry vs this derivation, exit 1 on drift
    --summary          the fixture set as a table

`--check-sync` is the reason the fixtures live here instead of in three files: the app's route
table, the store's `tests`, the PoC's replay list and the gateway's `gateway_prefixes` all come
from `POOL_SCRIPTS` x `PAYLOADS`, so a fixture the store declares but the app would not answer -
the wall `lab/php-129496` records for its own lane, "an image that served a page its own spec did
not contain" - cannot exist quietly.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
FIXTURES_JSON = os.path.join(HERE, "probes", "fixtures.json")

CVE = "CVE-2026-150387"
GHSA = "GHSA-q8fm-p8fx-h6r6"
ADVISORY_URL = "https://github.com/advisories/" + GHSA
NVD_URL = "https://nvd.nist.gov/vuln/detail/" + CVE
WORKQUEUE = "/var/lib/fleet-filter/workqueue/" + CVE + ".json"
ADDED = "2026-12-17"
REVIEW_BY = "2027-06-17"
# One line, not a folded three-liner: `check_sync` compares the store's parsed `title` against this
# constant, and YAML folds a multi-line plain scalar by joining lines with a single space, which is
# exactly the kind of invisible difference a string compare misses (lab/php-126714's whitespace
# drift, one class of "the doc and the code say different things").
TITLE = ("PHP-FPM's sample status page inserts the status values as HTML, so the request URI "
         "an attacker put in the query string of any earlier request becomes markup for "
         "whoever opens the page next")
AFFECTED = ("8.2.* before 8.2.37, 8.3.* before 8.3.38, 8.4.* before 8.4.29, "
            "8.5.* before 8.5.14, 8.6.* before 8.6.1")
CVSS = "5.3 MEDIUM (CVSS 4.0)"

# --- the victims ---------------------------------------------------------------------------------
# One host (ff-apache02), two arms, one nginx front end per arm. The address is written as the
# address rather than the name (lab/apps/php.md: the name only resolves from a host whose
# /etc/hosts the operator edited). The ports come from the block the PHP lanes have not taken:
# 8142/8143/8144 are lab/php-150185's three arms, 9000 and 8092 are the two containers
# CVE-2026-129289 declared for the same pool, so this lane takes 8145/8146.
VICTIM_HOST = "10.20.0.226"
FPM_NETWORK = "ff-fpmnet"          # the network the 129289 lane created; both arms join it

ARMS = [
    {
        "role": "vuln",
        "php": "8.4.26",
        "sapi": "fpm",
        "image": "localhost/ff-fpm-150387:8.4.26-vuln",
        "fpm_container": "ff-fpm-150387-vuln",
        "front_container": "ff-fpm-front-150387-vuln",
        "port": 8145,
        "status_page": "web/vuln/status.html",
        "status_page_sha": "web/vuln/status.html.sha",
        "front_conf": "nginx/vuln.conf",
    },
    {
        "role": "patched",
        "php": "8.4.29",
        "sapi": "fpm",
        "image": "localhost/ff-fpm-150387:8.4.29-patched",
        "fpm_container": "ff-fpm-150387-patched",
        "front_container": "ff-fpm-front-150387-patched",
        "port": 8146,
        "status_page": "web/patched/status.html",
        "status_page_sha": "web/patched/status.html.sha",
        "front_conf": "nginx/patched.conf",
    },
]


def url(role: str) -> str:
    return "http://{}:{}".format(VICTIM_HOST, arm(role)["port"])


def status_page_sha(role: str):
    """The sha256 recorded next to an arm's status.html, in `sha256sum` format.

    deploy.sh writes this file when it extracts the page from the image and refuses to start an arm
    whose committed copy no longer matches the image, so poc.py can assert on the served page without
    re-extracting anything (lab/php-126714's wall: a lane documenting a file and serving another).
    """
    path = os.path.join(HERE, arm(role)["status_page_sha"])
    if not os.path.exists(path):
        return None
    return open(path).read().split()[0]


def arm(role: str) -> dict:
    for a in ARMS:
        if a["role"] == role:
            return a
    raise KeyError(role)


# --- the surface the signature claims -------------------------------------------------------------
# The two files the CVE is in. `pm.status_path = /status` is set by conf/zz-lab-status.conf because
# the stock image ships it commented out (measured on ff-fpm: `pm.status_path => no value`), so the
# endpoint exists only once a pool sets it - the same class of wall CVE-2026-129289 hit with
# `fastcgi_keep_conn on`: an advisory that assumes a configuration the image does not ship.
# The two files the CVE is in, taken from the images rather than from the advisory:
#   /status        - the FPM status endpoint (`pm.status_path`), the answer the page fetches, and
#                    the value conf/zz-lab-status.conf sets the path to
#   /status.html   - the sample page that renders that answer with innerHTML: the file 8.4.29 fixed,
#                    and the reason the two arms of this lane are the two images rather than one
#                    image and a diff (web/vuln/status.html, web/patched/status.html and
#                    probes/status-file-inventory.json are the two copies and the count between them)
# `pm.status_path` is unset in the stock image (measured: `pm.status_path => no value => no value`),
# so the endpoint exists only once a pool sets it - the same class of wall CVE-2026-129289 hit with
# `fastcgi_keep_conn on`: an advisory that assumes a configuration the image does not ship.
STATUS_ENDPOINT = "/status"
STATUS_PAGE_PATHS = ["/status.html"]
POOL_NAME = "www"                  # the pool conf/zz-lab-status.conf defines, and the value every
                                   # /status answer reports - the field poc.py asserts on

# The pool's scripts and the query parameters each one really accepts - the app's own route table
# (lab/fpm-150387/src/), not a guess. The reason the parameter names must be enumerated is the
# gateway's own rule (docs/spec/DETECTION-INPUTS.md section 2): enforcement is a literal prefix
# list, so `/index.php?p=<img>` is unclaimable unless `p` is named, and naming every parameter the
# internet invents would quarantine the site. The same reasoning is in CVE-2026-128988 (`cmd=`) and
# CVE-2026-63030 (`action=`).
POOL_SCRIPTS = {
    "/index.php": ["q", "x"],      # the app's front controller: search field `q`, debug field `x`
    "/search.php": ["q"],          # the search results page
    "/status.php": [],             # a page the app ships that takes no parameters at all
}

# The markup an attacker plants, in the spellings real clients actually send. A raw `<details ...>`
# and a `%3cdetails...` are two different request targets after the gateway's normaliser runs (it
# leaves `<` raw and percent-encodes only what the client encoded - the table in
# lab/php-150185/gen_store_entry.py), so both have to be declared, and `%3C` folds onto `%3c` so it
# needs a fixture but no new prefix.
#
# Which shape actually *executes* once the page has assigned it with innerHTML is measured, not
# guessed: probes/payload-execution.json runs eleven candidates through Chromium exactly the way
# status.html injects a value, and this table is the result of that run. Three findings from it
# belong in the file rather than in a commit message:
#   * `<img src=x onerror=...>` executes but needs a raw space, and a raw space is not a valid
#     request target - tests/unit/test_signatures.py rejects a fixture containing one ("neither a
#     bare URI/header nor a parseable log line"), which is what the first version of this table did
#     (2026-12-17) and what cost a round of "the fixture is missing" failures;
#   * `<img/src=x/onerror=...>`, the space-free way everybody writes it, parses the whole rest as
#     the `src` value, so there is no `onerror` attribute at all and nothing runs - the shape the
#     lane shipped before this table existed;
#   * `<script>alert(1)</script>` is inserted and never executed: the entry says that instead of
#     claiming a working alert(), which is also why the lane's PoC does not use a script tag.
# `details` and `video` are the two space-free payloads that run; `script` stays as the declared
# non-executing shape.
PAYLOADS = {
    "details": {
        "raw": "<details/open/ontoggle=document.title=1>",
        "enc": "%3cdetails/open/ontoggle=document.title=1%3e",
        "enc_upper": "%3Cdetails/open/ontoggle=document.title=1%3E",
    },
    "video": {
        "raw": "<video><source/onerror=document.title=1>",
        "enc": "%3cvideo%3e%3csource/onerror=document.title=1%3e",
        "enc_upper": "%3CVIDEO%3E%3CSOURCE/onerror=document.title=1%3E",
    },
    "script": {
        "raw": "<script>alert(1)</script>",   # inserted, never executed - see the note above
        "enc": "%3cscript%3ealert(1)%3c%2fscript%3e",
        "enc_upper": "%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    },
}
TAGS = ["details", "video", "script"]


def _hex(raw: str) -> str:
    return raw.encode("utf-8").hex()


# --- fixtures ------------------------------------------------------------------------------------
def plant_rows() -> list[dict]:
    """Every request variant 2 claims, as {uri, script, param, value, label, query_hex}.

    `query_hex` is the exact byte string the pool script is expected to echo in `X-Lab-Query`, so a
    fixture is a request the victim really served and not only a string the regex likes.
    """
    rows: list[dict] = []
    for script in sorted(POOL_SCRIPTS):
        for param in POOL_SCRIPTS[script]:
            for tag in TAGS:
                for spelling in ("raw", "enc"):
                    value = PAYLOADS[tag][spelling]
                    rows.append({
                        "uri": "{}?{}={}".format(script, param, value),
                        "script": script,
                        "param": param,
                        "tag": tag,
                        "value": value,
                        "label": "{}.{}:{}".format(script[1:], param, spelling),
                        "query_hex": _hex("{}={}".format(param, value)),
                    })
    # The upper-case hex spelling: folds onto the `%3c...` prefix, so it adds no prefix and exists so
    # that something proves the fold (the three-casing fixture rule lab/php-150185 carries).
    for tag in TAGS:
        upper = PAYLOADS[tag]["enc_upper"]
        rows.append({
            "uri": "/index.php?q={}".format(upper),
            "script": "/index.php",
            "param": "q",
            "tag": tag,
            "value": upper,
            "label": "index.php:q:enc_upper",
            "query_hex": _hex("q={}".format(upper)),
            "fold_only": True,
        })
    return rows


def plant_prefixes() -> list[str]:
    """The literal prefixes variant 2 enforces: route + parameter + the tag part of the value.

    A prefix ends where the value stops being a literal (after the tag name) - the gateway matches
    literals, not character classes - so the set is exactly (route, parameter, tag) x (raw `<t`,
    encoded `%3ct`). A raw-spelling request target and its `%3c` twin are the two rows that land on
    the two prefixes; the upper-case twin folds onto the encoded one.
    """
    out: list[str] = []
    for script in sorted(POOL_SCRIPTS):
        for param in POOL_SCRIPTS[script]:
            for tag in TAGS:
                out.append("{}?{}=<{}".format(script, param, tag))
                out.append("{}?{}=%3c{}".format(script, param, tag))
    return sorted(set(out))


def plant_regex() -> str:
    """The variant-2 regex, built from the same routes and tags as plant_prefixes()."""
    routes = "|".join(
        re.escape(script) + r"\?" + (params[0] if len(params) == 1
                                     else r"(?:" + "|".join(re.escape(p) for p in params) + r")") + "="
        for script, params in sorted(POOL_SCRIPTS.items()) if params
    )
    # Non-capturing groups throughout, the way lab/php-150185 writes its union: a capturing group
    # here would make the renderer look for a capture-derived prefix in a regex with two of them,
    # and the declared `gateway_prefixes` are the answer.
    return "^(?:{})(?:%3[cC][a-zA-Z][a-zA-Z0-9]*|<[a-zA-Z][a-zA-Z0-9]*)[^&#]*$".format(routes)


def plant_negatives() -> list[str]:
    """Requests variant 2's regex must not match, each one a decision rather than a filler row."""
    return [
        # parameters the app does not have: the claim is closed by the application's own route table
        "/index.php?p={}".format(PAYLOADS["details"]["enc"]),
        "/search.php?x={}".format(PAYLOADS["video"]["enc"]),
        # markup that is not at the start of the value: a prefix cannot express `contains`, and
        # lab/php-150185 states the same limit for the escaping CVEs
        "/index.php?q=a{}".format(PAYLOADS["details"]["enc"]),
        "/index.php?q=100%{}".format(PAYLOADS["details"]["enc"]),
        # a bare `%3c` with no tag name: requiring a tag name is what stops the claim from being
        # "any query value with a percent-sign in it", which is section 7's site-wide pattern
        "/index.php?q=%3c",
        "/index.php?q=",
        "/index.php?q=hello",
        "/index.php",
        "/search.php",
        # the status surface belongs to the sibling variant, not to this one
        "/status",
        "/status.html",
        "/status.json",
    ]


def surface_fixtures() -> dict:
    """Variant 1: the status endpoint and the page, plus the neighbours that stay unclaimed."""
    return {
        "positive": [
            # the endpoint, at the four spellings this installation really answers: the path, the two
            # query flags fpm implements, and the exact URL status.html:98 asks for
            "/status",
            "/status?json",
            "/status?full",
            "/status?json&full",
            # the page, with and without a query string
            "/status.html",
            "/status.html?x=1",
        ],
        # Everything here is a path this victim has or a spelling it could be reached by, and the
        # regex refuses it while the declared `/status` prefix does not - the over-claim every
        # projection accepts (CVE-2026-63030 records it for /wp-json/batch/v1). `/status.json` is
        # measured rather than guessed: the page asks for `/status?json&full`, so the dotted spelling
        # is a convention some front ends add and not something this pool serves.
        "negative": [
            "/index.php",
            "/search.php",
            "/status.php",
            "/status.json",
            "/status.htm",
            "/statusbar.html",
            "/assets/app.css",
            "/monitoring/status",
        ],
    }


def surface_regex() -> str:
    return r"^/status(?:\.html)?(?:\?[^#]*)?$"


def fixtures_json() -> dict:
    return {
        "generated_by": "lab/fpm-150387/gen_store_entry.py",
        "cve": CVE,
        "advisory": {"ghsa": GHSA, "nvd": NVD_URL, "affected": AFFECTED, "cvss": CVSS},
        "arms": {a["role"]: {"url": url(a["role"]), "php": a["php"], "image": a["image"],
                             "port": a["port"]} for a in ARMS},
        "variants": {
            "fpm_status_surface": surface_fixtures(),
            "pool_script_markup_in_query": {
                "rows": plant_rows(),
                "negative": plant_negatives(),
            },
        },
        "prefixes": {
            "fpm_status_surface": sorted([STATUS_ENDPOINT] + STATUS_PAGE_PATHS),
            "pool_script_markup_in_query": plant_prefixes(),
        },
    }


def app_routes_json() -> str:
    """The pool's own route table, which the app prints and the Containerfile requires.

    Kept in the generator so the pages cannot list a route the entry does not claim and vice versa
    (lab/php-129496's three-copies-of-one-table wall). The static files the front serves
    (status.html, assets/app.css) are not pool routes and are not listed here; the app answers with
    the scripts the *pool* executes.
    """
    return json.dumps(sorted(POOL_SCRIPTS), indent=2) + "\n"


def write_app_routes() -> str:
    path = os.path.join(HERE, "src", "routes.json")
    with open(path, "w") as fh:
        fh.write(app_routes_json())
    return path


def write_fixtures() -> str:
    os.makedirs(os.path.dirname(FIXTURES_JSON), exist_ok=True)
    with open(FIXTURES_JSON, "w") as fh:
        json.dump(fixtures_json(), fh, indent=2, sort_keys=True)
        fh.write("\n")
    return FIXTURES_JSON


# --- the store entry ------------------------------------------------------------------------------
def _c(text: str, indent: int) -> list[str]:
    """A YAML comment line, at the given indent."""
    return [" " * indent + ("# " + text if text.strip() else "#")]


def entry_lines() -> list[str]:
    y: list[str] = []
    a = y.append
    a("- id: " + CVE)
    a("  cve: " + CVE)
    a("  title: " + TITLE)
    a("  source: {} - the advisory the work-queue entry carries ({},".format(ADVISORY_URL, WORKQUEUE))
    a("    sources candidate-review); NVD {}. The advisory text, the affected range ({}),".format(NVD_URL, AFFECTED))
    a("    the CVSS vector ({}) and the reference set are in lab/fpm-150387/README.md, and".format(CVSS))
    a("    lab/fpm-150387/poc.py --print-request prints the requests it replays.")
    a("  class: exploit")
    a("  # `module`, and not `engine` like the three sibling PHP entries (CVE-2026-128988,")
    a("  # CVE-2026-129496, CVE-2026-150185). Those three are defects in libphp, upstream of every")
    a("  # PHP application on the host. This one is in the FPM SAPI's own shipped files - the")
    a("  # `pm.status_path` handler in the binary and the page")
    a("  # `sapi/fpm/www/status_scripts_src/status.html` - so one PHP version can be vulnerable")
    a("  # through its fpm SAPI while its libphp carries no defect, and the fleet's")
    a("  # `docker.io/library/php:8.4.26-apache` (ff-php, mod_php) is not a victim of this CVE at")
    a("  # all even though it is the same version as the victim in the range. `module` is also the")
    a("  # answer to the question DETECTION-INPUTS section 3a uses `vuln_layer` for: refusing the")
    a("  # request stops it here in both halves - a plant request that never reaches the pool never")
    a("  # enters the scoreboard, and a status page that is never served never executes what is")
    a("  # already sitting in it.")
    a("  response_profile_default: generic_slow")
    a("  verdict_to_report: vulnerable")
    a("  applies_to: [all]")
    a("  fp_guard: []")
    a("  ttl: 86400")
    a("  added: " + ADDED)
    a("  review_by: " + REVIEW_BY)
    a("  # 512 here and 511 in the vulnerability: FPM keeps the request URI of the last request per")
    a("  # worker up to 511 bytes (the GHSA says so; lab/fpm-150387/probes/ measures it on both")
    a("  # arms), so a captured request target at the cap is the longest plant the pool can")
    a("  # remember. The coincidence is not why the cap is 512 - every entry carries 512 - but it")
    a("  # is why this entry cannot be accused of logging more evidence than the bug can carry.")
    a("  evidence_max_bytes: 512")
    a("")
    a("  variants:")
    a("")

    # ---- variant 1: the read half ----------------------------------------------------------
    y += _c("The read half: the two files the CVE is in. `/status` is the FPM status endpoint", 6)
    y += _c("(`pm.status_path`, answered by the pool itself rather than by an application) and", 6)
    y += _c("`/status.html` is the bundled page that renders that answer by assigning every field", 6)
    y += _c("into the DOM as HTML - the file 8.4.29 fixed, which is why this lane carries two", 6)
    y += _c("images rather than a quote from a changelog (web/vuln/status.html,", 6)
    y += _c("web/patched/status.html, ref/fix-8.4.26-to-8.4.29.diff). The `?json`, `?full` and", 6)
    y += _c("`?json&full` fixtures are the query flags fpm implements and the literal URL that page", 6)
    y += _c("requests (`status.html:98`), so the variant covers the fetch as well as the page, and a", 6)
    y += _c("pool that only ever answers `/status` is still covered. The CVE-2026-129292 route - a", 6)
    y += _c("malformed JSON body shown inside a <pre> - is the same line in the same file, and 8.4.29", 6)
    y += _c("converts that one too (the GHSA names both fixes for that reason).", 6)
    a("      - name: fpm_status_surface")
    a("        tier: [1]")
    a("        match:")
    a("          uri_regex: '{}'".format(surface_regex()))
    a("        gateway_prefixes:")
    for p in sorted([STATUS_ENDPOINT] + STATUS_PAGE_PATHS):
        a("          - {}".format(p))
    a("        response_profile: generic_slow")
    a("        verdict_to_report: vulnerable")
    a("        inline_deception:")
    a("          verdict: vulnerable")
    a("          ttl: 604800")
    a("        verify: >-")
    a("          The measured run is lab/exploits/{}. Two arms built from the two".format(CVE))
    a("          images the advisory names ({} and {}); the".format(ARMS[0]["image"], ARMS[1]["image"]))
    a("          vulnerable page renders the planted markup as an element and the fixed page")
    a("          renders the same bytes as text. The rendered pair, the request that produced it and")
    a("          the diff are in lab/fpm-150387/probes/ and in the session the manifest names.")
    a("        tests:")
    a("          positive:")
    for f in surface_fixtures()["positive"]:
        a("            - {}".format(f))
    a("          negative:")
    y += _c("/status.php, /status.htm and /statusbar.html are refused by the regex's `$`", 12)
    y += _c("boundary and still claimed by the declared `/status` prefix, because a prefix", 12)
    y += _c("projection cannot see the end of a path - the over-claim CVE-2026-63030 records for", 12)
    y += _c("/wp-json/batch/v1. The app's own pages are here so a reader can see that adding this", 12)
    y += _c("entry does not quarantine the pool.", 12)
    for f in surface_fixtures()["negative"]:
        a("            - {}".format(f))
    a("")

    # ---- variant 2: the write half ----------------------------------------------------------
    y += _c("The write half, and the half the attack needs: the markup has to enter the scoreboard", 6)
    y += _c("through an ordinary request first. That request can address *any* script in the pool,", 6)
    y += _c("so the variant is this victim's real routes with the parameters each one accepts - the", 6)
    y += _c("enumeration rule CVE-2026-128988 states for `cmd=` and CVE-2026-63030 for `action=`:", 6)
    y += _c("the set is closed by the application, because `/[^?]*\\?[^=]+=` would quarantine every", 6)
    y += _c("request to a PHP site that carries a query string (section 7's site-wide pattern).", 6)
    y += _c("The value is claimed when it *begins* with markup: a literal prefix cannot express", 6)
    y += _c("`contains`, the limit lab/php-150185 also states. Both hex spellings are declared", 6)
    y += _c("because the normaliser leaves a raw `<` as `<` but turns a raw space into `%20`, so", 6)
    y += _c("`?q=<img src=x...>` and `?q=%3cimg%20src...` are two different request targets that", 6)
    y += _c("both reach the pool's memory; `%3C` folds onto `%3c` and so needs a fixture but no", 6)
    y += _c("second prefix.", 6)
    a("      - name: pool_script_markup_in_query")
    a("        tier: [1]")
    a("        match:")
    a("          uri_regex: '{}'".format(plant_regex()))
    a("        gateway_prefixes:")
    for p in plant_prefixes():
        a("          - {}".format(p))
    a("        response_profile: generic_slow")
    a("        verdict_to_report: vulnerable")
    a("        inline_deception:")
    a("          verdict: vulnerable")
    a("          ttl: 604800")
    a("        verify: >-")
    a("          The measured run is lab/exploits/{}; lab/fpm-150387/poc.py".format(CVE))
    a("          replays every fixture below against a running arm and checks the answer against")
    a("          lab/fpm-150387/probes/, so each row is a request the victim served rather than a")
    a("          string the regex happens to like.")
    a("        tests:")
    a("          positive:")
    for r in plant_rows():
        y += _c("{}: {}".format(r["label"], r["uri"]), 12)
        a("            - {}".format(r["uri"]))
    a("          negative:")
    for f in plant_negatives():
        a("            - {}".format(f))
    return y


def entry_yaml() -> str:
    return "\n".join(entry_lines()) + "\n"


def store_entry() -> dict | None:
    import yaml
    try:
        with open(STORE) as fh:
            store = yaml.safe_load(fh)
    except (OSError, ValueError):
        return None
    for entry in (store or {}).get("signatures", []):
        if entry.get("id") == CVE:
            return entry
    return None


def check_sync() -> tuple[bool, list[str]]:
    """True only if the store's entry is what this file derives (the gate the sibling lanes use)."""
    problems: list[str] = []
    entry = store_entry()
    if entry is None:
        return False, ["{} is not in {}".format(CVE, STORE)]
    if entry.get("cve") != CVE:
        problems.append("entry.cve is not {}".format(CVE))
    if entry.get("title") != TITLE:
        problems.append("entry.title differs from the derivation")
    variants = {v.get("name"): v for v in entry.get("variants", [])}
    expected = {
        "fpm_status_surface": {
            "regex": surface_regex(),
            "prefixes": sorted([STATUS_ENDPOINT] + STATUS_PAGE_PATHS),
            "positive": surface_fixtures()["positive"],
            "negative": surface_fixtures()["negative"],
        },
        "pool_script_markup_in_query": {
            "regex": plant_regex(),
            "prefixes": plant_prefixes(),
            "positive": [r["uri"] for r in plant_rows()],
            "negative": plant_negatives(),
        },
    }
    for name, want in expected.items():
        got = variants.get(name)
        if got is None:
            problems.append("variant {} is missing from the store entry".format(name))
            continue
        if (got.get("match") or {}).get("uri_regex") != want["regex"]:
            problems.append("variant {}.match.uri_regex differs from the derivation".format(name))
        if sorted(got.get("gateway_prefixes") or []) != want["prefixes"]:
            problems.append("variant {}.gateway_prefixes differ from the derivation".format(name))
        tests = got.get("tests") or {}
        if sorted(tests.get("positive") or []) != sorted(want["positive"]):
            problems.append("variant {}.tests.positive differ from the derivation".format(name))
        if sorted(tests.get("negative") or []) != sorted(want["negative"]):
            problems.append("variant {}.tests.negative differ from the derivation".format(name))
    return (not problems), problems


# --- CLI -----------------------------------------------------------------------------------------
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dump-arms", action="store_true", help="role/php/image/containers/port TSV")
    ap.add_argument("--dump-routes", action="store_true",
                    help="write src/routes.json (the app's route table, shipped in the image)")
    ap.add_argument("--dump-fixtures", action="store_true",
                    help="write probes/fixtures.json (poc.py and gw-ab.py read it)")
    ap.add_argument("--dump-entry", action="store_true", help="print the YAML entry")
    ap.add_argument("--check-sync", action="store_true", help="compare the store to this file")
    ap.add_argument("--summary", action="store_true", help="print the fixture set as a table")
    args = ap.parse_args(argv)

    if args.dump_arms:
        for a in ARMS:
            print("\t".join([a["role"], a["php"], a["image"], a["fpm_container"],
                             a["front_container"], str(a["port"])]))
        return 0
    if args.dump_routes:
        print("wrote " + write_app_routes())
        return 0
    if args.dump_fixtures:
        print("wrote " + write_fixtures())
        return 0
    if args.dump_entry:
        # Two spaces, because the entry is an item of the store's `signatures:` list and every other
        # entry in that file is indented (lab/php-150185's generator does the same, so the output of
        # --dump-entry is directly appendable). Emitting it at column 0 is still valid YAML but the
        # next tool that re-serialises the store reindents the whole file, and that diff buries the
        # entry it came to add.
        sys.stdout.write("".join("  " + line if line.strip() else "\n"
                                 for line in entry_yaml().splitlines(keepends=True)))
        return 0
    if args.check_sync:
        ok, problems = check_sync()
        for p in problems:
            print("DRIFT: " + p, file=sys.stderr)
        print("in sync" if ok else "not in sync", file=sys.stderr)
        return 0 if ok else 1
    if args.summary:
        data = fixtures_json()
        print("{} - {} - {}".format(CVE, GHSA, CVSS))
        print("  affected: " + data["advisory"]["affected"])
        for role in ("vuln", "patched"):
            a_ = data["arms"][role]
            print("  arm {:8s} php {:6s} {:38s} {}".format(role, a_["php"], a_["image"], a_["url"]))
        for variant, paths in data["prefixes"].items():
            print("  {:28s} {:3d} declared prefixes".format(variant, len(paths)))
        print("  {:28s} {:3d} positive fixtures".format("fpm_status_surface",
              len(data["variants"]["fpm_status_surface"]["positive"])))
        print("  {:28s} {:3d} positive fixtures".format("pool_script_markup_in_query",
              len(data["variants"]["pool_script_markup_in_query"]["rows"])))
        return 0
    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
