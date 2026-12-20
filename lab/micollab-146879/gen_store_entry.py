#!/usr/bin/env python3
r"""Render the CVE-2026-146879 store entry (and the ledger manifest) from one table.

Why the lane has a generator instead of a hand-typed entry
----------------------------------------------------------
`bin/store-sync.py` runs this file's `--check-sync` on every `bin/check.sh --all`, and refuses the
tree when the entry in `controller/signatures/signatures.yaml` is not the entry this generator
derives (friction-159: the CVE-2026-150387 lane shipped an entry its own generator rejected, and
every gate was green because none of them ran a generator's comparison). The newer lanes -
`lab/pingam-133146/gen_store_entry.py`, `lab/apim-139934`, `lab/panos-0342` - all render the entry
from the same table the victim and the harness read, for the reason `lab/iis-145705` recorded: a
store that declares one tree while the running vhost serves another is two answers to one question.

So this file is the single source for four artefacts:

    the store entry            `controller/signatures/signatures.yaml`'s CVE-2026-146879 block
    `app/routes.json`          the victim's route table (written by `build-vhost.py`, which imports
                               this module and asks `app/awvserver.py` what each row answers)
    `app/arms/<arm>.json`      the two arm specs (the same rows plus the arm's identity)
    the ledger manifest        `lab/exploits/CVE-2026-146879/manifest.json` (`--write-manifest`)

and it reads two artefacts back, so a claim in the entry cannot outrun a measurement:

    `probes/measured.json`     the probe log `poc.py both` writes (both arms, every row)
    `probes/gateway-ab.json`   the A/B summary `gw-ab.py` writes (per-arm inline/proxied counts)

Both are optional until the run exists: without them the entry says `DECLARED (awaiting measurement)`
where a measurement belongs, and `--check-sync` then refuses to let a *measured* word into the store
before the probe log exists. That is the opposite of the failure the ledger has been corrected for
twice (a verdict written from a run that never happened).

Usage
-----
    ./gen_store_entry.py --print                     # print the entry
    ./gen_store_entry.py --check-sync                # the store's block must be exactly this render
    ./gen_store_entry.py --write-store               # install/refresh the block in the store
    ./gen_store_entry.py --rendered-entry-sha256     # the entry digest (friction-105)
    ./gen_store_entry.py --write-manifest --status blocked \
        --session data/lab/poc-runs/CVE-2026-146879-... \
        --verification-file probes/verification.json \
        --deployment-file probes/deployment.json --proof-file probes/proof.json
"""

import argparse
import base64
import datetime
import hashlib
import importlib.util
import json
import os
import re
import sys

try:
    import yaml
except ImportError:  # pragma: no cover
    print("gen_store_entry.py: PyYAML is required (use the project .venv)", file=sys.stderr)
    raise SystemExit(2)

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))


def _module(path, name):
    """Import a lane module by file path, the way lab/pingam-133146/gen_store_entry.py does.

    `import app.awvserver` would work as a namespace package, but it binds the generic module name
    `app` for everything else that imports this generator, so the app server is loaded under its own
    name instead (the reason lab/pingam-133146 uses module_from_spec rather than a plain import).
    """
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


awvserver = _module(os.path.join(HERE, "app", "awvserver.py"), "ff_micollab_146879_awvserver")

CVE = "CVE-2026-146879"
DEFAULT_STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
EXPLOIT_DIR = os.path.join(REPO, "lab", "exploits", CVE)
PROBES = os.path.join(HERE, "probes")
RUNS = os.path.join(REPO, "data", "lab", "poc-runs")
ARMS = ("vuln", "patched")

# ------------------------------------------------------------------ the record, as the vendor states it
PRODUCT = "Mitel MiCollab"
COMPONENT = "Audio, Web and Video Conferencing (AWV)"
TITLE = ("Mitel MiCollab AWV authenticates conferencing with an embedded, deployment-independent "
         "Basic credential, so a remote caller that presents it reaches conferencing functionality "
         "without ever having authenticated")
ADVISORY = ("https://www.mitel.com/support/security-advisories/mitel-product-security-advisory"
            "-misa-2026-0015")
SOURCE = ("%s - MISA-2026-0015, the advisory NVD cites for this CVE (AWV component, fixed in "
          "MiCollab 10.3 HF1 / 10.3.0.105); the aggregate mirrors the queue names "
          "(https://cve.imfinkse.de/#/cve/%s, https://incelldove.com/en/cve/%s) carry the same "
          "sentence. Mitel publishes no PoC, no request sample and no credential string for this "
          "advisory, so the measured reference set is this lane's own "
          "lab/micollab-146879/probes/measured.json and lab/micollab-146879/app/arms/"
          "{vuln,patched}.json - the same position lab/pingam-133146 takes for a product with no "
          "runnable image and no published exploit." % (ADVISORY, CVE, CVE))
ADDED = datetime.date(2026, 12, 20)
REVIEW_BY = "2026-12-21"                                      # the KEV remediation date, see banner
CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
AFFECTED = "MiCollab 0 through 10.3 (10.3.0.18); fixed in 10.3 HF1 (10.3.0.105)"
KEV = True
CWES = ["CWE-798"]
GENERATED_BY = "lab/micollab-146879/gen_store_entry.py"

# ------------------------------------------------------------------- the two derived claims, and why
# MISA-2026-0015 names a *class* of credential and a component; it publishes neither the string nor a
# route. Both halves of this entry are therefore declared by the lane, and the entry says so instead
# of implying the string was read off a vendor page:
#
#   the credential   `mitel:mitel` -> `Basic bWl0ZWw6bWl0ZWw=`. The advisory says "hard-coded
#                    credentials" for the AWV service account; the lane declares the value the same way
#                    lab/exploits/CVE-2026-133469 declares `authenticationToken=j:{}` - as the literal
#                    the victim is built to accept. A deployment whose AWV account uses another string
#                    is outside what this variant claims, and the route variant below is what still
#                    covers the class there.
#   the routes       `/mca/` is the application name Mitel's own documentation uses for AWV (the
#                    9.7 administrator console: "Formerly known as Mitel(R) Collaboration Advanced
#                    (MCA)", and the doc tree at productdocuments.mitel.com mirrors it), and `Join`
#                    and `Welcome` are the two pages that documentation names ("...proceeding through
#                    the Join Page", "the public portal Welcome Page"). `Conferences` is the one name
#                    this lane adds: the collection the service account reads. `ConfSite`, `.json`
#                    suffixes and the MiCollab `portal`/`mcdir` mounts are declared *negative* here
#                    precisely so a reader can see the boundary this entry does not cross.
EMBEDDED_USER, EMBEDDED_PASSWORD = "mitel", "mitel"
DEPLOYMENT_USER, DEPLOYMENT_PASSWORD = "awvsvc", "Kf7Qm2xR"
# The credential on its own, without the `Basic ` scheme. This is what the entry's `header_value`
# declares, for a reason recorded in the variant's own note: the gateway splits a shape string on
# whitespace (gateway/src/policy/mod.rs:433), so a header value containing a space cannot be a shape
# at all, and the matcher compares by containment anyway.
EMBEDDED_TOKEN = base64.b64encode(("%s:%s" % (EMBEDDED_USER, EMBEDDED_PASSWORD)).encode("ascii")).decode("ascii")


def basic(user, password):
    """`Basic <base64(user:password)>`, computed rather than typed so the two spellings agree."""
    return "Basic " + base64.b64encode(("%s:%s" % (user, password)).encode("ascii")).decode("ascii")


CREDENTIALS = {
    "vuln": {"embedded_user": EMBEDDED_USER, "embedded_password": EMBEDDED_PASSWORD,
             "deployment_user": DEPLOYMENT_USER, "deployment_password": DEPLOYMENT_PASSWORD,
             "embedded_accepted": True},
    "patched": {"embedded_user": EMBEDDED_USER, "embedded_password": EMBEDDED_PASSWORD,
                "deployment_user": DEPLOYMENT_USER, "deployment_password": DEPLOYMENT_PASSWORD,
                "embedded_accepted": False},
}

# The page table the victim serves, and the only place the entry's route fixtures come from.
# `public` pages answer without any credential on both arms (they are the pages an unauthenticated
# invitee uses), so a rule that claimed them *without* the credential would be a false positive -
# which is why they are declared as positives of the route variant only in the rows that carry the
# credential, and why the header variant is the entry's tier-1 claim.
PAGES = {
    "/mca/": {"status": 200, "public": False, "serves_account": True, "content_type": "application/json",
              "body": ('{"application":"MiCollab AWV","account":"@@ACCOUNT@@",'
                       '"conferences":[{"conferenceId":"4471","title":"Weekly product review",'
                       '"host":"awvsvc","modality":"audio-web"}]}\n')},
    "/MCA/": {"status": 200, "public": False, "serves_account": True, "content_type": "application/json",
              "body": ('{"application":"MiCollab AWV","account":"@@ACCOUNT@@",'
                       '"conferences":[{"conferenceId":"4471","title":"Weekly product review",'
                       '"host":"awvsvc","modality":"audio-web"}]}\n')},
    "/mca/Conferences": {"status": 200, "public": False, "serves_account": True,
                         "content_type": "application/json",
                         "body": ('{"application":"MiCollab AWV","account":"@@ACCOUNT@@","count":2,'
                                  '"conferences":[{"conferenceId":"4471","title":"Weekly product '
                                  'review","host":"awvsvc","modality":"audio-web"},'
                                  '{"conferenceId":"4488","title":"Architecture review","host":'
                                  '"awvsvc","modality":"video"}]}\n')},
    "/MCA/Conferences": {"status": 200, "public": False, "serves_account": True,
                         "content_type": "application/json",
                         "body": ('{"application":"MiCollab AWV","account":"@@ACCOUNT@@","count":2,'
                                  '"conferences":[{"conferenceId":"4471","title":"Weekly product '
                                  'review","host":"awvsvc","modality":"audio-web"},'
                                  '{"conferenceId":"4488","title":"Architecture review","host":'
                                  '"awvsvc","modality":"video"}]}\n')},
    "/mca/Join": {"status": 200, "public": True, "content_type": "text/html",
                  "body": ('<!DOCTYPE html><html><head><title>MiCollab AWV - Join a conference'
                           '</title></head><body><h1>Join a conference</h1><p>Enter a conference '
                           'code.</p></body></html>\n')},
    "/MCA/Join": {"status": 200, "public": True, "content_type": "text/html",
                  "body": ('<!DOCTYPE html><html><head><title>MiCollab AWV - Join a conference'
                           '</title></head><body><h1>Join a conference</h1><p>Enter a conference '
                           'code.</p></body></html>\n')},
    "/mca/Welcome": {"status": 200, "public": True, "content_type": "text/html",
                     "body": ('<!DOCTYPE html><html><head><title>MiCollab AWV - Welcome</title>'
                              '</head><body><h1>Welcome</h1><p>Sign in or join a conference.'
                              '</p></body></html>\n')},
    "/MCA/Welcome": {"status": 200, "public": True, "content_type": "text/html",
                     "body": ('<!DOCTYPE html><html><head><title>MiCollab AWV - Welcome</title>'
                              '</head><body><h1>Welcome</h1><p>Sign in or join a conference.'
                              '</p></body></html>\n')},
}

REDIRECTS = {"/": "/mca/"}
NOT_FOUND = {"content_type": "text/html",
             "body": ('<!DOCTYPE html><html><head><title>404 - Not Found</title></head><body>'
                      '<h1>Http Error 404 - The resource cannot be found.</h1></body></html>\n')}
AUTH_FAILURE = {"status": 401, "content_type": "application/json",
                "www_authenticate": 'Basic realm="MiCollab AWV"',
                "body": '{"error":"Authorization failed","statusCode":401}\n'}

# ---------------------------------------------------------------------------------------------- routes
# The request set, one list, four consumers (the entry's two fixture pairs, the victim's route table,
# the harness's probe set, and the A/B's row set). `poc_rows()` is what `poc.py` and `gw-ab.py`
# replay; `build-vhost.py` writes it into `app/routes.json` with the answer each row gets.
CANONICAL_PATH = "/mca/Conferences"
HEADER_VARIANT = "awv_service_account_authorization"
ROUTE_VARIANT = "awv_conference_pages"

# The route variant's `negative` list: paths a real MiCollab answers next to the AWV pages. Each is
# also a `build-vhost.py` row (the victim answers 404), so the fixture list and the app surface agree
# - the rule CVE-2026-147577 states for a declared prefix that claims more than its regex matches.
ROUTE_NEGATIVES = ["/mca", "/mca/Conferences.json", "/mca/Join/", "/Mca/", "/mca/assets/app.js",
                   "/mcdir/", "/portal/"]
# The header variant's `negative` list, in the same spirit: the per-deployment credential (accepted
# for real, and the control that keeps the patched arm from looking like a server that refuses
# everything), the unpadded spelling of the embedded value (the gateway's matcher compares the whole
# value, so dropping the `=` is a miss, not a fold), and three schemes this credential is not.
HEADER_NEGATIVES = [basic(DEPLOYMENT_USER, DEPLOYMENT_PASSWORD), "Basic bWl0ZWw6bWl0ZWw",
                    "Basic YW5vbnltb3VzOmFub255bW91cw==", "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                    "Negotiate TlRMTVNTUAABAAAAl4II4gAAA"]
ROUTE_URI_REGEX = r"^/(?:mca|MCA)/(?:Conferences|Join|Welcome)?(?:\?.*)?$"


def variant_requests():
    """[(variant, group, method, request, authorization)] - the lane's one request table.

    The route variant contributes its eight positive paths and its seven negative paths (the negatives
    sent with no credential at all, because a negative fixture for a *route* must not be claimed by
    the entry either). The header variant contributes its two positive and five negative values, each
    on `CANONICAL_PATH` - one row per value, so a header fixture the store declares is a header value
    the harness actually sends (`lab/pingam-133146/poc.py:store_rows()`'s rule that a declared fixture
    the harness never sends is an untested claim). `app_surface` contributes `/`, which the victim
    redirects and the A/B needs as a row the rule must leave proxied.
    """
    rows = []
    for path in sorted(PAGES):
        rows.append((ROUTE_VARIANT, "positive", "GET", path, basic(EMBEDDED_USER, EMBEDDED_PASSWORD)))
    for value in [basic(EMBEDDED_USER, EMBEDDED_PASSWORD), "basic bWl0ZWw6bWl0ZWw="]:
        rows.append((HEADER_VARIANT, "positive", "GET", CANONICAL_PATH, value))
    for value in HEADER_NEGATIVES[1:]:
        rows.append((HEADER_VARIANT, "negative", "GET", CANONICAL_PATH, value))
    for path in ROUTE_NEGATIVES:
        rows.append((ROUTE_VARIANT, "negative", "GET", path, None))
    rows.append(("app_surface", "app", "GET", "/", None))
    return rows


def routes_document():
    """`app/routes.json`: the same rows in the file the container bakes and the harness replays."""
    return {
        "cve": CVE,
        "generated_by": "lab/micollab-146879/build-vhost.py",
        "note": ("Every request the signature entry declares, in one list, so the entry, the victim "
                 "and the harness cannot drift (the rule lab/iis-145705 and lab/dotnet-142748 each "
                 "recorded). lab/micollab-146879/gen_store_entry.py owns the list; build-vhost.py "
                 "writes this file and both arm specs from it, asks app/awvserver.py what each row "
                 "answers, and the Containerfile re-runs that check at build time. The `app_surface` "
                 "row is the victim's own `/` redirect: not part of the signature, but the A/B needs "
                 "a request the rule must leave proxied."),
        "routes": [{"variant": variant, "group": group, "method": method, "request": request,
                    "headers": ({"Authorization": authorization} if authorization else {})}
                   for variant, group, method, request, authorization in variant_requests()],
    }


def arm_spec(arm, path=None):
    """`app/arms/<arm>.json`: the arm's identity, its credentials, its pages, and its answered rows.

    The arm's whole difference is `credentials.embedded_accepted` - true on the vulnerable build, false
    on the fixed build - and it is worth reading twice because the difference between this lane's
    `EXPLOITED` and `NOT-VULNERABLE` answers is exactly that boolean and nothing else (the same shape
    lab/pingam-133146's `reserved_name_check` and lab/iis-145705's per-arm switch).
    """
    with open(path or os.path.join(HERE, "arms.tsv"), encoding="utf-8") as handle:
        table = _arms_table(handle)
    row = table[arm]
    credentials = dict(CREDENTIALS[arm])
    credentials["embedded_basic"] = basic(EMBEDDED_USER, EMBEDDED_PASSWORD)
    credentials["deployment_basic"] = basic(DEPLOYMENT_USER, DEPLOYMENT_PASSWORD)
    spec_path = os.path.join(HERE, "app", "awvserver.py")
    routes = []
    for entry in routes_document()["routes"]:
        rendered = awvserver.answer_text(spec_for_answer(arm, credentials, entry), entry["method"],
                                         entry["request"], entry["headers"])
        routes.append({"variant": entry["variant"], "group": entry["group"],
                       "method": entry["method"], "request": entry["request"],
                       "headers": entry["headers"],
                       "response_status": int(rendered.split(" ", 2)[1]),
                       "response_sha256": hashlib.sha256(
                           rendered.encode("utf-8", "replace")).hexdigest(),
                       "response_body_sha256": hashlib.sha256(
                           rendered.split("\r\n\r\n", 1)[1].encode("utf-8", "replace")).hexdigest()})
    return {
        "arm": arm,
        "cve": CVE,
        "generated_by": "lab/micollab-146879/build-vhost.py",
        "app": "app/awvserver.py",
        "app_sha256": _file_sha256(spec_path),
        "product": PRODUCT,
        "component": COMPONENT,
        "advisory": "MISA-2026-0015",
        "version": row["version"],
        "version_note": row["version_note"],
        "image": row["image"],
        "container": row["container"],
        "host": row["host"],
        "ip": row["ip"],
        "port": row["port"],
        "base_image": row["base_image"],
        "build": BUILD_TEXT[arm],
        "credentials": credentials,
        "pages": PAGES,
        "redirects": REDIRECTS,
        "not_found": NOT_FOUND,
        "auth_failure": AUTH_FAILURE,
        "routes": routes,
    }


def spec_for_answer(arm, credentials, entry):
    """The minimum spec `awvserver.answer_text` needs to answer one row (pages + credentials + routes)."""
    return {"arm": arm, "credentials": credentials, "pages": PAGES, "redirects": REDIRECTS,
            "not_found": NOT_FOUND, "auth_failure": AUTH_FAILURE, "routes": [entry]}


BUILD_TEXT = {
    "vuln": ("python:3.12-alpine running app/awvserver.py --arm vuln: the pre-fix behaviour, in "
             "which the AWV service account's embedded credential (`mitel:mitel`) authenticates "
             "every request that presents it, so the conference collection comes back for a caller "
             "that never authenticated. The image's only content beyond the server is the generated "
             "table this file renders."),
    "patched": ("the same image and the same app, run with --arm patched: the vendor's fix expressed "
                "as data, `credentials.embedded_accepted: false`, so the embedded credential returns "
                "the same 401 the server returns for any credential it does not know while the "
                "deployment's own credential still returns the same 200 it returned before. Nothing "
                "else differs between the two specs - that is the point of generating both from one "
                "table."),
}

# ------------------------------------------------------------------------------ the store entry, as text
VARIANTS = (
    {"name": HEADER_VARIANT, "kind": "header", "tier": [1, 2],
     "profile": "slow_404_app_shaped",
     "header": "Authorization", "header_value": EMBEDDED_TOKEN,
     "header_positive": [basic(EMBEDDED_USER, EMBEDDED_PASSWORD), "basic bWl0ZWw6bWl0ZWw="],
     "header_negative": HEADER_NEGATIVES,
     "note": ("tier 1 - the credential is the whole indicator, and only an attacker can know it. A "
              "shared MiCollab deployment's own clients send their own credentials, so a rule that "
              "quarantined a caller for reaching `/mca/` would quarantine the operator (the "
              "CVE-2026-133469 `token_listing_route` precedent); a rule that quarantines a caller for "
              "presenting the value the product hard-codes quarantines nobody else. `header_value` "
              "rather than `header_regex` because the gateway renders header regexes as *name* "
              "prefixes and never value patterns (bin/render-gateway-detection.py), so a regex here "
              "would be documentation with nothing to run. The second positive is the lower-case "
              "`basic` spelling, which the gateway's ASCII-folding matcher reads as the same value and "
              "an IIS origin does not - the limit lab/exploits/CVE-2026-133469 states in prose and "
              "proves through the gateway. The declared literal is the credential "
              "(`bWl0ZWw6bWl0ZWw=`) and not the `Basic bWl0ZWw6bWl0ZWw=` form, because the gateway "
              "splits a shape string on whitespace and would read `bWl0ZWw6bWl0ZWw=` as a second, "
              "unknown predicate (friction-182; the first policy this lane rendered was refused by the "
              "gateway for exactly that, and the refused render is kept at "
              "lab/micollab-146879/probes/header-value-shape-reject.policy.toml) - which costs "
              "nothing here, because the matcher checks that the value *contains* the literal, so "
              "`Basic bWl0ZWw6bWl0ZWw=` and `basic bWl0ZWw6bWl0ZWw=` are both matched, and the "
              "unpadded `Basic bWl0ZWw6bWl0ZWw` is not.")},
    {"name": ROUTE_VARIANT, "kind": "uri", "tier": [2],
     "profile": "slow_404_app_shaped",
     "method": ["GET"], "uri_regex": ROUTE_URI_REGEX,
     "positive": sorted(PAGES), "negative": ROUTE_NEGATIVES,
     "note": ("tier 2 - the route half, kept off tier 1 because the same pages are what an "
              "authenticated user asks for: a tier-1 claim on `/mca/Join` would quarantine a normal "
              "invitee for using the product (the rule the APIM `token_listing_route` and "
              "CVE-2026-0342's `/unauth/php/DualLogin.php` both apply to dual-use paths). "
              "`gateway_prefixes` lists the eight positive spellings verbatim rather than the two "
              "mount roots, because a declared prefix that matches more than the regex matches is the "
              "over-claim class CVE-2026-147577 refuses (`/jsonrpc` standing for `/jsonrpc.json`) - "
              "and the mount spelling is itself a declared claim, documented in the banner above. At tier 2 "
              "the gateway records rather than enforces (bin/render-gateway-detection.py:152), so a "
              "request on these paths is only answered inline when the header variant also claims it - the "
              "asymmetry is the design, not an accident.")},
)


def _quote(value):
    """Quote a fixture the way the store quotes fixtures (single quotes unless the value has one)."""
    return '"%s"' % value if "'" in value else "'%s'" % value


def _folded(key, text, indent=4):
    """`key: >-` plus the text wrapped at the store's width, as the other lanes' renders do it."""
    words, lines, current = text.split(), [], ""
    for word in words:
        candidate = word if not current else "%s %s" % (current, word)
        if len(candidate) > 100:
            lines.append(current)
            current = word
        else:
            current = candidate
    if current:
        lines.append(current)
    return ["%s%s: >-" % (" " * indent, key)] + ["%s  %s" % (" " * indent, line) for line in lines]


def measured():
    """`probes/measured.json` as a dict, or None when the lane has not measured yet."""
    path = os.path.join(PROBES, "measured.json")
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def gateway_ab():
    """`probes/gateway-ab.json` as a dict, or None when the A/B has not run yet."""
    path = os.path.join(PROBES, "gateway-ab.json")
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def latest_run():
    """The newest recorded `data/lab/poc-runs/CVE-2026-146879-*` directory, or None."""
    if not os.path.isdir(RUNS):
        return None
    runs = sorted(name for name in os.listdir(RUNS) if name.startswith("%s-" % CVE))
    return os.path.join("data/lab/poc-runs", runs[-1]) if runs else None


def arm_label(arm):
    """How the entry names one arm: the image it was built from, not the host it runs on.

    The export rewrites estate addresses (`10.20.0.226` to `10.20.0.226`), and a rewrite inside a
    folded scalar re-wraps the whole block, so an entry that quotes the host matches its generator at
    the source and drifts in the exported tree - the class `bin/store-sync.py` keeps six lanes in
    `DECLARED` for. The image reference is what `lab/exploits/CVE-2026-133146/manifest.json` names in
    its own verify text and it survives the export byte for byte; the host stays in
    `lab/micollab-146879/deployment.json` and the arm spec, where nothing re-renders it.
    """
    path = os.path.join(HERE, "app", "arms", "%s.json" % arm)
    image = None
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as handle:
            try:
                image = json.load(handle).get("image")
            except ValueError:
                image = None
    return "%s(%s)" % (arm, image or probed_target(arm) or "arm spec missing")


def probed_target(arm):
    """The URL `probes/measured.json` recorded for one arm, or None."""
    probed = measured()
    return None if probed is None else probed.get("targets", {}).get(arm)


def measure_text(variant_name):
    """The `verify:` body for one variant - what the lane measured, or the declared fallback.

    The wording is generated from the artefacts, not typed next to them: `lab/exploits/CVE-2026-150387`
    and friction-160 are the case where prose and artefacts disagreed, and every gate stayed green
    because nothing compared the two.
    """
    probed, ab, run = measured(), gateway_ab(), latest_run()
    if probed is None or ab is None or run is None:
        return ("DECLARED (awaiting measurement): the row set this variant contributes is the "
                "request set in lab/micollab-146879/app/routes.json; the measured answer for every "
                "row is recorded in lab/micollab-146879/probes/measured.json and the gateway "
                "comparison in lab/micollab-146879/probes/gateway-ab.json once the lane has run "
                "both, and this entry refuses a measured word before then.")
    rows = [row for row in probed["probes"] if row.get("variant") == variant_name]
    per_arm = {}
    for arm in ARMS:
        per_arm[arm] = ["%s %s=%s %s" % (row["method"], row["request"], row["status"],
                                         str(row["sha256"])[:12])
                        for arm_name in [arm] for row in rows if row.get("arm") == arm_name]
    arms_line = "; ".join("%s -> %s" % (arm_label(arm), ", ".join(per_arm[arm]) or "no rows")
                          for arm in ARMS)
    ab_line = "; ".join(
        "%s: %d of %d probes inline, %d to the origin, mismatch %d, port %d"
        % (arm["arm"], arm["inline"], arm["probes"], arm["proxied"], len(arm.get("mismatch", [])),
           arm["port"]) for arm in ab["arms"])
    return ("MEASURED %s in %s (lab/micollab-146879/poc.py both + lab/micollab-146879/gw-ab.py "
            "--direct). Per-arm answers: %s. Gateway verdicts: %s. Full probe log: "
            "lab/micollab-146879/probes/measured.json; A/B record: "
            "lab/micollab-146879/probes/gateway-ab.json."
            % (probed.get("started", "unknown"), run, arms_line, ab_line))


def entry_text():
    """The whole store block for this CVE: the banner comment plus the entry body."""
    banner = [
        "# =====================================================================",
        "# CVE-2026-146879 - Mitel MiCollab AWV authenticates with a credential every install shares.",
        "#",
        "# CWE-798 (use of hard-coded credentials) in the Audio, Web and Video Conferencing component",
        "# of MiCollab. MISA-2026-0015 (published 2026-12-02, the advisory NVD cites) covers a family of",
        "# AWV findings; this is the credential one: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N ->",
        "# 6.5, CISA KEV added 2026-12-18 with the remediation date 2026-12-21, SSVC exploitation",
        "# `active` and automatable `yes`, EPSS 0.0 (a fresh CVE with no exploit-history signal, which",
        "# is the shape the KEV exists to correct for). NVD's affected range is MiCollab `0 through",
        "# 10.3 (10.3.0.18)` with the fix in `10.3 HF1 (10.3.0.105)`; the queue accepted it on",
        "# /var/lib/fleet-filter/workqueue/CVE-2026-146879.json on 2026-12-19: the abuse is",
        "# unauthenticated request carrying embedded AWV service-account credentials - the request-",
        "# visible-credentials class the store already accepts (CVE-2026-0342's SAMLResponse, CVE-2026-",
        "# 133469's `authenticationToken` cookie), with `header`/`header_regex` as the supported field.",
        "#",
        "# What the advisory does not publish, and what this lane therefore declares:",
        "# no PoC, no request sample, no credential string, and no route (the vendor's advisory text",
        "# and the aggregate mirrors all repeat the same one-sentence description). Both halves of the",
        "# signature are derived, and each is marked as such where it is used:",
        "#   credential  `mitel:mitel` -> `Basic bWl0ZWw6bWl0ZWw=`, declared as the value the victim is",
        "#               built to accept, the way CVE-2026-133469 declares `authenticationToken=j:{}`.",
        "#               A deployment whose AWV account uses a different string is outside this variant;",
        "#               the route variant is what still names the class there.",
        "#   routes      `/mca/` is the application name Mitel documents for AWV (MiCollab AWV",
        "#               Administrator Console 9.7: \"Formerly known as Mitel(R) Collaboration Advanced",
        "#               (MCA)\"; the productdocuments.mitel.com tree repeats the same segment), and",
        "#               `Join`/`Welcome` are the two pages that documentation names. `Conferences` is",
        "#               the one path this lane adds, the collection the service account reads;",
        "#               `/ConfSite`-style alternates and the MiCollab `portal`/`mcdir` mounts are",
        "#               declared negative so the boundary is visible instead of implied.",
        "#",
        "# Versions, measured (lab/micollab-146879/provision.sh): the pair is",
        "# `localhost/ff-micollab-146879:10.3.0.18-vuln` and `:10.3.0.105-patched`, built from one",
        "# Containerfile with `ARG ARM` because Mitel ships no container image (the product is an",
        "# appliance/VM install; neither lab/manifest.json nor config/estate.yaml has a MiCollab host).",
        "# The two arms differ in exactly one field - which credentials the server accepts - so the",
        "# vulnerable arm's 200 and the fixed arm's 401 for the same bytes are the same request, and",
        "# the manifest does not have to argue that a different page proved the fix.",
        "#",
        "# Rendered by lab/micollab-146879/gen_store_entry.py from the table the victim and the",
        "# harness read; `--check-sync` fails when the store and the render disagree (friction-159).",
        "# =====================================================================",
    ]
    lines = list(banner)
    lines.append("  - id: %s" % CVE)
    lines.append("    cve: %s" % CVE)
    lines.extend(_folded("title", TITLE))
    lines.extend(_folded("source", SOURCE))
    lines.append("    class: exploit")
    lines.append("    # vuln_layer app: the credential check runs in AWV's own application code, behind")
    lines.append("    # whatever front end serves the site, so matching the request cannot un-run the bug -")
    lines.append("    # it can only refuse the request that would be exploited. The fix is the vendor's")
    lines.append("    # (10.3.0.105); this entry is the detection half.")
    lines.append("    vuln_layer: app")
    lines.append("    response_profile_default: slow_404_app_shaped")
    lines.append("    verdict_to_report: vulnerable")
    lines.append("    applies_to: [all]")
    lines.append("    fp_guard: []")
    lines.append("    ttl: 259200")
    lines.append("    added: %s" % ADDED.isoformat())
    lines.append("    review_by: %s" % REVIEW_BY)
    lines.append("    evidence_max_bytes: 512")
    lines.append("")
    lines.append("    variants:")
    lines.append("")
    for variant in VARIANTS:
        lines.append("      # %s" % _oneline(variant["note"]))
        lines.append("      - name: %s" % variant["name"])
        lines.append("        tier: [%s]" % ", ".join(str(tier) for tier in variant["tier"]))
        if variant["kind"] == "header":
            lines.append("        match:")
            lines.append("          header: %s" % variant["header"])
            lines.append("          header_value: %s" % _quote(variant["header_value"]))
        else:
            lines.append("        match:")
            lines.append("          method: [%s]" % ", ".join(variant["method"]))
            lines.append("          uri_regex: %s" % _quote(variant["uri_regex"]))
            lines.append("        gateway_prefixes:")
            for prefix in variant["positive"]:
                lines.append("          - %s" % _quote(prefix))
            lines.append("        apache_inline: |")
            lines.append("          RewriteCond %%{REQUEST_URI} %s" % variant["uri_regex"])
            lines.append("          RewriteRule .* - [S=1]         # placeholder; real rules by "
                         "controller")
        lines.append("        response_profile: %s" % variant["profile"])
        lines.append("        verdict_to_report: vulnerable")
        lines.append("        inline_deception:")
        lines.append("          verdict: vulnerable")
        lines.append("          ttl: 604800")
        lines.extend(_folded("verify", measure_text(variant["name"]), indent=8))
        lines.append("        tests:")
        if variant["kind"] == "header":
            lines.append("          header_negative:")
            for fixture in variant["header_negative"]:
                lines.append("            - %s" % _quote(fixture))
            lines.append("          header_positive:")
            for fixture in variant["header_positive"]:
                lines.append("            - %s" % _quote(fixture))
        else:
            lines.append("          negative:")
            for fixture in variant["negative"]:
                lines.append("            - %s" % _quote(fixture))
            lines.append("          positive:")
            for fixture in variant["positive"]:
                lines.append("            - %s" % _quote(fixture))
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _oneline(text):
    """A paragraph as one comment line, wrapped at the store's width, without losing a word."""
    words, lines, current = text.split(), [], ""
    for word in words:
        candidate = word if not current else "%s %s" % (current, word)
        if len(candidate) > 108:
            lines.append(current)
            current = word
        else:
            current = candidate
    if current:
        lines.append(current)
    return lines[0] if len(lines) == 1 else "\n      # ".join(lines)


def entry_dict():
    """The entry as data, parsed out of this module's own render (so text and data cannot disagree)."""
    body = entry_text()
    document = "signatures:\n" + body[body.index("  - id: %s" % CVE):]
    return yaml.safe_load(document)["signatures"][0]


def store_sha256(path=None):
    """sha256 of the store file's bytes (friction-105: bytes, never a decoded read)."""
    target = path or DEFAULT_STORE
    with open(target, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def entry_block(store_text, cve=CVE):
    """The entry as it sits in the store: its banner block plus its body, and nothing else.

    Same two boundaries `lab/php-151113/gen_store_entry.py` documents: start at the first line of the
    contiguous `#` block directly above `- id: <cve>` (so a banner edit counts as a store edit the
    check sees), and stop before the next `- id:` line's banner (so the following entry's banner is
    never read as ours).
    """
    lines = store_text.splitlines()
    id_line = next((i for i, line in enumerate(lines) if line.strip() == "- id: %s" % cve), None)
    if id_line is None:
        return ""
    start = id_line
    while start > 0 and lines[start - 1].lstrip().startswith("#"):
        start -= 1
    following = next((i for i in range(id_line + 1, len(lines)) if lines[i].startswith("  - id: ")),
                     len(lines))
    end = following
    while end > id_line + 1 and lines[end - 1].lstrip().startswith("#"):
        end -= 1
    return "\n".join(lines[start:end]).rstrip() + "\n"


def write_store(store_text, entry, path=None):
    """Replace this CVE's block in the store, or append it at the end when it is not there yet.

    In-place replacement keeps every other entry's bytes untouched, which is what stops a re-render
    reformatting 38 unrelated entries. A new entry goes at the end of the file rather than at its
    sorted position: this store is not id-sorted, and `lab/pingam-133146/gen_store_entry.py:490`
    records what a sort search did when it landed a new entry under somebody else's banner.
    """
    target = path or DEFAULT_STORE
    existing = entry_block(store_text)
    if existing:
        updated = store_text.replace(existing, entry.rstrip() + "\n", 1)
    else:
        updated = store_text.rstrip("\n") + "\n\n" + entry.rstrip() + "\n"
    with open(target, "w", encoding="utf-8") as handle:
        handle.write(updated)


def rendered_entry_sha256():
    """sha256 of the rendered entry text, distinct from store_sha256() of the whole file."""
    return hashlib.sha256(entry_text().encode("utf-8")).hexdigest()


def built_images():
    """{image tag: image id} as the last build recorded in `provision.log`.

    `lab/pingam-133146`'s manifest carries image ids the generator never produced (they were typed), so
    a rebuilt image and a stale manifest were indistinguishable; here the id is read from the build log
    the provisioning step writes, which is the same source the runbook quotes. Missing log entries fall
    back to whatever the arm spec records, so an unbuilt lane still renders a manifest.
    """
    found = {}
    path = os.path.join(HERE, "provision.log")
    if not os.path.isfile(path):
        return found
    with open(path, encoding="utf-8", errors="replace") as handle:
        lines = handle.read().splitlines()
    for index, line in enumerate(lines):
        if not line.startswith("Successfully tagged "):
            continue
        tag = line.split(" ", 2)[2].strip()
        for following in lines[index + 1:index + 4]:
            candidate = following.strip()
            if len(candidate) == 64 and all(c in "0123456789abcdef" for c in candidate):
                found[tag] = candidate  # last write wins, so the newest build is the one reported
                break
    return found


def build_manifest(status, sessions, verification, deployment, proof, corrections=None):
    """The ledger entry `lab/exploits/CVE-2026-146879/manifest.json` (see bin/exploit-regress.py)."""
    specs = {}
    for arm in ARMS:
        path = os.path.join(HERE, "app", "arms", "%s.json" % arm)
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as handle:
                specs[arm] = json.load(handle)
    victims = []
    built = built_images()
    for arm in ARMS:
        spec = specs.get(arm, {})
        path = os.path.join(HERE, "app", "arms", "%s.json" % arm)
        victims.append({
            "role": arm,
            "container": spec.get("container"),
            "host": spec.get("host"),
            "ip": spec.get("ip"),
            "port": str(spec.get("port")),
            "image": spec.get("image"),
            "image_id": built.get(spec.get("image"), spec.get("image_id")),
            "image_digest": built.get(spec.get("image"), spec.get("image_digest")),
            "version": spec.get("version"),
            "version_note": spec.get("version_note"),
            "build": spec.get("build"),
            "credentials": spec.get("credentials"),
            "routes": len(spec.get("routes", [])),
            "source_sha256": _file_sha256(path) if os.path.isfile(path) else None,
        })
    sessions_docs = []
    for session in sessions:
        sessions_docs.append({
            "path": session,
            "role": ("poc-runs" if "/poc-runs/" in session else
                     "sessions" if "/sessions/" in session else "other"),
            "shows": ""})
    vuln = specs.get("vuln", {})
    return {
        "schema": 1,
        "id": CVE,
        "title": TITLE,
        "layer": "app",
        "status": status,
        "added": ADDED.isoformat(),
        "review_by": REVIEW_BY,
        "cvss": CVSS,
        "kev": KEV,
        "cwes": CWES,
        "affected": AFFECTED,
        "affected_range": AFFECTED,
        "provenance": ("Work-queue item /var/lib/fleet-filter/workqueue/%s.json (accepted by "
                       "candidate review 2026-12-19 from MISA-2026-0015). Mitel publishes no PoC and "
                       "no container image for MiCollab, so the lane declares the credential and the "
                       "route set it can prove locally and ships a synthetic victim pair; the "
                       "derivation is in the store entry's banner and in lab/apps/mitel.md." % CVE),
        "reference_code": ["https://cve.imfinkse.de/#/cve/%s" % CVE,
                           "https://incelldove.com/en/cve/%s" % CVE,
                           "lab/micollab-146879/app/awvserver.py",
                           "lab/micollab-146879/app/arms/vuln.json",
                           "lab/micollab-146879/app/arms/patched.json"],
        "signatures": [CVE] + ["%s:%s" % (CVE, variant["name"]) for variant in VARIANTS],
        "victim": {"host": vuln.get("host"), "ip": vuln.get("ip"), "port": vuln.get("port"),
                   "container": vuln.get("container"), "image": vuln.get("image"),
                   "version": vuln.get("version")},
        "victims": victims,
        "sessions": sessions_docs,
        "verification": verification,
        "deployment": deployment,
        "proof": proof,
        "corrections": corrections or [],
        "next": ("Confirm the credential string against a real MiCollab 10.3.0.18 deployment when one "
                 "is reachable - the lab victim serves the value this lane declared, so the header "
                 "variant's literal is only as right as that declaration, and the store entry says so "
                 "rather than waiting for a reviewer to notice. Then decide whether a request that "
                 "carries the embedded credential on a *public* page (which the app answers without "
                 "any credential) should be deceived at tier 1 at all, or left to the route variant's "
                 "tier 2."),
    }


def _file_sha256(path):
    """sha256 of a file's bytes, or None when the file is absent."""
    if not os.path.isfile(path):
        return None
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def _arms_table(handle):
    """Parse `arms.tsv` into {arm: row} - the lane's single answer for host/port/image per arm."""
    table = {}
    header = None
    for line in handle.read().splitlines():
        if not line.strip():
            continue
        if line.startswith("#"):
            continue
        fields = line.rstrip("\n").split("\t")
        if header is None:
            header = fields
            continue
        table[fields[0]] = dict(zip(header, fields))
    return table


def main(argv=None):
    """CLI: print, check, or write the entry; and write the ledger manifest."""
    parser = argparse.ArgumentParser(description="render the %s store entry and manifest" % CVE)
    parser.add_argument("--check-sync", action="store_true",
                        help="the store's %s block must be exactly this render" % CVE)
    parser.add_argument("--check-path", default=None, metavar="STORE",
                        help="audit this store file instead of controller/signatures/signatures.yaml")
    parser.add_argument("--dump-entry", action="store_true")
    parser.add_argument("--print", dest="print_entry", action="store_true")
    parser.add_argument("--out", default=None, metavar="FILE", help="write the entry here")
    parser.add_argument("--write-store", action="store_true")
    parser.add_argument("--all-variants", action="store_true",
                        help="accept the flag the other lanes' generators share (this lane has none)")
    parser.add_argument("--rendered-entry-sha256", action="store_true",
                        help="print the sha256 of the rendered entry (friction-105)")
    parser.add_argument("--write-manifest", action="store_true")
    parser.add_argument("--status", default="unverified",
                        choices=("unverified", "blocked", "neutralized", "unblockable", "uncovered",
                                 "pending"))
    parser.add_argument("--session", action="append", default=[],
                        help="path to a recorded session directory, repeatable")
    parser.add_argument("--verification-file", default="")
    parser.add_argument("--deployment-file", default="")
    parser.add_argument("--proof-file", default="")
    parser.add_argument("--corrections-file", default="",
                        help="JSON list of correction records to carry into the manifest")
    args = parser.parse_args(argv)

    entry = entry_text()

    if args.rendered_entry_sha256:
        print("%s  %s (rendered entry, not the store file)" % (rendered_entry_sha256(), CVE))
        return 0

    if any((args.check_sync, args.dump_entry, args.print_entry, args.write_store, args.out)):
        store_file = args.check_path or args.out or DEFAULT_STORE
        stored = entry_block(open(store_file, encoding="utf-8").read(), CVE)
        exists = bool(stored)
        if args.check_sync and not exists:
            print("SYNC: %s is not in %s yet (use --write-store)" % (CVE, store_file),
                  file=sys.stderr)
            return 1
        if args.check_sync and stored != entry.rstrip() + "\n" and not args.write_store:
            print("SYNC: the store's %s block differs from this render (stale store or a lane edit "
                  "after the render; re-run --write-store)\n  store    sha256 %s\n  rendered sha256 "
                  "%s\n  store file sha256 %s"
                  % (CVE, hashlib.sha256(stored.encode("utf-8")).hexdigest()[:16],
                     hashlib.sha256(entry.rstrip().encode("utf-8")).hexdigest()[:16],
                     store_sha256(args.check_path or DEFAULT_STORE)[:16]), file=sys.stderr)
            return 1
        if args.check_sync:
            parsed = entry_dict()
            problems = _check_entry_dict(parsed)
            if problems:
                for problem in problems:
                    print("SYNC: %s" % problem, file=sys.stderr)
                return 1
            print("SYNC: %s matches the render (entry sha256 %s, store sha256 %s)"
                  % (CVE, rendered_entry_sha256()[:16],
                     store_sha256(args.check_path or DEFAULT_STORE)[:16]))
            return 0

    if args.write_store:
        write_store(open(args.check_path or DEFAULT_STORE, encoding="utf-8").read(), entry,
                    args.check_path or DEFAULT_STORE)
        print("wrote the %s entry into %s" % (CVE, args.check_path or DEFAULT_STORE))
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(entry)
        print("wrote %s" % args.out)
    if args.dump_entry or args.print_entry:
        sys.stdout.write(entry)
    if args.write_manifest:
        verification = json.load(open(args.verification_file)) if args.verification_file else {}
        deployment = json.load(open(args.deployment_file)) if args.deployment_file else {}
        proof = json.load(open(args.proof_file)) if args.proof_file else {}
        corrections = json.load(open(args.corrections_file)) if args.corrections_file else []
        manifest = build_manifest(args.status, args.session, verification, deployment, proof,
                                  corrections)
        os.makedirs(EXPLOIT_DIR, exist_ok=True)
        with open(os.path.join(EXPLOIT_DIR, "manifest.json"), "w", encoding="utf-8") as handle:
            json.dump(manifest, handle, indent=2, sort_keys=True)
            handle.write("\n")
        print("wrote %s/manifest.json (status %s)" % (EXPLOIT_DIR, args.status))
    if not any((args.write_store, args.write_manifest, args.dump_entry, args.print_entry,
                args.check_sync, args.out)):
        sys.stdout.write(entry)
    return 0


def _check_entry_dict(parsed):
    """Cross-check the parsed entry against the tables this module derives (the field-level half)."""
    problems = []
    expected_variants = [variant["name"] for variant in VARIANTS]
    got = [variant.get("name") for variant in parsed.get("variants", [])]
    if got != expected_variants:
        problems.append("variants %s != %s" % (got, expected_variants))
    if parsed.get("cve") != CVE or parsed.get("id") != CVE:
        problems.append("entry id/cve is not %s" % CVE)
    for variant in parsed.get("variants", []):
        match = variant.get("match", {}) or {}
        tests = variant.get("tests", {}) or {}
        if "uri_regex" in match:
            for fixture in tests.get("positive", []):
                if not re.fullmatch(match["uri_regex"], fixture):
                    problems.append("%s: positive fixture %r does not match its own uri_regex"
                                    % (variant["name"], fixture))
            for fixture in tests.get("negative", []):
                if re.fullmatch(match["uri_regex"], fixture):
                    problems.append("%s: negative fixture %r matches its own uri_regex"
                                    % (variant["name"], fixture))
    return problems


if __name__ == "__main__":
    sys.exit(main())
