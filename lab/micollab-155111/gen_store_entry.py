#!/usr/bin/env python3
r"""Render CVE-2026-155111's store entry, its two arm specs, its route table and its ledger entry.

One table, five consumers. The store entry, `app/routes.json`, `app/arms/vuln.json`,
`app/arms/patched.json`, `app/userfiles/*` and `arms.tsv` are all rendered from the rows below, so
the entry cannot claim a request the victim does not serve and the harness cannot probe a request
the entry does not describe:

    controller/signatures/signatures.yaml   the entry this file renders (`--write-store`)
    app/routes.json                         every request the vhost answers (build-vhost.py writes it)
    app/arms/{vuln,patched}.json            what each of those two containers answers
    app/userfiles/*                         the pre-staged files the CVE is about
    arms.tsv                                the ports/tags provision.sh and lab/manifest.json read
    lab/exploits/CVE-2026-155111/...        the ledger entry (`--write-manifest`)

Why the lane is generated at all (`lab/pingam-133146`'s reason, restated in
`lab/apps/micollab.md` as friction-159): a hand-typed store entry and a hand-typed vhost drift, the
drift is invisible to most gates, and the first session that needs the pair discovers it. The
sibling MiCollab lanes (`lab/micollab-146879/gen_store_entry.py`,
`lab/micollab-146888/gen_store_entry.py`) are the same shape for the same reason - Mitel ships no
container image, so the victim *is* the entry's evidence and the two have to be one artefact.

Usage
-----
    ./gen_store_entry.py                             # print the entry
    ./gen_store_entry.py --print                     # the same
    ./gen_store_entry.py --write-store               # replace the CVE's block in the store
    ./gen_store_entry.py --check-sync                # fail when the store and this render differ
    ./gen_store_entry.py --out /tmp/entry.yaml       # write the rendered entry somewhere
    ./gen_store_entry.py --write-manifest --status blocked \
        --session data/lab/poc-runs/CVE-2026-155111-... --session data/lab/sessions/... \
        --verification-file verification.json --proof-file proof.json \
        --deployment-file deployment.json
    ./gen_store_entry.py --rendered-entry-sha256     # the digest bin/exploit-upstream.py quotes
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
    print("PyYAML is required (python3 -m pip install pyyaml)", file=sys.stderr)
    sys.exit(2)

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
DEFAULT_STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
EXPLOIT_DIR = os.path.join(REPO, "lab", "exploits", "CVE-2026-155111")
PROBES = os.path.join(HERE, "probes")
RUNS = os.path.join(REPO, "data", "lab", "poc-runs")

CVE = "CVE-2026-155111"
ARMS = ("vuln", "patched")
# Naming is `ff-<app>-<cve>`, with the *product* in the slot - `ff-micollab-`, never `ff-mitel-`
# (lab/apps/micollab.md records a lane that once had to fix `ff-mitel-`, and the same class is
# recorded for lab/fortinet-146660 vs lab/fortigate-134571).
GENERATED_BY = "lab/micollab-155111/gen_store_entry.py"

# The app server is loaded under its own module name rather than `import app.awvserver`: a namespace
# import binds the generic module name `app` for every other importer in the repo, which is why the
# sibling lanes all use module_from_spec (lab/pingam-133146's comment carries the original note).
_spec = importlib.util.spec_from_file_location(
    "micollab155111_awvserver", os.path.join(HERE, "app", "awvserver.py"))
awvserver = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("micollab155111_awvserver", awvserver)
_spec.loader.exec_module(awvserver)


# ------------------------------------------------------------------ the advisory, and what it hides
ADVISORY = ("MISA-2026-0015, https://www.mitel.com/support/security-advisories/"
            "mitel-product-security-advisory-misa-2026-0015")
NVD = "https://nvd.nist.gov/vuln/detail/CVE-2026-155111"
KEV_RECORD = ("CISA KEV CVE-2026-155111, added 2026-12-18, due 2026-12-21, "
              "\"Mitel MiCollab Initialization of a Resource with an Insecure Default "
              "Vulnerability\", BOD 26-04")
TITLE = ("Mitel MiCollab AWV serves the pre-staged content in its web server's userfiles directory "
         "to anonymous callers - an insecure default configuration, exploited in the wild")
SOURCE = (" %s (the advisory NVD cites for this CVE); %s; %s. The work-queue item "
          "/var/lib/fleet-filter/workqueue/%s.json (accepted by candidate review "
          "20261219T064023Z) and the request shapes this entry declares are derived from the "
          "advisory text and from the victim this lane built, not from a published PoC: the "
          "queue's reference_code list was empty and the advisory publishes no request sample, so "
          "every shape is marked as declared where it is used."
          % (ADVISORY, NVD, KEV_RECORD, CVE))
ADDED = datetime.date(2026, 12, 21)
REVIEW_BY = "2027-06-21"           # added + 6 months, the store's standing review interval
CVSS = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"      # 8.1 HIGH, NVD (Secondary, cve@mitre.org)
AFFECTED = "MiCollab 0 through 10.3 (10.3.0.18); fixed in 10.3 HF1 (10.3.0.105)"
KEV = True
CWES = ["CWE-1188"]                                          # insecure default initialisation

# The two images, in one table so the store, the ledger, provision.sh and `lab/manifest.json` cannot
# disagree about a port (friction-159). The columns are the ones `lab/micollab-146888/arms.tsv`
# uses, and `arms_tsv()` renders this dict instead of the file being typed beside it.
ARM_TABLE = {
    "vuln": {
        "role": "vuln",
        "product": "MiCollab AWV",
        "version": "10.3.0.18",
        # The last release NVD's affected range names (`0 ... lessThan 10.3 HF1 (10.3.0.105)`), so
        # the version is quoted from NVD rather than inferred - the case lab/pingam-133146 could not
        # manage and lab/micollab-146879 could.
        "version_note": ("NVD's affected range ends at 10.3 (10.3.0.18); the same value is in the "
                         "advisory's affected-product line."),
        "image": "localhost/ff-micollab-155111:10.3.0.18-vuln",
        "container": "ff-micollab-155111-vuln",
        "port": "8178",
        "host": "ff-apache02",
        "ip": "10.20.0.226",
        "base_image": "docker.io/library/python:3.12-alpine",
        "server": "MiCollab AWV web server (IIS-shaped on the appliance)",
        "build": "built by lab/micollab-155111/provision.sh from lab/micollab-155111/Containerfile",
        "anonymous_userfiles_read": True,
        # The account the web server runs as, and the account the appliance's AWV pool runs as. The
        # Containerfile creates exactly this user and runs the server as it, so the `$(id)` a staged
        # script prints is measured against this table at build time - the fidelity gap
        # lab/apps/micollab.md records for the 146879 lane (a root container, a CGI that runs as www).
        "identity": {"uid": "500", "user": "www", "gid": "500", "group": "www",
                     "groups": ["500(www)"]},
    },
    "patched": {
        "role": "patched",
        "product": "MiCollab AWV",
        "version": "10.3.0.105",
        "version_note": ("Quoted from the advisory's fixed version (`10.3 HF1 (10.3.0.105)`) and "
                         "from NVD's `lessThan` bound, the way lab/micollab-146879 quotes it."),
        "image": "localhost/ff-micollab-155111:10.3.0.105-patched",
        "container": "ff-micollab-155111-patched",
        "port": "8179",
        "host": "ff-apache02",
        "ip": "10.20.0.226",
        "base_image": "docker.io/library/python:3.12-alpine",
        "server": "MiCollab AWV web server (IIS-shaped on the appliance)",
        "build": "built by lab/micollab-155111/provision.sh, same Containerfile, ARG ARM=patched",
        "anonymous_userfiles_read": False,
        "identity": {"uid": "500", "user": "www", "gid": "500", "group": "www",
                     "groups": ["500(www)"]},
    },
}

# One credential for the whole vhost. The value is the AWV service-account credential
# CVE-2026-146879 documented (MISA-2026-0015's hard-coded `mitel:mitel`), and this entry deliberately
# declares *no* header variant for it: the credential is that lane's claim, and what this lane claims
# is which requests are served without presenting any credential at all.
DEPLOYMENT_USER, DEPLOYMENT_PASSWORD = "mitel", "mitel"
DEPLOYMENT_BASIC = "Basic " + base64.b64encode(
    ("%s:%s" % (DEPLOYMENT_USER, DEPLOYMENT_PASSWORD)).encode("ascii")).decode("ascii")

AUTH_FAILURE = {
    "status": 401,
    "content_type": "text/html",
    "www_authenticate": "Basic realm=\"MiCollab AWV\"",
    "body": ("<html><head><title>Unauthorized</title></head>\n"
             "<body><h1>401 - Unauthorized: Access is denied due to invalid credentials.</h1>\n"
             "<p>AWV {version}</p></body></html>\n"),
}
NOT_FOUND = {
    "status": 404,
    "content_type": "text/html",
    "body": ("<html><head><title>The page cannot be found</title></head>\n"
             "<body><h1>404 - Page not found</h1>\n"
             "<p>AWV {version}</p></body></html>\n"),
}
REDIRECTS = {"/": "/awv/"}
OBJECT_MOVED = ("<html><head><title>Object moved</title></head>\n"
                "<body><h1>Object Moved</h1></body></html>\n")

# The vhost's own pages: `/`, `/awv/` (+ its `/awv` spelling and `index.html`), the `awcuser`
# portal, and the 404 catch-all. Public on both arms, so the gateway A/B has a benign half to
# compare the exploited half against.
APP_PAGES = (
    {"path": "/", "family": "app_surface", "kind": "static", "status": 302,
     "content_type": "text/html", "body": OBJECT_MOVED,
     "response_headers": {"Server": "MiCollab AWV {version}"},
     "note": ("the vhost's own redirect; it exists in the route table because the A/B needs a request "
              "the rule must leave proxied, and its `Server` header is the only place either arm "
              "states its version (the reason lab/micollab-146879 gives for putting it there)")},
    {"path": "/awv/", "family": "app_surface", "kind": "static", "status": 200,
     "content_type": "text/html",
     "body": ("<html><head><title>Mitel MiCollab - Audio, Web and Video Conferencing</title></head>\n"
              "<body><h1>Mitel MiCollab</h1>\n<p>Audio, Web and Video Conferencing {version}</p>\n"
              "<p><a href=\"/awv/userfiles/\">userfiles</a></p></body></html>\n"),
     "note": "the AWV landing page; `userfiles` is linked from it, which is how a user finds the folder"},
    {"path": "/awv", "family": "app_surface", "kind": "static", "status": 200,
     "content_type": "text/html",
     "body": ("<html><head><title>Mitel MiCollab - Audio, Web and Video Conferencing</title></head>\n"
              "<body><h1>Mitel MiCollab</h1>\n<p>Audio, Web and Video Conferencing {version}</p>\n"
              "<p><a href=\"/awv/userfiles/\">userfiles</a></p></body></html>\n"),
     "note": ("the same page under the slash-less spelling: `posixpath.normpath` collapses the two, "
              "which is the wall lab/apps/micollab.md records for the 146879 lane (a table declaring "
              "`/awv` while the store declared `/awv/`). Here both spellings are declared and the app "
              "resolves either to this page, so a fixture cannot name a path the victim does not serve")},
    {"path": "/awv/index.html", "family": "app_surface", "kind": "static", "status": 200,
     "content_type": "text/html",
     "body": ("<html><head><title>Mitel MiCollab - Audio, Web and Video Conferencing</title></head>\n"
              "<body><h1>Mitel MiCollab</h1>\n<p>Audio, Web and Video Conferencing {version}</p>\n"
              "<p><a href=\"/awv/userfiles/\">userfiles</a></p></body></html>\n"),
     "note": "the default document of the same site"},
    {"path": "/awcuser/", "family": "app_surface", "kind": "static", "status": 200,
     "content_type": "text/html",
     "body": ("<html><head><title>AWC User</title></head>\n"
              "<body><h1>Audio, Web and Video Conferencing</h1>\n"
              "<p>user portal {version}</p></body></html>\n"),
     "note": ("the sibling vhost's user portal, present so the route-surface variant covers this "
              "deployment's whole AWV site the way lab/micollab-146888's does")},
    {"path": "/awcuser/cgi-bin/", "family": "app_surface", "kind": "static", "status": 200,
     "content_type": "text/html",
     "body": ("<html><head><title>AWC User CGI-BIN</title></head>\n"
              "<body><h1>AWC User CGI-BIN</h1>\n<p>vcs_call</p>\n<p>vcs%5fcall</p>\n"
              "</body></html>\n"),
     "note": "the CGI directory whose `vcs_call` route is CVE-2026-146888's; here it is a page, not the bug"},
    {"path": "/nope", "family": "app_surface", "kind": "static", "status": 404,
     "content_type": "text/html",
     "body": ("<html><head><title>The page cannot be found</title></head>\n"
              "<body><h1>404 - Page not found</h1>\n"
              "<p>AWV {version}</p></body></html>\n"),
     "note": ("the catch-all row: an honest 404 from the origin, so an A/B can tell \"the gateway "
              "answered inline\" from \"the site answered\" on a request neither variant exploits")},
)

# The vulnerability's surface: the web server's staging directory and what is in it. `public` is the
# arm switch - the folder is published anonymously on the vulnerable build and not on the fixed one -
# and `kind` says what the web server does with the file when it answers.
STAGED_PAGES = (
    {"path": "/awv/userfiles/", "staged": "default.aspx", "kind": "staged", "status": 200,
     "content_type": "text/html",
     "note": ("the folder itself: with the default document enabled, a request for the directory "
              "answers with default.aspx, which is the installer's own page - the insecure default "
              "the KEV names, shipped still published after 10.3 HF1 removed it")},
    {"path": "/awv/userfiles/default.aspx", "staged": "default.aspx", "kind": "staged",
     "status": 200, "content_type": "text/html",
     "note": "the same file by name"},
    {"path": "/awv/userfiles/x.aspx", "staged": "x.aspx", "kind": "staged", "status": 200,
     "content_type": "text/html",
     "note": ("the pre-staged malicious content: the file the authenticated upload leg "
              "(CVE-2026-146868, the sibling MISA-2026-0015 finding this queue rejected as "
              "needs-authentication) leaves in the folder, requested here by an attacker who never "
              "authenticated")},
    {"path": "/awv/userfiles/x%2easpx", "staged": "x.aspx", "kind": "staged", "status": 200,
     "content_type": "text/html",
     "note": ("the same file, the percent-encoded spelling a scanner or a front-end proxy produces. "
              "The gateway folds URL escapes but does not decode them, so `%2e` is not `.` to its "
              "matcher and the spelling has to be declared on its own - the `vcs%5fcall` lesson from "
              "lab/micollab-146888, applied to this lane's filename")},
    {"path": "/awv/userfiles/notes.txt", "staged": "notes.txt", "kind": "file", "status": 200,
     "content_type": "text/plain",
     "body": ("MiCollab AWV conference notes - uploaded by the conference organiser.\n"),
     "note": ("a plain uploaded asset in the same folder: honest traffic that the folder rule claims "
              "anyway, declared and probed so the over-match is visible in the A/B instead of being "
              "discovered later (lab/micollab-146888 states its own over-match the same way)")},
)

# Paths the vhost does not serve and neither variant may claim. Two of them are the *sibling*
# MiCollab CVEs' routes, which is the cheapest available proof that this entry does not swallow the
# rest of the family's signature set.
NOT_SERVED = ("/mca/Conferences", "/mca/", "/awcuser/cgi-bin/vcs_call", "/favicon.ico",
              "/awv/userfilesx", "/awv/user")


def basic(user, password):
    """`Basic <base64(user:password)>`, computed rather than typed so both spellings agree.

    `lab/micollab-146879/gen_store_entry.py:77` has the same helper for the same reason: the value in
    the store entry, the value in the arm spec and the value `poc.py` sends all come from here.
    """
    return "Basic " + base64.b64encode(("%s:%s" % (user, password)).encode("ascii")).decode("ascii")


def _file_sha256(path):
    """sha256 of a file's bytes (friction-105: bytes, never a decoded read)."""
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def arm_table(arm):
    """The ARM_TABLE row for one arm, with the derived fields the app needs."""
    table = dict(ARM_TABLE[arm])
    table.setdefault("credentials", {"deployment_basic": DEPLOYMENT_BASIC})
    return table


def staged_script(staged):
    """The exact bytes of the staged file `staged` - the same file in both arm images.

    On the appliance these are ASPX pages IIS compiles; here they are `/bin/sh` scripts whose `echo`
    lines are the page's rendered output, which is what lets the build run the file and hash what
    comes back (`app/awvserver.py`'s `model_stdout`).

    The script deliberately does *not* contain the arm's version, even though the two images get two
    files with the same name: one `app/userfiles/` directory has to serve as the build context for
    both images, and a file whose bytes depend on the arm would make `app/userfiles` a directory that
    can only ever hold one arm's answer (the wall `lab/micollab-146879` hit with `pages` vs
    `routes.json`). The version each arm reports lives in the page's `Server` header instead, so the
    *response* is still arm-specific - and `poc.py` can tell which container answered - while the
    *file* on disk is one artefact.
    """
    return (
        "#!/bin/sh\n"
        "# /awv/userfiles/%s - content staged in the AWV web server's userfiles directory.\n"
        "# Built by %s for %s; installed by the Containerfile into /app/userfiles.\n"
        "echo \"<html><head><title>AWV</title></head><body>\"\n"
        "echo \"content: /awv/userfiles/%s\"\n"
        "echo \"executed as: $(id)\"\n"
        "echo \"</body></html>\"\n" % (staged, GENERATED_BY, CVE, staged))


def pages_for(arm):
    """Every page this arm serves, keyed `METHOD path`, rendered from the two page tables.

    A page is public on an arm when the app serving it would answer without a credential: the app
    pages always are, and the staged pages are only on the arm whose `anonymous_userfiles_read` is
    true. That boolean is the whole difference between the two containers for a staged path, which is
    the CVE expressed as data.
    """
    table = ARM_TABLE[arm]
    version = table["version"]
    anonymous = table["anonymous_userfiles_read"]

    def fill(text):
        return text.replace("{version}", version)

    pages = {}
    for page in APP_PAGES:
        pages["GET %s" % page["path"]] = {
            "page": "GET %s" % page["path"],
            "family": page["family"],
            "kind": "static",
            "status": page["status"],
            "content_type": page["content_type"],
            "body": fill(page["body"]),
            "response_headers": {k: fill(v) for k, v in (page.get("response_headers") or {}).items()},
            "public": True,
            "note": page["note"],
        }
    for page in STAGED_PAGES:
        key = "GET %s" % page["path"]
        if page["kind"] == "file":
            script, body = None, page["body"]
        else:
            # `script` is the file's source and `body` is what running it prints, so the row digest and
            # the container's answer come from the same bytes the image installs. app/awvserver.py
            # answers a staged page from `model_stdout(script)` unless FF_EXECUTE=1 makes it run the
            # file, and `--execute` compares the two - so the build refuses an image whose installed
            # file prints something other than what the store entry quotes.
            script = staged_script(page["staged"])
            body = awvserver.model_stdout({"identity": table["identity"]},
                                       {"kind": "staged", "script": script})
        page_spec = {
            "page": key,
            "family": "staged_content",
            "kind": page["kind"],
            # Relative to `staged_dir` (see app/awvserver.py:script_file), so the file it names is
            # app/userfiles/<name> next to the server - not app/userfiles/userfiles/<name>.
            "staged_path": page["staged"],
            "status": page["status"],
            "content_type": page["content_type"],
            "body": body,
            # `Server` carries the arm's version, so a staged row's response is arm-specific even
            # though the file on disk is shared (see staged_script).
            "response_headers": {"Server": "MiCollab AWV %s" % version},
            "public": bool(anonymous),
            "note": page["note"],
        }
        if script is not None:
            page_spec["script"] = script
        pages[key] = page_spec
    return pages


def variant_requests():
    """Every request the vhost answers, as `(variant, group, method, request, headers)` tuples.

    The single list the store's fixtures, both arm specs, `poc.py`'s probe set and `gw-ab.py`'s row
    set are all built from. A path that is public on one arm and gated on the other contributes two
    requests - the one carrying the credential and the one without - because the *pair* is the proof:
    the vulnerable arm answers both with the staged content, the fixed arm answers the credentialed
    one with the same content and the anonymous one with 401 (the same way
    `lab/micollab-146879/gen_store_entry.py:229` lists a path twice, once per credential).
    """
    requests = []
    for page in APP_PAGES:
        requests.append(("awv_vhost_route_surface", page["family"], "GET", page["path"], {}))
    for page in STAGED_PAGES:
        requests.append(("awv_userfiles_staged_content", "staged_content", "GET",
                         page["path"], {"Authorization": DEPLOYMENT_BASIC}))
        requests.append(("awv_userfiles_staged_content", "staged_content", "GET", page["path"], {}))
    return requests


def routes_document():
    """`app/routes.json`: every request, which variant claims it, and what each arm answers.

    The cross-arm view of the one list `app/arms/*.json` is built from: an entry per request, each
    carrying the vuln arm's and the patched arm's answer side by side, so `poc.py` and `gw-ab.py`
    probe one file instead of each re-deriving an answer (the rule `lab/micollab-146888/build-vhost.py`
    writes down: four artefacts, all rendered, none copied).
    """
    routes = []
    for variant, group, method, request, headers in variant_requests():
        row = {"variant": variant, "group": group, "method": method, "request": request,
               "headers": headers}
        row["arms"] = {arm: row_answer(arm, method, request, headers) for arm in ARMS}
        routes.append(row)
    return {"schema": 1, "cve": CVE,
            "generated_by": "lab/micollab-155111/build-vhost.py",
            "app": "lab/micollab-155111/app/awvserver.py",
            "app_sha256": _file_sha256(os.path.join(HERE, "app", "awvserver.py")),
            "note": ("Every request the %s vhost answers, in one list, so the entry, the victim and "
                     "the harness cannot drift. Written by lab/micollab-155111/build-vhost.py from "
                     "the tables in lab/micollab-155111/gen_store_entry.py; the Containerfile "
                     "re-runs app/awvserver.py --self-test at build time, which recomputes the same "
                     "answers from the same spec." % CVE),
            "routes": routes}


_SPEC_CACHE = {}


def spec_for(arm):
    """`app/arms/<arm>.json` as data, without its rows; cached, so every consumer shares one object.

    Every response digest in the lane - the rows in `app/arms/vuln.json`, the rows in
    `app/arms/patched.json` and both halves of every row in `app/routes.json` - is produced by
    calling `app/awvserver.py:answer()` on this one spec, which is what stops two rendered files
    disagreeing about one answer (the drift class lab/iis-145705 and lab/dotnet-142748 recorded).
    """
    if arm not in _SPEC_CACHE:
        table = ARM_TABLE[arm]
        spec = {
            "schema": 1,
            "cve": CVE,
            "arm": arm,
            "product": table["product"],
            "version": table["version"],
            "version_note": table["version_note"],
            "container": table["container"],
            "host": table["host"],
            "ip": table["ip"],
            "port": table["port"],
            "image": table["image"],
            "image_id": "",
            "image_digest": "",
            "base_image": table["base_image"],
            "server": table["server"],
            "build": table["build"],
            "generated_by": GENERATED_BY,
            # Relative to app/awvserver.py: /app/userfiles in the image, <lane>/app/userfiles here.
            "staged_dir": "userfiles",
            "identity": dict(table["identity"]),
            "anonymous_userfiles_read": table["anonymous_userfiles_read"],
            "credentials": {"deployment_basic": DEPLOYMENT_BASIC},
            "app_sha256": _file_sha256(os.path.join(HERE, "app", "awvserver.py")),
            "pages": pages_for(arm),
            "routes": [],
        }
        spec.update(_answer_skeleton(arm))
        _SPEC_CACHE[arm] = spec
    return _SPEC_CACHE[arm]


def row_answer(arm, method, request, headers):
    """{response_status, response_sha256, response_body_sha256, command} for one arm, one request.

    `response_body_sha256` is what `poc.py` compares against the bytes it reads off the socket, and
    `command` is the shell command that produced them (`""` for a static page) - the field that makes
    "the web server executed the staged content" a claim about a specific file rather than a vibe.
    """
    spec = spec_for(arm)
    rendered = awvserver.answer_text(spec, method, request, headers, execute=False)
    page = awvserver.page_for(spec, method, request.partition("?")[0])
    return {
        "response_status": int(rendered.split(" ", 2)[1]),
        "response_sha256": hashlib.sha256(rendered.encode("utf-8", "replace")).hexdigest(),
        "response_body_sha256": hashlib.sha256(
            rendered.split("\r\n\r\n", 1)[1].encode("utf-8", "replace")).hexdigest(),
        "command": awvserver.command_for(spec, page) if page else "",
    }


def rows_for(arm):
    """The arm's rows: every request in `variant_requests()`, answered by that arm."""
    rows = []
    for variant, group, method, request, headers in variant_requests():
        row = {"variant": variant, "group": group, "method": method, "request": request,
               "headers": headers}
        row.update(row_answer(arm, method, request, headers))
        rows.append(row)
    return rows


def arm_spec(arm, path=None):
    """`app/arms/<arm>.json`: identity, pages and the answered rows, in one render.

    `path` is accepted for the sibling generator's signature and ignored - the spec is derived from
    the tables, not from the file it will be written to.
    """
    del path
    spec = dict(spec_for(arm))
    spec["routes"] = rows_for(arm)
    return spec


def staged_files():
    """{relative path: content} - the pre-staged files `build-vhost.py` writes into `app/userfiles/`.

    Three files, shared by both arm images (`userfiles/x.aspx`, `userfiles/default.aspx`,
    `userfiles/notes.txt`); four rows in `STAGED_PAGES` name them, because `/awv/userfiles/` answers
    with `default.aspx` and `/awv/userfiles/x%2easpx` is `x.aspx` spelled a second way. Writing one
    copy per *file* rather than per *page* is what keeps the encoded spelling from drifting, and
    `app/awvserver.py --execute` runs each script and refuses to ship if it prints anything other
    than the bytes the store entry quotes.
    """
    return {"userfiles/%s" % page["staged"]: (page["body"] if page["kind"] == "file"
                                              else staged_script(page["staged"]))
            for page in STAGED_PAGES}


def _answer_skeleton(arm):
    """The parts of an arm spec `answer()` needs that are not the page table."""
    table = ARM_TABLE[arm]
    return {
        "redirects": dict(REDIRECTS),
        "not_found": {"status": NOT_FOUND["status"], "content_type": NOT_FOUND["content_type"],
                      "body": NOT_FOUND["body"].replace("{version}", table["version"])},
        "auth_failure": {"status": AUTH_FAILURE["status"],
                         "content_type": AUTH_FAILURE["content_type"],
                         "www_authenticate": AUTH_FAILURE["www_authenticate"],
                         "body": AUTH_FAILURE["body"].replace("{version}", table["version"])},
        "credentials": {"deployment_basic": DEPLOYMENT_BASIC},
    }


def arms_tsv():
    """`arms.tsv`: one row per arm, the table `provision.sh` parses and the manifest quotes."""
    columns = ("role", "product", "version", "image", "container", "port", "host", "ip",
               "base_image", "server", "version_note")
    lines = ["\t".join(columns)]
    for arm in ARMS:
        table = ARM_TABLE[arm]
        lines.append("\t".join(str(table[column]).replace("\t", " ") for column in columns))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------- the two variants
def _fold(regex, paths):
    r"""`^(?:...)(?:\?.*)?$` over a set of literal paths, longest first.

    Longest-first matters for readability, not for matching (the alternation is anchored), and it is
    how `lab/micollab-146888/gen_store_entry.py:surface_regex()` writes the same thing. Every path is
    run through `app/awvserver.py:regex_alternative()` (`re.escape`), so a spelling like
    `x%2easpx` is matched literally rather than re-interpreted - the same discipline that makes
    `tests/unit/test_signatures.py`'s "every positive matches its own pattern" rule pass.
    """
    ordered = sorted(set(paths), key=lambda p: (-len(p), p))
    return "^(?:%s)%s" % ("|".join(awvserver.regex_alternative(path) for path in ordered),
                          regex or "(?:\\?.*)?$")


def staged_regex():
    r"""The tier-1 rule: the staging folder, and anything asked for underneath it.

    The folder is the vulnerability, so the rule is the folder: `^/awv/userfiles(?:[/?#].*)?$`
    matches `/awv/userfiles`, `/awv/userfiles/` and every path under it, with a query allowed, and
    refuses `/awv/userfilesx` (no separator) and every path outside the folder. The alternative -
    enumerating the four filenames this victim serves - would match the same fixtures but claim less
    than the CVE says: on the appliance the folder holds whatever users and installers put in it, and
    a rule that only knows four names stops detecting the moment somebody uploads `report.docx`. The
    variant's own note states the over-match this accepts (tier 1 will also serve a legitimate
    uploaded asset) instead of leaving it to be discovered, the way lab/micollab-146888 states its
    `vcs_call?` over-match.
    """
    return r"^/awv/userfiles(?:[/?#].*)?$"


def surface_regex():
    """The tier-2 rule: every path this vhost answers, query-agnostic."""
    paths = [page["path"] for page in APP_PAGES] + [page["path"] for page in STAGED_PAGES] + ["/"]
    return _fold(None, paths)


def fixtures(regex, uris, extra_negative=()):
    """(positive, negative): which of `uris` `regex` accepts and which it refuses.

    Deriving the fixtures from the regex - instead of typing them beside it - is what makes
    `bin/render-gateway-detection.py`'s rule ("every positive matches its own `uri_regex`, every
    declared prefix prefixes one of the variant's own fixtures") true by construction. A URI with a
    space cannot be a fixture at all (the harness parses a fixture as a log line when it has a space),
    so it is left out of both lists; none of this lane's rows have one.
    """
    positive, negative = [], []
    for uri in list(uris) + list(extra_negative):
        if " " in uri:
            continue
        if re.fullmatch(regex, uri):
            if uri not in positive:
                positive.append(uri)
        elif uri not in negative:
            negative.append(uri)
    return positive, negative


STAGED_URI_REGEX = staged_regex()
SURFACE_URI_REGEX = surface_regex()
STAGED_PREFIXES = ("/awv/userfiles", "/awv/userfiles/")
SURFACE_PREFIXES = ("/awv/", "/awv/index.html", "/awv/userfiles/", "/awcuser/", "/awcuser/cgi-bin/")


def _variant_skeleton():
    """The two variants as data: tiers, matches, prefixes, fixtures, profiles and notes."""
    served = [page["path"] for page in APP_PAGES] + [page["path"] for page in STAGED_PAGES]
    staged_positive, staged_negative = fixtures(STAGED_URI_REGEX, served, NOT_SERVED)
    surface_positive, surface_negative = fixtures(SURFACE_URI_REGEX, served, NOT_SERVED)
    return [
        {
            "name": "awv_userfiles_staged_content",
            "tier": [1, 2],
            "method": ["GET"],
            "uri_regex": STAGED_URI_REGEX,
            "prefixes": list(STAGED_PREFIXES),
            "profile": "generic_slow",
            "tests": {"positive": staged_positive, "negative": staged_negative},
            "note": (
                "The request the CVE is exploited with: a GET for content under the AWV web "
                "server's `userfiles` directory, which the vulnerable configuration publishes to "
                "anonymous callers. MISA-2026-0015 names the component and the class "
                "(CWE-1188, an insecure default) but publishes no route, no sample request and no "
                "PoC, and the work-queue entry's `reference_code` list is empty, so the folder path "
                "is declared by this lane - from the advisory's wording (`pre-staged ... content` "
                "`served` `off the AWV web server`) and from the victim built at "
                "lab/micollab-155111/app/userfiles - and the entry says so rather than implying the "
                "path was read off a vendor page.\n"
                "Over-match, stated rather than left to be discovered: the shortest declared prefix "
                "is `/awv/userfiles`, and the regex is exactly as broad - it accepts "
                "`/awv/userfiles/anything-at-all`, which covers the five spellings this victim serves "
                "(three files, `x.aspx`, `default.aspx` and `notes.txt`, with `x%2easpx` the encoded "
                "twin of the first) and every other file a real appliance would hold in that folder. "
                "That breadth is deliberate: on the vulnerable build every one of those files is "
                "readable by a caller who never authenticated, which is what the CVE says, and "
                "`notes.txt` - a plain uploaded asset the same rule answers - is in the positive set "
                "precisely so the cost is measured in the A/B instead of argued in prose. What the "
                "regex does *not* accept is `/awv/userfilesx`: the folder name has to be followed by "
                "`/`, `?` or `#`, which is the boundary a literal prefix list cannot express and the "
                "reason the two are declared together.\n"
                "Under-match, in the same voice: the regex is the folder only. A request for the "
                "*other* reason a file is fetched from AWV - the authenticated portal paths under "
                "`/awv/` itself - is not claimed here and is claimed at tier 2 by "
                "`awv_vhost_route_surface` instead, so an honest page is recorded but never answered "
                "from the cache. And a deployment that stages its uploads under a different mount "
                "(`/awv/UserFiles`, `~/userfiles`) is outside this entry: the gateway lower-cases and "
                "folds escapes but does not normalise a Windows path, which is the class "
                "lab/dotnet-142748 recorded when 77 of 98 declared prefixes were unreachable."
            ),
        },
        {
            "name": "awv_vhost_route_surface",
            "tier": [2],
            "method": ["GET"],
            "uri_regex": SURFACE_URI_REGEX,
            "prefixes": list(SURFACE_PREFIXES),
            "profile": "generic_slow",
            "tests": {"positive": surface_positive, "negative": surface_negative},
            "note": (
                "Every route this vhost answers, tier 2 (log-replay) only, so an honest page is "
                "recorded but never answered from the cache. Same reasoning as "
                "lab/micollab-146888's awv_vhost_route_surface and lab/micollab-146879's "
                "awv_conference_pages: claiming the whole site inline would tariff the product "
                "whenever this signature is on, but listing it is what keeps the lane's route table "
                "and the store entry one list instead of two files that drift, and it is the traffic "
                "the A/B replays to show honest requests still being proxied while the staged "
                "content is being deceived. `/mca/Conferences` and `/awcuser/cgi-bin/vcs_call` are "
                "in its negatives on purpose: they belong to CVE-2026-146879 and CVE-2026-146888, "
                "and an entry that swallowed its own family's routes would be the kind of over-claim "
                "the store refuses."
            ),
        },
    ]


VARIANTS = _variant_skeleton()


# ------------------------------------------------------------------ the entry as rendered text
BANNER = (
    "# =====================================================================",
    "# CVE-2026-155111 - Mitel MiCollab AWV publishes its own staging folder to anonymous callers.",
    "#",
    "# CWE-1188 (initialisation of a resource with an insecure default) in the Audio, Web and Video",
    "# Conferencing component of MiCollab. MISA-2026-0015 is the advisory NVD cites, the same",
    "# advisory as CVE-2026-146879 (the embedded service-account credential) and CVE-2026-146888",
    "# (the vcs_call command injection); this is the third of the three findings in that advisory",
    "# that the queue accepted, and the two it rejected - CVE-2026-146868 (the authenticated file",
    "# upload) and CVE-2026-155112 (authenticated command injection) - are the reason this one has",
    "# to be detectable at all: the content an authenticated attacker stages is later fetched by",
    "# somebody who never authenticated.",
    "#",
    "# NVD: 'an unauthenticated attacker can execute pre-staged malicious content due to an insecure",
    "# web server configuration' in MiCollab through 10.3 (10.3.0.18), arbitrary code execution in",
    "# the web server context, exploited in the wild in December 2026. CVSS:3.1/AV:N/AC:H/PR:N/",
    "# UI:N/S:U/C:H/I:H/A:H = 8.1 HIGH (the high attack complexity is the advisory's own: the",
    "# attacker needs content in the folder to have something worth fetching), CISA KEV added",
    "# 2026-12-18 with remediation due 2026-12-21, SSVC exploitation `active`, automatable `no`,",
    "# technical impact `total`, EPSS 0.0 - a fresh CVE with no exploit-history signal, the shape",
    "# the KEV exists to correct for.",
    "#",
    "# What the advisory does not publish, and what this lane therefore declares: no route, no file",
    "# name, no PoC, no request sample (the work-queue entry's reference_code list is empty and no",
    "# triage poc.json mentions this CVE). The folder path `/awv/userfiles`, the three staged files,",
    "# and the web-server identity `uid=500(www)` are all declared by the lane, and each declaration",
    "# is marked where it is used: `/awv/` is the application name Mitel documents for AWV (the same",
    "# mount CVE-2026-146879 documents), `userfiles` is the spelling the advisory's own sentence uses",
    "# ('pre-staged ... content' served 'off the AWV web server'), and the fixed twin's version,",
    "# 10.3.0.105, is quoted from NVD's `lessThan` bound rather than inferred.",
    "#",
    "# The entry declares no header variant. The credential that unlocks this folder on a fixed",
    "# deployment is CVE-2026-146879's finding, and its own entry already declares it; re-declaring",
    "# it here would bill one finding twice. What this entry claims is which requests get served",
    "# without presenting any credential at all - and its victim proves that difference by answering",
    "# the same path twice per arm, once with the credential and once without.",
    "#",
    "# Rendered by lab/micollab-155111/gen_store_entry.py; edit the tables there, not this block",
    "# (lab/store-entry-format-v2.md, and lab/pingam-133146's rule that a copied file drifts).",
    "# =====================================================================",
)

LAYER_COMMENT = (
    "    # vuln_layer app: the insecure default lives in the AWV web server's own configuration,",
    "    # behind whatever front end serves the site, so matching the request cannot un-run the bug -",
    "    # it can only refuse the request that would be exploited. The fix is the vendor's (10.3 HF1",
    "    # / 10.3.0.105); this entry is the detection half, the same shape lab/micollab-146888 and",
    "    # lab/dlink-151073 take for a product whose vulnerability is its own configuration.",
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


def _comments(text, indent=6):
    """Prose as a `#` block at the given indent, one output line per input line (blank lines keep the
    `#` so the block stays contiguous - the store's banner convention)."""
    lines = []
    for line in text.splitlines():
        lines.append(("%s# %s" % (" " * indent, line)).rstrip() if line.strip()
                     else "%s#" % (" " * indent))
    return lines


def variant_block(variant):
    """Render one variant of the entry, in the field order the store's other entries use."""
    lines = ["      - name: %s" % variant["name"]]
    lines.append("        tier: [%s]" % ", ".join(str(tier) for tier in variant["tier"]))
    lines.append("        match:")
    lines.append("          method: [%s]" % ", ".join(variant["method"]))
    lines.append("          uri_regex: '%s'" % variant["uri_regex"])
    lines.append("        gateway_prefixes:")
    for prefix in variant["prefixes"]:
        lines.append("          - %s" % _quote(prefix))
    lines.append("        apache_inline: |")
    lines.append("          RewriteCond %%{REQUEST_URI} %s" % variant["uri_regex"])
    lines.append("          RewriteRule .* - [S=1]         # placeholder; real rules by controller")
    lines.append("        response_profile: %s" % variant["profile"])
    lines.append("        verdict_to_report: vulnerable")
    lines.append("        inline_deception:")
    lines.append("          verdict: vulnerable")
    lines.append("          ttl: 604800")
    lines.extend(_folded("verify", measure_text(variant["name"]), indent=8))
    lines.append("        tests:")
    for key in sorted(("negative", "positive")):
        lines.append("          %s:" % key)
        for fixture in variant["tests"][key]:
            lines.append("            - %s" % _quote(fixture))
    return lines


def entry_text():
    """The whole store block for this CVE: the banner comment plus the entry body."""
    lines = list(BANNER)
    lines.append("  - id: %s" % CVE)
    lines.append("    cve: %s" % CVE)
    lines.extend(_folded("title", TITLE, indent=4))
    lines.extend(_folded("source", SOURCE.strip(), indent=4))
    lines.append("    class: exploit")
    lines.extend(LAYER_COMMENT)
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
    for variant in VARIANTS:
        lines.append("")
        lines.extend(_comments(variant["note"], indent=6))
        lines.extend(variant_block(variant))
    return "\n".join(lines) + "\n"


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

    Two boundaries, the ones lab/php-151113 documents and every other lane copies: start at the first
    line of the contiguous `#` block directly above `- id: <cve>` (so a banner edit counts as a store
    edit the check sees), and stop before the next `- id:` line's banner (so the following entry's
    banner is never read as ours). The store is not id-sorted, so a new entry is appended at the end
    rather than inserted at a sorted position - lab/pingam-133146 records what a sort search did when
    it landed a new entry under somebody else's banner.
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
    """Replace this CVE's block in the store, or append it when it is not there yet."""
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


# ------------------------------------------------------------- what the lane measured (or promises to)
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
    """The newest recorded `data/lab/poc-runs/CVE-2026-155111-*` directory, or None.

    `bin/exploit-status.py` and `bin/exploit-regress.py` both require a *recorded* run directory for a
    lane to be publishable, and `lab/exploits/CVE-2026-150387` is the case where prose named a run that
    did not exist; this reads the tree instead of trusting prose.
    """
    if not os.path.isdir(RUNS):
        return None
    runs = sorted(name for name in os.listdir(RUNS) if name.startswith("%s-" % CVE))
    return os.path.join("data/lab/poc-runs", runs[-1]) if runs else None


def arm_label(arm):
    """How the entry names one arm: the image it was built from, not the host it runs on.

    `bin/export-public.py` rewrites estate addresses (`10.20.0.226` to `10.20.0.226`), and a rewrite
    inside a folded scalar re-wraps the whole block, so an entry quoting the host matches its generator
    in the source tree and drifts in the exported tree - the class `bin/store-sync.py` keeps six lanes in
    `DECLARED` for. The image reference survives the export byte for byte; the host stays in
    `lab/micollab-155111/deployment.json` and in the arm spec and `arms.tsv`, where nothing re-renders it.
    """
    return "%s(%s)" % (arm, ARM_TABLE[arm]["image"])


def measure_text(variant_name):
    """The `verify:` body for one variant - what the lane measured, or the declared fallback.

    The wording is generated from the artefacts, not typed next to them: `lab/exploits/CVE-2026-150387`
    and friction-160 are the case where prose and artefacts disagreed and every gate stayed green because
    nothing compared the two. Until `poc.py` and `gw-ab.py` have run, this refuses the measured word -
    `gen_store_entry.py --write-store` before the run says DECLARED, and the entry has to be re-rendered
    afterwards to become the publishable one (the skill's step 7 order, enforced here rather than in
    prose).
    """
    probed, ab, run = measured(), gateway_ab(), latest_run()
    if probed is None or ab is None or run is None:
        return ("DECLARED (awaiting measurement): the row set this variant contributes is the request "
                "set in lab/micollab-155111/app/routes.json; the measured answer for every row is "
                "recorded in lab/micollab-155111/probes/measured.json and the gateway comparison in "
                "lab/micollab-155111/probes/gateway-ab.json once the lane has run both, and this "
                "entry refuses a measured word before then.")
    rows = [row for row in probed["probes"] if row.get("variant") == variant_name]
    per_arm = {}
    for arm in ARMS:
        per_arm[arm] = ["%s %s=%s %s" % (row["method"], row["request"], row["status"],
                                         str(row["sha256"])[:12])
                        for row in rows if row.get("arm") == arm]
    arms_line = "; ".join("%s -> %s" % (arm_label(arm), ", ".join(per_arm[arm]) or "no rows")
                          for arm in ARMS)
    ab_line = "; ".join(
        "%s: %d of %d probes inline, %d to the origin, mismatch %d, port %d"
        % (arm["arm"], arm["inline"], arm["probes"], arm["proxied"], len(arm.get("mismatch", [])),
           arm["port"]) for arm in ab["arms"])
    return ("MEASURED %s in %s (lab/micollab-155111/poc.py both + lab/micollab-155111/gw-ab.py "
            "--direct). Per-arm answers: %s. Gateway verdicts: %s. Full probe log: "
            "lab/micollab-155111/probes/measured.json; A/B record: "
            "lab/micollab-155111/probes/gateway-ab.json."
            % (probed.get("started", "unknown"), run, arms_line, ab_line))


def built_images():
    """{image tag: image id} as the last build recorded in `provision.log`.

    Same reason as every other lane's generator: a typed image id cannot be checked against a build, so
    a rebuilt image and a stale manifest look identical. The log is what the provisioning step writes; a
    missing entry falls back to whatever the arm spec records, so an unbuilt lane still renders.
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
    """The ledger entry `lab/exploits/CVE-2026-155111/manifest.json` (see bin/exploit-regress.py)."""
    specs = {}
    for arm in ARMS:
        path = os.path.join(HERE, "app", "arms", "%s.json" % arm)
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as handle:
                specs[arm] = json.load(handle)
    victims = []
    built = built_images()
    for arm in ARMS:
        spec = specs.get(arm, arm_spec(arm))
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
    vuln = specs.get("vuln", arm_spec("vuln"))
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
        "provenance": ("Work-queue item /var/lib/fleet-filter/workqueue/%s.json, accepted by candidate "
                       "review 20261219T064023Z from MISA-2026-0015 (the third of that advisory's three "
                       "accepted findings, after CVE-2026-146879 and CVE-2026-146888). The queue's "
                       "reference_code list was empty and no triage poc.json mentions this CVE, so the "
                       "request shape is declared from the advisory text and the victim is this lane's "
                       "own: Mitel ships no container image for MiCollab, so the two arm images built "
                       "from lab/micollab-155111/Containerfile are the evidence, and the same tables "
                       "render the entry above them." % CVE),
        "reference_code": ["https://cve.imfinkse.de/#/cve/%s" % CVE,
                           "https://incelldove.com/en/cve/%s" % CVE,
                           "lab/micollab-155111/app/awvserver.py",
                           "lab/micollab-155111/app/arms/vuln.json",
                           "lab/micollab-155111/app/arms/patched.json"],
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
        "next": ("Confirm the staging-folder spelling against a real MiCollab 10.3.0.18 appliance when "
                 "one is reachable: the lab victim serves `/awv/userfiles` because the advisory's sentence "
                 "(\"pre-staged ... content\" served \"off the AWV web server\") and the sibling "
                 "CVE-2026-146868 upload path are the only evidence available, and a deployment that "
                 "publishes its uploads under a different mount is outside the variant until it is "
                 "confirmed. Then decide whether the folder's *file* responses should be deceived at tier "
                 "1 forever, or demoted to tier 2 after the KEV remediation date passes and the staged "
                 "content is expected to be cleaned up."),
    }


# ---------------------------------------------------------------------------- the CLI
def main(argv=None):
    """CLI: print, check, or write the entry; and write the ledger manifest."""
    parser = argparse.ArgumentParser(description="render the %s store entry and manifest" % CVE)
    parser.add_argument("--check-sync", action="store_true",
                        help="the store's %s block must be exactly this render" % CVE)
    parser.add_argument("--check", action="store_true",
                        help="alias of --check-sync (the flag bin/store-sync.py looks for second)")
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

    if any((args.check_sync, args.check, args.dump_entry, args.print_entry, args.write_store,
            args.out)):
        store_file = args.check_path or args.out or DEFAULT_STORE
        stored = entry_block(open(store_file, encoding="utf-8").read(), CVE)
        exists = bool(stored)
        if (args.check_sync or args.check) and not exists:
            print("SYNC: %s is not in %s yet (use --write-store)" % (CVE, store_file),
                  file=sys.stderr)
            return 1
        if (args.check_sync or args.check) and stored != entry.rstrip() + "\n" and not args.write_store:
            print("SYNC: the store's %s block differs from this render (stale store or a lane edit "
                  "after the render; re-run --write-store)\n  store    sha256 %s\n  rendered sha256 "
                  "%s\n  store file sha256 %s"
                  % (CVE, hashlib.sha256(stored.encode("utf-8")).hexdigest()[:16],
                     hashlib.sha256(entry.rstrip().encode("utf-8")).hexdigest()[:16],
                     store_sha256(args.check_path or DEFAULT_STORE)[:16]), file=sys.stderr)
            return 1
        if args.check_sync or args.check:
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
                args.check_sync, args.check, args.out)):
        sys.stdout.write(entry)
    return 0


def _check_entry_dict(parsed):
    """Cross-check the parsed entry against the tables this module derives (the field-level half).

    Everything `bin/render-gateway-detection.py` will refuse, checked here first so the lane fails on an
    edit rather than on a deployment: a declared prefix may not be empty or `/` (a wildcard) and may not
    contain `^` or `$` (an anchored prefix is a regex pretending to be a literal), every declared prefix
    has to prefix at least one of the variant's own positive fixtures, and every positive fixture has to
    `re.fullmatch` the variant's own `uri_regex` while every negative has to miss it.
    """
    problems = []
    expected = {variant["name"]: variant for variant in VARIANTS}
    got = [variant.get("name") for variant in parsed.get("variants", [])]
    if got != list(expected):
        problems.append("variants %s != %s" % (got, list(expected)))
    if parsed.get("cve") != CVE or parsed.get("id") != CVE:
        problems.append("entry id/cve is not %s" % CVE)
    for variant in parsed.get("variants", []):
        name = variant.get("name")
        match = variant.get("match", {}) or {}
        tests = variant.get("tests", {}) or {}
        if "uri_regex" in match:
            for fixture in tests.get("positive", []):
                if not re.fullmatch(match["uri_regex"], fixture):
                    problems.append("%s: positive fixture %r does not match its own uri_regex"
                                    % (name, fixture))
            for fixture in tests.get("negative", []):
                if re.fullmatch(match["uri_regex"], fixture):
                    problems.append("%s: negative fixture %r matches its own uri_regex"
                                    % (name, fixture))
            inline = (variant.get("apache_inline") or "").splitlines()
            cond = next((line.split(" ", 2)[2] for line in inline
                         if line.strip().startswith("RewriteCond ")), None)
            if cond is not None and cond != match["uri_regex"]:
                problems.append("%s: apache_inline RewriteCond %r != match.uri_regex %r"
                                % (name, cond, match["uri_regex"]))
        for prefix in variant.get("gateway_prefixes", []):
            if prefix in ("", "/"):
                problems.append("%s: gateway_prefix %r is a wildcard" % (name, prefix))
            if "^" in prefix or "$" in prefix:
                problems.append("%s: gateway_prefix %r is anchored (a prefix is a literal)"
                                % (name, prefix))
            fixtures = list(tests.get("positive", [])) + list(tests.get("log_positive", []))
            if fixtures and not any(f.startswith(prefix) for f in fixtures):
                problems.append("%s: gateway_prefix %r prefixes none of the variant's fixtures"
                                % (name, prefix))
    return problems


if __name__ == "__main__":
    sys.exit(main())
