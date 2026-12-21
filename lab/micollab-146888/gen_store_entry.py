#!/usr/bin/env python3
"""Render the CVE-2026-146888 store entry, the victim's route table, and the ledger manifest.

One table, three renderings. The routes the victim serves, the two arm specs, the signature
variants and their fixtures all live in this file, and everything else in the lane is
generated from them:

  controller/signatures/signatures.yaml   entry_text()
  lab/micollab-146888/app/routes.json     routes_document()          (written by build-vhost.py)
  lab/micollab-146888/app/arms/*.json     arm_spec(arm)              (written by build-vhost.py)
  lab/exploits/CVE-2026-146888/...        build_manifest()           (--write-manifest)

`bin/store-sync.py` runs `--check-sync` on this file during every `bin/check.sh --all` and
refuses the gate when the store's block is not exactly what this render produces
(friction-159: the CVE-2026-150387 lane shipped an entry its own generator rejected while
four other gates stayed green). The measured wording in a variant's `verify:` block is
generated from `probes/measured.json`, `probes/gateway-ab.json` and the newest
`data/lab/poc-runs/CVE-2026-146888-*` directory, so the entry cannot claim a measurement
the lane has not recorded - it says `DECLARED (awaiting measurement)` until all three exist.

    ./gen_store_entry.py                       # print the entry
    ./gen_store_entry.py --write-store         # put it in controller/signatures/signatures.yaml
    ./gen_store_entry.py --check-sync          # the store's block must equal this render
    ./gen_store_entry.py --rendered-entry-sha256
    ./gen_store_entry.py --write-manifest --status blocked --session <dir> ...
"""

from __future__ import annotations

import argparse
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
    """Import a lane module by file path, the way the other generators do it.

    `import app.vcsserver` would bind the generic module name `app` for anything else that
    imports this generator (lab/micollab-146879/gen_store_entry.py:64 records why the
    family uses module_from_spec), so the app server is loaded under its own name - and
    importing it here is what makes the rows' derived fields come from the same code that
    serves them, the invariant lab/dlink-151073 keeps.
    """
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


vcsserver = _module(os.path.join(HERE, "app", "vcsserver.py"), "ff_micollab_146888_vcsserver")

CVE = "CVE-2026-146888"
DEFAULT_STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
EXPLOIT_DIR = os.path.join(REPO, "lab", "exploits", CVE)
PROBES = os.path.join(HERE, "probes")
RUNS = os.path.join(REPO, "data", "lab", "poc-runs")
ARMS = ("vuln", "patched")

# ------------------------------------------------------- the record, as the vendor states it
PRODUCT = "Mitel MiCollab"
COMPONENT = "Audio, Web and Video Conferencing (AWV)"
TITLE = ("Mitel MiCollab AWV's vcs_call CGI interpolates the legid query parameter into a "
         "shell command without quoting it, so an unauthenticated request naming a known "
         "conference call executes a command on the conferencing server")
ADVISORY = ("https://www.mitel.com/support/security-advisories/"
            "mitel-product-security-advisory-misa-2026-0015")
NVD = "https://nvd.nist.gov/vuln/detail/CVE-2026-146888"
POC_REPO = "https://github.com/dinosn/CVE-2026-146888"
POC_COMMIT = "7afeee1527bc6433b8331e3d7812aaf199e5b507"
SOURCE = ("%s - MISA-2026-0015, the advisory NVD cites for this CVE (AWV component, through "
          "10.3 / 10.3.0.18, fixed in 10.3 HF1 / 10.3.0.105). %s repeats the same affected "
          "set and the queue row /var/lib/fleet-filter/workqueue/CVE-2026-146888.json "
          "carries the accepted reason. The queue's own reference_code list was empty, so "
          "the reference exploit is vendored at lab/micollab-146888/ref/poc.py "
          "(%s at commit %s) and this entry's measured set is that PoC plus "
          "lab/micollab-146888/probes/measured.json." % (ADVISORY, NVD, POC_REPO, POC_COMMIT))
ADDED = datetime.date(2026, 12, 20)
REVIEW_BY = "2027-06-20"                                       # added + one ttl, see banner
# The queue row and NVD give AV/AC/PR/UI and the score 9.0; NVD's record is Deferred, which
# publishes no vector string, so the string below is the one that scores 9.0 with those four
# metrics (scope changed, C/I/A High) rather than a quoted one. The derivation is recorded in
# the banner instead of being presented as the vendor's text.
CVSS = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H"
AFFECTED = "MiCollab through 10.3 (10.3.0.18); fixed in 10.3 HF1 (10.3.0.105)"
KEV = True
CWES = ["CWE-78"]
GENERATED_BY = "lab/micollab-146888/gen_store_entry.py"

# ------------------------------------------------------------------- the two arms, as data
# Mitel ships no container image for MiCollab (appliance or VM install only), so both arms are
# built from one Containerfile with `ARG ARM`, the way lab/micollab-146879 and lab/dlink-151073
# do it. The two specs differ in the two switches the reference PoC's verdict table names.
# What `id` prints in the container this lane builds (docker, `python:3.12-alpine`):
#   uid=0(root) gid=0(root) groups=0(root),0(root),1(bin),2(daemon),...,27(video)
# Declared in full because `model_stdout` reproduces the output of any `id` command byte for byte.
# A real appliance runs the CGI as `www`; the container runs as root, and that gap is recorded in
# lab/apps/micollab.md rather than hidden here. The line is *not* portable between base-image builds
# (ff-apache02's podman copy of the same tag prints `groups=0(root),1(bin),...` with one `0(root)`),
# which is why no declared payload expands `$(id)` - see `PAYLOAD_LEGIDS`.
CONTAINER_IDENTITY = {
    "user": "root", "uid": 0, "group": "root", "gid": 0,
    "groups": ["0(root)", "0(root)", "1(bin)", "2(daemon)", "3(sys)", "4(adm)", "6(disk)",
               "10(wheel)", "11(floppy)", "20(dialout)", "26(tape)", "27(video)"],
}


ARM_TABLE = {
    "vuln": {
        "role": "vuln",
        "product": "MiCollab AWV",
        "version": "10.3.0.18",
        "image": "localhost/ff-micollab-146888:10.3.0.18-vuln",
        "container": "ff-micollab-146888-vuln",
        "port": "8172",
        "host": "ff-apache02",
        "ip": "10.20.0.226",
        "base_image": "docker.io/library/python:3.12-alpine",
        "server": "MiCollabAWV/10.3.0.18",
        "unauthenticated_hold_allowed": True,
        "legid_escaping": False,
        "identity": CONTAINER_IDENTITY,
        "version_note": (
            "NVD's affected range is `MiCollab through 10.3 (10.3.0.18)` with the fix in "
            "`10.3 HF1 (10.3.0.105)`, so this arm carries the newest build the record names "
            "as vulnerable - the same version the CVE-2026-146879 lane built for the "
            "component's credential finding, so the two lanes describe one build rather "
            "than two."
        ),
        "build_note": (
            "python:3.12-alpine running app/vcsserver.py --arm vuln, with /usr/awc/tns/tpclient "
            "installed as a stub so the command the CGI builds can actually be executed and its "
            "output recorded (app/vcsserver.py --execute runs it). The container runs as root, so "
            "`id` prints uid=0(root) where a real appliance's CGI runs as www; the arm spec "
            "declares the container's own identity rather than the appliance's."
        ),
    },
    "patched": {
        "role": "patched",
        "product": "MiCollab AWV",
        "version": "10.3.0.105",
        "image": "localhost/ff-micollab-146888:10.3.0.105-patched",
        "container": "ff-micollab-146888-patched",
        "port": "8173",
        "host": "ff-apache02",
        "ip": "10.20.0.226",
        "base_image": "docker.io/library/python:3.12-alpine",
        "server": "MiCollabAWV/10.3.0.105",
        "unauthenticated_hold_allowed": False,
        "legid_escaping": True,
        "identity": CONTAINER_IDENTITY,
        "version_note": (
            "The fixed build the advisory names (`10.3 HF1`, 10.3.0.105), quoted from the "
            "record rather than inferred. The image is the vuln arm's build with the vendor's "
            "fix applied as data: the request is refused at the sign-in check unless it carries "
            "a session, and the parameters that do reach the command are quoted."
        ),
        "build_note": (
            "the same image and the same app, run with --arm patched. Two switches differ from "
            "the vuln spec (arms.unauthenticated_hold_allowed false, arms.legid_escaping true) "
            "and they are the two halves of the fix the reference PoC's verdict table observes: "
            "the unauthenticated hold is refused with code 1500, and an authenticated hold passes "
            "`'$(id)'` to tpclient where the vuln build passes the expanded `uid=0(root) ...`."
        ),
    },
}

# -------------------------------------------------------------------- what the CGI answers
# Every body the CGI can write, named once. The reference PoC reaches its verdict by grepping
# these strings (`code="1500"`, `code="4015"`) *after* it checks the status is 200, so a fix that
# answered HTTP 401 would make the public PoC print UNDETERMINED instead of NOT VULNERABLE: every
# `vcs_call` answer, refusal included, is a 200 with the code in the body.
PAGES = {
    "hold_ok": {
        "status": 200,
        "content_type": "text/xml;charset=UTF-8",
        "body": '<?xml version="1.0" encoding="UTF-8"?>\n<vcs_call_response code="0" message="Success"/>\n',
    },
    "signin_invalid": {
        "status": 200,
        "content_type": "text/xml;charset=UTF-8",
        "body": ('<?xml version="1.0" encoding="UTF-8"?>\n'
                 '<vcs_call_response code="1500" message="Signin cookies invalid"/>\n'),
    },
    "call_id_invalid": {
        "status": 200,
        "content_type": "text/xml;charset=UTF-8",
        "body": ('<?xml version="1.0" encoding="UTF-8"?>\n'
                 '<vcs_call_response code="4015" message="Call ID invalid"/>\n'),
    },
    "awv_landing": {
        "status": 200,
        "content_type": "text/html; charset=UTF-8",
        "body": ('<!DOCTYPE html>\n<html><head><title>AWV</title></head>'
                 '<body>Mitel Audio, Web and Video Conferencing</body></html>\n'),
    },
    "root_redirect": {
        "status": 302,
        "content_type": "text/html; charset=UTF-8",
        "body": "",
        "location": "/awv/",
    },
    "not_found": {
        "status": 404,
        "content_type": "text/html; charset=UTF-8",
        "body": ('<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>'
                 '<title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>\n'),
    },
}

# The command the CGI runs, taken from the reference exploit rather than inferred:
# `/usr/awc/tns/tpclient leg.hold <call_callid> <legid>`, executed through a shell. The app owns
# the string and the quoting rule, so both arms' commands come from the code that answers.
COMMAND_TEMPLATE = "/usr/awc/tns/tpclient leg.hold {call_callid} {legid}"

# The conference this deployment knows about, and one it does not. Knowing a live call id is the
# AC:H half of the CVE, so the victim declares exactly one valid id and the PoC's other answer
# (`4015 Call ID invalid`) is measurable on the same table. The id comes from the CVE-2026-146879
# lane's conference list so that two AWV lanes describe one appliance rather than two.
KNOWN_CALL_ID = "4417"
UNKNOWN_CALL_ID = "9999"

# The session cookie an authenticated AWV client sends - the shape CVE-2026-146859 and
# CVE-2026-155112 need and CVE-2026-146888 does not. Neither the advisory nor the PoC names it, so
# it is a declared value the way 146879 declares its `mitel:mitel`; it exists so the *quoting* half
# of the fix has a request that exercises it on the patched arm, instead of a switch nothing runs.
SESSION_COOKIE = "awvsession=ff146888c0ffee"

# The `legid` values the exploit family uses, and the honest ones. `$(sleep 1)`,
# `%24%28sleep%201%29` and `%24%28sleep+1%29` are one value to the CGI, which url-decodes the
# query before using it, and three different strings to a literal matcher, so all three are rows.
# `$(id>%2Ftmp%2Fff-146888)` writes a file instead of delaying, which is the side effect
# `poc.py` captures; `%60id%60` is the backtick spelling the same family uses.
# The `legid` values this vhost declares. Every one of them has an expansion the model can predict
# without knowing which image it is running in, which is the rule lab/dlink-151073's payload set
# follows and the reason two obvious candidates are absent:
#
#   `$(id)` and `` `id` ``    the expansion is the *image's* `id` output, and that is not stable even
#                             between builds of `python:3.12-alpine`: the docker image on the worker
#                             host prints `groups=0(root),0(root),1(bin),...` while the podman copy on
#                             ff-apache02 prints `groups=0(root),1(bin),...`. A row built from either
#                             would make the build's `--execute` compare a predicted line against a
#                             host-dependent one (it did: the first remote build failed exactly there).
#                             The PoC's own file-write payload below gives the same proof instead, and
#                             its file *contains* the real id line, so nothing has to be predicted.
PAYLOAD_LEGIDS = (
    "$(sleep 1)",                             # the reference PoC's payload: expands to nothing, sleeps
    "%24%28sleep%201%29",                     # the same value as ref/poc.py's urlencode sends it
    "%24%28sleep+1%29",                       # ... and with the space as `+`
    "$(id>%2Ftmp%2Fff-146888)",               # the PoC's file-write payload: empty expansion, side effect
    "$(echo 4472)",                           # expands to a value the model knows (lab/dlink-151073's)
)
PLAIN_LEGIDS = ("1", "27")
SLEEP_COMMAND = re.compile(r"\$\(sleep (\d+)\)")

# The request shapes this vhost answers, and what each arm replies. One entry per
# (path, parameter order, header) combination plus the legid values to instantiate it with; the
# store's fixtures, the route table and both arm specs are all derived from this list, which is
# the only reason `app/routes.json` and `controller/signatures/signatures.yaml` can be checked
# against each other at all.
REQUEST_SHAPES = (
    {
        "family": "bypass",
        "path": "/awcuser/cgi-bin/vcs_call",
        "call_callid": KNOWN_CALL_ID,
        "calltype": True,
        "signin": "suppress_signin=1",
        "legids": PAYLOAD_LEGIDS,
        # The request the CVE is exploited with, straight out of ref/poc.py's build_url():
        # `suppress_signin=1` makes vcs_init skip the sign-in check, so legid reaches the shell.
    },
    {
        "family": "bypass",
        "path": "/awcuser/cgi-bin/vcs%5fcall",
        "call_callid": KNOWN_CALL_ID,
        "calltype": True,
        "signin": "suppress_signin=1",
        "legids": ("$(sleep 1)", "%24%28sleep%201%29"),
        # The same file with the underscore percent-encoded. The gateway folds escapes but never
        # decodes them, so this spelling is a second literal prefix, not an alias of the first
        # (gateway/src/main.rs::fold_for_matching), and the row has to exist for the fixture to.
    },
    {
        "family": "unknown_call",
        "path": "/awcuser/cgi-bin/vcs_call",
        "call_callid": UNKNOWN_CALL_ID,
        "calltype": True,
        "signin": "suppress_signin=1",
        "legids": ("$(sleep 1)",),
        # A guess at the wrong conference: the vuln arm answers 4015 *before* building a command,
        # so nothing delays and nothing runs. This row is the proof that the AC:H precondition is
        # real - the exploit has to know a live call id - not a stage set.
    },
    {
        "family": "authenticated",
        "path": "/awcuser/cgi-bin/vcs_call",
        "call_callid": KNOWN_CALL_ID,
        "calltype": True,
        "signin": "suppress_signin=0",
        "required_headers": {"Cookie": SESSION_COOKIE},
        "legids": ("$(sleep 1)", "$(echo 4472)", "1", "27"),
        # The request an honest, signed-in client sends (the shape CVE-2026-146859 needs a session
        # for). Both arms serve it, so this is the only family where the patched arm builds a
        # command at all - which is where the `legid_escaping` switch becomes a byte: the vuln
        # arm's tpclient is handed the expanded `4472`, the patched arm's is handed the literal
        # `'$(echo 4472)'`. Without this family the patched arm's quoting switch would be
        # decorative, and the fix would be proved by a refusal instead of by the quoting.
        # `$(echo 4472)` is used here rather than `$(id)` (the lab/dlink-151073 choice) because an
        # `id` expansion is the *image's* identity and varies between base-image builds - see
        # PAYLOAD_LEGIDS.
    },
    {
        "family": "unauthenticated",
        "path": "/awcuser/cgi-bin/vcs_call",
        "call_callid": KNOWN_CALL_ID,
        "calltype": True,
        "signin": "",
        "legids": ("$(sleep 1)", "%60id%60", "1", "27"),
        # No bypass and no cookie: both arms answer `code="1500"` and no command runs, so this is
        # the byte-identical pair the A/B uses as its benign control on the vulnerable route.
    },
    {
        "family": "unauthenticated",
        "path": "/awcuser/cgi-bin/vcs_call",
        "call_callid": KNOWN_CALL_ID,
        "calltype": False,
        "signin": "",
        "legids": ("$(sleep 1)",),
        # The shorter parameter order, so the second declared prefix - the one without `calltype` -
        # has a served route behind it and not only a fixture in front of it.
    },
)

STATIC_ROUTES = (
    {"page": "root_redirect", "path": "/", "query": ""},
    {"page": "awv_landing", "path": "/awv/", "query": ""},
    {"page": "awv_landing", "path": "/awv/index.html", "query": ""},
    {"page": "not_found", "path": "/awcuser/", "query": ""},
    {"page": "not_found", "path": "/awcuser/cgi-bin/", "query": ""},
)

# Paths a MiCollab deployment serves that this vhost does not. Without them a `negative` fixture
# would only ever be "some other app's URL", which cannot fail for a reason worth reading.
NOT_SERVED = ("/index.html", "/favicon.ico", "/mca/Conferences", "/wp-login.php",
              "/awcuser/cgi-bin/awv_upload")

CATCH_ALL_PAGE = "not_found"

# What each arm answers to each family, as `(page, does the CGI reach the shell)`. This table *is*
# the two arms' behaviour in one place, so the arm specs, the runbook and the store entry cannot
# disagree about which half of the fix produced which byte - the failure mode a reviewer caught on
# CVE-2026-146879, where a different page answered and the manifest had to argue it was the fix.
RULES = {
    "bypass": {"vuln": ("hold_ok", True), "patched": ("signin_invalid", False)},
    "unknown_call": {"vuln": ("call_id_invalid", False), "patched": ("signin_invalid", False)},
    "authenticated": {"vuln": ("hold_ok", True), "patched": ("hold_ok", True)},
    "unauthenticated": {"vuln": ("signin_invalid", False), "patched": ("signin_invalid", False)},
    "static": {"vuln": (None, False), "patched": (None, False)},  # page comes from the route
}


def page_name(table: dict, row: dict) -> str:
    """Which of `PAGES` this arm's answer to this row is."""
    if row["family"] == "static":
        return row["page"]
    return RULES[row["family"]][table["arm"]][0]


def runs_command(table: dict, row: dict) -> bool:
    """Whether the CGI runs a shell command for this row on this arm."""
    if row["family"] == "static":
        return False
    return RULES[row["family"]][table["arm"]][1]


def query_of(shape: dict, legid: str) -> str:
    """The query string of one request, in the parameter order the reference PoC sends.

    `action`, `calltype`, `call_callid`, `legid`, `suppress_signin` - the five names
    ref/poc.py's `build_url()` puts on the wire, in that order, and no others, so no parameter
    invented here can end up in a fixture without also being a row the victim serves.
    """
    parts = ["action=hold"]
    if shape["calltype"]:
        parts.append("calltype=conference")
    parts.append("call_callid=%s" % shape["call_callid"])
    parts.append("legid=%s" % legid)
    if shape["signin"]:
        parts.append(shape["signin"])
    return "&".join(parts)


def all_rows() -> list:
    """Every row the vhost serves: each shape instantiated with its legids, plus static pages.

    The row *set* is identical on the two arms on purpose. Two arms that serve different route
    sets make an A/B measure a page difference; keeping one list means the only thing that moves
    between the two answers is the answer.
    """
    rows = []
    for shape in REQUEST_SHAPES:
        for legid in shape["legids"]:
            query = query_of(shape, legid)
            row = {
                "family": shape["family"],
                "method": "GET",
                "path": shape["path"],
                "query": query,
                "legid": legid,
                "call_callid": shape["call_callid"],
                "request": "GET %s?%s" % (shape["path"], query),
            }
            if shape.get("required_headers"):
                row["required_headers"] = dict(shape["required_headers"])
            rows.append(row)
    for static in STATIC_ROUTES:
        request = "GET %s%s" % (static["path"], "?%s" % static["query"] if static["query"] else "")
        row = {"family": "static", "method": "GET", "path": static["path"],
               "query": static["query"], "page": static["page"], "request": request}
        rows.append(row)
    return rows


def headers_for(table: dict, page: str, body: str) -> dict:
    """The response headers this arm sends with one page, including the byte length it promises."""
    spec = PAGES[page]
    headers = {
        "Content-Type": spec["content_type"],
        "Content-Length": str(len(body.encode("utf-8"))),
        "Connection": "close",
        "Server": table["server"],
    }
    if "location" in spec:
        headers["Location"] = spec["location"]
    return headers


def delay_for(table: dict, command: str | None) -> float:
    """Seconds the response is delayed by the command the CGI runs.

    Response time is the exploit's only observable - the CGI returns no command output - so the
    delay is declared from the command instead of measured at generation time: an unquoted
    `$(sleep N)` delays by N, the patched arm's quoted `'$(sleep N)'` executes nothing and delays
    nothing. `--execute` runs the command through a real shell, so a number that does not match
    the command fails the container build rather than surviving in a table.
    """
    if not command or table["legid_escaping"]:
        return 0.0
    match = SLEEP_COMMAND.search(command)
    return float(match.group(1)) if match else 0.0


def answer_for(table: dict, row: dict) -> dict:
    """This arm's answer to one row: page, status, body, digest, command, output, delay.

    The command is re-derived with the app's own `command_for()` instead of being written here, so
    a row cannot record a command line the code would not build (the invariant lab/dlink-151073
    keeps for its ncc2 dispatcher) and `--self-test` can compare the two.
    """
    spec = {
        "command_template": COMMAND_TEMPLATE,
        "arms": {"legid_escaping": table["legid_escaping"]},
        "identity": table["identity"],
    }
    page = page_name(table, row)
    runs = runs_command(table, row)
    command = None
    if runs:
        # The parameters come from the app's own `params_of()` - the row's query canonicalised the
        # way the CGI reads `$_GET` - and not from the row's `legid` field, which holds the on-wire
        # spelling. A row declared `legid=%24%28sleep%201%29` therefore records the command the
        # server will really run (`... $(sleep 1)`), which is the request the reference PoC sends,
        # and `--self-test` cannot fail with a row whose command was rendered from a different
        # spelling than the one the app decodes.
        command = vcsserver.command_for(spec, vcsserver.params_of(spec, row))
    body = PAGES[page]["body"]
    return {
        "page": page,
        "status": PAGES[page]["status"],
        "answer_text": body,
        "body_sha256": vcsserver.sha256_text(body),
        "response_headers": headers_for(table, page, body),
        "runs_command": runs,
        "command": command,
        "command_output": vcsserver.model_stdout(spec, command) if command else None,
        "delay_seconds": delay_for(table, command) if runs else 0.0,
    }


# ---------------------------------------------------------------------- the two arm specs
REFERENCE_REQUEST = (
    f"GET /awcuser/cgi-bin/vcs_call?action=hold&calltype=conference"
    f"&call_callid={KNOWN_CALL_ID}&legid=%24%28sleep%201%29&suppress_signin=1"
)
"""The request `ref/poc.py` sends, as one string with three readers.

`provision.sh` prints it, `poc.py` probes it, the store entry's verify text quotes the answer to it -
so all three quote one request rather than three similar ones (the failure lab/iis-145705 recorded:
an entry, a probe list and a log that each remember the request slightly differently).
"""


def arm_table(arm: str) -> dict:
    """The arm's row from `ARM_TABLE`, with its own name in it (`answer_for` reads `table["arm"]`).

    One place builds the arm context for both `arm_spec()` and `routes_document()`, so the spec the
    server runs and the routes index the harness reads are built from the same dict.
    """
    table = dict(ARM_TABLE[arm])
    table["arm"] = arm
    return table


def arm_spec(arm: str) -> dict:
    """The spec `app/vcsserver.py --arm <arm>` runs from, generated from the tables above.

    The spec is data, not code: `build-vhost.py` writes it, the app reads it, `--self-test`
    recomputes every row from it and `--execute` runs every command in it. `build-vhost.py`
    refuses to write a spec the app disagrees with, which is what stops a victim whose table was
    edited without the code (the friction-159 lineage on lab/micollab-146879).
    """
    table = arm_table(arm)
    rows = []
    for row in all_rows():
        filled = dict(row)
        filled.update(answer_for(table, row))
        rows.append(filled)
    catch_all = {"request": "* *", "family": "static", "page": CATCH_ALL_PAGE,
                 "status": PAGES[CATCH_ALL_PAGE]["status"],
                 "answer_text": PAGES[CATCH_ALL_PAGE]["body"],
                 "body_sha256": vcsserver.sha256_text(PAGES[CATCH_ALL_PAGE]["body"]),
                 "response_headers": headers_for(table, CATCH_ALL_PAGE,
                                                 PAGES[CATCH_ALL_PAGE]["body"])}
    return {
        "schema": 1,
        "arm": arm,
        "cve": CVE,
        "product": table["product"],
        "component": COMPONENT,
        "version": table["version"],
        "version_note": table["version_note"],
        "image": table["image"],
        "container": table["container"],
        "host": table["host"],
        "ip": table["ip"],
        "port": table["port"],
        "base_image": table["base_image"],
        "server": table["server"],
        "generated_by": GENERATED_BY,
        "app": "lab/micollab-146888/app/vcsserver.py",
        "app_sha256": app_sha256(),
        "build_note": table["build_note"],
        "command_template": COMMAND_TEMPLATE,
        "arms": {
            "unauthenticated_hold_allowed": table["unauthenticated_hold_allowed"],
            "legid_escaping": table["legid_escaping"],
        },
        "identity": table["identity"],
        "response_headers": headers_for(table, "not_found", ""),
        "rows": rows,
        "catch_all": catch_all,
    }


def app_sha256() -> str:
    """sha256 of `app/vcsserver.py`, so a spec records the code it was rendered from.

    The Containerfile re-runs `--self-test` and `--execute` at build time, so an image can only be
    built from the app this spec was generated against; the digest is recorded instead of a
    timestamp so two runs of the generator agree (lab/dlink-151073 and lab/micollab-146879 both
    lost an hour to a spec whose code had moved).
    """
    path = os.path.join(HERE, "app", "vcsserver.py")
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


# --------------------------------------------------------------------- the variants
def vcs_paths() -> list:
    """The path spellings the CVE's request is served from, deduplicated, in table order.

    Several request shapes share one path, and `injection_regex()` joins them with `|`, so without
    the dedupe the regex would carry the same alternative four times - which still matches, but is
    the kind of noise that makes a reviewer diff the entry against the table by hand.
    """
    seen, paths = set(), []
    for shape in REQUEST_SHAPES:
        if shape["path"] not in seen:
            seen.add(shape["path"])
            paths.append(shape["path"])
    return paths


def injection_regex() -> str:
    """The anchored regex for the injection variant, built from the rows it claims.

    The path alternatives are the two path spellings the victim serves; the parameter names and
    their order are the ones ref/poc.py's `build_url()` sends; the `legid` alternation is the
    payload set in `PAYLOAD_LEGIDS`. So the regex describes *the request the CVE names* instead of
    listing every request verbatim, which is the shape lab/dlink-151073's
    `mydlink_asp_login_api_page` uses for the same problem (a query-parameter injection whose
    value space is open).
    """
    paths = "|".join(vcsserver.regex_alternative(path) for path in vcs_paths())
    payloads = "|".join(sorted(vcsserver.regex_alternative(legid) for legid in PAYLOAD_LEGIDS))
    return (
        f"^(?:{paths})\\?action=hold&(?:calltype=conference&)?"
        f"call_callid=(?:{KNOWN_CALL_ID}|{UNKNOWN_CALL_ID})&legid=(?:{payloads})"
        r"(?:&(?:suppress_signin=[01]|callerid=[A-Za-z0-9]+))?$"
    )


def served_uris() -> list:
    """Every URI this vhost answers, from the same rows the two arm specs are built from."""
    return sorted({row_uri(row) for row in all_rows()})


def row_uri(row: dict) -> str:
    """The request target of a row: the path and query the client puts on the wire."""
    return "%s?%s" % (row["path"], row["query"]) if row.get("query") else row["path"]


def declares(variant: dict, row: dict) -> bool:
    """Whether a variant's rule claims this row - by fixture, or by a prefix that covers it.

    This is the question `poc.py` answers when it writes `probes/measured.json` (which probe belongs
    to which variant) and the question `bin/render-gateway-detection.py` answers when it projects
    the entry, so both read it from here instead of each keeping its own copy - the class
    lab/iis-145705 recorded when a lane's harness and its store entry were two lists that drifted.
    """
    uri = row_uri(row)
    if uri in variant["positive"]:
        return True
    return any(fold(uri).startswith(fold(prefix)) for prefix in variant["prefixes"])


def routes_document() -> dict:
    """`app/routes.json`: every request the vhost serves, what each arm answers, who claims it.

    One list with four consumers - the store's fixtures, the two arm specs, `poc.py`'s probe set and
    `gw-ab.py`'s row set - which is the rule lab/iis-145705 and lab/dotnet-142748 record after a
    store and a vhost disagreed: a file that is *copied* cannot fail when the two drift, so this one
    is written by `build-vhost.py` from the tables the store entry is rendered from.
    """
    answers = {arm: {row["request"]: row for row in arm_spec(arm)["rows"]} for arm in ARMS}
    routes = []
    for row in all_rows():
        routes.append({
            "request": row["request"],
            "method": row["method"],
            "path": row["path"],
            "query": row.get("query", ""),
            "family": row["family"],
            "declared_by": [variant["name"] for variant in VARIANTS if declares(variant, row)],
            "arms": {
                arm: {
                    "response_status": answers[arm][row["request"]]["status"],
                    "response_body_sha256": answers[arm][row["request"]]["body_sha256"],
                    "command": answers[arm][row["request"]]["command"],
                    "delay_seconds": answers[arm][row["request"]]["delay_seconds"],
                }
                for arm in ARMS
            },
        })
    return {
        "schema": 1,
        "cve": CVE,
        "generated_by": GENERATED_BY,
        "app": "lab/micollab-146888/app/vcsserver.py",
        "app_sha256": app_sha256(),
        "routes": routes,
    }


def arms_tsv() -> str:
    """`arms.tsv`: one row per arm, the table `provision.sh` reads to know what to build and run.

    The lane's ports, tags and container names exist once, in `ARM_TABLE`; this render is what the
    shell script parses and `build-vhost.py --check` fails when the committed file has moved. The
    reason is friction-159 (a lane whose manifest and its running container disagreed about a port)
    and the reason lab/pingam-133146 and lab/php-151113 ship the same file - except here the tsv is
    generated *from* the generator instead of being its input, so the store entry, the ledger and the
    `podman run` line cannot be edited into disagreement by editing one of them.
    """
    columns = ("role", "product", "version", "image", "container", "port", "host", "ip",
               "base_image", "server", "version_note")
    lines = ["\t".join(columns)]
    for arm in ARMS:
        table = arm_table(arm)
        lines.append("\t".join(str(table[column]).replace("\t", " ") for column in columns))
    return "\n".join(lines) + "\n"


def surface_regex() -> str:
    """The route-surface regex: every path this vhost serves, query-agnostic."""
    paths = sorted(({row["path"] for row in all_rows()} | {"/"}), key=lambda p: (-len(p), p))
    return "^(?:%s)(?:\\?.*)?$" % "|".join(vcsserver.regex_alternative(p) for p in paths)


def fixtures(regex: str, uris: list, extra_negative=()) -> tuple:
    """(positive, negative) - which of `uris` `regex` accepts, and which it refuses.

    Deriving the fixtures from the regex instead of typing them is what makes
    `bin/render-gateway-detection.py`'s rule ("every declared prefix must prefix one of the
    variant's own fixtures, every positive must match its own uri_regex") true by construction
    rather than by luck, and it is how the CVE-2026-151073 and CVE-2026-146879 lanes avoid the
    class of bug where a fixture and a regex disagree and only the export catches it.

    A URI carrying a raw space is left out of both lists instead of filed as a positive.
    `tests/unit/test_signatures.py` accepts a fixture as a bare URI only when it has no space
    (otherwise it tries to parse it as a log line, whose URI field also ends at the first
    space), so `legid=$(sleep 1)` has no fixture form at all and is provable only in its
    encoded spelling `legid=%24%28sleep%201%29` - which is why lab/dlink-151073 ships
    `x%60uname%20-a%60` beside `x$(id)` and never a literal `$(uname -a)`. The row is still
    served and still probed (app/routes.json, probes/measured.json); it simply cannot be a
    fixture, and saying so here costs less than rediscovering it as eight gate failures.
    """
    positive, negative = [], []
    for uri in list(uris) + list(extra_negative):
        if re.fullmatch(regex, uri):
            if " " not in uri:
                positive.append(uri)
        else:
            negative.append(uri)
    return positive, negative


INJECTION_PREFIXES = (
    "/awcuser/cgi-bin/vcs_call?",
    "/awcuser/cgi-bin/vcs_call?action=hold&calltype=conference&call_callid=",
    "/awcuser/cgi-bin/vcs%5fcall?",
    "/awcuser/cgi-bin/vcs%5fcall?action=hold&calltype=conference&call_callid=",
)
SURFACE_PREFIXES = (
    "/awv/",
    "/awv/index.html",
    "/awcuser/",
    "/awcuser/cgi-bin/",
    "/awcuser/cgi-bin/vcs_call?",
    "/awcuser/cgi-bin/vcs%5fcall?",
)


def _variant_skeleton() -> list:
    """The two variants as data: tiers, matches, prefixes, fixtures, profiles and notes."""
    injection = injection_regex()
    ipositive, inegative = fixtures(injection, served_uris(), NOT_SERVED)
    surface = surface_regex()
    spositive, snegative = fixtures(surface, served_uris(), NOT_SERVED)
    return [
        {
            "name": "awv_vcs_call_legid",
            "tier": [1, 2],
            "method": ["GET", "POST"],
            "uri_regex": injection,
            "prefixes": list(INJECTION_PREFIXES),
            "profile": "slow_404_app_shaped",
            "positive": ipositive,
            "negative": inegative,
            "note": (
                "The request the CVE is exploited with, in its query-string form. The reference "
                "exploit (lab/micollab-146888/ref/poc.py) sends exactly one request - "
                "`GET /awcuser/cgi-bin/vcs_call?action=hold&calltype=conference&call_callid="
                "<known call>&legid=$(sleep 1)&suppress_signin=1` - so the declared prefixes end "
                "at the injection point rather than at the path, the way lab/dlink-151073's "
                "mydlink_asp_login_api_page and lab/f5-145717's vdi_directive_query do for their "
                "query-parameter injections.\n"
                "Over-match, stated rather than left to be discovered: the shortest declared "
                "prefix is `/awcuser/cgi-bin/vcs_call?`, so every query on that endpoint is "
                "claimed, including the honest `legid=1`, `legid=27` and empty-legid requests in "
                "the negatives below that the anchored regex rejects and a literal prefix cannot. "
                "The longer prefix stops at `call_callid=` because the conference identifier is "
                "per-deployment data - unlike dlink's constant `api_name=login`, no literal can "
                "name a live call without naming one conference - so a request naming a call this "
                "deployment does not have is deceived on the vuln arm and refused `4015` by the "
                "appliance.\n"
                "Under-match, in the same voice: a literal comparison fixes the parameter order, "
                "so `GET /awcuser/cgi-bin/vcs_call?legid=1&call_callid=4417&action=hold` - a "
                "request the CGI answers the same way - matches neither the prefix nor the regex, "
                "and because the gateway's folding lower-cases the path and the hex digits of "
                "percent-escapes, `/AWCUSER/cgi-bin/vcs_call?...` is deceived even though the "
                "appliance itself answers that path 404 (friction recorded on CVE-2026-142748, "
                "where 77 of 98 declared prefixes were upper-case and unreachable).\n"
                "The `suppress_signin=1` half of the CVE cannot be enforced by the short prefix: "
                "the bypass parameter comes *after* `legid=` in the reference request, so the "
                "regex requires it where a prefix ending at `legid=` cannot reach it. A request to "
                "this endpoint that is neither the bypass shape nor a known call is still claimed "
                "at tier 1, which is the intended cost of one rule covering one endpoint."
            ),
        },
        {
            "name": "awv_vhost_route_surface",
            "tier": [2],
            "method": ["GET"],
            "uri_regex": surface,
            "prefixes": list(SURFACE_PREFIXES),
            "profile": "generic_slow",
            "positive": spositive,
            "negative": snegative,
            "note": (
                "Every route this vhost serves, tier 2 (log-replay) only, so an honest page is "
                "recorded but never answered from the cache. Same reasoning as lab/dlink-151073's "
                "mydlink_route_surface and lab/micollab-146879's awv_conference_pages: claiming "
                "these inline would tariff the whole product whenever this signature is on, but "
                "listing them is what keeps the lane's route table and the store entry one list "
                "instead of two files that drift, and it is the traffic the A/B replays to show "
                "honest requests still being proxied while the injection route is being deceived."
            ),
        },
    ]


VARIANTS = _variant_skeleton()


# ------------------------------------------------------------------------ the render
def _quote(value: str) -> str:
    """Quote a fixture the way the store quotes fixtures (double quotes if it has a quote)."""
    return '"%s"' % value if "'" in value else "'%s'" % value


def fold(value: str) -> str:
    """ASCII-lowercase, the way the gateway folds before it compares.

    `gateway/src/main.rs::fold_for_matching` lower-cases the path and the hex digits of every
    percent-escape before the prefix comparison, so a comparison that does not fold agrees with
    the store in the worktree and disagrees with what the engine can actually match (the
    CVE-2026-142748 finding, restated in the CVE-2026-151073 lane's render).
    """
    return value.lower()


def _folded(key: str, text: str, indent: int = 4) -> list:
    """`key: >-` plus the text wrapped at the store's width, as the other lanes' renders do."""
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


def _wrap(text: str, width: int) -> list:
    """Wrap one paragraph to `width` columns without breaking a long token artificially."""
    lines, current = [], ""
    for word in text.split():
        candidate = word if not current else "%s %s" % (current, word)
        if len(candidate) > width:
            lines.append(current)
            current = word
        else:
            current = candidate
    if current:
        lines.append(current)
    return lines or [""]


def _oneline(text: str) -> str:
    """A paragraph as comment lines, wrapped at the store's width, without losing a word."""
    return "\n      # ".join(_wrap(text, 108))


def _comments(text: str, indent: int = 6, width: int = 104) -> list:
    """Prose as comment lines at `indent`, one run of `#` lines per paragraph.

    The variant notes carry their own paragraph breaks (what the rule matches, then the
    over-match, then the under-match), and collapsing them into one block of text is how a note
    becomes unreadable in the store - lab/dlink-151073 keeps them as separate runs.
    """
    out, pad = [], " " * indent
    for index, paragraph in enumerate(text.split("\n")):
        if index:
            out.append(pad + "#")
        if paragraph.strip():
            out.extend("%s# %s" % (pad, line) for line in _wrap(paragraph, width))
    return out


def measured():
    """`probes/measured.json` as a dict, or None when the lane has not measured yet."""
    path = os.path.join(PROBES, "measured.json")
    return None if not os.path.isfile(path) else json.load(open(path, encoding="utf-8"))


def gateway_ab():
    """`probes/gateway-ab.json` as a dict, or None when the A/B has not run yet."""
    path = os.path.join(PROBES, "gateway-ab.json")
    return None if not os.path.isfile(path) else json.load(open(path, encoding="utf-8"))


def latest_run():
    """The newest recorded `data/lab/poc-runs/CVE-2026-146888-*` directory, or None."""
    if not os.path.isdir(RUNS):
        return None
    runs = sorted(name for name in os.listdir(RUNS) if name.startswith("%s-" % CVE))
    return os.path.join("data/lab/poc-runs", runs[-1]) if runs else None


def arm_label(arm: str) -> str:
    """How the entry names one arm: the image it was built from, not the host it runs on.

    bin/export-public.py rewrites estate addresses (`10.20.0.226` to `10.20.0.226`) and a
    rewrite inside a folded scalar re-wraps the block, so an entry that quotes the host matches
    its generator at the source and drifts in the exported tree (friction-161). The image
    reference survives the export byte for byte; the host lives in the arm spec and
    `deployment.json`, where nothing re-renders it.
    """
    path = os.path.join(HERE, "app", "arms", "%s.json" % arm)
    image = ARM_TABLE[arm]["image"]
    if os.path.isfile(path):
        try:
            image = json.load(open(path, encoding="utf-8")).get("image") or image
        except ValueError:
            pass
    return "%s(%s)" % (arm, image)


def measure_text(variant_name: str) -> str:
    """The `verify:` body for one variant: what the lane measured, or the declared fallback."""
    probed, ab, run = measured(), gateway_ab(), latest_run()
    if probed is None or ab is None or run is None:
        return ("DECLARED (awaiting measurement): the fixtures this variant declares are the "
                "requests generated from lab/micollab-146888/app/routes.json; the measured "
                "answer for every row is recorded in lab/micollab-146888/probes/measured.json "
                "and the gateway comparison in lab/micollab-146888/probes/gateway-ab.json once "
                "the lane has run both, and this entry refuses a measured word before then.")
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
    timing = ""
    if probed.get("timing"):
        timing = " Timing (the reference PoC's own observable): %s." % probed["timing"]
    return ("MEASURED %s in %s (lab/micollab-146888/poc.py both + lab/micollab-146888/gw-ab.py "
            "--direct). Per-arm answers: %s. Gateway verdicts: %s.%s Full probe log: "
            "lab/micollab-146888/probes/measured.json; A/B record: "
            "lab/micollab-146888/probes/gateway-ab.json."
            % (probed.get("started", "unknown"), run, arms_line, ab_line, timing))


def entry_text() -> str:
    """The whole store block for this CVE: the banner comment plus the entry body."""
    banner = [
        "# =====================================================================",
        "# CVE-2026-146888 - Mitel MiCollab AWV runs the legid it was given, unquoted.",
        "#",
        "# CWE-78 (OS command injection) in the Audio, Web and Video Conferencing component of",
        "# MiCollab. MISA-2026-0015 covers a family of AWV findings and this is the one the fleet",
        "# queue accepted on 2026-12-19 as reachable without a session: NVD publishes",
        "# `through 10.3 (10.3.0.18)`, fix in `10.3 HF1 (10.3.0.105)`, CVSS 9.0",
        "# AV:N/AC:H/PR:N/UI:N, CISA KEV. The queue's reason for accepting it over the sibling",
        "# findings (CVE-2026-146857 and CVE-2026-146859 need an authenticated administrator,",
        "# CVE-2026-155112 needs a session) is that this one only needs to know a conference id,",
        "# so the request is a shape a signature can name rather than a session state.",
        "#",
        "# The CVSS string below is derived, not quoted: the queue row and NVD (status Deferred)",
        "# give AV/AC/PR/UI and the score 9.0 but no vector string, and the vector that scores 9.0",
        "# with those metrics is AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H.",
        "#",
        "# What the advisory does not publish, and what this lane therefore declares:",
        "# no request sample and no route (the advisory text and the aggregate mirrors repeat the",
        "# same one-sentence description), and the queue's own reference_code list was empty. The",
        "# public exploit at https://github.com/dinosn/CVE-2026-146888 is vendored at",
        "# lab/micollab-146888/ref/poc.py, and it is the source of every request shape here:",
        "#   route       `/awcuser/cgi-bin/vcs_call`, plus the percent-encoded spelling",
        "#               `/awcuser/cgi-bin/vcs%5fcall` that scanners and proxies produce and that",
        "#               the gateway matches as its own prefix because its folding keeps escapes.",
        "#   parameters  `action=hold`, `calltype=conference`, `call_callid`, `legid`,",
        "#               `suppress_signin=1` in that order, and no others, because the exploit's",
        "#               build_url() is the only sample the lane has.",
        "#   the fix     expressed as two switches in the patched arm spec: the unauthenticated",
        "#               hold is refused with `code=\"1500\" Signin cookies invalid` (which is the",
        "#               reference PoC's own NOT-VULNERABLE signal) and the parameters that do",
        "#               reach the command are single-quoted (so `'$(id)'` is passed as a leg id",
        "#               instead of being executed). Both come from the PoC's verdict table rather",
        "#               than from a patch diff, which Mitel does not publish.",
        "#",
        "# Versions, measured (lab/micollab-146888/provision.sh): the pair is",
        "# `localhost/ff-micollab-146888:10.3.0.18-vuln` and `:10.3.0.105-patched`, built from one",
        "# Containerfile with `ARG ARM` because Mitel ships no container image (the product is an",
        "# appliance/VM install; neither lab/manifest.json nor config/estate.yaml named a MiCollab",
        "# host before this lane, the same override recorded for CVE-2026-146879). The container",
        "# installs a stub `/usr/awc/tns/tpclient` so the command the CGI builds is executed for",
        "# real and its output recorded, which is what makes the delay the PoC measures a measured",
        "# effect rather than a number in a table.",
        "#",
        "# Rendered by lab/micollab-146888/gen_store_entry.py from the table the victim and the",
        "# harness read; `--check-sync` fails when the store and the render disagree (friction-159).",
        "# =====================================================================",
    ]
    lines = list(banner)
    lines.append("  - id: %s" % CVE)
    lines.append("    cve: %s" % CVE)
    lines.extend(_folded("title", TITLE))
    lines.extend(_folded("source", SOURCE))
    lines.append("    class: exploit")
    lines.append("    # vuln_layer app: the injection runs in AWV's own CGI, behind whatever front")
    lines.append("    # end serves the site, so matching the request cannot un-run the bug - it can")
    lines.append("    # only refuse the request that would be exploited. The fix is the vendor's")
    lines.append("    # (10.3 HF1 / 10.3.0.105); this entry is the detection half, the same shape")
    lines.append("    # lab/dlink-151073 takes for a firmware program that is the vulnerability.")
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
        lines.extend(_comments(variant["note"], 6))
        lines.append("      - name: %s" % variant["name"])
        lines.append("        tier: [%s]" % ", ".join(str(tier) for tier in variant["tier"]))
        lines.append("        match:")
        lines.append("          method: [%s]" % ", ".join(variant["method"]))
        lines.append("          uri_regex: %s" % _quote(variant["uri_regex"]))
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
        lines.append("          negative:")
        for fixture in variant["negative"]:
            lines.append("            - %s" % _quote(fixture))
        if variant.get("log_positive"):
            lines.append("          log_positive:")
            for fixture in variant["log_positive"]:
                lines.append("            - %s" % _quote(fixture))
        lines.append("          positive:")
        for fixture in variant["positive"]:
            lines.append("            - %s" % _quote(fixture))
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def entry_dict() -> dict:
    """The entry as data, parsed out of this module's own render."""
    body = entry_text()
    document = "signatures:\n" + body[body.index("  - id: %s" % CVE):]
    return yaml.safe_load(document)["signatures"][0]


def store_sha256(path=None) -> str:
    """sha256 of the store file's bytes (friction-105: bytes, never a decoded read)."""
    with open(path or DEFAULT_STORE, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def entry_block(store_text: str, cve: str = CVE) -> str:
    """The entry as it sits in the store: its banner plus its body, and nothing else."""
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


def write_store(store_text: str, entry: str, path=None) -> None:
    """Replace this CVE's block in the store, or append it when it is not there yet."""
    target = path or DEFAULT_STORE
    existing = entry_block(store_text)
    updated = (store_text.replace(existing, entry.rstrip() + "\n", 1) if existing
               else store_text.rstrip("\n") + "\n\n" + entry.rstrip() + "\n")
    with open(target, "w", encoding="utf-8") as handle:
        handle.write(updated)


def rendered_entry_sha256() -> str:
    """sha256 of the rendered entry text, distinct from store_sha256() of the whole file."""
    return hashlib.sha256(entry_text().encode("utf-8")).hexdigest()


def _check_entry_dict(parsed: dict) -> list:
    """Field-level cross-check of the parsed entry against the tables (the half --check-sync runs)."""
    problems = []
    if parsed.get("cve") != CVE or parsed.get("id") != CVE:
        problems.append("entry id/cve is not %s" % CVE)
    if [v.get("name") for v in parsed.get("variants", [])] != [v["name"] for v in VARIANTS]:
        problems.append("variants %s != %s"
                        % ([v.get("name") for v in parsed.get("variants", [])],
                           [v["name"] for v in VARIANTS]))
    for variant in parsed.get("variants", []):
        match = variant.get("match", {}) or {}
        tests = variant.get("tests", {}) or {}
        prefixes = variant.get("gateway_prefixes", []) or []
        if "uri_regex" in match:
            # The rule bin/render-gateway-detection.py enforces, restated so the lane fails here
            # first: a declared prefix must be a non-empty literal with no anchor, must not be the
            # `/` wildcard, and must be a prefix of at least one fixture the variant declares. The
            # comparison is ASCII-folded because that is what the gateway does to both sides
            # (gateway/src/main.rs::fold_for_matching); an upper-case prefix names a request the
            # engine can never produce, which is what cost lab/dotnet-142748 its A/B.
            for prefix in prefixes:
                if prefix in ("", "/"):
                    problems.append("%s: prefix %r is a wildcard" % (variant["name"], prefix))
                elif "^" in prefix or "$" in prefix:
                    problems.append("%s: prefix %r is anchored" % (variant["name"], prefix))
                elif not any(fold(f).startswith(fold(prefix))
                             for f in tests.get("positive", []) + tests.get("log_positive", [])):
                    problems.append("%s: prefix %r prefixes no fixture of its own"
                                    % (variant["name"], prefix))
        else:
            for fixture in tests.get("positive", []):
                if not any(fixture.startswith(prefix) for prefix in prefixes):
                    problems.append("%s: fixture %r matches no declared gateway_prefix"
                                    % (variant["name"], fixture))
        for fixture in tests.get("positive", []):
            if not re.fullmatch(match["uri_regex"], fixture):
                problems.append("%s: positive fixture %r does not match its own uri_regex"
                                % (variant["name"], fixture))
        for fixture in tests.get("negative", []):
            if re.fullmatch(match["uri_regex"], fixture):
                problems.append("%s: negative fixture %r matches its own uri_regex"
                                % (variant["name"], fixture))
    return problems


def _file_sha256(path: str) -> str:
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def built_images() -> dict:
    """{image tag: image id} as the last build recorded in `provision.log`."""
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
        for following in lines[index + 1:index + 6]:
            candidate = following.strip()
            if re.fullmatch(r"[0-9a-f]{64}", candidate):
                found[tag] = candidate
                break
    return found


def build_manifest(status, sessions, verification, deployment, proof, corrections=None) -> dict:
    """The ledger manifest, assembled from the tables plus the files the gates require."""
    images = built_images()
    victims = []
    for arm in ARMS:
        table = ARM_TABLE[arm]
        spec_path = os.path.join(HERE, "app", "arms", "%s.json" % arm)
        spec = json.load(open(spec_path, encoding="utf-8")) if os.path.isfile(spec_path) else {}
        victims.append({
            "role": arm,
            "host": table["host"],
            "ip": table["ip"],
            "port": table["port"],
            "container": table["container"],
            "image": table["image"],
            "version": table["version"],
            "version_note": table["version_note"],
            "build": table["build_note"],
            "source_sha256": _file_sha256(spec_path) if os.path.isfile(spec_path) else "",
            "image_id": images.get(table["image"], spec.get("image_id", "")),
            "image_digest": images.get(table["image"], spec.get("image_digest", "")),
            "routes": len(spec.get("rows", [])),
        })
    return {
        "schema": 1,
        "id": CVE,
        "title": TITLE,
        "status": status,
        "layer": "app",
        "added": ADDED.isoformat(),
        "review_by": REVIEW_BY,
        "affected": AFFECTED,
        "affected_range": AFFECTED,
        "cvss": CVSS,
        "cwes": CWES,
        "kev": KEV,
        "provenance": ("Work-queue item /var/lib/fleet-filter/workqueue/%s.json (accepted by "
                       "candidate review 2026-12-19 from MISA-2026-0015). Mitel publishes no "
                       "container image and no request sample; the public PoC is vendored at "
                       "lab/micollab-146888/ref/poc.py and the synthetic victim pair is built "
                       "by lab/micollab-146888/provision.sh." % CVE),
        "reference_code": [
            POC_REPO,
            "lab/micollab-146888/ref/poc.py",
            ADVISORY,
            NVD,
            "lab/micollab-146888/app/vcsserver.py",
            "lab/micollab-146888/app/arms/vuln.json",
            "lab/micollab-146888/app/arms/patched.json",
        ],
        "signatures": [CVE] + ["%s:%s" % (CVE, variant["name"]) for variant in VARIANTS],
        "sessions": [{"path": path, "role": ("sessions" if "/sessions/" in path else "poc-runs"),
                      "shows": ""} for path in sessions],
        "deployment": deployment,
        "proof": proof,
        "verification": verification,
        "corrections": corrections or [],
        "victim": {
            "host": ARM_TABLE["vuln"]["host"],
            "container": ARM_TABLE["vuln"]["container"],
            "image": ARM_TABLE["vuln"]["image"],
            "port": ARM_TABLE["vuln"]["port"],
            "ip": ARM_TABLE["vuln"]["ip"],
            "version": ARM_TABLE["vuln"]["version"],
        },
        "victims": victims,
        "next": ("Confirm the /awcuser/cgi-bin/vcs_call parameter set against a real MiCollab "
                 "10.3.0.18 deployment when one is reachable: the lane declares the parameter "
                 "order from the vendored PoC's build_url(), so a route family the PoC does not "
                 "exercise (`action=status`, POST bodies) is outside what this entry claims."),
    }


# --------------------------------------------------------------------------- CLI
def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="render the %s store entry and manifest" % CVE)
    parser.add_argument("--check-sync", action="store_true",
                        help="the store's %s block must be exactly this render" % CVE)
    parser.add_argument("--check", action="store_true",
                        help="alias of --check-sync (the flag the older generators expose)")
    parser.add_argument("--check-path", default=None, metavar="STORE",
                        help="audit this store file instead of controller/signatures/signatures.yaml")
    parser.add_argument("--dump-entry", action="store_true")
    parser.add_argument("--print", dest="print_entry", action="store_true")
    parser.add_argument("--out", default=None, metavar="FILE", help="write the entry here")
    parser.add_argument("--write-store", action="store_true")
    parser.add_argument("--all-variants", action="store_true",
                        help="accept the flag the other lanes' generators share")
    parser.add_argument("--rendered-entry-sha256", action="store_true",
                        help="print the sha256 of the rendered entry (friction-105)")
    parser.add_argument("--write-manifest", action="store_true")
    parser.add_argument("--status", default="unverified",
                        choices=("unverified", "blocked", "neutralized", "unblockable",
                                 "uncovered", "pending"))
    parser.add_argument("--session", action="append", default=[],
                        help="path to a recorded session directory, repeatable")
    parser.add_argument("--verification-file", default="")
    parser.add_argument("--deployment-file", default="")
    parser.add_argument("--proof-file", default="")
    parser.add_argument("--corrections-file", default="",
                        help="JSON list of correction records to carry into the manifest")
    args = parser.parse_args(argv)

    entry = entry_text()
    check = args.check_sync or args.check

    if args.rendered_entry_sha256:
        print("%s  %s (rendered entry, not the store file)" % (rendered_entry_sha256(), CVE))
        return 0

    if check or args.dump_entry or args.print_entry or args.write_store or args.out:
        store_file = args.check_path or DEFAULT_STORE
        stored = entry_block(open(store_file, encoding="utf-8").read(), CVE)
        if check and not stored:
            print("SYNC: %s is not in %s yet (use --write-store)" % (CVE, store_file),
                  file=sys.stderr)
            return 1
        if check and stored != entry.rstrip() + "\n":
            print("SYNC: the store's %s block differs from this render (stale store or a lane "
                  "edit after the render; re-run --write-store)\n  store    sha256 %s\n"
                  "  rendered sha256 %s\n  store file sha256 %s"
                  % (CVE, hashlib.sha256(stored.encode("utf-8")).hexdigest()[:16],
                     hashlib.sha256(entry.rstrip().encode("utf-8")).hexdigest()[:16],
                     store_sha256(args.check_path or DEFAULT_STORE)[:16]), file=sys.stderr)
            return 1
        if check:
            problems = _check_entry_dict(entry_dict())
            if problems:
                for problem in problems:
                    print("SYNC: %s" % problem, file=sys.stderr)
                return 1
            print("SYNC: %s matches the render (entry sha256 %s, store sha256 %s)"
                  % (CVE, rendered_entry_sha256()[:16], store_sha256(store_file)[:16]))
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
    if not any((args.write_store, args.write_manifest, args.dump_entry, args.print_entry, check)):
        sys.stdout.write(entry)
    return 0


if __name__ == "__main__":
    sys.exit(main())
