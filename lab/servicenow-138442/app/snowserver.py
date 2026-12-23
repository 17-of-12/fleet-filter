#!/usr/bin/env python3
"""The CVE-2026-138442 victim: one emulated ServiceNow AI Platform instance, two arms.

ServiceNow ships nothing to run. The product is the SaaS instance itself - `config/estate.yaml`
names apache, php, wordpress and openssl, and ServiceNow appears in neither the estate nor
`lab/manifest.json` before this lane - so this lane follows the synthetic-victim pattern the other
unreachable products use (`lab/pingam-133146`, `lab/apim-139934`, `lab/xdb-127507`): one Python
program that answers the HTTP surface the advisory is about, with the one behaviour the CVE
describes written as a rule, and two arms built from one Containerfile so the difference between
them *is* the fix.

What the advisory says, and what this program therefore does
------------------------------------------------------------
NVD's record (sourceIdentifier psirt@servicenow.com, published 2026-12-17, CVSS:4.0 9.3,
CWE-470 *Use of Externally-Controlled Input to Select Classes or Code* - unsafe reflection)
carries ServiceNow's own words:

    "An unauthenticated user could bypass script sandbox restrictions and execute arbitrary code
    on the affected instance."  (KB3241765 / PRB2090664)

and its configurations enumerate 308 CPE matches over four release lines - australia (87),
yokohama (77), zurich (139) and brazil (5: `-`, `patch_1`, `patch_1_hotfix_1`, `patch_2`,
`patch_2_hotfix_1`). Every Brazil release NVD names is *affected*, so no fixed release is
published anywhere (the advisory says only that ServiceNow "deployed an update to hosted
instances"), which is what the two arm tags have to work around:

    arms/vuln.json     sandbox_scope_check false - the AI Platform's script endpoint resolves any
                       class the request body names and runs it, so an unauthenticated caller
                       executes code the script sandbox should have hidden. The response body is
                       what the class returned, which is the evidence that code ran.
    arms/patched.json  sandbox_scope_check true - the same program, the same route table: a
                       reflection target outside the caller's scope is refused with the platform's
                       error envelope and nothing executes, while an in-scope script still runs and
                       returns the same bytes it did on the vulnerable arm. That second half is why
                       the control arm proves a fix rather than an outage (lab/apps/php.md: the
                       control arm is required evidence, not an optional extra).

The route names are declared by this lane, not quoted from the advisory: see
`lab/servicenow-138442/README.md` for the derivation and `lab/apps/servicenow.md` for what the
next session has to confirm against a real instance. The convention is ServiceNow's published one
(`api/<scoped-app namespace>/<version>/<resource>`, the shape the Brazil API Reference documents
for every product API), the namespace is the AI Platform's `sn_ai_mc`, and the two resources are
the ones that take a class or a script in the request body - which is what an unsafe reflection
needs in order to be reachable at all.

Modes - the same contract `lab/pingam-133146/app/amserver.py` implements, so the lane tooling that
reads `app/arms/<arm>.json` works the same way here:

    --arm vuln --serve 8080               serve the arm and log every request
    --arm vuln --answer POST /path body   compute one answer
    --arm vuln --self-test                recompute every recorded row and diff it (build gate)
    --arm vuln --execute                  print the rows the CVE is about
"""

import argparse
import datetime
import hashlib
import json
import os
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CVE = "CVE-2026-138442"
PRODUCT = "ServiceNow AI Platform"
HERE = os.path.dirname(os.path.abspath(__file__))

# The front door's fingerprint. Identical on both arms on purpose: if the patched arm announced the
# fix in a header, the A/B would be measuring a banner change instead of a rule.
SERVER_HEADER = "servicenow/10.1"

# One entry per arm, with the columns `arms.tsv` carries. `arms.tsv` is what provision.sh,
# build-vhost.py and gen_store_entry.py all read - the fix for friction-159, a lane whose artefacts
# described victims that were not the ones running - so the values here are checked against the
# table at build time by build-vhost.py instead of being kept in two heads.
ARMS = {
    "vuln": {
        "role": "vuln",
        "product": PRODUCT,
        "version": "brazil-p2hf1",
        "image": "localhost/ff-servicenow-138442:brazil-p2hf1-vuln",
        "container": "ff-servicenow-138442-vuln",
        "port": "8182",
        "host": "ff-apache02",
        "ip": "10.20.0.226",
        "base_image": "docker.io/library/python:3.12-alpine",
        "server": "ServiceNow instance web front end (emulated), AI Platform plugin set",
        "version_note": ("the newest release NVD's cpeMatch list names as affected in the Brazil "
                         "line (servicenow:brazil:patch_2_hotfix_1); the record lists no "
                         "unaffected Brazil release, so this is the current affected tip"),
        "build": ("sudo -n podman build --build-arg ARM=vuln "
                  "-t localhost/ff-servicenow-138442:brazil-p2hf1-vuln "
                  "/tmp/ff-servicenow-138442-stage"),
        "release": "Brazil Patch 2 Hot Fix 1",
        "sandbox_scope_check": False,
    },
    "patched": {
        "role": "patched",
        "product": PRODUCT,
        "version": "brazil-p2hf2",
        "image": "localhost/ff-servicenow-138442:brazil-p2hf2-patched",
        "container": "ff-servicenow-138442-patched",
        "port": "8183",
        "host": "ff-apache02",
        "ip": "10.20.0.226",
        "base_image": "docker.io/library/python:3.12-alpine",
        "server": "ServiceNow instance web front end (emulated), AI Platform plugin set",
        "version_note": ("INFERRED version string - NVD's affected list ends at "
                         "servicenow:brazil:patch_2_hotfix_1 and the advisory names no fixed "
                         "release, only an update deployed to hosted instances, so the string "
                         "labels the fix (the hotfix after the last affected one) rather than "
                         "claiming a release the vendor published"),
        "build": ("sudo -n podman build --build-arg ARM=patched "
                  "-t localhost/ff-servicenow-138442:brazil-p2hf2-patched "
                  "/tmp/ff-servicenow-138442-stage"),
        "release": "Brazil Patch 2 Hot Fix 2",
        "sandbox_scope_check": True,
    },
}

# The two AI Platform resources the entry declares: the script resource (a server-side script the
# AI Platform runs) and the predictions resource (which names a scoring class to instantiate).
# `build-vhost.py` writes them into app/routes.json as the four strings
# `/api/sn_ai_mc/v1/script`, `/api/sn_ai_mc/v1/script/`, `/api/sn_ai_mc/v1/predictions`,
# `/api/sn_ai_mc/v1/predictions/`, and the store's `gateway_prefixes` is the same four - one list,
# three consumers (the store entry, the victim's route table, the PoC's request list).
AI_NAMESPACE = "/api/sn_ai_mc/v1"
AI_RESOURCES = ("script", "predictions")

# Request bodies per resource, as (label, body). The label is what the arm spec and the probe log
# call the row, so a PoC transcript, the arm spec and the store entry all name the same request -
# the role the sibling lanes' `REGISTRATION_BODIES` list plays in lab/pingam-133146.
REQUEST_BODIES = {
    "script": (
        # The caller runs one of the AI Platform's own scripts: in scope, so the fix leaves it
        # alone. This row is the benign control inside the vulnerable route itself.
        ("in_scope_prompt_runner",
         '{"className":"AIPromptRunner","method":"run","scope":"sn_ai_mc",'
         '"arguments":["incident triage prompt"]}'),
        # The exploit: `gs` is the global scope's SystemContext object. Reaching it from the AI
        # Platform's sandbox is the bypass the advisory describes - the class is selected by
        # reflection from the body, and the vulnerable build executes it without the scope check.
        ("gs_global_scope",
         '{"className":"gs","method":"getProperty","scope":"global",'
         '"arguments":["password.crypto.encrypt"]}'),
        # The same escape with a Java host class - the shape unsafe reflection produces when the
        # caller walks out of the JavaScript sandbox entirely.
        ("packages_java_lang_system",
         '{"className":"Packages.java.lang.System","method":"getenv","scope":"java",'
         '"arguments":["HOME"]}'),
    ),
    "predictions": (
        ("in_scope_scorer",
         '{"model":"ai_gen_ai_llm_bakunawa","scoringClass":"sn_ai_mc.TextClassificationScorer",'
         '"input":{"text":"Printer offline in 4th floor lab"}}'),
        ("packages_script_engine_manager",
         '{"model":"ai_gen_ai_llm_bakunawa",'
         '"scoringClass":"Packages.javax.script.ScriptEngineManager",'
         '"input":{"text":"SELECT * FROM sys_user"}}'),
    ),
}

# What each reflection target returns when it is executed. Every body in REQUEST_BODIES has to
# appear here: an answer table that names a class the program cannot answer is the half-implemented
# row that produces an empty body and a green exit code (friction-179's class).
EXECUTED_OUTPUT = {
    "AIPromptRunner": "prompt template rendered: 1 row(s), 46 tokens",
    "gs": "property read by an unauthenticated caller: password.crypto.encrypt=<32 hex chars>",
    "Packages.java.lang.System": "env HOME=/home/sn_jsp_admin; user sn_jsp_admin; pid 1741",
    "sn_ai_mc.TextClassificationScorer": "label=incident, score=0.97",
    "Packages.javax.script.ScriptEngineManager": "available engine: Rhino; evaluated 1 statement",
}

# The classes the AI Platform's own script scope owns - the fix's rule. The advisory names the
# restriction ("script sandbox restrictions") but never the list, so this tuple is recorded as this
# lane's reading, and `lab/exploits/CVE-2026-138442/manifest.json` says so in its `next`.
IN_SCOPE_CLASSES = ("AIPromptRunner", "sn_ai_mc.TextClassificationScorer")

# The instance's non-AI surface: the pages a signed-in visitor loads and the Table API reads that
# answer 401 to an anonymous caller. Every key is a fixture of the store's tier-2
# `instance_route_surface` variant, so the victim answers exactly the routes the entry declares.
# `{release}` is the one field a page carries that the arm owns.
NOW_PAGES = {
    "/": {
        "status": 302,
        "content_type": "text/html; charset=UTF-8",
        "body": "",
        "headers": {"Location": "/login_page.do"},
    },
    "/login_page.do": {
        "status": 200,
        "content_type": "text/html; charset=UTF-8",
        "body": ("<html><head><title>Login | FleetLab</title></head>"
                 "<body><h1>FleetLab</h1><p>ServiceNow {release}.</p>"
                 "<form method=post action=/auth.do><input name=user_name>"
                 "<input name=user_password type=password></form></body></html>"),
    },
    "/api": {
        "status": 200,
        "content_type": "application/json;charset=UTF-8",
        "body": ('{"title":"Now Platform REST API","release":"{release}","endpoints":'
                 '{"table":"api/now/table","services":"api/now/services",'
                 '"auth":"api/now/auth"}}'),
    },
    "/api/now": {
        "status": 200,
        "content_type": "application/json;charset=UTF-8",
        "body": ('{"title":"Now API","release":"{release}","table":"api/now/table",'
                 '"custom":"api/now/custom","services":"api/now/services"}'),
    },
    "/api/now/table/incident": {
        "status": 401,
        "content_type": "application/json;charset=UTF-8",
        "body": ('{"error":{"status":"401","message":"User request does not have permissions '
                 'on table","help":"incident requires a credential"}}'),
    },
    "/api/now/table/incident?sysparm_limit=1": {
        "status": 401,
        "content_type": "application/json;charset=UTF-8",
        "body": ('{"error":{"status":"401","message":"User request does not have permissions '
                 'on table","help":"incident requires a credential"}}'),
    },
    "/api/now/table/sys_user": {
        "status": 401,
        "content_type": "application/json;charset=UTF-8",
        "body": ('{"error":{"status":"401","message":"User request does not have permissions '
                 'on table","help":"sys_user requires a credential"}}'),
    },
    "/sp": {
        "status": 200,
        "content_type": "text/html; charset=UTF-8",
        "body": ("<html><head><title>FleetLab | Service Portal</title></head>"
                 "<body>Service Portal for ServiceNow {release}.</body></html>"),
    },
    "/favicon.ico": {
        "status": 404,
        "content_type": "application/json;charset=UTF-8",
        "body": '{"error":{"status":"404","message":"No resource /favicon.ico"}}',
    },
}

# The AI Platform's catalogue read - same namespace, same auth posture, next door to the
# vulnerable route. Declared tier 2 so an honest page on the vulnerable namespace is recorded
# without the gateway ever answering it from cache.
AI_CATALOGUE = {
    "status": 200,
    "content_type": "application/json;charset=UTF-8",
    "body": ('{"models":[{"name":"ai_gen_ai_llm_bakunawa","status":"published"},'
             '{"name":"ai_gen_ai_llm_gpt4_mini","status":"published"}],'
             '"release":"{release}","scope":"sn_ai_mc"}'),
}
AI_CATALOGUE_PATH = "/api/sn_ai_mc/v1/models"

# Registered into the page table, so the catalogue is answered exactly like the instance's other
# pages and so `build-vhost.py`, whose route table is generated from NOW_PAGES, cannot leave the
# one path on the vulnerable namespace out of the tier-2 surface (an earlier draft declared it in
# the store but kept it out of the page table, so no row and no probe covered it).
NOW_PAGES[AI_CATALOGUE_PATH] = AI_CATALOGUE


def normalize_target(path, query=None):
    """Fold a request target the way the gateway's own matcher folds it.

    `gateway/src/main.rs::fold_for_matching` ASCII-lowercases the path (and the hex digits of every
    percent escape) before comparing, and `bin/render-gateway-detection.py::fold_uri` mirrors that
    in Python. The victim folds the same way for one reason beyond symmetry: the store declares
    lowercase fixtures, the A/B replays them, and a hand-typed `/API/Now/Table/Incident` matching a
    different way than the store's pattern is how a lane ends up with a "vulnerable" answer the
    entry never claimed.

    A single trailing slash is part of the declared surface - `/api/sn_ai_mc/v1/script/` is its own
    fixture and its own gateway prefix - so it is not stripped here.
    """
    target = path if query is None or query == "" else "%s?%s" % (path, query)
    try:
        target = urllib.parse.unquote(target)
    except ValueError:
        pass
    return "".join(char.lower() if char.isascii() else char for char in target)


def scope_of(class_name):
    """True when the AI Platform's own script scope owns `class_name`."""
    return class_name in IN_SCOPE_CLASSES


def reflection_target(body):
    """The class the body asks the platform to instantiate, or None.

    `className` is the script resource's field and `scoringClass` the predictions resource's; both
    are read so one rule covers both declared routes, which is the point of CWE-470 - the *name* is
    the externally controlled input, whichever field the product happens to carry it in.
    """
    if not body:
        return None
    try:
        payload = json.loads(body)
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    for key in ("className", "class", "scoringClass", "scoring_class"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def error_envelope(status, message, **extra):
    """ServiceNow's error envelope: the shape the front door answers a rejected request with."""
    error = {"status": str(status), "message": message}
    error.update(extra)
    return json.dumps({"error": error}, separators=(",", ":"))


def ai_resource_document(resource, arm):
    """The GET answer for one declared AI resource: the resource as the instance sees itself.

    The sandbox posture is in the payload, so the fix is visible in a body and not only in a status
    code - the same device `lab/pingam-133146` uses for its requirements document, and the reason
    the two arms' rows on this route differ by more than the release string.
    """
    arm_spec = ARMS[arm]
    body = {
        "resource": "%s/%s" % (AI_NAMESPACE, resource),
        "scope": "sn_ai_mc",
        "release": arm_spec["release"],
        "sandbox": {
            "scopeEnforced": bool(arm_spec["sandbox_scope_check"]),
            "sinceRelease": arm_spec["release"] if arm_spec["sandbox_scope_check"] else None,
        },
        "methods": ["run", "preview"] if resource == "script" else ["predict"],
    }
    if resource == "predictions":
        body["model"] = "ai_gen_ai_llm_bakunawa"
    return json.dumps(body, separators=(",", ":"), sort_keys=True)


def executed_result(class_name, sandbox_note):
    """The 200 body of an executed reflection: what the class returned, plus the proof it ran."""
    body = {
        "status": "success",
        "className": class_name,
        "output": EXECUTED_OUTPUT[class_name],
        "executedBy": "%s (emulated instance runtime)" % SERVER_HEADER,
    }
    if sandbox_note:
        body["sandbox"] = sandbox_note
    return json.dumps(body, separators=(",", ":"), sort_keys=True)


def answer_script(arm, body):
    """Answer a POST to a declared AI resource - the surface this CVE is about.

    The two declared resources share one rule because the fix is one helper: the reflection helper
    both of them call. That is the reading the entry records, and the reason the answer does not
    depend on which of the two paths the request used.
    """
    arm_spec = ARMS[arm]
    headers = {"Server": SERVER_HEADER, "Content-Type": "application/json;charset=UTF-8",
               "X-Instance-Release": arm_spec["release"]}
    class_name = reflection_target(body)
    if class_name is None:
        return 400, headers, error_envelope(
            400, "A request body naming className or scoringClass is required.")
    if scope_of(class_name) or not arm_spec["sandbox_scope_check"]:
        note = None if scope_of(class_name) else "bypassed"
        return 200, headers, executed_result(class_name, note)
    return 400, headers, error_envelope(
        400, 'Class "%s" is not available in the scope "sn_ai_mc"' % class_name,
        detail="PRB2090664: reflection target outside the caller's scope was rejected")


def answer(arm, method, path, query=None, body=None):
    """The arm's answer to one request: (status, headers, body_text).

    One function answers - the server, `--answer`, `--self-test` and the container build all go
    through it, so a recorded row cannot disagree with the program that served it (the failure
    `lab/apim-139934` documents, where the answer table was built apart from the server that read
    it, and which `lab/pingam-133146` closes with `--self-test` in the image build).
    """
    arm_spec = ARMS[arm]
    target = normalize_target(path, query)
    method = method.upper()

    for resource in AI_RESOURCES:
        if target in ("%s/%s" % (AI_NAMESPACE, resource), "%s/%s/" % (AI_NAMESPACE, resource)):
            if method in ("POST", "PUT"):
                return answer_script(arm, body)
            headers = {"Server": SERVER_HEADER, "Content-Type": "application/json;charset=UTF-8",
                       "X-Instance-Release": arm_spec["release"]}
            return 200, headers, ai_resource_document(resource, arm)

    page = NOW_PAGES.get(target)
    if page:
        headers = {"Server": SERVER_HEADER, "Content-Type": page["content_type"]}
        headers.update(page.get("headers", {}))
        return page["status"], headers, page["body"].replace("{release}", arm_spec["release"])

    if target.startswith("/api"):
        return 404, {"Server": SERVER_HEADER,
                     "Content-Type": "application/json;charset=UTF-8"}, \
            error_envelope(404, "No resource %s" % target)
    return 404, {"Server": SERVER_HEADER,
                 "Content-Type": "text/html; charset=UTF-8"}, \
        "<html><head><title>Page Not Found</title></head><body>Page Not Found</body></html>"


def declared_routes(arm):
    """The arm's spec, read from `app/arms/<arm>.json` (generated by build-vhost.py)."""
    path = os.path.join(HERE, "arms", "%s.json" % arm)
    if not os.path.isfile(path):
        raise SystemExit("snowserver.py: no arm spec at %s (run build-vhost.py)" % path)
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def self_test(arm):
    """Recompute every recorded row and diff status, body hash and headers."""
    problems = []
    spec = declared_routes(arm)
    for row in spec.get("routes", []):
        expected = row.get("answer", {})
        status, headers, body = answer(arm, row["method"], row["request"].split("?")[0],
                                       row["request"].split("?", 1)[1] if "?" in row["request"]
                                       else None,
                                       row.get("request_body", row.get("body")))
        if status != expected.get("status"):
            problems.append("%s %s: status %s, recorded %s"
                            % (row["method"], row["request"], status, expected.get("status")))
            continue
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        if digest != expected.get("body_sha256"):
            problems.append("%s %s: body sha %s, recorded %s"
                            % (row["method"], row["request"], digest[:16],
                               str(expected.get("body_sha256"))[:16]))
            continue
        if headers != expected.get("headers", {}):
            problems.append("%s %s: headers %s, recorded %s"
                            % (row["method"], row["request"], headers, expected.get("headers")))
    return problems


def execute(arm):
    """The rows that are the claim: every declared request, with the arm's answer."""
    lines = []
    for row in declared_routes(arm).get("routes", []):
        status, _headers, body = answer(arm, row["method"], row["request"].split("?")[0],
                                        row["request"].split("?", 1)[1] if "?" in row["request"]
                                        else None,
                                        row.get("request_body", row.get("body")))
        preview = body[:96] + ("..." if len(body) > 96 else "")
        lines.append("%s %s -> %s %s" % (row["method"], row["request"], status, preview))
    return lines


class Handler(BaseHTTPRequestHandler):
    """Serves one arm, and appends every request to the access log the session tool cites."""

    server_version = SERVER_HEADER
    protocol_version = "HTTP/1.1"

    def __init__(self, request, client_address, server, arm=None):
        self.arm = arm
        self.access_log = os.environ.get("FF_ACCESS_LOG", "/app/access.log")
        super().__init__(request, client_address, server)

    def log_message(self, fmt, *args):
        line = "%s %s\n" % (datetime.datetime.now(datetime.timezone.utc)
                            .strftime("%Y-%m-%dT%H:%M:%SZ"), fmt % args)
        try:
            with open(self.access_log, "a", encoding="utf-8") as handle:
                handle.write(line)
        except OSError:
            pass

    def do_GET(self):
        self.handle_request("GET")

    def do_POST(self):
        self.handle_request("POST")

    def do_HEAD(self):
        self.handle_request("HEAD")

    def handle_request(self, method):
        parts = urllib.parse.urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else None
        status, headers, payload = answer(self.arm, method, urllib.parse.unquote(parts.path),
                                          parts.query, body)
        raw = payload.encode("utf-8")
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(raw)
        self.log_message('"%s %s" %s %dB', method, self.path, status, len(raw))


def main(argv=None):
    parser = argparse.ArgumentParser(description="CVE-2026-138442 ServiceNow AI Platform victim")
    parser.add_argument("--arm", required=True, choices=sorted(ARMS))
    parser.add_argument("--serve", metavar="PORT")
    parser.add_argument("--answer", nargs="+", metavar="ARG",
                        help="METHOD TARGET [BODY]: print the answer to one request")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)

    if args.serve:
        handler = lambda request, client, server: Handler(request, client, server,  # noqa: E731
                                                           arm=args.arm)
        ThreadingHTTPServer(("0.0.0.0", int(args.serve)), handler).serve_forever()
        return 0

    if args.answer:
        if len(args.answer) < 2:
            raise SystemExit("--answer needs METHOD TARGET [BODY]")
        path, _, query = args.answer[1].partition("?")
        status, headers, payload = answer(args.arm, args.answer[0], path, query,
                                          args.answer[2] if len(args.answer) > 2 else None)
        print("%d %s" % (status, json.dumps(headers, sort_keys=True)))
        print(payload)
        return 0

    if args.self_test:
        problems = self_test(args.arm)
        for problem in problems:
            print("MISMATCH %s" % problem)
        print("self-test %s: %d row(s), %d mismatch(es)"
              % (args.arm, len(declared_routes(args.arm).get("routes", [])), len(problems)))
        return 1 if problems else 0

    if args.execute:
        for line in execute(args.arm):
            print(line)
        return 0

    parser.error("one of --serve, --answer, --self-test or --execute is required")
    return 2


if __name__ == "__main__":
    sys.exit(main())
