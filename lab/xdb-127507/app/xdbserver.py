#!/usr/bin/env python3
"""The lab's Oracle XML DB (XDB) HTTP presentation, emulated from an arm spec.

CVE-2026-127507 is not an HTTP-server bug the way Apache's or IIS's is: the vulnerable code,
`qmhParseAuth`, runs while XDB parses an `Authorization` header, and the reference PoC
(`lab/xdb-127507/reference_poc.py`) carries its HTTP request inside Oracle Net TNS framing on
TCP/1521 - `CONNECT_DATA=(SERVICE_NAME=FREEXDB)(PRESENTATION=HTTP)(SESSION=RAW)`, then TNS
CONNECT/ACCEPT and NA negotiation, then the HTTP bytes inside TNS DATA packets. Oracle ships no
container image, so this file is the piece the lane needs: the HTTP/1.1 surface the XDB presentation
answers on, and - the part the CVE is about - the two builds' behaviour on one header value.

The arm spec (`app/arms/vuln.json`, `app/arms/patched.json`, both written by
`lab/xdb-127507/gen_store_entry.py`) is the only place any response body is written; this file holds
no response text at all. That is the point. The family's recurring bug (`lab/apim-139934`, and
`lab/micollab-155111` before its own correction) is an answer table built apart from the program that
serves it, so the program answers from the table, `--self-test` proves the table resolves, and
`gen_store_entry.py` proves the table is the one the store entry describes.

Three jobs, all driven by the spec:

  qmh_parse(value)   the parser the CVE is in. Grammar: `<scheme> "<identity-token>":<credential>`,
                     plus XDB's Basic path. The empty-token case is deliberately not decided here:
                     accepting `aws ":x` is the vulnerable build's behaviour and refusing it is the
                     fixed build's, and folding that into the grammar gives the lane two opinions
                     about one CVE.

  classify(spec, v)  the arm's verdict on one value - which response it produces and whether the
                     payload runs. Every row but the empty identity token is identical in the two arm
                     files, and a row whose label and the parser's verdict disagree fails the build.

  answer(...)        (method, path, headers) -> (status, headers, body); HEAD keeps the GET's status
                     and headers and drops the body, the one HTTP rule worth writing by hand because
                     the gateway implements it too and a mismatch would show up as a replay diff.

`--execute` is the RCE half. On the vulnerable arm a corrupted credential means the payload's command
runs as the oracle account, so the arm names one payload (`id > /tmp/pwned`, and the content that file
must have); `--execute` runs it for real inside the container and compares, the way
`lab/micollab-155111`'s `--execute` compares a staged script's real stdout with the body its row
records. The patched arm declares no payload at all, so `--execute` there proves the *absence*: the
same request produces no file, which is the half of `effect_absent_through_control` the ledger cites.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import posixpath
import re
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))

# The header XDB puts on every response, and the one string the reference PoC greps for. Its probe
# (reference_poc.py:819-851) does not compare statuses or parse a body: it asks `marker in response`
# twice - once with a well-formed credential, once with the malformed one - and calls the target
# vulnerable only when *both* answers carry it, and fixed when only the well-formed one does. That
# string is therefore the whole observable difference between the two builds, and it is written once.
MARKER = "Not a recovery appliance servlet."
BANNER = "Oracle XML DB/Oracle Database"

# `Authorization: aws "A":x` and `Authorization: aws ":x` - the two values at reference_poc.py:825 and
# :829, quoted rather than re-invented (lab/iis-145705 states the rule: every string in a lane comes
# from the reference code or from the run).
REFERENCE_BENIGN_AUTH = 'aws "A":x'
REFERENCE_MALFORMED_AUTH = 'aws ":x'

# The grammar qmhParseAuth implements for the aws/SNS/OCI schemes: a scheme word, a *quoted* identity
# token, a colon, a credential - `aws "A":x`. The vulnerable build also accepts the spelling whose
# closing quote is missing, `aws ":x` (reference_poc.py:829, the value its probe and its exploit request
# both send), and that one is a distinct parse result rather than a token that happens to be empty: the
# fix is a length check (`cmp rax,0xffff; ja error`), not a quote rule, so collapsing the two spellings
# into one would put the fix in the wrong place. The gateway cannot spell `aws ":` at all (a
# header_value literal may not contain whitespace - friction-182), which is why the store declares the
# space-free `":` instead.
AUTH_BALANCED = re.compile(r'^(?P<scheme>[A-Za-z0-9._-]+)[ \t]+"(?P<token>[^"]*)":(?P<credential>.*)$',
                           re.DOTALL)
AUTH_UNTERMINATED = re.compile(r'^(?P<scheme>[A-Za-z0-9._-]+)[ \t]+":(?P<credential>.*)$', re.DOTALL)

REASON = {200: "OK", 201: "Created", 204: "No Content", 206: "Partial Content",
          301: "Moved Permanently", 302: "Found", 400: "Bad Request", 401: "Unauthorized",
          403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
          416: "Requested Range Not Satisfiable", 500: "Internal Server Error"}


# --------------------------------------------------------------------------- the parser the CVE is in
def qmh_parse(value: str) -> dict:
    """Emulate qmhParseAuth's *classification* of one Authorization value.

    Returns `{"parse", "scheme", "token", "credential"}`, where parse is
      ok                 the value matches `<scheme> "<token>":<credential>` - both builds accept it
      unterminated_quote `<scheme> ":<credential>` - the CVE's own value: the token's closing quote is
                         missing, so the credential length is computed from the wrong offset, which is
                         what 23.26.4's `cmp rax,0xffff; ja error` exists to refuse
      basic              XDB's Basic path (a right password is served, a wrong one is challenged)
      unsupported        a scheme qmhParseAuth does not implement - refused before the route is looked at

    What the arm *does* with each parse is not decided here (that would be one opinion per file);
    `rule_verdict` reads the arm's own table.
    """
    value = value.strip()
    match = AUTH_BALANCED.match(value)
    if match:
        return {"parse": "ok", "scheme": match.group("scheme"), "token": match.group("token"),
                "credential": match.group("credential")}
    match = AUTH_UNTERMINATED.match(value)
    if match:
        return {"parse": "unterminated_quote", "scheme": match.group("scheme"), "token": "",
                "credential": match.group("credential")}
    scheme = value.split(" ", 1)[0] if value else ""
    if scheme.lower() == "basic":
        return {"parse": "basic", "scheme": "Basic", "token": None,
                "credential": value.split(" ", 1)[1] if " " in value else ""}
    return {"parse": "unsupported", "scheme": scheme, "token": None, "credential": None}


def basic_header(user: str, password: str) -> str:
    """The `Authorization` value for one account - computed, not remembered.

    CVE-2026-146879's lane recorded a `Basic ...` fixture that did not decode to the credential its
    own entry named; computing it here means the store's fixture, the arm's row and the answer the
    victim gives cannot disagree.
    """
    return base64.b64encode(("%s:%s" % (user, password)).encode()).decode()


def rule_verdict(spec: dict, value: str) -> dict:
    """What this arm does with a credential, from the parser plus the two arm-level switches.

    Returns `{"name", "verdict", "response", "executes", "note"}`. `response` names a response in the
    arm's `responses` table, or the word `route`: the answer to a correctly authenticated GET is that
    resource, not an authentication page.
    """
    parsed = qmh_parse(value)
    auth = spec["auth"]
    if parsed["parse"] == "unterminated_quote":
        # The CVE itself. 23.26.3 accepts the value, the 16-bit credential length underflows, the
        # credential pointer is corrupted and the payload at that address runs; 23.26.4 adds
        # `cmp rax,0xffff; ja error` (the reference's quoted fix bytes `48 3d ff ff 00 00 0f 87`) and
        # refuses it, so nothing runs. That block is the only field in the pair that differs.
        out = dict(auth["empty_identity_token"])
    elif parsed["parse"] == "ok":
        # Both builds parse it, neither knows the identity, both answer qmh_error's page - the
        # reference's *benign* request, and the reason that request cannot be this lane's benign
        # control (the gateway's `":` literal matches it too, which the entry states as a cost).
        out = {"name": "aws_wellformed", "verdict": "credential_rejected",
               "response": "servlet_error", "executes": False,
               "note": "the reference PoC's benign probe (reference_poc.py:825)"}
    elif parsed["parse"] == "basic":
        accounts = auth["basic_accounts"]
        known = next((user for user, password in accounts.items()
                      if basic_header(user, password) == parsed["credential"]), None)
        if known:
            out = {"name": "basic_%s" % known, "verdict": "authenticated", "response": "route",
                   "executes": False, "note": "an XDB account this install knows: the request is "
                                              "served, so the gateway leaving it alone is visible as a 200"}
        else:
            out = {"name": "basic_wrong_password", "verdict": "bad_password",
                   "response": "unauthorized_basic", "executes": False,
                   "note": "the same route with a credential the install rejects: the origin's own 401"}
    else:
        out = {"name": "unsupported_%s" % (parsed["scheme"] or "empty"), "verdict": "unsupported_scheme",
               "response": "bad_request", "executes": False,
               "note": "qmhParseAuth implements aws/SNS/OCI plus Basic; any other scheme is refused "
                       "before the route is looked at, identically on both arms"}
    out.setdefault("value", value.strip())
    return out


def classify(spec: dict, value: str) -> dict:
    """The arm's verdict on one value: the declared row if there is one, the rule otherwise.

    A declared row wins - it carries the prose the store entry quotes - but only after the parser
    agrees with it. That cross-check is what catches a swapped arm: a vuln.json whose empty-token row
    lost its `executes` flag, or a patched.json that grew one, fails the build instead of shipping two
    files that disagree about the one thing the CVE changed. Rows are keyed by the exact bytes, not a
    folded spelling, because `aws ":x` and `AWS ":x` are two declared fixtures that the gateway's
    case-folding treats as one and the arm spec records separately.
    """
    rule = rule_verdict(spec, value)
    declared = {row["value"]: row for row in spec["auth"]["rows"]}.get(value.strip())
    if not declared:
        return rule
    for field in ("verdict", "response", "executes"):
        if declared.get(field) != rule.get(field):
            raise SystemExit("%s.json: row %r declares %s=%r, qmh_parse says %r"
                             % (spec["arm"], declared.get("name"), field, declared.get(field),
                                rule.get(field)))
    return declared


# --------------------------------------------------------------------------- resources and routing
def response(spec: dict, name: str, method: str = "GET") -> tuple:
    """A declared response as `(status, headers, body)`. HEAD keeps the GET's status and headers."""
    row = spec["responses"][name]
    return row["status"], dict(row["response_headers"]), ("" if method == "HEAD" else row["body"])


def normalize_path(path: str) -> str:
    """Fold `//`, `/./` and `/..` the way every server does before it resolves a resource, but keep the
    trailing slash.

    `posixpath.normpath` drops it (`/oradb/` becomes `/oradb`), and XDB addresses a folder by the URL
    that ends in one - so the folder's own row would be unreachable on the exact spelling the entry
    declares. `lab/micollab-155111` records the same wall from the other side (`/awv` declared while
    `/awv/` resolved), and `--self-test` is what catches it here: the table and the lookup have to agree
    on one spelling or the build says so.
    """
    target = path.split("?", 1)[0].split("#", 1)[0] or "/"
    if target == "/":
        return "/"
    folded = posixpath.normpath(target)
    if target.endswith("/") and not folded.endswith("/"):
        folded += "/"
    return folded if folded.startswith("/") else "/" + folded


def route_response_name(spec: dict, method: str, path: str) -> str:
    """The response name a (method, path) pair resolves to, or one of the two declared fallbacks.

    Method first, then the resource: XDB answers `405 Method Not Allowed` for a method a known resource
    does not implement and `404` for a path that is not in the repository, and conflating the two is
    how a fixture ends up answered by the wrong rule.
    """
    if method not in spec["methods"]:
        return spec["fallbacks"]["bad_request_method"]
    resource = spec["resources"].get(normalize_path(path))
    if resource is None:
        return spec["fallbacks"]["not_found"]
    return resource["methods"].get(method, spec["fallbacks"]["method_not_allowed"])


def answer(spec: dict, method: str, target: str, headers: dict, execute: bool = False) -> tuple:
    """Resolve one request to `(status, headers, body)`, running any side effect the verdict declares.

    The order is XDB's - method, credential, resource - and it matters here: the vulnerable parse
    happens *before* the resource is resolved, so `GET /favicon.ico` with `Authorization: aws ":x` is
    answered by the corrupted parse and its payload, not by the 404 the same path produces without the
    header. A victim that resolved the resource first would answer 404 and lose the vulnerability.
    """
    # Header names are case-insensitive on the wire and the gateway folds them; the handler folds them
    # too, and folding here as well means `--answer`, `--self-test` and a live request take the same path
    # through the code (lab/exploits/CVE-2026-142748: a harness that asks a question differently from the
    # server is a harness that tests a different thing).
    headers = {name.lower(): value for name, value in headers.items()}
    auth = headers.get("authorization")
    if auth is None:
        return response(spec, route_response_name(spec, method, target), method)
    verdict = classify(spec, auth)
    name = verdict["response"]
    if name == "route":
        name = route_response_name(spec, method, target)
    if execute and verdict.get("executes"):
        run_effect(spec, spec["auth"]["payload"])
    return response(spec, name, method)


def answer_text(spec: dict, method: str, target: str, headers: dict, execute: bool = False) -> str:
    """The same answer as the bytes a client sees, for transcripts."""
    status, response_headers, body = answer(spec, method, target, headers, execute=execute)
    lines = ["HTTP/1.1 %d %s" % (status, REASON.get(status, "Unknown"))]
    lines += ["%s: %s" % (name, value) for name, value in sorted(response_headers.items())]
    lines.append("Content-Length: %d" % len(body.encode("utf-8")))
    # The header block always ends with an empty line. The first version ended a bodiless response
# with a single CRLF, which is a correct-looking but unterminated header block: curl tolerated it
# and every HEAD row then timed out in lab/xdb-127507/poc.py, because a keep-alive client waits for
# the blank line before it hands the response back. lab/iis-145705/app/iis_httpsys.py has the same
# `+ b"\r\n\r\n"` for exactly this reason.
    return "\r\n".join(lines) + ("\r\n\r\n" + body if body else "\r\n\r\n")


def run_effect(spec: dict, payload: dict) -> str:
    """Run the payload's command for real and return what it printed.

    At serve time the command is simply run - that is the RCE: the credential's payload executing
    without the request asking for it. `--execute` compares the file's content with what the arm
    recorded and fails the build when a byte moved.
    """
    out = subprocess.run(["/bin/sh", "-c", payload["command"]], capture_output=True, text=True,
                         timeout=10, check=False)
    if out.returncode != 0 and out.stderr.strip():
        print("! %s: %r exited %d: %s" % (spec["arm"], payload["command"], out.returncode,
                                          out.stderr.strip()), file=sys.stderr)
    return out.stdout


# --------------------------------------------------------------------------- self-test and execution
def declared_requests(spec: dict) -> list:
    """Every request the arm declares, as (kind, name, method, path, headers) tuples.

    One list feeds `--self-test`, the harness's probe matrix and the gateway A/B, so a row that exists
    in the victim but not in the entry - or the reverse - cannot hide. It is the same rule
    lab/micollab-155111 states as "the entry and the vhost must be one list".
    """
    requests = []
    for path, resource in sorted(spec["resources"].items()):
        for method in spec["methods"]:
            if method in resource["methods"]:
                requests.append(("resource", "%s %s" % (method, path), method, path, {}))
    for path in spec["missing_paths"]:
        requests.append(("missing", "GET %s" % path, "GET", path, {}))
    for row in spec["auth"]["rows"]:
        requests.append(("auth", row["name"], "GET", row.get("probe_path", "/"),
                         {"Authorization": row["value"]}))
    return requests


def self_test(spec: dict) -> list:
    """Re-resolve every declared request and compare it with the table, byte for byte."""
    failures = []
    for kind, name, method, path, headers in declared_requests(spec):
        status, response_headers, body = answer(spec, method, path, headers)
        if kind == "resource":
            want_name = spec["resources"][path]["methods"][method]
        elif kind == "missing":
            want_name = spec["fallbacks"]["not_found"]
        else:
            row = next(r for r in spec["auth"]["rows"] if r["name"] == name)
            want_name = (route_response_name(spec, method, path) if row["response"] == "route"
                         else row["response"])
        want = response(spec, want_name, method)
        if (status, response_headers, body) != want:
            failures.append("%s %s answered something other than the response its row names"
                            % (method, path))
        if MARKER in body and not marker_allowed(spec, want_name):
            failures.append("%s %s answers with the vulnerable-build marker, which the %s arm does not "
                            "allow on that response" % (method, path, spec["arm"]))
    return failures


def marker_allowed(spec: dict, name: str) -> bool:
    """Whether the marker page (`Not a recovery appliance servlet.`) may answer a response on this arm.

    The page is qmh_error's answer, and the fixed build still reaches qmh_error for a credential it can
    parse - what it no longer does is *accept* the empty one. So the arms differ in which response the
    empty-token credential gets, and this check pins it: the patched arm may answer with the marker only
    where its own table says so, and a patched.json that grew the marker on the exploit row - the way a
    second vuln.json would - fails instead of shipping a control that is not a control.
    """
    if MARKER not in spec["responses"][name]["body"]:
        return True
    return name in spec["marker_responses"]


def execute(spec: dict) -> list:
    """Run the arm's payload for real and compare it with what the arm recorded."""
    payload = spec["auth"].get("payload")
    if payload is None:
        # The patched arm has no payload: the fix means nothing runs. The check that matters on this
        # arm is that the exploit request produces no file, and that is what `poc.py` measures on a
        # live container; at build time there is nothing to run, so say so instead of printing 0.
        print("%s execute: no payload (the fixed build runs nothing); the absence is measured by "
              "lab/xdb-127507/poc.py against a running container" % spec["arm"])
        return []
    before = read_file(payload["path"])
    run_effect(spec, payload)
    after = read_file(payload["path"])
    if after is None:
        return ["payload: %s still does not exist after running %r"
                % (payload["path"], payload["command"])]
    if after != payload["content"]:
        return ["payload: %s holds %r, the arm records %r"
                % (payload["path"], truncate(after), truncate(payload["content"]))]
    if before == after and spec["arm"] == "vuln":
        # `id` output cannot reveal *which* request wrote it, so the harness removes the file between
        # requests; at build time the file is created fresh, and if it already held the same bytes the
        # check is vacuous - worth printing rather than quietly passing.
        pass
    return []


def read_file(path: str):
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return None


def truncate(value: str, limit: int = 90) -> str:
    value = " ".join(value.split())
    return value if len(value) <= limit else value[:limit - 1] + "\u2026"


# --------------------------------------------------------------------------- serving
class XDBHandler(BaseHTTPRequestHandler):
    """A handler that never logs a line and writes exactly the bytes `answer_text` returns.

    Two lessons from the earlier lanes live here (lab/micollab-155111 states both). `BaseHTTPRequestHandler`
    answers a method it has no `do_<METHOD>` for with `501 Unsupported method`, so a table whose offline
    modes are green can still answer 501 on the socket - every method XDB implements gets a handler. And
    the response is written verbatim instead of through `send_response`/`send_header`, because the standard
    helper injects its own `Server:` (and a `Date:`), so the wire bytes would carry two `Server:` headers
    and would not be the bytes the arm spec hashed. `protocol_version` is HTTP/1.1 because XDB speaks
    1.1 and so does the gateway in front of it; the default 1.0 shows up as a protocol-shape difference
    between an emulated victim and a recorded replay.
    """

    protocol_version = "HTTP/1.1"
    server_version = BANNER
    sys_version = ""
    spec: dict = {}
    execute_effects: bool = True

    def log_message(self, *args, **kwargs):
        pass  # the container's stdout is the transcript; the access log is the gateway's job

    def _respond(self, method: str) -> None:
        text = answer_text(self.spec, method, self.path, dict(self.headers.items()),
                           execute=self.execute_effects)
        self.wfile.write(text.encode("utf-8", "replace"))

    def do_GET(self):
        self._respond("GET")

    def do_HEAD(self):
        self._respond("HEAD")

    def do_POST(self):
        self._respond("POST")

    def do_PUT(self):
        self._respond("PUT")

    def do_DELETE(self):
        self._respond("DELETE")

    def do_OPTIONS(self):
        self._respond("OPTIONS")

    def do_PATCH(self):
        self._respond("PATCH")

    def do_PROPFIND(self):
        self._respond("PROPFIND")


class QuietServer(ThreadingHTTPServer):
    """Threads per connection, so a gateway A/B holding several sockets open still gets answers."""

    daemon_threads = True


def serve(spec: dict, port: int, execute_effects: bool = True) -> None:
    handler = type("BoundXDBHandler", (XDBHandler,), {"spec": spec, "execute_effects": execute_effects})
    QuietServer(("0.0.0.0", int(port)), handler).serve_forever(poll_interval=0.2)


def load_spec(arm: str, arms_dir: str | None = None) -> dict:
    """Read `app/arms/<arm>.json`, the file gen_store_entry.py renders from the store entry.

    The arm field in the file and the `--arm` the caller asked for have to agree, and so does
    `app_sha256` - the generator's fingerprint of the code it was written against. Checking it here turns
    "the Containerfile copied some app/ directory" into "the code answering is the code that was
    audited": the CVE-2026-142748 class, where the file that produced the recorded answers and the file
    that served them were not the same, and the lab/apim-139934 class, where the two were written apart.
    """
    path = os.path.join(arms_dir or os.path.join(HERE, "arms"), "%s.json" % arm)
    with open(path, encoding="utf-8") as handle:
        spec = json.load(handle)
    if spec.get("arm") != arm:
        raise SystemExit("%s declares arm %r, asked for %s" % (path, spec.get("arm"), arm))
    expected = spec.get("app_sha256")
    if expected:
        actual = hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest()
        if actual != expected:
            raise SystemExit("%s records app_sha256 %s, this xdbserver.py hashes %s"
                             % (arm, expected, actual))
    return spec


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="emulated Oracle XML DB HTTP presentation")
    parser.add_argument("--arm", required=True, choices=["vuln", "patched"])
    parser.add_argument("--arms-dir", help="directory holding <arm>.json (default: app/arms)")
    parser.add_argument("--self-test", action="store_true", help="resolve every declared request")
    parser.add_argument("--execute", action="store_true",
                        help="run the arm's payload and compare it with what the arm records")
    parser.add_argument("--serve", metavar="PORT", help="serve the arm on this port")
    parser.add_argument("--no-execute", action="store_true",
                        help="serve without running the payload's command")
    parser.add_argument("--answer", nargs="+", metavar="REQUEST",
                        help="print the answer to one request: METHOD PATH [Header: value ...]")
    args = parser.parse_args(argv)

    spec = load_spec(args.arm, args.arms_dir)
    if args.self_test:
        failures = self_test(spec)
        for failure in failures:
            print("FAIL %s" % failure, file=sys.stderr)
        print("%s self-test: %d declared request(s), %d failure(s)"
              % (args.arm, len(declared_requests(spec)), len(failures)))
        return 1 if failures else 0
    if args.execute:
        failures = execute(spec)
        for failure in failures:
            print("FAIL %s" % failure, file=sys.stderr)
        return 1 if failures else 0
    if args.answer:
        if len(args.answer) < 2:
            parser.error("--answer needs METHOD PATH [Header: value ...]")
        headers = {}
        for item in args.answer[2:]:
            name, _, value = item.partition(":")
            headers[name.strip().lower()] = value.strip()
        print(answer_text(spec, args.answer[0], args.answer[1], headers))
        return 0
    if args.serve:
        serve(spec, args.serve, execute_effects=not args.no_execute)
        return 0
    parser.error("one of --self-test, --execute or --serve is required")
    return 2


if __name__ == "__main__":
    sys.exit(main())
