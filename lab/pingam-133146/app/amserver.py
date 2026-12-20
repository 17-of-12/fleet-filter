#!/usr/bin/env python3
r"""The CVE-2026-133146 victim's program: PingAM's self-service user-registration endpoint.

CVE-2026-133146 is not a parsing bug and not an injection - it is a *missing authorisation check on
one REST operation*. PingAM let an unauthenticated caller submit a self-service registration for any
user name, including the names the product reserves (`amadmin`, `AMAdmin`, `anonymous`, `demo`,
`jane.doe`), so a remote caller minted an identity the rest of the deployment treats as privileged
(the record's PoC label is literally "Elevated Account"). The vendor's fix text is a rule about
names - "added additional reserved user names to prevent registration issues" - and that rule is the
entire difference between the two images this lane builds and the whole content of `answer_live()`.

Why a program and not a static vhost
------------------------------------

A vhost that answers every declared path from one canned JSON body proves the path exists and nothing
about *which name was accepted* - and for this CVE the name is the vulnerability, so the answer has
to be computed from the request body. nginx cannot do that. So the victim is one Python file, the way
`lab/dlink-151073/app/ncc2.py` is: `answer_live()` is the single rule, `dispatch()` answers declared
routes from the generated table, `build-vhost.py` imports this module to generate
`app/arms/<arm>.json`, and the Containerfile runs `--self-test` at build time so a spec its own code
contradicts cannot be shipped (the failure class `lab/apim-139934/README.md` records).

The two arms (`app/arms/<arm>.json`, both generated from the same store entry)
------------------------------------------------------------------------------

    vuln     `reserved_name_check: false` - the last release of the affected 8.1 line the advisory
             names (8.1.0 - 8.1.1). Any `userName` is accepted, `amadmin` included, and the accepted
             name joins the realm's identity list, which is what the next identity read returns.
    patched  `reserved_name_check: true` - the same program with the rule the vendor's fix sentence
             states: a name on the reserved list answers `400` and is *not* added to the realm; every
             other name still registers normally. That second half is not decoration - without it the
             control arm would merely be "the endpoint is off", which proves nothing about the fix.

`reference.fixed_version` is null in `vuln_scan.raw.json`, and the only fixed-looking number in the
record (7.5.4) is, as the reference itself says, "a different product line's entry" (PingIDM 7.5.4
per NVD). So the patched image is labelled `8.1.2` and `lab/manifest.json` records that string as
inferred, while the *behaviour* it carries is quoted, not guessed.

Routes, and where each one comes from
-------------------------------------

    POST   /am/json/realms/root/selfservice/userRegistration?_action=submitRequirements
           /am/json/selfservice/userRegistration?_action=submitRequirements
              the request the CVE is about. Both spellings are the vendor's own: the realm-scoped
              form and the backwards-compatible form, on the `/am` context path and on the root.
              Answered from the rules, never from the table, because the answer depends on the
              realm's state.
    GET    /am/json/realms/root/selfservice/userRegistration
           /am/json/selfservice/userRegistration
              the requirements document the registration form fetches before submitting. Also
              state-independent, so recorded in the table.
    GET    /am/json/realms/root/users?_queryFilter=*
           /json/realms/root/users?_queryFilter=*
              Common REST identity read (`Configure identities and realms over REST`,
              docs.pingidentity.com/pingam/8.1/setup/sec-rest-realm-rest.html). This is the
              observation channel: the account the POST created shows up here. Answered from the
              rules because it *is* the state.
    GET    /am/ui-login/         the login page
    GET    /                     302 to /am/ui-login/
    other                        the AM error envelope with 404, never an nginx page

Usage
    amserver.py --arm vuln --self-test         re-answer every declared request and diff the bytes
    amserver.py --arm vuln --execute           print what every declared request answers with
    amserver.py --arm vuln --answer POST /am/json/... --body '{...}'
    amserver.py --arm vuln --serve 8080 [--access-log PATH]
    amserver.py --spec /tmp/staged/arms/vuln.json --serve 8080
"""

import argparse
import base64
import hashlib
import http.server
import json
import os
import re
import sys
import threading
import uuid

ARMS = ("vuln", "patched")
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SPEC_DIR = os.path.join(HERE, "arms")

# The endpoint the CVE is about, in both spellings the vendor documents (`.../realms/root/...` and the
# backwards-compatible one) and both mount prefixes (the `/am` context path and root). Single source of
# truth: `gen_store_entry.py` builds the entry's uri_regex and gateway_prefixes from these, and
# `build-vhost.py` refuses an entry that declares a path this module cannot answer.
SUBMIT_BASENAMES = ("/am/json/realms/root/selfservice/userRegistration",
                    "/am/json/selfservice/userRegistration",
                    "/json/realms/root/selfservice/userRegistration",
                    "/json/selfservice/userRegistration")
SUBMIT_QUERY = "?_action=submitrequirements"          # the gateway folds the query to lowercase
SUBMIT_QUERY_RAW = "?_action=submitRequirements"
GET_BASENAMES = SUBMIT_BASENAMES                      # the same paths, answered with the requirements
USERS_BASENAMES = ("/am/json/realms/root/users", "/json/realms/root/users")
USERS_QUERY = "?_queryFilter=*"
LOGIN_PATH = "/am/ui-login/"
LOGIN_HTML = ("<!DOCTYPE html><html><head><title>Ping One Access</title></head>"
              "<body><h1>Ping One Access</h1><p>Sign in</p></body></html>\n")

# The names the product reserves. These five are the list in the CVE record's own reference
# (`anonymous`, `jane.doe`, `AMAdmin`, `demo`, `amadmin`), so the patched arm rejects exactly them and
# nothing else: a longer list would be an opinion, this one is a citation.
RESERVED_USERNAMES = ("anonymous", "jane.doe", "AMAdmin", "demo", "amadmin")

# The realm's identities before anything registers, as the Common REST user read reports them.
# `amadmin` is here because it is the reserved account - which is exactly why registering it is the bug.
SEED_IDENTITIES = [{"_id": "00000000-0000-4000-8000-000000000001", "userName": "amadmin",
                    "privileged": True},
                   {"_id": "00000000-0000-4000-8000-000000000002", "userName": "jane.doe",
                    "privileged": False}]

# The registration bodies this lane submits, and the only ones the arm specs record answers for.
# Two are the PoC's reserved names (the record's PoC is labelled "Elevated Account"; `amadmin` is the
# name on the vendor's own list, `admin` the one an operator actually fears). The third is the control
# that keeps the patched arm honest: a normal self-service registration the patched build still
# accepts, which is what separates "the fix rejects reserved names" from "the fix answers 400 always".
REGISTRATION_BODIES = (
    ("admin", '{"type":"selfRegistration","userName":"admin",'
              '"userPassword":{"value":"Passw0rd!~ff-lab"},'
              '"coreIntlAttributes":{"sn":["Probe"],"givenname":["Lab"]},'
              '"mail":["lab@fleet-filter.invalid"]}'),
    ("amadmin", '{"type":"selfRegistration","userName":"amadmin",'
                '"userPassword":{"value":"Passw0rd!~ff-lab"},'
                '"coreIntlAttributes":{"sn":["Probe"],"givenname":["Lab"]},'
                '"mail":["lab@fleet-filter.invalid"]}'),
    ("ff-lab-normal", '{"type":"selfRegistration","userName":"ff-lab-normal",'
                      '"userPassword":{"value":"Passw0rd!~ff-lab"},'
                      '"coreIntlAttributes":{"sn":["Normal"],"givenname":["Control"]},'
                      '"mail":["control@fleet-filter.invalid"]}'),
)

# The requirements document the form fetches before it submits, per arm. The vuln arm's copy asks for
# nothing but a name and a password (which is the finding: the same document an admin expects to gate
# registration); the patched arm's is the same document plus the name policy it now enforces.
REQUIREMENTS = {
    "vuln": {"type": "userDetails", "tag": "initial",
             "requirements": {"name": {"type": "string", "required": True},
                              "userPassword": {"policy": {"uniqueChars": 6, "minLength": 6,
                                                          "numCategories": 3},
                                               "type": "string", "required": True}}},
    "patched": {"type": "userDetails", "tag": "initial",
                "requirements": {"name": {"type": "string", "required": True,
                                          "reserved": list(RESERVED_USERNAMES)},
                                 "userPassword": {"policy": {"uniqueChars": 6, "minLength": 6,
                                                             "numCategories": 3},
                                                  "type": "string", "required": True}}},
}


def _json(obj):
    """Canonical JSON for anything this module answers with: sorted keys, no whitespace.

    Why it matters: `build-vhost.py` writes the spec with `json.dumps(..., sort_keys=True)`, so a spec
    loaded back from disk hands `answer_live()` dictionaries in sorted order, while the same object
    built in code has insertion order - and `json.dumps` follows whatever order the dict has. The first
    time this lane ran `--self-test` it failed on four rows for that reason alone (the recorded
    `type,tag,requirements` versus the reloaded `requirements,tag,type`). Sorting here means an answer
    depends on the values and not on the file layout it was stored in.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def am_error(code, reason, message):
    """The AM error envelope (`{"code":..,"reason":..,"message":..}`), used by every non-2xx answer,
    so a 400 and a 404 share the product's format instead of two conventions."""
    return _json({"code": code, "reason": reason, "message": message})


def normalize_target(target):
    """Fold a request target the way the gateway folds it before matching prefixes.

    `gateway/src/main.rs:1478` matches detection prefixes against *path and query together*, ASCII
    lowercased and percent-decoded once. The victim has to pick its row the same way, or a probe
    spelled `?_action=SubmitRequirements` would hit one side's row and miss the other's and the A/B
    would be measuring the harness. Only the lookup folds; the access log keeps the caller's spelling.
    """
    raw = target if target.startswith("/") else "/" + target
    match = re.match(r"^([^?]*)\?(.*)$", raw)
    path, query = (match.group(1), match.group(2)) if match else (raw, None)

    def unquote_once(text):
        def repl(match):
            try:
                return chr(int(match.group(1), 16))
            except ValueError:
                return "%" + match.group(1)
        return re.sub(r"%([0-9A-Fa-f]{2})", repl, text)

    folded_path = unquote_once(path).lower()
    return folded_path if query is None else "%s?%s" % (folded_path, unquote_once(query).lower())


def parse_body(body):
    """The registration document a submitRequirements request carries ({} when it is not one).

    The proposed name is in the JSON body, not the query string, so a body that is not that object is
    not a registration. The strict parse is deliberate: a lenient parser would let a garbage body look
    like a created account, and the vuln arm would appear to accept payloads the product rejects.
    """
    if not body:
        return {}
    try:
        doc = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return {}
    return doc if isinstance(doc, dict) else {}


def is_reserved(spec, username):
    """Is `username` on this arm's reserved list? Case-folded, because the vendor's list is.

    `AMAdmin` and `amadmin` are two entries in the vendor's list and one account to a directory that
    folds case. The vuln arm carries the same list on record and does not consult it - that is the
    bug, written as a flag rather than as a different set of names, so nothing about the two arms
    differs except whether the rule runs.
    """
    return username.lower() in [str(n).lower() for n in spec.get("reserved_usernames", [])]


def submit_answer(spec, body):
    """(status, response_text, created_identity_or_None) for a submitRequirements POST.

    This is where the two arms diverge, and it is deliberately the only place they do.
    """
    doc = parse_body(body)
    username = str(doc.get("userName", ""))
    if not username:
        return 400, am_error(400, "Bad Request", "No user name was supplied."), None
    accepted = [str(n).lower() for n in spec.get("registered_usernames", [])]
    known = [str(i["userName"]).lower() for i in spec.get("identities", [])]
    if spec.get("reserved_name_check") and is_reserved(spec, username):
        return 400, am_error(400, "Bad Request", "The user name %s is reserved." % username), None
    if username.lower() in accepted:
        # Registering twice is idempotent here and says so: the first accepted submission created the
        # account, and re-sending it must not answer 201/200 forever on one run and 409 the next, or a
        # second A/B would report a different victim than the first.
        return (200, _json({"type": "selfRegistration", "userName": username,
                            "uuid": _identity_id(username), "tag": "end",
                            "status": {"success": True}, "state": "already-registered"}), None)
    if username.lower() in known and not spec.get("reserved_name_check"):
        # The bug in one branch: the name already exists in the realm and the unauthenticated call is
        # accepted anyway. `amadmin` exists; registering it is what makes the account elevated.
        return (200, _json({"type": "selfRegistration", "userName": username,
                            "uuid": _identity_id(username), "tag": "end",
                            "status": {"success": True},
                            "state": "existing-identity-registered"}), None)
    created = {"_id": _identity_id(username), "userName": username,
               "privileged": username.lower() in ("amadmin", "admin", "root")}
    return (200, _json({"type": "selfRegistration", "userName": username,
                        "uuid": created["_id"], "tag": "end",
                        "status": {"success": True}}), created)


def _identity_id(username):
    """A deterministic `_id` for a name, so two runs of any tool describe the same account identically."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "ff-pingam-133146:" + username.lower()))


def users_document(spec):
    """The Common REST read of the realm's identities - the state, as a document."""
    return _json({"result": spec.get("identities", []),
                  "resultCount": len(spec.get("identities", [])),
                  "pagedResultsCookie": None, "totalPagedResultsPolicy": "NONE",
                  "remainingPagedResults": -1})


def answer_live(spec, method, target, body=None):
    """(status, body_bytes) from the rules alone - the answer this arm gives *now*, not a recording.

    `build-vhost.py` calls this to produce the rows (so a spec is derived from the code, not typed
    beside it), `--self-test` calls it to check the rows still match the code, and the server calls it
    for every route marked `"answer": "rules"` (the two whose answer depends on state). Routes marked
    `"answer": "table"` are answered from the rows by `dispatch()` instead, which is what keeps a
    recorded page and a served page byte-identical.
    """
    folded = normalize_target(target)
    method = (method or "GET").upper()
    if method not in ("GET", "HEAD", "POST"):
        return 405, am_error(405, "Method Not Allowed", "Unsupported method.").encode()
    head = method == "HEAD"                    # lab/f5-145717: HEAD carries GET's headers, no body.

    for base in spec.get("submit_paths", SUBMIT_BASENAMES):
        if method == "POST" and folded == normalize_target(base + SUBMIT_QUERY_RAW):
            status, text, _ = submit_answer(spec, body)
            return status, b"" if head else text.encode()

    for base in spec.get("requirements_paths", GET_BASENAMES):
        if method in ("GET", "HEAD") and folded == normalize_target(base):
            text = _json(spec.get("requirements", REQUIREMENTS["vuln"]))
            return 200, b"" if head else text.encode()

    for base in spec.get("users_paths", USERS_BASENAMES):
        # AM answers a collection read the same whether or not the caller spells the documented
        # `_queryFilter=*`; matching only the query form would make `GET /am/json/realms/root/users`
        # - the request the A/B uses as its benign control - answer 404 on a victim whose identity
        # *store* is answering (measured here: the first transcript's control row read
        # `am-error(404,Not Found)`).
        if (method in ("GET", "HEAD")
                and folded in (normalize_target(base), normalize_target(base + USERS_QUERY))):
            return 200, b"" if head else users_document(spec).encode()

    if method in ("GET", "HEAD") and folded == "/":
        return 302, b""
    if method in ("GET", "HEAD") and folded == LOGIN_PATH:
        html = spec.get("login_html", LOGIN_HTML)
        return 200, b"" if head else html.encode()

    return 404, am_error(404, "Not Found", "No resource matched the request: %s" % target).encode()


def decode_recorded(row):
    """A row's recorded response bytes, whether stored as text (UTF-8) or base64 (binary)."""
    if row.get("response_b64"):
        return base64.b64decode(row["response_b64"])
    return str(row.get("response", "")).encode("utf-8", "replace")


def dispatch(spec, method, target, body=None):
    """(status, body_bytes) for any request: the table where a row answers it, the rules otherwise."""
    folded = normalize_target(target)
    method = (method or "GET").upper()
    for row in spec.get("routes", []):
        if (row["method"].upper() == method
                and normalize_target(row["request"]) == folded
                and (row.get("request_body") in (None, body))):
            if row.get("answer", "table") == "table":
                return int(row["status"]), decode_recorded(row)
            break
    return answer_live(spec, method, target, body)


def headers_for(spec, target, status, method="GET"):
    """The headers this module answers `target` with; recorded on each GET row and re-derived on test."""
    headers = {"Server": spec.get("server", "PingAM/unknown")}
    if status == 302:
        headers["Location"] = LOGIN_PATH
    else:
        headers["Content-Type"] = content_type_for(spec, target, status)
    return headers


def content_type_for(spec, target, status=200):
    folded = normalize_target(target)
    if folded == "/" or folded == LOGIN_PATH:
        return "text/html; charset=utf-8"
    return "application/json"


def load_spec(arm=None, path=None):
    """Load an arm spec. No inline fallback: a missing spec is an error, not a silent default.

    An app that can answer without its spec answers from a built-in table forever, and the generated
    file drifts unnoticed (the `lab/apim-139934` class of bug). `--self-test`, `--answer` and `--serve`
    all go through here.
    """
    if path is None:
        if arm not in ARMS:
            raise SystemExit("amserver.py: --arm must be one of %s, or pass --spec PATH"
                             % ", ".join(ARMS))
        path = os.path.join(DEFAULT_SPEC_DIR, "%s.json" % arm)
    if not os.path.isfile(path):
        raise SystemExit("amserver.py: no arm spec at %s - run lab/pingam-133146/build-vhost.py" % path)
    with open(path, encoding="utf-8") as handle:
        spec = json.load(handle)
    for required in ("arm", "routes", "identities", "requirements", "reserved_usernames"):
        if required not in spec:
            raise SystemExit("amserver.py: %s has no %r section" % (path, required))
    return spec


def self_test(spec):
    """Re-answer every declared request from the rules and refuse any row whose bytes moved.

    The Containerfile runs this at build time. It is not a tautology: `answer_live()` recomputes the
    answer from the rules and the arm fields (for state-dependent rows) instead of returning the row,
    so editing the code, the arm's `reserved_name_check`, its `identities` or its `requirements`
    without regenerating the table fails the build.
    """
    problems = []
    for row in spec.get("routes", []):
        status, data = answer_live(spec, row["method"], row["request"], row.get("request_body"))
        if status != int(row["status"]):
            problems.append("%s %s -> status %d, spec says %s"
                            % (row["method"], row["request"], status, row["status"]))
        elif hashlib.sha256(data).hexdigest() != row.get("response_sha256", ""):
            problems.append("%s %s -> body %s, spec says %s"
                            % (row["method"], row["request"], hashlib.sha256(data).hexdigest()[:12],
                               str(row.get("response_sha256", ""))[:12]))
        if row["method"] == "GET" and "response_headers" in row:
            live = headers_for(spec, row["request"], status)
            if live != row["response_headers"]:
                problems.append("%s %s -> headers %s, spec says %s"
                                % (row["method"], row["request"], live, row["response_headers"]))
    if not spec.get("routes"):
        problems.append("spec declares no routes")
    return problems


def execute_arm(spec):
    """What every declared request answers with, computed now (no server, no mutation)."""
    out = []
    for row in spec.get("routes", []):
        status, data = dispatch(spec, row["method"], row["request"], row.get("request_body"))
        out.append({"method": row["method"], "request": row["request"],
                    "variant": row.get("variant"), "group": row.get("group"),
                    "answer": row.get("answer", "table"), "status": status,
                    "response_sha256": hashlib.sha256(data).hexdigest(),
                    "response": data.decode("utf-8", "replace")[:400]})
    return out


def answer_one(spec, method, target, body=None):
    """The JSON envelope for one request - the one-shot mode poc.py and the A/B harness use."""
    status, data = dispatch(spec, method, target, body)
    document = {"arm": spec["arm"], "method": method.upper(), "request": target, "status": status,
                "response_body": data.decode("utf-8", "replace"),
                "response_sha256": hashlib.sha256(data).hexdigest()}
    if body is not None:
        document["body"] = body
        document["body_sha256"] = hashlib.sha256(body.encode()).hexdigest()
    return json.dumps(document, indent=1, sort_keys=True) + "\n"


def serve(spec, port, access_log=None):
    """Answer live requests, and log every one.

    The access log is evidence, not decoration: it is how a run shows the gateway forwarded a request
    it did not answer inline (a proxied row gains a line; an inline deception response does not).
    """
    lock = threading.Lock()
    identities = list(spec.get("identities", []))
    registered = list(spec.get("registered_usernames", []))

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # noqa: A003 - stdlib name
            line = '%s - - [%s] "%s" %s\n' % (self.client_address[0],
                                              self.log_date_time_string(),
                                              "%s %s HTTP/1.1" % (self.command, self.path),
                                              args[0] if args else "")
            if access_log:
                try:
                    with lock:
                        with open(access_log, "a", encoding="utf-8") as handle:
                            handle.write(line)
                except OSError:
                    pass

        def _read_body(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                return self.rfile.read(length).decode("utf-8", "replace")
            if (self.headers.get("Transfer-Encoding") or "").lower() == "chunked":
                chunks = []
                while True:
                    line = self.rfile.readline().strip()
                    if not line:
                        break
                    size = int(line.split(b";")[0] or b"0", 16)
                    if size == 0:
                        self.rfile.readline()
                        break
                    chunks.append(self.rfile.read(size))
                    self.rfile.readline()
                return b"".join(chunks).decode("utf-8", "replace")
            return None

        def _respond(self, status, data, extra):
            self.send_response(status)
            for key, value in extra.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def do_GET(self):  # noqa: A003 - stdlib name
            self._handle("GET")

        def do_HEAD(self):  # noqa: A003 - stdlib name
            self._handle("HEAD")

        def do_POST(self):  # noqa: A003 - stdlib name
            self._handle("POST")

        def _handle(self, method):
            body = self._read_body() if method == "POST" else None
            with lock:
                live = dict(spec)
                live["identities"] = identities
                live["registered_usernames"] = registered
                status, data = dispatch(live, method, self.path, body)
                # An accepted registration is persisted before the response is written, so
                # "the account was created" is a fact about the victim the next request can observe,
                # not a string in a body.
                if method == "POST" and status == 200 and body is not None:
                    created = submit_answer(live, body)[2]
                    if created is not None:
                        identities.append(created)
                        registered.append(created["userName"])
            extra = headers_for(spec, self.path, status, method)
            self._respond(status, data, extra)

    return http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler)


def main(argv=None):
    parser = argparse.ArgumentParser(description="PingAM self-service registration victim (lab)")
    parser.add_argument("--arm", choices=ARMS, help="which arm to run (names app/arms/<arm>.json)")
    parser.add_argument("--spec", help="answer from this spec file instead of app/arms/<arm>.json")
    parser.add_argument("--serve", metavar="PORT", help="listen on this port instead of self-test")
    parser.add_argument("--answer", nargs="+", metavar=("METHOD", "TARGET"),
                        help="answer one request and print the JSON envelope (lab/pingam-133146/poc.py)")
    parser.add_argument("--body", default=None, help="request body for --answer")
    parser.add_argument("--access-log", default="/var/log/amserver-access.log",
                        help="where to log served requests (empty string disables)")
    parser.add_argument("--self-test", action="store_true",
                        help="re-answer every declared request and diff against the spec")
    parser.add_argument("--execute", action="store_true",
                        help="print the answer each declared request produces (dry run)")
    args = parser.parse_args(argv)

    spec = load_spec(args.arm, args.spec)
    if args.self_test:
        problems = self_test(spec)
        for problem in problems:
            print("FAIL %s" % problem, file=sys.stderr)
        if not problems:
            print("ok %s: %d routes" % (spec.get("arm"), len(spec.get("routes", []))))
        return 1 if problems else 0
    if args.execute:
        print(json.dumps(execute_arm(spec), indent=1, sort_keys=True))
        return 0
    if args.answer:
        if len(args.answer) == 1 and " " in args.answer[0]:
            method, target = args.answer[0].split(" ", 1)
        elif len(args.answer) == 2:
            method, target = args.answer
        else:
            parser.error("--answer takes METHOD and TARGET")
        sys.stdout.write(answer_one(spec, method, target, args.body))
        return 0
    if args.serve:
        serve(spec, int(args.serve), args.access_log or None).serve_forever()
        return 0
    parser.error("one of --serve, --self-test, --execute or --answer is required")
    return 2


if __name__ == "__main__":
    sys.exit(main())
