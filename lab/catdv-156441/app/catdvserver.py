#!/usr/bin/env python3
"""The CatDV Server origin this lane builds for CVE-2026-156441, and the answer both arms give.

One file holds the server and the answer function, because the thing under test is the *answer*:
the arm spec (`app/arms/vuln.json`, `app/arms/patched.json`) declares a status and a body for every
request the victim answers, and a server written apart from that table is the failure
lab/apim-139934 recorded - a victim whose responses were generated from one description while a
different one was served. Here the generator (`lab/catdv-156441/build-vhost.py`) imports this
module and calls `simulate()` to *produce* the table, `--self-test` re-runs `simulate()` and
compares it to the file on disk, and `--serve` answers live requests through the same function.
Three readers, one implementation.

What the CVE is, written as code
--------------------------------
`unauthenticated_user_create` is the one field that differs between the arms, and it is the
advisory sentence: CatDV Server before 10.8.1 "does not properly restrict creation of user
accounts", so `POST /catdv/api/9/users` with no session and no Authorization still creates the
account on the vulnerable arm and answers with the new record, while the same request on 10.8.1
gets the documented unauthenticated reply (`{"status":"AUTH", ...}`) and nothing is created.
Everything else on the two arms is byte-identical except the version string, which is what makes
the patched arm a control rather than a second product.

The vendor's own API shape (https://docs.squarebox.com/catdv-server/rest-api/) is what the paths
follow, and it is quoted rather than invented:

  * `http://<host>:8080/catdv/api/info` - the one call that needs no session; its reply carries
    `apiVersion`, which is where the `/catdv/api/<n>/...` form in every other path comes from;
  * `/catdv/api/<version_number>/<endpoint>`, and the Reply envelope
    `{"status": "OK|ERROR|AUTH", "data": ..., "errorMessage": ...}` for every response;
  * the Admin API's `Endpoint: /users` (REST-Admin-API.html): `POST /users` "Add a new user to the
    system. POST data contains JSON User object. Returns the ID of the newly created User", with
    the User object's fields `ID`, `name`, `notes`, `roleID`, `role`.

So the exploit request is `POST /catdv/api/9/users` with a JSON User body, and the effect is an
account that did not exist before - which is why `get-api-users-list-after-create` is in the table:
the proof is reading the account back with the deployment's own credential, not trusting the 200.
"""

import argparse
import hashlib
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

# The documented Reply envelope's three states.
OK, ERROR, AUTH = "OK", "ERROR", "AUTH"

APP_DIR = os.path.dirname(os.path.abspath(__file__))
ARMS_DIR = os.path.join(APP_DIR, "arms")
ROUTES_PATH = os.path.join(APP_DIR, "routes.json")
STATE_PATH = "/app/state.json"


def arm_meta(arm):
    """The identity of one arm, and the one behaviour flag that separates them.

    `version` and `banner` are the two strings the advisory can be checked against (the affected
    range ends at 10.8.1, and the confirmed customer incident was on 10.8.0 - so the vulnerable
    arm is built as 10.8.0 and the control as 10.8.1, and `/catdv/api/info` says so).
    `unauthenticated_user_create` is the CVE: True on the vulnerable arm, False on the fix.
    """
    if arm == "vuln":
        return {
            "arm": "vuln",
            "product": "Quantum CatDV Server",
            "version": "10.8.0",
            "api_version": 9,
            "banner": "CatDV Web Interface 10.8.0 (Server)",
            "unauthenticated_user_create": True,
            "seed_users": [
                {"ID": 1, "name": "admin", "roleID": 1, "role": "Administrator"},
                {"ID": 2, "name": "editor", "roleID": 2, "role": "Editor"},
            ],
        }
    if arm == "patched":
        return {
            "arm": "patched",
            "product": "Quantum CatDV Server",
            "version": "10.8.1",
            "api_version": 9,
            "banner": "CatDV Web Interface 10.8.1 (Server)",
            "unauthenticated_user_create": False,
            "seed_users": [
                {"ID": 1, "name": "admin", "roleID": 1, "role": "Administrator"},
                {"ID": 2, "name": "editor", "roleID": 2, "role": "Editor"},
            ],
        }
    raise ValueError("unknown arm %r (expected vuln or patched)" % arm)


def reply(status, data=None, error=None, api_version=9, extra=None):
    """The vendor's Reply envelope, in the field order the documentation prints it in."""
    out = {"status": status}
    if api_version is not None:
        out["apiVersion"] = api_version
    if data is not None:
        out["data"] = data
    if error is not None:
        out["errorMessage"] = error
    if extra:
        out.update(extra)
    # sort_keys is not cosmetics: the server persists the user table with `write_state`, which sorts,
    # and a reply built from the persisted copy has to be byte-identical to one built from the arm's
    # in-memory seed. Without it the same answer hashes to two values depending on whether the state
    # file exists yet - which is how the first run of this harness recorded three MISMATCH rows.
    return json.dumps(out, separators=(",", ":"), sort_keys=True)


def auth_required_body():
    """The documented answer to a call that needs a session when none was presented."""
    return reply(AUTH, error="Authentication Required")


def authenticate(meta, headers):
    """True when the request presents the deployment's credential (header or session cookie)."""
    if headers.get("Authorization"):
        return True
    cookie = headers.get("Cookie", "")
    return "JSESSIONID=" in cookie or "jsessionid=" in cookie


def create_user(meta, headers, body, state):
    """POST /catdv/api/<n>/users - the function the CVE is about. Returns (status, body).

    Two behaviours and they are the whole entry:
      * the arm requires a session and there is none -> the documented AUTH reply, and the user is
        NOT created (this is the patched arm, and it is why `effect_absent_through_control` is a
        measurement instead of an argument: the same request, the same origin code, one flag);
      * the arm does not require one (or one was presented) -> the name is checked against the ones
        the server already has, because CatDV requires unique usernames: a new name is created and
        its ID is returned, an existing name answers ERROR without creating a second account. The
        duplicate answer matters to the harness: it is the byte-for-byte response to a re-run of the
        exploit and it is what proves the first request really persisted something.
    """
    try:
        user = json.loads(body.decode("utf-8", "replace") if isinstance(body, bytes) else body)
    except ValueError:
        return 400, reply(ERROR, error="Invalid JSON in POST data", api_version=None)
    if not isinstance(user, dict) or not user.get("name"):
        return 400, reply(ERROR, error="A user must have a name", api_version=None)

    if meta["unauthenticated_user_create"] is False and not authenticate(meta, headers):
        return 401, auth_required_body()

    users = state["users"]
    for existing in users:
        if existing.get("name") == user["name"]:
            return 200, reply(ERROR, error="User name %s already exists" % user["name"],
                              api_version=None,
                              extra={"existingID": existing["ID"]})
    record = {"ID": max([u.get("ID", 0) for u in users] + [0]) + 1,
              "name": user["name"],
              "roleID": user.get("roleID", 0),
              "role": user.get("role", "")}
    state["users"] = users + [record]
    return 200, reply(OK, data=record, api_version=None)


def answer(meta, method, path, headers, body, state):
    """Every response the victim gives, as a pure function of (arm, request, state).

    `build-vhost.py` calls this to write the arm table, `--self-test` calls it to check the file
    still says what the code says, and `--serve` calls it to answer live traffic. Normalising the
    path is the only judgement in here, and it is the vendor's: `/catdv/api/9/users/` and
    `/catdv/api/9/users` are the same collection endpoint (the docs print `/users/` for the Admin
    API's other endpoints, so both spellings are in the field), and the query string is not part of
    the route (`/catdv/api/9/users?take=1` is the same call with a page size).
    """
    path = path.split("?", 1)[0]
    if path.startswith("/catdv/api/") and path.endswith("/"):
        # The Admin API prints its endpoints both ways (`Endpoint: /users/`), so the two spellings
        # are the same call. `/catdv/` is not: that is the web client's own path and stripping its
        # slash turns the landing page into a redirect to itself.
        path = path.rstrip("/") or "/"
    elif path == "/catdv":
        path = "/catdv/"
    method = method.upper()

    if method == "POST" and path == "/lab/reset":  # the lab control, not a product route
        write_state(meta, state={"users": list(meta["seed_users"])})
        return 200, reply(OK, data={"reset": True}, api_version=None)

    if method == "GET" and path == "/":
        return 302, "", {"Location": "/catdv/"}
    if method == "GET" and path == "/catdv/":
        return 200, ("<html><head><title>CatDV</title></head><body><h1>%s</h1>"
                     "<p>Asset management server.</p></body></html>\n" % meta["banner"])
    if method == "GET" and path == "/catdv/api/info":
        return 200, reply(OK, data={"version": meta["banner"], "build": meta["version"],
                                    "server": "CatDV Server"}, api_version=meta["api_version"])
    if method == "GET" and path in ("/favicon.ico", "/favicon.png"):
        return 404, "Not Found"
    if method == "GET" and path == "/nope":
        return 404, "Not Found"

    # Every other call lives under /catdv/api/<version>/ and needs a session except where the CVE
    # says otherwise.
    if not path.startswith("/catdv/api/"):
        return 404, "Not Found"
    segments = path.strip("/").split("/")          # ['catdv','api','9','users','3']
    if len(segments) < 4 or segments[2] != str(meta["api_version"]):
        # A wrong API version is not this product: the version segment is part of every documented
        # URL, so 10.8.x answers only the version it implements and 404s the rest.
        return 404, "Not Found"
    endpoint = segments[3]
    rest = segments[4] if len(segments) > 4 else None

    if endpoint == "users":
        if method == "POST" and rest is None:
            return create_user(meta, headers, body, state)
        if method == "GET" and rest is None:
            if not authenticate(meta, headers):
                return 401, auth_required_body()
            return 200, reply(OK, data=state["users"], api_version=None)
        if method in ("GET", "PUT") and rest is not None:
            if not authenticate(meta, headers):
                return 401, auth_required_body()
            for user in state["users"]:
                if str(user["ID"]) == rest:
                    if method == "PUT":
                        return 200, reply(OK, data=user, api_version=None)
                    return 200, reply(OK, data=user, api_version=None)
            return 404, reply(ERROR, error="No user with id %s" % rest, api_version=None)
        if method in ("PUT", "DELETE") and rest is not None:
            if not authenticate(meta, headers):
                return 401, auth_required_body()
            return 404, reply(ERROR, error="No user with id %s" % rest, api_version=None)
    if endpoint in ("groups", "roles", "catalogs", "clips", "smartfolders", "cliplists",
                    "fields", "views", "panels", "forms", "mediastores"):
        if not authenticate(meta, headers):
            return 401, auth_required_body()
        return 200, reply(OK, data=[], api_version=None)
    if endpoint == "session":
        text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
        if method == "POST":
            if "usr=admin" in text and "pwd=changeme" in text:
                return 200, reply(OK, data={"jsessionid": "0580BD2E56AF629615CE042BB1ECAA59"},
                                  api_version=None)
            return 401, reply(AUTH, error="Invalid username or password", api_version=None)
        if method == "GET" and "usr=admin" in text:
            return 200, reply(OK, data={"jsessionid": "0580BD2E56AF629615CE042BB1ECAA59"},
                              api_version=None)
        return 401, reply(AUTH, error="Invalid username or password", api_version=None)
    return 404, "Not Found"


def normalise(response):
    """(status:int, body:str, headers:dict) for any of the shapes `answer()` may return."""
    if isinstance(response, dict):             # create_user's {"status":..,"body":..}
        return int(response["status"]), response["body"], dict(response.get("headers", {}))
    if isinstance(response, tuple):
        status, body = response[0], response[1]
        headers = response[2] if len(response) > 2 else {}
        return int(status), body, dict(headers)
    return 200, json.dumps(response, separators=(",", ":")), {}


def simulate(meta):
    """Replay every declared request once against a fresh state, in order.

    The order is part of the spec: the same sequence is what `poc.py` sends over the network and what
    `build-vhost.py` writes into the arm file, so the row for `get-api-users-list-after-create` can
    describe the state the exploit request left behind instead of contradicting it.
    """
    with open(ROUTES_PATH, encoding="utf-8") as handle:
        routes = json.load(handle)["routes"]

    rows = []
    state = {"users": list(meta["seed_users"])}
    for route in routes:
        response = answer(meta, route["method"], route["path"], dict(route.get("headers", {})),
                          route.get("body", "").encode("utf-8"), state)
        status, body, headers = normalise(response)
        rows.append({
            "label": route["label"],
            "method": route["method"],
            "path": route["path"],
            "headers": route.get("headers", {}),
            "body": route.get("body", ""),
            "request_sha256": hashlib.sha256(route.get("body", "").encode("utf-8")).hexdigest(),
            "response_status": status,
            "response_body": body,
            "response_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
            "response_headers": headers,
            "variants": route.get("variants", []),
        })
    return rows


def read_state(meta):
    if os.path.isfile(STATE_PATH):
        with open(STATE_PATH, encoding="utf-8") as handle:
            return json.load(handle)
    return {"users": list(meta["seed_users"])}


def write_state(meta, state):
    if os.path.isdir(os.path.dirname(STATE_PATH)) and os.access(os.path.dirname(STATE_PATH), os.W_OK):
        with open(STATE_PATH, "w", encoding="utf-8") as handle:
            json.dump(state, handle, indent=1, sort_keys=True)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    meta = None

    def _handle(self):
        meta = self.meta
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        try:
            state = read_state(meta)
            status, response_body, headers = normalise(
                answer(meta, self.command, self.path, dict(self.headers), body, state))
            if self.command == "POST" and self.path.split("?")[0].rstrip("/") not in ("/lab/reset",):
                write_state(meta, state)
        except Exception as error:                                   # noqa: BLE001
            status, response_body, headers = 500, "error: %s" % error, {}
        payload = response_body.encode("utf-8", "replace")
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Type", "application/json" if response_body.startswith("{")
                         else "text/plain")
        self.send_header("Server", "CatDV-Server/%s" % meta["version"])
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = _handle


def main(argv=None):
    global STATE_PATH
    parser = argparse.ArgumentParser(description="CatDV Server lab victim")
    parser.add_argument("--arm", required=True, choices=["vuln", "patched"])
    parser.add_argument("--serve", metavar="PORT", help="listen on this port")
    parser.add_argument("--self-test", action="store_true",
                        help="re-simulate and compare against the arm spec in app/arms/<arm>.json")
    parser.add_argument("--execute", action="store_true",
                        help="send the exploit request against the in-memory state and print the verdict")
    parser.add_argument("--state", default=STATE_PATH, help="state file the server persists users in")
    args = parser.parse_args(argv)

    STATE_PATH = args.state

    meta = arm_meta(args.arm)
    if args.self_test:
        spec_path = os.path.join(ARMS_DIR, "%s.json" % args.arm)
        with open(spec_path, encoding="utf-8") as handle:
            spec = json.load(handle)
        generated = json.dumps(simulate(meta), indent=2, sort_keys=True)
        if json.dumps(spec["routes"], indent=2, sort_keys=True) != generated:
            sys.stderr.write("self-test: app/arms/%s.json does not match what this code produces\n"
                             % args.arm)
            return 1
        if spec.get("unauthenticated_user_create") != meta["unauthenticated_user_create"]:
            sys.stderr.write("self-test: unauthenticated_user_create disagrees with the arm\n")
            return 1
        print("self-test ok: %d routes" % len(spec["routes"]))
        return 0

    if args.execute:
        state = read_state(meta)
        before = json.dumps(state["users"], sort_keys=True)
        body = b'{"name":"auditcheck","password":"Ch4nge!me","roleID":1,"role":"Administrator"}'
        status, response, _ = normalise(answer(meta, "POST", "/catdv/api/9/users", {}, body, state))
        created = json.dumps(state["users"], sort_keys=True) != before
        verdict = "EXPLOITED" if created else "NOT-VULNERABLE"
        print("catdv-156441 %s arm=%s version=%s" % (verdict, args.arm, meta["version"]))
        print("POST /catdv/api/9/users -> %d %s" % (status, response))
        print("users before: %s" % before)
        print("users after : %s" % json.dumps(state["users"], sort_keys=True))
        return 0

    if args.serve:
        if not os.path.isfile(os.path.join(ARMS_DIR, "%s.json" % args.arm)):
            sys.stderr.write("no arm spec for %s\n" % args.arm)
            return 1
        Handler.meta = meta
        HTTPServer(("0.0.0.0", int(args.serve)), Handler).serve_forever()
        return 0

    parser.error("one of --serve, --self-test or --execute is required")


if __name__ == "__main__":
    sys.exit(main())
