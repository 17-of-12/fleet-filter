#!/usr/bin/env python3
r"""The CVE-2026-0342 victim: a PAN-OS management/GlobalProtect surface, answered by one file.

    python3 panos.py --arm vuln   --port 8128            # serves /app/arms/vuln.json
    python3 panos.py --arm patched --port 8129           # serves /app/arms/patched.json
    python3 panos.py --arm vuln --spec ../tmp/arms/vuln.json --access-log -
    python3 panos.py --arm vuln --self-test              # answer every fixture, no socket

`app/panos.py` is the half of the appliance that can be built: the HTTP surface, answering exactly the
routes `lab/panos-0342/build-vhost.py` generates from the store entry, with the arm's version on every
reply and the arm's behaviour behind one flag. The other half - that a real 11.2.16-h3 accepts a
response whose signature it never checked - is argued by the patched twin rather than asserted, which
is what `lab/apps/pan-os.md` tells the next session and what `lab/exploits/CVE-2026-0342/manifest.json`
records as the half of the proof this pair carries.

Everything an answer depends on comes from the arm spec (`/app/arms/<arm>.json`, or `--spec PATH`): the
version, the Server header, the IdP key, the page bodies, the route table and the SAML response bodies
themselves. Nothing here hardcodes a path, a body or a version, so the store entry stays the only place
those claims are written - which is why this file contains almost no strings and why `--self-test` can
prove both arms from the spec alone.

Why not nginx: see build-vhost.py. In short - the bug is a missing check on the *body*, so the victim
has to read the body to have the bug; a vhost that returns a canned body cannot tell a signed assertion
from a forged one, which is the lab/f5-145717 `--check`-that-compared-nothing failure in another shape.

Why Python and not Apache: lab/dotnet-142748's note is the precedent - on this host `php -S` and
`php -r` are blocked by open_basedir (that lane's friction-82), and the project's gateway is itself an
HTTP/1.1 server binary rather than a distro image. Python 3.12-alpine is the distroless-equivalent
choice: one dependency (the interpreter), an access log in the format `bin/lab-session.py` parses, and
no vhost language to get wrong.
"""
import argparse
import importlib
import hashlib
import http.server
import json
import os
import socket
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LAB_DIR = os.path.dirname(HERE)


def _import_saml():
    """Put the lab's SAML directory on sys.path and import `sign` from it.

    Two layouts have to work with one file: the checkout's (`lab/panos-0342/app/panos.py`, so the
    sibling is `lab/panos-0342/saml`) and the image's (`/app/panos.py`, so the sibling is `/saml`,
    which the Containerfile does not ship - it ships `/app/saml`). Looking the directory up instead of
    assuming one parent is what lets the Containerfile's own `RUN python /app/panos.py --self-test`
    import the same `sign` the checkout uses; the first version hardcoded `dirname(dirname(__file__))`
    and the image build died with `ModuleNotFoundError: No module named 'sign'`.
    """
    for candidate in (os.path.join(LAB_DIR, "saml"), os.path.join(HERE, "saml"), "/app/saml"):
        if os.path.isdir(candidate):
            if candidate not in sys.path:
                sys.path.insert(0, candidate)
            break
    return importlib.import_module("sign")


sign = _import_saml()                                 # the lab's one SAML parsing/signing rule

# `--arm` is the only thing that distinguishes the two containers, and it is baked in as PANOS_ARM by
# the Containerfile; the spec it points at carries the version and the verify flag.
DEFAULT_ARM = "vuln"


class Appliance:
    """The arm's whole behaviour: read the spec, answer the request."""

    def __init__(self, spec):
        self.spec = spec
        self.arm = spec["arm"]
        self.routes = spec["routes"]
        self.folded = {path.lower(): path for path in self.routes}

    # -- the SAML decision, which is the whole CVE ----------------------------------------------------
    def saml(self, body):
        """(status, page) for a request carrying `body` as its form body."""
        xml = sign.response_xml(body)
        if xml is None:
            # No assertion to consume: the portal page, which is what the product serves when the ACS
            # URL is opened instead of posted to. The vulnerability cannot apply to nothing.
            return 200, "login"
        if self.spec["verify_signature"] and not sign.verifies(xml):
            return 400, "saml_invalid"
        # An unpatched build hands out the session before it looks at the assertion, so this is what an
        # exploit reads back: the portal's own success line, quoted from the exploit reports.
        return 200, "saml_success"

    def session_for(self, body):
        """The session id the portal would set, derived from the assertion it just accepted."""
        xml = sign.response_xml(body)
        if xml is None:
            return "0" * 16
        return hashlib.sha256((self.spec["idp_key_b64"] + xml).encode("utf-8")).hexdigest()[:16]

    def declared_response(self, path, method, body, target=None):
        """The (status, page) the spec predicts for this exact request, or None if it is not declared.

        Answering declared requests from the spec - rather than recomputing them - is what makes
        `poc.py --check` a comparison of identical strings instead of two parsers guessing alike.

        `target` is the raw request target and `path` is that target with the query removed; the query
        comparison needs the former and the route lookup the latter. Passing `path` to both, as the
        first version did, meant a declared GET-with-query fixture (`/SAML20/SP/ACS?SAMLResponse=...`,
        the redirect binding) never matched its own answer and the arm served the portal page instead -
        so the vuln arm's own `--check` flagged it. `poc.py check` on 2026-12-10 is what caught it.
        """
        target = path if target is None else target
        for answer in self.routes[path].get("answers", []):
            request = answer["request"]
            if request["method"] != method:
                continue
            if method == "POST":
                declared = self.spec["saml_responses"].get(request.get("body_ref", ""))
                if declared == body:
                    return answer["response"]["status"], answer["response"]["page"]
            elif request.get("query") is not None and ("?" + request["query"]) in target:
                return answer["response"]["status"], answer["response"]["page"]
        return None

    def answer(self, method, target, body=""):
        """(status, content_type, body, extra_headers) for any request this victim can receive."""
        path = target.split("?")[0]
        route = self.routes.get(path) or self.routes.get(self.folded.get(path.lower(), ""))
        if route is None:
            # A path the store does not declare, on a host whose declared surface is SAML and
            # GlobalProtect: the platform's generated 404 page (Apache's shape, not nginx's).
            page = "not_found"
            status = 404
            headers = {}
        elif route["kind"] == "acs":
            declared = self.declared_response(path, method, body, target)
            status, page = declared if declared else self.saml(body)
            headers = {"Set-Cookie": "PHPSESSID=%s; path=/; secure" % self.session_for(body)} \
                if page == "saml_success" else {}
        else:
            status, page = route["default"]["status"], route["default"]["page"]
            headers = {}
        page_spec = self.spec["pages"][page]
        return status, page_spec["content_type"], page_spec["body"], headers

    def log_line(self, method, target, status, length, peer):
        """Common log format, because `bin/lab-session.py:266` parses `"METHOD TARGET` out of it, and a
        victim that logs a *normalised* path is what made CVE-2021-41773's first A/B credit a signature
        for catching nothing. The raw request target is logged, never a decoded one."""
        stamp = time.strftime("%d/%b/%Y:%H:%M:%S %z")
        return '%s - - [%s] "%s %s HTTP/1.1" %d %d' % (peer, stamp, method, target, status, length)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "PAN-OS"     # replaced per arm by version_string() below
    sys_version = ""

    def version_string(self):         # noqa: A003 - BaseHTTPRequestHandler's own hook
        """`Server: PAN-OS/11.2.16-h3`, the arm's own identity, on every reply.

        Setting this instead of adding a `Server` header by hand: send_response() emits its own from
        here, so hand-adding one produced two Server lines on every response.
        """
        return self.server.appliance.spec["server"]

    def log_message(self, fmt, *args):  # noqa: A003 - http.server's own hook; the access log is ours
        pass

    def write_access_log(self, method, target, status, length):
        handle = getattr(self.server, "access_log", None)
        if handle is None:
            return
        with self.server.log_lock:
            handle.write(self.server.appliance.log_line(method, target, status, length,
                                                         self.client_address[0]) + "\n")
            handle.flush()

    def respond(self, method, body=""):
        status, content_type, payload, headers = self.server.appliance.answer(method, self.path, body)
        payload_bytes = payload.encode("utf-8") if method != "HEAD" else b""
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload_bytes)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        if payload_bytes:
            self.wfile.write(payload_bytes)
        self.write_access_log(self.command, self.path, status, len(payload.encode("utf-8")))

    def do_GET(self):                    # noqa: N802
        self.respond("GET")

    def do_HEAD(self):                   # noqa: N802
        self.respond("HEAD")

    def do_POST(self):                   # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        # The redirect binding puts the assertion in the query string with an empty body; merge it in
        # the same way build-vhost does, so a GET-shaped POST and a query-shaped one agree.
        if not body and "?" in self.path:
            body = self.path.split("?", 1)[1]
        self.respond("POST", body)


def build_server(spec, address, log_path=None):
    http.server.HTTPServer.allow_reuse_address = True
    http.server.HTTPServer.address_family = socket.AF_INET
    server = http.server.HTTPServer(address, Handler)
    server.appliance = Appliance(spec)
    server.log_lock = threading.Lock()
    server.access_log = None
    if log_path == "-":
        server.access_log = sys.stdout
    elif log_path:
        os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
        server.access_log = open(log_path, "a", encoding="utf-8")
    return server


def load_spec(root, arm):
    path = os.path.join(root, "arms", "%s.json" % arm)
    if not os.path.exists(path):
        sys.exit("no arm spec at %s - the image carries /app/arms/<arm>.json; locally run "
                 "lab/panos-0342/build-vhost.py to make tmp/arms/<arm>.json" % path)
    with open(path) as handle:
        return json.load(handle)


def self_test(spec):
    """Answer every SAML body the spec declares and check the answers against the spec's own table.

    The Containerfile's RUN line runs this for the arm being built: the check that the image's
    *behaviour*, not only its files, is the generated one - lab/acronis-87887's `php -l` and
    lab/dotnet-142748's `nginx -t` + `grep -q NEMESIIS-RCE:` assertions collapsed into a command that
    runs the code. It also asserts the arm-specific behaviour, which is the claim the manifest makes:
    the vuln arm accepts everything, the patched arm accepts only what the IdP key signs.
    """
    appliance = Appliance(spec)
    rows = []
    for slug, body in sorted(spec["saml_responses"].items()):
        predicted = None
        for _path, route in sorted(spec["routes"].items()):
            if route["kind"] != "acs":
                continue
            for answer in route["answers"]:
                if answer["request"].get("body_ref") == slug:
                    predicted = answer["response"]
                    break
            if predicted:
                break
        status, page = appliance.saml(body)
        rows.append((slug, status, page, predicted))

    for slug, status, page, predicted in rows:
        agree = predicted and (predicted["status"], predicted["page"]) == (status, page)
        print("%-8s %-15s -> %3d %-13s%s" % (spec["arm"], slug, status, page,
                                             "" if agree else "   SPEC DISAGREES"))
    mismatch = sum(1 for slug, status, page, predicted in rows
                   if not (predicted and (predicted["status"], predicted["page"]) == (status, page)))

    if spec["verify_signature"]:
        signed = [row for row in rows if row[0].startswith("signed")]
        other = [row for row in rows if not row[0].startswith("signed")]
        behaviour = all(r[1] == 200 for r in signed) and all(r[1] == 400 for r in other)
        detail = ("signed assertions accepted=%s, forged/unsigned rejected=%s"
                  % (all(r[1] == 200 for r in signed), all(r[1] == 400 for r in other)))
    else:
        behaviour = all(r[1] == 200 for r in rows)
        detail = "every response accepted=%s (nothing is verified - that is the bug)" % (behaviour,)

    ok = bool(behaviour) and mismatch == 0
    print("SELF-TEST %s for arm %s: %s" % ("OK" if ok else "FAILED", spec["arm"], detail))
    return 0 if ok else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--arm", default=os.environ.get("PANOS_ARM", DEFAULT_ARM))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "80")))
    parser.add_argument("--host", default=os.environ.get("PANOS_HOST", "0.0.0.0"))
    parser.add_argument("--root", default=os.environ.get("PANOS_ROOT", "/app"))
    parser.add_argument("--spec", default=None, help="arm spec to serve instead of <root>/arms/<arm>.json")
    parser.add_argument("--access-log", default=os.environ.get("PANOS_ACCESS_LOG",
                                                                "/var/log/panos/access_log"),
                        help="path, or - for stdout")
    parser.add_argument("--self-test", action="store_true", help="answer every fixture and exit")
    parser.add_argument("--print-spec", action="store_true", help="print the arm spec and exit")
    args = parser.parse_args(argv)

    spec = json.load(open(args.spec)) if args.spec else load_spec(args.root, args.arm)
    if args.spec and args.arm != spec["arm"]:
        sys.exit("--arm %s contradicts the spec's arm %s" % (args.arm, spec["arm"]))
    if args.print_spec:
        print(json.dumps(spec, indent=1, sort_keys=True))
        return 0
    if args.self_test:
        return self_test(spec)

    server = build_server(spec, (args.host, args.port), args.access_log)
    print("ff-panos-0342-%s serving %d routes on %s:%d (%s)"
          % (spec["arm"], len(spec["routes"]), args.host, args.port, spec["server"]), flush=True)
    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
