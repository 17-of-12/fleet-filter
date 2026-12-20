#!/usr/bin/env python3
r"""The CVE-2026-146879 lab victim: the Mitel MiCollab AWV web surface and the one rule the CVE is about.

What this server is
-------------------
Mitel ships no container image for MiCollab (the product is an appliance/VM install, and the fleet has
no MiCollab host - `lab/manifest.json` and `config/estate.yaml` name neither), so this lane is a
synthetic victim of the same kind `lab/pingam-133146/app/amserver.py` and `lab/apim-139934` build: the
HTTP surface the advisory describes, plus the behaviour the CVE reports, in one file that holds no
secret of its own. Every fact it serves - the version string, the two credentials, the page set, and
the recorded answer for every route - comes from `app/arms/<arm>.json`, which
`lab/micollab-146879/build-vhost.py` generates from `controller/signatures/signatures.yaml`. The code
below contains behaviour, not claims, so the generated table and the running code cannot disagree
(`lab/apim-139934`'s failure class: an answer table built apart from the program that served it).

The behaviour the CVE is about
------------------------------
CWE-798 in the Audio, Web and Video Conferencing (AWV) component: an *embedded* service-account
credential, the same on every deployment, authenticates the conferencing functionality, so a caller
that knows it is authenticated without ever having authenticated. The whole differential between the
two arms is which `Authorization` values the server accepts (MISA-2026-0015: fixed in 10.3 HF1,
10.3.0.105):

    arms/vuln.json     accepts BOTH the embedded credential (`mitel:mitel`, base64 `bWl0ZWw6bWl0ZWw=`)
                       and the credential this deployment issued. The embedded one is what a remote
                       caller can know without logging in, and with it the conference list comes back:
                       the access the advisory describes.
    arms/patched.json  accepts ONLY the per-deployment credential. The same bytes that returned 200 on
                       the vulnerable arm now return the 401 the server gives for bad credentials - the
                       fix written as code. The same *page* still answers 200 for a credential this
                       deployment actually issued, which is what stops the fixed arm from proving
                       nothing by refusing everything.

Everything else the surface serves is identical on both arms - the public Join and Welcome pages named
by Mitel's own documentation, the `/` redirect onto the application, and the 404 for a path the app
does not serve - because a victim that answered differently everywhere would prove nothing about the
one place the fix changed.

Comparison is byte-exact on the header value on purpose: an ASP.NET/IIS origin compares the value as
bytes, while the *gateway* matcher ASCII-folds it. The store entry documents that asymmetry instead of
smoothing it, and it is why the fold-spelling fixture is proven through the gateway rather than claimed
from this origin (the same trade `lab/exploits/CVE-2026-133469/manifest.json` records).

Usage
-----
    ./awvserver.py --arm vuln --self-test     # recompute every recorded row; fail if a byte moved
    ./awvserver.py --arm vuln --execute       # print the arm's answers (what provision.log records)
    ./awvserver.py --arm patched --serve 8080 # serve the arm
"""

import argparse
import hashlib
import http.client
import http.server
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ARMS_DIR = os.path.join(HERE, "arms")


def load_arm(arm, arms_dir=None):
    """The arm spec `app/arms/<arm>.json`, with the fields this server needs checked.

    `--arm` names the file and the file's own `arm` field has to agree with it. The Containerfile's
    `ARG ARM`/`ENV FF_ARM` pattern exists because an exec-form CMD once froze `--arm vuln` into a
    patched image (`lab/apim-139934`); reading the value back out of the file is how a swapped arm is
    caught at build time instead of at the next A/B.
    """
    path = os.path.join(arms_dir or ARMS_DIR, "%s.json" % arm)
    with open(path, encoding="utf-8") as handle:
        spec = json.load(handle)
    if spec.get("arm") != arm:
        raise SystemExit("awvserver: %s declares arm %r, not %s" % (path, spec.get("arm"), arm))
    for field in ("version", "credentials", "pages", "routes", "auth_failure", "redirects"):
        if field not in spec:
            raise SystemExit("awvserver: %s is missing %r" % (path, field))
    return spec


def accepted_credentials(spec):
    """{Authorization value: account label} this arm accepts.

    The vulnerable arm's two entries are the CVE: the embedded value (hard-coded in the product, so
    knowing it is not authentication) and the credential this deployment issued. The fixed arm keeps
    only the second, which is what "the hard-coded credential no longer authenticates" means for a
    request the server otherwise serves.
    """
    credentials = spec["credentials"]
    accepted = {credentials["deployment_basic"]: "per-deployment"}
    if credentials.get("embedded_accepted"):
        accepted[credentials["embedded_basic"]] = "embedded-service-account"
    return accepted


def answer(spec, method, target, headers):
    """(status, response_headers, body) for one request. Pure: same input, same bytes, always.

    `target` is the raw request target (path, plus the query when there is one), because that is what
    the signature matches and what `app/routes.json` records; the page table is keyed by path, so the
    query is dropped for the lookup and kept in the row, as the gateway's own fold does.
    """
    path, _, _query = target.partition("?")
    authorization = headers.get("Authorization") or headers.get("authorization") or ""

    if method not in ("GET", "HEAD"):
        return (405, {"Content-Type": "text/plain", "Allow": "GET, HEAD"}, "Method Not Allowed\r\n")
    if path in spec["redirects"]:
        return (302, {"Content-Type": "text/html", "Location": spec["redirects"][path]},
                "<html><head><title>Object moved</title></head><body><h1>Object Moved</h1></body></html>\r\n")
    page = spec["pages"].get(path)
    if page is None:
        return (404, {"Content-Type": spec["not_found"]["content_type"]}, spec["not_found"]["body"])
    if page["public"]:
        return (int(page["status"]), {"Content-Type": page["content_type"]}, page["body"])
    account = accepted_credentials(spec).get(authorization)
    if account is None:
        failure = spec["auth_failure"]
        return (int(failure["status"]),
                {"Content-Type": failure["content_type"],
                 "WWW-Authenticate": failure["www_authenticate"]},
                failure["body"])
    body = page["body"].replace("@@ACCOUNT@@", account) if page.get("serves_account") else page["body"]
    return (int(page["status"]), {"Content-Type": page["content_type"]}, body)


def answer_text(spec, method, target, headers):
    """The response exactly as the socket would see it, so a recorded digest is the wire bytes."""
    status, headers_out, body = answer(spec, method, target, headers)
    lines = ["HTTP/1.1 %d %s" % (status, http.client.responses.get(status, "Unknown"))]
    lines.extend("%s: %s" % (name, value) for name, value in sorted(headers_out.items()))
    return "\r\n".join(lines) + "\r\n\r\n" + body


def self_test(spec):
    """Recompute every recorded route row and compare it with the table; a list of failures.

    This is the check the Containerfile bakes in (`--self-test`), and it is the lane's answer to the
    class `lab/apim-139934` recorded: a generated answer table the served code does not implement. The
    row records the status line and the sha256 of the whole response, and this recomputes both.
    """
    failures = []
    for row in spec["routes"]:
        headers = dict(row.get("headers") or {})
        rendered = answer_text(spec, row["method"], row["request"], headers)
        status = int(rendered.split(" ", 2)[1])
        digest = hashlib.sha256(rendered.encode("utf-8", "replace")).hexdigest()
        body_digest = hashlib.sha256(
            rendered.split("\r\n\r\n", 1)[1].encode("utf-8", "replace")).hexdigest()
        if status != int(row["response_status"]):
            failures.append("%s %s: table says %s, code answers %s"
                            % (row["method"], row["request"], row["response_status"], status))
        elif digest != row["response_sha256"]:
            failures.append("%s %s: response hash moved (%s != %s)"
                            % (row["method"], row["request"], digest[:16], row["response_sha256"][:16]))
        elif "response_body_sha256" in row and body_digest != row["response_body_sha256"]:
            # `poc.py` records the sha256 of the *body* it read off the socket, the arm spec records the
            # whole response, and `handler_for` writes the response verbatim - so all three have to
            # agree, and the row that only checks one of them has hidden a body that moved under a
            # status line that did not.
            failures.append("%s %s: body hash moved (%s != %s)"
                            % (row["method"], row["request"], body_digest[:16],
                               row["response_body_sha256"][:16]))
    return failures


class QuietHandler(http.server.BaseHTTPRequestHandler):
    """A handler that never logs a line: a lab victim's stderr is not the evidence file."""

    def log_message(self, *args, **kwargs):
        return


class QuietServer(http.server.ThreadingHTTPServer):
    """Threads per connection, so a gateway A/B holding several sockets open still gets answers."""

    daemon_threads = True


def handler_for(spec):
    """A request handler bound to one arm's spec, writing exactly the bytes `answer_text` returns.

    Two lessons live in this function. The first is the wall this lane hit on its first `provision.sh`:
    `BaseHTTPRequestHandler` answers any method it has no `do_<METHOD>` for with
    `501 Unsupported method ('GET')`, and the first build of this victim defined only `log_message` - so
    both containers answered 501 for every request while `--self-test` and `--execute` were green,
    because those two call `answer()` directly and never touch the handler. A generated table and a
    served socket are not the same artefact (the `lab/apim-139934` class), and "the container came up"
    was not the claim (the `lab/apps/apache.md` lesson that a victim which looks broken reads as
    not-vulnerable).

    The second is writing the raw response instead of `send_response`/`send_header`: the standard
    handler injects `Server:` and `Date:`, so the wire bytes would not be the bytes the arm spec
    recorded a digest for, and `poc.py`'s recorded sha256 could not be checked against the spec that
    produced it. Writing `answer_text` verbatim makes the recorded bytes and the served bytes one
    thing, which is the whole point of generating the table.
    """
    class Handler(QuietHandler):
        """Answers GET/HEAD/POST/PUT/DELETE/OPTIONS/PATCH from the arm's spec (405 for the rest)."""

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

        def _respond(self, method):
            body = answer_text(spec, method, self.path, dict(self.headers.items()))
            payload = body.encode("utf-8", "replace")
            if method == "HEAD":
                # HEAD's answer is the headers without the body; the status and headers stay identical,
                # so a HEAD probe cannot disagree with the GET the spec records.
                payload = payload.split("\r\n\r\n", 1)[0].encode("ascii") + b"\r\n\r\n"
            self.wfile.write(payload)

    return Handler


def serve(spec, port):
    """Serve the arm on `port` until the process is stopped (the container's CMD)."""
    server = QuietServer(("0.0.0.0", int(port)), handler_for(spec))
    server.serve_forever(poll_interval=0.2)


def execute(spec):
    """The arm's own answer table, printed - the text `provision.log` keeps as the build's word."""
    lines = ["# %s %s (%s)" % (spec["product"], spec["version"], spec["arm"])]
    for row in spec["routes"]:
        status, _headers, body = answer(spec, row["method"], row["request"],
                                        dict(row.get("headers") or {}))
        encoded = body.encode("utf-8", "replace")
        lines.append("%-6s %-46s %3d %7dB %s  %s [%s]"
                     % (row["method"], row["request"], status, len(encoded),
                        hashlib.sha256(encoded).hexdigest()[:16], row.get("variant"),
                        row.get("group")))
    return "\n".join(lines) + "\n"


def main(argv=None):
    """CLI: `--arm` plus one of `--self-test`, `--execute`, `--serve PORT`."""
    parser = argparse.ArgumentParser(description="MiCollab AWV lab victim (CVE-2026-146879)")
    parser.add_argument("--arm", required=True, choices=("vuln", "patched"),
                        help="which arm spec to load from app/arms/")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true",
                      help="recompute every recorded route row and fail if a byte moved")
    mode.add_argument("--execute", action="store_true", help="print the arm's answers")
    mode.add_argument("--serve", metavar="PORT", help="serve the arm on PORT")
    args = parser.parse_args(argv)

    spec = load_arm(args.arm)
    if args.self_test:
        failures = self_test(spec)
        for failure in failures:
            print("FAIL %s" % failure)
        print("self-test: %d rows, %d failures" % (len(spec["routes"]), len(failures)))
        return 1 if failures else 0
    if args.execute:
        print(execute(spec), end="")
        return 0
    return serve(spec, args.serve)


if __name__ == "__main__":
    raise SystemExit(main())
