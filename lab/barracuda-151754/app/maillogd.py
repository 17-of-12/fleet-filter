#!/usr/bin/env python3
r"""The CVE-2026-151754 victim: the ESG mail-log endpoint, as one stdlib HTTP server.

Everything this process knows is in the arm spec it is started with (`/app/arm.json`, a copy of
`lab/barracuda-151754/app/arms/<arm>.json` chosen by the Containerfile's `ARG ARM`), and that file is
generated from `lab/barracuda-151754/gen_store_entry.py`. The point of the indirection is the rule
`lab/micollab-146888/app/vcsserver.py` and `lab/dlink-151073/app` exist for: the container must not be
able to answer with something the lane's table does not declare, so the app answers *from* the table.
`--self-test` re-answers every row the spec declares and compares it against the spec's own expectation
(the build runs it, so a spec whose vuln arm does not execute - or whose patched arm does - fails the
image build instead of shipping a green-looking pair of swapped arms).

The appliance's behaviour, and the two arms
------------------------------------------
Barracuda's advisory says a component of the web interface reads the appliance's own log files and
interpolates that data into an OS command without neutralising it, so an attacker who gets crafted
content into a log line and then triggers the component runs commands as the web worker (CWE-78; the
component also skips authentication, which is the CWE-306 half). The web UI's mail-log view is what this
app implements:

    GET /cgi-mod/mailq.cgi?mailid=<the mail-log field the request names>

The endpoint builds `cat /var/log/mailq/<value>` and runs it through `/bin/sh -c`, then answers with the
command it built and what the command produced - the same "show the command you ran" contract
`lab/dlink-151073/app` uses, because without it a 200 says nothing about whether the injected command
ran.

Two arm specs, one line of difference, is the whole CVE and the whole fix:

    vuln    quote=false  `cat /var/log/mailq/$(id)`   -> sh executes `id`; the answer contains
                         `cat: can't open '/var/log/mailq/uid=0(root)': No such file or directory`
                         (plus one line per remaining word of `id`'s output), and only
                         execution could have put that text inside the filename
    patched quote=true   `cat '/var/log/mailq/$(id)'` -> the value is a filename, the answer is
                         `cat: can't open '/var/log/mailq/$(id)': No such file or directory`
                         and nothing ran

That is BNSF-40690's shape: the patch quoted the value instead of executing it.

Fidelity gaps this lane records rather than hides (lab/apps/barracuda.md keeps the list):
  * Barracuda ships no container image; the ESG is an appliance. This is a built stand-in the way
    lab/dlink-151073, lab/pingam-133146 and lab/asaftd-131524 are built stand-ins.
  * the container runs as root, so `id` prints `uid=0(root)` where the appliance's web worker runs as
    `www`; the arm declares the container's own identity, not the appliance's.
  * the endpoint's script name (`mailq.cgi`) is derived - see gen_store_entry.py's docstring; the
    directory `/cgi-mod/`, the endpoint's purpose and the parameter's role come from the vendored
    reference checker and the sibling CVE-2026-116606 request.
"""

import argparse
import http.client
import http.server
import json
import os
import shlex
import subprocess
import sys
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_APP = "/app"
ARM_HEADERS = ("X-Lab-App", "X-Lab-Arm", "X-Lab-Version")


def xml_escape(text):
    return (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def load_spec(path):
    with open(path, encoding="utf-8") as handle:
        spec = json.load(handle)
    for field in ("arm", "version", "endpoint", "static", "rows"):
        if field not in spec:
            raise SystemExit("maillogd: %s has no %r" % (path, field))
    return spec


def run_command(spec, value):
    """Build the command the endpoint builds, run it, and return (command, exit, output)."""
    endpoint = spec["endpoint"]
    raw = value if not endpoint.get("quote") else shlex.quote(value)
    command = endpoint["template"].format(value=raw)
    try:
        completed = subprocess.run(["/bin/sh", "-c", command], capture_output=True, timeout=8,
                                   text=True, cwd="/")
        output, exit_code = (completed.stdout or "") + (completed.stderr or ""), completed.returncode
        result = "ok" if exit_code == 0 else "error"
    except subprocess.TimeoutExpired:
        output, exit_code, result = "(timed out)", -1, "timeout"
    body = ('<?xml version="1.0" encoding="UTF-8"?>\n<mailq result="%s" mailid="%s" command="%s" '
            'exit="%d"><output>%s</output></mailq>\n'
            % (result, xml_escape(value), xml_escape(command), exit_code, xml_escape(output)))
    return command, exit_code, body


def answer(spec, method, target):
    """The (status, headers, body, milliseconds) this arm gives for a request target.

    The single routing function: the server answers with it, `--self-test` asserts with it, and
    `--serve` and `--answer` therefore cannot disagree with each other (the lab/iis-145705 correction:
    the store declared one tree and the running vhost served another).
    """
    started = time.monotonic()
    path, _, query_string = target.partition("?")
    for row in spec["static"]:
        if row["method"] == method and row["request"] == target:
            return (row["status"], dict(row["headers"]), b"" if method == "HEAD"
                    else row["body"].encode("utf-8", "replace")), elapsed(started)
    if path == spec["endpoint"]["path"] and method in ("GET", "HEAD"):
        query = urllib.parse.parse_qs(query_string, keep_blank_values=True)
        if "mailid" not in query or query["mailid"][0] == "":
            body = ('<?xml version="1.0" encoding="UTF-8"?>\n<mailq result="error">mailid parameter '
                    'required</mailq>\n')
            return ((400, {"Content-Type": "application/xml; charset=UTF-8"},
                     body.encode()), elapsed(started))
        _, _, body = run_command(spec, query["mailid"][0])
        return ((200, {"Content-Type": "application/xml; charset=UTF-8"}, body.encode()),
                elapsed(started))
    return ((404, {"Content-Type": "text/plain; charset=UTF-8"}, b"not found\n"), elapsed(started))


def elapsed(started):
    return int(round((time.monotonic() - started) * 1000))


def check_row(spec, row):
    """Compare one declared row's answer with the expectation the generator wrote for this arm."""
    (status, headers, body), ms = answer(spec, row["method"], row["request"])
    expect = row["expect"]
    problems = []
    if status != expect["status"]:
        problems.append("status %d != %d" % (status, expect["status"]))
    text = body.decode("utf-8", "replace")
    for needle in expect.get("contains", []):
        if needle not in text:
            problems.append("body does not contain %r" % needle)
    for needle in expect.get("not_contains", []):
        if needle in text:
            problems.append("body contains %r, which this arm must not print" % needle)
    if "min_ms" in expect and ms < expect["min_ms"]:
        problems.append("answered in %dms, expected >=%dms" % (ms, expect["min_ms"]))
    if "max_ms" in expect and ms > expect["max_ms"]:
        problems.append("answered in %dms, expected <=%dms" % (ms, expect["max_ms"]))
    return status, ms, problems


def self_test(spec):
    """Re-answer every declared row and print the comparison; exit 1 on the first drift."""
    failures = 0
    for row in spec["rows"]:
        status, ms, problems = check_row(spec, row)
        if row["kind"] == "static":
            # static rows are answered from the table, so the only real check is that the row the
            # entry declares still has a recorded answer to serve.
            recorded = [r for r in spec["static"] if r["method"] == row["method"]
                        and r["request"] == row["request"]]
            if not recorded:
                problems.append("declared row has no recorded static answer")
        print("%-6s %-46s %3d %5dms %s%s"
              % (row["method"], row["request"][:46], status, ms, row["kind"],
                 ("" if not problems else "   " + "; ".join(problems))))
        failures += len(problems)
    print("maillogd: arm %s: %d rows, %d problems" % (spec["arm"], len(spec["rows"]), failures))
    return 1 if failures else 0


class Handler(http.server.BaseHTTPRequestHandler):
    """Serve the arm spec: recorded pages for the static rows, a real shell for the endpoint."""

    server_version = "BarracudaWebServer/9.4.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def send_answer(self, answer_tuple, head_only=False):
        (status, headers, body), _ms = answer_tuple
        payload = b"" if head_only else body
        self.send_response(status)
        for name, value in sorted(headers.items()):
            self.send_header(name, value)
        spec = self.server.spec
        self.send_header("X-Lab-App", "barracuda-151754")
        self.send_header("X-Lab-Arm", spec["arm"])
        self.send_header("X-Lab-Version", spec["version"])
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def do_GET(self):
        self.send_answer(answer(self.server.spec, "GET", self.path))

    def do_HEAD(self):
        self.send_answer(answer(self.server.spec, "HEAD", self.path), head_only=True)


def serve(spec, port):
    server = http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.spec = spec
    sys.stderr.write("maillogd: serving arm %s (%s) on port %d\n"
                     % (spec["arm"], spec["version"], port))
    sys.stderr.flush()
    server.serve_forever()


def main(argv=None):
    parser = argparse.ArgumentParser(description="CVE-2026-151754 victim (the ESG mail-log endpoint)")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--arm-file", default=os.path.join(DEFAULT_APP, "arm.json"),
                        help="the arm spec to serve (a copy of app/arms/<arm>.json)")
    parser.add_argument("--self-test", action="store_true",
                        help="re-answer every declared row, compare it with the spec, exit 0/1")
    parser.add_argument("--answer", default=None, metavar="REQUEST-TARGET",
                        help="print the answer for one request target instead of serving")
    args = parser.parse_args(argv)
    spec = load_spec(args.arm_file)
    if args.self_test:
        return self_test(spec)
    if args.answer is not None:
        (status, headers, body), ms = answer(spec, "GET", args.answer)
        sys.stdout.write("HTTP %d %dms\n%s\n%s\n"
                         % (status, ms, json.dumps(headers, sort_keys=True), body.decode()))
        return 0
    serve(spec, args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
