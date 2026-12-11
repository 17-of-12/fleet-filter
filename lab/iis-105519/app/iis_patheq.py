#!/usr/bin/env python3
r"""The CVE-2026-105519 victim: an IIS site's path resolution, implemented twice.

Why the victim is code and not a config file. The bug is in how IIS *resolves a path*: one file is
reachable through names that are not its own - `web.config.js`, `/ (X(A))/web.config.js/ssssss/..`,
`//web.config`, `/docs/../web.config`, `\web.config`, `web.config.` - and the fix (KB5143584,
Windows Server 2022 build 20348.6019) changes that resolution. nginx cannot be made to resolve paths
the way 10.0.20348.6016 did and then the way .6019 does, for the reason lab/apps/iis.md gives for
CVE-2026-145705: computing the right answer is what nginx does, so a fixed nginx cannot reproduce a
wrong one. `lab/dotnet-142748` renders an nginx vhost because its vulnerability is a *compiled page*
whose marker the fix removes; here the vulnerable artefact is the resolver itself, so the resolver is
the file under test - the `lab/panos-0342/app/panos.py` precedent for "the artefact under test is the
response, so the victim is code".

Two arms, one file, one field of difference. `--arm` selects a spec (`arms/vuln.json` /
`arms/patched.json`) whose only behavioural field is `resolve_mode`:

    equivalence  (20348.6016, pre-KB5143584) - resolve the way that build did: percent-decode, turn
                 `\` into `/`, collapse repeated slashes, drop `.` and `..` segments, trim trailing
                 dots and spaces, remove an ASP.NET cookieless segment (a parenthesised segment), and
                 then read `<name>.<ext2>` as `<name>.<ext>` when a file with the shorter name exists
                 - the `*.js` -> `System.Web.StaticFileHandler` mapping the reference PoC lists as a
                 precondition of its disclosure mode. The name lands on the file, the managed handler
                 hands back its *source*, and the `<authorization>` check that would have redirected
                 an anonymous request never runs. That is the disclosure the CVE is about.
    strict       (20348.6019, KB5143584) - resolve the way the fixed build does: percent-decode and
                 compare the name as it is, case-insensitively (Windows names are). Every spelling
                 above answers 404. Authentication is unchanged - a protected file still redirects the
                 anonymous request to the login page - which is the point of the twin: the fix removed
                 the equivalence, not the 302.

`--self-test` re-resolves every row the arm spec declares and compares status, answer class and body
hash, then runs the *vendored reference PoC's own* validators over the bodies the arm serves:
`reference_poc.attack_path()` must reproduce the declared request line, and `reference_poc.machine_key()`
returns attributes only for a `<configuration>` with exactly one `system.web/machineKey` carrying
`validation` and `validationKey` - so "the file the exploit reads is the file this site runs on" is
checked by the reference's parser rather than asserted here. The Containerfile runs the self-test at
build time for the arm being built (as lab/iis-145705's Containerfile does), so a spec edited by hand
or a resolver that drifted from it fails the image build instead of shipping.

The headers are part of the emulation, not decoration (CVE-2026-142748 correction 5): `Server:
Microsoft-IIS/10.0` on every answer, `X-AspNet-Version` **only** when a managed handler produced the
answer - a native static-file response carrying that header is a fingerprint a real IIS does not
produce. `ETag`/`Last-Modified` come from the file table so a static answer reads as one.
"""
import argparse
import hashlib
import json
import os
import posixpath
import re
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import reference_poc as poc  # noqa: E402  vendored upstream PoC (github.com/dinosn/CVE-2026-105519)

CVE = "CVE-2026-105519"
MULTI_SLASH = re.compile(r"/{2,}")
MEMORY_FILES = {}  # populated by build-vhost.py; see read_file()


class Answer:
    """One response the site can produce, in the shape the arm spec records and poc.py classifies."""

    def __init__(self, status, reason, klass, body=b"", headers=None, route=None, note=""):
        self.status, self.reason, self.class_name = status, reason, klass
        # A body is bytes, always: the sha256 the reference compares and the Content-Length the
        # server sends are both byte-level, so a str slipping in here would be hashed as its utf-8
        # in one place and its repr in another.
        self.body = body if isinstance(body, (bytes, bytearray)) else str(body).encode("utf-8")
        self.headers, self.route, self.note = dict(headers or {}), route, note

    @property
    def sha256(self):
        return hashlib.sha256(self.body).hexdigest() if self.body else None

    def as_dict(self):
        out = {"status": self.status, "reason": self.reason, "class": self.class_name,
               "sha256": self.sha256, "bytes": len(self.body), "headers": self.headers}
        if self.route:
            out["route"] = self.route
        if self.note:
            out["note"] = self.note
        return out

    def as_line(self):
        """The one-line form `check-<arm>.txt` rows and the A/B report share (the 63030 rule: one
        answer shape, one name, used by every report instead of per-tool vocabularies)."""
        return "%d %s %dB sha256 %s%s" % (self.status, self.class_name, len(self.body),
                                          (self.sha256 or "-")[:16], (" " + self.note) if self.note else "")


def plain_headers(entry, spec, body):
    """Headers a real IIS sends for a route it serves normally: the handler decides which exist."""
    headers = {"Server": spec["server"]["software"]}
    if entry.get("handler") == "managed":
        headers["X-AspNet-Version"] = spec["server"]["x_aspnet_version"]
    if entry.get("content_type"):
        headers["Content-Type"] = entry["content_type"]
    if body:
        headers["Content-Length"] = str(len(body))
        if entry.get("last_modified"):
            headers["Last-Modified"] = entry["last_modified"]
            headers["ETag"] = '"%s"' % hashlib.md5(body).hexdigest()  # noqa: S324 - IIS's ETag is an MD5 of the file
    return headers


def not_found(spec, raw):
    """IIS's own 404 document, with only the headers a native refusal carries (142748 correction 5)."""
    body = spec["bodies"]["404"].encode("utf-8")
    return Answer(404, "Not Found", "missing-404", body,
                  {"Server": spec["server"]["software"], "Content-Type": "text/html; charset=utf-8"},
                  None)


def find_exact(path, routes):
    """`(route, entry)` when `path` is one of the site's file names, else None (Windows: any case)."""
    folded = {route.lower(): route for route in routes}
    route = folded.get(path.lower())
    return (route, routes[route]) if route else None


def find_shorter_name(path, routes):
    r"""`(route, entry)` when `path` is `<file's name>.<extra extension>` - the `*.js` handler rule.

    The reference asks for `<file>.js`, and its README lists the `*.js` -> `System.Web.StaticFileHandler`
    mapping as a precondition: with that mapping, a request for `web.config.js` is handled by the
    managed static-file handler, which serves `web.config`. This function is the only place that rule
    is written, so the route table stays a list of files and the rule stays auditable.
    """
    head, sep, last = path.rpartition("/")
    if not sep or "." not in last:
        return None
    stem = last.rsplit(".", 1)[0]
    return find_exact((head + "/" + stem) if head and head != "/" else "/" + stem, routes)


def normalise(raw):
    r"""Resolve a request path the pre-fix way: `(name, rules)` or `(None, rules)`.

    `rules` names every normalisation that actually applied, so an answer can say *why* a request
    resolved - `dotdot`, `cookieless-segment`, `trailing-dot`, `backslash`, `repeated-slashes`,
    `percent-decode`, `dots-and-spaces-trimmed`. That string is stored in the arm spec and printed in
    `check-<arm>.txt`, which is what turns "the emulator answered" into "the emulator answered this way".
    """
    rules = []
    decoded = urllib.parse.unquote(raw)
    if decoded != raw:
        rules.append("percent-decode")
    unified = decoded.replace("\\", "/")
    if unified != decoded:
        rules.append("backslash")
    collapsed = MULTI_SLASH.sub("/", unified).rstrip("/") or "/"
    if collapsed != unified:
        rules.append("repeated-slashes")
    segments = [] if collapsed == "/" else collapsed.split("/")[1:]
    trimmed = [segment if segment in (".", "..") else segment.rstrip(". ") for segment in segments]
    if trimmed != segments:
        rules.append("trailing-dot")
    before = "/" + "/".join(trimmed)
    if any(segment == "." for segment in trimmed):
        rules.append("dot-segment")
    if any(segment == ".." for segment in trimmed):
        rules.append("dotdot")
    resolved = posixpath.normpath(before)
    named = [segment for segment in resolved.split("/") if segment != ""]
    kept = [segment for segment in named if not is_cookieless(segment)]
    if len(kept) != len(named):
        rules.append("cookieless-segment")
    if not kept:
        return None, ",".join(rules) or "root"
    return "/" + "/".join(kept), ",".join(rules) or "exact"


def is_cookieless(segment):
    """True for an ASP.NET cookieless segment: a parenthesised path segment, `(X(A))`, `(S(id))`, ...

    Deliberately broader than the entry's regex, which names the shapes it knows. An unknown
    parenthesised segment like `/a(s)/web.config.js/...` is answered by the emulator (any parenthesised
    segment is application-private) but is a *negative* of the `cookieless_token_spellings` variant, and
    that asymmetry is stated in the entry and in lab/apps/iis.md rather than hidden.
    """
    return bool(segment) and segment.startswith("(") and segment.endswith(")") and len(segment) > 2


def resolve(target, routes, spec, mode=None):
    """The site's answer to a raw request target (`/path?query`), as an `Answer`.

    `target` is the whole request-line target, query included, because that string - not a parsed
    path - is what both the gateway and IIS look at. The order of the checks *is* the emulation:
    a name the site serves is served normally; on the fixed arm that is the only way to hit a file;
    on the vulnerable arm the equivalence rules then get a chance, and their answer is the file's
    *source*, which is the thing that was not supposed to be readable.
    """
    mode = mode or spec["resolve_mode"]
    raw = target.partition("?")[0]
    exact = find_exact(urllib.parse.unquote(raw), routes)
    if exact is not None:
        route, entry = exact
        if entry["protected"]:
            # Classic ASP.NET Forms authentication redirects an anonymous request for a denied
            # resource to the login page - which is exactly what the reference records as
            # `direct_status=302` / `direct_location=/Account/Login.aspx?ReturnUrl=...` before it
            # asks the crafted question. The empty body is also what makes the PoC's own control
            # meaningful: the response hash is not the file's hash, so CONTROL-FAILED cannot fire
            # on a site that merely serves the file to everyone.
            login = entry.get("login", "/Account/Login.aspx")
            headers = plain_headers(entry, spec, b"")
            headers["Location"] = "%s?ReturnUrl=%s" % (login, urllib.parse.quote(route, safe=""))
            return Answer(302, "Found", "auth-redirect-302", b"", headers, route,
                          "anonymous denied by <authorization>")
        body = read_file(spec, entry, rendered=True)
        return Answer(200, "OK", "full-200", body, plain_headers(entry, spec, body), route)
    if mode != "equivalence":
        return not_found(spec, raw)
    if raw.endswith("/") and raw != "/":
        # A file name followed by a slash is a directory request; the directory does not exist. This
        # is why `/web.config/` is a declared negative rather than another way to read web.config.
        return not_found(spec, raw)
    name, rules = normalise(raw)
    if name is None:
        return not_found(spec, raw)
    hit = find_exact(name, routes)
    how = rules
    if hit is None:
        hit = find_shorter_name(name, routes)
        if hit is not None:
            how = rules + ",shorter-name" if rules else "shorter-name"
    if hit is None:
        return not_found(spec, raw)
    route, entry = hit
    body = read_file(spec, entry, rendered=False)      # the *source*: what the managed handler returns
    klass = "disclosed-200" if entry["protected"] else "source-200"
    return Answer(200, "OK", klass, body, plain_headers(entry, spec, body), route,
                  "resolved via %s" % how)


def read_file(spec, entry, rendered):
    """The bytes for a route: its rendered page (what executing an .aspx produces) or its source.

    `MEMORY_FILES` exists for the generator: `build-vhost.py` computes an arm's expectations with this
    very resolver while the `files/` tree it reads is still only in memory, and reading the on-disk
    copy instead would mean the generated arm describes the *previous* tree (the failure mode
    lab/dotnet-142748 fixed by grepping its own generated output). Serving and `--self-test` read the
    files on disk, which is what the container does.
    """
    relative = (entry.get("rendered") or entry.get("source")) if rendered else entry.get("source")
    if not relative:
        return b""
    if relative in MEMORY_FILES:
        return MEMORY_FILES[relative]
    with open(os.path.join(HERE, relative), "rb") as handle:
        return handle.read()


def load(arm):
    with open(os.path.join(HERE, "routes.json")) as handle:
        routes_doc = json.load(handle)
    with open(os.path.join(HERE, "arms", "%s.json" % arm)) as handle:
        return routes_doc, json.load(handle)


def self_test(arm):
    """Re-resolve every declared row and compare; then ask the reference about the bodies served.

    Prints one line per row and exits non-zero on the first mismatch, so the Containerfile's `RUN`
    fails the build rather than shipping an image whose spec contradicts its code (the gate
    lab/iis-145705's Containerfile has too). The reference checks are the part a reviewer can re-run:
    they are the upstream tool's own parsers run over the bytes this site serves.
    """
    routes_doc, spec = load(arm)
    routes, failures = routes_doc["routes"], []
    for row in spec["answers"]:
        got = resolve(row["path"], routes, spec)
        want = row["expect"]
        if got.status != want["status"] or got.class_name != want["class"]:
            failures.append("%s: spec says %s/%s, code answers %s"
                            % (row["path"], want["status"], want["class"], got.as_line()))
        elif want.get("sha256") and got.body and got.sha256 != want["sha256"]:
            failures.append("%s: body sha256 %s, spec says %s" % (row["path"], got.sha256, want["sha256"]))
        else:
            print("ok %s -> %s" % (row["path"], got.as_line()))
    for check_row in spec.get("reference_checks", []):
        run_reference_check(check_row, routes, spec, failures)
    for failure in failures:
        print("FAIL %s" % failure)
    print("self-test %s: %d answer rows, %d reference checks, %d failures"
          % (arm, len(spec["answers"]), len(spec.get("reference_checks", [])), len(failures)))
    return 1 if failures else 0


def run_reference_check(row, routes, spec, failures):
    """Run one upstream validator over a body this arm serves (`reference_poc`'s own code)."""
    if row["check"] == "machine_key":
        body = read_file(spec, routes[row["route"]], rendered=False)
        attributes = poc.machine_key(body) if body else None
        want = row["expect_validationkey"]
        if not attributes or attributes.get("validationkey") != want:
            failures.append("reference_poc.machine_key(%s): got %r, want validationKey %s"
                            % (row["route"], attributes, want))
        else:
            print("ok reference_poc.machine_key(%s): validation=%s decryption=%s"
                  % (row["route"], attributes.get("validation"), attributes.get("decryption")))
    elif row["check"] == "attack_path":
        built = poc.attack_path(row["file"], row["nonce"])
        if built != row["path"]:
            failures.append("reference_poc.attack_path(%s, %s) = %r, not the declared request %r"
                            % (row["file"], row["nonce"], built, row["path"]))
        else:
            print("ok reference_poc.attack_path(%s, %s) == declared request" % (row["file"], row["nonce"]))
    else:
        failures.append("unknown reference check %r" % row["check"])


def serve(arm, port, access_log):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    routes_doc, spec = load(arm)
    routes = routes_doc["routes"]

    class Server(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        # BaseHTTPRequestHandler emits its own `Server:` line from these two class attributes, so
        # leaving them at their defaults would answer with `Server: BaseHTTP/0.6 Python/3.12.16`
        # *and* the emulated IIS header (an IIS answer with two Server headers, one of them Python, is
        # the same class of fingerprint error CVE-2026-142748 correction 5 records for X-AspNet-Version).
        # Setting them is what lets the answer carry exactly the one header the emulation claims.
        server_version = spec["server"]["software"]
        sys_version = ""

        def do_GET(self):  # noqa: N802
            self._answer("GET")

        def do_HEAD(self):  # noqa: N802
            self._answer("HEAD")

        def log_message(self, fmt, *args):
            line = fmt % args
            if access_log == "-":
                sys.stdout.write(line + "\n")
                sys.stdout.flush()
            else:
                with open(access_log, "a") as handle:
                    handle.write(line + "\n")

        def _answer(self, method):
            answer = resolve(self.path, routes, spec)
            body = answer.body if method != "HEAD" else b""
            self.send_response(answer.status, answer.reason)   # emits Server from the class attributes
            for name, value in answer.headers.items():
                if name.lower() not in ("server", "content-length"):
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)
            self.log_message("%s %s -> %d %s", method, self.path, answer.status, answer.class_name)

    server = ThreadingHTTPServer(("0.0.0.0", port), Server)
    print("ff-iis-105519-%s listening on %d (%s)" % (arm, port, spec["build"]["os_build"]))
    sys.stdout.flush()
    server.serve_forever()


def main(argv=None):
    parser = argparse.ArgumentParser(description="CVE-2026-105519 IIS path-equivalence victim")
    parser.add_argument("--arm", required=True, choices=("vuln", "patched"))
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--self-test", action="store_true", help="check the arm spec against the code")
    parser.add_argument("--resolve", metavar="TARGET", help="print the answer to one request target")
    parser.add_argument("--access-log", default=None, help="log file, or - for stdout")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test(args.arm)
    if args.resolve:
        routes_doc, spec = load(args.arm)
        print("%s %s" % (args.resolve, resolve(args.resolve, routes_doc["routes"], spec).as_line()))
        return 0
    serve(args.arm, args.port, args.access_log or "-")
    return 0


if __name__ == "__main__":
    sys.exit(main())
