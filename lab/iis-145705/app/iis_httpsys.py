#!/usr/bin/env python3
r"""The CVE-2026-145705 victim: one IIS site with two HTTP.sys range parsers, served by one file.

    python3 iis_httpsys.py --arm vuln    --port 8130        # serves /app/arms/vuln.json
    python3 iis_httpsys.py --arm patched --port 8131        # serves /app/arms/patched.json
    python3 iis_httpsys.py --arm vuln --spec ../tmp/arms/vuln.json --access-log -
    python3 iis_httpsys.py --arm vuln --self-test           # answer every fixture, no socket
    python3 iis_httpsys.py --arm vuln --print-answers       # the recorded answer table as JSON

Why an application and not a vhost (the question lab/dotnet-142748 answers for a bug that lives in
.NET rather than in IIS, answered here for a bug that lives in IIS itself): the artefact under test is
the *response bytes* HTTP.sys assembles for a multi-range request - a 206 whose second multipart part
carries `Content-Range: bytes 256-254/13338`, a range whose end is below its start. nginx can serve
the files but cannot be made to produce a wrong Content-Range, because computing Content-Range
correctly is what nginx does. lab/panos-0342/app/panos.py is the precedent for the shape: when the bug
is in the response the server builds, the victim has to be code - and the code has to be the file the
evidence table was generated from, which is why `Site.answer_table()` below is the only implementation
of the answers and `build-vhost.py` imports it to write the spec the container ships.

What is emulated, and what is argued
------------------------------------

Emulated (the half a Linux container can carry, and the half this CVE's evidence consists of):

* the response assembly for every Range shape the signature declares - the buggy `wrapped` parser and
  the RFC-correct one, selected by `behaviour.range_mode` in the arm spec and nothing else;
* the site's route table, the bytes behind each route, and the `ETag`/`Last-Modified`/`Accept-Ranges`
  set a static-file IIS handler sends, so the fingerprint of the site is IIS and not python;
* the ASP.NET half that turns "some bytes from past the end of a file" into a *proven* key leak: the
  `web.config` with its `<machineKey>`, and a WebForms page whose `__VIEWSTATE` is MACed with that key
  using the vendored reference's own `_binary_writer_string`/`sp800_108_derive`, so the reference's
  `verify_viewstate_mac()` can prove that the bytes the leak carried are the live site's signing key
  (the reference PoC's step 5, run in-process by `--self-test` rather than described);
* the request-filtering behaviour the vendor *workaround* ships (`behaviour.reject_tilde`), which is
  the same string the entry's `webconfig_short_name` variant matches - lab/apps/iis.md explains why
  the workaround and the signature agree on that string.

Argued by the patched twin rather than asserted (lab/apps/apache.md: a pair is evidence, one container
is an anecdote): that a real vulnerable HTTP.sys returns those bytes for that request. The vulnerable
arm's answer is judged by the vendored reference's own validators instead of a hand-written
expectation - `parse_multipart` + `find_stale_part` must accept it, `scan_secrets` must recover the
key, `verify_viewstate_mac` must verify it - which is the strongest form available off Windows: if
`find_stale_part()` accepts the answer, the answer is byte-shape-identical to the response the
published exploit documents, and the sequence run against this site is the sequence it runs against a
real one.

Boundaries a reviewer should know about, all repeated in lab/apps/iis.md:

* The listener speaks HTTP/1.1. The CVE's requirement is HTTP/2 or HTTP/3 on the *real* host because
  that is where the vulnerable parser is reached; the emulation keeps the parser, not the framing.
  Behind the fleet-filter gateway a client's h2c request is answered by hyper and forwarded upstream as
  HTTP/1.1 anyway - so the pair here is the shape a real site behind this gateway presents, and
  lab/f5-145717 and lab/panos-0342 record the same boundary for their victims.
* One web root, one site, one declared cache neighbour. A real IIS host has many applications, each
  with its own web.config, and the over-read returns whatever the response cache held next; this site
  declares that neighbour per route (`leak_behind`), which is also what the reference PoC's step 2
  arranges by requesting the short name twice before triggering. It also bounds the leak: a request
  asking for `bytes=13338-,8192-` cannot leak more bytes than the neighbour holds.
"""
import argparse
import base64
import hashlib
import hmac
import http.server
import json
import os
import re
import socket
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
for _candidate in (HERE, os.path.dirname(HERE)):
    if os.path.exists(os.path.join(_candidate, "reference_poc.py")):
        sys.path.insert(0, _candidate)
        break
import reference_poc as poc  # noqa: E402  vendored upstream PoC, see lab/iis-145705/README.md

# The two error bodies IIS serves, taken from the reference PoC's patched control (which records
# `400 - Bad Request` for a request IIS/ASP.NET refuses at request filtering) and from the standard
# IIS static 404 page. Bodies and not just statuses, because the body is what the A/B and the manifest
# classify on - the same reason lab/dotnet-142748's harness prints bodies: a status alone cannot tell
# "the gateway deceived it" from "the site answered its own error page".
IIS_400_BODY = ("<html><head><title>400 - Bad Request</title></head>\n"
                "<body><h1>400 - Bad Request</h1>\n"
                "<p>Request Filtering: Hidden namespace, segment, or extension. "
                "HTTP Error 400 - Bad Request</p>\n</body></html>\n")
IIS_404_BODY = ("<html><head><title>404 - File or directory not found.</title></head>\n"
                "<body><p><h1>404 - File or directory not found.</h1>\n"
                "The resource you are looking for might have been removed, had its name changed, or "
                "is temporarily unavailable.</p></body></html>\n")

RANGE_RX = re.compile(r"bytes\s*=\s*(.+)", re.IGNORECASE)
RANGE_ITEM_RX = re.compile(r"^(\d*)-(\d*)$")
ARMS = ("vuln", "patched")


class Answer(object):
    """One response: status, reason, headers, body bytes, and the class the harness reports."""

    def __init__(self, status, reason, headers, body, answer_class):
        self.status = status
        self.reason = reason
        self.headers = dict(headers)
        self.body = body if isinstance(body, bytes) else body.encode("utf-8")
        self.answer_class = answer_class

    def summary(self):
        return {"status": self.status, "reason": self.reason, "bytes": len(self.body),
                "sha256": hashlib.sha256(self.body).hexdigest(), "class": self.answer_class,
                "headers": self.headers}

    def as_row(self, method, path, request_headers):
        """The spec row for this answer: the request, and everything the answer must look like."""
        return {"method": method, "path": path, "headers": dict(request_headers),
                "expect": self.summary()}


def parse_range_header(value):
    """Parse `bytes=A-B[,C-D]...` into [(start, end_or_None)]; None when the header is unusable.

    An open-ended range (`bytes=13338-`) has end None, a suffix range (`bytes=-100`) has start None.
    The reference PoC only ever sends two open-ended ranges, and the entry's negative fixtures are the
    closed and single-range forms, so all four shapes have to parse before any of them can be refused
    or answered - otherwise a "negative" is only negative because the parser choked on it.
    """
    if not value:
        return None
    match = RANGE_RX.match(value.strip())
    if not match:
        return None
    items = []
    for item in match.group(1).split(","):
        item_match = RANGE_ITEM_RX.match(item.strip())
        if not item_match or (item_match.group(1), item_match.group(2)) == ("", ""):
            return None
        start = int(item_match.group(1)) if item_match.group(1) else None
        end = int(item_match.group(2)) if item_match.group(2) else None
        if start is not None and end is not None and end < start:
            return None                     # `bytes=100-50` is not a range: refuse the header
        items.append((start, end))
    return items or None


class Site(object):
    """The site: its routes, its response-cache model, and the two range parsers.

    `--arm` picks a spec and the spec says everything else; nothing here branches on the arm name, so
    the twins differ only by the fields in their JSON (lab/panos-0342's rule that the arms are data).
    """

    def __init__(self, spec, root=HERE):
        self.spec = spec
        self.root = root
        self.behaviour = spec["behaviour"]
        self._routes = {}
        for path in spec["routes"]:
            self._routes[path] = path
            self._routes.setdefault(path.lower(), path)      # IIS paths are case-insensitive

    # -- routes ---------------------------------------------------------------------------
    def route_for(self, path):
        """The route key a request target addresses: exact spelling first, then case-folded.

        Exact-first matters. The entry declares `/WEB~1.CON` *and* `/web~1.con` as fixtures, and
        a case-folded-only index would make the declared spelling answerable while a fold-only matcher
        would have missed it - 142748's friction-97, where the entry and the vhost disagreed about
        spelling and the A/B credited a rule for a path it never served.
        """
        path = path.split("?", 1)[0]
        return self._routes.get(path) or self._routes.get(path.lower())

    def file_bytes(self, route):
        """Read a route's file. Every route's bytes are a committed file under `app/files/`, so the
        answer bodies an auditor is asked to trust are in git next to the spec that quotes them."""
        with open(os.path.join(self.root, route["file"]), "rb") as handle:
            return handle.read()

    def body_for(self, route):
        """The bytes a route serves: file contents, or a page rendered from the arm's key."""
        if route["mode"] == "viewstate":
            return self.render_viewstate(route)
        return self.file_bytes(route)

    def render_viewstate(self, route):
        """Fill the WebForms template with a `__VIEWSTATE` MACed with this arm's validation key.

        The construction is the vendored reference's own (`_binary_writer_string`, `VIEWSTATE_PURPOSE`,
        `sp800_108_derive`) rather than an imitation of it, so the MAC the reference recomputes from the
        *leaked* key is the MAC this site produced from the *configured* one. That closes the loop the
        reference's step 5 opens - "the bytes past the end of the PNG were this application's signing
        key" - and it cannot be satisfied by a canned body, because the page is rendered after the key
        is known and the MAC is checked against the rendered bytes.
        """
        key = self.spec["machine_key"]
        master = bytes.fromhex(key["validation"])
        derived = poc.sp800_108_derive(master, poc.VIEWSTATE_PURPOSE, b"", len(master))
        state = "dEg45rXj7QZmZ0Yh1nLkXw==|Q2xpZW50U3RhdGU6IGZmLWlpcy0xNDU3MDU="
        data = poc._binary_writer_string(state)
        viewstate = base64.b64encode(data + hmac.new(derived, data, hashlib.sha512).digest())
        template = self.file_bytes(route).decode("utf-8")
        return (template.replace("@@VIEWSTATE@@", viewstate.decode("ascii"))
                .replace("@@GENERATOR@@", key["viewstate_generator"])).encode("utf-8")

    # -- the response assembly ------------------------------------------------------------
    def get(self, method, path, headers):
        """Answer one request. `headers` maps lower-cased header names to values."""
        headers = {k.lower(): v for k, v in headers.items()}
        route_key = self.route_for(path)
        # Request filtering runs before routing. This is where the vendor's `~` denial lives, and the
        # reason the arm that ships the workaround answers 400 for a name the other arm answers 404.
        if "~" in path and self.behaviour.get("reject_tilde"):
            return Answer(400, "Bad Request", {"Content-Type": "text/html; charset=utf-8"},
                          IIS_400_BODY, "filtered-400")
        if route_key is None:
            return Answer(404, "Not Found", {"Content-Type": "text/html; charset=utf-8"},
                          IIS_404_BODY, "missing-404")
        route = self.spec["routes"][route_key]
        if route["mode"] == "hidden":
            # The file exists and is not servable directly - IIS hides web.config, which is the whole
            # reason the exploit reads it out of the response cache instead of asking for it.
            return Answer(404, "Not Found", {"Content-Type": "text/html; charset=utf-8"},
                          IIS_404_BODY, "hidden-404")
        body = self.body_for(route)
        base = {"Content-Type": route["content_type"],
                "Last-Modified": route["last_modified"],
                "ETag": '"%s"' % route["sha256"][:32],
                "Accept-Ranges": "bytes"}
        if method == "HEAD":
            return Answer(200, "OK", base, b"", "head")
        range_header = headers.get("range")
        if not range_header:
            return Answer(200, "OK", base, body, route["answer_class"])
        return self.answer_range(route, body, range_header)

    def answer_range(self, route, body, range_header):
        """Apply this arm's range parser to one request. The A/B's whole point lives in these lines."""
        size = len(body)
        ranges = parse_range_header(range_header)
        if ranges is None:
            # A Range the server cannot parse is ignored and the full body is returned (RFC 7233 3.1),
            # so a malformed header never becomes the reason a fixture "detected" something.
            return Answer(200, "OK", {"Content-Type": route["content_type"]}, body,
                          route["answer_class"])
        if self.behaviour["range_mode"] == "wrapped" and self._is_over_read(ranges, size):
            return self._wrapped_answer(route, body, ranges)
        return self._correct_answer(route, body, ranges)

    @staticmethod
    def _is_over_read(ranges, size):
        """True for exactly the exploit's shape: first range starts at EOF, and a second follows.

        That is the request `reference_poc.over_read()` builds (`bytes={len(body)}-,{n}-`) and the one
        `find_stale_part()` validates. Any other multi-range request - two closed ranges, or a
        satisfiable first range - takes the correct path even on the vulnerable arm. That distinction is
        what the entry's `header_negative` fixtures are answered by, and it is also the honest answer to
        "what does the gateway's `-,' literal over-match": `bytes=4096-,1024-` on this site is a
        signature positive that is not the exploit shape, and it comes back as an ordinary 206.
        """
        if len(ranges) < 2:
            return False
        start, end = ranges[0]
        return start == size and end is None

    def _correct_answer(self, route, body, ranges):
        """What a fixed HTTP.sys (and nginx, and Apache) answers: one part per satisfiable range."""
        size = len(body)
        parts = []
        for start, end in ranges:
            if start is None:                       # suffix range `bytes=-N`
                length = min(end if end is not None else size, size)
                start, end = size - length, size - 1
            elif start >= size:                     # unsatisfiable: no bytes to hand back
                continue
            else:
                end = size - 1 if (end is None or end >= size) else end
            parts.append((route["content_type"], (start, end, size), body[start:end + 1]))
        if not parts:
            return Answer(416, "Requested Range Not Satisfiable",
                          {"Content-Type": route["content_type"],
                           "Content-Range": "bytes */%d" % size}, b"", "range-416")
        if len(parts) == 1 and len(ranges) == 1:
            content_type, (start, end, total), data = parts[0]
            # A single range is served as 200 with Content-Range by IIS's static handler; the body is
            # the slice, so `bytes=0-1023` on a 13338-byte file answers 1024 bytes, not the file.
            return Answer(200, "OK", {"Content-Type": content_type,
                                      "Content-Range": "bytes %d-%d/%d" % (start, end, total)},
                          data, "single-range-200")
        content_type, payload = self._multipart(route, parts)
        return Answer(206, "Partial Content", {"Content-Type": content_type}, payload, "206-correct")

    def _wrapped_answer(self, route, body, ranges):
        """The vulnerable answer: two parts, the second one's range wrapped by the stale count.

        `find_stale_part()` - the reference's own validator - accepts exactly one shape for a requested
        start `n` on a body of `size`: part 1 `bytes n-(size-1)/size` carrying the body's tail, and part
        2 `bytes n-(n-2)/size` carrying `size` bytes whose prefix is that same tail. The extra `n` bytes
        at the end of part 2 are the over-read - the bytes that sit behind the file in the response
        cache - which this site declares per route as `leak_behind`. Emitting fewer than `n` of those
        bytes makes the reference refuse the answer ("wrapped part length does not equal vehicle
        size"), which is how the app keeps the emulation honest about how much a given request can leak.
        """
        size = len(body)
        requested = ranges[1][0]
        tail = body[requested:]
        leak = self._leak_bytes(route, requested)
        parts = [(route["content_type"], (requested, size - 1, size), tail),
                 (route["content_type"], (requested, (requested - 2) % (2 ** 64), size), tail + leak)]
        content_type, payload = self._multipart(route, parts)
        return Answer(206, "Partial Content", {"Content-Type": content_type}, payload, "206-wrapped")

    def _leak_bytes(self, route, count):
        """The `count` bytes that sit behind this file in the response cache (b'' if none declared)."""
        partner = route.get("leak_behind")
        if not partner:
            return b""
        try:
            content = self.body_for(self.spec["routes"][partner])
        except KeyError:
            return b""
        return content[:count]

    def _multipart(self, route, parts):
        """Serialise parts the way IIS does: per-part Content-Type and Content-Range inside the body.

        The reference's `parse_multipart` reads the boundary out of the Content-Type, splits on
        `--boundary`, requires a blank line between each part's headers and its data, and skips the
        closing `--boundary--` segment; the shape here is what that function accepts, and it is the
        reason the response's Content-Range values live in the body rather than in the headers.
        """
        boundary = self.spec["multipart_boundary"]
        out = bytearray()
        for content_type, (start, end, total), data in parts:
            out += ("--%s\r\nContent-Type: %s\r\nContent-Range: bytes %d-%d/%d\r\n\r\n"
                    % (boundary, content_type, start, end, total)).encode("ascii")
            out += data + b"\r\n"
        out += ("--%s--\r\n" % boundary).encode("ascii")
        return "multipart/byteranges; boundary=%s" % boundary, bytes(out)

    # -- the answer table -----------------------------------------------------------------
    def answer_table(self, method="GET"):
        """Every request this arm is judged on, with its answer.

        One function feeds `build-vhost.py` (which writes it into the arm spec), the Containerfile's
        `--self-test` (which re-runs it), and `poc.py` (which replays it against the live container and
        compares) - the 63030 rule that the entry, the vhost and the evidence are one list, applied to
        answers instead of paths.
        """
        rows = []
        for path in self.spec["routes"]:
            rows.append(self.get(method, path, {}).as_row(method, path, {}))
        for path, route in self.spec["routes"].items():
            for value in route.get("ranges", []):
                rows.append(self.get(method, path, {"Range": value}).as_row(method, path,
                                                                            {"Range": value}))
        return rows


def load_spec(arm=None, spec=None):
    """`--spec PATH`, else the image's `/app/arms/<arm>.json`, else `../tmp/arms/<arm>.json`."""
    if spec:
        with open(spec) as handle:
            return json.load(handle)
    if not arm:
        raise SystemExit("need --arm or --spec")
    for candidate in (os.path.join(HERE, "arms", "%s.json" % arm),
                      os.path.join(os.path.dirname(HERE), "tmp", "arms", "%s.json" % arm)):
        if os.path.exists(candidate):
            with open(candidate) as handle:
                return json.load(handle)
    raise SystemExit("no arm spec for %r: run lab/iis-145705/build-vhost.py to make "
                     "tmp/arms/%s.json, or pass --spec" % (arm, arm))


def self_test(spec, root=HERE):
    """Answer every row the spec declares and check it, then run the reference's validators on it.

    Two different things are asserted, and the Containerfile runs this for the arm being built so an
    image cannot ship a spec its own code contradicts (the equivalent of lab/dotnet-142748's
    `nginx -t` plus its `grep -q NEMESIIS-RCE:` assertions, in a command that actually executes the
    code instead of grepping a file):

    1. every row's recorded status/bytes/sha256 equals what `Site.get` answers right now;
    2. the trigger answer is accepted or refused by the vendored reference exactly as the spec's
       `expect_reference` says - `find_stale_part` accepts it and `scan_secrets` recovers the key and
       `verify_viewstate_mac` verifies it on the vulnerable arm, and all three refuse on the patched
       arm. That pair is the counterfactual, executed in the image instead of argued in prose.
    """
    site = Site(spec, root)
    failures = 0
    print("arm %s: %d routes, %d rows, range_mode=%s"
          % (spec["arm"], len(spec["routes"]), len(spec["answers"]),
             spec["behaviour"]["range_mode"]))
    for row in spec["answers"]:
        answer = site.get(row["method"], row["path"], row["headers"])
        got, want = answer.summary(), row["expect"]
        ok = all(got[key] == want[key] for key in ("status", "bytes", "sha256", "class"))
        failures += 0 if ok else 1
        print("{:<4} {:<6} {:<34} {:>3} {:>8}B {}{}".format(
            "OK" if ok else "FAIL", row["method"], row["path"][:34], len(row["headers"]),
            got["bytes"], got["class"],
            "" if ok else "   want {} {}".format(want["class"], want["sha256"][:12])))
    if spec.get("skip_reference"):
        # build-vhost sets this when the spec's rows and the code agree but the reference validators
        # cannot be run (no machineKey in the spec) - the only current case is a spec generated for a
        # route set with no viewstate page, which the generator writes and the tests cover.
        print("skip_reference: reference validators not applicable to this spec")
        return failures
    reference = spec["expect_reference"]
    trigger = spec["trigger"]
    vehicle = site.body_for(site.spec["routes"][trigger["path"]])
    built = "bytes=%d-,%d-" % (len(vehicle), trigger["requested_start"])
    answer = site.get("GET", trigger["path"], {"Range": built})
    ok = built == trigger["range"]
    failures += 0 if ok else 1
    print("%s trigger request: %s%s" % ("OK  " if ok else "FAIL", built,
                                        "" if ok else "   spec says %s" % trigger["range"]))
    parts = poc.parse_multipart(answer.body, answer.headers.get("Content-Type", ""))
    if parts is None:
        index, stale, reason = None, None, "answer is not a parseable multipart body"
    else:
        index, stale, reason, _ = poc.find_stale_part(parts, trigger["requested_start"], vehicle,
                                                     answer.body)
    ok = (reason is None) == reference["stale_part_accepted"]
    failures += 0 if ok else 1
    print("%s find_stale_part: %s" % ("OK  " if ok else "FAIL",
                                      reason or "part %d %s" % (index, stale["range"])))
    hits = poc.scan_secrets(answer.body)
    keys = sorted({h["value"].decode("ascii", "replace") for h in hits if h["name"] == "validationKey"})
    ok = (reference["validation_key"] in keys) == reference["scan_secrets_finds_key"]
    failures += 0 if ok else 1
    print("%s scan_secrets: %d validationKey candidate(s)%s"
          % ("OK  " if ok else "FAIL", len(keys),
             "" if not keys else " %s..." % keys[0][:20]))
    page_path = reference["viewstate_path"]
    page = site.body_for(site.spec["routes"][page_path]).decode("utf-8")
    viewstate = re.search(r'id="__VIEWSTATE"\s+value="([^"]*)"', page).group(1)
    verified = poc.verify_viewstate_mac(viewstate, reference["validation_key"],
                                        spec["machine_key"]["viewstate_generator"], page_path)
    ok = (verified is not None) == reference["viewstate_mac_verifies"]
    failures += 0 if ok else 1
    print("%s verify_viewstate_mac(%s): %s"
          % ("OK  " if ok else "FAIL", page_path,
             json.dumps(verified, sort_keys=True) if verified else "no scheme matched"))
    return failures


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    sys_version = ""

    def version_string(self):                      # noqa: A003 - BaseHTTPRequestHandler's hook
        """`Microsoft-IIS/10.0`, the arm's own identity, on every reply.

        Set through this hook rather than added by hand: `send_response()` emits its own `Server` from
        here, so hand-adding one gives two Server lines (the bug lab/panos-0342 documents).
        """
        return self.server.site.spec["server"]["server"]

    def log_message(self, fmt, *args):             # noqa: A003 - http.server's hook; the log is ours
        pass

    def send(self, method):
        answer = self.server.site.get(method, self.path, dict(self.headers))
        payload = answer.body if method != "HEAD" else b""
        self.send_response(answer.status, answer.reason)
        for name, value in answer.headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)
        self.server.record(self.server, self.command, self.path, answer, self.client_address[0])

    def do_GET(self):                              # noqa: N802
        self.send("GET")

    def do_HEAD(self):                             # noqa: N802
        self.send("HEAD")

    def do_POST(self):                             # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self.send("POST")


def build_server(spec, address, log_path=None):
    http.server.HTTPServer.allow_reuse_address = True
    http.server.HTTPServer.address_family = socket.AF_INET
    server = http.server.ThreadingHTTPServer(address, Handler)
    server.site = Site(spec)
    server.log_lock = threading.Lock()
    server.access_log = sys.stdout if log_path == "-" else (
        open(log_path, "a", encoding="utf-8") if log_path else None)
    server.record = record
    return server


def record(server, method, target, answer, peer):
    """Append one Common Log Format line, because `bin/lab-session.py:266` parses `"METHOD TARGET` out
    of the access log and `lab/exploits/*/manifest.json` compares it with the request the entry
    declares (CVE-2021-41773's first A/B credited a signature for catching nothing because the victim
    logged a normalised path). The raw request target is logged, never a decoded one, and nothing
    follows the size - the format the other victims emit is the format the parser accepts. The answer
    *class* lives in the arm spec's answer table instead of in the log line, which is what lets
    `poc.py` compare a live reply with the recorded one without teaching the log a fifth field.
    """
    if server.access_log is None:
        return
    stamp = time.strftime("%d/%b/%Y:%H:%M:%S %z")
    line = '%s - - [%s] "%s %s HTTP/1.1" %d %d' % (peer, stamp, method, target, answer.status,
                                                   len(answer.body))
    with server.log_lock:
        server.access_log.write(line + "\n")
        server.access_log.flush()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--arm", choices=list(ARMS), help="which arm to serve")
    parser.add_argument("--spec", help="arm spec to load instead of the image's own")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--access-log", default=None, help="log file, or - for stdout")
    parser.add_argument("--self-test", action="store_true", help="answer every fixture and exit")
    parser.add_argument("--print-answers", action="store_true", help="print the recorded answer table")
    args = parser.parse_args(argv)
    spec = load_spec(args.arm, args.spec)
    if args.self_test:
        sys.exit(1 if self_test(spec) else 0)
    if args.print_answers:
        print(json.dumps(spec["answers"], indent=1))
        return
    server = build_server(spec, (args.bind, args.port), args.access_log)
    print("ff-iis-145705-%s: %s on %s:%d, %d routes, range_mode=%s"
          % (spec["arm"], spec["server"]["server"], args.bind, args.port, len(spec["routes"]),
             spec["behaviour"]["range_mode"]), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
