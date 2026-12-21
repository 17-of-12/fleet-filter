#!/usr/bin/env python3
"""The MiCollab AWV `vcs_call` CGI for CVE-2026-146888: one set of rules, plus its data.

Everything this server answers comes from the arm spec given to `--arm`, computed here:

    find_row(spec, method, path, query, headers)  the declared row a request names
    answer_row(spec, row)                         (status, body, command, delay) it answers
    command_for(spec, params)                     the `tpclient` line AWV builds, per arm
    model_stdout(spec, command)                   the bytes that command prints
    execute_command(command)                      run it for real through /bin/sh

`build-vhost.py` generates `app/rows.json` and `app/arms/{vuln,patched}.json` by calling
these functions, so a recorded row cannot disagree with the code that serves it;
`--self-test` recomputes every recorded row, and `--execute` runs every recorded command
through `/bin/sh` and compares stdout with `model_stdout()`. That is the check that
keeps a vulnerable claim - "this build ran the injected command and printed this" - from
becoming prose. The two arms differ in two switches, both declared in the spec's `arms`
block and both named by the reference PoC's own verdict table (vendored at `ref/poc.py`):
the fixed build refuses an unauthenticated `hold` with `code="1500"` before it builds any
command, and it single-quotes the parameters it does interpolate.

The bug in one sentence: `vcs_call` takes `legid` from the query and passes it unquoted
into `/usr/awc/tns/tpclient leg.hold <call_callid> <legid>`, which a shell runs, so
`legid=$(sleep 1)` executes `sleep 1`; the CGI prints no command output, so the reference
PoC measures how long the response takes. Affected: MiCollab through 10.3 (10.3.0.18).
Fixed in 10.3 HF1 (10.3.0.105).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import re
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

HERE = Path(__file__).resolve().parent
SPEC_CANDIDATES = {"vuln": "arms/vuln.json", "patched": "arms/patched.json"}

# The program the CGI runs. The Containerfile installs a stub at this path so a recorded command
# can actually be executed on either arm and print something an arm spec can record; `--execute`
# runs it and compares stdout with `model_stdout()`, so "this build ran this command and printed
# this" is measured rather than asserted.
TPCLIENT = "/usr/awc/tns/tpclient"

# The paths this CVE's request shape is served from. `vcs_call` is what the reference PoC
# requests; `vcs%5fcall` is the same file with the underscore percent-encoded, which a
# scanner or a proxy produces and which the gateway matches as its own literal prefix
# because its folding keeps percent-escapes (it only lower-cases their hex digits).
ENDPOINTS = {
    "vcs_call": "/awcuser/cgi-bin/vcs_call",
    "vcs_call_escaped": "/awcuser/cgi-bin/vcs%5fcall",
    "awv_root": "/awv/",
}


def default_spec_path(app: Path, arm: str) -> Path:
    """Where this app finds the spec for an arm name.

    `build-vhost.py` writes the same files it writes to `app/rows.json`, and the
    Containerfile copies `app/`, so the server, `--self-test` and `--execute` all read
    what `gen_store_entry.py` generated rather than a second copy written by hand.
    """
    return app / SPEC_CANDIDATES[arm]


def load_spec(app: Path, arm: str) -> dict:
    return json.loads(default_spec_path(app, arm).read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- rules


def normalize_query(raw_query: str):
    """Query pairs in wire order, values percent-decoded, keys exactly as sent.

    The CGI reads `$_GET`, so `legid=$(sleep%201)` and `legid=$(sleep+1)` are the same
    value while `CALL_callid` and `call_callid` are two parameters. Decoding values but
    not keys is the honest version of `parse_str()`.
    """
    pairs = []
    for chunk in raw_query.split("&"):
        if not chunk:
            continue
        name, _, value = chunk.partition("=")
        pairs.append((name, unquote(value.replace("+", " "))))
    return pairs


def canonical_query(pairs) -> str:
    """Re-serialise pairs the way a spec declares them, so one request has one identity."""
    return "&".join(f"{name}={value}" for name, value in pairs)


def normalize_path(path: str) -> str:
    return posixpath.normpath(path) if path.startswith("/") else path


def rows(spec: dict) -> list:
    """Every row the spec declares, with `request` split into method/path/query."""
    return list(spec.get("rows", []))


def row_request(row: dict) -> tuple:
    """(method, path, query) of a row, from its `request` string."""
    method, _, rest = row["request"].partition(" ")
    path, _, query = rest.partition("?")
    return method, path, query


def row_index(spec: dict) -> dict:
    """{(method, path, query): row} holding every spelling of each declared row's identity.

    A row's identity is its *decoded* request. The table may declare `legid=$(sleep 1)` while the
    wire carries `legid=%24%28sleep%201%29`, and one vcs_call row is declared with a partially
    escaped value (`legid=$(id>%2Ftmp%2Fff-146888)`), so an index keyed on the raw declared string
    alone left that row unreachable from any other spelling - the direct probe answered 404 for a
    row the arm itself declares. The raw spelling is inserted first, so it still wins wherever two
    rows share a normalised form (the plain `/awcuser/cgi-bin/vcs_call` path and its `%5f` twin).
    """
    index = {}
    for row in rows(spec):
        method, path, query = row_request(row)
        canonical = canonical_query(normalize_query(query))
        for key in ((method, path, query),
                    (method, normalize_path(path), canonical),
                    (method, unquote(path), canonical)):
            index.setdefault(key, row)
    return index


def find_row(spec: dict, method: str, path: str, query: str = "", headers=None):
    """The declared row a request names, or None.

    Lookup order is the app's rule, not a detail. The query is canonicalised first -
    percent-decoded values re-serialised in wire order - because the reference PoC sends
    `legid=%24%28sleep%201%29` while the table declares `legid=$(sleep 1)`; without that
    step the PoC's own request would miss the row it is named for. Then the *decoded*
    path, because `/awcuser/cgi-bin/vcs%5fcall?...` and `/awcuser/cgi-bin/vcs_call?...`
    are the same file to the web server but two different strings to a literal matcher,
    so the spec declares rows for both spellings. Then a row declared with no query, and
    finally the `catch_all`, so the socket and the table cannot disagree about an unknown
    path.
    """
    declared = row_index(spec)
    candidates = [path]
    decoded = unquote(path)
    if decoded != path:
        candidates.append(decoded)
    queries = [query]
    canonical = canonical_query(normalize_query(query))
    if canonical != query:
        queries.append(canonical)
    for candidate in candidates:
        for normalised in {candidate, normalize_path(candidate)}:
            for candidate_query in queries:
                row = declared.get((method, normalised, candidate_query))
                if row is not None and headers_match(row, headers or {}):
                    return row
    for candidate in candidates:
        for normalised in {candidate, normalize_path(candidate)}:
            row = declared.get((method, normalised, ""))
            if row is not None and headers_match(row, headers or {}):
                return row
    catch_all = spec.get("catch_all")
    if catch_all and headers_match(catch_all, headers or {}):
        return catch_all
    return None


def headers_match(row: dict, headers: dict) -> bool:
    """A row that names `required_headers` only answers when the request carries them.

    The authenticated spelling of the same endpoint (the shape CVE-2026-146859 needed)
    carries `Cookie: awvsession=...`; declaring it as a row keeps the negative control
    from being an invented response.
    """
    required = row.get("required_headers") or {}
    if not required:
        return True
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    return all(lowered.get(str(k).lower()) == str(v) for k, v in required.items())


def params_of(spec: dict, row: dict) -> dict:
    """The CGI parameters a row carries, as the template's placeholders need them."""
    return dict(normalize_query(row.get("query", "")))


def command_for(spec: dict, params: dict) -> str | None:
    """The shell string AWV builds from the request parameters, quoted per arm.

    This is where the fix lives, expressed as data instead of two functions:
    `/usr/awc/tns/tpclient leg.hold <call_callid> <legid>` run through a shell, and the
    only difference between the arms is whether the parameters are quoted on the way in.
    """
    template = spec.get("command_template")
    if not template:
        return None
    if spec["arms"].get("legid_escaping"):
        return template.format(**{k: shell_quote(v) for k, v in params.items()})
    try:
        return template.format(**params)
    except KeyError:
        return None


def shell_quote(value: str) -> str:
    """POSIX single-quoting: the patched arm's sanitisation of a parameter."""
    return "'" + str(value).replace("'", "'\"'\"'") + "'"


def model_stdout(spec: dict, command: str | None) -> str:
    """The bytes `command` prints, derived from the arm's declared identity.

    Three shapes are modelled, because those are the three the lane records:
      `echo ...`           - the word list, expanded.
      `id ...`             - the arm's identity line, from `spec["identity"]`.
      `<program> args...`  - a program that echoes its own arguments, which is what the
                             Containerfile installs at `/usr/awc/tns/tpclient` (the appliance's
                             real tpclient talks to the call server; the stub exists so the
                             command the CGI builds has an observable output on both arms).
    A spec may also declare `command_stdout` for a command and that wins. `--execute` runs the
    command through /bin/sh for real and compares, so neither the derived nor the declared form
    can drift into a claim about output the shell would not print, and the difference between the
    arms' output for one request is the quoting fix.
    """
    if not command:
        return ""
    declared = spec.get("command_stdout", {})
    if command in declared:
        return declared[command]
    program, _, arguments = command.partition(" ")
    if program in (TPCLIENT, "/bin/echo", "echo"):
        words = " ".join(expanded_words(spec, arguments))
        if program in ("/bin/echo", "echo"):
            return "%s\n" % words
        return "%s: %s\n" % (os.path.basename(program), words)
    if program == "id":
        return identity_line(spec)
    return ""


def expanded_words(spec: dict, arguments: str) -> list:
    """The argv /bin/sh would pass to a program, one string per word, after expansion.

    A word whose whole content is an unquoted `$( )` that expands to nothing disappears: `sh -c
    'tpclient leg.hold 4417 $(sleep 1)'` runs tpclient with two arguments, not with an empty third,
    so the stub's `$*` is `leg.hold 4417` and not `leg.hold 4417 `. A quoted empty word (`''`) is
    kept, because quoting is exactly how the shell is asked for an empty argument - and this lane's
    patched arm quotes everything, so the rule has to tell the two apart (the first version of
    `sh_words` stripped quotes and so could not, which is what made `--execute` fail the build).
    """
    words = []
    for word in sh_words(arguments):
        expanded = expand_word(spec, word)
        if expanded == "" and not fully_quoted(word):
            continue
        words.append(expanded)
    return words


def fully_quoted(word: str) -> bool:
    """True when a word is nothing but quoted runs - `''`, `'x'`, `'a''b'` - so it stays as one
    argument even when its content is empty."""
    if not word:
        return False
    index = 0
    while index < len(word):
        char = word[index]
        if char not in "'\"":
            return False
        end = word.find(char, index + 1)
        if end < 0:
            return False
        index = end + 1
    return True


def response_for(spec: dict, row: dict) -> dict:
    """(status, body, command, delay) for a row - the whole observable answer.

    The command is never read from the row, it is re-derived with `command_for()` from the row's
    own parameters and the arm's quoting switch, so a recorded row cannot name a command the code
    would not build (the invariant lab/dlink-151073 keeps for its ncc2 dispatcher). `runs_command`
    is false when the CGI refuses before the shell: that is what makes the patched arm's negative
    control honest - the `$(sleep 1)` is not optimised away, the request is refused before any
    command exists, so there is nothing to delay on and nothing to print.
    """
    command = command_for(spec, params_of(spec, row)) if row.get("runs_command") else None
    body = row["answer_text"]
    return {
        "status": int(row["status"]),
        "body": body,
        "body_sha256": sha256_text(body),
        "command": command,
        "command_output": model_stdout(spec, command) if command else None,
        "delay_seconds": float(row.get("delay_seconds", 0.0)),
    }


def answer_row(spec: dict, row: dict) -> dict:
    """Recompute one recorded row - the exact response the server will send."""
    return response_for(spec, row)


def answer(spec: dict, method: str, path: str, query: str = "", headers=None) -> dict:
    """The response this server gives for a request, from the arm's rules alone."""
    row = find_row(spec, method, path, query, headers)
    if row is None:
        return {"status": 404, "body": "not found", "body_sha256": sha256_text("not found"),
                "command": None, "command_output": None, "delay_seconds": 0.0}
    return answer_row(spec, row)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def regex_alternative(value: str) -> str:
    """One regex alternative matching exactly `value`, for building a variant's uri_regex.

    `bin/render-gateway-detection.py` refuses a variant whose own fixtures do not match its
    `uri_regex`, and `bin/store-sync.py` runs that check through this lane's generator, so the
    alternation is generated from the values the table declares instead of being typed.
    """
    return re.escape(value)


def identity_line(spec: dict) -> str:
    """The exact line `id` prints in this arm's container, or '' when the arm declares none.

    Declared as data (`uid`, `user`, `gid`, `group`, `groups` where each group is `0(root)`- shaped)
    so a command substitution of `$(id)` can be modelled and then verified by running the real
    `id` in the container during the build.
    """
    identity = spec.get("identity") or {}
    if not identity:
        return ""
    return "uid=%s(%s) gid=%s(%s) groups=%s\n" % (
        identity.get("uid"), identity.get("user"), identity.get("gid"), identity.get("group"),
        ",".join(str(group) for group in identity.get("groups", [])),
    )


SUBSTITUTION = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")


def substitution_output(spec: dict, inner: str) -> str:
    """What `$( ... )` expands to, for the substitutions this lane records.

    `sleep N` prints nothing, `id` prints the arm's identity line, `id>file` prints nothing and
    writes the file, `echo x` prints `x`. Anything else expands to nothing, which `--execute`
    catches because the real shell prints something the spec did not declare.
    """
    inner = inner.strip()
    if inner.startswith("sleep"):
        return ""
    command, _, redirect = inner.partition(">")
    if command.strip().startswith("id"):
        if redirect:
            return ""
        return identity_line(spec).rstrip("\n")
    if inner.startswith("echo "):
        return inner[len("echo "):]
    return ""


def sh_words(command: str) -> list:
    """Split a command's argument string the way /bin/sh splits one word list.

    Splits on unquoted whitespace, and a word keeps its quotes: quoting is what decides whether a
    `$( )` inside the word is expanded - the whole difference between this CVE's two arms - so a
    model that strips the quotes cannot tell `legid=$(id)` from `legid='$(id)'` and would report
    `tpclient: leg.hold 4417 uid=0(root)...` for the patched arm, which only ever prints the
    literal `$(id)`. A `$( ... )` or backticked group is also one word even when it holds spaces:
    sh performs substitution before it splits the *result*, so `$(sleep 1)` never becomes two words
    on the way to tpclient.
    """
    words, current, index = [], "", 0
    while index < len(command):
        char = command[index]
        if char in "'\"":
            quote = char
            end = index + 1
            while end < len(command) and command[end] != quote:
                end += 1
            current += command[index:end + 1]
            index = end + 1
            continue
        if char == "$" and command[index:index + 2] == "$(":
            end, depth = index + 1, 1
            while end < len(command) and depth:
                if command[end] == "(":
                    depth += 1
                elif command[end] == ")":
                    depth -= 1
                end += 1
            current += command[index:end]
            index = end
            continue
        if char == "`":
            end = command.find("`", index + 1)
            end = len(command) if end < 0 else end + 1
            current += command[index:end]
            index = end
            continue
        if char in " \t\n":
            if current:
                words.append(current)
                current = ""
            index += 1
            continue
        current += char
        index += 1
    if current:
        words.append(current)
    return words


def expand_word(spec: dict, word: str) -> str:
    """Expand the unquoted substitutions of one shell word; leave quoted ones literal."""
    out, index = [], 0
    while index < len(word):
        if word[index] in "'\"":
            quote = word[index]
            start = index + 1
            index = start
            while index < len(word) and word[index] != quote:
                index += 1
            out.append(word[start:index])
            index += 1
            continue
        match = SUBSTITUTION.match(word, index)
        if match:
            out.append(substitution_output(spec, match.group(1) or match.group(2)))
            index = match.end()
            continue
        out.append(word[index])
        index += 1
    return "".join(out)


# ---------------------------------------------------------------------- execution


def execute_command(command: str) -> str:
    """Run a command the way AWV does - through /bin/sh - and return stdout."""
    done = subprocess.run(
        ["/bin/sh", "-c", command], capture_output=True, text=True, check=False, timeout=60
    )
    return done.stdout


def check_command(spec: dict, command: str, expect: str | None = None) -> dict:
    """Run a recorded command and compare its real output with the declared output."""
    declared = model_stdout(spec, command)
    if expect is not None and expect != declared:
        raise AssertionError(
            f"recorded output for {command!r} disagrees with model_stdout:\n"
            f"declared {expect!r}\nmodelled {declared!r}"
        )
    actual = execute_command(command)
    if actual != declared:
        raise AssertionError(f"{command!r} printed {actual!r}, spec declares {declared!r}")
    return {"command": command, "stdout": actual, "stdout_sha256": sha256_text(actual)}


# ----------------------------------------------------------------------- serving


class VcsCallHandler(BaseHTTPRequestHandler):
    """Serves one arm's table verbatim; every response is the row's `answer_text`.

    `--self-test` and `--execute` pass without this class existing, because both call
    `answer()` directly - which is the wall the 146879 lane recorded: an arm that
    verified offline answered 501 in production because the handler had no `do_GET`. So
    the handler does exactly one thing: look the row up, write the declared bytes, and
    apply the row's declared delay before writing, so the timing the PoC measures is also
    part of the table rather than an accident of the container.
    """

    server_version = "MiCollabAWV"
    protocol_version = "HTTP/1.1"

    def _respond(self) -> None:
        parts = urlsplit(self.path)
        headers = {k: v for k, v in self.headers.items()}
        # The path goes to `find_row()` as the client sent it: the lookup itself decides what to
        # normalise. Normalising here first was a second rule in a second place, and it silently
        # collapsed every trailing slash (`posixpath.normpath('/awv/')` is `/awv`), so the landing
        # page was served as a 404 by the socket while `--self-test` - which never touches a path -
        # kept saying the arm was fine.
        row = find_row(self.server.spec, self.command, parts.path, parts.query, headers)
        if row is None:
            status, body, delay, command = 404, "not found", 0.0, None
            row_headers = {"Content-Type": "text/html; charset=UTF-8", "Connection": "close"}
        else:
            result = answer_row(self.server.spec, row)
            status, body, delay = result["status"], result["body"], result["delay_seconds"]
            command = result["command"]
            row_headers = row.get("response_headers") or self.server.spec["response_headers"]
        apply_delay(self.server.spec, command, delay)
        payload = body.encode("utf-8")
        self.send_response(status)
        for name, value in row_headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802 - http.server's spelling
        self._respond()

    def do_HEAD(self) -> None:  # noqa: N802
        self._respond()

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write("access %s\n" % (fmt % args))


def apply_delay(spec: dict, command: str | None, declared: float) -> float:
    """Make the response take the time the row says it takes, and say how long that was.

    The reference PoC's only observable is latency, so latency has to be part of the table
    rather than a side effect of the container. With `FF_EXECUTE=1` (what the Containerfile
    sets) the row's command is run for real and its measured runtime *is* the delay, so the
    delay an A/B records comes from executing the injected command - the same command
    `--execute` verified at build time. Without it the declared `delay_seconds` is slept,
    which is the modelled form of the same answer.
    """
    if command and os.environ.get("FF_EXECUTE") == "1":
        started = time.monotonic()
        execute_command(command)
        return time.monotonic() - started
    if declared:
        time.sleep(declared)
    return declared


def serve(spec: dict, port: int) -> None:
    httpd = ThreadingHTTPServer(("0.0.0.0", port), VcsCallHandler)
    httpd.spec = spec
    sys.stderr.write(f"serving {spec['arm']} version {spec['version']} on :{port}\n")
    httpd.serve_forever()


# ----------------------------------------------------------------------- offline


def self_test(spec: dict) -> int:
    """Recompute every recorded row from the rules, and fail if any row disagrees."""
    checked = 0
    for row in rows(spec):
        computed = answer_row(spec, row)
        if computed["status"] != int(row["status"]):
            raise AssertionError(f"{row['request']}: recorded {row['status']} vs {computed['status']}")
        if computed["body_sha256"] != row["body_sha256"]:
            raise AssertionError(f"{row['request']}: recorded body digest moved")
        if bool(computed["command"]) != bool(row.get("command")):
            raise AssertionError(
                f"{row['request']}: runs_command says {bool(row.get('command'))} but the "
                f"arm's rules build {computed['command']!r}"
            )
        if computed["command"] and row.get("command_output") != computed["command_output"]:
            raise AssertionError(f"{row['request']}: recorded output is not what the model prints")
        if computed["command"] and computed["command"] != row["command"]:
            raise AssertionError(
                f"{row['request']}: recorded command {row['command']!r} != built "
                f"{computed['command']!r}"
            )
        checked += 1
    return checked


def execute_all(spec: dict) -> int:
    """Run every command the spec recorded, on the host that must reproduce it."""
    checked = 0
    for row in rows(spec):
        if row.get("command"):
            check_command(spec, row["command"], row.get("command_output"))
            checked += 1
    return checked


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="MiCollab AWV vcs_call CGI (CVE-2026-146888)")
    parser.add_argument("--arm", required=True, choices=sorted(SPEC_CANDIDATES))
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--spec-file", default=None)
    parser.add_argument("--print", dest="print_spec", action="store_true")
    args = parser.parse_args(argv)
    spec_path = Path(args.spec_file) if args.spec_file else default_spec_path(HERE, args.arm)
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    if args.print_spec:
        print(json.dumps(spec, indent=2, sort_keys=True))
        return 0
    if args.self_test:
        print(f"self-test {args.arm}: {self_test(spec)} rows checked")
        return 0
    if args.execute:
        print(f"execute {args.arm}: {execute_all(spec)} commands ran as declared")
        return 0
    serve(spec, args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
