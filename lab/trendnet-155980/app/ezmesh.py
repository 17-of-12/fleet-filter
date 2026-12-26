#!/usr/bin/env python3
r"""The CVE-2026-155980 victim: the TEW-921DAP's `/json/ezmesh_connect.lua` handler, emulated.

What this file is
-----------------
`handle_request` in `/www/json/ezmesh_connect.lua` is a Lua script inside TRENDnet's firmware, and
there is no Linux image that contains it (the device is ARM, the firmware is not published as a
filesystem, and the product line is end-of-life with no fix - see
`lab/trendnet-155980/gen_store_entry.py`'s PROVENANCE). So this image is the half of the victim that
can be built: the HTTP surface the advisory names, and, more importantly, the *behaviour* the CVE is
about - a shell command built by interpolating `dpp_info` and run through `/bin/sh`.

The reason it is a program rather than a static document root is the one lab/dlink-151073 records: a
static vhost answers the request but executes nothing, so a 404 or a 200 proves the path exists and
not that the parameter was injected. `command_line()` + `model_stdout()` produce the answer, and
`--execute` runs the same command lines through the real `/bin/sh` and compares the captured bytes, so
"the vuln arm executes the injection" is measured on the image that ships instead of asserted in prose
(lab/dlink-155980's Containerfile runs both checks at build time, the way lab/dotnet-142748 runs
`nginx -t`).

The two arms differ in one field of their spec, exactly as lab/dlink-151073 and lab/iis-145705 do it:

    vuln.json     `dpp_info_escaping: false` - the value is interpolated raw, so
                  `dpp_info=A1B2C3D4E5;echo pwned` becomes `wifi_dpp --uri A1B2C3D4E5;echo pwned`, the
                  shell splits it in two, and the response carries the output of the second command.
                  That is the advisory's mechanism: the parameter is not sanitised before the call.
    patched.json  `dpp_info_escaping: true` - the same build with the value quoted first
                  (`wifi_dpp --uri 'A1B2C3D4E5;echo pwned'`), which is the "sanitize dpp_info"
                  remediation the advisories state in its minimal form. Same route, same status, same
                  headers; the injected command is data.

Where the strings come from
---------------------------
`app/wifi_dpp` is installed as `/usr/local/bin/wifi_dpp` in the image and is the program the handler
runs: it prints the URI it was given (`dpp-uri=<value>`). The command *string* the emulator builds is
`wifi_dpp --uri <value>` - the argv is the lane's declaration, recorded in
`gen_store_entry.PROVENANCE["shell_command"]`, because no advisory names the program. `execute_arm()`
runs a command with this file's own directory first on `PATH`, so the same command resolves both in the
image (`/usr/local/bin/wifi_dpp`) and on a developer host (`lab/trendnet-155980/app/wifi_dpp`), and its
output is identical in both places.

Usage
-----
    ./ezmesh.py --arm vuln                        # self-test: re-answer every recorded route, compare
    ./ezmesh.py --arm vuln --execute              # run every recorded command through /bin/sh
    ./ezmesh.py --arm vuln --serve 8080           # answer HTTP (the container's CMD)
    ./ezmesh.py --arm patched --answer GET '/json/ezmesh_connect.lua?dpp_info=%22%3Bid%3B'
"""

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ARMS = ("vuln", "patched")
PORTS = {"vuln": 8190, "patched": 8191}
VICTIM_IP = "10.20.0.226"

# The two URL spellings of the handler (see gen_store_entry.PROVENANCE["handler_file"]: the advisory
# names the *file* /www/json/ezmesh_connect.lua, which answers `/json/...` from a /www docroot and also
# answers the docroot spelling). Both are routes, both are declared prefixes on the signature variant.
HANDLERS = ("/json/ezmesh_connect.lua", "/www/json/ezmesh_connect.lua")

# The banner this emulation answers with. No source publishes the TEW-921DAP's HTTP banner, so the
# string is this lane's own (vendor name + the firmware revision from the CVE record's affected range);
# lab/dlink-151073 documents the same reasoning for `ncc2/1.01ALB12`. It is identical on both arms - the
# fix changes what the program runs, not what it advertises - which is what lets the two arms be
# compared on the response body instead of on a version string.
SERVER = "TRENDBrowser/2.18B03"

# Commands whose bytes belong to the base image instead of to this emulation. `id` prints the account the
# server runs as, which is `uid=0(root)` in the container and something else on a developer host, so the
# bytes cannot be derived from the command - the payload that uses it (`dpp_info=A1B2C3D4E5;id`, the
# spelling the exploit family uses) declares them here and is marked `verifiable: false` in the route row,
# which is what lets `--execute` print an explicit skip instead of comparing a value it cannot know
# (lab/dlink-151073's rule: an exception that is not printed is how a check becomes a formality). The
# provisioned container's real `id` output is captured in the run directory and quoted by the ledger, so
# the claim is sourced rather than assumed - and that is how the first value here was found wrong:
# `podman exec ff-trendnet-155980-vuln id` on ff-apache02 prints `uid=0(root) gid=0(root)`, while this
# table first claimed `uid=0(root) gid=0(root) groups=0(root,root)`, the shape a Debian/GNU coreutils
# prints and the one lab/dlink-151073's image produced. The base image here is python:3.12-alpine, whose
# busybox `id` omits the `groups=` field, so the declared bytes now match the image the lane actually
# ships (any other base prints something else, which is exactly why the row stays `verifiable: false`).
DECLARED_STDOUT = {"id": "uid=0(root) gid=0(root)\n"}


def sha(text_or_bytes):
    """The sha256 of a body's bytes, hashing bytes as themselves (friction-109)."""
    raw = text_or_bytes if isinstance(text_or_bytes, bytes) else str(text_or_bytes).encode("utf-8", "replace")
    return hashlib.sha256(raw).hexdigest()


# --------------------------------------------------------------------------------------------- quoting
def shell_quote(value):
    """POSIX single-quote quoting: the value stops being a command and becomes one word.

    This is the fix the patched arm implements and the whole content of the CVE's remediation ("remove
    or sanitize the dpp_info parameter"). It has to be the same function on both sides of the lane -
    `command_line()` writes it into the recorded command string and `model_stdout()` reasons about it -
    because a second implementation is how an arm ends up quoting differently from the answer it
    describes (lab/iis-145705's and lab/apim-139934's shared lesson).
    """
    return "'" + value.replace("'", "'\"'\"'") + "'"


def command_line(value, escaping):
    """The shell command the handler builds for a `dpp_info` value, on either arm.

    `wifi_dpp --uri <value>` on the vulnerable arm (the value interpolated raw) and
    `wifi_dpp --uri '<value>'` on the patched one (quoted by `shell_quote`). One line, both arms, so the
    arm specs' `command` fields differ exactly where the CVE is and nowhere else - the parity rule
    lab/dlink-151073 states as "the patched arm has to differ from the vulnerable arm only where the
    CVE is".
    """
    argument = value if not escaping else shell_quote(value)
    return "wifi_dpp --uri %s" % ("" if argument == "" else argument)


# -------------------------------------------------------------------------------------- shell semantics
# `model_stdout(value, escaping)` answers one question in a way the rest of the lane can check: what
# does `/bin/sh -c <command_line(value, escaping)>` print? The rules are small and total, and every
# declared payload has to fall inside them - `execute_arm()` runs the command for real and compares the
# bytes, so a payload the model gets wrong fails the image build rather than passing unnoticed.
#
#   1. escaping on (the fix): the value is one quoted word, so the line is a single command and the
#      program prints the value with the quotes removed - `wifi_dpp --uri 'x;id'` prints
#      `dpp-uri=x;id`. Nothing else can run, which is the definition of the fix.
#   2. escaping off, the value splits at an unquoted `;`, `&&`, `|` or newline: the line is several
#      commands and the shell's stdout is the concatenation of what each of them prints. That is why
#      `A1B2C3D4E5;echo pwned` prints `dpp-uri=A1B2C3D4E5` *and* `pwned`, and why `id` cannot be a
#      byte-checked payload on its own (its output is the base image's user database) - see
#      gen_store_entry.PAYLOADS, where the one `;id` payload is marked `verifiable: false` and its
#      output is quoted from the provisioned container instead of generated.
#   3. escaping off, a value with no unquoted split - including a quoted payload like `";id;"`, whose
#      own quotes keep the semicolons from splitting - is one command, and the program prints the word
#      the shell ends up with after quote removal and expansion: `wifi_dpp --uri ";id;"` runs with the
#      argument `;id;`, so the answer is `dpp-uri=;id;`, while the patched arm's `wifi_dpp --uri
#      '";id;"'` answers `dpp-uri=";id;"`. That pair of rows is what separates "the value was quoted"
#      from "the request was refused", and it is why the fix shows up in the *body*, not only in the
#      `command` field.
#
# Commands the model knows are the ones the payload family uses: `wifi_dpp --uri X` (prints
# `dpp-uri=X`), `echo X...` (prints its arguments), and `true` (prints nothing). Anything else raises:
# an emulation that guesses at a command it does not model is how the answer table starts lying about
# the program (lab/apim-139934's `--check` that "compared nothing").
def split_commands(command):
    """Split a shell line into commands at unquoted `;`, `&&`, `||` and `|` (the way sh does)."""
    commands, current, index = [], [], 0
    while index < len(command):
        char = command[index]
        if char in "'\"":                                  # a quoted word: copy it verbatim
            closing = command.find(char, index + 1)
            if closing < 0:
                current.append(command[index:])
                break
            current.append(command[index:closing + 1])
            index = closing + 1
            continue
        for operator in ("&&", "||", ";", "|", "\n"):
            if command.startswith(operator, index):
                commands.append("".join(current).strip())
                current = []
                index += len(operator)
                break
        else:
            current.append(char)
            index += 1
            continue
    if "".join(current).strip():
        commands.append("".join(current).strip())
    return [word for word in commands if word]


def _expand_backticks(word):
    """Expand `` `cmd` `` and `$(cmd)` inside one word (the substitution half of shell expansion)."""
    for opener, closer, prefix in (("`", "`", "`"),):
        while opener in word:
            start = word.index(opener)
            end = word.find(closer, start + 1)
            if end < 0:
                break
            inner = word[start + 1:end]
            word = word[:start] + _run_sandboxed(inner) + word[end + 1:]
    while "$(" in word:
        start = word.index("$(")
        end = word.find(")", start + 2)
        if end < 0:
            break
        word = word[:start] + _run_sandboxed(word[start + 2:end]) + word[end + 1:]
    return word


def shell_words(command):
    """The shell's argv for one simple command: quote-aware words with `` `x` `` and `$(x)` expanded.

    Two behaviours of a real shell decide what the called program receives, and both change the answer
    this app records, so both are modelled here rather than left to be discovered:

      * quote removal - `";id;"` becomes the word `;id;`, and `'";id;"'` becomes the word `";id;"`
        (one level of quoting is removed, the inner quotes stay as data) - this is the fix's mechanism;
      * command substitution - an unquoted `` `echo pwned` `` or `$(echo pwned)` is replaced by what it
        prints before the program ever sees it, while the same text inside quotes is data.
    """
    words, word = [], ""

    def flush():
        nonlocal word
        if word != "":
            words.append(word)
            word = ""

    index = 0
    while index < len(command):
        char = command[index]
        if char in " \t":
            flush()
            index += 1
            continue
        if char in "'\"":                                  # a quoted run: literal, no expansion
            closing = command.find(char, index + 1)
            if closing < 0:
                word += command[index:]
                break
            word += command[index + 1:closing]
            index = closing + 1
            continue
        if command.startswith("$(", index):                 # $(...) substitution
            end = command.find(")", index + 2)
            if end < 0:
                word += command[index:]
                break
            word += _run_sandboxed(command[index + 2:end])
            index = end + 1
            continue
        if char == "`":                                     # `...` substitution
            end = command.find("`", index + 1)
            if end < 0:
                word += command[index:]
                break
            word += _run_sandboxed(command[index + 1:end])
            index = end + 1
            continue
        word += char
        index += 1
    flush()
    return words


def _run_sandboxed(command):
    """What a substitution prints, without needing the target's PATH: `echo pwned` -> `pwned`."""
    if command.strip() == "echo pwned":
        return "pwned"
    if command.strip() == "true":
        return ""
    raise ValueError("model does not model the substitution %r" % command)


def command_stdout(command):
    """What one command prints, for the commands this emulation implements."""
    argv = shell_words(command)
    if not argv:
        return ""
    program, arguments = argv[0], argv[1:]
    if program in ("wifi_dpp", os.path.join(HERE, "wifi_dpp"), "/usr/local/bin/wifi_dpp"):
        # The stub this app ships prints the URI it was handed, after quote removal and expansion.
        if arguments and arguments[0] == "--uri":
            arguments = arguments[1:]
        return "dpp-uri=%s\n" % " ".join(arguments) if arguments else "dpp-uri=\n"
    if program == "echo":
        return " ".join(arguments) + "\n" if arguments else "\n"
    if program == "true":
        return ""
    if program in DECLARED_STDOUT:                      # see the constant's comment
        return DECLARED_STDOUT[program]
    raise ValueError("model does not model the command %r" % command)


def model_stdout(value, escaping):
    """The captured stdout of `command_line(value, escaping)` - see the block comment above."""
    command = command_line(value, escaping)
    if escaping:
        # One quoted word: the program prints the value itself, so the line is a single command and the
        # `split_commands` path would only re-derive it (and mis-split on a `;` inside the quotes).
        return command_stdout(command)
    return "".join(command_stdout(part) for part in split_commands(command))


def parse_params(query, body):
    """The handler's parameters, from the query string and then the form body.

    The Lua handler reads the query string and, for a POST, the request body - which is why the same
    call reaches it as `GET /json/ezmesh_connect.lua?dpp_info=...` and as `POST /json/ezmesh_connect.lua`
    with `dpp_info=...` in the body (the shape the signature's body_marker variant exists for: the
    gateway compares bodies against literals, so the POST half needs its own variant). The body wins
    over the query when both carry the key, which is the direction an attacker uses (a clean query
    string, a hostile body) and matches CGI/Lua handlers.
    """
    params = {}
    for source in (query or "", body or ""):
        for chunk in source.split("&"):
            if "=" not in chunk:
                continue
            name, _, value = chunk.partition("=")
            params[name] = urllib.parse.unquote(value)
    return params


# --------------------------------------------------------------------------------------------- answers
def render_answer(spec, value, command, stdout):
    """The handler's JSON answer, in one shape for every dpp_info value.

    Three fields answer the three questions an analyst asks of a command-injection victim: which
    parameter the handler read (`dpp_info`), what it built from it (`command` - the exact string handed
    to the shell), and what running that produced (`command_stdout`, base64 so a binary or multi-line
    result survives the round trip). Nothing in the body names the arm, so the two arms' bodies differ
    only where their commands differ.

    `json.dumps(..., sort_keys=True, separators=...)` everywhere is catdv's rule (friction: a body
    serialised with insertion order in one place and `sort_keys` in another hashes differently once the
    state file exists, and three graded rows reported MISMATCH against a correct 200).
    """
    document = {"status": "success", "handler": "ezmesh_connect.lua", "dpp_info": value,
                "command": command,
                "command_stdout": base64.b64encode(stdout.encode("utf-8", "replace")).decode("ascii")}
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8", "replace")


def parse_answer(body):
    """Read back a rendered answer, so a recorded row can never disagree with the bytes it describes."""
    document = json.loads(body.decode("utf-8", "replace") if isinstance(body, bytes) else body)
    if "command" not in document:
        raise ValueError("not a rendered answer: %r" % body[:80])
    return {"dpp_info": document["dpp_info"], "command": document["command"],
            "command_stdout": base64.b64decode(document["command_stdout"]).decode("utf-8", "replace")}


def decode_recorded_body(row):
    """A recorded row's body bytes, whether stored as text (UTF-8) or base64 (binary)."""
    if "response_b64" in row:
        return base64.b64decode(row["response_b64"])
    return row["response"].encode("utf-8", "replace")


def headers_for(spec, target, status):
    """The headers this module answers `target` with. Lives in code, recorded in the spec.

    Recorded so a change to a header fails the build instead of drifting (lab/dlink-151073's
    `headers_for`, and the reason the two arms must agree on them: a body/header difference on a route
    the CVE does not touch is noise in the parity table).
    """
    path = target.partition("?")[0]
    if path in spec.get("handlers", {}) or path.endswith((".lua", ".json")):
        content_type = "application/json; charset=utf-8"
    else:
        content_type = "text/html; charset=utf-8"
    headers = {"Server": spec["server"], "Content-Type": content_type}
    if content_type.startswith("text/html"):
        headers["X-Frame-Options"] = "SAMEORIGINS"
    return headers


# -------------------------------------------------------------------------------------------- dispatch
def find_row(spec, method, target, body):
    """The recorded row for one request, or None.

    Matching is exact on (method, request, request_body), with one documented fold: HEAD falls back to the
    GET row for the same target, which is how lab/f5-145717's "HEAD carried GET's body where the vhost had
    none" failure is avoided without doubling the route table.

    The earlier shape here (`row.get("request_body") in (None, body)`) let a body-less row answer a request
    that *did* carry a body, so a `POST /json/ezmesh_connect.lua` row recorded from the handler's
    missing-parameter answer shadowed the `POST` row that carries `dpp_info=...` and the two arms' bodies
    stopped being what the code derives. Exact matching is what makes `--self-test` a round trip.
    """
    for row in spec.get("routes", []):
        if row["method"] == method and row["request"] == target and row.get("request_body") == body:
            return row
    if method == "HEAD":
        for row in spec.get("routes", []):
            if row["method"] == "GET" and row["request"] == target and row.get("request_body") is None:
                return row
    return None


def dispatch(spec, method, target, body=None):
    """(status, body_bytes) for one request - the pure rule the whole lane agrees on.

    Resolution order, and why (the same order lab/dlink-151073 documents):

      1. an exact row in the arm's `routes` - the requests the signature entry declares. Serving the
         recorded bytes means the HTTP server, the `--answer` mode, the graded `check-vuln.txt` and the
         store's fixture list cannot disagree;
      2. a declared handler with a `dpp_info` the routes do not list: the live path, answered by
         `command_line`/`model_stdout` - which is the CVE, so it is answered from the rules and not
         from a table;
      3. a declared handler with no usable `dpp_info`: the handler's own `fallback` (its
         missing-parameter error), the row that proves the marker's parameter is required rather than
         inferred from a regex;
      4. a static page, then the catch-all 404.
    """
    method = (method or "GET").upper()
    if method not in ("GET", "POST", "HEAD"):
        return 405, b"method not allowed\n"
    path, _, query = target.partition("?")
    head = method == "HEAD"            # lab/f5-145717: HEAD carries GET's headers and no body.

    row = find_row(spec, method, target, body)
    if row is not None:
        return int(row["status"]), b"" if head else decode_recorded_body(row)

    handler = spec.get("handlers", {}).get(path)
    if handler is not None:
        params = parse_params(query, body)
        value = params.get("dpp_info")
        if not value:
            status, text = handler["fallback"]
            return int(status), b"" if head else text.encode("utf-8", "replace")
        escaping = bool(handler["dpp_info_escaping"])
        command = command_line(value, escaping)
        try:
            stdout = model_stdout(value, escaping)
        except ValueError as error:
            # A value outside the modelled set is a lane limitation, answered as one rather than
            # guessed at: an emulation that invents an answer for a command it does not model is the
            # artefact lab/apim-139934 records as a table that stopped describing the program.
            return 500, (json.dumps({"status": "error", "message": str(error)},
                                    sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8", "replace")
        return 200, b"" if head else render_answer(spec, value, command, stdout)

    if path in spec.get("static_pages", {}):
        status, text = spec["static_pages"][path]
        return int(status), b"" if head else text.encode("utf-8", "replace")
    status, text = spec["catch_all"]
    return int(status), b"" if head else text.encode("utf-8", "replace")


def load_spec(arm=None, path=None):
    """Load an arm's spec. No inline fallback: a missing spec is an error, not a silent default.

    An app that can answer without its spec answers from a built-in table forever, and the generated
    file then drifts unnoticed (lab/apim-139934, lab/dlink-151073).
    """
    if path is None:
        if arm not in ARMS:
            raise SystemExit("ezmesh.py: --arm must be one of %s, or pass --spec PATH"
                             % ", ".join(ARMS))
        path = os.path.join(HERE, "arms", "%s.json" % arm)
    if not os.path.isfile(path):
        raise SystemExit("ezmesh.py: no arm spec at %s - run lab/trendnet-155980/build-vhost.py" % path)
    with open(path) as handle:
        spec = json.load(handle)
    for required in ("arm", "routes", "handlers", "static_pages", "catch_all", "server"):
        if required not in spec:
            raise SystemExit("ezmesh.py: %s has no %r section" % (path, required))
    return spec


# ------------------------------------------------------------------------------------------------- modes
def answer_one(spec, method, target, body=None):
    """The JSON envelope for one request (the one-shot mode lab/iis-145705's httpyserve.py uses)."""
    status, content = dispatch(spec, method, target, body)
    document = {"arm": spec["arm"], "method": method.upper(), "request": target, "status": status,
                "response": content.decode("utf-8", "replace"),
                "response_sha256": sha(content),
                "response_headers": headers_for(spec, target, status)}
    if body is not None:
        document["request_body"] = body
    return json.dumps(document, indent=1, sort_keys=True) + "\n"


def self_test(spec):
    """Recompute every recorded answer with this module's rules and compare it to the spec."""
    problems, rows = [], 0
    for row in spec["routes"]:
        rows += 1
        status, content = dispatch(spec, row["method"], row["request"], row.get("request_body"))
        if status != int(row["status"]):
            problems.append("%s %s -> status %s, spec says %s"
                            % (row["method"], row["request"], status, row["status"]))
        if sha(content) != row["response_sha256"]:
            problems.append("%s %s -> body %s, spec says %s"
                            % (row["method"], row["request"], sha(content)[:12],
                               row["response_sha256"][:12]))
        if headers_for(spec, row["request"], status) != row["response_headers"]:
            problems.append("%s %s -> headers %s, spec says %s"
                            % (row["method"], row["request"], headers_for(spec, row["request"], status),
                               row["response_headers"]))
        if "command" in row:
            # The row's recorded command must be the one command_line() builds, so a route cannot
            # record an exploit string the program would not have built (lab/iis-145705's rule that a
            # fixture and the code that answers it are one fact, not two documents). A body that is not
            # a rendered answer is reported as a problem, not allowed to abort the run.
            try:
                rebuilt = parse_answer(content)["command"]
            except ValueError as error:
                problems.append("%s %s -> %s" % (row["method"], row["request"], error))
            else:
                if rebuilt != row["command"]:
                    problems.append("%s %s -> command %r, spec says %r"
                                    % (row["method"], row["request"], rebuilt, row["command"]))
    print("%s self-test: %d routes, %d problems" % (spec["arm"], rows, len(problems)))
    for problem in problems[:10]:
        print("  %s" % problem)
    return 0 if not problems else 1


def execute_arm(spec, verbose=True):
    """Run every command the arm recorded through the real /bin/sh and compare it to the record.

    This is the executed counterfactual: the vuln arm's recorded output for `wifi_dpp --uri
    A1B2C3D4E5;echo pwned` is checked against what `/bin/sh` really prints, so the difference between
    the arms is measured rather than described. Two rules keep it honest:

      * rows whose expected output is the *base image's* (the `;id` payload - `id` prints the container's
        own user database) are marked `verifiable: false` and skipped, and the skip is printed. An
        exception that is not printed is how a check becomes a formality;
      * `PATH` starts with this file's directory, so `wifi_dpp` resolves to the stub this app ships
        (`/usr/local/bin/wifi_dpp` in the image, `lab/trendnet-155980/app/wifi_dpp` on a host) and the
        command line under test is the recorded one, not a path-rewritten copy of it.
    """
    failures, checked, skipped = [], 0, 0
    env = dict(os.environ, PATH=HERE + os.pathsep + os.environ.get("PATH", ""))
    seen = set()
    for row in spec["routes"]:
        command = row.get("command")
        if command is None or command in seen:
            continue
        seen.add(command)
        if row.get("verifiable", True) is False:
            skipped += 1
            if verbose:
                print("  skipped (base-image output): %s" % command)
            continue
        try:
            run = subprocess.run(["/bin/sh", "-c", command], capture_output=True, text=True,
                                 timeout=10, env=env)
        except Exception as error:                            # noqa: BLE001 - report, never crash
            failures.append("%s: %s" % (command, error))
            continue
        checked += 1
        if run.stdout != row["command_stdout"]:
            failures.append("%s: shell printed %r, the record says %r"
                            % (command, run.stdout, row["command_stdout"]))
    print("%s execute: %d commands run through /bin/sh, %d skipped, %d mismatches"
          % (spec["arm"], checked, skipped, len(failures)))
    for failure in failures[:10]:
        print("  %s" % failure)
    return 0 if not failures else 1


def serve(spec, port):
    """Answer HTTP on `port` with this arm's dispatch table (the container's CMD)."""
    import http.server

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"          # so a keep-alive client sees the same framing twice

        def log_message(self, fmt, *args):
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

        def do_GET(self):
            self.handle_request("GET")

        def do_POST(self):
            self.handle_request("POST")

        def do_HEAD(self):
            self.handle_request("HEAD")

        def handle_request(self, method):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode("utf-8", "replace") if length else None
            status, content = dispatch(spec, method, self.path, body)
            self.send_response(status)
            for name, value in headers_for(spec, self.path, status).items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            if content:
                self.wfile.write(content)

    server = http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print("ezmesh %s (%s) serving on 0.0.0.0:%d" % (spec["arm"], spec.get("firmware"), port),
          file=sys.stderr, flush=True)
    server.serve_forever()
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="TRENDnet TEW-921DAP ezmesh_connect handler (emulated)")
    parser.add_argument("--arm", choices=ARMS, help="which arm to run (names app/arms/<arm>.json)")
    parser.add_argument("--spec", help="arm spec to load instead of app/arms/<arm>.json")
    parser.add_argument("--serve", metavar="PORT", help="listen on this port instead of self-test")
    parser.add_argument("--self-test", action="store_true",
                        help="re-render every recorded answer with these rules and compare")
    parser.add_argument("--execute", action="store_true",
                        help="run each declared command through /bin/sh and compare the captured "
                             "stdout with the recorded bytes")
    parser.add_argument("--answer", nargs="+", metavar="ARG",
                        help="print the one answer for `--answer METHOD TARGET [BODY]` and exit")
    args = parser.parse_args(argv)

    spec = load_spec(args.arm, args.spec)
    if args.answer:
        if len(args.answer) not in (2, 3):
            parser.error("--answer takes METHOD TARGET [BODY]")
        sys.stdout.write(answer_one(spec, args.answer[0], args.answer[1],
                                    args.answer[2] if len(args.answer) == 3 else None))
        return 0
    if args.execute:
        return execute_arm(spec)
    if args.serve:
        return serve(spec, int(args.serve))
    return self_test(spec)


if __name__ == "__main__":
    sys.exit(main())
