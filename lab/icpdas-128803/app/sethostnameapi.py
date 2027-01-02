#!/usr/bin/env python3
# ruff: noqa: E501
r"""The CVE-2026-128803 victim: the ICP DAS U-7526M's SetHostname function endpoint, emulated.

What this file is
-----------------
The U-7526M is an OPC UA I/O module whose firmware ships an embedded web server with a RESTful API;
the vulnerable code is inside that firmware, and the firmware is published as a 24 MB
password-encrypted update archive
(`https://www.icpdas.com/en/download/file.php?num=5537`, `install_update.sh` + a signed app blob,
no web root to run here) rather than as a container image. So this file is the half of the victim
that *can* be built: the HTTP surface the advisory names and - more importantly - the behaviour the
CVE is about: a value taken from the request, interpolated into a shell command, and executed as
root.

It is a program and not a static document root for the reason lab/trendnet-155980,
lab/dlink-151073 and lab/icpdas-128801 all record: a static vhost answers the request but executes
nothing, so a 200 proves the path exists and not that the parameter was injected. Here
`command_line()` + `command_stdout()` produce the answer, `--execute` runs the same command lines
through the real `/bin/sh`, and the Containerfile compares the image's own `id` output with the
bytes this file predicts before it lets the image exist (lab/vnu-161211/Containerfile's pattern,
which caught vnu's wrong `id` value the same way).

The two arms differ in one field of their spec, exactly as lab/icpdas-128801 does it:

    vuln.json     `parameter_escaping: false` - the value is interpolated raw, so
                  `?hostname=u7526m;id` becomes `WebAllCommand.sh set_hostname u7526m;id`, the
                  shell splits it in two, and the response carries the output of the second
                  command. That is the advisory's mechanism: the parameter reaches the command
                  unsanitised.
    patched.json  `parameter_escaping: true` - the same build with the value quoted first
                  (`WebAllCommand.sh set_hostname 'u7526m;id'`), which is the minimal form of the
                  vendor's own 16.0.3.0 line 04, `Fixed an OS command injection vulnerability in
                  the SetHostname function. (CVE-2026-128803)` (ref/vendor-release-note.txt).
                  Same routes, same status, same headers; the injected command is data.

Where the strings come from
---------------------------
The CVE record names "the SetHostname function API endpoint" and prints no path
(`cves/2026/128xxx/CVE-2026-128803.json`, one reference, `https://zuso.ai/cve-advisory/advisory`,
which carries no per-CVE page), and the work-queue entry carries no reference code, so every string
here is either quoted from the vendor or derived and labelled; `../gen_store_entry.py`'s
PROVENANCE table lists each one with its source. The three that matter:

  * the endpoint `/SetHostname` - the function is quoted from the advisory and from the vendor's
    release note (line 04 of 16.0.3.0); the path is the lane's declaration, written the way the
    vendor's documented siblings are written (`GET /AllVariableName`, `GET|PUT /VariableInformation`
    - UA I/O Series User Manual V7.0, section "RESTful Description") and the way both sibling
    lanes' route tables already spell this endpoint's negative row (`/SetHostname?name=u7526m` in
    lab/icpdas-128801's and lab/icpdas-128802's route tables, which label it
    "CVE-2026-128803's surface" - this lane is that label made real);
  * the parameter name `hostname` - the vendor's Tools-API function table
    (lab/icpdas-128801/app/toolsapi.py's TOOLS dict, sourced from the release note) records the
    set_hostname function's parameter as `hostname`; this lane inherits it rather than inventing a
    second spelling for the same function. The sibling lanes' placeholder rows spell it `name`;
    the endpoint rule is path-scoped, so both spellings are claimed and the route table carries the
    `name=` row as a positive with that history in its note;
  * the program the handler runs, `WebAllCommand.sh` - the web command dispatcher the same vendor
    release note names (line 17 of 16.0.3.0, "the WebAllCommandSh function", CVE-2026-128816),
    installed here as app/WebAllCommand.sh, which prints the argv it was given. Using the vendor's
    own dispatcher name rather than an invented one is what lets the ledger say *which* program
    executed the injected command; it overlaps CVE-2026-128816 and lab/apps/icp-das.md says so.

Relationship to the sibling lanes
---------------------------------
lab/icpdas-128801 (the Tools API) and lab/icpdas-128802 (the Ping function, fixed in the same
firmware release) each own a victim whose route table answers this endpoint's path as one of its
negative rows. This lane reuses neither image, and the reason is mechanical rather than stylistic:
`app/arms/<arm>.json` embeds `entry_sha256` of *its own* store entry and the Containerfile refuses
a build whose app reports a different digest, so a second CVE's entry cannot be shipped inside the
first CVE's image. Each lane gets a focused app. All three apps keep the same shape (ROUTES rows,
the shell model, render_arm, --execute) so the remaining function CVEs inherit them too.

Usage
-----
    ./sethostnameapi.py --arms                                   # list arms and versions
    ./sethostnameapi.py --arm vuln                               # self-test: answers recomputed, diffed
    ./sethostnameapi.py --arm vuln --execute                     # self-test + socket replay + real /bin/sh
    ./sethostnameapi.py --arm vuln --serve 8080                  # answer HTTP (the container's CMD)
    ./sethostnameapi.py --arm patched --answer 'GET /SetHostname?hostname=u7526m;id'
    ./sethostnameapi.py --arm vuln --dump-arm --entry-sha256 <store entry sha>
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import threading

try:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
except ImportError:  # pragma: no cover - the fleet's alpine images ship python 3.9-3.12
    from BaseHTTPServer import BaseHTTPRequestHandler  # type: ignore
    ThreadingHTTPServer = None  # type: ignore

HERE = os.path.dirname(os.path.abspath(__file__))
CVE = "CVE-2026-128803"
# The product key config/product-catalog.yaml files this product under
# (`icp_das_co.,_ltd./u-7526m_firmware`); `app_name` is the vendor's spelling.
PRODUCT = "u-7526m_firmware"
APP_NAME = "U-7526M"
PORTS = {"vuln": 8207, "patched": 8208}
VICTIM_IP = "10.20.0.226"

# The function this endpoint serves and the parameter that carries its argument. `set_hostname` is
# quoted from the advisory ("the SetHostname function") and from the release note's line 04;
# `hostname` comes from the vendor's function table recorded in lab/icpdas-128801/app/toolsapi.py's
# TOOLS dict (`"set_hostname": {"param": "hostname", "cve": "CVE-2026-128803"}`).
FUNCTION = "set_hostname"
PARAM = "hostname"

# --------------------------------------------------------------------------------------------- arms
# Both versions come from the vendor's own release note (ref/vendor-release-note.txt): 16.0.0.0
# (2026-07-31) is the last release before the fix, and 16.0.3.0 (2026-10-15) is the fix the
# advisory's `0 < 16.0.3.0` range ends at. The same note lists 17.0.0.0 (2026-12-31) as the current
# release, which is why the pair below is 16.0.0.0 / 16.0.3.0 and not "latest" - the sibling lane
# records the reasoning (lab/apps/icp-das.md, "Versions").
ARM_FLAGS = {
    "vuln": {
        "version": "16.0.0.0",
        "app_name": APP_NAME,
        "fixed_by": None,
        "parameter_escaping": False,
        "note": "inside the advisory's affected range `0 < 16.0.3.0`; the vendor's last release "
                "before the fix (release note 2026-07-31), so it is the build the CVE ran on",
    },
    "patched": {
        "version": "16.0.3.0",
        "app_name": APP_NAME,
        "fixed_by": "16.0.3.0",
        "parameter_escaping": True,
        "note": "the fixing release: line 04 of its release note reads `Fixed an OS command "
                "injection vulnerability in the SetHostname function. (CVE-2026-128803)`",
    },
}


# No public source publishes the HTTP banner this firmware sends, so the banner is the lane's own:
# the vendor's product name plus the arm's firmware version from arms.tsv - the same reasoning
# lab/trendnet-155980 records for its `TRENDBrowser/2.18B03` and lab/icpdas-128801 reuses. It
# carries the version on both arms, which is what lets the two containers be compared on their
# answers instead of on a label.
def server_banner(arm):
    return "ICP-DAS-%s/%s" % (APP_NAME, ARM_FLAGS[arm]["version"])


def base_headers(arm):
    return {"server": server_banner(arm), "cache-control": "no-store, no-cache, must-revalidate"}


# --------------------------------------------------------------------- the shell model (and its proof)
# The program every SetHostname function call runs. app/WebAllCommand.sh is installed as
# /usr/local/bin/WebAllCommand.sh in the image and prints the argv it is given, so the bytes it
# produces are derivable from the command line on any host (the pattern lab/trendnet-155980 uses
# for its `wifi_dpp`). The name is the vendor's own dispatcher, named by CVE-2026-128816, and the
# same program lab/icpdas-128801's Tools handler runs - which is the overlap that lane records
# rather than hides.
STUB = "WebAllCommand.sh"

# The only other commands this file lets a payload run, and the bytes they print.
#
# `id` is the alpine:3.20 answer measured in the image itself (the string lab/vnu-161211/app/vnu.py
# ships and lab/icpdas-128801/app/toolsapi.py settled on after its first build ran the comparison;
# lab/trendnet-155980/app/ezmesh.py's short form would fail the Containerfile's check). A developer
# host's `id` prints something else again (`uid=1000(operator)` here), which is why rows whose
# payload runs `id` are marked verifiable:false off-image while the `echo` rows, byte-identical
# everywhere, are the ones --execute proves execution with on any host.
DECLARED_STDOUT = {
    "id": ("uid=0(root) gid=0(root) groups=0(root),1(bin),2(daemon),3(sys),4(adm),"
           "6(disk),10(wheel),11(floppy),20(dialout),26(tape),27(video)\n"),
    "echo pwned": "pwned\n",
    "echo ok": "ok\n",
}

# The subset of that table whose bytes do not depend on the machine they run on, so a row that only
# uses these is provable on a developer host as well as inside the image.
PORTABLE_STDOUT = {"echo pwned": "pwned\n", "echo ok": "ok\n"}

# --------------------------------------------------------------------------------------------- T
# One variant. lab/icpdas-128801 ships two, because its `/Tools` path serves sixteen functions and
# the route rule needed narrowing by a body marker; here the path *is* the function, so the route
# rule is already as narrow as the endpoint and a `hostname=` marker - 9 bytes, over the 8-byte
# floor - would claim nothing the path does not already claim on this vhost: every declared request
# that carries the marker also targets /SetHostname (lab/icpdas-128802 ships one string for the
# same reason, and lab/vnu-161211 before it). The gen_store_entry.VARIANTS comment states the same
# reasoning in the store.
T = "sethostname_api_route"


def _split_words(command):
    """Split a command line into argv words, honouring the quotes the patched arm adds."""
    words, word, index, quote = [], "", 0, ""
    while index < len(command):
        char = command[index]
        if quote:
            if char == quote:
                quote = ""
            else:
                word += char
            index += 1
            continue
        if char in "'\"":
            quote = char
            index += 1
            continue
        if char in " \t":
            if word:
                words.append(word)
                word = ""
            index += 1
            continue
        word += char
        index += 1
    if word:
        words.append(word)
    return words


def _split_sequence(command):
    """Split a command line on the *unquoted* `;` and `&&` operators.

    This is the whole difference between the two arms: the vulnerable command
    `WebAllCommand.sh set_hostname u7526m;id` splits into two commands, and the patched command
    `WebAllCommand.sh set_hostname 'u7526m;id'` does not, because the separator the shell looks
    at is quoted.
    """
    parts, current, index, quote = [], "", 0, ""
    while index < len(command):
        char = command[index]
        if quote:
            current += char
            if char == quote:
                quote = ""
            index += 1
            continue
        if char in "'\"":
            current += char
            quote = char
            index += 1
            continue
        if command.startswith("&&", index):
            parts.append(current)
            current = ""
            index += 2
            continue
        if char == ";":
            parts.append(current)
            current = ""
            index += 1
            continue
        current += char
        index += 1
    parts.append(current)
    return [part.strip() for part in parts if part.strip()]


_SUBSTITUTION = re.compile(r"\$\(([^)]*)\)|`([^`]*)`")


def _unquoted_substitutions(command):
    """The commands a shell would really run via `$(...)` / backticks, i.e. outside quotes.

    The patched arm's quoting turns `x$(id)` into a literal, so the set of substitutions differs
    between the arms and so does what this file can promise about the answer.
    """
    found, index, quote = [], 0, ""
    while index < len(command):
        char = command[index]
        if quote:
            if char == quote:
                quote = ""
            index += 1
            continue
        if char in "'\"":
            quote = char
            index += 1
            continue
        match = _SUBSTITUTION.match(command, index)
        if match:
            found.append(match.group(1) if match.group(1) is not None else match.group(2))
            index = match.end()
            continue
        index += 1
    return found


def _substitute(command):
    """Apply the command substitutions the shell would apply, outside quotes only.

    `WebAllCommand.sh set_hostname u7526m$(id)` becomes `WebAllCommand.sh set_hostname u7526m
    uid=0(root) ...` before the program runs; `WebAllCommand.sh set_hostname 'u7526m$(id)'` is
    untouched, which is exactly what the patched arm's quoting does to the same value.
    """
    out, index, quote = [], 0, ""
    while index < len(command):
        char = command[index]
        if quote:
            out.append(char)
            if char == quote:
                quote = ""
            index += 1
            continue
        if char in "'\"":
            quote = char
            out.append(char)
            index += 1
            continue
        match = _SUBSTITUTION.match(command, index)
        if match:
            inner = match.group(1) if match.group(1) is not None else match.group(2)
            if inner not in DECLARED_STDOUT:
                raise ValueError("the model has no declared output for $(%s)" % inner)
            out.append(DECLARED_STDOUT[inner].rstrip("\n"))
            index = match.end()
            continue
        out.append(char)
        index += 1
    return "".join(out)


def command_stdout(command):
    """The bytes `/bin/sh -c <command>` prints, for the command lines this file builds."""
    substituted = _substitute(command)
    output = ""
    for part in _split_sequence(substituted):
        words = _split_words(part)
        if words and os.path.basename(words[0]) == STUB:
            output += "%s: %s\n" % (STUB, " ".join(words[1:]))
        elif part in DECLARED_STDOUT:
            output += DECLARED_STDOUT[part]
        else:
            raise ValueError("the model has no declared output for %r" % part)
    return output


def command_line(arm, value, escaping=None):
    """The shell command one SetHostname function call runs - the arm's one meaningful difference.

    The vulnerable arm interpolates the value raw (the advisory's mechanism: the parameter is not
    sanitised before the command is built); the fixed arm quotes it first, which is the smallest
    change that removes the bug while leaving the tool itself answering the same way.
    """
    if escaping is None:
        escaping = ARM_FLAGS[arm]["parameter_escaping"]
    argument = value if not escaping else _shell_quote(value)
    return "%s %s %s" % (STUB, FUNCTION, argument)


def _shell_quote(value):
    """POSIX single-quote quoting: the value stops being a command and becomes one word."""
    return "'" + value.replace("'", "'\\''") + "'"


def predicts(arm, value):
    """True when this file can predict the answer without measuring it on the current host.

    The stub and `echo` print bytes that follow from the command line alone, so rows built from
    them are checkable anywhere. A payload that runs `id` prints *this user's* ids - the arm file
    records the alpine image's answer, which the Containerfile compares against the real one - so
    those rows are marked unprovable on a host and the `--execute` run says so out loud instead of
    quietly passing (lab/trendnet-155980's rule: an exception that is not printed is how a check
    becomes a formality).
    """
    command = command_line(arm, value)
    for substituted in _unquoted_substitutions(command):
        if substituted not in PORTABLE_STDOUT:
            return False  # e.g. `id`: the bytes depend on who runs it, not on the command line
    for part in _split_sequence(_substitute(command)):
        words = _split_words(part)
        if not words:
            return False
        if os.path.basename(words[0]) in (STUB, "echo"):
            continue
        return False
    return True


# ---------------------------------------------------------------------------- the declared requests
def default_content_type(body):
    """The content type a request carrying `body` would have (so routes.json and the server agree)."""
    if not body:
        return ""
    if body.startswith("{") or body.startswith("["):
        return "application/json; charset=utf-8"
    return "application/x-www-form-urlencoded; charset=utf-8"


def hostname_body(arm, value, escaping=None):
    """The JSON the SetHostname function answers one call with, including the command line it ran.

    Echoing the command line back is what makes the two arms' answers differ by the injection alone
    and lets poc.py grade the reference response *body* rather than a status code: the emulator
    answers 200 on both arms, so a status-based verdict would be a verdict about nothing.
    """
    return json.dumps({"status": "ok", "function": FUNCTION,
                       "command": command_line(arm, value, escaping),
                       "output": command_stdout(command_line(arm, value, escaping))},
                      sort_keys=True, separators=(",", ":"))


INDEX_HTML = (
    "<!DOCTYPE html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\">"
    "<title>%s</title></head>\n<body><h1>%s</h1>\n"
    "<p>OPC UA I/O module web interface - firmware %s</p>\n"
    "<ul><li>Module Setting</li><li>I/O Setting</li><li>I/O Status</li><li>Tools</li></ul>\n"
    "</body></html>\n")

NOT_FOUND = ("<!DOCTYPE html>\n<html><head><title>404 Not Found</title></head>\n"
             "<body><h1>404 Not Found</h1></body></html>\n")


def index_for(arm):
    return INDEX_HTML % (APP_NAME, APP_NAME, ARM_FLAGS[arm]["version"])


def row(method, target, variants, note, body="", request_headers=None, responses=None,
        verifiable=True):
    """One declared request, with the variants that claim it and the answer each arm gives."""
    return {"method": method, "target": target, "variants": list(variants), "note": note,
            "body": body, "content_type": default_content_type(body),
            "request_headers": dict(request_headers or {}),
            "responses": responses if responses is not None else {"vuln": None, "patched": None},
            "verifiable": verifiable}


def status_row(method, target, note, status, response_body, content_type, variants=None):
    """A row whose answer is a fixed status/document - the web server's own answer, not a handler's.

    Used for the index page and for every path this vhost does not serve, so that a negative control
    is an *answered* request with a recorded digest rather than a connection reset the harness would
    have to excuse.
    """
    variants = variants if variants is not None else []
    spec = {"status": status, "body": response_body, "content_type": content_type}
    return row(method, target, variants, note,
               responses={"vuln": dict(spec), "patched": dict(spec)})


def hostname_row(method, target, value, note, body="", verifiable=None, headers=None):
    """A row this lane's variant claims: the SetHostname function called with `value`.

    `verifiable` defaults to what `predicts()` can prove about this row on the current host, so the
    lane never marks a row verified by a check that could not have failed. `body` is what a POST to
    the same endpoint carries; when it is given, the row's answers are built from the body's value
    (the form post) while the target stays the endpoint - the reason the row exists separately from
    the GET is that the web UI posts the form and the gateway has to claim that request too.
    """
    responses = {arm: {"status": 200, "body": hostname_body(arm, value),
                       "content_type": "application/json; charset=utf-8"}
                 for arm in ("vuln", "patched")}
    if verifiable is None:
        verifiable = predicts("vuln", value) and predicts("patched", value)
    return row(method, target, [T], note, body=body, request_headers=headers,
               responses=responses, verifiable=verifiable)


# The reference request the ledger grades: the SetHostname function with a `;id` payload - the shape
# the advisory's mechanism needs (a value, a separator, a command). Percent-encoded so the raw `;`
# cannot be read as a parameter separator by anything between the client and the handler.
REFERENCE_TARGET = "/SetHostname?hostname=u7526m%3Bid"
REFERENCE = {"method": "GET", "target": REFERENCE_TARGET, "body": "",
             "source": "the request the ledger grades; the function is quoted from the CVE record "
                       "and from ref/vendor-release-note.txt line 04, the path spelling is the "
                       "sibling lanes' declared negative row for this endpoint and the parameter "
                       "spelling is gen_store_entry.PROVENANCE['hostname_parameter']}"}

# The route table. Rows the variant claims come first (the endpoint and its payload spellings), then
# the negatives with the reason each one is a negative - the convention lab/vnu-161211 and
# lab/icpdas-128801 use, so `routes.json` answers "why is this row here" for every row in the store.
ROUTES = [
    # --- positives: the endpoint the CVE is filed against, and the payloads the fix removes.
    status_row("GET", "/SetHostname", "the endpoint with no parameter at all: the handler's own usage "
                              "error (`hostname` is required), identical on both arms, and the row the "
                              "store's `/SetHostname` fixture comes from besides the POST rows",
               200, '{"message":"hostname is required","status":"error"}',
               "application/json; charset=utf-8", variants=[T]),
    hostname_row("GET", "/SetHostname?hostname=u7526m", "u7526m",
             "the clean call: the same endpoint with a hostname value that carries no "
             "metacharacter, so the two arms differ only by the quoting - the row that proves "
             "this entry's rule fires on ordinary use of the endpoint, not only on attacks"),
    hostname_row("GET", REFERENCE_TARGET, "u7526m;id",
             "the graded request: the value `u7526m;id` percent-encoded, so the `;` reaches the "
             "handler and not a proxy's query parser"),
    hostname_row("GET", "/SetHostname?hostname=u7526m;id", "u7526m;id",
             "the same payload with a literal `;` in the query (the spelling an attacker types "
             "when nothing re-encodes it)"),
    hostname_row("GET", "/SetHostname?hostname=%24%28id%29", "$(id)",
             "command substitution, percent-encoded: the value becomes the output of `id` before "
             "the program runs"),
    hostname_row("GET", "/SetHostname?hostname=$(id)", "$(id)",
             "the same substitution unencoded"),
    hostname_row("GET", "/SetHostname?hostname=u7526m%60id%60", "u7526m`id`",
             "backtick substitution on a prefixed value (`u7526m`id`), the other spelling of the "
             "same injection class"),
    hostname_row("GET", "/SetHostname?hostname=u7526m%26%26echo%20pwned", "u7526m&&echo pwned",
             "the portable payload: `&&echo pwned` prints bytes that follow from the command line "
             "alone, so this row proves execution on a developer host as well as in the image "
             "(lab/trendnet-155980's `echo` row is the precedent)"),
    hostname_row("GET", "/sethostname?hostname=u7526m;id", "u7526m;id",
             "the lowercase spelling of the path: the gateway ASCII-folds the target before it "
             "prefix-matches (bin/render-gateway-detection.py's fold_uri), so `/sethostname` is "
             "what the policy holds and `/SetHostname` is what the device answers - the fixture "
             "set has to carry the spelling it claims"),
    status_row("GET", "/SetHostname?name=u7526m",
               "the sibling lanes' placeholder spelling of this endpoint's parameter - both "
               "sibling route tables carry `/SetHostname?name=u7526m` labelled \"CVE-2026-128803's "
               "surface\"; the TOOLS table says the parameter is `hostname`, and the endpoint rule "
               "is path-scoped, so this row is declared positive: the gateway claims the request, "
               "while the handler answers the usage error a request without `hostname` gets",
               200, '{"message":"hostname is required","status":"error"}',
               "application/json; charset=utf-8", variants=[T]),
    hostname_row("POST", "/SetHostname", "u7526m;id",
             "the form post the web UI's Tools page sends for the same function",
             body="hostname=u7526m%3Bid",
             headers={"content-type": "application/x-www-form-urlencoded"}),
    hostname_row("POST", "/SetHostname", "u7526m",
             "the form post of a clean value", body="hostname=u7526m",
             headers={"content-type": "application/x-www-form-urlencoded"}),
    hostname_row("POST", "/SetHostname", "$(id)",
             "the form post of a command-substitution payload", body="hostname=%24%28id%29",
             headers={"content-type": "application/x-www-form-urlencoded"}),
    # --- negatives: every path this vhost answers that the rule must not claim.
    status_row("GET", "/", "the module's web UI shell (the sign-in page); the RESTful API routes "
                           "above are what this CVE uses", 200, index_for("vuln"),
               "text/html; charset=utf-8"),
    status_row("GET", "/favicon.ico", "not shipped by this firmware: the web server's own 404 page, "
                                      "both arms", 404, NOT_FOUND, "text/html; charset=utf-8"),
    status_row("GET", "/Tools", "the Tools API endpoint (CVE-2026-128801's surface, whose own "
                                "victim is lab/icpdas-128801): this vhost serves only the "
                                "SetHostname function, so the answer here is the web server's 404",
               404, NOT_FOUND, "text/html; charset=utf-8"),
    status_row("GET", "/Tools?function=ping&value=x%3Bid",
               "the sibling CVE-2026-128801 graded request - the same `ping` function reached "
               "through the Tools API instead of the SetHostname endpoint, and the negative "
               "control that keeps this entry's rule from spending its verdict on another "
               "CVE's path",
               404, NOT_FOUND, "text/html; charset=utf-8"),
    status_row("GET", "/Tools?function=set_hostname&value=u7526m%3Bid",
               "this CVE's function reached through the Tools API instead - CVE-2026-128801's "
               "surface, whose own victim (lab/icpdas-128801) already answers it; a second claim "
               "here would spend one CVE's verdict on another CVE's fix",
               404, NOT_FOUND, "text/html; charset=utf-8"),
    status_row("GET", "/Ping?host=x%3Bid",
               "the sibling CVE-2026-128802 graded request - the Ping function endpoint, whose "
               "own victim (lab/icpdas-128802) already answers it",
               404, NOT_FOUND, "text/html; charset=utf-8"),
    status_row("GET", "/AllVariableName", "the I/O RESTful API (CVE-2026-128806's surface): the "
                                          "manual's `GET /AllVariableName`",
               404, NOT_FOUND, "text/html; charset=utf-8"),
    status_row("GET", "/VariableInformation?var0=U-7504M_DI.DI0",
               "the I/O RESTful API (CVE-2026-128808's surface): the manual's "
               "`GET /VariableInformation?var0=...` spelling",
               404, NOT_FOUND, "text/html; charset=utf-8"),
    status_row("GET", "/SetHostname2?hostname=u7526m%3Bid",
               "the near miss the regex is anchored against: the folded prefix `/sethostname` is "
               "a prefix of `/sethostname2`, so the gateway claims this row even though the "
               "uri_regex misses it - where the entry states the over-match it accepts (the same "
               "trade lab/icpdas-128802 states for `/Pings?host=x%3Bid`)",
               404, NOT_FOUND, "text/html; charset=utf-8"),
]


# ------------------------------------------------------------------------------- rendering, answering
def render_routes():
    """app/routes.json: every request the vhost answers, with the variants that claim each one."""
    return json.dumps({"routes": [_route_json(r) for r in ROUTES]}, indent=1) + "\n"


def _route_json(route):
    """A route row as JSON: the request, the variants, and the declared answer per arm."""
    out = {key: value for key, value in route.items() if key != "responses"}
    out["responses"] = {arm: dict(_answer_for_arm(route, arm))
                        for arm in ("vuln", "patched")
                        if _answer_for_arm(route, arm) is not None}
    return out


def _answer_for_arm(route, arm):
    """(status, body, content_type) this arm gives to one declared route, or None if it has none."""
    declared = route["responses"].get(arm)
    if declared is None:
        return None
    return {"status": declared["status"], "body": declared["body"],
            "content_type": declared["content_type"]}


def answer(arm, method, target, body="", content_type=None, request_headers=None):
    """The complete HTTP answer to one request: `(status, headers, body)`.

    Row selection is exact: method + target + body, the rule lab/halopsa-160777/app/halo.py and
    lab/trendnet-155980/app/ezmesh.py both use, so the served bytes are the declared bytes and an
    undocumented path cannot quietly start answering 200. It is also why a payload spelled two ways
    (`x;id` and `x%3Bid`) needs two rows: `urllib.parse.parse_qs` treats `;` as a separator on some
    Python versions, so parsing the query would silently truncate the value.
    """
    if method not in ("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"):
        return 405, base_headers(arm), "Method Not Allowed"
    if arm not in ARM_FLAGS:
        raise ValueError("unknown arm %r" % (arm,))
    if content_type is None:
        content_type = default_content_type(body)
    candidates = [r for r in ROUTES if r["method"] == method and r["target"] == target]
    chosen = None
    for candidate in candidates:  # a row with a declared body wins when the bodies match
        if candidate["body"] == body:
            chosen = candidate
            break
    if chosen is None:  # else the row that declares no body serves the request
        for candidate in candidates:
            if not candidate["body"]:
                chosen = candidate
                break
    if chosen is None:
        return 404, base_headers(arm), NOT_FOUND
    spec = _answer_for_arm(chosen, arm)
    if spec is None:
        raise ValueError("row %s %s has no %s response" % (chosen["method"], chosen["target"], arm))
    headers = dict(base_headers(arm), **{"content-type": spec["content_type"]})
    return spec["status"], headers, spec["body"]


def render_arm(arm, entry_sha256=""):
    """app/arms/<arm>.json: the arm's identity plus its exact answer to every declared request."""
    routes = []
    for route in ROUTES:
        status, headers, response_body = answer(arm, route["method"], route["target"],
                                                route["body"], route["content_type"],
                                                route["request_headers"])
        routes.append(dict(_route_json(route), status=status, headers=headers,
                           response_body=response_body,
                           response_sha256=hashlib.sha256(response_body.encode("utf-8")).hexdigest()))
    document = {"arm": arm, "cve": CVE, "product": PRODUCT, "entry_sha256": entry_sha256,
                "app_sha256": app_sha256(), "flags": ARM_FLAGS[arm],
                "reference": {
                    "method": REFERENCE["method"],
                    "target": REFERENCE["target"],
                    "body_sha256": hashlib.sha256(REFERENCE["body"].encode("utf-8")).hexdigest(),
                    "source": REFERENCE["source"]},
                "routes": routes}
    return json.dumps(document, indent=1) + "\n"


_APP_SHA256 = {}


def app_sha256():
    """The digest of this file, quoted by the arm files and the run record (lab/mt-139968 pattern)."""
    path = os.path.join(HERE, "sethostnameapi.py")
    if path not in _APP_SHA256:
        with open(path, "rb") as handle:
            _APP_SHA256[path] = hashlib.sha256(handle.read()).hexdigest()
    return _APP_SHA256[path]


def _row_key(route):
    return (route["method"], route["target"], route["body"],
            json.dumps(route["request_headers"], sort_keys=True))


def self_test(arm):
    """Recompute every declared answer and diff it against app/arms/<arm>.json, byte for byte."""
    with open(os.path.join(HERE, "arms", arm + ".json"), encoding="utf-8") as handle:
        declared = json.load(handle)
    problems = []
    for field, expected in sorted({"arm": arm, "cve": CVE, "product": PRODUCT,
                                   "flags": ARM_FLAGS[arm]}.items()):
        if declared.get(field) != expected:
            problems.append("%s: the app says %r, app/arms/%s.json says %r"
                            % (field, expected, arm, declared.get(field)))
    if declared.get("app_sha256") != app_sha256():
        problems.append("app_sha256: this file hashes %s, the arm file records %s"
                        % (app_sha256(), declared.get("app_sha256")))
    shipped = {_row_key(r): r for r in declared.get("routes", [])}
    for route in ROUTES:
        row_entry = shipped.pop(_row_key(route), None)
        if row_entry is None:
            problems.append("%s %s: the app answers this route, app/arms/%s.json does not declare it"
                            % (route["method"], route["target"], arm))
            continue
        expected_row = json.loads(json.dumps(_route_json(route)))
        status, headers, response_body = answer(arm, route["method"], route["target"],
                                                route["body"], route["content_type"],
                                                route["request_headers"])
        expected_row = dict(expected_row, status=status, headers=headers,
                            response_body=response_body,
                            response_sha256=hashlib.sha256(response_body.encode("utf-8")).hexdigest())
        for field in sorted(expected_row):
            if row_entry.get(field) != expected_row[field]:
                problems.append("%s %s: %s: the arm file declares %r, the app renders %r"
                                % (route["method"], route["target"], field,
                                   str(row_entry.get(field))[:90], str(expected_row[field])[:90]))
    for key in sorted(shipped):
        problems.append("%s %s: declared in app/arms/%s.json, not in the app's ROUTES"
                        % (key[0], key[1], arm))
    return problems


def shell_checks(arm):
    """Run every declared command through the real /bin/sh and compare with what this file predicts.

    This is the check that separates "the container answers the documented body" from "the value
    was executed": the vulnerable arm's command really splits, the patched arm's really does not.
    Rows whose answer depends on the base image's `id` are skipped here (see `predicts`) and
    compared inside the image by the Containerfile instead.
    """
    problems, skipped, ran = [], [], []
    env = dict(os.environ, PATH=HERE + os.pathsep + os.environ.get("PATH", ""))
    for route in ROUTES:
        spec = route["responses"].get(arm)
        if not spec or not spec["body"] or not spec["body"].startswith("{"):
            continue
        try:
            command = json.loads(spec["body"]).get("command", "")
        except ValueError:
            continue
        if not command:
            continue
        if not route.get("verifiable", True):
            skipped.append("%s %s: %s (output depends on the base image, checked in the image)"
                           % (route["method"], route["target"], command))
            continue
        try:
            predicted = command_stdout(command)
        except ValueError as error:
            problems.append("%s %s: %s" % (route["method"], route["target"], error))
            continue
        executed = subprocess.run(["/bin/sh", "-c", command], capture_output=True, text=True,
                                  env=env)
        if executed.stdout != predicted:
            problems.append("%s %s: /bin/sh printed %r, the model predicts %r"
                            % (route["method"], route["target"], executed.stdout, predicted))
        else:
            ran.append("%s (exit %d)" % (command, executed.returncode))
    for line in skipped:
        print("SKIP", line)
    for line in ran:
        print("RAN ", line)
    return problems


class SetHostnameHandler(BaseHTTPRequestHandler):
    """Answer every request from answer(), so the served bytes are the declared bytes."""

    arm = "vuln"
    protocol_version = "HTTP/1.1"

    def _respond(self):
        content_type = self.headers.get("Content-Type", "")
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        status, headers, response_body = answer(self.arm, self.command, self.path, body,
                                               content_type or None,
                                               {k.lower(): v for k, v in self.headers.items()})
        payload = response_body.encode("utf-8")
        if self.command == "HEAD":
            payload = b""
        self.send_response(status)
        for name, value in sorted(headers.items()):
            self.send_header(name.replace("_", "-").title(), value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = _respond

    def log_message(self, fmt, *args):  # silence the default stderr access log
        return


def serve(arm, bind, port):
    """Run the victim: every answer comes from answer(), so served bytes == declared bytes."""
    SetHostnameHandler.arm = arm
    server = ThreadingHTTPServer((bind, int(port)), SetHostnameHandler)
    server.daemon_threads = True
    server.serve_forever()


def execute(arm):
    """Prove the *served* bytes are the declared bytes, and the declared bytes are executable.

    Two checks in one command, both run inside the image by the Containerfile: the socket replay
    (every declared request fetched over a real socket, compared byte-for-byte with app/arms) and
    the shell checks (every declared command run through /bin/sh, compared with the model). The
    first is the vnu/halo pattern; the second is the trendnet pattern, and it is the one that
    matters for a command-injection CVE.
    """
    server = ThreadingHTTPServer(("127.0.0.1", 0),
                                 type("ArmHandler", (SetHostnameHandler,), {"arm": arm}))
    server.daemon_threads = True
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    problems = []
    try:
        for route in json.loads(render_arm(arm))["routes"]:
            try:
                connection_response = _fetch(port, route["method"], route["target"], route["body"])
            except OSError as error:
                problems.append("%s %s: no answer (%s)" % (route["method"], route["target"], error))
                continue
            status, response_body = connection_response
            if status != route["status"] or response_body != route["response_body"]:
                problems.append("%s %s: served %s sha256=%s, arm declares %s sha256=%s"
                                % (route["method"], route["target"], status,
                                   hashlib.sha256(response_body.encode("utf-8")).hexdigest()[:16],
                                   route["status"], route["response_sha256"][:16]))
    finally:
        server.shutdown()
        server.server_close()
    problems += shell_checks(arm)
    return problems


def _fetch(port, method, target, body):
    """One HTTP/1.1 exchange against the ephemeral server, returning (status, body)."""
    from http.client import HTTPConnection
    connection = HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        payload = body or None
        headers = {"Host": "127.0.0.1"}
        if body:
            headers["Content-Length"] = str(len(body))
        connection.request(method, target, payload, headers)
        response = connection.getresponse()
        return response.status, response.read().decode("utf-8", "replace")
    finally:
        connection.close()


def dump_response(arm, request, body_arg=""):
    """Print the exact answer to one request: `--dump-response 'GET /SetHostname?hostname=u7526m%3Bid' [body|dash]`."""
    method, _, target = request.partition(" ")
    body = ""
    if body_arg and body_arg != "-":
        with open(body_arg, encoding="utf-8") as handle:
            body = handle.read().strip()
    elif body_arg == "-":
        body = sys.stdin.read().strip()
    if not body:
        for route in ROUTES:
            if route["method"] == method and route["target"] == target:
                body = route["body"]
                break
    status, headers, response_body = answer(arm, method, target, body)
    return "%d\n%s\n%s\n" % (status, json.dumps(headers, sort_keys=True), response_body)


def main(argv=None):
    parser = argparse.ArgumentParser(description="the CVE-2026-128803 ICP DAS U-7526M victim")
    parser.add_argument("--arm", choices=sorted(ARM_FLAGS))
    parser.add_argument("--arms", action="store_true", help="list the arms and exit")
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--serve", help="serve on this port")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--execute", action="store_true",
                        help="--self-test plus a real-socket replay plus the /bin/sh checks")
    parser.add_argument("--answer", nargs="+", metavar=("REQUEST", "BODY"),
                        help="'METHOD /target' and optionally the body (or a file, or '-')")
    parser.add_argument("--dump-routes", action="store_true")
    parser.add_argument("--dump-arm", action="store_true")
    parser.add_argument("--dump-response", nargs="+", metavar=("REQUEST", "BODY"),
                        help=argparse.SUPPRESS)
    parser.add_argument("--entry-sha256", default="",
                        help="the store-entry digest to record in the arm file (--dump-arm); it is"
                             " an argument rather than something read back from the file, because"
                             " `--dump-arm > app/arms/vuln.json` truncates that file first"
                             " (friction-158)")
    args = parser.parse_args(argv)

    if args.arms:
        for arm in sorted(ARM_FLAGS):
            print("%s\t%s" % (arm, ARM_FLAGS[arm]["version"]))
        return 0
    if not args.arm:
        parser.error("--arm is required (or --arms)")
    arm = args.arm

    if args.dump_routes:
        sys.stdout.write(render_routes())
        return 0
    if args.dump_arm:
        sys.stdout.write(render_arm(arm, args.entry_sha256))
        return 0
    if args.dump_response or args.answer:
        request = (args.dump_response or args.answer)[0]
        body_arg = ""
        rest = (args.dump_response or args.answer)
        if len(rest) > 1:
            body_arg = rest[1]
        sys.stdout.write(dump_response(arm, request, body_arg))
        return 0
    if args.execute:
        problems = self_test(arm) + execute(arm)
        for problem in problems:
            print("PROBLEM", problem, file=sys.stderr)
        return 1 if problems else 0
    if args.self_test:
        problems = self_test(arm)
        for problem in problems:
            print("PROBLEM", problem, file=sys.stderr)
        if problems:
            return 1
        print("self-test %s: %d routes, 0 problems" % (arm, len(ROUTES)))
        return 0
    if args.serve:
        serve(arm, args.bind, args.serve)
        return 0
    parser.error("--serve, --self-test, --execute, --dump-routes, --dump-arm or --answer")


if __name__ == "__main__":
    sys.exit(main())
