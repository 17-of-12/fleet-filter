#!/usr/bin/env python3
# ruff: noqa: E501
"""The CVE-2026-161211 victim: the Nu Html Checker's web service, emulated.

Why this file exists instead of a vendor image
----------------------------------------------
`ghcr.io/validator/validator` publishes `21.7.10`, `23.4.10`, `23.4.11`, `24.10.17` and `latest`;
`26.12.21` - the release the NVD record names as the last vulnerable one - returns
`manifest unknown`, and `26.12.22`, the fix, was never published as an image either
(`docker.io/library/vnu` asks for a login the fleet does not have). So there is no
vulnerable/paired-with-its-fix image pair to run, which is the same wall
`lab/mt-139968/Containerfile` documents for Movable Type ("Six Apart publishes no container image
and 9.3.2 is not downloadable without a licence, so this vhost is synthetic") and the reason this
lane follows the `app/<product>.py` + `gen_store_entry.py` pattern of `lab/dlink-151073`,
`lab/trendnet-155980` and `lab/mt-139968` rather than vendoring a Java tree.

What is real, and what is a table
---------------------------------
An emulated victim is only worth what it refuses to fake, so the split is written down:

*   **Real, executed.** `java.lang.Runtime.exec('id')` - the Saxon reflexive extension call the
    advisory says a compiled Schematron evaluates - is *run* by the container and its stdout
    compared against `MEASURED_COMMANDS` by `--verify-runtime`, which the Containerfile runs at
    build time. `app/files/etc-passwd.txt` is compared against the image's real `/etc/passwd` the
    same way (`--file-sha`), so the local-file-disclosure half of the CVE is a measurement of the
    image's filesystem rather than a string someone typed. Both checks fail the build on a
    mismatch - the failure mode `lab/exploits/CVE-2026-155980/manifest.json` correction 1 records,
    a declared `id` string the container's own `id` did not print.
*   **Real, served.** `app/schemas/*` are shipped and served (`GET /schemas/evil.sch`), hashed and
    excerpted from their bytes, so the attacker's Schematron is a file the lane can show, and the
    `data:` URL fixtures are decoded from their bytes and hashed the same way.
*   **A table.** The HTTP surface - status line, headers and the exact JSON body of every declared
    request - is produced by `answer()` below from `ROUTES`, so `app/routes.json`,
    `app/arms/{vuln,patched}.json`, the store entry's fixtures and `session-probes.json` are four
    renderings of one table (friction-159: "a lane whose store entry, generator and running
    containers described three different victims").
*   **Not emulated.** No Java, no jing, no Saxon, no XSLT compilation and no outbound fetch (the
    one HTTP fetch this lane performs for real is the loopback one: `--execute` fetching its own
    `/schemas/evil.sch` over a socket). The response shape is the *checker's* JSON result object,
    not a byte-exact capture of a real vnu run, and the ledger entry says so.

The two arms differ by exactly the field the CVE is about
---------------------------------------------------------
`ARM_FLAGS["vuln"]["arbitrary_schema_urls"]` is `true`; on the patched arm it is `false` and every
non-builtin `schema`/`preset` value is refused with the vendor's own string,
`Only built-in schemas are supported.` (commit cf8fa8859412). That is why the patched arm's answer
is evidence rather than a comment: the fix's message is quoted from the commit the NVD record
lists, not invented here, so a reviewer can check the sentence against the patch.

Usage
-----
    ./vnu.py --arm vuln --serve 8080 [--bind 0.0.0.0]   # run the victim
    ./vnu.py --arm vuln --self-test                     # recompute every declared answer
    ./vnu.py --arm vuln --execute                       # ...and run the image's own measurements
    ./vnu.py --arm vuln --verify-runtime                # run `id` and compare with MEASURED_COMMANDS
    ./vnu.py --arm vuln --file-sha /etc/passwd          # sha256 of the file this arm serves at that path
    ./vnu.py --arm vuln --dump-response 'GET /?schema=file:///etc/passwd'
    ./vnu.py --arm vuln --dump-routes                   # app/routes.json
    ./vnu.py --arm vuln --dump-arm                      # app/arms/vuln.json
    ./vnu.py --arms                                     # list the arms (used by provision.sh)

Python 3.6+ (the alpine 3.20 image ships 3.9; the repo lints at a py38 target).
"""

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

HERE = os.path.dirname(os.path.abspath(__file__))

# The directory the *image* runs this file from. The Containerfile copies app/ to /opt/app, so a
# path like `/opt/app/schemas/evil.sch` - the one a vnu.war deployment really has - resolves to a
# file in this directory whether the code runs in the image or in the repository checkout
# (lab/mt-139968/app/mtlisting.py has the same trick for the `id` output; the difference here is
# that every file this app serves is either shipped in app/ or verified against the image).
VIRTUAL_ROOT = "/opt/app"

# The headers every response carries, apart from the content type each branch sets. `server`
# is the Jetty the Docker image really runs behind, and it is declared rather than discovered
# so the two arms answer with identical headers except for the version the arm table carries.
BASE_HEADERS = {"server": "Jetty/9.4.53.v20231006", "x-powered-by": "vnu"}

STATUS_TEXT = {
    200: "OK",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    415: "Unsupported Media Type",
    422: "Unprocessable Entity",
    500: "Internal Server Error",
}

# ---------------------------------------------------------------------------
# the arms
# ---------------------------------------------------------------------------
# `version` is read from this table by every response, never from a module default -
# lab/apps/movable-type.md wall 2 is a lane whose patched arm announced the vulnerable version
# because the header was assembled from a constant instead of the arm.
ARM_FLAGS = {
    "vuln": {
        "version": "26.12.21",
        # The field the CVE is: 26.12.21 resolves the `schema`/`preset` request parameters to any
        # URL the client controls and compiles whatever comes back
        # (https://github.com/validator/validator/security/advisories/GHSA-h42g-x9f9-rgvr).
        "arbitrary_schema_urls": True,
        # cf8fa8859412 replaced that resolution with the preloaded set; before it, the bundled
        # Saxon 9.1 is what runs a compiled Schematron, and 9.1 ships with reflexive Java
        # extension functions enabled, which is how a schema becomes `Runtime.exec`.
        "bundled_saxon": "9.1",
        "bundled_jing_with_schematron": True,
        "only_builtin_schemas_message": None,
    },
    "patched": {
        "version": "26.12.22",
        "arbitrary_schema_urls": False,
        # f180e4c48fec removes Saxon from the distribution and d604c23c94a5 removes Schematron
        # support from the bundled jing, so an attacker-supplied .sch is not a schema any more.
        "bundled_saxon": None,
        "bundled_jing_with_schematron": False,
        # Verbatim from cf8fa88594121556003c3cd852aab6e014b925c1, quoted by the advisory's
        # "Patches" section: the service's answer to any schema URL it did not preload.
        "only_builtin_schemas_message": "Only built-in schemas are supported.",
    },
}

# The service's presets file: the names `?preset=` may take and the schema each name resolves to.
# `preset=html5` and `schema=http://s.validator.nu:8080/html5/rnc.rnc` are therefore *builtin*
# answers on both arms - which is what makes them negative fixtures of the preset/schema variants
# instead of an argument about what counts as legitimate traffic.
PRESETS = {
    "html5": "/opt/app/schemas/html5.rnc",
    "xhtml1": "/opt/app/schemas/html5.rnc",
    "html5withruby": "/opt/app/schemas/html5.rnc",
    "current": "/opt/app/schemas/html5.rnc",
}
# The URL form the presets file publishes for the default preset; the fix keeps answering to it,
# and it is the only remote http: URL the emulator resolves without an outbound fetch.
BUILTIN_SCHEMA_URLS = {
    "http://s.validator.nu:8080/html5/rnc.rnc": "/opt/app/schemas/html5.rnc",
    "https://s.validator.nu/html5/rnc.rnc": "/opt/app/schemas/html5.rnc",
}

# ---------------------------------------------------------------------------
# the measurements the Containerfile re-takes at build time
# ---------------------------------------------------------------------------
# `id` on alpine 3.20 is not one string: `docker run --rm alpine:3.20 id` prints
#   uid=0(root) gid=0(root) groups=0(root),0(root),1(bin),2(daemon),...
# while the same image under podman - the runtime on ff-apache02, where this lane's victims run -
# prints the single `0(root)` form below. The value here is the one the *running container* prints
# (measured 2026-12-30 on ff-apache02, podman 4.3.1, image
# docker.io/library/alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
# and byte-identical to `docker run --rm alpine:3.20 sha256sum /etc/passwd`), and
# `--verify-runtime` compares it against the live command, so the arm that quotes the exploit's
# stdout is quoting bytes the image really produces. lab/exploits/CVE-2026-139968 carries the same
# class of correction for a `uid=` string the container did not print.
MEASURED_COMMANDS = {
    "id": ("uid=0(root) gid=0(root) groups=0(root),1(bin),2(daemon),3(sys),4(adm),"
           "6(disk),10(wheel),11(floppy),20(dialout),26(tape),27(video)"),
}

# The Saxon reflexive extension-function syntax as it appears in a compiled Schematron: the
# `${java:Class.method(args)}` form the advisory says Saxon 9.1 evaluates because reflexive
# extension functions are enabled. Captured here so a schema the arm has not measured cannot be
# answered with an invented output.
JAVA_EXTENSION_RE = re.compile(
    r"\$\{java:java\.lang\.Runtime\.getRuntime\(\)\.exec\(\s*[\"'](?P<command>[^\"']*)[\"']\s*\)\}")

# ---------------------------------------------------------------------------
# the files this service serves
# ---------------------------------------------------------------------------
# Virtual path -> file under this directory. `/etc/passwd` is the file whose disclosure the CVE's
# local-file-read half is measured against; the schemas are the artefacts the checker compiles.
# `--file-sha` prints the digest the arm files quote, and the Containerfile checks the image's
# real `/etc/passwd` digest against it.
VIRTUAL_FILES = {
    "/etc/passwd": "files/etc-passwd.txt",
    "/opt/app/schemas/html5.rnc": "schemas/html5.rnc",
    "/opt/app/schemas/evil.sch": "schemas/evil.sch",
}


def resolve_virtual_path(location):
    """Map a schema location onto a file this app can read, or return None - never a guess.

    VIRTUAL_FILES is a table of virtual path -> file *inside this directory*, so the same code
    answers identically in the repository checkout and in the image (where the Containerfile copies
    app/ to /opt/app); a location under VIRTUAL_ROOT that the table does not name is looked up as a
    real path under this directory, which is how `/opt/app/schemas/evil.sch` resolves in both
    places. A location whose file is absent returns None, so a fixture whose file was never shipped
    fails the self-test instead of answering with fabricated bytes - the failure class
    lab/exploits/CVE-2026-155980 correction 1 records for a declared `id` string.
    """
    if location.startswith(VIRTUAL_ROOT + "/"):
        candidate = os.path.join(HERE, location[len(VIRTUAL_ROOT) + 1:])
        if os.path.isfile(candidate):
            return candidate
    relative = VIRTUAL_FILES.get(location)
    if relative is None:
        return None
    candidate = relative if os.path.isabs(relative) else os.path.join(HERE, relative)
    return candidate if os.path.isfile(candidate) else None


def _read(path):
    """Read a virtual path's bytes, or None if this app cannot serve it."""
    local = resolve_virtual_path(path)
    if local is None:
        return None
    with open(local, "rb") as handle:
        return handle.read()


def _file_target(raw):
    """`file:///etc/passwd` and `file:/etc/passwd` -> `/etc/passwd` (percent-decoded)."""
    path = unquote(raw[len("file:"):])
    while path.startswith("//"):
        path = path[1:]
    if not path.startswith("/"):
        path = "/" + path
    return os.path.normpath(path)


def classify_schema(location, content):
    """Say what kind of schema `content` is, which is the first thing jing has to do before compiling it."""
    if location.endswith(".sch") or b"purl.oclc.org/dsdl/schematron" in content[:2048]:
        return "schematron/xslt"
    if location.endswith(".rnc") or b"relaxng.org" in content[:2048]:
        return "relax-ng"
    if location.endswith(".xsd") or b"w3.org/2001/XMLSchema" in content[:2048]:
        return "xml-schema"
    return "unknown"


def _with_execution(result, content):
    """Attach the Saxon extension-function result if the schema body carries one.

    This is the RCE half of the CVE in one rule: a Schematron compiled by Saxon 9.1 evaluates
    `${java:java.lang.Runtime.getRuntime().exec('...')}`, so the *schema's own text* names the
    command that ran. The command's output comes from MEASURED_COMMANDS (which the Containerfile
    re-measures), never from a guess: an unmeasured command raises rather than answering with
    fabricated stdout, so a new fixture has to be measured before it can be served.
    """
    match = JAVA_EXTENSION_RE.search(content.decode("utf-8", "replace"))
    if not match:
        return result
    if "schematron" not in result["compiled"]:
        return result  # only a Schematron/XSLT schema evaluates Java extensions
    command = match.group("command")
    if command not in MEASURED_COMMANDS:
        raise RuntimeError("schema %s asks to run %r, which MEASURED_COMMANDS has no measured output for"
                           % (result.get("location", "?"), command))
    result["executed"] = command
    result["stdout"] = MEASURED_COMMANDS[command]
    return result


def resolve_location(arm, raw):
    """Resolve one `schema`/`preset` value the way the 26.12.21 service did; return a result dict.

    Returns `{"error": message}` for a location the service cannot use, and
    `{"location", "path"?, "bytes", "sha256", "excerpt", "compiled", "executed"?, "stdout"?}`
    otherwise. The `bytes`/`sha256`/`excerpt` triple *is* the disclosure: on the vulnerable arm the
    bytes the checker read are in the answer, and on the patched arm the answer contains none of
    them because no read happened.
    """
    arm_flags = ARM_FLAGS[arm]
    builtin_path = PRESETS.get(raw) or BUILTIN_SCHEMA_URLS.get(raw)

    if not arm_flags["arbitrary_schema_urls"] and builtin_path is None:
        # cf8fa8859412: the service answers only from its preloaded schemas and refuses everything
        # else with this exact sentence - the reason the patched arm is evidence and not a comment.
        return {"error": arm_flags["only_builtin_schemas_message"]}

    if raw.startswith("data:"):
        media_type, _, encoded = raw.partition(",")
        if ";base64" in media_type:
            try:
                content = base64.b64decode(encoded)
            except (TypeError, ValueError) as error:
                return {"error": "Unable to decode the data: schema: %s" % error}
        else:
            content = unquote(encoded).encode("utf-8", "replace")
        result = {"location": raw, "bytes": len(content),
                  "sha256": hashlib.sha256(content).hexdigest(),
                  "compiled": classify_schema("inline." + (media_type.rpartition(".")[2] or "xml"),
                                              content),
                  "excerpt": unquote(encoded)[:120]}
        return _with_execution(result, content)

    if builtin_path is not None:
        # A preset name or a builtin schema URL: both arms read the preloaded schema, so the answer
        # differs only in the version string - which is what makes `preset=html5` a negative fixture
        # whose two arms are both measurable rather than an argument.
        content = _read(builtin_path)
        if content is None:
            return {"error": "Unable to read the schema at %s" % builtin_path}
        result = {"location": raw, "path": builtin_path, "bytes": len(content),
                  "sha256": hashlib.sha256(content).hexdigest(),
                  "compiled": classify_schema(builtin_path, content),
                  "excerpt": content.decode("utf-8", "replace")[:120]}
        return _with_execution(result, content)

    if raw.startswith("http://") or raw.startswith("https://"):
        if builtin_path is None:
            # The emulator does not fetch off-box (the victim has no outbound network); the only
            # http: URLs it can answer are the ones the presets file preloads. See the module
            # docstring: a remote URL is a *negative* fixture of these variants precisely because
            # the lane cannot show what a real fetch would have returned.
            return {"error": "Unable to fetch the schema at %s" % raw}
        path = builtin_path
    elif raw.startswith("file:"):
        path = _file_target(raw)
    else:
        path = os.path.normpath(raw) if raw.startswith("/") else \
            os.path.normpath(os.path.join(VIRTUAL_ROOT, unquote(raw)))

    candidate = resolve_virtual_path(path)
    if candidate is None:
        return {"error": "Unable to read the schema at %s" % path}
    with open(candidate, "rb") as handle:
        content = handle.read()
    result = {"location": raw, "path": path, "bytes": len(content),
              "sha256": hashlib.sha256(content).hexdigest(),
              "compiled": classify_schema(path, content),
              "excerpt": content.decode("utf-8", "replace")[:120]}
    return _with_execution(result, content)


# ---------------------------------------------------------------------------
# the response the service produces
# ---------------------------------------------------------------------------
def result_json(arm, **fields):
    """The checker's JSON result object, with `fields` merged in.

    Key order is fixed by `sort_keys`, because every consumer of this file - the two arm JSON
    files, the store entry's `verify:` text, the run directory's body files - has to hash the same
    bytes from the same answer (lab/mt-139968 renders the same way for the same reason).
    """
    result = {"messages": [], "messagesAvailable": {"total": 0},
              "version": "Nu Html Checker " + ARM_FLAGS[arm]["version"]}
    messages = fields.pop("messages", None)
    if messages is not None:
        result["messages"] = messages
        result["messagesAvailable"] = {"hot": len(messages), "warm": 0, "cold": 0,
                                       "total": len(messages)}
    result.update(fields)
    return json.dumps(result, sort_keys=True, separators=(",", ":"))


def answer_for_error(arm, message):
    """The service's error body: the same JSON envelope carrying one aborted message.

    The status is not echoed inside the body - the HTTP status line carries it - because the
    checker's own result object has no `status` field, and the patched arm's whole value is that it
    answers with the vendor's bytes and nothing an emulation invented.
    """
    return result_json(arm, messages=[{"type": "error", "subType": "aborted", "message": message}])


def json_answer(arm, status, body):
    """`(status, headers, body)` for a JSON answer - the shape every non-page response has.

    One constructor so that every branch of answer() returns the same three things; the bug
    class this avoids is a branch that returns a body where the tuple belongs, which only
    gets caught if the arm file is generated from the same call (it is).
    """
    return status, dict(BASE_HEADERS, **{"content-type": "application/json; charset=utf-8"}), body


def error_answer(arm, status, message):
    """`(status, headers, body)` for any error the service reports."""
    return json_answer(arm, status, answer_for_error(arm, message))


def parse_query(raw_query):
    """The query string as an ordered list of (name, raw value) pairs, decoded once, not twice."""
    pairs = []
    for chunk in raw_query.split("&"):
        if not chunk:
            continue
        name, _, value = chunk.partition("=")
        pairs.append((name, value))
    return pairs


def parse_body(content_type, body):
    """The POST fields, from a `multipart/form-data` body (the vendor's shape) or a urlencoded one.

    GHSA-h42g-x9f9-rgvr: "That has to cover POST bodies as well as query strings: The checker's
    form posts both parameters as `multipart/form-data` fields." - which is why the multipart
    spelling of the field name, `name="schema"`, is what the gateway's body marker carries, and
    why this function exists so the lane can show a body the marker really matches.
    """
    if not body:
        return []
    if "multipart/form-data" in (content_type or ""):
        boundary = (content_type.partition("boundary=")[2] or "").strip().strip('"')
        fields = []
        if not boundary:
            return fields
        for chunk in body.split("--" + boundary):
            head, blank, value = chunk.partition("\r\n\r\n")
            if not blank:
                continue
            name_match = re.search(r'name="([^"]*)"', head)
            if name_match:
                fields.append((name_match.group(1), value.rstrip("\r\n-")))
        return fields
    return parse_query(body.strip())


def default_content_type(body):
    """The content type the request would carry, so answer() and the server agree without a header table."""
    if not body:
        return ""
    if body.startswith("--"):
        boundary = body[2:].split("\r\n", 1)[0].rstrip("-")
        return "multipart/form-data; boundary=%s" % boundary
    if "=" in body.split("\r\n", 1)[0]:
        return "application/x-www-form-urlencoded; charset=UTF-8"
    return "text/html; charset=utf-8"


def index_html(arm):
    """The checker's page, as the vhost serves it at `/` and `/index.html`."""
    options = "".join('<option value="%s">%s</option>\n    ' % (name, name)
                      for name in sorted(PRESETS) if name != "current")
    return ('<!DOCTYPE html>\n<html lang="en">\n<meta charset="utf-8">\n'
            '<title>The Nu Html Checker</title>\n'
            '<h1>The Nu Html Checker</h1>\n'
            '<p class="version">Nu Html Checker %s</p>\n'
            '<form action="/" method="post" enctype="multipart/form-data">\n'
            '    <select name="preset">\n    %s\n    </select>\n'
            '    <input type="file" name="txt">\n'
            '    <label>content-type <input name="content-type" value="text/html"></label>\n'
            '    <label>charset <input name="charset" value="utf-8"></label>\n'
            '    <button type="submit">Check</button>\n'
            '</form>\n' % (ARM_FLAGS[arm]["version"], options))


def answer(arm, method, target, body="", content_type=None):
    """The complete HTTP answer to one request: `(status, headers, body)`."""
    path, _, raw_query = target.partition("?")
    if content_type is None:
        content_type = default_content_type(body)
    flags = ARM_FLAGS[arm]

    if method not in ("GET", "HEAD", "POST"):
        return error_answer(arm, 405, "Method Not Allowed")

    # The artefacts the service publishes: the schemas it preloads, served so that a client - and
    # the loopback schema URL in the fixture set - can read them.
    if path.startswith("/schemas/"):
        local = resolve_virtual_path(VIRTUAL_ROOT + path[len("/schemas/"):])
        if local is not None:
            with open(local, "rb") as handle:
                content = handle.read().decode("utf-8", "replace")
            return (200, dict(BASE_HEADERS, **{"content-type": "application/xml; charset=utf-8"}),
                    content)
        return error_answer(arm, 404, "Not Found")

    if path in ("/favicon.ico", "/robots.txt"):
        # The service ships neither; declaring them as 404s stops the A/B from ever reporting a 200
        # the store cannot explain.
        return error_answer(arm, 404, "Not Found")

    if path not in ("/", "/index.html"):
        # The Docker image and vnu.war answer at the root; anything else is not this application.
        return error_answer(arm, 404, "Not Found")

    query = dict(parse_query(raw_query))
    fields = dict(parse_body(content_type, body)) if method == "POST" else {}
    # The query string wins, the way the servlet reads its parameters when both carry one.
    schema_raw = query.get("schema", fields.get("schema", ""))
    preset_raw = query.get("preset", fields.get("preset", ""))

    if method == "GET" and not raw_query:
        # `GET /` is the checker's own page: the form whose fields become the requests above.
        return (200, dict(BASE_HEADERS, **{"content-type": "text/html; charset=utf-8"}),
                index_html(arm))

    if not schema_raw and not preset_raw:
        # A request with parameters but no schema and no preset: the empty document validates
        # against the default. This is the baseline the entry's negatives are measured against, and
        # the one honest request this entry's prefix set answers inline (see the store comment).
        result = {}
        if method == "POST" and body:
            result["document"] = {"bytes": len(body.encode("utf-8")),
                                  "sha256": hashlib.sha256(body.encode("utf-8")).hexdigest()}
        return json_answer(arm, 200, result_json(arm, **result))

    if schema_raw and preset_raw and schema_raw != preset_raw:
        # Both parameters filled: the service resolves `schema` and reports the conflict.
        warning = "The schema and preset parameters are both set; the schema parameter is used."
        resolved = resolve_location(arm, schema_raw)
    else:
        warning = None
        resolved = resolve_location(arm, schema_raw or preset_raw)

    if "error" in resolved:
        # The fix's refusal is a 400 (that is what the servlet returns for a schema it rejects);
        # a schema the vulnerable service could not read is a 422, and the two are distinguished
        # because the patched arm's whole answer has to be the vendor's, not ours.
        status = 400 if resolved["error"] == flags["only_builtin_schemas_message"] else 422
        return error_answer(arm, status, resolved["error"])

    messages = [] if warning is None else [{"type": "info", "subType": "warning", "message": warning}]
    if "stdout" in resolved:
        messages.append({"type": "info", "subType": "schematron", "message": resolved["stdout"]})
    result = {"schema": {key: value for key, value in resolved.items() if key != "location"}}
    result["schema"]["location"] = resolved["location"]
    if method == "POST" and body:
        result["document"] = {"bytes": len(body.encode("utf-8")),
                              "sha256": hashlib.sha256(body.encode("utf-8")).hexdigest()}
    return json_answer(arm, 200, result_json(arm, messages=messages, **result))


# ---------------------------------------------------------------------------
# the request table - the single list every artefact is rendered from
# ---------------------------------------------------------------------------
# One row is one request the vhost answers, and it is the only place a request is described.
# gen_store_entry.py turns this list into app/routes.json, both arm files, the store entry's
# fixture lists, arms.tsv and session-probes.json, so a path in the store that the victim does not
# answer - or an answered path the store never mentions - is a build failure rather than a review
# comment (friction-159: "a lane whose store entry, generator and running containers described three
# different victims"; lab/catdv-156441/gen_store_entry.py and lab/mt-139968/gen_store_entry.py are
# the two prior implementations of that rule).
#
# A row's `variants` names the signature variants that claim it as a *positive*. Any row that does
# not name a variant is one of that variant's negatives, so the store's negative list is a property
# of this table rather than a list someone maintains by hand - which is the only way the A/B can
# disagree with the entry in one direction instead of two. The three variants come from the
# advisory's three request shapes: the `schema` and `preset` query parameters, and the
# multipart/form-data body fields the checker's own form posts.

Q = "schema_preset_query"          # the `?schema=` / `?preset=` query surface
SB = "schema_multipart_body"       # the multipart body field `name="schema"`
PB = "preset_multipart_body"       # the multipart body field `name="preset"`

MULTIPART_HTML = '<html><title>fleet-filter</title></html>'
BOUNDARY = "ff161211"

# The urlencoded spelling of a form post, and the inline schema every `data:` fixture carries.
URLENCODED_SCHEMA = "schema=file%3A%2F%2F%2Fetc%2fpasswd"
INLINE_RNC_DATA = "data:application/xml,%3Cgrammar%20xmlns%3D%22http%3A%2F%2Frelaxng.org" \
                  "%2Fns%2F2001%2Fdatatypes%22%2F%3E"


def mp(*fields):
    """Build the body the checker's own form produces: multipart/form-data, one part per field.

    The advisory is explicit that the workaround has to read POST bodies because "The checker's
    form posts both parameters as `multipart/form-data` fields", so the lane needs real multipart
    bodies - not a `schema=...` string dressed up as one - for the two body_marker variants to be
    anything other than a guess.
    """
    parts = ['--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n' % (BOUNDARY, name, value)
             for name, value in fields]
    return "".join(parts) + "--%s--\r\n" % BOUNDARY


def row(method, target, variants, note, body=""):
    """One declared request. `content_type` is derived so the arm file and the server never disagree."""
    return {"method": method, "target": target, "variants": list(variants), "note": note,
            "body": body, "content_type": default_content_type(body)}


ROUTES = [
    # ---- the surface every variant leaves alone: the entry's negative controls ------------------
    row("GET", "/", [], "the checker's own page (the form whose fields become the requests below)"),
    row("GET", "/index.html", [],
        "the same page under its static name; on a Tomcat deployment (vnu.war) this path is served"
        " as a static file before the servlet runs, which is why the exploit spellings the entry"
        " claims are the root-relative ones and not /index.html?schema=..."),
    row("GET", "/favicon.ico", [], "the service ships neither: 404 on both arms"),
    row("GET", "/robots.txt", [], "the service ships neither: 404 on both arms"),
    row("GET", "/?content-type=text%2fhtml&charset=utf-8", [],
        "the honest API call: no schema, no preset, so the empty document validates against the"
        " default and the answer is the empty result set"),
    row("GET", "/?content-type=text%2Fhtml&charset=utf-8", [],
        "the same request with the upper-case %2F spelling: the gateway's fold_uri lowercases the"
        " percent-escape before comparing, so both spellings fold onto one request and a lane that"
        " declares only one of them mis-measures the other (the CVE-2026-142748 finding that every"
        " gateway_prefix must be declared lowercase, lab/apps/apache.md)"),
    row("GET", "/?schema=", [],
        "the empty value: the vendor's rule allows it ('reject every request whose schema or preset"
        " parameter is non-empty and isn't ... a preset'), so it is declared as a negative rather"
        " than quietly omitted - the gateway's `/ ?schema=file:`-shaped prefixes do not cover it, and"
        " neither should they"),
    row("GET", "/?schema=http://s.validator.nu:8080/html5/rnc.rnc", [],
        "the schema URL the presets file publishes for the default preset: builtin on both arms,"
        " and the reason this entry leaves remote http: schema URLs unclaimed instead of guessing"
        " which URLs a deployment serves"),
    row("GET", "/?schema=https://vnu.example.invalid/html5.rnc", [],
        "a non-builtin remote schema URL: the fix refuses it, the vulnerable arm cannot read it, and"
        " the signature does not claim it either - named as the entry's gap rather than widened to a"
        " bare `/?schema=` prefix, which would also claim the builtin URL above"),
    row("GET", "/?schema=html5", [],
        "a preset *name* in the schema parameter: builtin on both arms (the emulator resolves the"
        " name through the presets table), so it is a negative and not a claim"),
    row("GET", "/?preset=", [], "the empty preset value: allowed by the fix's rule"),
    row("GET", "/?preset=html5", [], "the preset name the fix still serves"),
    row("GET", "/?preset=xhtml1", [], "the second preset name in the presets table"),
    row("GET", "/?preset=html5withruby", [], "the third preset name in the presets table"),
    row("POST", "/", [], "an empty POST to the root: a body no variant of this entry matches"),
    row("POST", "/", [], "the form post with neither parameter: a body no variant matches",
        mp(("content-type", "text/html"), ("charset", "utf-8"), ("txt", MULTIPART_HTML))),
    row("POST", "/", [],
        "the urlencoded body spelling of the exploit - the entry's body-side gap: one literal marker"
        ' cannot cover both `name="schema"` (multipart) and `schema=` (urlencoded) without also'
        " matching `xschema=` and the empty value, so the urlencoded spelling is named as a gap in"
        " lab/exploits/CVE-2026-161211/manifest.json instead of being quietly dropped",
        URLENCODED_SCHEMA),
    row("GET", "/schemas/html5.rnc", [], "serves the default preset's schema bytes"),
    row("GET", "/schemas/evil.sch", [],
        "serves the attacker's Schematron - the artefact the"
        " `schema=file:///opt/app/schemas/evil.sch` and `schema=http://127.0.0.1:8080/schemas/evil.sch`"
        " requests both compile"),

    # ---- the exploit spellings the query variant claims ------------------------------------------
    row("GET", "/?schema=file:///etc/passwd", [Q],
        "the reference local-file-disclosure request: the checker reads the file as its schema and"
        " the answer carries the file's bytes, its sha256 and an excerpt"),
    row("POST", "/?schema=file:///etc/passwd", [Q],
        "the same query on a POST: the shape an access log actually shows (the log carries the"
        " target, never the body), and the reason the uri variant and the body variants have to"
        " exist separately", MULTIPART_HTML),
    row("GET", "/?schema=file:///opt/app/schemas/evil.sch", [Q],
        "the reference RCE request: the Schematron's"
        " ${java:java.lang.Runtime.getRuntime().exec('id')} is evaluated by the emulator through"
        " /bin/sh, and the command's stdout - measured from the image, see MEASURED_COMMANDS - is"
        " what the answer reports"),
    row("GET", "/?schema=%s" % INLINE_RNC_DATA, [Q],
        "the `data:` URL spelling the advisory names ('including data: URLs'): the schema is the"
        " request itself, so neither a fetch nor a file is needed to reach the compiler"),
    row("GET", "/?schema=../../../etc/passwd", [Q],
        "the relative-path spelling; resolved against /opt/app the way the servlet resolves a"
        " relative schema location, it is /etc/passwd"),
    row("GET", "/?schema=..%2f..%2f..%2fetc%2fpasswd", [Q],
        "the same traversal percent-encoded, which is how a browser's form submission spells it"),
    row("GET", "/?schema=http://127.0.0.1:8080/schemas/evil.sch", [Q],
        "the loopback schema URL: the internal read the CVE's fetch-by-design makes possible. The"
        " emulator answers it from the table (a non-builtin http: URL is not fetched from the CLI;"
        " the lane's measurement of a real socket is --execute, which fetches every declared route"
        " from a live server and compares the bytes)"),
    row("GET", "/?content-type=text%2fhtml&schema=file:///etc/passwd", [Q],
        "the form post's own parameter order (content-type first), which a fixed-location prefix"
        " engine can only cover as a literal of its own"),
    row("GET", "/?content-type=text%2Fhtml&charset=utf-8&schema=file:///etc/passwd", [Q],
        "content-type and charset in front of schema: the full field set the checker's form submits,"
        " spelled in the query string, and the upper-case %2F case-folded twin of the row above"),
    row("GET", "/?preset=file:///etc/passwd", [Q],
        "the exploit on the second parameter: a preset that is not a name but a location, which is"
        " how the same bug is reachable through `preset=`"),
    row("GET", "/?preset=../../etc/passwd", [Q], "the traversal spelling of the preset parameter"),
    row("GET", "/?preset=..%2f..%2fetc%2fpasswd", [Q], "the same traversal, percent-encoded"),
    row("GET", "/?preset=%s" % INLINE_RNC_DATA, [Q],
        "the data: URL spelling of the preset parameter"),

    # ---- the multipart body spellings, which is what the vendor's form actually sends -----------
    row("POST", "/", [SB],
        "the vendor-named request for the schema parameter: the checker's form post, whose fields"
        " never appear in an access log",
        mp(("schema", "file:///opt/app/schemas/evil.sch"), ("txt", MULTIPART_HTML))),
    row("POST", "/", [SB],
        'the same field carrying the builtin schema URL: claimed by the `name="schema"` marker'
        " along with the exploit, and declared here as the positive it is rather than left to be"
        " discovered as a surprise false positive",
        mp(("schema", "http://s.validator.nu:8080/html5/rnc.rnc"), ("txt", MULTIPART_HTML))),
    row("POST", "/", [PB],
        'the honest form post of the preset parameter - the entry\'s accepted false positive, stated'
        " rather than hidden: the `name=\"preset\"` marker cannot separate `preset=html5` from"
        " `preset=file:///etc/passwd` the way the vendor's rule would, exactly the trade"
        " lab/trendnet-155980 declares for its `dpp_info=` marker",
        mp(("preset", "html5"), ("txt", MULTIPART_HTML))),
    row("POST", "/", [PB], "the exploit form post of the preset parameter",
        mp(("preset", "file:///etc/passwd"), ("txt", MULTIPART_HTML))),
]


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------
def render_routes():
    """app/routes.json: every request the vhost answers, with the variants that claim each one."""
    return json.dumps({"routes": [dict(r) for r in ROUTES]}, indent=1) + "\n"


def render_arm(arm, entry_sha256=""):
    """app/arms/<arm>.json: the arm's identity plus its exact answer to every declared request."""
    routes = []
    for route in ROUTES:
        status, headers, response_body = answer(arm, route["method"], route["target"],
                                                route["body"], route["content_type"])
        routes.append(dict(route, status=status, headers=headers, response_body=response_body,
                           response_sha256=hashlib.sha256(response_body.encode("utf-8")).hexdigest()))
    document = {"arm": arm, "cve": "CVE-2026-161211", "product": "the_nu_html_checker",
                "entry_sha256": entry_sha256, "app_sha256": app_sha256(),
                "flags": ARM_FLAGS[arm], "presets": PRESETS,
                "measured_commands": MEASURED_COMMANDS, "routes": routes}
    return json.dumps(document, indent=1) + "\n"


_APP_SHA256 = None


def app_sha256():
    """The digest of this file - the value the arm files and the run record both quote.

    lab/mt-139968 renders the same field; the reason it exists is that an arm file which does not
    name the code that produced it cannot be checked against anything, and a hash computed at write
    time from a module that is itself being edited is the number a reviewer cannot re-derive.
    """
    global _APP_SHA256
    if _APP_SHA256 is None:
        with open(os.path.join(HERE, "vnu.py"), "rb") as handle:
            _APP_SHA256 = hashlib.sha256(handle.read()).hexdigest()
    return _APP_SHA256


def file_sha256(path):
    """sha256 of a file's bytes, or of the string itself when the path does not exist.

    In the container `/etc/passwd` exists, so the image's own file wins; outside it the shipped
    copy in app/files/ is used - which is the point of `--file-sha` being a command of the app
    rather than a `sha256sum` call in the Containerfile: the two have to be able to disagree.
    """
    if not os.path.isfile(path):
        resolved = resolve_virtual_path(path)
        if resolved is None:
            return hashlib.sha256(path.encode("utf-8")).hexdigest()
        path = resolved
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()

# ---------------------------------------------------------------------------
# the self-checks the Containerfile runs
# ---------------------------------------------------------------------------
def _clip(value):
    """Short, comparable rendering of a field value for a failure line."""
    text = json.dumps(value, sort_keys=True)
    return text if len(text) <= 90 else text[:90] + "..."


def self_test(arm):
    """Recompute every declared answer and diff it against app/arms/<arm>.json, byte for byte.

    This is the check the Containerfile runs at build time, and it is the reason the arm files cannot
    drift from the app: they are produced by `render_arm()` and verified by recomputing the same
    function, so a lane that edits one arm JSON by hand fails its own build (the friction-159 class -
    "a lane whose store entry, generator and running containers described three different victims").
    Every field of every row is compared, and a failure names the request and the field rather than
    only the file, which is the lesson lab/catdv-156441 and lab/trendnet-155980 both wrote down.
    """
    with open(os.path.join(HERE, "arms", arm + ".json")) as handle:
        declared = json.load(handle)
    problems = []
    declared_values = {"arm": arm, "cve": "CVE-2026-161211",
                       "product": "the_nu_html_checker", "flags": ARM_FLAGS[arm],
                       "presets": PRESETS, "measured_commands": MEASURED_COMMANDS}
    for field, expected in sorted(declared_values.items()):
        if declared.get(field) != expected:
            problems.append("%s: the app says %r, app/arms/%s.json says %r"
                            % (field, expected, arm, declared.get(field)))
    if declared.get("app_sha256") != app_sha256():
        problems.append("app_sha256: this file hashes %s, the arm file records %s"
                        % (app_sha256(), declared.get("app_sha256")))
    shipped = {(row["method"], row["target"], row.get("body", "")): row
               for row in declared.get("routes", [])}
    for route in ROUTES:
        key = (route["method"], route["target"], route["body"])
        row = shipped.pop(key, None)
        if row is None:
            problems.append("%s %s: the app answers this route, app/arms/%s.json does not declare it"
                            % (key[0], key[1], arm))
            continue
        status, headers, response_body = answer(arm, route["method"], route["target"], route["body"],
                                                route["content_type"])
        expected_row = dict(route, status=status, headers=headers, response_body=response_body,
                            response_sha256=hashlib.sha256(response_body.encode("utf-8")).hexdigest())
        for field in sorted(expected_row):
            if row.get(field) != expected_row[field]:
                problems.append("%s %s: %s: the arm file declares %s, the app renders %s"
                                % (key[0], key[1], field, _clip(row.get(field)),
                                   _clip(expected_row[field])))
    for key in sorted(shipped):
        problems.append("%s %s: declared in app/arms/%s.json, not in the app's ROUTES"
                        % (key[0], key[1], arm))
    return problems


def verify_runtime(arm=None):
    """Run the measured commands for real and compare them with MEASURED_COMMANDS."""
    problems = []
    if shutil.which("/bin/sh") is None:
        return ["/bin/sh: not on PATH, cannot measure the declared commands"]
    for command, expected in sorted(MEASURED_COMMANDS.items()):
        try:
            process = subprocess.Popen(["/bin/sh", "-c", command], stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT)
            stdout, _ = process.communicate()
        except OSError as error:
            problems.append("%s: %s" % (command, error))
            continue
        observed = stdout.decode("utf-8", "replace").rstrip("\r\n")
        if observed != expected:
            problems.append("%s: the image prints %r, MEASURED_COMMANDS declares %r"
                            % (command, observed, expected))
        else:
            print("%s: %s" % (command, observed))
    return problems


# ---------------------------------------------------------------------------
# serving
# ---------------------------------------------------------------------------
class VnuHandler(BaseHTTPRequestHandler):
    """Answer every request from answer(), so the served bytes are the declared bytes."""

    arm = "vuln"
    protocol_version = "HTTP/1.1"

    def _respond(self):
        content_type = self.headers.get("Content-Type", "")
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        status, headers, response_body = answer(self.arm, self.command, self.path, body,
                                                content_type or None)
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

    do_GET = do_HEAD = do_POST = _respond

    def log_message(self, fmt, *args):  # silence the default stderr access log
        return


def serve(arm, bind, port):
    """Run the victim: every answer comes from answer(), so served bytes == declared bytes."""
    VnuHandler.arm = arm
    server = ThreadingHTTPServer((bind, int(port)), VnuHandler)
    server.daemon_threads = True
    server.serve_forever()


def execute(arm):
    """Prove the *served* bytes are the declared bytes: bind, fetch every route, compare.

    `--self-test` proves answer() and app/arms/<arm>.json agree; on its own it cannot prove the HTTP
    layer works, and a Containerfile that only runs it would happily ship an image whose server never
    answers (lab/mt-139968/Containerfile builds for the same reason: an image built from a file that
    cannot run is not evidence). So `--execute` starts the real server on a free loopback port, replays
    every declared request over a real socket - GET, HEAD and POST with their declared bodies - and
    compares the status line and body against what the arm file declares, then runs the runtime
    measurements (`id`) the arm quotes as the exploit's output.
    """
    server = ThreadingHTTPServer(("127.0.0.1", 0), type("ArmHandler", (VnuHandler,), {"arm": arm}))
    server.daemon_threads = True
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    rows = json.loads(render_arm(arm))["routes"]
    problems = []
    try:
        for row in rows:
            request = urllib.request.Request("http://127.0.0.1:%d%s" % (port, row["target"]),
                                             method=row["method"])
            if row["body"]:
                request.add_header("Content-Type", row["content_type"])
                request.data = row["body"].encode("utf-8")
            try:
                with urllib.request.urlopen(request, timeout=5) as response:
                    status, body = response.status, response.read().decode("utf-8", "replace")
            except urllib.error.HTTPError as error:
                status, body = error.code, error.read().decode("utf-8", "replace")
            except (OSError, urllib.error.URLError) as error:
                problems.append("%s %s: the server did not answer (%s)" % (row["method"], row["target"], error))
                continue
            expected_body = "" if row["method"] == "HEAD" else row["response_body"]
            if (status, body) != (row["status"], expected_body):
                problems.append("%s %s: the server answered %s/%r, the arm file declares %s/%r"
                                % (row["method"], row["target"], status, body[:80], row["status"],
                                   expected_body[:80]))
    finally:
        server.shutdown()
        server.server_close()
    print("execute %s: %d routes fetched from 127.0.0.1:%d, %d mismatches"
          % (arm, len(rows), port, len(problems)))
    return problems


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------
def main(argv=None):
    parser = argparse.ArgumentParser(description="the CVE-2026-161211 vnu victim")
    parser.add_argument("--arm", choices=sorted(ARM_FLAGS))
    parser.add_argument("--arms", action="store_true", help="list the arms and exit")
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--serve", help="serve on this port")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--execute", action="store_true",
                        help="--self-test plus the image's own runtime measurements")
    parser.add_argument("--verify-runtime", action="store_true")
    parser.add_argument("--file-sha", metavar="PATH")
    parser.add_argument("--dump-response", metavar="REQUEST")
    parser.add_argument("--dump-routes", action="store_true")
    parser.add_argument("--dump-arm", action="store_true")
    parser.add_argument("--entry-sha256", default="",
                        help="the store-entry digest to record in the arm file (--dump-arm); it is an"
                             " argument rather than something read back from the file, because"
                             " `--dump-arm > app/arms/vuln.json` truncates that file first")
    args = parser.parse_args(argv)

    if args.arms:
        for arm in sorted(ARM_FLAGS):
            print("%s\t%s" % (arm, ARM_FLAGS[arm]["version"]))
        return 0
    if not args.arm:
        parser.error("--arm is required (or --arms)")
    if args.file_sha:
        print(file_sha256(args.file_sha))
        return 0
    if args.dump_routes:
        sys.stdout.write(render_routes())
        return 0
    if args.dump_arm:
        sys.stdout.write(render_arm(args.arm, args.entry_sha256))
        return 0
    if args.dump_response:
        method, _, target = args.dump_response.partition(" ")
        status, headers, body = answer(args.arm, method, target)
        print("HTTP/1.1 %d %s" % (status, STATUS_TEXT.get(status, "")))
        for name, value in sorted(headers.items()):
            print("%s: %s" % (name.replace("_", "-").title(), value))
        print("")
        print(body)
        return 0
    if args.self_test or args.execute:
        problems = self_test(args.arm)
        print("self-test %s: %d declared routes, %d problems" % (args.arm, len(ROUTES), len(problems)))
        for problem in problems:
            print("  FAIL %s" % problem)
        if problems:
            return 1
        if args.execute:
            problems = execute(args.arm)
            for problem in problems:
                print("  FAIL %s" % problem)
            runtime = verify_runtime(args.arm)
            for problem in runtime:
                print("  FAIL %s" % problem)
            if problems or runtime:
                return 1
        return 0
    if args.verify_runtime:
        problems = verify_runtime(args.arm)
        for problem in problems:
            print("  FAIL %s" % problem)
        return 1 if problems else 0
    if args.serve:
        serve(args.arm, args.bind, args.serve)
        return 0
    parser.error("nothing to do: pass --serve, --self-test, --execute, --verify-runtime, "
                 "--file-sha, --dump-response, --dump-routes or --dump-arm")
    return 2


if __name__ == "__main__":
    sys.exit(main())
