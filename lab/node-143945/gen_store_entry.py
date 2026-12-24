#!/usr/bin/env python3
"""Render everything the CVE-2026-143945 lane publishes from one table.

The rule this file exists for is in `lab/xdb-127507/gen_store_entry.py` and it keeps recurring:
an entry, an app and a harness that are three hand-written lists drift apart, and the drift is
only caught by a reviewer (`lab/apim-139934` shipped an answer table the server did not
implement; `lab/micollab-155111` shipped a page whose recorded body was the script source).
Here one module holds

  * the two builds (Node.js 26.15.0 vulnerable, 26.15.1 fixed) - the same values
    `Containerfile` and `arms.tsv` carry, so the image tag, the arm spec, `lab/manifest.json` and
    the manifest's `victim:` block cannot name three different versions;
  * every request the victim can be sent and the answer the reference server produces for it
    (`app/arms/vuln.json`, `app/arms/patched.json`), derived from the server's own formatting rule
    in `answer_for()` rather than typed - the body bytes come from `payload()`, which is the
    reference PoC's own builder re-implemented in three lines and byte-checked against
    `reference_remote_poc.py` by `--check-payload`;
  * the store entry text, including the measured numbers quoted in its `verify:` blocks
    (`MEASURED`), so the store cannot quote a result its run directory disagrees with; and
  * `session-probes.json`, the probe file `bin/lab-session.py` records the deployed listener with,
    built from the same request table.

Verbs:

    ./gen_store_entry.py --print                    # the entry text
    ./gen_store_entry.py --write                    # put the render in the store (replace in place)
    ./gen_store_entry.py --check                    # the store's block IS this render (provision runs it)
    ./gen_store_entry.py --write-app                # app/arms/*.json, arms.tsv, session-probes.json
    ./gen_store_entry.py --check-app                # those files are still what this module renders
    ./gen_store_entry.py --check-payload            # payload() == the vendored reference's builder
    ./gen_store_entry.py --rendered-entry-sha256    # friction-105: the digest of the render alone

`MEASURED` starts life as `TBD`; a lane that ships before the run is a lane whose entry says TBD,
and `--check` still passes, because the alternative is a store full of prose that was written
before anything was measured.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
STORE = os.path.join(ROOT, "controller", "signatures", "signatures.yaml")

CVE = "CVE-2026-143945"

# The payload's repeated unit, exactly as the reference builds it (`'[1,\n' * depth + '1]'`).
# The marker is this unit written twice: the shortest literal that proves *recursion* rather than
# one occurrence of `[1,`, 8 bytes, which is also the floor the gateway puts on a body marker
# ("a marker shorter than 8 bytes would match ordinary bodies", gateway/src/policy/mod.rs, the
# rule bin/render-gateway-detection.py inherits).
UNIT = "[1,\n"
MARKER = "[1,\n[1,\n"

# The local addresses the recorded session binds its probes to, and the bystander.
#
# Every row gets its own address and the block moves on every re-recording, because a quarantined
# source is memoised for `map_memo_ttl` seconds (300) and the map also accumulates across recordings:
# re-record inside the window and every row is answered from the map instead of by the rule under
# test. History of this lane's blocks - `127.0.0.21` (one shared address, the address another
# signature's `/api/data` claim then poisoned: correction 5), `127.0.0.81`-`.94` (the session recorded
# against the pre-correction policy render), now `127.0.0.101`-`.114`. Bump the base, never reuse.
SESSION_SOURCE_BASE = 101
SESSION_BYSTANDER = "127.0.0.62"

ARMS = [
    {
        "role": "vuln",
        "product": "Node.js (V8 JSON parser bundled with Node.js 26)",
        "version": "26.15.0",
        "image": "localhost/ff-node-143945:26.15.0-vuln",
        "container": "ff-node-143945-vuln",
        "port": 8184,
        "host": "ff-apache02",
        "ip": "10.20.0.226",
        "base_image": "docker.io/library/node:26.15.0",
        "server": "Node.js http.Server (upstream poc/http-target.js, vendored verbatim)",
        "version_note": (
            "The advisory's affected range is Node.js >= 26.0.0 < 26.15.1 (V8 14.6.202.34-node.58), "
            "so 26.15.0 is the last release the bug exists in - and the exact build the reference PoC "
            "was written against, which matters here more than anywhere else: the same PoC prints "
            "`v26.15.0` and `v8 14.6.202.34-node.58` when it runs, so step 0 is answered by the "
            "engine's own output rather than by a banner. NVD carries no CPE set for this CVE "
            "(vulnStatus Awaiting Analysis, sourceIdentifier the OpenJSF CNA) and the queue row says "
            "`product: (no CPE)`, so the range is quoted from the vendor advisory and "
            "GHSA-x786-6gw9-p85p - the same missing-CPE class lab/xdb-127507 records for Oracle."
        ),
    },
    {
        "role": "patched",
        "product": "Node.js (V8 JSON parser bundled with Node.js 26)",
        "version": "26.15.1",
        "image": "localhost/ff-node-143945:26.15.1-patched",
        "container": "ff-node-143945-patched",
        "port": 8185,
        "host": "ff-apache02",
        "ip": "10.20.0.226",
        "base_image": "docker.io/library/node:26.15.1",
        "server": "Node.js http.Server (upstream poc/http-target.js, vendored verbatim)",
        "version_note": (
            "The fix release named by the advisory and by GHSA-x786-6gw9-p85p (the V8 backport of "
            "c00d450dc6098c50b94569ec8ae8a5c0ca77cb7f, nodejs/node#68338). It is the control arm and "
            "not a second victim: the reference states the same payload prints `result: clean` on it, "
            "which is what makes `effect_absent_through_control` a measurement rather than an "
            "argument - the same request, the same server source, the one binary difference."
        ),
    },
]

# ---------------------------------------------------------------------------
# The request table. One row per request the victim can be sent; the answer each
# arm produces is *derived*, not typed.
# ---------------------------------------------------------------------------


def payload(depth: int) -> str:
    """The reference PoC's payload at a given depth: `'[1,\\n' * depth + '1]'`."""
    return UNIT * depth + "1]"


def answer_for(body: str) -> str:
    """Exactly what `app/http-target.js` answers for a body, on a build that is not corrupted.

    The server's whole reply is built in four lines (vendored verbatim from upstream
    `poc/http-target.js`): try `JSON.parse(body)`, answer `parsed ok: <len(JSON.stringify(obj))>
    bytes`, or `parse error: <ErrorName>` when it throws; then append `; lines=<count>` where the
    count is `body.split('\\n').length` - or the literal `not-array` when that call returns the
    confused value a vulnerable build returns. Re-deriving it here is the apim-139934 fix: the
    declared table is the server's rule, not a transcription of it.
    """
    try:
        parsed = json.loads(body)
        head = "parsed ok: %d bytes" % len(
            json.dumps(parsed, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        )
    except ValueError:
        head = "parse error: SyntaxError"
    # JS String.prototype.split('\n') on a non-empty string is occurrences + 1, and on the empty
    # string it is [""] -> 1, which is what `body.count('\n') + 1` also gives for both cases.
    return "%s; lines=%d\n" % (head, body.count("\n") + 1)


# `expect` says what the arm answers: "exact" = the derived answer above; "corrupt" = either the
# confused answer (`parse error: SyntaxError; lines=not-array`) or no answer at all (the process
# segfaults and the connection closes with no response) - the two manifestations the reference
# documents, and the harness records which one happened instead of picking one in advance.
REQUESTS = [
    {"label": "get-root", "method": "GET", "path": "/", "body": "",
     "note": "the served path with no body: `JSON.parse('')` throws, `''.split('\\n')` is 1 line"},
    {"label": "head-root", "method": "HEAD", "path": "/", "body": None, "body_bytes": 0,
     "note": "same request line, no response body - declared so a HEAD is never a surprise row"},
    {"label": "get-healthz", "method": "GET", "path": "/healthz", "body": "",
     "note": "a path the server does not special-case: the rule is body-based, so path rows prove it"},
    {"label": "post-root-valid", "method": "POST", "path": "/", "body": '{"a":1}',
     "note": "the benign POST: parses, so nothing can be corrupted"},
    {"label": "post-api-data-valid", "method": "POST", "path": "/api/data", "body": '{"status":"ok","n":42}',
     "note": "the same benign POST on the second route"},
    {"label": "post-root-depth1", "method": "POST", "path": "/", "body": "[1,\n1]",
     "note": "one `[1,` unit - the near-miss: malformed but one unit short of the marker"},
    {"label": "post-root-depth2", "method": "POST", "path": "/", "body": "[1,\n[1,\n1]",
     "note": "the shortest body that carries the marker (depth 2)"},
    {"label": "post-root-depth3", "method": "POST", "path": "/", "body": "[1,\n[1,\n[1,\n1]",
     "note": "depth 3"},
    {"label": "post-root-depth8", "method": "POST", "path": "/", "body": "[1,\n" * 8 + "1]",
     "note": "depth 8"},
    {"label": "post-root-depth10", "method": "POST", "path": "/", "body": "[1,\n" * 10 + "1]",
     "note": "depth 10"},
    {"label": "post-root-crlf", "method": "POST", "path": "/", "body": "[1,\r\n[1,\r\n1]",
     "note": "the CRLF spelling of the same shape: malformed, and the one spelling the LF marker misses"},
    {"label": "post-root-depth7000", "method": "POST", "path": "/", "depth": 7000,
     "note": "the reference's own negative depth: clean at 7000"},
    {"label": "post-root-depth7200", "method": "POST", "path": "/", "depth": 7200, "vuln": "corrupt",
     "note": "the reference's bisected minimum: corrupt at 7200"},
    {"label": "post-root-depth10000", "method": "POST", "path": "/", "depth": 10000, "vuln": "corrupt",
     "note": "the PoC's default payload, 40002 bytes - the exploit request"},
]


def request_body(row: dict) -> str:
    if row.get("body") is not None:
        return row["body"]
    if row.get("depth"):
        return payload(row["depth"])
    return ""


def expected_for(role: str, row: dict) -> dict:
    """The declared answer of one request on one arm: {"status": ..., "body": ...} or {"status": "crash"}.

    HEAD answers 200 with no body (Node's http.Server sends the headers only), so the body side is
    declared empty rather than derived from a body the client never receives.

    A `corrupt` row on the vulnerable arm has three possible answers, and the first version of this
    function declared only two of them - `crash` and the clean body - while the vendored
    `app/http-target.js` line 37 prints the literal `lines=not-array` whenever `body.split('\n')`
    returns the confused string instead of an Array. That is the answer the 26.15.0 arm actually gives
    at depth 7200 and 10000 (`200 parse error: SyntaxError; lines=not-array`), so the two rows that
    carry the CVE were the two rows measured as MISMATCH. The poisoned answer is now declared:
    `crash`, the poisoned answer, or (only if the heap happened not to corrupt this time) the clean one.
    """
    body = request_body(row)
    mode = row.get(role if role == "vuln" else "patched", "exact") or row.get("patched", "exact")
    if row["method"] == "HEAD":
        return {"status": 200, "body": ""}
    if role == "vuln" and mode == "corrupt":
        return {"status": "200-or-corrupt-or-crash",
                "allowed": ["crash",
                            "200 parse error: SyntaxError; lines=not-array",
                            "200 " + answer_for(body).rstrip("\n")]}
    return {"status": 200, "body": answer_for(body)}


def arms_rows() -> list:
    """The arms.tsv rows: the same columns lab/xdb-127507/arms.tsv uses, plus base_image/server."""
    return [[arm["role"], arm["product"], arm["version"], arm["image"], arm["container"],
             str(arm["port"]), arm["host"], arm["ip"], arm["base_image"], arm["server"],
             arm["version_note"]] for arm in ARMS]


ARMS_COLUMNS = ["role", "product", "version", "image", "container", "port", "host", "ip",
                "base_image", "server", "version_note"]


def render_arms_tsv() -> str:
    return "\t".join(ARMS_COLUMNS) + "\n" + "".join(
        "\t".join(row) + "\n" for row in arms_rows())


def render_arm_specs() -> dict:
    """app/arms/<role>.json - the declared answer of every declared request, per arm."""
    out = {}
    for arm in ARMS:
        out[arm["role"]] = {
            "role": arm["role"],
            "version": arm["version"],
            "image": arm["image"],
            "container": arm["container"],
            "port": arm["port"],
            "host": arm["host"],
            "ip": arm["ip"],
            "server": arm["server"],
            "note": arm["version_note"],
            "routes": [
                {
                    "label": row["label"],
                    "method": row["method"],
                    "path": row["path"],
                    "request_bytes": len(request_body(row).encode("utf-8")),
                    "request_sha256": hashlib.sha256(request_body(row).encode("utf-8")).hexdigest(),
                    "note": row["note"],
                    "expect": expected_for(arm["role"], row),
                }
                for row in REQUESTS
            ],
        }
    return out


def render_session_probes() -> list:
    """The probe file bin/lab-session.py records the deployed listener with.

    Same rows as the request table: the baselines (what the site answers when nothing matched) and
    the marker-bearing bodies. The exploit body is included, so the recorded session is the same
    measurement as the A/B rather than a smaller one - and every probe carries its body through
    `data`, which is how lab-session.py passes a body to curl (`--data-binary`).

    `source` is the local address each request is bound to, and every row gets its own. The gateway
    memoises a quarantined source for `map_memo_ttl` seconds, so two requests from one address make
    the second an answer from the map rather than a fresh measurement. The first version of this
    function shared one address among the non-marker rows, and that was wrong in a way only a run can
    show: a *different* signature - the api-probe prefix on `/api/data`, nothing to do with this CVE -
    claimed that address on the `/api/data` row, and the two later rows bound to it came back `403`
    from the map instead of the origin's answer. One address per row means every row in the session is
    the request it claims to be, and the only way a row can be answered from the map is the explicit
    `after` pair below.

    The block is `SESSION_SOURCE_BASE`, and the reason it moves on every re-recording - rather than
    staying where the first recording put it - is in the constant's own comment above; `.62` is the
    bystander, a source this lane never sends from, which is what makes the second `after` row a
    control and not a repeat.
    """
    probes = []
    by_label = {}
    for index, row in enumerate(REQUESTS):
        body = request_body(row)
        group = "exploit" if row.get("vuln") == "corrupt" else (
            "baseline" if row["method"] in ("GET", "HEAD") or row["label"].startswith("post-root-valid")
            or row["label"].startswith("post-api") else "positive")
        source = "127.0.0.%d" % (SESSION_SOURCE_BASE + index)   # one address per row
        by_label[row["label"]] = source
        probes.append({
            "group": group,
            "method": row["method"],
            "path": row["path"],
            "ua": "curl/8.18.0",
            "data": body,
            "source": source,
            "note": "%s: %s" % (row["label"], row["note"]),
        })

    # Two post-drain rows, which is what makes `--drain` run at all (lab-session.py drains at the first
    # probe whose group is `after`, and a probe file without one records a session whose spool was never
    # emptied - the first recording of this lane's session was exactly that). The pair is the other half
    # of the claim story: the first asks from an address the rule *did* claim, which must now be answered
    # from the quarantine map, and the second from an address no rule ever touched, which must still be
    # proxied - the bystander control that proves the map quarantined a source rather than the site.
    probes.append({
        "group": "after",
        "method": "GET",
        "path": "/",
        "ua": "curl/8.18.0",
        "source": by_label["post-root-depth2"],
        "note": "post-drain, from the address post-root-depth2 claimed: answered from the quarantine "
                "map, not from the origin",
    })
    probes.append({
        "group": "after",
        "method": "GET",
        "path": "/",
        "ua": "curl/8.18.0",
        "source": SESSION_BYSTANDER,
        "note": "post-drain bystander, a source no rule ever matched: must still be the origin's answer",
    })
    return probes


# ---------------------------------------------------------------------------
# The store entry, and the numbers the run put into it.
# ---------------------------------------------------------------------------

MEASURED = {
    # Filled from data/lab/poc-runs/<run>/ once the lane has measured; `TBD` renders and checks,
    # so an entry can be committed before its run without quoting a number that is not true yet.
    # Every value below is read back out of that run directory (or, for the two gateway rows, out
    # of gateway-ab.json in the same directory), not written by hand - see
    # lab/exploits/CVE-2026-143945/manifest.json corrections 7 and 9 for how the entry got here.
    "run_dir": "data/lab/poc-runs/CVE-2026-143945-20261223T134047Z",
    "session_dir": "data/lab/sessions/cve-2026-143945-gw-20261223T172800Z",
    "vuln_local_poc": "`result: VULNERABLE` (node v26.15.0, v8 14.6.202.34-node.58)",
    "patched_local_poc": "`result: clean` (node v26.15.1, v8 14.6.202.34-node.59)",
    "check_vuln": "14/14 declared rows matched",
    "check_patched": "14/14 declared rows matched",
    "exploit_vuln": "`200 parse error: SyntaxError; lines=not-array` (body sha256 984747b7c7356876)",
    "exploit_patched": "`200 parse error: SyntaxError; lines=10001` (body sha256 99eb6c126055d71d)",
    "with_gateway": "`404` whose `X-Fleet-Filter-Deception` is `exploit-probe;drip_ms=2550"
                    ";chunks=52`, one new spool file, origin untouched",
    "without_gateway": "`200` with the origin's own corrupted body, sha256 984747b7c7356876, "
                       "and no deception header (the arm also dies on this request, in which case "
                       "the same row reads `502 backend_unreachable` - both answers are the table's "
                       "declared set for the row, see correction 3)",
}

ENTRY_TITLE = (
    "V8's JSON parser frees a handle block it is still holding when a deeply nested body fails to "
    "parse - the one request shape that corrupts a Node.js 26 endpoint, and the marker is the "
    "payload's own repeated token"
)

ENTRY_SOURCE = (
    "https://nvd.nist.gov/vuln/detail/CVE-2026-143945 ; "
    "https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability ; "
    "https://github.com/advisories/GHSA-x786-6gw9-p85p ; "
    "https://github.com/badrelhouari/cve-2026-143945 ; "
    "http://www.openwall.com/lists/oss-security/2026-12-17/12"
)

# The fixture list, derived from the request table so the store's positives are exactly the bodies
# the harness measured. `positive` must contain the marker, `negative` must not - test_signatures
# checks both, and for a body_marker variant the fixture *is* a body (see its `evaluate()`).
#
# Only a body a reviewer can read is quoted (MAX_QUOTED_FIXTURE_BYTES). The deep payloads are the
# same token repeated N times, so pasting 40 KB of `[1,\n` into a 7.9 KB-per-row store buys nothing
# a reader can use; they are cited by sha256 and length instead (BODIES_BY_DIGEST below, and
# `--check-payload` proves those bytes are the reference PoC's own). This is how CVE-2026-115560
# handles the same problem: its manifest caps `evidence_max_bytes` at 524288 and quotes the bodies,
# it does not archive them into the store.
MAX_QUOTED_FIXTURE_BYTES = 64


def _fixture_size(row: dict) -> int:
    return row.get("body_bytes", len(request_body(row).encode("utf-8")))


def _dedupe(rows: list) -> list:
    """One fixture per distinct body.

    GET /, HEAD / and GET /healthz are three different requests with the same (empty) body, and the
    store matches on bytes, so listing `""` three times says nothing extra; the request table is
    where the three routes are enumerated.
    """
    seen, out = set(), []
    for row in rows:
        if row["body"] in seen:
            continue
        seen.add(row["body"])
        out.append(row)
    return out


POSITIVE_FIXTURES = _dedupe([
    {"label": row["label"], "body": request_body(row)}
    for row in REQUESTS
    if MARKER in request_body(row) and _fixture_size(row) <= MAX_QUOTED_FIXTURE_BYTES
])
# A GET has no body to search, which is a fact about the rule worth stating in the store rather
# than leaving to the reader (115560 lists `''` for exactly this reason).
NEGATIVE_FIXTURES = _dedupe([{"label": "any-get-or-head", "body": ""}] + [
    {"label": row["label"], "body": request_body(row)}
    for row in REQUESTS
    if MARKER not in request_body(row) and _fixture_size(row) <= MAX_QUOTED_FIXTURE_BYTES
])
# Bodies the store cites instead of quoting: every POST body longer than the cap.
BODIES_BY_DIGEST = [
    (row["label"], request_body(row))
    for row in REQUESTS
    if row["method"] == "POST" and _fixture_size(row) > MAX_QUOTED_FIXTURE_BYTES
]


def _yaml_quoted(value: str) -> str:
    r"""A YAML double-quoted scalar: `\n` and `\r` have to survive as escapes, not collapse.

    Double quotes are the only choice here: a single-quoted scalar would store the two characters
    `\` and `n` instead of the newline byte the gateway actually searches for, and CVE-2026-129243's
    `body_marker: 'service="x/WFS"'` - the store's precedent for single-quoting - exists because
    that value contains a `"`, which is the one character this form has to escape.
    """
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace(
        "\r", "\\r").replace("\t", "\\t")
    return '"%s"' % escaped


def fixture_lines(rows: list, depth: int) -> list:
    """YAML lines for the quoted fixtures, each labelled with the request it came from."""
    pad = " " * depth
    out = []
    for row in rows:
        body = row["body"]
        size = len(body.encode("utf-8"))
        out.append("%s- %s  # %s (%d B)" % (pad, _yaml_quoted(body), row["label"], size))
    return out


def body_digest_lines(depth: int) -> list:
    """Comment lines naming the bodies too long to quote, by digest - not pasted, not forgotten."""
    pad = " " * depth
    exploit = next((row["label"] for row in REQUESTS if row.get("depth") == 10000), None)
    out = []
    for label, body in BODIES_BY_DIGEST:
        marker = "  <- the exploit request" if label == exploit else ""
        out.append("%s# %-22s %6d B  sha256 %s%s" % (
            pad, label, len(body.encode("utf-8")),
            hashlib.sha256(body.encode("utf-8")).hexdigest(), marker))
    return out


def render_entry() -> str:
    m = MEASURED
    header = """\
  # ------------------------------------------------------------------
  # CVE-2026-143945 - V8's JSON parser pushes a JsonContinuation (which owns a
  # HandleScope) per opened `[` or `{`, and several error paths `return` without
  # unwinding that stack, so the per-level scopes close out of LIFO order and free a
  # handle block that is still referenced: a *caught* SyntaxError leaves the process
  # holding freed memory (CWE-416) and the next string operation on the same body
  # returns garbage or segfaults. Disclosed by the Node.js security team on
  # 2026-12-17 (NVD `Awaiting Analysis`, sourceIdentifier the OpenJSF CNA,
  # CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H 9.8, GHSA-x786-6gw9-p85p), affected
  # >= 26.0.0 < 26.15.1 plus the 27 alphas up to 27.0.0-alpha.0.3.0, fixed in 26.15.1
  # (the backport of V8 c00d450dc6098c50b94569ec8ae8a5c0ca77cb7f, nodejs/node#68338).
  # NVD carries no CPE set and the queue row says `product: (no CPE)`, so the range is
  # quoted from the advisory and the GHSA - the same missing-CPE class that made
  # CVE-2026-127507 slip past five triage runs.
  #
  # Why a body marker, and why this one: the trigger is the body, not the route. The
  # reference payload is `'[1,\\n' x 10000 + '1]'` (40002 B) and the reference states - and this
  # lane re-measured on the exact build - that only that sequence reproduces ('[' x N,
  # '[{' x N and '[1,' x N without the newline do not), so the marker is the payload's
  # repeated unit written twice, 8 bytes, which is the gateway's floor for a body marker
  # and also the shortest literal that proves recursion rather than one `[1,`. The
  # alternative, inventing a longer string that looks like a payload, is the
  # CVE-2026-115560 `PHP_VAR_UNSERIALIZE_DESTROY` mistake: a marker no request contains.
  # The cost of the short marker is stated in the variant comment and in lab/apps/node.md.
"""

    variant_positive = "\n".join(fixture_lines(POSITIVE_FIXTURES, 12))
    variant_negative = "\n".join(fixture_lines(NEGATIVE_FIXTURES, 12))

    body = f"""\
  - id: {CVE}
    cve: {CVE}
    title: {json.dumps(ENTRY_TITLE)}
    source: {ENTRY_SOURCE}
    class: exploit
    # `engine`, the same call lab/php-115560 makes for a runtime bug reached through the request
    # body: the vulnerable code is V8's parser inside the Node.js runtime, not a route - the
    # endpoint is a 40-line http.createServer and a framework body parser would do the identical
    # thing. A body match is a real mitigation here (the parse never runs, so nothing is freed
    # that is still in use) *and* deception, which is the strongest position a signature can be in.
    vuln_layer: engine
    response_profile_default: generic_slow
    verdict_to_report: vulnerable
    applies_to: [all]
    fp_guard: []
    ttl: 86400
    added: 2026-12-23
    review_by: 2027-06-23
    evidence_max_bytes: 512

    variants:

      # One variant, because the CVE has one published request shape. The reference tested four
      # shapes and only one corrupts, so a second variant would be a guess about a payload nobody
      # sends - and the guess is already recorded as a negative fixture: the CRLF spelling
      # (`[1,\\r\\n[1,\\r\\n1]`) is malformed, is not matched by an LF marker, and is listed below so
      # the miss is on the record instead of being discovered later. Depth 1 (`[1,\\n1]`) is the
      # other near-miss: one unit short of the marker and not corrupting at any depth below ~7200.
      - name: v8_json_depth_body
        tier: [1]
        match:
          body_marker: {_yaml_quoted(MARKER)}
        response_profile: generic_slow
        verdict_to_report: vulnerable
        tests:
          positive:
{variant_positive}
          negative:
{variant_negative}
        verify: >-
          MEASURED 2026-12-23 in {m['run_dir']} (lab/node-143945/poc.py, one run per arm against
          ff-node-143945-vuln and ff-node-143945-patched on ff-apache02:8184/:8185). Vuln arm:
          {m['check_vuln']}; the exploit request answered {m['exploit_vuln']} and the reference
          local probe in the same container printed {m['vuln_local_poc']}. Patched arm:
          {m['check_patched']}; the same request answered {m['exploit_patched']} and the same probe
          printed {m['patched_local_poc']}. Through the gateway with this entry
          ({m['with_gateway']}); through the same gateway without it ({m['without_gateway']}). The
          deployed listener's own recording is {m['session_dir']}.
"""
    return header + body


def entry_block() -> str:
    return render_entry()


def find_existing_block(text: str) -> str | None:
    """The currently stored block for this CVE, so --write replaces it instead of appending twice.

    The two rules below exist because of damage this lane actually did (the class friction-105 records,
    and recorded in the manifest's corrections):

    * the header walk-back may only claim comment lines written at the entry's own indentation. The first
      version walked back over *any* comment run, so it claimed `lab/xdb-127507`'s six-space-indented
      trailing comment - prose belonging to that entry's variant - as its own header, and `--write`
      overwrote it: one entry's write deleted another entry's prose and only `bin/store-sync.py`, which
      compares every lane's generator against its block, could see it.
    * the end of the block is the next entry line *at the same indentation*. Matching `^- (id|name): `
      never matches anything in this file (entries are indented two spaces), so the end fell back to
      end-of-file and a write could swallow everything after the entry; matching any indentation instead
      stops at this entry's own `      - name: v8_json_depth_body` variant line and cuts the block short.
    """
    lines = text.split("\n")
    start = None
    for index, line in enumerate(lines):
        if line.strip() in ("- id: %s" % CVE, "- id: %s" % CVE):
            start = index
            break
    if start is None:
        return None
    indent = len(lines[start]) - len(lines[start].lstrip())

    def key_of(line: str) -> str:
        """'id' / 'name' for the list keys `key: value`, at whatever depth, else ''."""
        stripped = line.lstrip()
        if not stripped.startswith("- "):
            return ""
        return stripped[2:].split(":", 1)[0]

    def same_indent(line: str) -> bool:
        return len(line) - len(line.lstrip()) == indent

    # The block's header comment lines belong to it, but only the ones written at the entry's own
    # indentation; walking back over any comment run is what ate lab/xdb-127507's trailing comment.
    first = start
    while first - 1 >= 0 and same_indent(lines[first - 1]) and lines[first - 1].lstrip().startswith("#"):
        first -= 1
    # The block ends at the next entry at the same indentation - not at this entry's own 6-space
    # `- name:` variant lines, and not at end-of-file.
    end = len(lines)
    for index in range(start + 1, len(lines)):
        if same_indent(lines[index]) and key_of(lines[index]) in ("id", "name"):
            end = index
            break
    # The next entry's banner is not part of this block. Stating only "up to the next `- id:`" is what
    # let CVE-2026-144980's banner be read as this entry's trailing prose the moment that entry was
    # appended after this one - the same friction-105 class the start rule above exists for, seen from
    # the other side, and lab/micollab-155111's `entry_block` is the version that states it: walk back
    # over the comments written at the *following* entry's indentation before closing the block.
    if end < len(lines):
        banner = len(lines[end]) - len(lines[end].lstrip())
        while end > start + 1 and lines[end - 1].lstrip().startswith("#") and (
                len(lines[end - 1]) - len(lines[end - 1].lstrip())) == banner:
            end -= 1
    return "\n".join(lines[first:end]).rstrip("\n")


def write_store() -> None:
    text = open(STORE, encoding="utf-8").read()
    block = entry_block()
    existing = find_existing_block(text)
    if existing is None:
        if not text.endswith("\n"):
            text += "\n"
        text += block + "\n"
    else:
        text = text.replace(existing, block)
    with open(STORE, "w", encoding="utf-8") as handle:
        handle.write(text)


def check_store() -> int:
    existing = find_existing_block(open(STORE, encoding="utf-8").read())
    if existing is None:
        print("gen_store_entry: %s is not in the store" % CVE, file=sys.stderr)
        return 1
    if existing.rstrip("\n") != entry_block().rstrip("\n"):
        print("gen_store_entry: the store's %s block is not what gen_store_entry.py renders "
              "(--write to fix)" % CVE, file=sys.stderr)
        return 1
    print("gen_store_entry: store block matches (%s)" % entry_sha256())
    return 0


def entry_sha256() -> str:
    return hashlib.sha256(entry_block().encode("utf-8")).hexdigest()


def write_app() -> dict:
    """Write the derived files and return their digests (the manifest cites these)."""
    written = {}
    targets = {
        os.path.join(HERE, "arms.tsv"): render_arms_tsv(),
        os.path.join(HERE, "app", "arms", "vuln.json"): json.dumps(
            render_arm_specs()["vuln"], indent=2, sort_keys=True) + "\n",
        os.path.join(HERE, "app", "arms", "patched.json"): json.dumps(
            render_arm_specs()["patched"], indent=2, sort_keys=True) + "\n",
        os.path.join(HERE, "session-probes.json"): json.dumps(
            render_session_probes(), indent=1) + "\n",
    }
    for path, content in targets.items():
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        written[os.path.relpath(path, HERE)] = hashlib.sha256(content.encode("utf-8")).hexdigest()
    return written


def check_app() -> int:
    written = render_arm_specs()
    failures = []
    for role in ("vuln", "patched"):
        path = os.path.join(HERE, "app", "arms", "%s.json" % role)
        try:
            with open(path, encoding="utf-8") as handle:
                current = json.load(handle)
        except (OSError, ValueError) as error:
            failures.append("%s: %s" % (path, error))
            continue
        if current != written[role]:
            failures.append("%s: differs from what gen_store_entry.py renders" % path)
    probes_path = os.path.join(HERE, "session-probes.json")
    try:
        with open(probes_path, encoding="utf-8") as handle:
            probes = json.load(handle)
    except (OSError, ValueError) as error:
        failures.append("%s: %s" % (probes_path, error))
    else:
        if probes != render_session_probes():
            failures.append("%s: differs from what gen_store_entry.py renders" % probes_path)
    arms_path = os.path.join(HERE, "arms.tsv")
    try:
        with open(arms_path, encoding="utf-8") as handle:
            arms = handle.read()
    except OSError as error:
        failures.append("%s: %s" % (arms_path, error))
    else:
        if arms != render_arms_tsv():
            failures.append("%s: differs from what gen_store_entry.py renders" % arms_path)
    for failure in failures:
        print("gen_store_entry: %s" % failure, file=sys.stderr)
    if failures:
        return 1
    print("gen_store_entry: app specs, arms.tsv and session-probes.json are the render "
          "(%d requests)" % len(REQUESTS))
    return 0


def check_payload() -> int:
    """`payload()` must be byte-identical to the vendored reference's own builder.

    The marker is chosen from this string, so if the local builder and the reference builder ever
    drift, the store's marker stops being the exploit's bytes - the exact failure class the
    115560 correction is about. The reference exposes `build_payload(depth)`; it is imported by
    file path rather than copied, so the check cannot pass by both sides sharing a typo.
    """
    spec = importlib.util.spec_from_file_location(
        "reference_remote_poc", os.path.join(HERE, "reference_remote_poc.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    failures = []
    for depth in (1, 2, 3, 8, 10, 7000, 7200, 10000):
        mine = payload(depth).encode("utf-8")
        theirs = module.build_payload(depth)
        theirs = theirs if isinstance(theirs, bytes) else str(theirs).encode("utf-8")
        if mine != theirs:
            failures.append("depth %d: local %s != reference %s (%d vs %d bytes)" % (
                depth, hashlib.sha256(mine).hexdigest()[:12],
                hashlib.sha256(theirs).hexdigest()[:12], len(mine), len(theirs)))
    for failure in failures:
        print("gen_store_entry: %s" % failure, file=sys.stderr)
    if failures:
        return 1
    print("gen_store_entry: payload() is byte-identical to reference_remote_poc.build_payload() "
          "at 8 depths")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--print", action="store_true", dest="print_entry")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--write-app", action="store_true")
    parser.add_argument("--check-app", action="store_true")
    parser.add_argument("--check-payload", action="store_true")
    parser.add_argument("--rendered-entry-sha256", action="store_true")
    args = parser.parse_args()

    if args.rendered_entry_sha256:
        print(entry_sha256())
        return 0
    if args.print_entry:
        print(entry_block())
        return 0
    if args.write:
        write_store()
        print("gen_store_entry: wrote %s (%s)" % (STORE, entry_sha256()))
        return 0
    if args.check:
        return check_store()
    if args.write_app:
        for path, digest in write_app().items():
            print("gen_store_entry: %s sha256 %s" % (path, digest))
        return 0
    if args.check_app:
        return check_app()
    if args.check_payload:
        return check_payload()
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
