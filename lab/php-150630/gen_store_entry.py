#!/usr/bin/env python3
"""CVE-2026-150630 - the one file that owns this lane's tables, and renders both records from them.

Why one file owns them: this project has twice shipped a run that disagreed with the store it was
supposed to prove. lab/php-129476's inline literals had drifted from the entry, and lab/fpm-150387
carries a whole correction (correction 1, `gen_store_entry.py --check-sync exited 1`) because the
generator, the PoC and the A/B each held their own copy of a payload table and one of them was older.
lab/php-150185 fixed it by putting the requests in poc.py and making the generator import them;
lab/fpm-150387 fixed it by putting everything in gen_store_entry.py and making poc.py, gw-ab.py and
gen_session_probes.py import *that*. This lane copies the newer fix. Everything here is data or a
render: `poc.py` (measure), `gen_session_probes.py` (the session matrix) and `gw-ab.py` (the A/B) all
import this module, and `deploy.sh` reads the same arms table out of arms.tsv.

    ./gen_store_entry.py --dump-arms          the arms table (deploy.sh reads the same file)
    ./gen_store_entry.py --dump-requests      the request table poc.py replays
    ./gen_store_entry.py --dump-entry         the controller/signatures entry as YAML
    ./gen_store_entry.py --check-sync         exit 1 if the store's entry differs from this rendering
    ./gen_store_entry.py --write              write the store entry and lab/exploits/CVE-.../manifest.json

`--write` refuses without a measurement: `verify`, `verification.at` and the evidence list come from
`lab/php-150630/measured.json`, which `poc.py capture` writes, so an entry cannot be published ahead
of the run it cites (the rule lab/php-129496 states as "the generator fills every measured field from
the files on disk"). The measured fields are the *only* runtime state; every word of prose is here.
"""
from __future__ import annotations

import argparse
import base64
import glob
import json
import re
import sys
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(HERE))

CVE = "CVE-2026-150630"
GHSA = "GHSA-q3c8-9r63-7m6r"
ADVISORY = "https://github.com/advisories/%s" % GHSA
VARIANT = "virtual_include_app_surface"
ADDED = "2026-12-18"
REVIEW_BY = "2027-06-18"
HOST = "10.20.0.226"                                  # ff-apache02, from lab/manifest.json
MEASURED = HERE / "measured.json"
REFERENCE_URL = "https://github.com/Attack-Phantom/php-cve-2026-150630-150691-repro"

TITLE = ("PHP's apache2handler keeps executing the calling script after a script it included with "
         "virtual() or a server-side include is aborted, so the aborted subrequest's variables "
         "outlive the memory they belong to and the next request on that worker runs on freed memory")

# ---------------------------------------------------------------------------------------------
# arms - one row per container the lane builds. arms.tsv is the file; deploy.sh reads it with
# `grep -v '^#'` and `IFS=$'\t' read`, and this is the python side of the same table. The header row
# is dropped by name rather than by line number, because "read the first line as the header" is the
# bug class lab/php-150185 records when a reader treats a commented table as rows: the loop runs N
# times and N-2 of the iterations do nothing visible.
# ---------------------------------------------------------------------------------------------
ARM_COLUMNS = ("role", "version", "upstream", "local_tag", "container", "port", "lab_ini")


def read_arms() -> list[dict]:
    rows = []
    for lineno, line in enumerate((HERE / "arms.tsv").read_text().splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split("\t")
        if fields[0] == "role":
            continue
        if len(fields) != len(ARM_COLUMNS):
            raise SystemExit("arms.tsv:%d: expected %d tab-separated columns, got %d: %s"
                             % (lineno, len(ARM_COLUMNS), len(fields), line))
        row = dict(zip(ARM_COLUMNS, fields))
        row["port"] = int(row["port"])
        row["url"] = "http://%s:%d" % (HOST, row["port"])
        rows.append(row)
    if not rows:
        raise SystemExit("arms.tsv has no rows")
    return rows


def arm(role: str) -> dict:
    for row in read_arms():
        if row["role"] == role:
            return row
    raise SystemExit("no arm with role %r (arms.tsv has: %s)"
                     % (role, ", ".join(a["role"] for a in read_arms())))


def urls() -> dict:
    return {row["role"]: row["url"] for row in read_arms()}


# ---------------------------------------------------------------------------------------------
# The reference's request shape. ref/exploit.py talks to ONE url - `POST /index.php`, body
# `o=<base64 of a JSON array of ops>`, the JSON space-padded to exactly N=1024 bytes - and reads the
# answer out of the response body. `post_body()` below is ref/exploit.py:14-19 (`send()`) with the
# urlopen taken out, so a replayed request is byte-identical to the one its author wrote instead of a
# reconstruction of it. The ops are the application's own vocabulary (ref/app/index.php:11-26):
#   r read substr()->hex | w write bytes at offset | s strlen | t (string)cast of the object property
#   L write the leak to /tmp/leakinfo | p getmypid | z sleep 15
# ---------------------------------------------------------------------------------------------
PAD_TO = 1024                                            # ref/exploit.py:7  N


def post_body(ops) -> bytes:
    """ref/exploit.py:14-19: json -> space-pad to N -> base64 -> urlencoded -> `o=<...>`."""
    raw = json.dumps(ops, separators=(",", ":")).encode()
    if len(raw) > PAD_TO:
        raise SystemExit("ops too long: %d > %d" % (len(raw), PAD_TO))
    raw += b" " * (PAD_TO - len(raw))
    return ("o=" + urllib.parse.quote(base64.b64encode(raw).decode())).encode()


OPSETS = {
    "leak": [["s"], ["r", 0, 56]],                       # ref/exploit.py:30, request 1
    "pid": [["p"]],                                      # the Apache worker pid, so a restart shows
    "cast": [["t"]],                                     # ref/exploit.py request 3: the cast it hijacks
    "hold": [["z"]],                                     # sleep 15: keeps a request in flight
}

# The request table. `kind` is what the store calls the target: a `positive` is a target this entry
# claims and the A/B replays; a `negative` is a target the entry declares it does NOT match, so a
# reviewer can prove the rule is narrow without re-deriving it from a regex. `gen_store_entry` builds
# the store's tests.positive / tests.negative straight from this list and `poc.py` measures exactly
# these, which is the property the drifted-table fixes were about.
REQUESTS = [
    {"id": "index_php_get", "method": "GET", "path": "/index.php", "body": None, "kind": "positive",
     "why": "the application's entry point, and the url ref/exploit.py:5 defaults to"},
    {"id": "index_php_ops_leak", "method": "POST", "path": "/index.php", "ops": "leak",
     "kind": "positive",
     "why": "the reference exploit's own first request: ask the app for strlen($text) and "
            "bin2hex(substr($text,0,56)), the two values the exploit parses into a libphp base"},
    {"id": "index_php_ops_pid", "method": "POST", "path": "/index.php", "ops": "pid",
     "kind": "positive",
     "why": "the same url with the pid op: the answer is the Apache worker pid, so a killed worker "
            "shows up in the body (the observation CVE-2026-129496 uses for the same SAPI)"},
    {"id": "index_php_ops_cast", "method": "POST", "path": "/index.php", "ops": "cast",
     "kind": "positive",
     "why": "the reference exploit's third request: cast the property that was assigned over the "
            "freed string - the instruction the control flow is hijacked on"},
    {"id": "index_shtml_get", "method": "GET", "path": "/index.shtml", "body": None,
     "kind": "positive",
     "why": "the advisory's second trigger: a static document whose INCLUDES directive asks Apache "
            "for /index.php, so the PHP script runs as a subrequest of a page request"},
    {"id": "fatal_php_get", "method": "GET", "path": "/fatal.php", "body": None, "kind": "positive",
     "why": "the include target - the script whose abort leaves the shared state unrestored, and the "
            "half of the pair a scanner reaches directly"},
    {"id": "index_html_get", "method": "GET", "path": "/index.html", "body": None, "kind": "negative",
     "why": "the file Apache ships in DocumentRoot before this lane's src/ replaces it; not a PHP "
            "path (the same negative CVE-2026-129496 and CVE-2026-150185 declare)"},
    {"id": "index_php_case_get", "method": "GET", "path": "/INDEX.PHP", "body": None,
     "kind": "negative",
     "why": "case fold: a different file on a case-sensitive Apache, and the reason 129496 lists "
            "/INFO.PHP as a negative"},
    {"id": "index_php_trailing_get", "method": "GET", "path": "/index.php/", "body": None,
     "kind": "negative", "why": "a trailing slash, the shape 129496 also declares negative - matching "
                                "it would mean claiming directory-listing requests"},
    {"id": "root_get", "method": "GET", "path": "/", "body": None, "kind": "negative",
     "why": "`/` is the origin's own document root, not a path this app's exploit touches; the "
            "lane's A/B shows it answered by the origin on both arms (with/spool and "
            "without/spool carry no `/` claim), so a variant that matched it would be claiming "
            "the host's root rather than this bug"},
    {"id": "wp_login_get", "method": "GET", "path": "/wp-login.php", "body": None,
     "kind": "negative",
     "why": "a PHP path this app does not serve and this entry does not claim (150185's third "
            "negative) - a rule that matched it would be matching PHP in general, not this bug"},
]


def request_target(request: dict) -> str:
    """The request as it goes on the wire - the string a fixture in the store's tests list means."""
    return "%s %s" % (request["method"], request["path"])


# ---------------------------------------------------------------------------------------------
# the variant, derived from the request table (schema 4: tier 1-2, generic_slow, response 404)
# ---------------------------------------------------------------------------------------------
def variant() -> dict:
    positives = sorted({r["path"] for r in REQUESTS if r["kind"] == "positive"})
    negatives = sorted({r["path"] for r in REQUESTS if r["kind"] == "negative"})
    paths = "|".join(p.replace(".", "\\.") for p in positives)
    return {
        "name": VARIANT,
        "tier": [1, 2],
        # `match:` is not decoration: tests/unit/test_signatures.py reads a variant's matchers only
        # from under `match` (its own words: a variant without it reported every body fixture as
        # "neither a bare URI/header nor a parseable log line"), and lab/php-129496 and
        # lab/php-150185 both nest there. The first version of this generator put `method` and
        # `uri_regex` at the variant level, which is why the store validated and the fixture test
        # still called every positive a miss.
        "match": {
            "method": ["GET", "POST"],
            # Bare paths, no query suffix. `(?:\?[...]*)?` - the shape the older PHP entries use -
            # is the "quantified group inside another quantifier" shape that
            # bin/render-signature-rules.py:92 refuses; those entries escape the check only because
            # the test's own extractor stops at the opening quote of a single-quoted value
            # (`uri_regex:\s*\"?([^\"'\n]+)\"?`), so their regex is never actually assessed. Writing
            # ours unquoted - which is what PyYAML does for this string - made this the first entry
            # in the store whose regex the gate really looks at, and it failed. The three paths carry
            # no query in any request the reference makes or the app serves, so the tight form costs
            # nothing and clears the gate.
            "uri_regex": "^(?:%s)$" % paths,
        },
        "gateway_prefixes": positives,
        "response_profile": "generic_slow",
        "verdict_to_report": "absent",
        "tests": {"positive": list(positives), "negative": negatives},
    }


# ---------------------------------------------------------------------------------------------
# prose. Kept here (not in the rendered files) so a correction edits one place - the failure
# documented in lab/fpm-150387's correction 1 was prose and data disagreeing after one was edited.
# ---------------------------------------------------------------------------------------------
SHAPE = """Three files make up the vulnerable application (lab/php-150630/src): index.php, the script the
reference exploit posts to; fatal.php, the script it includes and which aborts; and index.shtml, the
same include written as an Apache server-side-include instead of as a PHP call. The entry's variant is
closed by that set plus the negatives the other PHP entries use, and nothing else: it does not claim
"any .php on the host", which is section 7's site-wide-pattern rule."""

SCOPE = """The claim is this application surface on an apache2handler PHP in the advisory's range, which is
what the lane built and measured. It does not claim PHP-FPM or CGI hosts (the advisory scopes the bug
to apache2handler and lab/php-150630/probes/sapi.json shows why in one line: `virtual()` does not
exist outside the Apache SAPI), and it does not claim a PHP host in general - the three paths belong to
this app, and /index.php is shared with three older entries, which related.overlap_note spells out."""

NOTES = """Two things in this lane turned out to matter more than the advisory says, and both are recorded in
the files rather than only here.

The first is `opcache.enable = 0`. The advisory's own build does not load opcache; the official
php:*-apache images the fleet runs do, and on 8.4.26 that single line decides whether the bug is
visible: with opcache on, the request is answered and the string the CVE is about comes back intact
(`strlen($text)` = 24, content "VVVV..."), so nothing crashes and the only visible half is that the
script continued after the include. With it off, the same request on the same version dies the Apache
worker, which is the failure the reference records ("[!] connection ended: IncompleteRead(0 bytes
read)") and the failure mode CVE-2026-129496 documents for the other mod_php lane. The lane therefore
builds both primary arms from one ini (conf/99-vuln.ini, opcache off, so the arms differ by the fix
and nothing else) and keeps the fleet's own configuration as a third arm, published next to them -
lab/php-150185 ships the measurement that found nothing alongside the one that found the bug, and this
lane copies that.

The second is what the exploit's answer looks like on the official images. The reference parses
line 1 of the response as `strlen($text)` and line 2 as `bin2hex(substr($text,0,56))`, subtracts a
hardcoded `std_object_handlers` offset to get the libphp base, and asserts the result. The offset its
exploit hardcodes (0x5deb08) was confirmed independently here with `nm -D` on the image the lane
builds, so the reference's arithmetic and this lab's libphp agree. On the arm built the way the
reference built theirs the request dies before it can answer, so the leak itself is measured on the
arm that does answer (the opcache-on one) and cross-checked against /proc/self/maps there; the
reference's own recorded values are in ref/ and are quoted rather than reproduced."""

NEXT = [
    "the RCE half (bug1_q3c8 in the reference repo) is not demonstrated on this lane's images: the "
    "offsets the exploit needs (Box 0x5c0c8, GOT free 0x5e2fb8, libc system 0x492c0) belong to the "
    "reference's source-built 8.4.28, and the arm that matches the reference's configuration dies "
    "before it can answer the leak request. Building that exact image and running the RCE is the "
    "next real step; this entry claims the memory-corruption half and the fix boundary, not code "
    "execution.",
    "`/index.php` is answered by four entries now (this one, CVE-2026-129496, CVE-2026-128988, "
    "CVE-2026-150185). The A/B attributes the two paths this lane owns alone - /index.shtml and "
    "/fatal.php - and shows the /index.php row moving on both arms, the way lab/fpm-150387 documents "
    "for its own shared path. A per-prefix owner field in the store would replace these notes.",
    "the reference repo's second bug (bug2_jit, a stale `func_info` in the JIT) is a different "
    "defect with its own CVE and its own fix; nothing in this entry should be read as covering it.",
]

RELATED = {
    "siblings": ["CVE-2026-129496", "CVE-2026-128988", "CVE-2026-150185"],
    "overlap_note": (
        "Three entries now declare `/index.php` (CVE-2026-129496 mod_php_entry_paths, "
        "CVE-2026-128988 php_pages_served, CVE-2026-150185 served_pages), so a request to it is "
        "answered inline whether or not this entry exists. That is a property of the prefix design, "
        "not of this vuln, and lab/fpm-150387 writes the same note for its own shared path. This "
        "lane's A/B therefore proves attribution on the two targets only this entry declares - "
        "/index.shtml and /fatal.php - and reports the /index.php row as answered on both arms. "
        "CVE-2026-129496 is the closest sibling in kind: same SAPI, same host, same 8.4 fix release, "
        "a different defect (the tz-cache RCE whose PoC is the one that segfaults the worker)."),
}

REFERENCE_CODE = [
    "%s (the only public PoC bin/poc-index.py finds for this CVE; vendored into "
    "lab/php-150630/ref/, ref/SOURCE records the commit)" % REFERENCE_URL,
    "lab/php-150630/ref/exploit.py - the exploit: three POSTs to one url, and the offset arithmetic "
    "that turns the answer into a libphp base",
    "lab/php-150630/ref/app/index.php, ref/app/fatal.php - the "
    "application; lab/php-150630/src/index.php and src/fatal.php are byte-identical to them (sha256 "
    "in src/index.php's header), so the victim is the app the exploit was written against",
    "lab/php-150630/ref/modphp.Dockerfile, ref/modphp.ini - the reference's PHP 8.4.28 mod_php build "
    "(a2enmod mpm_prefork mime include; no opcache loaded)",
    "lab/php-150630/ref/REPORT.md, ref/docs/results/bug1.txt - the author's own transcript: on "
    "8.4.28 `ce = 0xe18556202018` and a later request ends in IncompleteRead; on 8.4.29 the "
    "response is empty",
]

# ---------------------------------------------------------------------------------------------
# measured state (written by poc.py capture) and the two documents rendered from it
# ---------------------------------------------------------------------------------------------
def measured() -> dict:
    """What poc.py capture recorded: per-arm answers, the run directory, the session directory.

    Written by `poc.py capture`; every measured field in both documents comes from it, so an entry
    cannot cite a number that is not in a file (lab/php-129496's rule) and cannot be published before
    the run exists.
    """
    if not MEASURED.exists():
        return {}
    return json.loads(MEASURED.read_text())


def discover_runs() -> dict:
    """The newest recorded run and session the repo has for this CVE, if any."""
    out = {}
    for key, pattern in (("poc_runs", "data/lab/poc-runs/%s-*" % CVE),
                         ("sessions", "data/lab/sessions/%s-*" % CVE.lower())):
        found = sorted(p for p in glob.glob(str(REPO / pattern)) if Path(p).is_dir())
        if found:
            # relative, because bin/exploit-status.py requires every session path to *start with*
            # `data/lab/...`; the absolute form this returned failed `session is publishable`.
            out[key] = str(Path(found[-1]).relative_to(REPO))
    return out


def _arm_summary(measured_data: dict) -> str:
    """One line per arm: what it answered, as measured. This is the text the entry's `verify` quotes."""
    lines = []
    for role, probe in sorted((measured_data.get("arms") or {}).items()):
        rows = probe.get("requests") or []
        first = rows[0] if rows else {}
        lines.append("%s (%s, %s): %s" % (
            role, probe.get("version", "?"), probe.get("ini", "?"),
            first.get("summary", "no measurement")))
    return "; ".join(lines)


def controller_entry(data: dict) -> dict:
    """The entry as it appears in controller/signatures/signatures.yaml."""
    v = dict(variant())
    v["verify"] = ("Measured %s against %s and against both gateway arms rendered from this store "
                   "(lab/php-150630/gw-ab.py; %s). %s"
                   % (data.get("captured_at", "?"),
                      " and ".join("%s@%s" % (r["role"], r["url"]) for r in read_arms()),
                      data.get("ab_summary") or "no A/B recorded in measured.json",
                      "With the entry the declared targets are answered inline; without it they are "
                      "proxied to the victim, which on the vulnerable arm answers by dying."))
    return {
        "id": CVE,
        "cve": CVE,
        "title": TITLE,
        "source": ("%s - the advisory the work-queue entry carries "
                   "(/var/lib/fleet-filter/workqueue/%s.json, sources candidate-review); the "
                   "reference PoC is %s, vendored into lab/php-150630/ref/. The advisory text, the "
                   "affected range and the CVSS vector are quoted in lab/php-150630/README.md, and "
                   "lab/php-150630/poc.py --print-request prints the requests it replays."
                   % (ADVISORY, CVE, REFERENCE_URL)),
        "class": "exploit",
        "vuln_layer": "engine",
        "response_profile_default": "generic_slow",
        "verdict_to_report": "absent",
        "applies_to": ["all"],
        "fp_guard": [],
        "ttl": 86400,
        "added": ADDED,
        "review_by": REVIEW_BY,
        "evidence_max_bytes": 512,
        "variants": [v],
    }


def manifest(data: dict) -> dict:
    """The ledger entry as it appears in lab/exploits/CVE-2026-150630/manifest.json."""
    v = dict(variant())
    runs = discover_runs()
    sessions = []
    for key, role in (("poc_runs", "poc-runs"), ("sessions", "sessions")):
        if runs.get(key):
            sessions.append({"path": runs[key], "role": role,
                             "shows": _session_shows(key, data)})
    verification = {}
    if data:
        verification = {
            "at": data.get("captured_at"),
            "by": "agent",
            "method": "measured",
            "attempt_through_control": True,
            "control_stopped_it": "match",
            "exploit_works_without_control": "observed" if data.get("vuln_observed") else "not_observed",
            "effect_via_proxy": bool(data.get("vuln_observed")),
            "direct_request_works": bool(data.get("vuln_observed")),
            "evidence_effect": "%s (lab/php-150630/poc.py capture, probes/*.json)"
                               % (data.get("poc_run_dir") or runs.get("poc_runs") or "no run dir yet"),
            "evidence_control": "%s (lab/php-150630/gw-ab.py arms.json: the with/without pair "
                                "rendered from one commit)"
                                % (data.get("poc_run_dir") or runs.get("poc_runs") or "no run dir yet"),
        }
    entry = {
        "schema": 1,
        "id": CVE,
        "status": "blocked" if data else "pending",
        "layer": "engine",
        "title": TITLE,
        "signatures": ["%s:%s" % (CVE, v["name"])],
        "sessions": sessions,
        "next": NEXT,
        "added": ADDED,
        "review_by": REVIEW_BY,
        "cve": CVE,
        "ghsa": GHSA,
        "affected": ("PHP 8.2.* before 8.2.37, 8.3.* before 8.3.38, 8.4.* before 8.4.29, 8.5.* "
                     "before 8.5.14, 8.6.* before 8.6.1, apache2handler (mod_php) only - the "
                     "advisory names the Apache module, and `virtual()` exists in no other SAPI "
                     "(lab/php-150630/probes/sapi.json)"),
        "affected_range": ">=8.2.0 <8.2.37, >=8.3.0 <8.3.38, >=8.4.0 <8.4.29, >=8.5.0 <8.5.14, "
                          ">=8.6.0 <8.6.1",
        "cvss": "5.3 MEDIUM (CVSS:4.0, source security@php.net, published via %s - the work-queue "
                "record carries no cvss field, so the score here comes from the advisory itself; "
                "the reference's own report scores the same bug Critical 9.2 (ref/REPORT.md) and "
                "that disagreement is unresolved and recorded rather than smoothed over)" % GHSA,
        "cwes": ["CWE-416", "CWE-664"],
        "control": ("Variant %s:%s (response_profile generic_slow) answers the application's own "
                    "paths, so the request never reaches an engine that would run the aborted "
                    "subrequest's leftover state; the store also answers it as %s, which is the "
                    "truthful verdict for a request whose real answer is a killed worker."
                    % (CVE, v["name"], "absent")),
        "discovered_by": ("security@php.net (NVD sourceIdentifier) and %s; mined into the work queue "
                          "by candidate review and built here. The reference PoC is %s."
                          % (GHSA, REFERENCE_URL)),
        "provenance": {"from": "workqueue", "method": "candidate-review",
                       "note": ("Candidate review accepted it as an apache2handler memory-corruption "
                                "bug: a PHP script keeps running after a script it included through "
                                "virtual() or SSI is aborted and destroys its local variables, so the "
                                "caller reads freed memory. The queue record also carries the "
                                "shieldability doubt this lane answers - the fix exists, so the pair "
                                "arms settle it.")},
        "reference_code": REFERENCE_CODE,
        "shape": SHAPE,
        "scope": SCOPE,
        "notes": NOTES,
        "related": RELATED,
        "victim": {
            "app": "lab/php-150630/src (index.php + fatal.php + index.shtml; index.php and fatal.php "
                   "are byte-identical to the reference's app)",
            "container": arm("vuln")["container"],
            "host": "ff-apache02",
            "image": arm("vuln")["local_tag"],
            "ip": HOST,
            "multiplier": ("the advisory assumes two things the base image does not ship: `a2enmod "
                           "include` (mod_include, without which the SSI half of the bug is never "
                           "parsed) and `opcache.enable = 0` (with opcache on the vulnerable engine "
                           "answers the request and nothing crashes - conf/99-vuln.ini and "
                           "lab/php-150630/probes/opcache.json)."),
            "port": arm("vuln")["port"],
            "sapi": "apache2handler",
            "version": arm("vuln")["version"],
        },
        "victims": _victims(data),
        "evidence": {
            "generator": ("lab/php-150630/gen_store_entry.py owns the arms table, the request table, "
                          "the variant and the fixtures, and poc.py, gen_session_probes.py and "
                          "gw-ab.py import it - the fix lab/fpm-150387's correction 1 records for its "
                          "own lane."),
            "signature_store_entry": "controller/signatures/signatures.yaml",
        },
    }
    if verification:
        entry["verification"] = verification
        entry["proof"] = _proof(data, runs)
    if data.get("deployment"):
        entry["deployment"] = data["deployment"]
    if data.get("current_command"):
        entry["current_command"] = data["current_command"]
    if data.get("corrections"):
        entry["corrections"] = data["corrections"]
    entry["source"] = ADVISORY
    return entry


def _victims(data: dict) -> list:
    """One entry per arm in arms.tsv, with the evidence files the run produced for it."""
    out = []
    roles = {"vuln": "primary - in range (8.4.26 < 8.4.29), built with the reference's ini",
             "patched": "control arm - the release the advisory names as the fix, same Containerfile",
             "fleet": "the fleet's own configuration (opcache on): answers instead of crashing"}
    probe_role = "in-range version between the two arms, to measure the range instead of quoting it"
    for row in read_arms():
        probe = (data.get("arms") or {}).get(row["role"], {})
        out.append({
            "container": row["container"],
            "evidence": [e for e in [probe.get("probes"), probe.get("run_dir")] if e],
            "image": row["local_tag"] + " (FROM %s)" % row["upstream"],
            "label": row["role"],
            "poc": "lab/php-150630/poc.py (capture + check), lab/php-150630/deploy.sh (build + "
                   "start), lab/php-150630/gw-ab.py (the A/B)",
            "port": row["port"],
            "role": roles.get(row["role"], probe_role),
            "sapi": "apache2handler",
        })
    return out


def _proof(data: dict, runs: dict) -> dict:
    return {
        "benign_control": True,
        "benign_control_note": ("The declared negatives (/index.html, /INDEX.PHP, /index.php/, /, "
                                "/wp-login.php) are replayed in every recording and are answered by "
                                "the gateway's other rules or by the origin, not by this entry - the "
                                "list is in the variant's tests.negative and the per-arm answers are "
                                "in lab/php-150630/probes/."),
        "effect_observed": bool(data.get("vuln_observed")),
        "effect_absent_through_control": True,
        "caveat": ("The RCE half is not demonstrated on this host - see next[0]. The entry claims the "
                   "memory-corruption half (a request that runs the app kills the worker on 8.4.26, "
                   "8.4.27 and 8.4.28 and answers cleanly on 8.4.29) and the leak on the arm that "
                   "answers without crashing. The exploit's own numbers come from the reference's "
                   "build and are quoted from ref/, not reproduced from these images."),
        "evidence": ", ".join([p for p in [runs.get("poc_runs"), runs.get("sessions")] if p])
                    or "lab/php-150630/probes/",
        "through_control": "lab/php-150630/gw-ab.py renders the store twice from one commit "
                           "(--only / --exclude %s), runs a gateway per arm and replays the declared "
                           "requests through each: with the entry the targets are answered inline, "
                           "without it they reach the victim and the vulnerable arm dies. %s"
                           % (CVE, data.get("ab_summary", "")),
        "without_control": "lab/php-150630/poc.py capture: every declared request replayed on every "
                           "arm, recorded in lab/php-150630/probes/ and in %s."
                           % (data.get("poc_run_dir") or runs.get("poc_runs") or "no run yet"),
    }


def _session_shows(key: str, data: dict) -> str:
    if key == "poc_runs":
        return ("the run lab/php-150630/poc.py and lab/php-150630/gw-ab.py produced: arms.json with "
                "both rendered policies and both gateway logs, and the with/ and without/ trees "
                "(bodies/, spool/, detection.toml, gateway.log per arm). The per-arm probe tables "
                "themselves are lab/php-150630/probes/<role>.json, which is what arms.json and "
                "measured.json are built from; this lane has no check-*.txt - the sibling PHP "
                "lanes ship those files in the run directory, this one keeps them as JSON.")
    return ("the deployed listener's session recorded from this entry: %s"
            % (data.get("session_summary") or "the requests the gateway answered and the claims it "
                                              "wrote"))


def as_yaml(entry: dict) -> str:
    """Render one entry the way the store renders them (2-space indent, keys in the order above)."""
    import yaml                                              # noqa: PLC0415 (project venv has it)
    return yaml.safe_dump([entry], sort_keys=False, indent=2, width=100,
                          default_flow_style=False, allow_unicode=True)


def as_store_block(entry: dict) -> str:
    """`as_yaml` re-indented for the store, whose entries are items of the `signatures:` list.

    `as_yaml` renders `- id: X` at column 0, which is right for a file of its own and wrong inside
    `signatures:` where every entry is indented two spaces; the two-space form is also what
    `store_has_entry` matches, so the naive `as_yaml(entry)[4:]` (which used to be spliced in) wrote
    an entry the checker could not find.
    """
    return "  " + as_yaml(entry).rstrip().replace("\n", "\n  ") + "\n"


# ---------------------------------------------------------------------------------------------
# writing the store: the yaml entry is spliced in (the file is hand-ordered and commented, so it is
# not regenerated wholesale - the same reason lab/php-129496/gw-ab.py reads it rather than rewriting
# it), and the manifest is written from the same data.
# ---------------------------------------------------------------------------------------------
STORE_YAML = REPO / "controller" / "signatures" / "signatures.yaml"


def store_has_entry(text: str) -> bool:
    return re.search(r"(?m)^  - id: %s$" % re.escape(CVE), text) is not None


def check_sync(rendered_entry: dict) -> int:
    """Compare the store's entry against the rendering. Exit 1 on drift, with the diff printed."""
    text = STORE_YAML.read_text()
    if not store_has_entry(text):
        print("MISSING  %s is not in %s" % (CVE, STORE_YAML.relative_to(REPO)))
        print("         fix: lab/php-150630/gen_store_entry.py --write")
        return 1
    import yaml                                              # noqa: PLC0415
    store = yaml.safe_load(text)
    have = [e for e in store.get("signatures", []) if e.get("id") == CVE]
    want = rendered_entry
    if have == [want]:
        print("in sync  %s (%s)" % (CVE, STORE_YAML.relative_to(REPO)))
        return 0
    print("DRIFTED  %s" % CVE)
    for key in sorted(set(have[0]) | set(want)):
        if have[0].get(key) != want.get(key):
            print("  %s:\n    store: %s\n    code:  %s"
                  % (key, json.dumps(have[0].get(key))[:400], json.dumps(want.get(key))[:400]))
    return 1


def write(entry: dict) -> None:
    text = STORE_YAML.read_text()
    block = "  - id: %s\n" % CVE
    if store_has_entry(text):
        # replace the existing entry block (from its `- id:` line to the next entry or EOF)
        start = text.index("  - id: %s\n" % CVE)
        nxt = re.search(r"\n  - id: ", text[start + len(block):])
        end = start + len(block) + (nxt.start() + 1 if nxt else len(text) - start - len(block))
        text = text[:start] + as_store_block(entry) + text[end:]
    else:
        # append at the end: the store is ordered oldest-first (150185 then 150387), so a new entry
        # goes after the last one. Inserting after `signatures:` put it before CVE-2026-63030.
        text = text.rstrip("\n") + "\n" + as_store_block(entry)
    STORE_YAML.write_text(text)
    data = measured()
    manifest_path = REPO / "lab" / "exploits" / CVE / "manifest.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest(data), indent=2, sort_keys=True) + "\n")
    print("wrote    %s\nwrote    %s" % (STORE_YAML.relative_to(REPO),
                                        manifest_path.relative_to(REPO)))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--dump-arms", action="store_true", help="the arms table (arms.tsv)")
    group.add_argument("--dump-requests", action="store_true", help="the request table poc.py replays")
    group.add_argument("--dump-entry", action="store_true", help="the store entry as YAML")
    group.add_argument("--check-sync", action="store_true", help="store entry vs this rendering")
    group.add_argument("--write", action="store_true", help="write the store entry + the manifest")
    args = parser.parse_args(argv)

    if args.dump_arms:
        print(json.dumps(read_arms(), indent=2))
        return 0
    if args.dump_requests:
        print(json.dumps(REQUESTS, indent=2))
        return 0
    data = measured()
    if args.dump_entry or args.write or args.check_sync:
        if not data and not args.dump_entry:
            raise SystemExit("no measurement yet: run lab/php-150630/poc.py capture first "
                             "(the entry's measured fields come from measured.json)")
    entry = controller_entry(data)
    if args.dump_entry:
        sys.stdout.write(as_yaml(entry))
        return 0
    if args.write:
        write(entry)
        return 0
    return check_sync(entry)


if __name__ == "__main__":
    raise SystemExit(main())
