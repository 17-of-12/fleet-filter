#!/usr/bin/env python3
"""CVE-2026-150739 - one file owns the arms table, the request table, the variants and both documents.

Why a generator instead of a hand-written store entry and manifest
------------------------------------------------------------------
`lab/fpm-150387/corrections[0]` records the failure this pattern exists to prevent: a lane's payload
table existed twice, once in `poc.py` and once in the store entry, one of them was edited, and nothing
noticed. `lab/php-150630/gen_store_entry.py` and `lab/php-150728/gen_store_entry.py` are that
correction; this is the same shape. The arms come from `arms.tsv`, the requests from `PROBES` below,
the variants from the `variants` field of each request row, the store entry from `controller_entry()`,
the manifest from `manifest()`, and `poc.py` and `gw-ab.py` import this file instead of restating any
of it.

What is measured and what is asserted
-------------------------------------
The store entry's `verify:` text is generated from `measured.json`, which `poc.py capture` writes. A
`verify:` sentence written by hand is a claim about a run, and a run re-recorded is a claim re-made -
so `--check-sync` compares the store against *this rendering* and prints both digests either way
(friction-105: a command quoted as the source of a number has to print it).

The one thing here that is asserted rather than measured is the *set of routes*. The advisory names two
functions and no application, so unlike lab/php-129474 - whose seven paths came out of the reference
PoC's own `routes.tsv` - the paths are this lane's construction: the seven files in
`lab/php-150739/src/`, six of which take date arguments. The `SCOPE` text says so instead of implying
the set came from upstream.

Run it
------
    ./gen_store_entry.py --dump-arms           # arms.tsv as data
    ./gen_store_entry.py --dump-requests       # every request poc.py replays, with its variant
    ./gen_store_entry.py --dump-session-probes # what bin/lab-session.py records at the listener
    ./gen_store_entry.py --dump-entry          # the store entry as YAML
    ./gen_store_entry.py --dump-manifest       # the ledger entry as JSON
    ./gen_store_entry.py --check-sync          # store vs this rendering; prints store + entry sha256
    ./gen_store_entry.py --write               # write the store entry and the manifest
    FF_STORE=/tmp/other.yaml ./gen_store_entry.py --check-sync    # audit another store
"""
from __future__ import annotations

import csv
import re
import hashlib
import json
import os
import sys
from pathlib import Path

LANE = Path(os.path.dirname(os.path.abspath(__file__)))
REPO = LANE.parent.parent
CVE = "CVE-2026-150739"
GHSA = "GHSA-2cjx-4p9f-p5vq"
VEC_SHORT = "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"
ARMS_TSV = LANE / "arms.tsv"
MEASURED = LANE / "measured.json"
PROBES_DIR = LANE / "probes"
CLI_SWEEP = PROBES_DIR / "cli-sweep-3arms.txt"
MANIFEST = REPO / "lab" / "exploits" / CVE / "manifest.json"
STORE = Path(os.environ.get("FF_STORE") or (REPO / "controller" / "signatures" / "signatures.yaml"))
REFERENCE_ADVISORY = "https://github.com/php/php-src/security/advisories/%s" % GHSA
NVD = "https://nvd.nist.gov/vuln/detail/%s" % CVE

HOST = "ff-apache02"
HOST_IP = "10.20.0.226"

# The two variant names. See variant() for why the family is two and not six, and why the second one
# exists at all when the advisory names one function.
V_END = "end_timestamp_out_of_range"
V_BEGIN = "begin_timestamp_out_of_range"

TITLE = (
    "PHP's ext/date computes a time zone's DST transitions one year at a time up to the requested end "
    "timestamp without capping the number of years, so a request-controlled timestamp argument to "
    "DateTimeZone::getTransitions() or timezone_transitions_get() costs CPU and memory proportional to "
    "the value rather than to the answer"
)

# ---------------------------------------------------------------------------------------------
# the arms: one row per container, in arms.tsv, read here and by deploy.sh and by nothing else
# ---------------------------------------------------------------------------------------------
def read_arms() -> list[dict]:
    """`arms.tsv` as data. Columns: role|version|upstream_image|local_image|container|port|note.

    The delimiter is `|`: lab/apps/php.md records that a deploy.sh splitting a container spec on `:`
    turns `localhost/ff-php-150739:8.4.26-vuln` into `localhost/ff-php-150739` and still exits 0. The
    file also carries a commented header block and a column-name row, and both have to be dropped
    before the rows are read - reading the header as an arm is the bug lab/php-150185/deploy.sh:31
    records (the loop runs once per comment and every iteration does nothing).
    """
    lines = [line for line in ARMS_TSV.read_text().splitlines() if line.strip() and not line.startswith("#")]
    rows = list(csv.reader(lines[1:], delimiter="|"))
    arms = []
    for row in rows:
        row = [cell.strip() for cell in row]
        if len(row) != 7:
            raise SystemExit("%s: expected 7 pipe-separated columns, got %d in %r" % (ARMS_TSV, len(row), row))
        arms.append(dict(zip(
            ("role", "version", "upstream_image", "local_image", "container", "port", "note"), row)))
    if not arms:
        raise SystemExit("%s declares no arms" % ARMS_TSV)
    return arms


def arm(role: str) -> dict:
    for row in read_arms():
        if row["role"] == role:
            return row
    raise SystemExit("no arm named %r in %s" % (role, ARMS_TSV.relative_to(REPO)))


def urls() -> dict:
    return {row["role"]: "http://%s:%s" % (HOST_IP, row["port"]) for row in read_arms()}


# ---------------------------------------------------------------------------------------------
# the routes, and the payload values
# ---------------------------------------------------------------------------------------------
# The six files in src/ that take date arguments. `/api/status.php` is the seventh file in the docroot
# and the app's own control: it answers without touching the vulnerable function, so in the A/B it is
# the row that separates "the gateway passed this through" from "the victim is down"
# (lab/php-126714's rule that a 404 is not proof an application answered).
DATE_ROUTES = ["/index.php", "/calendar.php", "/datetime.php", "/timezone.php", "/api/time.php",
               "/api/calendar.php"]
STATUS_ROUTE = "/api/status.php"

# The timestamp values this lane measures, each one chosen because the advisory or the engine says
# something at that value. `why` in each probe row cites the number; the same constants appear in
# src/index.php's docstring so the app and the table cannot drift (lab/fpm-150387 correction 1).
TS_YEAR_2038 = "2147483647"        # the 32-bit ceiling: 117 transitions for Europe/Berlin, 0.1 ms
TS_YEAR_9999 = "253402300799"      # 9999-12-31: 16 041 transitions, 14 680 064 bytes, 6.6 ms
TS_YEAR_33658 = "1000000000000"    # 63 358 transitions, 54 525 952 bytes, 32.9 ms
TS_ADVISORY = "5000000000000"      # ~year 159000: the value the advisory names as enough to exhaust
                                   # the 128M default - "an end timestamp of about 5e12 is enough"
TS_1E13 = "10000000000000"
TS_1E14 = "100000000000000"        # year 3 170 000: the value the loop walks to, one year per step
TS_1E16 = "9999999999999999"
TS_INT_MAX = "9223372036854775807"  # PHP_INT_MAX: the largest value the parameter can hold
TS_NOW = "1765000000"              # the run's own "now", the largest value no attacker needs

# ---------------------------------------------------------------------------------------------
# the request table: every request this lane replays, which variant claims it, and why it exists
# ---------------------------------------------------------------------------------------------
# The four rows on every date route, then five more on /index.php and /api/time.php, then the two rows
# no variant can match. `kind` and the meaning of `variants` are the same as lab/php-150728's: the
# request table *is* the fixture table, `poc.py` replays exactly these rows, and each variant's
# `tests.positive` is generated from the rows that name it - which is the only arrangement in which
# `bin/render-gateway-detection.py`'s check ("a declared gateway_prefix must prefix a positive
# fixture") means anything.
def _route_stem(path: str) -> str:
    stem = path.rsplit("/", 1)[-1][:-len(".php")]
    return ("api-" if path.startswith("/api/") else "") + stem



# `timeout` is curl's ceiling (`curl -m`), not a measurement. Every row answers in well under a second
# except the pair shape (70-150 ms), so 10 s is a margin rather than an expectation, and the reason it is
# a field at all is that a ceiling that is too high is invisible: the first version used 25 s for all 31
# rows and a capture took 20 minutes of wall time - the ssh round-trip, plus one row the lane had
# assumed would be slow and which answered in 0.07 s (poc.py now batches the requests into one ssh call
# per arm). A row that does hit its ceiling is recorded with `capped: true` and digested as `capped=3s`,
# so the capture stays reproducible instead of hashing whatever partial body arrived.
DEFAULT_TIMEOUT = 10


def _row(route: str, cls: str, query: str, variants: list, why: str,
         timeout: int = DEFAULT_TIMEOUT) -> dict:
    return {"id": "%s--%s" % (_route_stem(route), cls), "method": "GET", "path": route,
            "query": query, "variants": variants, "kind": "positive" if variants else "negative",
            "why": why, "timeout": timeout}


PROBES: list[dict] = []

for _route in DATE_ROUTES:
    PROBES.append(_row(
        _route, "end-advisory", "until=%s&tz=Europe/Berlin&fn=method" % TS_ADVISORY, [V_END],
        "the advisory's own number in the end slot (`%s`, ~year 159 000), the value it names as enough "
        "to exhaust the 128M default. The three arms fail this request in three different ways, and the "
        "way each one fails is what identifies it (probes/cli-sweep-3arms.txt for the CLI rows, "
        "probes/<arm>.json for the HTTP rows):"
        "\n          8.4.26  `Fatal error: Allowed memory size of 134217728 bytes exhausted (tried to "
        "allocate 4 096 bytes)` - the ordinary limit, and the only arm whose message names the limit the "
        "lane set in conf/99-lab.ini, which is why that file states it instead of inheriting it;"
        "\n          8.4.28  over HTTP the request answers `status=000`, an empty reply, because the "
        "worker dies before it writes anything, while the CLI prints `Hard memory limit of 268435456 "
        "bytes exhausted (tried to allocate 2 097 152 bytes)` - the form the hard limit added in 8.4.27 "
        "produces. This is the arm that separates \"the request failed\" from \"the worker died\", which "
        "is why the lane has a third arm at all;"
        "\n          8.4.29  `Fatal error: Allowed memory size of 134217728 bytes exhausted (tried to "
        "allocate 2 097 152 bytes)` - the fix stops the loop at the limit, so the request ends at the "
        "ordinary limit with the largest allocation the engine refused."
        "\n        The byte count in a message belongs to the allocation that failed (4 096 and 20 480 "
        "bytes were both observed from src/index.php, on different requests), so it identifies a "
        "call site and not an engine; the message form and the exit behaviour are the discriminators."
        % TS_ADVISORY))
    PROBES.append(_row(
        _route, "end-year9999", "until=%s&tz=Europe/Berlin&fn=method" % TS_YEAR_9999, [V_END],
        "`%s` = 9999-12-31, the largest date an application plausibly asks for and twelve digits, so "
        "the row that separates \"a date\" from \"an attack\" is the count of transitions the answer "
        "carries: 16 041 of them, 14 680 064 bytes of array, from a 45-byte query. Same answer on "
        "8.4.26 and 8.4.29, which is what lets this row be a positive fixture and not a dispute."
        % TS_YEAR_9999))
    PROBES.append(_row(
        _route, "begin-pair", "since=%s&until=%s&tz=Europe/Berlin&fn=method" % (TS_1E14, TS_1E14),
        [V_BEGIN],
        "the row that measures the loop rather than the array: begin and end are the same value "
        "(`%s`, year 3 170 000), so the answer is one transition and costs nothing to store, while the "
        "unfixed engine still walks every year from the last transition it cached (2037) up to the end "
        "year. Measured on the CLI: 125.5 ms on 8.4.26 and 128.7 ms on 8.4.28 against 0.0 ms on 8.4.29 "
        "(probes/cli-sweep-3arms.txt); measured over HTTP the same URL answers in 71.1 ms on 8.4.26, "
        "124-151 ms on 8.4.28 and 13-22 us on 8.4.29 (measured.json), all three returning the same "
        "one-entry array. It is the shape in which the "
        "versions agree on the answer and disagree by four thousand times on the cost, which is why the "
        "lane leads with it: a status code cannot show that, a stopwatch can."
        % TS_1E14))
    PROBES.append(_row(
        _route, "plain-now", "until=%s&tz=Europe/Berlin&fn=method" % TS_NOW, [],
        "the honest negative on the same route: a ten-digit `until` (the run's own date) answers "
        "without the CVE being reachable, and `until=2147483647` - the 32-bit ceiling, n=117, 0.1 ms on "
        "every arm - is the largest value an application needs. A rule that matched these would be a "
        "rule that blocks the application, and `\\d{12,}` in the variant's regex is what stops it: the "
        "boundary between a date and an attack is measured here at ten, twelve, thirteen and nineteen "
        "digits, on every arm (probes/cli-sweep-3arms.txt)."))

PROBES.append(_row(
    "/index.php", "end-intmax", "until=%s&tz=Europe/Berlin&fn=method" % TS_INT_MAX, [V_END],
    "`until=%s` (PHP_INT_MAX, 19 digits), the largest value the int parameter can hold - the row that says "
    "what a signature whose value predicate is \"digits >= 12\" does at the top of the type. It is also "
    "the row that corrected this lane: the first version of the table gave it a 3 s ceiling on the theory "
    "that the unfixed engine would burn hours on it, and the capture answered in 0.07 s with "
    "`Fatal error: Allowed memory size of 134217728 bytes exhausted (tried to allocate 20 480 bytes)`. "
    "Hours is the *pair* shape - both timestamps far in the future, nothing matched, nothing allocated, "
    "so memory_limit never trips and only max_execution_time ends it. With `since` defaulted to 0 every "
    "year from 1970 matches, the array fills the 128M long before the loop runs out of years, and the "
    "request is fast. The ceiling is the default again and the row is not `capped`." % TS_INT_MAX))
PROBES.append(_row(
    "/index.php", "end-utc", "until=%s&tz=UTC&fn=method" % TS_ADVISORY, [V_END],
    "the advisory's second exclusion, measured instead of quoted: \"Time zones without a daylight "
    "saving rule, such as UTC or Asia/Tokyo are not affected either\". The same payload with `tz=UTC` "
    "answers n=1 in 0.0 ms on every arm - the request matches the signature and the engine would not "
    "have spent a microsecond more on it. This is the row a reviewer uses to ask whether the rule "
    "blocks harmless traffic, and the answer is in the manifest's fp_guard note."))
PROBES.append(_row(
    "/index.php", "end-tokyo-proc", "until=%s&tz=Asia/Tokyo&fn=proc" % TS_ADVISORY, [V_END],
    "the second function the advisory names, `timezone_transitions_get()`, on the second zone the "
    "advisory names: n=1, 0.0 ms, and the response records which of the two APIs answered "
    "(`X-Lab-Fn: proc`, `result.invoke`). Every other positive row goes through the method form, so "
    "this row is the evidence that the entry's claim covers both spellings and not only the one the "
    "CVE title uses."))
PROBES.append(_row(
    "/index.php", "begin-to-max", "since=%s&until=%s&tz=Europe/Berlin&fn=method"
    % (TS_YEAR_9999, TS_1E16), [V_BEGIN],
    "`since` at 9999-12-31 and `until` at 1e16: begin and end both out of range and not equal, which "
    "is the shape measured at 12 445 ms on 8.4.26 and 12 499 ms on 8.4.28 against 0.0 ms on 8.4.29 "
    "(probes/cli-sweep-3arms.txt). Over HTTP it is the array shape rather than the burn shape: the "
    "transitions from 9999 onward all fall inside the requested range, so 8.4.26 ends in the ordinary "
    "memory fatal, 8.4.28's worker dies with an empty reply, and 8.4.29 answers with the fix's own "
    "limit error. Recorded because `since` and `until` together is the argument pair an application "
    "actually builds from two form fields, and the fixture set should contain one."))
PROBES.append(_row(
    "/api/time.php", "begin-end-proc", "since=%s&end=%s&tz=Europe/Berlin&fn=proc"
    % (TS_1E14, TS_ADVISORY), [V_BEGIN],
    "the alias spelling. The app reads `since|begin|start|ts_begin` and `until|end|to|ts_end`; the "
    "variant matches `?since=`, so `?since=...&end=...` is a positive for the begin variant and the "
    "end variant's literal (`?until=`) is what the same request does not match - the pair recorded in "
    "one row. It also routes the call through the procedural API, which is where an application written "
    "against PHP 5 code still lives."))
PROBES.append({"id": "index--noargs", "method": "GET", "path": "/index.php", "query": None,
               "variants": [], "kind": "negative",
               "why": "the advisory's first exclusion, measured: \"Calls without arguments are not "
                      "affected.\" With no query at all the app calls the zero-argument form and answers "
                      "144 transitions, first `LMT -292277022657-01-27`, last `CET 2037-10-25`, in ~70 us "
                      "on all three arms - byte-identical across versions. It is also the row that proves "
                      "the app is the same app on every arm, which is what the arm table's `php_banner` "
                      "cross-checks."})
PROBES.append({"id": "api-status--plain", "method": "GET", "path": STATUS_ROUTE, "query": None,
               "variants": [], "kind": "negative",
               "why": "the app's non-date route, in the docroot so it answers: the A/B needs a request "
                      "the entry cannot match on the same victim, because \"the gateway answered "
                      "something\" and \"the gateway answered the exploit\" are different claims "
                      "(lab/php-126714's \"a status code alone cannot tell blocked from the app ignored "
                      "it\"). Also the row that stays up while a 5e12 request is killing a worker."})

# The rows the variants must not match, in the store's own words. Everything above with `variants: []`
# plus the second variant's positives are each variant's negatives, so a rule is always tested against
# the payloads of its sibling rather than against filler (lab/php-150728's rule).


# Every row carries a `timeout`, even the two rows written as literal dicts above, so a consumer never
# has to guess what an absent field means (the reason `poc.py` used to fall back to its own 25).
for _probe in PROBES:
    _probe.setdefault("timeout", DEFAULT_TIMEOUT)


def probe_requests() -> list[dict]:
    return PROBES


def request_target(request: dict) -> str:
    """`GET /calendar.php?until=...` - the way the 150630 lane names a request in its evidence."""
    return "%s %s" % (request["method"], request_url(request))


def request_url(request: dict) -> str:
    return request["path"] + ("?" + request["query"] if request.get("query") else "")


# The four client addresses, with the meaning bin/lab-session.py gives them: the attacker, a bystander
# that must stay clean while the attacker is not, and the address the signature A/B probes come from so
# a quarantine caused by the entry under review cannot be confused with the attacker's history.
SESSION_SOURCES = {"baseline": "127.0.0.4", "signature": "127.0.0.3", "exploit": "127.0.0.1",
                   "after": "127.0.0.1"}


def session_probes() -> list[dict]:
    """The probe list `bin/lab-session.py` records at the deployed listener, generated from `PROBES`.

    This entry matches a request target, so - unlike lab/php-150728, whose session had to vary a header
    on one path - the recorded set is simply the declared URLs. What is still generated rather than
    hand-written is the same guarantee: the fixtures in the store and the requests recorded at the
    listener are one list (lab/fpm-150387's correction 1).
    """
    positives = [p for p in PROBES if p["kind"] == "positive"]
    negatives = [p for p in PROBES if p["kind"] == "negative"]
    by_id = {p["id"]: p for p in PROBES}
    probes: list[dict] = []

    def add(group: str, probe: dict, note: str, source: str | None = None) -> None:
        entry = {"group": group, "source": source or SESSION_SOURCES[group],
                 "method": probe["method"], "path": request_url(probe), "ua": "curl/8.18.0",
                 "note": note}
        probes.append(entry)

    for probe in negatives:
        add("baseline", probe,
            "baseline from a bystander address: %s, a request this entry cannot match, so it must reach "
            "the origin - the negative half of the claim, recorded before the positive ones "
            "(lab/php-150739/probes/ holds what each arm answers)" % request_target(probe))
    for probe in positives:
        add("signature", probe,
            "CVE-2026-150739 %s (tier 1), a declared positive fixture: %s. lab/php-150739/probes/ "
            "records the answer on each arm; through the listener the same request is answered from the "
            "signature instead of reaching the engine."
            % ("/".join(probe["variants"]), request_target(probe)))
    for probe in (by_id["index--end-advisory"], by_id["index--begin-pair"]):
        add("exploit", probe,
            "the exploit request from the attacker address: %s, the request that on 8.4.26 ends the "
            "PHP worker's request in a memory exhaustion (or in the begin-pair case costs it 90 ms of "
            "CPU for a one-entry answer) and here is answered inline before the engine is asked"
            % request_target(probe))
    add("after", by_id["api-status--plain"],
        "the attacker's own benign request after the exploit: if the class quarantines the source this "
        "is dripped too, which is the cost of the control and is recorded rather than argued",
        source=SESSION_SOURCES["exploit"])
    add("after", by_id["api-status--plain"],
        "the bystander's second request: proves the class was per source and not global",
        source=SESSION_SOURCES["baseline"])
    return probes


# ---------------------------------------------------------------------------------------------
# the variants, generated from the request table (never written twice - see the module docstring)
# ---------------------------------------------------------------------------------------------
def _uri_regex(names: list[str]) -> str:
    """`^(?:/index\\.php|...)` - the alternation both variants share, built from DATE_ROUTES.

    Escaping is `. -> \\.` and nothing else: a path segment is not a character class, and the store's
    own entries spell it the same way (CVE-2026-63030's `^/wp-json/batch/v1$`, CVE-2026-129474's
    six-path alternation).
    """
    return "^(?:%s)" % "|".join(re.escape(p).replace(r"\.", "\\.") for p in names)


# One regex per argument slot, and one definition of it: `match.uri_regex` and the variant's
# `apache_inline` RewriteCond are both built from this dict, because tests/unit/test_signatures.py
# compares them (`apache_inline drift: RewriteCond regex X != uri_regex Y`) and the last time these
# were written twice in this repo the pair disagreed and three green gates shipped it
# (lab/fpm-150387/corrections[0]). Anchored at both ends: the same harness matches fixtures with
# `rx.fullmatch`, so the regex has to describe the whole request target including `&tz=`/`&fn=`.
#
# The tail is written `&.*` and not `(?:&.*)?`. tests/unit/test_render_rules.py runs every shipped
# regex through bin/render-signature-rules.py:redos_assessment, whose NESTED_QUANTIFIER_RE
# (`\([^()]*(?:[+*]|\{[0-9]+,?[0-9]*\})\)[+*?]`) flags a quantified group whose body is itself a
# quantified atom, and `(?:&.*)?` is exactly that shape; the reason it is checked at render time is
# that Apache evaluates this pattern with PCRE on every request the vhost serves, so one
# catastrophic-backtrack pattern costs every client on the host. `(?:&.*)?` had passed
# tests/unit/test_signatures.py and been caught only by check.sh, because the *other* harness reads
# the value with `uri_regex:\s*\"?([^\"'\n]+)\"?` and a value PyYAML emits unquoted is the only one
# both harnesses look at - lab/php-150630/gen_store_entry.py documents the same escape for its own
# quoted regex. Requiring the `&` costs nothing: every positive of both variants carries `&tz=` or
# `&fn=`, which is now checked against the rendered entry instead of assumed.
URI_REGEX = {slot: "%s\\?%s=(\\d{12,})&.*$" % (_uri_regex(DATE_ROUTES), slot)
             for slot in ("until", "since")}


def variant(name: str) -> dict:
    """One variant = one (route, argument slot) pair, plus the fixtures that prove it.

    Two variants, for the two argument slots the advisory names, and not one: the two functions take
    `($timestampBegin, $timestampEnd)` and the failure mode differs by which slot is out of range.
    An out-of-range `until` is the one the advisory quantifies (the loop walks to it, so the cost and
    the answer both grow); an out-of-range `since` costs iterations without growing the answer, and is
    the case that only the *unfixed* engine pays for - which is why it is measured as its own variant
    instead of folded into one regex alternation. CVE-2026-133469's rule for two spellings is the
    template: one literal the gateway can project per shape.

    The value predicate is `\\d{12,}`, and it is a predicate rather than a literal because the
    indicator here is a *number*, not a token: 12 digits is the first length at which the answer stops
    fitting the application (9999-12-31 is twelve digits and costs 14 680 064 bytes; 2147483647 is ten
    and costs 2 MB). Every value the gateway can actually enforce is listed in `gateway_prefixes` -
    the six `<route>?until=` prefixes - and it is `gateway_prefixes` and not the regex that the policy
    ships (ADR-0001 M2: the gateway has no regex engine; `bin/render-gateway-detection.py` projects
    literals and refuses anything else).

    The regex is anchored at both ends and carries the remaining parameters as `&.*$` - the reason
    it is not `(?:&.*)?$` is the ReDoS gate documented at URI_REGEX above. An earlier draft ended
    the regex at the value (`^(?:routes)\\?until=(\\d{12,})`) and the store's own harness -
    `tests/unit/test_signatures.py:145` matches a variant's fixtures with `rx.fullmatch(raw)`, not
    `rx.match` - reported every one of the
    variant's own positives as `expected hit, got miss`, because the real request target continues with
    `&tz=Europe/Berlin&fn=method`. The same run also caught `apache_inline drift`: that harness
    compares the RewriteCond regex with `uri_regex` and the old pair differed only by the `$`. Both
    are now one string, and it is the whole request target, because `%{REQUEST_URI}` is the whole
    request target too.
    """
    rows = [r for r in PROBES if name in r["variants"]]
    positives = sorted({request_url(r) for r in rows})
    slot = "until" if name == V_END else "since"
    # Every route the variant names has to be a route the application answers, or the entry would be
    # claiming a path that answers 404 (which in the A/B is indistinguishable from "it was blocked").
    if {r["path"] for r in rows} != set(DATE_ROUTES):
        raise SystemExit("variant %s covers %s, DATE_ROUTES is %s"
                         % (name, sorted({r["path"] for r in rows}), DATE_ROUTES))
    negatives = sorted({request_url(r) for r in PROBES if name not in r["variants"]})
    return {
        "name": name,
        "tier": [1, 2],
        "match": {"uri_regex": URI_REGEX[slot]},
        "gateway_prefixes": sorted({"%s?%s=" % (p, slot) for p in DATE_ROUTES}),
        "response_profile": "generic_slow",
        "verdict_to_report": "vulnerable",
        "tests": {"positive": positives, "negative": negatives},
        # the same string as match.uri_regex, one anchored form, because the store's harness compares
        # the two (`apache_inline drift`) and Apache's %{REQUEST_URI} is the full target the regex is.
        "apache_inline": "RewriteCond %%{REQUEST_URI} %s\nRewriteRule .* - [S=1]"
                         "         # placeholder; real rule set generated by controller\n"
                         % URI_REGEX[slot],
        "verify": "",                                        # filled in by _verify(), from measured.json
    }


def variants() -> list[dict]:
    names = []
    for row in PROBES:
        for name in row["variants"]:
            if name not in names:
                names.append(name)
    return [variant(name) for name in names]


# ---------------------------------------------------------------------------------------------
# prose. Kept here (not in the rendered files) so a correction edits one place - the failure
# lab/fpm-150387/corrections[0] documents is prose and data disagreeing after one was edited.
# ---------------------------------------------------------------------------------------------
SHAPE = """The indicator is a number in a query parameter, so the lane is small on purpose: one victim
application (lab/php-150739/src/index.php plus the six route files that require it), one Apache config
fragment (conf/apache-lab.conf), one Containerfile parameterised by `ARG PHP_VERSION` and nothing else,
and three arms built from it. The two variants are the two argument slots of the two functions the
advisory names - `?until=<12+ digits>` and `?since=<12+ digits>` on each of the six date routes - and
nothing else: the entry does not claim "any date parameter", which is the site-wide-pattern rule.
`\\d{12,}` is what the *regex* refuses the application's own dates (n=117 for 2147483647) with; the
surface the gateway enforces is the twelve `gateway_prefixes`, and a prefix carries no value, so the
listener answers those same dates anyway - the six rows the A/B records as `prefix_wider_than_regex`
- while the six names the victim reads the two slots under that the entry does not declare (`end`,
`to`, `ts_end` and `begin`, `start`, `ts_begin`; src/index.php:90-91) are missed entirely. PR #166's
review found the shape paragraph describing the regex as if it were the enforcement surface;
corrections 4 and 6 carry the difference, and `next` and `proof.benign_control_note` state it."""

SCOPE = """The claim is an apache2handler PHP in the advisory's version range whose application passes a
request-controlled timestamp to one of the two named functions - which is the whole difficulty of
sizing this CVE: 8.4.26 in range and an application that never passes a timestamp are both unaffected,
and 8.4.26 in range with an application that does is the vulnerable case. The lane therefore states the
application as part of the scope (src/index.php, six date routes, `X-Lab-*` headers naming what each
request asked and what the engine answered) and measures the range rather than copying it: vuln 8.4.26
(the version config/estate.yaml says the fleet runs), probe-28 8.4.28 and patched 8.4.29, all three
from the same Containerfile and the same conf/99-lab.ini, so a difference in their answers is the
version and nothing else. The `affected_range` below is the five-package range the advisory and NVD
both publish; only the 8.4 branch was measured, and `next` says what measuring the others costs."""

NOTES = """Three things in this lane are worth more than the advisory's paragraph, and all three are
recorded in the lane's files rather than only here.

The first is that the version the fleet runs is inside the range, which is not the normal situation for
a PHP CVE. The fleet's PHP hosts run 8.4.26 (config/estate.yaml `running: ["8.4.26"]`,
lab/manifest.json) and the advisory covers `8.4.* before 8.4.29`, so this entry can say the fleet is
vulnerable rather than say a hypothetical one is: the affected version does not have to be built to
match an argument, it is the one already running on ff-apache02 as `ff-php`. Every sibling lane in
lab/php-150630, lab/php-150728 and lab/php-128988 had to build the vulnerable version to prove the
range; here the built arm and the fleet's image are the same image.

The second is that the CVE's effect is a *cost*, not an answer, and a status code cannot show a cost.
lab/php-150630's wall ("a response whose length is the vulnerability needs to be measured, not
described") applies to lab/php-150630 because the vuln response was huge; here the vuln response is
often *tiny* - one transition, 125 ms of CPU - so the lane measures duration with `curl -w
%{time_total}` and reports the engine's own `microtime()` delta and `memory_get_peak_usage()` in the
body and in `X-Lab-*` headers, and records each arm's answer in probes/<arm>.json and the run
directory. That is what makes the claim checkable: `since=until=100000000000000` returns `n=1` on all
three arms and takes 125.5 ms / 128.7 ms / 0.0 s, so the difference cannot be explained by the answer,
the route, the SAPI or the container - it is the engine's loop.

The third is a place where the lane's own measurement refined what the work-queue prose said. The queue
says "an outsized epoch/year value in a query **or body** parameter is the matchable shape". A body
parameter is not matchable by this gateway - the gateway's detection surface is URI prefixes plus a
small set of header and body *markers*, and it cannot read a JSON field's value (docs/spec/
DETECTION-INPUTS.md; ADR-0001 M2 pins the matcher because a regex set measured 621 us against 74 ns).
So the entry covers the query spellings the victim answers on and records the body case as a known gap
in `next` rather than pretending the variant covers it. Same class as lab/php-150728's `next`, which
lists the fix's other half rather than folding an untested shape into a fixture.
"""

NEXT = [
    "the body case the work-queue prose names (`{\"until\": 5000000000000}` in a JSON POST) is not "
    "matchable by a URI prefix and not covered here. The shape that would cover it is the one "
    "CVE-2026-109618 set for body content - a `body_marker` - and a timestamp in a JSON body has no "
    "fixed literal, so the honest options are a per-endpoint `body_marker` list or a per-route entry "
    "per application. Either is a different shape from this entry's, which is why it is `next` and not "
    "a variant.",
    "only the 8.4 branch of the five-package range was measured, because 8.4.26 is the version the "
    "fleet runs. The range's other four branches (8.2 before 8.2.37, 8.3 before 8.3.38, 8.5 before "
    "8.5.14, 8.6 before 8.6.1) are quotable from two sources but unmeasured here; the 8.5 and 8.6 arms "
    "cost one Containerfile arg each on ff-apache02 (docker.io/library/php:8.5.12 and 8.5.13 are "
    "already on the host) and the same request table would extend the measurement to the branches the "
    "fleet does not run.",
    "the entry's `applies_to` is `[all]` while the measurement is one victim host (ff-apache02, three "
    "arms) plus this host's listener, and `applies_to: [all]` means the rule fires for every host in "
    "the fleet including the non-PHP ones. The wider claim needs either a per-host `applies_to` (the "
    "shape lab/dotnet-142748 uses) or a second PHP host measured the same way; lab/php-150728's "
    "`next` carries the same open item for the same reason.",
    "the two ways the shipped enforcement is not the fixture (PR #166, correction 4), both measured "
    "rather than argued. Wider: a prefix has no value in it, so the six declared negatives carrying a "
    "ten-digit `until` are answered by this entry even though the variant's `\\d{12,}` refuses them - "
    "`data/lab/poc-runs/CVE-2026-150739-*/arms.json` lists them as `prefix_wider_than_regex`, which "
    "is the set lab/php-150739/gw-ab.py's `entry_prefixes` docstring says it stopped counting as "
    "mismatches, and the same six are why a benign `/calendar.php?until=1765000000` now gets a "
    "deception response. Narrower: the victim reads the two slots under eight names - "
    "`until|end|to|ts_end` and `since|begin|start|ts_begin` (lab/php-150739/src/index.php:90-91) - "
    "and a prefix only matches a query that *starts* with the name, so "
    "`/index.php?end=5000000000000&tz=Europe/Berlin&fn=method` costs the vulnerable engine the same "
    "call and matches nothing here, and `?fn=method&until=5000000000000` does too. Closing it is a "
    "per-route spelling list (the shape lab/php-150728 uses for its Cookie variants), not a wider "
    "regex, and it belongs to this entry rather than to a new one.",
]

RELATED = {
    "siblings": ["CVE-2026-150728", "CVE-2026-150630", "CVE-2026-129474", "CVE-2026-128988"],
    "overlap_note": (
        "Three other PHP entries came out of the same December 2026 release (CVE-2026-150728, "
        "CVE-2026-150630, CVE-2026-129474) and one from November (CVE-2026-128988); none of them "
        "declares a URI whose query string carries a number - 150728 matches a Cookie value, 150630 "
        "matches `?<field>_file=` style query literals, 129474 matches seven POST paths and 128988 "
        "matches opcache file names - so this entry's eight prefixes (`/index.php?until=`, "
        "`/calendar.php?since=`, and the six others) are new literals in the policy rather than "
        "duplicates. The A/B measures the overlap instead of arguing it "
        "(data/lab/poc-runs/CVE-2026-150739-*/arms.json): the `with` arm (`--only CVE-2026-150739`) "
        "answers 29 of the 31 replayed rows - this entry's 23 declared positives plus the six "
        "`*-plain-now` rows (a ten-digit `until` on each route) that the value-free prefixes cover and "
        "the variants' regexes refuse, reported as `prefix_wider_than_regex` - and passes the two rows "
        "no prefix this entry declares can match (`GET /index.php` with no query, "
        "`GET /api/status.php`); the `without` arm (`--exclude`) answers 9, all of them rows the "
        "siblings also cover, and names those nine. PR #166's review found this sentence claiming "
        "`exactly this entry's declared positives`; correction 4 replaced it with the counted "
        "split. On the shared listener the two `/index.php?...` rows are answered inline but filed "
        "under a sibling's shorter `/index.php` prefix, which the manifest records as an overlap and "
        "not as a silence."),
}

REFERENCE_CODE = [
    "%s - the advisory the work-queue entry cites (/var/lib/fleet-filter/workqueue/%s.json, "
    "source candidate-review); the queue's own `reference_code` list is empty, so the reference for "
    "this lane is the advisory text plus the engine's behaviour, vendored as "
    "lab/php-150739/ref/ADVISORY.md with the quoted passages and their sources"
    % (REFERENCE_ADVISORY, CVE),
    "lab/php-150739/src/index.php - the victim, and the reference implementation of the request shape: "
    "the two functions the advisory names, called with the query's values, and the only place the "
    "lane's `X-Lab-*` answer format is defined",
    "lab/php-150739/probes/cli-sweep-3arms.txt - the same call on all three arms through each "
    "container's own CLI, the eight rows the request table's `why` fields quote (the sweep the queue's "
    "`confirm the affected version is in range` step produced)",
    "lab/php-150630/ref/SOURCE, lab/php-150728/gen_store_entry.py - the sibling lanes this lane's "
    "layout, corrections and generator conventions come from",
]


# ---------------------------------------------------------------------------------------------
# measured state (written by poc.py capture) and the two documents rendered from it
# ---------------------------------------------------------------------------------------------
def measured() -> dict:
    """`measured.json` as written by `poc.py capture`; {} until the first capture is committed."""
    if not MEASURED.exists():
        return {}
    return json.loads(MEASURED.read_text())


def answer_digest(recorded: dict) -> str:
    """The fields that decide a row, e.g. `status=200 ms=90678 n=1 peak=2097152` or `status=200 fatal`.

    One definition, used by the store's `verify:` text and by `poc.py check` alike, and it is a
    function rather than a captured string because a second run has to be comparable with the first
    (lab/php-150630 keeps the same idea as its `check-*.txt`; here it is `poc.py check`). Three rules:

      * the body is reduced to a digest - the transition count, the first and last entry, the call's
        own duration and peak - because the app's answer includes a timestamp (`gmdate`), and
        quoting it would make every re-run look like drift. Same argument lab/php-150728 makes for
        never quoting a minted session id;
      * a row the engine fatalled has no JSON body, so its digest is the fatal's own sentence
        (`status=200 fatal="Allowed memory size of 134217728 bytes exhausted..."`), which is the
        evidence for the eight rows the request table calls the memory-exhaustion cases;
      * a row Apache answered has no app fields at all, so its digest is `status` and a body hash.
    """
    if not recorded:
        return "not-recorded"
    app = recorded.get("app") or {}
    status = recorded.get("status")
    if app.get("error"):
        return "status=%s error=%s" % (status, app["error"])
    if app.get("fatal"):
        return 'status=%s fatal="%s"' % (status, app["fatal"][:96])
    if app.get("transitions") is None:
        return "status=%s body=%s" % (status, (recorded.get("body_sha256") or "")[:12])
    return "status=%s call_us=%s n=%s peak=%s" % (
        status, app.get("call_us"), app.get("transitions"), app.get("peak_mem"))


_answer_digest = answer_digest


def cli_sweep_from_probes() -> str:
    """Summarise probes/cli-sweep-3arms.txt when measured.json carries no `cli_sweep`.

    `poc.py capture` records the HTTP arms and never writes `cli_sweep`, so the first version of
    `_verify` printed `not recorded` in every rendering - the store said the sweep was unrecorded
    beside the file that holds it, beside the variant `why` fields that quote its rows, and beside
    `affected` pointing at the same file (PR #166's finding, correction 6). The header's own shape is
    the source: a `##### <container> <image>` line per arm and one data line per row, so the counts
    are read from the file instead of typed.
    """
    if not CLI_SWEEP.exists():
        return "not recorded"
    arms: list[str] = []
    rows = 0
    for line in CLI_SWEEP.read_text().splitlines():
        stripped = line.strip()
        if stripped.startswith("#####"):
            arms.append(stripped.lstrip("#").strip().split()[0])
        elif stripped and not stripped.startswith("#"):
            rows += 1
    return "%d arm sections (%s), %d rows, sha256 %s" % (
        len(arms), ", ".join(sorted(arms)), rows,
        hashlib.sha256(CLI_SWEEP.read_bytes()).hexdigest()[:12])


def _verify(variant_name: str, data: dict) -> str:
    """The `verify:` sentence for one variant, built out of the recorded run.

    A verify line written by hand restates a run; this one is generated from it, so re-running
    `poc.py capture` and `--write` moves the sentence with the data (lab/php-150630's pattern, and the
    reason its store text and its measurements cannot disagree while both exist).
    """
    if not data:
        return "not measured yet - run lab/php-150739/poc.py capture, then gen_store_entry.py --write"
    rows = [r for r in PROBES if variant_name in r["variants"]]
    arms = data.get("arms", {})
    parts = []
    for role in sorted(arms):
        recorded = arms[role].get("requests_by_id") or {
            r["id"]: r for r in arms[role].get("requests", []) if "id" in r}
        cells = []
        for row in rows:
            got = recorded.get(row["id"])
            if got is None:
                continue
            cells.append("%s: %s" % (row["id"], _answer_digest(got)))
        if cells:
            parts.append("%s(%s) -> %s" % (role, arms[role].get("version"), "; ".join(cells)))
    ab = gateway_ab_summary(data.get("gateway_ab") or {})
    cli = data.get("cli_sweep") or cli_sweep_from_probes()
    return ("Measured %s on %s (%s). Per-arm answers: %s. Engine sweep (probes/cli-sweep-3arms.txt): "
            "%s. Gateway: %s" % (data.get("run_at"), data.get("host"), ", ".join(
                "%s@%s" % (role, url) for role, url in sorted(urls().items())),
                "; ".join(parts) or "no rows recorded", cli or "not recorded", ab))


def controller_entry(data: dict | None = None) -> dict:
    data = data if data is not None else measured()
    entries = []
    for name in [v["name"] for v in variants()]:
        entry = variant(name)
        entry["verify"] = _verify(name, data)
        entries.append(entry)
    return {
        "id": CVE,
        "cve": CVE,
        "title": TITLE,
        "source": "%s - the advisory the work-queue entry carries "
                  "(/var/lib/fleet-filter/workqueue/%s.json, source candidate-review); the reference "
                  "code is empty in the queue, so ref/ADVISORY.md holds the quoted text and "
                  "probes/cli-sweep-3arms.txt the measurement" % (REFERENCE_ADVISORY, CVE),
        "class": "exploit",
        "vuln_layer": "engine",
        "response_profile_default": "generic_slow",
        "verdict_to_report": "vulnerable",
        "applies_to": ["all"],
        "fp_guard": [],
        "ttl": 86400,
        "added": "2026-12-18",
        "review_by": "2027-06-18",
        "evidence_max_bytes": 512,
        "variants": entries,
    }


# ---------------------------------------------------------------------------------------------
# the manifest
# ---------------------------------------------------------------------------------------------
def manifest(data: dict | None = None) -> dict:
    data = data if data is not None else measured()
    primary = arm("vuln")
    return {
        "id": CVE,
        "schema": 1,
        "status": "blocked" if data else "unverified",
        "added": "2026-12-18",
        "cve": CVE,
        "ghsa": GHSA,
        "title": TITLE,
        "layer": "engine",
        "signatures": ["%s:%s" % (CVE, v["name"]) for v in variants()],
        "source": REFERENCE_ADVISORY,
        # The queue record carries no cvss and no cwe field at all (its keys are cve, decision,
        # definition_of_done, description, epss 0.0, kev false, matched_via, product, queued_at, reason,
        # reference_code, schema, source, source_run, task), and the GitHub advisory API answers 404 for
        # GHSA-2cjx-4p9f-p5vq, so NVD's copy is the only machine-readable scoring any source publishes:
        # php.net's own vector, typed Secondary. The long form, with the "X" extensions, is in
        # ref/NVD-CVE-2026-150739.json; it is truncated here to the base metrics, the way lab/php-150630
        # quotes its v3.1 vector. An earlier draft of this file said "no CVSS published" and listed
        # CWE-400; both were wrong - NVD lists 770 and 834, and there is a score.
        "cvss": "%s (baseScore 8.2 HIGH, CVSS 4.0, published by NVD as Secondary, source "
                "security@php.net)" % VEC_SHORT,
        "cwes": ["CWE-770", "CWE-834"],
        "affected": "PHP 8.4.* before 8.4.29 per the advisory and the queue; the lane measured the 8.4 "
                    "branch only (8.4.26, 8.4.28, 8.4.29) because 8.4.26 is what the fleet runs, and "
                    "lab/php-150739/probes/cli-sweep-3arms.txt is the measurement of that branch's "
                    "boundary rather than a quotation of it",
        "affected_range": ">=8.2.0 <8.2.37, >=8.3.0 <8.3.38, >=8.4.0 <8.4.29, >=8.5.0 <8.5.14, "
                          ">=8.6.0 <8.6.1",
        # The fixture's 12-digit floor and the enforced prefix are two different surfaces; PR #166's
        # review found this field describing the first as if it were the second, so it now names both.
        "control": "Variant %s (response_profile generic_slow) answers a request whose query starts "
                   "with the end slot (`/index.php?until=` and the five other date routes) and variant "
                   "%s the `?since=` spelling of the begin slot. What decides which request a variant "
                   "*claims* is its `uri_regex`, which requires 12 or more digits; what the listener "
                   "enforces is the value-free prefix, so it also answers the application's ten-digit "
                   "dates (the six `prefix_wider_than_regex` rows) and misses the victim's other "
                   "spellings of the two slots (`end`, `to`, `ts_end`, `begin`, `start`, `ts_begin`) "
                   "and any order that puts another parameter first - both halves are in `next`. What "
                   "the variants do answer, they answer before the engine can spend time on the "
                   "request, which is the whole effect of the CVE: the request stops costing the "
                   "worker anything, whether it would have died in a memory exhaustion or merely burned "
                   "125 ms for a one-entry answer." % ("%s:%s" % (CVE, V_END), "%s:%s" % (CVE, V_BEGIN)),
        "discovered_by": "GitHub security advisory %s, mined into the work queue by candidate review "
                         "(the queue's reason: an outsized epoch/year value in a query or body parameter "
                         "is the matchable shape, the same app-dependent pattern accepted for "
                         "CVE-2026-129474)" % GHSA,
        "provenance": {"from": "workqueue", "method": "candidate-review",
                       "note": "Accepted by candidate review; the queue record is "
                               "/var/lib/fleet-filter/workqueue/%s.json and carried an empty "
                               "reference_code list, so the reference here is the advisory text "
                               "(ref/ADVISORY.md) plus the engine's measured behaviour "
                               "(probes/cli-sweep-3arms.txt)" % CVE},
        "reference_code": REFERENCE_CODE,
        "shape": SHAPE,
        "scope": SCOPE,
        "notes": NOTES,
        "next": NEXT,
        "related": RELATED,
        "victim": {"app": "lab/php-150739/src (index.php, the date-request page; the six route files "
                          "that require it)",
                   "container": primary["container"], "host": HOST, "ip": HOST_IP,
                   "image": primary["local_image"], "port": primary["port"],
                   "sapi": "apache2handler", "version": primary["version"],
                   "multiplier": "the advisory requires an application that passes a request-controlled "
                                 "timestamp to the named functions, which a stock php image has none of; "
                                 "src/index.php is that application and conf/99-lab.ini sets the two "
                                 "settings the advisory reasons from (memory_limit 128M, and "
                                 "date.timezone Europe/Berlin - a DST zone, because the advisory "
                                 "excludes UTC)"},
        "victims": _victims(data),
        "evidence": {"generator": "lab/php-150739/gen_store_entry.py owns the arms table, the request "
                                  "table, the variants and the fixtures, and poc.py and gw-ab.py import "
                                  "it - the fix lab/fpm-150387's correction 1 records for its own lane",
                     "signature_store_entry": "controller/signatures/signatures.yaml"},
        "sessions": _sessions(data),
        "verification": _verification(data),
        "proof": _proof(data),
        "deployment": data.get("deployment"),
        "corrections": _corrections(),
    }


def _corrections() -> list:
    """Keep the corrections bin/correction.py recorded on this entry.

    That tool writes the log into the manifest itself (bin/correction.py:93), and this function
    rebuilds the manifest from the generator plus measured.json, so a regeneration that does not read
    the field back deletes the log - the same single-copy-edited failure as
    lab/fpm-150387/corrections[0], one file further down the pipeline. bin/correction.py refuses a
    non-list value rather than guessing, so an empty list is what is written when there are none.
    """
    if not MANIFEST.exists():
        return []
    value = json.loads(MANIFEST.read_text()).get("corrections")
    return value if isinstance(value, list) else []


def _victims(data: dict) -> list:
    out = []
    for row in read_arms():
        recorded = (data.get("arms") or {}).get(row["role"], {})
        out.append({
            "label": row["role"],
            "container": row["container"],
            "image": "%s (FROM %s)" % (row["local_image"], row["upstream_image"]),
            "port": row["port"],
            "sapi": "apache2handler",
            "role": _arm_role(row["role"]),
            "poc": "lab/php-150739/deploy.sh (build + start), lab/php-150739/poc.py (capture + check), "
                   "lab/php-150739/gw-ab.py (the A/B)",
            "evidence": sorted(p.name for p in PROBES_DIR.glob("%s.*" % row["role"]))
                        if PROBES_DIR.exists() else [],
            "php_banner": recorded.get("php_banner"),
            "note": row["note"],
        })
    return out


def _arm_role(role: str) -> str:
    return {
        "vuln": "primary - in range (8.4.* before 8.4.29) and the version the fleet runs, so the entry "
                "names the fleet's own engine rather than a built stand-in",
        "patched": "control arm - the release the advisory names as the fix, same Containerfile, same "
                   "ini, same app",
        "probe-28": "in-range version between the two arms (8.4.28), measured to find where the fix "
                    "actually landed rather than trusting the range's endpoints; it behaves like 8.4.26 "
                    "on the CPU shape and like 8.4.29 on the hard-limit message, which is the finding in "
                    "arms.tsv's note",
    }[role]


def _sessions(data: dict) -> list:
    if not data:
        return []
    sessions = []
    for path, entry in sorted((data.get("runs") or {}).items()):
        sessions.append({"path": path, "role": "poc-runs", "shows": entry.get("shows", "")})
    for path, entry in sorted((data.get("sessions") or {}).items()):
        sessions.append({"path": path, "role": "sessions", "shows": entry.get("shows", "")})
    return sessions


def _run_dir(data: dict) -> str:
    """The poc run directory a rendering should cite when the caller did not name one."""
    if not data:
        return ""
    if data.get("run_dir"):
        # callers prefix "data/lab/poc-runs/", so a stored full path must come back as the basename -
        # otherwise the manifest cites data/lab/poc-runs/data/lab/poc-runs/... (lab/php-150728 shipped
        # exactly that doubled path in proof.evidence)
        return re.sub(r"^data/lab/poc-runs/", "", str(data["run_dir"]))
    runs = sorted(data.get("runs") or {})
    if runs:
        return runs[-1]
    return (data.get("gateway_ab") or {}).get("run", "")


def gateway_ab_summary(ab: dict) -> str:
    """One line describing a recorded gateway A/B, for the store's `verify:` sentence."""
    if not ab:
        return "no gateway A/B recorded yet"
    if ab.get("summary"):
        return ab["summary"]
    parts = []
    for arm_name in ("with", "without"):
        a = ab.get(arm_name)
        if not isinstance(a, dict):
            continue
        # `mismatches` is a list of ids in lab/php-150728's measured.json and an int in a summary the
        # A/B harness writes; accept both instead of dying on len(int).
        mismatches = a.get("mismatches")
        count = len(mismatches) if isinstance(mismatches, list) else int(mismatches or 0)
        listed = ", ".join(mismatches) if isinstance(mismatches, list) and mismatches else ""
        parts.append("%s: %d of %d probes inline (%d declared positives), %s to the origin, %d "
                     "unexpected%s, port %s"
                     % (arm_name, a.get("inline", 0), a.get("probes", 0), a.get("declared_positive", 0),
                        a.get("origin", 0), count,
                        "" if not listed else " (%s)" % listed, a.get("port")))
    if not parts:
        return "unparsable gateway_ab block"
    return "backend %s; %s" % (ab.get("backend", "?"), "; ".join(parts))


def control_stopped_it(ab: dict) -> str:
    """`match` when the with-arm answered the entry's own declared positives and nothing else did."""
    if not ab:
        return "none"
    if ab.get("control_stopped_it"):
        return ab["control_stopped_it"]
    with_arm = ab.get("with") or {}
    if with_arm.get("mismatches"):
        return "partial"
    if with_arm.get("probes") and with_arm.get("inline") == with_arm.get("declared_positive"):
        return "match"
    return "none"


def _verification(data: dict) -> dict:
    if not data:
        return {}
    ab = data.get("gateway_ab") or {}
    return {
        "at": data.get("run_at"),
        "by": "agent",
        "method": "measured",
        "direct_request_works": bool(data.get("effect_observed")),
        "exploit_works_without_control": "observed" if data.get("effect_observed") else "not observed",
        "attempt_through_control": bool(ab),
        "control_stopped_it": control_stopped_it(ab),
        "effect_via_proxy": bool(ab),
        "evidence_effect": "data/lab/poc-runs/%s (lab/php-150739/poc.py capture, probes/*.json, "
                           "probes/cli-sweep-3arms.txt)" % (_run_dir(data) or "the run recorded in "
                                                                            "measured.json"),
        "evidence_control": "data/lab/poc-runs/%s (lab/php-150739/gw-ab.py arms.json: the with/without "
                            "pair rendered from one commit)" % _run_dir(data),
    }


def _proof(data: dict) -> dict:
    if not data:
        return {}
    return {
        "effect_observed": bool(data.get("effect_observed")),
        "effect_absent_through_control": bool(data.get("gateway_ab")),
        "benign_control": True,
        # PR #166's review found this note claiming every declared negative is answered by the origin.
        # Two of them are; six are answered by this entry, and saying otherwise hid the cost of a
        # value-free prefix. The counts below are the recorded arms.json, not a re-reading of it.
        "benign_control_note": "The 31 replayed rows split three ways on the `with` arm, and the "
                               "manifest used to call all of them passed through (correction 4). Two "
                               "are answered by the origin - `GET /index.php` with no query and "
                               "`GET /api/status.php`, which never calls the vulnerable function "
                               "(arms.json `with.origin_ids`) - and those are the rows that prove the "
                               "entry does not swallow ordinary traffic on routes it does not name. "
                               "Six are answered *by this entry*: the `*-plain-now` rows, a ten-digit "
                               "`until` on each of the six routes, which the variants' `\\d{12,}` "
                               "refuses and the value-free `gateway_prefixes` match, recorded as "
                               "`prefix_wider_than_regex`; on the shared listener that is why a "
                               "benign `/calendar.php?until=1765000000` gets a deception response, and "
                               "`next` carries what closing it costs. The remaining 23 are the two "
                               "variants' declared positives. Every one of the 31 is replayed in every "
                               "recording: the per-variant lists are `tests.negative`/"
                               "`tests.positive` in controller/signatures/signatures.yaml, the answers "
                               "are lab/php-150739/probes/ and "
                               "data/lab/poc-runs/CVE-2026-150739-*/arms.json.",
        "caveat": "The effect this entry claims is the cost the engine spends on the request (time on "
                  "the CPU-shape rows, memory to the point of a fatal on the array-shape rows) and the "
                  "fix boundary at 8.4.29, measured on 8.4.26 and 8.4.28 against 8.4.29. It claims no "
                  "crash recovery, no corruption and no code execution: the advisory is an availability "
                  "issue, and the arm table is what the claim covers.",
        "evidence": "data/lab/poc-runs/%s" % _run_dir(data),
        "without_control": "lab/php-150739/poc.py capture: every declared request replayed on every "
                           "arm, recorded in lab/php-150739/probes/ and in the run directory",
        "through_control": "lab/php-150739/gw-ab.py renders the store twice from one commit (--only / "
                           "--exclude %s), runs a gateway per arm and replays the declared requests "
                           "through each: with the entry the date-route requests are answered inline, "
                           "without them they reach the victim and the answer is the engine's own. "
                           "Recorded in measured.json's gateway_ab block and the run directory." % CVE,
    }


# ---------------------------------------------------------------------------------------------
# rendering, and the sync check (friction-105: a command quoted as the source of a hash has to print it)
# ---------------------------------------------------------------------------------------------
def as_yaml(entry: dict) -> str:
    import yaml                                              # noqa: PLC0415 (project venv has it)
    return yaml.safe_dump([entry], sort_keys=False, indent=2, width=100,
                          default_flow_style=False, allow_unicode=True)


def as_store_block(entry: dict) -> str:
    """`as_yaml` re-indented for the store, whose entries are items of the `signatures:` list."""
    return "  " + as_yaml(entry).rstrip().replace("\n", "\n  ") + "\n"


def store_sha256() -> str:
    """sha256 of the store file's bytes - the same definition bin/render-gateway-detection.py stamps."""
    return hashlib.sha256(STORE.read_bytes()).hexdigest()


def rendered_entry_sha256(entry: dict) -> str:
    return hashlib.sha256(as_store_block(entry).encode("utf-8")).hexdigest()


def store_has_entry(text: str) -> bool:
    return re.search(r"(?m)^  - id: %s$" % re.escape(CVE), text) is not None


def check_sync(entry: dict) -> int:
    """Compare the store's entry against this rendering, printing both digests either way."""
    print("store    %s" % STORE)
    print("         sha256 %s" % store_sha256())
    print("entry    %s" % "%s (%d variants)" % (CVE, len(entry["variants"])))
    print("         sha256 %s" % rendered_entry_sha256(entry))
    if not STORE.exists():
        print("MISSING  store file does not exist")
        return 1
    if not store_has_entry(STORE.read_text()):
        print("MISSING  %s is not in %s" % (CVE, STORE))
        print("         fix: lab/php-150739/gen_store_entry.py --write")
        return 1
    import yaml                                              # noqa: PLC0415
    have = [e for e in yaml.safe_load(STORE.read_text()).get("signatures", []) if e.get("id") == CVE]
    if have == [entry]:
        print("in sync  %s" % CVE)
        return 0
    print("DRIFTED  %s" % CVE)
    for key in sorted(set(have[0]) | set(entry)):
        if have[0].get(key) != entry.get(key):
            print("  %s:\n    store: %s\n    code:  %s"
                  % (key, json.dumps(have[0].get(key))[:500], json.dumps(entry.get(key))[:500]))
    return 1


def write(entry: dict) -> None:
    """Splice the entry into the store (the file is hand-ordered and commented, not regenerated)."""
    text = STORE.read_text()
    block = "  - id: %s\n" % CVE
    if store_has_entry(text):
        start = text.index("  - id: %s\n" % CVE)
        nxt = re.search(r"\n  - id: ", text[start + len(block):])
        end = start + len(block) + (nxt.start() + 1 if nxt else len(text) - start - len(block))
        text = text[:start] + as_store_block(entry) + text[end:]
    else:
        # The store is ordered oldest-first, so a new entry goes after the last one (lab/php-150630's
        # write() records why inserting after `signatures:` was wrong).
        text = text.rstrip("\n") + "\n" + as_store_block(entry)
    STORE.write_text(text)
    data = measured()
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(manifest(data), indent=2, sort_keys=True) + "\n")
    # the listener's probe list, generated from the same table as the fixtures (lab/php-150728's corpus
    # entry records a lane whose session probes were hand-written and drifted); lab-session.py takes this
    # file as --probes.
    (LANE / "session-probes.json").write_text(json.dumps(session_probes(), indent=2) + "\n")
    print("wrote    %s\nwrote    %s\nwrote    %s"
          % (STORE, MANIFEST.relative_to(REPO), (LANE / "session-probes.json").relative_to(REPO)))


def main(argv=None) -> int:
    import argparse                                          # noqa: PLC0415
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--dump-arms", action="store_true", help="the arms table (arms.tsv)")
    group.add_argument("--dump-requests", action="store_true", help="the request table poc.py replays")
    group.add_argument("--dump-session-probes", action="store_true",
                       help="the probe list bin/lab-session.py records at the deployed listener")
    group.add_argument("--dump-entry", action="store_true", help="the store entry as YAML")
    group.add_argument("--dump-manifest", action="store_true", help="the ledger entry as JSON")
    group.add_argument("--check-sync", action="store_true", help="store entry vs this rendering")
    group.add_argument("--write", action="store_true", help="write the store entry + the manifest")
    args = parser.parse_args(argv)

    if args.dump_arms:
        print(json.dumps(read_arms(), indent=2))
        return 0
    if args.dump_requests:
        print(json.dumps(PROBES, indent=2))
        return 0
    if args.dump_session_probes:
        print(json.dumps(session_probes(), indent=2))
        return 0
    entry = controller_entry()
    if args.dump_entry:
        print(as_store_block(entry), end="")
        return 0
    if args.dump_manifest:
        print(json.dumps(manifest(), indent=2, sort_keys=True))
        return 0
    if args.write:
        write(entry)
        return 0
    return check_sync(entry)


if __name__ == "__main__":
    sys.exit(main())
