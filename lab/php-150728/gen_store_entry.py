#!/usr/bin/env python3
"""CVE-2026-150728 - one file owns the arms table, the request table, the variants and both documents.

Why a generator instead of a hand-written store entry and manifest
------------------------------------------------------------------
`lab/fpm-150387/corrections[0]` records the failure this pattern exists to prevent: the lane's
payload table existed twice, once in `poc.py` and once in the store entry, one of them was edited, and
nothing noticed. `lab/php-150630/gen_store_entry.py` is that lane's answer and this is ours: the arms
come from `arms.tsv`, the requests from `PROBES` below, the variants from the `variants` field of each
request, the store entry from `controller_entry()`, the manifest from `manifest()`, and every other
tool (`poc.py`, `gw-ab.py`, `gen_session_probes.py`) imports this file instead of restating anything.

What is measured and what is asserted
-------------------------------------
The store entry's `verify:` text is generated from `measured.json`, which `poc.py capture` writes.
That is deliberate: a `verify:` sentence written by hand is a claim about a run, and a run re-recorded
is a claim re-made. `gen_store_entry.py --check-sync` therefore compares the store against *this
rendering* (and prints both digests on the passing and the failing path, which is friction-105's rule
that a command quoted as the source of a number has to print it).

Run it
------
    ./gen_store_entry.py --dump-arms           # arms.tsv as data
    ./gen_store_entry.py --dump-requests       # every request poc.py replays, with its variant
    ./gen_store_entry.py --dump-entry          # the store entry as YAML
    ./gen_store_entry.py --check-sync          # store vs this rendering; prints store + entry sha256
    ./gen_store_entry.py --write               # write the store entry and the manifest
    FF_STORE=/tmp/other.yaml ./gen_store_entry.py --check-sync    # audit another store
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import sys
from pathlib import Path

LANE = Path(os.path.dirname(os.path.abspath(__file__)))
REPO = LANE.parent.parent
CVE = "CVE-2026-150728"
GHSA = "GHSA-8mvj-9vcm-2r68"
ARMS_TSV = LANE / "arms.tsv"
MEASURED = LANE / "measured.json"
PROBES_DIR = LANE / "probes"
MANIFEST = REPO / "lab" / "exploits" / CVE / "manifest.json"
STORE = Path(os.environ.get("FF_STORE") or (REPO / "controller" / "signatures" / "signatures.yaml"))
REFERENCE_ADVISORY = "https://github.com/advisories/%s" % GHSA

HOST = "ff-apache02"
HOST_IP = "10.20.0.226"

# The two variant names. See the comment on VARIANTS for why the family is split in two and not into
# eight, and why a second directory name is measured at all.
V_X = "sid_x_traversal"
V_LAB = "sid_lab_traversal"

TITLE = (
    "PHP's session files handler builds - and stats - the file path a supplied session ID names "
    "before it validates that ID's characters, so with session.use_strict_mode=1 a Cookie header of "
    "`PHPSESSID=x/../../<file>` answers whether that file exists outside the session directory"
)

# ---------------------------------------------------------------------------------------------
# the arms: one row per container, in arms.tsv, read here and by deploy.sh and by nothing else
# ---------------------------------------------------------------------------------------------
def read_arms() -> list[dict]:
    """`arms.tsv` as data. Columns: role version upstream_image local_image container port lab_ini.

    The file carries a commented header block and a column-name row, and both have to be dropped
    before the rows are read: reading the header row as an arm is the bug lab/php-150185/deploy.sh
    records (the loop runs, every iteration after the first does nothing, and the exit status is 0).
    """
    lines = [line for line in ARMS_TSV.read_text().splitlines() if line.strip() and not line.startswith("#")]
    rows = list(csv.reader(lines[1:], delimiter="\t"))
    arms = []
    for row in rows:
        row = [cell.strip() for cell in row]
        if len(row) != 7:
            raise SystemExit("%s: expected 7 tab-separated columns, got %d in %r" % (ARMS_TSV, len(row), row))
        arms.append(dict(zip(
            ("role", "version", "upstream_image", "local_image", "container", "port", "lab_ini"), row)))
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
# the request table: every Cookie value this lane replays, which variant claims it, and why it exists
# ---------------------------------------------------------------------------------------------
# A `Cookie:` header value is the whole indicator for this CVE, so the request table *is* the fixture
# table. Each row names the variant whose header_value literal the value contains (a variant's
# `tests.header_positive` is generated from these rows, and poc.py sends exactly these rows), plus the
# rows the variants must NOT match.
#
# `kind`:
#   positive  a Cookie value one of the variants matches, and which was measured on every arm;
#   negative  a Cookie value no variant matches (an ordinary session id, a differently-named session
#             cookie) - the half that stops "the rule answers everything" looking like a correct rule;
#   surface   a request whose answer comes from Apache rather than PHP, recorded because the lab's own
#             configuration (a session directory inside the docroot) is a claim that needs a row.
#
# `app_sees`: the field of the victim's JSON answer this row is about, so poc.py records the right
# field per row instead of dumping everything and hoping a reader finds the discriminator.
PROBES: list[dict] = [
    {"id": "no-cookie", "method": "GET", "path": "/index.php", "cookie": None, "kind": "surface",
     "variants": [],
     "why": "the app's own answer with nothing to exploit: session_start()=true, a generated id, no "
            "warning - the baseline every other row on the same arm is read against"},
    {"id": "sess-present", "method": "GET", "path": "/index.php", "cookie": "PHPSESSID=present",
     "kind": "negative", "variants": [],
     "why": "an ordinary session id: exists, valid characters, accepted on every arm (id_equals_"
            "supplied=true). The honest cookie, and the fixture a rule that matched every cookie would fail"},
    {"id": "sess-missing", "method": "GET", "path": "/index.php", "cookie": "PHPSESSID=missing",
     "kind": "negative", "variants": [],
     "why": "a valid id whose file does not exist. The answer is what strict mode does with an unknown "
            "id and it is NOT the CVE - the CVE needs the path to be outside save_path - but it is the "
            "half of the pair every positive row is compared against"},
    {"id": "sess-other-name", "method": "GET", "path": "/index.php",
     "cookie": "SESS-ID=x/../../index.php", "kind": "negative", "variants": [],
     "why": "the same traversal payload under a session cookie name PHP was not configured with "
            "(session.name=PHPSESSID), so PHP ignores it and the payload never reaches the handler. The "
            "variant names `PHPSESSID=`, and this row is the evidence that it names the right header"},
    {"id": "x-dotdot", "method": "GET", "path": "/index.php", "cookie": "PHPSESSID=x/..",
     "kind": "positive", "variants": [V_X],
     "why": "the shortest Cookie value the reference's payload shape allows: sess_x exists (the app "
            "plants it), so `/..` resolves and the stat happens. This is the literal the variant matches"},
    {"id": "x-dotdot-slash", "method": "GET", "path": "/index.php", "cookie": "PHPSESSID=x/../",
     "kind": "positive", "variants": [V_X],
     "why": "trailing-slash spelling of the same read; a second byte string the matcher sees, recorded "
            "because a signature that only matched the exact PoC string would miss it"},
    {"id": "x-up2", "method": "GET", "path": "/index.php", "cookie": "PHPSESSID=x/../../",
     "kind": "positive", "variants": [V_X],
     "why": "`/../../` from the save_path dir: resolves to the grandparent (/var/www), which exists, so "
            "the oracle answers about a *directory* outside the session directory"},
    {"id": "x-up2-index.php", "method": "GET", "path": "/index.php",
     "cookie": "PHPSESSID=x/../../index.php", "kind": "positive", "variants": [V_X],
     "why": "the reference test's own probe (`probe('x/../../' . basename(__FILE__))`) with save_path "
            "and the target in one directory, which is exactly how ref/GHSA-8mvj-9vcm-2r68.phpt sets it "
            "up; on 8.4.26 the answer is a failed session_start(), on 8.4.29 it is a new session id"},
    {"id": "x-up2-missing", "method": "GET", "path": "/index.php", "cookie": "PHPSESSID=x/../../missing",
     "kind": "positive", "variants": [V_X],
     "why": "the negative half of the oracle pair: the same traversal aimed at a name that does not "
            "exist. On a vulnerable engine it answers *differently from* the row above; on a patched one "
            "it answers identically. The pair is the finding, not either row"},
    {"id": "x-up2-index.php-in-jar", "method": "GET", "path": "/index.php",
     "cookie": "sid=1; PHPSESSID=x/../../index.php", "kind": "positive", "variants": [V_X],
     "why": "the payload inside a real cookie jar, which is how a browser or a curl cookie engine sends "
            "it. Records the containment rule: the gateway's header_value matcher tests the whole Cookie "
            "header value, so this matches the same literal the bare form does"},
    {"id": "lab-dotdot", "method": "GET", "path": "/index.php", "cookie": "PHPSESSID=lab/..",
     "kind": "positive", "variants": [V_LAB],
     "why": "the second known directory. The gateway matches literals, so an entry that named only "
            "`x/..` would claim the single token the PoC used; measuring a second directory name is what "
            "turns `x` into `<session file, escaped with ../>`"},
    {"id": "lab-up2-index.php", "method": "GET", "path": "/index.php", "cookie": "PHPSESSID=lab/../../index.php",
     "kind": "positive", "variants": [V_LAB],
     "why": "the reference probe shape, replayed through the second directory"},
    {"id": "lab-up2-missing", "method": "GET", "path": "/index.php", "cookie": "PHPSESSID=lab/../../missing",
     "kind": "positive", "variants": [V_LAB],
     "why": "the negative half of the second pair, for the same reason x-up2-missing exists next to "
            "x-up2-index.php"},
    {"id": "sessions-dir-over-http", "method": "GET", "path": "/sessions/sess_present", "cookie": None,
     "kind": "surface", "variants": [],
     "why": "the lab's own layout, checked rather than asserted: save_path lives in the docroot because "
            "the reference test puts it next to the file it probes, and conf/apache-lab.conf denies that "
            "directory over HTTP so the lab does not hand out session files for free. The 403 is also "
            "the answer an unpatched engine's leak cannot be confused with"},
]


def probe_requests() -> list[dict]:
    return PROBES


def request_target(request: dict) -> str:
    """`GET /index.php` - the way the 150630 lane names a request in its evidence files."""
    return "%s %s" % (request["method"], request["path"])


# The four client addresses, with the meaning bin/lab-session.py gives them: the attacker, a bystander
# that must stay clean while the attacker is not, and the address the signature A/B probes come from so
# that a quarantine caused by the entry under review cannot be confused with the attacker's history.
SESSION_SOURCES = {"baseline": "127.0.0.4", "signature": "127.0.0.3", "exploit": "127.0.0.1",
                   "after": "127.0.0.1"}


def session_probes() -> list[dict]:
    """The probe list `bin/lab-session.py` records at the deployed listener, generated from `PROBES`.

    A path-signature's session can ask for the claimed paths and nothing else; this entry matches a
    header, so its session has to ask for the *same path* with the right and the wrong Cookie and let the
    difference be the measurement. That is also why the file is generated rather than hand-written: the
    fixtures in `PROBES` and the requests recorded at the listener must be the same list (the defect
    lab/fpm-150387 records as its correction 1 is a lane whose A/B table and store table drift apart).

    The groups carry the usual meaning (lab/php-150185/session-probes.json):

      * `baseline`  - the `surface` rows, from a bystander address: requests this entry cannot match,
        recorded before anything malicious so a later quarantine is attributable to the exploit and not
        to the source's history;
      * `signature` - every declared row of the table, positives and negatives alike, from the address
        the signature A/B reserves (127.0.0.3), so the recorded set is exactly the set the store claims;
      * `exploit`   - the two requests the upstream tests make their case with, from the attacker;
      * `after`     - a benign request from the now-classed attacker (is the source itself dripped?) and
        the same from the bystander (is the class per source, as the gateway's model says?).
    """
    positives = [p for p in PROBES if p["kind"] == "positive"]
    negatives = [p for p in PROBES if p["kind"] == "negative"]
    surfaces = [p for p in PROBES if p["kind"] == "surface"]
    by_id = {p["id"]: p for p in PROBES}
    probes: list[dict] = []

    def add(group: str, probe: dict, note: str, source: str | None = None) -> None:
        entry = {"group": group, "source": source or SESSION_SOURCES[group],
                 "method": probe["method"], "path": probe["path"], "ua": "curl/8.18.0", "note": note}
        if probe["cookie"]:
            entry["headers"] = ["Cookie: %s" % probe["cookie"]]
        probes.append(entry)

    for probe in surfaces:
        add("baseline", probe,
            "baseline from a bystander address: %s, a request this entry cannot match, so it must reach "
            "the origin - the negative half of the claim, recorded before the positive ones "
            "(lab/php-150728/probes/ holds what each arm answers)" % request_target(probe))

    for probe in positives:
        add("signature", probe,
            "CVE-2026-150728 %s (tier 1), a declared positive fixture: Cookie `%s`. lab/php-150728"
            "/probes/ records the answer on each arm; through the listener the same request is answered "
            "from the signature instead of reaching the engine."
            % ("/".join(probe["variants"]), probe["cookie"]))
    for probe in negatives:
        add("signature", probe,
            "CVE-2026-150728, a declared negative (%s): %s. The entry must answer it the way the store "
            "says it does - for the two `header_only` rows the sibling entry's literal answers it, which "
            "is the overlap the manifest records rather than a silence "
            % (probe["id"], request_target(probe)))

    for probe in (by_id["x-up2-index.php"], by_id["lab-up2-index.php"]):
        add("exploit", probe,
            "the exploit request from the attacker address: upstream's test probe `%s` (GHSA-8mvj-9vcm-2"
            "r68-cookie.phpt), which on 8.4.26 answers whether the target file exists and here is "
            "answered inline before the engine is asked" % probe["cookie"])

    add("after", by_id["no-cookie"],
        "the attacker's own benign request after the exploit: if the class quarantines the source this "
        "is dripped too, which is the cost of the control and is recorded rather than argued",
        source=SESSION_SOURCES["exploit"])
    add("after", by_id["no-cookie"],
        "the bystander's second request: proves the class was per source and not global",
        source=SESSION_SOURCES["baseline"])
    return probes


# ---------------------------------------------------------------------------------------------
# the variants, generated from the request table (never written twice - see the module docstring)
# ---------------------------------------------------------------------------------------------
def variant(name: str) -> dict:
    """One variant = one `Cookie:` header value literal, plus the fixtures that prove it.

    Two variants rather than one regex or eight entries, for the reason CVE-2026-133469 writes down for
    its own two spellings ("a separate variant rather than one regex alternation because that is what
    both renderers can express: the gateway takes a literal, the Apache renderer takes `==`
    comparisons"). `PHPSESSID=x/..` is a substring of every `x/..*` spelling in the request table, and
    `PHPSESSID=lab/..` of every `lab/..*` spelling, so two literals cover the measured set.

    The second directory is not decoration. CVE-2026-133469's rule is "declare what was seen; a spelling
    nobody observed is a hypothesis, not a fixture" - `lab/..` was not observed upstream, but it is not
    a hypothesis either: it is planted in the app (`src/index.php`'s `fixtures()`), measured on all four
    arms, and recorded in `probes/`. An entry that matched only the PoC's own token `x` would be a
    signature for one string, and lab/php-139934 and lab/xo-133469 both show what that costs.
    """
    rows = [r for r in PROBES if name in r["variants"]]
    positives = sorted({r["cookie"] for r in rows})
    # A negative fixture has to miss *this* variant's literal. The other variants' literals are the
    # strongest negatives available (they are real payloads, not padding), so they come first.
    others = sorted({r["cookie"] for r in PROBES
                     if r["cookie"] and name not in r["variants"] and r["kind"] != "surface"})
    return {
        "name": name,
        "tier": [1, 2],
        "match": {"header": "Cookie", "header_value": positives[0]},
        "response_profile": "generic_slow",
        "verdict_to_report": "vulnerable",
        "tests": {"header_positive": positives, "header_negative": others},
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
SHAPE = """The indicator is one header value, so the lane is small on purpose: one victim application
(lab/php-150728/src/index.php), one Apache config fragment (conf/apache-lab.conf), one Containerfile
parameterised by `ARG PHP_VERSION` and `ARG LAB_INI`, and four arms built from them. The two variants
are the two session-ID directory names this lane measured (`x`, the reference test's own, and `lab`),
and nothing else: the entry does not claim "any PHPSESSID", which is the site-wide-pattern rule, and it
does not claim the session IDs PHP itself generates - those are 32 hex characters and match neither
literal."""

SCOPE = """The claim is an apache2handler PHP whose session save_path is a plain directory and whose
session.use_strict_mode is 1 - which is not the default and not what the stock image ships, so the arm
table carries an explicit `lab_ini` column and the fleet arm exists to show what the default is. The
CVE is in ext/session, so any SAPI that reads sessions from files is in range; this lane measured only
apache2handler, which is what the fleet fronts, and lab/php-150630/probes/sapi.json already records
that the fleet's PHP hosts are apache2handler and fpm. The entry does not claim a CLI or PHP-FPM
measurement for this CVE, and `next` says what would be needed to extend it."""

NOTES = """Three things in this lane are worth more than the advisory's two sentences, and all three are
recorded in the lane's files rather than only here.

The first is that `session.use_strict_mode=1` is the precondition and not the default. The advisory
says so in one clause ("with session.use_strict_mode enabled, which is not the default") and the
official php:*-apache images ship it off, so an arm built from the image with no ini change answers the
traversal cookie with `session_start()=false` and the "Session ID is too long or contains illegal
characters" warning for *every* traversal value, existing target or not - which looks like the bug from
both sides and is not: with strict mode off the answer cannot depend on the file's existence because the
engine never asks. The lane therefore builds two arms from one version (8.4.26 with conf/99-strict-on.ini
and with conf/99-strict-off.ini) so the oracle is measured against its own precondition, and the store
entry's verify text quotes the pair. The same class of wall is what lab/php-150630 records for
`opcache.enable=0` and lab/fpm-150387 for `pm.status_path`: the advisory assumes a setting the image does
not ship.

The second is that the vulnerable answer is only half of the evidence. One response to one traversal
cookie proves nothing on its own, because on a patched engine that same request also gets an uninteresting
answer (`session_start()=true` plus a freshly generated id). The finding is the *pair*: two Cookie values
that differ only in whether the file the traversal lands on exists (`x/../../index.php` and
`x/../../missing`, both with `sess_x` planted by the app) get different answers on 8.4.26 and 8.4.28 and
the same answer on 8.4.29. `poc.py` records whole pairs and `measured.json` stores them as
`probe_pair` rows, so the entry cannot claim the leak from one row and cannot quietly lose the control.

The third is that the reference test suite disagrees with the work-queue about the affected range, and
the source settles it. The queue and the GitHub advisory name only `php/php >= 8.4.0, < 8.4.29`; the fix
is in every branch of the December 2026 release - verified tag by tag in `ext/session/mod_files.c` and
tabulated in `lab/php-150728/ref/FIX-BRANCHES.md` - and the two fix shapes differ (8.2/8.3 call the
`char *` validator, 8.4.29+ validate the whole `zend_string`, which is the embedded-NUL half of the bug).
The entry's `affected_range` is the five-package range the source shows, with that reasoning written next
to it instead of a copied string."""

NEXT = [
    "the fix's `php_session_valid_key_ex()` half - validating the whole zend_string, which is what an "
    "embedded NUL used to hide - is exercised here through the shape the .phpt files use (a traversal id) "
    "and through the CLI matrix, but not through a request whose Cookie value carries a NUL after "
    "percent-encoding. A second fixture set for `PHPSESSID=x%00../`-shaped values on the same four arms "
    "is the next measurement; it belongs to the same signature, not to a new one.",
    "PHP-FPM hosts are in range by the source (`ext/session`, not the SAPI) but were not measured. The "
    "lane to extend is lab/fpm-150387's: it already runs 8.4.26 and 8.4.29 pools on a network, and "
    "`gen_store_entry.py` there would need the same request table rather than a second opinion of it.",
    "`applies_to: [all]` means this rule fires on every host in the fleet, including the non-PHP ones "
    "whose apps use their own session cookie names. The measurement here is one victim host "
    "(ff-apache02, four arms) plus this host's listener; the negatives are the six Cookie spellings the "
    "lane can actually produce on that app (the store lists them per variant). A second host running a "
    "non-PHP app, or a per-host applies_to as lab/dotnet-142748 has, is how the claim gets wider.",
]

RELATED = {
    "siblings": ["CVE-2026-150630", "CVE-2026-128988", "CVE-2026-150387", "CVE-2026-133469"],
    "overlap_note": (
        "Three other PHP entries came out of the same December 2026 release (CVE-2026-150630, "
        "CVE-2026-150387, CVE-2026-128988) and none of them declares a Cookie header_value: they match "
        "request targets, this one matches a header value, which is why it is a separate entry rather "
        "than a variant added to one of them (the shape CVE-2026-133469 set for header-value entries: "
        "one entry per CVE, one variant per literal). The existing PHPSESSID-side coverage is "
        "CVE-2026-109618's upload-progress body marker, which matches `upload_progress_` in a POST body "
        "and so never sees a GET's Cookie header - the gap candidate review's reason names.\n"
        "  The A/B measured the overlap rather than arguing it (data/lab/poc-runs/CVE-2026-150728-*"
        "/arms.json). On the `with` arm (`--only CVE-2026-150728`) the gateway answers exactly the nine "
        "declared positive requests inline and passes the other five to the origin, so the block on a "
        "positive row is attributable to this entry and nothing else. On the `without` arm "
        "(`--exclude`) four of those five are also answered inline, because `/index.php` is a literal "
        "the sibling PHP entries already declare - the same overlap lab/php-150630 records for its own "
        "/index.php. So on this host the rule's real addition is the header shape wherever it appears, "
        "not a new path: every measured victim path was already covered by a path rule, and what was "
        "not covered was any request whose only offence is a traversal session ID in a Cookie. The one "
        "row no other entry declares, `GET /sessions/sess_present`, is answered by the origin on both "
        "arms - 403 from Apache - which is what a request outside every rule's set looks like here."),
}

REFERENCE_CODE = [
    "%s - the advisory, and the source of `lab/php-150728/ref/GHSA-8mvj-9vcm-2r68.patch` (the upstream "
    "fix commit 8d80d694ebabd677e3fe66cf14626931e5901751); `ref/SOURCE` records where each ref file came "
    "from and `ref/FIX-BRANCHES.md` records which tags carry the fix" % REFERENCE_ADVISORY,
    "lab/php-150728/ref/GHSA-8mvj-9vcm-2r68.phpt, -cookie.phpt, -destroy.phpt - the three tests the "
    "patch ships. These are the reference exploit: the fix's own tests are the PoC, because the CVE is a "
    "behaviour difference rather than a crash, so `src/cli-probe.php` runs their --FILE-- bodies and "
    "poc.py compares the output against their --EXPECT-- blocks",
    "lab/php-150728/src/cli-probe.php - the reference tests, one --section= per process (the .phpt "
    "contract), with the two substitutions its header lists",
    "lab/php-150728/src/index.php - the victim the request table is written against, and the file that "
    "plants the fixtures (`fixtures()`), which is where `sess_x` and `sess_lab` come from",
    "lab/php-150630/ref/SOURCE, lab/fpm-150387/gen_store_entry.py - the sibling lanes this lane's "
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


def _verify(variant_name: str, data: dict) -> str:
    """The `verify:` sentence for one variant, built out of the recorded run.

    A verify line written by hand restates a run; this one is generated from it, so re-running
    `poc.py capture` and `--write` moves the sentence with the data (the pattern lab/php-150630 uses and
    the reason its store text and its measurements cannot disagree while both exist).
    """
    if not data:
        return "not measured yet - run lab/php-150728/poc.py capture, then gen_store_entry.py --write"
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
    cli = "; ".join(data.get("cli_summary", {}).get(role, "") for role in sorted(arms))
    ab = gateway_ab_summary(data.get("gateway_ab") or {})
    return ("Measured %s on %s (%s). Per-arm answers: %s. Reference tests (src/cli-probe.php): %s. "
            "Gateway: %s" % (data.get("run_at"), data.get("host"), ", ".join(
                "%s@%s" % (role, url) for role, url in sorted(urls().items())), "; ".join(parts),
                cli or "not recorded", ab))


def answer_digest(recorded: dict) -> str:
    """The fields of a recorded answer that decide a row: `status=200 start=false id=empty warn=2`.

    One definition, used by the store's `verify:` text and by `poc.py check` alike, and it is a function
    rather than a captured string because the second run of a lane has to be comparable with the first
    (lab/php-150630 keeps the same idea as `check-*.txt`; here it is `poc.py check`). Two details:

    * the session id is reported as `supplied`/`minted`/`empty`, never as its value - a minted id is
      random, so quoting it would make every re-run look like drift (this is what the reference test
      prints as `session_id() === $_COOKIE['PHPSESSID']`, and the same reason the .phpt compares them);
    * a row Apache answered (the 403 on the sessions directory) has no session fields at all, so its
      digest is its status and body digest - still the same function, so "the answer" means one thing.
    """
    session = recorded.get("session")
    if not session:
        return "status=%s body=%s" % (recorded.get("status"), (recorded.get("body_sha256") or "")[:12])
    supplied = session.get("id_equals_supplied")
    id_state = "empty" if not session.get("session_id") else ("supplied" if supplied else "minted")
    warnings = session.get("warnings")
    count = len(warnings) if isinstance(warnings, list) else session.get("warning_count")
    return "status=%s start=%s id=%s warn=%s" % (
        recorded.get("status"), session.get("session_start"), id_state, count)


# Kept for callers that used the private name before the digest gained the status/body branch.
_answer_digest = answer_digest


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
                  "code is the upstream fix and its tests, vendored into lab/php-150728/ref/"
                  % (REFERENCE_ADVISORY, CVE),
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
        "cvss": "6.1 MEDIUM (CVSS:3.1, the vector the GitHub advisory GHSA-8mvj-9vcm-2r68 publishes; "
                "the work-queue record carries no cvss field, so the score here comes from the advisory)",
        "cwes": ["CWE-200", "CWE-22"],
        "affected": "PHP 8.4.* before 8.4.29 per the advisory and per the work queue; the fix is in every "
                    "branch of the December 2026 release, verified tag by tag in ext/session/mod_files.c "
                    "(lab/php-150728/ref/FIX-BRANCHES.md), so the range below is the source's, not a copy",
        "affected_range": ">=8.2.0 <8.2.37, >=8.3.0 <8.3.38, >=8.4.0 <8.4.29, >=8.5.0 <8.5.14, "
                          ">=8.6.0 <8.6.1",
        "control": "Variant %s (response_profile generic_slow) answers a request whose Cookie carries a "
                   "session ID of the shape `%s`; variant %s answers the second measured directory name. "
                   "Both answer the request before the engine can stat a path it was never told about, "
                   "which is the whole effect of the CVE (the request stops being a read primitive)."
                   % ("%s:%s" % (CVE, V_X), "PHPSESSID=x/..", "%s:%s" % (CVE, V_LAB)),
        "discovered_by": "GitHub security advisory %s, mined into the work queue by candidate review "
                         "(the queue's reason: the trigger is a session ID containing directory traversal "
                         "in the Cookie header, and header/header_value variants are supported and already "
                         "used by CVE-2026-133469, unlike the existing PHPSESSID-side entries which match "
                         "the upload-progress body marker only)" % GHSA,
        "provenance": {"from": "workqueue", "method": "candidate-review",
                       "note": "Accepted by candidate review in the run logged at "
                               "/var/lib/fleet-filter/candidate-review/20261217T153837Z.log; the queue "
                               "record is /var/lib/fleet-filter/workqueue/%s.json and carried no "
                               "reference_code, so the reference here is the upstream patch and its three "
                               ".phpt tests" % CVE},
        "reference_code": REFERENCE_CODE,
        "shape": SHAPE,
        "scope": SCOPE,
        "notes": NOTES,
        "next": NEXT,
        "related": RELATED,
        "victim": {"app": "lab/php-150728/src (index.php, the session-diagnostics page; cli-probe.php, "
                          "the reference tests as a script)",
                   "container": primary["container"], "host": HOST, "ip": HOST_IP,
                   "image": primary["local_image"], "port": primary["port"],
                   "sapi": "apache2handler", "version": primary["version"],
                   "multiplier": "the advisory assumes `session.use_strict_mode=1`, which the base image "
                                 "ships off; conf/99-strict-on.ini sets it, and conf/99-strict-off.ini is "
                                 "kept as a second arm on the same version so the precondition is measured "
                                 "rather than assumed (see notes and lab/php-150728/probes/)"},
        "victims": _victims(data),
        "evidence": {"generator": "lab/php-150728/gen_store_entry.py owns the arms table, the request "
                                  "table, the variants and the fixtures, and poc.py and gw-ab.py import it "
                                  "- the fix lab/fpm-150387's correction 1 records for its own lane",
                     "signature_store_entry": "controller/signatures/signatures.yaml"},
        "sessions": _sessions(data),
        "verification": _verification(data),
        "proof": _proof(data),
        "deployment": data.get("deployment"),
    }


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
            "poc": "lab/php-150728/deploy.sh (build + start), lab/php-150728/poc.py (capture + check), "
                   "lab/php-150728/gw-ab.py (the A/B)",
            "evidence": sorted(p.name for p in (PROBES_DIR).glob("%s.*" % row["role"]))
                        if PROBES_DIR.exists() else [],
            "php_banner": recorded.get("php_banner"),
            "strict_mode": recorded.get("strict_mode"),
        })
    return out


def _arm_role(role: str) -> str:
    return {
        "vuln": "primary - in range (8.4.26 < 8.4.29), built with the ini the CVE needs (strict mode on)",
        "patched": "control arm - the release the advisory names as the fix, same Containerfile, same ini",
        "fleet": "the image default (use_strict_mode off) on the vulnerable version: the arm that shows "
                 "the precondition, and the configuration a PHP host in the fleet actually runs",
        "probe-28": "in-range version between the two arms (8.4.28), to measure the range rather than "
                    "infer it from the endpoints",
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


def _bare_run_dir(value: str) -> str:
    """Normalise a run-directory value to the name only, without the `data/lab/poc-runs/` prefix.

    `poc.py capture` records `run_dir` as the full relative path while every caller of `_run_dir`
    formats it as `data/lab/poc-runs/%s`; passing the value through verbatim published
    `data/lab/poc-runs/data/lab/poc-runs/CVE-...` in PR #165's manifest (verified 63396606).
    Stripping the prefix here keeps the fact single regardless of which shape measured.json carries.
    """
    prefix = "data/lab/poc-runs/"
    return value[len(prefix):] if value.startswith(prefix) else value


def _run_dir(data: dict) -> str:
    """The poc run directory a rendering should cite when the caller did not name one.

    `poc.py capture` records its runs under `runs` (and `gw-ab.py` records its own in `gateway_ab.run`);
    a manifest rendered from a measured.json with no `run_dir` key used to print
    `data/lab/poc-runs/ (lab/php-150728/gw-ab.py arms.json...)` - a path with the run missing from it.
    Deriving it from the table the tools actually write keeps one fact instead of two.
    """
    if not data:
        return ""
    if data.get("run_dir"):
        return _bare_run_dir(data["run_dir"])
    runs = sorted(data.get("runs") or {})
    if runs:
        return _bare_run_dir(runs[-1])
    return _bare_run_dir((data.get("gateway_ab") or {}).get("run", ""))


def gateway_ab_summary(ab: dict) -> str:
    """One line describing a recorded gateway A/B, for the store's `verify:` sentence.

    `gw-ab.py` writes `summary` itself; this renders the older shape (per-arm counters, no label) so a
    run recorded before that field existed still reads as what it measured instead of falling back to
    "no gateway A/B recorded yet" next to a manifest that points at the run.
    """
    if not ab:
        return "no gateway A/B recorded yet"
    if ab.get("summary"):
        return ab["summary"]
    parts = []
    for arm in ("with", "without"):
        a = ab.get(arm)
        if not isinstance(a, dict):
            continue
        parts.append("%s: %d of %d probes inline (%d declared positives), %d to the origin, %d "
                     "unexpected%s, port %s"
                     % (arm, a.get("inline", 0), a.get("probes", 0), a.get("declared_positive", 0),
                        a.get("origin", 0), len(a.get("mismatches") or []),
                        "" if not a.get("mismatches") else " (%s)" % ",".join(a["mismatches"]),
                        a.get("port")))
    if not parts:
        return "unparsable gateway_ab block"
    return "backend %s; %s" % (ab.get("backend", "?"), "; ".join(parts))


def control_stopped_it(ab: dict) -> str:
    """`match` when the with-arm answered the entry's own declared positives and nothing else did.

    The manifest asks *how* the control stopped the exploit, not whether a gateway was up: the answer is
    `match` when every declared positive came back as the entry's inline response with no unexpected row,
    and `none` while no A/B exists. The `partial` case (some declared positives inline, others answered
    by a different entry) is not claimed here because this lane's run had none.
    """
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
        "evidence_effect": "data/lab/poc-runs/%s (lab/php-150728/poc.py capture, probes/*.json)"
                           % (_run_dir(data) or "the run recorded in measured.json"),
        "evidence_control": "data/lab/poc-runs/%s (lab/php-150728/gw-ab.py arms.json: the with/without "
                            "pair rendered from one commit)" % _run_dir(data),
    }


def _proof(data: dict) -> dict:
    if not data:
        return {}
    return {
        "effect_observed": bool(data.get("effect_observed")),
        "effect_absent_through_control": bool(data.get("gateway_ab")),
        "benign_control": True,
        "benign_control_note": "The declared negatives (an ordinary session id, a valid id whose file is "
                               "absent, and the same payload under a cookie name PHP was not configured "
                               "with) are replayed in every recording and are answered by the origin, not "
                               "by this entry - the list is in each variant's tests.header_negative and the "
                               "per-arm answers are in lab/php-150728/probes/.",
        "caveat": "The effect this entry claims is the read primitive (the engine's answer depends on a "
                  "file outside the session directory) and the fix boundary, measured on 8.4.26 and "
                  "8.4.28 against 8.4.29. It claims no crash, no corruption and no code execution: the "
                  "advisory is a path-existence leak, and the arm table is what the claim covers.",
        "evidence": "data/lab/poc-runs/%s" % _run_dir(data),
        "without_control": "lab/php-150728/poc.py capture: every declared request replayed on every arm, "
                           "recorded in lab/php-150728/probes/ and in the run directory",
        "through_control": "lab/php-150728/gw-ab.py renders the store twice from one commit (--only / "
                           "--exclude %s), runs a gateway per arm and replays the declared requests "
                           "through each: with the entry the Cookie-targeting requests are answered "
                           "inline, without them they reach the victim and the answer is the engine's own. "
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
        print("         fix: lab/php-150728/gen_store_entry.py --write")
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
    print("wrote    %s\nwrote    %s" % (STORE, MANIFEST.relative_to(REPO)))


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
