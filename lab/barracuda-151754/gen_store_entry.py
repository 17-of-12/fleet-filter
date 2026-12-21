#!/usr/bin/env python3
r"""Everything this lane knows about CVE-2026-151754, in one importable table.

    the store entry          `render_entry()` -> the YAML block in controller/signatures/signatures.yaml
    the victim's routes      `app/routes.json`, `app/arms/{vuln,patched}.json`, `app/mailq/*`
    the probes               `PROBES` / `session-probes.json` for bin/lab-session.py
    the request shapes       `ROUTES`, which is also what the container serves

Why one file (`lab/php-151055/gen_store_entry.py`, `lab/micollab-146888/gen_store_entry.py`): the
store entry, the running container and the recorded session used to be three hand-written copies of
the same table, and `bin/store-sync.py` exists because they drifted (friction-159). Here the app is
generated from this file, so the image cannot answer with something the entry does not declare, and
`--check-sync` compares the committed store entry against this derivation.

What the vendor publishes, and what this lane infers
---------------------------------------------------
Barracuda's advisory (trust.barracuda.com/security/cve-2026-151754) and the Mandiant disclosure
(MNDT-2026-0059, the queue's `reference_code`) both describe the vulnerable thing as *a component of
the ESG web interface that reads the appliance's own log files* and never name a URL. No exploit
code is published for this CVE. The path in this entry's prefixes is therefore derived, and the
derivation is recorded rather than implied:

  * the only published checker for this CVE -
    https://github.com/Orideum-Inc/VULDEC202026SCAN (the spelling the GitHub API answers 200 for;
    `VULDEC2026SCAN`, the form the published brief uses, is 404 - checked 2026-12-21) - vendored at
    `lab/barracuda-151754/ref/check-barracuda-esg-cve-2026-151754.sh` - fingerprints the ESG web UI
    by matching the string `cgi-mod/index.cgi` in the
    body served on 8000/443/80/8443, so `/cgi-mod/` is the real web-interface directory;
  * the November CVE on the same appliance (CVE-2026-116606, whose exploit the vendor's own advisory
    names) is `POST /cgi-mod/index.cgi`, the same directory;
  * the vulnerable component is the mail-log view, and the request that triggers it names one log
    entry. `mailq.cgi?mailid=<field>` is the spelling this lane uses, and `ROUTES` below is the whole
    set of request shapes that claim covers. The name of the script is the inferred part; the
    directory, the endpoint's purpose and the parameter's role are quoted from the sources above.

The parameter value is the payload because the payload *is* the log field: the advisory's chain is
"put crafted content into the logs, then trigger the component that reads them", so the value the
attacker puts in a mail field is the string the endpoint interpolates into the command.
"""

import argparse
import datetime
import json
import os
import sys

try:
    import yaml
except ImportError:  # pragma: no cover - the gate's interpreter always has PyYAML
    yaml = None

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")

CVE = "CVE-2026-151754"
LANE = "lab/barracuda-151754"
TITLE = ("Barracuda ESG mail-log endpoint /cgi-mod/mailq.cgi interpolates a mail-log field into an "
         "unquoted shell command, so `mailid=$(id)` executes as the web worker (MNDT-2026-0059, "
         "BNSF-40690, CVE-2026-151754)")
ADVISORY = "https://trust.barracuda.com/security/cve-2026-151754"
MANDIANT = "https://github.com/mandiant/Vulnerability-Disclosures/blob/master/2026/MNDT-2026-0059.md"
KEV = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-151754"
REF_CHECKER = "https://github.com/Orideum-Inc/VULDEC202026SCAN"
REF_CHECKER_FILE = "%s/ref/check-barracuda-esg-cve-2026-151754.sh" % LANE
CVSS = ("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N = 9.2 (NVD, "
        "CVSS:3.1 9.8 AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H); CISA KEV added 2026-12-17, "
        "remediation due 2026-12-20; CWE-78 (+CWE-306, the endpoint also skips authentication)")

# The two arms. One Containerfile, one app, two arm specs; the fields that differ are the version
# string the appliance would print and whether the endpoint quotes what it interpolates - which is
# exactly what the vendor's fix (BNSF-40690 in 9.4.0.033) is: the patch quoted the value.
ARMS = {
    "vuln": {
        "arm": "vuln",
        "role": "primary",
        "version": "9.4.0.032",
        "image": "localhost/ff-barracuda-151754:9.4.0.032-vuln",
        "container": "ff-barracuda-151754-vuln",
        "host": "ff-apache02",
        "ip": "10.20.0.226",
        "port": "8174",
        "sapi": "python-httpd",
        "quote": False,
        "banner": "Barracuda Email Security Gateway 9.4.0.032",
        "note": ("the build immediately before the fixed release, so it is inside NVD's range "
                 "(`all versions before 9.4.0.033`) and adjacent to the fix; the endpoint "
                 "interpolates the mailid value into the command unquoted, which is the CWE-78 half "
                 "of the advisory"),
    },
    "patched": {
        "arm": "patched",
        "role": "control arm",
        "version": "9.4.0.033",
        "image": "localhost/ff-barracuda-151754:9.4.0.033-patched",
        "container": "ff-barracuda-151754-patched",
        "host": "ff-apache02",
        "ip": "10.20.0.226",
        "port": "8175",
        "sapi": "python-httpd",
        "quote": True,
        "banner": "Barracuda Email Security Gateway 9.4.0.033",
        "note": ("the release the vendor names as the fix (firmware 9.4.0.033, patch BNSF-40690); "
                 "the same app and the same route set with `quote: true`, so the value reaches "
                 "`cat` as a filename instead of as shell syntax - which is the fix the patch "
                 "shipped, and it is why the patched arm answers the same requests with a `cat:` "
                 "error instead of executing them"),
    },
}

VARIANTS = ("esg_mail_log_route", "esg_mail_log_command_payload")
ENDPOINT = {"path": "/cgi-mod/mailq.cgi", "param": "mailid", "template": "cat /var/log/mailq/{value}"}

# The mail-log entries the image ships, so `cat` has something to print and the honest request has a
# recorded answer. One line per entry, in the appliance's own log format.
MAILQ = {
    "1001": "2026-12-19T21:04:11Z qmqd: accepted id=1001 from=203.0.113.7 rcpt=<research@example.org> size=4821",
    "1002": "2026-12-19T21:09:52Z qmqd: accepted id=1002 from=198.51.100.24 rcpt=<ops@example.org> size=1593",
    "1003": "2026-12-19T21:14:07Z qmqd: delivered id=1003 to=mx2.internal size=1593",
}

def xml_escape(text):
    """The escaping app/maillogd.py applies inside <output>, so an expectation matches the bytes."""
    return (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


# The request table. One row per request shape the entry declares, with the answer each arm is
# expected to give; the container serves these bytes and poc.py asserts against them.
#
# `kind`:
#   static    an app page whose body is recorded verbatim (the app answers from the table)
#   endpoint  the mail-log endpoint with an honest value (the app runs the command it always runs)
#   exploit   the mail-log endpoint with a value that carries shell syntax
#
# `expect[arm]` is what that arm answers: `status`, plus `body` (exact, for static rows) or
# `contains` / `not_contains` (for rows whose answer the app computes), plus timing bounds when the
# proof is timing.
ROUTES = [
    {"method": "GET", "request": "/", "declared_by": [], "kind": "static",
     "static": {"status": 302, "headers": {"Location": "/cgi-mod/index.cgi"},
                "body": ""},
     "expect": {"vuln": {"status": 302}, "patched": {"status": 302}}},
    {"method": "GET", "request": "/cgi-mod/index.cgi", "declared_by": [], "kind": "static",
     "static": {"status": 200, "headers": {"Content-Type": "text/html; charset=UTF-8"},
                "body": ("<!DOCTYPE html>\n<html><head><title>Barracuda Email Security Gateway</title>"
                         "</head><body><h1>Barracuda Email Security Gateway</h1>\n"
                         "<!-- cgi-mod/index.cgi -->\n</body></html>\n")},
     "expect": {"vuln": {"status": 200}, "patched": {"status": 200}}},
    {"method": "GET", "request": "/favicon.ico", "declared_by": [], "kind": "static",
     "static": {"status": 404, "headers": {"Content-Type": "text/plain; charset=UTF-8"},
                "body": "not found\n"},
     "expect": {"vuln": {"status": 404}, "patched": {"status": 404}}},
    {"method": "GET", "request": "/cgi-mod/mailq.cgi", "declared_by": ["esg_mail_log_route"],
     "kind": "endpoint",
     "expect": {"vuln": {"status": 400, "contains": ["mailid"]},
                "patched": {"status": 400, "contains": ["mailid"]}}},
]
for _mailid in sorted(MAILQ):
    ROUTES.append({
        "method": "GET", "request": "/cgi-mod/mailq.cgi?mailid=%s" % _mailid,
        "declared_by": ["esg_mail_log_route"], "kind": "endpoint", "value": _mailid,
        "expect": {"vuln": {"status": 200, "contains": [xml_escape(MAILQ[_mailid])]},
                   "patched": {"status": 200, "contains": [xml_escape(MAILQ[_mailid])]}},
    })

# The exploit rows: the same endpoint with a value that is the payload. Every family is present in
# both the raw and the percent-encoded spelling, because the encoded one is what the wire carries and
# the raw one is what the log line stores - the pair is what the gateway has to match (an entry that
# only matched one of the two is the mistake lab/fpm-150387's correction 1 records).
# (family, raw spelling, encoded spelling, what the vuln arm's body must contain, what the patched
# arm's body must not contain). Every row of this table is measured by poc.py on both arms and the
# recorded answers are compared with the expectation, so a lane that shipped a body the table does not
# predict fails the gate instead of shipping a green run nobody read (lab/fpm-150387 correction 1).
#
# The vuln arm's answer to `$(id)` is `cat: can't open '/var/log/mailq/uid=0(root)': No such file or
# directory` (plus one line per remaining word of `id`'s output): the executed command's output ends up
# *inside the filename*, which is the proof that a shell ran it. The patched arm's answer names the
# literal (`cat: can't open '/var/log/mailq/$(id)'`), which is the proof that it did not.
PAYLOAD_ROWS = [
    ("command substitution", "$(id)", "%24%28id%29", ["uid=0(root)"], ["uid=0(root)"]),
    ("backticks", "`id`", "%60id%60", ["uid=0(root)"], ["uid=0(root)"]),
    ("command chaining", "x;id", "x%3Bid", ["uid=0(root)"], ["uid=0(root)"]),
]
for _family, _raw, _encoded, _vuln_contains, _patched_absent in PAYLOAD_ROWS:
    for _spelling in sorted({_raw, _encoded}):
        ROUTES.append({
            "method": "GET", "request": "/cgi-mod/mailq.cgi?mailid=%s" % _spelling,
            "family": _family,
            "declared_by": ["esg_mail_log_route", "esg_mail_log_command_payload"],
            "kind": "exploit", "value": _spelling,
            "expect": {"vuln": {"status": 200, "contains": _vuln_contains},
                       "patched": {"status": 200, "contains": ["/var/log/mailq/"],
                                   "not_contains": _patched_absent}},
        })
# The timing row: `$(sleep 1)` costs the vulnerable arm a second and the patched arm nothing, which is
# the shape of the evidence lab/micollab-146888 uses - the answer alone cannot tell a fixed app from a
# sleeping one, the clock can.
ROUTES.append({
    "method": "GET", "request": "/cgi-mod/mailq.cgi?mailid=%24%28sleep%201%29",
    "family": "timing", "declared_by": ["esg_mail_log_route", "esg_mail_log_command_payload"],
    "kind": "exploit", "value": "%24%28sleep%201%29",
    "expect": {"vuln": {"status": 200, "min_ms": 900},
               "patched": {"status": 200, "contains": ["/var/log/mailq/"], "max_ms": 400}},
})

REFERENCE_REQUEST = "GET /cgi-mod/mailq.cgi?mailid=%24%28id%29"

# The fixtures each variant declares. `positive` entries are the requests a rule must answer;
# `negative` entries are the requests it must leave alone (both have to exist per variant -
# bin/exploit-status.py refuses a variant whose tests block is empty).
FIXTURES = {
    "esg_mail_log_route": {
        # Written as two alternatives rather than the `^(?:path\?*)?$` shape the older entries use:
        # `(?:\?.*)?` is a quantified group closed under another quantifier, which
        # bin/render-signature-rules.py:redos_assessment refuses outright (its words: "quantified
        # group inside another quantifier (e.g. (a+)+)"). Most shipped entries escape that gate only
        # because tests/unit/test_render_rules.py:266 extracts with `uri_regex:\s*\"?([^\"'\n]+)\"?`,
        # which on a single-quoted value captures the space after the colon and assesses nothing -
        # the same loophole lab/php-150630/gen_store_entry.py:193 records. This value is unquoted (a
        # leading `^` forces nothing, and PyYAML leaves it bare), so it is assessed, and the first
        # version of this entry failed the gate for it. The two-alternative form accepts exactly the
        # same set - the endpoint with or without a query - and has no group to nest.
        "uri_regex": r"^/cgi\-mod/mailq\.cgi$|^/cgi\-mod/mailq\.cgi\?.*$",
        "gateway_prefixes": ["/cgi-mod/mailq.cgi"],
        "positive": [r["request"] for r in ROUTES if "esg_mail_log_route" in r["declared_by"]],
        "negative": ["/", "/cgi-mod/index.cgi", "/index.cgi", "/app/reporting", "/favicon.ico",
                     "/cgi-mod/", "/mailq.cgi", "/app/mailq"],
    },
    "esg_mail_log_command_payload": {
        "uri_regex": (r"^/cgi\-mod/mailq\.cgi\?mailid="
                      r"(?:%24%28id%29|\$\(id\)|%60id%60|`id`"
                      r"|x%3Bid|x;id|%24%28sleep%201%29)$"),
        "gateway_prefixes": ["/cgi-mod/mailq.cgi?mailid="],
        "positive": [r["request"] for r in ROUTES if "esg_mail_log_command_payload" in r["declared_by"]],
        "negative": ["/cgi-mod/mailq.cgi", "/cgi-mod/mailq.cgi?mailid=1001",
                     "/cgi-mod/mailq.cgi?mailid=1002", "/cgi-mod/mailq.cgi?mailid=1003",
                     "/cgi-mod/index.cgi", "/favicon.ico"],
    },
}


def arm_spec_path(arm):
    return os.path.join(HERE, "app", "arms", "%s.json" % arm)


def routes_path():
    return os.path.join(HERE, "app", "routes.json")


def request_target(route):
    """The request-target to put on the wire for a route (the table stores it ready-made)."""
    return route["request"]


def wire_target(target):
    """Percent-encode the characters curl refuses to send raw, without touching existing escapes."""
    out, encode = [], {" ": "%20"}
    for char in target:
        out.append(encode.get(char, char))
    return "".join(out)


def static_rows(arm):
    """The (method, request, status, headers, body) rows the app answers verbatim."""
    return [dict(method=r["method"], request=r["request"], status=r["static"]["status"],
                 headers=r["static"].get("headers", {}), body=r["static"]["body"])
            for r in ROUTES if r["kind"] == "static"]


def variant_document():
    """The app-side route document: every route plus the arm specs the container is built from."""
    return {
        "cve": CVE,
        "generated_by": "%s/gen_store_entry.py" % LANE,
        "endpoint": ENDPOINT,
        "routes": [{"method": r["method"], "request": r["request"], "declared_by": r["declared_by"],
                    "kind": r["kind"]} for r in ROUTES],
    }


def arm_documents():
    """Per-arm app specs: the arm's identity, the endpoint config and the recorded static answers."""
    out = {}
    for arm, spec in ARMS.items():
        out[arm] = {
            "arm": arm,
            "cve": CVE,
            "version": spec["version"],
            "banner": spec["banner"],
            "endpoint": dict(ENDPOINT, quote=spec["quote"]),
            "static": static_rows(arm),
            "rows": [{"method": r["method"], "request": r["request"], "kind": r["kind"],
                      "declared_by": r["declared_by"], "expect": r["expect"][arm]}
                     for r in ROUTES],
        }
    return out


def write_app():
    """Write app/routes.json, app/arms/*.json and app/mailq/* from the tables above."""
    os.makedirs(os.path.join(HERE, "app", "arms"), exist_ok=True)
    os.makedirs(os.path.join(HERE, "app", "mailq"), exist_ok=True)
    with open(routes_path(), "w", encoding="utf-8") as handle:
        json.dump(variant_document(), handle, indent=2, sort_keys=True)
        handle.write("\n")
    for arm, document in arm_documents().items():
        with open(arm_spec_path(arm), "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2, sort_keys=True)
            handle.write("\n")
    for mailid, line in MAILQ.items():
        with open(os.path.join(HERE, "app", "mailq", mailid), "w", encoding="utf-8") as handle:
            handle.write(line + "\n")
    write_arms_tsv()


# ---------------------------------------------------------------------------
# the store entry
# ---------------------------------------------------------------------------

def variant_block(name):
    fixtures = FIXTURES[name]
    tests = {"positive": fixtures["positive"], "negative": fixtures["negative"]}
    tier = [1, 2] if name == "esg_mail_log_route" else [1]
    block = {
        "name": name,
        "tier": tier,
        "match": {"uri_regex": fixtures["uri_regex"]},
        "gateway_prefixes": fixtures["gateway_prefixes"],
        "response_profile": "generic_slow",
        "verdict_to_report": "absent",
        "tests": tests,
        "apache_inline": ("RewriteCond %%{REQUEST_URI} %s\n"
                          "RewriteRule .* - [S=1]         # placeholder; real rule set generated by "
                          "controller\n" % fixtures["uri_regex"]),
    }
    return block


def entry(verify=None):
    """The store entry as a dict, from the tables above (and the measured `verify:` text)."""
    return {
        "id": CVE,
        "cve": CVE,
        "title": TITLE,
        "source": ("%s - the vendor advisory; %s - the MNDT-2026-0059 disclosure the work-queue entry "
                   "carries as its reference_code; %s - the CISA KEV entry; %s - the only published "
                   "checker for this CVE, vendored in the lane (its web-UI fingerprint, "
                   "`cgi-mod/index.cgi`, is where the `/cgi-mod/` path in these prefixes comes from; "
                   "the advisory names no URL)"
                   % (ADVISORY, MANDIANT, KEV, REF_CHECKER)),
        "class": "exploit",
        "vuln_layer": "app",
        "response_profile_default": "generic_slow",
        "verdict_to_report": "absent",
        "applies_to": ["all"],
        "fp_guard": [],
        "ttl": 86400,
        "added": datetime.date(2026, 12, 21).isoformat(),
        "review_by": datetime.date(2027, 6, 21).isoformat(),
        "evidence_max_bytes": 512,
        "variants": [variant_block(name) for name in VARIANTS],
    }


def render_entry(verify=None):
    """The YAML text of the entry, byte-stable so `--check-sync` can compare it to the store."""
    document = entry(verify)
    text = yaml.safe_dump(document, sort_keys=False, width=200, allow_unicode=True)
    return text


def render_entry_block(verify=None):
    """The entry as the store writes it: a list item under `signatures:`, so indented by two.

    `render_entry` dumps the mapping (`id: ...`); the store keeps entries as list items (`- id: ...`),
    so a fresh insert that pasted the mapping straight in produced `signatures: {id: ...}` - a mapping
    where every reader expects a list (the store then "had" 15 entries, all of them the keys of this
    one entry, and tests/unit/test_signatures.py died with `TypeError: string indices must be
    integers`). Prefixing every line, including the folded scalar continuations, is the only correct
    way to re-indent a YAML block.
    """
    lines = render_entry(verify).rstrip("\n").split("\n")
    return "".join("  - %s\n" % lines[0] if index == 0 else "    %s\n" % line
                   for index, line in enumerate(lines))


def read_store(path=STORE):
    with open(path, encoding="utf-8") as handle:
        document = yaml.safe_load(handle)
    return document.get("signatures", []) or []


def store_entry(path=STORE):
    for existing in read_store(path):
        if existing.get("id") == CVE:
            return existing
    return None


def add_to_store(path=STORE, verify=None):
    """Insert (or replace) this entry in the store, preserving the rest of the file byte-for-byte."""
    block = render_entry_block(verify)
    existing = store_entry(path)
    with open(path, encoding="utf-8") as handle:
        body = handle.read()
    header, _, signatures = body.partition("signatures:\n")
    if not _:
        raise SystemExit("gen_store_entry: %s has no `signatures:` line" % path)
    if existing is None:
        new_body = "%ssignatures:\n\n%s\n%s" % (header, block.rstrip("\n"), signatures.strip("\n"))
        if signatures.strip("\n"):
            new_body = "%ssignatures:\n\n%s\n\n%s\n" % (header, block.rstrip("\n"),
                                                            signatures.strip("\n"))
    else:
        # Replace the existing entry's own text with the re-rendered one, keeping siblings intact.
        start = body.index("\n  - id: %s\n" % CVE)
        end = _entry_end(body, start + 1)
        # `body[end:]` starts at the next sibling's "- " (the offset excludes the newline that ended
        # this entry's last line), so the newline has to come from the block: without it the store
        # parses as `apache_inline: '...'  - id: CVE-2026-151070` and every reader of the store dies
        # with a ScannerError on a file the writer produced.
        new_body = body[:start + 1] + block.rstrip("\n") + "\n" + body[end:]
    return new_body


def _entry_end(body, first_line):
    """The offset just past the entry that starts on `first_line`: the next sibling or file end."""
    lines = body[first_line:].split("\n")
    for index, line in enumerate(lines[1:], start=1):
        if line.startswith("  - ") and not line.startswith("    "):
            return first_line + len("\n".join(lines[: index])) + 1
    return len(body)


def write_store(path=STORE, verify=None):
    # Render first, then open: `with open(path, "w") as h: h.write(add_to_store(path))` truncates the
    # store before the call reads it, so the write would empty the file and then crash on the empty
    # document (the shape of friction-157's "exit 0 having done nothing", one step earlier).
    rendered = add_to_store(path, verify)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(rendered)


def check_sync(path=STORE):
    """0 when the store's copy of this entry equals the derivation; 1 with the drift lines."""
    existing = store_entry(path)
    if existing is None:
        print("DRIFT: %s is not in %s" % (CVE, path))
        return 1
    derived = entry()
    problems = []
    for key in ("id", "cve", "title", "source", "class", "vuln_layer", "verdict_to_report",
                "response_profile_default", "applies_to", "ttl", "evidence_max_bytes"):
        if existing.get(key) != derived.get(key):
            problems.append("field %s differs from the derivation" % key)
    by_name = dict((v.get("name"), v) for v in existing.get("variants", []) or [])
    for variant in derived["variants"]:
        got = by_name.get(variant["name"])
        if got is None:
            problems.append("variant %s is missing from the store" % variant["name"])
            continue
        for field in ("tier", "match", "gateway_prefixes", "tests", "response_profile",
                      "verdict_to_report"):
            if got.get(field) != variant[field]:
                problems.append("variant %s.%s differs from the derivation"
                                % (variant["name"], field))
    extra = sorted(set(by_name) - set(VARIANTS))
    if extra:
        problems.append("store declares variants this lane does not: %s" % ", ".join(extra))
    if problems:
        for problem in problems:
            print("DRIFT: %s" % problem)
        return 1
    print("in-sync: %s (%d variants)" % (CVE, len(derived["variants"])))
    return 0


# ---------------------------------------------------------------------------
# the probe list for bin/lab-session.py (the recorded session artefact)
# ---------------------------------------------------------------------------

ARMS_TSV_COLUMNS = ("arm", "label", "image", "container", "host", "ip", "port", "sapi", "note")


def arms_tsv_text():
    """The arms.tsv render: one row per arm, the columns in a fixed order (nothing else writes them)."""
    header = "# %s - every container this lane builds and starts, one row per arm." % CVE
    lines = [header,
             "# Rendered by %s/gen_store_entry.py from the ARMS table; the file is the artefact that"
             % LANE,
             "# lab/php-151055/arms.tsv, lab/dlink-151073/arms.tsv and lab/micollab-146888/arms.tsv",
             "# exist for (friction-159: a lane whose manifest and its running container disagreed about",
             "# a port). provision.sh and poc.py read the port, container and host from here.",
             "\t".join(ARMS_TSV_COLUMNS)]
    for arm in ("vuln", "patched"):
        row = []
        for column in ARMS_TSV_COLUMNS:
            value = ARMS[arm].get(column, "") if column != "label" else ARMS[arm]["arm"]
            row.append(str(value))
        lines.append("\t".join(row))
    return "\n".join(lines) + "\n"


def write_arms_tsv(path=None):
    path = path or os.path.join(HERE, "arms.tsv")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(arms_tsv_text())
    return path


SESSION_BYPASSER = "127.0.0.2"   # bin/lab-session.py's BYSTANDER: an address with no claim
SESSION_SIGNATURE = "127.0.0.3"  # bin/lab-session.py's SIGNATURE: the address a rule A/B is run from
SESSION_UA = {"baseline": "curl/8.14.1", "signature": "cve-2026-151754-poc"}


def session_probes():
    """The `bin/lab-session.py` probe list, in the shape that tool reads.

    lab-session takes a JSON **array** of `{group, source, method, path, ua, note}` (`--probes FILE`),
    not the `{cve, probes}` object the first draft of this file wrote, and it does not derive `source`:
    a row without one raises `KeyError: 'source'`. So the shape is the tool's, and the source is chosen
    the way the sibling lanes choose it (lab/micollab-146888, lab/dlink-151073): the rows the entry
    declares go out from the signature address, because that is the address the A/B claims with, and the
    rows it does not declare go out from the bystander, so the app's own surface cannot be mistaken for
    a rule answering.

    A route declared by both variants appears once, not twice: the gateway quarantines the source after
    the first claim, so a second row from the same address answers the quarantined profile and measures
    the map rather than the second variant. Which variant a row belongs to is in its `note`.
    """
    probes = []
    for route in ROUTES:
        declared = route["declared_by"]
        group, source = ("signature", SESSION_SIGNATURE) if declared else \
            ("baseline", SESSION_BYPASSER)
        note = route.get("note") or (
            "declared by " + " and ".join(declared) if declared
            else "not declared by any variant: the listener proxies it and the victim answers")
        probes.append({"group": group, "source": source, "method": route["method"],
                       "path": route["request"], "ua": SESSION_UA[group], "note": note})
    return probes


def session_probes_text():
    return json.dumps(session_probes(), indent=2) + "\n"


def write_session_probes(path=None):
    path = path or os.path.join(HERE, "session-probes.json")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(session_probes_text())
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=(__doc__ or "").strip().splitlines()[0])
    parser.add_argument("--write", action="store_true", help="write the entry into the store")
    parser.add_argument("--check-sync", action="store_true", help="compare the store to this derivation")
    parser.add_argument("--check", action="store_true", help="alias of --check-sync")
    parser.add_argument("--write-app", action="store_true",
                        help="write app/routes.json, app/arms/*.json and app/mailq/*")
    parser.add_argument("--write-probes", action="store_true", help="write session-probes.json")
    parser.add_argument("--store", default=STORE)
    parser.add_argument("--verify", default=None, help="the measured `verify:` text to embed")
    args = parser.parse_args(argv)

    if args.write_app:
        write_app()
        print("wrote %s, %s, %s" % (routes_path(), arm_spec_path("vuln"), arm_spec_path("patched")))
        return 0
    if args.write_probes:
        print("wrote %s" % write_session_probes())
        return 0
    if args.write:
        write_store(args.store, args.verify)
        print("wrote %s into %s" % (CVE, args.store))
        return 0
    if args.check or args.check_sync:
        return check_sync(args.store)
    sys.stdout.write(render_entry(args.verify))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
