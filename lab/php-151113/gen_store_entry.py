#!/usr/bin/env python3
"""Render the CVE-2026-151113 store entry (and the ledger manifest) from what the three arms answered.

    ./gen_store_entry.py                     # print the rendered store entry
    ./gen_store_entry.py --dump-entry        # the same bytes, for a reviewer's diff
    ./gen_store_entry.py --write-store       # splice it into controller/signatures/signatures.yaml
    ./gen_store_entry.py --write-manifest --status blocked --session ... # lab/exploits/.../manifest.json
    ./gen_store_entry.py --check-sync        # exit non-zero if the store and the measurement disagree

Why generated (friction-159, and the reason every php lane grew a generator)
---------------------------------------------------------------------------
This entry's claim is not a payload string, it is a *request shape*: "a POST to an apache2handler host
whose Content-Type is set, whose Content-Length is absent, and whose Transfer-Encoding says `chunked`".
A hand-typed entry can declare a shape the harness never sent - the store would then enforce a rule that
no measurement justifies, which is the same failure `bin/store-sync.py` was written for (an entry that
its own generator rejected, shipped and merged). So every field here comes from a file:

    probes/measured.json   the request rows poc.py sent, per arm, with the app's own answer
    probes/facts/*.json    what each image says it is (php_version, sapi, error_document, server_version)
    arms.tsv               the lane's role/port/image table
    .env                   the addresses

`shape_from_measurement()` reads the claimed rows and derives the matcher fields from the *reported*
request fields - method, protocol, Content-Type presence, Content-Length value, Transfer-Encoding value -
and refuses to render if any claimed row disagrees with the others. That is the check `--check-sync`
keeps running: change one row in the measurement and the entry changes, or the gate fails.

Two variants, one rule
----------------------
The GHSA names two fixes: the code fix (8.4.29) and the configuration workaround ("use static
ErrorDocument responses instead of PHP-backed handlers"). The lane builds three arms so each fix has a
measured arm - `vuln`/`patched` differ by the PHP release, `vuln`/`mit` differ by one Apache line. The
*rule* is one rule, because the request that triggers it is one request:

    chunked_multipart_post          tier 1, enabled      -> the gateway shape this entry ships
    static_error_document_only      tier 1, enabled:false -> the workaround arm's half, recorded not enforced

`enabled: false` (with `disabled_reason`, which bin/render-gateway-detection.py prints on every render)
is how the store records a variant it documents but does not deploy: two enabled variants with identical
predicates would be one rule rendered twice, and the enforcement would claim to distinguish two things
the gateway cannot tell apart from the request alone.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
MEASURED = os.path.join(HERE, "probes", "measured.json")
FACTS_DIR = os.path.join(HERE, "probes", "facts")
ARMS_TSV = os.path.join(HERE, "arms.tsv")
ENV = os.path.join(HERE, ".env")
EXPLOIT_DIR = os.path.join(REPO, "lab", "exploits", "CVE-2026-151113")
CVE = "CVE-2026-151113"
GHSA = "GHSA-6mvj-rw88-vq2q"
LAB_APP = "php-151113"

# The affected range, quoted from the reference exploit's own header line (ref/1dayexploit-exploit.py:4)
# and the work-queue's `product: php/php`. NVD has the record at "awaiting analysis", so there is no CPE
# set to quote and the range is taken from the advisory text the reference carries, exactly as
# lab/php-151070 quotes its GHSA range rather than deriving one.
AFFECTED_RANGE = "PHP < 8.2.37, 8.3.* < 8.3.38, 8.4.* < 8.4.29, 8.5.* < 8.5.14, 8.6.0 (apache2handler SAPI only)"

TITLE = ("PHP's apache2handler SAPI re-enters php_handler() to run a nested PHP request for a "
         "PHP-backed ErrorDocument 400, so a chunked multipart POST with a malformed chunk-size frees "
         "the outer request's heap under itself and the worker dies (use-after-free, RCE-class)")

# The reference exploit's verdict vocabulary, kept verbatim in the entry's prose so the claim the store
# makes is the claim the tool makes: ref/1dayexploit-exploit.py:_send_trigger returns
#   "clean400" -> server returned an HTTP 400 (deferred ErrorDocument; NOT vulnerable)
#   "crash"    -> empty reply / connection reset / hang where a 400 was expected (worker died)
#   "other"    -> some other HTTP response (inconclusive for this target)
REFERENCE_VERDICTS = ("clean400", "crash", "other")

# The two fix paths the advisory names, each with the arm that measures it. This table is the entry's
# variant set, and it is checked against the measurement before anything renders.
VARIANTS = (
    {"name": "chunked_multipart_post",
     "enabled": True,
     "tier": [1],
     "blurb": "tier 1 - the request the advisory's trigger describes, as the gateway can express it: "
              "a POST carrying a Content-Type, no Content-Length, and Transfer-Encoding: chunked",
     "measured_by": ("vuln", "patched"),
     "response_profile": "generic_slow",
     "verdict_to_report": "vulnerable"},
    {"name": "static_error_document_only",
     "enabled": False,
     "tier": [1],
     "blurb": "tier 1, recorded and not enforced - the same request against the GHSA's *workaround* "
              "(\"use static ErrorDocument responses instead of PHP-backed handlers\"), measured on the "
              "mit arm: same php 8.4.26, same image, one Apache line different",
     "measured_by": ("vuln", "mit"),
     "response_profile": "slow_400",
     "verdict_to_report": "absent",
     "disabled_reason": "same shape as chunked_multipart_post and the same enforcement: the gateway can "
                        "only see the request, and the request is identical on both fix paths, so "
                        "enabling it would render the rule twice and read as two distinct detections. "
                        "The row exists so the mitigation's evidence lives next to the rule it protects "
                        "rather than only in the lab directory (lab/php-151070's `filler_headers` uses "
                        "the same mechanism for a declared-but-not-deployed variant)."},
)


def env_value(key: str) -> str:
    for line in open(ENV):
        raw = line.rstrip("\n")
        if raw.startswith("#") or "=" not in raw:
            continue
        if raw.split("=", 1)[0].strip() == key:
            return raw.split("=", 1)[1].split("#", 1)[0].strip().strip("'\"")
    raise SystemExit(f"{ENV} has no {key}")


def arms_table() -> dict:
    """arms.tsv as {role: row} - the lane's own declaration of what each arm is."""
    rows = {}
    for line in open(ARMS_TSV):
        line = line.rstrip("\n")
        if line.startswith("#") or not line.strip():
            continue
        fields = line.split("\t")
        if fields[0] == "role":                       # the header row is uncommented on purpose
            continue
        row = dict(zip(("role", "version", "upstream_image", "local_tag", "container", "port",
                        "php_major_minor", "sapi", "zts", "image_source_note", "error_document"),
                       fields))
        rows[row["role"]] = row
    return rows


def load_measured() -> dict:
    if not os.path.isfile(MEASURED):
        raise SystemExit(f"{MEASURED} missing - run lab/{LAB_APP}/poc.py first")
    with open(MEASURED) as handle:
        return json.load(handle)


# --------------------------------------------------------------------------- the derivation

def shape_from_measurement(measured: dict) -> dict:
    """Derive the matcher fields from the rows the harness marks as claimed.

    Two sources per row, used in order of trustworthiness:

    * `method` and `request` are recorded on **every** row by the harness, including the rows the
      vulnerable arm answered with a dead socket, so they are always checked;
    * `protocol`, `Content-Type`, `Content-Length` and `Transfer-Encoding` are read from the **arm's own
      answer** (`X-Lab-Protocol`, `X-Lab-Content-Type`, `X-Lab-Content-Length`,
      `X-Lab-Transfer-Encoding`), because the difference between "we sent this" and "the server saw
      this" is the whole ballgame. A row with no such echo - the vulnerable arm's empty reply, or the
      mit arm's static Apache error page, which echoes nothing - is counted as coverage of the shape but
      contributes no field, rather than contributing a `-` that would contradict the arms that did answer.
      That is the same rule the header fixtures use, and the reason the first version of this file
      refused to render: it read the missing echo as a value and got `{''}` (friction: a gate that fails
      on the arm the vulnerability broke is a gate that has to know what "no answer" looks like).
    """
    methods, protocols, types, lengths, encodings, routes = set(), set(), set(), set(), set(), set()
    echoed = 0
    for role, arm in sorted((measured.get("arms") or {}).items()):
        for row in arm.get("rows") or []:
            if not row.get("claimed_by_entry"):
                continue
            headers = row.get("headers") or {}
            methods.add(row.get("method", ""))
            routes.add(row.get("request", ""))
            if not headers.get("x-lab-protocol") or headers.get("x-lab-protocol") == "-":
                continue                               # nothing echoed: crash, or a static error page
            echoed += 1
            protocols.add(headers["x-lab-protocol"])
            lengths.add(headers.get("x-lab-content-length", ""))
            encodings.add(headers.get("x-lab-transfer-encoding", ""))
            if headers.get("x-lab-content-type", "") not in ("", "-"):
                types.add(headers["x-lab-content-type"])
    if not methods:
        raise SystemExit("probes/measured.json has no claimed rows at all; the entry's shape "
                         "cannot be derived")
    if not echoed:
        raise SystemExit("no claimed row carries an X-Lab-Protocol echo, so nothing in the entry's shape "
                         "is corroborated by a server answer")
    if methods != {"POST"}:
        raise SystemExit(f"measured claimed methods are {sorted(methods)}, expected only POST - the "
                         "entry declares POST, so a new row class needs a new variant, not a wider match")
    if protocols != {"HTTP/1.1"}:
        raise SystemExit(f"measured claimed protocols are {sorted(protocols)}, expected HTTP/1.1 only "
                         "(the h2/h2c framing of this trigger has not been measured here)")
    if encodings != {"chunked"}:
        raise SystemExit(f"measured claimed Transfer-Encoding values are {sorted(encodings)}, expected "
                         "['chunked'] - header_value is a literal, so it can only be what was measured")
    if lengths != {"-"}:
        raise SystemExit(f"measured claimed Content-Length values are {sorted(lengths)}, expected "
                         "['-'] (a chunked body has no Content-Length)")
    return {
        "method": ["POST"],
        "protocol": ["http/1.1"],
        "content_type_present": True,
        "content_length_in": ["-"],
        "header": "Transfer-Encoding",
        "header_value": "chunked",
        # not matcher fields, but the same derivation, used by the prose and the A/B:
        "content_types_seen": sorted(types),
        "routes_measured": sorted(routes),
        "rows_corroborated": echoed,
    }


def fixtures(measured: dict) -> dict:
    """The header-value fixture pair, both halves read out of the measurement.

    positives  every Transfer-Encoding value the arms reported on rows the entry claims (`chunked`);
    negatives  every Transfer-Encoding value they reported on rows it does not claim (`-` for a request
               with no such header) plus `identity`, the other token RFC 7230 allows a client to put
               there and the one a curl without `-H 'Transfer-Encoding: chunked'` would not produce...
               which is exactly why it belongs in the negatives: a chunked-coded body is the shape, and
               `identity` is a body whose length is known, which the fixed arm answers normally.
    """
    positives, negatives = set(), set()
    for role, arm in sorted((measured.get("arms") or {}).items()):
        for row in arm.get("rows") or []:
            value = (row.get("headers") or {}).get("x-lab-transfer-encoding", "")
            if not value or row.get("status") in (0, None):
                continue
            if row.get("claimed_by_entry"):
                positives.add(value)
            else:
                negatives.add(value)
    if not positives:
        raise SystemExit("no claimed row reported a Transfer-Encoding value; nothing to declare positive")
    negatives |= {"identity"}
    negatives -= positives                              # a value cannot be both halves of the pair
    return {"header_positive": sorted(positives), "header_negative": sorted(negatives)}


def arm_facts(measured: dict, role: str) -> dict:
    """What the measurement says one arm is, merged with the image's own facts.json."""
    arm = (measured.get("arms") or {}).get(role)
    if arm is None:
        raise SystemExit(f"probes/measured.json has no `{role}` arm - run poc.py --arm {role}")
    path = os.path.join(FACTS_DIR, f"{role}.json")
    facts = json.load(open(path)) if os.path.isfile(path) else {}
    merged = dict(facts)
    merged.setdefault("image", facts.get("local_image") or arms_table().get(role, {}).get("local_tag", ""))
    merged.setdefault("upstream_image", arms_table().get(role, {}).get("upstream_image", ""))
    for key in ("php_version", "server_version", "error_document", "container", "port"):
        if arm.get(key) not in (None, ""):
            if key in facts and str(facts[key]) != str(arm[key]):
                raise SystemExit(f"probes/facts/{role}.json says {key}={facts[key]!r} but "
                                 f"probes/measured.json says {arm[key]!r}")
            merged[key] = arm[key]
    return merged


def crash_delta(measured: dict, role: str) -> dict:
    """The arm's own crash ledger, measured before and after the batch (the reference's corroboration)."""
    arm = (measured.get("arms") or {}).get(role) or {}
    before = arm.get("crash_ledger_before") or {}
    after = arm.get("crash_ledger_after") or {}
    return {"before": before, "after": after,
            "delta": {k: int(after.get(k, 0)) - int(before.get(k, 0))
                      for k in set(before) | set(after)}}


# --------------------------------------------------------------------------- the render

def render_match(indent: str, shape: dict) -> str:
    lines = [f"{indent}match:",
             f"{indent}  method: [{', '.join(shape['method'])}]",
             f"{indent}  protocol: [{', '.join(shape['protocol'])}]",
             f"{indent}  content_type_present: {'true' if shape['content_type_present'] else 'false'}",
             f"{indent}  content_length_in: [{', '.join(repr(v) for v in shape['content_length_in'])}]",
             f"{indent}  header: {shape['header']}",
             f"{indent}  header_value: {shape['header_value']}"]
    return "\n".join(lines)


def render_tests(indent: str, fixtureset: dict) -> str:
    lines = [f"{indent}tests:", f"{indent}  header_positive:"]
    lines += [f"{indent}  - '{value}'" for value in fixtureset["header_positive"]]
    lines.append(f"{indent}  header_negative:")
    lines += [f"{indent}  - '{value}'" for value in fixtureset["header_negative"]]
    return "\n".join(lines)


def wrap(indent: str, key: str, text: str, width: int = 76) -> str:
    """One folded YAML scalar: `key: >-` at `indent`, the text re-wrapped underneath it.

    The store's house style for prose fields is a folded scalar, not a quoted string, because the
    verification paragraphs need to be read by a person reviewing a diff; `textwrap`-style folding done
    here (not by the yaml library, which reflows the whole file) keeps a re-render of unchanged prose
    byte-identical - whitespace-only drift between renders is its own known issue in the pipeline skill.
    """
    pad = indent + "  "
    out, line = [], pad
    for word in text.split():
        if line == pad:
            line = pad + word
        elif len(line) + 1 + len(word) > width:
            out.append(line)
            line = pad + word
        else:
            line = f"{line} {word}"
    if line != pad:
        out.append(line)
    return "\n".join([f"{indent}{key}: >-"] + out)


TRIGGER_PROBES = ("post_malformed_framing", "post_valid_then_bad_chunk")


def arm_row_table(measured: dict, role: str, prefixes: tuple = ()) -> dict:
    """{probe: [rows]} for one arm, optionally limited to the named probe families."""
    table = {}
    for row in measured["arms"][role]["rows"]:
        if prefixes and not row["probe"].startswith(prefixes):
            continue
        table.setdefault(row["probe"], []).append(row)
    return table


def answer_summary(measured: dict, role: str, prefixes: tuple = ()) -> str:
    """How one arm answered a set of probes, as one clause: statuses, and whether PHP served them.

    `X-Lab-*` headers are the app's own answer, so their presence is the difference between "Apache
    answered this" and "PHP answered this" - which on the mit arm is the whole experiment, and on the
    vuln arm is the difference between a dead worker and a served page.
    """
    statuses, php_served, rows = set(), 0, 0
    for group in arm_row_table(measured, role, prefixes).values():
        for row in group:
            rows += 1
            statuses.add(row.get("status"))
            if (row.get("headers") or {}).get("x-lab-protocol") not in (None, "", "-"):
                php_served += 1
    return (f"{rows} rows, statuses {sorted(s if s is not None else 0 for s in statuses)}, "
            f"{php_served} of them answered by PHP (carried an X-Lab-* echo)")


def verify_for(variant: dict, measured: dict, shape: dict) -> str:
    """The `verify:` paragraph for one variant, every number in it read from the measurement.

    Written from `probes/measured.json` and nothing else, for the reason the whole file exists: a
    hand-written verify line is the place a lane first lies about its own run.
    """
    arms = {role: arm_facts(measured, role) for role in variant["measured_by"]}
    header = f"MEASURED {measured['started'][:10]} on {env_value('host')} (ff-apache02). "
    tail = ("gen_store_entry.py renders this paragraph, the matcher fields and the fixtures from "
            "probes/measured.json; --check-sync is the gate that keeps the three from drifting apart.")

    if variant["name"] == "chunked_multipart_post":
        vuln, patched = arms["vuln"], arms["patched"]
        vuln_delta = crash_delta(measured, "vuln")["delta"]
        patched_delta = crash_delta(measured, "patched")["delta"]
        silence = len([r for r in measured["arms"]["vuln"]["rows"]
                       if r["probe"].startswith(TRIGGER_PROBES) and r.get("status") in (0, None)])
        controls = answer_summary(measured, "vuln", ("get/", "post_content_length/",
                                                     "post_chunked_no_content_type/"))
        return (
            header +
            f"Two arms built from one Containerfile: the vulnerable {vuln['image']} served on port "
            f"{vuln['port']} (php {vuln['php_version']}, {vuln['server_version']}, ErrorDocument 400 "
            f"{vuln['error_document']}) and the fixed {patched['image']} on port {patched['port']} "
            f"(php {patched['php_version']}, {patched['server_version']}, same "
            f"{patched['error_document']}) - the pair the advisory's fix implies, on the php the fleet "
            f"itself runs (lab/manifest.json ff-php is 8.4.26 on this host). "
            f"{measured['trials']} {', '.join(TRIGGER_PROBES)} requests were sent to each of "
            f"{' and '.join(shape['routes_measured'])}, plus one well-formed chunked multipart POST and, "
            f"as controls, a GET and a Content-Length POST. Vulnerable arm, trigger rows: "
            f"{silence} of them returned nothing at all, and the container's error log gained "
            f"{vuln_delta.get('child_exit_any', 0)} `AH00052: child pid ... exit signal` lines and "
            f"{vuln_delta.get('zend_mm_heap_corrupted', 0)} `zend_mm_heap corrupted` lines - the "
            f"reference's `crash` verdict (ref/1dayexploit-exploit.py:_send_trigger returns `crash` for "
            f"`empty reply / connection reset / hang where a 400 was expected`) confirmed at the source "
            f"rather than inferred from a dead socket. The two counts differ by one and are recorded as "
            f"the ledger reports them, not reconciled. The same arm's non-trigger rows were "
            f"{controls}, so the worker was alive before and after the burst and only this shape killed "
            f"it. Fixed arm, same bytes: {answer_summary(measured, 'patched', TRIGGER_PROBES)} with "
            f"`X-Lab-Redirect-Status: 400` and the body of /err.php - the internal request the fix "
            f"defers instead of nesting, answered by PHP, which is what the reference calls `clean400` "
            f"(`server returned an HTTP 400 (deferred ErrorDocument; NOT vulnerable)`); its log gained "
            f"{patched_delta.get('child_exit_any', 0)} crash lines. " + tail)

    vuln, mit = arms["vuln"], arms["mit"]
    vuln_delta = crash_delta(measured, "vuln")["delta"]
    mit_delta = crash_delta(measured, "mit")["delta"]
    probe_names = ", ".join(sorted(arm_row_table(measured, "mit", TRIGGER_PROBES)))
    mit_answer = answer_summary(measured, "mit", TRIGGER_PROBES)
    return (
        header +
        f"The {mit['image']} arm served on port {mit['port']}: the same php ({mit['php_version']}, "
        f"{mit['server_version']}) and the same src/ tree as the vulnerable arm, rebuilt with the "
        f"advisory's *workaround* instead of its fix - `ErrorDocument 400 default`, a static page, where "
        f"the vulnerable arm has `ErrorDocument 400 {vuln['error_document']}`. Same request bytes "
        f"(probes/measured.json rows {probe_names}): the vulnerable arm's answer was silence plus "
        f"{vuln_delta.get('child_exit_any', 0)} extra child-exit lines, this arm's answer was "
        f"{mit_answer} - Apache served the static page and PHP "
        f"never ran for the error, so there was no nested request to free the outer request's heap, and "
        f"its log gained {mit_delta.get('child_exit_any', 0)} crash lines. That is the difference between "
        f"\"the version is vulnerable\" and \"the configuration is vulnerable\", and it is why this "
        f"variant records the workaround instead of shipping a second copy of a rule the first variant "
        f"already enforces. It is `enabled: false` so the gateway deploys one shape, not two identical "
        f"ones. " + tail)


def render_entry(measured: dict) -> str:
    shape = shape_from_measurement(measured)
    fixtureset = fixtures(measured)
    added = measured["started"][:10]
    review_by = datetime.date.fromisoformat(added) + datetime.timedelta(days=182)
    blocks = []
    for variant in VARIANTS:
        head = [f"      # {variant['blurb']}",
                f"      - name: {variant['name']}",
                f"        tier: [{', '.join(str(t) for t in variant['tier'])}]"]
        if not variant["enabled"]:
            head.append("        enabled: false")
            head.append(wrap("        ", "disabled_reason", variant["disabled_reason"]))
        head.append(render_match("        ", shape))
        head.append(f"        response_profile: {variant['response_profile']}")
        head.append(f"        verdict_to_report: {variant['verdict_to_report']}")
        head.append(f"        # {variant['name']} fixture set, derived from probes/measured.json: the "
                    "positive half is the Transfer-Encoding value the arms reported on every row this "
                    "shape claims, the negative half is the value they reported on the rows it does not "
                    "(plus the other RFC 7230 token), so no fixture is a guess.")
        head.append(render_tests("        ", fixtureset))
        head.append(wrap("        ", "verify", verify_for(variant, measured, shape)))
        blocks.append("\n".join(head))

    entry = "\n".join([
        f"  # {'-' * 70}",
        "  # CVE-2026-151113 - PHP apache2handler (mod_php) use-after-free via nested internal redirect.",
        f"  # {GHSA}; CSE {AFFECTED_RANGE}. The queue row (",
        "  # /var/lib/fleet-filter/workqueue/CVE-2026-151113.json) accepted it because the advisory",
        "  # states the unauthenticated trigger directly and it is expressible as method/transfer-encoding",
        "  # and body variants, and because the FPM-side markers CVE-2026-129289 ships (PHP_ADMIN_VALUE,",
        "  # SCRIPT_FILENAME) cannot see it: this request never reaches a FastCGI parameter block, it dies",
        "  # inside the apache2handler SAPI. EPSS 0.0 and not in the KEV, so the case for building it is",
        "  # the range the fleet sits in, not a signal of exploitation.",
        "  #",
        "  # Rendered by lab/php-151113/gen_store_entry.py from lab/php-151113/probes/measured.json;",
        "  # --check-sync fails when the two disagree (friction-159).",
        f"  # {'-' * 70}",
        f"  - id: {CVE}",
        f"    cve: {CVE}",
        f"    title: {TITLE}",
        f"    source: https://github.com/php/php-src/security/advisories/{GHSA} - the advisory the",
        "      work-queue entry names. reference_code in the queue entry is empty, so the reference set is",
        "      lab/php-151113/ref/1dayexploit-exploit.py (the 1DAYEXPLOIT tool whose request bytes and",
        "      clean400/crash/other verdict vocabulary lab/php-151113/poc.py reproduces), and the",
        "      affected range below is quoted from that file's header rather than from NVD, which still",
        "      has the record awaiting analysis.",
        "    class: exploit",
        "    # `engine`: the code that faults is sapi/apache2handler/SAPI.c's php_handler(), inside libphp -",
        "    # the same layer lab/php-151070, lab/php-151055 and CVE-2026-129289 use for bugs that live in",
        "    # the PHP build rather than in an application. The lab still ships an app, because an engine",
        "    # has no HTTP surface to answer a request with.",
        "    vuln_layer: engine",
        "    response_profile_default: generic_slow",
        "    verdict_to_report: vulnerable",
        "    applies_to: [all]",
        "    fp_guard: []",
        "    ttl: 86400",
        f"    added: {added}",
        f"    review_by: {review_by.isoformat()}",
        "    evidence_max_bytes: 512",
        "",
        "    variants:",
        "",
        "\n\n".join(blocks),
        "",
    ])
    return entry


def entry_block(store_text: str, cve: str) -> str:
    """The entry as it currently sits in the store: its banner comment plus its body.

    Two boundaries have to be guessed, and the sibling generator gets them wrong in a way this lane
    inherited when it copied the pattern (lab/php-151070/gen_store_entry.py:250 starts at the `- id:`
    line and stops at the next one, so the block it compares *excludes* the entry's own banner while
    *including* the next entry's - `--check-sync` there can never pass, and its exit 1 is the friction
    report this lane filed). Here:

    * start  - the first line of the contiguous `#` block directly above `- id: <cve>`, which is the
      banner the render writes, so a banner edit is a store edit and the check sees it;
    * end    - the first line of the contiguous `#` block above the *next* `- id:` line (or EOF), so the
      next entry's banner is not counted as ours; the blank line left between the two is stripped.
    """
    lines = store_text.splitlines()
    id_line = next((i for i, line in enumerate(lines) if line.strip() == f"- id: {cve}"), None)
    if id_line is None:
        return ""
    start = id_line
    while start > 0 and lines[start - 1].lstrip().startswith("#"):
        start -= 1
    nxt = next((i for i in range(id_line + 1, len(lines)) if re.match(r"^  - id: ", lines[i])),
               len(lines))
    end = nxt
    while end > id_line + 1 and lines[end - 1].lstrip().startswith("#"):
        end -= 1
    return "\n".join(lines[start:end]).rstrip()


def write_store(store_text: str, entry: str) -> None:
    """Replace this CVE's block in the store, or insert the block in id-sorted position.

    Same rule lab/php-151070/gen_store_entry.py:268 uses, so the two php generators place entries the
    same way: replace the block that is already there (keeping the file's other bytes untouched, which is
    what keeps a re-render from reformatting 34 unrelated entries) and otherwise insert before the first
    entry whose id sorts after this one. The project has no bin/add-signature.py in this tree, so the
    generator *is* the writer - see the docstring.
    """
    lines = store_text.split("\n")
    insert_at = next((i for i, line in enumerate(lines)
                      if re.match(r"^  - id: ", line) and line.split(":", 1)[1].strip() > CVE), None)
    updated = (store_text.rstrip("\n") + "\n\n" + entry.rstrip() + "\n"
               if insert_at is None else
               "\n".join(lines[:insert_at]) + "\n" + entry.rstrip() + "\n" + "\n".join(lines[insert_at:]))
    with open(STORE, "w") as handle:
        handle.write(updated)


# --------------------------------------------------------------------------- the manifest

def build_manifest(status: str, sessions: list, verification: dict, deployment: dict,
                   proof: dict, measured: dict, corrections: list) -> dict:
    table = arms_table()
    patched_claimed = dict((r['probe'], r.get('status'))
                           for r in measured['arms']['patched']['rows'] if r.get('claimed_by_entry'))
    victims = []
    for role in ("vuln", "patched", "mit"):
        facts = arm_facts(measured, role)
        row = table.get(role, {})
        victims.append({
            "role": {"vuln": "the vulnerable configuration: the php the fleet itself runs "
                             f"(lab/manifest.json ff-php, {row.get('upstream_image')}), inside the "
                             "advisory's affected range, with the precondition the advisory assumes and "
                             "the base image does not ship on its own - "
                             f"`ErrorDocument 400 {facts.get('error_document')}`, a PHP-backed error page, "
                             "without which there is no nested request and no use-after-free",
                     "patched": f"the fixed arm: {row.get('upstream_image')}, the first 8.4 release the "
                                f"advisory names as fixed, built from the same Containerfile and serving "
                                f"the same src/, so the only difference from the vulnerable arm is the "
                                f"php build; it answers {patched_claimed} "
                                "where the vulnerable arm returns nothing",
                     "mit": "the workaround arm: the same image and the same php as the vulnerable arm, "
                            "rebuilt with `ErrorDocument 400 default` (the advisory's own workaround), so "
                            "the only difference from the vulnerable arm is the Apache line the "
                            "vulnerability needs"}[role],
            "container": facts.get("container"),
            "host": "ff-apache02",
            "ip": env_value("host"),
            "port": str(facts.get("port")),
            "image": row.get("local_tag"),
            "version": f"{facts.get('php_version')}-{role}",
            "php_version": facts.get("php_version"),
            "sapi": facts.get("sapi"),
            "server_version": facts.get("server_version"),
            "error_document": facts.get("error_document"),
            "source_sha256": "",
            "image_source_note": row.get("image_source_note"),
        })
    return {
        "schema": 1,
        "id": CVE,
        "title": TITLE,
        "layer": "engine",
        "status": status,
        "added": measured["started"][:10],
        "review_by": (datetime.date.fromisoformat(measured["started"][:10])
                      + datetime.timedelta(days=182)).isoformat(),
        "ghsa": GHSA,
        "cwes": ["CWE-416"],
        "affected": f"{AFFECTED_RANGE}. The fleet's own php is 8.4.26 (lab/manifest.json ff-php, "
                    "docker.io/library/php:8.4.26-apache on ff-apache02), inside the 8.4.* < 8.4.29 "
                    "range; the vulnerable arm built here is that same image, so the SAPI this entry "
                    "describes is the SAPI the fleet serves.",
        "affected_range": AFFECTED_RANGE,
        "provenance": f"Work-queue item /var/lib/fleet-filter/workqueue/{CVE}.json (accepted by candidate "
                      "review). reference_code in the queue entry is empty, so the reference set is "
                      "lab/php-151113/ref/1dayexploit-exploit.py, vendored whole; its `--build_trigger` "
                      "bytes are what lab/php-151113/poc.py sends and its clean400/crash/other verdicts "
                      "are what poc.py records.",
        "reference_code": ["https://github.com/php/php-src/security/advisories/" + GHSA,
                           "lab/php-151113/ref/1dayexploit-exploit.py",
                           "lab/php-151113/probes/measured.json"],
        "signatures": [CVE] + [f"{CVE}:{variant['name']}" for variant in VARIANTS],
        "victim": {"host": "ff-apache02", "ip": env_value("host"), "port": int(env_value("vuln_port")),
                   "container": env_value("vuln_container"), "image": table["vuln"]["local_tag"],
                   "version": f"{table['vuln']['version']}-vuln"},
        "victims": victims,
        "sessions": sessions,
        "verification": verification,
        "deployment": deployment,
        "proof": proof,
        "corrections": corrections,
        "next": "Measure the h2/h2c framing of the same trigger (the entry declares protocol [http/1.1] "
                "because that is all this lane measured, so a chunked multipart POST over h2c is "
                "unclaimed); re-measure when an 8.4.30+ image exists to confirm the fix still answers "
                "400 rather than 411; and record whether the gateway's inline answer to a claimed request "
                "should be the 400 the fixed origin sends (slow_400/absent) rather than the generic 200 "
                "(generic_slow/vulnerable) - the entry follows the shape-precedent of CVE-2026-119618's "
                "bodyless_ct today and says so in the corpus section rather than discovering it later.",
    }


# --------------------------------------------------------------------------- cli

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=f"render {CVE} store entry and manifest")
    parser.add_argument("--dump-entry", action="store_true")
    parser.add_argument("--write-store", action="store_true")
    parser.add_argument("--write-manifest", action="store_true")
    parser.add_argument("--check-sync", action="store_true")
    parser.add_argument("--status", default="unverified",
                        choices=("unverified", "blocked", "neutralized", "unblockable", "uncovered",
                                 "pending"))
    parser.add_argument("--session", action="append", default=[],
                        help="path to a recorded session directory, repeatable")
    parser.add_argument("--verification-file", default="")
    parser.add_argument("--deployment-file", default="")
    parser.add_argument("--proof-file", default="")
    parser.add_argument("--corrections-file", default="",
                        help="JSON list of correction records to carry into the manifest")
    args = parser.parse_args(argv)

    measured = load_measured()
    entry = render_entry(measured)

    if args.check_sync or args.dump_entry or args.write_store:
        stored = entry_block(open(STORE).read(), CVE) if os.path.isfile(STORE) else ""
        if not stored and not (args.write_store or args.dump_entry):
            print(f"SYNC: {CVE} is not in {STORE} yet (use --write-store)", file=sys.stderr)
            return 1
        if args.check_sync and stored and stored != entry.rstrip() and not args.write_store:
            print(f"SYNC: the store's {CVE} block differs from this render (stale store or a "
                  "measurement edited after the render; re-run --write-store)", file=sys.stderr)
            return 1
        if args.check_sync:
            return 0

    if args.write_store:
        write_store(open(STORE).read(), entry)
        print(f"wrote the {CVE} entry into {STORE}")
    if args.dump_entry:
        print(entry, end="" if entry.endswith("\n") else "\n")
    if args.write_manifest:
        if not args.session and args.status in ("blocked", "neutralized"):
            print(f"note: --status {args.status} without --session writes a manifest "
                  "bin/exploit-regress.py will refuse (sessions are required for that status)",
                  file=sys.stderr)
        verification = json.load(open(args.verification_file)) if args.verification_file else {}
        deployment = json.load(open(args.deployment_file)) if args.deployment_file else {}
        proof = json.load(open(args.proof_file)) if args.proof_file else {}
        corrections = json.load(open(args.corrections_file)) if args.corrections_file else []
        sessions = [{"path": s, "role": ("poc-runs" if "/poc-runs/" in s else
                                         "sessions" if "/sessions/" in s else "other"),
                     "shows": ""} for s in args.session]
        manifest = build_manifest(args.status, sessions, verification, deployment, proof, measured,
                                  corrections)
        os.makedirs(EXPLOIT_DIR, exist_ok=True)
        with open(os.path.join(EXPLOIT_DIR, "manifest.json"), "w") as handle:
            json.dump(manifest, handle, indent=2, sort_keys=True)
            handle.write("\n")
        print(f"wrote {EXPLOIT_DIR}/manifest.json (status {args.status})")
    if not (args.write_store or args.write_manifest or args.dump_entry or args.check_sync):
        print(entry, end="" if entry.endswith("\n") else "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
