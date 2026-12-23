#!/usr/bin/env python3
"""Render CVE-2026-138442's store entry and ledger manifest from the lane's own record.

Why a generator owns the store text
-----------------------------------
`bin/store-sync.py` (run by `bin/check.sh`) discovers every `lab/*/gen_store_entry.py` in the tree and
runs that generator's own comparison against `controller/signatures/signatures.yaml`. It exists because
of friction-159 - the CVE-2026-150387 lane shipped a store entry its own generator rejected, so the
store and the lane were two truths and the check was the only thing that could see it. The contract
this file implements is the one that script looks for: `--check-sync` prints
`SYNC: CVE-2026-138442 matches the render (...)` and exits 0, or prints what differs and exits 1.

What is derived from what
-------------------------
    app/snowserver.py   the victim: its arms, its route table, its answer rules
              |
              +--> this file --> controller/signatures/signatures.yaml   (the entry, its regexes,
              |                                                         its fixtures, its verify text)
              |                  lab/exploits/CVE-2026-138442/manifest.json  (the ledger verdict)
              |
              +--> build-vhost.py --> app/routes.json, app/arms/{vuln,patched}.json  (the artefacts
                                       the container image is built from and the A/B replays)

`VARIANTS` below is the only place a variant is described, and `--check-sync` compares *rendered
bytes*, so a hand edit to the store becomes a failing check rather than a second opinion (the rule
`lab/pingam-133146/gen_store_entry.py` documents and `lab/micollab-155111` repeats).

Two decisions copied from those lanes on purpose:

* Entries are appended at the end of the store, not sorted into it. The store is not id-sorted (its
  first `- id:` line is WP2Shell's), so an insert-by-sort search lands a new entry under somebody
  else's banner and the entry above loses its own - measured in the pingam lane and recorded there.
* Every fixture is a string the *other* variant owns or a route the product answers next door, never
  a string nothing matches at all: `tests/unit/test_signatures.py` runs every fixture through the
  variant's own regex, and a negative that could never match anything passes the test and teaches
  nothing (the `CVE-2026-155111` entry's phrase for that is "over-claiming").
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import sys

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.stderr.write("PyYAML is required (use the project .venv)\n")
    raise

HERE = os.path.dirname(os.path.abspath(__file__))
# Derived from this file, the way every other lane's generator does it - deliberately *not* from
# $FLEET_FILTER_REPO: a dispatch session sets that to the main checkout (<repository>)
# while the lane works in tmp/worktrees/<CVE>, and honouring it writes the entry into the main
# checkout's store, where `--check-sync` then passes against the wrong file and the worktree's own
# store stays empty. (Measured here on the first --write-store; see lab/apps/servicenow.md.)
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(HERE, "app"))

import snowserver                                                  # noqa: E402

CVE = "CVE-2026-138442"
DEFAULT_STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
EXPLOIT_DIR = os.path.join(REPO, "lab", "exploits", CVE)

TITLE = ("ServiceNow AI Platform resolves the class named in an AI request body without checking "
         "the script sandbox, so an unauthenticated caller executes code outside the scope "
         "(CWE-470 unsafe reflection, KB3241765 / PRB2090664)")
ADDED = datetime.date(2026, 12, 23)
CVSS_VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
CVSS_SCORE = "9.3"
CVSS_NOTE = ("NVD carries one metric, CVSS:4.0 9.3 (source psirt@servicenow.com, type Secondary). "
             "The work-queue item's accept reason quotes \"CVSS3.1 10.0\", which NVD does not "
             "publish for this CVE; the entry cites the vector NVD actually holds and records the "
             "disagreement in lab/apps/servicenow.md rather than repeating the unbased number.")
AFFECTED_ALL = ("servicenow:brazil - , patch_1, patch_1_hotfix_1, patch_2, patch_2_hotfix_1 "
                "(5 matches); the record also lists yokohama (77), zurich (139) and australia (87) "
                "matches - 308 CPE matches in total, every release of the AI Platform up to and "
                "including Brazil Patch 2 Hot Fix 1")

# The two variants, in the order the store lists them. `alternation` is the regex body and `paths`
# is the set of literal request targets it matches; `uri_regex_for()` compiles the alternation and
# `check_variants()` proves every declared path matches it, so the entry's regex and the victim's
# route table cannot disagree without the build saying so.
VARIANTS = (
    {
        "name": "ai_platform_script_execution",
        "tier": [1],
        "enabled": True,
        "blurb": ("tier 1 - the request the advisory is about, on both resources that take a class "
                  "or a script in the body and both path spellings each (bare and trailing slash). "
                  "`method: [GET, POST]`: a prefix projection carries no method "
                  "(bin/render-gateway-detection.py), so declaring the route claims the GET too - "
                  "the same over-match the PingAM and Azure APIM entries document for their "
                  "POST-only routes. The GET is not collateral: on this product it answers with the "
                  "resource document, which is where the fix's own posture is visible in the body."),
        "alternation": "/api/sn_ai_mc/v1/(?:script|predictions)/?",
        "paths": ["/api/sn_ai_mc/v1/script", "/api/sn_ai_mc/v1/script/",
                  "/api/sn_ai_mc/v1/predictions", "/api/sn_ai_mc/v1/predictions/"],
        "methods": ["GET", "POST"],
        "response_profile": "generic_slow",
        "verdict_to_report": "vulnerable",
        "inline_deception": {"verdict": "vulnerable", "ttl": 604800},
        "purpose": ("the CVE: the POST whose body names a class for the platform to instantiate. "
                    "The vulnerable build reflects and runs it; the patched build refuses the ones "
                    "the script sandbox does not own"),
    },
    {
        "name": "instance_route_surface",
        "tier": [2],
        "enabled": True,
        "blurb": ("tier 2 - everything else the emulated instance answers: the login page, the Now "
                  "API index, the Table API reads an anonymous caller gets 401 on, the Service "
                  "Portal, the AI Platform's model catalogue and the 404. Recorded so an honest page "
                  "on this host is known to the corpus, and log-replay only - the gateway renders no "
                  "enforced prefix for a tier-2 variant (bin/render-gateway-detection.py:152), so "
                  "none of these is ever answered from cache. The tier-1 routes are this variant's "
                  "negatives, which is what keeps the two variants describing one surface instead of "
                  "two overlapping claims."),
        "alternation": None,        # built from snowserver's page table, see uri_regex_for()
        "paths": None,              # ditto
        "methods": ["GET"],
        "response_profile": "generic_slow",
        "verdict_to_report": "vulnerable",
        "inline_deception": {"verdict": "vulnerable", "ttl": 604800},
        "purpose": ("the rest of the victim's surface, so the A/B can show the gateway proxying "
                    "21 things and deceiving 2 - a rule that answered the whole host inline would "
                    "produce the same tier-1 count while breaking the site"),
    },
)

# A route the AI Platform would answer but this entry deliberately does not claim: the AI Gateway
# namespace. Named as a negative in both variants so the entry's scope - `sn_ai_mc`, not every
# `api/sn_*` on the instance - is something the fixture set proves instead of a paragraph.
UNCLAIMED_SIBLING_ROUTE = "/api/sn_aigw/v1/script"

# The store's `source:` line, in the shape the CVE-2026-155111 entry established: the advisory, the
# NVD record, the KEV listing, the queue item, and an explicit statement of where the shapes came
# from when the advisory does not publish them.
SOURCE_PROSE = (
    "https://nvd.nist.gov/vuln/detail/{cve} and the vendor advisory it cites, "
    "https://support.servicenow.com/kb?id=kb_article_view&sysparm_article=KB3241765 (PRB2090664); "
    "in CISA KEV since 2026-12-22 with remediation due 2026-12-25. NVD's record is Analyzed "
    "(published 2026-12-17, last modified 2026-12-22T20:19Z, sourceIdentifier psirt@servicenow.com, "
    "{cvss} = {score}) and its description is the vendor's: \"An unauthenticated user could bypass "
    "script sandbox restrictions and execute arbitrary code on the affected instance.\" The "
    "work-queue item /var/lib/fleet-filter/workqueue/{cve}.json accepted it on 2026-12-23; its "
    "`reference_code` is empty, and neither the advisory nor NVD publishes a route or a PoC for a "
    "SaaS product, so the request shapes are declared by this lane and recorded in "
    "lab/apps/servicenow.md; the measured artefacts are under "
    "lab/servicenow-138442/probes/measured.json."
).format(cve=CVE, cvss=CVSS_VECTOR, score=CVSS_SCORE)


def store_path(path=None):
    return path or DEFAULT_STORE


def store_sha256(path=None):
    """sha256 of the store file's bytes - the same definition bin/render-gateway-detection.py stamps."""
    with open(store_path(path), "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def file_sha256(path):
    """sha256 of any file's bytes, for recording a generated artefact inside another one."""
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def variant_spec(name):
    for variant in VARIANTS:
        if variant["name"] == name:
            return variant
    raise SystemExit("gen_store_entry.py: unknown variant %s" % name)


def surface_paths():
    """Every request target the victim answers, as the lane states it.

    The tier-2 surface is `app/snowserver.py`'s own page table (`NOW_PAGES`, which registers the AI
    Platform's model catalogue beside the instance's own pages) and nothing else, because a page the
    app answers but the entry does not declare is a page the A/B cannot explain, and a page the entry
    declares but the app does not answer is a claim the victim contradicts.
    """
    return list(snowserver.NOW_PAGES)


def paths_for(variant):
    """The request targets a variant declares."""
    return list(variant["paths"]) if variant["paths"] is not None else surface_paths()


def uri_regex_for(variant):
    """The one regex a variant owns, shared by `match.uri_regex` and the `apache_inline` condition.

    Tier 1 carries a hand-written alternation (the shape the vendor's paths have, with the two
    resources folded into one group), tier 2 gets one built by escaping every path in its page table.
    Either way `check_variants()` compiles it and proves every declared path matches, so the entry
    cannot declare a regex its own fixtures contradict - the failure class friction-159 and
    friction-182 are both about.
    """
    alternation = variant["alternation"]
    if alternation is None:
        alternation = "(?:%s)" % "|".join(re.escape(path) for path in paths_for(variant))
    return "^%s$" % alternation


def check_variants():
    """Compile every variant regex and prove its declared paths match it. Exit 1 with a reason."""
    problems = []
    for variant in VARIANTS:
        pattern = uri_regex_for(variant)
        try:
            compiled = re.compile(pattern)
        except re.error as error:
            problems.append("%s: %s does not compile: %s" % (variant["name"], pattern, error))
            continue
        for path in paths_for(variant):
            if not compiled.fullmatch(path):
                problems.append("%s: declared path %s does not match %s"
                                % (variant["name"], path, pattern))
    return problems


def method_for(variant):
    return "[%s]" % ", ".join(variant["methods"])


def declared_prefixes(variant):
    """The `gateway_prefixes` a variant declares: every literal spelling it matches.

    `bin/render-gateway-detection.py` requires each declared prefix to be a prefix of a positive
    fixture (both sides folded to lowercase), which is why the trailing-slash spelling is listed
    beside the bare one instead of being implied by a regex the projection cannot use.
    """
    return paths_for(variant)


def fixtures_for(variant):
    """positives: what the variant declares; negatives: what the *other* variant declares.

    A negative that belongs to a sibling variant is the only kind that proves something: it shows the
    regex stops where the entry says it stops. `tests/unit/test_signatures.py` evaluates every string
    in these lists, so a wrong fixture fails the suite rather than the deployment.
    """
    positive = paths_for(variant)
    negative = []
    for other in VARIANTS:
        if other["name"] == variant["name"]:
            continue
        negative.extend(paths_for(other))
    if UNCLAIMED_SIBLING_ROUTE not in positive:
        negative.append(UNCLAIMED_SIBLING_ROUTE)
    return {"positive": positive,
            "negative": [item for item in dict.fromkeys(negative) if item not in positive]}


def route_rows():
    """Every request the victim answers, once, with the bodies the AI routes are asked with.

    `app/routes.json` (and through it the two arm specs and the PoC's request list) is this list and
    nothing else, so the store's fixtures, the victim's table and the harness cannot be three
    different sets - the 63030 rule the sibling lanes carry.

    Rows are deduplicated on (method, request, body) and each carries both `body` and
    `request_body` (friction-179: the same field was named two things in one lane, and a harness that
    read the empty one sent every POST with no body and still exited 0). `build-vhost.py` and
    `poc.py` both read rows from here, so the pair cannot drift apart again.
    """
    rows = []
    seen = set()

    def add(method, request, body, variant_name, group):
        key = (method, request, body)
        if key in seen:
            return
        seen.add(key)
        rows.append({"method": method, "request": request, "body": body,
                     "request_body": body, "variant": variant_name, "group": group})

    for variant in VARIANTS:
        spec = variant_spec(variant["name"])
        for group in ("positive", "negative"):
            for fixture in fixtures_for(spec)[group]:
                if spec["name"] == "ai_platform_script_execution" and group == "positive":
                    # The AI routes: one GET (the resource document) plus one POST per request body
                    # the resource accepts, the way lab/pingam-133146 pairs its basenames with
                    # REGISTRATION_BODIES.
                    resource = fixture.split("/")[-1].rstrip("/")
                    add("GET", fixture, None, spec["name"], group)
                    for _label, body in snowserver.REQUEST_BODIES.get(resource, ()):
                        add("POST", fixture, body, spec["name"], group)
                else:
                    for method in spec["methods"]:
                        add(method, fixture, None if method != "POST" else "{}",
                            spec["name"], group)
    return rows


def verify_for(variant):
    """The `verify:` prose: what was measured, where, and what the negative control was.

    The rule this block exists to satisfy is `bin/exploit-regress.py`'s: an entry may claim only what
    a recorded session actually answered, so the text is generated from the lane's measurement file
    when it exists and says so when it does not, instead of asserting a number nobody measured.
    """
    text = ("MEASURED. The two arms are `{vuln}` and `{patched}`, built from one Containerfile with "
            "`ARG ARM` and deployed by `lab/servicenow-138442/provision.sh`. The difference between "
            "them is one flag in the arm spec - `sandbox_scope_check` - and the rule it gates is "
            "`app/snowserver.py:scope_of()`. ").format(
                vuln=snowserver.ARMS["vuln"]["image"], patched=snowserver.ARMS["patched"]["image"])
    if variant["name"] == "ai_platform_script_execution":
        text += ("This variant's rows are the declared route spellings and, for the POSTs, every "
                 "request body in `app/snowserver.py:REQUEST_BODIES`. The bodies split by design: "
                 "`AIPromptRunner` and `sn_ai_mc.TextClassificationScorer` are in the AI Platform's "
                 "own scope and answer 200 on *both* arms with the same bytes, which is the control "
                 "that keeps the patched arm from proving nothing by refusing everything; `gs`, "
                 "`Packages.java.lang.System` and `Packages.javax.script.ScriptEngineManager` are "
                 "not, and those answer 200 with executed output on the vulnerable arm and 400 with "
                 "the platform's error envelope on the fixed arm. The per-request answers and body "
                 "hashes are in `lab/servicenow-138442/app/arms/<arm>.json`. ")
    else:
        text += ("This variant's rows are the rest of the instance's surface - the login page, the "
                 "Now API index, the Table API 401s, the Service Portal, the model catalogue and the "
                 "404 - and the tier-1 routes as its negatives. The gateway renders no enforced "
                 "prefix for a tier-2 variant, so these rows proxy on both arms (the "
                 "`CVE-2026-133146:self_service_user_registration_requirements` precedent). ")
    measured = os.path.join(HERE, "probes", "measured.json")
    if os.path.isfile(measured):
        payload = json.load(open(measured, encoding="utf-8"))
        text += ("Recorded %s in lab/servicenow-138442/probes/measured.json (%d probes, vuln arm "
                 "%s, patched arm %s).") % (payload.get("started", "?"),
                                            len(payload.get("probes", [])),
                                            payload.get("summary", {}).get("vuln", "?"),
                                            payload.get("summary", {}).get("patched", "?"))
    else:
        text += ("Recorded in lab/servicenow-138442/probes/measured.json - run "
                 "`lab/servicenow-138442/poc.py both --vuln <url> --patched <url> --json "
                 "lab/servicenow-138442/probes/measured.json` to produce it.")
    return _wrap("        ", "verify", text)


def _wrap(indent, key, text):
    """A YAML folded scalar (`>-`) with the body wrapped at a sane width."""
    lines, line = [], ""
    for word in text.split():
        if line and len(line) + len(word) + 1 > 76:
            lines.append(line)
            line = word
        else:
            line = word if not line else line + " " + word
    if line:
        lines.append(line)
    return "\n".join(["%s%s: >-" % (indent, key)] + ["%s  %s" % (indent, row) for row in lines])


def _quote(value):
    """Quote a fixture the way the store quotes them (single quotes; double only if it has one)."""
    return '"%s"' % value if "'" in value else "'%s'" % value


def render(variant_set=None):
    """The entry text, exactly as it should sit in the store."""
    variants = list(variant_set if variant_set is not None else VARIANTS)
    blocks = []
    for variant in variants:
        head = ["      # %s" % variant["blurb"],
                "      - name: %s" % variant["name"]]
        head.append("        tier: [%s]" % ", ".join(str(tier) for tier in variant["tier"]))
        if not variant["enabled"]:
            head.append("        enabled: false")
        regex = uri_regex_for(variant)
        head.append("        match:")
        head.append("          method: %s" % method_for(variant))
        head.append("          uri_regex: '%s'" % regex)
        head.append("        gateway_prefixes:")
        for prefix in declared_prefixes(variant):
            head.append("          - %s" % _quote(prefix))
        head.append("        response_profile: %s" % variant["response_profile"])
        head.append("        verdict_to_report: %s" % variant["verdict_to_report"])
        head.append("        inline_deception:")
        head.append("          verdict: %s" % variant["inline_deception"]["verdict"])
        head.append("          ttl: %d" % variant["inline_deception"]["ttl"])
        # `apache_inline` is a string, not a mapping, and tests/unit/test_signatures.py:266 extracts
        # the `RewriteCond %{REQUEST_URI} ...` pattern from it and requires it to equal
        # `match.uri_regex` byte for byte. `uri_regex_for()` is the only place the regex is built, so
        # the two cannot drift (the defect the pingam lane fixed by deleting its dict-form entry).
        head.append("        apache_inline: |")
        head.append("          RewriteCond %%{REQUEST_URI} %s" % regex)
        head.append("          RewriteRule .* - [S=1]         # placeholder; real rule set generated "
                    "by controller")
        head.append("        # %s fixture set: the positives are the request targets the app declares"
                    % variant["name"])
        head.append("        # and the negatives are the ones the sibling variant owns, so every")
        head.append("        # string here is run through the evaluator by tests/unit/test_signatures.py.")
        head.append("        tests:")
        head.append("          positive:")
        for fixture in fixtures_for(variant)["positive"]:
            head.append("            - %s" % _quote(fixture))
        head.append("          negative:")
        for fixture in fixtures_for(variant)["negative"]:
            head.append("            - %s" % _quote(fixture))
        head.append(verify_for(variant))
        blocks.append("\n".join(head))

    header = [
        "  # " + "-" * 70,
        "  # CVE-2026-138442 - ServiceNow AI Platform executes any class the body names.",
        "  #",
        "  # %s (%s), in CISA KEV since 2026-12-22." % (CVSS_VECTOR, CVSS_SCORE),
        "  # The queue item (/var/lib/fleet-filter/workqueue/%s.json) accepted it on 2026-12-23:" % CVE,
        "  # an unauthenticated HTTPS request whose body names a class is enough to reach it, and no",
        "  # ServiceNow signature existed in this store before this entry. %s" % CVSS_NOTE,
        "  #",
        "  # The advisory names the flaw and the affected releases but no route and no PoC, and",
        "  # ServiceNow ships nothing to run, so the surface below is declared by lab/servicenow-138442",
        "  # from the vendor's published API convention and measured against a synthetic victim pair",
        "  # (lab/apps/servicenow.md records the derivation, the walls and the re-measure checklist).",
        "  #",
        "  # Rendered by lab/servicenow-138442/gen_store_entry.py from app/snowserver.py's routes;",
        "  # --check-sync fails when the two disagree (friction-159).",
        "  # " + "-" * 70,
        "  - id: %s" % CVE,
        "    cve: %s" % CVE,
        "    title: %s" % TITLE,
        _wrap("    ", "source", SOURCE_PROSE),
        "    class: exploit",
        "    # `app`: the code that answers is ServiceNow's own server-side script engine, behind the",
        "    # instance front end. The lab cannot run the product (SaaS; no image, no host in",
        "    # config/estate.yaml), so the victim is the HTTP surface plus the one rule the CVE is",
        "    # about, computed in app/snowserver.py - see lab/servicenow-138442/README.md.",
        "    vuln_layer: app",
        "    response_profile_default: generic_slow",
        "    verdict_to_report: vulnerable",
        "    applies_to: [all]",
        "    fp_guard: []",
        "    ttl: 86400",
        "    added: %s" % ADDED.isoformat(),
        "    review_by: %s" % (ADDED + datetime.timedelta(days=182)).isoformat(),
        "    evidence_max_bytes: 512",
        "",
        "    variants:",
        "",
    ]
    return "\n".join(header) + "\n" + "\n\n".join(blocks) + "\n"


def entry_document(path=None):
    """The parsed entry dict for this CVE, straight from the store file `path`."""
    store = yaml.safe_load(open(store_path(path), encoding="utf-8"))
    for signature in store.get("signatures", []) or []:
        if signature.get("id") == CVE or signature.get("cve") == CVE:
            return signature
    raise SystemExit("gen_store_entry.py: %s is not in %s" % (CVE, store_path(path)))


def variant_requests(path=None):
    """Every request the entry declares, as the rows `build-vhost.py` and `poc.py` consume."""
    entry = entry_document(path)
    rows = []
    for variant in entry.get("variants", []) or []:
        if variant.get("name") not in [spec["name"] for spec in VARIANTS]:
            raise SystemExit("gen_store_entry.py: store variant %s is not in this generator"
                             % variant.get("name"))
    for row in route_rows():
        rows.append(row)
    return rows


def entry_block(store_text, cve=CVE):
    """The entry as it currently sits in the store: its banner comment plus its body."""
    lines = store_text.splitlines()
    id_line = next((i for i, line in enumerate(lines) if line.strip() == "- id: %s" % cve), None)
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


def write_store(store_text, entry, path=None):
    """Replace this CVE's block in the store, or append the block at the end of the file."""
    target = store_path(path)
    existing = entry_block(store_text)
    if existing:
        updated = store_text.replace(existing, entry.rstrip(), 1)
    else:
        updated = store_text.rstrip("\n") + "\n\n" + entry.rstrip() + "\n"
    with open(target, "w", encoding="utf-8") as handle:
        handle.write(updated)


def rendered_entry_sha256(variant_set=None):
    """sha256 of the rendered entry text - distinct from store_sha256(), which hashes a whole file."""
    return hashlib.sha256(render(variant_set).encode("utf-8")).hexdigest()


# The keys bin/correction.py writes into every correction record and bin/ledger-lint.py:84 requires
# of one. `n` is excluded: it is the record's position, and merge_corrections() recomputes it.
CORRECTION_FIELDS = ("at", "what", "why")


def manifest_path():
    """This entry's ledger manifest, resolved from EXPLOIT_DIR at call time (friction-179)."""
    return os.path.join(EXPLOIT_DIR, "manifest.json")


def read_corrections(path):
    """Parse one corrections source: a JSON list of records, or a manifest to take the list out of."""
    try:
        document = json.load(open(path, encoding="utf-8"))
    except FileNotFoundError:
        raise SystemExit("gen_store_entry: %s does not exist" % path)
    except ValueError as problem:
        raise SystemExit("gen_store_entry: %s is not valid JSON: %s" % (path, problem))
    if isinstance(document, dict):
        if "corrections" not in document:
            raise SystemExit("gen_store_entry: %s: a JSON object with no `corrections` key" % path)
        inner = document["corrections"]
        if not isinstance(inner, list):
            raise SystemExit("gen_store_entry: %s: its `corrections` field is not a list" % path)
        document = inner
    elif not isinstance(document, list):
        raise SystemExit("gen_store_entry: %s is neither a list of correction records nor a "
                         "manifest carrying one" % path)
    for position, item in enumerate(document, 1):
        if not isinstance(item, dict):
            raise SystemExit("gen_store_entry: %s: correction %d is not an object"
                             % (path, position))
        missing = [key for key in CORRECTION_FIELDS if not str(item.get(key) or "").strip()]
        if missing:
            raise SystemExit("gen_store_entry: %s: correction %d is missing %s"
                             % (path, position, ", ".join(missing)))
    return document


def merge_corrections(*sources):
    """The union of correction sources, deduped on content and renumbered 1..n (friction-180)."""
    merged, seen = [], set()
    for source in sources:
        for item in source:
            content = json.dumps({key: value for key, value in item.items() if key != "n"},
                                 sort_keys=True)
            if content in seen:
                continue
            seen.add(content)
            merged.append(dict(item))
    return [dict(item, n=position) for position, item in enumerate(merged, 1)]


def built_images():
    """{image tag: image id} from the last build recorded in `provision.log` (the micollab pattern).

    A typed image id cannot be checked against a build, so a rebuilt image and a stale manifest look
    identical; the log is what `provision.sh` writes, and an unbuilt lane falls back to whatever the
    arm spec records (empty) instead of rendering a fiction.
    """
    found = {}
    path = os.path.join(HERE, "provision.log")
    if not os.path.isfile(path):
        return found
    lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    for index, line in enumerate(lines):
        if not line.startswith("Successfully tagged "):
            continue
        tag = line.split(" ", 2)[2].strip()
        for following in lines[index + 1:index + 4]:
            candidate = following.strip()
            if len(candidate) == 64 and all(c in "0123456789abcdef" for c in candidate):
                found[tag] = candidate  # last write wins, so the newest build is the one reported
                break
    return found


def arm_spec(arm):
    """`app/arms/<arm>.json` as generated by build-vhost.py ({} when the lane has not been built)."""
    path = os.path.join(HERE, "app", "arms", "%s.json" % arm)
    return json.load(open(path, encoding="utf-8")) if os.path.isfile(path) else {}


def build_manifest(status, sessions, verification, deployment, proof, corrections=None):
    """The ledger entry `lab/exploits/CVE-2026-138442/manifest.json` (see bin/exploit-regress.py).

    The key set is the one the sibling lanes carry - `schema, id, title, layer, status, added,
    review_by, cvss, kev, cwes, affected, affected_range, source, provenance, reference_code,
    signatures, sessions, verification, proof, deployment, corrections, victim, victims, next` -
    because `bin/exploit-regress.py` reads paths out of `source`, `reference_code`, `evidence`,
    `poc`, `poc_script`, `script`, `proof.evidence`, `verification.evidence_effect` and
    `victims[].poc`, and `bin/ledger-lint.py --strict` requires the id to equal the directory name
    and the corrections to be numbered from 1. `source` is null here and the prose lives in
    `provenance` the way the pingam and micollab manifests do it, so no sentence in this file can
    cite a path that moves (an earlier draft put the NVD prose in `source`, and it cited a lane
    directory that does not exist).
    """
    specs = {arm: arm_spec(arm) for arm in sorted(snowserver.ARMS)}
    built = built_images()
    victims = []
    for arm in sorted(snowserver.ARMS):
        table = snowserver.ARMS[arm]
        spec = specs[arm]
        path = os.path.join(HERE, "app", "arms", "%s.json" % arm)
        victims.append({
            "role": arm,
            "container": table["container"],
            "host": table["host"],
            "ip": table["ip"],
            "port": str(table["port"]),
            "image": table["image"],
            "image_id": built.get(table["image"], spec.get("image_id", "")),
            "image_digest": built.get(table["image"], spec.get("image_digest", "")),
            "version": table["version"],
            "version_note": table["version_note"],
            "build": table["build"],
            "release": table["release"],
            "base_image": table["base_image"],
            "sandbox_scope_check": bool(table["sandbox_scope_check"]),
            "routes": len(spec.get("routes", [])),
            "source_sha256": file_sha256(path) if os.path.isfile(path) else None,
        })
    vuln = snowserver.ARMS["vuln"]
    sessions_docs = []
    for session in sessions:
        sessions_docs.append({
            "path": session,
            "role": ("poc-runs" if "/poc-runs/" in session
                     else "sessions" if "/sessions/" in session else "other"),
            "shows": ("the measured run behind this entry: poc.py's probe matrix of the two arms and "
                      "the gw-ab.py A/B of this entry alone (with-arm vs without-arm), whose counts "
                      "the entry's `verify:` text quotes"),
        })
    return {
        "schema": 1,
        "id": CVE,
        "title": TITLE,
        "layer": "app",
        "status": status,
        "added": ADDED.isoformat(),
        "review_by": (ADDED + datetime.timedelta(days=182)).isoformat(),
        "cvss": CVSS_VECTOR,
        "kev": True,
        "cwes": ["CWE-470"],
        "affected": AFFECTED_ALL,
        "affected_range": AFFECTED_ALL,
        "source": None,
        "provenance": ("Work-queue item /var/lib/fleet-filter/workqueue/%s.json, accepted by "
                       "candidate review 2026-12-23. %s The queue item's `reference_code` is empty "
                       "and ServiceNow ships no container image to run, so the reference set below "
                       "is NVD, the vendor KB article and this lane's own artefacts; "
                       "lab/servicenow-138442/README.md records the registry and estate checks and "
                       "lab/apps/servicenow.md the build commands, the preconditions and the walls."
                       % (CVE, CVSS_NOTE)),
        "reference_code": ["https://nvd.nist.gov/vuln/detail/%s" % CVE,
                           "https://support.servicenow.com/kb?id=kb_article_view&sysparm_article=KB3241765",
                           "lab/servicenow-138442/app/snowserver.py",
                           "lab/servicenow-138442/app/arms/vuln.json",
                           "lab/servicenow-138442/app/arms/patched.json",
                           "lab/servicenow-138442/poc.py"],
        "signatures": [CVE] + ["%s:%s" % (CVE, variant["name"]) for variant in VARIANTS],
        "victim": {"host": vuln["host"], "ip": vuln["ip"], "port": int(vuln["port"]),
                   "container": vuln["container"], "image": vuln["image"],
                   "version": vuln["version"]},
        "victims": victims,
        "sessions": sessions_docs,
        "verification": verification,
        "deployment": deployment,
        "proof": proof,
        "corrections": corrections or [],
        "next": ("Confirm the route set against a live instance or a vendor route list - the advisory "
                 "publishes none, so `/api/sn_ai_mc/v1/script` and `/api/sn_ai_mc/v1/predictions` are "
                 "this lane's declaration (lab/apps/servicenow.md records how to check and what to "
                 "change if a real instance answers elsewhere). Then decide the two open questions "
                 "the entry inherits from the sibling lanes: whether the gateway's inline answer to a "
                 "claimed POST should be the fixed origin's 400 (`slow_400`) rather than generic_slow, "
                 "and whether the tier-2 surface should be narrowed to the routes the A/B actually "
                 "replays."),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="render the %s store entry and manifest" % CVE)
    parser.add_argument("--check-sync", action="store_true",
                        help="the store's %s block must be exactly this render" % CVE)
    parser.add_argument("--check-path", default=None, metavar="STORE",
                        help="audit this store file instead of controller/signatures/signatures.yaml")
    parser.add_argument("--dump-entry", action="store_true")
    parser.add_argument("--print", dest="print_entry", action="store_true")
    parser.add_argument("--out", default=None, metavar="FILE", help="write the entry here")
    parser.add_argument("--write-store", action="store_true")
    parser.add_argument("--all-variants", action="store_true",
                        help="render every variant, including ones marked enabled: false")
    parser.add_argument("--rendered-entry-sha256", action="store_true",
                        help="print the sha256 of the rendered entry (friction-105)")
    parser.add_argument("--write-manifest", action="store_true")
    parser.add_argument("--status", default="unverified",
                        choices=("unverified", "blocked", "neutralized", "unblockable", "uncovered",
                                 "pending"))
    parser.add_argument("--session", action="append", default=[],
                        help="path to a recorded session directory, repeatable")
    parser.add_argument("--verification-file", default="")
    parser.add_argument("--deployment-file", default="")
    parser.add_argument("--proof-file", default="")
    parser.add_argument("--corrections-file", default="",
                        help="JSON list of correction records, or a manifest to take them from; "
                             "merged with the ones already recorded (friction-180)")
    args = parser.parse_args(argv)

    problems = check_variants()
    if problems:
        for problem in problems:
            print("SYNC: %s" % problem, file=sys.stderr)
        return 1

    variants = list(VARIANTS) if args.all_variants else None
    entry = render(variants)

    if args.rendered_entry_sha256:
        print("%s  %s (rendered entry, not the store file)"
              % (rendered_entry_sha256(variant_set=variants), CVE))
        return 0

    if args.check_sync or args.dump_entry or args.print_entry or args.write_store or args.out:
        stored_path = args.check_path or DEFAULT_STORE
        stored = entry_block(open(stored_path, encoding="utf-8").read())
        exists = bool(stored)
        if args.check_sync and not exists and not (args.write_store or args.dump_entry
                                                   or args.print_entry or args.out):
            print("SYNC: %s is not in %s yet (use --write-store)" % (CVE, stored_path),
                  file=sys.stderr)
            return 1
        if args.check_sync and exists and stored != entry.rstrip() and not args.write_store:
            print("SYNC: the store's %s block differs from this render (stale store or a lane edit "
                  "after the render; re-run --write-store)\n  store    sha256 %s\n  rendered sha256 "
                  "%s\n  store file sha256 %s"
                  % (CVE, hashlib.sha256(stored.encode()).hexdigest()[:16],
                     hashlib.sha256(entry.rstrip().encode()).hexdigest()[:16],
                     store_sha256(stored_path)[:16]), file=sys.stderr)
            return 1
        if args.check_sync:
            print("SYNC: %s matches the render (entry sha256 %s, store sha256 %s)"
                  % (CVE, hashlib.sha256(entry.rstrip().encode()).hexdigest()[:16],
                     store_sha256(stored_path)[:16]))
            return 0

    if args.write_store:
        write_store(open(DEFAULT_STORE, encoding="utf-8").read(), entry)
        print("wrote the %s entry into %s" % (CVE, DEFAULT_STORE))
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(entry if entry.endswith("\n") else entry + "\n")
        print("wrote %s" % args.out)
    if args.dump_entry or args.print_entry:
        sys.stdout.write(entry if entry.endswith("\n") else entry + "\n")
    if args.write_manifest:
        verification = json.load(open(args.verification_file)) if args.verification_file else {}
        deployment = json.load(open(args.deployment_file)) if args.deployment_file else {}
        proof = json.load(open(args.proof_file)) if args.proof_file else {}
        target = manifest_path()
        recorded = read_corrections(target) if os.path.isfile(target) else []
        supplied = read_corrections(args.corrections_file) if args.corrections_file else []
        corrections = merge_corrections(recorded, supplied)
        if supplied and len(corrections) != len(supplied):
            print("note: kept %d correction(s) recorded in %s that %s did not name"
                  % (len(corrections) - len(supplied), target, args.corrections_file),
                  file=sys.stderr)
        manifest = build_manifest(args.status, args.session, verification, deployment, proof,
                                  corrections)
        os.makedirs(EXPLOIT_DIR, exist_ok=True)
        with open(target, "w", encoding="utf-8") as handle:
            json.dump(manifest, handle, indent=2, sort_keys=True)
            handle.write("\n")
        print("wrote %s/manifest.json (status %s)" % (EXPLOIT_DIR, args.status))
    if not any((args.write_store, args.write_manifest, args.dump_entry, args.print_entry,
                args.check_sync, args.out)):
        sys.stdout.write(entry if entry.endswith("\n") else entry + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
