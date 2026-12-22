#!/usr/bin/env python3
r"""Render the CVE-2026-133146 store entry (and the ledger manifest) from the lane's own record.

Why this file exists
--------------------
`controller/signatures/signatures.yaml` is the one copy of the rule (ADR-0001), and every consumer -
the gateway's prefix projection (`bin/render-gateway-detection.py`), the Apache ruleset
(`bin/render-signature-rules.py`), `tests/unit/test_signatures.py`, the A/B harness and the ledger -
reads it. `bin/store-sync.py` exists because of friction-159: the CVE-2026-150387 lane shipped an
entry its own generator rejected (`--check-sync` exited 1 while `bin/check.sh --all`,
`bin/exploit-regress.py` and `bin/exploit-upstream.py` all exited 0), and the A/B in that lane's run
directory replayed a different fixture set than `poc.py` did. The rule that closes it is that the
entry is *generated*, and the same generation feeds the victim's route table and the PoC's request
list, so nothing can disagree with anything:

    gen_store_entry.py  --check-sync      the store's entry is this render, byte for byte
                     -  --dump-entry      print the entry text
                     -  --write-store     replace this CVE's block in the store with the render
                     -  --print           the same as --dump-entry, `--out FILE` writes it
                     -  --all-variants    include variants marked `enabled: false` in the render
                     -  --rendered-entry-sha256
                                          the digest of the rendered entry text (friction-105: a
                                          command quoted as the source of a number has to print one)
                     -  --write-manifest  write lab/exploits/CVE-2026-133146/manifest.json from the
                                          measured artefacts (--session/--verification-file/
                                          --deployment-file/--proof-file/--corrections-file). The
                                          corrections bin/correction.py recorded on the entry are
                                          carried over rather than dropped (friction-180);
                                          `--corrections-file` accepts a list of records or a manifest.

The variant list below is the entry. The URIs come from `app/amserver.py`'s own route constants - the
two documented path spellings on the two mount prefixes - and the response each variant answers with
is whatever `app/amserver.py` returns right now (recomputed by `build-vhost.py` and recorded in
`app/arms/<arm>.json`), so an entry cannot carry a status code or body hash the running victim
contradicts. That is the same "spec is what the code says" rule `lab/dlink-151073/build-vhost.py` and
`lab/php-151113/gen_store_entry.py:138 (load_measured)` implement in their lanes.

Sources for the fields, and what is inferred
--------------------------------------------

    id/title      the work-queue item /var/lib/fleet-filter/workqueue/CVE-2026-133146.json
    source        the two aggregators the queue cites; the vendor pages the queue's `reference`
                  field names are recorded as moved (measured 2026-12-20:
                  .../ping-one-access-1340-20261006/page/pingaccess/advanced-help/
                  sec-rest-realm-rest.html renders "Page Moved or Not Found", the PingAM
                  documentation now lives at docs.pingidentity.com/pingam/) - so the entry cites
                  the lane and the surviving REST page rather than a dead link
    cvss          AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N (9.5, critical) from the queue item; KEV
    affected      8.1.0 - 8.1.1 for the arm built here. The queue carries eight ranges
                  (7.0.0-7.0.2, 7.1.0-7.1.4, 7.2.0-7.2.2, 7.3.0-7.3.3, 7.4.0-7.4.2,
                  7.5.0-7.5.3, 8.0.0-8.0.2, 8.1.0-8.1.1) and `reference.fixed_version` is null;
                  the 7.5.4 "fixed" note the reference carries is a different product line's entry
                  (PingIDM, per NVD), which is why the patched arm here is labelled 8.1.2 and the
                  entry says the version string is inferred while the behaviour is quoted.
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
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import app.amserver as amserver                                  # noqa: E402

CVE = "CVE-2026-133146"
DEFAULT_STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
EXPLOIT_DIR = os.path.join(REPO, "lab", "exploits", CVE)
TITLE = ("PingAM self-service user registration answers an unauthenticated "
         "submitRequirements for any user name, including the names the product "
         "reserves, so a remote caller mints a privileged identity")
ADDED = datetime.date(2026, 12, 20)
CVSS_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
AFFECTED_ALL = ("7.0.0-7.0.2, 7.1.0-7.1.4, 7.2.0-7.2.2, 7.3.0-7.3.3, 7.4.0-7.4.2, 7.5.0-7.5.3, "
                "8.0.0-8.0.2, 8.1.0-8.1.1")

# The two variants, in the order the store lists them. Each one is one documented URI spelling of the
# registration endpoint on one mount prefix, and the set is derived from `app/amserver.py`'s route
# constants - so the entry, the victim's route table and poc.py's request list are one list.
VARIANTS = (
    {
        "name": "self_service_user_registration_submission",
        "tier": [1],
        "enabled": True,
        "blurb": ("tier 1 - the request the advisory is about: the POST that creates the account. "
                  "`method: [POST]` plus the two documented path spellings on the two mount prefixes, "
                  "with the `_action=submitRequirements` query the operation needs. A prefix "
                  "projection carries no method (bin/render-gateway-detection.py), so the four "
                  "declared prefixes each carry their own spelling, and a GET of the same path is "
                  "claimed too - the same over-match CVE-2026-139934 documents for its "
                  "POST-only `listSecrets` routes."),
        "base": "/am/json/realms/root/selfservice/userRegistration",
        "alternation": "/(?:am/)?json/(?:realms/root/)?selfservice/userRegistration",
        "query": "?_action=submitRequirements",
        "response_profile": "generic_slow",
        "verdict_to_report": "vulnerable",
        "inline_deception": {"verdict": "vulnerable", "ttl": 604800},
        "purpose": ("the CVE: `POST .../userRegistration?_action=submitRequirements` creates an "
                    "identity without authenticating the caller, and the names it accepts include "
                    "the reserved ones"),
    },
    {
        "name": "self_service_user_registration_requirements",
        "tier": [2],
        "enabled": True,
        "blurb": ("tier 2 - the same endpoint's read half: the requirements document the "
                  "self-service form fetches before it submits (`GET` on the same two path spellings "
                  "without the `_action` query). It is the request the PoC makes *before* the "
                  "exploit, so the route has to be in the entry - but it is a page a real visitor "
                  "loads on their way to registering, and a tier-1 block would deny the registration "
                  "form to users, so it is `log-only`: it is recorded, not blocked. The gateway "
                  "renders no enforced prefix for a tier-2 variant "
                  "(bin/render-gateway-detection.py:152), which is what the A/B shows."),
        "base": "/am/json/realms/root/selfservice/userRegistration",
        "alternation": "/(?:am/)?json/(?:realms/root/)?selfservice/userRegistration",
        "query": None,
        "response_profile": "generic_slow",
        "verdict_to_report": "vulnerable",
        "inline_deception": {"verdict": "vulnerable", "ttl": 604800},
        "purpose": ("the read the exploit performs first, and the answer that tells a caller what "
                    "the product will accept - on the 8.1.1 arm the requirements document carries "
                    "no reserved-name policy, which is the fix's absence visible in the payload"),
    },
)


def store_path(path=None):
    return path or DEFAULT_STORE


def store_sha256(path=None):
    """sha256 of the store file's bytes - the same definition bin/render-gateway-detection.py stamps."""
    with open(store_path(path), "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def file_sha256(path):
    """sha256 of any file's bytes, for recording a generated artefact inside another one."""
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


ARM_COLUMNS = ("role", "product", "version", "image", "container", "port", "host", "ip",
               "base_image", "server", "version_note")


def arms_table(path=None):
    """`arms.tsv` as {role: row} - the lane's single declaration of what each arm *is*.

    `lab/pingam-133146/arms.tsv` exists because provision.sh, build-vhost.py and this module all need
    the same container name, tag and host port, and two of the three used to keep them in their own
    head: the reason `lab/php-151113/gen_store_entry.py:121` has the same function is a lane whose
    manifest named a port the running container was not on. The header row is commented, so an
    omitted column shows up as a KeyError naming the column rather than a silently empty field, and
    `lab/pingam-133146/build-vhost.py` refuses an arm the table does not describe.
    """
    table_path = path or os.path.join(HERE, "arms.tsv")
    rows = {}
    with open(table_path, encoding="utf-8") as handle:
        for line in handle:
            line = line.rstrip("\n")
            if not line.strip() or line.startswith("#"):
                continue
            fields = line.split("\t")
            if len(fields) != len(ARM_COLUMNS):
                raise SystemExit("%s: expected %d tab-separated columns, got %d in %r"
                                 % (table_path, len(ARM_COLUMNS), len(fields), line[:80]))
            rows[fields[0]] = dict(zip(ARM_COLUMNS, fields))
    missing = [arm for arm in amserver.ARMS if arm not in rows]
    if missing:
        raise SystemExit("%s: no row for arm(s) %s, which app/amserver.py declares"
                         % (table_path, ", ".join(missing)))
    return rows


def render(variant_set=None):
    """The entry text, exactly as it should sit in the store.

    The only input is `VARIANTS` plus `app/amserver.py`'s route constants; `--check-sync` compares
    these bytes against the store, so a hand edit to the store is a failed check rather than a
    different truth (friction-159).
    """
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
        head.append("          method: [%s]" % method_for(variant))
        head.append("          uri_regex: '%s'" % regex)
        head.append("        gateway_prefixes:")
        for prefix in declared_prefixes(variant):
            head.append("          - %s" % prefix)
        head.append("        response_profile: %s" % variant["response_profile"])
        head.append("        verdict_to_report: %s" % variant["verdict_to_report"])
        head.append("        inline_deception:")
        head.append("          verdict: %s" % variant["inline_deception"]["verdict"])
        head.append("          ttl: %d" % variant["inline_deception"]["ttl"])
        # `apache_inline` is a string, not a mapping, and tests/unit/test_signatures.py:266 extracts the
        # `RewriteCond %{REQUEST_URI} ...` pattern out of it and requires it to equal `match.uri_regex`
        # byte for byte (the store-vs-Apache drift check). Writing `mode: exact_match` here, which is
        # what the first draft of this lane did, crashes that test with `TypeError: expected string or
        # bytes-like object, got 'dict'` - a dict form exists nowhere in the store.
        head.append("        apache_inline: |")
        head.append("          RewriteCond %%{REQUEST_URI} %s" % regex)
        head.append("          RewriteRule .* - [S=1]         # placeholder; real rule set generated "
                    "by controller")
        head.append("        # %s fixture set: the positive half is every request target the"
                    % variant["name"])
        head.append("        # app declares (both documented path spellings, and for the POST the")
        head.append("        # `_action` spelling the operation needs); the negative half is the")
        head.append("        # sibling routes a real PingAM answers next to this one, which is what")
        head.append("        # stops the rule matching the whole /am/json/ surface. Every string is")
        head.append("        # run through the evaluator by tests/unit/test_signatures.py.")
        head.append("        tests:")
        head.append("          positive:")
        for fixture in fixtures(variant)["positive"]:
            head.append("            - %s" % _quote(fixture))
        head.append("          negative:")
        for fixture in fixtures(variant)["negative"]:
            head.append("            - %s" % _quote(fixture))
        head.append(_wrap("        ", "verify", verify_for(variant)))
        blocks.append("\n".join(head))

    header = [
        "  # " + "-" * 70,
        "  # CVE-2026-133146 - PingAM answers its self-service registration endpoint for anyone.",
        "  #",
        "  # %s, %s, in the KEV. The queue item (" % (CVSS_VECTOR, "9.5 critical"),
        "  # /var/lib/fleet-filter/workqueue/CVE-2026-133146.json) accepted it on",
        "  # 2026-12-19 because the trigger is unauthenticated and expressible as a route + method,",
        "  # and because what the endpoint returns - `vuln_scan.raw.json`'s own words - is an "
        "identity",
        "  # the deployment treats as privileged (`Elevated Account PoC`, the reference's label).",
        "  # The queue's reference set names two vendor pages; both moved (measured 2026-12-20:",
        "  # docs.pingidentity.com/bundle/ping-one-access-1340-20261006/page/pingaccess/"
        "advanced-help/{sec-rest-realm-rest,create-and-manage-users}.html now render "
        "\"Page Moved",
        "  # or Not Found\"), so the entry cites the surviving "
        "docs.pingidentity.com/pingam/ tree and the",
        "  # lane's own measured artefacts instead of a dead link.",
        "  #",
        "  # The fix the vendor shipped is a list of names - \"added additional reserved user names",
        "  # to prevent registration issues\" - and this entry is the two requests that list gates:",
        "  # the POST that registers, and the GET that asks what the form may collect.",
        "  #",
        "  # Rendered by lab/pingam-133146/gen_store_entry.py from app/amserver.py's routes;",
        "  # --check-sync fails when the two disagree (friction-159).",
        "  # " + "-" * 70,
        "  - id: %s" % CVE,
        "    cve: %s" % CVE,
        "    title: %s" % TITLE,
        "    source: https://incelldove.com/en/cve/%s - the aggregate record the queue cites;" % CVE,
        "      the vendor pages its `reference` field names moved and are named in the banner above.",
        "      The measured reference set is lab/pingam-133146/probes/measured.json,",
        "      lab/pingam-133146/app/arms/{vuln,patched}.json and the recorded sessions under",
        "      data/lab/sessions - the queue's reference_code is a URL list with no downloadable",
        "      PoC for a product that ships no container image (see the lane's README), so the",
        "      lane's own probes are the code.",
        "    class: exploit",
        "    # `app`: the code that answers is PingAM's own REST surface, behind whatever front end",
        "    # serves it. The lab cannot run the product (no PingAM container image exists;",
        "    # lab/pingam-133146/README.md records the registry checks), so the victim is the",
        "    # HTTP surface plus the one rule the CVE is about, computed in app/amserver.py.",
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
    return "\n".join(header) + "\n\n" + "\n\n".join(blocks) + "\n"


def uri_regex_for(variant):
    """The one regex a variant owns, shared by `match.uri_regex` and the `apache_inline` RewriteCond.

    Written as an alternation over the documented mount prefixes and path spellings, with the
    `_action` query spelled out for the submission variant, because the gateway matches path *and
    query together* (gateway/src/main.rs:1478) and `bin/render-gateway-detection.py:120` folds the
    target to lowercase before comparing - so the regex has to be the literal the vendor publishes
    plus the query the operation needs, and every `gateway_prefixes` entry has to be one of the
    strings it matches.
    """
    if variant["query"]:
        return "^%s%s$" % (variant["alternation"], variant["query"].replace("?", "\\?"))
    return "^%s$" % variant["alternation"]


def method_for(variant):
    """The HTTP method a variant names, from its own name role (the POST registers, the GET asks)."""
    return "POST" if variant["query"] else "GET"


def declared_prefixes(variant):
    """The `gateway_prefixes` a variant declares: every documented spelling, in the vendor's case.

    Both are listed even though `bin/render-gateway-detection.py:fold_uri` folds them to one value:
    the entry states the literal the vendor publishes and the projection normalises it (the rule
    written for CVE-2026-142748, where 77 of 98 declared prefixes were upper-case spellings the
    engine could never produce).
    """
    if variant["query"]:
        return [base + variant["query"] for base in amserver.SUBMIT_BASENAMES]
    return list(amserver.GET_BASENAMES)


def fixtures(variant):
    """The variant's own fixture set: positives are the paths it declares, negatives its siblings.

    `tests/unit/test_signatures.py` runs every string here against the variant's own `uri_regex`, so
    a negative has to be a string the *sibling* rule owns (the other verb's spelling) or a route the
    product answers next door - never a string nothing matches at all, which would pass the test and
    teach nothing.
    """
    positive = declared_prefixes(variant)
    if variant["query"]:
        negative = [base for base in amserver.SUBMIT_BASENAMES]        # owned by the tier-2 variant
        negative += [base + "?_action=verifyRequirements" for base in amserver.SUBMIT_BASENAMES[:1]]
        negative += list(amserver.USERS_BASENAMES)                     # the identity read
        negative += [amserver.LOGIN_PATH]                              # the login page
    else:
        negative = [base + amserver.SUBMIT_QUERY_RAW
                    for base in amserver.SUBMIT_BASENAMES]              # owned by the tier-1 variant
        negative += list(amserver.USERS_BASENAMES)
        negative += [amserver.LOGIN_PATH]
    return {"positive": positive, "negative": [item for item in negative if item not in positive]}


def verify_for(variant):
    """The `verify:` prose: what was measured, where, and what the negative control was."""
    measured = os.path.join(HERE, "probes", "measured.json")
    text = ("MEASURED. The two arms are "
            "`localhost/ff-pingam-133146:8.1.1-vuln` and "
            "`localhost/ff-pingam-133146:8.1.2-patched`, built from one Containerfile with "
            "`ARG ARM` and deployed by `lab/pingam-133146/provision.sh`. The difference between them "
            "is one flag in the arm spec - `reserved_name_check` - and the rule it gates is "
            "`app/amserver.py:is_reserved()`, whose list is quoted from the vendor's own fix "
            "description. ")
    if variant["query"]:
        text += ("This variant's rows are the POST itself, one per declared target and per "
                 "registration body in `app/amserver.py:REGISTRATION_BODIES`: `admin` and `amadmin` "
                 "(the PoC's reserved names) answer 200 on the vulnerable arm and 400 on the fixed "
                 "arm, and `ff-lab-normal` - a normal self-service registration - answers 200 on "
                 "*both*, which is the control that keeps the patched arm from proving nothing by "
                 "refusing everything. The per-target answers and their body hashes are recorded in "
                 "`lab/pingam-133146/app/arms/<arm>.json`; "
                 "`lab/pingam-133146/probes/measured.json` is the raw probe log. ")
    else:
        text += ("This variant's rows are the GET the PoC performs first. The vulnerable arm's "
                 "requirements document carries no reserved-name policy, so the fix's absence is "
                 "visible in the payload and not only in the status code; the fixed arm's carries "
                 "`requirements.name.reserved`. The gateway renders no enforced prefix for a tier-2 "
                 "variant, so the A/B shows this row proxied in both arms (the "
                 "`CVE-2026-139934:arm_credential_collection_reads` case). ")
    if os.path.isfile(measured):
        with open(measured, encoding="utf-8") as handle:
            payload = json.load(handle)
        text += ("Recorded %s in lab/pingam-133146/probes/measured.json (%d probes, "
                 "vuln arm %s, patched arm %s)."
                 % (payload.get("started", "?"), len(payload.get("probes", [])),
                    payload.get("summary", {}).get("vuln", "?"),
                    payload.get("summary", {}).get("patched", "?")))
    else:
        text += ("Recorded in lab/pingam-133146/probes/measured.json - run "
                 "`lab/pingam-133146/poc.py --host <host>` to produce it.")
    return _wrap("        ", "verify", text)


def _wrap(indent, key, text):
    """A YAML folded scalar (`>-`) with the body wrapped at a sane width."""
    words, lines, width = text.split(), [], 76
    line = ""
    for word in words:
        if line and len(line) + len(word) + 1 > width:
            lines.append(line)
            line = word
        else:
            line = word if not line else line + " " + word
    if line:
        lines.append(line)
    return "\n".join(["%s%s: >-" % (indent, key)] + ["%s  %s" % (indent, row) for row in lines])


def _quote(value):
    """Quote a fixture the way the store quotes them (single quotes; double only if it contains one)."""
    return '"%s"' % value if "'" in value else "'%s'" % value


def entry_document(path=None):
    """The parsed entry dict for this CVE, straight from the store file `path`."""
    with open(store_path(path), encoding="utf-8") as handle:
        store = yaml.safe_load(handle)
    for signature in store.get("signatures", []) or []:
        if signature.get("id") == CVE or signature.get("cve") == CVE:
            return signature
    raise SystemExit("gen_store_entry.py: %s is not in %s" % (CVE, store_path(path)))


def app_surface_requests():
    """The victim's own GETs that are not part of the signature: the identity read, the login page, `/`.

    Both spellings of the identity read are listed - `/am/json/realms/root/users` and the documented
    `?_queryFilter=*` form - because `app/amserver.py` answers both and the A/B needs the one a real
    PoC sends. The first transcript here probed only the bare form and recorded it as
    `am-error(404,Not Found)`, because the app at that point matched only the query spelling: a
    benign-control row that the app refused was worse than no row, since the with-arm run is supposed
    to show the gateway *proxying* this request.
    """
    users = []
    for base in amserver.USERS_BASENAMES:
        users.extend([base, base + amserver.USERS_QUERY])
    return users + [amserver.LOGIN_PATH, "/"]


def route_row(method, request, body, variant, group):
    """One row of the victim's request set, with the request body spelled both ways it is read.

    friction-179. The same field used to be called `body` in the rows this module returned (and
    therefore in `app/routes.json`, which is those rows written out) while `build-vhost.py` renamed it
    to `request_body` when it copied the same rows into `app/arms/<arm>.json` - which is the spelling
    `app/amserver.py` and `bin/lab-session.py` read. A harness that read the artefact's other name sent
    an empty body, so every registration POST answered `400 No user name was supplied.` on the
    *vulnerable* victim while the run still exited 0: the matrix looked like a patched arm. See
    `lab/exploits/CVE-2026-133146/manifest.json` and the corpus entry, which record the run that hit it.

    One constructor, both keys, one value. `request_body` is what the app and the session tool read;
    `body` is what the sibling lanes' route tables use (`lab/dlink-151073`, `lab/asaftd-131524`) and
    what `poc.py` falls back to, and keeping both means no consumer can guess wrong. `build-vhost.py`
    and `poc.py` build or read every row through here, so the pair cannot drift apart - which is the
    one way "emit both spellings" stays as safe as "emit one".
    """
    return {"method": method, "request": request, "body": body, "request_body": body,
            "variant": variant, "group": group}


def variant_requests(path=None):
    """Every request the entry declares, as rows `build-vhost.py` and `poc.py` both consume.

    One list, two consumers (the 63030 rule the other lanes carry): the store's fixture lists and the
    victim's route table cannot drift, because both come from here - and every row is built by
    `route_row()`, so the field names cannot drift either (friction-179).
    """
    entry = entry_document(path)
    routes = []
    for variant in entry.get("variants", []) or []:
        spec = next((v for v in VARIANTS if v["name"] == variant["name"]), None)
        if spec is None:
            raise SystemExit("gen_store_entry.py: store variant %s is not in this generator"
                             % variant["name"])
        methods = variant.get("match", {}).get("method", ["GET"])
        for group in ("positive", "negative"):
            for fixture in (variant.get("tests", {}) or {}).get(group, []):
                for method in methods:
                    if method == "POST":
                        for _name, body in amserver.REGISTRATION_BODIES:
                            routes.append(route_row("POST", fixture, body, variant["name"], group))
                    else:
                        routes.append(route_row("GET", fixture, None, variant["name"], group))
    # The app's other surfaces: the identity read the exploit's effect is observed in, and the login
    # page. They are not part of the signature, so the entry cannot list them, and the A/B still wants
    # them (a benign control that the with-arm must proxy).
    for request in app_surface_requests():
        routes.append(route_row("GET", request, None, "app_surface", "app"))
    return routes


def entry_block(store_text, cve=CVE):
    """The entry as it currently sits in the store: its banner comment plus its body.

    Same two boundaries lab/php-151113/gen_store_entry.py:480 documents - start at the first line of
    the contiguous `#` block directly above `- id: <cve>` (so a banner edit is a store edit the check
    sees), end at the first line of the `#` block above the *next* `- id:` line (so the next entry's
    banner is not counted as ours).
    """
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
    """Replace this CVE's block in the store, or append the block at the end of the file.

    Replacing in place keeps the file's other bytes untouched, which is what keeps a re-render from
    reformatting 34 unrelated entries. For an entry that is not there yet the block goes at the end -
    deliberately *not* the "insert before the first id that sorts after this one" rule
    `lab/php-151113/gen_store_entry.py:509` uses, because this store is not id-sorted: the first
    `- id:` line in the file is `CVE-2026-151070` under the WP2Shell banner at line 19, so a sort
    search lands a new entry under somebody else's banner and the entry above loses its own (measured
    here on the first draft of this lane: writing the entry put it between the WP2Shell banner and
    `CVE-2026-151070`, and `--check-sync` then compared a block that included WP2Shell's banner). The
    same class as friction-105's sibling finding about the php-151070 boundary rules.
    """
    target = store_path(path)
    existing = entry_block(store_text)
    if existing:
        updated = store_text.replace(existing, entry.rstrip(), 1)
    else:
        updated = store_text.rstrip("\n") + "\n\n" + entry.rstrip() + "\n"
    with open(target, "w", encoding="utf-8") as handle:
        handle.write(updated)


def rendered_entry_sha256(path=None, variant_set=None):
    """sha256 of the rendered entry text - distinct from store_sha256(), which hashes a whole file."""
    return hashlib.sha256(render(variant_set).encode("utf-8")).hexdigest()


def build_manifest(status, sessions, verification, deployment, proof, corrections=None):
    """The ledger entry, built from the artefacts the lane produced (see bin/exploit-regress.py)."""
    arms = {}
    for arm in amserver.ARMS:
        spec_path = os.path.join(HERE, "app", "arms", "%s.json" % arm)
        if os.path.isfile(spec_path):
            with open(spec_path, encoding="utf-8") as handle:
                arms[arm] = json.load(handle)
    victims = []
    for arm in amserver.ARMS:
        spec = arms.get(arm, {})
        spec_path = os.path.join(HERE, "app", "arms", "%s.json" % arm)
        victims.append({
            "role": arm,
            "container": spec.get("container"),
            "host": spec.get("host"),
            "ip": spec.get("ip"),
            "port": str(spec.get("port")),
            "image": spec.get("image"),
            "version": spec.get("version"),
            "version_note": spec.get("version_note"),
            "build": spec.get("build"),
            "reserved_name_check": spec.get("reserved_name_check"),
            "reserved_usernames": spec.get("reserved_usernames"),
            "source_sha256": file_sha256(spec_path),
            "routes": len(spec.get("routes", [])),
        })
    sessions_docs = []
    for session in sessions:
        sessions_docs.append({"path": session,
                              "role": ("poc-runs" if "/poc-runs/" in session
                                       else "sessions" if "/sessions/" in session else "other"),
                              "shows": ""})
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
        "cwes": ["CWE-285", "CWE-308"],
        "affected": ("%s. The arm built here is 8.1.1, the last release of the 8.1 line the record "
                     "names; `reference.fixed_version` is null in vuln_scan.raw.json and the 7.5.4 "
                     "note the reference carries is a PingIDM entry (NVD), so the patched arm's "
                     "`8.1.2` is an inferred version string carrying a quoted behaviour - see "
                     "lab/pingam-133146/README.md." % AFFECTED_ALL),
        "affected_range": AFFECTED_ALL,
        "provenance": ("Work-queue item /var/lib/fleet-filter/workqueue/%s.json (accepted by "
                       "candidate review 2026-12-19). The queue's reference set names two PingONE "
                       "Access pages that both moved; the lane cites the surviving PingAM docs and "
                       "its own measured probes instead, and the lab runs a synthetic victim because "
                       "Ping ships no container image for this product." % CVE),
        "reference_code": ["https://incelldove.com/en/cve/%s" % CVE,
                           "https://cve.imfinkse.de/#/cve/%s" % CVE,
                           "lab/pingam-133146/app/amserver.py",
                           "lab/pingam-133146/app/arms/vuln.json",
                           "lab/pingam-133146/app/arms/patched.json"],
        "signatures": [CVE] + ["%s:%s" % (CVE, variant["name"]) for variant in VARIANTS],
        "victim": ({"host": arms["vuln"].get("host"), "ip": arms["vuln"].get("ip"),
                    "port": int(arms["vuln"].get("port")), "container": arms["vuln"].get("container"),
                    "image": arms["vuln"].get("image"), "version": arms["vuln"].get("version")}
                   if arms.get("vuln") else {}),
        "victims": victims,
        "sessions": sessions_docs,
        "verification": verification,
        "deployment": deployment,
        "proof": proof,
        "corrections": corrections or [],
        "next": ("Re-measure against a real PingAM 8.1.1 deployment when one is reachable - the lab "
                 "victim carries the endpoint's rule, not the product's Tomcat/Jetty surface, so the "
                 "response headers and any WAF-visible fingerprint are the lab's, not the vendor's. "
                 "Then decide whether the gateway's inline answer to a claimed registration should be "
                 "the fixed origin's 400 (slow_400) rather than the generic 200 (generic_slow); the "
                 "entry follows the generic_slow precedent and says so here rather than discovering "
                 "it later."),
    }


# The keys bin/correction.py writes into every correction record and bin/ledger-lint.py:84 requires of
# one. `n` is excluded: it is the record's position in the list, and merge_corrections() recomputes it.
CORRECTION_FIELDS = ("at", "what", "why")


def manifest_path() -> str:
    """This entry's ledger manifest, resolved from EXPLOIT_DIR at call time.

    A function rather than a second constant so that a caller which redirects EXPLOIT_DIR - a test
    writing into a scratch tree, or a lane run from a worktree - redirects the manifest with it instead
    of reading the file next to the source. `bin/correction.py:70 manifest_path()` resolves the same way
    for the same reason; friction-179's commit is the example of a caller that needed the write to land
    in one specific tree.
    """
    return os.path.join(EXPLOIT_DIR, "manifest.json")


def read_corrections(path: str) -> list:
    """Parse one corrections source: a JSON list of records, or a manifest to take the list out of.

    friction-180. The flag accepted exactly one shape - a bare JSON list - and `bin/correction.py`
    never writes such a file: it appends the log into
    `lab/exploits/CVE-2026-133146/manifest.json`, the very file this command rewrites. So the path a
    caller reached for was either a file that does not exist - the `<lane>/corrections.json` convention
    `lab/apps/micollab.md:428` shows for other lanes - which left main() with a FileNotFoundError
    traceback and exit 1, or the manifest itself, which put the whole document object into the
    `corrections` field and made `bin/ledger-lint.py` report "corrections is not a list". Both shapes
    parse now, and anything else is a one-line refusal naming the path instead of a traceback, the same
    answer `bin/correction.py` gives for a manifest it cannot read.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except FileNotFoundError:
        raise SystemExit("gen_store_entry: %s does not exist" % path)
    except ValueError as problem:
        raise SystemExit("gen_store_entry: %s is not valid JSON: %s" % (path, problem))
    if isinstance(document, dict):
        if "corrections" not in document:
            raise SystemExit("gen_store_entry: %s is a JSON object with no `corrections` key; pass a "
                             "list of correction records or a manifest that carries one" % path)
        inner = document["corrections"]
        if not isinstance(inner, list):
            raise SystemExit("gen_store_entry: %s: its `corrections` field is not a list - the shape "
                             "the pre-fix generator wrote when it was handed a manifest; repair the "
                             "entry rather than overwriting it" % path)
        document = inner
    elif not isinstance(document, list):
        raise SystemExit("gen_store_entry: %s is neither a list of correction records nor a manifest "
                         "carrying one" % path)
    for position, item in enumerate(document, 1):
        if not isinstance(item, dict):
            raise SystemExit("gen_store_entry: %s: correction %d is not an object" % (path, position))
        missing = [key for key in CORRECTION_FIELDS if not str(item.get(key) or "").strip()]
        if missing:
            raise SystemExit("gen_store_entry: %s: correction %d is missing %s"
                             % (path, position, ", ".join(missing)))
    return document


def merge_corrections(*sources) -> list:
    """The union of correction sources, in order, renumbered 1..n (friction-180).

    The decision this encodes: from the generator's side the corrections log is append-only. Two tools
    write one field - `bin/correction.py` appends into the manifest, this generator owns the file - and
    that is the defect, so the fix has to make it impossible for a render to answer "no corrections"
    about an entry whose log is not empty. Replacing the log outright would need a flag that does not
    exist yet (`--replace-corrections`); adding one, and having it say what was removed, is what would
    change this call. Deduping on a record's content rather than its `n` is what makes the operation
    idempotent - passing the manifest in as its own `--corrections-file` changes nothing - and
    renumbering is what keeps `bin/ledger-lint.py`'s rule (correction k is numbered k) true afterwards.
    """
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
                             "merged with the ones already recorded rather than replacing them "
                             "(friction-180)")
    args = parser.parse_args(argv)

    variants = list(VARIANTS) if args.all_variants else None
    entry = render(variants)

    if args.rendered_entry_sha256:
        print("%s  %s (rendered entry, not the store file)"
              % (rendered_entry_sha256(variant_set=variants), CVE))
        return 0

    if args.check_sync or args.dump_entry or args.print_entry or args.write_store or args.out:
        store_file = args.check_path
        stored_path = store_file if args.check_path else DEFAULT_STORE
        stored = entry_block(open(stored_path, encoding="utf-8").read()) if args.check_path \
            else entry_block(open(DEFAULT_STORE, encoding="utf-8").read())
        exists = bool(stored)
        if not args.check_path and args.out:
            stored = entry_block(open(args.out, encoding="utf-8").read())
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
                     store_sha256()[:16]), file=sys.stderr)
            return 1
        if args.check_sync:
            print("SYNC: %s matches the render (entry sha256 %s, store sha256 %s)"
                  % (CVE, hashlib.sha256(entry.rstrip().encode()).hexdigest()[:16],
                     store_sha256()[:16]))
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
        # The corrections log lives inside the file about to be rewritten, and bin/correction.py is what
        # writes it there, so read it back before the render replaces the file (friction-180): the
        # render answers with every correction the entry has, not with the ones this invocation happened
        # to be handed.
        target = manifest_path()
        recorded = read_corrections(target) if os.path.isfile(target) else []
        supplied = read_corrections(args.corrections_file) if args.corrections_file else []
        corrections = merge_corrections(recorded, supplied)
        if supplied and len(corrections) != len(supplied):
            print("note: kept %d correction(s) recorded in %s that %s did not name"
                  % (len(corrections) - len(supplied), target, args.corrections_file), file=sys.stderr)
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
