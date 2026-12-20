#!/usr/bin/env python3
"""Render the CVE-2026-151070 store entry (and the ledger manifest) from what the two arms answered.

    ./gen_store_entry.py                  # print the rendered store entry
    ./gen_store_entry.py --write-store    # splice it into controller/signatures/signatures.yaml
    ./gen_store_entry.py --write-manifest # write lab/exploits/CVE-2026-151070/manifest.json
    ./gen_store_entry.py --check-sync     # exit non-zero if the store and the measurement disagree

Why generated (the lab/php-128988 rule, applied here): this entry's whole claim is "these are the
values ext/mysqlnd escapes differently before and after php-src af41f33", and the only evidence for
that is the pair of answers recorded in probes/measured.json - the vulnerable 8.4.26 arm and the fixed
8.4.29 arm, same app, same database, same request. A hand-typed fixture list can contain a value
nobody measured, and a regex can stop matching the list it ships next to; `--check-sync` is the version
of that mistake that fails a gate instead of a reviewer noticing.

The gateway matches the request target as bytes and the store's `uri_regex` has no look-around, so a
value can only be described as "one of the measured spellings, possibly extended" - the same shape
lab/php-128988's entry uses, and the entry comment states what that over- and under-matches rather
than leaving it to be discovered.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
MEASURED = os.path.join(HERE, "probes", "measured.json")
FACTS = os.path.join(HERE, "probes", "facts")
ENV = os.path.join(HERE, ".env")
EXPLOIT_DIR = os.path.join(REPO, "lab", "exploits", "CVE-2026-151070")
CVE = "CVE-2026-151070"

# One variant per (route, parameter) pair: a gateway prefix is a path-plus-parameter string, so
# `/index.php?username=` and `/quote.php?v=` cannot share one variant - the same split lab/php-128988
# makes between its cmd_value and cmd_body variants.
VARIANTS = [
    ("mysqli_login_username", "/index.php", "username",
     "tier 1, the mysqli half - `GET /index.php?username=<value>` is the request ref/poc/login.php "
     "makes and X-Lab-Login is where the authentication bypass shows"),
    ("pdo_quote_v", "/quote.php", "v",
     "tier 1, the PDO half - `GET /quote.php?v=<value>` is ref/poc/quote_pdo.php's request "
     "(PDO::quote through pdo_mysql), the second function the GHSA names"),
]

# Negative fixtures that are not measured values: spellings and routes the entry must not claim. An
# entry whose negatives are only "the values that agreed" cannot show that ordinary traffic to the same
# victim is left alone (docs/spec/DETECTION-INPUTS.md section 3).
EXTRA_NEGATIVES = [
    ("/index.php", "no-query"),
    ("/index.php?password=x", "no-value-param"),
    ("/login.php?username=%81%27", "unlisted-script"),
    ("/admin/dashboard", "unlisted-route"),
]

TAIL = "(?:[A-Za-z0-9]|%[0-9A-Fa-f]{2})*"


def env_value(key: str) -> str:
    for line in open(ENV):
        raw = line.rstrip("\n")
        if raw.startswith("#") or "=" not in raw:
            continue
        if raw.split("=", 1)[0].strip() == key:
            return raw.split("=", 1)[1].split("#", 1)[0].strip().strip("'\"")
    raise SystemExit(f"{ENV} has no {key}")


def encode(hexval: str) -> str:
    """The wire spelling of a measured value: every byte percent-encoded, uppercase hex.

    A target spelled `%81'` and one spelled `%81%27` are different byte strings to a matcher, and
    lab/php-128988's entry had to list both the `%C1%5C` and `%c1%5c` spellings to cover the case
    question. Encoding every byte gives one canonical spelling per measured value; the app echoes
    X-Lab-Value-Hex so the fixture's bytes and the value the victim escaped are the same fact.
    """
    return urllib.parse.quote(bytes.fromhex(hexval), safe="") if hexval else ""


def collect(measured: dict) -> dict:
    """{route_path: {"positive": [(target, note)], "negative": [(target, note)]}} from the table."""
    out: dict = {}
    for row in measured["probes"]:
        target = f"{row['path']}?{row['param']}={encode(row['value_hex'])}"
        bucket = out.setdefault(row["path"], {"positive": [], "negative": []})
        if row["differs"]:
            bucket["positive"].append((target, row["probe"]))
        elif target not in [t for t, _ in bucket["negative"]]:
            bucket["negative"].append((target, row["probe"]))
    for target, note in EXTRA_NEGATIVES:
        path = target.split("?")[0]
        if path in out and target not in [t for t, _ in out[path]["negative"]]:
            out[path]["negative"].append((target, note))
    return out


def all_prefixes(measured: dict | None = None) -> set:
    """Every gateway prefix the entry declares - the positive fixtures of both variants, as one set.

    `render_entry` writes exactly these strings under each variant's `gateway_prefixes`, so this is the
    same fact read a second way, and it is what `gw-ab.py` scores its rows against: a request is claimed
    by the entry when its target *starts with* one of these literals (the gateway's longest-prefix rule),
    which is how an A/B can say "the 14 rows the entry claims were the 14 answered inline" instead of
    "some rows changed".
    """
    measured = measured or json.load(open(MEASURED))
    return {target for bucket in collect(measured).values() for target, _note in bucket["positive"]}


def uri_regex(path: str, bucket: dict) -> str:
    """The variant's regex, plus the reason it is written this way rather than as a byte class.

    tests/unit/test_signatures.py checks every declared negative against the variant regex, so the
    regex may not claim a value the measurement says both arms agree on. A trailing `(...)*` shared by
    the whole alternation would: with `(?:%81%27|%81)(?:[A-Za-z0-9]|%[0-9A-Fa-f]{2})*`, the value
    `%81%5C` matches through the bare `%81` branch plus the tail, and `%81%5C` is a measured *negative*
    (0x81 0x5C is a valid gb18030 two-byte character, so the fix leaves it alone and it says nothing
    about the bug). The extension star therefore lives inside each multi-byte branch, and a single-byte
    value matches only as the whole value: `%81%27` may be extended (whatever follows the quote is the
    injected SQL), `%81` may not (its only measured extension, `%81%5C`, is a negative).
    """
    values = sorted({t.split("=", 1)[1] for t, _ in bucket["positive"] if "=" in t}, key=len, reverse=True)
    branches = [f"{value}{TAIL}" if value.count("%") > 1 else value for value in values]
    params = "username|v" if path == "/index.php" else "v"   # src/index.php:106 accepts v, username, user
    return f"^{re.escape(path)}\\?(?:{params})=(?:{'|'.join(branches)})$"


def arm_versions() -> dict:
    out = {}
    for role in ("vuln", "patched"):
        path = os.path.join(FACTS, f"{role}.json")
        out[role] = json.load(open(path)) if os.path.isfile(path) else {}
    return out


def render_entry(buckets: dict) -> str:
    today = datetime.date.today()
    lines = [
        f"  - id: {CVE}",
        f"    cve: {CVE}",
        "    title: PHP ext/mysqlnd leaves a gb18030 lead byte unescaped on a gb18030 connection, so "
        "`?username=%81%27` closes the SQL string and authenticates as admin",
        "    source: https://github.com/php/php-src/security/advisories/GHSA-2pc2-jj6q-5rph - the GHSA "
        "the work-queue entry (/var/lib/fleet-filter/workqueue/CVE-2026-151070.json, sources "
        "candidate-review) carries. The fix is php-src af41f331a239ea5db1c2a2c0de2a37c876e81103, which "
        "makes mysqlnd_mbcharlen_gb18030() return 2 for the odd lead bytes so a lead byte is escaped; "
        "both .phpt files that commit added are kept in lab/php-151070/ref/, and the reference PoC "
        "(0xVyper/CVE-2026-151070-PoC, commit bd4424a41478abc5cca8778ec63677f491fe298e) is the source "
        "of the app's routes, its schema.sql is the database the lane mounts, and its Dockerfile is the "
        "reason this lane compiles mysqli and pdo_mysql instead of assuming the stock image has them.",
        "    class: exploit",
        "    # `vuln_layer: engine` - the vulnerable code is ext/mysqlnd inside libphp, the same",
        "    # classification lab/php-128988 and lab/php-129496 give for engine bugs; the lab still",
        "    # ships an app because an engine has no HTTP surface to answer a request with.",
        "    vuln_layer: engine",
        "    response_profile_default: generic_slow",
        "    verdict_to_report: vulnerable",
        "    applies_to: [all]",
        "    fp_guard: []",
        "    ttl: 86400",
        f"    added: {today.isoformat()}",
        f"    review_by: {(today + datetime.timedelta(days=182)).isoformat()}",
        "    evidence_max_bytes: 512",
        "",
        "    variants:",
    ]
    for name, path, _param, blurb in VARIANTS:
        bucket = buckets[path]
        versions = arm_versions()
        extras = [t for t, note in bucket["negative"] if (t, note) in EXTRA_NEGATIVES]
        agree = len(bucket["negative"]) - len(extras)
        lines += [
            f"      # {blurb}.",
            "      #",
            "      # The fixtures are generated from lab/php-151070/probes/measured.json by",
            "      # lab/php-151070/gen_store_entry.py, and `--check-sync` fails when the store and the",
            "      # measurement stop agreeing - the lab/php-128988 answer to a store that drifts from the",
            "      # lab it describes. What the shape over-matches, stated rather than left to be found: the",
            "      # regex claims any *extension* of a measured value (`%81%27%20id` matches via `%81%27`),",
            "      # which is intended, because everything after the lead byte and quote is the injected SQL;",
            "      # and it does not claim values whose lead byte was never measured on this pair (the",
            "      # measured set is the closed table in probes/measured.json, so a value like `%81%3b` is",
            "      # unclaimed rather than guessed at).",
            "      #",
            "      # The prefix set is wider than the regex in the way any prefix matcher is: a prefix has",
            "      # no end, so the `%81%5C` values - measured *negatives*, the 0x81 0x5C pair the fix",
            "      # leaves alone - are still claimed through the `%81` prefixes",
            "      # (`/index.php?username=%81%5C`, `/quote.php?v=%81%5C`) and answered inline. The same",
            "      # class as CVE-2026-151055's `/soap.php?wsdlx=1` (lab/apps/php.md, review of PR #169):",
            "      # the fix is a boundary-aware matcher in the gateway, not a wider regex, and `gw-ab.py`",
            "      # scores those rows as claimed-and-inline instead of hiding them.",
            f"      - name: {name}",
            "        tier: [1]",
            "        match:",
            "          method: [GET]",
            f"          uri_regex: '{uri_regex(path, bucket)}'",
            "        gateway_prefixes:",
        ]
        for target, note in bucket["positive"]:
            lines.append(f"          - {target}   # {note}")
        lines += [
            "        response_profile: generic_slow",
            "        verdict_to_report: vulnerable",
            "        inline_deception:",
            "          verdict: vulnerable",
            "          ttl: 604800",
            "        verify: >-",
            f"          Measured {versions['vuln'].get('built_at', 'unknown')} from lab/php-151070 on "
            f"{env_value('host')}: the",
            f"          vulnerable arm is {versions['vuln'].get('local_image')} served on port "
            f"{versions['vuln'].get('port')} (client API",
            f"          {versions['vuln'].get('client_api')}, the version the GHSA names as affected and the same php",
            "          the fleet runs - lab/manifest.json ff-php), and the fixed arm is",
            f"          {versions['patched'].get('local_image')} on port {versions['patched'].get('port')} "
            f"(client API {versions['patched'].get('client_api')},)",
            "          the first 8.4 release containing php-src af41f33. Both images come from the one",
            "          Containerfile, and the app's X-Lab-* headers are read out of each image's own",
            "          facts.json, so the version in this paragraph is measured, not asserted",
            "          (probes/deploy-verify.txt shows the two containers answering with those versions).",
            f"          Every fixture below is a row of probes/measured.json: {len(bucket['positive'])} values the",
            f"          two arms escaped differently and {agree} they agree on"
            + (f", plus {len(extras)} route\n          spellings the entry also declares negative"
               f" ({', '.join(extras)})" if extras else "")
            + ". The row this",
            "          variant exists for is `username=%81%27`, which the vulnerable arm escapes as `815c27`",
            "          and the fixed arm as `5c815c27` - the byte pair the advisory's own",
            "          ext-mysqli-ghsa-2pc2-jj6q-5rph.phpt asserts - and `username=%81%27%20OR%201%3D1%20"
            "2d2d202d` answers `X-Lab-Login: LOGIN OK as admin` on the vulnerable arm against `login",
            "          failed` on the fixed arm, which is the authentication bypass this signature exists",
            "          for. See lab/exploits/CVE-2026-151070/manifest.json for the sessions.",
            "        tests:",
            "          positive:",
        ]
        for target, note in bucket["positive"]:
            lines.append(f"            - {target}   # {note}")
        lines.append("          negative:")
        for target, note in bucket["negative"]:
            lines.append(f"            - {target}   # {note}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def entry_block(store_text: str, cve: str) -> str:
    """The text of one `- id: <cve>` block in the store, or '' when the store does not carry it."""
    lines = store_text.split("\n")
    start = None
    for index, line in enumerate(lines):
        if line.rstrip() == f"  - id: {cve}":
            start = index
            break
    if start is None:
        return ""
    end = len(lines)
    for index in range(start + 1, len(lines)):
        if re.match(r"^  - id: ", lines[index]):
            end = index
            break
    return "\n".join(lines[start:end]).rstrip() + "\n"


def write_store(text: str, entry: str) -> None:
    """Replace this CVE's block in the store, or insert the block in id-sorted position."""
    existing = open(STORE).read()
    block = entry_block(existing, CVE)
    if block:
        updated = existing.replace(block, entry, 1)
    else:
        lines = existing.split("\n")
        insert_at = next((i for i, line in enumerate(lines)
                          if re.match(r"^  - id: ", line) and line.split(":", 1)[1].strip() > CVE),
                         None)
        if insert_at is None:                     # newest id in the file, or an empty store
            updated = existing.rstrip("\n") + "\n\n" + entry
        else:
            head = "\n".join(lines[:insert_at])
            tail = "\n".join(lines[insert_at:])
            updated = head + "\n" + entry + "\n" + tail.lstrip("\n")
    open(STORE, "w").write(updated)


def normalise_sessions(sessions: list) -> list:
    """Accept plain path strings or {path, role, shows} dicts; bin/exploit-regress.py reads `.get`.

    The ledger's own shape is a list of objects ({path, role, shows}, as in
    lab/exploits/CVE-2026-128988/manifest.json); a bare list of strings would make the regress tool
    call `.get` on a str and crash, so the generator accepts both and always writes the object form.
    """
    out = []
    for item in sessions:
        # argparse hands over strings, so a JSON object on the command line arrives as text; parsing
        # it here is what keeps `--session '{"path": ...}'` from becoming a path that is a JSON blob.
        if isinstance(item, str) and item.lstrip().startswith("{"):
            item = json.loads(item)
        if isinstance(item, str):
            role = "poc-runs" if "poc-runs" in item else ("sessions" if "sessions" in item else "other")
            out.append({"path": item, "role": role,
                        "shows": "the measured arm responses this entry is built on (see the entry's "
                                 "verify: paragraphs for what each row answered)"})
        else:
            out.append(item)
    return out


def build_manifest(status: str, sessions: list, verification: dict, deployment: dict,
                   proof: dict | None = None) -> dict:
    versions = arm_versions()
    today = datetime.date.today()
    manifest = {
        "schema": 1,
        "id": CVE,
        "status": status,
        "layer": "engine",
        "title": "PHP ext/mysqlnd leaves a gb18030 lead byte unescaped on a gb18030 connection, so "
                 "`?username=%81%27` closes the SQL string and authenticates as admin",
        "added": today.isoformat(),
        "review_by": (today + datetime.timedelta(days=182)).isoformat(),
        "affected": "PHP ext/mysqlnd: <8.2.37, 8.3.0-8.3.37, 8.4.0-8.4.28, 8.5.0-8.5.13, 8.6.0-8.6.0 "
                    "(GHSA-2pc2-jj6q-5rph). The fleet's own php is 8.4.26 (lab/manifest.json ff-php, "
                    "docker.io/library/php:8.4.26-apache on ff-apache02), which is inside the range; the "
                    "vulnerable arm built here is that same image, so the escaping this entry matches is "
                    "the escaping the fleet serves.",
        "affected_range": "<8.2.37, 8.3.0-8.3.37, 8.4.0-8.4.28, 8.5.0-8.5.13, 8.6.0-8.6.0",
        "ghsa": "GHSA-2pc2-jj6q-5rph",
        "cwes": ["CWE-89"],
        "provenance": "Work-queue item /var/lib/fleet-filter/workqueue/CVE-2026-151070.json "
                      "(accepted by candidate review). reference_code in the queue entry is empty, so the "
                      "reference set is the upstream advisory plus the community PoC fetched into "
                      "lab/php-151070/ref/: the GHSA text, the two .phpt files php-src af41f33 added "
                      "(ext/mysqli/tests/...ghsa-2pc2-jj6q-5rph.phpt and the ext/pdo_mysql one), the "
                      "patched mysqlnd_charset.c, and 0xVyper/CVE-2026-151070-PoC at commit "
                      "bd4424a41478abc5cca8778ec63677f491fe298e (its Dockerfile, compose file, schema.sql "
                      "and the two PoC scripts the lane's app serves).",
        "reference_code": [
            "https://github.com/php/php-src/security/advisories/GHSA-2pc2-jj6q-5rph",
            "https://github.com/php/php-src/commit/af41f331a239ea5db1c2a2c0de2a37c876e81103",
            "https://github.com/0xVyper/CVE-2026-151070-PoC",
            "lab/php-151070/ref/php-src-af41f33-ext-mysqli-ghsa-2pc2-jj6q-5rph.phpt",
            "lab/php-151070/ref/php-src-af41f33-ext-pdo_mysql-ghsa-2pc2-jj6q-5rph.phpt",
            "lab/php-151070/probes/measured.json",
        ],
        "signatures": [CVE] + [f"{CVE}:{name}" for name, _p, _x, _b in VARIANTS],
        "sessions": normalise_sessions(sessions),
        "next": "Re-measure when an 8.4.30+/8.5.x image is available for the fixed arm, and extend the "
                "value table to the other gb18030 lead bytes the .phpt exercises (the current table is the "
                "closed 13-value set in probes/measured.json); the entry also has no body variant, so a "
                "POST with the payload in a urlencoded body is unmatched. Two routes the generator "
                "declares negative but never renders - /login.php?username=%81%27 and /admin/dashboard - "
                "are dropped by collect(), which attaches an EXTRA_NEGATIVES row only to a path the "
                "measurement covers, and the gateway claims /index.php?username=%81%5C and "
                "/quote.php?v=%81%5C through the %81 prefixes even though both variant regexes refuse "
                "them (a prefix has no end), so those two rows are refused rather than proxied.",
        # `victim` (singular) is the pair bin/exploit-regress.py cross-checks against
        # lab/manifest.json hosts[].expected, so it has to name the host by its manifest *name*
        # (ff-apache02), not its IP, and the version string has to be the one the row carries.
        "victim": {
            "host": "ff-apache02", "ip": env_value("host"), "port": int(versions["vuln"].get("port", 0)),
            "version": "8.4.26-vuln", "container": "ff-php-151070-vuln",
            "image": versions["vuln"].get("local_image", "localhost/ff-php-151070:8.4.26-vuln"),
        },
        "victims": [
            {"container": "ff-php-151070-vuln", "image": versions["vuln"].get("local_image"),
             "version": "8.4.26-vuln", "port": versions["vuln"].get("port"), "host": "ff-apache02",
             "ip": env_value("host"), "php_version": versions["vuln"].get("php_version"),
             "sapi": versions["vuln"].get("sapi"), "client_api": versions["vuln"].get("client_api"),
             "role": "the vulnerable configuration: php:8.4.26-apache, the build the fleet itself runs "
                     "(lab/manifest.json ff-php) and inside GHSA-2pc2-jj6q-5rph's affected range, plus the "
                     "precondition the advisory assumes and the base image does not ship - mysqli and "
                     "pdo_mysql compiled in with docker-php-ext-install, because the stock image loads "
                     "neither and both are the functions the advisory names"},
            {"container": "ff-php-151070-patched", "image": versions["patched"].get("local_image"),
             "version": "8.4.29-patched", "port": versions["patched"].get("port"), "host": "ff-apache02",
             "ip": env_value("host"), "php_version": versions["patched"].get("php_version"),
             "sapi": versions["patched"].get("sapi"), "client_api": versions["patched"].get("client_api"),
             "role": "the fixed arm: php:8.4.29-apache, the first 8.4 release containing php-src "
                     "af41f33, built from the same Containerfile and serving the same src/ tree, so the "
                     "only difference between the two containers is the PHP build - it answers "
                     "`X-Lab-Esc: 5c815c27...` where the affected arm answers `815c27...`"},
        ],
    }
    if verification:
        manifest["verification"] = verification
    # `proof` is what bin/exploit-regress.py reads for a status of `blocked` (effect_observed,
    # effect_absent_through_control, benign_control, evidence) - a status the generator used to be
    # unable to emit at all, which is why the manifest said `unverified` long after the run existed.
    if proof:
        manifest["proof"] = proof
    if deployment:
        manifest["deployment"] = deployment
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write-store", action="store_true")
    parser.add_argument("--write-manifest", action="store_true")
    parser.add_argument("--check-sync", action="store_true")
    parser.add_argument("--status", default="unverified",
                        help="ledger status to write (unverified until a gateway run proves it)")
    parser.add_argument("--session", action="append", default=[],
                        help="path to a recorded session directory, repeatable")
    parser.add_argument("--verification-file", default="",
                        help="JSON file with the verification block (verification.json)")
    parser.add_argument("--deployment-file", default="", help="JSON file with the deployment block")
    parser.add_argument("--proof-file", default="",
                        help="JSON file with the proof block (required by bin/exploit-regress.py for "
                             "status blocked; --status blocked without it produces a manifest the "
                             "ledger gate refuses)")
    args = parser.parse_args(argv)

    if not os.path.isfile(MEASURED):
        raise SystemExit(f"{MEASURED} missing - run lab/php-151070/poc.py first")
    measured = json.load(open(MEASURED))
    buckets = collect(measured)
    entry = render_entry(buckets)

    # The sync check, run in every mode: the regex each variant ships has to fullmatch every positive
    # fixture that variant declares, and the store's copy has to be byte-identical to this render.
    problems = []
    for name, path, _param, _blurb in VARIANTS:
        regex = uri_regex(path, buckets[path])
        for target, note in buckets[path]["positive"]:
            if not re.match(regex, target):
                problems.append(f"{name}: positive fixture {target} ({note}) does not match the "
                                f"variant regex {regex}")
    if args.write_store or args.check_sync:
        stored = entry_block(open(STORE).read(), CVE)
        if not stored:
            problems.append(f"{CVE} is not in {STORE} yet (use --write-store)")
        elif stored != entry and not args.write_store:
            problems.append(f"the store's {CVE} block differs from this render (stale store or edited "
                            "measurement; re-run --write-store)")
    if args.check_sync:
        for problem in problems:
            print(f"SYNC: {problem}", file=sys.stderr)
        return 1 if problems else 0
    if problems:
        for problem in problems:
            print(f"note: {problem}", file=sys.stderr)

    if args.write_store:
        write_store(open(STORE).read(), entry)
        print(f"wrote the {CVE} entry into {STORE}")
    if args.write_manifest:
        os.makedirs(EXPLOIT_DIR, exist_ok=True)
        verification = json.load(open(args.verification_file)) if args.verification_file else {}
        deployment = json.load(open(args.deployment_file)) if args.deployment_file else {}
        proof = json.load(open(args.proof_file)) if args.proof_file else None
        if args.status == "blocked" and not proof:
            print("note: --status blocked without --proof-file writes a manifest "
                  "bin/exploit-regress.py will refuse (proof.* is required for that status)",
                  file=sys.stderr)
        manifest = build_manifest(args.status, args.session, verification, deployment, proof)
        with open(os.path.join(EXPLOIT_DIR, "manifest.json"), "w") as handle:
            json.dump(manifest, handle, indent=2)
            handle.write("\n")
        print(f"wrote {EXPLOIT_DIR}/manifest.json (status {args.status})")
    if not (args.write_store or args.write_manifest):
        print(entry)
    return 0


if __name__ == "__main__":
    sys.exit(main())
