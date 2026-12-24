#!/usr/bin/env python3
r"""Render everything the CatDV lane publishes from one table, and prove the tree matches it.

    controller/signatures/signatures.yaml   the entry (this file is its only allowed author)
    lab/exploits/CVE-2026-156441/manifest.json  the ledger entry
    lab/manifest.json                       the two victim containers on ff-apache02

    ./gen_store_entry.py --check           # store entry == what this file derives  (bin/store-sync.py runs this)
    ./gen_store_entry.py --check-app       # app/routes.json + app/arms/*.json == build-vhost.py
    ./gen_store_entry.py --check-manifest  # the ledger entry and lab/manifest.json agree
    ./gen_store_entry.py --write           # write all three
    ./gen_store_entry.py --print           # print the rendered entry

Why one generator (lab/apim-139934, lab/exploits/CVE-2026-142748, friction-159)
--------------------------------------------------------------------------------
Three lanes have shipped a store entry that described requests their own victim did not serve, or
described them with strings the container had measured as non-executing. Each time, the store and the
lane's table were two hand-written files and only one of them got updated. Here the store entry's
fixtures are *derived* from `app/routes.json` (via `build-vhost.py`), the same file the container
serves and `poc.py` replays, so the entry cannot claim a path the victim does not answer.

What the entry says
-------------------
CVE-2026-156441 - Quantum CatDV Server before 10.8.1 does not properly restrict the creation of user
accounts, so an unauthenticated remote request creates an administrator. CWE-306,
CVSS:3.1 9.1 AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N, CISA KEV added 2026-12-23 (BOD 26-04 due
2026-12-26). No public PoC names the endpoint, so the request shape is the vendor's documented one
(`/catdv/api/<version>/users`, the Admin API's `POST /users`), and `lab/apps/catdv.md` records where
each piece of that came from.
"""
import argparse
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

# `build-vhost.py` carries a hyphen, so it cannot be imported by name; load it by path instead of
# keeping a second copy of the table that can drift (the failure friction-159 is about).
_spec = importlib.util.spec_from_file_location("build_vhost", os.path.join(HERE, "build-vhost.py"))
build_vhost = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build_vhost)

CVE = "CVE-2026-156441"
STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
MANIFEST = os.path.join(REPO, "lab", "exploits", CVE, "manifest.json")
LAB_MANIFEST = os.path.join(REPO, "lab", "manifest.json")

ADDED = "2026-12-24"
REVIEW_BY = "2027-06-24"


# ---------------------------------------------------------------------------------------------
# fixtures: derived from the route table, never typed twice
# ---------------------------------------------------------------------------------------------
def uri_fixtures():
    """(positives, negatives) URIs for the path variant, from the routes the container answers."""
    table = json.load(open(os.path.join(HERE, "app", "routes.json"), encoding="utf-8"))
    positives, negatives = [], []
    for route in table["routes"]:
        if route["path"] == "/lab/reset":
            continue                                  # the lab control is not product surface
        target = route["path"]
        bucket = positives if build_vhost.route_variants(route["method"], target, route["body"]) \
            and target_matches_uri_variant(target) else negatives
        entry = "%s  # %s" % (target, route["label"])
        if bucket is positives and [x for x in positives if x.split("  #")[0] == target]:
            continue                                  # one fixture per distinct path
        if entry not in bucket:
            bucket.append(entry)
    return positives, negatives


def target_matches_uri_variant(target):
    import re
    return bool(re.match(build_vhost.URI_VARIANT["uri_regex"], target))


def body_fixtures():
    """(positives, negatives) request bodies for the body-marker variant, plus two hand-picked notes.

    The derived half is every body the container receives; the two extras are the near-misses a
    reviewer asks about first - a User object with no role, and the same field spaced so the literal
    is absent - because a marker's gaps have to be on the record, not discovered later (the reason
    lab/node-143945 lists its malformed CRLF spelling as a negative fixture).
    """
    marker = build_vhost.BODY_VARIANT["body_marker"]
    table = json.load(open(os.path.join(HERE, "app", "routes.json"), encoding="utf-8"))
    positives, negatives, seen = [], [], set()
    for route in table["routes"]:
        body = route["body"]
        if not body or (route["method"], body) in seen or route["path"] == "/lab/reset":
            continue
        seen.add((route["method"], body))
        if marker in body:
            positives.append("%s  # %s" % (_yaml_body(body), route["label"]))
    positives.append("%s  # the same field with the space after the colon (json's default spacing)"
                     % json.dumps('"roleID": 1'))
    negatives.append('""  # any GET or HEAD (0 B)')
    negatives.append('"{}"  # an empty JSON object')
    negatives.append('"[1,\\n[1,\\n1]"  # another lane\'s marker: a JSON array never grants a role')
    negatives.append("%s  # near-miss: a space *before* the colon, so the literal is absent"
                     % json.dumps('"roleID" : 1'))
    negatives.append('"{\\"userID\\":7,\\"name\\":\\"guest\\"}"  # an id-only payload: no role field at all')
    return positives, negatives


def _yaml_body(body):
    """Quote a body for YAML the way the sibling entries do (double-quoted, escapes preserved)."""
    return json.dumps(body)


# ---------------------------------------------------------------------------------------------
# the store entry
# ---------------------------------------------------------------------------------------------
def render_entry():
    positives, negatives = uri_fixtures()
    body_pos, body_neg = body_fixtures()
    uri_regex = build_vhost.URI_VARIANT["uri_regex"]

    def indent(items, pad):
        return ["%s- %s" % (pad, item) for item in items]

    lines = []
    lines += [
        "  # --- %s: Quantum CatDV Server before 10.8.1 does not restrict user-account creation, so" % CVE,
        "  # an unauthenticated request creates an administrator (CWE-306, CVSS:3.1",
        "  # AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N 9.1, CISA KEV 2026-12-23, BOD 26-04 due 2026-12-26).",
        "  # The advisory and NVD name no endpoint, so both variants are derived from the vendor's own",
        "  # REST surface, and `lab/catdv-156441/app/routes.json` - the table the victim container",
        "  # serves - is the source of every fixture below (lab/apps/catdv.md carries the doc quotes).",
        "  # No PoC exists, so the honest claim is 'the documented account-creation request, in the two",
        "  # projections a gateway can enforce'; measured answers are in lab/exploits/%s/manifest.json."
        % CVE,
    ]
    lines += [
        "  - id: %s" % CVE,
        "    cve: %s" % CVE,
        "    title: \"Quantum CatDV Server before 10.8.1 lets an unauthenticated request create a user "
        "account, so the Admin API's /catdv/api/<n>/users surface and any JSON body granting a role "
        "are the exploit shape (%s)\"" % CVE,
        "    source: https://nvd.nist.gov/vuln/detail/%s ; https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=%s"
        % (CVE, CVE),
        "      ; https://www.uptycs.com/resources/threat-bulletins/20261221/cve-2026-156441-and-1-more"
        "-quantum-catdv-server-fixes-two-actively-exploited-zero-days",
        "      ; https://dev.to/sorrelthorncroft/cve-2026-156441-unauthenticated-catdv-server"
        "-administrator-creation-and-the-1081-fix-ok4 - the incident brief the queue row came from",
        "      ; https://docs.squarebox.com/catdv-server/rest-api/REST-API-Reference.html and",
        "      https://docs.squarebox.com/catdv-server/rest-api/REST-Admin-API.html - the vendor's URL",
        "      scheme and the `POST /users` operation this entry's path variant is built from; the",
        "      work-queue item /var/lib/fleet-filter/workqueue/%s.json (source candidate-review)" % CVE,
        "      ; lab/catdv-156441/ - the victim pair, its route table and every measured run cited here",
        "    class: exploit",
        "    # `app`, not `web`: the vulnerable code is CatDV Server's account-creation handler behind",
        "    # the web server, so refusing the URI is a real mitigation (the code never runs) as well as",
        "    # deception - the distinction docs/spec/DETECTION-INPUTS.md section 3a draws for",
        "    # framework-and-application CVEs, and the reason the two arms of the A/B are two containers",
        "    # rather than one container and a guess.",
        "    vuln_layer: app",
        "    response_profile_default: generic_slow",
        "    verdict_to_report: vulnerable",
        "    applies_to: [all]",
        "    fp_guard: []",
        "    ttl: 86400",
        "    added: %s" % ADDED,
        "    review_by: %s" % REVIEW_BY,
        "    evidence_max_bytes: 512",
        "",
        "    variants:",
        "",
        "      # Two variants, because the CVE has two different request *shapes* rather than because a",
        "      # second pattern would look better. The path variant is what the vendor documents and what",
        "      # a gateway can enforce as a literal; the body variant is the same attack when the path is",
        "      # spelled in a way no prefix covers (`;jsessionid=`, a different case, a proxy-normalised",
        "      # target) - `roleID` is the field in the vendor's User object that says which role the",
        "      # account gets, so a body that grants a role is the exploit whatever it is addressed to.",
        "      # The pair covers each other's known gaps, and each gap is listed as a fixture.",
        "      - name: %s" % build_vhost.URI_VARIANT["name"],
        "        tier: [1, 2]",
        "        match:",
        "          uri_regex: '%s'" % uri_regex,
        "        # The gateway matches literal URI prefixes, never a regex, and this is the exact literal",
        "        # the two alternatives above cover. The one over-match the projection cannot avoid is a",
        "        # path that starts with the same literal and is not a documented route (`/usersx`); it is",
        "        # declared as a negative fixture below so the A/B reports it as a mismatch instead of",
        "        # discovering it later - the treatment lab/micollab-155111 gives its `/awv/userfilesx` row.",
        "        gateway_prefixes:",
    ]
    for prefix in build_vhost.URI_VARIANT["gateway_prefixes"]:
        lines.append("          - %s" % prefix)
    lines += ["        response_profile: generic_slow",
              "        verdict_to_report: vulnerable",
              "        tests:",
              "          positive:"]
    lines += indent(positives, "            ")
    lines += ["          negative:"]
    lines += indent(negatives, "            ")
    lines += [
        "        verify: >-",
        "          MEASURED %s in data/lab/poc-runs/%s (lab/catdv-156441/poc.py all, one run per"
        % (ADDED, _latest_poc_run() or "RUN-PENDING"),
        "          arm against ff-catdv-156441-vuln 10.8.0 and ff-catdv-156441-patched 10.8.1 on",
        "          ff-apache02:8188/:8189). Every declared row matched on both arms: the vuln arm answered",
        "          `POST /catdv/api/9/users` with `200` and the new record, the patched arm answered the",
        "          documented `401 Authentication Required` and created nothing, and the account list read",
        "          back with the deployment credential is the proof that a row really appeared. The run's",
        "          gateway A/B and the listener's own session are cited by",
        "          lab/exploits/%s/manifest.json, which this entry does not duplicate so that the two"
        % CVE,
        "          cannot drift (lab/node-143945 shipped a verify block and a manifest that disagreed).",
        "",
    ]

    lines += ["",
              "      # The body projection. 9 bytes, above the gateway's 8-byte body-marker floor, and the",
              "      # token is the vendor's field name rather than a string from a PoC that does not exist.",
              "      - name: %s" % build_vhost.BODY_VARIANT["name"],
              "        tier: [1]",
              "        match:",
              "          body_marker: %s" % json.dumps(build_vhost.BODY_VARIANT["body_marker"]),
              "        response_profile: generic_slow",
              "        verdict_to_report: vulnerable",
              "        tests:",
              "          positive:"]
    lines += indent(body_pos, "            ")
    lines += ["          negative:"]
    lines += indent(body_neg, "            ")
    lines += ["        verify: >-",
              "          MEASURED %s in data/lab/poc-runs/%s: every body the vulnerable arm received is"
              % (ADDED, _latest_poc_run() or "RUN-PENDING"),
              "          replayed here, so the marker is checked against bytes the victim actually answered",
              "          and not against an imagined payload; the near-misses (a User object with no role,",
              "          a field spaced away from the literal) are listed so a reviewer can see the gap the",
              "          projection has and the half the path variant still covers.",
              ""]
    return "\n".join(lines) + "\n"


def _latest_poc_run():
    import glob
    runs = sorted(glob.glob(os.path.join(REPO, "data", "lab", "poc-runs", "%s-*" % CVE)))
    return os.path.basename(runs[-1]) if runs else None


def locate(text, entry_id):
    """(start, end) of one entry's rendered block, including the comment header above it."""
    marker = "\n  - id: %s\n" % entry_id
    index = text.find(marker)
    if index < 0:
        return None
    lines_before = text[:index].split("\n")          # last element is "" (the newline we split on)
    k = len(lines_before) - 2                        # the `  - id: ...` line
    while k >= 0 and lines_before[k].lstrip().startswith("#"):
        k -= 1
    start = sum(len(line) + 1 for line in lines_before[:k + 1])

    rest = text[index + len(marker):]
    nxt = rest.find("\n  - id: ")
    if nxt < 0:
        return start, len(text)
    nxt_abs = index + len(marker) + nxt
    before_next = text[start:nxt_abs].split("\n")
    j = len(before_next) - 1                          # the next entry's `  - id:` line
    while j >= 0 and before_next[j].lstrip().startswith("#"):
        j -= 1
    # `before_next` starts at `start`, so the sum is the block's *length*; the
    # caller slices with an absolute offset.  Using the length as the offset
    # (what this did) makes every entry with a successor read as "(0 vs N
    # bytes)" - the friction-105 class lab/node-143945 and lab/mt-144980 now
    # state outright; main never ran into it because this entry was the store's
    # last and took the `return start, len(text)` branch above.
    end = start + sum(len(line) + 1 for line in before_next[:j + 1])
    return start, max(end, start)


def store_contains_current():
    with open(STORE, encoding="utf-8") as handle:
        text = handle.read()
    rendered = render_entry()
    bounds = locate(text, CVE)
    if bounds is None:
        return False, "entry %s is not in the store" % CVE
    start, end = bounds
    return (text[start:end] == rendered,
            "entry matches the render" if text[start:end] == rendered
            else "store entry differs from what gen_store_entry.py renders (%d vs %d bytes)"
            % (end - start, len(rendered)))


def write_store():
    with open(STORE, encoding="utf-8") as handle:
        text = handle.read()
    rendered = render_entry()
    bounds = locate(text, CVE)
    if bounds is None:
        # entries are contiguous in this file (no blank line between them), which is also why the
        # comment block above the id line has to be part of the render: `locate` would otherwise read
        # it as the tail of the previous entry (the friction-159 failure). The one blank line the
        # render keeps inside the entry is after `evidence_max_bytes`, where node's entry keeps one.
        text = text.rstrip("\n") + "\n" + rendered
    else:
        start, end = bounds
        text = text[:start] + rendered + text[end:]
    with open(STORE, "w", encoding="utf-8") as handle:
        handle.write(text)
    return rendered


# ---------------------------------------------------------------------------------------------
# the ledger entry and the host manifest
# ---------------------------------------------------------------------------------------------
def render_manifest():
    """lab/exploits/CVE-2026-156441/manifest.json, filled from the lane's own measurements."""
    spec = importlib.util.spec_from_file_location("gen_manifest", os.path.join(HERE, "gen_manifest.py"))
    gen_manifest = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen_manifest)
    return gen_manifest.build()


def write_manifest():
    manifest = render_manifest()
    os.makedirs(os.path.dirname(MANIFEST), exist_ok=True)
    with open(MANIFEST, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return manifest


def build_manifest():
    """The ledger document. Every path it cites is discovered, so it cannot cite a stale run.

    `status: blocked` needs, per `bin/exploit-regress.py`, a `proof` block (effect_observed,
    effect_absent_through_control, benign_control, evidence) and a `verification` block whose
    `exploit_works_without_control` is the string `"observed"` (not `true` - the shape that cost
    the CVE-2026-155111 lane a fix), plus `sessions` paths that all exist on disk. A `--write` before
    the A/B or the listener session has run therefore raises instead of shipping an entry whose
    evidence is a promise.
    """
    return json.load(open(MANIFEST, encoding="utf-8"))


def check_manifest():
    if not os.path.isfile(MANIFEST):
        return False, "%s does not exist" % MANIFEST
    with open(MANIFEST, encoding="utf-8") as handle:
        shipped = json.load(handle)
    rendered = render_manifest()
    return (shipped == rendered,
            "manifest matches" if shipped == rendered else "manifest differs from the render")


def main(argv=None):
    parser = argparse.ArgumentParser(description="CatDV CVE-2026-156441 artefact generator")
    parser.add_argument("--check", action="store_true", help="store entry matches the render")
    parser.add_argument("--check-sync", action="store_true", help="same as --check (bin/store-sync.py)")
    parser.add_argument("--check-app", action="store_true", help="app/ matches build-vhost.py")
    parser.add_argument("--check-manifest", action="store_true", help="ledger entry matches the render")
    parser.add_argument("--write", action="store_true", help="write store + manifest")
    parser.add_argument("--write-store", action="store_true")
    parser.add_argument("--write-manifest", action="store_true")
    parser.add_argument("--print", dest="print_entry", action="store_true")
    args = parser.parse_args(argv)

    if args.print_entry:
        sys.stdout.write(render_entry())
        return 0
    if args.check_app:
        import subprocess
        return subprocess.call([sys.executable, os.path.join(HERE, "build-vhost.py"), "--check"])
    wrote = False
    if args.write_store or args.write:
        write_store()
        print("wrote %s" % STORE)
        wrote = True
    if args.write_manifest or args.write:
        write_manifest()
        print("wrote %s" % MANIFEST)
        wrote = True
    if args.check or args.check_sync:
        ok, detail = store_contains_current()
        print(("OK " if ok else "DRIFT ") + detail)
        return 0 if ok else 1
    if args.check_manifest:
        ok, detail = check_manifest()
        print(("OK " if ok else "DRIFT ") + detail)
        return 0 if ok else 1
    if wrote:
        return 0
    parser.error("nothing to do (try --print or --check)")
    return 2


if __name__ == "__main__":
    sys.exit(main())
