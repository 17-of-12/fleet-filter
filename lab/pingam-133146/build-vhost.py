#!/usr/bin/env python3
r"""Build the CVE-2026-133146 victim's arm specs and route table out of the store entry.

Two artefacts per arm, both generated, both committed (the pattern the other synthetic-victim lanes
use: `lab/dlink-151073/build-vhost.py` and `lab/apim-139934/build-vhost.py`):

    app/routes.json        every request the entry declares, with the variant and fixture group it
                           came from. One list, two consumers - the store's fixture lists and the
                           victim's route table - because the entry and the victim have to be one
                           list (the `lab/iis-145705` correction: the store declared one tree and the
                           running vhost served another; the `lab/dotnet-142748` correction: a
                           generator that reads a *copy* cannot fail when the two drift). Every row
                           comes from `gen_store_entry.route_row`, which carries the request body as
                           both `body` and `request_body` - the two names this lane's artefacts used
                           to disagree about (friction-179).
    app/arms/<arm>.json    the arm: identity (product, version, the image and container it runs in,
                           the port it is published on), the arm switch (`reserved_name_check`), the
                           realm state it starts from (`identities`), the requirements document it
                           serves, and the row list the app serves and poc.py replays.

Why generated rather than written: a hand-typed answer table is the artefact that quietly drifts from
the entry. `build-vhost.py` imports `app/amserver.py` and calls its pure `answer_live()` to fill the
rows (`lab/apim-139934/build-vhost.py`'s `api_for_pair` pattern), and the Containerfile's build-time
check (`app/amserver.py --arm <arm> --self-test`) recomputes them from the same module - so "the spec
is what the code says" is mechanical, not a claim.

    ./build-vhost.py                     # regenerate app/routes.json and both arm specs
    ./build-vhost.py --check             # fail if the committed files are not this render
    ./build-vhost.py --print vuln        # print one arm's spec
    ./build-vhost.py --check --out tmp/staging   # the Containerfile's staging pattern
    ./build-vhost.py --entry /tmp/x.yaml --out tmp/staging   # build from a staged entry

`--entry` is how the staging pattern avoids the store/entry chicken-and-egg: `provision.sh` renders
the entry with `gen_store_entry.py --out`, then builds the specs from that file.
"""

import argparse
import base64
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import app.amserver as amserver                              # noqa: E402  the code under test
import gen_store_entry as gse                                # noqa: E402  the entry and its routes

APP = os.path.join(HERE, "app")

# How each arm was built, in the ledger's words (`victims[].build`). Kept here rather than in arms.tsv
# because it describes the *build*, which is what this file and provision.sh do, while arms.tsv
# describes the artefacts. `lab/dlink-151073/app/arms/vuln.json`'s `build` field is the precedent.
BUILD_TEXT = {
    "vuln": ("python:3.12-alpine running app/amserver.py --arm vuln: the pre-fix behaviour, in which "
             "the self-service registration endpoint answers any username, so the request the advisory "
             "describes succeeds and the identity is created (amserver.submit_answer has no "
             "reserved-name branch when reserved_name_check is false)."),
    "patched": ("the same image and the same app, run with --arm patched: the vendor's fix expressed as "
                "code, `reserved_name_check: true`, so amserver.submit_answer refuses a username that "
                "collides with a reserved identity with the 400 the fixed server returns. Nothing else "
                "differs between the two specs - that is the point of generating both from one table."),
}


def row_kind(method, request):
    """"rules" for a route whose answer depends on state, "table" for a fixed document.

    A registration POST's answer depends on which names have already been registered, and the identity
    read *is* the state; serving recorded bytes there would freeze an answer the moment it was
    generated (a second PoC run would report the account as not-yet-created). The requirements
    document, the login page and the redirect are fixed documents, so `dispatch()` serves the recorded
    bytes for those and `--self-test` proves the recording matches the code.
    """
    if method == "POST" or any(request.startswith(base) for base in amserver.USERS_BASENAMES):
        return "rules"
    return "table"


def build(explicit_entry=None, path=None):
    """(specs, routes_document, entry_text) - everything the lane commits, from one input."""
    entry_text = (open(explicit_entry, encoding="utf-8").read() if explicit_entry
                  else gse.render())
    entry_path = explicit_entry or path or gse.DEFAULT_STORE
    arms = gse.arms_table()
    routes = gse.variant_requests(entry_path) if not explicit_entry else staged_routes(entry_text)

    specs = {}
    for arm in amserver.ARMS:
        facts = arms[arm]
        spec = {
            "arm": arm,
            "cve": gse.CVE,
            "generated_by": "lab/pingam-133146/build-vhost.py",
            "store_sha256": gse.store_sha256(None if not explicit_entry else path),
            "entry_sha256": hashlib.sha256(entry_text.encode("utf-8")).hexdigest(),
            "app": "app/amserver.py",
            "app_sha256": gse.file_sha256(os.path.join(APP, "amserver.py")),
            "product": facts["product"],
            "version": facts["version"],
            "version_note": facts["version_note"],
            "build": BUILD_TEXT[arm],
            "image": facts["image"],
            "container": facts["container"],
            "host": facts["host"],
            "ip": facts["ip"],
            "port": facts["port"],
            "base_image": facts["base_image"],
            "server": facts["server"],
            # The one switch that separates the arms. `reserved_usernames` is the vendor's list and is
            # identical on both arms; only whether it is consulted differs, so a reviewer comparing the
            # two files sees the CVE and nothing else.
            "reserved_name_check": arm != "vuln",
            "reserved_usernames": list(amserver.RESERVED_USERNAMES),
            "identities": json.loads(json.dumps(amserver.SEED_IDENTITIES)),
            "registered_usernames": [],
            "requirements": json.loads(json.dumps(amserver.REQUIREMENTS[arm])),
            "submit_paths": list(amserver.SUBMIT_BASENAMES),
            "requirements_paths": list(amserver.GET_BASENAMES),
            "users_paths": list(amserver.USERS_BASENAMES),
            "login_html": amserver.LOGIN_HTML,
            "routes": [],
        }
        spec["routes"] = build_rows(spec, routes)
        specs[arm] = spec
    routes_doc = {
        "generated_by": "lab/pingam-133146/build-vhost.py",
        "cve": gse.CVE,
        "store_sha256": gse.store_sha256(None if not explicit_entry else path),
        "note": ("Every request the signature entry declares, in one list, so the entry and the victim "
                 "cannot drift (the 63030 rule). lab/pingam-133146/build-vhost.py writes this and both "
                 "arm specs from the same entry; the Containerfile checks the copy it baked. The "
                 "`app_surface` rows are the victim's own other routes (the identity read the exploit's "
                 "effect is observed in, the login page, the redirect) - not part of the signature, but "
                 "the A/B needs a benign control the rule must not claim. Every row carries its request "
                 "body as both `body` and `request_body` - one value from one constructor, "
                 "gen_store_entry.route_row, because the two artefacts used to name it differently "
                 "and a harness reading the wrong one sent an empty body (friction-179)."),
        "routes": routes,
    }
    return specs, routes_doc, entry_text


def staged_routes(entry_text):
    """Routes from an entry *file* rather than the repository store (the staging pattern).

    `gen_store_entry.variant_requests` reads the store, so `--entry` would otherwise read a different
    document than the one being built: parse the staged text and reuse the same code path - including
    `gse.route_row`, so a staged build and a store build cannot disagree about how a row is spelled
    (friction-179).
    """
    import yaml
    document = yaml.safe_load(entry_text)
    if isinstance(document, dict) and document.get("cve") == gse.CVE:
        variants = document.get("variants", [])
    else:
        variants = [s.get("variants", []) for s in (document or {}).get("signatures", [])
                    if s.get("cve") == gse.CVE][0]
    routes = []
    for variant in variants:
        spec_variant = next(v for v in gse.VARIANTS if v["name"] == variant["name"])
        for group in ("positive", "negative"):
            for fixture in (variant.get("tests", {}) or {}).get(group, []):
                for method in (variant.get("match", {}) or {}).get("method", ["GET"]):
                    if method == "POST":
                        for _name, body in amserver.REGISTRATION_BODIES:
                            routes.append(gse.route_row("POST", fixture, body, variant["name"],
                                                        group))
                    else:
                        routes.append(gse.route_row("GET", fixture, None, variant["name"], group))
    del spec_variant
    for request in gse.app_surface_requests():
        routes.append(gse.route_row("GET", request, None, "app_surface", "app"))
    return routes


def build_rows(spec, routes):
    """Ask the running module what it would answer each declared request with, and record that.

    `answer_live()` is called with the spec *before* its rows exist, so the answer comes from the rules
    rather than from the row being written (the `lab/dlink-151073/build-vhost.py:build_rows` pattern),
    and `--self-test` later recomputes the same function and must produce the same bytes.

    The row's own five fields come from `gse.route_row`, the same constructor `variant_requests` uses:
    it used to rename `body` to `request_body` here while `app/routes.json` kept `body`, which is
    friction-179 - a harness reading one artefact's name out of the other sent an empty body and the
    vuln arm answered `400 No user name was supplied.` to every registration POST.
    """
    rows = []
    scratch = dict(spec)
    scratch["routes"] = []
    for route in routes:
        status, data = amserver.answer_live(scratch, route["method"], route["request"],
                                            route.get("body"))
        row = gse.route_row(route["method"], route["request"], route.get("body"),
                            route["variant"], route["group"])
        row.update({"status": int(status), "answer": row_kind(route["method"], route["request"])})
        try:
            row["response"] = data.decode("utf-8")
        except UnicodeDecodeError:
            row["response_b64"] = base64.b64encode(data).decode("ascii")
        row["response_sha256"] = hashlib.sha256(data).hexdigest()
        row["response_headers"] = amserver.headers_for(spec, route["request"], int(status),
                                                       route["method"])
        rows.append(row)
    return rows


def render_text(doc):
    return json.dumps(doc, indent=1, sort_keys=True) + "\n"


def write(out_dir=None, check=False, print_arm=None, entry=None, path=None):
    specs, routes_doc, _entry_text = build(explicit_entry=entry, path=path)
    out = APP if out_dir is None else out_dir
    targets = {os.path.join(out, "routes.json"): routes_doc}
    for arm in amserver.ARMS:
        targets[os.path.join(out, "arms", "%s.json" % arm)] = specs[arm]
    problems = []
    for target, doc in targets.items():
        text = render_text(doc)
        if check and not os.path.isfile(target):
            problems.append("%s is missing" % target)
        elif check and open(target, encoding="utf-8").read() != text:
            problems.append("%s is not this render (sha256 %s on disk, %s rendered)"
                            % (target,
                               gse.file_sha256(target)[:12],
                               hashlib.sha256(text.encode()).hexdigest()[:12]))
    if print_arm:
        sys.stdout.write(render_text(specs[print_arm]))
    if check:
        for problem in problems:
            print("FAIL %s" % problem)
        print("build-vhost.py --check: %s" % ("ok" if not problems else "FAILED"))
        return 0 if not problems else 1
    if print_arm is None:
        for target, doc in targets.items():
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "w", encoding="utf-8") as handle:
                handle.write(render_text(doc))
            print("wrote %s" % target)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="generate the %s victim's arm specs" % gse.CVE)
    parser.add_argument("--check", action="store_true", help="fail if the committed files differ")
    parser.add_argument("--print", dest="print_arm", choices=amserver.ARMS,
                        help="print one arm's spec")
    parser.add_argument("--out", default=None, help="write the artefacts somewhere else (staging)")
    parser.add_argument("--entry", default=None, help="build from this entry file, not the store")
    parser.add_argument("--store", default=None, help="hash this store file instead of the default")
    args = parser.parse_args(argv)
    return write(out_dir=args.out, check=args.check, print_arm=args.print_arm, entry=args.entry,
                 path=args.store)


if __name__ == "__main__":
    sys.exit(main())
