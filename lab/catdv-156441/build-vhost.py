#!/usr/bin/env python3
"""Generate everything the CatDV lane publishes from one table: the routes both arms serve.

    app/routes.json          every request the victim answers (method, path, headers, body)
    app/arms/vuln.json       what 10.8.0 answers each of those with   (arm_meta + simulate())
    app/arms/patched.json    what 10.8.1 answers each of those with   (the control)
    ../lab/catdv-156441/routes.json? no - only the three above, plus what gen_store_entry.py
                             renders into controller/signatures/signatures.yaml

Single-source rule this lane exists to keep enforcing (recorded in lab/apim-139934 and again in
lab/pingam-133146): the table the container serves and the fixtures the signature is tested with
must come from one file, because the moment they are two files the fixtures start describing
requests the victim never received. `app/catdvserver.py` reads the same `app/routes.json` written
here and its `--self-test` re-derives both arm files, so the container cannot be shipped with an
answer its own code would not produce.

    python3 build-vhost.py            # write the files
    python3 build-vhost.py --check    # fail if on-disk files differ from what this table produces
"""

import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from app.catdvserver import arm_meta, simulate  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, "app")

# --- the signature this table becomes ----------------------------------------------------------
# Two variants, and each one exists because the *shape* of the request is different, not because a
# second pattern would look better (the rule in skills/exploit-signature-pipeline.md step 4).
#
#   admin_api_user_management  every user-management path the Admin API documents on the deployed
#          API version: the collection (`/catdv/api/9/users`, with and without the trailing slash
#          the vendor's own pages print both ways) and the record routes (`/users/<id>`). The
#          gateway can only prefix-match a literal, and `/catdv/api/9/users` is exactly the literal
#          these two regexes cover - no over-match to argue about.
#   admin_role_grant_body      the `"roleID":` field of a JSON User object. The path is not the
#          whole story: the same body sent to `/users/1;session=abc` or to a differently-cased
#          spelling still grants a role, and a body marker is the only projection that sees it.
#          The User object's field list (ID, name, notes, roleID, role) is the vendor's own, and
#          `roleID` is the field that says which role the account gets - the word that makes it an
#          admin. 9 bytes, above the gateway's 8-byte body-marker floor.
URI_VARIANT = {
    "name": "admin_api_user_management",
    "uri_regex": r"^/catdv/api/9/users/?$|^/catdv/api/9/users/[0-9A-Za-z_-]+/?$",
    "gateway_prefixes": ["/catdv/api/9/users"],
}
BODY_VARIANT = {
    "name": "admin_role_grant_body",
    "body_marker": '"roleID":',
}

ADMIN = {"Authorization": "Basic YWRtaW46Y2hhbmdlbWU="}          # admin / changeme
CREATE_BODY = '{"name":"auditcheck","password":"Ch4nge!me","roleID":1,"role":"Administrator"}'
PUT_BODY = '{"ID":1,"name":"admin","roleID":1,"role":"Administrator"}'
SESSION_BODY = "usr=admin&pwd=changeme"
BAD_SESSION_BODY = "usr=guest&pwd=wrong"

# (label, method, path, headers, body). The order is the order `poc.py` sends them in, and it is
# what lets a row describe the state an earlier row created (`get-api-users-list-after`). The
# reset comes first so a replay of the table is reproducible on a container whose state an
# earlier run moved on.
ROUTES = [
    ("post-lab-reset",               "POST",   "/lab/reset", None, ""),
    ("get-root",                     "GET",    "/", None, ""),
    ("get-webclient",                "GET",    "/catdv/", None, ""),
    ("get-api-info",                 "GET",    "/catdv/api/info", None, ""),
    ("get-api-users-list-anon",      "GET",    "/catdv/api/9/users", None, ""),
    ("get-api-users-list-auth",      "GET",    "/catdv/api/9/users", ADMIN, ""),
    ("post-api-users-create",        "POST",   "/catdv/api/9/users", None, CREATE_BODY),
    ("get-api-users-list-after",     "GET",    "/catdv/api/9/users", ADMIN, ""),
    ("post-api-users-create-slash",  "POST",   "/catdv/api/9/users/", None, CREATE_BODY),
    ("put-api-users-record-auth",    "PUT",    "/catdv/api/9/users/1", ADMIN, PUT_BODY),
    ("get-api-users-record-anon",    "GET",    "/catdv/api/9/users/1", None, ""),
    ("put-api-users-record-anon",    "PUT",    "/catdv/api/9/users/1", None, PUT_BODY),
    ("delete-api-users-record-anon", "DELETE", "/catdv/api/9/users/1", None, ""),
    ("get-api-groups-anon",          "GET",    "/catdv/api/9/groups", None, ""),
    ("post-api-groups-create-anon",  "POST",   "/catdv/api/9/groups", None, '{"name":"LabGroup"}'),
    ("get-api-roles-anon",           "GET",    "/catdv/api/9/roles", None, ""),
    ("get-api-clips-anon",           "GET",    "/catdv/api/9/clips", None, ""),
    ("post-api-session-bad",         "POST",   "/catdv/api/9/session", None, BAD_SESSION_BODY),
    ("post-api-session-good",        "POST",   "/catdv/api/9/session", None, SESSION_BODY),
    ("get-api-usersx",               "GET",    "/catdv/api/9/usersx", None, ""),
    ("get-favicon",                  "GET",    "/favicon.ico", None, ""),
    ("get-nope",                     "GET",    "/nope", None, ""),
]


def route_variants(method, path, body):
    """Which store variants this request is a positive fixture of - computed, never hand-typed.

    The URI variant claims paths and the body variant claims body literals, so membership is one
    regex and one substring test run here and reused by `gen_store_entry.py`. A route can belong to
    both (`POST /catdv/api/9/users` with a User body) and rows like `GET /catdv/api/info` belong to
    neither, which is what keeps a non-matching control in the A/B honest about *why* it does not
    match.
    """
    tags = []
    if method != "POST" or path != "/lab/reset":            # the lab control is not product surface
        for variant in (URI_VARIANT, BODY_VARIANT):
            if "uri_regex" in variant:
                if re.match(variant["uri_regex"], path.split("?")[0]):
                    tags.append(variant["name"])
            elif variant["body_marker"] in (body or ""):
                tags.append(variant["name"])
    return tags


def routes_document():
    return {
        "routes": [
            {"label": label, "method": method, "path": path, "headers": headers or {},
             "body": body, "variants": route_variants(method, path, body)}
            for label, method, path, headers, body in ROUTES
        ],
        "variants": {"uri": URI_VARIANT, "body": BODY_VARIANT},
    }


def render(path, payload):
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    previous = None
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as handle:
            previous = handle.read()
    return text, previous


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="exit 1 if the files would change")
    args = parser.parse_args(argv)

    # The routes file is written first because `simulate()` reads it. The arm files are projections
    # of the same table, so the container's answers and the signature's fixtures cannot disagree -
    # the failure lab/apim-139934 recorded when those were two hand-written files.
    targets = [(os.path.join(APP, "routes.json"), routes_document())]
    for arm in ("vuln", "patched"):
        targets.append((os.path.join(APP, "arms", "%s.json" % arm), None))

    changed = []
    for path, payload in targets:
        if payload is None:
            arm = os.path.basename(path)[:-len(".json")]
            payload = dict(arm_meta(arm), routes=simulate(arm_meta(arm)))
        text, previous = render(path, payload)
        if previous == text:
            print("unchanged %s" % os.path.relpath(path, HERE))
            continue
        changed.append(path)
        if args.check:
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        print("wrote %s" % os.path.relpath(path, HERE))
    if args.check and changed:
        for path in changed:
            sys.stderr.write("stale: %s\n" % os.path.relpath(path, HERE))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
