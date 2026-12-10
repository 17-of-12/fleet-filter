#!/usr/bin/env python3
r"""Render everything the CVE-2026-0342 victim is made of, from the signature store.

    ./build-vhost.py                  # -> tmp/arms/{vuln,patched}.json + app/expected-answers.json
    ./build-vhost.py --check          # exit 1 if a generated file is stale (provision.sh runs it)
    ./build-vhost.py --print-exploit  # the requests the entry declares and the answer each arm gives

Three artefacts, one source of truth
------------------------------------
`lab/panos-0342/gen_store_entry.py` writes the store entry; this file reads it back and renders the
victim from it, which is 63030's rule restated in lab/f5-145717/build-vhost.py and
lab/dotnet-142748/build-vhost.py: the A/B harness walks the strings the store declares, so a victim
that answers a different set of paths than the entry claims measures the victim instead of the
signature. Rendering every artefact from the entry removes the class of bug, and `--check` is what
`provision.sh` runs before it builds, so a stale file fails a build instead of shipping an image the
PoC disagrees with - 142748's friction-97 was a `--check` that existed, exited 0 and compared nothing.

    tmp/arms/vuln.json          what the container baked as ff-panos-0342-vuln is told about itself
    tmp/arms/patched.json       the same for the patched twin
    app/expected-answers.json   every (request -> response) pair the two arms produce: what `poc.py
                                --check` measures live answers against and what `bin/lab-session.py`
                                records as the session (dotnet's `app/expected-answers.json` pattern)

Bodies are referenced, not copied: a response is `{"status": 400, "page": "saml_invalid"}` and a POST
body is `{"body_ref": "forged_b64"}`, both resolved through the `pages` and `saml_responses` tables
the same file carries. Inlining them made the first rendering 314 KB of repeated base64 for five
fixtures, which is how a generated file stops being reviewable.

The two arms, and why an application instead of an nginx vhost
--------------------------------------------------------------
PAN-OS is an appliance with no runnable image, and the vulnerable code is the SAML *authentication
feature*, whose whole job is to look at the posted assertion and decide whether to trust it. A static
vhost cannot express that decision - the patched build's answer depends on the request body, not the
path - so the victim is a stdlib HTTP server (`app/panos.py`) that reads the body and answers the way
the appliance does. `lab/apim-139934` set the precedent for the pair's shape ("the arms differ in
whether the request is authenticated, not in a binary we do not have"); here they differ in exactly
one behaviour, `verify_signature`, which is the entirety of CVE-2026-0342.

    vuln     verify_signature false, version 11.2.16-h3 - the last 11.2.16 build the advisory marks
             affected. It authenticates ANY SAML response, which IS the vulnerability, and answers
             with the page a real sign-in answers with: `auth-status=authenticated@total=612`, the
             string the exploit reports quote (the `total=612` being the portal's session-table
             length, which is why a flood of forged responses is what reboots the box).
    patched  verify_signature true, version 11.2.16-h4 - the first 11.2.16 build the advisory does
             not list. It recomputes the signature over the assertion with the rule in `saml/sign.py`
             and answers `400 SAMLResponse is invalid` for the forged one while STILL authenticating
             the signed one. That second half is what makes the vuln arm's 200 an exploit rather than
             a plain 200 - the CVE-2026-115560 lesson, a control that rejects everything proves
             nothing.

Both arms serve the identical route set, so a difference in an A/B row can only come from the flag and
the request bytes (lab/f5-145717's "shared surface" rule: paths that belong to another signature on
the same host get their own answer, never a generated 404).
"""
import argparse
import base64
import json
import os
import sys

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("PyYAML is required to render the victim (use the project .venv)")

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "saml"))
import sign  # noqa: E402  (lab/panos-0342/saml/sign.py - the lab's one SAML signing rule)
import gen_store_entry  # noqa: E402  (the entry's own fixture table, so the two cannot drift)

STORE = os.path.join(REPO_ROOT, "controller", "signatures", "signatures.yaml")
APP_DIR = os.path.join(HERE, "app")
TMP = os.path.join(HERE, "tmp")
EXPECTED = os.path.join(APP_DIR, "expected-answers.json")
CVE = "CVE-2026-0342"

# The version pair is the entry's own claim, rendered from the advisory's affected-product list:
# 11.2.16-h3 is the last 11.2.16 build listed as affected, 11.2.16-h4 the first one that is not.
# Changing the pair means changing the entry, not this file.
ARMS = {
    "vuln": {"version": "11.2.16-h3", "verify_signature": False},
    "patched": {"version": "11.2.16-h4", "verify_signature": True},
}

# Response bodies, by name, so a route names one and the app never invents a body for a path the
# store declares. Every value is either a real PAN-OS response shape or a labelled stand-in; nothing
# here is a generic "It works!".
PAGES = {
    # The portal front page: what `/` answers, and what a SAML ACS URL answers when there is no
    # assertion to consume (an SP-initiated login starts here, so the page exists in the product).
    "login": ("text/html",
              "<!DOCTYPE html><html><head><title>GlobalProtect Portal</title></head><body>"
              "<h1>GlobalProtect Portal</h1><p>This portal authenticates with SAML 2.0; the IdP "
              "posts the assertion to <code>/SAML20/SP/ACS</code>.</p></body></html>"),
    # The SP metadata document the IdP reads - the ACS URL's sibling route, so the entry's
    # `/SAML20/SP/Metadata` fixture gets the answer the appliance gives instead of a 404.
    "sp_metadata": ("application/xml",
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
                    'entityID="https://fw.example.invalid/SAML20/SP/ACS">'
                    '<md:SPSSODescriptor AuthnRequestsSigned="true" WantAssertionsSigned="true" '
                    'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
                    '<md:AssertionConsumerService '
                    'Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
                    'Location="https://fw.example.invalid/SAML20/SP/ACS" index="0" isDefault="true"/>'
                    '</md:SPSSODescriptor></md:EntityDescriptor>'),
    # What a vulnerable build answers when it accepts an assertion it never verified: the string the
    # exploit reports quote, not a paraphrase of it.
    "saml_success": ("text/html", "auth-status=authenticated@total=612"),
    # The patched build's refusal, in the shape PAN-OS's phparm error pages use.
    "saml_invalid": ("text/html", "SAMLResponse is invalid"),
    "not_found": ("text/html",
                  "<!DOCTYPE html><html><head><title>404 Not Found</title></head>"
                  "<body><h1>Not Found</h1></body></html>"),
}

# The GlobalProtect and SSL-VPN bodies, by the verb in the path. Shapes from dlenski/openconnect's
# PAN_GlobalProtect_protocol_doc.md - the same source the endpoint list came from - with this lab's
# own addresses. `prelogin` hands the browser the SAML request, `login` is the gateway's answer,
# `getconfig`/`hipreport` are the post-auth calls that must keep working while a virtual patch is in
# place (the reason the entry's gp_unauthenticated_api variant is tier 2, not tier 1).
GP_PAGES = {
    "prelogin": ("application/xml",
                 '<prelogin-response><status>Success</status><msg></msg><user></user>'
                 '<authentication-mode>SAML</authentication-mode>'
                 '<saml-request>p6mFLb3nZKZUxw6mFR3nCw==</saml-request>'
                 '<mfa-registered>no</mfa-registered><reason></reason></prelogin-response>'),
    "getconfig": ("application/xml",
                  '<response status="success"><result><ip-addr>10.20.0.88</ip-addr>'
                  '<ip-netmask>24</ip-netmask><server-address>10.20.0.88</server-address>'
                  '<global-protect-client-instance-id></global-protect-client-instance-id>'
                  '</result></response>'),
    "login": ("application/xml",
              '<response status="success"><result><auth-cookie>deadbeef01234567</auth-cookie>'
              '<saml-response>see the assertion posted to the ACS URL</saml-response>'
              '</result></response>'),
    "hipreport": ("application/xml",
                  '<response status="success"><result><hip-system><os>Windows</os>'
                  '<os-version>11</os-version></hip-system></result></response>'),
}


def store_entry(path=STORE, cve=CVE):
    with open(path) as handle:
        store = yaml.safe_load(handle)
    for candidate in store.get("signatures", []) or []:
        if cve in (candidate.get("id"), candidate.get("cve")):
            return candidate
    sys.exit("%s is not in %s" % (cve, path))


def all_pages():
    """Every response body the victim can serve, by name: the five SAML/product pages plus the four
    GlobalProtect verb pages, so a route only ever names a page and never carries a body."""
    pages = dict(PAGES)
    for verb, body in GP_PAGES.items():
        pages["gp_%s" % verb] = body
    return pages


def page_for_path(path):
    """The page name this path serves, or None when the appliance would answer 404.

    Matched on the file name, not on a suffix of the whole path: `/global-protect/prelogin.esp` has a
    `/` where `".prelogin.esp"` wants a `.`, so a suffix test answered 404 for a route the entry
    declares as a positive (found by the live smoke test, not by the generator's own checks, which
    only ever ask whether the file matches its rendering).
    """
    lowered = path.lower()
    name = os.path.basename(lowered)
    for verb in GP_PAGES:
        if name in ("%s.esp" % verb, "%s.php" % verb):
            return "gp_%s" % verb
    if name in ("metadata", "metadata.xml") or name.endswith(".xml"):
        return "sp_metadata"
    if name in ("", "index.html", "index.php", "index.esp"):
        return "login"
    return None


def saml_fixtures(entry):
    """slug -> request body, for every SAML response body the entry's body variant declares.

    The slugs come from `gen_store_entry.SAML_BODY_FIXTURES`, the table the entry was rendered from,
    and the store's copy is compared against it here: the A/B sends what the entry declares, the
    victim answers what the entry declares, and a body the two disagree about is an error rather than
    a silently wrong run (142748's friction-97 was a check that exited 0 having compared nothing).
    """
    declared = list(gen_store_entry.SAML_BODY_FIXTURES)
    stored = [body for variant in entry.get("variants", []) or []
              if "body_marker" in (variant.get("match", {}) or {})
              for body in variant.get("tests", {}).get("positive", []) or []]
    if [body for _slug, body in declared] != stored:
        sys.exit("the store's saml_response_body fixtures are not the ones "
                 "gen_store_entry.SAML_BODY_FIXTURES renders - regenerate the entry with "
                 "gen_store_entry.py --write before building the victim")
    return dict(declared)


def ok(page_name, status=200):
    return {"status": status, "page": page_name}


INVALID_RESPONSES = {
    # The answers that are not a page: a SAML response the patched build refuses. Its body is in
    # PAGES["saml_invalid"], so it is still a named page - the map exists so the intent is readable at
    # the call site instead of a magic 400 buried in a branch.
    "saml_invalid": 400,
    "not_found": 404,
}


def response_for(arm_name, xml):
    """How the named arm answers a request carrying `xml` as its SAML response.

    This function IS the difference between the twins: `verify_signature` decides whether the
    `<ds:SignatureValue>` the request carries is checked against saml/sign.py's rule before the
    appliance hands out a session. Everything else about the two containers is byte-identical.
    """
    if xml is None:
        # An ACS URL hit with no assertion is an SP-initiated login arriving at the wrong end: the
        # portal page, which is what the product serves there, not an invented session.
        return ok("login")
    if ARMS[arm_name]["verify_signature"] and not sign.verifies(xml):
        return ok("saml_invalid", INVALID_RESPONSES["saml_invalid"])
    return ok("saml_success")


def routes_for(entry, arm_name):
    """path -> {kind, declared, variants, default, answers}: the arm's whole route table.

    `default` answers any request for the path the entry does not declare; `answers` lists the
    declared ones, which is what `poc.py --check` measures the live server against.
    """
    saml = set()
    for variant in entry.get("variants", []) or []:
        if "saml" in variant.get("name", ""):
            for uri in variant.get("tests", {}).get("positive", []) or []:
                saml.add(uri.split("?")[0])

    declared_query = {}
    for variant in entry.get("variants", []) or []:
        if "body_marker" in (variant.get("match", {}) or {}):
            continue
        for uri in variant.get("tests", {}).get("positive", []) or []:
            path, _, query = uri.partition("?")
            if path in saml and query:
                declared_query.setdefault(path, []).append(query)

    table = {}
    for variant in entry.get("variants", []) or []:
        if "body_marker" in (variant.get("match", {}) or {}):
            continue
        for group in ("positive", "negative"):
            for uri in variant.get("tests", {}).get(group, []) or []:
                path = uri.split("?")[0]
                if path in table:
                    if variant["name"] not in table[path]["variants"]:
                        table[path]["variants"].append(variant["name"])
                    continue
                if path in saml:
                    table[path] = {"kind": "acs", "declared": group, "variants": [variant["name"]],
                                   "default": ok("login")}
                else:
                    found = page_for_path(path)
                    table[path] = {"kind": "static", "declared": group, "variants": [variant["name"]],
                                   "default": ok(found) if found
                                   else ok("not_found", INVALID_RESPONSES["not_found"])}

    # An ACS route answers every declared SAML body, not only the ones spelled into a URI: the entry's
    # `saml_response_body` fixtures are POST bodies and the A/B replays them one by one.
    fixtures = saml_fixtures(entry)
    for path, route in table.items():
        if route["kind"] != "acs":
            continue
        answers = [{"request": {"method": "POST", "body_ref": slug},
                    "response": response_for(arm_name, sign.response_xml(body))}
                   for slug, body in sorted(fixtures.items())]
        for query in declared_query.get(path, []):
            answers.append({"request": {"method": "GET", "query": query},
                            "response": response_for(arm_name, sign.response_xml(query))})
        route["answers"] = answers
    return table


def render_arm(arm_name, entry):
    spec = dict(ARMS[arm_name])
    spec.update({
        "arm": arm_name,
        "cve": CVE,
        "server": "PAN-OS/%s" % ARMS[arm_name]["version"],
        "product": entry.get("product") or entry.get("product_family"),
        "source": entry.get("source"),
        "generated_by": "lab/panos-0342/build-vhost.py",
        "signing_rule": "base64(sha256(IDP_KEY || assertion_bytes)) with IDP_KEY=%r, see saml/sign.py"
                        % sign.IDP_KEY,
        "idp_key_b64": base64.b64encode(sign.IDP_KEY).decode("ascii"),
        "pages": {name: {"content_type": ctype, "body": body}
                  for name, (ctype, body) in all_pages().items()},
        "saml_responses": saml_fixtures(entry),
        "routes": routes_for(entry, arm_name),
    })
    return spec


def collect_probes(arm_spec):
    """Every (request -> response) pair the arm produces: the PoC's checklist and the session's body."""
    probes = []
    for path in sorted(arm_spec["routes"]):
        route = arm_spec["routes"][path]
        for answer in route.get("answers", []):
            request = dict(answer["request"])
            request.setdefault("path", path)
            probes.append({"request": request, "response": answer["response"],
                           "variant": route["variants"][0], "declared": route["declared"]})
    return probes


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if a generated file is stale")
    parser.add_argument("--print-exploit", action="store_true",
                        help="print the declared requests and the answer each arm gives")
    args = parser.parse_args(argv)

    entry = store_entry()
    arms = {arm: render_arm(arm, entry) for arm in sorted(ARMS)}

    if args.print_exploit:
        for arm_name in sorted(arms):
            for probe in collect_probes(arms[arm_name]):
                request, response = probe["request"], probe["response"]
                print("%-7s %-4s %-46s %3d %-14s %s"
                      % (arm_name, request["method"], request.get("path", ""), response["status"],
                         response["page"], request.get("body_ref", request.get("query", ""))[:44]))
        return 0

    expected = json.dumps({
        "generated_by": "lab/panos-0342/build-vhost.py",
        "cve": CVE,
        "pages": arms["vuln"]["pages"],
        "saml_responses": arms["vuln"]["saml_responses"],
        "arms": {arm: {"probes": collect_probes(spec)} for arm, spec in arms.items()},
    }, indent=1) + "\n"

    targets = [(os.path.join(TMP, "arms", "%s.json" % arm),
                json.dumps(spec, indent=1, sort_keys=True) + "\n") for arm, spec in arms.items()]
    targets.append((EXPECTED, expected))

    if args.check:
        stale = [path for path, want in targets
                 if not os.path.exists(path) or open(path).read() != want]
        for path in stale:
            print("STALE %s" % path)
        if stale:
            return 1
        print("OK: %d generated files match the store rendering" % len(targets))
        return 0

    for path, want in targets:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as handle:
            handle.write(want)
        print("wrote %s (%d bytes)" % (path, len(want)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
