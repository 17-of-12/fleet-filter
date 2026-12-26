#!/usr/bin/env python3
r"""Build the CVE-2026-155980 victim's route table and arm specs, from the store entry.

Two artefacts, both generated, both committed (the shape lab/dlink-151073 and lab/catdv-156441
established):

    app/routes.json        the shared request set: every request the signature entry declares, with the
                           variant and fixture group each came from, plus the arm-to-arm parity table.
                           One list, two consumers - the entry's fixture lists and the victim's route
                           table - because 63030's rule is that the entry and the victim are one list
                           (the iis-145705 correction: the store declared one tree, the running vhost
                           served another; the dotnet-142748 correction: a generator that reads a copy
                           cannot fail when the two drift).
    app/arms/<arm>.json    one per arm: identity (product, firmware, the `Server:` it answers with), the
                           handler records with this arm's `dpp_info_escaping` switch, the static pages,
                           the catch-all, and the rows - status, body, body hash, headers, and for the
                           dispatching rows the command string and its captured stdout.

Why generated rather than written: a hand-typed answer table drifts from the entry and from the program,
and the Containerfile's build-time check (`app/ezmesh.py --arm <arm> --self-test`) only means something
if the file it checks was produced by the code that answers requests. So this script imports
`app/ezmesh.py` and calls its pure `dispatch()` / `command_line()` / `model_stdout()` to fill the rows
(lab/apim-139934's `api_for_pair` pattern), reads the rendered answer back with `parse_answer()` so a
row cannot record a command the program would not have built (lab/dotnet-142748's "a fixture drifted
from the code"), and the self-test recomputes them from the same module.

It also writes the parity table: for every request, whether the two arms answer byte-for-byte the same.
That is the artefact that turns "the patched arm differs from the vulnerable arm only where the CVE is"
from a sentence into a check - the D-Link lane's `PARITY_TABLE`, rebuilt here as
`{"identical": [...], "differing": [...]}`.

    ./build-vhost.py                     # regenerate app/routes.json and both arm specs
    ./build-vhost.py --check             # fail if the committed files are not this render
    ./build-vhost.py --print vuln        # print one arm's spec
    ./build-vhost.py --check --out /tmp/staging --entry /tmp/staging/<entry>.entry
"""

import argparse
import base64
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
APP = os.path.join(HERE, "app")
sys.path.insert(0, HERE)

import app.ezmesh as ezmesh                   # noqa: E402  the code under test, imported to render rows
import gen_store_entry as gse                 # noqa: E402  the entry and its fixture lists

ARMS = ezmesh.ARMS
assert tuple(gse.ARMS) == tuple(ARMS), "gen_store_entry.ARMS and app/ezmesh.py's ARMS disagree"

# The two builds. Everything in here is identity plus the prose that says what this build does; the one
# behavioural difference between them is `dpp_info_escaping`, which lives in the handler records.
ARM_IDENTITY = {
    "vuln": {
        "product": "TRENDnet TEW-921DAP",
        "firmware": gse.VERSIONS["vuln"],
        "server": ezmesh.SERVER,
        "build": ("the firmware as the CVE describes it: `handle_request` in"
                  " /www/json/ezmesh_connect.lua takes the `dpp_info` parameter and interpolates it into"
                  " a shell command without quoting it (app/ezmesh.py's `command_line(value,"
                  " escaping=False)`), so `dpp_info=A1B2C3D4E5;echo pwned` runs two commands and the"
                  " response carries the output of the second one. That is the advisory's whole"
                  " mechanism - \"does not safely handle the `dpp_info` parameter. Manipulating that"
                  " parameter results in OS command injection\"."),
    },
    "patched": {
        "product": "TRENDnet TEW-921DAP",
        # The same firmware, marked as changed, not a release that never happened: no fix exists for the
        # TEW-921DAP (VulDB lists no fixed version for either affected firmware, IONIX records "no
        # confirmed patch ... The vendor did not respond to disclosure", and the product line is
        # end-of-life), so inventing 2.18B04 would make the control arm fictional. lab/dlink-151073
        # (`1.01ALB12-patched`), lab/acronis-87887 (`1.9.3.1031-patched`) and lab/php-115560
        # (`8.4.26-mit`) use the same shape for the same reason.
        "firmware": gse.VERSIONS["patched"],
        "server": ezmesh.SERVER,
        "build": ("the same build with the remediation the advisories state, in its minimal form: the"
                  " value is quoted before it is interpolated (app/ezmesh.py's `shell_quote`, switched on"
                  " by this arm's `dpp_info_escaping: true`), so the argument stops being a command and"
                  " the route still answers. The alternative - 404ing the handler - would prove the"
                  " request was refused rather than that the injection was fixed, which is the argument"
                  " lab/dlink-151073 and lab/iis-145705 both record."),
    },
}


def file_sha256(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def render_entry(explicit_entry=None, path=None):
    """The entry text: --entry file, else the generator's render of the repository store."""
    if explicit_entry:
        with open(explicit_entry, encoding="utf-8") as handle:
            return handle.read()
    return gse.render(path)


def build(explicit_entry=None, path=None):
    """(specs, routes_document, entry_text) - everything the lane commits, from one input."""
    entry_text = render_entry(explicit_entry, path)
    entry = gse.entry_document(path)
    store_sha = gse.store_sha256(path) if path else gse.store_sha256()
    routes = collect_routes(entry)

    specs = {}
    for arm in ARMS:
        spec = dict(ARM_IDENTITY[arm])
        spec["arm"] = arm
        spec["cve"] = entry["cve"]
        spec["generated_by"] = "lab/trendnet-155980/build-vhost.py"
        spec["store_sha256"] = store_sha
        spec["entry_sha256"] = hashlib.sha256(entry_text.encode("utf-8", "replace")).hexdigest()
        spec["app"] = "app/ezmesh.py"
        spec["app_sha256"] = file_sha256(os.path.join(APP, "ezmesh.py"))
        spec["handlers"] = handlers(entry, arm)
        spec["static_pages"] = dict(gse.STATIC_PAGES)
        spec["catch_all"] = list(gse.CATCH_ALL)
        spec["routes"] = build_rows(spec, routes)
        specs[arm] = spec

    routes_doc = {"generated_by": "lab/trendnet-155980/build-vhost.py", "cve": entry["cve"],
                  "store_sha256": store_sha,
                  "note": ("Every request the signature entry declares, in one list, so the entry and"
                           " the victim cannot drift (63030's rule). lab/trendnet-155980/build-vhost.py"
                           " writes this and both arm specs from the same entry; the Containerfile checks"
                           " the copy it baked, and the parity block below is the arm comparison the"
                           " ledger quotes instead of a table typed beside it."),
                  "parity": parity(routes, specs),
                  "routes": routes}
    return specs, routes_doc, entry_text


def handlers(entry, arm):
    """The handler records for one arm: the shared records plus this arm's escaping switch.

    Only `/json/ezmesh_connect.lua` and its docroot spelling are handlers, because that is the file the
    CVE is in - the rest of the victim's surface is static fixtures, so it cannot differ between arms and
    does not need to. The one per-arm field is `dpp_info_escaping`: off on vuln, on on patched. That is
    the CVE, and the parity table is what proves nothing else moved.
    """
    del entry                                          # the handler set comes from the app module
    handlers = {}
    for path in ezmesh.HANDLERS:
        record = {"dpp_info_escaping": arm != "vuln", "fallback": list(gse.MISSING_DPP_RESPONSE)}
        handlers[path] = record
    return handlers


def collect_routes(entry):
    """The request set, from the entry's own fixture lists (not from a list kept beside them).

    The query variant's fixtures are URIs, declared on both verbs the variant names, so each becomes a
    GET row and a POST row (a victim that answers only one verb while the rule matches two is the shape
    lab/f5-145717 records). The body variant's fixtures are bodies - a body_marker variant's fixtures
    are bodies, per lab/f5-145717 - so each becomes one POST to the handler with that body. The surface
    variant's paths are already served by the two tier-1 variants except the static pages, which are
    added so the vhost answers every path the entry names (63030's rule again).

    The direction of the consistency check is the iis-145705 correction: a fixture may name a path the
    victim does not serve (a declared negative such as `/favicon.ico`, which the victim answers with its
    catch-all 404), but a path the victim *does* serve has to be declared by some variant, or the running
    vhost is answering requests the signature never claimed. So nothing here asks "does the app know this
    path" - dispatch answers every path - and the check below asks the question that can actually fail:
    is every path the app serves declared, and is every declared payload spelling a declared request?
    """
    seen = set()
    routes = []

    def add(method, request, body, variant, group):
        key = (method, request, body)
        if key in seen:
            return
        seen.add(key)
        routes.append({"method": method, "request": request, "body": body,
                       "variant": variant, "group": group})

    variants = {variant["name"]: variant for variant in entry["variants"]}
    query = variants["ezmesh_dpp_info_query"]
    for group in ("positive", "negative"):
        for uri in query["tests"][group]:
            for method in query.get("match", {}).get("method", ["GET"]):
                add(method, uri, None, query["name"], group)
    body_variant = variants["ezmesh_dpp_info_body"]
    for group in ("positive", "negative"):
        for body in body_variant["tests"][group]:
            if not body:
                continue
            add("POST", gse.HANDLER_URL, body, body_variant["name"], group)
    surface = variants["ezmesh_connect_surface"]
    for group in ("positive", "negative"):
        for uri in surface["tests"][group]:
            add("GET", uri, None, surface["name"], group)
    declared = {route["request"].partition("?")[0] for route in routes}
    for path in list(ezmesh.HANDLERS) + sorted(gse.STATIC_PAGES):
        if path not in declared:
            raise SystemExit("app/ezmesh.py serves %s, which no variant of the entry declares" % path)
    for payload in gse.PAYLOADS:
        for target in payload["targets"]:
            if not any(route["request"] == target for route in routes):
                raise SystemExit("PAYLOADS declares %r, which no variant's fixtures list" % target)
    return routes


def build_rows(spec, routes):
    """Ask the running module what it would answer each declared request with, and record that.

    `dispatch()` is called per route against a scratch spec with no rows, so every answer comes from the
    live rules rather than from the row being echoed back (lab/apim-139934's `api_for_pair` pattern). The
    command and stdout a dispatching row records are read back out of the rendered answer with
    `ezmesh.parse_answer()`, which raises on a body that is not a rendered answer - the guard against a
    fixture that drifted from the code (lab/dotnet-142748).
    """
    scratch = dict(spec)
    scratch["routes"] = []
    rows = []
    for route in routes:
        status, body = ezmesh.dispatch(scratch, route["method"], route["request"], route["body"])
        row = {"method": route["method"], "request": route["request"], "variant": route["variant"],
               "group": route["group"], "status": status}
        if route["body"] is not None:
            row["request_body"] = route["body"]
        try:
            row["response"] = body.decode("utf-8")
        except UnicodeDecodeError:
            row["response_b64"] = base64.b64encode(body).decode("ascii")
        row["response_sha256"] = hashlib.sha256(body).hexdigest()
        row["response_headers"] = ezmesh.headers_for(scratch, route["request"], status)
        payload = payload_for(route["request"], route["body"])
        if payload is not None:
            row["spelling"] = payload["spelling"]
            if payload.get("verifiable", True) is False:
                row["verifiable"] = False
        if route["request"].partition("?")[0] in ezmesh.HANDLERS and status == 200 and payload is not None:
            # Only a row the payload table owns has a command to record; the handler's
            # missing-parameter answer is served from its `fallback` and dispatches nothing, and
            # recording no command there is the honest shape (an empty command would be a lie).
            answered = ezmesh.parse_answer(body)               # raises if the body is not an answer
            row["dpp_info"] = answered["dpp_info"]
            row["command"] = answered["command"]
            row["command_stdout"] = answered["command_stdout"]
        rows.append(row)
    return rows


def payload_for(request, body):
    """The PAYLOADS row a route came from, so a row can carry its spelling and its `verifiable` flag.

    Resolution is by the decoded value rather than by the request text, because the same value is
    declared in several spellings (`?dpp_info=A1B2C3D4E5`, `?dpp_info=A1B2C3%44E5`, a POST body, the
    `/www/json/` path spelling) and the payload table is the one place that says which value belongs to
    which family - the same move lab/dlink-151073 makes by storing `api_page` on the row. A row the
    payload table does not own (a static page, a 404, the handler's missing-parameter answer) gets no
    spelling, and saying so is what stops `--execute` from being asked to verify a row that never ran a
    command.
    """
    value = ezmesh.parse_params(request.partition("?")[2], body).get("dpp_info")
    if value is None:
        return None
    for payload in gse.PAYLOADS:
        if payload["value"] == value:
            return payload
    return None


def parity(routes, specs):
    """Per request: what the two arms answer, and which kind of difference this is. Three categories,
    because "the patched arm differs only where the CVE is" is a claim with three cases in it:

      * `identical` - byte-identical status and body: the static pages, the catch-all 404s, the handler's
        missing-parameter answer. This is the control half of the A/B: the app still works.
      * `command_only` - the two bodies differ in the `command` field and nowhere else, so the same
        program ran with the same output and only the quoting changed. A well-formed `dpp_info` on the
        patched arm is quoted, and quoting it must not break the answer - lab/dlink-151073's parity row,
        stated as a category instead of as a table typed beside the code.
      * `effect` - the bodies differ in `command_stdout` as well: the vuln arm's answer carries output the
        patched arm's does not, which is the CVE's observable effect and the row the ledger quotes. A
        difference in any *other* field (a status change, a header change) lands here too and is visible
        in the printed pair, which is where an emulation bug shows up.
    """
    by_request = {}
    for arm in ARMS:
        for row in specs[arm]["routes"]:
            label = "%s %s%s" % (row["method"], row["request"],
                                 (" body=%s" % row["request_body"]) if row.get("request_body") else "")
            by_request.setdefault(label, {})[arm] = row
    identical, command_only, effect = [], [], []
    for label, per_arm in sorted(by_request.items()):
        if len(per_arm) < len(ARMS):
            continue
        vuln, patched = per_arm["vuln"], per_arm["patched"]
        if (vuln["status"], vuln["response_sha256"]) == (patched["status"], patched["response_sha256"]):
            identical.append(label)
        elif "command" in vuln and "command" in patched and vuln["command_stdout"] == patched["command_stdout"]:
            command_only.append(label)
        else:
            effect.append({"request": label,
                           "vuln": "%s %s -> %s" % (vuln["status"], vuln.get("command", "-"),
                                                    _one_line(vuln.get("command_stdout", ""))),
                           "patched": "%s %s -> %s" % (patched["status"], patched.get("command", "-"),
                                                       _one_line(patched.get("command_stdout", "")))})
    return {"identical_count": len(identical), "command_only_count": len(command_only),
            "effect_count": len(effect), "identical": identical, "command_only": command_only,
            "effect": effect}


def _one_line(text):
    """A captured stdout as one printable value, so the table stays readable (`'pwned\\n'`)."""
    return repr(text if isinstance(text, str) else "")


def write(out_dir=None, check=False, print_arm=None, entry=None, path=None):
    specs, routes_doc, entry_text = build(explicit_entry=entry, path=path)
    out = APP if out_dir is None else out_dir
    targets = {os.path.join(out, "routes.json"): routes_doc}
    for arm in ARMS:
        targets[os.path.join(out, "arms", "%s.json" % arm)] = specs[arm]
    problems = []
    for target, doc in targets.items():
        text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
        digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
        if check and not os.path.isfile(target):
            problems.append("%s is missing" % target)
        elif check and open(target, encoding="utf-8").read() != text:
            problems.append("%s is not this render (sha256 %s, on disk %s)"
                            % (target, digest[:12],
                               hashlib.sha256(open(target, encoding="utf-8").read()
                                              .encode("utf-8", "replace")).hexdigest()[:12]))
    if print_arm:
        sys.stdout.write(json.dumps(specs[print_arm], indent=1, sort_keys=True) + "\n")
    if check:
        for problem in problems:
            print("FAIL %s" % problem)
        print("build-vhost.py --check: %s (%d routes, %d identical across arms, %d command-only, %d with "
              "an injected effect)"
              % ("ok" if not problems else "FAILED", len(routes_doc["routes"]),
                 routes_doc["parity"]["identical_count"], routes_doc["parity"]["command_only_count"],
                 routes_doc["parity"]["effect_count"]))
        return 0 if not problems else 1
    os.makedirs(os.path.join(out, "arms"), exist_ok=True)
    for target, doc in targets.items():
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(doc, indent=1, sort_keys=True) + "\n")
        print("wrote %s" % target)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--check", action="store_true", help="fail if the committed files differ")
    parser.add_argument("--print", dest="print_arm", choices=ARMS, help="print one arm's spec")
    parser.add_argument("--out", help="write the generated files here instead of app/")
    parser.add_argument("--entry", help="entry text file to build from instead of the repository store")
    parser.add_argument("--out-dir", dest="out_dir", help="where a staged entry lives (with --entry)")
    args = parser.parse_args(argv)
    if args.out_dir and not args.entry:
        parser.error("--out-dir is where --entry finds a staged entry")
    return write(out_dir=args.out, check=args.check, print_arm=args.print_arm, entry=args.entry)


if __name__ == "__main__":
    sys.exit(main())
