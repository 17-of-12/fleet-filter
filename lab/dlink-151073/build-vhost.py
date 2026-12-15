#!/usr/bin/env python3
r"""Build the CVE-2026-151073 victim's arm specs and route table out of the store entry.

Two artefacts per arm, both generated, both committed (the pair lab/fortinet-147577 and
lab/iis-145705 established, and lab/panos-0342 made importable):

    app/routes.json        the shared request set: every request the entry declares, with the variant
                           and fixture group it came from. One list, two consumers - the store's
                           fixture lists and the victim's route table - because 63030's rule is that
                           the entry and the victim are one list (the iis-145705 correction: the store
                           declared one tree, the running vhost served another; the dotnet-142748
                           correction: a generator that reads a copy cannot fail when the two drift).
    app/arms/<arm>.json    the arm: identity (product, firmware, the `Server:` it answers with), the
                           dispatch switches (`api_page_escaping`), the pages it dispatches with each
                           page's recorded answer, the static pages, the catch-all, and the row list
                           the app serves and poc.py replays.

Why generated rather than written: a hand-typed answer table is the artefact that quietly drifts from
the entry, and the Containerfile's build-time check (`app/ncc2.py --arm <arm> --self-test`) only means
something if the file it checks was produced by the code that answers requests. So this script imports
app/ncc2.py and calls its pure `dispatch()` / `command_line()` / `model_stdout()` to fill the rows
(lab/apim-139934's `api_for_pair` pattern), and the self-test recomputes them from the same module -
"the spec is what the code says" is mechanical, not a claim.

    ./build-vhost.py                    # regenerate app/routes.json and both arm specs
    ./build-vhost.py --check            # fail if the committed files are not this render
    ./build-vhost.py --print vuln       # print one arm's spec
    ./build-vhost.py --check --out /tmp/staging   # the Containerfile's staging pattern

`--out` writes somewhere else without touching the repo, and `gen_store_entry.py --print --out`
renders an entry into that same staging directory; `--out-dir` on this script is the path used to find
a staged entry rather than the repository's.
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

import app.ncc2 as ncc2                                  # noqa: E402  the code under test, imported
import gen_store_entry as gse                            # noqa: E402  the entry and its fixture lists

APP = os.path.join(HERE, "app")
ARMS = ncc2.ARMS

ARM_IDENTITY = {
    "vuln": {
        "product": "D-Link DIR-820LW rev A1",
        "firmware": "1.01ALB12",
        "server": "ncc2/1.01ALB12",
        "build": ("the firmware as D-Link shipped it: the mydlink dispatcher interpolates api_page "
                  "into the log command without escaping it. That is the advisory's whole mechanism - "
                  "\"builds its unknown-page log command from the separately supplied api_page value, "
                  "so unescaped shell metacharacters reach a system() call\" - and it is "
                  "command_line(..., escaping=False) in app/ncc2.py."),
    },
    "patched": {
        "product": "D-Link DIR-820LW rev A1",
        # The same build, marked as changed, not a firmware release that never happened: D-Link
        # publishes no firmware after 1.01ALB12 for this device (SAP10264: End of Support 11/01/2017,
        # "all firmware development for these products cease"), so inventing 1.01ALB13 would make the
        # control arm fictional. lab/acronis-87887 uses the same shape for the same reason - version
        # 1.9.3.1031-patched on the identical image - and lab/php-115560 uses 8.4.26-mit.
        "firmware": "1.01ALB12-patched",
        "server": "ncc2/1.01ALB12",
        "build": ("the same 1.01ALB12 build with the fix the advisory's sentence implies applied where "
                  "it belongs: the argument is quoted before it reaches the shell "
                  "(app/ncc2.py's shell_quote), so the value stops being a command. `Server:` still "
                  "says ncc2/1.01ALB12 - the change is in the program's behaviour, not in a version "
                  "string nobody can download."),
    },
}


def render_entry(explicit_entry=None, path=None):
    """The entry text: --entry file, else the generator's render of the repository store."""
    if explicit_entry:
        with open(explicit_entry) as handle:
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
        spec["generated_by"] = "lab/dlink-151073/build-vhost.py"
        spec["store_sha256"] = store_sha
        spec["entry_sha256"] = hashlib.sha256(entry_text.encode("utf-8", "replace")).hexdigest()
        spec["app"] = "app/ncc2.py"
        spec["app_sha256"] = file_sha256(os.path.join(APP, "ncc2.py"))
        spec["logfile"] = ncc2.LOGFILE
        spec["api_page_escaping"] = not (arm == "vuln")
        spec["dispatcher_pages"] = dispatcher_pages(entry, arm)
        spec["static_pages"] = dict(ncc2.STATIC_PAGES)
        spec["catch_all"] = list(ncc2.CATCH_ALL)
        spec["routes"] = build_rows(spec, routes)
        specs[arm] = spec
    routes_doc = {"generated_by": "lab/dlink-151073/build-vhost.py", "cve": entry["cve"],
                  "store_sha256": store_sha,
                  "note": ("Every request the signature entry declares, in one list, so the entry and "
                           "the victim cannot drift (63030's rule). lab/dlink-151073/build-vhost.py "
                           "writes this and both arm specs from the same entry; the Containerfile "
                           "checks the copy it baked."),
                  "routes": routes}
    return specs, routes_doc, entry_text


def collect_routes(entry):
    """The request set, from the entry's own fixture lists (not from a list kept beside them).

    Variant A's fixtures are URIs and are declared on both verbs the variant names (`GET` and `POST`).
    Variant B's fixtures are bodies - a body_marker variant's fixtures are bodies, per lab/f5-145717 -
    so each becomes one POST to the .ccp page with that body; the empty-string fixture is a fixture
    about the matcher, not a request to serve, so it is skipped. Variant C is tier 2 (log replay): its
    paths are already served by A and B, and the two that are not (`/`, `/index.html`) are added so the
    vhost answers every path the entry names. HEAD rows are not declared: lab/f5-145717's
    "HEAD carried GET's body where the vhost had none" failure is handled in poc.py, which folds
    HEAD onto the GET row instead of doubling the table.
    """
    routes = []
    seen = set()

    def add(method, request, body, variant, group):
        key = (method, request, body)
        if key in seen:
            return
        seen.add(key)
        routes.append({"method": method, "request": request, "body": body,
                       "variant": variant, "group": group})

    variants = {variant["name"]: variant for variant in entry["variants"]}
    a = variants["mydlink_asp_login_api_page"]
    for group in ("positive", "negative"):
        for uri in a["tests"][group]:
            path = uri.partition("?")[0]
            if path not in ncc2.DISPATCH_PAGES and path not in ncc2.STATIC_PAGES:
                raise SystemExit("entry declares %r, which app/ncc2.py does not know how to serve"
                                 % uri)
            for method in a.get("match", {}).get("method", ["GET"]):
                add(method, uri, None, a["name"], group)
    b = variants["mydlink_api_login_body"]
    for group in ("positive", "negative"):
        for body in b["tests"][group]:
            if not body:
                continue
            add("POST", gse.CCP_PAGE, body, b["name"], group)
    c = variants["mydlink_dispatcher_surface"]
    for group in ("positive", "negative"):
        for uri in c["tests"][group]:
            if uri in (gse.ASP_PAGE, gse.CCP_PAGE):
                continue                     # already served by the two tier-1 variants
            add("GET", uri, None, c["name"], group)
    return routes


def dispatcher_pages(entry, arm):
    """The dispatcher routes for one arm: the page records plus this arm's escaping switch.

    The page records come from app/ncc2.py (the module that serves them), and the one per-arm field is
    `api_page_escaping` - off on vuln, on on patched. Everything else about a page (its fallback content,
    which verb reaches it) is the same in both arms, which is the point: the switch is the CVE.
    """
    pages = {}
    for path, page in ncc2.DISPATCH_PAGES.items():
        entry_page = json.loads(json.dumps(page))       # deep copy: the arm specs must not share
        entry_page["api_page_escaping"] = arm != "vuln"
        pages[path] = entry_page
    return pages


def build_rows(spec, routes):
    """Ask the running module what it would answer each declared request with, and record that.

    This is the step that replaces the pre-patch hand-written table: `dispatch()` is called per route
    (before the rows exist in the spec, so the call goes through the live rules rather than finding a
    row and echoing it), and the result - status, body, and the header set - is recorded. `--self-test`
    later calls the same function and must get the same bytes, which is what makes the spec and the
    program one artefact instead of two that argue.
    """
    rows = []
    scratch = dict(spec)
    scratch["routes"] = []
    for route in routes:
        status, body = ncc2.dispatch(scratch, route["method"], route["request"], route["body"])
        row = {"method": route["method"], "request": route["request"], "body": route["body"],
               "variant": route["variant"], "group": route["group"], "status": status}
        try:
            body_text = body.decode("utf-8")
            row["body"] = body_text
        except UnicodeDecodeError:
            row["body_b64"] = base64.b64encode(body).decode("ascii")
        row["body_sha256"] = hashlib.sha256(body).hexdigest()
        if route["method"] == "GET":
            row["response_headers"] = ncc2.headers_for(scratch, route["request"], status)
        # A dispatching route also records the command string and its stdout, because that pair is the
        # exploit's observable effect and `--execute` re-runs it to prove the recorded bytes (see
        # app/ncc2.py's execute_arm). A route that does not dispatch has no command, and says so.
        if route["variant"] == "mydlink_asp_login_api_page" or route["variant"] == "mydlink_api_login_body":
            params = ncc2.parse_params(route["request"].partition("?")[2], route["body"])
            if "api_page" in params:
                row["api_page"] = params["api_page"]
                row["command"] = ncc2.command_line(ncc2.unquote(params["api_page"]),
                                                    spec["api_page_escaping"])
                row["command_stdout"] = ncc2.model_stdout(ncc2.unquote(params["api_page"]),
                                                           spec["api_page_escaping"])
        rows.append(row)
    return rows


def file_sha256(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def write(out_dir=None, check=False, print_arm=None, entry=None):
    specs, routes_doc, entry_text = build(explicit_entry=entry)
    out = APP if out_dir is None else out_dir
    targets = {os.path.join(out, "routes.json"): routes_doc}
    for arm in ARMS:
        targets[os.path.join(out, "arms", "%s.json" % arm)] = specs[arm]
    rendered = {}
    problems = []
    for path, doc in targets.items():
        text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
        digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
        rendered[path] = digest
        if check and not os.path.isfile(path):
            problems.append("%s is missing" % path)
        elif check and open(path, encoding="utf-8").read() != text:
            problems.append("%s is not this render (sha256 %s, on disk %s)"
                            % (path, digest[:12],
                               hashlib.sha256(open(path, encoding="utf-8").read().encode()).hexdigest()[:12]))
    if print_arm:
        sys.stdout.write(json.dumps(specs[print_arm], indent=1, sort_keys=True) + "\n")
    if check:
        for problem in problems:
            print("FAIL %s" % problem)
        print("build-vhost.py --check: %s" % ("ok" if not problems else "FAILED"))
        return 0 if not problems else 1
    if print_arm is None:
        for path, doc in targets.items():
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(doc, indent=1, sort_keys=True) + "\n")
            print("wrote %s" % path)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="generate the CVE-2026-151073 victim's arm specs")
    parser.add_argument("--check", action="store_true", help="fail if the committed files differ")
    parser.add_argument("--print", dest="print_arm", choices=ARMS, help="print one arm's spec")
    parser.add_argument("--out", default=None, help="write the artefacts somewhere else (staging)")
    parser.add_argument("--entry", default=None, help="render from this entry file instead of the store")
    args = parser.parse_args(argv)
    return write(out_dir=args.out, check=args.check, print_arm=args.print_arm, entry=args.entry)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
