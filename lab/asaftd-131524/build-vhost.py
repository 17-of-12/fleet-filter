#!/usr/bin/env python3
"""Build the CVE-2026-131524 victim from the store entry - one entry, two vhosts.

Replaces the pattern every pre-63030 victim used (hand-written config files, one per arm, with the same
routing rules written out twice). Three rules it enforces, each because a lane lost time to their
absence:

1. **The entry is the only source of the route set.** `app/routes.json` and both arm specs are rendered
   from `gen_store_entry.entry_document()`, so the requests the signature entry declares and the
   requests the victim answers are one list (63030's rule, and lab/f5-145717's "1 entry - 2 vhosts").
   A lane that writes its app by hand ends up with an entry describing a site the container does not
   serve - lab/iis-145705's `vhost.py` ("the generated config, not a hand-written one") and
   lab/dotnet-142748's `--check` that "compared nothing" are the two precedents.
2. **Both arms exist for every CVE** (`--all`), because one arm teaches nothing about the fix.
   lab/iis-145705 shipped a vulnerable vhost whose patched twin had to be added in a second session;
   the workqueue definition of done for this CVE is "working without the control and failing through
   it", which needs two containers on two ports - `gen_store_entry.PORTS`, 8138/8139.
3. **Written output is verified, not assumed.** Every file is re-read and compared by digest, and
   `--check` re-renders everything and exits 1 on any difference. The failure class is
   lab/dotnet-142748's friction-115 (a generator that printed `would write` and had written neither, so
   the fix was committed without the file it fixed) and lab/iis-145705's PR #140 "the shipped image did
   not match any file in the lane".

Usage:
  ./build-vhost.py --all                     # render app/routes.json + app/arms/{vuln,patched}.json
  ./build-vhost.py --arm patched --out DIR   # render one arm somewhere else (staging)
  ./build-vhost.py --check                   # fail if the committed files are not what this renders
  ./build-vhost.py --print-app               # show the arm dicts without writing
  ./build-vhost.py --entry FILE ...          # build from a staged entry file instead of the store
"""

import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
APP = os.path.join(HERE, "app")
LAB = os.path.basename(HERE)

sys.path.insert(0, HERE)
sys.path.insert(0, APP)
import asavpn                                                # noqa: E402  (the victim's rules)
import gen_store_entry                                       # noqa: E402  (the entry's tables)

DEFAULT_HOST = gen_store_entry.VICTIM_HOST
STAGE_ROOT = os.path.join(REPO, "var", "victims")


def sha_text(text):
    """sha256 of a string's utf-8 bytes, the way every lane hashes an artefact (friction-109)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha_file(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def app_source():
    """The victim program, as it is committed in this lane (the file the image will contain)."""
    with open(os.path.join(APP, "asavpn.py"), encoding="utf-8") as handle:
        return handle.read()


def doc(path=None):
    """The entry as a dict - from gen_store_entry's tables, or from a staged entry file."""
    return gen_store_entry.entry_document(path)


def entry_text(path=None):
    return gen_store_entry.render(path)


def entry_sha(path=None):
    return sha_text(entry_text(path))


def store_sha(path=None):
    """sha256 of the store file the entry came from (or of the staged entry file we were given)."""
    return gen_store_entry.store_sha256(path)


def routes(document):
    """Every (method, request, body) the entry declares, in one list, with its group and variant.

    Order is deterministic and comes from the entry: variant by variant, positives before negatives. A
    request declared by more than one variant keeps the first variant that declared it - the earlier
    review on PR #140 asked for exactly this ("`routes.json` and `app/arms/*.json` are generated from
    the entry, and the entry's variants are ordered"), because diffing two lists that were built
    independently shows nothing about whether they agree.
    """
    rows, seen = [], set()

    def add(method, request, body, group, variant):
        key = (method, request, body)
        if key in seen:
            return
        seen.add(key)
        rows.append({"method": method, "request": request, "body": body,
                     "group": group, "variant": variant})

    for variant in document["variants"]:
        for kind in ("positive", "negative"):
            for target in variant["tests"][kind]:
                add("GET", target, None, kind, variant["name"])
                if variant["name"] == "vpn_webvpn_long_value":
                    # The tier-1 value also arrives in a form body, which is how the ASA's own login
                    # form sends it (`<input name="webvpn">`), and which the gateway matches with a
                    # literal rather than a regex (lab/dlink-151073's body_marker precedent).
                    _, _, query = target.partition("?")
                    add("POST", target, query, kind, variant["name"])
    for path in sorted(asavpn.PAGES):
        add("GET", path, None, "positive", "vpn_portal_surface")
    add("POST", "/+CSCOE+/ac/logon.html", "username=admin&passwd=secret&webvpn=DefaultWEBVPNGroup",
        "positive", "vpn_portal_surface")
    add("POST", "/+CSCOE+/logon.html", "username=operator&passwd=x&webvpn=DefaultWEBVPNGroup",
        "positive", "vpn_portal_surface")
    return rows


def routes_json(document):
    """app/routes.json: the same list, plus the two hashes that tie it to the store."""
    return json.dumps({"cve": document["cve"],
                       "generated_by": "lab/%s/build-vhost.py" % LAB,
                       "note": "Every request the signature entry declares, in one list, so the entry "
                               "and the victim cannot drift (63030's rule). lab/%s/build-vhost.py "
                               "writes this and both arm specs from the same entry; the Containerfile "
                               "checks the copy it baked." % LAB,
                       "store_sha256": store_sha(),
                       "entry_sha256": entry_sha(),
                       "routes": routes(document)}, indent=2, sort_keys=True) + "\n"


def arm_dict(document, arm):
    """One arm's spec: its identity and state from the entry, every answer from app/asavpn.py."""
    app_md = {"app": "app/asavpn.py", "app_sha256": sha_text(app_source())}
    spec = {
        "cve": document["cve"],
        "arm": arm,
        "product": "cisco-asa-vpn-webserver-lab",
        "version": document["versions"][arm],
        "server": asavpn.SERVER_HEADER,
        "port": document["ports"][arm],
        "host": document["victim"]["host"],
        # the one field the two arms differ in, and the whole content of the fix (app/asavpn.py's
        # BOUND_CHECK): the vulnerable build copies before it checks, the fixed build checks first.
        "buffer_bound_check": bool(asavpn.BOUND_CHECK[arm]),
        "buffer": asavpn.BUFFER,
        "adjacent_block": asavpn.ADJACENT_BLOCK.decode("ascii"),
        "crashinfo": asavpn.CRASHINFO,
        "surface_prefixes": list(asavpn.SURFACE_PREFIXES),
        "build": ("the arm the entry declares for this CVE. %s" % {
            "vuln": "ASA 9.24.1 - a release the advisory lists as affected (the 9.24(x) train's first "
                    "build, and prior to the fixing version 9.24.1.26) - and the bug Cisco names: the "
                    "VPN web server copies the request's `webvpn` value, or the document name, into a "
                    "%d-byte internal buffer without bounding the copy, so a longer value corrupts the "
                    "allocation that follows it. app/asavpn.py: copy_into_buffer(value, check=False)."
                    % asavpn.BUFFER,
            "patched": "ASA 9.24.1.26 - the release the advisory names as fixing the 9.24 train. One "
                       "field of the program changes, `buffer_bound_check` true: the length is tested "
                       "before the copy, so the same request is refused with 414 and nothing is "
                       "written. app/asavpn.py: copy_into_buffer(value, check=True)."}[arm]),
        "generated_by": "lab/%s/build-vhost.py" % LAB,
        "entry_sha256": entry_sha(),
        "store_sha256": store_sha(),
        "pages": {path: {"status": page["status"], "content_type": page["content_type"],
                         "body_sha256": sha_text(page["body"]),
                         "body_preview": page["body"][:60]}
                  for path, page in sorted(asavpn.PAGES.items())},
        "catch_all": {"status": asavpn.CATCH_ALL[0], "content_type": asavpn.CATCH_ALL[1],
                      "body": asavpn.CATCH_ALL[2]},
        "serve": {"command": "python3 /app/asavpn.py --arm %s --serve %d"
                  % (arm, document["ports"][arm]),
                  "access_log": asavpn.CRASHINFO if asavpn.BOUND_CHECK[arm] is False
                  else asavpn.CRASHINFO},
    }
    spec["routes"] = []
    for row in routes(document):
        answer = asavpn.answer_json(spec, row["method"], row["request"], row.get("body"))
        entry = {"method": row["method"], "request": row["request"], "group": row["group"],
                 "variant": row["variant"], "status": answer["status"],
                 "body_sha256": answer["body_sha256"],
                 "response_headers": answer["headers"]}
        if row.get("body") is not None:
            entry["body"] = row["body"]
        if "overflow" in answer:
            entry["overflow"] = answer["overflow"]
        spec["routes"].append(entry)
    spec.update(app_md)
    return spec


def arm_json(document, arm):
    return json.dumps(arm_dict(document, arm), indent=2, sort_keys=True) + "\n"


def render(arm, path=None):
    """The arm spec as text - the contract lab/iis-145705, lab/f5-145717 and lab/panos-0342 share."""
    return arm_json(doc(path), arm)


def write_app(dest, path=None, arms=None):
    """Write the whole app directory and verify every file by digest. Returns {name: sha256[:16]}.

    `dest` defaults to this lane's `app/`; provisioning uses `--out var/victims/<host>/<lab>/app`, and
    the digest of each written file is what provision.log records, so the image's contents are provably
    the repository's contents (friction-115, lab/iis-145705 PR #140).
    """
    document = doc(path)
    os.makedirs(os.path.join(dest, "arms"), exist_ok=True)
    written = {"asavpn.py": sha_file(os.path.join(APP, "asavpn.py"))[:16]}
    if os.path.abspath(dest) != os.path.abspath(APP):
        with open(os.path.join(APP, "asavpn.py"), encoding="utf-8") as handle:
            source = handle.read()
        os.makedirs(dest, exist_ok=True)
        with open(os.path.join(dest, "asavpn.py"), "w", encoding="utf-8") as handle:
            handle.write(source)
    files = {"routes.json": routes_json(document)}
    for arm in (arms or list(gen_store_entry.ARMS)):
        files[os.path.join("arms", "%s.json" % arm)] = arm_json(document, arm)
    for name, text in files.items():
        target = os.path.join(dest, name)
        if not os.path.exists(target) or _read(target) != text:
            with open(target, "w", encoding="utf-8") as handle:
                handle.write(text)
        written[name] = sha_file(target)[:16]
    return written


def _read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def stage_dir(host=None, lab=None):
    """var/victims/<host>/<lab>/app - the registry's layout (63030's generator, lab/f5-145717,
    lab/panos-0342, lab/dlink-151073 all agree). Derived from the entry's own `victim` block, so a
    lane cannot provision an app into a directory its manifest does not name."""
    return os.path.join(STAGE_ROOT, host or DEFAULT_HOST, lab or LAB, "app")


def check(path=None):
    """Every committed generated file vs what this module renders. Returns a list of problems."""
    problems = []
    document = doc(path)
    want_entry = entry_text(path)
    stored = _read(gen_store_entry.STORE)
    start = stored.find(gen_store_entry.block_marker())
    if start == -1:
        problems.append("%s is not in %s" % (gen_store_entry.CVE, gen_store_entry.STORE))
    elif sha_text(stored[start:].rstrip() + "\n") != sha_text(want_entry):
        problems.append("%s: the store entry is not what gen_store_entry.render() produces"
                        % gen_store_entry.CVE)
    for name, text in list({"routes.json": routes_json(document)}.items()) + \
            [(os.path.join("arms", "%s.json" % arm), arm_json(document, arm))
             for arm in gen_store_entry.ARMS]:
        target = os.path.join(APP, name)
        if not os.path.exists(target):
            problems.append("%s: missing" % target)
        elif _read(target) != text:
            problems.append("%s: not what build-vhost.py renders (%d bytes on disk, %d rendered)"
                            % (target, len(_read(target)), len(text)))
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description="build the %s victim from the entry"
                                                 % gen_store_entry.CVE)
    parser.add_argument("--arm", choices=list(gen_store_entry.ARMS))
    parser.add_argument("--all", action="store_true", help="render both arm specs + routes.json")
    parser.add_argument("--out", default=None, help="write into this app directory instead of app/")
    parser.add_argument("--entry", default=None, help="path to a staged entry file")
    parser.add_argument("--check", action="store_true",
                        help="fail if the committed files are not what this module renders")
    parser.add_argument("--print-app", action="store_true",
                        help="print the arm dicts without writing anything")
    parser.add_argument("--stage", action="store_true",
                        help="write to var/victims/<host>/<lab>/app instead of app/")
    args = parser.parse_args(None if argv is None else list(argv))

    if args.check:
        problems = check(args.entry)
        for problem in problems:
            print("  " + problem)
        print("build-vhost --check: %d problem%s"
              % (len(problems), "" if len(problems) == 1 else "s"))
        return 0 if not problems else 1

    if args.print_app:
        document = doc(args.entry)
        for arm in ([args.arm] if args.arm else list(gen_store_entry.ARMS)):
            spec = arm_dict(document, arm)
            print(json.dumps({k: v for k, v in spec.items() if k != "routes"}, indent=2,
                             sort_keys=True))
            print("  routes: %d declared" % len(spec["routes"]))
        return 0

    if args.all or args.stage:
        dest = args.out or (stage_dir() if args.stage else APP)
        written = write_app(dest, args.entry, [args.arm] if args.arm else None)
        print("# wrote %s" % dest)
        for name, digest in sorted(written.items()):
            print("  %-22s %s" % (name, digest))
        return 0

    if not args.arm:
        parser.error("one of --arm, --all, --check or --print-app is required")
    text = render(args.arm, args.entry)
    if args.out:
        os.makedirs(os.path.join(args.out, "arms"), exist_ok=True)
        target = os.path.join(args.out, "arms", "%s.json" % args.arm)
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(text)
        print("wrote %s (sha256 %s)" % (target, sha_text(text)[:16]))
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
