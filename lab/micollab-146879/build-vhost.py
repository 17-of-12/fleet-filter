#!/usr/bin/env python3
r"""Write the CVE-2026-146879 victim's route table and arm specs from the lane's generator.

Three artefacts, all generated, all committed:

    app/routes.json        every request the signature entry declares, with the variant and fixture
                           group each came from - one list with four consumers (the store's two
                           fixture pairs, the victim's route table, `poc.py`'s probe set, `gw-ab.py`'s
                           row set), which is the rule `lab/iis-145705` and `lab/dotnet-142748` both
                           record after a store and a vhost disagreed: a generator that reads a *copy*
                           cannot fail when the two drift, so this file reads the generator.
    app/arms/vuln.json     the vulnerable arm: identity (product, version, image, container, host,
                           port), the arm switch (`credentials.embedded_accepted: true`), the pages
                           and error documents it serves, and the answered row list.
    app/arms/patched.json  the fixed arm: the identical file except `embedded_accepted: false`.

The answers in the row list are not typed here. This script imports `app/awvserver.py` and calls its
pure `answer()` for every row (`lab/apim-139934/build-vhost.py`'s `api_for_pair` pattern), and the
Containerfile re-runs the same comparison at build time with `awvserver.py --arm <arm> --self-test`,
so "the spec is what the code says" is mechanical rather than a claim - the class
`lab/apim-139934` recorded, where a generated answer table and the served code had drifted apart.

Usage (the same surface `lab/pingam-133146/build-vhost.py` exposes):

    ./build-vhost.py                     # regenerate app/routes.json and both arm specs in place
    ./build-vhost.py --check             # fail if the committed files are not this render
    ./build-vhost.py --print vuln        # print one arm's spec
    ./build-vhost.py --check --out tmp/staging     # the Containerfile's staging pattern
    ./build-vhost.py --entry /tmp/x.yaml --out tmp/staging   # build from a staged entry file

`--entry` exists because `provision.sh` renders the entry with `gen_store_entry.py --out` first and
then builds the specs from that file, so the image is built from the same text the store carries;
this lane's generator derives the entry from tables rather than parsing it back, so `--entry` only
verifies that the staged entry matches the render before writing the specs.
"""

import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gen_store_entry as gse                                # noqa: E402  the tables and the entry

ARMS = ("vuln", "patched")


def render_files(entry_path=None):
    """{relative path: text} for everything this file writes, given the tables in `gen_store_entry`."""
    if entry_path:
        with open(entry_path, encoding="utf-8") as handle:
            staged = handle.read()
        if staged.rstrip() != gse.entry_text().rstrip():
            raise SystemExit("build-vhost.py: %s is not what gen_store_entry.py renders (staged "
                             "entry is stale); re-run gen_store_entry.py --out %s"
                             % (entry_path, entry_path))
    files = {"app/routes.json": json.dumps(gse.routes_document(), indent=2, sort_keys=True) + "\n"}
    for arm in ARMS:
        files["app/arms/%s.json" % arm] = (
            json.dumps(gse.arm_spec(arm), indent=2, sort_keys=True) + "\n")
    return files


def main(argv=None):
    """CLI: regenerate, check, or print the victim's generated files."""
    parser = argparse.ArgumentParser(description="generate the %s victim's routes and arm specs"
                                     % gse.CVE)
    parser.add_argument("--out", default=HERE, metavar="DIR",
                        help="write into DIR/app instead of the lane directory (tmp/staging)")
    parser.add_argument("--entry", default=None, metavar="FILE",
                        help="a rendered store entry to validate against before building")
    parser.add_argument("--check", action="store_true",
                        help="fail if the files on disk differ from this render")
    parser.add_argument("--print", dest="print_arm", choices=ARMS,
                        help="print one arm's spec instead of writing")
    args = parser.parse_args(argv)

    files = render_files(args.entry)

    if args.print_arm:
        sys.stdout.write(files["app/arms/%s.json" % args.print_arm])
        return 0

    if args.check:
        drift = []
        for relative, text in sorted(files.items()):
            target = os.path.join(args.out, relative)
            if not os.path.isfile(target):
                drift.append("%s: missing" % relative)
            else:
                with open(target, "rb") as handle:
                    current = hashlib.sha256(handle.read()).hexdigest()
                if current != hashlib.sha256(text.encode("utf-8")).hexdigest():
                    drift.append("%s: differs (file sha256 %s, render sha256 %s)"
                                 % (relative, current[:16],
                                    hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]))
        for problem in drift:
            print("CHECK: %s" % problem, file=sys.stderr)
        if drift:
            return 1
        print("CHECK: %d generated files match the render (%s)"
              % (len(files), " ".join(sorted(files))))
        return 0

    for relative, text in sorted(files.items()):
        target = os.path.join(args.out, relative)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(text)
        print("wrote %s (%d bytes)" % (target, len(text)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
