#!/usr/bin/env python3
r"""Write every generated CVE-2026-155111 artefact from the lane's generator, and prove they match.

Five artefacts, all generated, none copied:

    app/routes.json         every request the vhost answers, with the variant that claims it and what
                            each arm answers - one list with four consumers (the store's fixture pairs,
                            the victim's route table, `poc.py`'s probe set, `gw-ab.py`'s row set), the
                            rule `lab/iis-145705` and `lab/dotnet-142748` both record after a store
                            and a vhost disagreed.
    app/arms/vuln.json      the vulnerable arm: identity, the arm switch
                            (`anonymous_userfiles_read: true`), the pages it serves and the rows.
    app/arms/patched.json   the fixed arm: the same file with `anonymous_userfiles_read: false`, which
                            is the whole difference for a staged path and nothing else.
    app/userfiles/*         the pre-staged files themselves (`x.aspx`, `default.aspx`, `notes.txt`) -
                            the content the CVE is about, installed into the image and executed by it.
    arms.tsv                role, product, version, image, container, port, host, ip, base image - the
                            table `provision.sh` provisions from and `gen_store_entry.py` records in the
                            ledger, so a lane cannot disagree with its own running container
                            (friction-159).

The answers in the row list are not typed here either: this script imports `app/awvserver.py` and
calls its pure `answer()` for every row (the `lab/apim-139934/build-vhost.py` pattern), and the
Containerfile re-runs the same comparison at build time with `awvserver.py --arm <arm> --self-test`,
so "the spec is what the code says" is mechanical instead of a claim.

Usage (the surface `lab/micollab-146879/build-vhost.py` and `lab/micollab-146888/build-vhost.py`
share):

    ./build-vhost.py                     # regenerate everything in place
    ./build-vhost.py --check             # fail if the committed files are not this render
    ./build-vhost.py --print vuln        # print one arm's spec
    ./build-vhost.py --check --out tmp   # the Containerfile's staging pattern
    ./build-vhost.py --entry /tmp/x.yaml --out tmp   # build from a staged entry file

`--entry` exists because `provision.sh` renders the entry with `gen_store_entry.py --out` first and
then builds from that file, so the image is built from the same text the store carries. This lane's
generator derives the entry from tables rather than parsing the entry back, so `--entry` verifies the
staged text matches the render and then renders the specs from the tables - a staged entry that has
gone stale stops the build instead of shipping an image built from a table nobody reviewed.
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


def sha256(path_or_text):
    """sha256 of a file's bytes, or of a string's utf-8 - the shape `tests/test_gw_ab.py` enforces.

    friction-105's rule (bytes, never a decoded read) and the reason every lane's harness defines this
    rather than calling `hashlib` inline: a helper that opens a file in text mode hashes a
    CRLF-normalised copy and every digest quietly moves.
    """
    if os.path.isfile(path_or_text):
        with open(path_or_text, "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    return hashlib.sha256(str(path_or_text).encode("utf-8")).hexdigest()


def render_files(entry_path=None):
    """{relative path: text} for everything this file writes, from the tables in `gen_store_entry`."""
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
    for relative, content in sorted(gse.staged_files().items()):
        files["app/%s" % relative] = content if content.endswith("\n") else content + "\n"
    files["arms.tsv"] = gse.arms_tsv()
    return files


def main(argv=None):
    """CLI: regenerate, check, or print the victim's generated files."""
    parser = argparse.ArgumentParser(description="generate the %s victim's routes, arms, userfiles "
                                     "and arms.tsv" % gse.CVE)
    parser.add_argument("--out", default=HERE, metavar="DIR",
                        help="write into DIR instead of the lane directory (tmp/ staging)")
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
            current = sha256(target) if os.path.isfile(target) else None
            if current is None:
                drift.append("%s: missing" % relative)
            elif current != sha256(text):
                drift.append("%s: differs (file sha256 %s, render sha256 %s)"
                             % (relative, current[:16], sha256(text)[:16]))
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
        with open(target, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        print("wrote %s (%d bytes)" % (target, len(text)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
