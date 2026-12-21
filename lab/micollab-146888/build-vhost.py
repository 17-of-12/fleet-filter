#!/usr/bin/env python3
r"""Write every generated artefact in lab/micollab-146888 from gen_store_entry.py's tables.

Four files, all generated, all committed, none of them typed:

    app/routes.json        every request the vhost serves, what each arm answers to it, and which
                           signature variants claim it - the list `poc.py` and `gw-ab.py` replay.
    app/arms/vuln.json     the vulnerable arm's spec: `app/vcsserver.py --arm vuln` runs from this file.
    app/arms/patched.json  the fixed arm's spec: same route set, two switches different.
    arms.tsv               one row per arm (image, container, port, host) - what `provision.sh` builds
                           and starts, so the ledger and the running container cannot disagree.

`lab/micollab-146888/gen_store_entry.py` holds the tables and renders the store entry; this file
writes the files the *victim* needs, by calling the same functions rather than by keeping a copy -
the invariant lab/dlink-151073 keeps for its ncc2 vhost and lab/micollab-146879 keeps for awvserver:
a recorded answer cannot disagree with the code that serves it, because the code computes it.

Usage (the surface lab/pingam-133146 and lab/micollab-146879 expose, so provision.sh looks the same):

    ./build-vhost.py                     # regenerate the four files in place
    ./build-vhost.py --check             # fail if the committed files are not this render
    ./build-vhost.py --print vuln        # print one arm's spec
    ./build-vhost.py --check --out tmp   # the Containerfile's staging pattern (provision.sh)
    ./build-vhost.py --entry tmp/entry.yaml --out tmp   # build from the staged store entry

`--entry` exists because `provision.sh` renders the entry with `gen_store_entry.py --out` first and
then builds the image from that file, so the image is built from the same text the store carries.
This lane's generator derives the entry from tables instead of parsing one back, so `--entry` only
verifies the staged text matches the render before writing anything (lab/micollab-146879's
build-vhost.py does the same, and for the same reason: a stale staged file used to be buildable).
"""

import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gen_store_entry as gse                                # noqa: E402  the tables and the render

ARMS = gse.ARMS
GENERATED = (
    ("app/routes.json", lambda: json.dumps(gse.routes_document(), indent=2, sort_keys=True) + "\n"),
    ("app/arms/vuln.json", lambda: json.dumps(gse.arm_spec("vuln"), indent=2, sort_keys=True) + "\n"),
    ("app/arms/patched.json",
     lambda: json.dumps(gse.arm_spec("patched"), indent=2, sort_keys=True) + "\n"),
    ("arms.tsv", gse.arms_tsv),
)


def render_files(entry_path=None):
    """{relative path: text} for everything this file writes, given the tables in the generator.

    `entry_path` is the staged store entry `provision.sh` built with `gen_store_entry.py --out`; it
    is compared against the render before anything is written, so an image cannot be built from a
    stale entry that the store no longer carries (the failure class friction-159 recorded, restated
    in lab/micollab-146879/build-vhost.py:37).
    """
    if entry_path:
        with open(entry_path, encoding="utf-8") as handle:
            staged = handle.read()
        if staged.rstrip() != gse.entry_text().rstrip():
            raise SystemExit("build-vhost.py: %s is not what gen_store_entry.py renders (staged "
                             "entry is stale); re-run gen_store_entry.py --out %s"
                             % (entry_path, entry_path))
    return {path: render() for path, render in GENERATED}


def sha256(path):
    """sha256 of a file's bytes, or of the path string itself when the file is absent.

    The family contract tests/unit/test_gw_ab.py pins for every lane harness: bytes on disk, never a
    decoded read, and a missing path hashes to something stable instead of raising, so `--check` can
    name the missing file and still print the digest it expected.
    """
    if not os.path.isfile(path):
        return hashlib.sha256(path.encode("utf-8")).hexdigest()
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def write_all(files, out_dir):
    """Write the rendered files under `out_dir`, creating directories as needed."""
    written = []
    for path, text in files.items():
        target = os.path.join(out_dir, path)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(text)
        written.append(target)
    return written


def main(argv=None):
    parser = argparse.ArgumentParser(description="build the %s victim's files from its generator"
                                     % gse.CVE)
    parser.add_argument("--out", default=HERE, metavar="DIR",
                        help="directory to write into (default: this lane; provision.sh uses tmp/)")
    parser.add_argument("--entry", default=None, metavar="FILE",
                        help="staged store entry to verify against the render before writing")
    parser.add_argument("--check", action="store_true",
                        help="exit 1 unless the committed files are exactly this render")
    parser.add_argument("--print", dest="print_arm", choices=ARMS,
                        help="print one arm's spec instead of writing")
    args = parser.parse_args(argv)

    if args.print_arm:
        print(json.dumps(gse.arm_spec(args.print_arm), indent=2, sort_keys=True))
        return 0

    files = render_files(args.entry)
    if args.check:
        drifted = [(path, sha256(os.path.join(args.out, path)), sha256_of_text(text))
                   for path, text in files.items()
                   if sha256(os.path.join(args.out, path)) != sha256_of_text(text)]
        if drifted:
            for path, found, expected in drifted:
                print("CHECK: %s is not the render (found %s, rendered %s)"
                      % (os.path.join(args.out, path), found[:16], expected[:16]), file=sys.stderr)
            return 1
        print("CHECK: %d files match the render (%s)"
              % (len(files), ", ".join(sorted(files))))
        return 0

    for target in write_all(files, args.out):
        print("wrote %s" % target)
    return 0


def sha256_of_text(text):
    """sha256 of rendered text, the counterpart of `sha256()` for a file that may not exist yet."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


if __name__ == "__main__":
    sys.exit(main())
