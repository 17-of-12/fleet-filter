#!/usr/bin/env python3
r"""Diff Microsoft's two cumulative-update file lists for SharePoint Server SE.

    ./patch-diff.py                     # prints the report and writes patch-diff-2026-11-vs-12.txt
    ./patch-diff.py --watch federation  # every shared name matching a substring, with both rows
    ./patch-diff.py --no-report         # print only, do not rewrite the report file

Why this file exists
--------------------
CVE-2026-130196's NVD record (`nvd130196.json`, kept here) gives one locally checkable fact: the
affected range is `16.0.0 <= x < 16.0.20326.20440` for "Microsoft SharePoint Server Subscription
Edition, x64-based Systems". `16.0.20326.20440` is a shipped package with a published file list -
the December 2026 SE cumulative update, KB5002953:

    https://download.microsoft.com/download/44ce7f5e-cf60-4416-ab68-45342ab536a0/SPSE_5002953.csv

and the last build still inside the range is November's CU, KB5002945 / 16.0.20326.20278:

    https://download.microsoft.com/download/5b350491-91f2-4f37-9655-9ca73f0935a0/5002945.csv

Both CSVs are kept next to this script. Every build number and version string the signature entry
quotes is read out of them by this file, which is what makes step 0 of the pipeline ("is the
victim's version inside the affected range") a measurement instead of an assertion: the victim twin
answers `X-SharePoint-Version: 16.0.20326.20278` and the fixed twin
`X-SharePoint-Version: 16.0.20326.20440`, and NVD says exactly those two numbers bracket the flaw.

Reading the CSVs (this is the part that silently lies if you get it wrong)
--------------------------------------------------------------------------
`csv.reader` on either file yields rows of two different shapes, because a Microsoft CU list is a
concatenation of per-directory sections:

    File name, File version, File size, Date, Time, ,            <- the section header shape
    Addgalim.xap_1033, Not Applicable, 76,530, 29-Oct-26, 10:42, ,
    MICROSOFT.SHAREPOINT.INTERNAL.FEDERATION.DLL, 1.0.3728.1, Language Neutral, 361808,
        29-10-2026 15:50, 0DB081EAA4520DB5E92E4374194A79D5,     <- a "server binaries" row

The first shape has no hash column (a `.xap`/`.deploy` section publishes size and mtime only); the
second is `name, version, language, size, datetime, hash`. Reading column 2 as the size for every
row - the obvious parse - gives "size unknown" for the entire server-binaries section and an
answer that looks plausible and is wrong (this session did exactly that and produced 38 changed
files before `parse()` was written to detect the shape; the number in the committed report is the
detected-shape number). `parse()` therefore tests whether column 2 is numeric and switches layout,
and it deduplicates by name (the December list repeats ~3,170 rows across sections, always with the
same hash) keeping the first occurrence.

What the diff proves, and what it does not
------------------------------------------
It cannot attribute a change to one CVE. KB5002953 carries ~45 CVEs and 1,517 of the 3,165
hash-comparable shared files changed hash, so "this file changed between the last vulnerable build
and the fixing build" is weak evidence on its own - the position CVE-2026-139934's entry ended in
after review, one revision earlier than this one.

What it can do is narrow the surface, and one number does that here: 521 files changed hash while
keeping their `File version`, and only 118 of those have a *real* version string at all (the rest
say `na` or `Not Applicable`, so "version unchanged" means nothing for them). A file that changed
bytes without a version bump is the shape a targeted source fix leaves when the developer did not
rebuild-and-restamp; 1,029 other files did get a new version, which is what a rebuild does. One of
those 118 is the assembly that reads the token on the WFE's WS-Federation sign-in page:

    MICROSOFT.SHAREPOINT.INTERNAL.FEDERATION.DLL       1.0.3728.1  361,808 -> 361,816 bytes
    MICROSOFT.SHAREPOINT.INTERNAL.FEDERATION.DLL.GAC   1.0.3728.1  361,808 -> 361,816 bytes
    md5 0DB081EAA4520DB5E92E4374194A79D5 -> B659BE8C13802DD761B6982D52919276

(+8 bytes, both the GAC copy and the web-root copy - two copies of one assembly changing together is
a source change, not a restamp.) That is how the lab's victim got its route set: not by guessing a
SharePoint URL, but by taking the endpoint whose job is to deserialise an unauthenticated caller's
token - which is also the endpoint the two public PoCs for the July 2026 CVE of the same wording in
the same product (CVE-2026-50522, WismanSec/sharepoint-2026-poc and 4minx/CVE-2026-50522) use, and
which matches NVD's wording ("deserialization of untrusted data ... unauthorized attacker ... over
a network") field for field. The other candidates in that 118 are named in the report so the next
session can rank them; `--watch token`, `--watch trust` and `--watch auth` are the other greps worth
running, and `next:` in lab/exploits/CVE-2026-130196/manifest.json lists the alternatives this
session considered and the observation that would settle each.
"""

import argparse
import csv
import os
import re
import sys
from collections import OrderedDict

HERE = os.path.dirname(os.path.abspath(__file__))
NOV = os.path.join(HERE, "5002945.csv")        # KB5002945 / 16.0.20326.20278 (last build in range)
DEC = os.path.join(HERE, "SPSE_5002953.csv")   # KB5002953 / 16.0.20326.20440 (the fixing build)
DEFAULT_OUT = os.path.join(HERE, "patch-diff-2026-11-vs-12.txt")

# Values Microsoft puts in `File version` when there is no version to report. Treating them as
# versions is what makes "version unchanged" meaningless, so they are excluded from the
# versioned-only counts rather than being counted as a version that did not move.
NON_VERSIONS = ("na", "n/a", "not applicable", "")

# The greps a reader of a deserialization CVE runs, and why each is in the report.
WATCHES = (
    ("federation", "reads the WS-Federation token on the WFE sign-in page - the flagged candidate"),
    ("trust", "the `/_trust/` virtual directory that hosts that page"),
    ("token", "token handling: the class family CWE-502 names"),
    ("auth", "authentication plumbing on the web front end"),
    ("serial", "the word the CWE is named after"),
)


def parse(path):
    """{file_name: (version, size, mtime, md5)} from one Microsoft CU file list.

    See the module docstring: the file mixes two row shapes and the obvious single-layout parse
    silently reports "size unknown" for the whole server-binaries section. Names are kept in file
    order, first occurrence wins (the December list repeats ~3,170 rows across sections).
    """
    rows = OrderedDict()
    with open(path, encoding="utf-8-sig", newline="") as handle:
        for row in csv.reader(handle):
            if len(row) < 5:
                continue
            name = row[0].strip()
            if not name or name.lower() == "file name":
                continue
            version = row[1].strip()
            third = row[2].strip()
            if re.match(r"^[\d,]+$", third):
                # name, version, size, date, time[, hash[,]]  - the shape the section header
                # advertises. The .xap/.deploy sections publish no hash at all; the ones that do put
                # it in a later column, so the hash is taken from whichever column is 32 hex chars
                # rather than from a fixed index.
                size = third
                stamp = "%s %s" % (row[3].strip(), row[4].strip())
                md5 = next((c.strip().upper() for c in row[5:]
                            if re.fullmatch(r"[0-9A-Fa-f]{32}", c.strip())), "")
            else:
                # name, version, language, size, datetime, hash  - the server-binaries shape.
                size = row[3].strip()
                stamp = row[4].strip()
                candidate = row[5].strip().upper() if len(row) > 5 else ""
                md5 = candidate if re.fullmatch(r"[0-9A-F]{32}", candidate) else ""
            if name in rows:
                continue
            rows[name] = (version, size, stamp, md5)
    return rows


def diff(nov_path=NOV, dec_path=DEC):
    older, newer = parse(nov_path), parse(dec_path)
    shared = [n for n in older if n in newer]
    hashable = [n for n in shared if older[n][3] and newer[n][3]]
    changed = [n for n in hashable if older[n][3].upper() != newer[n][3].upper()]
    versioned = lambda v: v.lower() not in NON_VERSIONS  # noqa: E731
    return OrderedDict((
        ("older_file", os.path.basename(nov_path)),
        ("newer_file", os.path.basename(dec_path)),
        ("older_rows", len(older)),
        ("newer_rows", len(newer)),
        ("shared", len(shared)),
        ("only_in_older", sorted(n for n in older if n not in newer)),
        ("only_in_newer", sorted(n for n in newer if n not in older)),
        ("hash_comparable", len(hashable)),
        ("hash_changed", sorted(changed)),
        ("version_bumped", sorted(n for n in shared if older[n][0] != newer[n][0])),
        ("size_changed_all", sorted(n for n in shared if older[n][1] != newer[n][1])),
        ("size_changed_hashable", sorted(n for n in hashable if older[n][1] != newer[n][1])),
        # The candidate set: bytes changed, and the file *has* a version string that did not move.
        ("silent_versioned", sorted(n for n in changed
                                    if older[n][0] == newer[n][0] and versioned(older[n][0]))),
    )), older, newer


def watch_lines(watch, shared, older, newer, limit=40, why=""):
    hits = [n for n in shared if watch.lower() in n.lower()]
    out = ["watch %r - %d shared names" % (watch, len(hits))]
    for name in sorted(hits)[:limit]:
        moved = older[name][3].upper() != newer[name][3].upper() if (older[name][3] and newer[name][3]) else None
        out.append("  %-64s v %-26s %10s %s  ->  %10s %s  %s" % (
            name[:64], older[name][0][:26], older[name][1], older[name][3][:8],
            newer[name][1], newer[name][3][:8],
            {True: "CHANGED", False: "same", None: "no-hash"}[moved]))
    if len(hits) > limit:
        out.append("  ... %d more" % (len(hits) - limit))
    return out


def report(result, older, newer, watches=WATCHES):
    shared = [n for n in older if n in newer]
    out = []
    out.append("CVE-2026-130196 - SharePoint Server SE cumulative-update file diff")
    out.append("  in-range build  %s  KB5002945 / 16.0.20326.20278" % result["older_file"])
    out.append("  fixing build    %s  KB5002953 / 16.0.20326.20440   <- NVD's `lessThan` value"
               % result["newer_file"])
    out.append("")
    out.append("unique file names, older list                     %d" % result["older_rows"])
    out.append("unique file names, newer list                     %d" % result["newer_rows"])
    out.append("names in both                                     %d" % result["shared"])
    out.append("names only in the older list                      %d" % len(result["only_in_older"]))
    out.append("names only in the newer list                      %d" % len(result["only_in_newer"]))
    out.append("names publishing a hash on both sides             %d   <- the comparable set"
               % result["hash_comparable"])
    out.append("  ... of which the hash changed                   %d" % len(result["hash_changed"]))
    out.append("  ... of which the File version was bumped        %d   (a rebuild re-stamps the "
               "package)" % len(result["version_bumped"]))
    out.append("  ... of which the size changed                   %d"
               % len(result["size_changed_hashable"]))
    out.append("size changed across all shared names              %d"
               % len(result["size_changed_all"]))
    out.append("hash changed, File version unchanged              %d"
               % len([n for n in result["hash_changed"] if older[n][0] == newer[n][0]]))
    out.append("  ... where File version is a real version string  %d   <- the targeted-fix shape"
               % len(result["silent_versioned"]))
    out.append("")
    out.append("The %d files that changed bytes while keeping a real File version:"
               % len(result["silent_versioned"]))
    for name in result["silent_versioned"]:
        out.append("  %-64s %-26s %10s %s -> %10s %s" % (
            name[:64], older[name][0][:26], older[name][1], older[name][3][:8],
            newer[name][1], newer[name][3][:8]))
    out.append("")
    out.append("Names present in only one of the two lists:")
    for name in result["only_in_older"][:20]:
        out.append("  older only: %s" % name)
    for name in result["only_in_newer"][:20]:
        out.append("  newer only: %s" % name)
    out.append("")
    for watch, why in watches:
        lines = watch_lines(watch, shared, older, newer, why=why)
        lines[0] = "%s  - %s" % (lines[0], why)
        out.extend(lines)
        out.append("")
    return "\n".join(out) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Diff the two SharePoint Server SE CU file lists")
    parser.add_argument("--nov", default=NOV)
    parser.add_argument("--dec", default=DEC)
    parser.add_argument("--out", default=DEFAULT_OUT)
    parser.add_argument("--no-report", action="store_true", help="print only; do not write --out")
    parser.add_argument("--watch", action="append",
                        help="print only names matching this substring (repeatable)")
    args = parser.parse_args(argv)

    result, older, newer = diff(args.nov, args.dec)
    shared = [n for n in older if n in newer]
    if args.watch:
        text = "\n".join(line for w in args.watch
                          for line in watch_lines(w, shared, older, newer, limit=200)) + "\n"
    else:
        text = report(result, older, newer)
    print(text, end="")
    if not args.no_report and not args.watch:
        with open(args.out, "w") as handle:
            handle.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
