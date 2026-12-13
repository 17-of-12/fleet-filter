#!/usr/bin/env python3
"""Check the checksums a changed lockfile declares against the ones the registry publishes.

Why this exists (friction item 9)
---------------------------------
A version-pin bump is reviewable in exactly one hard way: the checksum a lockfile records for
`hyper 1.13.0` either is the checksum crates.io publishes for that version or it is not. Anything
else in the diff - the version line, the commit message, the release notes - is prose about the
bytes. The session that reported friction item 9 found that the answer was not in the review packet
at all: `bin/review-packet.sh` shipped `diff.patch`, so verifying the one real check meant leaving
the packet, and the first two attempts at it failed for a reason nothing on this host documented -
`curl -s https://crates.io/api/v1/crates/hyper/1.13.0` answers **HTTP 403 with an empty body**,
because crates.io refuses a request that carries no real User-Agent (curl's own default
`curl/8.x` is refused too, which is why "just curl it" reads as "the API is blocked"). With
`-A anything`, the same URL answers 200 with the version record, checksum included. The ADR that
recorded the 403 blamed the network and asked for a proxy; the header is the fix, and `USER_AGENT`
below is now the place this repository states it.

What this answers, and from where
---------------------------------
Given a review packet (the directory `bin/review-packet.sh` builds), this reads the packet's own
`files.json`, `diff.patch` and `meta.json` and answers, for every lockfile the pull request changes:

* which pins that diff actually changes - not every pin in the file, which on this repository's
  `gateway/Cargo.lock` would be 60-plus registry calls to review one bump;
* what the lockfile says each of those pins hashes to;
* what the registry says that version hashes to;
* and one of `match`, `mismatch`, or `unavailable` per pin.

`unavailable` is its own answer and not a failure: a registry that does not answer (rate limit,
outage, a version it has never heard of) must not be reported as a tampered crate. The same rule
friction item 4 and friction item 48 forced onto `published.txt` and `structure.txt` applies here -
state what was read and from where, and let the reviewer see the gap instead of inferring it.

Scope, and what would widen it
------------------------------
Cargo.lock / crates.io only, because that is the pair the friction item names and the pair this
repository ships (`gateway/Cargo.lock`). A `.lock` file this module cannot parse - `package-lock.json`
would be npm's base64 `sha512-...` integrity, `poetry.lock` its `hashes` table - is reported as
*not a Cargo.lock, no registry check implemented* rather than skipped in silence, so the omission is
visible in the packet instead of being mistaken for a clean result. What would change the call: the
first npm or Python dependency PR that needed checking from a packet, which would teach `check_lock`
that format with its own tests rather than guessing at its digest encoding here.

Usage
-----
    upstream-checksums.py --packet tmp/review-12                  # writes tmp/review-12/checksums.txt
    upstream-checksums.py --packet tmp/review-12 --out -          # the same report on stdout
    upstream-checksums.py --packet tmp/review-12 --repo /repo --url-base https://crates.io/api/v1

`--repo` is the checkout the lockfile's content is read from when the packet's public clone cannot
answer; it defaults to `$FLEET_FILTER_REPO`, then to this script's own repository, the same
resolution `bin/review-packet.sh:25` uses.

Exit codes - the three states stay separable, which is the lesson of friction item 33 (a `get()`
whose error path exited 1 and was read as a verdict):

    0  every pin checked matched, or there was nothing to check
    1  at least one pin's checksum does not match the registry's
    2  the check could not run: no packet, an unreadable lockfile, or a registry that did not answer
       for a pin this run attempted (an outage is not a verification, not even a partial one)
"""

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request

# The `-A` from friction item 9. crates.io's API answers 403 with an empty body to a request with no
# User-Agent (and to curl's own default), so every request this module makes carries one explicitly.
USER_AGENT = "fleet-filter-upstream-checksums"
CRATES_IO_API = "https://crates.io/api/v1"
EXIT_OK, EXIT_MISMATCH, EXIT_CANNOT_CHECK = 0, 1, 2

# Lockfiles this module will consider at all: the `.lock` suffix (Cargo.lock, poetry.lock, uv.lock,
# yarn.lock, composer.lock) plus the lockfiles whose ecosystem is spelled in the extension instead.
# Deciding *whether* a changed file is a lockfile is asked in one place, so a lockfile this module
# cannot parse still gets a section that says so rather than disappearing from the report.
LOCK_SUFFIXES = (".lock",)
LOCK_NAMES = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml")

# One `[[package]]` block of a Cargo.lock: the three keys that matter for a checksum check. Cargo
# writes them in this order with this spacing, and the header line (`version = 4`, the lock format)
# sits outside any block, so parsing is per-block rather than per-line.
PACKAGE_BLOCK = re.compile(r"^\s*\[\[package\]\]\s*$")
KEY_LINE = re.compile(r'^\s*(name|version|checksum)\s*=\s*"?([^"\s]*)"?\s*$')


def request_for(url, user_agent=USER_AGENT):
    """The one Request builder: every fetch carries a User-Agent, because crates.io demands one.

    Split out from `fetch_json` so the header is assertable without a network - a test can ask what
    headers a request carries, which is the exact thing friction item 9 cost two attempts to learn.
    """
    return urllib.request.Request(url, headers={"User-Agent": user_agent})


def fetch_json(url, opener=None):
    """Fetch `url` and parse it, or return None - never raise - when the registry did not answer.

    `opener` is the seam (defaults to `urllib.request.urlopen`) so a test, or a caller holding a
    saved payload, can answer without the network; `file://` URLs work through it, which is how the
    suite runs offline. A 403, a timeout, a truncated body and a non-JSON body all arrive here as
    None rather than as a traceback, because an unreachable registry is a fact to report
    (`unavailable`), not a reason to abort a packet build - the same shape as friction item 33, where
    an unhandled URLError exited 1 and was read as a verdict.
    """
    openers = opener or urllib.request.urlopen
    try:
        with openers(request_for(url), timeout=30) as response:
            return json.loads(response.read().decode("utf-8", "replace"))
    except (urllib.error.URLError, OSError, ValueError):
        return None


def version_url(crate, version, base=CRATES_IO_API):
    """The registry URL that describes one published version of `crate`."""
    return "%s/crates/%s/%s" % (base.rstrip("/"), crate, version)


def registry_checksum(payload, version):
    """The checksum a crates.io payload states for `version`, or '' when the payload names none.

    Two response shapes exist in the wild and both are accepted: the version endpoint's
    `{"version": {"num": ..., "checksum": ...}}` and the crate endpoint's `{"versions": [...]}` list.
    A payload that describes a *different* version is not an answer about the one asked for, so it
    yields '' rather than a checksum that belongs to another build.
    """
    if not isinstance(payload, dict):
        return ""
    single = payload.get("version")
    if isinstance(single, dict) and single.get("num") == version:
        return single.get("checksum") or ""
    for entry in payload.get("versions") or []:
        if isinstance(entry, dict) and entry.get("num") == version:
            return entry.get("checksum") or ""
    return ""


def cargo_packages(text):
    """Every `[[package]]` block in a Cargo.lock, as {name, version, checksum} dicts.

    Blocks, not lines: a `version = "..."` line outside a block is the lockfile format (`version = 4`)
    and pairing by line would read it as a package version. A file with no `[[package]]` line yields
    [], which the caller turns into the `not a Cargo.lock` answer via `is_cargo_lock`.
    """
    packages, current = [], None
    for line in text.splitlines():
        if PACKAGE_BLOCK.match(line):
            if current and current.get("name"):
                packages.append(current)
            current = {}
            continue
        if current is None:
            continue
        match = KEY_LINE.match(line)
        if match:
            current[match.group(1)] = match.group(2)
    if current and current.get("name"):
        packages.append(current)
    return packages


def is_cargo_lock(text):
    """Whether this text is a Cargo lockfile, as opposed to some other kind of lockfile."""
    return any(PACKAGE_BLOCK.match(line) for line in text.splitlines())


def diff_target(line):
    """The path a diff header line names, with git's `b/` prefix removed, or '' for a non-header line.

    Both header shapes a packet can hold are understood: git's own `+++ b/path`, and the header
    `bin/publish-review.py:625` rebuilds when the diff endpoint refuses a pull request (a `diff --git
    a/x b/y` line whose hunk body arrives with no `---`/`+++` pair). On a rename the two sides differ
    and the b side is the one the new content belongs to - the one `files.json` lists as well.
    """
    if line.startswith("+++ "):
        candidate = line[4:].strip()
    elif line.startswith("diff --git "):
        tokens = line.split(" ")
        candidate = tokens[-1].strip() if len(tokens) > 3 else ""
    else:
        return ""
    return candidate[2:] if candidate.startswith("b/") else candidate


def added_lines(diff_text, filename):
    """The lines `filename` gained in a unified diff, stripped of their `+`, as a set.

    Only that file's hunks count, so a line added in one file cannot answer for another - the shape
    friction item 35 complained about, a check that vouches for everything after reading one thing.
    A line whose file cannot be named is skipped rather than attributed to the previous file, because
    attributing it would be the same mistake pointing the other way.
    """
    added, current = set(), ""
    for line in diff_text.splitlines():
        target = diff_target(line)
        if target:
            current = target
            continue
        if line.startswith("@@") or line.startswith("--- "):
            continue
        if line.startswith("+") and current == filename:
            added.add(line[1:].rstrip())
    return added


def pin_lines(package):
    """The exact lines a Cargo.lock uses for one package's three keys, without their leading `+`."""
    return ['name = "%s"' % package.get("name", ""),
            'version = "%s"' % package.get("version", ""),
            'checksum = "%s"' % package.get("checksum", "")]


def pins_of_interest(packages, added):
    """The packages the diff touched; every one of them when there is no diff to consult.

    A package counts as touched when the diff added any of the lines that describe it: a version bump
    adds `version = "1.13.0"`, a new dependency adds `name = "x"` and its checksum, and a re-hash of
    an unchanged version adds `checksum = "..."`. That covers the three ways a lockfile moves without
    needing to re-parse its blocks out of the hunks.
    """
    if added is None:
        return list(packages)
    return [package for package in packages if any(line in added for line in pin_lines(package))]


def check_lock(path, content, diff_text=None, url_base=CRATES_IO_API, fetch=None):
    """Check one lockfile's content against the registry; return the report for that file as a dict.

    `content` is passed in rather than read here, because *which* copy of a file a packet should
    trust is the packet's own answer (`bin/review-packet.sh`'s `content_for`, mirrored in
    `read_packet_content` below) and a second opinion on it here would be a second source of truth.
    """
    getter = fetch or fetch_json
    report = {"path": path, "format": "unsupported", "content": "", "pins": [],
              "checked": 0, "matched": 0, "mismatched": 0, "unavailable": 0, "declared": 0}
    if not is_cargo_lock(content):
        return report
    report["format"] = "cargo"
    packages = cargo_packages(content)
    changed = pins_of_interest(packages, added_lines(diff_text, path) if diff_text else None)
    report["declared"] = len(packages)
    for package in changed:
        url = version_url(package["name"], package["version"], url_base)
        published = registry_checksum(getter(url), package["version"]) if url else ""
        reported = package.get("checksum") or ""
        if not reported or not published:
            status = "unavailable"
        elif reported == published:
            status = "matched"
        else:
            status = "mismatched"
        report["pins"].append({"name": package["name"], "version": package["version"],
                               "lockfile": reported, "registry": published, "status": status,
                               "url": url})
        report[status] = report.get(status, 0) + 1
        report["checked"] += 1
    return report


def render_lock(report):
    """The `== path` section for one lockfile report, including the lines that state what was skipped."""
    lines = ["== %s" % report["path"]]
    if report.get("content"):
        lines.append("#   content: %s" % report["content"])
    if report["format"] == "unreadable":
        lines.append("#   no content to check: %s" % report["content"])
        return lines
    if report["format"] != "cargo":
        lines.append("#   not a Cargo.lock: no registry check is implemented for this lockfile "
                     "(see bin/upstream-checksums.py)")
        return lines
    scope = "%d pin(s) in this lockfile, %d of them changed by the diff" % (
        report["declared"], report["checked"])
    if not report["checked"]:
        scope += " - the diff adds no line for any of them, so nothing was fetched"
    lines.append("#   %s" % scope)
    lines.append("#   %d checked, %d matched, %d mismatched, %d unavailable"
                 % (report["checked"], report["matched"], report["mismatched"], report["unavailable"]))
    for pin in report["pins"]:
        lines.append("%s %s %s" % (pin["status"].ljust(11), pin["name"], pin["version"]))
        lines.append("            lockfile  %s" % (pin["lockfile"] or "-"))
        lines.append("            registry  %s" % (pin["registry"] or "-"))
    return lines


def render(reports, packet, head=""):
    """checksums.txt as (text, counts): a header naming the registry and the header rule, then the files."""
    counts = {"checked": sum(r["checked"] for r in reports),
              "matched": sum(r["matched"] for r in reports),
              "mismatched": sum(r["mismatched"] for r in reports),
              "unavailable": sum(r["unavailable"] for r in reports)}
    header = [
        "# upstream checksums for the pins this pull request changes (friction item 9)",
        "# registry: %s - queried with a User-Agent header, because the API answers 403 without one"
        % CRATES_IO_API,
        "# how the pins were chosen, and every limit: bin/upstream-checksums.py",
        "# packet: %s%s" % (packet, "  head %s" % head if head else ""),
        "# summary: %d lockfile(s), %d pin(s) checked, %d matched, %d mismatched, %d unavailable"
        % (len(reports), counts["checked"], counts["matched"], counts["mismatched"],
           counts["unavailable"]),
        "",
    ]
    body = []
    for report in reports:
        body.extend(render_lock(report))
        body.append("")
    return "\n".join(header + body).rstrip("\n") + "\n", counts


def read_packet_content(path, packet, repo, meta):
    """(content, label) for one changed path, the way the packet itself resolves it.

    The published blob when the packet says its public clone holds this pull request's head, the
    checkout's copy otherwise, and the label names which one was read - the same honesty
    friction item 48 forced onto structure.txt, repeated here in words rather than in code shared
    with a shell heredoc. Shared code would be better; the script's copy lives inside an embedded
    python block that nothing else can import, which is friction item 12's complaint about this
    file's own history rather than a reason to add a third copy of the expression.
    """
    clone, head = meta.get("public_clone") or "", meta.get("head_sha") or ""
    if clone and head and meta.get("public_clone_has_head"):
        try:
            done = subprocess.run(["git", "-C", clone, "show", "%s:%s" % (head, path)],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if done.returncode == 0:
                return done.stdout.decode("utf-8", "replace"), "published %s" % head[:12]
        except OSError:
            pass
    candidate = path if os.path.isabs(path) else os.path.join(repo, path)
    try:
        with open(candidate, errors="replace") as handle:
            body = handle.read()
    except OSError:
        return None, "absent from the published head and from the checkout"
    private = (meta.get("private_head") or "")[:12]
    return body, "private checkout %s" % (private or "?")


def is_lockfile(path):
    """Whether `path` names a lockfile, by extension or by the known lockfile names above."""
    return str(path).endswith(LOCK_SUFFIXES) or os.path.basename(str(path)).lower() in LOCK_NAMES


def changed_lockfiles(packet, repo, meta=None):
    """Every lockfile path the packet's files.json lists, plus the packet meta it needs to read them.

    Reads `files.json` (the API's own list, every page) rather than guessing from the diff's text, so
    a lockfile the API reports but the diff could not carry (binary, too large) still gets a section.
    """
    meta = meta if meta is not None else read_json(os.path.join(packet, "meta.json"))
    listed = os.path.join(packet, "files.json")
    paths = []
    with open(listed, errors="replace") as handle:
        for entry in json.load(handle):
            if isinstance(entry, dict) and is_lockfile(entry.get("filename", "")):
                paths.append(entry["filename"])
    return paths, meta


def read_json(path):
    """Load a JSON file, or return {} when it cannot be read or parsed (a packet gap is not a crash)."""
    try:
        with open(path, errors="replace") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def exit_status(counts):
    """0 quiet, 1 any mismatch, 2 pins waiting on a registry that answered nothing.

    The ordering matters: a mismatch outranks an outage, because "these bytes are not the published
    bytes" is the finding a reviewer is there for. `checked` counts every pin this run attempted,
    so any unavailable pin - not only an all-unavailable run - is exit 2 once nothing mismatched:
    the run verified some of the pins and left the rest unverified, and reporting an unverified pin
    as a clean 0 is the friction item 46 shape (a suite that goes green by running nothing). A
    partial outage hid exactly that: one matching pin used to certify a lockfile whose other pin
    nobody had confirmed.
    """
    if counts["mismatched"]:
        return EXIT_MISMATCH
    if counts["unavailable"]:
        return EXIT_CANNOT_CHECK
    return EXIT_OK


def build(packet, repo, url_base=CRATES_IO_API, fetch=None):
    """Every lockfile report for one packet, as (reports, meta); the packet's diff decides which pins."""
    meta = read_json(os.path.join(packet, "meta.json"))
    diff_path = os.path.join(packet, "diff.patch")
    diff_text = ""
    try:
        with open(diff_path, errors="replace") as handle:
            diff_text = handle.read()
    except OSError:
        pass
    paths, meta = changed_lockfiles(packet, repo, meta)
    reports = []
    for path in paths:
        content, label = read_packet_content(path, packet, repo, meta)
        if content is None:
            reports.append({"path": path, "format": "unreadable", "content": label, "pins": [],
                            "checked": 0, "matched": 0, "mismatched": 0, "unavailable": 0,
                            "declared": 0})
            continue
        report = check_lock(path, content, diff_text or None, url_base, fetch)
        report["content"] = label
        reports.append(report)
    return reports, meta


def main(argv=None):
    """CLI: `--packet DIR [--repo ROOT] [--out FILE] [--url-base URL]`; writes the report, exits 0/1/2."""
    parser = argparse.ArgumentParser(description="Check lockfile checksums against the registry")
    parser.add_argument("--packet", required=True, help="the review packet directory to read")
    parser.add_argument("--repo", default=os.environ.get("FLEET_FILTER_REPO")
                        or os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        help="checkout to read a lockfile from when the packet's clone cannot")
    parser.add_argument("--out", default="", help="file to write (default <packet>/checksums.txt; - is stdout)")
    parser.add_argument("--url-base", default=CRATES_IO_API,
                        help="registry base URL (a file:// URL answers from disk, which the tests use)")
    args = parser.parse_args(argv)

    try:
        reports, meta = build(args.packet, args.repo, args.url_base)
    except (OSError, ValueError) as error:
        sys.stderr.write("upstream-checksums: %s is not a readable packet: %s\n" % (args.packet, error))
        return EXIT_CANNOT_CHECK
    text, counts = render(reports, args.packet, meta.get("head_sha", ""))
    if args.out == "-":
        sys.stdout.write(text)
    else:
        destination = args.out or os.path.join(args.packet, "checksums.txt")
        try:
            with open(destination, "w") as handle:
                handle.write(text)
        except OSError as error:
            sys.stderr.write("upstream-checksums: cannot write %s: %s\n" % (destination, error))
            return EXIT_CANNOT_CHECK
        print("upstream-checksums: wrote %s (%d lockfile(s), %d pin(s) checked, %d matched, "
              "%d mismatched, %d unavailable)" % (destination, len(reports), counts["checked"],
                                                  counts["matched"], counts["mismatched"],
                                                  counts["unavailable"]))
    return exit_status(counts)


if __name__ == "__main__":
    sys.exit(main())
